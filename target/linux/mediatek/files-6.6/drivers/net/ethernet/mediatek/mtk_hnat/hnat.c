
/*   This program is free software; you can redistribute it and/or modify
 *   it under the terms of the GNU General Public License as published by
 *   the Free Software Foundation; version 2 of the License
 *
 *   This program is distributed in the hope that it will be useful,
 *   but WITHOUT ANY WARRANTY; without even the implied warranty of
 *   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *   GNU General Public License for more details.
 *
 *   Copyright (C) 2014-2016 Sean Wang <sean.wang@mediatek.com>
 *   Copyright (C) 2016-2017 John Crispin <blogic@openwrt.org>
 */

#include <linux/atomic.h>
#include <linux/dma-mapping.h>
#include <linux/delay.h>
#include <linux/etherdevice.h>
#include <linux/if.h>
#include <linux/log2.h>
#include <linux/io.h>
#include <linux/module.h>
#include <linux/of_device.h>
#include <linux/platform_device.h>
#include <linux/reset.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/wait.h>
#include <linux/workqueue.h>
#include <net/switchdev.h>

#include "nf_hnat_mtk.h"
#include "hnat.h"
#include "hnat_api.h"

struct mtk_hnat *hnat_priv;

#define HNAT_ROAM_MAX_PENDING 128U

struct hnat_roam_work {
	struct list_head waiting;
	struct work_struct work;
	u8 mac[ETH_ALEN];
};

static struct workqueue_struct *hnat_roam_wq;
static struct work_struct hnat_roam_recovery_work;
static bool hnat_roam_enabled;
static int hnat_roam_error;
static atomic_t hnat_roam_pending = ATOMIC_INIT(0);
static atomic64_t hnat_roam_events = ATOMIC64_INIT(0);
static atomic64_t hnat_roam_queued = ATOMIC64_INIT(0);
static atomic64_t hnat_roam_completed = ATOMIC64_INIT(0);
static atomic64_t hnat_roam_alloc_failed = ATOMIC64_INIT(0);
static atomic64_t hnat_roam_queue_failed = ATOMIC64_INIT(0);
static atomic64_t hnat_roam_matches = ATOMIC64_INIT(0);
static atomic64_t hnat_roam_overflows = ATOMIC64_INIT(0);
static atomic64_t hnat_roam_recovery_requests = ATOMIC64_INIT(0);
static atomic64_t hnat_roam_recovery_runs = ATOMIC64_INIT(0);
static bool hnat_pack_registered;
static bool hnat_netdevice_registered;
static bool hnat_netevent_registered;

/* Process callbacks can sleep (device registration uses GFP_KERNEL). The
 * admission lock is never held while running a callback or draining it.
 * Stable exported pointers also avoid vendor check-then-call NULL races.
 * Symbol consumers pin module text; this gate protects platform context.
 */
static DEFINE_SPINLOCK(hnat_callback_lock);
static DECLARE_WAIT_QUEUE_HEAD(hnat_callback_wait);
static atomic_t hnat_callback_users = ATOMIC_INIT(0);
static bool hnat_callbacks_live;

bool hnat_external_callback_enter(void)
{
	unsigned long flags;
	bool live;

	spin_lock_irqsave(&hnat_callback_lock, flags);
	live = hnat_callbacks_live && hnat_priv;
	if (live)
		atomic_inc(&hnat_callback_users);
	spin_unlock_irqrestore(&hnat_callback_lock, flags);
	return live;
}

void hnat_external_callback_exit(void)
{
	if (atomic_dec_and_test(&hnat_callback_users))
		wake_up_all(&hnat_callback_wait);
}

static void hnat_external_callbacks_start(void)
{
	unsigned long flags;

	spin_lock_irqsave(&hnat_callback_lock, flags);
	hnat_callbacks_live = true;
	spin_unlock_irqrestore(&hnat_callback_lock, flags);
}

static void hnat_external_callbacks_stop(void)
{
	unsigned long flags;

	spin_lock_irqsave(&hnat_callback_lock, flags);
	hnat_callbacks_live = false;
	spin_unlock_irqrestore(&hnat_callback_lock, flags);
	wait_event(hnat_callback_wait, !atomic_read(&hnat_callback_users));
}

static DEFINE_MUTEX(hnat_tunnel_lock);
static const struct hnat_tunnel_ops __rcu *hnat_tunnel_ops;
static u64 hnat_tunnel_epoch;

int hnat_tunnel_register(const struct hnat_tunnel_ops *ops)
{
	int ret = 0;

	if (!ops || !ops->decap_offloadable || !ops->decap_offload ||
	    !ops->encap_offload || !ops->bind_lock || !ops->rx_bind_lock ||
	    !ops->bind_unlock)
		return -EINVAL;
	mutex_lock(&hnat_tunnel_lock);
	if (!hnat_external_callback_enter())
		ret = -ENODEV;
	else {
		if (rcu_access_pointer(hnat_tunnel_ops))
			ret = -EBUSY;
		else {
			WRITE_ONCE(hnat_tunnel_epoch, hnat_tunnel_epoch + 1);
			rcu_assign_pointer(hnat_tunnel_ops, ops);
		}
		hnat_external_callback_exit();
	}
	mutex_unlock(&hnat_tunnel_lock);
	return ret;
}
EXPORT_SYMBOL_GPL(hnat_tunnel_register);

void hnat_tunnel_unregister(const struct hnat_tunnel_ops *ops)
{
	mutex_lock(&hnat_tunnel_lock);
	if (rcu_access_pointer(hnat_tunnel_ops) == ops) {
		RCU_INIT_POINTER(hnat_tunnel_ops, NULL);
		synchronize_net();
	}
	mutex_unlock(&hnat_tunnel_lock);
}
EXPORT_SYMBOL_GPL(hnat_tunnel_unregister);

bool hnat_tunnel_available(void)
{
	return !!rcu_access_pointer(hnat_tunnel_ops);
}

bool hnat_tunnel_decap_offloadable(struct sk_buff *skb)
{
	const struct hnat_tunnel_ops *ops;
	bool result = false;

	rcu_read_lock_bh();
	ops = rcu_dereference_bh(hnat_tunnel_ops);
	if (ops)
		result = ops->decap_offloadable(skb);
	rcu_read_unlock_bh();
	return result;
}

int hnat_tunnel_decap_offload(struct sk_buff *skb)
{
	const struct hnat_tunnel_ops *ops;
	int ret = -EOPNOTSUPP;

	rcu_read_lock_bh();
	ops = rcu_dereference_bh(hnat_tunnel_ops);
	if (ops)
		ret = ops->decap_offload(skb);
	rcu_read_unlock_bh();
	return ret;
}

int hnat_tunnel_encap_offload(struct sk_buff *skb, struct ethhdr *eth, struct net_device *dev,
			      struct hnat_tunnel_token *token)
{
	const struct hnat_tunnel_ops *ops;
	int ret = -EOPNOTSUPP;

	rcu_read_lock_bh();
	ops = rcu_dereference_bh(hnat_tunnel_ops);
	if (ops) {
		token->epoch = READ_ONCE(hnat_tunnel_epoch);
		ret = ops->encap_offload(skb, eth, dev, token);
	}
	rcu_read_unlock_bh();
	return ret;
}

/* Success keeps BH/RCU and the NPU tunnel lock held across the final HNAT
 * publication. Lock order is NPU tunnel -> HNAT entry -> flow -> accounting.
 */
bool hnat_tunnel_bind_lock(struct net_device *dev, struct hnat_tunnel_token *token)
{
	const struct hnat_tunnel_ops *ops;

	rcu_read_lock_bh();
	ops = rcu_dereference_bh(hnat_tunnel_ops);
	if (ops && token->epoch == READ_ONCE(hnat_tunnel_epoch) &&
	    ops->bind_lock(dev, token)) {
		token->ops = ops;
		return true;
	}
	rcu_read_unlock_bh();
	return false;
}

bool hnat_tunnel_rx_bind_lock(const struct mtk_npu_rx_meta *meta,
			       struct hnat_tunnel_token *token)
{
	const struct hnat_tunnel_ops *ops;

	rcu_read_lock_bh();
	ops = rcu_dereference_bh(hnat_tunnel_ops);
	if (ops && ops->rx_bind_lock(meta, token)) {
		token->ops = ops;
		return true;
	}
	rcu_read_unlock_bh();
	return false;
}

void hnat_tunnel_bind_unlock(struct hnat_tunnel_token *token)
{
	token->ops->bind_unlock(token);
	rcu_read_unlock_bh();
}

int (*ra_sw_nat_hook_rx)(struct sk_buff *skb) = NULL;
EXPORT_SYMBOL(ra_sw_nat_hook_rx);
int (*ra_sw_nat_hook_tx)(struct sk_buff *skb, int gmac_no) = NULL;
EXPORT_SYMBOL(ra_sw_nat_hook_tx);
void (*ra_sw_nat_clear_bind_entries)(void) = NULL;
EXPORT_SYMBOL(ra_sw_nat_clear_bind_entries);

int (*hnat_get_wdma_tx_port)(u32 wdma_idx) = NULL;
EXPORT_SYMBOL(hnat_get_wdma_tx_port);
int (*hnat_get_wdma_rx_port)(u32 wdma_idx) = NULL;
EXPORT_SYMBOL(hnat_get_wdma_rx_port);

int (*ppe_del_entry_by_mac)(unsigned char *mac) = NULL;
EXPORT_SYMBOL(ppe_del_entry_by_mac);

void (*ppe_dev_register_hook)(struct net_device *dev) = NULL;
EXPORT_SYMBOL(ppe_dev_register_hook);
void (*ppe_dev_unregister_hook)(struct net_device *dev) = NULL;
EXPORT_SYMBOL(ppe_dev_unregister_hook);

int (*hnat_set_wdma_pse_port_state)(u32 wdma_idx, bool up) = NULL;
EXPORT_SYMBOL(hnat_set_wdma_pse_port_state);

static void hnat_sma_build_entry(struct timer_list *t)
{
	int i;

	for (i = 0; i < CFG_PPE_NUM; i++)
		cr_set_field(hnat_priv->ppe_base[i] + PPE_TB_CFG,
			     SMA, SMA_FWD_CPU_BUILD_ENTRY);
}

void hnat_cache_ebl(int enable)
{
	int i;
	for (i = 0; i < CFG_PPE_NUM; i++) {
		cr_set_field(hnat_priv->ppe_base[i] + PPE_CAH_CTRL, CAH_X_MODE, 1);
		cr_set_field(hnat_priv->ppe_base[i] + PPE_CAH_CTRL, CAH_X_MODE, 0);
		cr_set_field(hnat_priv->ppe_base[i] + PPE_CAH_CTRL, CAH_EN, enable);
	}
}
EXPORT_SYMBOL(hnat_cache_ebl);

static void hnat_reset_timestamp(struct timer_list *t)
{
	struct foe_entry *entry;
	int hash_index;

	hnat_cache_ebl(0);
	cr_set_field(hnat_priv->ppe_base[0] + PPE_TB_CFG, TCP_AGE, 0);
	cr_set_field(hnat_priv->ppe_base[0] + PPE_TB_CFG, UDP_AGE, 0);
	writel(0, hnat_priv->fe_base + 0x0010);

	for (hash_index = 0; hash_index < hnat_priv->foe_etry_num; hash_index++) {
		entry = hnat_priv->foe_table_cpu[0] + hash_index;
		if (entry->bfib1.state == BIND)
			entry->bfib1.time_stamp =
				readl(hnat_priv->fe_base + 0x0010) & (0xFFFF);
	}

	cr_set_field(hnat_priv->ppe_base[0] + PPE_TB_CFG, TCP_AGE, 1);
	cr_set_field(hnat_priv->ppe_base[0] + PPE_TB_CFG, UDP_AGE, 1);
	hnat_cache_ebl(1);

	mod_timer(&hnat_priv->hnat_reset_timestamp_timer, jiffies + 14400 * HZ);
}

static void cr_set_bits(void __iomem *reg, u32 bs)
{
	u32 val = readl(reg);

	val |= bs;
	writel(val, reg);
}

static void cr_clr_bits(void __iomem *reg, u32 bs)
{
	u32 val = readl(reg);

	val &= ~bs;
	writel(val, reg);
}

void cr_set_field(void __iomem *reg, u32 field, u32 val)
{
	unsigned int tv = readl(reg);

	tv &= ~field;
	tv |= ((val) << (ffs((unsigned int)field) - 1));
	writel(tv, reg);
}

/*boundary entry can't be used to accelerate data flow*/
static void exclude_boundary_entry(struct foe_entry *foe_table_cpu)
{
	int entry_base = 0;
	int bad_entry, i, j;
	struct foe_entry *foe_entry;
	/*these entries are boundary every 128 entries*/
	int boundary_entry_offset[8] = { 12, 25, 38, 51, 76, 89, 102, 115};

	if (!foe_table_cpu)
		return;

	for (i = 0; entry_base < hnat_priv->foe_etry_num; i++) {
		/* set boundary entries as static*/
		for (j = 0; j < 8; j++) {
			bad_entry = entry_base + boundary_entry_offset[j];
			foe_entry = &foe_table_cpu[bad_entry];
			foe_entry->udib1.sta = 1;
		}
		entry_base = (i + 1) * 128;
	}
}

static int mtk_get_wdma_tx_port(u32 wdma_idx)
{
	if (wdma_idx == 0 || wdma_idx == 1 || wdma_idx == 2)
		return NR_PPE0_PORT;

	return -EINVAL;
}

static int mtk_get_wdma_rx_port(u32 wdma_idx)
{
	if (wdma_idx == 2)
		return NR_WDMA2_PORT;
	else if (wdma_idx == 1)
		return NR_WDMA1_PORT;
	else if (wdma_idx == 0)
		return NR_WDMA0_PORT;

	return -EINVAL;
}

static int mtk_set_wdma_pse_port_state_body(u32 wdma_idx, bool up)
{
	int port = mtk_get_wdma_rx_port(wdma_idx);

	if (port < 0)
		return -EINVAL;
	mtk_pse_port_enable(hnat_priv->fe_base, port, up);
	return 0;
}

static int mtk_set_wdma_pse_port_state(u32 wdma_idx, bool up)
{
	int ret;

	if (!hnat_external_callback_enter())
		return -ENODEV;
	ret = hnat_priv->data->whnat ?
		mtk_set_wdma_pse_port_state_body(wdma_idx, up) : -ENODEV;
	hnat_external_callback_exit();
	return ret;
}

void set_gmac_ppe_fwd(int id, int enable)
{
	void __iomem *reg;
	u32 val;

	reg = hnat_priv->fe_base +
		((id == NR_GMAC1_PORT) ? GDMA1_FWD_CFG :
		 (id == NR_GMAC2_PORT) ? GDMA2_FWD_CFG : GDMA3_FWD_CFG);

	if (enable) {
#if defined(CONFIG_MEDIATEK_NETSYS_V2) || defined(CONFIG_MEDIATEK_NETSYS_V3)
		if (CFG_PPE_NUM >= 3 && id == NR_GMAC3_PORT)
			cr_set_bits(reg, BITS_GDM_ALL_FRC_P_PPE2);
		else if (CFG_PPE_NUM >= 2 && id == NR_GMAC2_PORT)
			cr_set_bits(reg, BITS_GDM_ALL_FRC_P_PPE1);
		else
			cr_set_bits(reg, BITS_GDM_ALL_FRC_P_PPE);
#else
		cr_set_bits(reg, BITS_GDM_ALL_FRC_P_PPE);
#endif
		return;
	}

	/*disabled */
	val = readl(reg);
#if defined(CONFIG_MEDIATEK_NETSYS_V2) || defined(CONFIG_MEDIATEK_NETSYS_V3)
	if ((CFG_PPE_NUM >= 2 &&
	    ((val & GDM_ALL_FRC_MASK) == BITS_GDM_ALL_FRC_P_PPE1 ||
	     (val & GDM_ALL_FRC_MASK) == BITS_GDM_ALL_FRC_P_PPE2)))
		cr_set_field(reg, GDM_ALL_FRC_MASK,
			     BITS_GDM_ALL_FRC_P_CPU_PDMA);
#endif

	if ((val & GDM_ALL_FRC_MASK) == BITS_GDM_ALL_FRC_P_PPE)
		cr_set_field(reg, GDM_ALL_FRC_MASK,
				 BITS_GDM_ALL_FRC_P_CPU_PDMA);

}

static int entry_mac_cmp(struct foe_entry *entry, u8 *mac)
{
	int ret = 0;

	if(IS_IPV4_GRP(entry)) {
		if(((swab32(entry->ipv4_hnapt.dmac_hi) == *(u32 *)mac) &&
			(swab16(entry->ipv4_hnapt.dmac_lo) == *(u16 *)&mac[4])) ||
			((swab32(entry->ipv4_hnapt.smac_hi) == *(u32 *)mac) &&
			(swab16(entry->ipv4_hnapt.smac_lo) == *(u16 *)&mac[4])))
			ret = 1;
	} else {
		if(((swab32(entry->ipv6_5t_route.dmac_hi) == *(u32 *)mac) &&
			(swab16(entry->ipv6_5t_route.dmac_lo) == *(u16 *)&mac[4])) ||
			((swab32(entry->ipv6_5t_route.smac_hi) == *(u32 *)mac) &&
			(swab16(entry->ipv6_5t_route.smac_lo) == *(u16 *)&mac[4])))
			ret = 1;
	}

	if (ret && debug_level >= 2)
		pr_info("mac=%pM\n", mac);

	return ret;
}

static int entry_delete_by_mac_body(u8 *mac)
{
	struct foe_entry *entry = NULL, *match, snapshot;
	u64 account_generation = 0;
	int index, i, ret = 0;

	for (i = 0; i < CFG_PPE_NUM; i++) {
		entry = hnat_priv->foe_table_cpu[i];
		for (index = 0; index < hnat_priv->foe_etry_num; entry++, index++) {
			if (hnat_account_enabled(hnat_priv)) {
				if (!hnat_account_clear_snapshot(hnat_priv, i, index,
							 &snapshot, &account_generation))
					continue;
				match = &snapshot;
			} else
				match = entry;
			if (match->bfib1.state == BIND && entry_mac_cmp(match, mac)) {
				if (!hnat_account_clear_if_generation(hnat_priv, i, index,
							      true, account_generation))
					memset(entry, 0, sizeof(*entry));
				hnat_cache_ebl(1);
				if (debug_level >= 2)
					pr_info("matched entry idx = %d\n", index);
				ret++;
			}
		}
	}

	if(!ret && debug_level >= 2)
		pr_info("entry not found\n");

	return ret;
}

int entry_delete_by_mac(u8 *mac)
{
	int ret;

	if (!hnat_external_callback_enter())
		return 0;
	ret = entry_delete_by_mac_body(mac);
	hnat_external_callback_exit();
	return ret;
}

static void hnat_roam_recovery_handler(struct work_struct *work)
{
	/* This existing path retires accounting owners and tunnel shadows before
	 * invalidating cached bindings. Its timer restores hardware learning.
	 */
	foe_clear_all_bind_entries();
	atomic64_inc(&hnat_roam_recovery_runs);
}

static void hnat_roam_recover(void)
{
	/* A fixed work item coalesces lost events without another allocation. */
	atomic64_inc(&hnat_roam_recovery_requests);
	queue_work(hnat_roam_wq, &hnat_roam_recovery_work);
}

/* Coalesce duplicate MLD/link/FDB notifications only until the scan
 * starts. A change during a scan needs a fresh pass over earlier slots.
 * Never hold this lock during a PPE walk or hardware invalidation.
 */
static LIST_HEAD(hnat_roam_waiting);
static DEFINE_SPINLOCK(hnat_roam_lock);

static bool hnat_roam_claim(struct hnat_roam_work *roam)
{
	struct hnat_roam_work *other;
	unsigned long flags;

	spin_lock_irqsave(&hnat_roam_lock, flags);
	list_for_each_entry(other, &hnat_roam_waiting, waiting) {
		if (ether_addr_equal(other->mac, roam->mac)) {
			spin_unlock_irqrestore(&hnat_roam_lock, flags);
			return false;
		}
	}
	list_add_tail(&roam->waiting, &hnat_roam_waiting);
	spin_unlock_irqrestore(&hnat_roam_lock, flags);
	return true;
}

static void hnat_roam_unclaim(struct hnat_roam_work *roam)
{
	unsigned long flags;

	spin_lock_irqsave(&hnat_roam_lock, flags);
	list_del(&roam->waiting);
	spin_unlock_irqrestore(&hnat_roam_lock, flags);
}

static void hnat_roam_work_handler(struct work_struct *work)
{
	struct hnat_roam_work *roam = container_of(work, struct hnat_roam_work, work);
	int matched;

	/* Generation fencing may skip a matching slot that has been relearned. */
	hnat_roam_unclaim(roam);
	matched = entry_delete_by_mac(roam->mac);
	if (matched > 0)
		atomic64_add(matched, &hnat_roam_matches);
	atomic64_inc(&hnat_roam_completed);
	atomic_dec(&hnat_roam_pending);
	kfree(roam);
}

/* The bridge notifies the old port before changing a learned FDB entry. */
static int hnat_roam_switchdev_event(struct notifier_block *nb,
				     unsigned long event, void *ptr)
{
	struct switchdev_notifier_fdb_info *fdb_info = ptr;
	struct hnat_roam_work *roam;
	struct net_device *dev;

	if (event != SWITCHDEV_FDB_DEL_TO_DEVICE || !fdb_info || !fdb_info->addr)
		return NOTIFY_DONE;

	dev = switchdev_notifier_info_to_dev(ptr);
	if (!dev || !net_eq(dev_net(dev), &init_net) ||
	    netif_is_bridge_master(dev) || fdb_info->is_local ||
	    !is_valid_ether_addr(fdb_info->addr))
		return NOTIFY_DONE;

	atomic64_inc(&hnat_roam_events);
	if (debug_level >= 2)
		pr_info("hnat: FDB delete mac=%pM port=%s\n", fdb_info->addr, dev->name);

	if (!atomic_add_unless(&hnat_roam_pending, 1, HNAT_ROAM_MAX_PENDING)) {
		atomic64_inc(&hnat_roam_overflows);
		hnat_roam_recover();
		return NOTIFY_DONE;
	}

	/* The notifier is atomic; own the MAC instead of retaining FDB/dev pointers. */
	roam = kmalloc(sizeof(*roam), GFP_ATOMIC);
	if (!roam) {
		atomic_dec(&hnat_roam_pending);
		atomic64_inc(&hnat_roam_alloc_failed);
		hnat_roam_recover();
		pr_warn_ratelimited("hnat: FDB roaming allocation failed; requesting recovery\n");
		return NOTIFY_DONE;
	}

	ether_addr_copy(roam->mac, fdb_info->addr);
	INIT_WORK(&roam->work, hnat_roam_work_handler);
	if (!hnat_roam_claim(roam)) {
		atomic_dec(&hnat_roam_pending);
		kfree(roam);
		return NOTIFY_DONE;
	}
	atomic64_inc(&hnat_roam_queued);
	if (!queue_work(hnat_roam_wq, &roam->work)) {
		hnat_roam_unclaim(roam);
		atomic64_dec(&hnat_roam_queued);
		atomic_dec(&hnat_roam_pending);
		atomic64_inc(&hnat_roam_queue_failed);
		kfree(roam);
		hnat_roam_recover();
		pr_warn_ratelimited("hnat: FDB roaming work could not be queued; requesting recovery\n");
	}

	return NOTIFY_DONE;
}

static struct notifier_block hnat_roam_switchdev_nb = {
	.notifier_call = hnat_roam_switchdev_event,
};

static int hnat_roaming_enable(void)
{
	int ret;

	if (hnat_roam_wq)
		return -EBUSY;

	WRITE_ONCE(hnat_roam_enabled, false);
	if (!IS_ENABLED(CONFIG_NET_SWITCHDEV)) {
		ret = -EOPNOTSUPP;
		goto fail;
	}

	/* Different work items still serialize their FOE table walks. */
	hnat_roam_wq = alloc_ordered_workqueue("hnat_roam", 0);
	if (!hnat_roam_wq) {
		ret = -ENOMEM;
		goto fail;
	}

	INIT_WORK(&hnat_roam_recovery_work, hnat_roam_recovery_handler);
	ret = register_switchdev_notifier(&hnat_roam_switchdev_nb);
	if (ret) {
		destroy_workqueue(hnat_roam_wq);
		hnat_roam_wq = NULL;
		goto fail;
	}

	WRITE_ONCE(hnat_roam_error, 0);
	WRITE_ONCE(hnat_roam_enabled, true);
	pr_info("hnat roaming work enable (switchdev FDB)\n");

	return 0;
fail:
	WRITE_ONCE(hnat_roam_error, ret);
	return ret;
}

static void hnat_roaming_disable(void)
{
	if (!hnat_roam_wq)
		return;

	WRITE_ONCE(hnat_roam_enabled, false);
	/* Unregister waits for notifier callbacks before the queue is drained. */
	unregister_switchdev_notifier(&hnat_roam_switchdev_nb);
	destroy_workqueue(hnat_roam_wq);
	hnat_roam_wq = NULL;
	pr_info("hnat roaming work disable\n");
}

void hnat_roaming_stats(struct seq_file *s)
{
	seq_printf(s, "enabled %u\n", READ_ONCE(hnat_roam_enabled));
	seq_printf(s, "last_error %d\n", READ_ONCE(hnat_roam_error));
	seq_printf(s, "fdb_events %lld\n", atomic64_read(&hnat_roam_events));
	seq_printf(s, "queued %lld\n", atomic64_read(&hnat_roam_queued));
	seq_printf(s, "completed %lld\n", atomic64_read(&hnat_roam_completed));
	seq_printf(s, "pending %d\n", atomic_read(&hnat_roam_pending));
	seq_printf(s, "pending_limit %u\n", HNAT_ROAM_MAX_PENDING);
	seq_printf(s, "overflow_events %lld\n", atomic64_read(&hnat_roam_overflows));
	seq_printf(s, "recovery_requests %lld\n", atomic64_read(&hnat_roam_recovery_requests));
	seq_printf(s, "recovery_work_runs %lld\n", atomic64_read(&hnat_roam_recovery_runs));
	seq_printf(s, "allocation_failures %lld\n", atomic64_read(&hnat_roam_alloc_failed));
	seq_printf(s, "queue_failures %lld\n", atomic64_read(&hnat_roam_queue_failed));
	seq_printf(s, "matched_entries %lld\n", atomic64_read(&hnat_roam_matches));
}

static int hnat_hw_init(u32 ppe_id)
{
	if (ppe_id >= CFG_PPE_NUM)
		return -EINVAL;

	/* setup hashing */
	cr_set_field(hnat_priv->ppe_base[ppe_id] + PPE_TB_CFG, TB_ETRY_NUM, hnat_priv->etry_num_cfg);
	cr_set_field(hnat_priv->ppe_base[ppe_id] + PPE_TB_CFG, HASH_MODE, HASH_MODE_1);
	writel(HASH_SEED_KEY, hnat_priv->ppe_base[ppe_id] + PPE_HASH_SEED);
	cr_set_field(hnat_priv->ppe_base[ppe_id] + PPE_TB_CFG, XMODE, 0);
	cr_set_field(hnat_priv->ppe_base[ppe_id] + PPE_TB_CFG, TB_ENTRY_SIZE,
		     (hnat_priv->data->version == MTK_HNAT_V3) ? ENTRY_128B :
		     (hnat_priv->data->version == MTK_HNAT_V2) ? ENTRY_96B :
								 ENTRY_80B);
	cr_set_field(hnat_priv->ppe_base[ppe_id] + PPE_TB_CFG, SMA, SMA_FWD_CPU_BUILD_ENTRY);

	/* set ip proto */
	writel(0xFFFFFFFF, hnat_priv->ppe_base[ppe_id] + PPE_IP_PROT_CHK);

	/* setup caching */
	hnat_cache_ebl(1);

	/* enable FOE */
	cr_set_bits(hnat_priv->ppe_base[ppe_id] + PPE_FLOW_CFG,
		    BIT_IPV4_NAT_EN | BIT_IPV4_NAPT_EN |
		    BIT_IPV4_NAT_FRAG_EN | BIT_IPV4_HASH_GREK |
		    BIT_IPV4_DSL_EN | BIT_IPV6_6RD_EN |
		    BIT_IPV6_3T_ROUTE_EN | BIT_IPV6_5T_ROUTE_EN);

	if (hnat_priv->data->version == MTK_HNAT_V2 ||
	    hnat_priv->data->version == MTK_HNAT_V3)
		cr_set_bits(hnat_priv->ppe_base[ppe_id] + PPE_FLOW_CFG,
			    BIT_IPV4_MAPE_EN | BIT_IPV4_MAPT_EN);

	if (hnat_priv->data->version == MTK_HNAT_V3)
		cr_set_bits(hnat_priv->ppe_base[ppe_id] + PPE_FLOW_CFG,
			    BIT_IPV6_NAT_EN | BIT_IPV6_NAPT_EN |
			    BIT_CS0_RM_ALL_IP6_IP_EN);

	/* setup FOE aging */
	cr_set_field(hnat_priv->ppe_base[ppe_id] + PPE_TB_CFG, NTU_AGE, 1);
	cr_set_field(hnat_priv->ppe_base[ppe_id] + PPE_TB_CFG, UNBD_AGE, 1);
	cr_set_field(hnat_priv->ppe_base[ppe_id] + PPE_UNB_AGE, UNB_MNP, 1000);
	cr_set_field(hnat_priv->ppe_base[ppe_id] + PPE_UNB_AGE, UNB_DLTA, 3);
	cr_set_field(hnat_priv->ppe_base[ppe_id] + PPE_TB_CFG, TCP_AGE, 1);
	cr_set_field(hnat_priv->ppe_base[ppe_id] + PPE_TB_CFG, UDP_AGE, 1);
	cr_set_field(hnat_priv->ppe_base[ppe_id] + PPE_TB_CFG, FIN_AGE, 1);
	cr_set_field(hnat_priv->ppe_base[ppe_id] + PPE_BND_AGE_0, UDP_DLTA, 12);
	cr_set_field(hnat_priv->ppe_base[ppe_id] + PPE_BND_AGE_0, NTU_DLTA, 1);
	cr_set_field(hnat_priv->ppe_base[ppe_id] + PPE_BND_AGE_1, FIN_DLTA, 1);
	cr_set_field(hnat_priv->ppe_base[ppe_id] + PPE_BND_AGE_1, TCP_DLTA, 7);

	/* setup FOE ka */
	cr_set_field(hnat_priv->ppe_base[ppe_id] + PPE_TB_CFG, KA_CFG, 0);
	cr_set_field(hnat_priv->ppe_base[ppe_id] + PPE_BIND_LMT_1, NTU_KA, 0);
	cr_set_field(hnat_priv->ppe_base[ppe_id] + PPE_KA, KA_T, 0);
	cr_set_field(hnat_priv->ppe_base[ppe_id] + PPE_KA, TCP_KA, 0);
	cr_set_field(hnat_priv->ppe_base[ppe_id] + PPE_KA, UDP_KA, 0);
	mdelay(10);

	cr_set_field(hnat_priv->ppe_base[ppe_id] + PPE_TB_CFG, SCAN_MODE, 2);
	cr_set_field(hnat_priv->ppe_base[ppe_id] + PPE_TB_CFG, KA_CFG, 3);
	cr_set_field(hnat_priv->ppe_base[ppe_id] + PPE_TB_CFG, TICK_SEL, 0);
	cr_set_field(hnat_priv->ppe_base[ppe_id] + PPE_KA, KA_T, 1);
	cr_set_field(hnat_priv->ppe_base[ppe_id] + PPE_KA, TCP_KA, 1);
	cr_set_field(hnat_priv->ppe_base[ppe_id] + PPE_KA, UDP_KA, 1);
	cr_set_field(hnat_priv->ppe_base[ppe_id] + PPE_BIND_LMT_1, NTU_KA, 1);

	/* setup FOE rate limit */
	cr_set_field(hnat_priv->ppe_base[ppe_id] + PPE_BIND_LMT_0, QURT_LMT, 16383);
	cr_set_field(hnat_priv->ppe_base[ppe_id] + PPE_BIND_LMT_0, HALF_LMT, 16383);
	cr_set_field(hnat_priv->ppe_base[ppe_id] + PPE_BIND_LMT_1, FULL_LMT, 16383);
	/* setup binding threshold as 30 packets per second */
	cr_set_field(hnat_priv->ppe_base[ppe_id] + PPE_BNDR, BIND_RATE, 0x1E);

	/* setup FOE cf gen */
	cr_set_field(hnat_priv->ppe_base[ppe_id] + PPE_GLO_CFG, PPE_EN, 1);
	writel(0, hnat_priv->ppe_base[ppe_id] + PPE_DFT_CPORT); /* pdma */
	/* writel(0x55555555, hnat_priv->ppe_base[ppe_id] + PPE_DFT_CPORT); */ /* qdma */
	cr_set_field(hnat_priv->ppe_base[ppe_id] + PPE_GLO_CFG, TTL0_DRP, 0);
	cr_set_field(hnat_priv->ppe_base[ppe_id] + PPE_GLO_CFG, MCAST_TB_EN, 1);

	if (hnat_priv->data->version == MTK_HNAT_V2 ||
	    hnat_priv->data->version == MTK_HNAT_V3) {
		writel(0xcb777, hnat_priv->ppe_base[ppe_id] + PPE_DFT_CPORT1);
		writel(0x7f, hnat_priv->ppe_base[ppe_id] + PPE_SBW_CTRL);
		cr_set_field(hnat_priv->ppe_base[ppe_id] + PPE_GLO_CFG, SP_CMP_EN, 1);
	}

	if (hnat_priv->data->version == MTK_HNAT_V3) {
		cr_set_field(hnat_priv->ppe_base[ppe_id] + PPE_SB_FIFO_DBG,
			     SB_MED_FULL_DRP_EN, 1);
		cr_set_bits(hnat_priv->ppe_base[ppe_id] + PPE_GLO_CFG,
			    NEW_IPV4_ID_INC_EN | TSID_EN);
	}

	/*enable ppe mib counter*/
	if (hnat_priv->data->per_flow_accounting) {
		cr_set_field(hnat_priv->ppe_base[ppe_id] + PPE_MIB_CFG, MIB_EN, 1);
		cr_set_field(hnat_priv->ppe_base[ppe_id] + PPE_MIB_CFG, MIB_READ_CLEAR, 1);
		cr_set_field(hnat_priv->ppe_base[ppe_id] + PPE_MIB_CAH_CTRL, MIB_CAH_EN, 1);
	}

	hnat_priv->g_ppdev = dev_get_by_name(&init_net, hnat_priv->ppd);
	hnat_priv->g_wandev = dev_get_by_name(&init_net, hnat_priv->wan);

	dev_info(hnat_priv->dev, "PPE%d hwnat start\n", ppe_id);

	return 0;
}


static int hnat_start(u32 ppe_id)
{
	u32 foe_table_sz;
	u32 foe_mib_tb_sz;
	u32 foe_flow_sz;
	int etry_num_cfg;
	int i;

	if (ppe_id >= CFG_PPE_NUM)
		return -EINVAL;

	/* All PPEs share one entry count. Derive each hardware size code from
	 * the selected count, and let only PPE0 reduce that count on allocation
	 * pressure. Later PPEs must use the same size or fail probe.
	 */
	for (etry_num_cfg = ilog2(hnat_priv->foe_etry_num) - 10;
	     etry_num_cfg >= 0;
	     etry_num_cfg--, hnat_priv->foe_etry_num /= 2) {
		foe_table_sz = hnat_priv->foe_etry_num * sizeof(struct foe_entry);
		hnat_priv->foe_table_cpu[ppe_id] = dma_alloc_coherent(
				hnat_priv->dev, foe_table_sz,
				&hnat_priv->foe_table_dev[ppe_id], GFP_KERNEL);

		if (!hnat_priv->foe_table_cpu[ppe_id]) {
			if (ppe_id)
				return -ENOMEM;
			continue;
		}

		if (hnat_priv->data->whnat && !hnat_priv->foe_flow[ppe_id]) {
			foe_flow_sz = (hnat_priv->foe_etry_num / 4) *
				sizeof(struct hlist_head);
			hnat_priv->foe_flow[ppe_id] = devm_kzalloc(
				hnat_priv->dev, foe_flow_sz, GFP_KERNEL);
			if (!hnat_priv->foe_flow[ppe_id]) {
				dma_free_coherent(hnat_priv->dev, foe_table_sz,
						  hnat_priv->foe_table_cpu[ppe_id],
						  hnat_priv->foe_table_dev[ppe_id]);
				hnat_priv->foe_table_cpu[ppe_id] = NULL;
				return -ENOMEM;
			}
		}
		break;
	}

	if (!hnat_priv->foe_table_cpu[ppe_id] ||
	    (hnat_priv->data->whnat && !hnat_priv->foe_flow[ppe_id]))
		return -ENOMEM;
	dev_info(hnat_priv->dev, "PPE%d entry number = %d\n",
		 ppe_id, hnat_priv->foe_etry_num);

	writel(hnat_priv->foe_table_dev[ppe_id], hnat_priv->ppe_base[ppe_id] + PPE_TB_BASE);
	memset(hnat_priv->foe_table_cpu[ppe_id], 0, foe_table_sz);
	if (hnat_priv->data->whnat)
		for (i = 0; i < hnat_priv->foe_etry_num / 4; i++)
			INIT_HLIST_HEAD(&hnat_priv->foe_flow[ppe_id][i]);

	if (hnat_priv->data->version == MTK_HNAT_V1_1)
		exclude_boundary_entry(hnat_priv->foe_table_cpu[ppe_id]);

	if (hnat_priv->data->per_flow_accounting) {
		foe_mib_tb_sz = hnat_priv->foe_etry_num * sizeof(struct mib_entry);
		hnat_priv->foe_mib_cpu[ppe_id] =
			dma_alloc_coherent(hnat_priv->dev, foe_mib_tb_sz,
					   &hnat_priv->foe_mib_dev[ppe_id], GFP_KERNEL);
		if (!hnat_priv->foe_mib_cpu[ppe_id])
			return -ENOMEM;
		writel(hnat_priv->foe_mib_dev[ppe_id],
		       hnat_priv->ppe_base[ppe_id] + PPE_MIB_TB_BASE);
		memset(hnat_priv->foe_mib_cpu[ppe_id], 0, foe_mib_tb_sz);

		hnat_priv->acct[ppe_id] =
			kzalloc(hnat_priv->foe_etry_num * sizeof(struct hnat_accounting),
				GFP_KERNEL);
		if (!hnat_priv->acct[ppe_id])
			return -ENOMEM;
	}

	hnat_priv->etry_num_cfg = etry_num_cfg;
	hnat_hw_init(ppe_id);

	return 0;
}

static int ppe_busy_wait(u32 ppe_id)
{
	unsigned long t_start = jiffies;
	u32 r = 0;

	if (ppe_id >= CFG_PPE_NUM)
		return -EINVAL;

	while (1) {
		r = readl((hnat_priv->ppe_base[ppe_id] + 0x0));
		if (!(r & BIT(31)))
			return 0;
		if (time_after(jiffies, t_start + HZ))
			break;
		mdelay(10);
	}

	dev_notice(hnat_priv->dev, "ppe:%s timeout\n", __func__);

	return -1;
}

static void hnat_stop(u32 ppe_id)
{
	u32 foe_table_sz;
	u32 foe_mib_tb_sz;
	struct foe_entry *entry, *end;

	if (ppe_id >= CFG_PPE_NUM)
		return;

	hnat_account_pause(hnat_priv, ppe_id);

	/* send all traffic back to the DMA engine */
	set_gmac_ppe_fwd(NR_GMAC1_PORT, 0);
	set_gmac_ppe_fwd(NR_GMAC2_PORT, 0);
	set_gmac_ppe_fwd(NR_GMAC3_PORT, 0);

	dev_info(hnat_priv->dev, "hwnat stop\n");

	if (hnat_priv->foe_table_cpu[ppe_id]) {
		entry = hnat_priv->foe_table_cpu[ppe_id];
		end = hnat_priv->foe_table_cpu[ppe_id] + hnat_priv->foe_etry_num;
		while (entry < end) {
			entry->bfib1.state = INVALID;
			entry++;
		}
	}
	/* disable caching */
	hnat_cache_ebl(0);

	/* flush cache has to be ahead of hnat disable --*/
	cr_set_field(hnat_priv->ppe_base[ppe_id] + PPE_GLO_CFG, PPE_EN, 0);

	/* disable scan mode and keep-alive */
	cr_set_field(hnat_priv->ppe_base[ppe_id] + PPE_TB_CFG, SCAN_MODE, 0);
	cr_set_field(hnat_priv->ppe_base[ppe_id] + PPE_TB_CFG, KA_CFG, 0);

	ppe_busy_wait(ppe_id);

	/* disable FOE */
	cr_clr_bits(hnat_priv->ppe_base[ppe_id] + PPE_FLOW_CFG,
		    BIT_IPV4_NAPT_EN | BIT_IPV4_NAT_EN | BIT_IPV4_NAT_FRAG_EN |
		    BIT_IPV6_HASH_GREK | BIT_IPV4_DSL_EN |
		    BIT_IPV6_6RD_EN | BIT_IPV6_3T_ROUTE_EN |
		    BIT_IPV6_5T_ROUTE_EN | BIT_FUC_FOE | BIT_FMC_FOE);

	if (hnat_priv->data->version == MTK_HNAT_V2 ||
	    hnat_priv->data->version == MTK_HNAT_V3)
		cr_clr_bits(hnat_priv->ppe_base[ppe_id] + PPE_FLOW_CFG,
			    BIT_IPV4_MAPE_EN | BIT_IPV4_MAPT_EN);

	if (hnat_priv->data->version == MTK_HNAT_V3)
		cr_clr_bits(hnat_priv->ppe_base[ppe_id] + PPE_FLOW_CFG,
			    BIT_IPV6_NAT_EN | BIT_IPV6_NAPT_EN |
			    BIT_CS0_RM_ALL_IP6_IP_EN);

	/* disable FOE aging */
	cr_set_field(hnat_priv->ppe_base[ppe_id] + PPE_TB_CFG, NTU_AGE, 0);
	cr_set_field(hnat_priv->ppe_base[ppe_id] + PPE_TB_CFG, UNBD_AGE, 0);
	cr_set_field(hnat_priv->ppe_base[ppe_id] + PPE_TB_CFG, TCP_AGE, 0);
	cr_set_field(hnat_priv->ppe_base[ppe_id] + PPE_TB_CFG, UDP_AGE, 0);
	cr_set_field(hnat_priv->ppe_base[ppe_id] + PPE_TB_CFG, FIN_AGE, 0);

	/* free the FOE table */
	hnat_flow_entry_clear(ppe_id);
	foe_table_sz = hnat_priv->foe_etry_num * sizeof(struct foe_entry);
	if (hnat_priv->foe_table_cpu[ppe_id])
		dma_free_coherent(hnat_priv->dev, foe_table_sz,
				  hnat_priv->foe_table_cpu[ppe_id],
				  hnat_priv->foe_table_dev[ppe_id]);
	hnat_priv->foe_table_cpu[ppe_id] = NULL;
	writel(0, hnat_priv->ppe_base[ppe_id] + PPE_TB_BASE);

	if (hnat_priv->data->per_flow_accounting) {
		foe_mib_tb_sz = hnat_priv->foe_etry_num * sizeof(struct mib_entry);
		if (hnat_priv->foe_mib_cpu[ppe_id])
			dma_free_coherent(hnat_priv->dev, foe_mib_tb_sz,
					  hnat_priv->foe_mib_cpu[ppe_id],
					  hnat_priv->foe_mib_dev[ppe_id]);
		writel(0, hnat_priv->ppe_base[ppe_id] + PPE_MIB_TB_BASE);
		kfree(hnat_priv->acct[ppe_id]);
	}
}

static void hnat_release_netdev(void)
{
	int i;
	struct extdev_entry *ext_entry;

	for (i = 0; i < MAX_EXT_DEVS && hnat_priv->ext_if[i]; i++) {
		ext_entry = hnat_priv->ext_if[i];
		if (ext_entry->dev)
			dev_put(ext_entry->dev);
		ext_if_del(ext_entry);
		kfree(ext_entry);
	}

	if (hnat_priv->g_ppdev)
		dev_put(hnat_priv->g_ppdev);

	if (hnat_priv->g_wandev)
		dev_put(hnat_priv->g_wandev);
}

static struct notifier_block nf_hnat_netdevice_nb __read_mostly = {
	.notifier_call = nf_hnat_netdevice_event,
};

static struct notifier_block nf_hnat_netevent_nb __read_mostly = {
	.notifier_call = nf_hnat_netevent_handler,
};

static int __hnat_enable_hook(void)
{
	int i;

	if (READ_ONCE(hook_toggle))
		return 0;
	for (i = 0; i < CFG_PPE_NUM; i++)
		hnat_account_resume(hnat_priv, i);
	/* Registration rolls back partial NF publication on error; drain readers
	 * before callers may release this platform context. Publish vendor raw
	 * hooks only after the fallible registration succeeds.
	 */
	if (hnat_register_nf_hooks()) {
		hnat_external_callbacks_stop();
		ra_sw_nat_hook_rx = NULL;
		WRITE_ONCE(ra_sw_nat_hook_tx, NULL);
		synchronize_net();
		for (i = 0; i < CFG_PPE_NUM; i++)
			hnat_account_pause(hnat_priv, i);
		return -1;
	}
	/* register hook functions used by WHNAT module.
	 */
	if (hnat_priv->data->whnat) {
		ra_sw_nat_hook_rx =
			(hnat_priv->data->version == MTK_HNAT_V2 ||
			 hnat_priv->data->version == MTK_HNAT_V3) ?
			 mtk_sw_nat_hook_rx : NULL;
		smp_store_release(&ra_sw_nat_hook_tx, &mtk_sw_nat_hook_tx);
		ppe_dev_register_hook = mtk_ppe_dev_register_hook;
		ppe_dev_unregister_hook = mtk_ppe_dev_unregister_hook;
		ra_sw_nat_clear_bind_entries = foe_clear_all_bind_entries;
		hnat_get_wdma_tx_port = mtk_get_wdma_tx_port;
		hnat_get_wdma_rx_port = mtk_get_wdma_rx_port;
		hnat_set_wdma_pse_port_state = mtk_set_wdma_pse_port_state;
	}

	ppe_del_entry_by_mac = entry_delete_by_mac;
	hnat_external_callbacks_start();
	/* Drain packets which may have missed the bridge pre-routing checks
	 * while the hook set was being installed.
	 */
	synchronize_net();
	WRITE_ONCE(hook_toggle, 1);

	return 0;
}

int hnat_enable_hook(void)
{
	int err;
	hnat_account_admin_lock();
	err = __hnat_enable_hook();
	hnat_account_admin_unlock();
	return err;
}

/* Called under the admin lock or during probe unwind before publication.
 * Stop new binds first. Let in-flight binds finish before pausing accounting
 * or invalidating any entries, including during a warm reset.
 */
static void hnat_unpublish_hooks(void)
{
	bool registered = READ_ONCE(hook_toggle);

	WRITE_ONCE(hook_toggle, 0);
	hnat_external_callbacks_stop();
	WRITE_ONCE(ra_sw_nat_hook_tx, NULL);
	ra_sw_nat_hook_rx = NULL;
	if (registered)
		hnat_unregister_nf_hooks();
	synchronize_net();
	/* XLAT candidates refer to the old FOE table. Both NF users have drained. */
	memset(headroom, 0, sizeof(headroom));
}

static int __hnat_disable_hook(void)
{
	int i, hash_index;
	struct foe_entry *entry;

	if (!READ_ONCE(hook_toggle))
		return 0;
	hnat_unpublish_hooks();
	for (i = 0; i < CFG_PPE_NUM; i++)
		hnat_account_pause(hnat_priv, i);

	for (i = 0; i < CFG_PPE_NUM; i++) {
		cr_set_field(hnat_priv->ppe_base[i] + PPE_TB_CFG,
			     SMA, SMA_ONLY_FWD_CPU);

		for (hash_index = 0; hash_index < hnat_priv->foe_etry_num; hash_index++) {
			if (hnat_account_enabled(hnat_priv)) {
				/* Paused readers still inspect descriptors under the PPE lock. */
				hnat_account_stop_entry(hnat_priv, i, hash_index);
				continue;
			}
			entry = hnat_priv->foe_table_cpu[i] + hash_index;
			if (entry->bfib1.state == BIND) {
				entry->ipv4_hnapt.udib1.state = INVALID;
				entry->ipv4_hnapt.udib1.time_stamp =
					readl((hnat_priv->fe_base + 0x0010)) & 0xFF;
			}
		}
	}

	/* clear HWNAT cache */
	hnat_cache_ebl(1);

	mod_timer(&hnat_priv->hnat_sma_build_entry_timer, jiffies + 3 * HZ);

	return 0;
}

int hnat_disable_hook(void)
{
	int err;
	hnat_account_admin_lock();
	err = __hnat_disable_hook();
	hnat_account_admin_unlock();
	return err;
}

/* Wait out warm reset. A repeated request must not touch the PPPQ shapers. */
int hnat_toggle_hook(bool enable)
{
	int err = 0;
	u32 id;

	hnat_account_admin_lock();
	if (READ_ONCE(hook_toggle) == enable)
		goto out;

	err = enable ? __hnat_enable_hook() : __hnat_disable_hook();
	if (!err && IS_PPPQ_MODE) {
		for (id = 0; id < MAX_PPPQ_PORT_NUM; id++)
			hnat_qos_shaper_ebl(id, enable);
	}
out:
	hnat_account_admin_unlock();
	return err;
}

static int __hnat_warm_init(void)
{
	u32 foe_table_sz, foe_mib_tb_sz, ppe_id = 0;
	bool was_enabled = READ_ONCE(hook_toggle);
	bool had_netevent = hnat_netevent_registered;
	int err = 0;

	/* Paused accounting permits conditional clears. Drain their process
	 * and NF producers before the table-wide reset outside PPE locks.
	 */
	hnat_unpublish_hooks();

	if (had_netevent) {
		unregister_netevent_notifier(&nf_hnat_netevent_nb);
		hnat_netevent_registered = false;
	}

	for (ppe_id = 0; ppe_id < CFG_PPE_NUM; ppe_id++) {
		hnat_account_pause(hnat_priv, ppe_id);
		foe_table_sz =
			hnat_priv->foe_etry_num * sizeof(struct foe_entry);
		writel(hnat_priv->foe_table_dev[ppe_id],
		       hnat_priv->ppe_base[ppe_id] + PPE_TB_BASE);
		if (!hnat_account_reset_table(hnat_priv, ppe_id))
			memset(hnat_priv->foe_table_cpu[ppe_id], 0, foe_table_sz);

		hnat_flow_entry_clear(ppe_id);

		if (hnat_priv->data->version == MTK_HNAT_V1_1)
			exclude_boundary_entry(hnat_priv->foe_table_cpu[ppe_id]);

		if (hnat_priv->data->per_flow_accounting) {
			foe_mib_tb_sz =
				hnat_priv->foe_etry_num * sizeof(struct mib_entry);
			writel(hnat_priv->foe_mib_dev[ppe_id],
			       hnat_priv->ppe_base[ppe_id] + PPE_MIB_TB_BASE);
			memset(hnat_priv->foe_mib_cpu[ppe_id], 0,
			       foe_mib_tb_sz);
		}

		hnat_hw_init(ppe_id);
	}

	set_gmac_ppe_fwd(NR_GMAC1_PORT, 1);
	set_gmac_ppe_fwd(NR_GMAC2_PORT, 1);
	set_gmac_ppe_fwd(NR_GMAC3_PORT, 1);
	if (had_netevent) {
		err = register_netevent_notifier(&nf_hnat_netevent_nb);
		if (err)
			return err;
		hnat_netevent_registered = true;
	}
	if (was_enabled)
		err = __hnat_enable_hook();

	return err;
}

int hnat_warm_init(void)
{
	int err;
	hnat_account_admin_lock();
	err = __hnat_warm_init();
	hnat_account_admin_unlock();
	return err;
}

static struct packet_type mtk_pack_type __read_mostly = {
	.type   = HQOS_MAGIC_TAG,
	.func   = mtk_hqos_ptype_cb,
};

static int hnat_probe(struct platform_device *pdev)
{
	int i;
	int err = 0;
	int index = 0;
	struct resource *res;
	const char *name;
	struct device_node *np;
	unsigned int val;
	struct property *prop;
	struct extdev_entry *ext_entry;
	const struct of_device_id *match;

	hnat_priv = devm_kzalloc(&pdev->dev, sizeof(struct mtk_hnat), GFP_KERNEL);
	if (!hnat_priv)
		return -ENOMEM;

	hnat_priv->foe_etry_num = DEF_ETRY_NUM;
	/* Warm initialization must not reinitialize locks held by live hooks. */
	spin_lock_init(&hnat_priv->cah_lock);
	spin_lock_init(&hnat_priv->entry_lock);
	spin_lock_init(&hnat_priv->flow_entry_lock);
	atomic64_set(&hnat_priv->invalid_foe, 0);
	atomic64_set(&hnat_priv->invalid_ppe, 0);
	atomic64_set(&hnat_priv->software_fallback, 0);

	match = of_match_device(of_hnat_match, &pdev->dev);
	if (unlikely(!match))
		return -EINVAL;

	hnat_priv->data = (struct mtk_hnat_data *)match->data;

	hnat_priv->dev = &pdev->dev;
	np = hnat_priv->dev->of_node;

	err = of_property_read_string(np, "mtketh-wan", &name);
	if (err < 0)
		return -EINVAL;

	strncpy(hnat_priv->wan, (char *)name, IFNAMSIZ - 1);
	dev_info(&pdev->dev, "wan = %s\n", hnat_priv->wan);

	err = of_property_read_string(np, "mtketh-lan", &name);
	if (err < 0)
		strncpy(hnat_priv->lan, "eth0", IFNAMSIZ);
	else
		strncpy(hnat_priv->lan, (char *)name, IFNAMSIZ - 1);
	dev_info(&pdev->dev, "lan = %s\n", hnat_priv->lan);

	err = of_property_read_string(np, "mtketh-lan2", &name);
	if (err < 0)
		strncpy(hnat_priv->lan2, "eth2", IFNAMSIZ);
	else
		strncpy(hnat_priv->lan2, (char *)name, IFNAMSIZ - 1);
	dev_info(&pdev->dev, "lan2 = %s\n", hnat_priv->lan2);

	err = of_property_read_string(np, "mtketh-ppd", &name);
	if (err < 0)
		strncpy(hnat_priv->ppd, "eth0", IFNAMSIZ);
	else
		strncpy(hnat_priv->ppd, (char *)name, IFNAMSIZ - 1);
	dev_info(&pdev->dev, "ppd = %s\n", hnat_priv->ppd);

	/*get total gmac num in hnat*/
	err = of_property_read_u32_index(np, "mtketh-max-gmac", 0, &val);

	if (err < 0)
		return -EINVAL;

	hnat_priv->gmac_num = val;

	dev_info(&pdev->dev, "gmac num = %d\n", hnat_priv->gmac_num);

	err = of_property_read_u32_index(np, "mtkdsa-wan-port", 0, &val);

	if (err < 0) {
		hnat_priv->wan_dsa_port = NONE_DSA_PORT;
	} else {
		hnat_priv->wan_dsa_port = val;
		dev_info(&pdev->dev, "wan dsa port = %d\n", hnat_priv->wan_dsa_port);
	}

	err = of_property_read_u32_index(np, "mtketh-ppe-num", 0, &val);

	if (err < 0)
		hnat_priv->ppe_num = 1;
	else
		hnat_priv->ppe_num = val;

	dev_info(&pdev->dev, "ppe num = %d\n", hnat_priv->ppe_num);

	res = platform_get_resource(pdev, IORESOURCE_MEM, 0);
	if (!res)
		return -ENOENT;

	hnat_priv->fe_base = devm_ioremap(&pdev->dev, res->start,
					     res->end - res->start + 1);
	if (!hnat_priv->fe_base)
		return -EADDRNOTAVAIL;

#if defined(CONFIG_MEDIATEK_NETSYS_V2) || defined(CONFIG_MEDIATEK_NETSYS_V3)
	hnat_priv->ppe_base[0] = hnat_priv->fe_base + 0x2200;

	if (CFG_PPE_NUM > 1)
		hnat_priv->ppe_base[1] = hnat_priv->fe_base + 0x2600;

	if (CFG_PPE_NUM > 2)
		hnat_priv->ppe_base[2] = hnat_priv->fe_base + 0x2e00;
#else
	hnat_priv->ppe_base[0] = hnat_priv->fe_base + 0xe00;
#endif
	hnat_priv->nf_stat_en = true; /* enable nf_stat_en by default */
	hnat_priv->ipv6_en = true; /* enable ipv6 by default */
	hnat_priv->guest_en = true; /* enable guest wifi by default */
	hnat_priv->dscp_en = false;
	hnat_priv->macvlan_support = false;
	err = hnat_init_debugfs(hnat_priv);
	if (err)
		return err;
	index = 0;
	prop = of_find_property(np, "ext-devices", NULL);
	for (name = of_prop_next_string(prop, NULL); name;
	     name = of_prop_next_string(prop, name), index++) {
		ext_entry = kzalloc(sizeof(*ext_entry), GFP_KERNEL);
		if (!ext_entry) {
			err = -ENOMEM;
			goto err_out1;
		}
		strncpy(ext_entry->name, (char *)name, IFNAMSIZ - 1);
		ext_if_add(ext_entry);
	}

	for (i = 0; i < MAX_EXT_DEVS && hnat_priv->ext_if[i]; i++) {
		ext_entry = hnat_priv->ext_if[i];
		dev_info(&pdev->dev, "ext devices = %s\n", ext_entry->name);
	}
	index = 0;
	prop = of_find_property(np, "ext-devices-prefix", NULL);
	for (name = of_prop_next_string(prop, NULL); name;
	     name = of_prop_next_string(prop, name), index++) {
		if (index < MAX_EXT_PREFIX_NUM)
			hnat_priv->ext_if_prefix[index] = name;
		else
			break;
	}

	for (i = 0; i < MAX_EXT_PREFIX_NUM && hnat_priv->ext_if_prefix[i]; i++) {
		dev_info(&pdev->dev, "ext device prefix = %s\n", hnat_priv->ext_if_prefix[i]);
	}

	hnat_priv->lvid = 1;
	hnat_priv->wvid = 2;

	for (i = 0; i < CFG_PPE_NUM; i++) {
		err = hnat_start(i);
		if (err)
			goto err_out;
	}

	err = hnat_account_init(hnat_priv);
	if (err)
		goto err_out;
	err = hnat_api_init();
	if (err)
		goto err_out;

	if (hnat_priv->data->whnat) {
		err = whnat_adjust_nf_hooks();
		if (err)
			goto err_out;
	}

	err = hnat_enable_hook();
	if (err)
		goto err_out;

	err = register_netdevice_notifier(&nf_hnat_netdevice_nb);
	if (err)
		goto err_out;
	hnat_netdevice_registered = true;
	err = register_netevent_notifier(&nf_hnat_netevent_nb);
	if (err)
		goto err_out;
	hnat_netevent_registered = true;

	if (hnat_priv->data->mcast) {
		for (i = 0; i < CFG_PPE_NUM; i++)
			hnat_mcast_enable(i);
	}

	timer_setup(&hnat_priv->hnat_sma_build_entry_timer, hnat_sma_build_entry, 0);
	if (hnat_priv->data->version == MTK_HNAT_V1_3) {
		timer_setup(&hnat_priv->hnat_reset_timestamp_timer, hnat_reset_timestamp, 0);
		hnat_priv->hnat_reset_timestamp_timer.expires = jiffies;
		add_timer(&hnat_priv->hnat_reset_timestamp_timer);
	}

	if (IS_HQOS_MODE && IS_GMAC1_MODE) {
		dev_add_pack(&mtk_pack_type);
		hnat_pack_registered = true;
	}

	err = hnat_roaming_enable();
	if (err)
		pr_warn("hnat FDB roaming unavailable: %d\n", err);

	INIT_LIST_HEAD(&hnat_priv->xlat.map_list);
	platform_set_drvdata(pdev, hnat_priv);
	hnat_flow_gc_start();

	return 0;

err_out:
	hnat_deinit_debugfs(hnat_priv);
	hnat_api_deinit();
	if (hnat_netdevice_registered) {
		unregister_netdevice_notifier(&nf_hnat_netdevice_nb);
		hnat_netdevice_registered = false;
	}
	if (hnat_netevent_registered) {
		unregister_netevent_notifier(&nf_hnat_netevent_nb);
		hnat_netevent_registered = false;
	}
	hnat_unpublish_hooks();
	hnat_account_cleanup(hnat_priv);
	for (i = 0; i < CFG_PPE_NUM; i++)
		hnat_stop(i);
err_out1:
	hnat_deinit_debugfs(hnat_priv);
	for (i = 0; i < MAX_EXT_DEVS && hnat_priv->ext_if[i]; i++) {
		ext_entry = hnat_priv->ext_if[i];
		ext_if_del(ext_entry);
		kfree(ext_entry);
	}
	return err;
}

static int hnat_remove(struct platform_device *pdev)
{
	int i;

	hnat_npu_mcast_remove(hnat_priv);
	hnat_flow_gc_stop();
	platform_set_drvdata(pdev, NULL);

	hnat_deinit_debugfs(hnat_priv);
	hnat_api_deinit();
	hnat_roaming_disable();
	if (hnat_netdevice_registered) {
		unregister_netdevice_notifier(&nf_hnat_netdevice_nb);
		hnat_netdevice_registered = false;
	}
	if (hnat_netevent_registered) {
		unregister_netevent_notifier(&nf_hnat_netevent_nb);
		hnat_netevent_registered = false;
	}
	hnat_disable_hook();
	synchronize_net();
	for (i = 0; i < CFG_PPE_NUM; i++)
		hnat_flow_entry_clear(i);
	timer_shutdown_sync(&hnat_priv->hnat_sma_build_entry_timer);
	if (hnat_priv->data->version == MTK_HNAT_V1_3)
		timer_shutdown_sync(&hnat_priv->hnat_reset_timestamp_timer);
	if (hnat_priv->data->mcast)
		hnat_mcast_disable();
	if (hnat_pack_registered) {
		dev_remove_pack(&mtk_pack_type);
		hnat_pack_registered = false;
	}
	hnat_account_cleanup(hnat_priv);

	for (i = 0; i < CFG_PPE_NUM; i++)
		hnat_stop(i);

	hnat_release_netdev();




	return 0;
}

static const struct mtk_hnat_data hnat_data_v1 = {
	.num_of_sch = 2,
	.whnat = false,
	.per_flow_accounting = false,
	.mcast = false,
	.version = MTK_HNAT_V1_1,
};

static const struct mtk_hnat_data hnat_data_v2 = {
	.num_of_sch = 2,
	.whnat = true,
	.per_flow_accounting = true,
	.mcast = false,
	.version = MTK_HNAT_V1_2,
};

static const struct mtk_hnat_data hnat_data_v3 = {
	.num_of_sch = 4,
	.whnat = false,
	.per_flow_accounting = false,
	.mcast = false,
	.version = MTK_HNAT_V1_3,
};

static const struct mtk_hnat_data hnat_data_v4 = {
	.num_of_sch = 4,
	.whnat = true,
	.per_flow_accounting = true,
	.mcast = false,
	.version = MTK_HNAT_V2,
};

static const struct mtk_hnat_data hnat_data_v5 = {
	.num_of_sch = 4,
	.whnat = true,
	.per_flow_accounting = true,
	.mcast = false,
	.version = MTK_HNAT_V3,
};

const struct of_device_id of_hnat_match[] = {
	{ .compatible = "mediatek,mtk-hnat", .data = &hnat_data_v3 },
	{ .compatible = "mediatek,mtk-hnat_v1", .data = &hnat_data_v1 },
	{ .compatible = "mediatek,mtk-hnat_v2", .data = &hnat_data_v2 },
	{ .compatible = "mediatek,mtk-hnat_v3", .data = &hnat_data_v3 },
	{ .compatible = "mediatek,mtk-hnat_v4", .data = &hnat_data_v4 },
	{ .compatible = "mediatek,mtk-hnat_v5", .data = &hnat_data_v5 },
	{},
};
MODULE_DEVICE_TABLE(of, of_hnat_match);

static struct platform_driver hnat_driver = {
	.probe = hnat_probe,
	.remove = hnat_remove,
	.driver = {
		.name = "mediatek_soc_hnat",
		.of_match_table = of_hnat_match,
	},
};

static int __init mtk_hnat_init(void)
{
	return platform_driver_register(&hnat_driver);
}

static void __exit mtk_hnat_exit(void)
{
	platform_driver_unregister(&hnat_driver);
	/* Flow RCU callbacks release CT/dev references after all packet hooks,
	 * workers and tables have been removed. Keep callback text alive.
	 */
	rcu_barrier();
}
module_init(mtk_hnat_init);
module_exit(mtk_hnat_exit);

MODULE_LICENSE("GPL v2");
MODULE_AUTHOR("Sean Wang <sean.wang@mediatek.com>");
MODULE_AUTHOR("John Crispin <john@phrozen.org>");
MODULE_DESCRIPTION("Mediatek Hardware NAT");
