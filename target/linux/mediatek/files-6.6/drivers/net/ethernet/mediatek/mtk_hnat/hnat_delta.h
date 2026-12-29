// SPDX-License-Identifier: GPL-2.0-only
/* Included by hnat_account.c after the private owner definitions. Collect
 * only actual MIB drains, including the final drain before slot retirement.
 * A window owns no conntrack references and never drives the MIB itself. */
#include <linux/hash.h>
#include <linux/of.h>
#include <linux/file.h>
#include <linux/uaccess.h>
#include <linux/capability.h>

#include <linux/netfilter_bridge.h>
#include <linux/if_vlan.h>
#include <net/mtk_vlan_bridge.h>

/* Snapshot the approved upper at bind time. MIB drains can be delayed
 * past a port move, so never look the owner up from the current FDB. */
static void delta_tag_owner(struct hnat_owner *o, const struct sk_buff *skb)
{
#if IS_ENABLED(CONFIG_BRIDGE_NETFILTER)
	struct net_device *in, *master;

	if (!skb || !nf_bridge_info_get(skb))
		return;
	rcu_read_lock();
	in = nf_bridge_get_physindev(skb, &init_net);
	master = in ? netdev_master_upper_dev_get_rcu(in) : NULL;
	if (master) {
		o->delta_down = is_vlan_dev(in);
		o->delta_vid = mtk_vlan_bridge_vid(master);
		o->delta_ifindex = master->ifindex;
	}
	rcu_read_unlock();
#endif
}

#define DELTA_BUCKETS 256
#define DELTA_WAYS 4
struct flow_delta {
	struct nf_conntrack_tuple tuple;
	u64 bytes, packets;
	u32 id;
	u8 dir;
};

struct delta_window {
	unsigned long expires;
	u64 start, ms, bytes, packets, skipped, missed, reads, skipped_packets;
	bool sealed, has_bridge, allow_bridge;
	u32 (*rx_generation)(struct file *);
	u32 rx_epoch, ps_state, ps_ppe, ps_copies;
	bool once;
	unsigned long probe_until;
	struct flow_delta row[DELTA_BUCKETS][DELTA_WAYS];
	u32 scope_ifindex, scope_vid;
};

static DEFINE_SPINLOCK(delta_lock);
static struct delta_window *observing;

/* Already under the PPE lock. No allocation, device access or messaging. */
static void delta_note(const struct hnat_slot *slot, const struct hnat_accounting *d)
{
	const struct nf_conntrack_tuple *t;
	struct delta_window *w;
	struct flow_delta *r;
	const struct hnat_owner *o = slot->owner;
	u8 dir;
	unsigned int j;
	u32 id;

	if (!READ_ONCE(observing))
		return;
	spin_lock_bh(&delta_lock);
	w = observing;
	if (!w || time_after_eq(jiffies, w->expires))
		goto out;
	if (w->scope_ifindex && (slot->bridge || !o || !o->vlan_bridge ||
				 o->delta_ifindex != w->scope_ifindex ||
				 o->delta_vid != w->scope_vid))
		goto out;
	w->reads++;
	if (!d->bytes && !d->packets)
		goto out;
	w->bytes += d->bytes;
	w->packets += d->packets;
	if (slot->bridge) {
		/* Direction 2 is a wire tuple, never an original CT tuple. */
		if (!w->allow_bridge)
			goto skip;
		t = &slot->bridge->tuple;
		dir = 2;
		id = (u32)slot->generation ^ (__force u32)t->src.u3.all[0] ^
		     (__force u32)t->dst.u3.all[0] ^ ((u32)(__force u16)t->src.u.all << 16) ^
		     (__force u16)t->dst.u.all;
		w->has_bridge = true;
	} else {
		if (!o || o->prefill || !o->ct || o->net != &init_net || o->zone.id ||
		    o->dir >= IP_CT_DIR_MAX)
			goto skip;
		t = &o->ct->tuplehash[IP_CT_DIR_ORIGINAL].tuple;
		id = nf_ct_get_id(o->ct);
		dir = o->dir;
	}
	if ((t->src.l3num != AF_INET && t->src.l3num != AF_INET6) ||
	    (t->dst.protonum != IPPROTO_TCP && t->dst.protonum != IPPROTO_UDP))
		goto skip;
	/* v3 always puts the wireless peer first. The physical input,
	 * not the TCP initiator or an assumed IPv6 prefix, fixes direction. */
	if (w->scope_ifindex) {
		if (!o || !o->ct || (READ_ONCE(o->ct->status) & IPS_NAT_MASK))
			goto skip;
		dir = o->delta_down;
		t = &o->ct->tuplehash[o->dir ^ dir].tuple;
	}
	r = w->row[hash_32(id ^ dir, 8)];
	for (j = 0; j < DELTA_WAYS; j++, r++) {
		if (!r->tuple.src.l3num) {
			r->tuple = *t;
			r->dir = dir;
			r->id = id;
		} else if (r->id != id || r->dir != dir ||
			   !nf_ct_tuple_equal(&r->tuple, t)) {
			continue;
		}
		r->bytes += d->bytes;
		r->packets += d->packets;
		goto out;
	}
	w->missed++;
skip:
	w->skipped += d->bytes;
	w->skipped_packets += d->packets;
out:
	spin_unlock_bh(&delta_lock);
}

static bool ps_selecting;

static void delta_detach(struct delta_window *w)
{
	if (observing == w) {
		WRITE_ONCE(ps_selecting, false);
		WRITE_ONCE(observing, NULL);
	}
}

static int delta_show(struct seq_file *s, void *unused)
{
	struct delta_window *w = s->private;
	unsigned int i, j;

	if (!capable(CAP_NET_ADMIN))
		return -EPERM;
	spin_lock_bh(&delta_lock);
	if (!w->sealed) {
		if (observing != w || time_after_eq(jiffies, w->expires)) {
			spin_unlock_bh(&delta_lock);
			return -ESTALE;
		}
		delta_detach(w);
		w->ms = ktime_to_ms(ktime_get()) - w->start;
		w->sealed = true;
	}
	spin_unlock_bh(&delta_lock);

	if (!w->reads)
		return -ENODATA;
	/* seq_file can repeat show() on buffer growth. The view is immutable. */
	seq_printf(s, "ppe-delta-v%u %llu %llu %llu %llu %llu %llu %llu\n",
		   w->scope_ifindex ? 3 : (w->has_bridge ? 2 : 1), w->ms, w->bytes, w->packets, w->skipped, w->missed,
		   w->reads, w->skipped_packets);
	for (i = 0; i < DELTA_BUCKETS; i++) {
		for (j = 0; j < DELTA_WAYS; j++) {
			struct flow_delta *r = &w->row[i][j];
			const struct nf_conntrack_tuple *t = &r->tuple;

			if (!t->src.l3num)
				continue;
			if (t->src.l3num == AF_INET)
				seq_printf(s, "%pI4 %pI4 ", &t->src.u3.ip, &t->dst.u3.ip);
			else
				seq_printf(s, "%pI6c %pI6c ", &t->src.u3.in6, &t->dst.u3.in6);
			seq_printf(s, "%u %u %u %u %llu %llu\n", ntohs(t->src.u.all),
				   ntohs(t->dst.u.all), t->dst.protonum, r->dir,
				   r->bytes, r->packets);
		}
	}
	return 0;
}

static int delta_open(struct inode *inode, struct file *file)
{
	struct delta_window *w;
	int ret;

	if (!capable(CAP_NET_ADMIN))
		return -EPERM;
	if (!hnat_account_enabled(inode->i_private))
		return -EOPNOTSUPP;
	w = kvzalloc(sizeof(*w), GFP_KERNEL);
	if (!w)
		return -ENOMEM;
	ret = single_open(file, delta_show, w);
	if (ret)
		goto free;
	spin_lock_bh(&delta_lock);
	if (observing && time_before(jiffies, observing->expires)) {
		spin_unlock_bh(&delta_lock);
		single_release(inode, file);
		ret = -EBUSY;
		goto free;
	}
	w->expires = jiffies + 5 * HZ;
	w->start = ktime_to_ms(ktime_get());
	WRITE_ONCE(ps_selecting, false);
	WRITE_ONCE(observing, w);
	spin_unlock_bh(&delta_lock);
	return 0;
free:
	kvfree(w);
	return ret;
}

/* Reading flow_deltas alone never authorizes PS. The optional ioctl
 * binds this reader to a freshly opened TDMA observation, not a global
 * ready flag. Stop, timeout and NPU faults revoke the RX epoch. */
extern u32 mtk_npu_mirror_rx_generation(struct file *file);
extern unsigned int hnat_ps_flow_stride;

/* A runtime grant belongs to one open ledger, for one RX epoch. No
 * writable global parameter, no deferred retry, no routing or DMA changes.
 * Lock order is PPE -> delta_lock. Never retain a reader after detach. */
static bool ps_busy, ps_blocked;
static unsigned long ps_next;
static bool ps_cooling;

static bool ps_runtime_ok(struct mtk_hnat *h)
{
#if defined(CONFIG_MEDIATEK_NETSYS_V3)
	return hnat_account_enabled(h) && !READ_ONCE(h->account->stopping) &&
	       of_machine_is_compatible("mediatek,mt7988a") &&
	       h->data->version == MTK_HNAT_V3 && READ_ONCE(h->nf_stat_en) &&
	       !hnat_ps_flow_stride && account_poll_interval_ms == 100;
#else
	return false;
#endif
}

/* RX validation has already executed in process context. Only the
 * non-sleeping epoch comparison is allowed with delta_lock held. */
static int ps_grant(struct delta_window *w, u32 (*query)(struct file *),
		    u32 epoch, bool once)
{
	lockdep_assert_held(&delta_lock);
	if (!epoch || observing != w || w->scope_ifindex || w->rx_generation || w->sealed ||
	    time_after_eq(jiffies, w->expires) ||
	    ktime_to_ms(ktime_get()) - w->start >= 500 || query(NULL) != epoch)
		return -ESTALE;
	if (once) {
		if (ps_busy || ps_blocked || (ps_cooling && time_before(jiffies, ps_next)))
			return -EBUSY;
		ps_next = jiffies + 10 * HZ;
		ps_cooling = true;
		w->once = true;
	}
	w->rx_generation = query;
	w->rx_epoch = epoch;
	w->probe_until = jiffies + msecs_to_jiffies(500);
	WRITE_ONCE(ps_selecting, true);
	return 0;
}

static bool ps_current(u32 epoch)
{
	return observing && observing->rx_generation && observing->rx_epoch == epoch &&
	       observing->rx_generation(NULL) == epoch;
}

/* Return only this reader's observation. Code 1: waiting, 2: no flow,
 * 3: PS set, 4: PS cleared, 5: binding changed, 6: cleanup uncertain. */
static long ps_result(struct delta_window *w, unsigned long arg)
{
	u32 result[4];

	spin_lock_bh(&delta_lock);
	if (!w->once) {
		spin_unlock_bh(&delta_lock);
		return -ENODATA;
	}
	result[0] = w->rx_epoch;
	result[1] = w->ps_state ?: ((time_before(jiffies, w->probe_until) &&
					 ps_current(w->rx_epoch)) ? 1 : 2);
	result[2] = w->ps_ppe;
	result[3] = w->ps_copies;
	spin_unlock_bh(&delta_lock);
	return copy_to_user((void __user *)arg, result, sizeof(result)) ? -EFAULT : 0;
}

static long delta_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct seq_file *s = file->private_data;
	struct delta_window *w = s->private;
	u32 (*query)(struct file *);
	struct file *rx;
	u32 request[2], epoch;
	bool once = cmd == _IOW('R', 0x78, __u32[2]);
	int ret = -ESTALE;

	/* Narrow a fresh local ledger. Never discard a charge that raced
	 * open, and never mix a scoped reader with a PS authorization. */
	if (cmd == _IOW('R', 0x80, __u32[2])) {
		if (!capable(CAP_NET_ADMIN))
			return -EPERM;
		if (copy_from_user(request, (void __user *)arg, sizeof(request)))
			return -EFAULT;
		if (!request[0] || request[0] > INT_MAX || request[1] < 2 || request[1] > 4094)
			return -EINVAL;
		spin_lock_bh(&delta_lock);
		if (observing == w && w->local_tuples && !w->sealed && !w->scope_ifindex &&
		    !w->rx_generation && time_before(jiffies, w->expires)) {
			ret = -EAGAIN;
			if (!w->bytes && !w->packets) {
				w->scope_ifindex = request[0];
				w->scope_vid = request[1];
				w->reads = 0;
				w->start = ktime_to_ms(ktime_get());
				ret = 0;
			}
		}
		spin_unlock_bh(&delta_lock);
		return ret;
	}

	/* A v1 reader must never see a direction it cannot parse. Opt in
	 * before the first read. This command cannot enable hardware PS. */
	if (cmd == _IO('R', 0x77)) {
		if (!capable(CAP_NET_ADMIN))
			return -EPERM;
		spin_lock_bh(&delta_lock);
		if (observing == w && !w->sealed && time_before(jiffies, w->expires)) {
			w->allow_bridge = true;
			ret = 0;
		}
		spin_unlock_bh(&delta_lock);
		return ret;
	}
	if (!capable(CAP_NET_ADMIN))
		return -EPERM;
	if (cmd == _IOR('R', 0x79, __u32[4]))
		return ps_result(w, arg);
	if (!once && cmd != _IOW('R', 0x75, __u32[2]))
		return -ENOTTY;
	if (once ? !ps_runtime_ok(file_inode(file)->i_private) : !hnat_ps_flow_stride)
		return -EOPNOTSUPP;
	if (copy_from_user(request, (void __user *)arg, sizeof(request)))
		return -EFAULT;
	if (request[1] >= 95000)
		return -EAGAIN;
	rx = fget(request[0]);
	if (!rx)
		return -EBADF;
	query = symbol_get(mtk_npu_mirror_rx_generation);
	if (!query) {
		fput(rx);
		return -EOPNOTSUPP;
	}
	epoch = query(rx);
	fput(rx);
	spin_lock_bh(&delta_lock);
	ret = ps_grant(w, query, epoch, once);
	spin_unlock_bh(&delta_lock);
	if (ret)
		symbol_put(mtk_npu_mirror_rx_generation);
	return ret;
}

static int delta_release(struct inode *inode, struct file *file)
{
	struct seq_file *s = file->private_data;
	struct delta_window *w = s->private;

	spin_lock_bh(&delta_lock);
	delta_detach(w);
	spin_unlock_bh(&delta_lock);
	if (w->rx_generation)
		symbol_put(mtk_npu_mirror_rx_generation);
	kvfree(w);
	return single_release(inode, file);
}

const struct file_operations hnat_delta_fops = {
	.owner = THIS_MODULE,
	.open = delta_open,
	.read = seq_read,
	.unlocked_ioctl = delta_ioctl,
	.release = delta_release,
};
