// SPDX-License-Identifier: <SPDX License Expression>
/*
 ***************************************************************************
 * MediaTek Inc.
 *
 * All rights reserved. source code is an unpublished work and the
 * use of a copyright notice does not imply otherwise. This source code
 * contains confidential trade secret material of MediaTek. Any attempt
 * or participation in deciphering, decoding, reverse engineering or in any
 * way altering the source code is stricitly prohibited, unless the prior
 * written consent of MediaTek, Inc. is obtained.
 ***************************************************************************

    Module Name: wifi_offload
    warp_mtk.c
*/

#include <warp.h>
#include <warp_tx_diag.h>
#include <linux/rcupdate.h>
#ifdef CONFIG_WARP_DBG_SUPPORT
#include <net/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/skbuff.h>
#endif

const struct of_device_id warp_of_ids[][2] = {
	{
		{	.compatible = WED0_DEV_NODE, },
		{ },
	},
	{
		{	.compatible = WED1_DEV_NODE, },
		{ },
	},
	{
		{	.compatible = WED2_DEV_NODE, },
		{ },
	},
};

unsigned int warp_platform_wed_count(void)
{
	return ARRAY_SIZE(warp_of_ids);
}


#ifdef CONFIG_WARP_DBG_SUPPORT
static void wifi_dump_skb(
	u8 idx,
	struct wlan_tx_info *info,
	struct sk_buff *skb)
{
	struct iphdr ipbuf, *ip_h;
	struct ethhdr *eth_h;
	int offset = skb_network_offset(skb);

	if (offset < 0 || offset > skb->len || !skb_mac_header_was_set(skb) ||
	    skb_mac_header(skb) > skb_tail_pointer(skb) ||
	    skb_tail_pointer(skb) - skb_mac_header(skb) < ETH_HLEN)
		return;
	eth_h = eth_hdr(skb);
	ip_h = skb_header_pointer(skb, offset, sizeof(ipbuf), &ipbuf);
	if (!ip_h || ip_h->version != 4 || ip_h->ihl < 5 ||
	    ip_h->ihl * 4 > skb->len - offset || (ip_h->frag_off & htons(IP_OFFSET)))
		return;
	offset += ip_h->ihl * 4;

	warp_dbg(WARP_DBG_WAR,
		 "%s(): add entry: wdma=%d,ringId=%d,wcid=%d,bssid=%d\n",
		 __func__,
		 idx,
		 info->ringidx,
		 info->wcid,
		 info->bssidx);

	warp_dbg(WARP_DBG_WAR,
		 "%s(): src=%d.%d.%d.%d\n",
		 __func__,
		 (0xff & ip_h->saddr),
		 (0xff00 & ip_h->saddr) >> 8,
		 (0xff0000 & ip_h->saddr) >> 16,
		 (0xff000000 & ip_h->saddr) >> 24);

	warp_dbg(WARP_DBG_WAR,
		 "%s(): dst=%d.%d.%d.%d\n",
		 __func__,
		 (0xff & ip_h->daddr),
		 (0xff00 & ip_h->daddr) >> 8,
		 (0xff0000 & ip_h->daddr) >> 16,
		 (0xff000000 & ip_h->daddr) >> 24);

	warp_dbg(WARP_DBG_WAR,
		 "%s(): src_mac=%pM, dest_mac=%pM\n",
		 __func__,
		 eth_h->h_source,
		 eth_h->h_dest);

	if (ip_h->protocol == IPPROTO_TCP) {
		struct tcphdr buf, *tcph = skb_header_pointer(skb, offset, sizeof(buf), &buf);

		if (!tcph)
			return;

		warp_dbg(WARP_DBG_WAR,
			 "%s(): protocol=TCP,src_port=%d,dst_port=%d\n",
			 __func__,
			 tcph->source,
			 tcph->dest);
	}

	if (ip_h->protocol == IPPROTO_UDP) {
		struct udphdr buf, *udph = skb_header_pointer(skb, offset, sizeof(buf), &buf);

		if (!udph)
			return;

		warp_dbg(WARP_DBG_WAR,
			 "%s(): protocol=UDP,src_port=%d,dst_port=%d\n",
			 __func__,
			 udph->source,
			 udph->dest);
	}
}
#endif /*CONFIG_WARP_DBG_SUPPORT*/

void
wifi_rx_tuple_add(struct wifi_entry *wifi, u8 idx, unsigned char *rx_info)
{
	struct wlan_rx_info r, *info =  &r;
	struct sk_buff *skb = NULL;

	memset(info, 0, sizeof(*info));
	wifi->ops->rxinfo_wrapper(rx_info, info);
	warp_dbg(WARP_DBG_INF, "%s(): WED IDX: %d,PPE Entry: %d, CSRN: %d\n",
		__func__,
		 idx, info->ppe_entry, info->csrn);

	skb = (struct sk_buff *)info->pkt;

	if (!skb || !IS_SPACE_AVAILABLE_HEAD(skb))
		return;
	if (idx >= warp_platform_wed_count()) {
		/* Do not map an invalid RX link to WED0 on a reused buffer. */
		FOE_MAGIC_TAG(skb) = 0;
		FOE_TAG_PROTECT(skb) = 0;
		return;
	}
	if (idx == 2)
		FOE_MAGIC_TAG(skb) = FOE_MAGIC_WED2;
	else if (idx == 1)
		FOE_MAGIC_TAG(skb) = FOE_MAGIC_WED1;
	else
		FOE_MAGIC_TAG(skb) = FOE_MAGIC_WED0;

	FOE_ENTRY_NUM(skb) = info->ppe_entry;
	FOE_AI(skb) = info->csrn;
}

int
wifi_tx_tuple_add(struct wifi_entry *wifi, u8 idx, u8 *tx_info, u32 wdma_rx_port)
{
	struct wlan_tx_info t, *info =  &t;
	int (*tx_hook)(struct sk_buff *, int);
	int ret = 0;

	memset(info, 0, sizeof(*info));
	wifi->ops->txinfo_wrapper(tx_info, info);

	/* HNAT withdraws the pointer and waits in synchronize_net(). */
	rcu_read_lock();
	tx_hook = smp_load_acquire(&ra_sw_nat_hook_tx);
	if (tx_hook) {
		struct sk_buff *skb = (struct sk_buff *)info->pkt;
		bool head, tail, head_rate, tail_rate;

		if (!info->pkt) {
			warp_tx_count(bad_packet);
			warp_dbg(WARP_DBG_INF, "%s():info->pkt is NULL!!!!\n", __func__);
			ret = -EFAULT;
			goto out;
		}
		if (!skb->head) {
			warp_tx_count(bad_packet);
			warp_dbg(WARP_DBG_INF, "%s():skb->head is NULL!!!!\n", __func__);
			ret = -EFAULT;
			goto out;
		}
		/* A software segment need not have either private area. Never
		 * read a reason or write PAO fields outside the reserved space.
		 * These observations must not decide the HNAT verdict.
		 */
		head = IS_SPACE_AVAILABLE_HEAD(skb);
		tail = IS_SPACE_AVAILABLE_TAIL(skb);
		if (!head)
			warp_tx_count(short_head);
#if defined(CONFIG_MEDIATEK_NETSYS_V3)
		/* The native v3 descriptor lives at the head. An unrelated
		 * tail pattern must never authorize writes to a fresh head.
		 */
		if (head && FOE_TAG_PROTECT(skb) != TAG_PROTECT) {
			warp_tx_count(invalid_tag);
			head = false;
		}
		tail = tail && FOE_TAG_PROTECT_TAIL(skb) == TAG_PROTECT;
#endif
		head_rate = head && FOE_AI(skb) == HIT_UNBIND_RATE_REACH;
		tail_rate = tail && FOE_AI_TAIL(skb) == HIT_UNBIND_RATE_REACH;
		if (head_rate || tail_rate) {
#if defined(CONFIG_MEDIATEK_NETSYS_V3)
			/* A link switch can supply a different WCID or BSS. Preserve
			 * the driver-selected link, never truncate it into another.
			 */
			if (idx >= warp_platform_wed_count() || info->ringidx > 3 ||
			    info->wcid > 0xffff || info->bssidx > 0xff) {
				warp_tx_count(invalid_link);
				goto out;
			}
#endif
			if (head_rate)
				warp_tx_count(head_rate);
			else
				warp_tx_count(tail_rate_only);
#if !defined(CONFIG_MEDIATEK_NETSYS_V3)
			/* Keep legacy mirroring, but only in available areas. */
			head_rate = head;
			tail_rate = tail;
#endif
			if (head_rate) {
				/*WDMA idx*/
				FOE_WDMA_ID(skb) = idx;
				/*Ring idx*/
				FOE_RX_ID(skb) = info->ringidx;
				/*wtable Idx*/
				FOE_WC_ID(skb) = info->wcid;
				/*Bssidx*/
				FOE_BSS_ID(skb) = info->bssidx;
#ifdef WED_PAO_SUPPORT
				FOE_USR_INFO(skb) = info->usr_info;
				FOE_TID(skb) = info->tid;
				FOE_IS_FIXEDRATE(skb) = info->is_fixedrate;
				FOE_IS_PRIOR(skb) = info->is_prior;
				FOE_IS_SP(skb) = info->is_sp;
				FOE_HF(skb) = info->hf;
				FOE_AMSDU(skb) = info->amsdu_en;
#endif
			}
			if (tail_rate) {
				/*WDMA idx*/
				FOE_WDMA_ID_TAIL(skb) = idx;
				/*Ring idx*/
				FOE_RX_ID_TAIL(skb) = info->ringidx;
				/*wtable Idx*/
				FOE_WC_ID_TAIL(skb) = info->wcid;
				/*Bssidx*/
				FOE_BSS_ID_TAIL(skb) = info->bssidx;
			}
			if (head_rate)
				warp_dbg(WARP_DBG_LOU, "%s(): WDMAID: %d,RingID: %d, Wcid: %d, Bssid: %d\n",
					 __func__, FOE_WDMA_ID(skb), FOE_RX_ID(skb),
					 FOE_WC_ID(skb), FOE_BSS_ID(skb));
		} else {
			warp_tx_count(no_rate);
		}
		/*use port for specify which hw_nat architecture*/
		warp_tx_count(hook_call);
		if (tx_hook(skb, wdma_rx_port) != 1) {
			warp_tx_count(hook_drop);
			wifi->ops->txinfo_set_drop(tx_info);
			goto out;
		}

#ifdef CONFIG_WARP_DBG_SUPPORT
		wifi_dump_skb(idx, info, skb);
#endif /*CONFIG_WARP_DBG_SUPPORT*/

	} else {
		warp_tx_count(no_hook);
		warp_dbg(WARP_DBG_INF, "%s(): ra_sw_nat_hook_tx is null!\n", __func__);
	}
out:
	rcu_read_unlock();
	return ret;
}

int
wdma_pse_port_config_state(u8 wdma_idx, bool up_state)
{
	if (hnat_set_wdma_pse_port_state) {
		warp_dbg(WARP_DBG_INF, "%s(): Set wdma idx = %u pse port state as %s\n",
			__func__, wdma_idx, up_state ? "on" : "off");
		return hnat_set_wdma_pse_port_state(wdma_idx, up_state);
	}

	warp_dbg(WARP_DBG_ERR, "%s(): hnat_set_wdma_pse_port_state() is null\n", __func__);
	return -EOPNOTSUPP;
}

