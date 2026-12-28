/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _MTK_WHNAT_RX_H
#define _MTK_WHNAT_RX_H

#include <linux/hash.h>
#include <linux/if_bridge.h>
#include <linux/if_vlan.h>
#include <linux/mtk_npu_rx.h>
#include <linux/jiffies.h>
#include <linux/log2.h>
#include <linux/moduleparam.h>
#include <linux/percpu.h>
#include <linux/tcp.h>
#include <net/busy_poll.h>
#include <net/gro.h>
#include <net/ip.h>
#include <net/ipv6.h>
#include <net/xfrm.h>

/* Ethernet ingress and first software segment only. No flow ownership. */
struct mtk_whnat_events {
	u64 learn, rate, isolated, limited, gso_missing, gso_changed, gso_intact;
	u64 deferred, gso_handoff, gso_refused, gro_kept;
};

struct mtk_whnat_recent {
	unsigned long last;
	int ifindex;
	u16 slot;
	u8 sport, family;
};

struct mtk_whnat_cpu {
	struct mtk_whnat_events ip[2];
	struct mtk_whnat_events host[2];
	unsigned long tick;
	unsigned int left, host_left;
	/* Keep local return traffic from evicting bridge retry hints. */
	struct mtk_whnat_recent recent[2][32];
};

static DEFINE_PER_CPU(struct mtk_whnat_cpu, mtk_whnat_stats);

static bool mtk_whnat_native(const struct sk_buff *skb)
{
	return is_magic_tag_valid(skb) && skb_hnat_entry(skb) != 0x7fff &&
	       !skb_hnat_alg(skb) && !skb_hnat_tops(skb) && !skb_hnat_cdrt(skb) &&
	       !skb_hnat_is_decap(skb) && !skb_hnat_is_decrypt(skb) &&
	       !skb_hnat_is_pppoe(skb) && !skb->mark && !skb->encapsulation &&
	       !skb_vlan_tag_present(skb) && skb->dev && netif_is_bridge_port(skb->dev) &&
	       (skb->protocol == htons(ETH_P_IP) || skb->protocol == htons(ETH_P_IPV6));
}

/* A threshold indication belongs to a single RX descriptor. Merging it
 * behind an older skb loses that indication. Keep it in NAPI order.
 * Bound flushes even when policy continuously refuses an eligible flow.
 */
static bool mtk_whnat_isolate(struct sk_buff *skb)
{
	struct mtk_whnat_cpu *cpu;
	struct mtk_whnat_events *e;
	struct mtk_whnat_recent *recent;
	unsigned long now;
	u32 index;
	u16 slot;
	u8 sport, family;

	/* The Ethernet port can deliver to either the local router MAC
	 * or a bridged station. Neither classification authorizes BIND.
	 */
	if ((skb->pkt_type != PACKET_OTHERHOST && skb->pkt_type != PACKET_HOST) ||
	    !is_magic_tag_valid(skb) ||
	    (skb_hnat_reason(skb) != HIT_UNBIND_RATE_REACH &&
	     skb_hnat_reason(skb) != HIT_UNBIND) ||
	    !mtk_whnat_native(skb) || skb_is_gso(skb))
		return false;

	cpu = get_cpu_ptr(&mtk_whnat_stats);
	e = (skb->pkt_type == PACKET_HOST ? cpu->host : cpu->ip) +
	    (skb->protocol == htons(ETH_P_IPV6));
	if (skb_hnat_reason(skb) == HIT_UNBIND) {
		e->learn++;
		goto normal;
	}
	e->rate++;
	now = jiffies;
	/* A slot that stays UNBIND (e.g. local tunnel traffic) can keep
	 * signalling on every packet. Don't repeatedly flush unrelated
	 * GRO flows or spend the whole CPU budget on that slot. This is
	 * only a delivery hint. A collision evicts the older hint and
	 * a quick retry takes normal GRO. All HNAT checks still apply.
	 */
	slot = skb_hnat_entry(skb);
	sport = skb_hnat_sport(skb);
	family = (skb->protocol == htons(ETH_P_IPV6)) |
		 ((skb->pkt_type == PACKET_HOST) << 1);
	/* PPE collision groups can share low slot bits. Mix the whole
	 * lookup hint, then recheck all fields before deferring a retry.
	 */
	index = hash_32((u32)slot | ((u32)sport << 16) | ((u32)family << 24),
			ilog2(ARRAY_SIZE(cpu->recent[0])));
	recent = &cpu->recent[skb->pkt_type == PACKET_HOST][index];
	if (recent->ifindex == skb->dev->ifindex && recent->slot == slot &&
	    recent->sport == sport && recent->family == family &&
	    now - recent->last < msecs_to_jiffies(20)) {
		e->deferred++;
		goto normal;
	}
	if (cpu->tick != now) {
		cpu->tick = now;
		cpu->left = 4;
		cpu->host_left = 2;
	}
	if (!cpu->left || (skb->pkt_type == PACKET_HOST && !cpu->host_left)) {
		e->limited++;
		goto normal;
	}
	cpu->left--;
	if (skb->pkt_type == PACKET_HOST)
		cpu->host_left--;
	recent->ifindex = skb->dev->ifindex;
	recent->slot = slot;
	recent->sport = sport;
	recent->family = family;
	recent->last = now;
	e->isolated++;
	put_cpu_ptr(&mtk_whnat_stats);
	return true;
normal:
	put_cpu_ptr(&mtk_whnat_stats);
	return false;
}

/* Count decisions to retain a GRO head, never packets or credited bytes.
 * A head can be retained across more than one threshold notification.
 */
static void mtk_whnat_drain(struct napi_struct *napi, const struct sk_buff *skb)
{
	unsigned int kept = mtk_whnat_gro_flush(napi, skb);
	bool v6 = skb->protocol == htons(ETH_P_IPV6);

	if (!kept)
		return;
	if (skb->pkt_type == PACKET_HOST)
		this_cpu_add(mtk_whnat_stats.host[v6].gro_kept, kept);
	else
		this_cpu_add(mtk_whnat_stats.ip[v6].gro_kept, kept);
}

/* Only the first native TCP segment may carry the lookup key of a
 * bridge prefill. Check the wire headers independently of GSO offsets.
 * IP length/checksum and TCP flags can legitimately differ.
 */
static bool mtk_whnat_same_tcp(const struct sk_buff *a, const struct sk_buff *b)
{
	bool v6 = a->protocol == htons(ETH_P_IPV6);
	unsigned int off = ETH_HLEN + (v6 ? sizeof(struct ipv6hdr) : sizeof(struct iphdr));
	const u8 *x = a->data, *y = b->data;

	if (!(skb_shinfo(a)->gso_type & (v6 ? SKB_GSO_TCPV6 : SKB_GSO_TCPV4)) ||
	    skb_is_gso(b) || !skb_mac_header_was_set(a) || !skb_mac_header_was_set(b) ||
	    skb_mac_header(a) != x || skb_mac_header(b) != y ||
	    skb_network_offset(a) != ETH_HLEN || skb_network_offset(b) != ETH_HLEN ||
	    skb_headlen(a) < off + sizeof(struct tcphdr) ||
	    skb_headlen(b) < off + sizeof(struct tcphdr) ||
	    eth_hdr(a)->h_proto != a->protocol || is_multicast_ether_addr(x) ||
	    memcmp(x, y, ETH_HLEN) || memcmp(x + off, y + off, 8))
		return false;
	if (v6)
		return ipv6_hdr(a)->version == 6 && ipv6_hdr(b)->version == 6 &&
		       ipv6_hdr(a)->nexthdr == IPPROTO_TCP && ipv6_hdr(b)->nexthdr == IPPROTO_TCP &&
		       ipv6_addr_equal(&ipv6_hdr(a)->saddr, &ipv6_hdr(b)->saddr) &&
		       ipv6_addr_equal(&ipv6_hdr(a)->daddr, &ipv6_hdr(b)->daddr);
	return x[ETH_HLEN] == 0x45 && y[ETH_HLEN] == 0x45 &&
	       !ip_is_fragment(ip_hdr(a)) && !ip_is_fragment(ip_hdr(b)) &&
	       ip_hdr(a)->protocol == IPPROTO_TCP && ip_hdr(b)->protocol == IPPROTO_TCP &&
	       ip_hdr(a)->saddr == ip_hdr(b)->saddr && ip_hdr(a)->daddr == ip_hdr(b)->daddr;
}

static bool mtk_whnat_handoff(const struct sk_buff *parent, struct sk_buff *first)
{
	struct hnat_desc key = {};
	struct net_device *in, *br;
	bool bridged;

	BUILD_BUG_ON(sizeof(key) != FOE_INFO_LEN);
	if (parent->sk || first->sk || first->dev != parent->dev ||
	    first->protocol != parent->protocol ||
	    !net_eq(dev_net(first->dev), &init_net) ||
	    mtk_npu_rx_meta_find(parent) || mtk_npu_rx_meta_find(first) ||
	    first->skb_iif != parent->skb_iif || first->mark || first->encapsulation ||
	    skb_vlan_tag_present(first) || skb_sec_path(first) || skb_sec_path(parent) ||
	    (skb_dst(parent) && dst_xfrm(skb_dst(parent))) ||
	    (skb_dst(first) && dst_xfrm(skb_dst(first))) ||
	    skb_metadata_len(first) || skb_metadata_len(parent) ||
	    !IS_SPACE_AVAILABLE_HEAD(first) || skb_shared(first) || skb_cloned(first) ||
	    first->head == parent->head || !mtk_whnat_same_tcp(parent, first))
		return false;

	/* A routed packet can leave through the same radio. Require two
	 * different ports on the same current bridge, not just a Wi-Fi name.
	 */
	rcu_read_lock();
	in = dev_get_by_index_rcu(dev_net(first->dev), parent->skb_iif);
	br = netdev_master_upper_dev_get_rcu(first->dev);
	bridged = in && in != first->dev && br && netif_is_bridge_master(br) &&
		  netif_running(in) && netif_running(first->dev) && netif_running(br) &&
		  netif_is_bridge_port(in) && netdev_master_upper_dev_get_rcu(in) == br &&
		  !ether_addr_equal(eth_hdr(parent)->h_source, br->dev_addr);
#if IS_REACHABLE(CONFIG_BRIDGE)
	/* VLAN-aware paths have no untagged FDB pin in hnat_pin_whnat(). */
	if (bridged && br_vlan_enabled(br))
		bridged = false;
#else
	bridged = false;
#endif
	rcu_read_unlock();
	if (!bridged)
		return false;

	/* Do not clone WCID, WDMA, accounting, policy or tunnel fields. WARP
	 * supplies the actual TX link. Publication still requires the live
	 * shadow, generation, tuple, FDB pin and owner checks in HNAT.
	 */
	key.entry = skb_hnat_entry(parent);
	key.sport = skb_hnat_sport(parent);
	key.iface = skb_hnat_iface(parent);
	key.crsn = HIT_UNBIND_RATE_REACH;
	key.filled = HNAT_INFO_FILLED;
	key.magic_tag_protect = HNAT_MAGIC_TAG;
	memcpy(first->head, &key, sizeof(key));
	return true;
}

/* Called after the platform hook. Never overwrite an existing descriptor. */
void mtk_whnat_gso_observe(const struct sk_buff *parent,
			   struct sk_buff *first)
{
	bool v6;

	if (!parent->skb_iif || !mtk_whnat_native(parent) ||
	    !is_hnat_info_filled(parent) ||
	    skb_hnat_reason(parent) != HIT_UNBIND_RATE_REACH)
		return;
	v6 = parent->protocol == htons(ETH_P_IPV6);
	if (!is_magic_tag_valid(first)) {
		this_cpu_inc(mtk_whnat_stats.ip[v6].gso_missing);
		if (mtk_whnat_handoff(parent, first))
			this_cpu_inc(mtk_whnat_stats.ip[v6].gso_handoff);
		else
			this_cpu_inc(mtk_whnat_stats.ip[v6].gso_refused);
	} else if (first->dev != parent->dev || !mtk_whnat_native(first) ||
		   !is_hnat_info_filled(first) ||
		   first->protocol != parent->protocol ||
		   skb_hnat_reason(first) != HIT_UNBIND_RATE_REACH ||
		   skb_hnat_entry(first) != skb_hnat_entry(parent) ||
		   skb_hnat_sport(first) != skb_hnat_sport(parent)) {
		this_cpu_inc(mtk_whnat_stats.ip[v6].gso_changed);
	} else {
		this_cpu_inc(mtk_whnat_stats.ip[v6].gso_intact);
	}
}

static int mtk_whnat_events_get(char *buf, const struct kernel_param *kp)
{
	int family, cpu, len = 0;

	for (family = 0; family < 2; family++) {
		struct mtk_whnat_events sum = {}, host = {};

		for_each_possible_cpu(cpu) {
			const struct mtk_whnat_events *e =
				&per_cpu(mtk_whnat_stats, cpu).ip[family];

			const struct mtk_whnat_events *local_rx =
				&per_cpu(mtk_whnat_stats, cpu).host[family];

			host.learn += READ_ONCE(local_rx->learn);
			host.rate += READ_ONCE(local_rx->rate);
			host.isolated += READ_ONCE(local_rx->isolated);
			host.limited += READ_ONCE(local_rx->limited);
			host.deferred += READ_ONCE(local_rx->deferred);
			host.gro_kept += READ_ONCE(local_rx->gro_kept);
			sum.gro_kept += READ_ONCE(e->gro_kept);
			sum.learn += READ_ONCE(e->learn);
			sum.rate += READ_ONCE(e->rate);
			sum.isolated += READ_ONCE(e->isolated);
			sum.limited += READ_ONCE(e->limited);
			sum.deferred += READ_ONCE(e->deferred);
			sum.gso_missing += READ_ONCE(e->gso_missing);
			sum.gso_changed += READ_ONCE(e->gso_changed);
			sum.gso_intact += READ_ONCE(e->gso_intact);
			sum.gso_handoff += READ_ONCE(e->gso_handoff);
			sum.gso_refused += READ_ONCE(e->gso_refused);
		}
		len += scnprintf(buf + len, PAGE_SIZE - len,
				 "ipv%u learn=%llu rate=%llu isolated=%llu limited=%llu "
				 "gso_first_missing=%llu gso_first_changed=%llu gso_first_intact=%llu "
				 "host_learn=%llu host_rate=%llu host_isolated=%llu host_limited=%llu "
				 "deferred=%llu host_deferred=%llu gso_handoff=%llu gso_refused=%llu "
				 "gro_kept=%llu host_gro_kept=%llu\n",
				 family ? 6 : 4, sum.learn, sum.rate, sum.isolated,
				 sum.limited, sum.gso_missing, sum.gso_changed, sum.gso_intact,
				 host.learn, host.rate, host.isolated, host.limited,
				 sum.deferred, host.deferred, sum.gso_handoff, sum.gso_refused,
				 sum.gro_kept, host.gro_kept);
	}
	return len;
}

static const struct kernel_param_ops mtk_whnat_events_ops = {
	.get = mtk_whnat_events_get,
};
module_param_cb(whnat_events, &mtk_whnat_events_ops, NULL, 0400);

#endif
