/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _MTK_WHNAT_RX_H
#define _MTK_WHNAT_RX_H

#include <linux/if_vlan.h>
#include <linux/jiffies.h>
#include <linux/moduleparam.h>
#include <linux/percpu.h>
#include <net/busy_poll.h>
#include <net/gro.h>

/* Ethernet ingress and first software segment only. No flow ownership. */
struct mtk_whnat_events {
	u64 learn, rate, isolated, limited, gso_missing, gso_changed, gso_intact;
	u64 deferred;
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
	struct mtk_whnat_recent recent[32];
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
 * behind an older skb loses that indication. Keep it in NAPI order without
 * synthesising descriptors on the TX side. Bound the number of full flushes
 * even when policy continuously refuses an otherwise eligible flow.
 */
static bool mtk_whnat_isolate(struct sk_buff *skb)
{
	struct mtk_whnat_cpu *cpu;
	struct mtk_whnat_events *e;
	struct mtk_whnat_recent *recent;
	unsigned long now;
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
	recent = &cpu->recent[(slot ^ sport ^ (family << 3)) &
			      (ARRAY_SIZE(cpu->recent) - 1)];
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

/* Called before the parent is consumed, after any platform GSO hook.
 * Never propagate headroom, policy or a completed prefill to a child.
 */
void mtk_whnat_gso_observe(const struct sk_buff *parent,
			   const struct sk_buff *first)
{
	bool v6;

	if (!parent->skb_iif || !mtk_whnat_native(parent) ||
	    !is_hnat_info_filled(parent) ||
	    skb_hnat_reason(parent) != HIT_UNBIND_RATE_REACH)
		return;
	v6 = parent->protocol == htons(ETH_P_IPV6);
	if (!is_magic_tag_valid(first)) {
		this_cpu_inc(mtk_whnat_stats.ip[v6].gso_missing);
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
			sum.learn += READ_ONCE(e->learn);
			sum.rate += READ_ONCE(e->rate);
			sum.isolated += READ_ONCE(e->isolated);
			sum.limited += READ_ONCE(e->limited);
			sum.deferred += READ_ONCE(e->deferred);
			sum.gso_missing += READ_ONCE(e->gso_missing);
			sum.gso_changed += READ_ONCE(e->gso_changed);
			sum.gso_intact += READ_ONCE(e->gso_intact);
		}
		len += scnprintf(buf + len, PAGE_SIZE - len,
				 "ipv%u learn=%llu rate=%llu isolated=%llu limited=%llu "
				 "gso_first_missing=%llu gso_first_changed=%llu gso_first_intact=%llu "
				 "host_learn=%llu host_rate=%llu host_isolated=%llu host_limited=%llu "
				 "deferred=%llu host_deferred=%llu\n",
				 family ? 6 : 4, sum.learn, sum.rate, sum.isolated,
				 sum.limited, sum.gso_missing, sum.gso_changed, sum.gso_intact,
				 host.learn, host.rate, host.isolated, host.limited,
				 sum.deferred, host.deferred);
	}
	return len;
}

static const struct kernel_param_ops mtk_whnat_events_ops = {
	.get = mtk_whnat_events_get,
};
module_param_cb(whnat_events, &mtk_whnat_events_ops, NULL, 0400);

#endif
