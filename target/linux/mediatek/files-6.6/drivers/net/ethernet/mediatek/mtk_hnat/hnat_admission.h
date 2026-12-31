/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef MTK_HNAT_ADMISSION_H
#define MTK_HNAT_ADMISSION_H

/* These helpers see only threshold hits on routed native IP. Leave L2,
 * GRE, PPPoE, translated, VLAN, crypto and tunnel paths with their owners.
 * The normal parsers and final descriptor/route checks remain mandatory.
 */
#if defined(CONFIG_NF_HNAT_CT_SOURCES) && defined(CONFIG_MEDIATEK_NETSYS_V3)
#include "hnat_cps.h"

static void hnat_reject(struct sk_buff *skb, const struct net_device *out,
			enum nf_hnat_reason reason)
{
	enum ip_conntrack_info info;
	struct nf_conn *ct;
	u32 id = skb_hnat_ppe(skb);

	if (!out || id >= NF_HNAT_ENGINES ||
	    skb_hnat_reason(skb) != HIT_UNBIND_RATE_REACH)
		return;
	ct = nf_ct_get(skb, &info);
	if (ct)
		nf_hnat_failure(ct, id, CTINFO2DIR(info), out->ifindex, reason);
}

static bool hnat_defer_learning(struct sk_buff *skb, const struct net_device *out,
				const struct hnat_frame *frame)
{
	struct nf_ct_acct_totals *t;
	enum ip_conntrack_info info;
	struct nf_conn *ct;
	struct nf_hnat_pool *p;
	unsigned long cps_until = 0;
	u32 epoch, level, id = skb_hnat_ppe(skb);
	bool same, defer = false;

	if (!out || id >= NF_HNAT_ENGINES || !hnat_account_enabled(hnat_priv) ||
	    hnat_priv->data->version != MTK_HNAT_V3 || !frame->routed ||
	    frame->vlans.count || frame->pppoe_sid || skb_vlan_tag_present(skb) ||
	    is_vlan_dev(out) || skb_hnat_is_pppoe(skb) || skb_hnat_tops(skb) ||
	    skb_hnat_is_decap(skb) || skb_hnat_cdrt(skb) || skb_hnat_is_decrypt(skb) ||
	    skb->encapsulation || mtk_npu_rx_meta_find(skb) || skb->sk || skb->mark ||
	    !skb_dst(skb) || skb_dst(skb)->dev != out || dev_net(out) != &init_net ||
	    !skb_mac_header_was_set(skb) || skb_mac_header_len(skb) != ETH_HLEN ||
	    !is_valid_ether_addr(eth_hdr(skb)->h_dest))
		return false;
	ct = nf_ct_get(skb, &info);
	t = nf_hnat_totals(ct);
	if (!t || !nf_hnat_policy_clear(ct) || nf_ct_net(ct) != &init_net)
		return false;
	if (READ_ONCE(t->arb.owner) == HNAT_PINNED)
		return false;
	if (READ_ONCE(t->arb.owner) == HNAT_LEASED ||
	    test_bit(IPS_OFFLOAD_BIT, &ct->status))
		return true;
	if (!netif_running(out) || !mtk_hnat_accel_type(skb))
		return true;
	if (frame->protocol == htons(ETH_P_IP)) {
		struct iphdr buf;
		const struct iphdr *ip = hnat_frame_ipv4(skb, frame, &buf);

		if (!ip || ip->ihl != 5 || ip_is_fragment(ip))
			return true;
		if (ip->protocol != nf_ct_protonum(ct))
			return false;
	} else if (frame->protocol == htons(ETH_P_IPV6)) {
		struct ipv6hdr buf;
		const struct ipv6hdr *ip = hnat_frame_ipv6(skb, frame, &buf);

		if (!ip || ip->nexthdr != nf_ct_protonum(ct))
			return true;
	} else {
		return false;
	}
	p = &nf_hnat_arb.pool[id];
	epoch = atomic_read(&nf_hnat_arb.epoch);
	level = READ_ONCE(p->samples) && time_before(jiffies, READ_ONCE(p->updated) + 4 * HZ) ?
		READ_ONCE(p->level) : 0;
	/* No lock or counter writes for a repeated hit inside backoff. */
	if (READ_ONCE(t->arb.epoch) == epoch &&
	    READ_ONCE(t->arb.dir) != CTINFO2DIR(info) &&
	    (READ_ONCE(t->arb.offered) || READ_ONCE(t->arb.reason) == HNAT_COLLISION) &&
	    time_before(jiffies, READ_ONCE(t->arb.until)))
		return true;
	if (READ_ONCE(t->arb.epoch) == epoch && READ_ONCE(t->arb.ppe) == id &&
	    READ_ONCE(t->arb.out) == out->ifindex && READ_ONCE(t->arb.dir) == CTINFO2DIR(info) &&
	    time_before(jiffies, READ_ONCE(t->arb.until)))
		return true;
	write_seqlock_bh(&t->lock);
	if (t->arb.owner != HNAT_LEARN) {
		defer = t->arb.owner == HNAT_LEASED;
		goto done;
	}
	if (unlikely(hnat_ip_cps_enabled && hnat_ip_cps_limit))
		epoch = atomic_read(&nf_hnat_arb.epoch);
	same = t->arb.counted && t->arb.epoch == epoch && t->arb.ppe == id &&
	       t->arb.out == out->ifindex && t->arb.dir == CTINFO2DIR(info);
	/* A clear reason with a future deadline is the first-candidate
	 * hold only. Neither direction can cancel or extend that window.
	 */
	if ((same || (unlikely(hnat_ip_cps_enabled && hnat_ip_cps_limit) &&
		      t->arb.counted && t->arb.epoch == epoch &&
		      t->arb.reason == HNAT_CLEAR && !t->arb.offered)) &&
	    time_before(jiffies, t->arb.until)) {
		defer = true;
		goto done;
	}
	/* An outstanding bid for the opposite direction must survive
	 * intervening ACKs. Do not extend the hold-down on those ACKs. */
	if (!same && t->arb.epoch == epoch &&
	    (t->arb.offered || t->arb.reason == HNAT_COLLISION) &&
	    t->arb.dir != CTINFO2DIR(info) && time_before(jiffies, t->arb.until)) {
		defer = true;
		goto done;
	}
	if (!t->arb.counted) {
		if (unlikely(hnat_ip_cps_enabled) && !t->sources.invalid)
			defer = hnat_cps_first(ct, frame->protocol, epoch, &cps_until);
		atomic64_inc(&p->candidates);
		t->arb.first = jiffies;
		WRITE_ONCE(t->arb.counted, 1);
	}
	if (t->arb.returning && (t->arb.epoch != epoch ||
	    time_after(jiffies, t->arb.first + 10 * HZ)))
		WRITE_ONCE(t->arb.returning, 0);
	if (!same) {
		t->arb.failures = 0;
		WRITE_ONCE(t->arb.reason, HNAT_CLEAR);
		WRITE_ONCE(t->arb.epoch, epoch);
		WRITE_ONCE(t->arb.out, out->ifindex);
		WRITE_ONCE(t->arb.dir, CTINFO2DIR(info));
		WRITE_ONCE(t->arb.ppe, id);
	}
	WRITE_ONCE(t->arb.offered, 0);
	if (defer) {
		/* Leave ownership and software lease eligibility unchanged.
		 * This is neither a hardware failure nor a pressure offer.
		 */
		WRITE_ONCE(t->arb.until, cps_until);
		goto done;
	}
	WRITE_ONCE(t->arb.until, jiffies);
	/* Pressure alone must not strand a flow on the normal stack.
	 * Keep the hardware attempt when no selective lease can be issued.
	 * Real collisions and busy slots still have independent backoff.
	 */
	if (level >= 2 && t->arb.reason != HNAT_PRESSURE &&
	    (time_before(jiffies, t->arb.first + HZ) ||
	     (level == 3 && ((t->id + jiffies / (4 * HZ)) & 3))) &&
	    nf_hnat_armed() && atomic_read(&p->active) < NF_HNAT_MAX_LEASES &&
	    nf_hnat_allowed(NULL)) {
		nf_hnat_defer_locked(t, p, HNAT_PRESSURE);
		defer = true;
	} else {
		atomic64_inc(&p->attempts);
	}
done:
	write_sequnlock_bh(&t->lock);
	return defer;
}
#endif
#endif
