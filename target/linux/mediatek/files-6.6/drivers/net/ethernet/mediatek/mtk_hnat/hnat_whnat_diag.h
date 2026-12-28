/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _HNAT_WHNAT_DIAG_H
#define _HNAT_WHNAT_DIAG_H

/* Observations only. A packet can visit more than one hook. No FOE reads,
 * flow identifiers, accounting deltas, or printk on the forwarding path.
 */
#define HNAT_WHNAT_EVENTS(X) \
	X(pre_filtered) X(pre_iface_lost) X(pre_ready) X(pre_no_hash) X(pre_learn) X(pre_rate) X(pre_other) \
	X(post_no_tag) X(post_unknown_input) X(post_no_hash) X(post_learn) X(post_rate) X(post_gso) X(post_other) \
	X(fdb_miss) X(fdb_ok) X(fdb_wifi) X(clone_skip) \
	X(empty_key) X(empty_unverified) X(key_reject) X(prefill_try) X(prefill_tuple) \
	X(prefill_egress) X(prefill_owner) X(prefill_epoch) X(prefill_store) \
	X(prefill_ok) X(prefill_whnat) X(prefill_no_ct) X(prefill_gso) X(prefill_shared) \
	X(tx_guard) X(tx_short) X(tx_tag) X(tx_alg) X(tx_unfilled) \
	X(tx_port) X(tx_header) X(tx_hash) X(tx_reason) X(tx_epoch) \
	X(tx_shadow_missing) X(tx_shadow_tunnel) X(tx_expired) \
	X(tx_slot_bound) X(tx_slot_inactive) X(tx_shadow_empty) X(tx_shadow_conflict) \
	X(tx_generation) X(tx_key) X(tx_egress) X(tx_tuple) X(tx_frame) X(tx_multicast) X(tx_pppoe) X(tx_tunnel) \
	X(tx_stale) X(tx_reused) X(tx_owner) X(tx_unavailable) \
	X(tx_wdma0) X(tx_wdma1) X(tx_wdma2) \
	X(tx_publish) X(tx_publish_no_ct) X(tx_account_accepted)

#define WHNAT_FIELD(name) u64 name;
struct whnat_stage_events {
	HNAT_WHNAT_EVENTS(WHNAT_FIELD)
};
#undef WHNAT_FIELD

struct whnat_stage_cpu {
	struct whnat_stage_events family[3];
};

static DEFINE_PER_CPU(struct whnat_stage_cpu, whnat_stages);

static inline unsigned int whnat_stage_family(const struct sk_buff *skb)
{
	return skb->protocol == htons(ETH_P_IP) ? 0 :
	       skb->protocol == htons(ETH_P_IPV6) ? 1 : 2;
}

#define whnat_event(skb, field) \
	this_cpu_inc(whnat_stages.family[whnat_stage_family(skb)].field)

static void whnat_stage_show(struct seq_file *m)
{
	int i, cpu;

	for (i = 0; i < 3; i++) {
		struct whnat_stage_events sum = {};

		for_each_possible_cpu(cpu) {
			const struct whnat_stage_events *e =
				&per_cpu(whnat_stages, cpu).family[i];

#define WHNAT_SUM(name) sum.name += READ_ONCE(e->name);
			HNAT_WHNAT_EVENTS(WHNAT_SUM)
#undef WHNAT_SUM
		}
		seq_printf(m, "whnat_family=%s", i == 0 ? "ipv4" : i == 1 ? "ipv6" : "other");
#define WHNAT_SHOW(name) seq_printf(m, " " #name "=%llu", (unsigned long long)sum.name);
		HNAT_WHNAT_EVENTS(WHNAT_SHOW)
#undef WHNAT_SHOW
		seq_putc(m, '\n');
	}
}

#endif
