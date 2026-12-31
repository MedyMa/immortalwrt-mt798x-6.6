/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef MTK_HNAT_CPS_H
#define MTK_HNAT_CPS_H

#include <linux/jhash.h>
#include <linux/jiffies.h>
#include <linux/math64.h>
#include <net/netfilter/nf_conntrack_zones.h>

/* All PPEs share the original source's quota. No CT or device pointers
 * survive the first candidate. A busy set never evicts a live source.
 */
#define HNAT_CPS_BUCKETS 256
#define HNAT_CPS_WAYS 4
#define HNAT_CPS_ROWS 64

struct hnat_cps_row {
	union nf_inet_addr source;
	u64 window, candidates;
	u32 epoch;
	u16 family;
};

struct hnat_cps_totals {
	u64 candidates, deferred, collisions, overflow;
};

struct hnat_cps_bucket {
	spinlock_t lock;
	struct hnat_cps_totals totals;
	struct hnat_cps_row row[HNAT_CPS_WAYS];
} ____cacheline_aligned_in_smp;

extern struct hnat_cps_bucket hnat_cps_table[HNAT_CPS_BUCKETS];
extern bool hnat_ip_cps_enabled;
extern unsigned int hnat_ip_cps_limit;

/* The caller holds the CT totals writer lock with BH disabled. Never
 * acquire a CT, PPE or policy lock from inside a bucket. Sample time
 * under the bucket lock so a delayed CPU cannot roll a window backwards.
 */
static inline bool hnat_cps_first(const struct nf_conn *ct, __be16 protocol,
				  u32 epoch, unsigned long *until)
{
	const struct nf_conntrack_tuple *orig = &ct->tuplehash[IP_CT_DIR_ORIGINAL].tuple;
	struct hnat_cps_row *row = NULL, *vacant = NULL;
	struct hnat_cps_bucket *bucket;
	union nf_inet_addr source = {};
	u16 family = orig->src.l3num;
	u64 now, window;
	u32 idx, offset;
	bool defer = false;
	int i;

	if (nf_ct_net(ct) != &init_net || nf_ct_zone(ct)->id ||
	    test_bit(IPS_OFFLOAD_BIT, &ct->status) || !nf_hnat_policy_clear(ct) ||
	    READ_ONCE(hnat_priv->passwall_policy))
		return false;

	if (family == AF_INET && protocol == htons(ETH_P_IP))
		source.ip = orig->src.u3.ip;
	else if (family == AF_INET6 && protocol == htons(ETH_P_IPV6))
		source.in6 = orig->src.u3.in6;
	else
		return false;

	idx = jhash(&source, sizeof(source), family) & (HNAT_CPS_BUCKETS - 1);
	bucket = &hnat_cps_table[idx];
	spin_lock(&bucket->lock);
	if (epoch != (u32)atomic_read(&nf_hnat_arb.epoch) ||
	    READ_ONCE(hnat_priv->passwall_policy))
		goto out;
	now = get_jiffies_64();
	window = div_u64_rem(now - INITIAL_JIFFIES, HZ, &offset);
	for (i = 0; i < HNAT_CPS_WAYS; i++) {
		struct hnat_cps_row *r = &bucket->row[i];

		if (!r->candidates || r->epoch != epoch || r->window != window) {
			if (!vacant || r->window < vacant->window)
				vacant = r;
			continue;
		}
		if (r->family == family && !memcmp(&r->source, &source, sizeof(source))) {
			row = r;
			break;
		}
	}
	if (!row && !vacant) {
		if (bucket->totals.collisions != U64_MAX)
			bucket->totals.collisions++;
		goto out;
	}
	if (bucket->totals.candidates == U64_MAX || (row && row->candidates == U64_MAX)) {
		if (bucket->totals.overflow != U64_MAX)
			bucket->totals.overflow++;
		goto out;
	}
	if (!row) {
		row = vacant;
		row->family = family;
		row->source = source;
		row->epoch = epoch;
		row->window = window;
		row->candidates = 0;
	}
	bucket->totals.candidates++;
	row->candidates++;
	if (hnat_ip_cps_limit && row->candidates > hnat_ip_cps_limit) {
		*until = (unsigned long)now + HZ - offset;
		bucket->totals.deferred++;
		defer = true;
	}
out:
	spin_unlock(&bucket->lock);
	return defer;
}

#endif
