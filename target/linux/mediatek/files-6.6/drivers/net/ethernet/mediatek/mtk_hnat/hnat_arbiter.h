/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef MTK_HNAT_ARBITER_H
#define MTK_HNAT_ARBITER_H

#include <linux/capability.h>
#include <linux/random.h>
#include <linux/if_vlan.h>
#include <net/netfilter/nf_hnat_arbiter.h>

#ifdef CONFIG_NF_HNAT_CT_SOURCES

/* Called under RCU, including while the module is being withdrawn.
 * A lease never borrows the QoS mark or edits shared packet headroom.
 */
static bool hnat_sw_guard(struct sk_buff *skb)
{
	struct mtk_hnat *h = hnat_priv;
	struct hnat_account_ctx *ctx = h ? READ_ONCE(h->account) : NULL;

	if (!ctx || READ_ONCE(ctx->stopping) || !READ_ONCE(hook_toggle) ||
	    READ_ONCE(h->passwall_policy) || !READ_ONCE(h->nf_stat_en))
		return false;
	if (!skb)
		return true;
	if (skb_vlan_tag_present(skb) || nf_hnat_packet_accounting_is_synthetic(skb))
		return false;
	if (IS_SPACE_AVAILABLE_HEAD(skb) && is_magic_tag_valid(skb)) {
		if (skb_shared(skb) || skb_cloned(skb) || skb_hnat_alg(skb) ||
		    skb_headroom(skb) < FOE_INFO_LEN + ETH_HLEN)
			return false;
#if defined(CONFIG_MEDIATEK_NETSYS_V3)
		if (skb_hnat_tops(skb) || skb_hnat_cdrt(skb) || skb_hnat_is_decrypt(skb) ||
		    skb_hnat_is_decap(skb) || skb_hnat_is_pppoe(skb))
			return false;
#endif
		/* Keep a later bridge/WARP hook from learning an ownerless copy. */
		skb_hnat_alg(skb) = 1;
		skb_hnat_magic_tag(skb) = 0;
	}
	return true;
}

static const struct nf_hnat_provider hnat_provider = {
	.allow = hnat_sw_guard,
	.mlo_change = hnat_mlo_retire,
	.bss_policy = hnat_bss_policy,
};

/* Reserve the entire CT on the first accepted hardware candidate. Even
 * after retirement a sibling direction or a delayed TX may still exist.
 * Failure after reservation conservatively leaves the CT hardware-only.
 */
static bool hnat_pin_owner(struct nf_conn *ct)
{
	struct nf_ct_acct_totals *t = nf_hnat_totals(ct);
	bool ok;

	if (!t)
		return ct && !(READ_ONCE(ct->status) & (IPS_OFFLOAD | IPS_HW_OFFLOAD));
	write_seqlock_bh(&t->lock);
	ok = t->arb.owner != HNAT_LEASED &&
	     !(READ_ONCE(ct->status) & (IPS_OFFLOAD | IPS_HW_OFFLOAD));
	if (ok) {
		WRITE_ONCE(t->arb.owner, HNAT_PINNED);
		WRITE_ONCE(t->arb.offered, 0);
	}
	write_sequnlock_bh(&t->lock);
	return ok;
}

static void hnat_bound(struct nf_conn *ct, u32 id)
{
	struct nf_ct_acct_totals *t = nf_hnat_totals(ct);
	struct nf_hnat_pool *p;

	if (id >= NF_HNAT_ENGINES)
		return;
	p = &nf_hnat_arb.pool[id];
	atomic64_inc(&p->binds);
	if (!t)
		return;
	write_seqlock_bh(&t->lock);
	if (t->arb.returning) {
		if (t->arb.epoch == (u32)atomic_read(&nf_hnat_arb.epoch) &&
		    time_before(jiffies, t->arb.first + 10 * HZ))
			atomic64_inc(&p->rebound);
		WRITE_ONCE(t->arb.returning, 0);
	}
	if (t->arb.counted && t->arb.first) {
		atomic64_add(jiffies_to_msecs(jiffies - t->arb.first), &p->wait_ms);
		atomic64_inc(&p->waited);
		t->arb.first = 0;
	}
	write_sequnlock_bh(&t->lock);
}

static u64 hnat_interval(u64 value, u64 *prev)
{
	u64 delta = value >= *prev ? value - *prev : 0;

	*prev = value;
	return delta;
}

/* Existing one-second GC only. Stratify 64 passive descriptor reads
 * across the table. No clear-on-read counters, no slot ownership changes.
 */
static void hnat_pressure_sample(struct mtk_hnat *h, u32 id)
{
	struct hnat_account_ppe *bank = &h->account->ppe[id];
	struct nf_hnat_pool *p;
	u32 size = min(h->foe_etry_num, h->account->slot_count);
	u32 i, stride, seed, busy = 0, pct, level, old, samples;
	u64 fresh, attempted, failed = 0, lost, retired, waited, delay;
	unsigned long elapsed, now = jiffies;

	if (id >= NF_HNAT_ENGINES || h->data->version != MTK_HNAT_V3 ||
	    size < 64 || !spin_trylock_bh(&bank->lock))
		return;
	p = &nf_hnat_arb.pool[id];
	if (bank->paused || bank->clearing || bank->quarantined || !h->foe_table_cpu[id]) {
		WRITE_ONCE(p->samples, 0);
		spin_unlock_bh(&bank->lock);
		return;
	}
	retired = bank->retired;
	stride = size / 64;
	seed = get_random_u32();
	for (i = 0; i < 64; i++) {
		const struct foe_entry *e = &h->foe_table_cpu[id][i * stride + (seed >> 16) % stride];
		u32 state = (READ_ONCE(e->ipv4_hnapt.info_blk1) >> 28) & 3;

		busy += state == BIND || state == FIN;
		seed = seed * 1664525 + 1013904223;
	}
	spin_unlock_bh(&bank->lock);
	samples = READ_ONCE(p->samples);
	elapsed = samples ? max_t(unsigned long, now - p->updated, 1) : HZ;
	pct = DIV_ROUND_CLOSEST(busy * 100, 64);
	if (samples)
		pct = (3 * p->occupancy + pct + 2) / 4;
	fresh = hnat_interval(atomic64_read(&p->candidates), &p->prev_new);
	attempted = hnat_interval(atomic64_read(&p->attempts), &p->prev_attempts);
	for (i = HNAT_COLLISION; i < HNAT_REASON_COUNT; i++)
		failed += atomic64_read(&p->reason[i]);
	failed = hnat_interval(failed, &p->prev_fail);
	lost = hnat_interval(atomic64_read(&p->reason[HNAT_COLLISION]), &p->prev_conflict);
	retired = hnat_interval(retired, &p->prev_retire);
	waited = hnat_interval(atomic64_read(&p->waited), &p->prev_waited);
	delay = hnat_interval(atomic64_read(&p->wait_ms), &p->prev_wait_ms);
	WRITE_ONCE(p->cps, div64_u64(fresh * HZ, elapsed));
	WRITE_ONCE(p->retired, div64_u64(retired * HZ, elapsed));
	WRITE_ONCE(p->failed, min_t(u64, 100, div64_u64(failed * 100, attempted ?: 1)));
	WRITE_ONCE(p->conflicts, min_t(u64, 100, div64_u64(lost * 100, attempted ?: 1)));
	WRITE_ONCE(p->wait_avg, div64_u64(delay, waited ?: 1));
	old = samples ? p->level : 0;
	level = pct >= 95 ? 3 : pct >= 85 ? 2 : pct >= 70 ? 1 : 0;
	if (pct >= 75 && old >= 2)
		level = max(level, 2U);
	if (pct >= 70 && attempted >= 32 && p->cps > p->retired &&
	    (p->conflicts >= 15 || p->failed >= 30 || p->wait_avg >= 500))
		level = max(level, 2U);
	if (samples < 2)
		level = min(level, 1U);
	WRITE_ONCE(p->occupancy, pct);
	WRITE_ONCE(p->level, level);
	/* Never accumulate unused tokens after a delayed GC. */
	atomic_set(&p->heavy, level < 2 && pct < 75 ? 12 : 0);
	atomic_set(&p->regular, level < 2 && pct < 75 ? 4 : 0);
	WRITE_ONCE(p->updated, now);
	WRITE_ONCE(p->samples, min(samples + 1, 3U));
}

#ifdef CONFIG_MEDIATEK_NETSYS_V3
#include "hnat_cps.h"

bool hnat_ip_cps_enabled;
unsigned int hnat_ip_cps_limit;
module_param_named(ip_cps_enabled, hnat_ip_cps_enabled, bool, 0444);
module_param_named(ip_cps_limit, hnat_ip_cps_limit, uint, 0444);
MODULE_PARM_DESC(ip_cps_enabled, "Track first hardware learning candidates per original source IP (default off)");
MODULE_PARM_DESC(ip_cps_limit, "Candidates per source per second when enabled, 0 observes only");

struct hnat_cps_bucket hnat_cps_table[HNAT_CPS_BUCKETS] = {
	[0 ... HNAT_CPS_BUCKETS - 1] = {
		.lock = __SPIN_LOCK_UNLOCKED(hnat_cps_table[0].lock),
	},
};

static u64 hnat_cps_sum(u64 total, u64 n)
{
	return total + min(n, U64_MAX - total);
}

/* One summary across all PPEs, only in the privileged snapshot. */
static void hnat_cps_summary(struct seq_file *m)
{
	const struct mtk_hnat *h = m->private;
	struct hnat_cps_totals total = {};
	unsigned int i;

	if (hnat_ip_cps_enabled) {
		for (i = 0; i < HNAT_CPS_BUCKETS; i++) {
			struct hnat_cps_bucket *b = &hnat_cps_table[i];
			struct hnat_cps_totals t;

			spin_lock_bh(&b->lock);
			t = b->totals;
			spin_unlock_bh(&b->lock);
			total.candidates = hnat_cps_sum(total.candidates, t.candidates);
			total.deferred = hnat_cps_sum(total.deferred, t.deferred);
			total.collisions = hnat_cps_sum(total.collisions, t.collisions);
			total.overflow = hnat_cps_sum(total.overflow, t.overflow);
		}
	}
	seq_printf(m, "ip_cps_enabled=%u ip_cps_limit=%u ip_cps_policy_blocked=%u ip_cps_candidates=%llu ip_cps_deferred=%llu ip_cps_collisions=%llu ip_cps_overflow=%llu\n",
		   hnat_ip_cps_enabled, hnat_ip_cps_limit,
		   !!READ_ONCE(h->passwall_policy), total.candidates,
		   total.deferred, total.collisions, total.overflow);
}

/* The privileged snapshot keeps the busiest source windows. Previous
 * windows are visible only until their slots are reused. Copy one bucket
 * at a time and rank the samples outside the packet path's locks.
 */
static int hnat_cps_show(struct seq_file *m)
{
	struct hnat_cps_row rows[HNAT_CPS_WAYS], *top;
	u32 epoch = atomic_read(&nf_hnat_arb.epoch);
	unsigned int i, j, count = 0, used = 0;
	u64 window;

	if (!hnat_ip_cps_enabled || seq_has_overflowed(m))
		return 0;
	if (!capable(CAP_NET_ADMIN))
		return -EPERM;
	top = kcalloc(HNAT_CPS_ROWS, sizeof(*top), GFP_KERNEL);
	if (!top)
		return -ENOMEM;
	window = div_u64(get_jiffies_64() - INITIAL_JIFFIES, HZ);
	for (i = 0; i < HNAT_CPS_BUCKETS; i++) {
		struct hnat_cps_bucket *b = &hnat_cps_table[i];

		spin_lock_bh(&b->lock);
		memcpy(rows, b->row, sizeof(rows));
		spin_unlock_bh(&b->lock);
		for (j = 0; j < HNAT_CPS_WAYS; j++) {
			const struct hnat_cps_row *r = &rows[j];
			unsigned int pos;

			if (!r->candidates || r->epoch != epoch ||
			    r->window > window || window - r->window > 1)
				continue;
			count++;
			for (pos = 0; pos < used; pos++)
				if (r->candidates > top[pos].candidates ||
				    (r->candidates == top[pos].candidates &&
				     r->window > top[pos].window))
					break;
			if (pos == HNAT_CPS_ROWS)
				continue;
			if (used < HNAT_CPS_ROWS)
				used++;
			if (pos + 1 < used)
				memmove(top + pos + 1, top + pos,
					(used - pos - 1) * sizeof(*top));
			top[pos] = *r;
		}
	}
	for (i = 0; i < used; i++) {
		const struct hnat_cps_row *r = &top[i];
		u64 deferred = 0;

		if (hnat_ip_cps_limit && r->candidates > hnat_ip_cps_limit)
			deferred = r->candidates - hnat_ip_cps_limit;
		if (r->family == AF_INET)
			seq_printf(m, "ip_cps_source family=4 source=%pI4", &r->source.ip);
		else
			seq_printf(m, "ip_cps_source family=6 source=%pI6c", &r->source.in6);
		seq_printf(m, " window_s=%llu candidates=%llu deferred=%llu\n",
			   r->window, r->candidates, deferred);
	}
	kfree(top);
	seq_printf(m, "ip_cps_rows=%u ip_cps_truncated=%u ip_cps_omitted=%u\n",
		   used, count > used, count - used);
	return 0;
}
#endif

static void hnat_arb_show(struct seq_file *m, u32 id)
{
	const struct nf_hnat_pool *p;

	if (id >= NF_HNAT_ENGINES)
		return;
	p = &nf_hnat_arb.pool[id];
	seq_printf(m, "arb_ppe=%u valid=%u bound_est_pct=%u pressure=%u candidate_cps=%u retire_ps=%u failure_pct=%u conflict_pct=%u learn_ms=%u\n",
		   id, READ_ONCE(p->samples) && time_before(jiffies, READ_ONCE(p->updated) + 4 * HZ),
		   READ_ONCE(p->occupancy), READ_ONCE(p->level), READ_ONCE(p->cps),
		   READ_ONCE(p->retired), READ_ONCE(p->failed), READ_ONCE(p->conflicts),
		   READ_ONCE(p->wait_avg));
	seq_printf(m, "arb_ppe=%u candidates=%lld first_binds=%lld attempts=%lld binds=%lld pressure_wait=%lld conflict=%lld busy=%lld unsupported=%lld path_lost=%lld wifi_shared=%lld\n",
		   id, atomic64_read(&p->candidates), atomic64_read(&p->waited),
		   atomic64_read(&p->attempts), atomic64_read(&p->binds),
		   atomic64_read(&p->reason[HNAT_PRESSURE]), atomic64_read(&p->reason[HNAT_COLLISION]),
		   atomic64_read(&p->reason[HNAT_BUSY]), atomic64_read(&p->reason[HNAT_UNSUPPORTED]),
		   atomic64_read(&p->reason[HNAT_PATH_LOST]), atomic64_read(&p->shared));
	seq_printf(m, "arb_ppe=%u sw_allowed=%u sw_leases=%d sw_add=%lld sw_failed=%lld recovery_requests=%lld hw_recovered=%lld\n",
		   id, nf_hnat_armed() && hnat_sw_guard(NULL), atomic_read(&p->active),
		   atomic64_read(&p->admitted), atomic64_read(&p->rejected),
		   atomic64_read(&p->migrated), atomic64_read(&p->rebound));
}
#endif
#endif
