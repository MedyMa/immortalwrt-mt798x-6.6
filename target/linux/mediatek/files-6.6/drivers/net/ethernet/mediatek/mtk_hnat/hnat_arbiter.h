/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef MTK_HNAT_ARBITER_H
#define MTK_HNAT_ARBITER_H

#include <linux/random.h>
#include <linux/if_vlan.h>
#include <net/netfilter/nf_hnat_arbiter.h>

#ifdef CONFIG_NF_HNAT_CT_SOURCES
#define HNAT_VLAN_BIND_MASK (GENMASK(31, 23) | GENMASK(18, 14) | HNAT_VLAN_SP_MASK)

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

/* The slot lock protects the saved prefill. Publication also takes the
 * totals lock, so this lockless reuse check is never a grant to bind. */
static bool hnat_vlan_prefill_current(const struct hnat_owner *o)
{
	struct nf_ct_acct_totals *t = nf_hnat_totals(o->ct);

	return t && READ_ONCE(t->arb.owner) != HNAT_LEASED &&
	       o->vlan_serial == READ_ONCE(t->arb.serial) &&
	       o->vlan_epoch == (u32)atomic_read(&nf_hnat_arb.epoch) &&
	       o->vlan_ruleset == nf_hnat_vlan_generation();
}

/* A VLAN prefill is not a DMA publication. Snapshot the current lease
 * serial and check it again under the same lock just before publishing.
 * A delayed WARP confirmation may outlive an entire software lease.
 * Return -ESTALE only for a live descriptor conflict, never a policy veto.
 */
static int hnat_vlan_reserve(struct hnat_owner *o, u32 ppe, bool confirm,
			      const struct foe_entry *entry, const struct foe_entry *foe)
{
	struct nf_conn *ct = o->ct;
	struct nf_ct_acct_totals *t = nf_hnat_totals(ct);
	u32 ruleset;
	int err = -EPERM;
	bool ok;

	/* A missing ledger cannot serialize a VLAN publication with nft. */
	if (!t || ppe >= NF_HNAT_ENGINES || o->dir >= IP_CT_DIR_MAX)
		return -EPERM;
	write_seqlock_bh(&t->lock);
	/* nft publishes zero while switching generations. */
	ruleset = nf_hnat_vlan_generation();
	ok = (!IS_ENABLED(CONFIG_NF_TABLES) || ruleset) &&
	     t->arb.owner != HNAT_LEASED &&
	     /* Another CPU can report a miss after the threshold check.
	      * Do not deny a valid TX already queued before that miss.
	      */
	     (confirm ? hnat_vlan_prefill_current(o) :
			!nf_hnat_vlan_wait(t, ppe, o->dir, (u32)jiffies)) &&
	     !(READ_ONCE(ct->status) & (IPS_NAT_MASK | IPS_OFFLOAD | IPS_HW_OFFLOAD)) &&
	     nf_hnat_policy_clear(ct);
	if (ok && !foe) {
		o->vlan_serial = t->arb.serial;
		o->vlan_epoch = atomic_read(&nf_hnat_arb.epoch);
		o->vlan_ruleset = ruleset;
	} else if (ok && !hnat_vlan_unbind_match(entry, foe)) {
		err = -ESTALE;
		ok = false;
	} else if (ok) {
		WRITE_ONCE(t->arb.owner, HNAT_PINNED);
		WRITE_ONCE(t->arb.offered, 0);
	}
	write_sequnlock_bh(&t->lock);
	return ok ? 0 : err;
}

/* A reused tuple need not have the same VLAN, radio or Wi-Fi peer.
 * Compare only our two CPU copies, never rescan the DMA descriptor.
 * WDMA copy can change tport_id, so it is not an owner identifier.
 */
static inline bool hnat_vlan_egress_match(const struct foe_entry *entry,
					  const struct foe_entry *saved)
{
#if defined(CONFIG_MEDIATEK_NETSYS_V3)
	if (IS_IPV4_HNAPT(entry)) {
		const struct hnat_ipv4_hnapt *a = &entry->ipv4_hnapt;
		const struct hnat_ipv4_hnapt *b = &saved->ipv4_hnapt;

		return a->iblk2.dp == b->iblk2.dp && a->vlan1 == b->vlan1 &&
		       a->dmac_hi == b->dmac_hi && a->dmac_lo == b->dmac_lo &&
		       a->iblk2.winfoi == b->iblk2.winfoi &&
		       (!a->iblk2.winfoi || (a->winfo.wcid == b->winfo.wcid &&
					     a->winfo.bssid == b->winfo.bssid));
	}
	if (IS_IPV6_5T_ROUTE(entry)) {
		const struct hnat_ipv6_5t_route *a = &entry->ipv6_5t_route;
		const struct hnat_ipv6_5t_route *b = &saved->ipv6_5t_route;

		return a->iblk2.dp == b->iblk2.dp && a->vlan1 == b->vlan1 &&
		       a->dmac_hi == b->dmac_hi && a->dmac_lo == b->dmac_lo &&
		       a->iblk2.winfoi == b->iblk2.winfoi &&
		       (!a->iblk2.winfoi || (a->winfo.wcid == b->winfo.wcid &&
					     a->winfo.bssid == b->winfo.bssid));
	}
	return false;
#else
	return true;
#endif
}

/* The slot lock keeps this accounting snapshot private until validated.
 * PPE can still age the slot. Recheck only the stable header fields after
 * copying the key, ignoring timestamp and sampling changes.
 */
static inline bool hnat_vlan_bind_snapshot(const struct foe_entry *entry,
					   const struct foe_entry *foe,
					   struct foe_entry *saved)
{
	const u32 key = HNAT_VLAN_BIND_MASK;
	u32 info;

	/* Replace the post-publish dma_wmb(): order BIND before the copy. */
	dma_mb();
	*saved = *foe;
	dma_rmb();
	info = saved->ipv4_hnapt.info_blk1;
	return entry->bfib1.state == BIND &&
	       !((info ^ entry->ipv4_hnapt.info_blk1) & key) &&
	       !((info ^ READ_ONCE(foe->ipv4_hnapt.info_blk1)) & key) &&
	       hnat_flow_entry_match(entry, saved) && hnat_vlan_egress_match(entry, saved);
}

static void hnat_bound(struct nf_conn *ct, u32 id, const struct hnat_owner *o)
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
	/* A late WHNAT confirmation must not clear a different PPE's retry. */
	if (o && o->vlan_bridge && o->dir < IP_CT_DIR_MAX &&
	    t->arb.vlan_ppe[o->dir] == id)
		WRITE_ONCE(t->arb.vlan_failures[o->dir], 0);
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
