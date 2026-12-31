/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef MTK_HNAT_TOPS_H
#define MTK_HNAT_TOPS_H

#include "hnat_telemetry.h"

/* Host observer for stock firmware. The existing owner ledger remains
 * the only MIB reader. No NPU memory, register or timeout is owned here.
 */
#define HNAT_TOPS_ROWS		1024
#define HNAT_TOPS_QUIET		20
#define HNAT_TOPS_LEASE		(30 * HZ)

struct hnat_tops_row {
	struct nf_conntrack_tuple tuple;
	u64 generation;
	u64 bytes, packets;
	u32 slot;
	u8 dir;
};

/* Never carry idle history or a row index across an owner replacement. */
struct hnat_tops_cursor {
	u64 generation, round;
	u16 index;
	u8 quiet;
	bool sampled, carrier, provisional;
};

struct hnat_tops_counts {
	u64 reads, carriers, merged, lost;
	u32 used, idle, marked, revived;
};

struct hnat_tops_lane {
	struct hnat_tops_cursor *cursor;
	struct hnat_tops_row *rows[2];
	struct hnat_tops_counts pending, published;
	u64 peak_bytes, peak_packets, peak_generation;
	u32 peak_slot;
	u64 errors, unknown, mismatch;
	u64 poll_reads, poll_coalesced;
	u64 round;
	u32 bank;
};

struct hnat_tops {
	struct hnat_telemetry *tm;
	unsigned long expires;
	u64 last_ns;
	struct hnat_tops_lane lane[MAX_PPE_NUM];
};

/* Worker and process context only. Never taken by an accounting callback.
 * The only nested lock is one PPE lock, for attach, swap or detach.
 */
static DEFINE_MUTEX(hnat_tops_mutex);

static void hnat_tops_free(struct hnat_tops *t)
{
	unsigned int i;

	if (!t)
		return;
	for (i = 0; i < MAX_PPE_NUM; i++) {
		kvfree(t->lane[i].rows[0]);
		kvfree(t->lane[i].rows[1]);
		kvfree(t->lane[i].cursor);
	}
	hnat_telemetry_free(t->tm);
	kfree(t);
}

static int hnat_tops_start(struct hnat_account_ctx *ctx)
{
	gfp_t flags = GFP_KERNEL | __GFP_NOWARN;
	struct hnat_tops *t;
	unsigned int i;

	t = kzalloc(sizeof(*t), flags);
	if (!t)
		return -ENOMEM;
	t->tm = hnat_telemetry_alloc();
	if (!t->tm)
		goto fail;
	for (i = 0; i < ctx->ppe_num; i++) {
		struct hnat_tops_lane *l = &t->lane[i];

		l->cursor = kvcalloc(ctx->slot_count, sizeof(*l->cursor), flags);
		l->rows[0] = kvcalloc(HNAT_TOPS_ROWS, sizeof(*l->rows[0]), flags);
		l->rows[1] = kvcalloc(HNAT_TOPS_ROWS, sizeof(*l->rows[1]), flags);
		if (!l->cursor || !l->rows[0] || !l->rows[1])
			goto fail;
		l->round = 1;
	}

	/* Publish only after every allocation succeeds. */
	for (i = 0; i < ctx->ppe_num; i++) {
		struct hnat_account_ppe *p = &ctx->ppe[i];
		struct hnat_tops_lane *l = &t->lane[i];

		spin_lock_bh(&p->lock);
		l->errors = p->read_error;
		l->unknown = p->unknown_loss;
		l->mismatch = p->mismatch;
		p->tops = l;
		spin_unlock_bh(&p->lock);
	}
	t->last_ns = ktime_get_boottime_ns();
	WRITE_ONCE(ctx->tops, t);
	return 0;
fail:
	hnat_tops_free(t);
	return -ENOMEM;
}

static void hnat_tops_detach(struct hnat_account_ctx *ctx)
{
	struct hnat_tops *t = ctx->tops;
	unsigned int i;

	if (!t)
		return;
	WRITE_ONCE(ctx->tops, NULL);
	for (i = 0; i < ctx->ppe_num; i++) {
		struct hnat_account_ppe *p = &ctx->ppe[i];

		spin_lock_bh(&p->lock);
		p->tops = NULL;
		spin_unlock_bh(&p->lock);
	}
	hnat_tops_free(t);
}

static void hnat_tops_stop(struct hnat_account_ctx *ctx)
{
	mutex_lock(&hnat_tops_mutex);
	hnat_tops_detach(ctx);
	mutex_unlock(&hnat_tops_mutex);
}

/* A superseded slot can no longer be idle. Keep the already observed
 * byte credits in the detached tuple rows; never recycle their indices.
 */
static void hnat_tops_forget(struct hnat_account_ppe *p, struct hnat_slot *s)
{
	struct hnat_tops_lane *l = p->tops;
	struct hnat_tops_cursor *c = &l->cursor[s - p->slots];

	if (c->round == l->round && c->sampled && c->quiet == HNAT_TOPS_QUIET) {
		l->pending.idle--;
		if (c->provisional)
			l->pending.marked--;
	}
	memset(c, 0, sizeof(*c));
}

/* Each non-NULL delta has passed the owner's normal read-clear checks.
 * NULL denotes a successful rule carrier, not a second byte credit.
 * Never hold a tuple pointer, CT reference or skb beyond this call.
 */
static void hnat_tops_note(struct hnat_account_ppe *p, struct hnat_slot *s,
			   const struct hnat_accounting *d)
{
	const struct hnat_owner *o = s->owner;
	struct hnat_tops_lane *l = p->tops;
	struct hnat_tops_counts *n = &l->pending;
	u32 slot = s - p->slots;
	struct hnat_tops_cursor *c = &l->cursor[slot];
	struct hnat_tops_row *r;
	bool fresh;

	if (!o || o->prefill || !o->ct || !o->routed || o->bridge6 || s->bridge ||
	    o->net != &init_net || o->zone.id || o->dir >= IP_CT_DIR_MAX ||
	    o->generation != s->generation)
		return;

	if (c->generation != s->generation) {
		hnat_tops_forget(p, s);
		c->generation = s->generation;
	}
	if (c->round != l->round) {
		if (c->round + 1 != l->round)
			c->quiet = 0;
		c->round = l->round;
		c->sampled = false;
		c->provisional = false;
		c->carrier = false;
		c->index = U16_MAX;
	}

	if (!d) {
		n->carriers++;
		if (c->carrier)
			n->merged++;
		c->carrier = true;
		return;
	}
	n->reads++;
	fresh = !c->sampled;
	c->sampled = true;
	/* Count distinct sampled rounds, never elapsed seconds. A missing
	 * round breaks the run; a later credit cancels a provisional mark.
	 */
	if (!d->bytes && !d->packets) {
		if (fresh) {
			if (c->quiet == HNAT_TOPS_QUIET - 1) {
				c->provisional = true;
				n->marked++;
			}
			if (c->quiet < HNAT_TOPS_QUIET)
				c->quiet++;
			if (c->quiet == HNAT_TOPS_QUIET)
				n->idle++;
		}
		return;
	}
	if (c->quiet == HNAT_TOPS_QUIET) {
		if (!fresh)
			n->idle--;
		if (c->provisional)
			n->marked--;
		else
			n->revived++;
	}
	c->quiet = 0;

	if (c->index < n->used) {
		r = &l->rows[l->bank][c->index];
		if (r->slot == slot && r->generation == s->generation &&
		    r->dir == o->dir) {
			if (d->bytes > U64_MAX - r->bytes ||
			    d->packets > U64_MAX - r->packets) {
				n->lost++;
				return;
			}
			r->bytes += d->bytes;
			r->packets += d->packets;
			return;
		}
	}
	if (n->used >= HNAT_TOPS_ROWS) {
		n->lost++;
		return;
	}
	c->index = n->used++;
	r = &l->rows[l->bank][c->index];
	r->slot = slot;
	r->generation = s->generation;
	r->dir = o->dir;
	r->tuple = o->ct->tuplehash[IP_CT_DIR_ORIGINAL].tuple;
	r->bytes = d->bytes;
	r->packets = d->packets;
}

/* Piggyback on the existing GC cadence. Swap only a bank number and
 * scalar counts under each PPE lock. Walk only this round's dirty rows.
 */
static void hnat_tops_batch(struct hnat_account_ctx *ctx)
{
	struct hnat_tops *t;
	u64 lost = 0, now;
	bool gap;
	unsigned int i;

	if (!mutex_trylock(&hnat_tops_mutex))
		return;
	t = ctx->tops;
	if (!t)
		goto out;
	if (time_after_eq(jiffies, t->expires)) {
		hnat_tops_detach(ctx);
		goto out;
	}
	now = ktime_get_boottime_ns();
	gap = now - t->last_ns > HNAT_TM_MAX_NS;
	t->last_ns = now;
	for (i = 0; i < ctx->ppe_num; i++) {
		struct hnat_account_ppe *p = &ctx->ppe[i];
		struct hnat_tops_lane *l = &t->lane[i];
		struct hnat_tops_row *rows;
		u32 j;

		spin_lock_bh(&p->lock);
		rows = l->rows[l->bank];
		l->bank ^= 1;
		if (gap || p->paused || p->clearing || p->quarantined ||
		    p->read_error != l->errors || p->unknown_loss != l->unknown ||
		    p->mismatch != l->mismatch)
			l->pending.lost++;
		l->errors = p->read_error;
		l->unknown = p->unknown_loss;
		l->mismatch = p->mismatch;
		l->poll_reads = p->poll_reads;
		l->poll_coalesced = p->poll_coalesced;
		l->published = l->pending;
		memset(&l->pending, 0, sizeof(l->pending));
		l->round += l->published.lost ? 2 : 1;
		spin_unlock_bh(&p->lock);

		lost += l->published.lost;
		l->peak_bytes = l->peak_packets = 0;
		for (j = 0; j < l->published.used; j++) {
			struct hnat_tops_row *r = &rows[j];

			if (r->bytes > l->peak_bytes ||
			    (r->bytes == l->peak_bytes && r->packets > l->peak_packets)) {
				l->peak_bytes = r->bytes;
				l->peak_packets = r->packets;
				l->peak_slot = r->slot;
				l->peak_generation = r->generation;
			}
			hnat_telemetry_update(t->tm, i, &r->tuple, r->dir,
					      r->bytes, r->packets);
			if ((j & 127) == 127)
				cond_resched();
		}
	}
	hnat_telemetry_publish(t->tm, lost);
out:
	mutex_unlock(&hnat_tops_mutex);
}

/* The debugfs wrapper pins the device for this call. No user read, seek
 * or file lifetime is allowed to pin a PPE, a CT, or the collector.
 */
int hnat_tops_snapshot_show(struct seq_file *m, void *unused)
{
	struct mtk_hnat *h = m->private;
	struct hnat_account_ctx *ctx = h->account;
	struct hnat_tops *t;
	unsigned int i;
	bool stale;
	int err;

	if (!capable(CAP_NET_ADMIN))
		return -EPERM;
	if (!ctx || READ_ONCE(ctx->stopping))
		return -ENODATA;
	mutex_lock(&hnat_tops_mutex);
	if (ctx->tops && time_after_eq(jiffies, ctx->tops->expires))
		hnat_tops_detach(ctx);
	if (!ctx->tops) {
		err = hnat_tops_start(ctx);
		if (err)
			goto out;
	}
	t = ctx->tops;
	t->expires = jiffies + HNAT_TOPS_LEASE;
	err = hnat_telemetry_show(m, t->tm);
	if (err || seq_has_overflowed(m))
		goto out;
	seq_printf(m, "backend=host lease_s=%u rows_per_ppe=%u quiet_rounds=%u idle_policy=observe_only\n",
		   (unsigned int)(HNAT_TOPS_LEASE / HZ), HNAT_TOPS_ROWS, HNAT_TOPS_QUIET);
	stale = ktime_get_boottime_ns() - t->last_ns > HNAT_TM_MAX_NS;
	for (i = 0; i < ctx->ppe_num; i++) {
		struct hnat_tops_lane *l = &t->lane[i];
		struct hnat_tops_counts *n = &l->published;

		if (t->tm->published.seq)
			seq_printf(m, "poll_ppe=%u poll_reads=%llu poll_coalesced=%llu coalesce_enabled=%u\n",
				   i, l->poll_reads, l->poll_coalesced, account_poll_coalesce);
		seq_printf(m, "batch_ppe=%u reads=%llu carriers=%llu merged_carriers=%llu dirty=%u lost=%llu",
			   i, n->reads, n->carriers, n->merged, n->used, n->lost);
		if (n->lost || !n->reads || stale)
			seq_puts(m, " idle=unknown marked=unknown revived=unknown\n");
		else
			seq_printf(m, " idle=%u marked=%u revived=%u\n",
				   n->idle, n->marked, n->revived);
		if (n->used && !n->lost && !stale)
			seq_printf(m, "peak_ppe=%u slot=%u generation=%llu bytes=%llu packets=%llu\n",
				   i, l->peak_slot, l->peak_generation, l->peak_bytes, l->peak_packets);
		else
			seq_printf(m, "peak_ppe=%u slot=unknown\n", i);
	}
#if defined(CONFIG_NF_HNAT_CT_SOURCES) && defined(CONFIG_MEDIATEK_NETSYS_V3)
	hnat_cps_summary(m);
	err = hnat_cps_show(m);
#endif
out:
	mutex_unlock(&hnat_tops_mutex);
	return err;
}

#endif /* MTK_HNAT_TOPS_H */
