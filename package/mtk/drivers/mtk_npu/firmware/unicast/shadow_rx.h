// SPDX-License-Identifier: GPL-2.0-only
/* Include in the offload image only. No host job descriptors. The host
 * supplies typed, pinned grants and coherent ring bounds at startup.
 * Re-read the descriptor, producer lap and grants after the data move.
 * A rejected or overwritten observation never stalls the WED producer.
 */
struct sh_stats {
	u32 produced, overrun, stale, denied, unsupported, split, group;
	u32 full, offered, resets, pending, host, pao;
};
struct sh_queue {
	u32 id, base, count, stride, regs, mib, up, prev, pos, time, valid;
	u32 demand;
	struct sh_stats st;
};
struct sh_desc {
	u32 idx, pos, live, mib, time, addr, ctrl;
};
/* Each reader owns a full 8192-entry host generation ledger. Keep 24 KiB
 * in that core's DTCM and the remaining 8 KiB per reader after SH_WORK.
 * No shared host generation state in the stock control area. */
#define SH_PRIVATE_WORDS 6144u
#define SH_HOST_IDS 8192u
#define SH_SPILL_BYTES ((SH_HOST_IDS - SH_PRIVATE_WORDS) * 4u)
#define SH_SPILL(r) (SH_WORK(4) + (r) * SH_SPILL_BYTES)
_Static_assert(SH_SPILL(3) <= 0x09732000u && SH_SPILL_BYTES % 16 == 0, "host spill");
struct sh_reader {
	u32 r, hp, work, mask, head, last, wl, next;
	u32 turn, retired, since, start_id;
	struct sh_queue q[3];
	u32 seen[SH_PRIVATE_WORDS];
};
_Static_assert(sizeof(struct sh_reader) <= 26 * 1024, "reader stack");
struct sh_out {
	u32 tx, rx[NRX], last, wl, first, mask, done[3], count[NRX], bytes[9];
	u32 frames[9], hi[9], start_id;
	struct report mark[9];
	/* Data comes only from a completed and byte-checked TDMA RX. */
	u32 rings[2][NRX], train[2], stalled[2], repeats[2], bad, token;
	/* CX3 consumption order of byte-verified S07 copies only. */
	u32 order[2][8], recorded[2];
};
struct sh_host { u32 addr, id, generation, n; };
struct sh_grant { u32 start, size, generation; };
enum sh_error { SH_REUSED = 32, SH_DENIED, SH_FORMAT, SH_SPLIT, SH_GROUP, SH_FULL };
_Static_assert(sizeof(struct sh_stats) <= 60, "one writer per report half");
_Static_assert(sizeof(struct sh_out) < 8192, "DTCM");

static inline u32 sh_delta(const struct sh_queue *q, u32 a, u32 b)
{
	return q->up ? (a - b) & 65535 : a - b;
}

/* Only for packet SRAM after acquiring ownership or completing DMA.
 * Never use these for registers or shared descriptors.
 * xtensa-gcc emits a MEMW per volatile access. Here transfer(), the
 * release of a slot and the producer/consumer handoff fence the whole
 * range. Keep one explicit fence after clearing a range. */
#ifdef __XTENSA__
static inline u32 sh_load(u32 p) { return *(const u32 *)p; }
static inline void sh_store(u32 p, u32 v) { *(u32 *)p = v; }
#else
#define sh_load rd
#define sh_store wr
#endif

static inline void sh_wipe(u32 p, u32 n)
{
	while (n >= 16) {
		sh_store(p, 0);
		sh_store(p + 4, 0);
		sh_store(p + 8, 0);
		sh_store(p + 12, 0);
		p += 16;
		n -= 16;
	}
	for (u32 i = 0; i < n; i += 4)
		sh_store(p + i, 0);
	memw();
}

static int sh_equal(u32 a, u32 b, u32 n)
{
	while (n >= 16) {
		if (sh_load(a) != sh_load(b) || sh_load(a + 4) != sh_load(b + 4) ||
		    sh_load(a + 8) != sh_load(b + 8) || sh_load(a + 12) != sh_load(b + 12))
			return 0;
		a += 16;
		b += 16;
		n -= 16;
	}
	for (u32 i = 0; i < n; i += 4)
		if (sh_load(a + i) != sh_load(b + i))
			return 0;
	return 1;
}

static inline u32 sh_fetch(const struct sh_reader *x, u32 src, u32 dst, u32 beats)
{
	return transfer(x->hp, src, dst, beats, x->start_id, x->start_id);
}

static u32 sh_init_queue(struct sh_reader *x, u32 k)
{
	struct sh_queue *q = &x->q[k];
	u32 id = x->r * 3 + k, h = SH_RING(id);
	u32 base = rd(h), n = rd(h + 4), w = SH_WED(x->r);
	u32 stride = k ? 16 : 32;

	if (!(x->mask & (1u << id)))
		return 0;
	if (rd(h + 8) != ~base || rd(h + 12) != ~n || base < 0x40000000u ||
	    (base & 15) || n < 2 || n > 4096 || (n & (n-1)) || base > 0u - n * stride)
		return START_ERROR;
	q->id = id;
	q->base = base;
	q->count = n;
	q->stride = stride;
	q->up = !k;
	q->regs = w + (k ? 0x600 + (k - 1) * 16 : 0x800);
	q->mib = w + (k ? 0x5a0 + (k - 1) * 4 : 0x810);
	return 0;
}

/* Use only a whitelisted WED V3 register window, never supplied MMIO. */
static int sh_cursor(struct sh_reader *x, struct sh_queue *q, struct sh_desc *d)
{
	u32 g = q->regs, ctl, before, consumer;

	if (!sh_enabled(x->mask))
		return STALE;
	ctl = rd(SH_WED(x->r) + 12);
	if ((ctl & (1u << 28)) || !(ctl & (1u << 25)) || rd(g) != q->base ||
	    (rd(g + 4) & 0xff0fffu) != (q->count & 4095))
		return BAD_INDEX;
	/* Reject MIB_RD_CLR before reading this counter, including after
	 * a WED reset. No write to CTRL or producer registers. */
	before = rd(q->mib);
	d->time = ccount();
	d->mib = sh_delta(q, before, 0);
	d->pos = rd(g + 8) & 4095;
	/* WED V3 uses the low 12 bits of DTX_IDX / DMA_IDX_MIRO for
	 * the next slot to consume. A pinned pool page does not keep
	 * an individual packet live after this cursor passes it. */
	consumer = rd(g + 12) & 4095;
	if (d->pos >= q->count || consumer >= q->count)
		return BAD_INDEX;
	d->live = (d->pos - consumer) & (q->count - 1);
	memw();
	if (rd(SH_WED(x->r) + 12) & (1u << 28))
		return BAD_INDEX;
	if (sh_delta(q, rd(q->mib), before) || d->pos != (rd(g + 8) & 4095))
		return SH_REUSED;
	return 0;
}

static void sh_advance(struct sh_queue *q, const struct sh_desc *d)
{
	u32 n = sh_delta(q, d->mib, q->prev);
	u32 mask = q->count - 1;

	/* A 16-bit counter can alias after an interrupted poll. */
	if (!q->valid || d->time - q->time >= SH_FRESH ||
	    ((q->pos + n) & mask) != d->pos || n > 32768) {
		q->st.resets += q->valid;
		q->st.overrun += q->st.pending;
		q->st.pending = 0;
		q->demand = 0;
	} else {
		q->st.produced += n;
		q->st.pending += n;
		if (q->st.pending > mask) {
			q->demand = 0;
			q->st.overrun += q->st.pending - mask;
			q->st.pending = mask;
		}
	}
	q->valid = 1;
	q->prev = d->mib;
	q->pos = d->pos;
	q->time = d->time;
}

static u32 sh_stable(struct sh_reader *x, struct sh_queue *q, struct sh_desc *d)
{
	struct sh_desc now;
	u32 gap = (d->idx - d->pos) & (q->count - 1);
	u32 ret = sh_fetch(x, q->base + d->idx * q->stride,
			   x->work + 32, q->stride >> 4);

	if (ret)
		return ret;
	ret = sh_cursor(x, q, &now);
	if (ret)
		return ret;
	u32 n = sh_delta(q, now.mib, d->mib);
	if (now.time - d->time >= SH_FRESH || n >= gap ||
	    ((now.pos - d->idx) & (q->count - 1)) > now.live ||
	    ((d->pos + n) & (q->count - 1)) != now.pos ||
	    !sh_equal(x->work, x->work + 32, q->stride))
		return SH_REUSED;
	/* A TX descriptor can contain up to 13 frames. Only a successful
	 * descriptor + cursor recheck advances this sample. Keep idx fixed:
	 * each advance reduces the remaining distance to slot reuse. */
	sh_advance(q, &now);
	d->pos = now.pos;
	d->mib = now.mib;
	d->time = now.time;
	return 0;
}

/* Sample the other WED queues during a copy without touching the
 * outstanding descriptor, grant, work buffers or retirement ticket. */
static u32 sh_peers(struct sh_reader *x, struct sh_queue *q)
{
	for (u32 k = 0; k < 3; ++k) {
		struct sh_queue *other = &x->q[k];
		struct sh_desc now;
		u32 ret;

		if (other == q || !other->count)
			continue;
		ret = sh_cursor(x, other, &now);
		if (ret == SH_REUSED)
			continue;
		if (ret)
			return ret;
		sh_advance(other, &now);
	}
	return 0;
}

/* Four grants per 4 KiB page. Payloads may start on a second page.
 * Header storage consists of 64 KiB compound allocations. No cross-pool
 * substitution. A stopped HPDMA job prevents acknowledgement of the
 * retirement ticket, keeping all its outstanding source pages pinned. */
static u32 sh_lookup(struct sh_reader *x, u32 a, u32 size, u32 kind, struct sh_grant *g)
{
	u32 page = kind == 3 ? (a & ~65535u) >> 12 : a >> 12;
	u32 dst = x->work + 64;

	if (a < 0x40000000u || !size || a > 0u - size || !sh_enabled(x->mask))
		return SH_DENIED;
	for (u32 i = 0; i < (kind == 3 ? 1u : 2u); ++i) {
		u32 p = page - i, table = rd(SH_TABLE(p >> 10));
		u32 ret;

		if (!table)
			continue;
		if ((table & 15) || table < 0x40000000u || table > 0xffff8000u)
			return SH_DENIED;
		ret = sh_fetch(x, table + (p & 1023) * 32, dst, 2);
		if (ret)
			return ret;
		for (u32 j = 0; j < 32; j += 8) {
			u32 tag = rd(dst + j), generation = rd(dst + j + 4);
			u32 base = (p << 12) | (tag & 4092), len = (tag >> 12) + 1;

			if (generation && (tag & 3) == kind && base <= a &&
			    len >= size && a - base <= len - size &&
			    (kind == 3 ? len == 65536 && !(base & 65535) : len <= 4096)) {
				g->start = base;
				g->size = len;
				g->generation = generation;
				return 0;
			}
		}
	}
	return SH_DENIED;
}

static u32 sh_confirm(struct sh_reader *x, u32 a, u32 bytes, u32 kind,
		      const struct sh_grant *g)
{
	struct sh_grant check;
	u32 ret = sh_lookup(x, a, bytes, kind, &check);

	if (ret)
		return ret;
	return check.start != g->start || check.size != g->size ||
	       check.generation != g->generation ? SH_REUSED : 0;
}

static void sh_report(struct sh_reader *x)
{
	for (u32 k = 0; k < 3; k++) {
		struct sh_queue *q = &x->q[k];

		if (q->count)
			sh_write_stats(SH_STAT(q->id), (const u32 *)&q->st,
				       sizeof(q->st) / sizeof(u32));
	}
}

static void sh_record(struct sh_stats *st, u32 ret)
{
	switch (ret) {
	case SH_REUSED: st->stale++; break;
	case SH_DENIED: st->denied++; break;
	case SH_FORMAT: st->unsupported++; break;
	case SH_SPLIT: st->split++; break;
	case SH_GROUP: st->group++; break;
	case SH_FULL: st->full++; break;
	}
}

/* Host and PAO descriptors merge at WPDMA. An address from a host
 * descriptor is only a key. Read address/length pairs exclusively from
 * the driver's pinned directory. Serial, MIB floor and the final
 * descriptor read guard token recycling across a producer lap. */
#define SH_HOST_DIR(i) (SHCTL + 0x800 + 4 * (i))
_Static_assert(SH_HOST_DIR(SH_HOST_IDS / 128) <= SH_STAT(0), "host directory");

static inline u32 sh_seen_generation(const struct sh_reader *x, u32 id)
{
	if (id < SH_PRIVATE_WORDS)
		return x->seen[id];
	return rd(SH_SPILL(x->r) + 4 * (id - SH_PRIVATE_WORDS));
}

static inline void sh_remember(struct sh_reader *x, u32 id, u32 generation)
{
	if (id < SH_PRIVATE_WORDS)
		x->seen[id] = generation;
	else
		wr(SH_SPILL(x->r) + 4 * (id - SH_PRIVATE_WORDS), generation);
}

static u32 sh_host_find(struct sh_reader *x, struct sh_queue *q, const struct sh_desc *d,
			struct sh_host *host)
{
	/* The host key preserves all 36 bits in a 32-bit word. Only the
	 * registered payload addresses, never the key, can reach HPDMA. */
	u32 key = d->addr | (rd(x->work + 12) & 15), h = x->work + 512;
	u32 id = (((key >> 4) ^ (key >> 13) ^ (key >> 22) ^
		   ((key & 15) << 7)) & 2047) * 4;
	u32 table = rd(SH_HOST_DIR(id >> 7));

	/* Match the host_key() address range. Zero retires an entry before
	 * its metadata is cleared. A high nibble still allows a zero low word. */
	if (!(key & 15) && key < 0x40000000u)
		return SH_DENIED;
	if (!table || table < 0x40000000u || (table & 15) || table > 0xffff8000u ||
	    !sh_enabled(x->mask))
		return SH_DENIED;
	for (u32 j = 0; j < 4; j++, id++) {
		u32 addr = table + ((id & 127) << 8);
		u32 ret = sh_fetch(x, addr, h, 1);
		if (ret)
			return ret;
		if (rd(h) != key)
			continue;
		ret = sh_fetch(x, addr, h, 12);
		if (ret)
			return ret;
		u32 generation = rd(h + 4), n = rd(h + 8);
		u32 floor = rd(h + 128 + 4 * q->id);
		u32 delta = d->mib - q->st.pending - floor;

		if (rd(h) != key || !generation || rd(h + 12) != ~generation ||
		    !n || n > 13 || !(rd(h + 124) & (1u << q->id)) ||
		    !delta || delta > q->count || sh_seen_generation(x, id) == generation)
			return SH_REUSED;
		ret = sh_fetch(x, addr, h + 256, 12);
		if (ret)
			return ret;
		if (!sh_equal(h, h + 256, 192))
			return SH_REUSED;
		host->addr = addr;
		host->id = id;
		host->generation = generation;
		host->n = n;
		return 0;
	}
	return SH_DENIED;
}

/* Drop the leading offset in private SRAM after both DMA reads agree.
 * The cluster permits aligned words only. Combine two adjacent words once
 * per output word, including the final partial word without overreading
 * the rounded HPDMA extent. For pad == 0 the verified TX buffer is ready. */
static inline __attribute__((always_inline)) void sh_shift_frame(u32 tx, u32 tmp, u32 pad, u32 len)
{
	u32 src = tmp + (pad & ~3u), tail = len & 3;
	u32 skip = pad & 3, shift = skip * 8;

	if (shift) {
		u32 low = sh_load(src), n = (len + skip - 1) >> 2, i;

		for (i = 0; i < n; ++i) {
			u32 high = sh_load(src + 4 + i * 4);

			sh_store(tx + i * 4, (low >> shift) | (high << (32 - shift)));
			low = high;
		}
		if (n * 4 < len)
			sh_store(tx + n * 4, low >> shift);
	} else if (pad) {
		for (u32 i = 0; i < len; i += 4)
			sh_store(tx + i, sh_load(src + i));
	}
	if (tail) {
		u32 last = tx + (len & ~3u);

		sh_store(last, sh_load(last) & ((1u << (tail * 8)) - 1));
	}
}

static void sh_align_frame(u32 tx, u32 tmp, u32 pad, u32 len, u32 size)
{
	/* Constant shifts avoid setting up the Xtensa shift register per word. */
	switch (pad & 3) {
	case 0: sh_shift_frame(tx, tmp, pad & ~3u, len); break;
	case 1: sh_shift_frame(tx, tmp, (pad & ~3u) | 1, len); break;
	case 2: sh_shift_frame(tx, tmp, (pad & ~3u) | 2, len); break;
	default: sh_shift_frame(tx, tmp, (pad & ~3u) | 3, len); break;
	}
	sh_wipe(tx + ((len + 3) & ~3u), size - ((len + 3) & ~3u));
}

/* Only the dedicated canary may run before SH_READY. Recheck the
 * session immediately before publication as well as on TX and RX. */
static int sh_live(u32 mask)
{
	u32 nonce = rd(SH_READY);

	return nonce && nonce == rd(SH_TEST) && sh_enabled(mask);
}

/* Detect accidental changes between the verified source copy and
 * consumption. Bind the exact byte count to the existing slot check
 * word. This is not authentication. Retain the independent byte-for-byte
 * check of TDMA RX against TX in sh_trip(). */
static u32 sh_check(u32 buf, u32 len, u32 id, u32 seq, u32 q, u32 phase)
{
	/* Non-overlapping fields for q < 9, phase < 3, len <= 1536. */
	u32 h = (id + ~seq) ^ ((q * 3u + phase) << 11 | len);

	for (u32 i = 0; i < len; i += 4) {
		u32 v = sh_load(buf + i);

		if (len - i < 4)
			v &= (1u << (8 * (len - i))) - 1;
		/* A rotation alone repeats after 32 words and misses
		 * transposed DMA beats 128 bytes apart. */
		h = (((h << 5) | (h >> 27)) ^ v) * 16777619u;
	}
	return h;
}

static u32 sh_offer(struct sh_reader *x, struct sh_queue *q, struct sh_desc *d,
		    u32 addr, u32 len, const struct sh_grant *hdr,
		    const struct sh_host *host)
{
	u32 pad = addr & 15, size = (len + pad + 15) & ~15u;
	u32 a = addr - pad, kind = q->up ? 1 : 2;
	u32 head = x->head, used = head - rd(RETIRED(x->r));
	u32 tx = SH_TX(x->r, head), slot = SH_QUEUE(x->r, head);
	u32 tmp = x->work + 2048, ret, phase;
	struct sh_grant g;

	if (used > SH_SLOTS)
		return BAD_INDEX;
	if (used == SH_SLOTS)
		return SH_FULL;
	if (len < 14 || len > BUFSZ)
		return SH_FORMAT;
	if (!host) {
		ret = sh_lookup(x, a, size, kind, &g);
		if (ret)
			return ret;
	} else if (a < 0x40000000u || a > 0u - size || !sh_enabled(x->mask)) {
		return SH_DENIED;
	}
	/* Read twice into packet SRAM. Only the independent copy can reach
	 * the TX owner. A reused slot never enters the published queue. */
	ret = sh_fetch(x, a, tmp, size >> 4);
	if (ret)
		return ret;
	ret = sh_fetch(x, a, tx, size >> 4);
	if (ret)
		return ret;
	if (host) {
		u32 h = x->work + 512;

		ret = sh_fetch(x, host->addr, h + 256, 12);
		if (!ret && !sh_equal(h, h + 256, 192))
			ret = SH_REUSED;
	} else {
		ret = sh_confirm(x, a, size, kind, &g);
	}
	if (!ret && hdr) {
		ret = sh_fetch(x, d->addr, x->work + 256, 8);
		if (!ret && !sh_equal(x->work + 128, x->work + 256, 128))
			ret = SH_REUSED;
		if (!ret)
			ret = sh_confirm(x, d->addr, 128, 3, hdr);
	}
	if (!ret)
		ret = sh_stable(x, q, d);
	if (ret == HP_STUCK || ret == HP_ERROR || ret == STALE)
		return ret;
	/* The consumer can return the payload while we compare two
	 * private SRAM copies. Close the source interval first. */
	if (!ret && !sh_equal(tmp, tx, size))
		ret = SH_REUSED;
	if (!ret && ((octet(tmp + pad) | octet(tmp + pad + 6)) & 1))
		ret = SH_GROUP;
	if (!ret && (!((be16(tmp + pad) | be16(tmp + pad + 2) | be16(tmp + pad + 4))) ||
	    !(be16(tmp + pad + 6) | be16(tmp + pad + 8) | be16(tmp + pad + 10))))
		ret = SH_FORMAT;
	if (ret) {
		sh_wipe(tx, size);
		return ret;
	}
	/* A large single frame can occupy a reader long enough to miss
	 * the 16-bit MIB window of its siblings. Take a cursor checkpoint
	 * before realignment. Never extend an unvalidated sample. */
	ret = sh_peers(x, q);
	if (ret) {
		sh_wipe(tx, size);
		return ret;
	}
	sh_align_frame(tx, tmp, pad, len, size);
	wr(slot, head);
	wr(slot + 4, q->id);
	wr(slot + 8, len);
	phase = rd(SH_PAUSED);
	wr(slot + 16, phase);
	wr(slot + 12, sh_check(tx, len, x->start_id, head, q->id, phase));
	memw();
	if (!sh_live(x->mask) || !session_matches(x->start_id, x->start_id)) {
		sh_wipe(tx, size);
		return STALE;
	}
	wr(PRODUCED(x->r), ++x->head);
	q->st.offered++;
	q->st.host += !!host;
	q->st.pao += !!hdr;
	return 0;
}

/* Keep polling WED and acknowledging retirements while CX3 makes
 * room for an entire descriptor. Never carry a token, grant, or
 * packet address across polls. Revalidate from scratch on retry. */
static int sh_defer(struct sh_reader *x, struct sh_queue *q, const struct sh_desc *d,
		    u32 need)
{
	u32 done = rd(RETIRED(x->r)), used = x->head - done;
	u32 turn = q->id + 1;

	/* Reserve the next available slots across polls. A competing
	 * single-frame queue must not starve a waiting aggregate. */
	if (used > SH_SLOTS || rd(SH_PAUSED) == 1 || rd(SH_DRAIN) ||
	    q->st.pending >= q->count / 2) {
		x->turn = 0;
		return 0;
	}
	if (!x->turn || done != x->retired) {
		x->retired = done;
		x->since = d->time;
	} else if (d->time - x->since >= SH_FRESH) {
		/* No retirement for a whole window. Account saturation
		 * instead of spinning on a stalled consumer. */
		return 0;
	}
	if (!x->turn || x->turn == turn) {
		if (SH_SLOTS - used >= need) {
			x->turn = 0;
			return 0;
		}
		x->turn = turn;
	}
	q->demand = need;
	return 1;
}

static u32 sh_host_down(struct sh_reader *x, struct sh_queue *q, struct sh_desc *d)
{
	struct sh_host host;
	u32 ret = sh_host_find(x, q, d, &host);

	if (ret)
		return ret;
	if (host.n > 1 && sh_defer(x, q, d, host.n)) {
		q->st.pending++;
		return 0;
	}
	/* Consume each submitted host token once. A missed frame must not
	 * be replayed just because its original descriptor remains valid. */
	sh_remember(x, host.id, host.generation);
	memw();
	for (u32 i = 0; i < host.n; ++i) {
		u32 p = x->work + 512 + 16 + 8 * i;

		if (i) {
			ret = sh_peers(x, q);
			if (ret)
				return ret;
		}
		ret = sh_offer(x, q, d, rd(p), rd(p + 4), 0, &host);
		if (ret && ret < SH_REUSED)
			return ret;
		if (ret == SH_REUSED) {
			q->st.stale += host.n - i;
			break;
		}
		sh_record(&q->st, ret);
	}
	return 0;
}

static u32 sh_down(struct sh_reader *x, struct sh_queue *q, struct sh_desc *d)
{
	struct sh_grant hdr;
	u32 h = x->work + 128, n, flags, counts, ret;

	/* MT7990 WPDMA TXDMAD, then HIF TXD v2.1 and TXP v2. */
	if ((d->ctrl & 0x7fff) || ((d->ctrl >> 16) & 0x3fff) != 128 ||
	    (rd(x->work + 12) & 0xfff0) || (d->addr & 15))
		return SH_FORMAT;
	/* Above 4 GiB, never try a truncated lookup against the PAO pool. */
	if (rd(x->work + 12) & 15)
		return sh_host_down(x, q, d);
	ret = sh_lookup(x, d->addr, 128, 3, &hdr);
	if (ret == SH_DENIED)
		return sh_host_down(x, q, d);
	if (ret)
		return ret;
	ret = sh_fetch(x, d->addr, h, 8);
	if (ret)
		return ret;
	flags = rd(h + 32);
	counts = rd(h + 36);
	n = (counts >> 16) & 31;
	if (((rd(h) >> 19) & 15) != 2 || (flags & 0x4e0) || !n || n > 13)
		return SH_FORMAT;
	if (n != ((counts >> 21) & 31) ||
	    ((rd(h + 124) >> 16) & ((1u << n) - 1)) != ((1u << n) - 1))
		return SH_SPLIT;
	if (n > 1 && sh_defer(x, q, d, n)) {
		q->st.pending++;
		return 0;
	}
	for (u32 i = 0; i < n; ++i) {
		u32 pair = h + 48 + (i / 2) * 12;
		u32 extent = (rd(pair + 4) >> ((i & 1) * 16)) & 0xffff;
		u32 addr = rd(pair + (i & 1) * 8);

		if (i) {
			ret = sh_peers(x, q);
			if (ret)
				return ret;
		}
		ret = (extent & 0xf000) ? SH_FORMAT : sh_offer(x, q, d, addr, extent, &hdr, 0);
		if (ret && ret < SH_REUSED)
			return ret;
		if (ret == SH_REUSED) {
			q->st.stale += n - i;
			break;
		}
		sh_record(&q->st, ret);
	}
	return 0;
}

static u32 sh_poll(struct sh_reader *x, struct sh_queue *q)
{
	struct sh_desc d;
	u32 ret = sh_cursor(x, q, &d);

	if (ret == SH_REUSED)
		return 0;
	if (ret)
		return ret;
	sh_advance(q, &d);
	/* Only the suffix between the hardware consumer and producer
	 * can still refer to a live original. Count earlier descriptors
	 * as missed without touching their headers or payloads. */
	if (q->st.pending > d.live) {
		q->st.stale += q->st.pending - d.live;
		q->st.pending = d.live;
		q->demand = 0;
	}
	if (!q->demand && x->turn == q->id + 1)
		x->turn = 0;
	if (!q->st.pending || sh_defer(x, q, &d, q->demand ? q->demand : 1))
		return 0;
	q->demand = 0;
	d.idx = (d.pos - q->st.pending) & (q->count - 1);
	q->st.pending--;
	ret = sh_fetch(x, q->base + d.idx * q->stride, x->work, q->stride >> 4);
	if (ret)
		return ret;
	d.addr = rd(x->work);
	d.ctrl = rd(x->work + 4);
	if (d.ctrl & D_DDONE)
		ret = SH_REUSED;
	else if (!(d.ctrl & D_LS0))
		ret = SH_SPLIT;
	else if (!q->up)
		ret = sh_down(x, q, &d);
	else if ((d.ctrl & 15) || ((rd(x->work + 16) >> 16) & 15) != 3)
		ret = SH_FORMAT;
	else
		ret = sh_offer(x, q, &d, d.addr, D_GETLEN(d.ctrl), 0, 0);
	if (ret && ret < SH_REUSED)
		return ret;
	sh_record(&q->st, ret);
	return 0;
}

static inline __attribute__((always_inline)) u32 sh_read_loop(u32 r, u32 mask, u32 id)
{
	struct sh_reader x;
	u32 paused = 0;

	for (u32 i = 0; i < sizeof(x) / 4; ++i)
		((volatile u32 *)&x)[i] = 0;
	x.r = r;
	x.mask = mask;
	x.start_id = id;
	x.hp = HP_CH(r);
	x.work = SH_WORK(r);
	sh_wipe(SH_SPILL(r), SH_SPILL_BYTES);
	x.wl = x.last = ccount();
	for (u32 k = 0; k < 3; ++k) {
		u32 ret = sh_init_queue(&x, k);
		if (ret)
			return ret;
	}
	memw();
	if (!session_matches(id, 0))
		return STALE;
	wr(READY(r), SHADOW_ABI);
	while (!rd(STOP)) {
		u32 ticket = rd(SH_TICKET);
		wdt_kick(r, &x.wl);
		/* Acknowledge *between* frames, after every source read has
		 * completed, including HIF and page-directory DMA. */
		if (!hp_idle(x.hp) || hp_error(x.hp))
			return HP_ERROR;
		memw();
		/* No ticket of a replacement session may be acknowledged. */
		if (!rd(SH_READY))
			continue;
		if (!session_matches(id, id))
			return STALE;
		if (ticket != rd(SH_ACK(r)))
			wr(SH_ACK(r), ticket);
		if (ccount() - x.last > 1000u * MHZ) {
			x.last = ccount();
			sh_report(&x);
			wr(PULSE(r), rd(PULSE(r)) + 1);
		}
		if (rd(SH_DRAIN)) {
			if (!paused) {
				sh_report(&x);
				memw();
				wr(SH_FROZEN(r), 1);
				paused = 1;
			}
			continue;
		}
		if (!sh_enabled(mask))
			return STALE;
		if (x.q[x.next].count) {
			u32 ret = sh_poll(&x, &x.q[x.next]);
			if (ret)
				return ret;
		}
		x.next = x.next == 2 ? 0 : x.next + 1;
	}
	sh_wipe(x.work, 4096);
	sh_wipe(SH_SPILL(r), SH_SPILL_BYTES);
	return 0;
}

static int sh_frame_equal(u32 a, u32 b, u32 n)
{
	u32 aligned = n & ~3u;

	if (!sh_equal(a, b, aligned))
		return 0;
	if (n == aligned)
		return 1;
	return !((rd(a + aligned) ^ rd(b + aligned)) & ((1u << (8 * (n & 3))) - 1));
}

/* CX3 is the sole TDMA owner. No descriptor supplied by WLAN or the
 * host can become a TX address. Keep exactly one transaction outstanding
 * so that an unrelated receive, a late completion or a duplicate is fatal.
 * The RX pool belongs to this image and never goes back to WDMA. */
static u32 sh_trip(struct sh_out *o, u32 r, u32 len, u32 *ring)
{
	u32 tx, d, flags, buf, next, start, hit, ret, td = TXRING + 32 * o->tx;
	u32 copy = SH_WORK(3);

	if (r < 3 && sh_live(o->mask))
		tx = SH_TX(r, o->done[r]);
	else if (r == 3 && len == LOOP_LEN && !rd(SH_READY))
		tx = SH_CANARY;
	else
		return INVALID_DESC;
	if (len < 14 || len > BUFSZ || !sh_enabled(o->mask) || !sh_geometry() ||
	    !session_matches(o->start_id, o->start_id) ||
	    rd(TX_CTX) != o->tx || rd(TX_DTX) != o->tx || !(rd(td + 4) & D_DDONE) ||
	    (rd(PSE_OQ_TDMA) & 0xfff))
		return TX_ERROR;
	for (u32 j = 0; j < NRX; j++) {
		u32 n = o->rx[j], p = descriptor(j, n);

		if (rd(RX_DRX(j)) != n || rd(RX_CRX(j)) != ((n - 1) % RXN) ||
		    rd(p) != packet(j, n) || rd(p + 4) != D_LEN(BUFSZ))
			return RX_ERROR;
	}
	wr(td, tx);
	for (u32 i = 8; i < 32; i += 4)
		wr(td + i, i == 16 ? 10u << 16 : 0);
	memw();
	wr(td + 4, D_LEN(len) | D_LS0);
	memw();
	if (!(r == 3 ? sh_enabled(o->mask) : sh_live(o->mask)) ||
	    rd(td) != tx || rd(td + 16) != 10u << 16 ||
	    rd(td + 4) != (D_LEN(len) | D_LS0) || rd(TX_CTX) != o->tx ||
	    !dma_owned(o->start_id))
		return TX_ERROR;
	next = (o->tx + 1) % TXN;
	wr(TX_CTX, next);
	start = ccount();
	for (;;) {
		if (rd(INT_STA) & (1u << 29))
			return TX_ERROR;
		hit = NRX;
		for (u32 j = 0; j < NRX; ++j) {
			u32 drx = rd(RX_DRX(j));
			if (drx == o->rx[j])
				continue;
			if (drx != (o->rx[j] + 1) % RXN || hit != NRX)
				return RX_ERROR;
			hit = j;
		}
		if (hit < NRX && rd(TX_DTX) == next && (rd(td + 4) & D_DDONE) &&
		    (rd(descriptor(hit, o->rx[hit]) + 4) & D_DDONE))
			break;
		if (ccount() - start > SH_FRESH)
			return TX_TIMEOUT;
	}
	memw();
	d = descriptor(hit, o->rx[hit]);
	buf = packet(hit, o->rx[hit]);
	flags = rd(d + 4);
	if ((flags & SH_DDONE) != SH_DDONE || D_GETLEN(flags) != len ||
	    (flags & 15) || rd(d) != buf || rd(td) != tx ||
	    rd(TX_CTX) != next || !sh_geometry())
		return RX_ERROR;
	ret = transfer(HP_CH(3), buf, copy, (len + 15) >> 4, o->start_id, o->start_id);
	if (ret)
		return ret;
	if (!sh_frame_equal(copy, tx, len))
		return INVALID_DESC;
	for (u32 j = 0; j < NRX; ++j) {
		u32 n = o->rx[j], p = descriptor(j, n);
		if (rd(RX_DRX(j)) != (n + (j == hit)) % RXN ||
		    rd(RX_CRX(j)) != ((n - 1) % RXN) ||
		    !!(rd(p + 4) & D_DDONE) != (j == hit))
			return RX_ERROR;
	}
	if (!(r == 3 ? sh_enabled(o->mask) : sh_live(o->mask)) ||
	    rd(d) != buf || rd(d + 4) != flags ||
	    rd(TX_DTX) != next || rd(TX_CTX) != next || !sh_geometry() ||
	    !session_matches(o->start_id, o->start_id))
		return RX_ERROR;
	/* No DMA write to DDR from our HPDMA channels. The host scrubs
	 * the reserved TDMA RX pool after fencing at shutdown. */
	for (u32 i = 8; i < 32; i += 4)
		wr(d + i, 0);
	memw();
	wr(d + 4, D_LEN(BUFSZ));
	memw();
	if (rd(d + 4) != D_LEN(BUFSZ) || !dma_owned(o->start_id))
		return RX_ERROR;
	wr(RX_CRX(hit), o->rx[hit]);
	memw();
	if (!session_matches(o->start_id, o->start_id))
		return STALE;
	o->rx[hit] = (o->rx[hit] + 1) % RXN;
	o->tx = next;
	*ring = hit;
	return 0;
}

static u32 sh_canary(struct sh_out *o)
{
	u32 nonce = rd(SH_TEST), hit, ret;

	if (!nonce || rd(SH_READY) || !sh_enabled(o->mask))
		return START_ERROR;
	for (u32 i = 0; i < LOOP_LEN; i += 4)
		wr(SH_CANARY + i, loop_word(i, nonce));
	memw();
	ret = sh_trip(o, 3, LOOP_LEN, &hit);
	if (ret)
		return ret;
	for (u32 i = 0; i < LOOP_LEN; i += 4)
		if (rd(SH_WORK(3) + i) != loop_word(i, nonce))
			return START_ERROR;
	sh_wipe(SH_CANARY, LOOP_LEN);
	sh_wipe(SH_WORK(3), LOOP_LEN);
	memw();
	wr(SH_CANARY_RING, hit);
	memw();
	wr(SH_READY, nonce);
	return 0;
}

_Static_assert(SH_RESULT + 37 * 4 <= SH_HOST_DIR(0), "ordered shadow report");

static void sh_output_report(struct sh_out *o)
{
	for (u32 q = 0; q < 9; ++q) {
		struct report *v = &o->mark[q];
		u32 fields[] = { o->frames[q], o->bytes[q], o->hi[q], v->up,
				 v->down, v->duplicate, v->corrupt };

		if (o->mask & (1u << q))
			sh_write_stats(SH_STAT(q) + 64, fields, 7);
	}
	/* One coherent snapshot across RX rings. Keep uplink and downlink
	 * separate so that a peer transfer can legitimately hit both. */
	u32 fields[36];
	for (u32 i = 0; i < NRX; ++i) {
		fields[i] = o->count[i];
		fields[4 + i] = o->rings[0][i];
		fields[8 + i] = o->rings[1][i];
	}
	fields[12] = o->stalled[0];
	fields[13] = o->stalled[1];
	fields[14] = o->repeats[0];
	fields[15] = o->repeats[1];
	fields[16] = o->bad;
	fields[17] = o->token;
	/* Publish both directions with the exact same sequence as the masks. */
	fields[18] = 0x3144524fu; /* ORD1 */
	fields[19] = o->start_id;
	for (u32 dir = 0; dir < 2; ++dir)
		for (u32 i = 0; i < 8; ++i)
			fields[20 + dir * 8 + i] = o->order[dir][i];
	sh_write_stats(SH_RESULT, fields, 36);
}

static void sh_seen(struct sh_out *o, u32 q, u32 len, u32 ring, u32 phase)
{
	struct report *v = &o->mark[q];
	u32 buf = SH_WORK(3), l2 = 14, type = rd(buf + 12) & 65535;
	u32 up = q == 0 || q == 3 || q == 6, dir = !up, bit;
	u32 previous = v->up | v->down, dup = v->duplicate, bad = v->corrupt;

	o->count[ring]++;
	o->frames[q]++;
	o->bytes[q] += len;
	o->hi[q] += o->bytes[q] < len;
	if (!v->token || len < MIN_FRAME)
		return;
	for (u32 i = 0; i < 2 && (type == 0x0081 || type == 0xa888); ++i) {
		l2 += 4;
		type = rd(buf + l2 - 2) & 65535;
	}
	observe(v, buf + l2, len - l2, type, up, !up);
	bit = (v->up | v->down) & ~previous;
	o->bad += v->corrupt - bad;
	o->repeats[dir] += v->duplicate - dup;
	if (bit) {
		if (o->train[dir] & bit) {
			o->repeats[dir]++;
		} else {
			u32 pos = o->recorded[dir], v = bit, ordinal = 1;

			if (pos >= 32 || (bit & (bit - 1))) {
				o->bad++;
				return;
			}
			/* One-based marker IDs leave zero as unpublished padding. */
			while (v >>= 1)
				++ordinal;
			o->order[dir][pos / 4] |= ordinal << (8 * (pos % 4));
			o->recorded[dir] = pos + 1;
		}
		o->train[dir] |= bit;
		o->rings[dir][ring] |= bit;
		if (phase == 1)
			o->stalled[dir] |= bit;
	}
}

static int sh_pending(struct sh_out *o, u32 r, u32 done, u32 q, u32 len, u32 phase, u32 check)
{
	u32 slot = SH_QUEUE(r, done), used = rd(PRODUCED(r)) - done;

	memw();
	return used && used <= SH_SLOTS && rd(RETIRED(r)) == done &&
	       rd(slot) == done && rd(slot + 4) == q && rd(slot + 8) == len &&
	       rd(slot + 12) == check && rd(slot + 16) == phase &&
	       sh_live(o->mask) && session_matches(o->start_id, o->start_id);
}

static u32 sh_consume(struct sh_out *o, u32 r)
{
	u32 done = o->done[r], slot = SH_QUEUE(r, done), q, len, ret, ring, phase;
	u32 used = rd(PRODUCED(r)) - done, check;

	if (!used)
		return 0;
	memw();
	q = rd(slot + 4);
	len = rd(slot + 8);
	phase = rd(slot + 16);
	if (used > SH_SLOTS || q < r * 3 || q >= r * 3 + 3 ||
	    !(o->mask & (1u << q)) || phase > 2 || len < 14 || len > BUFSZ)
		return INVALID_DESC;
	check = sh_check(SH_TX(r, done), len, o->start_id, done, q, phase);
	if (!sh_pending(o, r, done, q, len, phase, check))
		return INVALID_DESC;
	ret = sh_trip(o, r, len, &ring);
	if (ret)
		return ret;
	/* No positive receipt for an overwritten or revoked publication. */
	if (sh_check(SH_WORK(3), len, o->start_id, done, q, phase) != check ||
	    !sh_pending(o, r, done, q, len, phase, check))
		return STALE;
	sh_seen(o, q, len, ring, phase);
	sh_wipe(SH_WORK(3), (len + 15) & ~15u);
	sh_wipe(SH_TX(r, done), (len + 15) & ~15u);
	memw();
	if (!sh_pending(o, r, done, q, len, phase, check))
		return STALE;
	wr(RETIRED(r), ++o->done[r]);
	return 0;
}

static int sh_empty(struct sh_out *o)
{
	for (u32 r = 0; r < 3; r++)
		if (!rd(SH_FROZEN(r)) || rd(PRODUCED(r)) != o->done[r])
			return 0;
	memw();
	return 1;
}

/* Optional bounded S07 exercise affects only the consumer. A new
 * command can't extend it. Readers continue to account queue overflow
 * and grant retirement while CX3 has stopped issuing TDMA requests. */
static int sh_paused(struct sh_out *o, u32 now)
{
	if (rd(SH_PAUSE) != SH_STALL_MS || rd(SH_DRAIN))
		return 0;
	/* With an observation token, wait for sequence zero to complete
	 * TDMA and byte comparison. A busy lab can prepare endpoints
	 * before triggering the single bounded pause. */
	if (!rd(SH_PAUSED) && (o->token ? ((o->train[0] | o->train[1]) & 1) :
			       now - o->first >= 2000000u * MHZ)) {
		wr(SH_PAUSED, 1);
		memw();
		/* Reporting since the loop tick can take part of a slot.
		 * Start timing only once the pause is visible to the readers. */
		o->first = ccount();
		return 1;
	}
	if (rd(SH_PAUSED) != 1)
		return 0;
	if (now - o->first < SH_STALL_MS * 1000 * MHZ)
		return 1;
	wr(SH_PAUSED, 2);
	memw();
	return 0;
}

static u32 sh_output_loop(u32 mask, u32 id)
{
	struct sh_out o;
	u32 ret;

	for (u32 i = 0; i < sizeof(o) / 4; ++i)
		((volatile u32 *)&o)[i] = 0;
	o.mask = mask;
	o.start_id = id;
	o.wl = ccount();
	o.token = rd(COOKIE);
	for (u32 i = 0; i < 9; ++i)
		o.mark[i].token = o.token;
	memw();
	if (!session_matches(id, 0))
		return STALE;
	wr(READY(3), SHADOW_ABI);
	while (!rd(STOP) && rd(SH_BEGIN) != SHADOW_ABI)
		wdt_kick(3, &o.wl);
	if (!session_matches(id, id))
		return STALE;
	ret = sh_canary(&o);
	if (ret)
		return ret;
	o.first = o.last = ccount();
	while (!rd(STOP)) {
		u32 now = ccount();
		wdt_kick(3, &o.wl);
		if (!sh_enabled(mask) || !session_matches(id, id))
			return STALE;
		if (now - o.last >= 1000 * MHZ) {
			o.last = now;
			sh_output_report(&o);
			wr(PULSE(3), rd(PULSE(3)) + 1);
		}
		if (sh_paused(&o, now))
			continue;
		for (u32 r = 0; r < 3; ++r) {
			ret = sh_consume(&o, r);
			if (ret)
				return ret;
		}
		if (rd(SH_DRAIN) && sh_empty(&o)) {
			sh_output_report(&o);
			memw();
			wr(SH_DRAINED, 1);
			while (!rd(STOP))
				wdt_kick(3, &o.wl);
			break;
		}
	}
	return 0;
}
