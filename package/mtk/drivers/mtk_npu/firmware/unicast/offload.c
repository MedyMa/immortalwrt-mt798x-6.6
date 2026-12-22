// SPDX-License-Identifier: GPL-2.0-only
/* The DMA source is derived from the ring, never a pointer from a packet.
 * These channels belong exclusively to this cluster image. */
#include "unicast.h"
#include "flow.h"

struct counters {
	u32 rx, multicast, wired, copied, bytes_lo, bytes_hi;
	u32 from_wifi, to_wifi, peer, ipv4, ipv6, other, tagged;
	u32 fault, digest;
	struct report flow;
	struct classifier local;
};
_Static_assert(__builtin_offsetof(struct counters, flow) == 60, "stats ABI");

/* The exclusive image owns one fixed channel per core. These checks
 * can veto a stale job but cannot acquire a shared firmware channel. */
static inline u32 channel_status(u32 ch, u32 id, u32 owner)
{
	if (!session_matches(id, owner))
		return STALE;
	if (!hp_idle(ch))
		return HP_STUCK;
	if (hp_error(ch) || rd(ch + HP_CTRL) != HP_CTRL_VAL)
		return HP_ERROR;
	if (!hp_idle(ch))
		return HP_STUCK;
	return session_matches(id, owner) ? 0 : STALE;
}

/* The vendor HPDMA driver serializes START through completion even
 * for different physical channels. In this exclusive image use a
 * bounded four-party bakery gate in uncached control SRAM. Zero is
 * idle, ~0 is choosing. Each worker holds at most one ticket. Compare
 * the small outstanding set in serial order across unsigned wrap. */
static inline int hp_before(u32 a, u32 b)
{
	return (a - b) >> 31;
}

static u32 hp_enter(u32 r, u32 id, u32 owner, u32 *mine)
{
	u32 last = 0, start = ccount(), ticket;

	if (rd(STOP) || !session_matches(id, owner))
		return STALE;
	if (rd(HP_TICKET(r)))
		return HP_ERROR;
	wr(HP_TICKET(r), ~0u);
	memw();
	if (rd(HP_TICKET(r)) != ~0u)
		return HP_ERROR;
	for (u32 i = 0; i < NRX; ++i) {
		u32 n = rd(HP_TICKET(i));

		if (n && n != ~0u && (!last || hp_before(last, n)))
			last = n;
	}
	ticket = last == ~1u ? 1 : last + 1;
	if (!session_matches(id, owner))
		return STALE;
	wr(HP_TICKET(r), ticket);
	memw();
	for (u32 i = 0; i < NRX; ++i) {
		if (i == r)
			continue;
		for (;;) {
			u32 n = rd(HP_TICKET(i));

			if (!n || (n != ~0u && (hp_before(ticket, n) ||
			    (ticket == n && r < i))))
				break;
			if (rd(STOP) || !session_matches(id, owner))
				return STALE;
			if (ccount() - start > NRX * HP_WAIT)
				return HP_STUCK;
		}
	}
	memw();
	*mine = ticket;
	return 0;
}

/* START can clear before BUSY. Wait for both, then check AXI responses
 * before acknowledging. Do not clear or retry an in-flight job on timeout. */
static u32 transfer(u32 ch, u32 src, u32 dst, u32 beats, u32 id, u32 owner)
{
	u32 r = (ch - HP_CH(0)) >> 8;
	u32 start, ret, ticket;

	if (r >= NRX || ch != HP_CH(r) || !beats || beats > 0xffffu ||
	    ((src | dst) & 15u))
		return HP_ERROR;
	ret = channel_status(ch, id, owner);
	if (ret)
		return ret;
	ret = hp_enter(r, id, owner, &ticket);
	if (ret)
		return ret;
	/* Any fault keeps the gate closed until the fenced restart. */
	if (rd(HP_TICKET(r)) != ticket || rd(STOP))
		return STALE;
	ret = channel_status(ch, id, owner);
	if (ret)
		return ret;
	wr(ch + HP_SRC, src);
	wr(ch + HP_DST, dst);
	wr(ch + HP_NUM, beats);
	memw();
	/* NUM is the 16-bit field read and modified by the vendor driver. */
	if ((rd(ch + HP_NUM) & 0xffffu) != beats)
		return HP_ERROR;
	if (rd(HP_TICKET(r)) != ticket || rd(STOP))
		return STALE;
	ret = channel_status(ch, id, owner);
	if (ret)
		return ret;
	wr(ch + HP_START, HP_GO);
	memw();
	start = ccount();
	while (!hp_idle(ch))
		if (ccount() - start > HP_WAIT)
			return HP_STUCK;
	memw();
	ret = channel_status(ch, id, owner);
	if (ret)
		return ret;
	if (rd(HP_TICKET(r)) != ticket || !session_matches(id, owner))
		return STALE;
	wr(ch + HP_CLRIRQ, 1);
	memw();
	ret = channel_status(ch, id, owner);
	if (ret)
		return ret;
	if (rd(HP_TICKET(r)) != ticket || !session_matches(id, owner))
		return STALE;
	wr(HP_TICKET(r), 0);
	memw();
	return 0;
}

/* Consume the exact descriptor length. Last beat padding belongs to this
 * 2 KiB slot but is neither accounted nor included in the digest. Only
 * aggregate results escape the core. Wipe the complete aligned copy. */
static void consume(u32 buf, u32 len, u32 from, u32 to, struct counters *s)
{
	u32 i, word, type = rd(buf + 12) & 65535, h = s->digest ^ len;

	for (i = 0; i < 2 && (type == 0x0081 || type == 0xa888); ++i)
		type = rd(buf + 16 + i * 4) & 65535;
	if (s->flow.token && !s->local.limited && !s->local.pressure)
		observe(&s->flow, buf + 14 + 4 * i, len - (14 + 4 * i), type, from, to);
	classify(&s->local, &s->flow, buf, len, 14 + 4 * i, type, to);
	s->tagged += i != 0;
	s->ipv4 += type == 0x0008;
	s->ipv6 += type == 0xdd86;
	s->other += type != 0x0008 && type != 0xdd86;
	for (i = 0; i < ((len + 15) & ~15u); i += 4) {
		word = rd(buf + i);
		if (i < len) {
			if (len - i < 4)
				word &= (1u << ((len - i) * 8)) - 1;
			h = ((h << 5) | (h >> 27)) ^ word;
		}
		wr(buf + i, 0);
	}
	memw();
	s->digest = h;
	s->copied++;
	s->bytes_lo += len;
	s->bytes_hi += s->bytes_lo < len;
	s->from_wifi += from && !to;
	s->to_wifi += to && !from;
	s->peer += from && to;
}

/* Every completed slot is processed once. No sampling bit, UDP marker,
 * specific IP address, VLAN, transport protocol or multicast entry needed. */
static u32 receive(u32 ring, u32 seq, struct counters *s, u32 id)
{
	u32 d = descriptor(ring, seq), buf = packet(ring, seq);
	u32 ch = HP_CH(ring), dst = COPY(ring), w1 = rd(d + 4);
	u32 saved = RECEIVED(ring, seq);
	u32 w2, w4, len, from, to, ret;

	if (!(w1 & D_DDONE))
		return INVALID_DESC;
	memw();
	w2 = rd(d + 8);
	w4 = rd(d + 16);
	len = D_GETLEN(w1);
	if (!(w1 & D_LS0) || len < MIN_FRAME || len > BUFSZ || rd(d) != buf)
		return INVALID_DESC;
	if (!valid_port((w2 >> 8) & 15))
		return BAD_PORT;
	wr(saved, buf);
	wr(saved + 4, w1);
	wr(saved + 8, w2);
	wr(saved + 12, rd(d + 12));
	wr(saved + 16, w4);
	for (u32 i = 20; i < 32; i += 4)
		wr(saved + i, rd(d + i));
	from = (WD_PORTS >> ((w4 >> 16) & 15)) & 1;
	to = (WD_PORTS >> ((w2 >> 8) & 15)) & 1;
	if (!(from | to)) {
		if (!same_rx(d, saved))
			return STALE;
		s->rx++;
		s->wired++;
		return 0;
	}
	ret = transfer(ch, buf, dst, (len + 15) >> 4, id, id);
	if (ret)
		return ret;
	if (!same_rx(d, saved)) {
		/* HPDMA is idle. Discard the complete aligned scratch copy. */
		for (u32 i = 0; i < ((len + 15) & ~15u); i += 4)
			wr(dst + i, 0);
		memw();
		return STALE;
	}
	s->rx++;
	if (rd(dst) & 1) {
		for (u32 i = 0; i < ((len + 15) & ~15u); i += 4)
			wr(dst + i, 0);
		memw();
		s->multicast++;
		return 0;
	}
	consume(dst, len, from, to, s);
	return 0;
}

static void publish(u32 r, const struct counters *s)
{
	u32 base = STATS(r), gen = rd(base) + 1;
	const u32 *v = (const u32 *)s;

	if (gen >= 0xfffffffeu)
		gen = 1;
	wr(base, gen | 1);
	memw();
	for (u32 i = 0; i < 15 + REPORT_WORDS; ++i)
		wr(base + 4 + 4 * i, v[i]);
	memw();
	wr(base, (gen | 1) + 1);
}

/* TDMA is still disabled. Check the host's entire per-ring canary
 * through the real HPDMA channel before granting READY. */
static u32 check_path(u32 r, u32 id)
{
	u32 ret = transfer(HP_CH(r), packet(r, 0), COPY(r), BUFSZ / 16, id, 0);

	if (ret)
		return ret;
	for (u32 i = 0; i < BUFSZ; i += 4) {
		if (rd(COPY(r) + i) != (ABI ^ packet(r, 0) ^ i))
			ret = HP_ERROR;
		wr(COPY(r) + i, 0);
	}
	memw();
	return ret;
}

/* One slot only. The management core stops the engine instead of
 * recycling this buffer so the host can independently read the RX bytes. */
static u32 loop_receive(u32 r, u32 nonce, u32 id)
{
	u32 d = descriptor(r, 0), buf = packet(r, 0), dst = COPY(r);
	u32 w1 = rd(d + 4), w2, w4, ret;

	if ((w1 & (D_DDONE | D_LS0)) != (D_DDONE | D_LS0) ||
	    D_GETLEN(w1) != LOOP_LEN || rd(d) != buf)
		return INVALID_DESC;
	memw();
	w2 = rd(d + 8);
	w4 = rd(d + 16);
	ret = transfer(HP_CH(r), buf, dst, LOOP_LEN / 16, id, id);
	if (ret)
		return ret;
	for (u32 i = 0; i < LOOP_LEN; i += 4) {
		if (rd(dst + i) != loop_word(i, nonce))
			ret = RX_ERROR;
		wr(dst + i, 0);
	}
	memw();
	if (!stable(d, buf, w1, w2, w4))
		return STALE;
	return ret;
}

#include "shadow_rx.h"

void tops_main(void)
{
	u32 r = prid() & 3, wl = ccount(), head = 0, ch = HP_CH(r);
	u32 pulse, id, mode, fault;

	wr(WDT_RESTART(r), WDT_KEY);
	if (!to_host(r, 1, prid()))
		return;
	while (!rd(GO))
		wdt_kick(r, &wl);
	memw();
	/* Latch this boot locally. Equal shared words after a restart do not
	 * give an old worker permission to touch the new session. */
	id = rd(START_ID);
	mode = rd(GO);
	if ((mode != ABI && mode != SHADOW_ABI) || !session_matches(id, 0) ||
	    !valid_chunks(rd(CHUNK(0)), rd(CHUNK(1))) ||
	    !hp_idle(ch) || hp_error(ch) || !session_matches(id, 0))
		fault = START_ERROR;
	else {
		wr(ch + HP_CTRL, HP_CTRL_VAL);
		memw();
		if (rd(ch + HP_CTRL) != HP_CTRL_VAL)
			fault = HP_ERROR;
		else
			fault = check_path(r, id);
	}
	if (mode == SHADOW_ABI) {
		u32 mask = rd(SH_ACTIVE);

		if (!fault)
			fault = r == 3 ? sh_output_loop(mask, id) : sh_read_loop(r, mask, id);
		if (fault) {
			memw();
			wr(FAULT(r), fault);
		}
		for (;;)
			wdt_kick(r, &wl);
	}
	/* The dedicated flow classifier and the shadow reader are
	 * mutually exclusive. Reuse their stack space on each core. */
	struct counters s;

	for (u32 i = 0; i < sizeof(s) / 4; ++i)
		((volatile u32 *)&s)[i] = 0;
	s.fault = fault;
	for (u32 i = 0; i < 48; ++i)
		s.local.bank[i] = be32(RULES + i * 4);
	s.flow.token = rd(COOKIE);
	s.local.start = pulse = ccount();
	publish(r, &s);
	if (!s.fault) {
		memw();
		if (session_matches(id, 0))
			wr(READY(r), ABI);
		else
			s.fault = STALE;
	}
	if (rd(LOOP_NONCE) && !s.fault) {
		u32 nonce = rd(LOOP_NONCE);

		while (!rd(STOP) && !(rd(descriptor(r, 0) + 4) & D_DDONE))
			wdt_kick(r, &wl);
		if (!rd(STOP)) {
			s.fault = loop_receive(r, nonce, id);
			memw();
			wr(s.fault ? FAULT(r) : RECEIPT(r), s.fault ? s.fault : nonce);
		}
		for (;;)
			wdt_kick(r, &wl);
	}
	while (!s.fault && !rd(STOP)) {
		u32 outstanding = head - rd(RETIRED(r));

		wdt_kick(r, &wl);
		if (ccount() - pulse >= 1000 * MHZ) {
			pulse = ccount();
			window(&s.local, &s.flow, pulse);
			publish(r, &s);
			wr(PULSE(r), rd(PULSE(r)) + 1);
		}
		if (outstanding > RXN) {
			s.fault = BAD_INDEX;
			break;
		}
		if (outstanding == RXN || !(rd(descriptor(r, head) + 4) & D_DDONE))
			continue;
		u32 begin = ccount();
		if (outstanding + 1 > s.flow.depth)
			s.flow.depth = outstanding + 1;
		s.local.pressure = outstanding >= RXN * 3 / 4;
		s.fault = dma_owned(id) ? receive(r, head, &s, id) : STALE;
		if (!s.fault && !session_matches(id, id))
			s.fault = STALE;
		if (!s.fault) {
			memw();
			wr(PRODUCED(r), ++head);
		}
		u32 cost = ccount() - begin;
		s.local.busy += cost;
		if (cost > s.flow.peak)
			s.flow.peak = cost;
	}
	if (s.fault) {
		publish(r, &s);
		memw();
		wr(FAULT(r), s.fault);
	}
	for (;;)
		wdt_kick(r, &wl);
}
