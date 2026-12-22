// SPDX-License-Identifier: GPL-2.0-only
/* MT7988 single TX owner. Host ABI based on meehien/tops-aqm a0c4f8e.
 * This is an exclusive forwarding image with no AQM scheduling. Only
 * accept explicit mirror mode, never silently accept shaping or ECN. */
#define MGMT
#include "unicast.h"

struct state {
	u32 requested, active, started, fault, chunks[2];
	u32 submit[NRX], retire[NRX], sent, done, last, notified;
	u32 owner[TXN], pulse[NRX], checked, first, shadow;
	u32 session, canary_ring, start_id;
};

static void post(u32 r, u32 n)
{
	u32 d = descriptor(r, n);

	wr(d, packet(r, n));
	for (u32 i = 8; i < 32; i += 4)
		wr(d + i, 0);
	memw();
	wr(d + 4, D_LEN(BUFSZ));
}

/* Never use a pre-poll snapshot as a grant after a DMA wait. */
static u32 tdma_stop(u32 id)
{
	u32 err = 0;

	if (!dma_owned(id))
		return STALE;
	clrb(PREF_TX, PREF_EN);
	if (!dma_owned(id))
		return STALE;
	clrb(PREF_RX, PREF_EN);
	memw();
	err |= wait_clear(PREF_TX, PREF_BUSY, 10000);
	err |= wait_clear(PREF_RX, PREF_BUSY, 10000) << 1;
	err |= wait_clear(GLO_CFG, GLO_RX_BUSY, 10000) << 2;
	if (!dma_owned(id))
		return STALE;
	clrb(GLO_CFG, GLO_RX_EN);
	memw();
	err |= wait_clear(GLO_CFG, GLO_TX_BUSY, 10000) << 3;
	if (!dma_owned(id))
		return STALE;
	clrb(GLO_CFG, GLO_TX_EN);
	if (!dma_owned(id))
		return STALE;
	clrb(WRBK_TX, WRBK_EN);
	if (!dma_owned(id))
		return STALE;
	clrb(WRBK_RX, WRBK_EN);
	memw();
	err |= wait_clear(WRBK_TX, WRBK_BUSY, 10000) << 4;
	err |= wait_clear(WRBK_RX, WRBK_BUSY, 10000) << 5;
	if (!dma_owned(id))
		return STALE;
	clrb(GLO_CFG, 1u << 24);	/* LB_MODE */
	memw();
	return dma_owned(id) ? err : STALE;
}

/* A single direct PSE port 10 TX, following tops-aqm inject(). Never
 * steer PPE or resubmit RX. The TX slot was zeroed during ring setup. */
static u32 loop_once(u32 nonce, u32 id)
{
	u32 start, mask = 0;

	if (!dma_owned(id) || rd(TX_DTX) || rd(TX_CTX) || !(rd(TXRING + 4) & D_DDONE) ||
	    (rd(PSE_OQ_TDMA) & 0xfff))
		return START_ERROR;
	for (u32 r = 0; r < NRX; ++r)
		if (rd(RX_DRX(r)) || (rd(descriptor(r, 0) + 4) & D_DDONE))
			return START_ERROR;
	for (u32 i = 0; i < LOOP_LEN; i += 4)
		wr(LOOP_TX + i, loop_word(i, nonce));
	wr(TXRING, LOOP_TX);
	wr(TXRING + 16, 10u << 16);
	memw();
	wr(TXRING + 4, D_LEN(LOOP_LEN) | D_LS0);
	memw();
	if (!dma_owned(id))
		return STALE;
	wr(TX_CTX, 1);
	start = ccount();
	for (;;) {
		if (!dma_owned(id))
			return STALE;
		if (rd(INT_STA) & (1u << 29))
			return TX_ERROR;
		for (u32 r = 0; r < NRX; ++r) {
			if (rd(FAULT(r)) || rd(RX_DRX(r)) > 1)
				return RX_ERROR;
			if (rd(RECEIPT(r)) == nonce && rd(RX_DRX(r)) == 1)
				mask |= 1u << r;
		}
		if (mask && (rd(TXRING + 4) & D_DDONE) && rd(TX_DTX) == 1)
			break;
		if (ccount() - start > TIMEOUT)
			return TX_TIMEOUT;
	}
	return (mask & (mask - 1)) ? RX_ERROR : 0;
}

static u32 loopback(u32 nonce, u32 id)
{
	u32 ret = loop_once(nonce, id), mask = 0;

	wr(STOP, 1);
	memw();
	if (tdma_stop(id))
		return TX_ERROR;
	if (ret)
		return ret;
	/* Recheck after quiescence. Reject extra completions on any ring. */
	for (u32 r = 0; r < NRX; ++r) {
		u32 d = descriptor(r, 0), seen = rd(RECEIPT(r)) == nonce;

		if (rd(FAULT(r)) || rd(RX_DRX(r)) != seen ||
		    !!(rd(d + 4) & D_DDONE) != seen || rd(d) != packet(r, 0))
			return RX_ERROR;
		mask |= seen << r;
	}
	if (!mask || (mask & (mask - 1)) || (rd(INT_STA) & (1u << 29)))
		return RX_ERROR;
	wr(DTCM_WORD(73), nonce);
	wr(DTCM_WORD(74), mask);
	memw();
	return 0;
}

/* Ownership may change between the host's final poll and the mailbox
 * command. Never try to stop a foreign engine to make setup succeed. */
static int channels_quiet(void)
{
	if ((rd(GLO_CFG) & (GLO_TX_EN | GLO_RX_EN | GLO_TX_BUSY | GLO_RX_BUSY |
			    (1u << 24))) || (rd(PSE_OQ_TDMA) & 0xfff) ||
	    ((rd(PREF_TX) | rd(PREF_RX)) & (PREF_EN | PREF_BUSY)) ||
	    ((rd(WRBK_TX) | rd(WRBK_RX)) & (WRBK_EN | WRBK_BUSY)))
		return 0;
	for (u32 r = 0; r < NRX; ++r)
		if (!hp_idle(HP_CH(r)))
			return 0;
	return 1;
}

static int setup_available(void)
{
	u32 base = rd(TX_BASE);

	if (!channels_quiet())
		return 0;
	if (base) {
		if (!dedicated_rings() || rd(TX_CTX) >= TXN || rd(TX_DTX) >= TXN)
			return 0;
	} else if (rd(TX_CNT) == ~0u) {
		return 0;
	}
	for (u32 r = 0; r < NRX; ++r) {
		if (base) {
			if (rd(RX_CRX(r)) >= RXN || rd(RX_DRX(r)) >= RXN)
				return 0;
		} else if (rd(RX_BASE(r)) || rd(RX_CNT(r)) == ~0u) {
			return 0;
		}
	}
	return rd(TX_BASE) == base;
}

/* During a cold start the old counts need not be zero. Preserve the
 * snapshot of every unprogrammed ring and refuse a partial takeover.
 * A stopped warm layout must already be entirely dedicated. */
struct layout {
	u32 base[NRX + 1], count[NRX + 1];
};

static int program(struct layout *l, u32 id, u32 reg, u32 value)
{
	for (u32 i = 0; i <= NRX; i++) {
		u32 addr = i == NRX ? TX_BASE : RX_BASE(i);

		if (rd(addr) != l->base[i] || rd(addr + 4) != l->count[i])
			return 0;
		if (reg == addr)
			l->base[i] = value;
		if (reg == addr + 4)
			l->count[i] = value;
	}
	if (rd(STOP) || rd(GO) || !channels_quiet() || !session_matches(id, 0))
		return 0;
	wr(reg, value);
	memw();
	return rd(reg) == value;
}

static int program_rings(u32 id)
{
	struct layout l;
	u32 base = rd(TX_BASE);

	for (u32 i = 0; i <= NRX; i++) {
		u32 reg = i == NRX ? TX_BASE : RX_BASE(i);

		l.base[i] = rd(reg);
		l.count[i] = rd(reg + 4);
		if (base) {
			if (l.base[i] != (i == NRX ? TXRING : RXRING(i)) ||
			    l.count[i] != (i == NRX ? TXN : RXN))
				return 0;
		} else if (l.base[i] || l.count[i] == ~0u) {
			return 0;
		}
	}
	if (!program(&l, id, TX_BASE, TXRING) || !program(&l, id, TX_CNT, TXN) ||
	    !program(&l, id, TX_CTX, 0))
		return 0;
	for (u32 r = 0; r < NRX; ++r)
		if (!program(&l, id, RX_BASE(r), RXRING(r)) ||
		    !program(&l, id, RX_CNT(r), RXN) ||
		    !program(&l, id, RX_CRX(r), RXN - 1))
			return 0;
	return 1;
}

static int reset_bit(u32 id, u32 reg, u32 mask, int set)
{
	u32 old = rd(reg);

	if (old == ~0u || rd(STOP) || rd(GO) || !channels_quiet() ||
	    !dedicated_rings() || !session_matches(id, 0))
		return 0;
	wr(reg, set ? old | mask : old & ~mask);
	return 1;
}

static int tdma_reset(u32 id)
{
	u32 x;

	if (!reset_bit(id, PREF_TX_FIFO, 1, 1))
		return 0;
	if (!reset_bit(id, PREF_RX_FIFO0, 1 | (1u << 16), 1))
		return 0;
	if (!reset_bit(id, PREF_RX_FIFO1, 1 | (1u << 16), 1))
		return 0;
	memw();
	if (!reset_bit(id, PREF_TX_FIFO, 1, 0))
		return 0;
	if (!reset_bit(id, PREF_RX_FIFO0, 1 | (1u << 16), 0))
		return 0;
	if (!reset_bit(id, PREF_RX_FIFO1, 1 | (1u << 16), 0))
		return 0;
	if (!reset_bit(id, TX_XDMA_FIFO, XDMA_TX_CLR, 1))
		return 0;
	if (!reset_bit(id, RX_XDMA_FIFO, XDMA_RX_CLR, 1))
		return 0;
	memw();
	if (!reset_bit(id, TX_XDMA_FIFO, XDMA_TX_CLR, 0))
		return 0;
	if (!reset_bit(id, RX_XDMA_FIFO, XDMA_RX_CLR, 0))
		return 0;
	if (!reset_bit(id, WRBK_TX_FIFO, 1, 1))
		return 0;
	for (x = 0; x < NRX; x++)
		if (!reset_bit(id, WRBK_RX_FIFO(x), 1, 1))
			return 0;
	memw();
	if (!reset_bit(id, WRBK_TX_FIFO, 1, 0))
		return 0;
	for (x = 0; x < NRX; x++)
		if (!reset_bit(id, WRBK_RX_FIFO(x), 1, 0))
			return 0;
	if (!reset_bit(id, RST_IDX, 1u | (0xfu << 16), 1))
		return 0;
	memw();
	if (!reset_bit(id, PREF_SIDX, SIDX_CLR, 1))
		return 0;
	memw();
	if (!reset_bit(id, PREF_SIDX, SIDX_CLR, 0))
		return 0;
	if (!reset_bit(id, WRBK_SIDX, SIDX_CLR, 1))
		return 0;
	memw();
	if (!reset_bit(id, WRBK_SIDX, SIDX_CLR, 0))
		return 0;
	memw();
	return 1;
}

static int enable_step(u32 id, u32 reg, u32 keep, u32 set)
{
	/* INT_STA is write-one-to-clear, all others require a valid read. */
	u32 old = keep ? rd(reg) : 0;

	if (old == ~0u || rd(STOP) || !dma_owned(id))
		return 0;
	wr(reg, (old & keep) | set);
	memw();
	return 1;
}

static int initial_rings(void)
{
	if (!dedicated_rings() || rd(TX_CTX) || rd(TX_DTX))
		return 0;
	for (u32 r = 0; r < NRX; ++r)
		if (rd(RX_CRX(r)) != RXN - 1 || rd(RX_DRX(r)))
			return 0;
	return 1;
}

static u32 setup(struct state *m, u32 nonce)
{
	u32 now, id = rd(START_ID);

	if (!id || id == ~0u || rd(DMA_OWNER) || m->started || !m->requested ||
	    !valid_chunks(m->chunks[0], m->chunks[1]))
		return START_ERROR;
	if (!setup_available())
		return START_ERROR;
	memw();
	if (!setup_available())
		return START_ERROR;
	m->started = 1;
	for (u32 i = 0; i < 2; ++i)
		wr(CHUNK(i), m->chunks[i]);
	for (u32 r = 0; r < NRX; ++r) {
		wr(RECEIPT(r), 0);
		wr(HP_TICKET(r), 0);
		memw();
		if (rd(HP_TICKET(r)))
			return START_ERROR;
		wr(READY(r), 0);
		wr(PULSE(r), 0);
		wr(FAULT(r), 0);
		wr(PRODUCED(r), 0);
		wr(RETIRED(r), 0);
		wr(STATS(r), 0);
		for (u32 j = 0; j < RXN; ++j)
			post(r, j);
	}
	for (u32 j = 0; j < TXN; ++j) {
		for (u32 i = 0; i < 32; i += 4)
			wr(TXRING + j * 32 + i, i == 4 ? D_DDONE : 0);
	}
	memw();
	/* Filling 384 descriptors takes time. Revalidate before NETSYS. */
	if (!setup_available() || rd(START_ID) != id || rd(DMA_OWNER))
		return START_ERROR;
	if (!program_rings(id) || !tdma_reset(id))
		return START_ERROR;
	/* Check actual ownership before enabling even a single DMA channel. */
	if (!initial_rings() || rd(STOP) || rd(GO) || !session_matches(id, 0))
		return START_ERROR;
	wr(LOOP_NONCE, nonce);
	memw();
	if (m->shadow) {
		if (rd(GO) || rd(SH_READY) || rd(SH_BEGIN) || rd(SH_DRAIN) ||
		    rd(SH_DRAINED) || (rd(PSE_OQ_TDMA) & 0xfff))
			return START_ERROR;
		m->session = ccount() | 1;
		wr(SH_TEST, m->session);
		wr(SH_CANARY_RING, NRX);
		memw();
	}
	if (rd(STOP) || rd(GO) || !session_matches(id, 0))
		return START_ERROR;
	wr(GO, m->shadow ? SHADOW_ABI : ABI);
	memw();
	now = ccount();
	for (u32 r = 0; r < NRX; ++r) {
		while (rd(READY(r)) != (m->shadow ? SHADOW_ABI : ABI))
			if (rd(FAULT(r)) || ccount() - now > TIMEOUT)
				return START_ERROR;
	}
	/* READY may take up to TIMEOUT. Check again before authorising
	 * host teardown or enabling DMA, even on a previously warm ring. */
	memw();
	if (!setup_available() || !initial_rings() || rd(START_ID) != id ||
	    rd(DMA_OWNER) || rd(STOP))
		return START_ERROR;
	for (u32 r = 0; r < NRX; ++r)
		if (rd(FAULT(r)))
			return START_ERROR;
	m->start_id = id;
	wr(DMA_OWNER, id);
	memw();
	if (!enable_step(id, WRBK_TX, 0xfff03fffu, 1u << 14) ||
	    !enable_step(id, WRBK_RX, 0xfff03fffu, 1u << 14) ||
	    !enable_step(id, INT_STA, 0, ~0u) ||
	    !enable_step(id, PREF_TX, ~0u, PREF_EN) ||
	    !enable_step(id, PREF_RX, ~0u, PREF_EN) ||
	    !enable_step(id, GLO_CFG, ~0u, GLO_TX_EN | GLO_RX_EN) ||
	    !enable_step(id, WRBK_TX, ~0u, WRBK_EN) ||
	    !enable_step(id, WRBK_RX, ~0u, WRBK_EN))
		return START_ERROR;
	if (!dma_owned(id) ||
	    (rd(GLO_CFG) & (GLO_TX_EN | GLO_RX_EN | (1u << 24))) != (GLO_TX_EN | GLO_RX_EN) ||
	    !(rd(PREF_TX) & rd(PREF_RX) & PREF_EN) || !(rd(WRBK_TX) & rd(WRBK_RX) & WRBK_EN))
		return START_ERROR;
	if (nonce)
		return loopback(nonce, id);
	if (m->shadow) {
		now = ccount();
		wr(SH_BEGIN, SHADOW_ABI);
		memw();
		while (rd(SH_READY) != m->session) {
			for (u32 r = 0; r < NRX; ++r)
				if (rd(FAULT(r)))
					return rd(FAULT(r));
			if (ccount() - now > TIMEOUT || !sh_enabled(m->shadow))
				return START_ERROR;
		}
		memw();
		m->canary_ring = rd(SH_CANARY_RING);
		if (m->canary_ring >= NRX || rd(SH_TEST) != m->session ||
		    !sh_geometry() || !dma_owned(id))
			return START_ERROR;
		wr(DTCM_WORD(75), SHADOW_ABI);
		memw();
	}
	if (!dma_owned(id))
		return START_ERROR;
	m->active = 1;
	m->checked = ccount();
	m->last = ccount();
	return to_host(0, MSG_TOPS_LIVE, 0) ? 0 : START_ERROR;
}

/* Hand the original directly to CDM6 -> QDMA. Never enqueue the scratch
 * address. Preserve the PSE destination, QID and Wi-Fi info per the R4
 * TX owner in tops-aqm. A write-back DONE bit must never enter TX. */
static u32 submit(struct state *m, u32 r)
{
	u32 seq = m->submit[r], d = RECEIVED(r, seq);
	u32 slot = m->sent % TXN, t = TXRING + 32 * slot;
	u32 w1 = rd(d + 4), w2 = rd(d + 8), port = (w2 >> 8) & 15;
	u32 len = D_GETLEN(w1), buf = packet(r, seq);

	if (!same_rx(descriptor(r, seq), d) || !dma_owned(m->start_id))
		return STALE;
	if ((w1 & (D_DDONE | D_LS0)) != (D_DDONE | D_LS0) ||
	    len < MIN_FRAME || len > BUFSZ || rd(d) != buf ||
	    !(rd(t + 4) & D_DDONE) || !valid_port(port))
		return INVALID_DESC;
	wr(t, buf);
	wr(t + 8, 5u << 24);
	wr(t + 12, rd(d + 12) & 0xf00);
	if ((WD_PORTS | 2u) & (1u << port)) {
		wr(t + 16, (port << 16) | ((w2 & 255) << 8));
		wr(t + 20, rd(d + 20));
		wr(t + 24, rd(d + 24));
		wr(t + 28, rd(d + 28) & ~D_DDONE);
	} else {
		wr(t + 16, port << 16);
		wr(t + 20, 0);
		wr(t + 24, 0);
		wr(t + 28, 0);
	}
	m->owner[slot] = r;
	memw();
	wr(t + 4, D_LEN(len) | D_LS0);
	memw();
	if (!dma_owned(m->start_id))
		return STALE;
	m->submit[r]++;
	if (m->sent++ == m->done)
		m->last = ccount();
	memw();
	wr(TX_CTX, m->sent % TXN);
	memw();
	return session_matches(m->start_id, m->start_id) ? 0 : STALE;
}

static u32 forward(struct state *m)
{
	if (!session_matches(m->start_id, m->start_id))
		return STALE;
	if (ccount() - m->checked > TIMEOUT / 2) {
		if (!dma_owned(m->start_id))
			return STALE;
		m->checked = ccount();
		for (u32 r = 0; r < NRX; ++r) {
			u32 pulse = rd(PULSE(r));

			if (pulse == m->pulse[r])
				return RX_ERROR;
			m->pulse[r] = pulse;
		}
	}
	if ((rd(INT_STA) & (1u << 29)) || m->sent - m->done >= TXN)
		return TX_ERROR;
	while (m->done != m->sent) {
		u32 slot = m->done % TXN, r = m->owner[slot], t = TXRING + 32 * slot;

		if (!(rd(t + 4) & D_DDONE)) {
			if (ccount() - m->last > TIMEOUT)
				return TX_TIMEOUT;
			break;
		}
		memw();
		if (r >= NRX || m->submit[r] == m->retire[r] ||
		    rd(t) != packet(r, m->retire[r]))
			return BAD_INDEX;
		if (!same_rx(descriptor(r, m->retire[r]), RECEIVED(r, m->retire[r])))
			return STALE;
		if (!dma_owned(m->start_id))
			return STALE;
		post(r, m->retire[r]);
		memw();
		if (!dma_owned(m->start_id))
			return STALE;
		wr(RX_CRX(r), m->retire[r] % RXN);
		memw();
		if (!session_matches(m->start_id, m->start_id))
			return STALE;
		wr(RETIRED(r), ++m->retire[r]);
		m->done++;
		m->last = ccount();
	}
	/* Rotate the first service opportunity; preserve per-ring FIFO,
	 * QID and all existing HNAT policy decisions. */
	for (u32 step = 0; step < NRX; ++step) {
		u32 r = (step + m->first) % NRX;
		u32 count = rd(PRODUCED(r));

		memw();
		if (rd(FAULT(r)))
			return RX_ERROR;
		if (count - m->retire[r] > RXN || count - m->submit[r] > RXN)
			return BAD_INDEX;
		if (count != m->submit[r]) {
			u32 ret = submit(m, r);

			if (ret)
				return ret;
		}
	}
	m->first = (m->first + 1) % NRX;
	return 0;
}

/* Host reads the management DTCM through the platform mapping. Words
 * 126/127 are reserved for the host heartbeat and recovery counter. */
static u32 status(struct state *m)
{
	u32 tmp[NRX][16 + REPORT_WORDS], gen;

	for (u32 r = 0; r < NRX; ++r) {
		u32 base = STATS(r);

		gen = rd(base);
		memw();
		if (!gen || (gen & 1))
			return 0x10;
		for (u32 i = 1; i < 16 + REPORT_WORDS; ++i)
			tmp[r][i] = rd(base + i * 4);
		memw();
		if (rd(base) != gen)
			return 0x10;
		tmp[r][0] = gen;
	}
	gen = rd(DTCM_WORD(1)) | 1;
	if (gen == 0xffffffffu)
		gen = 1;
	wr(DTCM_WORD(1), gen);
	memw();
	wr(DTCM_WORD(0), ABI);
	wr(DTCM_WORD(2), m->active);
	wr(DTCM_WORD(3), m->fault);
	wr(DTCM_WORD(4), m->sent);
	wr(DTCM_WORD(5), m->done);
	wr(DTCM_WORD(6), REPORT_ABI);
	for (u32 r = 0; r < NRX; ++r) {
		for (u32 i = 0; i < 16; ++i)
			wr(DTCM_WORD(8 + 16 * r + i), tmp[r][i]);
		for (u32 i = 0; i < REPORT_WORDS; ++i)
			wr(DTCM_WORD(REPORT_BASE(r) + i), tmp[r][16 + i]);
	}
	memw();
	wr(DTCM_WORD(72), gen + 1);
	memw();
	wr(DTCM_WORD(1), gen + 1);
	return 0;
}

/* Steering has already been withdrawn by the host. Require an empty
 * PSE queue, no outstanding TX and no occupied RX slot for 10 ms. */
static u32 drain(struct state *m)
{
	u32 start = ccount(), quiet = start, kick = start;

	for (;;) {
		u32 ret = forward(m);
		u32 busy = (rd(PSE_OQ_TDMA) & 0xfff) || m->sent != m->done;

		if (ret)
			return ret;
		wdt_kick(4, &kick);
		for (u32 r = 0; r < NRX; r++)
			busy |= rd(PRODUCED(r)) != m->retire[r] ||
				(rd(descriptor(r, m->retire[r]) + 4) & D_DDONE);
		if (busy)
			quiet = ccount();
		if (ccount() - quiet > 10000u * MHZ)
			break;
		if (ccount() - start > 2 * TIMEOUT)
			return TX_TIMEOUT;
	}
	wr(STOP, 1);
	memw();
	m->active = 0;
	return tdma_stop(m->start_id) ? TX_ERROR : 0;
}

/* Only the owner handles RX_CRX/TX_CTX. Do not enter the ordinary
 * forward or drain loops while the observer owns private traffic. */
static u32 sh_health(struct state *m)
{
	u32 now = ccount();

	if (!sh_enabled(m->shadow) || !sh_geometry() ||
	    !session_matches(m->start_id, m->start_id) ||
	    rd(SH_READY) != m->session || rd(SH_TEST) != m->session)
		return STALE;
	for (u32 r = 0; r < NRX; ++r)
		if (rd(FAULT(r)))
			return rd(FAULT(r));
	if (now - m->checked >= TIMEOUT / 2) {
		for (u32 r = 0; r < NRX; ++r) {
			u32 p = rd(PULSE(r));
			if (p == m->pulse[r])
				return STALE;
			m->pulse[r] = p;
		}
		m->checked = now;
	}
	return 0;
}

/* CX3 publishes one final report before acknowledging SH_DRAIN. The
 * canary is deliberately excluded from its counters. Include it once
 * when checking hardware cursors, including after any counter wrap. */
static u32 sh_final_state(const struct state *m, int stopped, u32 seq)
{
	u32 copies = 0, received = 0;
	u32 active = GLO_TX_EN | GLO_RX_EN;
	u32 mask = active | (1u << 24);

	if (stopped) {
		mask |= GLO_TX_BUSY | GLO_RX_BUSY;
		if (((rd(PREF_TX) | rd(PREF_RX)) & (PREF_EN | PREF_BUSY)) ||
		    ((rd(WRBK_TX) | rd(WRBK_RX)) & (WRBK_EN | WRBK_BUSY)))
			return TX_ERROR;
	}
	if (!dma_owned(m->start_id) || (rd(GLO_CFG) & mask) != (stopped ? 0u : active) ||
	    (rd(INT_STA) & (1u << 29)) || (rd(PSE_OQ_TDMA) & 0xfff) ||
	    rd(TX_BASE) != TXRING || rd(TX_CNT) != TXN)
		return TX_ERROR;
	if ((seq & 1) || !seq || rd(SH_DRAINED) != 1 || rd(SH_DRAIN) != 1 ||
	    rd(SH_TEST) != m->session || rd(SH_READY) != m->session ||
	    rd(SH_CANARY_RING) != m->canary_ring || rd(SH_ACTIVE) != m->shadow ||
	    rd(GO) != SHADOW_ABI || rd(STOP) != (u32)stopped ||
	    rd(CHUNK(0)) != m->chunks[0] || rd(CHUNK(1)) != m->chunks[1])
		return STALE;
	memw();
	for (u32 r = 0; r < NRX; ++r) {
		u32 count = rd(SH_RESULT + 4 + 4 * r);
		u32 next = (count + (r == m->canary_ring)) % RXN;

		if (rd(FAULT(r)) || !hp_idle(HP_CH(r)) || hp_error(HP_CH(r)))
			return RX_ERROR;
		if (r < 3) {
			u32 n = rd(RETIRED(r));

			if (rd(SH_FROZEN(r)) != 1 || rd(PRODUCED(r)) != n)
				return RX_ERROR;
			copies += n;
		}
		if (rd(RX_BASE(r)) != RXRING(r) || rd(RX_CNT(r)) != RXN ||
		    rd(RX_DRX(r)) != next || rd(RX_CRX(r)) != (next - 1) % RXN)
			return RX_ERROR;
		received += count;
	}
	if (received != copies || rd(TX_CTX) != (copies + 1) % TXN ||
	    rd(TX_DTX) != (copies + 1) % TXN)
		return TX_ERROR;
	memw();
	return rd(SH_RESULT) == seq ? 0 : STALE;
}

static u32 sh_descriptors(void)
{
	/* The producer index can wrap. A late writeback or an unretired
	 * descriptor anywhere in a ring must still fail the drain. */
	for (u32 r = 0; r < NRX; ++r)
		for (u32 n = 0; n < RXN; ++n) {
			u32 d = descriptor(r, n);
			if (rd(d) != packet(r, n) || rd(d + 4) != D_LEN(BUFSZ))
				return RX_ERROR;
		}
	for (u32 i = 0; i < TXN; ++i)
		if (!(rd(TXRING + 32 * i + 4) & D_DDONE))
			return TX_ERROR;
	return 0;
}

static u32 sh_drain(struct state *m)
{
	u32 start = ccount(), kick = start, ret, seq;

	if (!sh_enabled(m->shadow) || !sh_geometry() || rd(SH_DRAIN) ||
	    rd(SH_DRAINED) || rd(SH_TEST) != m->session || rd(SH_READY) != m->session)
		return STALE;
	for (u32 r = 0; r < 3; ++r)
		if (rd(SH_FROZEN(r)))
			return STALE;
	wr(SH_DRAIN, 1);
	memw();
	while (!rd(SH_DRAINED)) {
		for (u32 r = 0; r < NRX; ++r)
			if (rd(FAULT(r)))
				return rd(FAULT(r));
		if (ccount() - start > TIMEOUT || !sh_enabled(m->shadow))
			return TX_TIMEOUT;
		wdt_kick(4, &kick);
	}
	/* An acknowledgement may arrive only after the deadline. */
	if (ccount() - start > TIMEOUT)
		return TX_TIMEOUT;
	memw();
	seq = rd(SH_RESULT);
	ret = sh_final_state(m, 0, seq);
	if (ret)
		return ret;
	wr(STOP, 1);
	memw();
	m->active = 0;
	if (tdma_stop(m->start_id))
		return TX_ERROR;
	memw();
	ret = sh_final_state(m, 1, seq);
	if (ret)
		return ret;
	ret = sh_descriptors();
	if (ret)
		return ret;
	/* Recheck the engines and the same snapshot after the SRAM walk. */
	memw();
	ret = sh_final_state(m, 1, seq);
	if (ret)
		return ret;
	wr(DTCM_WORD(75), 0);
	memw();
	return 0;
}

static u32 command(struct state *m, u32 cmd, u32 arg)
{
	if (cmd == 0x21 && m->active && !m->fault) {
		if (!dma_owned(m->start_id))
			m->fault = STALE;
		else
			m->fault = m->shadow ? sh_drain(m) : drain(m);
		return m->fault;
	}
	if (cmd == 0x22 && m->started && !m->shadow)
		return status(m);
	if (m->started || m->fault)
		return 0x10;
	switch (cmd) {
	case 0x16:
		m->requested = arg == ABI;
		return m->requested ? 0 : 0x11;
	case 0x1c:
		m->chunks[arg & 1] = arg & ~1u;
		return 0;
	case 0x24:
		if (arg != SHADOW_ABI || !rd(SH_ACTIVE) ||
		    (rd(SH_ACTIVE) & ~SH_ACTIVE_MASK))
			return 0x11;
		m->shadow = rd(SH_ACTIVE);
		if (!m->shadow)
			return 0x11;
		m->fault = setup(m, 0);
		return m->fault;
	case 0x20:
	case 0x23:
		if ((cmd == 0x23) != !!arg)
			return 0x11;
		m->fault = setup(m, arg);
		return m->fault;
	default: return 0xffff;
	}
}

void tops_main(void)
{
	struct state m;
	u32 wl = ccount(), last = wl;

	for (u32 i = 0; i < sizeof(m) / 4; ++i)
		((volatile u32 *)&m)[i] = 0;
	wr(WDT_RESTART(4), WDT_KEY);
	wr(GO, 0);
	wr(STOP, 0);
	for (u32 i = 0; i < 128; ++i)
		wr(DTCM_WORD(i), 0);
	memw();
	if (!to_host(0, 1, prid()))
		return;
	for (;;) {
		wdt_kick(4, &wl);
		if (ccount() - last >= 1000 * MHZ) {
			last = ccount();
			wr(HB, rd(HB) + 1);
		}
		if (m.active && !m.fault)
			m.fault = m.shadow ? sh_health(&m) : forward(&m);
		if (m.fault && !m.notified) {
			m.active = 0;
			wr(STOP, 1);
			memw();
			m.notified = to_host(0, MSG_TOPS_STOP, 1);
			/* Lost control channel: let the host watchdog fence us. */
			if (!m.notified)
				return;
		}
		if (rd(FROM_AP_SET)) {
			u32 cmd = rd(FROM_AP_MSG + 4), arg = rd(FROM_AP_MSG + 8), ret;

			wr(FROM_AP_CLR, 0xffffffffu);
			memw();
			ret = command(&m, cmd, arg);
			if (!to_host(0, 0x300 + (cmd & 255), ret))
				return;
		}
	}
}
