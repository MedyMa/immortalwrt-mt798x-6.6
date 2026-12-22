// SPDX-License-Identifier: GPL-2.0-only
/* MT7988 exclusive TOPS image. One offload core per TDMA RX ring.
 * Management owns TX and CRX during inline forwarding. CX3 alone owns
 * the private TX and CRX in isolated shadow mode. During forwarding the original
 * RX slot stays owned until its corresponding TX has actually completed.
 * The copy lives only in packet SRAM and can never be a TX address.
 */
#include "platform.h"

/* TX ends at 0x09816000. Keep the control bank below the vendor
 * RX descriptors, and scratch outside all four vendor RX pools.
 * The cores, mailbox, HPDMA and TDMA registers remain exclusive. */
#define CTL             0x09816000u
#define GO              CTL
#define STOP            (CTL + 0x40)
#define CHUNK(n)        (CTL + 0x80 + 4 * (n))
#define LOOP_NONCE      (CTL + 0xc0)
#define RECEIPT(r)      (CTL + 0x600 + 64 * (r))
#define LOOP_TX         0x097a4000u
#define LOOP_LEN        128u
#define READY(r)        (CTL + 0x100 + 64 * (r))
#define PRODUCED(r)     (CTL + 0x200 + 64 * (r))
#define RETIRED(r)      (CTL + 0x300 + 64 * (r))
#define FAULT(r)        (CTL + 0x400 + 64 * (r))
#define PULSE(r)        (CTL + 0x500 + 64 * (r))
/* One writer per 64-byte line. Only the management core clears these
 * words during setup, before GO. Never touch a vendor HW spinlock. */
#define HP_TICKET(r)    (CTL + 0x700 + 64 * (r))
#define RULES           (CTL + 0x800)
#define COOKIE          (RULES + 192)
/* One immutable RX descriptor per outstanding original. Each core
 * publishes its own row before PRODUCED. No packet data is stored here. */
#define RECEIVED(r,n)   (CTL + 0x1000u + ((r) * RXN + (n) % RXN) * 32u)
#define REPORT_WORDS    54u
#define REPORT_BASE(r)  (128 + REPORT_WORDS * (r))
#define REPORT_ABI      0x464c5701u
#define STATS(r)        (CTL + 0x900u + 384 * (r))
#define COPY(r)         (0x09720000u + 2048 * (r))
#define CHSIZE          0x20000u
/* The shortest supported unpadded HNAT frame is Ethernet + IPv4
 * + UDP. Both RX and the TX owner must accept its exact length.
 * This also covers both VLAN header reads in consume().
 */
#define MIN_FRAME       (14u + 20u + 8u)
#define BUFSZ           1536u
#define WD_PORTS        0x2300u
#define GDM_PORTS       0x8006u
#define ABI             0x57444301u
#define DTCM_WORD(n)    (DTCM + 4 * (n))
#define HB              DTCM_WORD(126)
#define HP_RRESP        0x18u
#define HP_BRESP        0x1cu
#define HP_ERR          0x24u
#define HP_CH(r)        (HP_CLUST + 0x100 * (r))
#define TIMEOUT         (100000u * MHZ)

_Static_assert(RECEIPT(NRX) <= HP_TICKET(0) && HP_TICKET(NRX) <= RULES,
               "exclusive HPDMA gate");
_Static_assert(COOKIE + 4 <= STATS(0) && STATS(NRX) <= RECEIVED(0,0), "report area");
_Static_assert((16 + REPORT_WORDS) * 4 <= STATS(1) - STATS(0), "reports");
_Static_assert(RXRING(NRX) <= TXRING && TXRING + TXN * 32 <= CTL, "rings");
_Static_assert(COOKIE + 4 <= RECEIVED(0,0) && RECEIVED(NRX,0) <= 0x09818000u, "vendor RX descriptors");
_Static_assert(COPY(0) >= 0x09700200u + 52 * 2048 && COPY(NRX) <= 0x09740200u, "vendor RX 0/1");
_Static_assert(LOOP_TX >= 0x09780200u + 52 * 2048 && LOOP_TX + LOOP_LEN <= 0x097c0200u, "vendor RX 2/3");
_Static_assert(NRX * RXN < TXN && COPY(NRX) <= 0x09800000u, "pool");
_Static_assert((NRX / 2) * RXN * 2048 <= CHSIZE, "DRAM");
_Static_assert((RXN & (RXN-1)) == 0 && (TXN & (TXN-1)) == 0, "wrap");

_Static_assert(COPY(NRX) <= LOOP_TX && LOOP_TX + LOOP_LEN <= 0x09800000u, "loop TX");

/* Local unicast endpoints, experimental EtherType 0x88b5. */
static inline u32 loop_word(u32 offset, u32 nonce)
{
	switch (offset) {
	case 0: return 2;
	case 4: return 0x00020100u;
	case 8: return 0x02000000u;
	case 12: return 0x0000b588u;
	default: return nonce ^ offset;
	}
}

enum fault { INVALID_DESC = 1, HP_STUCK, HP_ERROR, STALE, BAD_PORT,
             BAD_INDEX, TX_ERROR, TX_TIMEOUT, START_ERROR, RX_ERROR };

static inline u32 descriptor(u32 r, u32 n)
{
	return RXRING(r) + (n % RXN) * 32;
}

static inline u32 packet(u32 r, u32 n)
{
	return rd(CHUNK(r >> 1)) + ((r & 1) * RXN + n % RXN) * 2048;
}

static inline int valid_chunks(u32 a, u32 b)
{
	return !((a | b) & 4095u) && a >= 0x40000000u && b >= 0x40000000u &&
	       a <= 0xffc00000u && b <= 0xffc00000u &&
	       (a < b ? b - a : a - b) >= CHSIZE;
}

static inline int valid_port(u32 p)
{
	return ((WD_PORTS | GDM_PORTS) >> p) & 1;
}

static inline int hp_idle(u32 ch)
{
	return !(rd(ch + HP_START) & (HP_GO | HP_BUSY));
}

static inline int hp_error(u32 ch)
{
	return (rd(ch + HP_ERR) & 31) ||
	       ((rd(ch + HP_RRESP) | rd(ch + HP_BRESP)) & (3u << 16));
}

static inline int stable(u32 d, u32 buf, u32 w1, u32 w2, u32 w4)
{
	memw();
	return rd(d) == buf && rd(d + 4) == w1 && rd(d + 8) == w2 && rd(d + 16) == w4;
}

/* The offload core and TX owner must agree on every word, including
 * WDMA metadata. Never transmit a different frame under a copied receipt. */
static inline int same_rx(u32 d, u32 saved)
{
	memw();
	for (u32 i = 0; i < 32; i += 4)
		if (rd(d + i) != rd(saved + i))
			return 0;
	return 1;
}

/* Shared SRAM survives a core-only reset. The host clears DMA_OWNER
 * and posts a new ID before releasing any of the cores. */
#define START_ID (CTL + 0xc4)
#define DMA_OWNER (CTL + 0xc8)

static inline int dedicated_rings(void)
{
	if (rd(TX_BASE) != TXRING || rd(TX_CNT) != TXN)
		return 0;
	for (u32 r = 0; r < NRX; ++r)
		if (rd(RX_BASE(r)) != RXRING(r) || rd(RX_CNT(r)) != RXN)
			return 0;
	return 1;
}

static inline int session_matches(u32 id, u32 owner)
{
	return id && id != ~0u && rd(START_ID) == id && rd(DMA_OWNER) == owner;
}

/* Recheck the local ID after reading the shared layout. Never adopt a
 * different session, even when both shared words change together. */
static inline int dma_owned(u32 id)
{
	return dedicated_rings() && session_matches(id, id);
}

#include "shadow.h"
