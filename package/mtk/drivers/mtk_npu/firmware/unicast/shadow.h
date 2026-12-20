// SPDX-License-Identifier: GPL-2.0-only
/* MT7988 lab-only independent observer. No original WED or WDMA write,
 * no FOE steering and no address from packet data in a TX descriptor.
 * CX0..2 follow one WED each. CX3 owns the dedicated TDMA clone rings.
 * The management core gates the session, and checks every heartbeat.
 */
#define SHADOW_ABI 0x57445302u
/* The old mailbox above 0x09820000 overlapped stock RX3. Bound all
 * control writes to the gap between the dedicated RX and TX rings. */
#define SHCTL 0x09811000u
#define SH_ACTIVE SHCTL
#define SH_TICKET (SHCTL + 4)
#define SH_TEST (SHCTL + 8)
#define SH_PAUSE (SHCTL + 12)
#define SH_PAUSED (SHCTL + 16)
#define SH_ACK(r) (SHCTL + 0x40 + 64 * (r))
#define SH_RING(q) (SHCTL + 0x200 + 32 * (q))
#define SH_TABLE(b) (SHCTL + 0x1000 + 4 * (b))
#define SH_STAT(q) (SHCTL + 0x900 + (q) * 128)
/* Five CPU words per slot. Never a DMA descriptor. */
#define SH_QUEUE(r,i) (SHCTL + 0x2000 + ((r) * SH_SLOTS + (i) % SH_SLOTS) * 20)
#define SH_WORK(r) (0x09724000u + (r) * 8192)
/* The upper half of each packet-SRAM bank 1..3 holds 64 copies.
 * Keep the startup canary outside all queues, work and vendor slots.
 * LOOP_TX is used only by the mutually exclusive inline image. */
#define SH_CANARY 0x0979c000u
#define SH_TX_BASE(r) (0x09760000u + (r) * 0x40000u)
#define SH_TX(r,i) (SH_TX_BASE(r) + ((i) % SH_SLOTS) * 2048)
#define SH_WED(r) (0x15010000u + (r) * 0x2000)
#define SH_READY (SHCTL + 0x20)
#define SH_DRAIN (SHCTL + 0x24)
#define SH_DRAINED (SHCTL + 0x28)
#define SH_FROZEN(r) (SHCTL + 0x100 + (r) * 64)
#define SH_SLOTS 64u
#define SH_FRESH (1000u * MHZ)
#define SH_DDONE (D_DDONE | D_LS0)
#define SH_ACTIVE_MASK 0x1ffu

_Static_assert(RXRING(NRX) <= SHCTL && SHCTL + 0x3000 == TXRING, "mailbox");
_Static_assert(SH_QUEUE(3, 0) <= TXRING, "shadow queue");
_Static_assert(SH_TABLE(1024) <= SH_QUEUE(0,0), "grant directory");
_Static_assert(SH_WORK(4) <= 0x09740200u && SH_SLOTS >= 13, "copy storage");
_Static_assert(SH_STAT(9) <= SH_TABLE(0), "report area");
_Static_assert(!(SH_SLOTS & (SH_SLOTS - 1)), "producer wrap");
_Static_assert(SH_TX(0,0) >= 0x09740200u + 52 * 2048, "bank 1");
_Static_assert(SH_CANARY >= 0x09780200u + 52 * 2048 &&
	       SH_CANARY + LOOP_LEN <= SH_TX(1,0), "bank 2");
_Static_assert(SH_TX(2,0) >= 0x097c0200u + 52 * 2048, "bank 3");
_Static_assert(SH_TX(2, SH_SLOTS - 1) + 2048 <= 0x09800000u, "packet SRAM");
_Static_assert(SH_FROZEN(3) < SH_RING(0), "quiescence words");

static inline int sh_enabled(u32 mask)
{
	return mask && !(mask & ~SH_ACTIVE_MASK) && rd(SH_ACTIVE) == mask &&
	       rd(GO) == SHADOW_ABI && !rd(STOP);
}

/* While active the management core never touches a producer index. */
static inline int sh_geometry(void)
{
	if ((rd(GLO_CFG) & (GLO_TX_EN | GLO_RX_EN | (1u << 24))) !=
	    (GLO_TX_EN | GLO_RX_EN) || (rd(INT_STA) & (1u << 29)) ||
	    rd(TX_BASE) != TXRING || rd(TX_CNT) != TXN)
		return 0;
	for (u32 r = 0; r < NRX; ++r)
		if (rd(RX_BASE(r)) != RXRING(r) || rd(RX_CNT(r)) != RXN)
			return 0;
	return 1;
}

#define SH_BEGIN (SHCTL + 0x2c)
#define SH_CANARY_RING (SHCTL + 0x30)
_Static_assert(SH_CANARY_RING + 4 <= SH_ACK(0), "canary receipt");
#define SH_RESULT (SHCTL + 0x400)
#define SH_STALL_MS 500u

/* Each side owns just one half of the per-ring report. */
static inline void sh_write_stats(u32 base, const u32 *v, u32 words)
{
	u32 seq = rd(base) | 1;

	/* Zero denotes an unpublished report, even across rollover. */
	if (seq == 0xffffffffu)
		seq = 1;
	wr(base, seq);
	memw();
	for (u32 i = 0; i < words; ++i)
		wr(base + 4 + i * 4, v[i]);
	memw();
	wr(base, seq + 1);
}
