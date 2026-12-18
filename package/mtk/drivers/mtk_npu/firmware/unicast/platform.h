// SPDX-License-Identifier: GPL-2.0-only
/* MT7988 TOPS. Register layout, mailbox, reset and descriptor conventions
 * adapted from meehien/tops-aqm a0c4f8eae54b6f19cd9607d9da1d7ecf46cdc1d7
 * (modified 2026-12-17). Standalone image for the matching TOPS host.
 * Never mix either half with the vendor firmware or the ReBB observer.
 */

typedef unsigned int u32;
#define MHZ		800u
#define DTCM		0x40000000u
#define NETSYS		0x15100000u
#define TDMA(r)		(NETSYS + 0x6000u + (r))
#define TX_BASE		TDMA(0x000)
#define TX_CNT		TDMA(0x004)
#define TX_CTX		TDMA(0x008)
#define TX_DTX		TDMA(0x00c)
#define RX_BASE(n)	TDMA(0x100 + 0x10 * (n))
#define RX_CNT(n)	TDMA(0x104 + 0x10 * (n))
#define RX_CRX(n)	TDMA(0x108 + 0x10 * (n))
#define RX_DRX(n)	TDMA(0x10c + 0x10 * (n))
#define GLO_CFG		TDMA(0x204)
#define RST_IDX		TDMA(0x208)
#define INT_STA		TDMA(0x220)
#define TX_XDMA_FIFO	TDMA(0x238)
#define RX_XDMA_FIFO	TDMA(0x23c)
#define PREF_TX		TDMA(0x2d0)
#define PREF_TX_FIFO	TDMA(0x2d4)
#define PREF_RX		TDMA(0x2dc)
#define PREF_RX_FIFO0	TDMA(0x2e0)
#define PREF_SIDX	TDMA(0x2e4)
#define WRBK_TX		TDMA(0x300)
#define WRBK_TX_FIFO	TDMA(0x304)
#define WRBK_RX		TDMA(0x344)
#define WRBK_RX_FIFO(x)	TDMA(0x348 + 4 * (x))
#define WRBK_SIDX	TDMA(0x388)
#define PREF_RX_FIFO1	TDMA(0x3ec)
#define PSE_OQ_TDMA	(NETSYS + 0x01b4u)	/* PSE OQ status 5: port 10 in bits 11:0 (pages) */

#define PREF_EN		(1u << 0)
#define PREF_BUSY	(1u << 1)
#define WRBK_EN		(1u << 30)
#define WRBK_BUSY	(1u << 0)
#define XDMA_TX_CLR	((1u << 0) | (1u << 4) | (1u << 8) | (1u << 12))
#define XDMA_RX_CLR	(XDMA_TX_CLR | (1u << 15) | (1u << 18) | (1u << 21))
#define SIDX_CLR	(1u | (0xfu << 4))
#define GLO_TX_EN	(1u << 0)
#define GLO_TX_BUSY	(1u << 1)
#define GLO_RX_EN	(1u << 2)
#define GLO_RX_BUSY	(1u << 3)
#define D_DDONE		(1u << 31)
#define D_LS0		(1u << 30)
#define D_LEN(l)	(((l) & 0xffffu) << 8)
#define D_GETLEN(w)	(((w) >> 8) & 0xffffu)

#define NRX		4
#define RXN		32
#define TXN		256
#define RXRING(n)	(0x09810000u + (n) * 0x400u)
#define TXRING		0x09814000u

/* mailbox */
#ifdef MGMT
#define TO_AP_SET	0x0911021cu
#define TO_AP_MSG	0x09110224u
#define FROM_AP_SET	0x09110200u
#define FROM_AP_CLR	0x09110204u
#define FROM_AP_MSG	0x09110208u
#define TO_STRIDE	0u
#define FROM_STRIDE	0u
#else
#define TO_AP_SET	0x09610240u
#define TO_AP_MSG	0x09610248u
#define FROM_AP_SET	0x09610b00u
#define FROM_AP_CLR	0x09610b04u
#define FROM_AP_MSG	0x09610b08u
#define TO_STRIDE	0x200u
#define FROM_STRIDE	0x40u
#endif
#define MSG_TOPS_LIVE 0x400u
#define MSG_TOPS_STOP 0x401u

static inline u32 ccount(void)
{
	u32 v;

	__asm__ volatile("rsr.ccount %0" : "=a"(v) : : "memory");
	return v;
}

static inline u32 prid(void)
{
	u32 v;

	__asm__ volatile("rsr.prid %0" : "=a"(v));
	return v;
}

static inline void memw(void)
{
	__asm__ volatile("memw" ::: "memory");
}

static inline u32 rd(u32 a)
{
	return *(volatile u32 *)a;
}

static inline void wr(u32 a, u32 v)
{
	*(volatile u32 *)a = v;
}

#define WDT_KEY		0x1971u
#define WDT_RESTART(c)	((c) == 4 ? 0x09112008u : 0x09612008u + 0x100u * (c))
#define WDT_EVERY	(250000u * MHZ)

static inline void wdt_kick(u32 core, u32 *last)
{
	u32 now = ccount();

	if (now - *last > WDT_EVERY) {
		*last = now;
		wr(WDT_RESTART(core), WDT_KEY);
	}
}
static int to_host(u32 core, u32 msg1, u32 msg2)
{
	u32 t0 = ccount();

	while (rd(TO_AP_SET + core * TO_STRIDE) && ccount() - t0 < 100000u * MHZ)
		;
	if (rd(TO_AP_SET + core * TO_STRIDE))
		return 0;
	wr(TO_AP_MSG + core * TO_STRIDE, 0);
	wr(TO_AP_MSG + core * TO_STRIDE + 4, msg1);
	wr(TO_AP_MSG + core * TO_STRIDE + 8, msg2);
	memw();
	wr(TO_AP_SET + core * TO_STRIDE, 1);
	memw();
	return 1;
}
#define HP_CLUST	0x09606000u
#define HP_SRC		0x00u
#define HP_DST		0x04u
#define HP_NUM		0x08u
#define HP_CTRL		0x0cu
#define HP_CLRIRQ	0x10u
#define HP_START	0x14u
#define HP_GO		(1u << 15)
#define HP_BUSY		(1u << 0)
#define HP_CTRL_VAL	0x0e000403u
#define HP_WAIT		(100u * MHZ)	/* 100 us; a 96-byte job takes about 0.3 us */

#ifdef MGMT
static inline void setb(u32 reg, u32 m) { wr(reg, rd(reg) | m); }
static inline void clrb(u32 reg, u32 m) { wr(reg, rd(reg) & ~m); }

static u32 wait_clear(u32 reg, u32 mask, u32 max_us)
{
	u32 t0 = ccount();

	while (rd(reg) & mask)
		if (ccount() - t0 > max_us * MHZ)
			return 1;
	return 0;
}

static u32 tdma_stop(void)
{
	u32 err = 0;

	clrb(PREF_TX, PREF_EN);
	clrb(PREF_RX, PREF_EN);
	memw();
	err |= wait_clear(PREF_TX, PREF_BUSY, 10000);
	err |= wait_clear(PREF_RX, PREF_BUSY, 10000) << 1;
	err |= wait_clear(GLO_CFG, GLO_RX_BUSY, 10000) << 2;
	clrb(GLO_CFG, GLO_RX_EN);
	memw();
	err |= wait_clear(GLO_CFG, GLO_TX_BUSY, 10000) << 3;
	clrb(GLO_CFG, GLO_TX_EN);
	clrb(WRBK_TX, WRBK_EN);
	clrb(WRBK_RX, WRBK_EN);
	memw();
	err |= wait_clear(WRBK_TX, WRBK_BUSY, 10000) << 4;
	err |= wait_clear(WRBK_RX, WRBK_BUSY, 10000) << 5;
	clrb(GLO_CFG, 1u << 24);	/* LB_MODE */
	memw();
	return err;
}

static void tdma_reset(void)
{
	u32 x;

	setb(PREF_TX_FIFO, 1);
	setb(PREF_RX_FIFO0, 1 | (1u << 16));
	setb(PREF_RX_FIFO1, 1 | (1u << 16));
	memw();
	clrb(PREF_TX_FIFO, 1);
	clrb(PREF_RX_FIFO0, 1 | (1u << 16));
	clrb(PREF_RX_FIFO1, 1 | (1u << 16));
	setb(TX_XDMA_FIFO, XDMA_TX_CLR);
	setb(RX_XDMA_FIFO, XDMA_RX_CLR);
	memw();
	clrb(TX_XDMA_FIFO, XDMA_TX_CLR);
	clrb(RX_XDMA_FIFO, XDMA_RX_CLR);
	setb(WRBK_TX_FIFO, 1);
	for (x = 0; x < NRX; x++)
		setb(WRBK_RX_FIFO(x), 1);
	memw();
	clrb(WRBK_TX_FIFO, 1);
	for (x = 0; x < NRX; x++)
		clrb(WRBK_RX_FIFO(x), 1);
	setb(RST_IDX, 1u | (0xfu << 16));
	memw();
	setb(PREF_SIDX, SIDX_CLR);
	memw();
	clrb(PREF_SIDX, SIDX_CLR);
	setb(WRBK_SIDX, SIDX_CLR);
	memw();
	clrb(WRBK_SIDX, SIDX_CLR);
	memw();
}


#endif
