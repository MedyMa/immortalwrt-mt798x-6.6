// SPDX-License-Identifier: GPL-2.0-only
/* No AP packet reads, work submissions or per-frame interrupts.
 * The AP grants storage, retires references and verifies liveness.
 */
#include <linux/io.h>
#include <linux/mtk_wdma_shadow.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/sysfs.h>
#include "npu/mcu.h"
#include "wdma-shadow.h"

#define SH_MAILBOX (CLUST_L2SRAM_COM + 0x11000)
#define SH_ACTIVE 0
#define SH_TEST 8
#define SH_PAUSE 12
#define SH_PAUSED 16
#define SH_READY 0x20
#define SH_RESULT 0x400
#define SH_ORDER_V1 0x3144524fU
#define SH_STATS(i) (0x900 + 128 * (i))
#define SH_FAULT(i) (CLUST_L2SRAM_COM + 0x16400 + 64 * (i))
#define SH_STALL_MS 500

struct wdma_shadow {
	struct mtk_shadow_session *session;
	void __iomem *base, *ctl;
	u32 active, denied, misses, nonce, pause;
	/* Only accessed while the sysfs reader mutex is held. */
	u32 report_id, report_token;
};

int wdma_shadow_start(struct wdma_shadow **out, struct device *dev,
		      void __iomem *base, bool stall)
{
	struct wdma_shadow *s;
	int ret;

	s = kzalloc(sizeof(*s), GFP_KERNEL);
	if (!s)
		return -ENOMEM;
	s->base = base;
	s->ctl = base + SH_MAILBOX;
	ret = mtk_shadow_claim_v2(&s->session, dev, s->ctl);
	if (ret) {
		kfree(s);
		return ret;
	}
	s->active = readl(s->ctl + SH_ACTIVE);
	s->pause = stall ? SH_STALL_MS : 0;
	writel(s->pause, s->ctl + SH_PAUSE);
	if (!s->active || readl(s->ctl + SH_PAUSE) != s->pause) {
		/* Firmware has not received GO yet. */
		mtk_shadow_drop(s->session, true);
		kfree(s);
		return -EIO;
	}
	*out = s;
	return 0;
}

static bool live(struct wdma_shadow *s)
{
	u32 nonce = readl(s->ctl + SH_READY);
	unsigned int i;

	if (!(nonce & 1) || (s->nonce && nonce != s->nonce) ||
	    nonce != readl(s->ctl + SH_TEST) ||
	    readl(s->ctl + SH_PAUSE) != s->pause ||
	    readl(s->ctl + SH_ACTIVE) != s->active)
		return false;
	for (i = 0; i < 4; ++i)
		if (readl(s->base + SH_FAULT(i)))
			return false;
	/* The first monitor runs before publication. Never adopt a second
	 * canary even when both management and CX3 have changed together.
	 */
	if (!s->nonce)
		s->nonce = nonce;
	return true;
}

int wdma_shadow_monitor(struct wdma_shadow *s)
{
	u32 denied = 0;
	int ret;

	if (!s || !live(s))
		return -ESTALE;
	ret = mtk_shadow_reap(s->session, &denied);
	WRITE_ONCE(s->denied, denied);
	if (!live(s))
		return -ESTALE;
	if (ret == -EAGAIN)
		return ++s->misses < 5 ? 0 : -ETIMEDOUT;
	s->misses = 0;
	return ret;
}

void wdma_shadow_release(struct wdma_shadow *s, bool idle)
{
	if (!s)
		return;
	mtk_shadow_drop(s->session, idle);
	if (idle) {
		/* Cores held in reset and all DMA fenced by the caller. */
		memset_io(s->base + CLUST_L2SRAM_PKT + 0x24000, 0, 0xe000);
		memset_io(s->base + CLUST_L2SRAM_PKT + 0x60000, 0, 0x20000);
		memset_io(s->base + CLUST_L2SRAM_PKT + 0xa0000, 0, 0x20000);
		memset_io(s->base + CLUST_L2SRAM_PKT + 0xe0000, 0, 0x20000);
		memset_io(s->base + CLUST_L2SRAM_PKT + 0x9c000, 0, 128);
		memset_io(s->ctl, 0, MTK_SHADOW_CONTROL_BYTES);
		readl(s->ctl);
	}
	kfree(s);
}

struct sh_sample {
	u32 rx[36];
	struct {
		u32 a[13], b[7];
	} q[MTK_SHADOW_MAX];
	u32 phase, denied;
};

static u32 snapshot(void __iomem *base, u32 *dst, u32 words)
{
	u32 seq = readl(base), i;

	if (!seq || (seq & 1))
		return 0;
	for (i = 0; i < words; ++i)
		dst[i] = readl(base + 4 + i * 4);
	return seq;
}

/* All active reports must have a common stable interval. Capture the
 * versions before the corresponding data, then check every version
 * after the last field is read. This does not drain any live queue. */
static bool sample(struct wdma_shadow *s, struct sh_sample *v)
{
	u32 a[MTK_SHADOW_MAX], b[MTK_SHADOW_MAX], result, i;

	v->phase = readl(s->ctl + SH_PAUSED);
	v->denied = READ_ONCE(s->denied);
	result = snapshot(s->ctl + SH_RESULT, v->rx, ARRAY_SIZE(v->rx));
	if (!result || v->phase > 2 || v->rx[18] != SH_ORDER_V1 ||
	    !(v->rx[19] & 1) || v->rx[19] >= BIT(31))
		return false;
	for (i = 0; i < MTK_SHADOW_MAX; ++i) {
		void __iomem *p = s->ctl + SH_STATS(i);

		if (!(s->active & BIT(i)))
			continue;
		a[i] = snapshot(p, v->q[i].a, ARRAY_SIZE(v->q[i].a));
		b[i] = snapshot(p + 64, v->q[i].b, ARRAY_SIZE(v->q[i].b));
		if (!a[i] || !b[i])
			return false;
	}
	for (i = 0; i < MTK_SHADOW_MAX; ++i) {
		void __iomem *p = s->ctl + SH_STATS(i);

		if (!(s->active & BIT(i)))
			continue;
		if (readl(p) != a[i] || readl(p + 64) != b[i])
			return false;
	}
	return result == readl(s->ctl + SH_RESULT) &&
	       v->phase == readl(s->ctl + SH_PAUSED) && v->denied == READ_ONCE(s->denied);
}

/* AP and TDMA owners publish asynchronously. Compare settled deltas. */
static ssize_t wdma_shadow_stats(struct wdma_shadow *s, char *buf, bool active)
{
	struct sh_sample v;
	u32 *rx = v.rx, i, dir;
	ssize_t n;

	if (!s || !active)
		return sysfs_emit(buf, "mode=shadow active=0 failed=1\n");
	s->report_id = 0;
	s->report_token = 0;
	if (!live(s))
		return sysfs_emit(buf, "mode=shadow active=0 failed=1\n");
	for (i = 0; i < 4 && !sample(s, &v); ++i)
		cond_resched();
	if (i == 4)
		return -EAGAIN;
	n = sysfs_emit(buf, "mode=shadow active=1 mask=%x canary=1 denied=%u "
		       "stall_ms=%u stall_state=%u tdma_rx=%u,%u,%u,%u\n",
		       s->active, v.denied, s->pause,
		       v.phase, rx[0], rx[1], rx[2], rx[3]);
	n += sysfs_emit_at(buf, n,
		"s07_token=%u canary_id=%u ring_up=%08x,%08x,%08x,%08x "
		"ring_down=%08x,%08x,%08x,%08x stall_up=%08x stall_down=%08x "
		"dup_up=%u dup_down=%u bad=%u start_id=%u",
		rx[17], s->nonce, rx[4], rx[5], rx[6], rx[7],
		rx[8], rx[9], rx[10], rx[11], rx[12], rx[13], rx[14], rx[15], rx[16], rx[19]);
	for (dir = 0; dir < 2; ++dir) {
		n += sysfs_emit_at(buf, n, " order_%s=", dir ? "down" : "up");
		for (i = 0; i < 32; ++i) {
			u32 word = rx[20 + dir * 8 + i / 4];

			n += sysfs_emit_at(buf, n, "%02x", (word >> (8 * (i % 4))) & 0xff);
		}
	}
	n += sysfs_emit_at(buf, n, "\n");
	for (i = 0; i < MTK_SHADOW_MAX; ++i) {
		u32 *a = v.q[i].a, *b = v.q[i].b;

		if (!(s->active & BIT(i)))
			continue;
		n += sysfs_emit_at(buf, n,
			"q=%u produced=%u overrun=%u stale=%u denied=%u unsupported=%u "
			"split=%u group=%u full=%u offered=%u resets=%u pending=%u "
			"host=%u pao=%u rx=%u bytes=%llu up=%08x down=%08x duplicate=%u corrupt=%u\n",
			i, a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8],
			a[9], a[10], a[11], a[12], b[0], ((u64)b[2] << 32) | b[1],
			b[3], b[4], b[5], b[6]);
	}
	if (n >= PAGE_SIZE - 1)
		return -EOVERFLOW;
	if (!live(s))
		return -EIO;
	s->report_id = rx[19];
	s->report_token = rx[17];
	return n;
}

/* The caller checks both DMA ownership and ring addresses around this
 * read. Never return a coherent report from a different firmware run.
 */
ssize_t wdma_shadow_report(struct wdma_shadow *s, char *buf, bool active,
			   u32 start_id, u32 token)
{
	ssize_t n = wdma_shadow_stats(s, buf, active);

	if (active && n > 0 && (!s || !start_id || s->report_id != start_id ||
			       s->report_token != token))
		return -ESTALE;
	return n;
}
