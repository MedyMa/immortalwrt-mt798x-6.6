/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _WARP_WDMA_FORMAT_H
#define _WARP_WDMA_FORMAT_H

/* A read of the existing wdma diagnostic samples coherent descriptors,
 * not payloads or WED MIBs. The ring allocations are established before
 * wdma_entry_proc_init and freed only after wdma_entry_proc_exit has
 * drained active operations. A reset can change descriptor contents.
 * Shape counts cover occupied slots, not events or packet totals. */
#if defined(CONFIG_WARP_V3) && defined(WED_HW_RX_SUPPORT)
#include <linux/capability.h>

struct warp_dma_shape {
	u32 stable, changing, head, last, v3, legacy, overlap;
	u32 port3, v3_port3, legacy_port3, header, high, high_header;
	u32 done, split, port_mismatch, extended, size_mismatch;
	u32 metadata, unaligned, below, crossing, low_ok, high_ok;
};

/* Classify each stable slot once, in the order checked by the
 * dedicated reader. This is format evidence only. DDONE supersedes
 * fields left over from an earlier packet. Never resolve a grant. */
static void warp_dma_layout(struct warp_dma_shape *s, bool up, u32 lo,
			    u32 ctrl, u32 hi, u32 port)
{
	u32 len = (ctrl >> 8) & 65535;

	if (ctrl & BIT(31))
		s->done++;
	else if (!(ctrl & BIT(30)) || (!up && (ctrl & 0x7fff)))
		s->split++;
	else if (up && ((port >> 16) & 15) != WDMA_PORT3)
		s->port_mismatch++;
	else if (up && (ctrl & 15))
		s->extended++;
	else if (up ? (len < 14 || len > 1536) : (((ctrl >> 16) & 16383) != 128))
		s->size_mismatch++;
	else if (!up && (hi & 0xfff0))
		s->metadata++;
	else if (!up && (lo & 15))
		s->unaligned++;
	else if (!up && (hi & 15))
		s->high_ok++;
	else if (lo < 0x40000000u)
		s->below++;
	else if (up && lo > 0u - len)
		s->crossing++;
	else
		s->low_ok++;
}

static void warp_dma_shape_read(struct warp_dma_shape *s, const __le32 *p, bool up)
{
	u32 lo, ctrl, port, hi, size;
	bool v3, legacy;

	/* Do not follow the pointer, convert it or emit it. Check the same
	 * fields twice, checking the address last on the second pass. */
	lo = le32_to_cpu(READ_ONCE(p[0]));
	ctrl = le32_to_cpu(READ_ONCE(p[1]));
	hi = le32_to_cpu(READ_ONCE(p[3]));
	port = up ? le32_to_cpu(READ_ONCE(p[4])) : 0;
	dma_rmb();
	if ((up && port != le32_to_cpu(READ_ONCE(p[4]))) ||
	    hi != le32_to_cpu(READ_ONCE(p[3])) ||
	    ctrl != le32_to_cpu(READ_ONCE(p[1])) ||
	    lo != le32_to_cpu(READ_ONCE(p[0]))) {
		s->changing++;
		return;
	}
	s->stable++;
	warp_dma_layout(s, up, lo, ctrl, hi, port);
	if (!lo && (up || !(hi & 15)))
		return;
	s->head++;
	if (!(ctrl & BIT(30)))
		return;
	s->last++;
	if (!up) {
		s->high += !!(hi & 65535);
		if (!(lo & 15) && !(hi & 0xfff0) && (ctrl & 0x3fff7fff) == (128u << 16)) {
			if (hi & 15)
				s->high_header++;
			else
				s->header++;
		}
		return;
	}

	size = (ctrl >> 8) & 65535;
	v3 = size >= 14 && size <= 1536 && !(ctrl & 15);
	size = (ctrl >> 16) & 16383;
	legacy = size >= 14 && size <= 1536 && !(ctrl & 65535);
	port = ((port >> 16) & 15) == WDMA_PORT3;
	s->v3 += v3;
	s->legacy += legacy;
	s->overlap += v3 && legacy;
	s->port3 += port;
	s->v3_port3 += v3 && port;
	s->legacy_port3 += legacy && port;
}

static void warp_dma_shape_dump(struct seq_file *seq, struct warp_dma_buf *d,
				u32 q, u32 count, u32 stride)
{
	struct warp_dma_shape s = {};
	const __le32 *p;
	u32 i;

	if (!d || !d->alloc_va || count < 2 || count > WED_TX_RING_SIZE ||
	    stride != (q ? 16 : 32) || d->alloc_size != count * stride)
		return;
	p = d->alloc_va;
	for (i = 0; i < count; ++i, p += stride / 4)
		warp_dma_shape_read(&s, p, !q);
	seq_printf(seq, "wdma_shape q=%u slots=%u stable=%u changing=%u populated=%u last=%u",
		   q, count, s.stable, s.changing, s.head, s.last);
	if (q)
		seq_printf(seq, " hif128=%u upper=%u hif128_hi=%u\n",
			   s.header, s.high, s.high_header);
	else
		seq_printf(seq, " len8=%u len16=%u both=%u port3=%u len8_port3=%u len16_port3=%u\n",
			   s.v3, s.legacy, s.overlap, s.port3, s.v3_port3, s.legacy_port3);
	seq_printf(seq, "wdma_layout q=%u stable=%u done=%u split=%u wrong_port=%u "
		   "extended=%u size_mismatch=%u metadata=%u unaligned=%u "
		   "below=%u crossing=%u low_candidate=%u high_key=%u\n",
		   q, s.stable, s.done, s.split, s.port_mismatch, s.extended,
		   s.size_mismatch, s.metadata, s.unaligned, s.below, s.crossing,
		   s.low_ok, s.high_ok);
}

static void warp_wdma_format(struct seq_file *seq, struct wdma_entry *wdma)
{
	struct warp_entry *warp = wdma->warp;
	struct wdma_tx_ring_ctrl *up = &wdma->res_ctrl.tx_ctrl.tx_ring_ctrl;
	struct wed_tx_ring_ctrl *down;
	u32 i;

	if (!capable(CAP_NET_ADMIN) || !warp || !READ_ONCE(warp->initialized) ||
	    warp->idx >= 3 || wdma->ver != 3 ||
	    warp->wed.cr_base_addr != 0x15010000 + 0x2000 * warp->idx)
		return;
	if (up->ring_num == 1)
		warp_dma_shape_dump(seq, up->desc, 0, up->ring_len, up->txd_len);
	down = &warp->wed.res_ctrl.tx_ctrl.ring_ctrl;
	if (!down->desc || !down->ring || down->ring_num > 2)
		return;
	for (i = 0; i < down->ring_num; ++i)
		warp_dma_shape_dump(seq, &down->desc[i], i + 1,
				    down->ring[i].ring_lens, down->txd_len);
}
#endif
#endif
