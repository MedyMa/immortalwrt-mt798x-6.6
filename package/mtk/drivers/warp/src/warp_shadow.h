/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _WARP_SHADOW_H
#define _WARP_SHADOW_H

#if defined(CONFIG_MTK_WDMA_SHADOW) && defined(CONFIG_WARP_V3)
#include <linux/mtk_wdma_shadow.h>
#include <linux/pci.h>
#include "regs/reg_v3/wed_hw.h"

static void warp_shadow_online(struct warp_entry *warp)
{
	struct mtk_shadow_ring rings[MTK_SHADOW_RINGS] = {};
	struct wdma_tx_ring_ctrl *up = &warp->wdma.res_ctrl.tx_ctrl.tx_ring_ctrl;
	struct wed_tx_ring_ctrl *down = &warp->wed.res_ctrl.tx_ctrl.ring_ctrl;
	struct pci_dev *pci = warp->wifi.hw.hif_dev;
	void __iomem *wed = (void __iomem *)warp->wed.base_addr;
	unsigned int i;

	if (!wed || warp->idx >= MTK_SHADOW_RADIOS || warp->wed.ver != 3 ||
	    warp->wed.cr_base_addr != 0x15010000 + 0x2000 * warp->idx ||
	    !pci || !up->desc || !down->desc ||
	    !down->ring || up->ring_num != 1 || !down->ring_num || down->ring_num > 2 ||
	    up->txd_len != 32 || down->txd_len != 16)
		return;

	for (i = 0; i <= down->ring_num; i++) {
		struct warp_dma_buf *d = i ? &down->desc[i - 1] : up->desc;
		unsigned int len = i ? down->ring[i - 1].ring_lens : up->ring_len;
		unsigned int stride = i ? down->txd_len : up->txd_len;

		if (len < 2 || len > WED_TX_RING_SIZE || !d->alloc_va || !d->alloc_pa ||
		    upper_32_bits(d->alloc_pa) || d->alloc_size != len * stride)
			continue;
		rings[i].dev = &pci->dev;
		rings[i].owner = &warp->wed.pdev->dev;
		rings[i].control = wed + WED_CTRL;
		rings[i].desc = d->alloc_va;
		rings[i].base = d->alloc_pa;
		rings[i].count = len;
		rings[i].stride = stride;
		/* Observe the WED producer of the WDMA and WPDMA TX descriptors.
		 * The Wi-Fi driver's own software TX ring is a different producer. */
		rings[i].regs = wed + (i ? WED_WPDMA_TX0_CTRL0 + 16 * (i - 1) :
				       WED_WDMA_TX0_BASE);
		rings[i].mib = wed + (i ? WED_WPDMA_TX0_MIB + 4 * (i - 1) :
				      WED_WDMA_TX0_MIB);
	}
	mtk_shadow_online(warp->idx, rings, &warp->wed.shadow_stage);
}
#endif
#endif
