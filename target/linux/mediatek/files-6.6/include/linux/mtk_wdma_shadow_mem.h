/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _LINUX_MTK_WDMA_SHADOW_MEM_H
#define _LINUX_MTK_WDMA_SHADOW_MEM_H

#include <linux/gfp.h>

/* WED can address 36 bits, HPDMA only 32. Prefer low pages for the
 * shared pools on the dedicated image. Do not change a DMA mask, block,
 * use emergency reserves for a copy, or fail an original allocation just
 * because low memory is unavailable. The registry always checks the
 * returned mapping, including fragments reused from a high cache page. */
#define MTK_SHADOW_LOW_GFP (GFP_NOWAIT | GFP_DMA32 | __GFP_NOMEMALLOC | __GFP_NOWARN)

static inline void *mtk_shadow_frag(struct page_frag_cache *cache,
				    unsigned int size, gfp_t flags)
{
	void *frag;

	if (!(flags & GFP_DMA32)) {
		frag = page_frag_alloc(cache, size, MTK_SHADOW_LOW_GFP);
		if (frag)
			return frag;
	}
	return page_frag_alloc(cache, size, flags);
}

static inline void *mtk_shadow_hif_pages(void)
{
	gfp_t flags = __GFP_ZERO | __GFP_COMP;
	unsigned long mem = __get_free_pages(MTK_SHADOW_LOW_GFP | flags, 4);

	if (!mem)
		mem = __get_free_pages(GFP_ATOMIC | flags, 4);
	return (void *)mem;
}

#endif
