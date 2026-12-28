/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _LINUX_MTK_WDMA_SHADOW_H
#define _LINUX_MTK_WDMA_SHADOW_H

#include <linux/list.h>
#include <linux/types.h>

/* V2 has a compact control window. Keep old callers and providers
 * from pairing up across the incompatible mailbox clear size. */
#define MTK_SHADOW_CONTROL_BYTES 0x3000u
#define MTK_SHADOW_RADIOS 3
#define MTK_SHADOW_RINGS 3
#define MTK_SHADOW_MAX (MTK_SHADOW_RADIOS * MTK_SHADOW_RINGS)

/* Firmware ABI. Each page has four 8-byte entries in a read-only
 * directory. The first word atomically authorizes kind [1:0], page
 * offset [11:2] and length minus one [27:12]. The other word is a
 * monotonically increasing reuse tag. No pointer is read from a grant. */
enum mtk_shadow_kind {
	MTK_SHADOW_WLAN_RX = 1,
	MTK_SHADOW_WLAN_TX,
	MTK_SHADOW_TX_HEADER,
};

struct mtk_shadow_buffer {
	struct hlist_node node;
	struct device *dev;
	struct page *page;
	__le32 *grant;
	u32 addr, size;
	u8 kind;
};

/* Observer eligibility only. Never change the driver's DMA decisions. */
enum wed_shadow_stage {
	WED_SHADOW_OFF,
	WED_SHADOW_PREPARING,
	WED_SHADOW_PREPARED,
	WED_SHADOW_RX_READY,
	WED_SHADOW_WDMA_READY,
	WED_SHADOW_READY,
};

struct mtk_shadow_ring {
	const void *desc;
	const void __iomem *regs;
	const void __iomem *mib;
	const void __iomem *control;
	struct device *dev, *owner;
	u32 base, count, stride;
};

#define MTK_SHADOW_MSDUS 13
struct sk_buff_head;
struct mtk_shadow_session;
void mtk_shadow_host_tx(struct device *dev, dma_addr_t header,
			struct sk_buff_head *queue, const dma_addr_t *dma, u32 n);
void mtk_shadow_host_done(dma_addr_t header);
void mtk_shadow_add(struct mtk_shadow_buffer *b, struct device *dev,
		    const void *va, dma_addr_t addr, u32 size, u8 kind);
void mtk_shadow_del(struct mtk_shadow_buffer *b);
void mtk_shadow_online(unsigned int radio, const struct mtk_shadow_ring *rings,
		       const unsigned int *stage);
void mtk_shadow_offline(unsigned int radio);
bool mtk_shadow_defer(struct device *owner, void *va, dma_addr_t addr, size_t len);
int mtk_shadow_claim_v2(struct mtk_shadow_session **session, struct device *dev,
		     void __iomem *control);
int mtk_shadow_reap(struct mtk_shadow_session *session, u32 *denied);
void mtk_shadow_drop(struct mtk_shadow_session *session, bool idle);
#endif
