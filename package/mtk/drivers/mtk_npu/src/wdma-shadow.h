/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _MTK_UNICAST_WDMA_SHADOW_H
#define _MTK_UNICAST_WDMA_SHADOW_H

#define SHADOW_ARM 0x57445302u

struct wdma_shadow;

#ifdef CONFIG_MTK_WDMA_SHADOW
int wdma_shadow_start(struct wdma_shadow **out, struct device *dev,
		      void __iomem *base, bool stall);
int wdma_shadow_monitor(struct wdma_shadow *s);
void wdma_shadow_release(struct wdma_shadow *s, bool idle);
ssize_t wdma_shadow_report(struct wdma_shadow *s, char *buf, bool active,
			   u32 start_id, u32 token);
#else
static inline int wdma_shadow_start(struct wdma_shadow **out, struct device *dev,
				    void __iomem *base, bool stall)
{
	return -EOPNOTSUPP;
}
static inline int wdma_shadow_monitor(struct wdma_shadow *s)
{
	return -EOPNOTSUPP;
}
static inline void wdma_shadow_release(struct wdma_shadow *s, bool idle) {}
static inline ssize_t wdma_shadow_report(struct wdma_shadow *s, char *buf, bool active,
					 u32 start_id, u32 token)
{
	return -EOPNOTSUPP;
}
#endif
#endif
