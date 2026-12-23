/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef MTK_LOOKASIDE_GCM_H
#define MTK_LOOKASIDE_GCM_H

#include <linux/mutex.h>

extern struct mutex mtk_eip_sa_lock;

#ifdef CONFIG_CRYPTO_MTK_DDK_LOOKASIDE
struct mtk_gcm_key {
	u8 key[32], h[16];
	unsigned int size;
};

struct scatterlist;
struct mtk_gcm_sg {
	struct scatterlist *src, *dst;
	int ns, nd;
};
/* Device ownership is independent of the record's authentication result. */
struct mtk_gcm_completion {
	bool shared_rx;
	bool submitted;
	bool quarantine;
	bool timeout;
	bool allow_drain;
	bool drainable;
};

bool mtk_gcm_ready(void);
bool mtk_gcm_draining(void);
int mtk_gcm_drain_late(const u8 *plain, unsigned int len);
int mtk_gcm_hw(struct mtk_gcm_key *key, const u8 *iv, u8 *buf,
	       unsigned int aad, unsigned int len, bool decrypt,
	       struct mtk_gcm_sg *sg, struct mtk_gcm_completion *done);
void mtk_gcm_start(void);
void mtk_gcm_stop(void);
void mtk_gcm_reset(void);
#else
static inline void mtk_gcm_start(void) {}
static inline void mtk_gcm_stop(void) {}
static inline void mtk_gcm_reset(void) {}
#endif
#endif
