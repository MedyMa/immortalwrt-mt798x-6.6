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

int mtk_gcm_hw(struct mtk_gcm_key *key, const u8 *iv, u8 *buf,
	       unsigned int aad, unsigned int len, bool decrypt);
void mtk_gcm_start(void);
void mtk_gcm_stop(void);
void mtk_gcm_reset(void);
#else
static inline void mtk_gcm_start(void) {}
static inline void mtk_gcm_stop(void) {}
static inline void mtk_gcm_reset(void) {}
#endif
#endif
