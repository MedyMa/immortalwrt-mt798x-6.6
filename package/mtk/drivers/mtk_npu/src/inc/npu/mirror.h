/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef MTK_NPU_MIRROR_H
#define MTK_NPU_MIRROR_H
#include <linux/errno.h>
#include <linux/types.h>
bool mtk_npu_fw_mirror_capable(void);
#ifdef CONFIG_PROC_FS
int mtk_npu_mirror_selftest(void);
void mtk_npu_mirror_online(bool reload);
void mtk_npu_mirror_offline(void);
void mtk_npu_mirror_init(void);
void mtk_npu_mirror_exit(void);
#else
static inline int mtk_npu_mirror_selftest(void) { return -EOPNOTSUPP; }
static inline void mtk_npu_mirror_online(bool reload) {}
static inline void mtk_npu_mirror_offline(void) {}
#endif
#endif
