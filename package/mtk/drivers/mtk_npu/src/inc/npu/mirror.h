/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef MTK_NPU_MIRROR_H
#define MTK_NPU_MIRROR_H
#include <linux/errno.h>
#include <linux/types.h>
bool mtk_npu_fw_mirror_capable(void);
bool mtk_npu_fw_rx_capable(void);
#ifdef CONFIG_PROC_FS
struct file;
u32 mtk_npu_mirror_rx_generation(struct file *file);
u32 mtk_npu_mirror_train_generation(struct file *file, u32 token);
int mtk_npu_mirror_l2_v1(const __be16 (*l2)[2], u32 count);
int mtk_npu_mirror_selftest(void);
void mtk_npu_mirror_online(bool reload, unsigned long hz);
void mtk_npu_mirror_offline(void);
void mtk_npu_mirror_init(void);
int mtk_npu_mirror_milli(void);
void mtk_npu_mirror_exit(void);
#else
static inline int mtk_npu_mirror_milli(void) { return 0; }
static inline int mtk_npu_mirror_selftest(void) { return -EOPNOTSUPP; }
static inline void mtk_npu_mirror_online(bool reload, unsigned long hz) {}
static inline void mtk_npu_mirror_offline(void) {}
#endif
#endif
