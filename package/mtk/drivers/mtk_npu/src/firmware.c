// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2025 MediaTek Inc. All Rights Reserved.
 *
 * Author: Ren-Ting Wang <ren-ting.wang@mediatek.com>
 */

#include <crypto/sha2.h>
#include <linux/moduleparam.h>
#include <linux/arm-smccc.h>
#include <linux/device.h>
#include <linux/dma-mapping.h>
#include <linux/err.h>
#include <linux/firmware.h>
#include <linux/io.h>
#include <linux/of.h>
#include <linux/of_device.h>
#include <linux/of_platform.h>
#include <linux/platform_device.h>

#include "npu/firmware.h"
#include "npu/mirror.h"
#include "npu/internal.h"
#include "npu/mem-test.h"
#include "npu/mcu.h"

/* Firmware uses the management-core alias, not the AP MMIO address. */
int mtk_npu_fw_offset(u32 addr, size_t len, u32 *offset)
{
	const u32 mgmt_base = 0x09100000;
	u64 ofs;

	if (!offset)
		return -EINVAL;
	if (!npu.base)
		return -ENODEV;
	if (!len || addr < mgmt_base || !IS_ALIGNED(addr, sizeof(u32)))
		return -ERANGE;
	ofs = addr - mgmt_base;
	if (ofs > npu.size || len > npu.size - ofs)
		return -ERANGE;
	*offset = addr - mgmt_base;
	return 0;
}

#define NPU_MGMT_IMG				"mediatek/tops-mgmt.img"
#define NPU_OFFLOAD_IMG				"mediatek/tops-offload.img"

#define MTK_SIP_NPU_LOAD			0xC2000560

#define PAYLOAD_ALIGNMENT			(32)

#define NPU_ITCM_BOOT_ADDR			(0x40020000)
#define NPU_DTCM_BOOT_ADDR			(0x40000000)
#define NPU_L2SRAM_BOOT_ADDR			(0x4E100000)
#define NPU_DEFAULT_BOOT_ADDR			(NPU_ITCM_BOOT_ADDR)

#define NPU_FW_MAGIC				(0x53504f54)
#define NPU_FW_HDR_VER				(1)
#define FW_HLEN					(sizeof(struct npu_fw_header))
#define FW_DATA(fw)				((fw)->data)
#define FW_ROLE(fw)				((fw)->hdr.role)
#define FW_PART_HLEN(fw)			((fw)->hdr.part_hdr_len)
#define FW_PART_HDR(fw, idx)			(FW_DATA(fw) + FW_PART_HLEN(fw) * (idx))
#define FW_NUM_PARTS(fw)			((fw)->hdr.num_parts)
#define FW_GIT_ID(fw)				((fw)->hdr.git_commit_id)
#define FW_BUILD_TS(fw)				((fw)->hdr.build_ts)

#define FW_PART_LOAD_ADDR_OVERRIDE		(BIT(0))
#define FW_PART_BOOT_OVERRIDE			(BIT(1))

enum npu_part_type {
	NPU_PART_TYPE_IRAM0,
	NPU_PART_TYPE_DRAM0,
	NPU_PART_TYPE_L2SRAM,
	NPU_PART_TYPE_METADATA,

	__NPU_PART_TYPE_MAX,
};

enum npu_plat_id {
	NPU_PLAT_MT7988,

	__NPU_PLAT_MAX,
};

struct npu_boot_config {
	enum npu_part_type boot_type;
	u32 boot_addr;
};

struct npu_fw_plat {
	enum npu_plat_id plat;
	u16 id;
};

struct npu_fw_header {
	u32 magic;
	u8 hdr_ver;
	u8 api_ver;
	u16 hdr_len;
	u32 hdr_crc;
	u16 plat_id;
	u16 flags;
	u64 git_commit_id;
	u32 build_ts;
	u8 role;
	u8 signing_type;
	u8 num_parts;
	u8 part_hdr_len;
	u32 part_hdr_crc;
	u32 payload_len;
	u32 payload_crc;
	u32 sign_body_len;
} __aligned(4);

struct npu_fw_part_hdr {
	u8 part_type;
	u8 resv;
	u16 flags;
	u32 size;
	u32 value[2];
} __aligned(4);

struct npu_fw_part {
	const struct npu_fw_part_hdr *hdr[__NPU_PART_TYPE_MAX];
	const void *payload[__NPU_PART_TYPE_MAX];
};

struct npu_fw {
	struct npu_fw_header hdr;
	u8 data[0];
};

struct npu_fw_attr {
	char *property;
	char *value;
};

struct npu_fw_info {
	struct npu_fw_attr *attrs;
	u64 git_commit_id;
	u32 build_ts;
	u32 nattr;
};

DEFINE_MUTEX(npu_fw_info_lock);
static struct npu_fw_info npu_fw_infos[__NPU_ROLE_TYPE_MAX];

#if !defined(CONFIG_MTK_NPU_SECURE_FW)
static struct npu_boot_config npu_boot_configs[] = {
	{ .boot_type = NPU_PART_TYPE_IRAM0, .boot_addr = NPU_ITCM_BOOT_ADDR },
	{ .boot_type = NPU_PART_TYPE_DRAM0, .boot_addr = NPU_DTCM_BOOT_ADDR },
	{ .boot_type = NPU_PART_TYPE_L2SRAM, .boot_addr = NPU_L2SRAM_BOOT_ADDR },
};

static struct npu_fw_plat npu_plats[] = {
	{ .plat = NPU_PLAT_MT7988, .id = 0x7988 },
};
#endif /* !defined(CONFIG_MTK_NPU_SECURE_FW) */

static inline void npu_write(u32 reg, u32 val)
{
	writel(val, npu.base + reg);
}

static inline void npu_set(u32 reg, u32 mask)
{
	setbits(npu.base + reg, mask);
}

static inline void npu_clr(u32 reg, u32 mask)
{
	clrbits(npu.base + reg, mask);
}

static inline void npu_rmw(u32 reg, u32 mask, u32 val)
{
	clrsetbits(npu.base + reg, mask, val);
}

static inline u32 npu_read(u32 reg)
{
	return readl(npu.base + reg);
}

u64 mtk_npu_fw_get_git_commit_id(enum npu_role_type rtype)
{
	if (rtype >= __NPU_ROLE_TYPE_MAX)
		return 0;

	return npu_fw_infos[rtype].git_commit_id;
}

void mtk_npu_fw_get_built_date(enum npu_role_type rtype, struct tm *tm)
{
	if (rtype >= __NPU_ROLE_TYPE_MAX)
		return;

	time64_to_tm(npu_fw_infos[rtype].build_ts, 0, tm);
}

u32 mtk_npu_fw_attr_get_num(enum npu_role_type rtype)
{
	if (rtype >= __NPU_ROLE_TYPE_MAX)
		return 0;

	return npu_fw_infos[rtype].nattr;
}

const char *mtk_npu_fw_attr_get_property(enum npu_role_type rtype, u32 idx)
{
	if (rtype >= __NPU_ROLE_TYPE_MAX || idx >= npu_fw_infos[rtype].nattr)
		return NULL;

	return npu_fw_infos[rtype].attrs[idx].property;
}

const char *mtk_npu_fw_attr_get_value(enum npu_role_type rtype,
				       const char *property)
{
	u32 nattr;
	u32 i;

	if (rtype >= __NPU_ROLE_TYPE_MAX)
		return NULL;

	nattr = npu_fw_infos[rtype].nattr;
	for (i = 0; i < nattr; i++) {
		if (!strcmp(property, npu_fw_infos[rtype].attrs[i].property))
			return npu_fw_infos[rtype].attrs[i].value;
	}

	return NULL;
}

static bool mtk_npu_fw_support_plat(const struct npu_fw_header *fw_hdr)
{
	u32 i;

	for (i = 0; i < __NPU_PLAT_MAX; i++)
		if (le16_to_cpu(fw_hdr->plat_id) == npu_plats[i].plat)
			return true;

	return false;
}

static int mtk_npu_fw_valid_hdr(const struct npu_fw *tfw, size_t fw_size)
{
	const struct npu_fw_header *fw_hdr = &tfw->hdr;
	u32 ph_len;

	if (fw_size < FW_HLEN) {
		NPU_ERR("requested fw hlen is less than minimal NPU fw hlen\n");
		return -EINVAL;
	}

	if (le32_to_cpu(fw_hdr->magic) != NPU_FW_MAGIC) {
		NPU_ERR("not a npu fw!\n");
		return -EBADF;
	}

	if (le16_to_cpu(fw_hdr->hdr_ver) != NPU_FW_HDR_VER) {
		NPU_ERR("unsupport npu fw header: %u\n",
			      le16_to_cpu(fw_hdr->hdr_ver));
		return -EBADF;
	}

	if (le16_to_cpu(fw_hdr->hdr_len) != sizeof(struct npu_fw_header)) {
		NPU_ERR("npu fw header length mismatch\n");
		return -EBADF;
	}

	if (fw_hdr->part_hdr_len != sizeof(struct npu_fw_part_hdr)) {
		NPU_ERR("unsupport npu fw header len: %u\n",
			      fw_hdr->part_hdr_len);
		return -EBADF;
	}

	if (!mtk_npu_fw_support_plat(fw_hdr)) {
		NPU_ERR("unsupport npu platform fw: %u\n",
			le16_to_cpu(fw_hdr->plat_id));
		return -EBADF;
	}

	if (fw_hdr->role >= __NPU_ROLE_TYPE_MAX) {
		NPU_ERR("unsupport npu role: %u\n", fw_hdr->role);
		return -EBADF;
	}

	if (fw_hdr->num_parts > __NPU_PART_TYPE_MAX) {
		NPU_ERR("number of parts exceeds npu' support: %u\n",
			fw_hdr->num_parts);
		return -EBADF;
	}

	ph_len = fw_hdr->part_hdr_len * fw_hdr->num_parts;
	if (ph_len > fw_size - FW_HLEN ||
	    le32_to_cpu(fw_hdr->payload_len) > fw_size - FW_HLEN - ph_len) {
		NPU_ERR("firmware incomplete\n");
		return -EBADF;
	}

	return 0;
}

static int mtk_npu_fw_init_part_data(const struct npu_fw *fw,
				     struct npu_fw_part *part)
{
	const struct npu_fw_part_hdr *phdr;
	size_t part_off = FW_PART_HLEN(fw) * FW_NUM_PARTS(fw);
	u32 remaining = le32_to_cpu(fw->hdr.payload_len);
	u32 tcm = FW_ROLE(fw) == NPU_ROLE_TYPE_MGMT ? CORE_M_XTCM_LEN : CORE_X_XTCM_LEN;
	u8 i;

	for (i = 0; i < FW_NUM_PARTS(fw); i++) {
		u32 size, limit;
		u8 type;

		phdr = (const struct npu_fw_part_hdr *)FW_PART_HDR(fw, i);
		type = phdr->part_type;
		if (type >= __NPU_PART_TYPE_MAX || part->hdr[type])
			return -EBADF;

		size = le32_to_cpu(phdr->size);
		limit = type == NPU_PART_TYPE_L2SRAM ? L2SRAM_COM_LEN : tcm;
		if (type != NPU_PART_TYPE_METADATA && size > limit)
			return -EBADF;
		if (size > round_down(remaining, PAYLOAD_ALIGNMENT))
			return -EBADF;

		part->hdr[type] = phdr;
		part->payload[type] = FW_DATA(fw) + part_off;
		part_off += ALIGN(size, PAYLOAD_ALIGNMENT);
		remaining -= ALIGN(size, PAYLOAD_ALIGNMENT);
	}

	for (i = NPU_PART_TYPE_IRAM0; i < NPU_PART_TYPE_METADATA; i++)
		if (!part->hdr[i])
			return -EBADF;

	return 0;
}

#if defined(CONFIG_MTK_NPU_SECURE_FW)
static int mtk_npu_fw_smc(u32 smc_id,
			  u64 x1,
			  u64 x2,
			  u64 x3,
			  u64 x4,
			  struct arm_smccc_res *res)
{
	if (!res)
		return -EINVAL;

	arm_smccc_smc(smc_id, x1, x2, x3, x4, 0, 0, 0, res);

	return res->a0;
}

static int __mtk_npu_fw_bring_up_core(const void *fw, u32 fw_size)
{
	struct arm_smccc_res res = {0};
	dma_addr_t fw_paddr;
	void *fw_vaddr;
	u32 order = 0;
	u32 psize;
	int ret;

	psize = (fw_size / PAGE_SIZE) + 1;
	while ((1 << order) < psize)
		order++;

	fw_vaddr = __get_free_pages(GFP_KERNEL, order);
	if (!fw_vaddr)
		return -ENOMEM;

	memcpy(fw_vaddr, fw, fw_size);

	fw_paddr = dma_map_single(npu.dev, fw_vaddr, PAGE_SIZE, DMA_TO_DEVICE);
	if (dma_mapping_error(npu.dev, fw_paddr)) {
		ret = -ENOMEM;
		goto dma_map_err;
	}
	/* make sure firmware data is written and mapped to buffer */
	wmb();

	ret = mtk_npu_fw_smc(MTK_SIP_NPU_LOAD, 0, fw_paddr, fw_size, 0, &res);
	if (ret)
		NPU_ERR("npu secure firmware load failed: %d\n", ret);

	dma_unmap_single(npu.dev, fw_paddr, fw_size, DMA_TO_DEVICE);

dma_map_err:
	free_pages(fw_vaddr, order);

	return ret;
}
#else /* !defined(CONFIG_MTK_NPU_SECURE_FW) */
static u32 mtk_npu_fw_get_boot_addr(struct npu_fw_part *part)
{
	const struct npu_fw_part_hdr *hdr = NULL;
	u32 boot_addr = NPU_DEFAULT_BOOT_ADDR;
	u32 i;

	for (i = NPU_PART_TYPE_IRAM0; i < NPU_PART_TYPE_METADATA; i++) {
		hdr = part->hdr[i];

		if (le16_to_cpu(hdr->flags) & FW_PART_BOOT_OVERRIDE) {
			boot_addr = npu_boot_configs[i].boot_addr;

			if (le16_to_cpu(hdr->flags) & FW_PART_LOAD_ADDR_OVERRIDE)
				boot_addr = le32_to_cpu(hdr->value[0]);
		}
	}

	return boot_addr;
}

static void __mtk_npu_fw_load_data(const struct npu_fw_part_hdr *phdr,
				   const void *payload,
				   u32 addr)
{
	int ofs;

	for (ofs = 0; ofs < le32_to_cpu(phdr->size); ofs += 0x4)
		npu_write(addr + ofs, *(u32 *)(payload + ofs));
}

static int mtk_npu_fw_load_core_mgmt(struct npu_fw_part *part)
{
	if (!part)
		return -ENODEV;

	__mtk_npu_fw_load_data(part->hdr[NPU_PART_TYPE_IRAM0],
				part->payload[NPU_PART_TYPE_IRAM0],
				TOP_CORE_M_ITCM);

	__mtk_npu_fw_load_data(part->hdr[NPU_PART_TYPE_DRAM0],
				part->payload[NPU_PART_TYPE_DRAM0],
				TOP_CORE_M_DTCM);

	__mtk_npu_fw_load_data(part->hdr[NPU_PART_TYPE_L2SRAM],
				part->payload[NPU_PART_TYPE_L2SRAM],
				TOP_L2SRAM_COM);

	return 0;
}

static int mtk_npu_fw_bring_up_core_mgmt(struct npu_fw_part *part)
{
	int ret = 0;

	/* setup boot address */
	npu_write(TOP_CORE_M_RESET_VECTOR, mtk_npu_fw_get_boot_addr(part));

	/* de-assert core reset */
	npu_write(TOP_CORE_NPU_SW_RST, 0);

	/* enable run stall */
	npu_write(TOP_CORE_NPU_CTRL, 0x1);

	/* enable ext bootup sel */
	npu_write(TOP_CORE_M_STAT_VECTOR_SEL, 0x1);

	/* toggle reset */
	npu_write(TOP_CORE_NPU_SW_RST, 0x1);
	npu_write(TOP_CORE_NPU_SW_RST, 0x0);

	/* load firmware */
	ret = mtk_npu_fw_load_core_mgmt(part);
	if (ret) {
		NPU_ERR("load core mgmt fw failed: %d\n", ret);
		return ret;
	}

	/* release run stall */
	npu_write(TOP_CORE_NPU_CTRL, 0);

	return ret;
}

static int mtk_npu_fw_load_core_offload(struct npu_fw_part *part,
					enum core_id core)
{
	if (!part)
		return -ENODEV;

	if (core >= CORE_OFFLOAD_NUM)
		return -EPERM;

	__mtk_npu_fw_load_data(part->hdr[NPU_PART_TYPE_IRAM0],
				part->payload[NPU_PART_TYPE_IRAM0],
				CLUST_CORE_X_ITCM(core));

	__mtk_npu_fw_load_data(part->hdr[NPU_PART_TYPE_DRAM0],
				part->payload[NPU_PART_TYPE_DRAM0],
				CLUST_CORE_X_DTCM(core));

	return 0;
}

static int __mtk_npu_fw_bring_up_core_offload(struct npu_fw_part *part,
					      enum core_id core)
{
	int ret = 0;

	/* setup boot address */
	npu_write(CLUST_CORE_X_RESET_VECTOR(core),
		mtk_npu_fw_get_boot_addr(part));

	/* de-assert core reset */
	npu_write(CLUST_CORE_NPU_SW_RST(core), 0);

	/* enable run stall */
	npu_write(CLUST_CORE_NPU_CTRL(core), 0x1);

	/* enable ext bootup sel */
	npu_write(CLUST_CORE_X_STAT_VECTOR_SEL(core), 0x1);

	/* toggle reset */
	npu_write(CLUST_CORE_NPU_SW_RST(core), 0x1);
	npu_write(CLUST_CORE_NPU_SW_RST(core), 0x0);

	/* load firmware */
	ret = mtk_npu_fw_load_core_offload(part, core);
	if (ret) {
		NPU_ERR("load core offload fw failed: %d\n", ret);
		return ret;
	}

	/* release run stall */
	npu_write(CLUST_CORE_NPU_CTRL(core), 0);

	return ret;
}

static int mtk_npu_fw_bring_up_core_offload(struct npu_fw_part *part)
{
	int ret = 0;
	u32 i = 0;

	__mtk_npu_fw_load_data(part->hdr[NPU_PART_TYPE_L2SRAM],
				part->payload[NPU_PART_TYPE_L2SRAM],
				CLUST_L2SRAM_COM);

	for (i = 0; i < CORE_OFFLOAD_NUM; i++) {
		ret = __mtk_npu_fw_bring_up_core_offload(part, i);
		if (ret)
			return ret;
	}

	return ret;
}

static int __mtk_npu_fw_bring_up_core(const struct npu_fw *tfw,
				      struct npu_fw_part *part)
{
	int ret = 0;

	if (!tfw || !part)
		return -EINVAL;

	/* bring up core by role */
	switch (FW_ROLE(tfw)) {
	case NPU_ROLE_TYPE_MGMT:
		ret = mtk_npu_fw_bring_up_core_mgmt(part);

		break;
	case NPU_ROLE_TYPE_CLUSTER:
		ret = mtk_npu_fw_bring_up_core_offload(part);

		break;
	default:
		NPU_ERR("unsupport npu fw role\n");

		return -EBADF;
	}

	return ret;
}
#endif /* defined(CONFIG_MTK_NPU_SECURE_FW) */

static int mtk_npu_fw_get_info(const struct npu_fw *tfw, struct npu_fw_part *part)
{
	const struct npu_fw_part_hdr *phdr;
	const u8 *payload;
	struct npu_fw_info *fw_info;
	struct npu_fw_attr *attrs;
	u32 kofs, klen, vofs, vlen;
	u32 meta_len;
	int ret = -ENOMEM;
	u32 nattr;
	int i;

	if (!tfw || !part)
		return -EINVAL;

	if (FW_ROLE(tfw) >= __NPU_ROLE_TYPE_MAX)
		return -EINVAL;

	phdr = part->hdr[NPU_PART_TYPE_METADATA];
	payload = part->payload[NPU_PART_TYPE_METADATA];
	if (!phdr || !payload)
		return 0;

	meta_len = le32_to_cpu(phdr->size);
	if (!meta_len)
		return 0;

	if (meta_len < sizeof(u32))
		return -EBADF;
	nattr = le32_to_cpu(*(const u32 *)payload);
	if (!nattr)
		return 0;
	if (nattr > (meta_len - sizeof(u32)) / (2 * sizeof(u32)))
		return -EBADF;

	fw_info = &npu_fw_infos[FW_ROLE(tfw)];
	attrs = devm_kcalloc(npu.dev, nattr, sizeof(*attrs), GFP_KERNEL);
	if (!attrs)
		return -ENOMEM;

	for (i = 0; i < nattr; i++) {
		const u32 *entry = (const u32 *)payload + 1 + i * 2;
		struct npu_fw_attr *attr = &attrs[i];

		kofs = le32_to_cpu(entry[0]);
		vofs = le32_to_cpu(entry[1]);
		if (kofs < (1 + 2 * nattr) * sizeof(u32) || kofs >= meta_len ||
		    vofs < (1 + 2 * nattr) * sizeof(u32) || vofs >= meta_len)
			goto malformed;
		klen = strnlen(payload + kofs, meta_len - kofs);
		vlen = strnlen(payload + vofs, meta_len - vofs);
		if (!klen || !vlen || klen == meta_len - kofs || vlen == meta_len - vofs)
			goto malformed;

		attr->property = devm_kstrdup(npu.dev, payload + kofs, GFP_KERNEL);
		if (!attr->property)
			goto err_out;
		attr->value = devm_kstrdup(npu.dev, payload + vofs, GFP_KERNEL);
		if (!attr->value) {
			devm_kfree(npu.dev, attr->property);
			goto err_out;
		}
	}

	/* Publish only a complete table. A failed boot also calls put_info. */
	mutex_lock(&npu_fw_info_lock);
	fw_info->attrs = attrs;
	fw_info->nattr = nattr;
	fw_info->git_commit_id = le64_to_cpu(FW_GIT_ID(tfw));
	fw_info->build_ts = le32_to_cpu(FW_BUILD_TS(tfw));
	mutex_unlock(&npu_fw_info_lock);

	return 0;

malformed:
	ret = -EBADF;
err_out:
	for (i = i - 1; i >= 0; i--) {
		devm_kfree(npu.dev, attrs[i].property);
		devm_kfree(npu.dev, attrs[i].value);
	}

	devm_kfree(npu.dev, attrs);

	return ret;
}

static void mtk_npu_fw_put_info(void)
{
	enum npu_role_type rtype;
	struct npu_fw_attr *attrs;
	u32 nattr;
	u32 i;

	mutex_lock(&npu_fw_info_lock);
	for (rtype = NPU_ROLE_TYPE_MGMT; rtype < __NPU_ROLE_TYPE_MAX; rtype++) {
		nattr = npu_fw_infos[rtype].nattr;
		attrs = npu_fw_infos[rtype].attrs;

		npu_fw_infos[rtype].git_commit_id = 0;
		npu_fw_infos[rtype].build_ts = 0;

		if (!nattr)
			continue;

		for (i = 0; i < nattr; i++) {
			devm_kfree(npu.dev, attrs[i].property);
			devm_kfree(npu.dev, attrs[i].value);
		}

		devm_kfree(npu.dev, attrs);

		npu_fw_infos[rtype].nattr = 0;
		npu_fw_infos[rtype].attrs = NULL;
	}
	mutex_unlock(&npu_fw_info_lock);
}

/* Loading the extension changes CX0 even before a sampler opens /proc.
 * Restrict it to the supported board and never retry it on recovery.
 */
static bool mirror_fw, rx_observer, rx_capable;

bool mtk_npu_fw_rx_capable(void)
{
	return READ_ONCE(rx_capable) && mtk_npu_fw_mirror_capable();
}

#if defined(CONFIG_MTK_NPU_MIRROR_BUNDLE) && !defined(CONFIG_MTK_NPU_SECURE_FW)
module_param(mirror_fw, bool, 0);
module_param(rx_observer, bool, 0);
MODULE_PARM_DESC(rx_observer, "Opt into the separate read-only ReBB RX task observer");
MODULE_PARM_DESC(mirror_fw, "Try CX0 mirror firmware on first boot only");
#endif

#define NPU_MIRROR_IMG "mediatek/tops-offload-mirror.img"
#define NPU_RX_IMG "mediatek/tops-offload-rx.img"

static bool image_matches(const struct firmware *fw, const char *hex)
{
	u8 expected[SHA256_DIGEST_SIZE], digest[SHA256_DIGEST_SIZE];

	if (fw->size > U32_MAX || hex2bin(expected, hex, sizeof(expected)))
		return false;
	sha256(fw->data, fw->size, digest);
	return !memcmp(digest, expected, sizeof(expected));
}

/* Only try another image before programming the offload cores. Once
 * running, never swap firmware in response to a monitor start/stop. */
static bool try_extension(const struct firmware **fw, const char *path,
			  const char *digest)
{
	const struct firmware *alt;

	if (request_firmware_direct(&alt, path, npu.dev))
		return false;
	if (!image_matches(alt, digest)) {
		release_firmware(alt);
		return false;
	}
	release_firmware(*fw);
	*fw = alt;
	return true;
}

/* Verify both vendor images before substituting the offload image. */
static bool select_mirror(const char *path, const struct firmware **fw)
{
	if (!strcmp(path, NPU_MGMT_IMG))
		return image_matches(*fw, "06e851c7f7c8fb42b797cfbaeca7a60ebbe94b23df6010c6d0efa2b5bf43fee0");

	if (strcmp(path, NPU_OFFLOAD_IMG) ||
	    !image_matches(*fw, "029354b8e39d655e4d272efc965d423912d6e5f8c6a4dce13b6eaba6cd60f955"))
		return false;

	if (rx_observer) {
		if (try_extension(fw, NPU_RX_IMG,
				  "7a9bb87a0878505451ad8e23b441b217677a0524d095b6610ebe89320a7664c8"))
			return true;
		/* Contract and capability checks must follow the selected image. */
		rx_observer = false;
		NPU_NOTICE("RX observer unavailable or mismatched, trying CX0 only\n");
	}
	return try_extension(fw, NPU_MIRROR_IMG,
			     "645ce39c15b84f74d78d39dba43618631e0bb461f9d0b6c5de4e7ea94b6e78a5");
}

static int mtk_npu_fw_bring_up_core(const char *fw_path, bool *use_mirror,
				    bool *mirror_attempted)
{
	const struct firmware *fw;
	const struct npu_fw *tfw;
	struct npu_fw_part part = {};
	struct tm tm = {0};
	int ret;

	ret = request_firmware(&fw, fw_path, npu.dev);
	if (ret) {
		NPU_ERR("request %s firmware failed\n", fw_path);
		return ret;
	}

	if (*use_mirror) {
		*use_mirror = select_mirror(fw_path, &fw);
		if (!*use_mirror)
			NPU_NOTICE("CX0 mirror image unavailable or mismatched, using stock ReBB\n");
		else if (!strcmp(fw_path, NPU_OFFLOAD_IMG)) {
			*mirror_attempted = true;
			fw_path = rx_observer ? NPU_RX_IMG : NPU_MIRROR_IMG;
		}
	}
	tfw = (const void *)fw->data;

	ret = mtk_npu_fw_valid_hdr(tfw, fw->size);
	if (ret) {
		NPU_ERR("valid fw: %s image failed: %d\n", fw_path, ret);
		goto err_out;
	}

	if (FW_ROLE(tfw) != (!strcmp(fw_path, NPU_MGMT_IMG) ?
			     NPU_ROLE_TYPE_MGMT : NPU_ROLE_TYPE_CLUSTER)) {
		ret = -EBADF;
		goto err_out;
	}

	ret = mtk_npu_fw_init_part_data(tfw, &part);
	if (ret) {
		NPU_ERR("init fw part data failed: %d\n", ret);
		goto err_out;
	}

	ret = mtk_npu_fw_get_info(tfw, &part);
	if (ret) {
		NPU_ERR("meta data initialize failed: %d\n", ret);
		goto err_out;
	}

	ret = __mtk_npu_fw_bring_up_core(tfw, &part);
	if (ret) {
		NPU_ERR("bring up core %s failed\n", fw_path);
		mtk_npu_fw_put_info();
		goto err_out;
	}

	mtk_npu_fw_get_built_date(FW_ROLE(tfw), &tm);

	NPU_NOTICE("NPU Load Firmware: %s\n", fw_path);
	NPU_NOTICE("\tFirmware version:\t%s\n",
		    mtk_npu_fw_attr_get_value(FW_ROLE(tfw), "version"));
	NPU_NOTICE("\tGit revision:\t\t%llx\n",
		    mtk_npu_fw_get_git_commit_id(FW_ROLE(tfw)));
	NPU_NOTICE("\tBuilt date:\t\t%04ld/%02d/%02d %02d:%02d:%02d\n",
		    tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
		    tm.tm_hour, tm.tm_min, tm.tm_sec);

err_out:
	release_firmware(fw);

	return ret;
}

static bool mirror_capable;

bool mtk_npu_fw_mirror_capable(void)
{
	return READ_ONCE(mirror_capable);
}

static bool has_mirror_contract(void)
{
	const struct npu_fw_info *fw = &npu_fw_infos[NPU_ROLE_TYPE_CLUSTER];
	u32 i;

	for (i = 0; i < fw->nattr; i++) {
		const struct npu_fw_attr *a = &fw->attrs[i];

		if (a->property && a->value && !strcmp(a->property, "r4-mirror") &&
		    !strcmp(a->value, rx_observer ? "cx0-rxt-v6-clust-com-d000" :
			     "cx0-net-v6-clust-com-d000"))
			return true;
	}
	return false;
}

int mtk_npu_fw_bring_up_default_cores(bool *mirror_attempted)
{
	/* Variants may list the regular R4 as a fallback compatible. */
	bool use_mirror = mirror_fw && of_root &&
		of_property_match_string(of_root, "compatible", "bananapi,bpi-r4") == 0;
	int ret;

	*mirror_attempted = false;
	WRITE_ONCE(rx_capable, false);
	mirror_fw = false;

	WRITE_ONCE(mirror_capable, false);
	ret = mtk_npu_fw_bring_up_core(NPU_MGMT_IMG, &use_mirror, mirror_attempted);
	if (ret)
		return ret;

	ret = mtk_npu_fw_bring_up_core(NPU_OFFLOAD_IMG, &use_mirror, mirror_attempted);
	if (!ret && use_mirror) {
		if (!has_mirror_contract())
			return -EPROTO;
		WRITE_ONCE(rx_capable, rx_observer);
		WRITE_ONCE(mirror_capable, true);
	}

	return ret;
}

#if defined(CONFIG_MTK_NPU_CORE_DEBUG)
static void mtk_npu_fw_enable_core_debug(void)
{
	u32 i;

	npu_write(TOP_CORE_DBG_CTRL, 0x3F);
	npu_write(CLUST_CORE_DBG_CTRL, 0x1F);

	npu_write(TOP_CORE_OCD_CTRL, 0x1);

	for (i = 0; i < CORE_OFFLOAD_NUM; i++)
		npu_write(CLUST_CORE_OCD_CTRL(i), 0x1);
}
#endif /* defined(CONFIG_MTK_NPU_CORE_DEBUG) */

void mtk_npu_fw_stop_default_cores(void)
{
	u32 core;

	/* Use the same stall/reset bits as the firmware boot sequence. */
	npu_write(TOP_CORE_NPU_CTRL, 1);
	npu_write(TOP_CORE_NPU_SW_RST, 1);
	for (core = 0; core < CORE_OFFLOAD_NUM; core++) {
		npu_write(CLUST_CORE_NPU_CTRL(core), 1);
		npu_write(CLUST_CORE_NPU_SW_RST(core), 1);
	}
	/* Complete the posted reset writes before clock and power removal. */
	npu_read(CLUST_CORE_NPU_SW_RST(CORE_OFFLOAD_NUM - 1));
}

void mtk_npu_fw_clean_up(void)
{
	WRITE_ONCE(mirror_capable, false);
	mtk_npu_fw_put_info();
}

int mtk_npu_fw_init(struct platform_device *pdev)
{
/* TODO: move to somewhere else */
#if defined(CONFIG_MTK_NPU_CORE_DEBUG)
	mtk_npu_enable_core_debug();
#endif /* defined(CONFIG_MTK_NPU_CORE_DEBUG) */

	return 0;
}
