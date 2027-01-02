/*
 ***************************************************************************
 * MediaTek Inc.
 *
 * All rights reserved. source code is an unpublished work and the
 * use of a copyright notice does not imply otherwise. This source code
 * contains confidential trade secret material of MediaTek. Any attempt
 * or participation in deciphering, decoding, reverse engineering or in any
 * way altering the source code is stricitly prohibited, unless the prior
 * written consent of MediaTek, Inc. is obtained.
 ***************************************************************************

	Module Name: wifi_offload
	warp_fwdl.c
*/
#include "warp.h"
#include "warp_hw.h"
#include <linux/firmware.h>
#include <linux/delay.h>

#define WOCPU_DATA_DEV_NODE "mediatek,wocpu_data"
#define WOCPU_BOOT_DEV_NODE "mediatek,wocpu_boot"
#define FW_DL_TIMEOUT		(3 * HZ)

struct wo_fwdl_host_mode_ctrl *wo_host_exist = NULL;
EXPORT_SYMBOL(wo_host_exist);

static void img_get_8bit(u8 *dest, u8 **src, u32 cnt)
{
	u32 i;

	for (i = 0; i < cnt; i++) {
		dest[i] = *(*src + i);
	}

	*src += cnt;
}

static void img_get_32bit(u32 *dest, u8 **src, u32 cnt)
{
	u32 i;

	for (i = 0; i < cnt; i++) {
		dest[i] = (u32)(((u32)*(*src + (i * 4) + 3) << 24) |
						   (*(*src + (i * 4) + 2) << 16) |
						   (*(*src + (i * 4) + 1) <<  8) |
						   (*(*src + (i * 4))     <<  0));
	}

	*src += cnt * 4;
}

static int get_region_info(struct fwdl_region *region, const char *compat, u8 dts_idx)
{
	struct device_node *node;
	struct resource res;
	int rc;

	node = of_find_compatible_node(NULL, NULL, compat);
	if (!node) {
		warp_dbg(WARP_DBG_ERR,
		"%s(!node): wed_idx = %d, base_addr = 0x%p, size = 0x%x, "
		"res.start = 0x%llx, shared:%d\n",
		__func__, dts_idx, region->base_addr, region->size,
		region->base_addr_pa, region->shared);
		return -1;
	}
	rc = of_address_to_resource(node, dts_idx, &res);
	region->shared = 0;
	of_property_read_u32_index(node, "shared", 0, &region->shared);
	of_node_put(node);
	if (rc){
		warp_dbg(WARP_DBG_ERR,
		"%s(rc = %d): wed_idx = %d, base_addr = 0x%p, size = 0x%x, "
		"res.start = 0x%llx, shared:%d\n",
		__func__, rc, dts_idx, region->base_addr, region->size,
		region->base_addr_pa, region->shared);
		return -1;
	}
	if (!resource_size(&res) || resource_size(&res) > U32_MAX)
		return -EINVAL;
	region->base_addr = ioremap(res.start, resource_size(&res));
	if (!region->base_addr)
		return -ENOMEM;
	region->base_addr_pa = res.start;
	region->size = resource_size(&res);

	warp_dbg(WARP_DBG_INF,
		"%s(): wed_idx = %d, base_addr = 0x%p, size = 0x%x, "
		"res.start = 0x%llx, shared:%d\n",
		__func__, dts_idx, region->base_addr, region->size,
		region->base_addr_pa, region->shared);

	return 0;
}

/* Monitor and proc readers can overlap a firmware reset. */
static DEFINE_SPINLOCK(wo_boot_lock);

bool warp_fwdl_boot_io(struct warp_fwdl_ctrl *ctrl, unsigned long off,
		       u32 *value, bool write)
{
	struct fwdl_region *boot = &ctrl->boot_setting;
	unsigned long flags;
	bool valid = false;

	spin_lock_irqsave(&wo_boot_lock, flags);
	if (boot->base_addr && boot->size >= sizeof(u32) &&
	    off <= boot->size - sizeof(u32) && !(off & 3)) {
		valid = true;
		if (write)
			writel(*value, boot->base_addr + off);
		else
			*value = readl(boot->base_addr + off);
	} else if (!write) {
		*value = 0;
	}
	spin_unlock_irqrestore(&wo_boot_lock, flags);
	return valid;
}

static int warp_fwdl_ctrl_init_mcu_mode(struct warp_fwdl_ctrl *ctrl, u8 wed_idx)
{
	int ret;
	u8 dts_idx = wed_idx;
	struct fwdl_region boot = {};
	unsigned long flags;

	/* for backward compatible */
	warp_get_dts_idx(&dts_idx);

	ret = get_region_info(&ctrl->region[0], warp_get_wo_emi_node(wed_idx), 0);
	if (ret) {
		warp_dbg(WARP_DBG_OFF, "warp_get_wo_emi_node fail\n");
		return ret;
	}

	ret = get_region_info(&ctrl->region[1], warp_get_wo_ilm_node(wed_idx), dts_idx);
	if (ret) {
		warp_dbg(WARP_DBG_OFF, "warp_get_wo_ilm_node fail\n");
		return ret;
	}

	ret = get_region_info(&ctrl->region[2], WOCPU_DATA_DEV_NODE, 0);
	if (ret) {
		warp_dbg(WARP_DBG_OFF, "WOCPU_DATA_DEV_NODE fail\n");
		return ret;
	}

	ret = get_region_info(&boot, WOCPU_BOOT_DEV_NODE, wed_idx);
	if (ret)
		warp_dbg(WARP_DBG_OFF, "WOCPU_BOOT_DEV_NODE fail\n");
#ifdef CONFIG_WARP_V3
	/* MT7988 COM_REG0 is the last register used (offset 0x200). */
	if (!ret && boot.size < 0x204) {
		iounmap(boot.base_addr);
		return -EINVAL;
	}
#endif
	if (!ret) {
		spin_lock_irqsave(&wo_boot_lock, flags);
		ctrl->boot_setting = boot;
		spin_unlock_irqrestore(&wo_boot_lock, flags);
	}

	return ret;
}

static int warp_fwdl_ctrl_init_host_mode(struct warp_fwdl_ctrl *ctrl, u8 wed_idx)
{
	ctrl->wo_host_exist = &wo_host_exist;
	return 0;
}

static int warp_fwdl_write_wed_idx_mcu_mode(struct warp_fwdl_ctrl *ctrl,
		struct wed_entry *wed, u8 wed_idx)
{
	warp_dummy_cr_set(wed, WED_DUMMY_CR_FWDL, wed_idx + 1);
	return 0;
}

static int warp_fwdl_write_wed_idx_host_mode(struct warp_fwdl_ctrl *ctrl,
		struct wed_entry *wed, u8 wed_idx)
{
	int ret = 0;
	struct wo_fwdl_host_mode_ctrl *wo_host_exist = NULL;;

	if (ctrl == NULL) {
		ret = -1;
		warp_dbg(WARP_DBG_OFF, "%s(): invalid ctrl pointer [%p]\n", __func__,
			 ctrl);
		goto err_out;
	}

	if (*ctrl->wo_host_exist == NULL) {
		ret = -1;
		warp_dbg(WARP_DBG_OFF, "%s(): invalid host pointer [%p]\n", __func__,
			 *ctrl->wo_host_exist);
		goto err_out;
	}

	wo_host_exist = *ctrl->wo_host_exist;
	wo_host_exist->wed_idx = wed_idx;
	warp_dbg(WARP_DBG_OFF, "%s(): wed_idx = %d\n", __func__,
		 wo_host_exist->wed_idx);

err_out:
	return ret;
}

static int warp_format_wo_fw_name(char *buf, size_t buf_size,
		const char *chip_set, int keep_chip_prefix, int wed_idx)
{
	size_t chip_len;
	const char *chip_name;
	int written;

	if (!buf || !buf_size || !chip_set)
		return -1;

	chip_len = strlen(chip_set);
	if (chip_len < 2 || (!keep_chip_prefix && chip_len == 2))
		return -1;

	chip_name = keep_chip_prefix ? chip_set : chip_set + 2;
	written = snprintf(buf, buf_size, "%s_WOCPU%d_RAM_CODE_release.bin",
			chip_name, wed_idx);
	if (written < 0 || (size_t)written >= buf_size)
		return -1;

	return 0;
}

static int warp_fw_init(struct warp_entry *warp)
{
	const struct firmware *fw_entry;
	int ret = -1;
	int print_ret = 0;
	struct platform_device *pdev = warp->wed.pdev;
	struct warp_fwdl_ctrl *ctrl = &warp->woif.fwdl_ctrl;
	char bin_name[100] = {0};

#ifdef WARP_CHIP_SET
	print_ret = warp_format_wo_fw_name(bin_name, sizeof(bin_name), WARP_CHIP_SET,
			warp->wed.ver == 2 && warp->wed.sub_ver == 0, warp->idx);
	if (print_ret) {
		warp_dbg(WARP_DBG_ERR, "%s:failed to format firmware name (%d)\n",
			 __func__, print_ret);
		goto err_out;
	}
#else
	goto err_out;
#endif

	warp_dbg(WARP_DBG_INF,
		"loading %s from /lib/firmware/!\n", bin_name);

	/*  surpress warning message */
	if (request_firmware_direct(&fw_entry, bin_name, &pdev->dev) != 0) {
#ifdef CONFIG_WARP_WO_EMBEDDED_LOAD
		warp_dbg(WARP_DBG_OFF,
			"%s:fw not available(/lib/firmware/%s), loading embedded version!\n",
			__func__, bin_name);

		ctrl->bin_size = warp_get_wo_bin_size(warp->idx);
		ctrl->bin_mode = WO_FW_EMBEDDED;
#else
		warp_dbg(WARP_DBG_OFF,
				 "%s:fw not available(/lib/firmware/%s)!\n", __func__, bin_name);

		goto err_out;
#endif	/* CONFIG_WARP_WO_EMBEDDED_LOAD */
	} else {
		if (fw_entry->size > MAX_FWDL_SIZE) {
			release_firmware(fw_entry);
			return -EFBIG;
		}
		ctrl->bin_size = fw_entry->size;
		ctrl->bin_mode = WO_FW_BIN;
	}

	if (ctrl->bin_size < FW_V3_COMMON_TAILER_SIZE) {
		if (ctrl->bin_mode == WO_FW_BIN)
			release_firmware(fw_entry);
		return -EINVAL;
	}
	ctrl->bin_ptr = kmalloc(ctrl->bin_size, GFP_KERNEL);
	if (ctrl->bin_ptr) {
		memset(ctrl->bin_ptr, 0, ctrl->bin_size);

#ifdef CONFIG_WARP_WO_EMBEDDED_LOAD
		if (ctrl->bin_mode == WO_FW_EMBEDDED) {
			memcpy(ctrl->bin_ptr,
				warp_get_wo_bin_ptr(warp->idx), ctrl->bin_size);
		} else
#endif	/* CONFIG_WARP_WO_EMBEDDED_LOAD */
		{
			memcpy(ctrl->bin_ptr, fw_entry->data, ctrl->bin_size);
			release_firmware(fw_entry);
		}

		ret = 0;
	} else {
		warp_dbg(WARP_DBG_ERR,
			"%s:allocate memory for firmware failed!\n", __func__);
		if (ctrl->bin_mode == WO_FW_BIN)
			release_firmware(fw_entry);
		goto err_out;
	}

err_out:
	return ret;
}

static int warp_fwdl_mcu_mode(struct warp_fwdl_ctrl *ctrl, struct wed_entry *wed, u8 wed_idx)
{
	struct fw_info_t *info = &ctrl->fw_info;
	struct fwdl_region *dest[MAX_REGION_SIZE];
	u32 len[MAX_REGION_SIZE], offset = 0, available, count, i, j;
	static bool shared_dl_flag[MAX_REGION_SIZE];
	u8 *tail, *ptr;
	int ret;

	ret = warp_fw_init(wed->warp);
	if (ret)
		return ret;

	available = ctrl->bin_size - FW_V3_COMMON_TAILER_SIZE;
	tail = ctrl->bin_ptr + available;
	ptr = tail;
	img_get_8bit(&info->chip_id, &ptr, 1);
	img_get_8bit(&info->eco_ver, &ptr, 1);
	img_get_8bit(&info->num_of_region, &ptr, 1);
	img_get_8bit(&info->format_ver, &ptr, 1);
	img_get_8bit(&info->format_flag, &ptr, 1);
	ptr += 2;
	img_get_8bit(info->ram_ver, &ptr, sizeof(info->ram_ver));
	img_get_8bit(info->ram_built_date, &ptr, sizeof(info->ram_built_date));
	img_get_32bit(&info->crc, &ptr, 1);

	count = info->num_of_region;
	if (!count || count > MAX_REGION_SIZE ||
	    count > available / FW_V3_REGION_TAILER_SIZE)
		return -EINVAL;
	available -= count * FW_V3_REGION_TAILER_SIZE;

	/* Validate the complete image before writing any execution region. */
	for (i = 0; i < count; ++i) {
		u32 addr;

		ptr = tail - (count - i) * FW_V3_REGION_TAILER_SIZE + 16;
		img_get_32bit(&addr, &ptr, 1);
		img_get_32bit(&len[i], &ptr, 1);
		for (j = 0; j < MAX_REGION_SIZE; ++j)
			if (ctrl->region[j].base_addr && ctrl->region[j].base_addr_pa == addr)
				break;
		if (j == MAX_REGION_SIZE || !len[i] || len[i] > available ||
		    len[i] > ctrl->region[j].size)
			return -EINVAL;
		dest[i] = &ctrl->region[j];
		for (j = 0; j < i; ++j)
			if (dest[j] == dest[i])
				return -EINVAL;
		available -= len[i];
	}
	for (i = 0; i < count; ++i)
		if (dest[i] == &ctrl->region[0])
			break;
	if (i == count)
		return -EINVAL;

	warp_dbg(WARP_DBG_INF, "WO%u firmware %.*s built %.*s, %u regions\n",
		 wed_idx, (int)sizeof(info->ram_ver), info->ram_ver,
		 (int)sizeof(info->ram_built_date), info->ram_built_date, count);
	for (i = 0; i < count; ++i) {
		j = dest[i] - ctrl->region;
		if (!dest[i]->shared || !shared_dl_flag[j]) {
			memcpy_toio(dest[i]->base_addr, ctrl->bin_ptr + offset, len[i]);
			if (dest[i]->shared)
				shared_dl_flag[j] = true;
		}
		offset += len[i];
	}
	warp_fwdl_write_start_address(ctrl, ctrl->region[0].base_addr_pa, wed_idx);
	warp_fwdl_reset(ctrl, 1, wed_idx);
	return 0;
}

static int warp_fwdl_host_mode(struct warp_fwdl_ctrl *ctrl, struct wed_entry *wed, u8 wed_idx)
{
	warp_dbg(WARP_DBG_OFF, "%s(): ko mode, don't need fwdl\n", __func__);
	return 0;
}

static int warp_fwdl_ready_check_mcu_mode(struct warp_fwdl_ctrl *ctrl,
		struct wed_entry *wed)
{
	int32_t ret = 0;
	u32 v = 0;
	unsigned long timeout = jiffies+FW_DL_TIMEOUT;
	warp_dbg(WARP_DBG_INF, "%s(): waiting for wocpu\n", __func__);
	do {
		warp_dummy_cr_get(wed, WED_DUMMY_CR_FWDL, &v);
		if (v)
			usleep_range(500, 1000);
	} while (v != 0 && !time_after(jiffies, timeout));

	if (v != 0) {
		warp_dbg(WARP_DBG_OFF, "\033[0;32;31m%s(): WO FW DL failed!\033[m\n", __func__);
		ret = -1;
	} else {
		warp_dbg(WARP_DBG_OFF, "%s(): wocpu is ready\n", __func__);
	}

	return ret;
}

static void warp_fwdl_release_image(struct warp_fwdl_ctrl *ctrl)
{
	int i;

	kfree(ctrl->bin_ptr);
	ctrl->bin_ptr = NULL;
	for (i = 0; i < MAX_REGION_SIZE; ++i) {
		if (ctrl->region[i].base_addr)
			iounmap(ctrl->region[i].base_addr);
		ctrl->region[i].base_addr = NULL;
	}
}

static int warp_fwdl_ready_check_host_mode(struct warp_fwdl_ctrl *ctrl,
		struct wed_entry *wed)
{
	struct wo_fwdl_host_mode_ctrl *wo_host_exist = READ_ONCE(*ctrl->wo_host_exist);

	if (!wo_host_exist)
		return -ENODEV;
	complete(&wo_host_exist->fwdl_warp_notify_wo);
	if (!wait_for_completion_timeout(&wo_host_exist->fwdl_wo_notify_warp, FW_DL_TIMEOUT))
		return -ETIMEDOUT;
	if (wo_host_exist->wed_idx != UNDEFINE_WED_IDX) {
		warp_dbg(WARP_DBG_OFF, "%s(): wed_idx should be 0xff instead of %d\n", __func__,
			 wo_host_exist->wed_idx);
		return -1;
	}
	warp_dbg(WARP_DBG_OFF, "%s(): wo get wed_idx, fwdl ready\n", __func__);

	return 0;
}

static int warp_fwdl_ctrl_deinit_mcu_mode(struct warp_fwdl_ctrl *ctrl) {

	memset(ctrl, 0, sizeof(struct warp_fwdl_ctrl));
	return 0;
}


static int warp_fwdl_ctrl_deinit_host_mode(struct warp_fwdl_ctrl *ctrl) {

	ctrl->wo_host_exist = NULL;
	return 0;
}

static int warp_fwdl_done_check_mcu_mode(struct warp_fwdl_ctrl *ctrl) {

	return (ctrl->boot_setting.base_addr != NULL) ? WARP_ALREADY_DONE_STATUS : 0;
}


static int warp_fwdl_done_check_host_mode(struct warp_fwdl_ctrl *ctrl) {

	return (ctrl->wo_host_exist != NULL) ? WARP_ALREADY_DONE_STATUS : 0;
}

static int warp_fwdl_clear_mcu_mode(struct warp_fwdl_ctrl *ctrl) {
	unsigned long flags;
	void *base;

	spin_lock_irqsave(&wo_boot_lock, flags);
	base = ctrl->boot_setting.base_addr;
	ctrl->boot_setting.base_addr = NULL;
	spin_unlock_irqrestore(&wo_boot_lock, flags);
	if (base)
		iounmap(base);
	return 0;
}


static int warp_fwdl_clear_host_mode(struct warp_fwdl_ctrl *ctrl) {

	ctrl->wo_host_exist = NULL;
	return 0;
}





struct warp_fwdl_ops host_mode_fwdl_ops = {
	.init = warp_fwdl_ctrl_init_host_mode,
	.write_wed_idx = warp_fwdl_write_wed_idx_host_mode,
	.do_fwdl = warp_fwdl_host_mode,
	.fwdl_ready_check = warp_fwdl_ready_check_host_mode,
	.deinit = warp_fwdl_ctrl_deinit_host_mode,
	.fwdl_done_check = warp_fwdl_done_check_host_mode,
	.fwdl_clear = warp_fwdl_clear_host_mode,
};

struct warp_fwdl_ops mcu_mode_fwdl_ops = {
	.init = warp_fwdl_ctrl_init_mcu_mode,
	.write_wed_idx = warp_fwdl_write_wed_idx_mcu_mode,
	.do_fwdl = warp_fwdl_mcu_mode,
	.fwdl_ready_check = warp_fwdl_ready_check_mcu_mode,
	.deinit = warp_fwdl_ctrl_deinit_mcu_mode,
	.fwdl_done_check = warp_fwdl_done_check_mcu_mode,
	.fwdl_clear = warp_fwdl_clear_mcu_mode,
};



int warp_fwdl(struct warp_entry *warp)
{
	struct woif_entry *woif = &warp->woif;
	struct warp_fwdl_ctrl *ctrl = &woif->fwdl_ctrl;
	const struct warp_fwdl_ops *fwdl_ops;
	int ret;

	if (IS_WO_HOST_MODE)
		fwdl_ops = &host_mode_fwdl_ops;
	else
		fwdl_ops = &mcu_mode_fwdl_ops;

	ret = fwdl_ops->fwdl_done_check(ctrl);
	if (ret)
		return ret;

	ret = fwdl_ops->init(ctrl, warp->idx);
	if (!ret)
		ret = fwdl_ops->write_wed_idx(ctrl, &warp->wed, warp->idx);
	if (!ret)
		ret = fwdl_ops->do_fwdl(ctrl, &warp->wed, warp->idx);
	if (!ret) {
		ret = fwdl_ops->fwdl_ready_check(ctrl, &warp->wed);
#ifdef CONFIG_WARP_V3
		if (ret && ctrl->boot_setting.base_addr)
			warp_fwdl_reset(ctrl, 0, warp->idx);
#endif
	}
	if (fwdl_ops == &mcu_mode_fwdl_ops)
		warp_fwdl_release_image(ctrl);
	if (ret) {
		/* An old boot mapping must never turn a retry into ALREADY_DONE. */
		fwdl_ops->fwdl_clear(ctrl);
		warp_dbg(WARP_DBG_ERR, "WO%u firmware startup failed: %d\n", warp->idx, ret);
	} else {
		ctrl->status = WO_FWDL_SUCCESS;
	}
	return ret;
}

int warp_fwdl_clear(struct warp_entry *warp)
{
	struct warp_fwdl_ctrl *ctrl = &warp->woif.fwdl_ctrl;

	if (ctrl->wo_host_exist)
		return warp_fwdl_clear_host_mode(ctrl);
	return warp_fwdl_clear_mcu_mode(ctrl);
}
