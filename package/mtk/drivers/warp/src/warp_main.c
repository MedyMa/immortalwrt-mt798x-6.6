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

	Module Name: warp
	warp.c
*/

/*Main module of WHNAT, use to for register hook function and probe for wifi chip*/

#include <linux/init.h>
#include <linux/module.h>
#include "warp.h"
#include "warp_tx_diag.h"
#include "warp_proc.h"
#include "warp_hw.h"
#include "wed.h"
#include "warp_bm.h"
#include "warp_meminfo_list.h"
#include "warp_fwdl.h"


/*wo interface*/
#include "mcu/warp_woif.h"
#include "mcu/warp_wo.h"
#include "warp_shadow.h"

/*
* extern functions from other files
*/
extern int warp_entry_proc_init(struct warp_ctrl *warp_ctrl,
				struct warp_entry *warp);
extern void warp_entry_proc_exit(struct warp_ctrl *warp_ctrl,
				 struct warp_entry *warp);
extern int warp_ctrl_proc_init(struct warp_ctrl *warp_ctrl);
extern void warp_ctrl_proc_exit(struct warp_ctrl *warp_ctrl);
extern void warp_ctrl_proc_quiesce(struct warp_ctrl *warp_ctrl);
extern void warp_entry_proc_quiesce(struct warp_entry *warp);
extern int wed_entry_proc_init(struct warp_entry *warp, struct wed_entry *wed);
extern void wed_entry_proc_exit(struct warp_entry *warp, struct wed_entry *wed);
extern int wdma_entry_proc_init(struct warp_entry *warp,
				struct wdma_entry *wdma);
extern void wdma_entry_proc_exit(struct warp_entry *warp,
				 struct wdma_entry *wdma);

extern int rxbm_proc_init(struct warp_entry *warp, struct wed_entry *wed);
extern void rxbm_proc_exit(struct warp_entry *warp, struct wed_entry *wed);
extern int wed_ser_init(struct wed_entry *wed);
extern void wed_ser_exit(struct wed_entry *wed);
extern void wo_proc_exit(struct warp_entry *warp);
extern void wo_exep_proc_exit(struct warp_entry *warp);

/*
 *   Definition
*/
#define DRIVER_DESC "Register for MTK WIFI-to-Eth Offload Engine"
#define WHNAT_PLATFORM_DEV_NAME "warp_dev"
/* protection for attacking if hacker modify the DTS. */
#define WED_MAX_NUM 8

static struct warp_ctrl sys_wc;

/*warp support list write here*/
static const u32 warp_support_list[] = {
	0x6639,
	0x7615,
	0x7915,
	0x7986,
	0x7981,
	0x7906,
	0x7902, /* Bellwether */
	0x7990, /* Eagle */
	0x7991,
	0x7992, /* Kite */
	0x799a,
	0x7993, /* Griffin NIC */
	0x799b,
	0x80f0, /* Blackhawk A0 */
	0x80f1,
	0
};

/*local function*/
/*
*
*/
static u8
warp_cap_support(u32 chip_id)
{
	u8 i = 0;

	while (warp_support_list[i] != 0) {
		if (chip_id == warp_support_list[i]) {
			warp_dbg(WARP_DBG_OFF, "%s(): chip_id=%x is in WHNAT support list\n", __func__,
				 chip_id);
			return 1;
		}

		i++;
	}

	return 0;
}

static inline struct warp_ctrl *
warp_ctrl_get(void)
{
	return &sys_wc;
}

static inline struct warp_bus *
warp_bus_get(void)
{
	return &sys_wc.bus;
}

/*
*
*/
u8
warp_get_ref(void)
{
	struct warp_ctrl *warp_ctrl = warp_ctrl_get();
	return warp_ctrl->warp_ref;
}

/*
*
*/
static void
warp_increase_ref(void)
{
	struct warp_ctrl *warp_ctrl = warp_ctrl_get();

	spin_lock(&warp_ctrl->warp_lock);
	warp_ctrl->warp_ref++;
	spin_unlock(&warp_ctrl->warp_lock);
}

/*
*
*/
static void
warp_decrease_ref(void)
{
	struct warp_ctrl *warp_ctrl = warp_ctrl_get();

	spin_lock(&warp_ctrl->warp_lock);
	warp_ctrl->warp_ref--;
	spin_unlock(&warp_ctrl->warp_lock);
}

/*
*
*/
static struct wifi_hw *
warp_entry_acquire(u32 slot_id)
{
	int i;
	struct warp_ctrl *warp_ctrl = warp_ctrl_get();
	struct warp_entry *entry = NULL;

	/*check is acquired or not*/
	for (i = 0; i < warp_ctrl->warp_num; i++) {
		entry = &warp_ctrl->entry[i];
		if (entry->slot_id == slot_id) {
			warp_dbg(WARP_DBG_OFF,
				 "%s(): bus slot:%d, hook to WARP, entry id=%d, entry: %p, slot_id:%d\n", __func__, i,
				 entry->idx, entry, slot_id);
			return &entry->wifi.hw;
		}
	}
	return NULL;
}

/*
*
*/
static void
warp_entry_release(struct warp_entry *warp)
{
	struct wifi_entry *wifi;
	wifi = &warp->wifi;

	warp->wifi.hw.priv = NULL;
	memset(&warp->pdriver, 0, sizeof(warp->pdriver));
}

/*
*
*/
static struct warp_entry *
warp_entry_assign_by_pdev(void *pdev)
{
	u8 i;
	struct warp_ctrl *warp_ctrl = warp_ctrl_get();
	struct warp_entry *entry;

	for (i = 0; i < warp_ctrl->warp_num; i++) {
		entry = &warp_ctrl->entry[i];

		if (entry->pdev == NULL &&
		    ((struct platform_device *)pdev)->dev.driver == &entry->pdriver.driver) {
			entry->pdev = pdev;
			warp_dbg(WARP_DBG_OFF, "%s():prob success!return entry[%d]\n", __func__, i);
			return &warp_ctrl->entry[i];
		}
		else
			warp_dbg(WARP_DBG_INF, "%s(): fail entry:[%d]\n", __func__, i);
	}

	return NULL;
}

/*
*
*/
static struct warp_entry *
warp_entry_get_by_privdata(void *priv_data)
{
	unsigned char i;
	struct warp_ctrl *warp_ctrl = warp_ctrl_get();

	for (i = 0; i < warp_ctrl->warp_num; i++) {

		if (warp_ctrl->entry[i].wifi.hw.priv &&
		    warp_ctrl->entry[i].wifi.hw.priv == priv_data)
			return &warp_ctrl->entry[i];
	}

	return NULL;
}

/*
*
*/
static struct warp_entry *
warp_entry_get_by_pdev(void *pdev)
{
	u8 i;
	struct warp_ctrl *wc = warp_ctrl_get();
	struct warp_entry *entry;

	for (i = 0; i < wc->warp_num; i++) {
		entry = &wc->entry[i];

		if (entry->pdev == pdev)
			return &wc->entry[i];
	}

	return NULL;
}


/*
*
*/
struct warp_entry *
warp_entry_get_by_idx(u8 wed_idx)
{
	u8 i;
	struct warp_ctrl *wc = warp_ctrl_get();
	struct warp_entry *entry;

	for (i = 0; i < wc->warp_num; i++) {
		entry = &wc->entry[i];

		if (entry->idx == wed_idx)
			return &wc->entry[i];
	}

	return NULL;
}


/*
*
*/
#define  warp_entry_release_pdev(warp)\
	((struct warp_entry *) warp)->pdev = NULL

#ifdef WED_RX_HW_RRO_2_0
/*
*
*/
static int
warp_set_rrocfg(struct wed_entry *wed, u8 wed_idx, struct wifi_hw *hw)
{
	struct wed_rro_ctrl *rro_ctrl = &wed->res_ctrl.rx_ctrl.rro_ctrl;
	struct wo_cmd_wedcfg_para wedcfg_para = {0};

	struct warp_msg_cmd cmd = {0};

	warp_dbg(WARP_DBG_OFF, "%s(): wed_idx:%d\n", __func__, wed_idx);


	wedcfg_para.ring[WO_MIOD_RING].baseaddr = (unsigned long)
			rro_ctrl->miod_desc_base_mcu_view;

	wedcfg_para.ring[WO_MIOD_RING].maxcnt = rro_ctrl->miod_cnt;
	wedcfg_para.ring[WO_MIOD_RING].unit_sz = rro_ctrl->miod_entry_size;

	wedcfg_para.ring[WO_FBCMD_RING].baseaddr =
			(wedcfg_para.ring[WO_MIOD_RING].baseaddr +
			rro_ctrl->miod_cnt * rro_ctrl->miod_entry_size);

	wedcfg_para.ring[WO_FBCMD_RING].maxcnt = rro_ctrl->fdbk_cnt;
	wedcfg_para.ring[WO_FBCMD_RING].unit_sz = 4;
	wedcfg_para.wed_baseaddr = wed->base_addr;
	wedcfg_para.mac_ver = hw->mac_ver;

	cmd.param.cmd_id = WO_CMD_WED_CFG;
	cmd.param.to_id = MODULE_ID_WO;
	cmd.param.wait_type = WARP_MSG_WAIT_TYPE_RSP_STATUS;
	cmd.param.timeout = 3000;
	cmd.msg = (u8 *)&wedcfg_para;
	cmd.msg_len = sizeof(struct wo_cmd_wedcfg_para);

	return warp_msg_send_cmd(wed_idx, &cmd);

}

static void
warp_wo_exit(struct warp_ctrl *warp_ctrl)
{
	u32 num = wed_get_entry_num();
	u32 i = 0;

	if (warp_ctrl->warp_num != num)
		warp_dbg(WARP_DBG_ERR,
			"%s(): Error: wed_get_entry_num() = %d is diff. from warp_ctrl->warp_num = %d\n",
			__func__, num, warp_ctrl->warp_num);

	for (i = 0; i < warp_ctrl->warp_num; i++) {
		struct warp_entry *entry = &warp_ctrl->entry[i];

		if (entry == NULL)
			warp_dbg(WARP_DBG_ERR, "%s(): warp_ctrl->entry is NULL!\n", __func__);

		if (entry->woif.wo_ctrl.cur_state != WO_STATE_UNDEFINED) {
			warp_whole_chip_wo_reset();
			warp_wo_set_apsrc_idle(entry->idx);
			break;
		}
	}
}
#endif /* WED_RX_HW_RRO_2_0 */
/*
 *
 */
static int
warp_set_dma_mask(struct platform_device *pdev, struct wifi_hw *hw)
{
	if (hw->non_coherent_dma_addr_size > 32) {
		if (!dma_set_mask(&pdev->dev, DMA_BIT_MASK(hw->non_coherent_dma_addr_size))) {
			dev_info(&pdev->dev, "Using %dbit DMA for streaming map\n",
					hw->non_coherent_dma_addr_size);
		} else if (!dma_set_mask(&pdev->dev, DMA_BIT_MASK(32))) {
			dev_info(&pdev->dev, "Using 32bit DMA for streaming map\n");
		} else {
			dev_err(&pdev->dev, "No usable streaming DMA configuration, aborting\n");
			return -1;
		}
	} else {
		if (!dma_set_mask(&pdev->dev, DMA_BIT_MASK(32))) {
			dev_info(&pdev->dev, "Using 32bit DMA for streaming map\n");
		} else {
			dev_err(&pdev->dev, "No usable streaming DMA configuration, aborting\n");
			return -1;
		}
	}
	if (hw->coherent_dma_addr_size > 32) {
		if (!dma_set_coherent_mask(&pdev->dev, DMA_BIT_MASK(hw->coherent_dma_addr_size))) {
			dev_info(&pdev->dev, "Using %dbit DMA for coherent map\n",
					hw->coherent_dma_addr_size);
		} else if (!dma_set_coherent_mask(&pdev->dev, DMA_BIT_MASK(32))) {
			dev_info(&pdev->dev, "Using 32bit DMA for coherent map\n");
		} else {
			dev_err(&pdev->dev, "No usable coherent DMA configuration, aborting\n");
			return -1;
		}
	} else {
		if (!dma_set_coherent_mask(&pdev->dev, DMA_BIT_MASK(32))) {
			dev_info(&pdev->dev, "Using 32bit DMA for coherent map\n");
		} else {

			dev_err(&pdev->dev, "No usable coherent DMA configuration, aborting\n");
			return -1;
		}
	}
	return 0;
}


/*
 *
 */
static int
warp_probe(struct platform_device *pdev)
{
#ifdef WED_RX_HW_RRO_2_0
	u32 i, heart_beat = 0;
#endif
	u8 enable = 1;
	struct warp_entry *warp;
	struct wed_entry *wed;
	struct wdma_entry *wdma;
	struct wifi_entry *wifi;
	struct wifi_hw *hw;
	struct warp_bus *bus = warp_bus_get();
	int ret;

	warp = warp_entry_assign_by_pdev(pdev);

	if (warp == NULL) {
		warp_dbg(WARP_DBG_ERR, "%s(): probe fail since warp/pdev is Full !\n", __func__);
		return -1;
	}

	memset(&warp->wdma.res_ctrl, 0, sizeof(warp->wdma.res_ctrl));
	warp->initialized = false;
	/* register warp msg */
#ifdef WED_RX_HW_RRO_2_0
	ret = warp_msg_init(warp->idx);
	if (ret) {
		warp_entry_release_pdev(warp);
		return ret;
	}
#endif

	/*pre-allocate wifi information*/
	wifi = &warp->wifi;
	hw = &wifi->hw;

	ret = warp_set_dma_mask(pdev, hw);
	if (ret)
		goto err_msg;

	/*build sw base cr mirror mapping */
	warp_mtable_build_hw(warp);
	/*initial wed entry */
	wed = &warp->wed;
	wed->warp = warp;
	wed->sw_conf = &warp->sw_conf;
	ret = wed_init(pdev, warp->idx, wed);
	if (ret)
		goto err_msg;
	wed_entry_proc_init(warp, wed);
#ifdef WED_RX_D_SUPPORT
	rxbm_proc_init(warp, wed);
#endif
	/*initial wdma entry*/
	wdma = &warp->wdma;
	wdma->warp = warp;
	wdma->sw_conf = &warp->sw_conf;
	ret = wdma_init(pdev, warp->idx, wdma, wed->ver);
	if (ret)
		goto err_wed;
	wdma_entry_proc_init(warp, wdma);
#ifdef WED_INTER_AGENT_SUPPORT
	/*request irq*/
	wifi_chip_set_irq(wifi, WIFI_REQUEST_IRQ, wed->irq);
	/*set msi group setting for wed*/
	if (hw->msi_enable)
		warp_bus_msi_set(warp, bus, enable);
	/*wifi chip related setting*/
	wifi_chip_probe(wifi, wed->irq, wed->ver, wed->sub_ver,
			wed->branch, wed->hw_cap);
	/*after wifi probe should write wpdma mask to wed*/
	warp_pdma_mask_set_hw(wed, *wifi->hw.p_int_mask);
	/*bus hw configuration*/
	warp_bus_set_hw(wed, bus, warp->idx, wifi->hw.msi_enable, wifi->hw.hif_type);
	/*wifi hw configuration*/
	warp_wifi_set_hw(wed, wifi);
#endif
	/*wo interface initial*/
#ifdef WED_RX_HW_RRO_2_0
	ret = woif_init(warp, bus);
	if (ret < 0) {
		warp_dbg(WARP_DBG_INF, "%s(): WO FM DL failed!\n", __func__);
		if (warp->woif.fwdl_ctrl.boot_setting.base_addr) {
			warp_fwdl_get_wo_heartbeat(&warp->woif.fwdl_ctrl, &heart_beat, warp->idx);
			warp_dbg(WARP_DBG_ERR, "%s()wo heartbeat: 0x%x!\n", __func__, heart_beat);
		}
		/* dump WO PC LR log for 2 times*/
		warp_dbg(WARP_DBG_ERR, "%s()======WO PC LR dump======\n", __func__);
		for (i = 0; i < 2; i++) {
			warp_wo_pc_lr_cr_dump(warp->idx);
		}
		warp_dbg(WARP_DBG_ERR, "%s()======WO PC LR dump======\n", __func__);
		woif_exit(&warp->woif);
		goto err_wifi;
	}
#endif
	/* The monitor may access WED, WDMA and Wi-Fi: publish it last. */
	ret = wed_ser_init(wed);
	if (ret)
		goto err_wo;
	warp->initialized = true;
	if (wifi->ops->set_attach)
		wifi->ops->set_attach(wifi->hw.priv, true);

	warp_dbg(WARP_DBG_INF, "%s(): platform device probe is done\n", __func__);
	return 0;
err_wo:
#ifdef WED_RX_HW_RRO_2_0
	wo_proc_exit(warp);
	wo_exep_proc_exit(warp);
	woif_exit(&warp->woif);
err_wifi:
#endif
#ifdef WED_INTER_AGENT_SUPPORT
	wifi_chip_set_irq(wifi, WIFI_FREE_IRQ, wed->irq);
	if (hw->msi_enable)
		warp_bus_msi_set(warp, bus, 0);
	warp_bus_reset_hw(wed, bus, warp->idx);
	wifi_chip_remove(wifi);
#endif
	wdma_entry_proc_exit(warp, wdma);
	wdma_exit(pdev, wdma);
err_wed:
#ifdef WED_RX_D_SUPPORT
	rxbm_proc_exit(warp, wed);
#endif
	wed_entry_proc_exit(warp, wed);
	wed_exit(pdev, wed);
err_msg:
#ifdef WED_RX_HW_RRO_2_0
	warp_msg_deinit(warp->idx);
#endif
	warp_entry_release_pdev(warp);
	return ret;
}


/*
*
*/
static int
warp_remove(struct platform_device *pdev)
{
	struct warp_entry *warp;
	struct wed_entry *wed;
	struct wdma_entry *wdma;
	struct wifi_entry *wifi;
	struct wifi_hw *hw;
	struct warp_bus *bus = warp_bus_get();
	u8 enable = 0;

	warp = warp_entry_get_by_pdev(pdev);

	if (warp == NULL) {
		warp_dbg(WARP_DBG_ERR, "%s(): remove faild since can't find warp entry!\n",
			 __func__);
		return -ENODEV;
	}

	wed = &warp->wed;
	wdma = &warp->wdma;
	wifi = &warp->wifi;
	hw = &wifi->hw;

	/* Drain diagnostic readers while their WED/WDMA storage is still live. */
#if defined(CONFIG_MTK_WDMA_SHADOW) && defined(CONFIG_WARP_V3)
	WRITE_ONCE(warp->wed.shadow_stage, WED_SHADOW_OFF);
	mtk_shadow_offline(warp->idx);
#endif
	warp_entry_proc_quiesce(warp);
	/* Stop the monitor before clearing IRQ, Wi-Fi or WDMA resources. */
	wed_ser_exit(wed);
	warp->initialized = false;
	if (wifi->ops->set_attach)
		wifi->ops->set_attach(wifi->hw.priv, false);

	/* Drain WO callbacks before releasing their Wi-Fi and WDMA state. */
#ifdef WED_RX_HW_RRO_2_0
	wo_proc_exit(warp);
	wo_exep_proc_exit(warp);
	woif_exit(&warp->woif);
	/* Join the control worker before freeing rings or reusing this slot. */
	warp_msg_deinit(warp->idx);
#endif

	/*free irq*/
	wifi_chip_set_irq(wifi, WIFI_FREE_IRQ, wed->irq);
	/*restore pcie msi group setting*/
	if (hw->msi_enable)
		warp_bus_msi_set(warp, bus, enable);

	/*reset bus reg*/
	warp_bus_reset_hw(wed, bus, warp->idx);
	/*remove wifi related setting*/
	wifi_chip_remove(wifi);
	/*remove wdma related setting*/
	wdma_entry_proc_exit(warp, wdma);
	wdma_exit(pdev, wdma);
	/*remove wed related setting*/
#ifdef WED_RX_D_SUPPORT
	rxbm_proc_exit(warp, wed);
#endif
	wed_entry_proc_exit(warp, wed);
	wed_exit(pdev, wed);

	/*reomve warp entry from warp_ctrl*/
	warp_entry_release_pdev(warp);
	return 0;
}

/*
 *
 */
static int
warp_get_swconf_from_dts(struct sw_conf_t *sw_conf, u8 wed_idx)
{
	struct device_node *node = NULL;
	u32 num = 0;
	const char *enable = NULL;

	if (wed_idx == 0)
		node = of_find_compatible_node(NULL, NULL, WED0_DEV_NODE);
	else
		node = of_find_compatible_node(NULL, NULL, WED1_DEV_NODE);

	if (!node) {
		warp_dbg(WARP_DBG_INF,
				 "%s: can't found node of %s from dts, use default!\n",
				 __func__, (wed_idx) ? WED1_DEV_NODE : WED0_DEV_NODE);
		return -1;
	}

	if (of_property_read_string(node, "dy_txbm_enable", &enable)) {
		warp_dbg(WARP_DBG_INF, "%s(): get dy_txbm_enable from DTS fail! remain:%s\n",
				 __func__, (sw_conf->txbm.enable) ? "true" : "false");
	} else {
		warp_dbg(WARP_DBG_INF, "%s(): get dy_txbm_enable = %s!!\n", __func__, enable);

		sw_conf->txbm.enable = (strcmp(enable, "true") == 0) ? true : false;
	}

	if (of_property_read_u32_index(node, "dy_txbm_alt_quota", 0, &num)) {
		warp_dbg(WARP_DBG_INF, "%s(): get dy_txbm_alt_quota from DTS fail! remain:%d\n",
				 __func__, sw_conf->txbm.alt_quota);
	} else {
		warp_dbg(WARP_DBG_INF, "%s(): get dy_txbm_alt_quota = %d!!\n", __func__, num);

		sw_conf->txbm.alt_quota = num;
	}

	if (of_property_read_u32_index(node, "dy_txbm_low_thrd", 0, &num)) {
		warp_dbg(WARP_DBG_INF, "%s(): get dy_txbm_low_thrd from DTS fail!!\n", __func__);
	} else {
		warp_dbg(WARP_DBG_INF, "%s(): get dy_txbm_low_thrd = %d!!\n", __func__, num);

		sw_conf->txbm.buf_low = num;
	}

	if (of_property_read_u32_index(node, "dy_txbm_high_thrd", 0, &num)) {
		warp_dbg(WARP_DBG_INF, "%s(): get dy_txbm_high_thrd from DTS fail!!\n", __func__);
	} else {
		warp_dbg(WARP_DBG_INF, "%s(): get dy_txbm_high_thrd = %d!!\n", __func__, num);

		sw_conf->txbm.buf_high = num;
	}

	if (of_property_read_u32_index(node, "dy_txbm_budget", 0, &num)) {
		warp_dbg(WARP_DBG_INF, "%s(): get dy_txbm_budget from DTS fail!!\n", __func__);
	} else {
		warp_dbg(WARP_DBG_INF, "%s(): get dy_txbm_budget from = %d\n", __func__, num);

		sw_conf->txbm.budget_limit = num;
	}

	if (of_property_read_u32_index(node, "dy_txbm_budge_refill_wm", 0, &num)) {
		warp_dbg(WARP_DBG_INF, "%s(): get dy_txbm_budge_refill_wm from DTS fail! remain:%d\n",
				 __func__, sw_conf->txbm.budget_refill_watermark);
	} else {
		warp_dbg(WARP_DBG_INF, "%s(): get dy_txbm_budge_refill_wm = %d\n", __func__, num);

		sw_conf->txbm.budget_refill_watermark = num;
	}

	if (of_property_read_u32_index(node, "wdma_rx_ring_depth", 0, &num)) {
		warp_dbg(WARP_DBG_INF, "%s(): get wdma_rx_ring_depth from DTS fail! remain:%d\n",
				 __func__, sw_conf->rx_wdma_ring_depth);
	} else {
		warp_dbg(WARP_DBG_INF, "%s(): get wdma_rx_ring_depth = %d!!\n", __func__, num);

		sw_conf->rx_wdma_ring_depth = num;
	}

	if (of_property_read_u32_index(node, "txbm_init_sz", 0, &num)) {
		warp_dbg(WARP_DBG_INF, "%s(): get txbm_init_sz from DTS fail! remain:%d\n",
				 __func__, sw_conf->txbm.vld_group);
	} else {
		warp_dbg(WARP_DBG_INF, "%s(): get txbm_init_sz = %d!!\n", __func__, num);

		sw_conf->txbm.vld_group = num;
	}

	if (of_property_read_u32_index(node, "txbm_max_sz", 0, &num)) {
		warp_dbg(WARP_DBG_INF, "%s(): get txbm_max_sz from DTS fail! remain:%d\n",
				 __func__, sw_conf->txbm.max_group);
	} else {
		warp_dbg(WARP_DBG_INF, "%s(): get txbm_max_sz = %d!!\n", __func__, num);

		sw_conf->txbm.max_group = num;
	}

	if (of_property_read_string(node, "dy_rxbm_enable", &enable)) {
		warp_dbg(WARP_DBG_INF, "%s(): get dy_rxbm_enable from DTS fail! remain:%s\n",
				 __func__, (sw_conf->rxbm.enable) ? "true" : "false");
	} else {
		warp_dbg(WARP_DBG_INF, "%s(): get dy_rxbm_enable = %s!!\n", __func__, enable);

		sw_conf->rxbm.enable = (strcmp(enable, "true") == 0) ? true : false;
	}

	if (of_property_read_u32_index(node, "dy_rxbm_alt_quota", 0, &num)) {
		warp_dbg(WARP_DBG_INF, "%s(): get dy_rxbm_alt_quota from DTS fail! remain:%d\n",
				 __func__, sw_conf->rxbm.alt_quota);
	} else {
		warp_dbg(WARP_DBG_INF, "%s(): get dy_rxbm_alt_quota = %d\n", __func__, num);

		sw_conf->rxbm.alt_quota = num;
	}

	if (of_property_read_u32_index(node, "dy_rxbm_low_thrd", 0, &num)) {
		warp_dbg(WARP_DBG_INF, "%s(): get dy_rxbm_low_thrd from DTS fail!!\n", __func__);
	} else {
		warp_dbg(WARP_DBG_INF, "%s(): get dy_rxbm_low_thrd = %d\n", __func__, num);

		sw_conf->rxbm.buf_low = num;
	}

	if (of_property_read_u32_index(node, "dy_rxbm_high_thrd", 0, &num)) {
		warp_dbg(WARP_DBG_INF, "%s(): get dy_rxbm_high_thrd from DTS fail!!\n", __func__);
	} else {
		warp_dbg(WARP_DBG_INF, "%s(): get dy_rxbm_high_thrd = %d\n", __func__, num);

		sw_conf->rxbm.buf_high = num;
	}

	if (of_property_read_u32_index(node, "dy_rxbm_budget", 0, &num)) {
		warp_dbg(WARP_DBG_INF, "%s(): get dy_rxbm_budget from DTS fail!!\n", __func__);
	} else {
		warp_dbg(WARP_DBG_INF, "%s(): get dy_rxbm_budget = %d\n", __func__, num);

		sw_conf->rxbm.budget_limit = num;
	}

	if (of_property_read_u32_index(node, "dy_rxbm_budge_refill_wm", 0, &num)) {
		warp_dbg(WARP_DBG_INF, "%s(): get dy_rxbm_budge_refill_wm from DTS fail! remain:%d\n",
				 __func__, sw_conf->rxbm.budget_refill_watermark);
	} else {
		warp_dbg(WARP_DBG_INF, "%s(): get dy_rxbm_budge_refill_wm = %d\n", __func__, num);

		sw_conf->rxbm.budget_refill_watermark = num;
	}

	if (of_property_read_u32_index(node, "wdma_tx_ring_depth", 0, &num)) {
		warp_dbg(WARP_DBG_INF, "%s(): get wdma_tx_ring_depth from DTS fail! remain:%d\n",
				 __func__, sw_conf->tx_wdma_ring_depth);
	} else {
		warp_dbg(WARP_DBG_INF, "%s(): get wdma_tx_ring_depth = %d\n", __func__, num);

		sw_conf->tx_wdma_ring_depth = num;
	}

	if (of_property_read_u32_index(node, "rxbm_init_sz", 0, &num)) {
		warp_dbg(WARP_DBG_INF, "%s(): get rxbm_init_sz from DTS fail! remain:%d\n",
				 __func__, sw_conf->rxbm.vld_group);
	} else {
		warp_dbg(WARP_DBG_INF, "%s(): get rxbm_init_sz = %d\n", __func__, num);

		sw_conf->rxbm.vld_group = num;
	}

	if (of_property_read_u32_index(node, "rxbm_max_sz", 0, &num)) {
		warp_dbg(WARP_DBG_INF, "%s(): get rxbm_max_sz from DTS fail! remain:%d\n",
				 __func__, sw_conf->rxbm.max_group);
	} else {
		warp_dbg(WARP_DBG_INF, "%s(): get rxbm_max_sz = %d\n", __func__, num);

		sw_conf->rxbm.max_group = num;
	}

	return 0;
}

/*
 *
 */
static int
warp_entry_init(struct warp_entry *warp, u32 idx)
{
	struct warp_cfg *cfg = &warp->cfg;
	struct sw_conf_t *sw_conf = &warp->sw_conf;

	warp->idx = idx;
	warp->pdev = NULL;
	warp->slot_id = wed_get_slot_map(idx);
	cfg->hw_tx_en = CFG_HW_TX_SUPPORT;

	//sw_conf->txbm.enable = true;
	sw_conf->rx_wdma_ring_depth = WDMA_RX_BM_RING_SIZE;
#ifdef WED_DYNAMIC_TXBM_SUPPORT
	sw_conf->txbm.alt_quota = WED_DYNBM_LOW_GRP;
	sw_conf->txbm.buf_low = WED_DYNBM_LOW_GRP;
	sw_conf->txbm.buf_high = WED_DYNBM_HIGH_GRP;
	sw_conf->txbm.budget_limit = WED_DYNBM_LOW_GRP*4;
	sw_conf->txbm.budget_refill_watermark = WED_DYNBM_LOW_GRP*2;
#endif
#ifdef WED_HW_RX_SUPPORT
	/* 256MB solution, WFDMA ring as 1536 entry */
	//sw_conf->rxbm.enable = true;
	sw_conf->rxbm.vld_group = 26;
	sw_conf->tx_wdma_ring_depth = WDMA_RX_BM_RING_SIZE;
#endif
#ifdef WED_DYNAMIC_RXBM_SUPPORT
	/* 256MB solution, WFDMA ring as 1536 entry, minus 1 */
	sw_conf->rxbm.alt_quota = WED_DYNBM_LOW_GRP;
	//sw_conf->rxbm.buf_low = sw_conf->rxbm.vld_group - WED_DYNBM_LOW_GRP;
	sw_conf->rxbm.buf_high = 26;
	/* sufficient to 2 times of back-2-back WDAM ring full */
	sw_conf->rxbm.budget_limit = WED_DYNBM_LOW_GRP*4;
	/* half budget occupied */
	sw_conf->rxbm.budget_refill_watermark = WED_DYNBM_LOW_GRP*2;
	sw_conf->rxbm.recycle_postponed = 2;
#endif
	/* 256MB solution, 12288 tokens then equal to 96 groups */
	sw_conf->rxbm.max_group = 96;
	warp_get_swconf_from_dts(sw_conf, idx);

	return 0;
}

/*
 *
 */
static void
warp_entry_exit(struct warp_entry *warp)
{
	if (warp->wifi.hw.priv != NULL)
		warp_client_remove(warp->wifi.hw.priv);
}

/*
*
*/
static int
warp_ctrl_init(struct warp_ctrl *warp_ctrl)
{
	u32 i;
	u32 size;

	warp_ctrl->warp_num = wed_get_entry_num();
	warp_ctrl->bus.warp_num = warp_ctrl->warp_num;

	if (!warp_ctrl->warp_num || warp_ctrl->warp_num > WED_MAX_NUM ||
	    warp_ctrl->warp_num > warp_platform_wed_count()) {
		warp_dbg(WARP_DBG_ERR, "%s(): Unsupported WED count %u (maximum %u)\n", __func__,
			 warp_ctrl->warp_num, min_t(u32, WED_MAX_NUM, warp_platform_wed_count()));
		return -EINVAL;
	}

	warp_ctrl->warp_driver_idx = 0;
	size = sizeof(struct warp_entry) * warp_ctrl->warp_num;
	warp_os_alloc_mem((unsigned char **)&warp_ctrl->entry, size, GFP_ATOMIC);

	if (!warp_ctrl->entry) {
		warp_dbg(WARP_DBG_ERR, "%s(): allocate warp control entry faild!\n", __func__);
		return -ENOMEM;
	}

	memset(warp_ctrl->entry, 0, size);
	spin_lock(&warp_ctrl->warp_lock);
	warp_ctrl->warp_ref = 0;
	spin_unlock(&warp_ctrl->warp_lock);

	for (i = 0; i < warp_ctrl->warp_num; i++)
		warp_entry_init(&warp_ctrl->entry[i], i);

	return 0;
}

/*
*
*/
static void
warp_ctrl_exit(struct warp_ctrl *warp_ctrl)
{
	u32 num = wed_get_entry_num();
	u32 i;

	if (warp_ctrl->warp_num != num)
		warp_dbg(WARP_DBG_ERR, "%s(): Error: wed_get_entry_num() = %d is diff. from warp_ctrl->warp_num = %d\n",
			__func__, num, warp_ctrl->warp_num);

	for (i = 0; i < warp_ctrl->warp_num; i++)
		warp_entry_exit(&warp_ctrl->entry[i]);

	warp_os_free_mem(warp_ctrl->entry);
}

/*
*
*/
static u32
warp_cr_search(struct warp_entry *entry, u32 cr)
{
	u32 i = 0;

	while (entry->mtbl[i].wifi_cr != 0) {
		if (entry->mtbl[i].wifi_cr == cr)
			return entry->mtbl[i].warp_cr;

		i++;
	}

	warp_dbg(WARP_DBG_ALL, "%s(): can't get warp cr from wifi cr %x\n", __func__,
		 cr);
	return 0;
}

/*
*
*/
static int
warp_wpdma_ring_init_hw(struct wed_entry *wed, struct wifi_entry *wifi)
{
#if defined(WED_RX_HW_RRO_3_0) || defined(WED_RX_HW_RRO_3_1)
	struct wifi_hw *hw = &wifi->hw;
	bool wifi_cap_rro_3_0 = hw->hw_cap & BIT(WIFI_HW_CAP_RRO_3_0);
	bool wifi_cap_rro_3_1 = hw->hw_cap & BIT(WIFI_HW_CAP_RRO_3_1);
#endif

#ifdef WED_TX_SUPPORT
	warp_tx_ring_init_hw(wed, wifi);
#endif /*WED_TX_SUPPORT*/
#ifdef WED_RX_SUPPORT
	warp_rx_ring_init_hw(wed, wifi);
#endif /*WED_RX_SUPPORT*/
#ifdef WED_HW_TX_SUPPORT
	/*initial buf mgmt setting*/
	warp_tx_bm_init_hw(wed, wifi);
#endif /*WED_HW_TX_SUPPORT*/

#ifdef WED_RX_D_SUPPORT
#ifdef WED_RX_HW_RRO_2_0
	warp_rx_data_ring_init_hw(wed, wifi);
#endif
	warp_rx_bm_init_hw(wed, wifi);

#if defined(WED_RX_HW_RRO_3_0) || defined(WED_RX_HW_RRO_3_1)
	if (wifi_cap_rro_3_0 || wifi_cap_rro_3_1)
		warp_rx_rro_data_ring_init_hw(wed, wifi);
#endif
#ifdef WED_RX_HW_RRO_3_0
	if (wifi_cap_rro_3_0) {
		warp_rx_rro_page_ring_init_hw(wed, wifi);
		warp_rx_ind_cmd_init_hw(wed, wifi);
		warp_rx_page_bm_init_hw(wed, wifi);

	}
#endif
#ifdef WED_RX_HW_RRO_3_1
	if (wifi_cap_rro_3_1) {
		warp_rx_rro_3_1_ring_init_hw(wed, wifi);
		warp_rx_rro_3_1_init_hw(wed, wifi);

	}
#endif
#ifdef WED_RX_HW_RRO_2_0
	warp_rx_rro_init_hw(wed, wifi);
#endif
	return warp_rx_route_qm_init_hw(wed, wifi);
#else
	return 0;
#endif
}

inline bool
check_and_update_warp(struct warp_entry **warp, struct wed_entry **wed,
		      struct wdma_entry **wdma, struct wifi_entry **wifi, void *priv_data)
{
	struct warp_entry *_warp = warp_entry_get_by_privdata(priv_data);

	if (!_warp) {
		warp_dbg(WARP_DBG_ERR, "%s(): warp can't find for cookie:%p\n", __func__,
			 priv_data);
		return false;
	}
	*wed = &_warp->wed;
	*wdma = &_warp->wdma;
	*wifi = &_warp->wifi;
	*warp = _warp;
	return true;
}

/*
* global function
*/

/*hook handler*/
/*
*
*/
u8
warp_get_wed_idx(void *priv_data)
{
	struct warp_entry *warp;

	warp = warp_entry_get_by_privdata(priv_data);

	if (!warp)
		return 0xff;

	return warp->idx;
}
EXPORT_SYMBOL(warp_get_wed_idx);

/*
* use for wifi client read/write CR mapping to wed cr:
* wifi driver-> wed cr -> wed hw -> wifi hw cr
*/
int
warp_proxy_read(
	void *priv_data,
	unsigned int addr,
	unsigned int *value)
{
	struct warp_entry *warp = warp_entry_get_by_privdata(priv_data);
	struct wed_entry *wed;
	u32 warp_cr = 0;

	if (!warp)
		return -1;

	wed = &warp->wed;
	warp_cr = warp_cr_search(warp, addr);

	if (warp_cr == 0)
		return -1;

	warp_io_read32(wed, warp_cr, value);
	warp_dbg(WARP_DBG_ALL, "%s(): Read addr (%x)=%x\n",
		 __func__,
		 addr,
		 *value);
	return 0;
}
EXPORT_SYMBOL(warp_proxy_read);

/*
*
*/
int
warp_proxy_write(
	void *priv_data,
	u32 addr,
	u32 value)
{
	struct warp_entry *warp = warp_entry_get_by_privdata(priv_data);
	struct wed_entry *wed;
	u32 warp_cr = 0;

	if (!warp)
		return -1;

	wed = &warp->wed;
	warp_cr = warp_cr_search(warp, addr);

	if (warp_cr == 0)
		return -1;


	warp_io_write32(wed, warp_cr, value);
	warp_dbg(WARP_DBG_ALL, "%s(): Write addr (%x)=%x\n",
		 __func__,
		 addr,
		 value);
	return 0;
}
EXPORT_SYMBOL(warp_proxy_write);

int
warp_get_info(
	void *priv_data,
	struct warp_info *info)
{
	struct warp_entry *warp;
	struct wed_entry *wed;

	warp = warp_entry_get_by_privdata(priv_data);
	if (!warp)
		return -EINVAL;

	wed = &warp->wed;

	if (info->type < WARP_INFO_WED_END)
		return warp_wed_get_info(wed, info);
	else if (info->type < WARP_INFO_PAO_END)
		return 0;

	return -EOPNOTSUPP;
}
EXPORT_SYMBOL(warp_get_info);

int
warp_set_info(
	void *priv_data,
	struct warp_info *info)
{
	return -EOPNOTSUPP;
}
EXPORT_SYMBOL(warp_set_info);

/*
* client request a wifi_entry structure and inital wifi_entry value
*/
struct wifi_hw *
warp_alloc_client(u32 chip_id, u8 bus_type, u8 wed_id, u32 slot_id, void *dev)
{
	if (!warp_cap_support(chip_id)) {
		warp_dbg(WARP_DBG_ERR, "%s(): chip = %x not support wifi hardware nat feature\n",
			 __func__, chip_id);
		return NULL;
	}

	if (bus_type == BUS_TYPE_PCIE) {
		slot_id = warp_get_pcie_slot((struct pci_dev *) dev);
		if (wed_id)
			slot_id = wed_id;
	}

	warp_dbg(WARP_DBG_INF, "%s(): chip = %x, slot_id = %d\n", __func__, chip_id, slot_id);
	return warp_entry_acquire(slot_id);
}
EXPORT_SYMBOL(warp_alloc_client);

/*
* register client & using create a platform driver
*/
int
warp_register_client(struct wifi_hw *hw, struct wifi_ops *ops)
{
	int ret = 0;
	struct warp_ctrl *warp_ctrl = warp_ctrl_get();
	struct platform_driver *pdriver;
	struct wifi_entry *wifi;
	struct warp_entry *warp;
	char *name;

	if (!hw || !ops)
		return -EINVAL;
	wifi = to_wifi_entry(hw);
	warp = to_warp_entry(wifi);
	if (warp->idx >= warp_ctrl->warp_num ||
	    warp->idx >= warp_platform_wed_count())
		return -EINVAL;
	if (warp->pdriver.probe)
		return -EBUSY;

	if (!warp) {
		warp_dbg(WARP_DBG_OFF,
			 "%s(): can't acquire a new warp entry since full! priv_data: %p\n", __func__,
			 wifi->hw.priv);
		goto err;
	}
	/*assign wifi ops*/
	wifi->ops = ops;
	/*assign & create a pdriver*/
	name = kasprintf(GFP_KERNEL, "%s%u", WHNAT_PLATFORM_DEV_NAME, warp->idx);
	if (!name) {
		warp_entry_release(warp);
		return -ENOMEM;
	}

	pdriver = &warp->pdriver;
	pdriver->probe = warp_probe;
	pdriver->remove = warp_remove;
	pdriver->driver.name = name;
	pdriver->driver.owner = THIS_MODULE;
	pdriver->driver.probe_type = PROBE_FORCE_SYNCHRONOUS;
	pdriver->driver.of_match_table = warp_of_ids[warp->idx];
	ret = warp_entry_proc_init(warp_ctrl, warp);
	if (!ret)
		ret = platform_driver_register(pdriver);
	if (!ret && (!warp->pdev || !warp->initialized ||
		     warp->pdev->dev.driver != &pdriver->driver)) {
		/* Driver registration alone does not prove its hardware probe ran. */
		platform_driver_unregister(pdriver);
		ret = -ENODEV;
	}
	if (ret) {
		warp_entry_proc_exit(warp_ctrl, warp);
		kfree(name);
		warp_entry_release(warp);
		return ret;
	}
	warp_increase_ref();
	return 0;
err:
	return -1;
}
EXPORT_SYMBOL(warp_register_client);

/*
*
*/
void
warp_client_remove(void *priv_data)
{
	struct warp_entry *warp;
	struct warp_ctrl *warp_ctrl = warp_ctrl_get();

	warp = warp_entry_get_by_privdata(priv_data);

	if (!warp)
		return;

	platform_driver_unregister(&warp->pdriver);
	kfree(warp->pdriver.driver.name);
	warp_entry_release(warp);
	warp_entry_proc_exit(warp_ctrl, warp);
	warp_decrease_ref();
	warp_dbg(WARP_DBG_OFF, "%s(): warp entry clear done!!\n", __func__);
}
EXPORT_SYMBOL(warp_client_remove);

/*
*
*/
static int
warp_prepare_rings(void *priv_data, bool recovering)
{
	int ret = 0;
	struct warp_entry *warp = NULL;
	struct wed_entry *wed = NULL;
	struct wdma_entry *wdma = NULL;
	struct wifi_entry *wifi = NULL;
	struct warp_bus *bus = warp_bus_get();

#ifdef CONFIG_WARP_V3
	if (!check_and_update_warp(&warp, &wed, &wdma, &wifi, priv_data))
		return -ENODEV;
#else
	if (check_and_update_warp(&warp, &wed, &wdma, &wifi, priv_data) == false)
		goto end;
#endif

#ifdef WED_INTER_AGENT_SUPPORT
	warp_dbg(WARP_DBG_INF, "%s(): wed:%p, wdma:%p, wifi:%p\n", __func__, wed, wdma,
		 wifi);

	warp_dbg(WARP_DBG_INF, "%s(): set warp %p hw setting,idx=%d\n", __func__, warp,
		 warp->idx);
#if defined(CONFIG_MTK_WDMA_SHADOW) && defined(CONFIG_WARP_V3)
	WRITE_ONCE(wed->shadow_stage, WED_SHADOW_PREPARING);
	mtk_shadow_offline(warp->idx);
#endif
	/*hw setting for wdma enable*/
	warp_wdma_ring_init_hw(wed, wdma);
	/*initial wed*/
	warp_wed_init_hw(wed, wdma);
	/*initial wdma*/
	warp_wdma_init_hw(wed, wdma, warp->idx);

#ifdef WED_HW_TX_SUPPORT
#ifndef WED_BMU_SUPPORT
	ret = wed_txbm_init(wed, &warp->wifi.hw);
	if (ret)
		goto end;
#endif
#endif /*WED_HW_TX_SUPPORT*/

#ifdef WED_RX_D_SUPPORT
	/* wed_rx_bm init */
#ifndef WED_BMU_SUPPORT
	ret = wed_rx_bm_init(wed, &warp->wifi.hw);
	if (ret)
		goto end;
#endif
#endif

#ifdef WED_RX_HW_RRO_3_0
	if (wifi->hw.hw_cap & BIT(WIFI_HW_CAP_RRO_3_0)) {
		ret = wed_rx_page_bm_init(wed, &warp->wifi.hw);
		if (ret)
			goto end;
	}
#endif

#ifdef WED_DYNAMIC_RXBM_SUPPORT
	if (IS_WED_HW_CAP(wed, WED_HW_CAP_DYN_RXBM)) {
		ret = regist_ul_dybm_task(wed);
		if (ret)
			goto end;
	}
#endif /* WED_DYNAMIC_RXBM_SUPPORT */
	/*hw setting for wed enable*/
	ret = warp_wpdma_ring_init_hw(wed, wifi);
	if (ret)
		goto end;
	/*enable wed interrupt*/
	warp_int_ctrl_hw(wed, wifi, wdma, ALL_INT_AGENT,
			true, bus->pcie_ints_offset, warp->idx);
	/*enable wed ext interrupt*/
	warp_eint_init_hw(wed);
	warp_eint_ctrl_hw(wed, true);
#endif
#ifdef WED_RX_D_SUPPORT
#ifdef WED_RX_HW_RRO_2_0
#ifdef CONFIG_WARP_V3
	/* Both attach and SER need an ACK before enabling ring DMA. */
	ret = warp_set_rrocfg(wed, warp->idx, &warp->wifi.hw);
	if (ret) {
		warp_dbg(WARP_DBG_ERR, "WO RRO configuration failed: %d\n", ret);
		if (ret > 0)
			ret = -EIO;
		goto end;
	}
#else
	warp_set_rrocfg(wed, warp->idx, &warp->wifi.hw);
#endif
#endif
#endif

#ifdef WED_HIF_TXD_SUPPORT
#ifdef CONFIG_WARP_V3
	ret = hif_txd_init(wed);
	if (ret)
		goto end;
#else
	hif_txd_init(wed);
#endif
	hif_txd_init_hw(wed, wifi);
#endif
#ifdef WED_PAO_SUPPORT
	warp_pao_init_hw(wed, wifi);
#endif
#if defined(CONFIG_MTK_WDMA_SHADOW) && defined(CONFIG_WARP_V3)
	cmpxchg(&wed->shadow_stage, WED_SHADOW_PREPARING, WED_SHADOW_PREPARED);
#endif
end:
#ifdef CONFIG_WARP_V3
	/* SER must keep the local WO client alive. Its caller marks this
	 * bus STOP_PENDING, including failures before the START flag.
	 */
	if (ret && recovering)
		return -EINPROGRESS;
	/* HWIFI retains PCI queues and shared tokens until stop succeeds. */
	if (ret && warp_ring_exit_checked(priv_data))
		return -EINPROGRESS;
#endif
	return ret;
}

int warp_ring_init(void *priv_data)
{
	return warp_prepare_rings(priv_data, false);
}
EXPORT_SYMBOL(warp_ring_init);

int warp_ring_init_ser(void *priv_data)
{
#ifdef CONFIG_WARP_V3
	return warp_prepare_rings(priv_data, true);
#else
	return warp_ring_init(priv_data);
#endif
}
EXPORT_SYMBOL(warp_ring_init_ser);

/*
*
*/
int
warp_ring_exit_checked(void *priv_data)
{
#ifdef WED_INTER_AGENT_SUPPORT
	struct warp_entry *warp;
	struct warp_bus *bus = warp_bus_get();
	struct wifi_entry *wifi;
	struct wed_entry *wed;
	struct wdma_entry *wdma;

	if (check_and_update_warp(&warp, &wed, &wdma, &wifi, priv_data) == false)
		return -ENODEV;



#if defined(CONFIG_MTK_WDMA_SHADOW) && defined(CONFIG_WARP_V3)
	WRITE_ONCE(warp->wed.shadow_stage, WED_SHADOW_OFF);
	mtk_shadow_offline(warp->idx);
#endif
	/*Reset Ring and HW setting*/
	warp_eint_ctrl_hw(wed, false);
	warp_int_ctrl_hw(wed, wifi, wdma, ALL_INT_AGENT,
			false, bus->pcie_ints_offset, warp->idx);
	if (warp_reset_hw(wed, WARP_RESET_INTERFACE)) {
		warp_dbg(WARP_DBG_ERR, "WED%u stop incomplete, retaining rings\n", warp->idx);
		return -EBUSY;
	}

#ifdef WED_HIF_TXD_SUPPORT
	hif_txd_exit(wed);
#endif
#ifdef WED_HW_TX_SUPPORT
#ifndef WED_BMU_SUPPORT
	wed_txbm_exit(wed);
#endif
#endif
#ifdef WED_RX_D_SUPPORT
#ifndef WED_BMU_SUPPORT
	wed_rx_bm_exit(wed);
#endif
#ifdef WED_RX_HW_RRO_3_0
	if (wifi->hw.hw_cap & BIT(WIFI_HW_CAP_RRO_3_0))
		wed_rx_page_bm_exit(wed);
#endif
#ifdef WED_DYNAMIC_RXBM_SUPPORT
	if (IS_WED_HW_CAP(wed, WED_HW_CAP_DYN_RXBM))
		unregist_ul_dybm_task(wed);
#endif /* WED_DYNAMIC_RXBM_SUPPORT */
#endif /* WED_RX_D_SUPPORT */
#endif /* WED_INTER_AGENT_SUPPORT */
	return 0;
}
EXPORT_SYMBOL(warp_ring_exit_checked);

void warp_ring_exit(void *priv_data)
{
	warp_ring_exit_checked(priv_data);
}
EXPORT_SYMBOL(warp_ring_exit);

DEFINE_PER_CPU(struct warp_tx_events, warp_tx_stats);

static int warp_tx_stats_get(char *buf, const struct kernel_param *kp)
{
	struct warp_tx_events total = {};
	int cpu, len = 0;

	for_each_possible_cpu(cpu) {
		const struct warp_tx_events *e = &per_cpu(warp_tx_stats, cpu);

#define WARP_TX_SUM(name) total.name += READ_ONCE(e->name);
		WARP_TX_EVENTS(WARP_TX_SUM)
#undef WARP_TX_SUM
	}
#define WARP_TX_SHOW(name) \
	len += scnprintf(buf + len, PAGE_SIZE - len, #name "=%llu\n", \
			 (unsigned long long)total.name);
	WARP_TX_EVENTS(WARP_TX_SHOW)
#undef WARP_TX_SHOW
	return len;
}

static const struct kernel_param_ops warp_tx_stats_ops = {
	.get = warp_tx_stats_get,
};
module_param_cb(tx_events, &warp_tx_stats_ops, NULL, 0400);
MODULE_PARM_DESC(tx_events, "Cumulative WARP TX decisions across all radios");

int
warp_wlan_tx(void *priv_data, unsigned char *tx_info)
{
	struct warp_entry *warp;
	int ret = 0;

	warp = warp_entry_get_by_privdata(priv_data);

	if (!warp) {
		warp_tx_count(no_device);
		return 0;
	}

	if (wifi_hw_tx_allow(&warp->wifi, tx_info) == false) {
		warp_tx_count(hw_disallowed);
		return 0;
	}

#ifdef WED_HW_TX_SUPPORT
	{
		u32 wdma_rx_port = warp->wdma.wdma_rx_port;

		if (warp->cfg.hw_tx_en) {
			warp_tx_count(submitted);
			ret = wifi_tx_tuple_add(&warp->wifi, warp->idx, tx_info, wdma_rx_port);
		} else {
			warp_tx_count(tx_disabled);
		}
	}
#else
	warp_tx_count(tx_unbuilt);
#endif /*WED_HW_TX_SUPPORT*/

	return ret;
}
EXPORT_SYMBOL(warp_wlan_tx);

void
warp_wlan_rx(void *priv_data, unsigned char *rx_info)
{
#ifdef WED_RX_D_SUPPORT
	struct warp_entry *warp;

	warp = warp_entry_get_by_privdata(priv_data);

	if (!warp)
		return;

#ifdef WED_HW_RX_SUPPORT
	wifi_rx_tuple_add(&warp->wifi, warp->idx, rx_info);
#endif
#endif
}
EXPORT_SYMBOL(warp_wlan_rx);

/*
*
*/
void
warp_isr_handler(void *priv_data)
{
#ifdef WED_INTER_AGENT_SUPPORT
	struct warp_entry *warp;
	struct wed_entry *wed;
	unsigned int status = 0;
	unsigned int err_status = 0;

	warp = warp_entry_get_by_privdata(priv_data);

	if (!warp)
		return;

	wed = &warp->wed;

	warp_eint_ctrl_hw(wed, false);
	warp_eint_get_stat_hw(wed, &status, &err_status);
	warp_eint_work_hw(wed, status, err_status);
	warp_eint_ctrl_hw(wed, true);
#endif
}
EXPORT_SYMBOL(warp_isr_handler);

/*
*
*/
void
warp_dma_handler(void *priv_data, int dma_cfg)
{
#ifdef WED_INTER_AGENT_SUPPORT
	struct warp_entry *warp;

	warp = warp_entry_get_by_privdata(priv_data);

	if (!warp)
		return;

	warp_dbg(WARP_DBG_LOU, "%s(): Set DMA =%d\n", __func__, dma_cfg);
#if defined(CONFIG_MTK_WDMA_SHADOW) && defined(CONFIG_WARP_V3)
	if (dma_cfg == WARP_DMA_DISABLE || dma_cfg == WARP_DMA_TX_DISABLE ||
	    dma_cfg == WARP_DMA_RX_DISABLE) {
		WRITE_ONCE(warp->wed.shadow_stage, WED_SHADOW_OFF);
		mtk_shadow_offline(warp->idx);
	}
#endif
	warp_dma_ctrl_hw(&warp->wed, dma_cfg);
#endif
}
EXPORT_SYMBOL(warp_dma_handler);

/* Keep the legacy void handler for existing clients and other DMA modes. */
int warp_dma_start_checked(void *priv_data)
{
#if defined(CONFIG_WARP_V3) && defined(WED_INTER_AGENT_SUPPORT)
	struct warp_entry *warp = warp_entry_get_by_privdata(priv_data);

	if (!warp)
		return -ENODEV;
	return warp_dma_ctrl_hw(&warp->wed, WARP_DMA_TXRX);
#else
	warp_dma_handler(priv_data, WARP_DMA_TXRX);
	return 0;
#endif
}
EXPORT_SYMBOL(warp_dma_start_checked);

void
warp_dma_handler_after_fwdl(void *priv_data, int dma_cfg)
{
#ifdef WED_INTER_AGENT_SUPPORT
	struct warp_entry *warp;

	warp = warp_entry_get_by_privdata(priv_data);
	if (!warp)
		return;

	warp_dbg(WARP_DBG_LOU, "%s(): Set DMA =%d after FWDL\n", __func__, dma_cfg);
	warp_dma_ctrl_hw_after_fwdl(&warp->wed, dma_cfg);
#if defined(CONFIG_MTK_WDMA_SHADOW) && defined(CONFIG_WARP_V3)
	/* Registration is the final step after WFDMA, WDMA and the
	 * post-FWDL RRO check. A reset may revoke the rings concurrently. */
	if (dma_cfg == WARP_DMA_TXRX &&
	    READ_ONCE(warp->wed.shadow_stage) == WED_SHADOW_READY)
		warp_shadow_online(warp);
#endif
#endif
}
EXPORT_SYMBOL(warp_dma_handler_after_fwdl);

/*
*
*/
int
warp_reset_handler(void *priv_data, u32 ser_status)
{
	struct warp_entry *warp;
	struct wifi_entry *wifi;
	struct wdma_entry *wdma;
	struct wed_entry *wed;
	int ret = 0;

	if (check_and_update_warp(&warp, &wed, &wdma, &wifi, priv_data) == false)
		return -EINVAL;

	switch (ser_status) {
	case WIFI_ERR_RECOV_STOP_PDMA0:
		ret = warp_reset_hw(wed, WARP_RESET_IDX_ONLY);
		if (ret) {
			warp_dbg(WARP_DBG_INF, "%s(): Reset index failed, change to reset module!\n",
				 __func__);
#ifdef CONFIG_WARP_V3
			/* V3 retries only this WED. Keep ring ownership on failure. */
			ret = warp_reset_hw(wed, WARP_RESET_IDX_MODULE);
			if (ret)
				return -EBUSY; /* rings still owned by WARP */
#else
			warp_reset_hw(wed, WARP_RESET_IDX_MODULE);
#endif
		}

		wed_tx_ring_reset(wed);
#ifdef WED_HIF_TXD_SUPPORT
		hif_txd_exit(wed);
#endif
#ifdef WED_HW_TX_SUPPORT
#ifndef WED_BMU_SUPPORT
		wed_txbm_exit(wed);
#endif
#endif
#ifdef WED_RX_D_SUPPORT
#ifdef WED_RX_HW_RRO_2_0
		wed_rx_ring_reset(wed);
#endif
		wdma_tx_ring_reset(wdma);
#ifndef WED_BMU_SUPPORT
		wed_rx_bm_exit(wed);
#endif
#ifdef WED_RX_HW_RRO_3_0
		if (wifi->hw.hw_cap & BIT(WIFI_HW_CAP_RRO_3_0))
			wed_rx_page_bm_exit(wed);
#endif
#endif
		break;

	case WIFI_ETH_ERR_STOP_WED_RX_TRAFFIC:
		ret = warp_stop_hw(wed, wdma, WARP_STOP_RX_TRAFFIC);
		break;

	case WIFI_ETH_ERR_START_WED_RX_TRAFFIC:
		warp_restore_hw(wed, wdma, WARP_RESTORE_RX_TRAFFIC);
		break;

	}
	return ret;
}
EXPORT_SYMBOL(warp_reset_handler);

/*
*
*/
void
warp_suspend_handler(void *priv_data)
{
#ifdef WED_RX_HW_RRO_2_0
	struct warp_entry *warp;

	warp_dbg(WARP_DBG_OFF, "%s()\n", __func__);

	warp = warp_entry_get_by_privdata(priv_data);

	if (!warp)
		return;

#if defined(CONFIG_MTK_WDMA_SHADOW) && defined(CONFIG_WARP_V3)
	WRITE_ONCE(warp->wed.shadow_stage, WED_SHADOW_OFF);
	mtk_shadow_offline(warp->idx);
#endif
	warp_woctrl_enter_state(warp, WO_STATE_GATING);
#endif
}
EXPORT_SYMBOL(warp_suspend_handler);


/*
*
*/
void
warp_resume_handler(void *priv_data)
{
#ifdef WED_RX_HW_RRO_2_0
	struct warp_entry *warp;

	warp_dbg(WARP_DBG_OFF, "%s()\n", __func__);

	warp = warp_entry_get_by_privdata(priv_data);

	if (!warp)
		return;

	warp_woctrl_exit_state(warp, WO_STATE_GATING);
#endif
}
EXPORT_SYMBOL(warp_resume_handler);

/*
*
*/
void
warp_512_support_handler(void *priv_data, u8 *enable)
{
	struct warp_entry *warp;
	struct wed_entry *wed;
	struct wdma_entry *wdma;
	struct wifi_entry *wifi;

	if (check_and_update_warp(&warp, &wed, &wdma, &wifi, priv_data) == false)
		goto end;

	warp_wed_512_support_hw(wed, enable);

end:
	return;
}
EXPORT_SYMBOL(warp_512_support_handler);

/*
*  set MSI group# to WED
*/
void
warp_set_pcie_after_swap_irq(void *priv_data, u8 *enable)
{
	struct warp_entry *warp;
	struct warp_bus *bus = warp_bus_get();

	warp = warp_entry_get_by_privdata(priv_data);
	if (warp == NULL) {
		warp_dbg(WARP_DBG_OFF, "%s(): warp NULL!\n", __func__);
		return;
	}
	warp_bus_msi_set(warp, bus, *enable);

}
EXPORT_SYMBOL(warp_set_pcie_after_swap_irq);

/*
*
*/
void
warp_hb_chk_handler(void *priv_data, u8 *stop)
{
#ifdef WED_RX_HW_RRO_2_0
	struct warp_entry *warp = NULL;
	struct wed_ser_ctrl *ser_ctrl = NULL;

	warp = warp_entry_get_by_privdata(priv_data);
	if (!warp)
		return;

	ser_ctrl = &warp->wed.ser_ctrl;
	*stop = ser_ctrl->wo_no_response;

	if (*stop != 0)
		warp->woif.wo_ctrl.cur_state = WO_STATE_WF_RESET;
#endif
}
EXPORT_SYMBOL(warp_hb_chk_handler);

/*
*
*/
void *
warp_page_hash_get(void *priv_data, dma_addr_t pa)
{
#ifdef WED_RX_HW_RRO_3_0_DBG
	struct warp_entry *warp;
	struct wed_entry *wed;

	warp = warp_entry_get_by_privdata(priv_data);

	if (!warp)
		warp_dbg(WARP_DBG_OFF, "%s(): warp NULL!\n", __func__);

	wed = &warp->wed;

	return wed_page_hash_search(wed, pa);
#else
	return 0;
#endif

}
EXPORT_SYMBOL(warp_page_hash_get);

/*
 *
 */
int
warp_rro_write_dma_idx(void *priv_data, u32 val)
{
#ifdef WED_RX_HW_RRO_3_0_DBG
	struct warp_entry *warp = NULL;
	struct wed_entry *wed;
	struct wifi_entry *wifi;

	warp = warp_entry_get_by_privdata(priv_data);

	if (!warp)
		return -1;

	wed = &warp->wed;
	wifi = &warp->wifi;

	return warp_rro_write_dma_idx_hw(wed, wifi, val);
#else
	return 0;
#endif
}
EXPORT_SYMBOL(warp_rro_write_dma_idx);

/*
*
*/
int
warp_set_pao_sta_info(void *priv_data, u16 wcid,
		u8 max_amsdu_nums, u32 max_amsdu_len, int remove_vlan, int hdrt_mode)
{
#ifdef WED_PAO_SUPPORT
	int ret = 0;
	struct warp_entry *warp = NULL;
	struct wed_entry *wed;

	warp = warp_entry_get_by_privdata(priv_data);
	if (warp == NULL) {
		warp_dbg(WARP_DBG_OFF, "%s(): warp NULL!\n", __func__);
		return 0;
	}

	wed = &warp->wed;

	ret = warp_pao_set_sta_info(wed, wcid,
		max_amsdu_nums, max_amsdu_len, remove_vlan, hdrt_mode);

	return 0;
#else
	return 0;
#endif

}
EXPORT_SYMBOL(warp_set_pao_sta_info);

/*
*
*/
int
warp_set_pn_check(void *priv_data, u32 se_id, bool enable_wed_pn_chk)
{
	int ret = 0;
#ifdef WED_RX_HW_RRO_3_0
	struct warp_entry *warp = NULL;
	struct wed_entry *wed;

	warp = warp_entry_get_by_privdata(priv_data);
	if (warp == NULL) {
		warp_dbg(WARP_DBG_OFF, "%s(): warp NULL!\n", __func__);
		return 0;
	}

	wed = &warp->wed;
	ret = warp_rx_pn_chk_set_hw(wed, se_id, enable_wed_pn_chk);
#endif
	return ret;

}
EXPORT_SYMBOL(warp_set_pn_check);

int
warp_set_particular_to_host(void *priv_data, bool to_host)
{
	int ret = 0;
#ifdef WED_RX_HW_RRO_3_0
	struct warp_entry *warp = NULL;
	struct wed_entry *wed;

	warp = warp_entry_get_by_privdata(priv_data);
	if (warp == NULL) {
		warp_dbg(WARP_DBG_OFF, "%s(): warp NULL!\n", __func__);
		return 0;
	}

	wed = &warp->wed;
	ret = warp_rx_particular_to_host_set_hw(wed, to_host);
#endif
	return ret;
}
EXPORT_SYMBOL(warp_set_particular_to_host);


int
warp_msg_send_cmd_handler(u8 wed_idx, struct warp_msg_cmd *msg_cmd)
{
#ifdef WED_RX_HW_RRO_2_0
	return warp_msg_send_cmd(wed_idx, msg_cmd);
#endif
	return 0;
}
EXPORT_SYMBOL(warp_msg_send_cmd_handler);

bool
warp_mcu_wo_support(void)
{
#ifdef WED_RX_HW_RRO_2_0
	return true;
#else
	return false;
#endif
}
EXPORT_SYMBOL(warp_mcu_wo_support);

/*global function*/
/*
 *   global variable
 */
static int __init warp_module_init(void)
{
	struct warp_ctrl *warp_ctrl = warp_ctrl_get();
	int ret;
#ifdef WED_RX_D_SUPPORT
	u32 i = 0;
#endif

#ifdef WED_MEM_LEAK_DBG
	MemInfoListInital();
#endif	/* WED_MEM_LEAK_DBG */
	warp_dbg(WARP_DBG_OFF, "%s(): module init and register callback for warp\n",
		 __func__);
	/*initial global warp control*/
	memset(warp_ctrl, 0, sizeof(struct warp_ctrl));
	spin_lock_init(&warp_ctrl->warp_lock);
	/*initial warp driver and check */
	ret = warp_ctrl_init(warp_ctrl);
	if (ret)
		goto err_meminfo;
	/*initial pci cr mirror cfg*/
	ret = bus_config_init(&warp_ctrl->bus);
	if (ret)
		goto err_ctrl;
	/* Publish diagnostics only after all referenced arrays are ready. */
	ret = warp_ctrl_proc_init(warp_ctrl);
	if (ret)
		goto err_bus;
#ifdef WED_RX_D_SUPPORT
	for (i = 0; i < warp_ctrl->warp_num; i++) {
		struct warp_entry *entry = &warp_ctrl->entry[i];

		if (entry == NULL)
			warp_dbg(WARP_DBG_ERR, "%s(): warp_ctrl->entry is NULL!\n", __func__);

#ifdef WED_RX_HW_RRO_2_0
		warp_wo_set_apsrc_idle(entry->idx);
#endif
	}
#endif
#ifdef CONFIG_MULDF_HELPER
	muldf_init();
#endif /*CONFIG_MULDF_HELPER*/
	return 0;

err_bus:
	bus_config_exit(&warp_ctrl->bus);
err_ctrl:
	warp_ctrl_exit(warp_ctrl);
err_meminfo:
#ifdef WED_MEM_LEAK_DBG
	MemInfoListExit();
#endif
	return ret;
}

static void __exit warp_module_exit(void)
{
	struct warp_ctrl *warp_ctrl = warp_ctrl_get();

	warp_dbg(WARP_DBG_OFF, "%s(): warp module exist\n", __func__);
	/* Keep the parent directory until per-client teardown removes its children. */
	warp_ctrl_proc_quiesce(warp_ctrl);
#ifdef WED_RX_D_SUPPORT
#ifdef WED_RX_HW_RRO_2_0
	warp_wo_exit(warp_ctrl);
#endif
#endif
	warp_ctrl_exit(warp_ctrl);
	bus_config_exit(&warp_ctrl->bus);
	warp_ctrl_proc_exit(warp_ctrl);
#ifdef WED_MEM_LEAK_DBG
	MemInfoListExit();
#endif	/* WED_MEM_LEAK_DBG */
}

module_init(warp_module_init);
module_exit(warp_module_exit);

MODULE_LICENSE("Dual BSD/GPL");
MODULE_DESCRIPTION(DRIVER_DESC);

