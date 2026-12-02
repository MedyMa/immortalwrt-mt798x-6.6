/*
 * Copyright (c) [2020], MediaTek Inc. All rights reserved.
 *
 * This software/firmware and related documentation ("MediaTek Software") are
 * protected under relevant copyright laws.
 * The information contained herein is confidential and proprietary to
 * MediaTek Inc. and/or its licensors.
 * Except as otherwise provided in the applicable licensing terms with
 * MediaTek Inc. and/or its licensors, any reproduction, modification, use or
 * disclosure of MediaTek Software, and information contained herein, in whole
 * or in part, shall be strictly prohibited.
*/
/*
 ***************************************************************************
 ***************************************************************************

    Module Name:
    ap_repeater.c

    Abstract:
    Support MAC Repeater function.

    Revision History:
	Who		When              What
    --------------  ----------      ----------------------------------------------
    Arvin				11-16-2012      created
*/

#ifdef MAC_REPEATER_SUPPORT

#include "rt_config.h"
#include "hdev/hdev_basic.h"
#include "hdev/hdev.h"

#define OUI_LEN	3
UCHAR VENDOR_DEFINED_OUI_ADDR[][OUI_LEN] =
	{
{0x02, 0x0C, 0x43},
{0x02, 0x0C, 0xE7},
{0x02, 0x0A, 0x00}
	};
static UCHAR  rept_vendor_def_oui_table_size = (sizeof(VENDOR_DEFINED_OUI_ADDR) / sizeof(UCHAR[OUI_LEN]));

/* IOCTL */
INT Show_ReptTable_Proc(RTMP_ADAPTER *pAd, RTMP_STRING *arg)
{
	UINT8 band = hc_get_hw_band_idx(pAd);
	unsigned int i;

	MTWF_PRINT("Band %u: MAC repeater %s, %u clients\n", band,
		repeater_get_enable(pAd, band) ? "on" : "off", pAd->ApCfg.RepeaterCliSize);
	NdisAcquireSpinLock(&pAd->ApCfg.ReptCliEntryLock);
	for (i = 0; i < pAd->ApCfg.ReptPoolSize; i++) {
		REPEATER_CLIENT_ENTRY *entry = &pAd->ApCfg.pRepeaterCliPool[i];

		if (entry->CliEnable)
			MTWF_PRINT("slot %u OMAC %u WCID %u state %u client "MACSTR" uplink "MACSTR"\n",
				i, entry->wdev.OmacIdx, entry->pMacEntry ? entry->pMacEntry->wcid : 0,
				entry->CliConnectState, MAC2STR(entry->OriginalAddress), MAC2STR(entry->CurrentAddress));
	}
	NdisReleaseSpinLock(&pAd->ApCfg.ReptCliEntryLock);
	return TRUE;
}

/* End of IOCTL */

VOID ApCliAuthTimeoutExt(
	IN PVOID SystemSpecific1,
	IN PVOID FunctionContext,
	IN PVOID SystemSpecific2,
	IN PVOID SystemSpecific3)
{
	PREPEATER_CLIENT_ENTRY pRepeaterCliEntry = (PREPEATER_CLIENT_ENTRY)FunctionContext;
	PRTMP_ADAPTER pAd;
	struct wifi_dev *wdev = &pRepeaterCliEntry->wdev;

	if (!READ_ONCE(pRepeaterCliEntry->CliEnable))
		return;
	MTWF_DBG(NULL, DBG_CAT_CLIENT, CATCLIENT_APCLI, DBG_LVL_INFO,
			 "Repeater Cli AUTH - AuthTimeout\n");
	pAd = pRepeaterCliEntry->pAd;
	MTWF_DBG(pAd, DBG_CAT_CLIENT, CATCLIENT_APCLI, DBG_LVL_INFO,
			 "ifIndex = %d, CliIdx = %d !!!\n",
			  pRepeaterCliEntry->wdev.func_idx,
			  pRepeaterCliEntry->MatchLinkIdx);
	MlmeEnqueueWithWdev(pAd, AUTH_FSM, AUTH_FSM_AUTH_TIMEOUT, 0, NULL, 0, wdev, FALSE, NULL);
	RTMP_MLME_HANDLER(pAd);
}

DECLARE_TIMER_FUNCTION(ApCliAuthTimeoutExt);
BUILD_TIMER_FUNCTION(ApCliAuthTimeoutExt);

/*
    ==========================================================================
    Description:
	Association timeout procedure. After association timeout, this function
	will be called and it will put a message into the MLME queue
    Parameters:
	Standard timer parameters
    ==========================================================================
 */
VOID ApCliAssocTimeoutExt(
	IN PVOID SystemSpecific1,
	IN PVOID FunctionContext,
	IN PVOID SystemSpecific2,
	IN PVOID SystemSpecific3)
{
	PREPEATER_CLIENT_ENTRY pRepeaterCliEntry = (PREPEATER_CLIENT_ENTRY)FunctionContext;
	PRTMP_ADAPTER pAd;
	struct wifi_dev *wdev = &pRepeaterCliEntry->wdev;

	if (!READ_ONCE(pRepeaterCliEntry->CliEnable))
		return;

	MTWF_DBG(NULL, DBG_CAT_CLIENT, CATCLIENT_APCLI, DBG_LVL_INFO, "Repeater Cli ASSOC - enqueue APCLI_MT2_ASSOC_TIMEOUT\n");
	pAd = pRepeaterCliEntry->pAd;
	MTWF_DBG(pAd, DBG_CAT_CLIENT, CATCLIENT_APCLI, DBG_LVL_INFO,
			 "ifIndex = %d, CliIdx = %d !!!\n",
			  pRepeaterCliEntry->wdev.func_idx,
			  pRepeaterCliEntry->MatchLinkIdx);
	MlmeEnqueueWithWdev(pAd, ASSOC_FSM, ASSOC_FSM_ASSOC_TIMEOUT, 0, NULL, 0, wdev, FALSE, NULL);
	RTMP_MLME_HANDLER(pAd);
}


DECLARE_TIMER_FUNCTION(ApCliAssocTimeoutExt);
BUILD_TIMER_FUNCTION(ApCliAssocTimeoutExt);

VOID CliLinkMapInit(RTMP_ADAPTER *pAd)
{
	UCHAR MbssIdx;
	MBSS_TO_CLI_LINK_MAP_T  *pMbssToCliLinkMap;
	struct wifi_dev *cli_link_wdev = &pAd->StaCfg[0].wdev;/* default bind to apcli0 */
	struct wifi_dev *mbss_link_wdev;
	int		apcli_idx;

	NdisAcquireSpinLock(&pAd->ApCfg.CliLinkMapLock);

	for (MbssIdx = 0; VALID_MBSS(pAd, MbssIdx); MbssIdx++) {
		mbss_link_wdev = &pAd->ApCfg.MBSSID[MbssIdx].wdev;
		pMbssToCliLinkMap = &pAd->ApCfg.MbssToCliLinkMap[MbssIdx];

		if (pAd->CommonCfg.dbdc_mode == TRUE && pAd->ApCfg.ApCliNum > 1) {
			for (apcli_idx = 0; apcli_idx < pAd->ApCfg.ApCliNum; apcli_idx++) {
				cli_link_wdev = &pAd->StaCfg[apcli_idx].wdev;

				if (WMODE_CAP_2G(mbss_link_wdev->PhyMode)) { /* 2.4G */
					if (WMODE_CAP_2G(cli_link_wdev->PhyMode)) { /* 2.4G */
						pMbssToCliLinkMap->mbss_wdev = mbss_link_wdev;
						pMbssToCliLinkMap->cli_link_wdev = cli_link_wdev;
					}
				} else { /* 5G */
					if (WMODE_CAP_5G(cli_link_wdev->PhyMode)) { /* 5G */
						pMbssToCliLinkMap->mbss_wdev = mbss_link_wdev;
						pMbssToCliLinkMap->cli_link_wdev = cli_link_wdev;
					}
				}
			}
		} else {
			pMbssToCliLinkMap->mbss_wdev = mbss_link_wdev;
			pMbssToCliLinkMap->cli_link_wdev = cli_link_wdev;
		}
	}

	NdisReleaseSpinLock(&pAd->ApCfg.CliLinkMapLock);
}

static void repeater_add_work(struct work_struct *work);
static void repeater_remove_work(struct work_struct *work);

/* Slot storage is stable across disconnects and live configuration changes.
 * RX, MLME and the hardware command thread can all refer to a repeater wdev.
 */
static BOOLEAN repeater_alloc_pool(RTMP_ADAPTER *ad)
{
	RTMP_CHIP_CAP *cap = hc_get_chip_cap(ad->hdev_ctrl);
	REPEATER_CLIENT_ENTRY *pool;
	REPEATER_CLIENT_ENTRY_MAP *map;
	struct workqueue_struct *wq;
	unsigned int i, count;

	if (ad->ApCfg.pRepeaterCliPool)
		return TRUE;
	if (!cap || !cap->band_cnt)
		return FALSE;
	count = GET_PER_BAND_MAX_REPEATER_ENTRY_NUM(cap);
	if (!count || count > 128 || cap->RepeaterStartIdx + count > 256)
		return FALSE;
	pool = kvcalloc(count, sizeof(*pool), GFP_KERNEL);
	map = kcalloc(count, sizeof(*map), GFP_KERNEL);
	if (!pool || !map) {
		kvfree(pool);
		kfree(map);
		return FALSE;
	}
	/* Peer disconnect may wait for a Wi-Fi system command on the hardware thread. */
	wq = mt_create_workqueue("mtwifi_rept");
	if (!wq) {
		kvfree(pool);
		kfree(map);
		return FALSE;
	}
	for (i = 0; i < count; i++) {
		INIT_WORK(&pool[i].add_work, repeater_add_work);
		INIT_WORK(&pool[i].remove_work, repeater_remove_work);
		pool[i].pAd = ad;
		pool[i].MatchLinkIdx = i;
		pool[i].CliIdx = i;
		map[i].pReptCliEntry = &pool[i];
	}
	NdisAcquireSpinLock(&ad->ApCfg.ReptCliEntryLock);
	ad->ApCfg.pRepeaterCliPool = pool;
	ad->ApCfg.pRepeaterCliMapPool = map;
	ad->ApCfg.ReptPoolSize = count;
	ad->ApCfg.ReptWorkQueue = wq;
	NdisReleaseSpinLock(&ad->ApCfg.ReptCliEntryLock);
	return TRUE;
}

static REPEATER_CLIENT_ENTRY *RTMPLookupRepeaterCliEntry_NoLock(
	IN PVOID pData,
	IN BOOLEAN bRealMAC,
	IN PUCHAR pAddr,
	IN BOOLEAN bIsPad)
{
	ULONG HashIdx;
	UCHAR tempMAC[6];
	REPEATER_CLIENT_ENTRY *pEntry = NULL;
	REPEATER_CLIENT_ENTRY_MAP *pMapEntry = NULL;

	COPY_MAC_ADDR(tempMAC, pAddr);
	HashIdx = MAC_ADDR_HASH_INDEX(tempMAC);


	if (bRealMAC == TRUE) {
		if (bIsPad == TRUE)
			pMapEntry = ((PRTMP_ADAPTER)pData)->ApCfg.ReptMapHash[HashIdx];
		else
			pMapEntry = *((((REPEATER_ADAPTER_DATA_TABLE *)pData)->MapHash) + HashIdx);

		while (pMapEntry) {
			pEntry = pMapEntry->pReptCliEntry;

			if (pEntry) {
				if (pEntry->CliEnable && MAC_ADDR_EQUAL(pEntry->OriginalAddress, tempMAC))
					break;
				pEntry = NULL;
				pMapEntry = pMapEntry->pNext;
			} else
				pMapEntry = pMapEntry->pNext;
		}
	} else {
		if (bIsPad == TRUE)
			pEntry = ((PRTMP_ADAPTER)pData)->ApCfg.ReptCliHash[HashIdx];
		else
			pEntry = *((((REPEATER_ADAPTER_DATA_TABLE *)pData)->CliHash) + HashIdx);

		while (pEntry) {
			if (pEntry->CliEnable && MAC_ADDR_EQUAL(pEntry->CurrentAddress, tempMAC))
				break;
			pEntry = pEntry->pNext;
		}
	}

	return pEntry;
}

REPEATER_CLIENT_ENTRY *RTMPLookupRepeaterCliEntry(PVOID data, BOOLEAN real, PUCHAR addr, BOOLEAN is_ad)
{
	NDIS_SPIN_LOCK *lock = is_ad ? &((RTMP_ADAPTER *)data)->ApCfg.ReptCliEntryLock :
		((REPEATER_ADAPTER_DATA_TABLE *)data)->EntryLock;
	REPEATER_CLIENT_ENTRY *entry;

	NdisAcquireSpinLock(lock);
	entry = RTMPLookupRepeaterCliEntry_NoLock(data, real, addr, is_ad);
	NdisReleaseSpinLock(lock);
	return entry;
}

BOOLEAN RTMPQueryLookupRepeaterCliEntryMT(
	IN PVOID pData,
	IN PUCHAR pAddr,
	IN BOOLEAN bIsPad)
{
	REPEATER_CLIENT_ENTRY *pEntry = NULL;

	MTWF_DBG(NULL, DBG_CAT_CLIENT, CATCLIENT_APCLI, DBG_LVL_DEBUG,
			 "%s:: "MACSTR"\n",
			  __func__, MAC2STR(pAddr));
	pEntry = RTMPLookupRepeaterCliEntry(pData, FALSE, pAddr, bIsPad);

	if (pEntry == NULL) {
		MTWF_DBG(NULL, DBG_CAT_CLIENT, CATCLIENT_APCLI, DBG_LVL_DEBUG,
				 "%s:: not the repeater client\n", __func__);
		return FALSE;
	}
	MTWF_DBG(NULL, DBG_CAT_CLIENT, CATCLIENT_APCLI, DBG_LVL_DEBUG,
			"%s:: is the repeater client\n", __func__);
	return TRUE;
}

REPEATER_CLIENT_ENTRY *lookup_rept_entry(RTMP_ADAPTER *pAd, PUCHAR address)
{
	REPEATER_CLIENT_ENTRY *rept_entry = NULL;

	rept_entry = RTMPLookupRepeaterCliEntry(
					 pAd,
					 FALSE,
					 address,
					 TRUE);

	if (!rept_entry)
		rept_entry = RTMPLookupRepeaterCliEntry(
						 pAd,
						 TRUE,
						 address,
						 TRUE);

	if (rept_entry)
		return rept_entry;

	return NULL;
}

UINT32 ReptTxPktCheckHandler(
	RTMP_ADAPTER *pAd,
	IN struct wifi_dev *cli_link_wdev,
	IN PNDIS_PACKET pPacket,
	OUT UINT16 *pWcid)
{
	PUCHAR pSrcBufVA = NULL;
	STA_TR_ENTRY *tr_entry;
	REPEATER_CLIENT_ENTRY *pReptEntry = NULL;
	STA_ADMIN_CONFIG *pApCliEntry = cli_link_wdev->func_dev;
	MAC_TABLE_ENTRY *pMacEntry = NULL;
	struct wifi_dev *mbss_wdev = NULL;
	MBSS_TO_CLI_LINK_MAP_T  *pMbssToCliLinkMap = NULL;
	UINT16 eth_type;
#ifdef WSC_AP_SUPPORT
	PWSC_CTRL wsc_control = NULL;

	wsc_control = &cli_link_wdev->WscControl;
#endif /* WSC_AP_SUPPORT */

	if (RTMP_GET_PKT_LEN(pPacket) < ETH_HLEN)
		return INSERT_REPT_ENTRY;
	pSrcBufVA = RTMP_GET_PKT_SRC_VA(pPacket);

	eth_type = (pSrcBufVA[12] << 8) | pSrcBufVA[13];

#ifdef VLAN_SUPPORT
	if (pAd->CommonCfg.bEnableVlan && eth_type == ETH_TYPE_VLAN) {
		if (RTMP_GET_PKT_LEN(pPacket) < ETH_HLEN + LENGTH_802_1Q)
			return INSERT_REPT_ENTRY;
		eth_type = (pSrcBufVA[16] << 8) | pSrcBufVA[17];
	}
#endif /*VLAN_SUPPORT*/

	NdisAcquireSpinLock(&pAd->ApCfg.ReptCliEntryLock);
	pReptEntry = RTMPLookupRepeaterCliEntry_NoLock(pAd, TRUE, pSrcBufVA + MAC_ADDR_LEN, TRUE);
	if (pReptEntry) {
		BOOLEAN ready = (pReptEntry->CliValid || eth_type == ETH_TYPE_EAPOL) &&
			pReptEntry->pMacEntry &&
			pReptEntry->main_wdev == cli_link_wdev;

		if (ready)
			*pWcid = pReptEntry->pMacEntry->wcid;
		NdisReleaseSpinLock(&pAd->ApCfg.ReptCliEntryLock);
		return ready ? REPEATER_ENTRY_EXIST : INSERT_REPT_ENTRY;
	}
	NdisReleaseSpinLock(&pAd->ApCfg.ReptCliEntryLock);
	/* check SA valid. */
	if (RTMPRepeaterVaildMacEntry(pAd, pSrcBufVA + MAC_ADDR_LEN, HcGetBandByWdev(cli_link_wdev))
			&& (pApCliEntry->MacTabWCID >= 0) &&  IS_WCID_VALID(pAd, pApCliEntry->MacTabWCID)) {
		tr_entry = tr_entry_get(pAd, pApCliEntry->MacTabWCID);

		if ((tr_entry) &&
				(tr_entry->PortSecured == WPA_802_1X_PORT_SECURED)) {
			pMacEntry = MacTableLookup(pAd, (pSrcBufVA + MAC_ADDR_LEN));

			if (eth_type == ETH_TYPE_EAPOL)
				return USE_CLI_LINK_INFO;

			if (pMacEntry && IS_ENTRY_CLIENT(pMacEntry)) {
				STA_TR_ENTRY *sta_tr_entry = NULL;

				if ((pMacEntry->wcid >= 0) && IS_WCID_VALID(pAd, pMacEntry->wcid))
					sta_tr_entry = tr_entry_get(pAd, pMacEntry->wcid);

				if ((sta_tr_entry) &&
						(sta_tr_entry->PortSecured != WPA_802_1X_PORT_SECURED)) {
					MTWF_DBG(NULL, DBG_CAT_CLIENT, CATCLIENT_APCLI, DBG_LVL_INFO,
							" wireless client is not ready !!!\n");
					return INSERT_REPT_ENTRY;
				}

				mbss_wdev = pMacEntry->wdev;
				if ((mbss_wdev->func_idx >= 0) && (mbss_wdev->func_idx < MAX_BEACON_NUM))
					pMbssToCliLinkMap = &pAd->ApCfg.MbssToCliLinkMap[mbss_wdev->func_idx];

				if (pMbssToCliLinkMap && pMbssToCliLinkMap->cli_link_wdev && (pMbssToCliLinkMap->cli_link_wdev->PortSecured != WPA_802_1X_PORT_SECURED
					|| pMbssToCliLinkMap->cli_link_wdev == cli_link_wdev)) {
#ifdef WSC_AP_SUPPORT
					if (!((wsc_control->WscConfMode != WSC_DISABLE) &&
						(wsc_control->bWscTrigger == TRUE))) {
#endif /* WSC_AP_SUPPORT  */
						HW_ADD_REPT_ENTRY(pAd, cli_link_wdev, (pSrcBufVA + MAC_ADDR_LEN));
						MTWF_DBG(NULL, DBG_CAT_CLIENT,
							CATCLIENT_APCLI, DBG_LVL_WARN,
							"pMacEntry("MACSTR") connect to mbss idx:%d, use CliLink:%d to RootAP\n",
							MAC2STR((pSrcBufVA + MAC_ADDR_LEN)),
							mbss_wdev->func_idx, cli_link_wdev->func_idx);
						return INSERT_REPT_ENTRY;
#ifdef WSC_AP_SUPPORT
					} else {
						MTWF_DBG(NULL, DBG_CAT_CLIENT, CATCLIENT_APCLI, DBG_LVL_INFO,
								"%s() WPS is triggered now, don't add entry\n",
								__func__);
					}
#endif /* WSC_AP_SUPPORT  */
				}
			} else
				/*SA is not in mac table, pkt should from upper layer or eth.*/
			{
				/*
TODO: Carter, if more than one apcli/sta,
the eth pkt or upper layer pkt connecting rule should be refined.
*/
#ifdef WSC_AP_SUPPORT
				if (!((wsc_control->WscConfMode != WSC_DISABLE) &&
					(wsc_control->bWscTrigger == TRUE))) {
#endif /* WSC_AP_SUPPORT  */
					HW_ADD_REPT_ENTRY(pAd, cli_link_wdev, (pSrcBufVA + MAC_ADDR_LEN));
					MTWF_DBG(NULL, DBG_CAT_CLIENT,
						CATCLIENT_APCLI, DBG_LVL_WARN,
						"pAddr("MACSTR") use CliLink:%d to RootAP\n",
						MAC2STR((pSrcBufVA + MAC_ADDR_LEN)),
						cli_link_wdev->func_idx);
					return INSERT_REPT_ENTRY;
#ifdef WSC_AP_SUPPORT
				} else {
					MTWF_DBG(NULL, DBG_CAT_CLIENT, CATCLIENT_APCLI, DBG_LVL_INFO,
							"%s() WPS is triggered now, don't add entry\n",
							__func__);
				}
#endif /* WSC_AP_SUPPORT  */
			}
		}
	}

	return USE_CLI_LINK_INFO;
}

/* Sync Phy capability, Security, and sys op */
static VOID RepeaterSyncWdevWithMainSta(
	struct wifi_dev *rept_wdev,
	struct wifi_dev *main_wdev)
{
	rept_wdev->wdev_ops = main_wdev->wdev_ops;
	rept_wdev->wpf_cfg = main_wdev->wpf_cfg;
	rept_wdev->wpf_op = main_wdev->wpf_op;
	rept_wdev->pHObj = main_wdev->pHObj;
	/*update_att_from_wdev(rept_wdev, main_wdev);*/
	NdisCopyMemory(&rept_wdev->SecConfig, &main_wdev->SecConfig, sizeof(struct _SECURITY_CONFIG));
	COPY_MAC_ADDR(rept_wdev->bssid, main_wdev->bssid);
	rept_wdev->if_up_down_state = main_wdev->if_up_down_state;
	NdisCopyMemory(&rept_wdev->DevInfo, &main_wdev->DevInfo, sizeof(struct _DEV_INFO_CTRL_T));
	rept_wdev->sync_fsm_ops = main_wdev->sync_fsm_ops;
	rept_wdev->assoc_api = main_wdev->assoc_api;
	rept_wdev->auth_api = main_wdev->auth_api;
	rept_wdev->cntl_api = main_wdev->cntl_api;
	rept_wdev->pDot11_H = main_wdev->pDot11_H;
	rept_wdev->PhyMode = main_wdev->PhyMode;
	rept_wdev->channel = main_wdev->channel;
	NdisCopyMemory(&rept_wdev->rate, &main_wdev->rate, sizeof(struct dev_rate_info));
	NdisCopyMemory(&rept_wdev->bss_info_argument, &main_wdev->bss_info_argument, sizeof(struct _BSS_INFO_ARGUMENT_T));

	/* Rate */
	NdisCopyMemory(&rept_wdev->DesiredHtPhyInfo, &main_wdev->DesiredHtPhyInfo, sizeof(RT_PHY_INFO));
	NdisCopyMemory(&rept_wdev->DesiredTransmitSetting, &main_wdev->DesiredTransmitSetting, sizeof(DESIRED_TRANSMIT_SETTING));
	rept_wdev->bAutoTxRateSwitch = main_wdev->bAutoTxRateSwitch;

	/* vlan */
	rept_wdev->bVLAN_Tag = main_wdev->bVLAN_Tag;
	rept_wdev->VLAN_Policy[0] = main_wdev->VLAN_Policy[0];
	rept_wdev->VLAN_Policy[1] = main_wdev->VLAN_Policy[1];
	rept_wdev->VLAN_Priority = main_wdev->VLAN_Priority;
	rept_wdev->VLAN_VID = main_wdev->VLAN_VID;

	/* Check the following code is necessary */
	rept_wdev->BssIdx = main_wdev->BssIdx;
	rept_wdev->hw_bssid_idx = main_wdev->hw_bssid_idx;
	rept_wdev->tr_tb_idx = main_wdev->tr_tb_idx;
	rept_wdev->OpStatusFlags = main_wdev->OpStatusFlags;
	rept_wdev->forbid_data_tx = main_wdev->forbid_data_tx;
	rept_wdev->bWmmCapable = main_wdev->bWmmCapable;
}

static BOOLEAN RepeaterInitWdev(
	PRTMP_ADAPTER pAd,
	REPEATER_CLIENT_ENTRY *rept_cli,
	struct wifi_dev *main_wdev,
	struct wifi_dev *rept_wdev)
{
	BOOLEAN ret = TRUE;

	if (!rept_cli->wdev_bound) {
		NdisZeroMemory(rept_wdev, sizeof(struct wifi_dev));
		ret = wdev_init(pAd, rept_wdev, WDEV_TYPE_REPEATER,
						main_wdev->if_dev, rept_cli->CliIdx,
						(VOID *)rept_cli, (VOID *)pAd);

		if (ret == FALSE) {
			MTWF_DBG(pAd, DBG_CAT_CLIENT, CATCLIENT_APCLI, DBG_LVL_ERROR,
					 " Init repeater wdev failed!\n");
			return FALSE;
		}
		rept_cli->wdev_bound = TRUE;
	} else {
		wdev_init_for_bound_wdev(rept_wdev, WDEV_TYPE_REPEATER,
								main_wdev->if_dev, rept_cli->CliIdx,
								(VOID *)rept_cli, (VOID *)pAd);
	}

	RepeaterSyncWdevWithMainSta(rept_wdev, main_wdev);

	/* Assign rept related wdev param */
	wdev_fsm_init(rept_wdev);
	rept_wdev->PortSecured = WPA_802_1X_PORT_NOT_SECURED;
	rept_wdev->SecConfig.Handshake.WpaState = AS_INITPSK;
	COPY_MAC_ADDR(rept_wdev->if_addr, rept_cli->CurrentAddress);
	rept_wdev->OmacIdx = hc_get_chip_cap(pAd->hdev_ctrl)->RepeaterStartIdx + rept_cli->CliIdx;

	return ret;
}

static BOOLEAN RepeaterAssignMacAddress(
	PRTMP_ADAPTER pAd,
	UINT8 mode,
	CHAR *cli_addr,
	CHAR *rept_addr)
{
	INT idx;
	UCHAR tempMAC[MAC_ADDR_LEN];

	COPY_MAC_ADDR(tempMAC, cli_addr);

	switch (mode) {
	case CASUALLY_DEFINE_MAC_ADDR:
		MTWF_DBG(pAd, DBG_CAT_CLIENT, CATCLIENT_APCLI, DBG_LVL_INFO,
			 "todo !!!\n");
		break;

	case VENDOR_DEFINED_MAC_ADDR_OUI:
	{
		INT IdxToUse = 0, i;
		UCHAR flag = 0;
		UCHAR checkMAC[MAC_ADDR_LEN];

		COPY_MAC_ADDR(checkMAC, cli_addr);

		for (idx = 0; idx < rept_vendor_def_oui_table_size; idx++) {
			if (RTMPEqualMemory(VENDOR_DEFINED_OUI_ADDR[idx], cli_addr, OUI_LEN)) {
				if (idx < rept_vendor_def_oui_table_size - 1) {
					NdisCopyMemory(checkMAC,
						VENDOR_DEFINED_OUI_ADDR[idx+1], OUI_LEN);
					for (i = 0; i < pAd->ApCfg.BssidNum; i++) {
					if (MAC_ADDR_EQUAL(
						pAd->ApCfg.MBSSID[i].wdev.if_addr,
						checkMAC)) {
						flag = 1;
						break;
					}
					}
					if (i >= pAd->ApCfg.BssidNum) {
						IdxToUse = idx+1;
						break;
					}
				}
			} else if (flag == 1) {
				NdisCopyMemory(checkMAC, VENDOR_DEFINED_OUI_ADDR[idx], OUI_LEN);

				for (i = 0; i < pAd->ApCfg.BssidNum; i++) {
					if (MAC_ADDR_EQUAL(pAd->ApCfg.MBSSID[i].wdev.if_addr, checkMAC))
						break;
				}

				if (i >= pAd->ApCfg.BssidNum) {
					IdxToUse = idx;
					break;
				}
			}
		}

		NdisCopyMemory(tempMAC, VENDOR_DEFINED_OUI_ADDR[IdxToUse], OUI_LEN);

		break;
	}

	default:
		/* no change */
		break;
	}

	if (RTMPLookupRepeaterCliEntry_NoLock(pAd, FALSE, tempMAC, TRUE) != NULL) {
		MTWF_DBG(pAd, DBG_CAT_CLIENT, CATCLIENT_APCLI, DBG_LVL_ERROR,
				"ReptCLI duplicate Insert "MACSTR" !\n",
				MAC2STR(tempMAC));
		return FALSE;
	}
	COPY_MAC_ADDR(rept_addr, tempMAC);
	return TRUE;

}


VOID RTMPRepeaterReconnectionCheck(
	IN PRTMP_ADAPTER pAd)
{
#ifdef APCLI_AUTO_CONNECT_SUPPORT
	INT i;
	PCHAR	pApCliSsid, pApCliCfgSsid;
	UCHAR	CfgSsidLen;
	NDIS_802_11_SSID Ssid;
	ULONG timeDiff[MAX_APCLI_NUM];
	struct wifi_dev *wdev = NULL;
	SCAN_CTRL *ScanCtrl = NULL;

	if (pAd->ApCfg.bMACRepeaterEn &&
		pAd->ApCfg.MACRepeaterOuiMode == VENDOR_DEFINED_MAC_ADDR_OUI) {
		for (i = 0; i < MAX_APCLI_NUM; i++) {
			wdev = &pAd->StaCfg[i].wdev;

			if (!wdev->DevInfo.WdevActive)
				continue;

			ScanCtrl = get_scan_ctrl_by_wdev(pAd, wdev);

			if (!APCLI_IF_UP_CHECK(pAd, i) ||
					(pAd->StaCfg[i].ApcliInfStat.Enable == FALSE))
				continue;

			if (ScanCtrl->PartialScan.bScanning == TRUE)
				continue;

			MTWF_DBG(NULL, DBG_CAT_CLIENT, CATCLIENT_APCLI, DBG_LVL_DEBUG, " %s(): i=%d,%d,%d,%d,%d,%d\n",
					 __func__, (int)i,
					 (int)scan_in_run_state(pAd, wdev),
					 (int)pAd->StaCfg[i].ApCliAutoConnectRunning,
					 (int)pAd->StaCfg[i].ApCliAutoConnectType,
					 (int)pAd->ApCfg.bPartialScanEnable[i],
					 (int)(pAd->Mlme.OneSecPeriodicRound%23));

			if (scan_in_run_state(pAd, wdev))
				continue;
			if (pAd->StaCfg[i].ApCliAutoConnectRunning != FALSE)
				continue;
			if (pAd->StaCfg[i].ApcliInfStat.AutoConnectFlag == FALSE)
				continue;
			pApCliSsid = pAd->StaCfg[i].Ssid;
			pApCliCfgSsid = pAd->StaCfg[i].CfgSsid;
			CfgSsidLen = pAd->StaCfg[i].CfgSsidLen;

			if (((GetAssociatedAPByWdev(pAd, wdev) == NULL) ||
				 !NdisEqualMemory(pApCliSsid, pApCliCfgSsid, CfgSsidLen)) &&
					pAd->StaCfg[i].CfgSsidLen > 0) {
				if (RTMP_TIME_AFTER(pAd->Mlme.Now32, pAd->ApCfg.ApCliIssueScanTime[i]))
					timeDiff[i] = (pAd->Mlme.Now32 - pAd->ApCfg.ApCliIssueScanTime[i]);
				else
					timeDiff[i] = (pAd->ApCfg.ApCliIssueScanTime[i] - pAd->Mlme.Now32);
				/* will trigger scan after 23 sec */
				if (timeDiff[i] <= RTMPMsecsToJiffies(23000))
					continue;

				MTWF_DBG(pAd, DBG_CAT_CLIENT, CATCLIENT_APCLI, DBG_LVL_INFO,
						"Scan channels for AP (%s), pApEntry(%p)\n",
						 pApCliCfgSsid, GetAssociatedAPByWdev(pAd, wdev));
				pAd->StaCfg[i].ApCliAutoConnectRunning = TRUE;
				if (pAd->ApCfg.bPartialScanEnable[i]) {
					pAd->ApCfg.bPartialScanning[i] = TRUE;
					ScanCtrl->PartialScan.pwdev = wdev;
					ScanCtrl->PartialScan.bScanning = TRUE;
				}
				Ssid.SsidLength = CfgSsidLen;
				NdisCopyMemory(Ssid.Ssid, pApCliCfgSsid, CfgSsidLen);
				NdisGetSystemUpTime(&pAd->ApCfg.ApCliIssueScanTime[i]);
				ApSiteSurvey_by_wdev(pAd, &Ssid, SCAN_ACTIVE, FALSE, &pAd->StaCfg[i].wdev);
			}
		}
	}

#endif /* APCLI_AUTO_CONNECT_SUPPORT */
}

BOOLEAN RTMPRepeaterVaildMacEntry(
	IN PRTMP_ADAPTER pAd,
	IN PUCHAR pAddr,
	IN UCHAR band_idx)
{
	INVAILD_TRIGGER_MAC_ENTRY *pEntry = NULL;

	if (pAd->ApCfg.RepeaterCliSize >= pAd->ApCfg.ReptPoolSize)
		return FALSE;

	if (!is_valid_ether_addr(pAddr) || MAC_ADDR_EQUAL(pAddr, pAd->StaCfg[0].wdev.if_addr))
		return FALSE;

	pEntry = RepeaterInvaildMacLookup(pAd, pAddr);

	if (pEntry)
		return FALSE;
	else
		return TRUE;
}

INVAILD_TRIGGER_MAC_ENTRY *RepeaterInvaildMacLookup(
	IN PRTMP_ADAPTER pAd,
	IN const UCHAR *pAddr)
{
	ULONG HashIdx;
	INVAILD_TRIGGER_MAC_ENTRY *pEntry = NULL;

	HashIdx = MAC_ADDR_HASH_INDEX(pAddr);
	pEntry = pAd->ApCfg.ReptControl.IgnoreAsRepeaterHash[HashIdx];

	while (pEntry) {
		if (MAC_ADDR_EQUAL(pEntry->MacAddr, pAddr))
			break;
		pEntry = pEntry->pNext;
	}

	if (pEntry && pEntry->bInsert)
		return pEntry;
	else
		return NULL;
}

VOID InsertIgnoreAsRepeaterEntryTable(
	IN PRTMP_ADAPTER pAd,
	IN const UCHAR *pAddr)
{
	UCHAR HashIdx, idx = 0;
	INVAILD_TRIGGER_MAC_ENTRY *pEntry = NULL;
	INVAILD_TRIGGER_MAC_ENTRY *pCurrEntry = NULL;

	if (pAd->ApCfg.ReptControl.IgnoreAsRepeaterEntrySize >= MAX_IGNORE_AS_REPEATER_ENTRY_NUM)
		return;

	if (MAC_ADDR_EQUAL(pAddr, ZERO_MAC_ADDR))
		return;

	NdisAcquireSpinLock(&pAd->ApCfg.ReptCliEntryLock);

	for (idx = 0; idx < MAX_IGNORE_AS_REPEATER_ENTRY_NUM; idx++) {
		pEntry = &pAd->ApCfg.ReptControl.IgnoreAsRepeaterEntry[idx];

		if (MAC_ADDR_EQUAL(pEntry->MacAddr, pAddr)) {
			if (pEntry->bInsert) {
				NdisReleaseSpinLock(&pAd->ApCfg.ReptCliEntryLock);
				return;
			}
		}

		/* pick up the first available vacancy*/
		if (pEntry->bInsert == FALSE) {
			COPY_MAC_ADDR(pEntry->MacAddr, pAddr);
			pEntry->entry_idx = idx;
			pEntry->bInsert = TRUE;
			break;
		}
	}

	/* add this entry into HASH table */
	if (pEntry) {
		HashIdx = MAC_ADDR_HASH_INDEX(pAddr);
		pEntry->pNext = NULL;

		if (pAd->ApCfg.ReptControl.IgnoreAsRepeaterHash[HashIdx] == NULL)
			pAd->ApCfg.ReptControl.IgnoreAsRepeaterHash[HashIdx] = pEntry;
		else {
			pCurrEntry = pAd->ApCfg.ReptControl.IgnoreAsRepeaterHash[HashIdx];

			while (pCurrEntry->pNext != NULL)
				pCurrEntry = pCurrEntry->pNext;

			pCurrEntry->pNext = pEntry;
		}
	}

	MTWF_DBG(pAd, DBG_CAT_CLIENT, CATCLIENT_APCLI, DBG_LVL_INFO, " Store Invaild MacAddr = "MACSTR". !!!\n",
			 MAC2STR(pEntry->MacAddr));
	pAd->ApCfg.ReptControl.IgnoreAsRepeaterEntrySize++;
	NdisReleaseSpinLock(&pAd->ApCfg.ReptCliEntryLock);
}

BOOLEAN RepeaterRemoveIngoreEntry(
	IN PRTMP_ADAPTER pAd,
	IN UCHAR idx,
	IN PUCHAR pAddr)
{
	USHORT HashIdx;
	INVAILD_TRIGGER_MAC_ENTRY *pEntry = NULL;
	INVAILD_TRIGGER_MAC_ENTRY *pPrevEntry, *pProbeEntry;

	NdisAcquireSpinLock(&pAd->ApCfg.ReptCliEntryLock);
	HashIdx = MAC_ADDR_HASH_INDEX(pAddr);
	if ((idx >= 0) && (idx < MAX_IGNORE_AS_REPEATER_ENTRY_NUM))
		pEntry = &pAd->ApCfg.ReptControl.IgnoreAsRepeaterEntry[idx];

	if (pEntry && pEntry->bInsert) {
		pPrevEntry = NULL;
		pProbeEntry = pAd->ApCfg.ReptControl.IgnoreAsRepeaterHash[HashIdx];
		ASSERT(pProbeEntry);

		if (pProbeEntry != NULL) {
			/* update Hash list*/
			do {
				if (pProbeEntry == pEntry) {
					if (pPrevEntry == NULL)
						pAd->ApCfg.ReptControl.IgnoreAsRepeaterHash[HashIdx] = pEntry->pNext;
					else
						pPrevEntry->pNext = pEntry->pNext;

					break;
				}

				pPrevEntry = pProbeEntry;
				pProbeEntry = pProbeEntry->pNext;
			} while (pProbeEntry);
		}

		/* not found !!!*/
		ASSERT(pProbeEntry != NULL);
		pAd->ApCfg.ReptControl.IgnoreAsRepeaterEntrySize--;
	}

	NdisZeroMemory(pEntry->MacAddr, MAC_ADDR_LEN);
	pEntry->bInsert = FALSE;
	NdisReleaseSpinLock(&pAd->ApCfg.ReptCliEntryLock);
	return TRUE;
}

VOID RepeaterLinkMonitor(RTMP_ADAPTER *pAd)
{
	REPEATER_CLIENT_ENTRY *ReptPool = pAd->ApCfg.pRepeaterCliPool;
	REPEATER_CLIENT_ENTRY *pReptCliEntry = NULL;
	UINT16 Wcid = 0;
	STA_TR_ENTRY *tr_entry = NULL;
	UCHAR CliIdx;
#if defined(DOT11_SAE_SUPPORT) || defined(CONFIG_OWE_SUPPORT)
	STA_ADMIN_CONFIG *pApCliEntry = NULL;
#endif
	if ((pAd->ApCfg.bMACRepeaterEn) && (ReptPool != NULL)) {
		for (CliIdx = 0; CliIdx < pAd->ApCfg.ReptPoolSize; CliIdx++) {
			pReptCliEntry = &pAd->ApCfg.pRepeaterCliPool[CliIdx];
#if defined(DOT11_SAE_SUPPORT) || defined(CONFIG_OWE_SUPPORT)
			if(pReptCliEntry->main_wdev != NULL)
				pApCliEntry = &pAd->StaCfg[pReptCliEntry->main_wdev->func_idx];
			else
				continue;
#endif
			if (pReptCliEntry->CliEnable && pReptCliEntry->pMacEntry) {
				Wcid = pReptCliEntry->pMacEntry->wcid;
				tr_entry = tr_entry_get(pAd, Wcid);
				if (!tr_entry)
					continue;

				MTWF_DBG(NULL, DBG_CAT_CLIENT, CATCLIENT_APCLI, DBG_LVL_INFO,
					"%s:repeater_entry(%d),p_sec(%d),wcid(%d),En(%d),Vld(%d)\n",
					__func__, pReptCliEntry->CliIdx, tr_entry->PortSecured, Wcid, pReptCliEntry->CliEnable, pReptCliEntry->CliValid);


				if (tr_entry != NULL) {
					if ((tr_entry->PortSecured != WPA_802_1X_PORT_SECURED) && (
#if defined(DOT11_SAE_SUPPORT) || defined(CONFIG_OWE_SUPPORT)
					((IS_AKM_SAE_SHA256(pApCliEntry->MlmeAux.AKMMap) || IS_AKM_OWE(pApCliEntry->MlmeAux.AKMMap)) &&
					RTMP_TIME_AFTER(pAd->Mlme.Now32, (pReptCliEntry->CliTriggerTime + (30 * OS_HZ)))) ||
#endif
					(RTMP_TIME_AFTER(pAd->Mlme.Now32, (pReptCliEntry->CliTriggerTime + (10 * OS_HZ)))))) {

					if (!IS_REPT_LINK_UP(pReptCliEntry)) {
						MTWF_DBG(pAd, DBG_CAT_CLIENT, CATCLIENT_APCLI, DBG_LVL_INFO,
							"repeater_entry(%d),time(%ld),allocated->not linkup->overtime->del rp_entry\n",
							pReptCliEntry->CliIdx, pReptCliEntry->CliTriggerTime);
						HW_REMOVE_REPT_ENTRY(pAd, CliIdx);
					} else {
						if (!VALID_UCAST_ENTRY_WCID(pAd, Wcid))
							continue;

#if (defined(DOT11_SAE_SUPPORT) || defined(CONFIG_OWE_SUPPORT)) && !defined(RT_CFG80211_SUPPORT)
						if (IS_AKM_SAE_SHA256(pApCliEntry->MlmeAux.AKMMap) || IS_AKM_OWE(pApCliEntry->MlmeAux.AKMMap)) {
							UCHAR pmkid[LEN_PMKID];
							UCHAR pmk[LEN_PMK];
							INT CachedIdx;
							UCHAR ifIndex = pApCliEntry->wdev.func_idx;
							struct wifi_dev *wdev = &pReptCliEntry->wdev;
							UINT32 sec_akm = 0;
							struct __SAE_CFG *sae_cfg =
								PD_GET_SAE_CFG_PTR(pAd->physical_dev);

							if (IS_AKM_SAE_SHA256(pApCliEntry->MlmeAux.AKMMap))
								SET_AKM_SAE_SHA256(sec_akm);
							else if (IS_AKM_OWE(pApCliEntry->MlmeAux.AKMMap)) {

								SET_AKM_OWE(sec_akm);
							}

							/*Update PMK cache and delete sae instance*/
							if (
#ifdef DOT11_SAE_SUPPORT
								(IS_AKM_SAE_SHA256(pApCliEntry->MlmeAux.AKMMap) &&
									sae_get_pmk_cache(sae_cfg, pReptCliEntry->CurrentAddress, pApCliEntry->MlmeAux.Bssid, FALSE, pmkid, pmk))
#endif
							) {

								CachedIdx = sta_search_pmkid_cache(pAd, pApCliEntry->MlmeAux.Bssid, ifIndex, wdev
									, sec_akm, &pApCliEntry->MlmeAux.Ssid[0], pApCliEntry->MlmeAux.SsidLen);

								if (CachedIdx != INVALID_PMKID_IDX) {
#ifdef DOT11_SAE_SUPPORT
									SAE_INSTANCE *pSaeIns = search_sae_instance(sae_cfg, pReptCliEntry->CurrentAddress, pApCliEntry->MlmeAux.Bssid);

									MTWF_DBG(pAd, DBG_CAT_SEC, CATSEC_SAE, DBG_LVL_ERROR,
												"Connection falied with pmkid ,delete cache entry and sae instance \n");
									if (pSaeIns != NULL) {
										delete_sae_instance(pSaeIns);
									}
#endif
									sta_delete_pmkid_cache(pAd, pApCliEntry->MlmeAux.Bssid, ifIndex, wdev,
									sec_akm, pApCliEntry->MlmeAux.Ssid, pApCliEntry->MlmeAux.SsidLen);
								}
							}
						}
#endif
						MTWF_DBG(pAd, DBG_CAT_CLIENT, CATCLIENT_APCLI, DBG_LVL_INFO,
							"repeater_entry(%d),time(%ld),allocated->linkup->overtime->disconnect\n",
							pReptCliEntry->CliIdx, pReptCliEntry->CliTriggerTime);
						RepeaterDisconnectRootAP(pAd, pReptCliEntry, APCLI_DISCONNECT_SUB_REASON_REPTLM_TRIGGER_TOO_LONG);
						}
					}
				}
			} else if (pReptCliEntry->CliEnable && pReptCliEntry->pMacEntry == NULL) {
				if (RTMP_TIME_AFTER(pAd->Mlme.Now32, (pReptCliEntry->CliTriggerTime + (10 * OS_HZ)))) {
					if (!pReptCliEntry->CliValid) {
						MTWF_DBG(pAd, DBG_CAT_CLIENT, CATCLIENT_APCLI, DBG_LVL_INFO,
							"repeater_entry(%d),pMacEntry(NULL),En(%d),Vld(%d)\n",
							pReptCliEntry->CliIdx, pReptCliEntry->CliEnable, pReptCliEntry->CliValid);
						HW_REMOVE_REPT_ENTRY(pAd, CliIdx);
					}
				}
			}
		}
	}
}

INT Show_Repeater_Cli_Proc(RTMP_ADAPTER *pAd, RTMP_STRING *arg)
{
	INT i;
	ULONG DataRate = 0;
	POS_COOKIE pObj = (POS_COOKIE) pAd->OS_Cookie;
	struct wifi_dev *wdev = get_wdev_by_ioctl_idx_and_iftype(pAd, pObj->ioctl_if, pObj->ioctl_if_type);
	ADD_HT_INFO_IE *addht;

	if (!wdev)
		return FALSE;

	addht = wlan_operate_get_addht(wdev);

	if (!pAd->ApCfg.bMACRepeaterEn)
		return TRUE;

	MTWF_DBG(NULL, DBG_CAT_CLIENT, CATCLIENT_APCLI, DBG_LVL_INFO,
			"\n");
#ifdef DOT11_N_SUPPORT
	MTWF_DBG(NULL, DBG_CAT_CLIENT, CATCLIENT_APCLI, DBG_LVL_INFO,
			"HT Operating Mode : %d\n", addht->AddHtInfo2.OperaionMode);
	MTWF_DBG(NULL, DBG_CAT_CLIENT, CATCLIENT_APCLI, DBG_LVL_INFO,
			"\n");
#endif /* DOT11_N_SUPPORT */
	MTWF_DBG(NULL, DBG_CAT_CLIENT, CATCLIENT_APCLI, DBG_LVL_INFO,
			"\n%-19s%-4s%-4s%-4s%-4s%-8s%-7s%-7s%-7s%-7s%-10s%-6s%-6s%-6s%-6s%-7s%-7s\n",
			 "MAC", "AID", "BSS", "PSM", "WMM", "MIMOPS", "RSSI0", "RSSI1",
			 "RSSI2", "RSSI3", "PhMd", "BW", "MCS", "SGI", "STBC", "Idle", "Rate");

	for (i = 0; VALID_UCAST_ENTRY_WCID(pAd, i); i++) {
		PMAC_TABLE_ENTRY pEntry = entry_get(pAd, i);

		if (pEntry &&
			(IS_ENTRY_PEER_AP(pEntry) || IS_ENTRY_REPEATER(pEntry))
			&& (pEntry->Sst == SST_ASSOC) && IS_REPT_LINK_UP(pEntry->pReptCli)) {
			DataRate = 0;
			getRate(pEntry->HTPhyMode, &DataRate);
			MTWF_DBG(NULL, DBG_CAT_CLIENT, CATCLIENT_APCLI, DBG_LVL_INFO,
					""MACSTR"  ", MAC2STR(pEntry->pReptCli->CurrentAddress));
			MTWF_DBG(NULL, DBG_CAT_CLIENT, CATCLIENT_APCLI, DBG_LVL_INFO,
					"%-4d", (int)pEntry->Aid);
			MTWF_DBG(NULL, DBG_CAT_CLIENT, CATCLIENT_APCLI, DBG_LVL_INFO,
					"%-4d-%d", (int)pEntry->apidx, pEntry->func_tb_idx);
			MTWF_DBG(NULL, DBG_CAT_CLIENT, CATCLIENT_APCLI, DBG_LVL_INFO,
					"%-4d", (int)pEntry->PsMode);
			MTWF_DBG(NULL, DBG_CAT_CLIENT, CATCLIENT_APCLI, DBG_LVL_INFO,
					"%-4d", (int)CLIENT_STATUS_TEST_FLAG(pEntry, fCLIENT_STATUS_WMM_CAPABLE));
#ifdef DOT11_N_SUPPORT
			MTWF_DBG(NULL, DBG_CAT_CLIENT, CATCLIENT_APCLI, DBG_LVL_INFO,
					"%-8d", (int)pEntry->MmpsMode);
#endif /* DOT11_N_SUPPORT */
			MTWF_DBG(NULL, DBG_CAT_CLIENT, CATCLIENT_APCLI, DBG_LVL_INFO,
					"%-7d", pEntry->RssiSample.AvgRssi[0]);
			MTWF_DBG(NULL, DBG_CAT_CLIENT, CATCLIENT_APCLI, DBG_LVL_INFO,
					"%-7d", pEntry->RssiSample.AvgRssi[1]);
			MTWF_DBG(NULL, DBG_CAT_CLIENT, CATCLIENT_APCLI, DBG_LVL_INFO,
					"%-7d", pEntry->RssiSample.AvgRssi[2]);
			MTWF_DBG(NULL, DBG_CAT_CLIENT, CATCLIENT_APCLI, DBG_LVL_INFO,
					"%-7d", pEntry->RssiSample.AvgRssi[3]);
			MTWF_DBG(NULL, DBG_CAT_CLIENT, CATCLIENT_APCLI, DBG_LVL_INFO,
					"%-10s", get_phymode_str(pEntry->HTPhyMode.field.MODE));
			MTWF_DBG(NULL, DBG_CAT_CLIENT, CATCLIENT_APCLI, DBG_LVL_INFO,
					"%-6s", get_bw_str(pEntry->HTPhyMode.field.BW, BW_FROM_OID));
			MTWF_DBG(NULL, DBG_CAT_CLIENT, CATCLIENT_APCLI, DBG_LVL_INFO,
					"%-6d", pEntry->HTPhyMode.field.MCS);
			MTWF_DBG(NULL, DBG_CAT_CLIENT, CATCLIENT_APCLI, DBG_LVL_INFO,
					"%-6d", pEntry->HTPhyMode.field.ShortGI);
			MTWF_DBG(NULL, DBG_CAT_CLIENT, CATCLIENT_APCLI, DBG_LVL_INFO,
					"%-6d", pEntry->HTPhyMode.field.STBC);
			MTWF_DBG(NULL, DBG_CAT_CLIENT, CATCLIENT_APCLI, DBG_LVL_INFO,
					"%-7d", (int)(pEntry->StaIdleTimeout - pEntry->NoDataIdleCount));
			MTWF_DBG(NULL, DBG_CAT_CLIENT, CATCLIENT_APCLI, DBG_LVL_INFO,
					"%-7d", (int)DataRate);
			MTWF_DBG(NULL, DBG_CAT_CLIENT, CATCLIENT_APCLI, DBG_LVL_INFO,
					"%-10d, %d, %d%%\n", pEntry->DebugFIFOCount, pEntry->DebugTxCount,
					 (pEntry->DebugTxCount) ? ((pEntry->DebugTxCount-pEntry->DebugFIFOCount)*100/pEntry->DebugTxCount) : 0);
			MTWF_DBG(NULL, DBG_CAT_CLIENT, CATCLIENT_APCLI, DBG_LVL_INFO,
					"\n");
		}
	}

	return TRUE;
}

VOID UpdateMbssCliLinkMap(
	RTMP_ADAPTER *pAd,
	UCHAR MbssIdx,
	struct wifi_dev *cli_link_wdev,
	struct wifi_dev *mbss_link_wdev)
{
	MBSS_TO_CLI_LINK_MAP_T  *pMbssToCliLinkMap = NULL;

	NdisAcquireSpinLock(&pAd->ApCfg.CliLinkMapLock);
	if ((MbssIdx >= 0) && (MbssIdx < MAX_BEACON_NUM)) {
		pMbssToCliLinkMap = &pAd->ApCfg.MbssToCliLinkMap[MbssIdx];
		pMbssToCliLinkMap->mbss_wdev = mbss_link_wdev;
		pMbssToCliLinkMap->cli_link_wdev = cli_link_wdev;
	}
	NdisReleaseSpinLock(&pAd->ApCfg.CliLinkMapLock);
}

VOID RepeaterDisconnectRootAP(
	RTMP_ADAPTER * pAd,
	REPEATER_CLIENT_ENTRY *pReptCli,
	UINT reason)
{
	if (!pReptCli)
		return;

	pReptCli->Disconnect_Sub_Reason = reason;
	cntl_disconnect_request(&pReptCli->wdev,
		CNTL_DEAUTH,
		pReptCli->wdev.bssid,
		REASON_DEAUTH_STA_LEAVING);

	return;
}

VOID repeater_disconnect_by_band(
	RTMP_ADAPTER *ad,
	UCHAR band_idx)
{
	UCHAR cli_idx = 0;
	REPEATER_CLIENT_ENTRY *rept_entry = NULL;
	struct wifi_dev *wdev = NULL;

	if (ad->ApCfg.bMACRepeaterEn) {
		for (cli_idx = 0; cli_idx < ad->ApCfg.ReptPoolSize; cli_idx++) {
			rept_entry = &ad->ApCfg.pRepeaterCliPool[cli_idx];
			wdev = &rept_entry->wdev;

			/* Check if wdev band index match input band index */
			if (!rept_entry->CliEnable || !rept_entry->wdev_bound)
				continue;

			if (HcGetBandByWdev(wdev) != band_idx)
				continue;

			/* Disconnect the rept_entry which is bind on the cli_idx */
			if (rept_entry->CliValid)
				RepeaterDisconnectRootAP(ad, rept_entry, APCLI_DISCONNECT_SUB_REASON_REPEATER_BAND_DISABLE);
			else
				HW_REMOVE_REPT_ENTRY(ad, cli_idx);
		}
	}
}


#ifdef REPEATER_TX_RX_STATISTIC
BOOLEAN MtRepeaterGetTxRxInfo(RTMP_ADAPTER *pAd, UINT16 wcid, UCHAR CliIfIndex, RETRTXRXINFO *pReptStatis)
{
	RETRTXRXINFO RptrTRInfo[MAX_APCLI_NUM];
	UCHAR Index, IfIndex;
	MAC_TABLE_ENTRY *pEntry = NULL;
	PSTA_ADMIN_CONFIG main_sta = NULL;
#ifdef RACTRL_FW_OFFLOAD_SUPPORT
	struct _RTMP_CHIP_CAP *cap = hc_get_chip_cap(pAd->hdev_ctrl);
#endif /* RACTRL_FW_OFFLOAD_SUPPORT */
	if ((wcid != WCID_INVALID) && (!IS_WCID_VALID(pAd, wcid))) {
		MTWF_DBG(pAd, DBG_CAT_MLME, CATMLME_WTBL, DBG_LVL_ERROR, "Invalid wcid!\n");
		return FALSE;
	}
	if ((CliIfIndex > MAX_APCLI_NUM) && (CliIfIndex != 0xf)) {
		MTWF_DBG(pAd, DBG_CAT_MLME, CATMLME_WTBL, DBG_LVL_ERROR, "Invalid Client Index!\n");
		return FALSE;
	}
	if (pReptStatis == NULL) {
		MTWF_DBG(pAd, DBG_CAT_MLME, CATMLME_WTBL, DBG_LVL_ERROR, "NULL Pointer!\n");
		return FALSE;
	}
	NdisZeroMemory(RptrTRInfo, sizeof(RptrTRInfo));
	for (Index = 1; IS_WCID_VALID(pAd, Index); Index++) {
		if ((wcid != WCID_INVALID) && (wcid != Index))
			continue;
		pEntry = entry_get(pAd, Index);
		if (!IS_VALID_ENTRY(pEntry))
			continue;
		if (pEntry->func_tb_idx != CliIfIndex)
			continue;
		if (IS_ENTRY_APCLI(pEntry) || IS_ENTRY_REPEATER(pEntry)) {
			RptrTRInfo[CliIfIndex].RxBytes += pEntry->RxBytes;
			RptrTRInfo[CliIfIndex].TxBytes += pEntry->TxBytes;
			RptrTRInfo[CliIfIndex].RxPackets += pEntry->RxPackets.QuadPart;
			RptrTRInfo[CliIfIndex].TxPackets += pEntry->TxPackets.QuadPart;
			if (pEntry->wdev) {
				STA_ADMIN_CONFIG *apcli;
				apcli = GetStaCfgByWdev(pAd, pEntry->wdev);
				RptrTRInfo[CliIfIndex].TxDropPackets = apcli->TxDropCount;
			}
#ifdef RACTRL_FW_OFFLOAD_SUPPORT
			if (cap->fgRateAdaptFWOffload == TRUE) {
				EXT_EVENT_TX_STATISTIC_RESULT_T rTxStatResult;
				MtCmdGetTxStatistic(pAd, GET_TX_STAT_TOTAL_TX_CNT, 0/*Don't Care*/, pEntry->wcid, &rTxStatResult);
				MTWF_DBG(NULL, DBG_CAT_MLME, CATMLME_WTBL, DBG_LVL_WARN,
				"(%d):wcid(%d)failfw(%u),totalfw(%u)-If(%d)\"%s\".\n", __LINE__,
				pEntry->wcid, rTxStatResult.u4TotalTxFailCount, rTxStatResult.u4TotalTxCount, CliIfIndex,
				(IS_ENTRY_APCLI(pEntry)?"APCLI":(IS_ENTRY_REPEATER(pEntry)?"REPTR":"INVADER")));
				pEntry->TxFailCount += rTxStatResult.u4TotalTxFailCount;
			}
#endif
			RptrTRInfo[CliIfIndex].TxFailPackets += pEntry->TxFailCount;
			MTWF_DBG(NULL, DBG_CAT_MLME, CATMLME_WTBL, DBG_LVL_WARN,
				"(%d):IfIdx(%d),wcid(%d)TXInfo:RxBytes:%llu,RxPackets:%llu,TxBytes:%llu,TxDropPackets:%llu,TxFailPackets:%llu,TxPackets:%llu\n",
				__LINE__, CliIfIndex, pEntry->wcid, RptrTRInfo[CliIfIndex].RxBytes,
				RptrTRInfo[CliIfIndex].RxPackets, RptrTRInfo[CliIfIndex].TxBytes,
				RptrTRInfo[CliIfIndex].TxDropPackets, RptrTRInfo[CliIfIndex].TxFailPackets,
				RptrTRInfo[CliIfIndex].TxPackets);
			} else {
				MTWF_DBG(NULL, DBG_CAT_MLME, CATMLME_WTBL, DBG_LVL_INFO, "%s(%d):It's not Repeater Entry!\n", __func__, __LINE__);
		}
	}
	if (wcid != WCID_INVALID) {
		main_sta = entry_get(pAd, wcid);
		CliIfIndex = main_sta->wdev.func_idx;
	}
	for (IfIndex = 0; IfIndex < MAX_APCLI_NUM; IfIndex++) {
		if ((CliIfIndex != 0xf) && (IfIndex != CliIfIndex))
			continue;
		pReptStatis->RxBytes += RptrTRInfo[IfIndex].RxBytes;
		pReptStatis->RxPackets += RptrTRInfo[IfIndex].RxPackets;
		pReptStatis->TxBytes += RptrTRInfo[IfIndex].TxBytes;
		pReptStatis->TxPackets += RptrTRInfo[IfIndex].TxPackets;
		pReptStatis->TxFailPackets += RptrTRInfo[IfIndex].TxFailPackets;
		pReptStatis->TxDropPackets += RptrTRInfo[IfIndex].TxDropPackets;
	}
	MTWF_DBG(NULL, DBG_CAT_MLME, CATMLME_WTBL, DBG_LVL_INFO,
		"RxBytes:%llu,RxPackets:%llu,TxBytes:%llu,TxPackets:%llu,TxFailPackets:%llu,TxDropPackets:%llu\n",
		pReptStatis->RxBytes, pReptStatis->RxPackets, pReptStatis->TxBytes,
		pReptStatis->TxPackets, pReptStatis->TxFailPackets, pReptStatis->TxDropPackets);
	return TRUE;
}
#endif /* REPEATER_TX_RX_STATISTIC */

BOOLEAN repeater_enable_by_any_band(RTMP_ADAPTER *ad)
{
	return READ_ONCE(ad->ApCfg.mac_repeater_en);
}

BOOLEAN repeater_get_enable(RTMP_ADAPTER *ad, UINT8 idx)
{
	return idx == hc_get_hw_band_idx(ad) && READ_ONCE(ad->ApCfg.mac_repeater_en);
}

PNET_DEV repeater_get_apcli_ifdev(RTMP_ADAPTER *ad, MAC_TABLE_ENTRY *mac_entry)
{
	PNET_DEV if_dev = NULL;
	PSTA_ADMIN_CONFIG sta_cfg = NULL;
	struct wifi_dev *wdev = NULL;
	UINT8 i = 0;

	for (i = 0; i < MAX_APCLI_NUM; i++) {
		sta_cfg = &ad->StaCfg[i];
		if (MAC_ADDR_EQUAL(sta_cfg->Bssid, mac_entry->Addr)) {
			break;
		}
	}

	if (i < MAX_APCLI_NUM) {
		wdev = &sta_cfg->wdev;
		if (wdev)
			if_dev = wdev->if_dev;
	}

	return if_dev;
}

VOID HW_ADD_REPT_ENTRY(RTMP_ADAPTER *ad, struct wifi_dev *parent, UCHAR *addr)
{
	REPEATER_CLIENT_ENTRY *slot = NULL;
	unsigned int i;

	NdisAcquireSpinLock(&ad->ApCfg.ReptCliEntryLock);
	if (!READ_ONCE(ad->ApCfg.mac_repeater_en) || !ad->ApCfg.ReptWorkQueue ||
	    parent != &ad->StaCfg[0].wdev || RTMPLookupRepeaterCliEntry_NoLock(ad, TRUE, addr, TRUE))
		goto out;
	for (i = 0; i < ad->ApCfg.ReptPoolSize; i++) {
		REPEATER_CLIENT_ENTRY *entry = &ad->ApCfg.pRepeaterCliPool[i];

		if (entry->add_pending && MAC_ADDR_EQUAL(entry->requested_addr, addr))
			goto out;
		if (!slot && !entry->CliEnable && !entry->add_pending)
			slot = entry;
	}
	if (slot) {
		COPY_MAC_ADDR(slot->requested_addr, addr);
		slot->add_epoch = READ_ONCE(ad->ApCfg.ReptEpoch);
		slot->add_pending = TRUE;
		queue_work(ad->ApCfg.ReptWorkQueue, &slot->add_work);
	}
out:
	NdisReleaseSpinLock(&ad->ApCfg.ReptCliEntryLock);
}

static void repeater_add_work(struct work_struct *work)
{
	REPEATER_CLIENT_ENTRY *entry = container_of(work, REPEATER_CLIENT_ENTRY, add_work);
	RTMP_ADAPTER *ad = entry->pAd;
	struct wifi_dev *parent = &ad->StaCfg[0].wdev;
	UCHAR *addr = entry->requested_addr;
	UCHAR i = entry->CliIdx;
	REPEATER_CLIENT_ENTRY_MAP *map;
	UCHAR client_hash, original_hash;

	mutex_lock(&ad->ApCfg.ReptLock);
	if (!ad->ApCfg.mac_repeater_en || entry->add_epoch != ad->ApCfg.ReptEpoch ||
	    !parent->pHObj || !ad->StaCfg[0].ApcliInfStat.Valid)
		goto out;
	NdisAcquireSpinLock(&ad->ApCfg.ReptCliEntryLock);
	if (!RepeaterAssignMacAddress(ad, ad->ApCfg.MACRepeaterOuiMode,
			(CHAR *)addr, (CHAR *)entry->CurrentAddress))
		goto unlock_hash;
	NdisReleaseSpinLock(&ad->ApCfg.ReptCliEntryLock);

	entry->main_wdev = parent;
	COPY_MAC_ADDR(entry->OriginalAddress, addr);
	if (!RepeaterInitWdev(ad, entry, parent, &entry->wdev))
		goto out;
	if (!AsicSetRepeaterClient(ad, i, entry->CurrentAddress)) {
		AsicSetRepeaterClient(ad, i, NULL);
		entry->wdev.if_up_down_state = FALSE;
		goto out;
	}
	RTMPInitTimer(ad, &entry->ApCliAssocTimer, GET_TIMER_FUNCTION(ApCliAssocTimeoutExt), entry, FALSE);
	RTMPInitTimer(ad, &entry->ApCliAuthTimer, GET_TIMER_FUNCTION(ApCliAuthTimeoutExt), entry, FALSE);
#if defined(DOT11_SAE_SUPPORT) && !defined(RT_CFG80211_SUPPORT)
	entry->sae_cfg_group = ad->StaCfg[parent->func_idx].sae_cfg_group;
#endif
#if defined(DOT11_SAE_SUPPORT) || defined(CONFIG_OWE_SUPPORT)
	NdisAllocateSpinLock(ad, &entry->SavedPMK_lock);
#endif
	entry->CliDisconnectState = REPT_ENTRY_DISCONNT_STATE_UNKNOWN;
	entry->LinkDownReason = APCLI_LINKDOWN_NONE;
	entry->Disconnect_Sub_Reason = APCLI_DISCONNECT_SUB_REASON_NONE;
	entry->ReptCliIdleCount = 0;
	entry->AuthReqCnt = 0;
	entry->AssocReqCnt = 0;
	entry->bBlockAssoc = FALSE;
#ifdef FAST_EAPOL_WAR
	entry->pre_entry_alloc = FALSE;
#endif
	CLEAN_REPT_CLI_TYPE(entry);
	NdisGetSystemUpTime(&entry->CliTriggerTime);

	client_hash = MAC_ADDR_HASH_INDEX(entry->CurrentAddress);
	original_hash = MAC_ADDR_HASH_INDEX(entry->OriginalAddress);
	map = &ad->ApCfg.pRepeaterCliMapPool[i];
	NdisAcquireSpinLock(&ad->ApCfg.ReptCliEntryLock);
	WRITE_ONCE(entry->generation, entry->generation + 1);
	entry->CliConnectState = REPT_ENTRY_CONNTING;
	WRITE_ONCE(entry->CliEnable, TRUE);
	entry->pNext = ad->ApCfg.ReptCliHash[client_hash];
	ad->ApCfg.ReptCliHash[client_hash] = entry;
	map->pNext = ad->ApCfg.ReptMapHash[original_hash];
	ad->ApCfg.ReptMapHash[original_hash] = map;
	ad->ApCfg.RepeaterCliSize++;
	NdisReleaseSpinLock(&ad->ApCfg.ReptCliEntryLock);

	cntl_join_start_conf(&entry->wdev, MLME_SUCCESS);
	goto out;
unlock_hash:
	NdisReleaseSpinLock(&ad->ApCfg.ReptCliEntryLock);
out:
	NdisAcquireSpinLock(&ad->ApCfg.ReptCliEntryLock);
	entry->add_pending = FALSE;
	NdisReleaseSpinLock(&ad->ApCfg.ReptCliEntryLock);
	mutex_unlock(&ad->ApCfg.ReptLock);
}

static VOID repeater_remove_client(RTMP_ADAPTER *ad, REPEATER_CLIENT_ENTRY *entry)
{
	REPEATER_CLIENT_ENTRY **link;
	REPEATER_CLIENT_ENTRY_MAP **map, *item;
	MAC_TABLE_ENTRY *peer, *downstream;
	BOOLEAN cancelled;

	if (!entry->CliEnable)
		return;
	NdisAcquireSpinLock(&ad->ApCfg.ReptCliEntryLock);
	link = &ad->ApCfg.ReptCliHash[MAC_ADDR_HASH_INDEX(entry->CurrentAddress)];
	while (*link && *link != entry)
		link = &(*link)->pNext;
	if (*link)
		*link = entry->pNext;
	item = &ad->ApCfg.pRepeaterCliMapPool[entry->CliIdx];
	map = &ad->ApCfg.ReptMapHash[MAC_ADDR_HASH_INDEX(entry->OriginalAddress)];
	while (*map && *map != item)
		map = &(*map)->pNext;
	if (*map)
		*map = item->pNext;
	WRITE_ONCE(entry->CliEnable, FALSE);
	entry->CliValid = FALSE;
	entry->CliConnectState = REPT_ENTRY_DISCONNT;
	peer = entry->pMacEntry;
	entry->pMacEntry = NULL;
	entry->wdev.if_up_down_state = FALSE;
	ad->ApCfg.RepeaterCliSize--;
	NdisReleaseSpinLock(&ad->ApCfg.ReptCliEntryLock);

	RTMPCancelTimer(&entry->ApCliAuthTimer, &cancelled);
	RTMPCancelTimer(&entry->ApCliAssocTimer, &cancelled);
	RTMPReleaseTimer(&entry->ApCliAuthTimer, &cancelled);
	RTMPReleaseTimer(&entry->ApCliAssocTimer, &cancelled);
	downstream = MacTableLookup(ad, entry->OriginalAddress);
	if (downstream && downstream->ProxySta == entry)
		downstream->ProxySta = NULL;
	if (peer && peer->pReptCli == entry)
		MacTableDeleteEntry(ad, peer->wcid, peer->Addr);
	if (!AsicSetRepeaterClient(ad, entry->CliIdx, NULL))
		MTWF_DBG(ad, DBG_CAT_HW, CATHW_MAC, DBG_LVL_ERROR,
			"failed to clear repeater addresses for slot %u\n", entry->CliIdx);
#if defined(DOT11_SAE_SUPPORT)
	memzero_explicit(entry->rept_PMK, sizeof(entry->rept_PMK));
#endif
#if defined(DOT11_SAE_SUPPORT) || defined(CONFIG_OWE_SUPPORT)
	memzero_explicit(entry->SavedPMK, sizeof(entry->SavedPMK));
	entry->SavedPMKNum = 0;
	NdisFreeSpinLock(&entry->SavedPMK_lock);
#endif
	wake_up_all(&ad->ApCfg.ReptWait);
}

VOID HW_REMOVE_REPT_ENTRY(RTMP_ADAPTER *ad, UCHAR slot)
{
	REPEATER_CLIENT_ENTRY *entry;

	NdisAcquireSpinLock(&ad->ApCfg.ReptCliEntryLock);
	if (slot < ad->ApCfg.ReptPoolSize && ad->ApCfg.ReptWorkQueue) {
		entry = &ad->ApCfg.pRepeaterCliPool[slot];
		if (entry->CliEnable) {
			WRITE_ONCE(entry->remove_generation, entry->generation);
			queue_work(ad->ApCfg.ReptWorkQueue, &entry->remove_work);
		}
	}
	NdisReleaseSpinLock(&ad->ApCfg.ReptCliEntryLock);
}

static void repeater_remove_work(struct work_struct *work)
{
	REPEATER_CLIENT_ENTRY *entry = container_of(work, REPEATER_CLIENT_ENTRY, remove_work);
	RTMP_ADAPTER *ad = entry->pAd;

	mutex_lock(&ad->ApCfg.ReptLock);
	if (READ_ONCE(entry->remove_generation) == entry->generation)
		repeater_remove_client(ad, entry);
	mutex_unlock(&ad->ApCfg.ReptLock);
}

BOOLEAN RepeaterSetEnable(RTMP_ADAPTER *ad, BOOLEAN enable)
{
	UCHAR band = hc_get_hw_band_idx(ad);
	BOOLEAN ok = FALSE;
	unsigned int i;

	mutex_lock(&ad->ApCfg.ReptLock);
	while (ad->ApCfg.ReptStopping) {
		mutex_unlock(&ad->ApCfg.ReptLock);
		wait_event(ad->ApCfg.ReptWait, !READ_ONCE(ad->ApCfg.ReptStopping));
		mutex_lock(&ad->ApCfg.ReptLock);
	}
	if (ad->ApCfg.mac_repeater_en == enable && !ad->ApCfg.ReptDisablePending) {
		ok = TRUE;
		goto out;
	}
	if (enable) {
		if (!repeater_alloc_pool(ad) || !AsicSetReptFuncEnable(ad, TRUE, band))
			goto out;
		ad->ApCfg.ReptDisablePending = FALSE;
		WRITE_ONCE(ad->ApCfg.bMACRepeaterEn, TRUE);
		WRITE_ONCE(ad->ApCfg.mac_repeater_en, TRUE);
		ok = TRUE;
		goto out;
	}

	WRITE_ONCE(ad->ApCfg.mac_repeater_en, FALSE);
	WRITE_ONCE(ad->ApCfg.ReptEpoch, ad->ApCfg.ReptEpoch + 1);
	WRITE_ONCE(ad->ApCfg.ReptStopping, TRUE);
	mutex_unlock(&ad->ApCfg.ReptLock);
	repeater_disconnect_by_band(ad, band);
	wait_event_timeout(ad->ApCfg.ReptWait, !READ_ONCE(ad->ApCfg.RepeaterCliSize), REPT_WAIT_TIMEOUT);
	mutex_lock(&ad->ApCfg.ReptLock);
	for (i = 0; i < ad->ApCfg.ReptPoolSize; i++)
		repeater_remove_client(ad, &ad->ApCfg.pRepeaterCliPool[i]);
	ok = AsicSetReptFuncEnable(ad, FALSE, band);
	WRITE_ONCE(ad->ApCfg.bMACRepeaterEn, FALSE);
	ad->ApCfg.ReptDisablePending = !ok;
	WRITE_ONCE(ad->ApCfg.ReptStopping, FALSE);
	wake_up_all(&ad->ApCfg.ReptWait);
out:
	mutex_unlock(&ad->ApCfg.ReptLock);
	return ok;
}

VOID RepeaterFreePool(RTMP_ADAPTER *ad)
{
	struct workqueue_struct *wq;
	unsigned int i;

	if (!ad->ApCfg.pRepeaterCliPool)
		return;
	NdisAcquireSpinLock(&ad->ApCfg.ReptCliEntryLock);
	wq = ad->ApCfg.ReptWorkQueue;
	ad->ApCfg.ReptWorkQueue = NULL;
	NdisReleaseSpinLock(&ad->ApCfg.ReptCliEntryLock);
	mt_destroy_workqueue(wq);
	for (i = 0; i < ad->ApCfg.ReptPoolSize; i++) {
		REPEATER_CLIENT_ENTRY *entry = &ad->ApCfg.pRepeaterCliPool[i];

		if (entry->wdev_bound)
			wdev_deinit(ad, &entry->wdev);
	}
	kvfree(ad->ApCfg.pRepeaterCliPool);
	kfree(ad->ApCfg.pRepeaterCliMapPool);
	ad->ApCfg.pRepeaterCliPool = NULL;
	ad->ApCfg.pRepeaterCliMapPool = NULL;
	ad->ApCfg.ReptPoolSize = 0;
}
#endif /* MAC_REPEATER_SUPPORT */
