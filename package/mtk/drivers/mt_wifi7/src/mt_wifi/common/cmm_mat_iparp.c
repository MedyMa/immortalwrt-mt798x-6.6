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
	cmm_mat_iparp.c

	Abstract:
		MAT convert engine subroutine for ip base protocols, currently now we
	just handle IP/ARP protocols.

	Revision History:
	Who			When			What
	--------	----------		----------------------------------------------
	Shiang      02/26/07      Init version
*/
#ifdef MAT_SUPPORT

#include "rt_config.h"

static NDIS_STATUS MATProto_IP_Init(MAT_STRUCT *pMatCfg);
static NDIS_STATUS MATProto_IP_Exit(MAT_STRUCT *pMatCfg);
static PUCHAR MATProto_IP_Rx(struct _RTMP_ADAPTER *pAd, MAT_STRUCT *pMatCfg, PNDIS_PACKET pSkb, PUCHAR pLayerHdr, PUCHAR pMacAddr);
static PUCHAR MATProto_IP_Tx(struct _RTMP_ADAPTER *pAd, MAT_STRUCT *pMatCfg, PNDIS_PACKET pSkb, PUCHAR pLayerHdr, PUCHAR pMacAddr);

static NDIS_STATUS MATProto_ARP_Init(MAT_STRUCT *pMatCfg);
static NDIS_STATUS MATProto_ARP_Exit(MAT_STRUCT *pMatCfg);
static PUCHAR MATProto_ARP_Rx(struct _RTMP_ADAPTER *pAd, MAT_STRUCT *pMatCfg, PNDIS_PACKET pSkb, PUCHAR pLayerHdr, PUCHAR pMacAddr);
static PUCHAR MATProto_ARP_Tx(struct _RTMP_ADAPTER *pAd, MAT_STRUCT *pMatCfg, PNDIS_PACKET pSkb, PUCHAR pLayerHdr, PUCHAR pMacAddr);

#define IPV4_ADDR_LEN 4

#define NEED_UPDATE_IPMAC_TB(Mac, IP) (IS_UCAST_MAC(Mac) && IS_GOOD_IP(IP))


typedef struct _IPMacMappingEntry {
	UINT	ipAddr;	/* In network order */
	UCHAR	macAddr[MAC_ADDR_LEN];
	ULONG	lastTime;
	RTMP_HLIST_NODE	list;
} IPMacMappingEntry, *PIPMacMappingEntry;


typedef struct _IPMacMappingTable {
	BOOLEAN			valid;
	RTMP_HLIST_HEAD		hash[MAT_MAX_HASH_ENTRY_SUPPORT]; /*0~63 for specific station*/
	UCHAR			curMcastAddr[MAC_ADDR_LEN]; /* The multicast mac addr for currecnt received packet destined to ipv4 multicast addr */
} IPMacMappingTable;


struct _MATProtoOps MATProtoIPHandle = {
	.init = MATProto_IP_Init,
	.tx = MATProto_IP_Tx,
	.rx = MATProto_IP_Rx,
	.exit = MATProto_IP_Exit,
};

struct _MATProtoOps MATProtoARPHandle = {
	.init = MATProto_ARP_Init,
	.tx = MATProto_ARP_Tx,
	.rx = MATProto_ARP_Rx,
	.exit  = MATProto_ARP_Exit,
};


VOID dumpIPMacTb(
	IN MAT_STRUCT	*pMatCfg,
	IN int			index)
{
	IPMacMappingTable *pIPMacTable;
	int startIdx, endIdx;
	pIPMacTable = (IPMacMappingTable *)pMatCfg->MatTableSet.IPMacTable;

	if (!pIPMacTable)
		return;

	if (!pIPMacTable->valid) {
		MTWF_DBG(NULL, DBG_CAT_PROTO, CATPROTO_MAT, DBG_LVL_ERROR, "IPMacTable not init yet, so cannot do dump!\n");
		return;
	}

	if (index < 0) {
		/* dump all. */
		startIdx = 0;
		endIdx = MAT_MAX_HASH_ENTRY_SUPPORT;
	} else {
		/* dump specific hash index. */
		startIdx = endIdx = index;
	}

	for (; startIdx < endIdx; startIdx++) {
		IPMacMappingEntry *pEntry;
		RTMP_HLIST_NODE *pTmp;

		RtmpHashListForEachSafe(pEntry, pTmp, &pIPMacTable->hash[startIdx], list) {
			MTWF_DBG(NULL, DBG_CAT_PROTO, CATPROTO_MAT, DBG_LVL_INFO, "IPMac[%d]:\n", startIdx);
			MTWF_DBG(NULL, DBG_CAT_PROTO, CATPROTO_MAT, DBG_LVL_INFO, "\t:IP=0x%x,Mac="MACSTR", lastTime=0x%lx\n",
					 pEntry->ipAddr, MAC2STR(pEntry->macAddr), pEntry->lastTime);
		}
	}

	MTWF_DBG(NULL, DBG_CAT_PROTO, CATPROTO_MAT, DBG_LVL_INFO, "\t----EndOfDump!\n");
}


static inline NDIS_STATUS getDstIPFromIpPkt(
	IN PUCHAR pIpHdr,
	IN UINT *dstIP)
{
	if (!pIpHdr)
		return FALSE;

	NdisMoveMemory(dstIP, (pIpHdr + 16), 4); /*shift 16 for IP header len before DstIP. */
	/*	MTWF_DBG(NULL, DBG_CAT_PROTO, CATPROTO_MAT, DBG_LVL_INFO, "Get the dstIP=0x%x\n", *dstIP); */
	return TRUE;
}

static inline NDIS_STATUS getSrcIPFromIpPkt(
	IN PUCHAR pIpHdr,
	IN UINT   *pSrcIP)
{
	if (!pIpHdr)
		return FALSE;

	NdisMoveMemory(pSrcIP, (pIpHdr + 12), 4); /*shift 12 for IP header len before DstIP. */
	/*	MTWF_DBG(NULL, DBG_CAT_PROTO, CATPROTO_MAT, DBG_LVL_INFO, "Get the srcIP=0x%x\n", *pSrcIP); */
	return TRUE;
}

static NDIS_STATUS IPMacTableUpdate(
	IN MAT_STRUCT		*pMatCfg,
	IN PUCHAR			pMacAddr,
	IN UINT				ipAddr)
{
	UINT				hashIdx;
	IPMacMappingTable *pIPMacTable;
	IPMacMappingEntry *pEntry, *pNewEntry;
	RTMP_HLIST_NODE *pTmp;
	ULONG			now;

	pIPMacTable = (IPMacMappingTable *)pMatCfg->MatTableSet.IPMacTable;

	if (!pIPMacTable)
		return FALSE;

	if (!pIPMacTable->valid)
		return FALSE;

	hashIdx = MAT_IP_ADDR_HASH_INDEX(ipAddr);
	RtmpHashListForEachSafe(pEntry, pTmp, &pIPMacTable->hash[hashIdx], list) {
		NdisGetSystemUpTime(&now);

		/* Find a existed IP-MAC Mapping entry */
		if (ipAddr == pEntry->ipAddr) {
			/*	MTWF_DBG(NULL, DBG_CAT_PROTO, CATPROTO_MAT, DBG_LVL_INFO, "Got the Mac("MACSTR") of mapped IP(%d.%d.%d.%d)\n",
						MAC2STR(pEntry->macAddr), (ipAddr>>24) & 0xff, (ipAddr>>16) & 0xff, (ipAddr>>8) & 0xff, ipAddr & 0xff);
			*/
			/* compare is useless. So we directly copy it into the entry. */
			NdisMoveMemory(pEntry->macAddr, pMacAddr, 6);
			pEntry->lastTime = now;
			return TRUE;
		}
		/* handle the age-out situation */
		/*if ((Now - pEntry->lastTime) > MAT_TB_ENTRY_AGEOUT_TIME) */
		if (RTMP_TIME_AFTER(now, pEntry->lastTime + MAT_TB_ENTRY_AGEOUT_TIME)) {
			RtmpHashListDelInit(&(pEntry->list));
			MATDBEntryFree(pMatCfg, (PUCHAR)pEntry);
			if (pMatCfg->nodeCount > 0)
				pMatCfg->nodeCount--;
		}
	}

#ifdef ETH_CONVERT_SUPPORT

	if (pMatCfg->nodeCount >= ETH_CONVERT_NODE_MAX)
		return FALSE;

#endif /* ETH_CONVERT_SUPPORT */
	/* Allocate a new IPMacMapping entry and insert into the hash */
	pNewEntry = (IPMacMappingEntry *)MATDBEntryAlloc(pMatCfg, sizeof(IPMacMappingEntry));

	if (pNewEntry != NULL) {
		pNewEntry->ipAddr = ipAddr;
		NdisMoveMemory(pNewEntry->macAddr, pMacAddr, 6);
		NdisGetSystemUpTime(&pNewEntry->lastTime);

		RtmpHashNodeInit(&(pNewEntry->list));
		RtmpHashListAddHead(&(pNewEntry->list), &pIPMacTable->hash[hashIdx]);

		/*dumpIPMacTb(pMatCfg, hashIdx); //for debug */
		pMatCfg->nodeCount++;
		return TRUE;
	}

	return FALSE;
}


static PUCHAR IPMacTableLookUp(
	IN MAT_STRUCT	*pMatCfg,
	IN UINT			ipAddr)
{
	IPMacMappingTable *pIPMacTable;
	UINT				hashIdx, ip;
	IPMacMappingEntry *pEntry;
	RTMP_HLIST_NODE *pTmp;
	PUCHAR				pGroupMacAddr;

	pIPMacTable = (IPMacMappingTable *)pMatCfg->MatTableSet.IPMacTable;

	if (!pIPMacTable)
		return NULL;

	if (!pIPMacTable->valid)
		return NULL;

	/*if multicast ip, need converting multicast group address to ethernet address. */
	ip = ntohl(ipAddr);

	if (IS_MULTICAST_IP(ip)) {
		pGroupMacAddr = (PUCHAR)(&pIPMacTable->curMcastAddr);
		ConvertMulticastIP2MAC((PUCHAR) &ipAddr, (UCHAR **)(&pGroupMacAddr), ETH_P_IP);
		return pIPMacTable->curMcastAddr;
	}

	/* Use hash to find out the location of that entry and get the Mac address. */
	hashIdx = MAT_IP_ADDR_HASH_INDEX(ipAddr);
	/*	spin_lock_irqsave(&IPMacTabLock, irqFlag); */

	RtmpHashListForEachSafe(pEntry, pTmp, &pIPMacTable->hash[hashIdx], list) {
		if (pEntry->ipAddr == ipAddr) {
			/*			MTWF_DBG(NULL, DBG_CAT_PROTO, CATPROTO_MAT, DBG_LVL_INFO, "dstMac="MACSTR" for mapped dstIP(%d.%d.%d.%d)\n",
								MAC2STR(pEntry->macAddr),
								(ipAddr>>24) & 0xff, (ipAddr>>16) & 0xff, (ipAddr>>8) & 0xff, ipAddr & 0xff);
			*/
			/*Update the lastTime to prevent the aging before pDA processed! */
			NdisGetSystemUpTime(&pEntry->lastTime);
			return pEntry->macAddr;
		}
	}

	/*
		We didn't find any matched Mac address, our policy is treat it as
		broadcast packet and send to all.
	*/
	return &BROADCAST_ADDR[0];
}


static NDIS_STATUS IPMacTable_RemoveAll(
	IN MAT_STRUCT *pMatCfg)
{
	IPMacMappingTable *pIPMacTable;
	INT		i;
	pIPMacTable = (IPMacMappingTable *)pMatCfg->MatTableSet.IPMacTable;

	if (!pIPMacTable)
		return TRUE;

	if (pIPMacTable->valid) {
		pIPMacTable->valid = FALSE;

		for (i = 0; i < MAT_MAX_HASH_ENTRY_SUPPORT; i++) {
			IPMacMappingEntry *pEntry;
			RTMP_HLIST_NODE *pTmp;

			RtmpHashListForEachSafe(pEntry, pTmp, &pIPMacTable->hash[i], list) {
				RtmpHashListDel(&(pEntry->list));
				MATDBEntryFree(pMatCfg, (PUCHAR)pEntry);
			}
		}
	}

	os_free_mem(pIPMacTable);
	pMatCfg->MatTableSet.IPMacTable = NULL;
	return TRUE;
}


static NDIS_STATUS IPMacTable_init(
	IN MAT_STRUCT *pMatCfg)
{
	IPMacMappingTable *pIPMacTable;

	if (pMatCfg->MatTableSet.IPMacTable != NULL)
		pIPMacTable = (IPMacMappingTable *)pMatCfg->MatTableSet.IPMacTable;
	else {
		os_alloc_mem_suspend(NULL, (UCHAR **)&(pMatCfg->MatTableSet.IPMacTable), sizeof(IPMacMappingTable));

		if (pMatCfg->MatTableSet.IPMacTable) {
			INT i;

			pIPMacTable = (IPMacMappingTable *)pMatCfg->MatTableSet.IPMacTable;
			NdisZeroMemory(pIPMacTable, sizeof(IPMacMappingTable));
			for (i = 0; i < MAT_MAX_HASH_ENTRY_SUPPORT; i++)
				RtmpHashHeadInit(&pIPMacTable->hash[i]);
			pIPMacTable->valid = TRUE;
		} else {
			MTWF_DBG(NULL, DBG_CAT_PROTO, CATPROTO_MAT, DBG_LVL_ERROR, "IPMacTable_init(): Allocate memory for IPMacTable failed!\n");
			return FALSE;
		}
	}

	return TRUE;
}


static NDIS_STATUS MATProto_ARP_Exit(
	IN MAT_STRUCT *pMatCfg)
{
	INT status;
	status = IPMacTable_RemoveAll(pMatCfg);
	return status;
}

static PUCHAR MATProto_ARP_Rx(
	IN struct _RTMP_ADAPTER *pAd,
	IN MAT_STRUCT		*pMatCfg,
	IN PNDIS_PACKET		pSkb,
	IN PUCHAR			pLayerHdr,
	IN PUCHAR			pMacAddr)
{
	PUCHAR pArpHdr = NULL, pRealMac = NULL;
	PUCHAR	tgtMac, tgtIP;
	BOOLEAN isUcastMac, isGoodIP;
	pArpHdr = pLayerHdr;
	/*dumpPkt(RTPKT_TO_OSPKT(pSkb)->data, RTPKT_TO_OSPKT(pSkb)->len); */
	/* We just take care about the target(Mac/IP address) fields. */
	tgtMac = pArpHdr + 18;
	tgtIP = tgtMac + 6;
	/* isUcastMac = !(00:00:00:00:00:00|| mcastMac); */
	isUcastMac = ((tgtMac[0] | tgtMac[1] | tgtMac[2] | tgtMac[3] | tgtMac[4] | tgtMac[5]) != 0);
	isUcastMac &= ((tgtMac[0] & 0x1) == 0);
	/* isGoodIP = ip address is not 0.0.0.0 */
	isGoodIP = (*(UINT *)tgtIP != 0);

	if (isUcastMac && isGoodIP)
		pRealMac = IPMacTableLookUp(pMatCfg, *(UINT *)tgtIP);

	/*
		For need replaced mac, we need to replace the targetMAC as correct one to make
		the real receiver can receive that.
	*/
	if (isUcastMac && pRealMac)
		NdisMoveMemory(tgtMac, pRealMac, MAC_ADDR_LEN);

	if (pRealMac == NULL)
		pRealMac = &BROADCAST_ADDR[0];

	return pRealMac;
}

static PUCHAR MATProto_ARP_Tx(
	IN struct _RTMP_ADAPTER *pAd,
	IN MAT_STRUCT		*pMatCfg,
	IN PNDIS_PACKET		pSkb,
	IN PUCHAR			pLayerHdr,
	IN PUCHAR			pMacAddr)
{
	PUCHAR	pSMac, pSIP;
	BOOLEAN isUcastMac, isGoodIP;
	NET_PRO_ARP_HDR *arpHdr;
	PUCHAR pPktHdr;
	PNDIS_PACKET newSkb = NULL;
	pPktHdr = GET_OS_PKT_DATAPTR(pSkb);
	arpHdr = (NET_PRO_ARP_HDR *)pLayerHdr;

	/*
		Check the arp header.
		We just handle ether type hardware address and IPv4 internet
		address type and opcode is  ARP reuqest/response.
	*/
	if ((arpHdr->ar_hrd != OS_HTONS(ARPHRD_ETHER)) || (arpHdr->ar_pro != OS_HTONS(ETH_P_IP)) ||
		(arpHdr->ar_op != OS_HTONS(ARPOP_REPLY) && arpHdr->ar_op != OS_HTONS(ARPOP_REQUEST)))
		return NULL;

	/* We just take care about the sender(Mac/IP address) fields. */
	pSMac  = (PUCHAR)(pLayerHdr + 8);
	pSIP = (PUCHAR)(pSMac + MAC_ADDR_LEN);
	isUcastMac = IS_UCAST_MAC(pSMac);
	isGoodIP = IS_GOOD_IP(get_unaligned32((PUINT) pSIP));

	/*
		MTWF_DBG(NULL, DBG_CAT_PROTO, CATPROTO_MAT, DBG_LVL_INFO, "ARP Pkt=>senderIP=%d.%d.%d.%d, senderMac="MACSTR"\n",
				pSIP[0], pSIP[1], pSIP[2], pSIP[3], MAC2STR(pSMac));
	*/
	if (isUcastMac && isGoodIP)
		IPMacTableUpdate(pMatCfg, pSMac, get_unaligned32((PUINT) pSIP));

	/*
		For outgoing unicast mac, we need to replace the senderMAC as ourself to make
		the receiver can send to us.
	*/
	if (isUcastMac) {
		if (OS_PKT_CLONED(pSkb)) {
			OS_PKT_COPY(pSkb, newSkb);

			if (newSkb) {
				if (IS_VLAN_PACKET(GET_OS_PKT_DATAPTR(newSkb)))
					pSMac = (PUCHAR)(GET_OS_PKT_DATAPTR(newSkb) + MAT_VLAN_ETH_HDR_LEN + 8);
				else
					pSMac = (PUCHAR)(GET_OS_PKT_DATAPTR(newSkb) + MAT_ETHER_HDR_LEN + 8);
			}
		}

		ASSERT(pMacAddr);
		if (pMacAddr == NULL)
			return NULL;
		NdisMoveMemory(pSMac, pMacAddr, MAC_ADDR_LEN);
	}

	return (PUCHAR)newSkb;
}


static NDIS_STATUS MATProto_ARP_Init(
	IN MAT_STRUCT	*pMatCfg)
{
	BOOLEAN status = FALSE;
	status = IPMacTable_init(pMatCfg);
	return status;
}


static NDIS_STATUS MATProto_IP_Exit(
	IN MAT_STRUCT	*pMatCfg)
{
	INT status;
	status = IPMacTable_RemoveAll(pMatCfg);
	return status;
}


/* The MAT engine passes a linear Ethernet/VLAN header and the IPv4 offset. */
static UCHAR *mat_dhcp_udp(UCHAR *ip, unsigned int linear_len, unsigned int src, unsigned int dst)
{
	unsigned int ihl, ip_len, udp_len;
	UCHAR *udp;

	if (linear_len < 20 || (ip[0] >> 4) != 4 || ip[9] != IPPROTO_UDP ||
	    (get_unaligned_be16(ip + 6) & 0x3fff))
		return NULL;
	ihl = (ip[0] & 0xf) * 4;
	ip_len = get_unaligned_be16(ip + 2);
	if (ihl < 20 || ip_len > linear_len || ip_len < ihl + 8 + 240)
		return NULL;
	udp = ip + ihl;
	udp_len = get_unaligned_be16(udp + 4);
	if (udp_len < 8 + 240 || udp_len > ip_len - ihl ||
	    get_unaligned_be16(udp) != src || get_unaligned_be16(udp + 2) != dst ||
	    get_unaligned_be32(udp + 8 + 236) != 0x63825363)
		return NULL;
	return udp;
}

#ifdef MAC_REPEATER_SUPPORT
static void mat_dhcp_client_id(UCHAR *option, UCHAR *end, const UCHAR *addr)
{
	while (option < end) {
		unsigned int code = *option++;
		unsigned int len;

		if (code == 0)
			continue;
		if (code == 255 || option == end)
			break;
		len = *option++;
		if (len > end - option)
			break;
		if (code == 61 && len == MAC_ADDR_LEN + 1 && option[0] == 1) {
			COPY_MAC_ADDR(option + 1, addr);
			break;
		}
		option += len;
	}
}
#endif

static void mat_dhcp_checksum(struct sk_buff *skb, UCHAR *ip, UCHAR *udp)
{
	put_unaligned_be16(0, udp + 6);
#ifdef DHCP_UC_SUPPORT
	{
		unsigned int len = get_unaligned_be16(udp + 4);
		__sum16 sum = csum_tcpudp_magic(get_unaligned((__be32 *)(ip + 12)),
			get_unaligned((__be32 *)(ip + 16)), len, IPPROTO_UDP, csum_partial(udp, len, 0));

		put_unaligned(sum ? sum : CSUM_MANGLED_0, (__sum16 *)(udp + 6));
	}
#endif
	skb->ip_summed = CHECKSUM_NONE;
}

static PUCHAR MATProto_IP_Rx(
	IN struct _RTMP_ADAPTER *pAd,
	IN MAT_STRUCT *pMatCfg,
	IN PNDIS_PACKET pSkb,
	IN PUCHAR ip,
	IN PUCHAR pDevMacAdr)
{
	struct sk_buff *skb = RTPKT_TO_OSPKT(pSkb);
	unsigned int offset = ip - skb->data;
	UINT dst_ip;
#ifdef MAC_REPEATER_SUPPORT
	UINT16 wcid = RTMP_GET_PACKET_WCID(pSkb);
	MAC_TABLE_ENTRY *peer;
	REPEATER_CLIENT_ENTRY *entry;
	UCHAR *udp;
#endif

	if (skb_headlen(skb) < offset + 20)
		return NULL;
	getDstIPFromIpPkt(ip, &dst_ip);
#ifdef MAC_REPEATER_SUPPORT
	if (repeater_enable_by_any_band(pAd) && VALID_UCAST_ENTRY_WCID(pAd, wcid)) {
		peer = entry_get(pAd, wcid);
		entry = peer->pReptCli;
		if (IS_ENTRY_REPEATER(peer) && IS_REPT_LINK_UP(entry) && entry->pAd == pAd) {
			udp = mat_dhcp_udp(ip, skb_headlen(skb) - offset, 67, 68);
			if (udp && pAd->ApCfg.MACRepeaterOuiMode != CASUALLY_DEFINE_MAC_ADDR &&
			    udp[8 + 1] == 1 && udp[8 + 2] == MAC_ADDR_LEN) {
				unsigned int udp_offset = udp - skb->data;
				unsigned int len = get_unaligned_be16(udp + 4);

				if (!skb_ensure_writable(skb, udp_offset + len)) {
					udp = skb->data + udp_offset;
					COPY_MAC_ADDR(udp + 8 + 28, entry->OriginalAddress);
					mat_dhcp_client_id(udp + 8 + 240, udp + len, entry->OriginalAddress);
					mat_dhcp_checksum(skb, skb->data + offset, udp);
				}
			}
			return entry->OriginalAddress;
		}
	}
#endif
	return IPMacTableLookUp(pMatCfg, dst_ip);
}

static PUCHAR MATProto_IP_Tx(
	IN struct _RTMP_ADAPTER *pAd,
	IN MAT_STRUCT *pMatCfg,
	IN PNDIS_PACKET pSkb,
	IN PUCHAR ip,
	IN PUCHAR mac)
{
	struct sk_buff *skb = RTPKT_TO_OSPKT(pSkb);
	unsigned int offset = ip - skb->data;
	unsigned int udp_offset;
	UCHAR *src = skb->data + MAC_ADDR_LEN;
	UCHAR *udp, *bootp;
	UINT ip_addr;
	BOOLEAN use_broadcast = TRUE;
	PNDIS_PACKET copy = NULL;
#ifdef MAC_REPEATER_SUPPORT
	REPEATER_CLIENT_ENTRY *entry = NULL;
#endif

	if (skb_headlen(skb) < offset + 20)
		return NULL;
	ip_addr = get_unaligned32((PUINT)(ip + 12));
	if (NEED_UPDATE_IPMAC_TB(src, ip_addr))
		IPMacTableUpdate(pMatCfg, src, ip_addr);
	udp = mat_dhcp_udp(ip, skb_headlen(skb) - offset, 68, 67);
	if (!udp)
		return NULL;
	udp_offset = udp - skb->data;
	if (OS_PKT_CLONED(pSkb)) {
		OS_PKT_COPY(pSkb, copy);
		if (!copy)
			return NULL;
		skb = RTPKT_TO_OSPKT(copy);
		udp = skb->data + udp_offset;
	}
	bootp = udp + 8;
#ifdef MAC_REPEATER_SUPPORT
	if (repeater_enable_by_any_band(pAd))
		entry = RTMPLookupRepeaterCliEntry(pAd, FALSE, mac, TRUE);
	if (entry && bootp[1] == 1 && bootp[2] == MAC_ADDR_LEN) {
		COPY_MAC_ADDR(bootp + 28, mac);
		mat_dhcp_client_id(bootp + 240, udp + get_unaligned_be16(udp + 4), mac);
#ifdef DHCP_UC_SUPPORT
		use_broadcast = !pAd->DhcpUcEnable;
#endif
	}
#endif
	if (use_broadcast && !(get_unaligned_be16(bootp + 10) & 0x8000))
		put_unaligned_be16(get_unaligned_be16(bootp + 10) | 0x8000, bootp + 10);
#ifdef MAC_REPEATER_SUPPORT
	else if (!entry)
		return (PUCHAR)copy;
#else
	else
		return (PUCHAR)copy;
#endif
	mat_dhcp_checksum(skb, skb->data + offset, udp);
	return (PUCHAR)copy;
}

static NDIS_STATUS MATProto_IP_Init(
	IN MAT_STRUCT *pMatCfg)
{
	BOOLEAN status;
	status = IPMacTable_init(pMatCfg);
	return status;
}


static inline void IPintToIPstr(int ipint, char Ipstr[20], ULONG BufLen)
{
	int temp = 0;
	int ret;
	temp = ipint & 0x000FF;
	ret = snprintf(Ipstr, BufLen, "%d.", temp);
	if (os_snprintf_error(BufLen, ret)) {
		MTWF_PRINT("%s: snprintf error!\n", __func__);
		return;
	}
	temp = (ipint >> 8) & 0x000FF;
	ret = snprintf(Ipstr, BufLen, "%s%d.", Ipstr, temp);
	if (os_snprintf_error(BufLen, ret)) {
		MTWF_PRINT("%s: snprintf error!\n", __func__);
		return;
	}
	temp = (ipint >> 16) & 0x000FF;
	ret = snprintf(Ipstr, BufLen, "%s%d.", Ipstr, temp);
	if (os_snprintf_error(BufLen, ret)) {
		MTWF_PRINT("%s: snprintf error!\n", __func__);
		return;
	}
	temp = (ipint >> 24) & 0x000FF;
	ret = snprintf(Ipstr, BufLen, "%s%d", Ipstr, temp);
	if (os_snprintf_error(BufLen, ret)) {
		MTWF_PRINT("%s: snprintf error!\n", __func__);
		return;
	}
}


VOID getIPMacTbInfo(
	IN MAT_STRUCT *pMatCfg,
	IN char *pOutBuf,
	IN ULONG BufLen)
{
	IPMacMappingTable *pIPMacTable;
	int startIdx, endIdx;
	char Ipstr[20] = {0};
	int ret;
	pIPMacTable = (IPMacMappingTable *)pMatCfg->MatTableSet.IPMacTable;

	if ((!pIPMacTable) || (!pIPMacTable->valid)) {
		MTWF_DBG(NULL, DBG_CAT_PROTO, CATPROTO_MAT, DBG_LVL_INFO, "IPMacTable not init yet!\n");
		return;
	}

	/* dump all. */
	startIdx = 0;
	endIdx = MAT_MAX_HASH_ENTRY_SUPPORT;
	ret = snprintf(pOutBuf, BufLen, "\n");
	if (os_snprintf_error(BufLen, ret)) {
		MTWF_PRINT("%s: snprintf error!\n", __func__);
		return;
	}
	ret = snprintf(pOutBuf + strlen(pOutBuf), BufLen, "%-18s%-20s\n", "IP", "MAC");
	if (os_snprintf_error(BufLen, ret)) {
		MTWF_PRINT("%s: snprintf error!\n", __func__);
		return;
	}

	for (; startIdx <  endIdx; startIdx++) {
		IPMacMappingEntry *pEntry;
		RTMP_HLIST_NODE *pTmp;

		RtmpHashListForEachSafe(pEntry, pTmp, &pIPMacTable->hash[startIdx], list) {
			if (RtmpOsCmdDisplayLenCheck(strlen(pOutBuf), 30) == FALSE)
				break;

			NdisZeroMemory(Ipstr, 20);
			IPintToIPstr(pEntry->ipAddr, Ipstr, sizeof(Ipstr));
			ret = snprintf(pOutBuf + strlen(pOutBuf),
					BufLen, "%-18s%02x:%02x:%02x:%02x:%02x:%02x\n",
					Ipstr, pEntry->macAddr[0], pEntry->macAddr[1], pEntry->macAddr[2],
					pEntry->macAddr[3], pEntry->macAddr[4], pEntry->macAddr[5]);
			if (os_snprintf_error(BufLen, ret)) {
				MTWF_PRINT("%s: snprintf error!\n", __func__);
				return;
			}
		}
	}
}

#endif /* MAT_SUPPORT */

