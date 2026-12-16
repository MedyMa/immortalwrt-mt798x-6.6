#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run the prepared per-STA keepalive parser with synthetic firmware events."""
import subprocess
import sys
import tempfile
from pathlib import Path

src = (Path(sys.argv[1]) / 'mt_wifi/chip/mcu/cmm_fw_uni_event.c').read_text()
start = src.index('#ifdef RACTRL_FW_OFFLOAD_SUPPORT\nstatic VOID uni_event_parse_per_sta_update_txcnt(')
body = src[start:src.index('static UINT16 uni_event_all_sta_record_wcid(', start)]
pre = r"""
#include <assert.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>
typedef void VOID, EVENT_RXD;
typedef uint8_t UINT8;
typedef uint16_t UINT16;
typedef uint32_t UINT32;
#define UNI_EVENT_PER_STA_TX_CNT 5
#define RACTRL_FW_OFFLOAD_SUPPORT
#define STATE_PORT_SECURE 1
#define le2cpu16(v) (v)
#define le2cpu32(v) (v)
#define get_unaligned(p) (*(p))
#define MTWF_DBG(...) ((void)0)
#define READ_ONCE(v) (v)
#define VALID_UCAST_ENTRY_WCID(ad,x) ((x)<6)
#define IS_WCID_VALID(ad,x) ((x)<7)
#define IS_ENTRY_NONE(e) (!(e)->live)
#define IS_ENTRY_MLO(e) ((e) && (e)->mld_entry)
#define physical_device_get_first_mac_adapter(p) (p)
#define entry_get(ad,i) (&(ad)->sta[i])
#define tr_entry_get(ad,i) (&(ad)->sta[i].tr_entry)
#define rcu_dereference(p) (p)
static int locks;
#define mt_rcu_read_lock() (locks++)
#define mt_rcu_read_unlock() (locks--)
struct mld_entry_t { int valid; UINT16 setup_link_wcid; };
struct _STA_TR_ENTRY { struct {int ConnectionState;} StaRec; };
typedef struct _RTMP_ADAPTER {
    struct _MAC_TABLE_ENTRY {
        UINT16 wcid, tr_tb_idx;
        int live;
        UINT32 TotalTxSuccessCnt, one_sec_tx_succ_pkts, ContinueTxFailCnt, TxStatRspCnt;
        struct _STA_TR_ENTRY tr_entry;
        struct mld_entry_t *mld_entry;
        struct { int is_setup_link_entry; } mlo;
    } sta[7];
} RTMP_ADAPTER;
struct UNI_EVENT_PER_STA_INFO_T { UINT8 reserved[4], au1TlvBuffer[0]; };
struct UNI_EVENT_PER_STA_INFO_COMMON_T { UINT16 u2Tag, u2Length; UINT8 au1PerStaContent[0]; };
struct UNI_EVENT_PER_STA_TX_CNT_T { UINT16 u2WlanIdx, pad; UINT32 u4EntryTxCount, u4EntryTxFailCount; };
"""
post = r"""
int main(void)
{
    struct mld_entry_t group = {1,1}, other = {1,1};
    RTMP_ADAPTER ad = {0};
    struct _MAC_TABLE_ENTRY *s = ad.sta;
    for (int i=1; i<6; i++) {
        s[i].live = 1;
        s[i].wcid = s[i].tr_tb_idx = i;
        s[i].tr_entry.StaRec.ConnectionState = i!=4;
    }
    s[1].mld_entry = s[2].mld_entry = &group;
    s[1].mlo.is_setup_link_entry = 1;
    struct {
        struct UNI_EVENT_PER_STA_INFO_T hdr;
        struct UNI_EVENT_PER_STA_INFO_COMMON_T tag;
        struct UNI_EVENT_PER_STA_TX_CNT_T row[7];
    } report = { .tag={5,0}, .row={{99,0,9,0},{0,0,7,0},{4,0,2,1},
        {2,0,6,2},{3,0,1,2},{5,0,165,1},{1,0,90,0}} };
    const UINT16 size = sizeof(report.tag)+6*sizeof(report.row[0]);
    UINT8 *bytes=(UINT8 *)&report;
    report.tag.u2Length = size;
    for (unsigned n=0; n<sizeof(report.hdr)+size; n++)
        UniEventPerStaUnsolicitHandler(&ad,bytes,n,NULL);
    for (int n=0;n<4;n++) {
        report.tag.u2Length=n;
        UniEventPerStaUnsolicitHandler(&ad,bytes,sizeof(report),NULL);
    }
    report.tag.u2Length=size-1;
    UniEventPerStaUnsolicitHandler(&ad,bytes,sizeof(report),NULL);
    assert(!s[2].TxStatRspCnt && !s[5].TxStatRspCnt);
    report.tag.u2Length=size;
    UniEventPerStaUnsolicitHandler(&ad,bytes,sizeof(report),NULL);
    assert(!s[0].TxStatRspCnt && !s[4].TxStatRspCnt && !locks);
    assert(s[2].TotalTxSuccessCnt==4 && s[2].ContinueTxFailCnt==2);
    assert(!s[3].TotalTxSuccessCnt && s[3].ContinueTxFailCnt==2);
    assert(s[5].TotalTxSuccessCnt==164 && s[5].TxStatRspCnt==1);
#ifdef DOT11_EHT_BE
    assert(s[1].TotalTxSuccessCnt==4 && !s[1].ContinueTxFailCnt);
#else
    assert(!s[1].TotalTxSuccessCnt);
#endif
    UINT32 orig = s[1].TotalTxSuccessCnt;
    s[1].mld_entry = &other;
    UniEventPerStaUnsolicitHandler(&ad,bytes,sizeof(report),NULL);
    group.setup_link_wcid = 65535;
    UniEventPerStaUnsolicitHandler(&ad,bytes,sizeof(report),NULL);
    assert(!locks && s[1].TotalTxSuccessCnt==orig && s[5].TxStatRspCnt==3);
    puts("PASS keepalive TLV bounds, stale WCID, setup reuse, failed>total and batch tail");
}
"""
with tempfile.TemporaryDirectory() as tmp:
    for flags in ([], ['-DDOT11_EHT_BE']):
        exe = Path(tmp) / 'batch'
        subprocess.run(['cc', '-std=gnu11', '-Wall', '-Werror', '-no-pie',
                        '-fsanitize=address,undefined', '-fno-sanitize-recover=all',
                        *flags, '-x', 'c', '-', '-o', exe], input=pre + body + post,
                       text=True, check=True)
        subprocess.run([exe], check=True)
