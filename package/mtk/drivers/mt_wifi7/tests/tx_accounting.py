#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the prepared driver TX event parser without live firmware."""
from pathlib import Path
import subprocess
import sys
import tempfile

src = (Path(sys.argv[1]) / 'mt_wifi/chip/mcu/cmm_fw_uni_event.c').read_text()
start = src.index('static VOID uni_event_parse_all_sta_tx_stat(')
fn = src[start:src.index('\n}', start) + 2]
pre = r'''
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#define VOID void
typedef uint8_t UINT8;
typedef uint16_t UINT16;
typedef uint32_t UINT32;
typedef uint64_t u64;
#define CONFIG_AP_SUPPORT
#define APCLI_SUPPORT
#define IS_ENTRY_CLIENT(e) ((e)->role == 1)
#define IS_ENTRY_PEER_AP(e) ((e)->role == 2)
#define IS_ENTRY_REPEATER(e) ((e)->role == 3)
#define SST_ASSOC 1
#define MBSS_GET(x) (x)
#define le2cpu32(x) (x)
#define div_u64(n,d) ((n)/(d))
#define MTWF_DBG(...) ((void)0)
#define pr_warn_ratelimited(...) ((void)0)
#define entry_get(ad,i) (&(ad)->sta[i])
#define GetStaCfgByWdev(ad,w) (&(ad)->cli)
#define uni_event_all_sta_record_wcid(r) ((r)->id)
#define atomic64_read(p) (*(p))
#define smp_store_release(p,v) (*(p)=(v))
struct UNI_EVENT_ONE_STA_TX_STAT_T { UINT32 id,u4TotalTxCount,u4TotalTxFailCount; };
struct UNI_EVENT_ALL_STA_TX_STAT_T { struct UNI_EVENT_ONE_STA_TX_STAT_T arTxStatResult[4]; };
struct _BSS_STRUCT { u64 TxErrorCount,TxDropCount; };
struct _STA_ADMIN_CONFIG { struct _BSS_STRUCT StaStatistic; };
typedef struct sta {
 int wdev,Sst,role;
 struct _BSS_STRUCT *pMbss;
 struct {u64 QuadPart;} mpdu_attempts,mpdu_retries;
 u64 one_sec_tx_mpdu_pkts,one_sec_tx_succ_pkts,TxFailCount,tx_per;
 u64 be14_assoc_stamp,be14_mpdu_sample;
} *PMAC_TABLE_ENTRY;
struct _RTMP_ADAPTER { struct sta sta[4]; struct _STA_ADMIN_CONFIG cli; };
'''
post = r'''
int main(void)
{
 struct _BSS_STRUCT ap = {11,7}, other = {8,6};
 struct _RTMP_ADAPTER ad = {
  .sta={{.wdev=1,.Sst=1,.role=1,.pMbss=&ap,.be14_assoc_stamp=77},
        {.wdev=2,.Sst=1,.role=1,.pMbss=&other},
        {.wdev=3,.Sst=1,.role=2},
        {.wdev=1,.Sst=0,.role=1,.pMbss=&ap}},
  .cli.StaStatistic={9,4}
 };
 struct UNI_EVENT_ALL_STA_TX_STAT_T ev={{{0,100,3},{1,0,0},{2,10,2},{3,99,99}}};
 uni_event_parse_all_sta_tx_stat(&ad,(UINT8 *)&ev,4,sizeof(ev));
 assert(ap.TxErrorCount==14 && ap.TxDropCount==7);
 assert(other.TxErrorCount==8 && other.TxDropCount==6);
 assert(ad.cli.StaStatistic.TxErrorCount==11 && ad.cli.StaStatistic.TxDropCount==4);
 assert(ad.sta[0].one_sec_tx_succ_pkts==97 && ad.sta[0].tx_per==3);
 assert(ad.sta[0].TxFailCount==3 && ad.sta[0].mpdu_attempts.QuadPart==100);
 assert(ad.sta[0].mpdu_retries.QuadPart==3 && ad.sta[3].TxFailCount==0);
#ifdef EXPECT_BE14
 assert(ad.sta[0].be14_mpdu_sample==77);
#endif
 ev.arTxStatResult[0]=(struct UNI_EVENT_ONE_STA_TX_STAT_T){0,1,2};
 ev.arTxStatResult[1]=(struct UNI_EVENT_ONE_STA_TX_STAT_T){1,UINT32_MAX,UINT32_MAX-1};
 ap.TxDropCount++;
 uni_event_parse_all_sta_tx_stat(&ad,(UINT8 *)&ev,2,sizeof(ev));
 assert(!ad.sta[0].one_sec_tx_succ_pkts && ad.sta[0].tx_per==100);
 assert(ad.sta[1].one_sec_tx_succ_pkts==1 && ad.sta[1].tx_per==99);
 assert(ap.TxErrorCount==16 && ap.TxDropCount==8);
 puts("PASS independent AP/APCLI TX errors, software drops, association and PER bounds");
}
'''
with tempfile.TemporaryDirectory() as tmp:
    prog = Path(tmp) / 'tx'
    be = ['-DDOT11_EHT_BE']
    if 'be14_mpdu_sample' in fn:
        be.append('-DEXPECT_BE14')
    for mode in ([], be):
        subprocess.run(['cc', '-std=c11', '-Wall', '-Werror', '-fsanitize=undefined',
                        '-fno-sanitize-recover=all', *mode, '-x', 'c', '-', '-o', prog],
                       input=pre + fn + post, text=True, check=True)
        subprocess.run([prog], check=True)
