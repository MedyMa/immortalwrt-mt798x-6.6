#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Test the WEXT snapshot, iwinfo decoder and rpcd output with prepared trees.

Usage: python3 tx_snapshot.py <wifi-build-dir> <libiwinfo-dir> <rpcd-dir>
"""
from pathlib import Path
import subprocess
import sys
import tempfile

wifi, lib, rpc = map(Path, sys.argv[1:])
driver = (wifi / 'mt_wifi/common/cmm_info.c').read_text()
client = (lib / 'iwinfo_mtk.c').read_text()
server = (rpc / 'iwinfo.c').read_text()


def cut(src, start, end):
    i = src.index(start)
    return src[i:src.index(end, i)]


pre = r"""
#include <assert.h>
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <linux/wireless.h>
#include <unistd.h>
#define MAC_ADDR_LEN 6
#define UCHAR unsigned char
#define UINT8 uint8_t
#define CHAR signed char
#define UINT16 uint16_t
#define UINT32 uint32_t
#define UINT64 uint64_t
#define SHORT short
#define ULONG unsigned long
#define IS_ENTRY_CLIENT(e) ((e)->client)
#define READ_ONCE(v) (v)
#define U32_MAX UINT32_MAX
#define min_t(t,a,b) ((t)(a) < (t)(b) ? (t)(a) : (t)(b))
#define smp_load_acquire(p) (*(p))
#define RTPRIV_IOCTL_GET_MAC_TABLE_STRUCT 1
#define IWINFO_BUFSIZE 4096
#define IWINFO_ASSOCLIST_BUFSIZE 4096
typedef uint64_t u64;
typedef struct {
    int client;
    u64 be14_mpdu_sample, be14_retries_sample, TxFailCount, TxRetriedPktCount;
    ULONG NoDataIdleCount;
    u64 be14_completion_sample;
    struct { u64 QuadPart; } mpdu_xretries;
} MAC_TABLE_ENTRY;
struct iwinfo_assoclist_entry {
    unsigned char mac[6];
    unsigned inactive, connected_time, rx_packets, tx_packets, tx_retries, tx_failed;
    uint64_t rx_bytes, tx_bytes;
    unsigned mtk_tx_failed_valid:1, mtk_tx_retries_valid:1;
    int rx_rate, tx_rate;
};
#define mtk_dev2phy(d,n) 0
#define mtk_assoc_signal(p,e) ((void)0)
#define mtk_parse_rateinfo(d,b,p,r,t) ((void)(b))
"""
types = cut((lib / 'mtwifi.h').read_text(), 'typedef union _HTTRANSMIT_SETTING_FIX',
            '} RT_802_11_MAC_TABLE;') + '} RT_802_11_MAC_TABLE;\n'
row = cut(driver, 'typedef struct _RT_802_11_MAC_ENTRY_FIX {',
          '} RT_802_11_MAC_ENTRY_FIX,') + '} RT_802_11_MAC_ENTRY_FIX, *PRT_802_11_MAC_ENTRY_FIX;\n'
row = row.replace('struct _RT_802_11_MAC_ENTRY_FIX {', 'struct kernel_row {')
snapshot = cut(driver, '#define BE14_TX_STATS_FLAG', '\n}\n#endif') + '\n}'
stub = r"""
_Static_assert(sizeof(RT_802_11_MAC_ENTRY_FIX)==80, "kernel stride");
_Static_assert(sizeof(RT_802_11_MAC_ENTRY)==80, "client stride");
_Static_assert(offsetof(RT_802_11_MAC_ENTRY_FIX,TxStatsTag)==32, "counter offset");
_Static_assert(offsetof(RT_802_11_MAC_ENTRY,TxBytes)==64, "legacy layout");
static int mode, calls;
static MAC_TABLE_ENTRY peer = {1, 9, 9, 53, 256, 3, 9, {53}};
#define access(path,f) (mode==1 ? -1 : 0)
static int mtk_ioctl(const char *dev,int cmd,struct iwreq *w)
{
    RT_802_11_MAC_TABLE *table = w->u.data.pointer;
    RT_802_11_MAC_ENTRY_FIX row = {0};
    unsigned flag = w->u.data.flags;
    calls++;
    assert(table->Num==0 && w->u.data.length==sizeof(*table));
    assert(flag == (mode==1 ? 0x4d34 : calls==1 ? 0x4d3a : calls==2 ? 0x4d37 : 0));
    if (mode==2 && flag) {
        table->Num=111;
        errno=EINVAL;
        return -1;
    }
    if (mode==3) {errno=EAGAIN; return -1;}
    if (mode==4) w->u.data.flags=0;
    if (mode==5) w->u.data.length=16;
    table->Num=2;
    row.TxBytes=12345678901ULL;
    row.TxPackets=165;
    be14_link_tx_stats(&peer,&row,9);
    if (mode==6) row.TxStatsTag ^= 0x100;
    memcpy(&table->Entry[0],&row,sizeof(row));
    memset(&row,0,sizeof(row));
    MAC_TABLE_ENTRY mlo = {1,14,14,0,0,0,14,{0}};
    be14_link_tx_stats(&mlo,&row,14);
    memcpy(&table->Entry[1],&row,sizeof(row));
    return 0;
}
"""
decode = cut(client, 'static RT_802_11_MAC_TABLE *mtk_get_mac_table(', 'static void mtk_assoc_signal(')
decode += cut(client, 'static int mtk_get_assoclist(const char *dev, char *buf, int *len)\n{',
              'static int mtk_get_assoc_bitrate(')
rpc_output = cut(server, '/* MTK firmware delivers', 'blobmsg_add_u32(&buf, "packets"')
post = r"""
static int mask;
#define blobmsg_add_u32(buf,s,v) (mask |= !strcmp(s,"failed") ? 1 : 2)
static int report(struct iwinfo_assoclist_entry *a, const char *backend)
{
    struct ops { const char *name; } ops = {backend}, *iw=&ops;
    mask=0;
""" + rpc_output + r"""
    return mask;
}
int main(void)
{
    struct iwinfo_assoclist_entry out[2];
    int len;
    for (mode=0;mode<=6;mode++) {
        calls=0;
        len=42;
        int rc=mtk_get_assoclist("rai0",(char *)out,&len);
        assert(calls==(mode==2 ? 3 : 1));
        if (mode==3 || mode==5) {assert(rc<0 && !len); continue;}
        assert(!rc && len==sizeof(out));
        assert(out[0].inactive==3000);
        assert(out[0].tx_packets==165 && out[0].tx_bytes==12345678901ULL);
        assert(out[0].tx_failed==(mode ? 0:53) && out[0].tx_retries==(mode ? 0:256));
        assert(!out[1].tx_failed && !out[1].tx_retries);
        assert(report(&out[0],"mtk")== (mode ? 0:3));
        assert(report(&out[1],"mtk")== (mode==4 || mode==1 || mode==2 ? 0:3));
        assert(report(&out[0],"nl80211")==3);
    }
    mode=0;
    peer.TxFailCount=54;
    peer.mpdu_xretries.QuadPart=54;
    peer.TxRetriedPktCount=270;
    for(int valid=0;valid<4;valid++) {
        calls=0;
        peer.be14_completion_sample=peer.be14_mpdu_sample=(valid&1) ? 9:5;
        peer.be14_retries_sample=(valid&2) ? 9:5;
        assert(!mtk_get_assoclist("rai0",(char *)out,&len));
        assert(report(out,"mtk")==valid);
        assert(out[0].tx_failed==((valid&1) ? 54:0));
        assert(out[0].tx_retries==((valid&2) ? 270:0));
    }
    puts("PASS cached TX counts, missing vs zero, link isolation, ioctl fallback, rpcd");
}
"""
with tempfile.TemporaryDirectory() as tmp:
    exe = Path(tmp) / 'snapshot'
    for flags in ([], ['-DCONFIG_AP_SUPPORT', '-DHWIFI_TXSTATS_SUPPORT', '-DEAP_STATS_SUPPORT']):
        subprocess.run(['cc', '-std=gnu11', '-Wall', '-Werror', '-no-pie', *flags,
                        '-fsanitize=address,undefined', '-fno-sanitize-recover=all',
                        '-x', 'c', '-', '-o', exe], text=True, check=True,
                       input='\n'.join([pre, types, row, snapshot, stub, decode, post]))
        subprocess.run([exe], check=True)
