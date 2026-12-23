#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Fault-inject the WARP V3 ring constructors/teardown, without hardware."""
from pathlib import Path
import os
import subprocess
import tempfile

root = next(p for p in Path(__file__).resolve().parents if (p / 'target/linux/mediatek').is_dir())
drivers = root / 'package/mtk/drivers'
warp = drivers / 'warp/src'


def part(file, start, end=None):
    text = (warp / file).read_text()
    a = text.index(start)
    return text[a:text.index(end, a) if end else None] + '\n'


# Shrink the rings and page pool. Exercise the actual constructor, ownership
# transitions and cleanup, including the real 32 HIF segments.
def constructors():
    header, = (root / 'target/linux/mediatek').glob('files-*/include/linux/mtk_wdma_shadow.h')
    text = header.read_text()
    code = text[text.index('enum wed_shadow_stage'):text.index('struct mtk_shadow_ring {')]
    code += part('warp_tx_bm_v2.c', 'static int\nwed_tx_bm_dma_cb_init')
    code += part('warp_rx_bm.c', 'static void\nwed_rx_bm_dma_cb_exit',
                 'static int __maybe_unused\nwed_rx_bm_token_deinit')
    code += part('warp_rx_bm.c', 'static int\nwed_rx_bm_token_init')
    code += part('warp_rx_page_bm.c', 'static int\nwed_rx_page_bm_dma_cb_init',
                 'void *\nwed_page_hash_search')
    code += part('warp_rx_page_bm.c', 'static int\nwed_init_msdu_page_hash')
    code += part('wed.c', 'int\nhif_txd_init(', '\n};\n') + '\n}\n'
    code += part('warp_main.c', 'int\nwarp_ring_init(', 'EXPORT_SYMBOL(warp_ring_exit)')
    for old, new, n in [('ring_len = 65536;', 'ring_len = 12;', 3),
                        ('page_num = 8192;', 'page_num = 7;', 1)]:
        assert code.count(old) == n
        code = code.replace(old, new)
    return code


stubs = r"""
#include <stdint.h>
#include <errno.h>
#include <stdbool.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
typedef uint8_t u8;
typedef int32_t s32;
typedef uint32_t u32;
typedef uint64_t dma_addr_t;
#define __get_free_pages(gfp,order) ((unsigned long)block(65536))
#define CONFIG_WARP_V3
#define CONFIG_WARP_64BIT_SUPPORT
#define WED_INTER_AGENT_SUPPORT
#define WED_HW_TX_SUPPORT
#define WED_RX_D_SUPPORT
#define WED_RX_HW_RRO_3_0
#define WED_HIF_TXD_SUPPORT
#define WED_MEM_LEAK_DBG
#define WED_PAO_SUPPORT
#define KERNEL_VERSION(a,b,c) ((a)*65536+(b)*256+(c))
#define LINUX_VERSION_CODE KERNEL_VERSION(6,12,0)
#define TOKEN_ID_SHIFT 16
#define WARP_DMA_ADDR_H_SHIFT 32
#define PARTIAL_RXDMAD_SDP0_L_MASK UINT32_MAX
#define PARTIAL_RXDMAD_SDP0_H_MASK 15
#define PARTIAL_TXDMAD_SDP0_L_MASK UINT32_MAX
#define PARTIAL_TXDMAD_SDP0_H_MASK 15
#define PARTIAL_TXDMAD_TOKEN_ID_SHIFT 16
#define PARTIAL_TXDMAD_TOKEN_ID_MASK 0xffff0000u
#define SKB_BUF_HEADROOM_RSV 32
#define SKB_BUF_TAILROOM_RSV 32
#define SKB_DATA_ALIGN(x) (x)
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x,v) ((x)=(v))
#define DMA_FROM_DEVICE 1
#define DMA_TO_DEVICE 2
#define BIT(x) (1u<<(x))
#define WIFI_HW_CAP_RRO_3_0 0
#define MTK_SHADOW_WLAN_TX 2
#define MTK_SHADOW_TX_HEADER 3
#define GFP_ATOMIC 0
#define unlikely(x) (x)
#define warp_dbg(...) ((void)0)
#define EXPORT_SYMBOL(x)
#define array_size(x,y) ((x)*(y))
struct platform_device { int id; };
struct pci_dev { int dev; };
struct page { int id; };
struct page_cache { void *va; unsigned pagecnt_bias; };
struct warp_dma_cb {
    void *alloc_va, *next, *pkt, *pkt_va;
    u32 alloc_size, pkt_size;
    dma_addr_t alloc_pa, pkt_pa;
};
struct warp_dma_buf { void *alloc_va; dma_addr_t alloc_pa; };
struct warp_bm_rxdmad { u32 sdp0, token; };
struct warp_bm_txdmad { u32 sdp0, token; };
struct warp_rx_ring { struct warp_dma_cb *cell, *head; };
struct warp_tx_ring { struct warp_dma_cb *cell; };
struct wed_rx_bm_res {
    struct pci_dev *hif_dev;
    struct warp_rx_ring *ring;
    struct warp_dma_buf *desc;
    struct page_cache rx_page[2];
    u32 ring_num, ring_len, rxd_len, pkt_num, pkt_len;
};
struct wed_rx_page_bm {
    struct pci_dev *hif_dev;
    struct warp_rx_ring *ring;
    struct warp_dma_buf *desc;
    struct page_cache rx_page;
    u32 ring_len, rxd_len, page_num, rx_page_size;
};
struct wed_rx_ctrl { struct wed_rx_bm_res res, extra; struct wed_rx_page_bm page_bm; };
struct wed_buf_res { u32 tkn_grp_sz, token_num, tkn_rsv_grp, tkn_vld_grp, token_start, token_end; };
struct wed_tx_bm {
    struct pci_dev *hif_dev;
    struct warp_tx_ring *ring;
    struct warp_dma_buf *desc;
    struct page_cache tx_page;
    u32 ring_len, txd_len, pkt_num, pkt_size, *shadow;
    void *id[16];
};
struct wed_hif_txd_ctrl {
    int hif_txd_segment_nums, hif_txd_src;
    void *hif_txd_addr[32];
    dma_addr_t hif_txd_addr_pa[32];
    u32 shadow[32];
};
struct wed_tx_ctrl {
    struct wed_buf_res res;
    struct wed_tx_bm tx_bm;
    struct wed_hif_txd_ctrl hif_txd_ctrl;
};
struct wed_res_ctrl { struct wed_tx_ctrl tx_ctrl; struct wed_rx_ctrl rx_ctrl; };
struct wifi_hw {
    struct pci_dev *hif_dev;
    u32 hw_rx_token_num, rx_pkt_size, tx_token_nums, sw_tx_token_nums;
    u32 tx_buf_nums, tx_pkt_size, src, hw_cap;
};
struct wifi_entry { struct wifi_hw hw; };
struct wed_entry { struct platform_device *pdev; struct warp_entry *warp; struct wed_res_ctrl res_ctrl; unsigned shadow_stage; };
struct warp_entry { struct wifi_entry wifi; unsigned idx; struct wed_entry wed; };
struct wdma_entry { int dummy; };
struct warp_bus { int dummy; };
static struct pci_dev hif;
static struct warp_entry entry;
#define radio entry.wed
static unsigned fail_at, step, mapped, owned, tracked, tickets, online, mode, optional;
static void *token[16];
static dma_addr_t addr[16];
static int inject(void) { return ++step==fail_at; }
static void *block(size_t n) { return inject()?NULL:calloc(1,n); }
static void *optional_block(size_t n) {
    void *p=block(n);
    if (!p && n==7*sizeof(u32)) optional=1;
    return p;
}
#define warp_os_alloc_mem(p,len,gfp) (*(p)=block(len))
#define warp_os_free_mem(p) free(p)
#define vmalloc(n) block(n)
#define vzalloc(n) optional_block(n)
#define vfree(p) free(p)
#define mtk_shadow_frag(cache,size,mask) block(size)
#define page_frag_alloc(cache,size,mask) block(size)
#define mtk_shadow_hif_pages() block(65536)
#define free_pages(v,o) free((void *)(v))
#define page_frag_free(p) free(p)
#define put_page(p) free(p)
#define virt_to_head_page(p) (p)
#define virt_to_page(p) (p)
#define page_frag_cache_drain(c) ((void)0)
#define __page_frag_cache_drain(p,count) ((void)0)
#define pkt_alloc_mem(n,p,pc) do { assert(p); tracked++; } while (0)
#define pkt_free_mem(p) do { assert((p) && tracked); tracked--; } while (0)
#define idr_init(p) memset(p,0,sizeof(*(p)))
#define idr_destroy(p) do { for(int j=0;j<16;j++) assert(!(*(p))[j]); } while(0)
#define idr_find(p,id) ((*(p))[id])
#define idr_remove(p,id) do { assert((*(p))[id]); (*(p))[id]=NULL; } while(0)
static int idr_alloc(void *(*p)[16],void *pkt,unsigned first,unsigned end,int flags) {
    if (inject()) {
        if (mode!=2) return -ENOSPC;
        (*p)[12]=pkt;
        return 12;
    }
    for (unsigned i=0;i<end;i++) if (!(*p)[i]) { (*p)[i]=pkt; return i; }
    abort();
}
static int warp_dma_buf_alloc(void *dev,struct warp_dma_buf *b,unsigned n) {
    b->alloc_va=block(n);
    return b->alloc_va ? 0:-ENOMEM;
}
static void warp_dma_buf_free(void *dev,struct warp_dma_buf *b) {
    free(b->alloc_va);
    b->alloc_va=NULL;
}
struct mapping { void *va; unsigned n, d; };
static struct mapping maps[128];
static dma_addr_t dma_map_single(void *dev,void *va,unsigned n,unsigned d) {
    assert(va && n);
    if (inject()) return 0;
    for(unsigned i=1;i<128;i++) if(!maps[i].va) {
        maps[i]=(struct mapping){va,n,d};
        mapped++;
        return ((dma_addr_t)3<<32)|i;
    }
    abort();
}
#define dma_mapping_error(dev,pa) (!(pa))
static void dma_unmap_single(void *dev,dma_addr_t pa,unsigned n,unsigned d) {
    struct mapping *m=&maps[(u32)pa];
    assert((pa>>32)==3 && m->va && m->n==n && m->d==d && mapped>0);
    m->va=NULL;
    mapped--;
}
static void mtk_shadow_add(u32 *slot,void *dev,void *va,dma_addr_t pa,unsigned n,unsigned kind) {
    assert(!*slot && maps[(u32)pa].va==va);
    *slot=(u32)pa;
    tickets++;
}
static void mtk_shadow_del(u32 *slot) {
    if (*slot) { assert(tickets && maps[*slot].va); --tickets; *slot=0; }
}
static int wed_acquire_rx_token(struct wed_entry *wed,struct warp_dma_cb *b,u32 *id) {
    int err=inject();
    if (err && mode==0) return -ENODEV;
    if (err && mode==1) { *id=(u32)-ENOMEM; return 0; }
    assert(owned<7);
    token[owned]=b->pkt;
    addr[owned]=b->pkt_pa;
    *id=err?65536u:owned;
    owned++;
    return 0;
}
static void drop_tokens(void) {
    while(owned) {
        owned--;
        dma_unmap_single(NULL,addr[owned],256,DMA_FROM_DEVICE);
        free(token[owned]);
    }
}
static bool check_and_update_warp(struct warp_entry **w,struct wed_entry **e,
                                  struct wdma_entry **d,struct wifi_entry **f,void *priv) {
    if(!priv) return false;
    *e=&radio; *w=&entry; *d=NULL; *f=&entry.wifi;
    return true;
}
#define warp_bus_get() NULL
#define warp_wdma_ring_init_hw(...) ((void)0)
#define warp_wed_init_hw(...) ((void)0)
#define warp_wdma_init_hw(...) ((void)0)
#define warp_wpdma_ring_init_hw(...) (inject() ? -ETIMEDOUT : 0)
#define warp_int_ctrl_hw(...) ((void)0)
#define warp_eint_init_hw(...) ((void)0)
#define warp_eint_ctrl_hw(...) ((void)0)
#define warp_reset_hw(...) ((void)0)
#define hif_txd_init_hw(...) assert(radio.res_ctrl.tx_ctrl.hif_txd_ctrl.hif_txd_segment_nums==32)
#define warp_pao_init_hw(...) ((void)0)
#define mtk_shadow_offline(i) (online=0)
#define cmpxchg(a,b,c) __sync_val_compare_and_swap((a),(b),(c))
void warp_ring_exit(void *priv_data);
"""

check = r"""
static unsigned trial(unsigned fail) {
    step=optional=0;
#ifdef CONFIG_MTK_WDMA_SHADOW
    online=1;
#else
    online=0;
#endif
    fail_at=fail;
    int rc=warp_ring_init(&radio);
    if (!fail || optional) {
        assert(rc==0 && !online && mapped==53 && owned==7);
#ifdef CONFIG_MTK_WDMA_SHADOW
        assert(tickets==(optional?32:39) && radio.shadow_stage==WED_SHADOW_PREPARED);
#else
        assert(!tickets && !optional);
#endif
        warp_ring_exit(&radio);
    } else assert(rc && !online);
    assert(!online && !tracked && !tickets && mapped==owned && radio.shadow_stage==WED_SHADOW_OFF);
    /* START is absent on failure. An extra close must still be harmless. */
    warp_ring_exit(&radio);
    drop_tokens();
    assert(!mapped && !tracked && !tickets);
    return step;
}
int main(void) {
    entry.wifi.hw=(struct wifi_hw){ &hif,7,256,128,0,7,256,0,1 };
    radio.warp=&entry;
    assert(warp_ring_init(NULL)==-ENODEV);
    entry.wifi.hw.tx_buf_nums=13;
    assert(warp_ring_init(&radio)<0 && !mapped);
    entry.wifi.hw.tx_buf_nums=7;
    entry.wifi.hw.hw_rx_token_num=13;
    assert(warp_ring_init(&radio)<0 && !mapped);
    entry.wifi.hw.hw_rx_token_num=7;
    unsigned steps=trial(0);
    for (mode=0;mode<3;mode++) {
        for(unsigned i=1;i<=steps;i++) {
            assert(trial(i)>=i);
            assert(trial(0)==steps);
        }
    }
    printf("PASS %u startup fault injections with clean restarts; TX/RX/RRO/HIF, DMA, IDR and tokens\n",3*steps);
    return 0;
}
"""
if __name__ == '__main__':
    with tempfile.TemporaryDirectory(prefix='wdma-start-') as tmp:
        binary = Path(tmp) / 'startup'
        for mode in ('stock', 'shadow'):
            print('WARP V3', mode, flush=True)
            flags = ['-DCONFIG_MTK_WDMA_SHADOW'] if mode == 'shadow' else []
            subprocess.run([os.environ.get('HOSTCC', 'cc'), *flags, '-std=gnu11', '-Wall', '-Wextra',
                        '-Werror', '-Wno-unused-function', '-Wno-unused-parameter',
                        '-Wno-unused-variable', '-Wno-unused-but-set-variable', '-Wno-sign-compare',
                        '-O1', '-no-pie', '-fsanitize=address,undefined', '-fno-sanitize-recover=all',
                        '-x', 'c', '-', '-o', str(binary)], check=True,
                       input=stubs + constructors() + check, text=True)
            subprocess.run([str(binary)], check=True)
