#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Inject every CCIF ring startup failure into the vendor C implementation."""
import os
from pathlib import Path
import subprocess
import tempfile

src = Path(__file__).resolve().parents[1] / 'src/mcu'


def part(file, start, end=None):
    text = (src / file).read_text()
    i = text.index(start)
    return text[i:text.index(end, i) if end else None]


c = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <errno.h>
#include <string.h>
#include <assert.h>
typedef uint32_t u32, __le32;
typedef uint8_t u8;
typedef unsigned long dma_addr_t;
typedef int spinlock_t,irqreturn_t;
typedef int (*irq_handler_t)(int,void*);
struct page_frag_cache {void *va;int pagecnt_bias;};
struct platform_device {int dev;};
struct tasklet_struct {int init;};
struct device_node {int index;};
struct warp_fwdl_ctrl {int status;};
struct warp_wo_ctrl {int cur_state;};
struct warp_cmd_header {char pad[32];};
struct warp_dma_buf {void *alloc_va; dma_addr_t alloc_pa;};
struct warp_dma_cb { int pkt_size,alloc_size; dma_addr_t alloc_pa,pkt_pa;void *pkt,*pkt_va,*alloc_va; };
#define WED_BUS_RING_SIZE 256
struct warp_bus_ring { struct warp_dma_buf desc; struct warp_dma_cb cell[WED_BUS_RING_SIZE]; };
#define __packed
#define __aligned(n) __attribute__((aligned(n)))
#define KERNEL_VERSION(a,b,c) ((a)*65536+(b)*256+(c))
#define LINUX_VERSION_CODE KERNEL_VERSION(6,6,0)
#define CCIF_PAGE_ALLOC 1
#define WED_MEM_LEAK_DBG
#define WED_CTL_SD_LEN0_SHIFT 16
#define WED_CTL_SD_LEN0 0x3fff0000u
#define WED_CTL_LAST_SEC0 (1U<<30)
#define WED_CTL_DMA_DONE (1U<<31)
#define DMA_TO_DEVICE 0
#define DMA_FROM_DEVICE 1
#define WO_STATE_WF_RESET 7
#define IRQ_HANDLED 1
#define warp_dbg(...)
#define unlikely(x) (x)
#define WRITE_ONCE(x,v) ((x)=(v))
#define READ_ONCE(x) (x)
#define smp_store_release(x,v) (*(x)=(v))
#define smp_load_acquire(x) (*(x))
#define cpu_to_le32(x) (x)
#define le32_to_cpu(x) (x)
#define spin_lock(x) assert(!(*(x))++)
#define spin_unlock(x) assert(!--(*(x)))
#define spin_lock_bh spin_lock
#define spin_unlock_bh spin_unlock
#define spin_lock_init(x) (*(x)=0)
""" + part('warp_wo.h','struct wo_ring_ctrl {','/*export function*/') + part(
    'warp_ccif.h','struct ccif_ring_ctrl {','/* exported API*/') + r"""
struct warp_entry {struct woif_entry woif;struct platform_device *pdev;};
static struct warp_entry w;
static int steps,fail,desc,pages,maps,dbg,refs,io,irq,mask,hw,drained,scheduled;
static int cpu_sync,device_sync,processed,txidx;
static u32 di,ci;
static bool inject(void) { return ++steps==fail; }
static int alloc_desc(struct warp_dma_buf *b,size_t n) {
    if(inject()) return -1;
    assert(!posix_memalign(&b->alloc_va,32,n));memset(b->alloc_va,0,n);desc++;return 0;
}
static void drop(struct warp_dma_buf *b) {
    assert(!irq && !io);
    if(b->alloc_va){desc--;free(b->alloc_va);b->alloc_va=NULL;}
}
#define warp_dma_buf_alloc(p,b,n) alloc_desc(b,n)
#define warp_dma_buf_free(p,b) drop(b)
#define page_frag_alloc(p,n,g) (inject()? NULL : (pages++,malloc(n)))
#define pkt_alloc_mem(...) (dbg++)
#define pkt_free_mem(...) (dbg--)
#define page_frag_free(p) (pages--,free(p))
#define dma_map_single(d,p,n,dir) (inject()? ~0UL : (unsigned long)maps++)
#define dma_mapping_error(d,pa) ((pa)==~0UL)
#define dma_unmap_single(d,pa,n,dir) (assert((pa)!=~0UL),maps--)
#define dma_sync_single_for_cpu(...) (cpu_sync++)
#define dma_sync_single_for_device(...) (device_sync++)
#define virt_to_page(p) NULL
#define __page_frag_cache_drain(...)
#define warp_os_alloc_mem(p,n,g) (*(p)=inject()?NULL:malloc(n))
#define warp_os_free_mem(p) free(p)
#define of_find_compatible_node(a,b,c) (inject()?NULL:(refs++,(struct device_node*)1))
#define of_node_put(n) (refs--)
#define of_iomap(n,i) (inject()?NULL:(io++,malloc(4)))
#define irq_of_parse_and_map(n,i) (inject()?0:327)
#define iounmap(p) (assert(!irq && (!hw || drained)),io--,free(p))
#define tasklet_init(t,f,d) ((t)->init=1)
#define tasklet_hi_schedule(t) (assert((t)->init && io && !drained),scheduled++)
#define tasklet_kill(t) (assert(io && !irq),drained++)
#define warp_ccif_tx_ring_get_hw(...)
#define warp_ccif_rx_ring_get_hw(...)
#define warp_ccif_isr_ctrl(c,on) do {assert(io && (!(on) || (irq && hw)));mask=(on);}while(0)
#define warp_ccif_kickout(h) assert(io)
#define warp_ccif_set_ack(h) assert(io)
#define warp_ccif_get_rxchnum(h) 0
#define warp_ccif_clear_int(h)
#define warp_woif_bus_init_hw(b) (assert(irq && !mask),hw++)
#define warp_woif_bus_get_rx_res(b,d,c) (*(d)=di,*(c)=ci)
#define warp_woif_bus_set_rx_res(b,i) (ci=(i))
#define warp_woif_bus_get_tx_res(b) txidx
#define warp_woif_bus_kickout(b,i) assert(io)
#define warp_entry_get_by_idx(i) (&w)
#define wifi_chip_reset(...)
#define warp_cmd_process_wo_ring(i,m,l) (processed++)
static int request_irq(unsigned int n,irq_handler_t isr,int flag,const char *name,struct woif_bus *bus) {
    assert(n==327 && !mask && bus->rx_task.init && !bus->online);
    assert(bus->tx_ring.ring_len==256 && bus->rx_ring.ring_len==256 && maps==512);
    if(inject()) return -1;
    irq++; isr(n,bus);assert(!scheduled);return 0;
}
#define free_irq(i,b) (assert(i==327 && irq && !mask && !(b)->online),irq--)
""" + part('warp_ccif.c','#define AP2WO_TXCH_NUM') + part(
    'warp_wo.c','struct bus_dmad {','struct profiling_statistic_t profiling_total') + part(
    'warp_wo.c','static int tx_dma_cb_init(', 'static void wo_log_handle(') + r"""
static struct platform_device dev;
static void start(int error) {
    steps=scheduled=hw=drained=0;fail=error;
    int rc=woif_bus_init(&w.woif,&dev,0);
    assert(!!rc==!!error && w.woif.bus.online==!error);
}
static void stop(void) {
    woif_bus_exit(&w.woif);
    assert(!w.woif.bus.online && !w.woif.bus.hw && !refs && !io && !desc && !irq && !mask);
    assert(!maps && !pages && !dbg && !w.woif.bus.tx_ring.ring_len && !w.woif.bus.rx_ring.ring_len);
}
int main(void) {
    struct woif_bus *b=&w.woif.bus;
    u8 data[1600]={1};
    start(0); int count=steps; stop();
    assert(count==1031);
    for(int i=1;i<=count;i++) {
        start(i); stop();
        start(0); stop();
    }
    start(0);
    assert(woif_bus_tx(0,data,1600)<0 && !woif_bus_tx(0,data,60));
    txidx=256; assert(woif_bus_tx(0,data,60)<0);
    woif_bus_isr(327,b);assert(scheduled==1 && !mask);
    di=999;bus_rx_task((unsigned long)&w.woif);assert(scheduled==1);
    di=1;for(int t=0;t<10;t++) bus_rx_task((unsigned long)&w.woif);
    assert(scheduled==10 && !ci);
    for(int i=0;i<1024;i++) {
        di=(ci+1)%256;
        struct bus_dmad *d=b->rx_ring.ring.cell[di].alloc_va;
        d->ctrl=WED_CTL_DMA_DONE | ((i%2 ? 1600u:64u)<<16);
        bus_rx_task((unsigned long)&w.woif);
        assert(mask && ci==di && !d->ctrl && maps==512);
    }
    assert(processed==512 && cpu_sync==513 && device_sync==513);
    stop();assert(woif_bus_tx(0,data,32)<0);
    bus_rx_task((unsigned long)&w.woif);
    printf("PASS %d CCIF startup failures with retries, IRQ 327, 1024 RX descriptors, stalled DMA, TX bounds and shutdown\n",count);
}
"""
with tempfile.TemporaryDirectory() as tmp:
    out = Path(tmp)/'ccif'
    subprocess.run([os.getenv('HOSTCC', 'cc'), '-std=gnu11', '-x', 'c', '-O1',
                    '-fsanitize=address,undefined', '-fno-sanitize-recover=all',
                    '-no-pie', '-', '-o', out], input=c, text=True, check=True)
    subprocess.run([out], check=True, timeout=40)
