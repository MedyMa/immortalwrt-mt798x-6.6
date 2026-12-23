#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay MT7988 WO images and reset faults through the driver's C code."""
import os
from pathlib import Path
import subprocess
import tempfile

src = Path(__file__).resolve().parents[1] / 'src'
hdr = (src/'mcu/warp_fwdl.h').read_text()
fw = (src/'mcu/warp_fwdl.c').read_text()
hw = (src/'regs/reg_v3/warp_hw.c').read_text()
c = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <stdint.h>
#include <assert.h>
#include <errno.h>
typedef uint8_t u8;
typedef uint32_t u32;
typedef size_t resource_size_t;
struct completion { int v; };
struct wed_entry;
#define warp_dbg(...)
#define HZ 100
#define DEFINE_SPINLOCK(n) int n
#define spin_lock_irqsave(l,f) assert(!(*(l))++)
#define spin_unlock_irqrestore(l,f) assert(--(*(l))==0)
#define readl(addr) (*(u32 *)(addr))
#define writel(v,addr) (*(u32 *)(addr)=(v))
#define time_after(a,b) ((a)>(b))
#define U32_MAX UINT32_MAX
#define READ_ONCE(x) (x)
#define EXPORT_SYMBOL(x)
#define WARP_ALREADY_DONE_STATUS 1
#define WARP_CHIP_SET "mt7988"
#define WO_FW_BIN 1
#define CONFIG_WARP_V3
#define complete(c) ((c)->v++)
#define wait_for_completion_timeout(c,t) ((c)->v)
""" + hdr[hdr.index('struct warp_entry;'):hdr.rindex('#endif')] + r"""
struct woif_entry {struct warp_fwdl_ctrl fwdl_ctrl;};
struct platform_device {int dev;};
struct wed_entry {struct warp_entry *warp;struct platform_device *pdev;int ver, sub_ver;};
struct wifi_entry {int dummy;};
struct wdma_entry {u32 wdma_tx_port;};
struct warp_entry {int idx;struct woif_entry woif;struct wed_entry wed;struct wdma_entry wdma;};
struct device_node {int index;};
struct resource {size_t start, size;};
struct firmware {size_t size;u8 data[1<<19];};
static struct firmware image;
static struct device_node nodes[4];
static int step,fail,refs,maps,loaded,writes,starts,resets,core,nodes_seen;
static unsigned long jiffies;
static struct device_node *find_node(void) {
    int i=nodes_seen++; assert(i<4);
    if (++step==fail) return NULL;
    nodes[i].index=i;refs++;return &nodes[i];
}
#define of_find_compatible_node(a,b,c) find_node()
#define of_node_put(n) (refs--)
#define of_property_read_u32_index(...)
#define warp_get_dts_idx(x)
#define warp_get_wo_emi_node(i) "emi"
#define warp_get_wo_ilm_node(i) "ilm"
#define resource_size(r) ((r)->size)
static int of_address_to_resource(struct device_node *n,int idx,struct resource *r) {
    if (++step==fail) return -1;
    size_t base[]={0x4f600000+core*0x40000,0x151e0000+core*0x100000,0x21000000,0x22000000};
    size_t size[]={0x40000,0x8000,0x1000,0x1000};
    r->start=base[n->index];r->size=size[n->index];
    if (fail==20 && n->index==3) r->size=0x100;
    if (fail==21 && n->index==0) r->size=1;
    return 0;
}
static void *ioremap(size_t addr,size_t size) {
    if (++step==fail) return NULL;
    maps++;return calloc(1,size);
}
#define iounmap(p) (maps--, free(p))
#define kmalloc(n,f) (fail==19 ? NULL : malloc(n))
#define kfree(p) free(p)
#define memcpy_toio(d,s,n) (writes++,memcpy(d,s,n))
static int request_firmware_direct(const struct firmware **f,const char *name,int *dev) {
    if (fail==13) return -1;
    FILE *in=fopen(name,"rb");assert(in);
    image.size=fread(image.data,1,sizeof(image.data),in);fclose(in);
    assert(image.size>116 && image.data[image.size-34]==2);
    u8 *tail=image.data+image.size-36;
    switch (fail) {
    case 14: image.size=3;break;
    case 15: tail[2]=4;break;
    case 16: tail[-24]^=1;break;
    case 17: memset(tail-20,255,4);break;
    case 18: memcpy(tail-24,tail-64,4);break;
    case 22: image.size=MAX_FWDL_SIZE+1UL;break;
    }
    *f=&image;loaded++;return 0;
}
#define release_firmware(f) (loaded--)
#define warp_dummy_cr_get(w,i,v) (*(v)=(fail==23))
#define warp_dummy_cr_set(...)
#define usleep_range(a,b) (++jiffies)
void warp_fwdl_reset(struct warp_fwdl_ctrl *c,bool en,u8 idx) {
    assert(c->boot_setting.base_addr); if(en) starts++;else resets++;
}
void warp_fwdl_write_start_address(struct warp_fwdl_ctrl *c,u32 addr,u8 idx) {
    assert(addr==0x4f600000+0x40000*idx);
}
""" + fw[fw.index('#define WOCPU_DATA_DEV_NODE'):] + r"""
#define WED_MOD_RST_FLD_RX_ROUTE_QM 21
#define WED_POLL_MAX 100
#define WED_MOD_RST 0
#define WED_RTQM_ENQ_CFG0 1
#define WED_CTRL 2
#define WED_RTQM_ENQ_CFG0_FLD_TXDMAD_FPORT 0
#define WED_CTRL_FLD_WED_RX_ROUTE_QM_EN 1
#define BIT(n) (1U<<(n))
static int polls,stuck;
static u32 reg[3];
#define udelay(x) assert(++polls<=WED_POLL_MAX)
#define warp_io_write32(w,i,v) (reg[i]=(v))
#define warp_io_read32(w,i,v) (*(v)=((i)==0 && !stuck && polls==3 ? 21 : reg[i]))
""" + hw[hw.index('int\nwarp_rx_route_qm_init_hw('):hw.index('u32 warp_rxbm_left_query(')] + r"""
int main(void) {
    struct platform_device dev={0};
    struct warp_entry w={.wed={&w,&dev,3}};
    struct warp_fwdl_ctrl *c=&w.woif.fwdl_ctrl;
    for(core=0;core<3;core++) {
        w.idx=core;
        for(int test=1;test<=23;test++) {
            fail=test;step=nodes_seen=writes=starts=resets=jiffies=0;
            assert(warp_fwdl(&w)<0);
            assert(!refs && !maps && !loaded && !c->bin_ptr && !c->boot_setting.base_addr);
            if(fail==23) assert(starts==1 && resets==1 && jiffies==FW_DL_TIMEOUT+1);
            else assert(!writes && !starts && !resets);
            fail=step=nodes_seen=writes=0;
            assert(warp_fwdl(&w)==0 && !refs && maps==1 && !loaded && writes==2);
            assert(warp_fwdl(&w)==WARP_ALREADY_DONE_STATUS && writes==2);
            u32 value=42;warp_fwdl_boot_io(c,512,&value,true);
            value=0;warp_fwdl_boot_io(c,512,&value,false);assert(value==42);
            warp_fwdl_boot_io(c,4096,&value,false);assert(!value);
            assert(warp_fwdl_clear(&w)==0 && !maps);
            value=42;warp_fwdl_boot_io(c,512,&value,false);assert(!value);
        }
    }
    struct wo_fwdl_host_mode_ctrl host={0};wo_host_exist=&host;
    assert(warp_fwdl(&w)==-ETIMEDOUT && !c->wo_host_exist);
    assert(!warp_rx_route_qm_init_hw(&w.wed,NULL) && polls==3 && reg[2]);
    reg[2]=polls=0;stuck=1;
    assert(warp_rx_route_qm_init_hw(&w.wed,NULL)==-ETIMEDOUT && polls==100 && !reg[2]);
    puts("PASS WO0/1/2: 69 firmware failures, clean retries and warm starts, host timeout and route reset");
}
"""
with tempfile.TemporaryDirectory() as tmp:
    out = Path(tmp)/'wo'
    subprocess.run([os.getenv('HOSTCC', 'cc'), '-x', 'c', '-std=gnu11', '-O1',
                    '-fno-sanitize-recover=all', '-fsanitize=address,undefined',
                    '-no-pie', '-', '-o', out], input=c, text=True, check=True)
    subprocess.run([out], cwd=src/'bin', check=True)
