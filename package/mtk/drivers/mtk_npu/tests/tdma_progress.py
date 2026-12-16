#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay the driver's RX window and progress proc handlers with fake MMIO."""
from pathlib import Path
import runpy
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1] / 'src'
tdma = (root / 'tdma.c').read_text()
header = (root / 'inc/npu/tdma.h').read_text()
mirror = (root / 'mirror.c').read_text()


def section(src, begin, end):
    return src[src.index(begin):src.index(end, src.index(begin))]


stub = r'''
#include <stdint.h>
#include <stdbool.h>
#include <assert.h>
#include <stdio.h>
#include <errno.h>
#include <string.h>
typedef uint32_t u32;
typedef uint64_t u64;
#define NSEC_PER_SEC 1000000000ULL
#define NSEC_PER_MSEC 1000000ULL
#define U32_MAX UINT32_MAX
#define module_param(...)
#define MODULE_PARM_DESC(...)
#define wmb() ((void)0)
#define DIV_ROUND_UP(n,d) (((n)+(d)-1)/(d))
#define seq_putc(s,c) seq_printf(s,"%c",c)
#define div_u64(n,d) ((n)/(d))
#define ARRAY_SIZE(x) (sizeof(x)/sizeof(*(x)))
#define BIT(x) (1u<<(x))
#define min(x,y) ((x)<(y)?(x):(y))
#define CLUST_L2SRAM_COM 0
#define __iomem
#define DECLARE_DELAYED_WORK(a,b) int a
#define mutex_lock(p) ((void)0)
#define mutex_unlock(p) ((void)0)
#define lockdep_assert_held(p) ((void)0)
#define cancel_delayed_work(p) ((void)0)
#define mod_delayed_work(q,p,t) ((void)0)
#define single_open(f,show,p) 0
#define single_release(i,f) ((void)0)
#define memcpy_fromio memcpy
#define writel(v,p) (*(u32 *)(p)=(v))
#define readl(p) (*(u32 *)(p))
#define capable(c) admin
#define mtk_npu_fw_rx_capable() 1
#define available() (running && !fault)
static u64 now=2*NSEC_PER_SEC;
#define ktime_get_ns() now
static int running=1, fault, admin=1, clock_hz=1, reads;
struct work_struct;
struct file {int id;};
struct inode {int id;};
struct seq_file {struct file *file; char buf[2048];};
#define seq_puts(s,str) strcpy((s)->buf,str)
#define seq_printf(s,...) sprintf((s)->buf+strlen((s)->buf),__VA_ARGS__)
static u32 memory[16384], regs[1024];
static struct {void *base; unsigned size;} npu={memory,sizeof(memory)},tdma={regs,sizeof(regs)};
static unsigned tdma_read(unsigned off){reads++;return regs[off/4];}
'''
tests = r'''
int main(void)
{
 struct file f={1}, other={2};
 struct seq_file s={.file=&f};
 struct rx_sample *sample=(void *)((char *)memory+RX_CONTROL+RX_LINE);
 assert(rx_progress_show(&s,NULL)==-ENODATA);
 assert(rx_open(NULL,&f)==-EOPNOTSUPP);
 regs[TDMA_GLO_CFG0/4]=RX_DMA_EN;
 for(unsigned i=0;i<4;i++){
  regs[TDMA_RX_BASE_X(i)/4]=0x09818000+i*0x3250;
  regs[TDMA_RX_MAX_CNT_X(i)/4]=52;
  regs[TDMA_RX_CRX_IDX_X(i)/4]=51;
 }
 for(unsigned i=0;i<4;i++){
  u32 *idx=&regs[TDMA_RX_DRX_IDX_X(i)/4];
  *idx=52;
  assert(rx_open(NULL,&f)==-EOPNOTSUPP);
  *idx=0;
 }
 assert(rx_open(NULL,&f)==0);
 regs[TDMA_RX_DRX_IDX_X(0)/4]=1;
 assert(rx_open(NULL,&other)==-EBUSY);
 assert(rx_progress_show(&s,NULL)==-ENODATA);
 now+=2*NSEC_PER_SEC;
 assert(rx_show(&s,NULL)==0 && strstr(s.buf,"tdma-rx-v3"));
 int before=reads;
 assert(rx_progress_show(&s,NULL)==0 && strstr(s.buf,"\n1 0 0 51 51 0 1 0 0 0\n"));
 assert(reads==before);
 admin=0;
 assert(rx_progress_show(&s,NULL)==-EPERM);
 admin=1;
 assert(!rx_open(NULL,&f));
 assert(rx_progress_show(&s,NULL)==-ENODATA);
 *sample=(struct rx_sample){.generation=2,.end=~2u,.attempts=1,.candidates=1,.frames=1,.bytes=60,
  .peak_pending=1,.wdma=1,.from_wdma=1,.wifi_bytes=60};
 regs[TDMA_RX_CRX_IDX_X(0)/4]=0;
 now+=NSEC_PER_SEC;
 assert(!rx_show(&s,NULL));
 assert(!rx_progress_show(&s,NULL) && strstr(s.buf,"\n2 0 0 51 0 1 1 1 1 1\n"));
 now+=6*NSEC_PER_SEC;
 assert(rx_progress_show(&s,NULL)==-ENODATA);
 assert(!rx_open(NULL,&f));
 sample->generation=3;
 assert(rx_show(&s,NULL)==-ENODATA && rx_progress_show(&s,NULL)==-ENODATA);
 now+=2*NSEC_PER_SEC;
 assert(!rx_open(NULL,&f));
 now+=6*NSEC_PER_SEC;
 assert(rx_show(&s,NULL)==-ENODATA && rx_progress_show(&s,NULL)==-ENODATA);
 now+=2*NSEC_PER_SEC;
 rx_sample_shift=9; assert(rx_open(NULL,&f)==-EINVAL);
 rx_sample_shift=2; assert(!rx_open(NULL,&f));
 assert(memory[RX_CONTROL/4+1]==2);
 *sample=(struct rx_sample){.generation=rx_generation,.end=~rx_generation,.attempts=5,
  .candidates=5,.shift=2,.frames=2,.bytes=128,.peak_pending=5};
 now+=NSEC_PER_SEC; s.buf[0]=0;
 assert(!rx_show(&s,NULL) && strstr(s.buf,"tdma-rx-v4") && strstr(s.buf," 5 4\n"));
 puts("PASS 4 RX rings, concurrent reader, silent hook, single completion, stale/partial windows");
}
'''
code = (stub + section(header, '/* TDMA */', 'bool mtk_npu_tdma_rx_layout') +
        section(tdma, 'bool mtk_npu_tdma_rx_layout', 'static int tdma_trm_hw_dump') +
        section(mirror, '#define RX_CONTROL', '/* Never wait for the watchdog') +
        section(mirror, 'static int rx_show(', 'static const struct proc_ops rx_ops') + tests)
with tempfile.TemporaryDirectory() as tmp:
    prog = Path(tmp) / 'progress'
    subprocess.run(['cc', '-Werror', '-fsanitize=undefined,address', '-no-pie',
                    '-fno-sanitize-recover=all', '-x', 'c', '-', '-o', prog],
                   input=code, text=True, check=True)
    subprocess.run([prog], check=True)

reader = runpy.run_path(str(root.parent / 'tests/read_tdma_progress.py'))
for counts, evidence in [
        ('0 0 0', 'state=unobserved frames=NA WDMA=NA'),
        ('1 0 0', 'state=no-frame-confirmed frames=0 WDMA=0'),
        ('2 1 0', 'state=rx-seen frames=1 WDMA=0'),
        ('2 2 1', 'state=wdma-seen frames=2 WDMA=1')]:
    rows = [f'69 205 {i} 51 51 0 0 0 0 0' for i in range(4)]
    rows[0] = f'69 205 0 51 0 0 1 {counts}'
    gen, data = reader['parse'](reader['HEADER'] + '\n' + '\n'.join(rows))
    assert reader['describe'](gen, data).endswith(evidence)
print("PASS cursor change alone does not imply TDMA or Wi-Fi reception")
