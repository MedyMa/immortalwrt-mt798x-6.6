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
#include <sys/ioctl.h>
#include <netinet/in.h>
#include <linux/types.h>
#define __user
#define hweight32(x) ((unsigned)__builtin_popcount(x))
#define copy_from_user(p,s,n) ((s) ? (memcpy(p,s,n),0) : 1)
#define EXPORT_SYMBOL_GPL(sym)
#define smp_load_acquire(p) __atomic_load_n(p,__ATOMIC_ACQUIRE)
#define smp_store_release(p,v) __atomic_store_n(p,v,__ATOMIC_RELEASE)
#define copy_to_user(p,s,n) ((p) ? (memcpy(p,s,n),0) : 1)
static int ready=1, alive=1;
#define mtk_npu_is_ready() ready
#define mtk_npu_mcu_alive() alive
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
struct file {int id; void *private_data;};
struct inode {int id;};
struct seq_file {struct file *file; void *private; char buf[2048];};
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
 f.private_data=&s;
 u32 masks[4]={};
 unsigned int cmd=_IOR('R', 0x76, __u32[3]);
 unsigned long arg=(unsigned long)masks;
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
 assert(mtk_npu_mirror_rx_generation(&f)==1);
 assert(!mtk_npu_mirror_rx_generation(&other));
 assert(mtk_npu_mirror_rx_generation(NULL)==1);
 alive=0; assert(!mtk_npu_mirror_rx_generation(NULL)); alive=1;
 ready=0; assert(!mtk_npu_mirror_rx_generation(NULL)); ready=1;
 assert(rx_progress_ioctl(&f,cmd,arg)==-ENODATA);
 regs[TDMA_RX_DRX_IDX_X(0)/4]=1;
 assert(rx_open(NULL,&other)==-EBUSY);
 assert(rx_progress_show(&s,NULL)==-ENODATA);
 now+=2*NSEC_PER_SEC;
 rx_cx_batches=3;
 assert(rx_show(&s,NULL)==0 && strstr(s.buf,"tdma-rx-v3"));
 int before=reads;
 assert(!mtk_npu_mirror_rx_generation(NULL));
 assert(rx_progress_ioctl(&f,cmd,arg)==0);
 assert(masks[0]==1 && masks[1]==0 && masks[2]==1 && !masks[3]);
 assert(!rx_progress_ioctl(&f,RX_PROGRESS_CX,arg));
 assert(masks[0]==1 && masks[1]==0 && masks[2]==1 && masks[3]==3);
 assert(rx_progress_ioctl(&f,0,arg)==-ENOTTY);
 assert(rx_progress_ioctl(&f,cmd,0)==-EFAULT);
 assert(rx_progress_show(&s,NULL)==0 && strstr(s.buf,"\n1 0 0 51 51 0 1 0 0 0\n"));
 assert(reads==before);
 admin=0;
 assert(rx_progress_ioctl(&f,cmd,arg)==-EPERM);
 assert(rx_progress_show(&s,NULL)==-EPERM);
 admin=1;
 assert(!rx_open(NULL,&f));
 assert(!rx_cx_batches && rx_progress_ioctl(&f,RX_PROGRESS_CX,arg)==-ENODATA);
 /* The public reader still sees exactly the last sealed generation.
  * The new owner must not get those counts through a private ioctl. */
 before=reads;
 assert(!rx_progress_show(&s,NULL) && strstr(s.buf,"\n1 0 0 51 51 0 1 0 0 0\n"));
 assert(rx_progress_ioctl(&f,cmd,arg)==-ENODATA && reads==before);
 alive=0; assert(rx_progress_show(&s,NULL)==-ENODATA); alive=1;
 ready=0; assert(rx_progress_show(&s,NULL)==-ENODATA); ready=1;
 *sample=(struct rx_sample){.generation=2,.end=~2u,.attempts=1,.candidates=1,.frames=1,.bytes=60,
  .peak_pending=1,.wdma=1,.from_wdma=1,.wifi_bytes=60};
 regs[TDMA_RX_CRX_IDX_X(0)/4]=0;
 now+=NSEC_PER_SEC;
 assert(!rx_show(&s,NULL));
 assert(!rx_progress_show(&s,NULL) && strstr(s.buf,"\n2 0 0 51 0 1 1 1 1 1\n"));
 now+=NSEC_PER_SEC;
 assert(!rx_open(NULL,&f));
 assert(!rx_progress_show(&s,NULL) && strstr(s.buf,"\n2 1000 0 51 0 1 1 1 1 1\n"));
 assert(rx_progress_ioctl(&f,cmd,arg)==-ENODATA);
 now+=5*NSEC_PER_SEC;
 assert(rx_progress_show(&s,NULL)==-ENODATA);
 rx_stop();
 assert(rx_progress_show(&s,NULL)==-ENODATA);
 assert(!rx_open(NULL,&f));
 assert(rx_progress_ioctl(&f,cmd,arg)==-ENODATA);
 sample->generation=rx_generation;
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
 /* Token is only set on the observing FD. Legacy snapshots keep their size. */
 u32 req[3]={0x12345678,94999}, reply[10]={};
 unsigned long set=(unsigned long)req, get=(unsigned long)reply;
 assert(rx_progress_ioctl(&f,RX_TRAIN_GET,get)==-ENODATA);
 now+=2*NSEC_PER_SEC;
 rx_sample_shift=0;
 assert(!rx_open(NULL,&f));
 assert(!memory[RX_CONTROL/4+2]);
 assert(rx_progress_ioctl(&f,RX_TRAIN_SET,0)==-EFAULT);
 admin=0; assert(rx_progress_ioctl(&f,RX_TRAIN_SET,set)==-EPERM); admin=1;
 assert(rx_progress_ioctl(&other,RX_TRAIN_SET,set)==-ENODATA);
 req[1]=95000; assert(rx_progress_ioctl(&f,RX_TRAIN_SET,set)==-EINVAL); req[1]=94999;
 assert(!rx_progress_ioctl(&f,RX_TRAIN_SET,set));
 assert(memory[RX_CONTROL/4+2]==req[0]);
 assert(rx_progress_ioctl(&f,RX_TRAIN_SET,set)==-ENODATA);
 assert(rx_progress_ioctl(&f,RX_TRAIN_GET,get)==-ENODATA);
 for(unsigned i=0;i<4;i++)
  sample[i]=(struct rx_sample){.generation=rx_generation,.end=~rx_generation,
   .attempts=2,.candidates=2,.frames=2,.bytes=128,.peak_pending=2,.wdma=2,
   .from_wdma=2,.to_wdma=1,.both=1,.wifi_bytes=128,.marks=2,.copies=(2U<<20)|128,
   .upstream=1U<<i,.peer=1U<<31};
 now+=2*NSEC_PER_SEC; s.buf[0]=0;
 assert(!rx_show(&s,NULL));
 assert(rx_progress_ioctl(&f,RX_TRAIN_GET,0)==-EFAULT);
 before=reads;
 assert(!rx_progress_ioctl(&f,RX_TRAIN_GET,get));
 assert(rx_generation==reply[0] && reply[1]==req[0] && reply[2]==8 && !reply[3]);
 assert(reply[4]==15 && !reply[5] && reply[6]==0x80000000 && reads==before);
 assert(rx_progress_ioctl(&f,RX_ASM_GET,get)==-ENODATA);
 assert(!reply[7] && !reply[8]);
 assert(!rx_progress_ioctl(&f,RX_TRAIN_COPIES,get));
 assert(reply[2]==8 && !reply[3] && reply[7]==8 && reply[8]==512 && reads==before);
 struct rx_sample test=*sample;
 test.copies=(1U<<20)|64;
 assert(!rx_payload_valid(&test)); /* Missing verified copy. */
 test.marks=(1U<<16)|2;
 test.peer=0;
 assert(rx_payload_valid(&test));
 test.copies=(2U<<20)|128;
 assert(!rx_payload_valid(&test)); /* Corrupt counted as complete. */
 test.copies=(1U<<20)|120;
 assert(!rx_payload_valid(&test)); /* Impossible remainder. */
 test.marks=0; test.upstream=0;
 test.copies=(2U<<20)|128;
 assert(rx_payload_valid(&test)); /* Only unrelated unicast. */
 assert(!rx_progress_ioctl(&f,cmd,arg) && masks[0]==reply[0]);
 now+=6*NSEC_PER_SEC;
 assert(rx_progress_ioctl(&f,RX_TRAIN_COPIES,get)==-ENODATA);
 assert(rx_progress_ioctl(&f,RX_TRAIN_GET,get)==-ENODATA);
 assert(!rx_open(NULL,&f) && !memory[RX_CONTROL/4+2]);
 assert(!rx_progress_ioctl(&f,RX_TRAIN_SET,set));
 sample->generation=rx_generation; sample->end=~rx_generation;
 sample->downstream=4;
 assert(rx_show(&s,NULL)==-ENODATA);
 assert(rx_progress_ioctl(&f,RX_TRAIN_GET,get)==-ENODATA);
 now+=NSEC_PER_SEC;
 assert(!rx_open(NULL,&f));
 now+=NSEC_PER_SEC;
 assert(rx_progress_ioctl(&f,RX_TRAIN_SET,set)==-ENODATA);
 assert(!rx_show(&s,NULL));
 assert(rx_progress_ioctl(&f,RX_TRAIN_GET,get)==-ENODATA);
 now+=6*NSEC_PER_SEC;
 assert(!rx_open(NULL,&f));
 assert(rx_progress_ioctl(&f,RX_ASM_SET,set)==-EINVAL);
 req[2]=0x0200000a;
 assert(!rx_progress_ioctl(&f,RX_ASM_SET,set));
 assert(memory[RX_CONTROL/4+4]==req[2]);
 assert(rx_progress_ioctl(&f,RX_TRAIN_SET,set)==-ENODATA);
 *sample=(struct rx_sample){.generation=rx_generation,.end=~rx_generation,
   .attempts=1,.candidates=1,.frames=1,.bytes=92,.peak_pending=1,.wdma=1,
   .from_wdma=1,.wifi_bytes=92,.marks=1,.copies=(1U<<20)|92,.upstream=1};
 now+=2*NSEC_PER_SEC;
 s.buf[0]=0;
 assert(!rx_show(&s,NULL));
 assert(rx_progress_ioctl(&f,RX_TRAIN_GET,get)==-ENODATA);
 assert(rx_progress_ioctl(&f,RX_TRAIN_COPIES,get)==-ENODATA);
 assert(!rx_progress_ioctl(&f,RX_ASM_GET,get));
 assert(reply[7]==1 && reply[8]==92 && reply[9]==req[2]);
 assert(!rx_open(NULL,&f) && !memory[RX_CONTROL/4+4]);
 assert(rx_progress_ioctl(&f,RX_ASM_GET,get)==-ENODATA);
 rx_stop();
 u32 bank[50]={42,5000,0x00112004}, total[27]={}, rings[8]={};
 unsigned long bankarg=(unsigned long)bank, totals=(unsigned long)total;
 for(unsigned step=0;step<7;step++) {
  now+=2*NSEC_PER_SEC;
  assert(!rx_open(NULL,&f) && !memory[RX_CONTROL/4+5]);
  bank[2]=0x00112104;
  assert(rx_progress_ioctl(&f,RX_RULES_SET,bankarg)==-EINVAL);
  bank[2]=0x00112004;
  assert(!rx_progress_ioctl(&f,step==6?RX_UNICAST_SET:RX_RULES_SET,bankarg));
  if(step<6) {
   assert(memory[RX_CONTROL/4+5]==rx_generation);
   assert(!memcmp(memory+RX_CONTROL/4+RX_BANK_LINE*32,bank+2,192));
  }
  assert(rx_progress_ioctl(&f,RX_RULES_SET,bankarg)==-ENODATA && !rx_asm_source);
  for(unsigned i=0;i<4;i++) {
   sample[i]=(struct rx_sample){.generation=rx_generation,.end=~rx_generation,
    .attempts=2,.candidates=2,.frames=2,.bytes=156,.peak_pending=2,.wdma=2,
    .from_wdma=2,.wifi_bytes=156,.ipv4=2,.wifi_ipv4=2,.udp=1,.copied_bytes=156,.directions=2};
   struct rx_hits *v=(void*)(memory+RX_CONTROL/4+(RX_HITS_LINE+i)*32);
   *v=(struct rx_hits){.generation=rx_generation,.end=~rx_generation};
   v->frames[i+1]=1; v->bytes[i+1]=92;
   if(i==2) {
    if(step==1)v->generation--;
    if(step==2)v->end=0;
    if(step==3)v->frames[i+1]=UINT32_MAX;
    if(step==4)v->bytes[i+1]=150;
    if(step==5)v->frames[0]=1;
   }
  }
  assert(rx_show(&s,NULL)==((step==0||step==6)?0:-ENODATA));
  assert(rx_progress_ioctl(&f,RX_RULES_GET,totals)==(step?-ENODATA:0));
  if(!step) {
   assert(total[0]==rx_generation && total[1]==624 && total[8]==4);
   for(unsigned i=0;i<9;i++) {
    assert(total[9+i]==(i>=1&&i<=4) && total[18+i]==92*total[9+i]);
   }
   assert(!rx_progress_ioctl(&f,RX_PROGRESS_RINGS,(unsigned long)rings));
   assert(rings[0]==rx_generation && rings[4]==15 && rings[5]==15 && rings[6]==15 && !rings[7]);
   assert(!rx_progress_ioctl(&f,RX_UNICAST_GET,totals));
  }
 }
 puts("PASS 4-ring rule distribution, stale seal, count/size mismatch, legacy ABI and masks");
 puts("PASS isolated ASM source, unicast ABI isolation and selector reset");
 puts("PASS train limits, FD, deadline, generation, load, duplicate bits across rings and malformed masks");
 puts("PASS 4 RX rings, concurrent reader, silent hook, single completion, stale/partial windows");
}
'''
code = (stub + (root / 'inc/npu/mirror-abi.h').read_text() + section(header, '/* TDMA */', 'bool mtk_npu_tdma_rx_layout') +
        section(tdma, 'bool mtk_npu_tdma_rx_layout', 'static int tdma_trm_hw_dump') +
        section(mirror, '#define RX_CONTROL', '/* Never wait for the watchdog') +
        section(mirror, 'static bool rx_collect(', 'static const struct proc_ops rx_ops') + tests)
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
