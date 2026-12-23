#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay the driver's RX window and progress proc handlers with fake MMIO."""
import errno
from pathlib import Path
import runpy
import struct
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
static int fw_rx=1;
#define mtk_npu_fw_rx_capable() fw_rx
#define available() (running && !fault && ready && alive)
static u64 now=2*NSEC_PER_SEC;
#define ktime_get_ns() now
static int running=1, fault, admin=1, clock_hz=1, reads;
struct work_struct;
struct file {int id; void *private_data;};
struct inode {int id;};
struct seq_file {struct file *file; void *private; char buf[2048];};
#define seq_puts(s,str) strcpy((s)->buf,str)
#define seq_printf(s,...) sprintf((s)->buf+strlen((s)->buf),__VA_ARGS__)
static u32 memory[65536], regs[1024];
static struct {void *base; unsigned size;} npu={memory,sizeof(memory)},tdma={regs,sizeof(regs)};
static int reset_at;
static unsigned tdma_read(unsigned off){
 if(++reads==reset_at) regs[0x104/4]=32;
 return regs[off/4];
}
'''
netsys = (root / 'netsys.c').read_text()
net_header = (root / 'inc/npu/netsys.h').read_text()
live = (section(net_header, '#define PSE_OQ_STA6', '/* PPE */') +
        section(net_header, '#define TDMA_PORT_MASK', 'bool mtk_npu_netsys_tdma_pages') + r'''
#define GENMASK(h,l) (((2u << (h))-1) & ~((1u<<(l))-1))
static u64 started_ns=0x10000000aULL;
static struct { void *base; } netsys={regs};
static u32 pages;
static u32 netsys_read(unsigned addr) {assert(addr==0x1b4);return pages;}
static unsigned flip_at,desc_reads;
static u32 live_read(void *p){
 unsigned offset=(unsigned)((unsigned char*)p-(unsigned char*)memory);
 assert(offset>=0x18000 && offset < 0x18000+3*0x3640+52*32);
 desc_reads++;
 if(flip_at==desc_reads)regs[TDMA_RX_CRX_IDX_X(1)/4]=0;
 if(flip_at==100 && desc_reads==8) return 0;
 if(flip_at==200 && desc_reads==8) regs[TDMA_GLO_CFG0/4]=0;
 return *(u32*)p;
}
#undef readl
#define readl(p) live_read(p)
''' + section(netsys, 'bool mtk_npu_netsys_tdma_pages', 'static int netsys_trm_hw_dump') +
        section(mirror, '#define RX_LIVE', 'static long mirror_ioctl') + r'''
#undef readl
#define readl(p) (*(u32 *)(p))
static void test_live(void){
 u32 v[24], before[65536];
 assert(sizeof(v)==_IOC_SIZE(RX_LIVE) && RX_LIVE==0x80605275);
 assert(!rx_owner && !rx_active_generation);
 pages=0xf0005070;
 assert(!rx_live(v) && v[0]==10 && v[1]==1 && v[2]==112 && !v[3] && v[4]==15 &&
        !v[5] && !v[6] && !v[7] && !desc_reads);
 assert(RX_LIVE_CHECKED==0x80605282 && _IOC_SIZE(RX_LIVE_CHECKED)==sizeof(v));
 u32 same[24];assert(!rx_live_checked(same) && !memcmp(v,same,sizeof(v)));
 pages=U32_MAX;assert(rx_live_checked(v)==-EIO && rx_live(v)==-EOPNOTSUPP);pages=0;
 fw_rx=0;assert(rx_live_checked(v)==-EOPNOTSUPP && rx_live(v)==-EOPNOTSUPP);fw_rx=1;
 for(unsigned i=1;i<4;i++){
  u32 *base=&regs[TDMA_RX_BASE_X(i)/4],saved=*base;
  *base=0x09818000+i*0x3250;
  assert(rx_live_checked(v)==-EPROTO && rx_live(v)==-EOPNOTSUPP && !desc_reads);
  *base=saved;
 }
 puts("PASS R4 readback rejects stale offsets before touching descriptor SRAM");
 u32 saved_cfg=regs[TDMA_GLO_CFG0/4];regs[TDMA_GLO_CFG0/4]=0;
 assert(rx_live_checked(v)==-EPROTO && rx_live(v)==-EOPNOTSUPP);
 regs[TDMA_GLO_CFG0/4]=saved_cfg;
 npu.size=0x18000+3*0x3640+52*32-1;
 assert(rx_live_checked(v)==-ERANGE && rx_live(v)==-EOPNOTSUPP);npu.size++;
 fault=1;assert(rx_live_checked(v)==-ENODEV && rx_live(v)==-EOPNOTSUPP);fault=0;
 assert(!memcmp(same,v,sizeof(v)) && !desc_reads);
 puts("PASS checked RX snapshot, five failed prerequisites, unchanged legacy errors, no partial copy");
 for(unsigned slot=0;slot<52;slot++){
  for(unsigned i=0;i<4;i++){
   regs[TDMA_RX_CRX_IDX_X(i)/4]=(slot+51)%52;
   regs[TDMA_RX_DRX_IDX_X(i)/4]=(slot+1)%52;
   u32 *d=memory+(0x18000+i*0x3640+slot*32)/4;
   d[0]=0x09700200+i*0x40000+slot*2048;
   d[1]=0xc0000000+((slot%2?16:1600)<<8);
   d[2]=(i&2?9:5)<<8;d[4]=(i&1?(slot%2?8:13):5)<<16;
  }
  memcpy(before,memory,sizeof(before));
  assert(!rx_live(v) && v[4]==15 && v[5]==15 && v[6]==10 && v[7]==12);
  assert(!memcmp(before,memory,sizeof(before)));
  for(unsigned i=0;i<4;i++){
   assert(v[8+i]==(slot+51)%52 && v[12+i]==(slot+1)%52);
   u32 *d=memory+(0x18000+i*0x3640+slot*32)/4;
   if(i==0)d[0]++;else d[1]=i==1?0x80004000:i==2?0xc0064100:0xc0000f00;
  }
  assert(!rx_live(v) && v[4]==15 && !v[5] && !v[6] && !v[7]);
 }
 for(unsigned i=0;i<4;i++){
  regs[TDMA_RX_CRX_IDX_X(i)/4]=51;
  regs[TDMA_RX_DRX_IDX_X(i)/4]=1;
  u32 *d=memory+(0x18000+i*0x3640)/4;
  d[0]=0x09700200+i*0x40000;d[1]=0xc0004000;
 }
 flip_at=2;desc_reads=0;assert(!rx_live(v) && v[4]==13 && v[5]==13 && v[6]==8 && v[7]==12);
 regs[TDMA_RX_CRX_IDX_X(1)/4]=51;
 flip_at=100;desc_reads=0;assert(!rx_live(v) && v[4]==15 && v[5]==14);
 flip_at=200;desc_reads=0;assert(rx_live(v)==-EAGAIN);
 regs[TDMA_GLO_CFG0/4]=RX_DMA_EN;flip_at=0;
 for(unsigned i=0;i<4;i++)regs[TDMA_RX_DRX_IDX_X(i)/4]=0;
 desc_reads=0;assert(!rx_live(v) && !desc_reads && !v[5]);
 assert(!rx_owner && !rx_active_generation);
 npu.size=sizeof memory;
 puts("PASS passive PSE masking, 208 pending heads, torn DDONE, stale/empty, moving consumer, DMA stop");
}
''')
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
  /* BPI-R4 readback, independent of driver constants. */
  const u32 bases[]={0x09818000,0x0981b640,0x0981ec80,0x098222c0};
  regs[TDMA_RX_BASE_X(i)/4]=bases[i];
  regs[TDMA_RX_MAX_CNT_X(i)/4]=52;
  regs[TDMA_RX_CRX_IDX_X(i)/4]=51;
 }
 for(unsigned i=0;i<4;i++){
  u32 *idx=&regs[TDMA_RX_DRX_IDX_X(i)/4];
  *idx=52;
  assert(rx_open(NULL,&f)==-EOPNOTSUPP);
  *idx=0;
 }
 struct mtk_tdma_rx_cursor cursor;
 assert(!mtk_npu_tdma_rx_layout(NULL));
 reset_at=reads+6;
 assert(!mtk_npu_tdma_rx_layout(&cursor));
 regs[TDMA_RX_MAX_CNT_X(0)/4]=52;
 assert(mtk_npu_tdma_rx_layout(&cursor));
 struct copy_dev copy={regs};
 assert(!copy_layout(&copy));
 u32 dedicated[256]={0};
 copy.tdma=dedicated;
 dedicated[TDMA_TX_BASE_0/4]=0x09814000;
 dedicated[TDMA_TX_MAX_CNT_0/4]=256;
 for(unsigned i=0;i<4;i++){
  dedicated[TDMA_RX_BASE_X(i)/4]=0x09810000+i*0x400;
  dedicated[TDMA_RX_MAX_CNT_X(i)/4]=32;
  dedicated[TDMA_RX_CRX_IDX_X(i)/4]=31;
 }
 assert(copy_layout(&copy));
 for(unsigned ring=0;ring<=4;ring++){
  unsigned offset=ring==4 ? 0 : TDMA_RX_BASE_X(ring)/4;
  for(unsigned j=0;j<4;j++){
   u32 save=dedicated[offset+j];
   dedicated[offset+j]=~0u;
   assert(!copy_layout(&copy));
   dedicated[offset+j]=save;
  }
 }
 puts("PASS TDMA reset, conflicting ownership and 20 invalid registers");
 test_live();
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
 u32 detail[57]={[56]=0xabcdef01};
 unsigned long detailarg=(unsigned long)detail;
 assert(RX_TRAIN_RINGS==0x80e0527b && _IOC_SIZE(RX_TRAIN_RINGS)==56*sizeof(u32));
 assert(rx_progress_ioctl(&f,RX_TRAIN_RINGS,detailarg)==-ENODATA);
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
 assert(!rx_progress_ioctl(&f,RX_TRAIN_RINGS,detailarg));
 assert(detail[0]==1 && detail[1]==rx_generation && detail[2]==req[0] && detail[3]==req[2]);
 assert(detail[11]==1 && detail[12]==92 && detail[13]==1 && detail[15]==1);
 for(unsigned i=20;i<56;i++)assert(!detail[i]);
 assert(!rx_open(NULL,&f) && !memory[RX_CONTROL/4+4]);
 assert(rx_progress_ioctl(&f,RX_TRAIN_RINGS,detailarg)==-ENODATA);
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
 /* The joint ABI never degrades to legacy counters. Distinct
  * slots with the same visible address across rings count once. */
 u32 joint[52];
 unsigned long key=(unsigned long)joint;
 assert(RX_JOINT_SET==0x40c8527e && RX_JOINT_GET==0x80d0527f);
 assert(rx_progress_ioctl(&f,RX_JOINT_GET,key)==-ENODATA);
 for(unsigned k=0;k<=12;k++) {
  now+=6*NSEC_PER_SEC;
  assert(!rx_open(NULL,&f));
  s.buf[0]=0;
  assert(rx_progress_ioctl(&f,RX_JOINT_GET,key)==-ENODATA);
  bank[1]=95000;
  assert(rx_progress_ioctl(&f,RX_JOINT_SET,bankarg)==-EINVAL);
  bank[1]=5000;
  assert(!rx_progress_ioctl(&f,RX_JOINT_SET,bankarg));
  assert(rx_progress_ioctl(&f,RX_TRAIN_SET,set)==-ENODATA);
  assert(memory[RX_CONTROL/4+5]==~rx_generation);
  rx_cx_batches=17;
  for(unsigned i=0;i<4;i++){
   sample[i]=(struct rx_sample){.generation=rx_generation,.end=~rx_generation,
    .attempts=4,.candidates=4,.frames=4,.bytes=256,.peak_pending=4,.wdma=4,
    .from_wdma=2,.to_wdma=3,.both=1,.wifi_bytes=256,.ipv4=1,.wifi_ipv4=1,
    .tcp=1,.copied_bytes=256,.directions=1+(2U<<10)+(1U<<20)};
   struct rx_hits *v=(void*)(memory+RX_CONTROL/4+(RX_HITS_LINE+i)*32);
   *v=(struct rx_hits){.generation=rx_generation,.end=~rx_generation,
     .total=(4U<<20)+256,.egress=(3U<<20)+192};
   v->frames[i+1]=1;v->bytes[i+1]=64;
   v->dest[0]=(struct rx_dest){0x44332202,0x6655,(1U<<20)+64};
   v->dest[1]=(struct rx_dest){2,i,(1U<<20)+64};
   if(i==3){
    if(k==1)v->generation--;
    if(k==2)v->end=0;
    if(k==3)v->total++;
    if(k==4)v->egress+=1U<<20;
    if(k==5)v->dest[1].mac|=1;
    if(k==6)v->dest[1]=v->dest[0];
    if(k==7)v->dest[0].volume++;
    if(k==7)v->egress=(3U<<20)+144;
    if(k==8)v->dest[0].tail=65536;
    if(k==9)v->dest[0].volume=0;
    if(k==10)v->dest[0]=(struct rx_dest){};
    if(k==11)v->dest[0].volume=UINT32_MAX;
    if(k==12)v->dest[0].mac=v->dest[0].tail=0;
   }
  }
  assert(rx_show(&s,NULL)==(k?-ENODATA:0));
  assert(rx_progress_ioctl(&f,RX_JOINT_GET,key)==(k?-ENODATA:0));
  if(k)continue;
  assert(joint[0]==rx_generation && joint[1]==1024 && joint[27]==17);
  assert(joint[40]==256);
  for(unsigned i=0;i<4;i++){
   assert(joint[28+i*3]==(4U<<20)+256 && joint[29+i*3]==(3U<<20)+192);
   assert(joint[30+i*3]==(2U<<20)+128 && joint[41+i]==64);
  }
  for(unsigned i=45;i<52;i++)assert(!joint[i]);
  assert(!rx_progress_ioctl(&f,RX_RULES_GET,totals)&&!memcmp(total,joint,sizeof(total)));
  assert(rx_progress_ioctl(&other,RX_JOINT_GET,key)==-ENODATA);
  assert(rx_progress_ioctl(&f,RX_TRAIN_GET,get)==-ENODATA);
  admin=0;assert(rx_progress_ioctl(&f,RX_JOINT_GET,key)==-EPERM);admin=1;
  now+=6*NSEC_PER_SEC;
  assert(rx_progress_ioctl(&f,RX_JOINT_GET,key)==-ENODATA);
 }
 puts("PASS joint seal and private cross-ring destinations, bounds, corruption, owner and age");
 /* A pre-arm unicast and a group frame cannot count as full copies.
  * A new open preserves the previous seal until it closes. */
 u32 live[24];
 for(unsigned bad=0;bad<4;bad++){
  now+=2*NSEC_PER_SEC;
  assert(!rx_open(NULL,&f));
  assert(!rx_progress_ioctl(&f,RX_UNICAST_SET,bankarg));
  *sample=(struct rx_sample){.generation=rx_generation,.end=~rx_generation,
    .attempts=4,.candidates=3,.frames=3,.bytes=192,.peak_pending=3,.wdma=3,
    .from_wdma=3,.wifi_bytes=192,.copied_bytes=64,.directions=1,.partial=1,
    .classes=1+(1<<10)+(1<<20)};
  if(bad==1)sample->classes+=1<<10;
  if(bad==2)sample->classes-=1<<20;
  if(bad==3)sample->classes+=3;
  s.buf[0]=0;
  assert(rx_show(&s,NULL)==(bad?-ENODATA:0));
  assert(!rx_live(live));
  if(!bad){
   assert(strstr(s.buf,"0 4 3 192 1 3 "));
   assert(live[16]==rx_generation && live[17]==4 && live[18]==3 && live[19]==3);
   assert(live[20]==1 && live[21]==1 && live[22]==1 && live[23]==1);
   now+=NSEC_PER_SEC;
   assert(!rx_open(NULL,&f) && !rx_live(live));
   assert(live[3]==rx_generation && live[16]+1==rx_generation && live[22]==1);
   rx_stop();
  }else assert(!live[16] && !live[22]);
 }
 /* Cursor equality after wrap, firmware retirement gap, arrival
  * missed on close, and idle ring with a pending head. */
 now+=2*NSEC_PER_SEC;
 for(unsigned i=0;i<4;i++){
  regs[TDMA_RX_CRX_IDX_X(i)/4]=50;
  regs[TDMA_RX_DRX_IDX_X(i)/4]=i==3?0:51;
 }
 assert(!rx_open(NULL,&f));
 assert(!rx_progress_ioctl(&f,RX_UNICAST_SET,bankarg));
 for(unsigned i=0;i<3;i++){
  sample[i]=(struct rx_sample){.generation=rx_generation,.end=~rx_generation,
    .attempts=2,.candidates=2,.frames=2,.bytes=128,.peak_pending=2,.wdma=2,
    .from_wdma=2,.wifi_bytes=128,.copied_bytes=128,.directions=2,
    .classes=i==1?BIT(31):0};
  regs[TDMA_RX_DRX_IDX_X(i)/4]=i==2?2:1;
 }
 s.buf[0]=0;
 assert(!rx_show(&s,NULL) && !rx_live(live) && live[22]==6 && live[23]==14);
 assert(!rx_progress_ioctl(&f,RX_UNICAST_GET,totals) && total[5]==2 && !total[6]);
 assert(rx_progress_ioctl(&f,RX_TRAIN_RINGS,detailarg)==-ENODATA);
 now+=5*NSEC_PER_SEC+1;
 assert(!rx_live(live) && !live[16] && !live[22]);
 /* Train v1 is one immutable seal. Distinguish observed gaps from
  * unobserved rings and keep the normal unicast pre-arm rule separate. */
 for(unsigned i=0;i<4;i++){
  regs[TDMA_RX_CRX_IDX_X(i)/4]=51;
  regs[TDMA_RX_DRX_IDX_X(i)/4]=0;
 }
 assert(!rx_open(NULL,&f));
 assert(!rx_progress_ioctl(&f,RX_TRAIN_SET,set));
 assert(rx_progress_ioctl(&f,RX_TRAIN_RINGS,detailarg)==-ENODATA);
 rx_cx_batches=17;
 sample[0]=(struct rx_sample){.generation=rx_generation,.end=~rx_generation,
   .attempts=5,.candidates=4,.frames=4,.bytes=256,.peak_pending=4,.wdma=4,
   .wifi_bytes=256,.from_wdma=3,.to_wdma=2,.both=1,.marks=(1U<<16)|4,
   .copies=(3U<<20)|192,.upstream=1,.downstream=2,.peer=4,.rejected=1,.partial=1};
 for(unsigned i=1;i<4;i++){
  sample[i]=(struct rx_sample){.generation=rx_generation,.end=~rx_generation,
    .attempts=1,.candidates=1,.frames=1,.bytes=64,.peak_pending=1,.wdma=1,
    .wifi_bytes=64,.from_wdma=1,.marks=1,.copies=(1U<<20)|64,
    .upstream=BIT(i+2),.classes=i==1?BIT(31):i==3?BIT(20):0};
 }
 regs[TDMA_RX_CRX_IDX_X(1)/4]=0;
 regs[TDMA_RX_CRX_IDX_X(3)/4]=0;
 for(unsigned i=0;i<4;i++)regs[TDMA_RX_DRX_IDX_X(i)/4]=i==0?4:i==2?2:1;
 s.buf[0]=0;
 assert(!rx_show(&s,NULL));
 before=reads;
 now+=123*NSEC_PER_MSEC+999999;
 rx_cx_batches=0;
 sample[1].marks=0;
 regs[TDMA_RX_DRX_IDX_X(1)/4]=0;
 u32 expected[56]={
  1,rx_generation,req[0],0,123,17,10,15,
  5,4,4,3,192,4,1,1,2,4,1,1,
  1,1,1,1,64,1,0,8,0,0,0,1,
  1,1,1,1,64,1,0,16,0,0,0,1,
  1,1,1,1,64,1,0,32,0,0,0,0
 };
 assert(!rx_progress_ioctl(&f,RX_TRAIN_RINGS,detailarg));
 assert(!memcmp(detail,expected,sizeof(expected)) && detail[56]==0xabcdef01);
 assert(rx_progress_ioctl(&f,RX_TRAIN_RINGS,0)==-EFAULT);
 assert(rx_progress_ioctl(&f,_IOR('R',0x7b,__u32[55]),detailarg)==-ENOTTY);
 other.private_data=&s;
 assert(rx_progress_ioctl(&other,RX_TRAIN_RINGS,detailarg)==-ENODATA);
 s.private=(void *)(unsigned long)(rx_generation-1);
 assert(rx_progress_ioctl(&f,RX_TRAIN_RINGS,detailarg)==-ENODATA);
 s.private=(void *)(unsigned long)rx_generation;
 admin=0; assert(rx_progress_ioctl(&f,RX_TRAIN_RINGS,detailarg)==-EPERM); admin=1;
 ready=0; assert(rx_progress_ioctl(&f,RX_TRAIN_RINGS,detailarg)==-ENODATA); ready=1;
 alive=0; assert(rx_progress_ioctl(&f,RX_TRAIN_RINGS,detailarg)==-ENODATA); alive=1;
 now=rx_end_ns+5*NSEC_PER_SEC-1;
 assert(!rx_progress_ioctl(&f,RX_TRAIN_RINGS,detailarg) && detail[4]==4999);
 now++;
 assert(rx_progress_ioctl(&f,RX_TRAIN_RINGS,detailarg)==-ENODATA);
 assert(!rx_progress_ioctl(&f,RX_TRAIN_COPIES,get) && reply[2]==7 && reply[3]==1);
 assert(reply[7]==6 && reply[8]==384 && reads==before);
 assert(!rx_open(NULL,&f) && !rx_progress_ioctl(&f,RX_TRAIN_SET,set));
 rx_stop();
 assert(rx_progress_ioctl(&f,RX_TRAIN_RINGS,detailarg)==-ENODATA);
 puts("PASS train rings v1, frozen rows, ASM, gap detection, FD, generation, reset and strict 5s limit");
 puts("PASS sealed unicast partitions, QDMA compatibility and stale generation");
 puts("PASS 4-ring rule distribution, stale seal, count/size mismatch, legacy ABI and masks");
 puts("PASS isolated ASM source, unicast ABI isolation and selector reset");
 puts("PASS train limits, FD, deadline, generation, load, duplicate bits across rings and malformed masks");
 puts("PASS 4 RX rings, concurrent reader, silent hook, single completion, stale/partial windows");
}
'''
code = (stub + (root / 'inc/npu/mirror-abi.h').read_text() + section(header, '/* TDMA */', 'bool mtk_npu_tdma_rx_layout') +
        'struct copy_dev {void *tdma;};' +
        section((root / 'unicast.c').read_text(), 'static bool copy_rings(', '/* Even the one-shot test') +
        section(tdma, 'bool mtk_npu_tdma_rx_layout', 'static int tdma_trm_hw_dump') +
        section(mirror, '#define RX_CONTROL', '/* Never wait for the watchdog') +
        section(mirror, 'static bool rx_collect(', 'static const struct proc_ops rx_ops') + live + tests)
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

observe = reader['observe']


def report(rows):
    stream = iter(rows)

    def poll():
        row = next(stream)
        if row is None:
            raise BlockingIOError(errno.EAGAIN, 'DMA changed')
        return struct.pack('=24I', *row)
    result = []
    observe(poll, result.append, len(rows), 0)
    return result


empty = [1, 0, 0, 0, 15, 0, 0, 0] + [51]*4 + [0]*12
busy = empty.copy()
busy[2:8] = [53, 14, 15, 7, 3, 6]
busy[12:16] = [1, 2, 51, 0]
busy[16:] = [13, 7, 6, 5, 1, 1, 3, 0]
window, result = report([empty, busy, busy, busy, empty])
assert window['pre_arm'] == 1 and window['copies'] == 3 and window['group'] == 1
assert result['samples'] == 5 and not result['crx_changed_mask']
assert result['from_wdma_mask'] == 3 and result['to_wdma_mask'] == 6
assert result['completed_head_mask'] == 7 and result['drx_changed_mask'] == 7
assert result['peak_pending'] == [1, 2, 51, 0]
assert result['wdma_src_only_mask'] == 1 and result['wdma_dst_only_mask'] == 4
assert result['wdma_both_mask'] == 2
# Same ring, distinct descriptors. Combining source/destination over time
# must not turn separate ingress and egress observations into a peer head.
up, down = busy.copy(), busy.copy()
up[5:8] = [1, 1, 0]
down[5:8] = [1, 0, 1]
down[8], down[12] = 0, 2
for rows in ([up, down], [up, None, down], [down, up, up]):
    win, obs = report(rows)
    assert obs['from_wdma_mask'] == obs['to_wdma_mask'] == 1
    assert obs['wdma_src_only_mask'] == obs['wdma_dst_only_mask'] == 1
    assert obs['wdma_both_mask'] == 0 and win['copies'] == 3
assert report([empty])[0]['wdma_both_mask'] == 0
print('PASS WDMA endpoints per stable descriptor, direction changes and sealed totals')
assert report([empty, None, busy])[-1]['drx_changed_mask'] == 0
silent = empty.copy()
silent[16] = 4
assert report([silent])[0]['copies'] is None
for field, value in [(0, 2), (2, 4096), (3, 13), (4, 14), (5, 1), (6, 8), (9, 52),
                     (12, 0), (15, 52), (16, 0), (17, 0), (18, 8), (21, 0), (23, 16)]:
    bad = busy.copy()
    bad[field] = value
    try:
        report([empty, bad])
    except ValueError:
        continue
    raise AssertionError((field, value))
print('PASS live reader, gaps, no duplicate sealed windows, idle, reset and 13 malformed reports')

# Only an unknown ioctl authorizes trying the old ABI.
def negotiate(*events):
    calls = []
    stream = iter(events)

    def ioctl(fd, cmd, payload):
        assert fd == 17 and payload == bytes(96)
        calls.append(cmd)
        event = next(stream)
        if event:
            raise OSError(event, 'simulated')
        return payload
    return reader['live_reader'](ioctl, 17), calls


checked, legacy = 0x80605282, 0x80605275
read, calls = negotiate(errno.ENOTTY, 0, 0)
assert read() == read() == bytes(96) and calls == [checked, legacy, legacy]
for failure, text in [(errno.ENODEV, 'runtime'), (errno.EOPNOTSUPP, 'firmware'),
                      (errno.ERANGE, 'mapping'), (errno.EPROTO, 'layout'), (errno.EIO, 'NETSYS'),
                      (errno.ENOTTY, 'legacy driver')]:
    read, calls = negotiate(failure, errno.EOPNOTSUPP)
    try:
        read()
    except ValueError as exc:
        assert text in str(exc)
    else:
        raise AssertionError(failure)
    assert calls == ([checked, legacy] if failure == errno.ENOTTY else [checked])
for failure in (errno.EPERM, errno.EAGAIN, errno.EFAULT):
    read, calls = negotiate(failure)
    try:
        read()
    except OSError as exc:
        assert exc.errno == failure and calls == [checked]
    else:
        raise AssertionError(failure)
print('PASS checked RX reader, legacy fallback, permission, retry and copy errors')
