#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the actual exclusive startup and IRQ callback with synthetic MMIO."""
from pathlib import Path
import subprocess,tempfile
root=Path(__file__).resolve().parents[1]
mcu=(root/'src/inc/npu/mcu.h').read_text()
mbox=(root/'src/inc/npu/mbox.h').read_text()
src=(root/'src/unicast.c').read_text()
tdma=(root/'src/inc/npu/tdma.h').read_text()
def section(s,a,b):
 return s[s.index(a):s.index(b,s.index(a))]
preamble=r'''
#include <stdint.h>
#include <stdbool.h>
#include <assert.h>
#include <string.h>
#include <stdio.h>
#include <errno.h>
typedef uint32_t u32;
typedef unsigned irqreturn_t;
#define __iomem
#define U32_MAX UINT32_MAX
#define IRQF_NO_AUTOEN 1024
#define IRQ_HANDLED 1
#define IRQ_NONE 0
#define BIT(i) (1u<<(i))
#define CORE_OFFLOAD_NUM 4
#define CORE_MGMT 4
#define CORE_NPU_NUM 5
#define CORE_NPU_MASK 31
#define MCU_CMD_TYPE_INIT_DONE 1
#define WRITE_ONCE(a,b) ((a)=(b))
#define READ_ONCE(a) (a)
#define IS_ALIGNED(x,y) (!( (x)&((y)-1)))
#define GFP_KERNEL 0
#define dev_name(d) "npu"
#define SZ_128K 131072
#define set_bit(a,b) (*(b)|=BIT(a))
#define test_bit(a,b) (!!(*(b)&BIT(a)))
#define test_and_set_bit(a,b) (!!(__atomic_fetch_or((b),BIT(a),__ATOMIC_SEQ_CST)&BIT(a)))
#define complete(p) (++*(p))
#define dma_wmb() ((void)0)
#define readl_poll_timeout(p,v,test,delay,time) ((v)=readl(p),(test)?0:-ETIMEDOUT)
#define read_poll_timeout(fn,v,test,delay,time,wait,a) ((v)=fn(a),(test)?0:-ETIMEDOUT)
#define ARRAY_SIZE(a) (sizeof(a)/sizeof((a)[0]))
#define reinit_completion(p) (*(p)=0)
#define msecs_to_jiffies(n) (n)
#define wait_for_completion_timeout(p,n) (*(p)!=0)
static const u32 mgmt_code[]={0x77777777,0x44444444},offload_code[]={1,2,3};
#define SHADOW_ARM 0x57445302
static bool loopback=true,shadow,shadow_stall;
static unsigned char bank[192];
static u32 token,td[256],dram[2][32768],regs[0x900000/4];
struct platform_device {int id;};
struct copy_dev {void *base,*tdma,*dev,*mem[2],*observer; u32 dma[2],result,want,wdt,irq,start_id;
 unsigned long booting,init; bool owned,failed,armed,live; int response;};
static unsigned writes,early,requests,started,on,events,failpoint,called,enable_count,trigger,bad_init;
static struct copy_dev *cur;
#define R(a) regs[(a)/4]
#define SLOT(i) ((i)==CORE_MGMT?NPU_TOP_CM_TO_AP_CMD_SET:NPU_CLUST0_CX_TO_AP_CMD_SET(i))
static u32 get_random_u32(void){return UINT32_MAX;}
static u32 readl(void *p){return *(u32*)p;}
static unsigned mode, sent;
static void start_core(unsigned i);
static void process_command(void);
static void writel(u32 n,void *p){
 uintptr_t off=(uintptr_t)p-(uintptr_t)regs;
 assert(off<sizeof(regs) && !(off&3));
 writes++; if(!cur->owned)early++;
 if(off==NPU_TOP_AP_TO_CM_CMD_CLR){R(off-4)&=~n;return;}
 for(unsigned i=0;i<5;i++)if(off==SLOT(i)+4){R(off-4)&=~n;return;}
 R(off)=n;
 if(off==TOP_CORE_NPU_CTRL && !n) start_core(CORE_MGMT);
 for(unsigned i=0;i<4;i++)if(off==CLUST_CORE_NPU_CTRL(i) && !n)start_core(i);
 if(off==NPU_TOP_AP_TO_CM_CMD_SET && n)process_command();
}
static void *dma_alloc_coherent(void *dev,unsigned size,u32 *dma,unsigned flags){
 assert(called<2); *dma=0x50000000+0x40000*called;
 return dram[called++];
}
static int platform_get_irq_byname(struct platform_device *pdev,const char *name){
 return *name=='m'?6:7;
}
static irqreturn_t event(int,void *);
static void irq(unsigned i){
 if(on&BIT(i)){events++;event(i,cur);}
}
static void inject(void){
 switch(trigger){
 case 0:break;
 case 1:R(SLOT(0))=1;R(SLOT(0)+12)=1;irq(6);break;
 case 2:R(SLOT(4))=1;R(SLOT(4)+12)=0x400;irq(6);break;
 case 3:R(WDT_STATUS)=1;irq(7);break;
 case 4:R(NPU_TOP_AP_TO_CM_CMD_SET)=1;break;
 case 5:td[TDMA_RX_MAX_CNT_X(3)/4]=52;td[TDMA_RX_BASE_X(3)/4]=0x098216f0;break;
 case 6:td[TDMA_GLO_CFG0/4]=RX_DMA_EN;break;
 case 7:R(HP_START(2))=1;break;
 case 8:td[TDMA_TX_BASE_0/4]=0x09830000;break;
 case 9:R(SLOT(2))=0xffffffff;irq(6);break;
 case 10:R(SLOT(4))=1;R(SLOT(4)+12)=0;irq(6);break;
 case 11:R(NPU_CLUST0_AP_TO_CX_CMD_SET(3))=1;break;
 case 12:R(WDT_STATUS)=0x20;irq(7);break;
 case 13:td[TDMA_RX_MAX_CNT_X(2)/4]=UINT32_MAX;break;
 case 14:td[TDMA_TX_MAX_CNT_0/4]=UINT32_MAX;break;
 default:assert(0);
 }
}
static int devm_request_irq(void *dev,unsigned irqnum,irqreturn_t (*cb)(int,void*),unsigned flags,const char *name,void *c){
 assert(c==cur && cb==event && irqnum==6+requests);
 requests++;
 if(requests==failpoint)return -EBUSY;
 if(!(flags&IRQF_NO_AUTOEN))on|=BIT(irqnum);
 if(requests==2 && !failpoint)inject();
 return 0;
}
static void disable_irq_nosync(unsigned i){
 assert(on&BIT(i)); on&=~BIT(i);
}
static void enable_irq(unsigned irqnum){
 assert(!cur->owned && requests==2 && !(on&BIT(irqnum)));
 on|=BIT(irqnum); enable_count++;
 bool pending=irqnum==7?R(WDT_STATUS)!=0:false;
 if(irqnum==6)for(unsigned i=0;i<5;i++)pending|=!!R(SLOT(i));
 assert(event(irqnum,cur)==(pending?IRQ_HANDLED:IRQ_NONE));
 if(failpoint==4 && irqnum==7)inject();
 if(failpoint==5 && irqnum==6)inject();
}
static void start_core(unsigned i){
 struct copy_dev *c=cur;
 assert(test_bit(i,&c->booting));
 assert(R(i==4?TOP_CORE_M_ITCM+4:CLUST_CORE_X_ITCM(i)+8)==(i==4?0x44444444:3));
 assert(R(i==4?TOP_CORE_M_RESET_VECTOR:CLUST_CORE_X_RESET_VECTOR(i))==0x40020000);
 assert(c->owned && (on&(BIT(6)|BIT(7)))==(BIT(6)|BIT(7)));
 started++;
 R(SLOT(i))=1; R(SLOT(i)+12)=1; R(SLOT(i)+16)=i;
 if(bad_init==1 && i==2)R(SLOT(i)+16)=1;
 irq(6);
 if(bad_init==2 && i==2){R(SLOT(i))=1;irq(6);}
 if(bad_init==3 && i==0){R(SLOT(4))=1;R(SLOT(4)+12)=0x400;irq(6);}
}
static void reply(u32 msg,u32 val){
 assert(!R(SLOT(4)));R(SLOT(4))=1;
 R(NPU_TOP_CM_TO_AP_MSG_N(1))=msg;R(NPU_TOP_CM_TO_AP_MSG_N(2))=val;
 irq(6);
}
static void process_command(void){
 u32 id=R(NPU_TOP_AP_TO_CM_MSG_N(1)),arg=R(NPU_TOP_AP_TO_CM_MSG_N(2));
 assert(cur->init==31 && !cur->response && cur->want==0x300+id);
 assert(!R(NPU_TOP_AP_TO_CM_MSG_N(0)));
 if(sent<2)assert(id==0x1c && arg==(cur->dma[sent]|sent));
 if(sent==2)assert(id==0x16 && arg==ABI);
 sent++;R(NPU_TOP_AP_TO_CM_CMD_SET)=0;
 if(mode==1)return; /* dropped response */
 if(mode==2)reply(0x400,0);
 if(mode==3)reply(0x400,1);
 if(mode==4)reply(0x400,0);
 if(mode==5)reply(0x300+(id^1),0);
 if(mode==6)reply(0x401,1);
 if(mode==7)reply(0x300+id,0);
 if((id==0x20||id==0x24)&&mode!=3)reply(0x400,0);
 reply(0x300+id,mode==8?0x10:mode==9?3:0);
}
static bool copy_confirmed(struct copy_dev *c);
static int loop_once(struct copy_dev*c){assert(c->armed && !c->failed && c->init==31 && c->start_id==0x7fffffff);
 assert(c->start_id==R(START_ID) && !R(DMA_OWNER) && !copy_confirmed(c));return 0;}
static int wdma_shadow_start(void**p,void*d,void*b,bool test){return -EIO;}
static int wdma_shadow_monitor(void*p){return -EIO;}
'''
tests=r'''
static void setup(struct copy_dev *c){
 *c=(struct copy_dev){.base=regs,.tdma=td};cur=c;
 memset(td,0,sizeof(td));
 for(unsigned i=0;i<5;i++)memset(regs+SLOT(i)/4,0,24);
 mode=sent=0;
 R(NPU_CLUST0_AP_TO_CX_CMD_SET(3))=0;
 R(NPU_TOP_AP_TO_CM_CMD_SET)=R(WDT_STATUS)=R(HP_START(2))=0;
 writes=early=requests=started=on=events=failpoint=trigger=called=enable_count=bad_init=0;
}
int main(void){
 struct platform_device p={};struct copy_dev c;
 unsigned bad=0;
 for(unsigned when=0;when<4;when++)for(unsigned i=1;i<=14;i++){
  setup(&c); trigger=i;
  if(!when){inject();trigger=0;failpoint=3;}else if(when>=2)failpoint=when+2;
  int ret=startup(&c,&p);
  if(ret!=-EBUSY || writes || started || c.owned || c.live || c.init ||
     (when==0 && (called || requests)) || (when<2 && (on || events)) ||
     (events && (!c.failed || early))){
   printf("MISMATCH time=%u case=%u ret=%d writes=%u early=%u boots=%u owned=%u irq=%u live=%u\n",when,i,ret,writes,early,started,c.owned,events,c.live);
   bad++;
  }
 }
 for(unsigned i=1;i<=2;i++){
  setup(&c);failpoint=i;
  if(startup(&c,&p)!=-EBUSY||writes||started||on||c.owned)bad++;
 }
 for(unsigned i=0;i<2;i++){
  setup(&c);
  if(i){
   td[TDMA_TX_BASE_0/4]=0x09814000;td[TDMA_TX_MAX_CNT_0/4]=256;
   for(unsigned q=0;q<4;q++){
    td[TDMA_RX_BASE_X(q)/4]=0x09810000+q*1024;td[TDMA_RX_MAX_CNT_X(q)/4]=32;
   }
  }
  assert(!startup(&c,&p) && c.owned && c.armed && !early && started==5 && c.init==31 && c.booting==31 && sent==3 && !c.live);
 }
 for(unsigned i=1;i<=3;i++){
  setup(&c);bad_init=i;
  if(!startup(&c,&p) || !c.failed || c.armed)bad++;
 }
 /* Exercise the real command completion and late IRQ paths. */
 for(unsigned i=0;i<=9;i++){
  setup(&c);assert(!startup(&c,&p));
  mode=i;
  int ret=command(&c,i==3||i==4?0x20:0x22,0);
  assert(!c.want && sent==4);
  if(!i)assert(!ret && !c.failed);
  else if(i==8)assert(ret==-EAGAIN && !c.failed);
  else if(i==9)assert(ret==-EPROTO);
  else{
   assert(ret==(i==1?-ETIMEDOUT:-EIO) && c.failed);
   if(i==1){reply(0x322,0);assert(!c.response);}
   assert(command(&c,0x22,0)==-EIO && sent==4);
  }
 }
 for(unsigned i=0;i<2;++i){
  setup(&c);assert(!startup(&c,&p));
  assert(!command(&c,i?0x24:0x20,i?SHADOW_ARM:0) && c.live && !c.want);
  assert(!command(&c,0x21,0) && !c.failed);
  reply(0x321,0);assert(c.failed);
 }
 /* A stale interrupt must not clear, reset or acknowledge a foreign core. */
 for(unsigned i=0;i<5;i++){
  setup(&c);assert(!startup(&c,&p)); c.booting=31^BIT(i);
  unsigned before=writes;
  R(WDT_STATUS)=BIT(i);irq(7);
  assert(c.failed && writes==before && !(on&BIT(7)));
  R(SLOT(i))=1;irq(6);
  assert(writes==before && R(SLOT(i))==1 && !(on&BIT(6)));
  setup(&c);assert(!startup(&c,&p));before=writes;
  R(WDT_STATUS)=BIT(i);irq(7);
  assert(c.failed && writes==before+1 && R(WDT_MODE(i))==0x22000000);
 }
 printf("%s 56 retained/late states, 2 IRQ failures, 2 good boots, 3 bad INIT, 12 command cases, 10 core ownership cases, mismatches=%u\n",bad?"FAIL":"PASS",bad);
 return bad?1:0;
}
'''
code=(section(mcu,'#define TOP_CORE_BASE','#define MCU_ACT_ABNORMAL')+
      section(mbox,'#define MBOX_TOP_BASE','struct seq_file;')+
      section(tdma,'/* TDMA */','bool mtk_npu_tdma_rx_layout')+
      section(src,'#define ABI','extern int mtk_hnat_unicast_control'))
body=(section(src,'static irqreturn_t event(', 'static void withdraw(')+
      section(src,'static bool copy_rings(', 'static bool stop_channel(')+
      section(src,'static bool copy_available(', '/* Exclusive one-shot.')+
      section(src,'static int startup(', 'static void watch('))
with tempfile.TemporaryDirectory() as td:
 d=Path(td)
 (d/'check.c').write_text(preamble.replace('static bool loopback',code+'\nstatic bool loopback')+body+tests)
 subprocess.run(['gcc','-O2','-Wall','-Werror','-Wno-unused-variable','-Wno-unused-function','-fno-strict-aliasing','-fno-omit-frame-pointer','-fsanitize=address,undefined,bounds','-no-pie','-fno-sanitize-recover=all',d/'check.c','-o',d/'check'],check=True)
 subprocess.run([d/'check'],check=True)
