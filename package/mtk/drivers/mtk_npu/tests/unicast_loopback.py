#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay exclusive loopback validation with fake MMIO and coherent DMA."""
from pathlib import Path
import tempfile,subprocess
s=(Path(__file__).resolve().parents[1] / 'src/unicast.c').read_text()
assert 'module_param(loopback' not in s
assert 'if (loopback)' in s[s.index('ret = startup(c, pdev);'):s.index('ret = device_create_file(dev, &dev_attr_stats);')]
assert s.index('if (loopback)\n\t\treturn loop_once(c);')<s.index('command(c, 0x20, 0)')
h=(Path(__file__).resolve().parents[1] / 'src/inc/npu/tdma.h').read_text()
test=r"""
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <assert.h>
#include <errno.h>
#include <string.h>
typedef uint32_t u32;
typedef uint32_t __le32;
#define BIT(v) (1U<<(v))
#define test_bit(i,p) (!!(*(p) & BIT(i)))
#define __iomem
#define CORE_OFFLOAD_NUM 4
#define DRAM_SIZE (128*1024)
#define DM(i) (4*(i))
#define START_ID 0x388
#define DMA_OWNER 0x38c
#define LOOP_RECEIPT(i) (0x600 + (i)*64)
#define RX_SLOT_ZERO(i) (0x10000 + (i)*0x400)
#define U32_MAX UINT32_MAX
#define CORE_MGMT 4
#define CORE_NPU_NUM 5
#define TOP_CORE_NPU_CTRL 0x300
#define TOP_CORE_NPU_SW_RST 0x304
#define CLUST_CORE_NPU_CTRL(i) (0x310+8*(i))
#define CLUST_CORE_NPU_SW_RST(i) (0x314+8*(i))
#define HP_START(i) (0x340+4*(i))
#define dev_crit(dev,...) ((void)0)
#define readl_poll_timeout(p,v,test,delay,timeout) ((v)=readl(p),(test)?0:-ETIMEDOUT)
""" + h[h.index('/* TDMA */'):h.index('bool mtk_npu_tdma_rx_layout')] + s[s.index('#define ENABLED'):s.index('extern int mtk_hnat_unicast_control')] + r"""
#define READ_ONCE(v) (v)
#define le32_to_cpu(x) (x)
#define dma_rmb() ((void)0)
#define __ffs(x) __builtin_ctz(x)
#define is_power_of_2(x) ((x)&&!((x)&((x)-1)))
#define dev_info(dev,...) (logged++)
static u32 mode,logged,ring_id,nonce;
static u32 regs[0x11000/4],td[256],dram[2][DRAM_SIZE/4];
struct copy_dev { void *base,*tdma,*mem[2]; int live,idle,failed,fenced,owned,armed; unsigned long booting; u32 dma[2],start_id; };
static u32 get_random_u32(void){return nonce;}
static unsigned nwrites, resets, flip, cfg_reads;
static u32 sticky, stale, offsets[16];
static u32 readl(void*a){
 if(a==td+TDMA_GLO_CFG0/4 && ++cfg_reads==flip)return LB_MODE;
 return *(u32*)a;
}
static void writel(u32 v,void*a){
 if((uintptr_t)a>=(uintptr_t)td && (uintptr_t)a<(uintptr_t)(td+256)){
  u32 off=(u32)((char*)a-(char*)td);
  assert(nwrites<16);
  offsets[nwrites++]=off;
  if(stale==nwrites)td[TDMA_RX_MAX_CNT_X(2)/4]=52;
  if(off==sticky)return;
 }else{
  resets++;
 }
 *(u32*)a=v;
}
""" + s[s.index('static bool copy_rings('):s.index('static void release(')] + r"""
static void geometry(void){
 td[TDMA_TX_BASE_0/4]=0x09814000;
 td[TDMA_TX_MAX_CNT_0/4]=256;
 for(unsigned i=0;i<4;i++){
  td[TDMA_RX_BASE_X(i)/4]=0x09810000+0x400*i;
  td[TDMA_RX_MAX_CNT_X(i)/4]=32;
 }
}
static const u32 channels[]={TDMA_PREF_TX_CFG,TDMA_PREF_RX_CFG,TDMA_GLO_CFG0,
                             TDMA_WRBK_TX_CFG,TDMA_WRBK_RX_CFG};
static const u32 enable[]={PREF_EN,PREF_EN,ENABLED,WRBK_EN,WRBK_EN};
static const u32 busy[]={PREF_BUSY,PREF_BUSY,BUSY,WRBK_BUSY,WRBK_BUSY};
static void setup(bool run){
 memset(regs,0,sizeof(regs)); memset(td,0,sizeof(td)); geometry();
 nwrites=resets=cfg_reads=flip=stale=sticky=0;
 regs[START_ID/4]=regs[DMA_OWNER/4]=0x1234;
 for(unsigned i=0;i<5;i++)td[channels[i]/4]=BIT(11)|(run?enable[i]:0);
}
static void check_fence(void){
 struct copy_dev c={.base=regs,.tdma=td,.armed=1,.owned=1,.booting=31,.start_id=0x1234};
 for(unsigned mask=0;mask<32;mask++){
  setup(false); c.booting=mask;
  assert(fence(&c) && !nwrites && resets==2u*__builtin_popcount(mask));
  for(unsigned i=0;i<5;i++){
   unsigned ctrl=i==4?TOP_CORE_NPU_CTRL:CLUST_CORE_NPU_CTRL(i);
   unsigned rst=i==4?TOP_CORE_NPU_SW_RST:CLUST_CORE_NPU_SW_RST(i);
   assert(regs[ctrl/4]==!!(mask&BIT(i)) && regs[rst/4]==regs[ctrl/4]);
  }
 }
 setup(false);
 assert(copy_quiet(&c) && !copy_state(&c,true));
 assert(release_idle(&c) && !nwrites && resets==10);
 c.fenced=1;c.idle=1;
 assert(release_idle(&c) && !nwrites && resets==10);
 c.idle=0;assert(!release_idle(&c));c.idle=1;
 td[TDMA_RX_MAX_CNT_X(0)/4]=52;assert(!release_idle(&c));
 setup(true);assert(!release_idle(&c) && !resets && !nwrites);
 c.fenced=0;
 for(unsigned i=0;i<5;i++){
  u32 *reg=&td[channels[i]/4];
  setup(false);
  *reg=enable[i];assert(!copy_quiet(&c));
  *reg=busy[i];assert(!copy_quiet(&c));
  *reg=U32_MAX;assert(!copy_quiet(&c));
  setup(true);assert(copy_state(&c,true));
  *reg|=busy[i];assert(copy_state(&c,true));
  *reg=0;assert(!copy_state(&c,true));
  *reg=U32_MAX;assert(!copy_state(&c,true));
  assert(!fence(&c));
  for(unsigned j=0;j<nwrites;j++)assert(offsets[j]!=channels[i]);
  setup(true);sticky=channels[i];assert(!fence(&c) && nwrites==5);
  setup(true);*reg|=busy[i];assert(!fence(&c) && nwrites==5);
 }
 for(unsigned i=0;i<4;i++){
  setup(false);
  regs[HP_START(i)/4]=i%2?1:BIT(15);
  assert(!copy_quiet(&c) && !fence(&c));
  setup(true);
  td[TDMA_RX_MAX_CNT_X(i)/4]=52;
  assert(!copy_state(&c,true) && !fence(&c) && !nwrites);
 }
 for(unsigned scenario=0;scenario<5;scenario++){
  setup(true);
  if(scenario==0)regs[DMA_OWNER/4]=0;
  if(scenario==1)regs[DMA_OWNER/4]++;
  if(scenario==2)regs[START_ID/4]++;
  if(scenario==3)regs[DMA_OWNER/4]=regs[START_ID/4]=0xffffffffu;
  if(scenario==4)c.start_id=0;
  assert(!fence(&c) && !nwrites);
  c.start_id=0x1234;
 }
 setup(true);c.owned=0;assert(!fence(&c) && !resets && !nwrites);
 c.owned=1;c.armed=0;assert(!fence(&c) && !nwrites);c.armed=1;
 setup(true);stale=1;assert(!fence(&c) && nwrites==1);
 setup(true);flip=2;assert(!copy_state(&c,true));
 setup(false);flip=2;assert(!copy_quiet(&c));
 setup(false);td[TDMA_GLO_CFG0/4]|=LB_MODE;
 assert(!copy_quiet(&c));sticky=TDMA_GLO_CFG0;
 assert(!fence(&c) && nwrites==1);
 setup(true);td[TDMA_GLO_CFG0/4]|=LB_MODE;
 assert(!copy_state(&c,true) && fence(&c) && nwrites==6);
 for(unsigned i=0;i<5;i++){
  assert(offsets[i]==channels[i]);
  assert(td[channels[i]/4]==BIT(11));
 }
 assert(offsets[5]==TDMA_GLO_CFG0 && copy_quiet(&c));
 setup(true);td[TDMA_GLO_CFG0/4]|=LB_MODE;
 regs[HP_START(0)/4]=1;
 assert(!fence(&c) && (td[TDMA_GLO_CFG0/4]&LB_MODE));
 puts("PASS TDMA ownership, staged fence, sticky enable, HPDMA, LB_MODE and reset during teardown");
}
static int command(struct copy_dev*c, u32 cmd,u32 key){
 assert(cmd==0x23 && key && key==(nonce|1));
 if(mode==1)return -ETIMEDOUT;
 geometry();
 if(mode==45)td[TDMA_TX_MAX_CNT_0/4]=0;
 if(mode==11)flip=6; /* Lost hardware on final post-fence readback. */
 if(mode==12)c->failed=1;
 if(mode==58)td[TDMA_GLO_CFG0/4]=LB_MODE;
 if(mode==59)td[TDMA_WRBK_TX_CFG/4]=WRBK_EN;
 regs[73]=mode==2?key^1:key;regs[74]=BIT(ring_id);
 if(mode==3)regs[74]=0;
 if(mode==4)regs[74]=3;
 if(mode==5)regs[74]=16;
 if(mode==6)regs[74]=BIT(31);
 c->live=mode==7;
 td[TDMA_RX_DRX_IDX_X(ring_id)/4]=mode==8?0:mode==9?2:1;
 if(mode==10)td[TDMA_RX_DRX_IDX_X(ring_id^1)/4]=1;
 u32 *slot=dram[ring_id>>1]+(ring_id&1)*DRAM_SIZE/8;
 slot[0]=2;slot[1]=0x20100;slot[2]=0x02000000;slot[3]=0xb588;
 for(u32 i=4;i<32;i++)slot[i]=key^(4*i);
 if(mode>=13&&mode<45)slot[mode-13]^=0x100;
 td[2]=td[3]=1;
 for(unsigned i=0;i<4;i++){
  regs[LOOP_RECEIPT(i)/4]=i==ring_id?key:0;
  regs[RX_SLOT_ZERO(i)/4]=c->dma[i>>1]+(i&1)*DRAM_SIZE/2;
  regs[RX_SLOT_ZERO(i)/4+1]=i==ring_id?0xc0008000:0x60000;
 }
 if(mode==46)td[2]=0;
 if(mode==47)td[3]=0;
 if(mode==48)td[TDMA_GLO_CFG0/4]=BUSY;
 if(mode==49)td[TDMA_GLO_CFG0/4]=ENABLED;
 if(mode==50)regs[LOOP_RECEIPT(ring_id)/4]^=1;
 if(mode==51)regs[LOOP_RECEIPT(ring_id^1)/4]=key;
 if(mode==52)regs[RX_SLOT_ZERO(ring_id)/4]^=2048;
 if(mode==53)regs[RX_SLOT_ZERO(ring_id)/4+1]^=BIT(30);
 if(mode==54)regs[RX_SLOT_ZERO(ring_id)/4+1]^=BIT(31);
 if(mode==55)regs[RX_SLOT_ZERO(ring_id)/4+1]^=BIT(8);
 if(mode==56)regs[RX_SLOT_ZERO(ring_id^1)/4+1]|=BIT(31);
 if(mode==57)regs[RX_SLOT_ZERO(ring_id^1)/4]^=2048;
 return 0;
}
""" + s[s.index("static int loop_once("):s.index("static int startup(")]+r"""
int main(){
 check_fence();
 unsigned trials=0;
 for(unsigned n=0;n<3;n++)for(ring_id=0;ring_id<4;ring_id++)for(mode=0;mode<60;mode++){
  struct copy_dev d={.base=regs,.tdma=td,.dma={0x41000000,0x51000000},.mem={dram[0],dram[1]}};
  logged=0;nonce=n==0?0:n==1?0xffffffff:0x15439316;
  setup(false); d.owned=d.armed=1; d.booting=31; d.start_id=0x1234; memset(dram,0,sizeof(dram));
  int status=loop_once(&d);
  assert((!status)==(!mode)&&logged==(!mode));
  trials++;
 }
 printf("PASS %u host loopback cases, including zero RNG, stale nonce, wrong ring, DRX, DMA fence, every word damaged\n",trials);
}
"""
with tempfile.TemporaryDirectory() as td:
 f=Path(td)/'loop.c'
 f.write_text(test)
 subprocess.run(['gcc','-O1','-Wall','-Werror','-Wextra','-fsanitize=address,undefined','-no-pie',str(f),'-o',td+'/check'],check=True)
 subprocess.run([td+'/check'],check=True)
