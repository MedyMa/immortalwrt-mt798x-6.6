#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay exclusive loopback validation with fake MMIO and coherent DMA."""
from pathlib import Path
import tempfile,subprocess
s=(Path(__file__).resolve().parents[1] / 'src/unicast.c').read_text()
assert 'module_param(loopback' not in s
assert 'if (loopback)' in s[s.index('ret = startup(c, pdev);'):s.index('ret = device_create_file(dev, &dev_attr_stats);')]
assert s.index('if (loopback)\n\t\treturn loop_once(c);')<s.index('command(c, 0x20, 0)')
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
#define __iomem
#define CORE_OFFLOAD_NUM 4
#define DRAM_SIZE (128*1024)
#define DM(i) (4*(i))
#define LOOP_RECEIPT(i) (0x600 + (i)*64)
#define RX_SLOT_ZERO(i) (0x10000 + (i)*0x400)
#define TDMA_GLO_CFG0 0x204
#define TDMA_TX_CTX_IDX_0 8
#define TDMA_TX_DTX_IDX_0 12
#define ENABLED 5u
#define BUSY 10u
#define TDMA_RX_DRX_IDX_X(i) (0x10c+16*(i))
#define READ_ONCE(v) (v)
#define le32_to_cpu(x) (x)
#define dma_rmb() ((void)0)
#define __ffs(x) __builtin_ctz(x)
#define is_power_of_2(x) ((x)&&!((x)&((x)-1)))
#define dev_info(dev,...) (logged++)
static u32 mode,logged,ring_id,nonce;
static u32 regs[0x11000/4],td[256],dram[2][DRAM_SIZE/4];
struct copy_dev { void *base,*tdma,*mem[2]; int live,idle,failed,fenced; u32 dma[2]; };
static u32 get_random_u32(void){return nonce;}
static u32 readl(void*a){return *(u32*)a;}
static bool copy_layout(struct copy_dev *c){return c->tdma && mode!=45;}
static int fence(struct copy_dev *c){
 assert(!c->fenced);
 if(mode==12)c->failed=1;
 return mode!=11;
}
static int command(struct copy_dev*c, u32 cmd,u32 key){
 assert(cmd==0x23 && key && key==(nonce|1));
 if(mode==1)return -ETIMEDOUT;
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
 unsigned trials=0;
 for(unsigned n=0;n<3;n++)for(ring_id=0;ring_id<4;ring_id++)for(mode=0;mode<58;mode++){
  struct copy_dev d={.base=regs,.tdma=td,.dma={0x41000000,0x51000000},.mem={dram[0],dram[1]}};
  logged=0;nonce=n==0?0:n==1?0xffffffff:0x15439316;
  memset(td,0,sizeof(td));memset(dram,0,sizeof(dram));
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
