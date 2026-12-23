#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Run the real RX C loop with a checked, read-only register model.
Test bursts, CRX/DRX transitions and forced races between snapshot and commit.
"""
from pathlib import Path
import subprocess,tempfile,sys,re
src=Path(sys.argv[1]) if len(sys.argv)>1 else Path(__file__).resolve().parents[1]/"firmware/mirror/tdma.c"
code=src.read_text()
code=re.sub(r'^#define REG.*$', '#define REG(a) readword(a)',code,flags=re.M)
code=re.sub(r'__asm__ volatile\(.*?\);','(void)0;',code)
code=re.sub(r"^#define FENCE.*$", "#define FENCE() ((void)0)",code,flags=re.M)
code=code.replace('u32 n;','u32 n = tick;')
preamble=r'''
#include <stdint.h>
#include <assert.h>
#include <stdio.h>
#include <string.h>
static unsigned readword(unsigned);
static unsigned tick,*window;
'''
test=r'''
static unsigned fixture[400],length=64,stream,append,extra,from=8,to=5;
static unsigned h,drx,ring,reads,fault,branch,slots[52],copies[52];
static unsigned readword(unsigned a) {
 unsigned r=TDMA+0x100+16*ring, b=0x09818000u+0x3640*ring, p=0x09700200u+0x40000*ring;
 assert(!(a&3));
 if(a==TDMA+0x204)return fault==40 ? ~0u : fault==41 || (fault==42 && reads) ? 0x01000004u : 4;
 if(a==r && fault==43)return 0x09818000u+0x3250*ring;
 if(a==r)return b;
 if(a==r+4)return 52;
 if(a==r+8)return h+(fault==1&&reads!=0);
 if(a==r+12)return reads&&fault==2?52:drx;
 if(a>=b&&a<b+32*52){
  unsigned slot=(a-b)/32;
  assert(slots[slot]);
  switch((a-b)%32){
   case 0:return p+2048*slot+(fault==3&&reads!=0);
   case 4:return 0xc0000000+(length<<8)+(fault==4&&reads!=0?256:0);
   case 8:return (to+(fault==5&&reads!=0))<<8;
   case 16:return (from+(fault==6&&reads!=0))<<16;
  }
 }
 if(a>=p&&a<p+2048*52){
  unsigned slot=(a-p)/2048;
  assert(slots[slot]);
  reads++;
  if(fault==7)tick+=32000;
  if(fault==8)window[0]=0;
  unsigned pos=(a-p)%2048;
  if(stream){
   assert(pos<length);
   if(pos+4>=length && reads>4+branch){
    if(fault==12)tick+=32000;
    if(fault==13)window[0]=0;
    if(fault==14)window[3]=0;
    if(fault==15)window[5]=0;
    if(fault==16)h=0;
   }
   if(pos==12 && append && !copies[slot]++){
    drx=(drx+append)%52;append=extra;extra=0;
   }
   if(pos==60 && fault==9)window[4]^=1;
   if(pos==60 && fault==10)tick+=32000;
   if(pos==60 && fault==11)window[5]=0;
   /* Change just one L2 word on its second read, keeping DDONE stable. */
   if(fault>=20 && pos/4==fault-20 && reads>4+branch)return fixture[pos/4]^1;
   return fixture[pos/4];
  }
  assert(pos<=12+4*branch);
  if(!pos)copies[slot]++;
  if(pos<12)return 0x11223344;
  return pos<12+4*branch?0xa888:0x6666dd86;
 }
 assert(0);return 0;
}
/* Reference digest is byte-built, independent of the copy loop and
 * the padding word. Use a dirty tail so an unmasked read cannot pass. */
static unsigned reference(unsigned prior){
 const unsigned char *pkt=(const unsigned char *)fixture;
 unsigned digest=prior^length;
 for(unsigned i=0;i<length;i+=4){
  unsigned x=0;
  for(unsigned j=0;j<4 && i+j<length;j++)x|=(unsigned)pkt[i+j]<<(8*j);
  digest=((digest<<5)|(digest>>27))^x;
 }
 return digest;
}
static void copy_boundaries(unsigned *ctl){
 unsigned n=0,races=0;
 stream=1; from=8; to=5; append=extra=0; drx=1;
 memset(slots,0,sizeof slots); slots[0]=1;
 for(ring=0;ring<4;ring++)for(branch=0;branch<3;branch++){
  unsigned first=16+4*branch;
  for(unsigned i=0;i<400;i++)fixture[i]=0x9e3779b9u*(i+1)|0x01010101;
  fixture[0]=2;
  for(unsigned i=3;i<3+branch;i++)fixture[i]=0x04000081;
  fixture[3+branch]=0x00450008;
  for(length=first;length<=1600;length++){
   unsigned gen=101+length;
   unsigned last=(length-1)/4, saved=fixture[last];
   if(length&3)fixture[last]|=~0u<<(8*(length&3));
   struct stats *s=(void*)(ctl+32*(ring+1));
   for(fault=0;fault<=16;fault=fault?fault+1:12){
    unsigned prior=0xbadc0ffe;
    memset(ctl,0,32*24*sizeof(*ctl));
    ctl[0]=ctl[3]=gen; ctl[5]=~gen;
    s->generation=gen; s->digest=prior;
    reads=0; tick=~0u-100; h=51;
    observe_rx(ring,ctl,gen);
    for(unsigned j=5*32;j<13*32;j++)assert(!ctl[j]);
    if(fault){
     assert(!s->frames && s->partial && !s->copied_bytes && s->digest==prior);
     for(unsigned j=13*32;j<17*32;j++)assert(!ctl[j]);
     races++;
    }else{
     assert(s->frames==1 && !s->partial && s->copied_bytes==length);
     assert(s->digest==reference(prior));
     assert(reads==4+branch+(length+3)/4);
     unsigned saved_reads=reads;
     observe_rx(ring,ctl,gen);
     assert(reads==saved_reads && s->frames==1 && s->copied_bytes==length);
     n++;
    }
    if(!fault && length!=first && length!=1600 && (length&127)>1 && (length&127)<125)break;
   }
   fixture[last]=saved;
  }
 }
 printf("PASS %u complete copies, every length through 1600, 0-2 tags and 4 rings, %u late revocations\n",n,races);
}
int main(void){
 unsigned ctl[32*24],n=0;
 window=ctl;
 for(ring=0;ring<4;ring++)for(fault=40;fault<=43;fault++){
  if(fault==43 && !ring)continue;
  memset(ctl,0,sizeof ctl);
  h=51;drx=1;slots[0]=1;reads=0;ctl[0]=1;
  observe_rx(ring,ctl,1);
  struct stats *s=(struct stats *)(ctl+(ring+1)*32);
  assert(!s->frames && !s->candidates && s->rejected==1);
  if(fault!=42)assert(!reads);
 }
 puts("PASS reject loopback, late loopback, missing MMIO and stale ReBB ring base");
 for(ring=0;ring<4;ring++)for(branch=0;branch<3;branch++)
 for(h=0;h<52;h++)for(unsigned len=1;len<52;len++){
  unsigned orig=h;
  memset(ctl,0,sizeof ctl);
  memset(slots,0,sizeof slots);
  memset(copies,0,sizeof copies);
  drx=(h+len+1)%52;
  for(unsigned i=1;i<=len;i++)slots[(h+i)%52]=1;
  struct stats *s=(struct stats *)(ctl+(ring+1)*32);
  for(fault=1;fault<=6;fault++){
   ctl[0]=fault;reads=0;observe_rx(ring,ctl,fault);
   assert(!s->frames && s->attempts==1 && s->rejected==1);
   for(unsigned i=5*32;i<10*32;i++)assert(!ctl[i]);
  }
  if(len>1){
   for(fault=7;fault<=8;fault++){
    tick=~15u;ctl[0]=fault;reads=0;observe_rx(ring,ctl,fault);
    assert(s->frames==1 && s->seen==1 && s->partial==1 && s->attempts==1 && !s->rejected);
    for(unsigned j=5*32;j<10*32;j++)assert(!ctl[j]);
   }
  }
  /* Repeated wakeup after restriction: do not classify the first header twice. */
  fault=0;
  memset(copies,0,sizeof copies);
  if(len>1){
   ctl[0]=8;observe_rx(ring,ctl,8);
   assert(s->frames==len && s->partial==1 && s->attempts==len && !s->rejected);
   assert(copies[(h+1)%52]==0);
   memset(copies,0,sizeof copies);
  }
  for(unsigned i=0;i<len;i++){
   for(int repeat=0;repeat<2;repeat++){
    ctl[0]=9;observe_rx(ring,ctl,9);
    assert(s->frames==len && s->peak_pending==len && !s->partial && s->frames==s->from_wdma);
    assert(s->wifi_bytes==s->frames*64 && s->wifi_ipv6==s->frames && s->wifi_vlan==(branch? s->frames:0));
    assert(!s->rejected && s->attempts<=512);
    for(unsigned j=5*32;j<10*32;j++)assert(!ctl[j]);
   }
   h=(h+1)%52;
   assert(copies[h]==1);
   slots[h]=0;
  }
  ctl[0]=9;observe_rx(ring,ctl,9);
  assert(s->frames==len&&!s->seen);
  h=orig;
  n++;
 }
 /* Producer appends during processing. Only the next snapshot can claim
  * the new slots. Unchanged CRX with shorter occupancy is ambiguous. */
 branch=0;ring=0;h=49;drx=2;fault=0;
 memset(ctl,0,sizeof ctl);
 memset(copies,0,sizeof copies);
 for(unsigned i=0;i<52;i++)slots[i]=1;
 ctl[0]=10;
 struct stats *s=(struct stats *)(ctl+32);
 observe_rx(ring,ctl,10);
 assert(s->frames==4 && s->peak_pending==4 && s->seen==4);
 drx=5;observe_rx(ring,ctl,10);
 assert(s->frames==7 && s->peak_pending==7 && s->seen==7);
 h=51;drx=7;observe_rx(ring,ctl,10);
 assert(s->frames==9 && s->seen==7 && s->wifi_bytes==576);
 drx=3;observe_rx(ring,ctl,10);
 assert(s->frames==9 && s->partial==1 && s->rejected==1);
 for(unsigned i=0;i<52;i++)assert(copies[i]==(i<7||i>=50));
 /* One ordinary WDMA unicast during the train, then a group selector.
  * A selector swap or deadline at the final word must revoke the copy. */
 stream=1; h=51; drx=1;
 fixture[3]=0x00450800; fixture[4]=0x3200; fixture[5]=0x11000000;
 for(unsigned step=0;step<5;step++){
  unsigned gen=11+step;
  memset(ctl,0,sizeof ctl);
  ctl[0]=gen; ctl[2]=123456;
  fault=step==3?9:step==4?10:0;
  if(step==1)ctl[4]=0x0200000a;
  fixture[0]=step==2?1:2;
  observe_rx(0,ctl,gen);
  assert(!s->marks && !s->rejected && s->partial==(step>=3));
  assert(s->frames==(step<3) && s->copies==(step==0?((1U<<20)|64):0));
  for(unsigned j=5*32;j<13*32;j++)assert(!ctl[j]);
 }
 /* Every MAC/tag/EtherType word must still match during the copy. */
 for(branch=0;branch<3;++branch) {
  for(unsigned idx=0;idx<=3+branch;idx++) {
   memset(ctl,0,sizeof ctl);
   ctl[0]=ctl[3]=ctl[5]=85;
   memset(fixture,0,sizeof fixture);
   fixture[0]=2; fixture[3+branch]=0x00450008;
   for(unsigned i=3;i<3+branch;i++)fixture[i]=0x04000081;
   reads=0;fault=20+idx;
   observe_rx(0,ctl,85);
   assert(!s->frames && !s->copied_bytes && !s->directions && s->partial);
   for(unsigned j=5*32;j<17*32;j++)assert(!ctl[j]);
  }
 }
 puts("PASS changed L2 words, 0-2 tags, 15 cases");
 /* IPv4 UDP to 192.0.2.1:443, then IPv6 to 2001:db8::1:443.
  * Test non-octet masks, order, a port miss and a revoked bank. */
 for(unsigned step=0;step<10;step++){
  unsigned gen=16+step, v6=step>=5, mode=step%5;
  memset(ctl,0,sizeof ctl);
  ctl[0]=ctl[3]=ctl[5]=gen;
  unsigned *bank=ctl+17*32;
  unsigned char *pkt=(unsigned char *)fixture;
  memset(fixture,0,sizeof fixture);
  pkt[0]=2;pkt[12]=v6?0x86:8;pkt[13]=v6?0xdd:0;pkt[14]=v6?0x60:0x45;
  if(v6){
   pkt[19]=10; pkt[20]=17;pkt[38]=0x20;pkt[39]=1;pkt[40]=0xd;pkt[41]=0xb8;pkt[53]=1;
   bank[0]=0x00117f06;bank[2]=0xb80d0120;
  }else{
   pkt[17]=50;pkt[23]=17;pkt[30]=192;pkt[32]=2;pkt[33]=1;
   bank[0]=0x00111f04;bank[2]=0x000200c0;
  }
  unsigned udp=v6?54:34;
  pkt[udp+2]=1;pkt[udp+3]=mode==2?188:187;pkt[udp+5]=64-udp;
  bank[1]=0xbb01bb01;
  memcpy(bank+42,bank,24);
  if(mode==1)bank[v6?5:2]^=0x02000000;
  fault=mode==3?11:mode==4?10:0;
  observe_rx(0,ctl,gen);
  observe_rx(0,ctl,gen);
  struct hits *v=(void*)(ctl+13*32);
  if(mode<3){
   unsigned bucket=mode==0?1:mode==1?8:0;
   assert(v->generation==gen && v->end==~gen && v->frames[bucket]==1 &&
          v->bytes[bucket]==64 && s->udp==1 && !s->tcp && s->copied_bytes==64);
  }else{
   assert(!v->generation && s->partial);
  }
  for(unsigned j=5*32;j<13*32;j++)assert(!ctl[j]);
 }
 /* Hold two old heads pending across activation and append one
  * completion at a time. Never reinterpret the old prefix as a copy. */
 memset(ctl,0,sizeof ctl); fault=0; h=51; drx=1;
 ctl[0]=42;fixture[0]=2;
 observe_rx(0,ctl,42);
 assert(s->frames==1 && s->classes==1+(1<<20) && !s->copied_bytes);
 drx=2;fixture[0]=1;observe_rx(0,ctl,42);
 ctl[3]=42;drx=3;fixture[0]=2;observe_rx(0,ctl,42);
 drx=4;fixture[0]=1;observe_rx(0,ctl,42);observe_rx(0,ctl,42);
 assert(s->frames==4 && s->classes==4+(2<<10)+(1<<20) && s->copied_bytes==64);
 assert(s->directions==1 && s->wdma==4 && !s->partial);
 /* A slot consumed without being in a wake snapshot stays missing,
  * even when a later wrap makes start/end cursors line up. */
 h=4;drx=6;observe_rx(0,ctl,42);
 assert(s->frames==5 && s->seen==1 && s->classes==(0x80000000u+5+(3<<10)+(1<<20)));
 h=5;drx=6;observe_rx(0,ctl,42);assert(s->classes>>31 && s->frames==5);
 /* A producer appending across wrap is followed twice. A
  * repeated wake must not copy the same slots. No tail on a train,
  * disabled pass, deadline, aborted observer or changed descriptor. */
 for(unsigned mode=0;mode<7;mode++){
  memset(ctl,0,sizeof ctl);
  ctl[0]=100+mode;ctl[3]=mode==1?0:ctl[0];ctl[2]=mode==2?42:0;
  h=50;drx=0;append=2;extra=1;fixture[0]=2;reads=0;memset(copies,0,sizeof copies);
  fault=mode==3?10:mode==4?4:mode==5?8:0;
  if(mode==6)fixture[0]=1;
  observe_rx(0,ctl,100+mode);
  if(!mode || mode==6){
   assert(s->frames==4 && s->seen==4 && s->attempts==4 && s->peak_pending==4);
   assert(drx==3 && !s->partial && s->copied_bytes==(mode?0:256));
   observe_rx(0,ctl,100+mode);
   assert(s->frames==4 && s->attempts==5 && s->copied_bytes==(mode?0:256));
  }else if(mode<3){
   assert(s->frames==1 && s->attempts==1 && !s->partial && !s->copied_bytes);
  }else{
   assert(!s->frames && s->partial && !s->copied_bytes);
  }
  for(unsigned j=5*32;j<13*32;j++)assert(!ctl[j]);
  append=extra=0;
 }
 /* Joint selector, caller-owned queuing. A fourth station, an
  * upstream router MAC and a zero address must never hit a client. */
 for(ring=0;ring<4;ring++){
  unsigned gen=201+ring;
  memset(ctl,0,sizeof ctl); memset(fixture,0,sizeof fixture);
  struct stats *r=(void*)(ctl+32*(1+ring));
  struct hits *v=(void*)(ctl+32*(13+ring));
  h=51; fault=0; ctl[0]=ctl[3]=gen; ctl[5]=~gen;
  for(unsigned i=0;i<8;i++){
   from=i==4||i==6?8:5;to=i==6?5:13;drx=i+1;
   fixture[0]=i==5?0:i==7?1:2;
   fixture[1]=(i<4?i:i==5?0:2)|0xbaba0000;
   observe_rx(ring,ctl,gen);
   observe_rx(ring,ctl,gen);
  }
  assert(v->end==~gen && v->total==7*((1U<<20)+64) && v->egress==6*((1U<<20)+64));
  assert(r->directions==1+(5<<10)+(1<<20) && r->wdma==8 && r->copied_bytes==448);
  for(unsigned j=0;j<3;j++)
   assert(v->dest[j].mac==2 && v->dest[j].tail==j &&
          v->dest[j].volume==(j==2?2:1)*((1U<<20)+64));
  for(unsigned k=0;k<4;k++){
   ++gen;ctl[0]=ctl[3]=gen;ctl[5]=~gen;fixture[0]=4;
   from=5;to=9;drx=k==0?39:k==1?38:1;fault=k==2?11:0;
   if(k==3)ctl[5]--;
   observe_rx(ring,ctl,gen);
   if(k==1){
    assert(r->frames==38 && !r->partial && v->generation==gen &&
           v->dest[0].mac==4 && v->dest[0].volume==38*((1U<<20)+64) && !v->dest[1].volume);
   }else assert(!r->frames && r->partial && v->generation!=gen);
  }
 }
 puts("PASS joint station limit, uplink/peer, zero and group, 38/39 slots, revocation and new generation");
 puts("PASS repeated bounded RX tails across wrap, train, disabled, deadline, abort and descriptor race");
 puts("PASS pre-arm, group and full-copy separation across a growing RX burst");
 puts("PASS IPv4/IPv6 first-match, partial prefixes, port, duplicate IRQ, bank close and timeout");
 puts("PASS mixed train, selector isolation, late selector change, deadline and scratch erase");
 puts("PASS wrap, extending prefix, producer reset, deadline with CCOUNT wrap and mid-burst cancellation");
 printf("PASS %u ring layouts, %u ownership/routing changes, repeated IRQ, full scratch wipe\n",n,n*6);
 copy_boundaries(ctl);
 return 0;
}
'''
with tempfile.TemporaryDirectory() as d:
 p=Path(d)/'rx.c'
 p.write_text(preamble+code+test)
 exe=Path(d)/'test'
 subprocess.run(['gcc','-O2','-Wall','-Werror','-fno-strict-aliasing','-fsanitize=undefined,bounds','-fno-sanitize-recover=all',p,'-o',exe],check=True)
 subprocess.run([exe],check=True)
