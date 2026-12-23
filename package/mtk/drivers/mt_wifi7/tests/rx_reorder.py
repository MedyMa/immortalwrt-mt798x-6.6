#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the prepared BE14 RX reorder functions. Pass the Wi-Fi build directory."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

root = Path(sys.argv[1]) / 'mt_wifi'
src = (root / 'common/ba_action.c').read_text()
hdr = (root / 'include/tr_ba.h').read_text()
mlme = (root / 'include/mlme.h').read_text()


def part(text, first, end):
    start = text.index(first)
    return text[start:text.index(end, start)]


# Cover the enqueue and release sites outside the isolated functions as well.
assert src.count('ba_mark_pending(ba_ctl, pBAEntry);') == 2
assert src.count('msdu_blk->queued_at = (u16)jiffies;') == 2
assert 'atomic_inc(&ba_ctl->SetFlushTimer)' not in src
release = part(src, 'void ba_reordering_resource_release', 'BOOLEAN ba_reordering_resource_init')
assert release.index('atomic_xchg') < release.index('RTMPCancelTimer')

pre = r"""
#include <assert.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef uint16_t UINT16, USHORT, u16;
typedef uint8_t UINT8, UCHAR, BOOLEAN;
typedef void *PNDIS_PACKET, *PVOID, VOID;
typedef unsigned long ULONG;
#define MAXSEQ 4095
#define DOT11_EHT_BE
#define NUM_OF_TID 8
#define MAX_LEN_OF_BA_REC_TABLE 131
#define TRUE 1
#define FALSE 0
#define IN
#define MTWF_PRINT(...) assert(0)
static unsigned int dropped;
#define RELEASE_NDIS_PACKET(...) (++dropped)
#define clear_bit(i,p) __atomic_fetch_and((p)+(i)/BITS_PER_LONG,~(1UL<<((i)%BITS_PER_LONG)),__ATOMIC_SEQ_CST)
#define BITS_PER_LONG (sizeof(unsigned long)*8)
#define BITS_TO_LONGS(n) (((n)+BITS_PER_LONG-1)/BITS_PER_LONG)
#define ARRAY_SIZE(a) (sizeof(a)/sizeof(*(a)))
#define __ffs(v) __builtin_ctzl(v)
#define atomic_read(p) __atomic_load_n(p,__ATOMIC_SEQ_CST)
#define atomic_cmpxchg(p,a,b) __sync_val_compare_and_swap(p,a,b)
#define READ_ONCE(v) atomic_read(&(v))
#define xchg(p,v) __atomic_exchange_n(p,v,__ATOMIC_SEQ_CST)
static int test_and_set_bit(unsigned long i, unsigned long *p) {
    unsigned long mask=1UL<<(i%BITS_PER_LONG);
    return !!(__atomic_fetch_or(p+i/BITS_PER_LONG,mask,__ATOMIC_SEQ_CST)&mask);
}
#define NdisAcquireSpinLock(l) assert(!pthread_mutex_lock(l))
#define NdisReleaseSpinLock(l) assert(!pthread_mutex_unlock(l))
#define msecs_to_jiffies(t) (t)
#define fRTMP_ADAPTER_HALT_IN_PROGRESS 1
#define fRTMP_ADAPTER_NIC_NOT_EXIST 2
#define RTMP_TEST_FLAG(ad,f) ((ad)->flags & (f))
#define PD_GET_BA_CTRL_PTR(dev) (dev)
#define IS_VALID_ENTRY(p) ((p) && (p)->valid)
#define IS_ENTRY_MLO(p) ((p)->mlo)
#define mt_rcu_read_lock()
#define mt_rcu_read_unlock()
#define rcu_dereference(p) (p)
static unsigned long jiffies;
static unsigned int arms, delivered, seen[256];
static void RTMPSetTimer(int *timer, unsigned long t) {
    assert(t==100);
    ++arms;
}
typedef struct {
    struct ba_control *physical_dev;
    struct {struct {int ba_flush_one;} tr_cnt;} tr_ctl;
    unsigned int flags;
} RTMP_ADAPTER, *PRTMP_ADAPTER;
struct map {u16 RecWcidArray[8];};
struct mld_entry_t {struct map ba_info;};
typedef struct _MAC_TABLE_ENTRY {
    int valid, mlo;
    struct mld_entry_t *mld_entry;
    struct map ba_info;
    RTMP_ADAPTER *pAd;
} MAC_TABLE_ENTRY;
typedef int INT16;
typedef pthread_mutex_t NDIS_SPIN_LOCK;
"""

types = part(hdr, '#define REORDERING_PACKET_TIMEOUT_IN_MS', 'struct reordering_mpdu_pool {')
types += part(hdr, 'enum REC_BLOCKACK_STATUS {', 'enum ORI_BLOCKACK_STATUS {')
types += part(hdr, 'struct BA_REC_ENTRY {', 'UINT8 rro_add_failed;') + '};\n'
types += r"""
struct ba_control {
    struct BA_REC_ENTRY BARecEntry[MAX_LEN_OF_BA_REC_TABLE];
    int SetFlushTimer, FlushTimer;
    NDIS_SPIN_LOCK BATabLock;
    unsigned long flush_pending[BITS_TO_LONGS(MAX_LEN_OF_BA_REC_TABLE)];
};
static void announce_ba_reorder_pkt(PRTMP_ADAPTER ad, struct reordering_mpdu *blk) {
    assert(ad && blk->pPacket && delivered<ARRAY_SIZE(seen));
    seen[delivered++]=blk->Sequence;
}
static void ba_mpdu_blk_free(struct ba_control *ctl, struct reordering_mpdu *blk) {
    assert(blk->pPacket);
    blk->pPacket=NULL;
}
"""
code = pre + types
code += '\n'.join(line for line in mlme.splitlines() if line.startswith(
    ('#define SEQ_STEPONE(', '#define SEQ_SMALLER(', '#define SEQ_INC('))) + '\n'
code += part(src, '#define INVALID_RCV_SEQ', 'BUILD_TIMER_FUNCTION')
code += part(src, 'static inline void update_last_in_sn', 'VOID ba_resource_raw_dump').replace(
    '\ninline struct reordering_mpdu', '\nstatic inline struct reordering_mpdu')
code += part(src, 'bool ba_rec_session_matches(', '/* A late WM delete')
code += part(src, '#ifdef CONFIG_BA_REORDER_ARRAY_SUPPORT\nstatic inline void ba_indicate_reordering_mpdus_blk',
             'static inline void __ba_refresh_reordering_mpdus') + '#endif\n'
code += part(src, '#ifndef CONFIG_BA_REORDER_ARRAY_SUPPORT\nstatic BOOLEAN ba_reordering_mpdu_insertsorted',
             'static VOID ba_resource_dump_sn')
code += part(src, '#ifdef CONFIG_BA_REORDER_ARRAY_SUPPORT\nvoid ba_clean_reorder_buf', '/* free all resource')
code += part(src, '#ifdef CONFIG_BA_REORDER_ARRAY_SUPPORT\nstatic USHORT __ba_indicate_reordering_mpdus_in_order',
             '#ifdef RRO_CHECK_RX')
code += r'''
struct _RX_BLK { u16 SN; UCHAR TID; };
static struct BA_REC_ENTRY *pool_ba;
static void indicate_rx_pkt(RTMP_ADAPTER *ad,struct _RX_BLK *rx,UCHAR wdev) {
    assert(!pthread_mutex_trylock(&pool_ba->RxReRingLock));
    if(wdev==1) pool_ba->pEntry->valid=0;
    if(wdev==2) update_last_in_sn(pool_ba,800);
    NdisReleaseSpinLock(&pool_ba->RxReRingLock);
}
'''
code += part(src, 'static bool ba_accept_queued(', '#ifdef CONFIG_BA_REORDER_ARRAY_SUPPORT\nstatic VOID ba_enqueue_reordering_packet')
code += part(src, 'static void ba_mark_pending(', 'static struct BA_ORI_ENTRY *ba_alloc_ori_entry')
code += r"""
static struct ba_control ctl;
static RTMP_ADAPTER ad = {.physical_dev=&ctl};
static MAC_TABLE_ENTRY sta[MAX_LEN_OF_BA_REC_TABLE];
#ifdef CONFIG_BA_REORDER_ARRAY_SUPPORT
static struct reordering_mpdu *slots[MAX_LEN_OF_BA_REC_TABLE][CHIP_BA_WINSIZE];
#endif
static struct reordering_mpdu frames[256];
static unsigned int allocated;
static struct BA_REC_ENTRY *session(int i, int last) {
    struct BA_REC_ENTRY *ba=&ctl.BARecEntry[i];
    sta[i]=(MAC_TABLE_ENTRY){.valid=1,.pAd=&ad};
    sta[i].ba_info.RecWcidArray[0]=i;
    ba->pEntry=&sta[i];
    ba->BAWinSize=16;
    ba->REC_BA_Status=Recipient_Established;
#ifdef CONFIG_BA_REORDER_ARRAY_SUPPORT
    ba->reorder_buf=slots[i];
#endif
    update_last_in_sn(ba,last);
    return ba;
}
static void queue(int i, int sn, int age, int tail) {
    struct BA_REC_ENTRY *ba=&ctl.BARecEntry[i];
    struct reordering_mpdu *f=&frames[allocated++];
    f->Sequence=sn; f->queued_at=(u16)(jiffies-age); f->pPacket=f;
    NdisAcquireSpinLock(&ba->RxReRingLock);
#ifdef CONFIG_BA_REORDER_ARRAY_SUPPORT
    if(tail) ba->CurMpdu->next=f;
    else ba->reorder_buf[sn%CHIP_BA_WINSIZE]=f;
    ba->stored_mpdu_num++;
    ba->CurMpdu=f;
#else
    if(tail) ba_enqueue_tail(&ba->CurMpdu->AmsduList,f);
    else { assert(ba_reordering_mpdu_insertsorted(&ba->list,f)); ba->CurMpdu=f; }
#endif
    ba_mark_pending(&ctl,ba);
    NdisReleaseSpinLock(&ba->RxReRingLock);
}
static void fire(void) { ba_reorder_timeout_Exec(NULL,&ctl,NULL,NULL); }
static void *run_timer(void *unused) {fire();return NULL;}
static pthread_barrier_t barrier;
static void *mark(void *data) {
    struct BA_REC_ENTRY *ba=data;
    pthread_barrier_wait(&barrier);
    for(int i=0;i<2000;i++){
        NdisAcquireSpinLock(&ba->RxReRingLock);
        ba_mark_pending(&ctl,ba);
        NdisReleaseSpinLock(&ba->RxReRingLock);
    }
    return NULL;
}
int main(void) {
#ifdef CONFIG_BA_REORDER_ARRAY_SUPPORT
    _Static_assert(sizeof(struct reordering_mpdu)==24,"array pool grew");
#else
    _Static_assert(sizeof(struct reordering_mpdu)==48,"list pool grew");
#endif
    pthread_mutexattr_t attr;
    pthread_mutexattr_init(&attr);
    pthread_mutexattr_settype(&attr,PTHREAD_MUTEX_ERRORCHECK);
    pthread_mutex_init(&ctl.BATabLock,&attr);
    for(int i=0;i<MAX_LEN_OF_BA_REC_TABLE;i++)
        pthread_mutex_init(&ctl.BARecEntry[i].RxReRingLock,&attr);
    pthread_t threads[16];
    pthread_barrier_init(&barrier,NULL,16);
    for(int i=0;i<16;i++)
        assert(!pthread_create(&threads[i],NULL,mark,session(i*8+1,0)));
    for(int i=0;i<16;i++) assert(!pthread_join(threads[i],NULL));
    assert(arms==1 && ctl.SetFlushTimer==1);
    for(int i=0;i<16;i++) assert(test_and_set_bit(i*8+1,ctl.flush_pending));
    fire();
    assert(!ctl.SetFlushTimer && arms==1);
    for(int i=0;i<ARRAY_SIZE(ctl.flush_pending);i++) assert(!ctl.flush_pending[i]);

    jiffies=65540;
    struct BA_REC_ENTRY *ba=session(1,99);
    assert(ba_accept_queued(&ctl,ba,&sta[1],0,101));
    assert(!ba_accept_queued(&ctl,ba,&sta[2],0,101));
    assert(!ba_accept_queued(&ctl,ba,&sta[1],8,101));
    queue(1,101,100,0);
    queue(1,101,100,1);
    queue(1,103,12,0);
    fire();
    assert(ba->LastIndSeq==101 && SEQ_STEPONE(102,ba->LastIndSeq,MAXSEQ));
    assert(!ba_accept_queued(&ctl,ba,&sta[1],0,101));
    assert(!ba_accept_queued(&ctl,ba,&sta[1],0,100));
    assert(ba_accept_queued(&ctl,ba,&sta[1],0,102));
    assert(delivered==2 && seen[0]==101 && seen[1]==101);
    assert(ba->CurMpdu && ba->CurMpdu->Sequence==103 && ctl.SetFlushTimer==1);
    jiffies+=88;
    fire();
    assert(!ctl.SetFlushTimer && ba->LastIndSeq==103 && delivered==3 && !ba->CurMpdu);
    ba=session(130,4093); ba->BAWinSize=13; update_last_in_sn(ba,4093);
    queue(130,4095,120,0);
    queue(130,0,2,0);
    queue(130,0,1,1);
    fire();
    assert(ba->LastIndSeq==0 && !ba->CurMpdu && !ctl.SetFlushTimer);
    assert(delivered==6 && seen[3]==4095 && seen[4]==0 && seen[5]==0);

    session(2,10); queue(2,12,130,0); sta[2].valid=0;
    session(3,20); queue(3,22,130,0); sta[3].ba_info.RecWcidArray[0]=4;
    session(64,30); queue(64,32,120,0);
    struct mld_entry_t mld={0};
    sta[64].mlo=1; sta[64].mld_entry=&mld;
    mld.ba_info.RecWcidArray[0]=64;
    sta[65].valid=1; sta[65].mlo=1; sta[65].mld_entry=&mld;
    assert(ba_accept_queued(&ctl,&ctl.BARecEntry[64],&sta[65],0,33));
    session(65,40); queue(65,42,120,0); sta[65].mlo=1;
    session(66,50); queue(66,52,120,0); ctl.BARecEntry[66].REC_BA_Status=Recipient_NONE;
    session(67,60); queue(67,62,120,0);
    RTMP_ADAPTER halted={.physical_dev=&ctl,.flags=1};
    sta[67].pAd=&halted;
    fire();
    assert(delivered==7 && seen[6]==32 && ctl.SetFlushTimer==0);
    assert(!ctl.BARecEntry[64].CurMpdu);
    /* Retire the old owner. A recycled slot must not inherit its packets. */
    ba=&ctl.BARecEntry[3];
    NdisAcquireSpinLock(&ba->RxReRingLock);
    ba_discard_queued(&ctl,ba);
    NdisReleaseSpinLock(&ba->RxReRingLock);
    assert(dropped==1 && !ba->CurMpdu);
    session(3,20); queue(3,23,120,0);
    fire();
    assert(delivered==8 && seen[7]==23);

    /* Freeze the callback between claiming a word and taking the slot lock.
     * Register a different queue in that same word during the callback. */
    ba=session(5,50); queue(5,52,130,0);
    NdisAcquireSpinLock(&ba->RxReRingLock);
    pthread_t timer;
    assert(!pthread_create(&timer,NULL,run_timer,NULL));
    while (READ_ONCE(ctl.flush_pending[0])) sched_yield();
    session(6,60); queue(6,62,120,0);
    NdisReleaseSpinLock(&ba->RxReRingLock);
    assert(!pthread_join(timer,NULL));
    assert(delivered==9 && seen[8]==52 && ctl.SetFlushTimer==1);
    fire();
    assert(delivered==10 && seen[9]==62 && ctl.SetFlushTimer==0);
    /* New agreement before a callback collects a stale pending slot. */
    ba=session(7,70); queue(7,72,110,0); queue(7,72,110,1);
    NdisAcquireSpinLock(&ba->RxReRingLock);
    ba_discard_queued(&ctl,ba);
    NdisReleaseSpinLock(&ba->RxReRingLock);
    session(7,700); queue(7,702,5,0);
    fire();
    assert(delivered==10 && dropped==3 && ctl.SetFlushTimer==1);
    jiffies+=100; fire();
    assert(delivered==11 && seen[10]==702 && ctl.SetFlushTimer==0);
    for(int mode=0;mode<3;mode++) {
        pool_ba=session(80+mode,74); queue(80+mode,77,50,0);
        struct _RX_BLK rx={76,0};
        NdisAcquireSpinLock(&pool_ba->RxReRingLock);
        ba_indicate_unbuffered(&ad,&ctl,pool_ba,pool_ba->pEntry,&rx,mode);
        assert(pool_ba->LastIndSeq==(mode==0?77:mode==1?76:800));
        assert(delivered==12 && seen[11]==77);
        ba_discard_queued(&ctl,pool_ba);
        NdisReleaseSpinLock(&pool_ba->RxReRingLock);
    }
    assert(dropped==5);
    fire();
    ba=session(68,89); queue(68,91,20,0);
    ctl.SetFlushTimer=-2;
    unsigned int prev=arms;
    fire(); ba_mark_pending(&ctl,&ctl.BARecEntry[69]);
    assert(arms==prev && ctl.SetFlushTimer==-2 && delivered==12);
    puts("PASS 16 producers, single timer, wrap, gaps, aggregate, MLO, stale owner, concurrent rearm, reuse, unbuffered RX, shutdown");
    return 0;
}
"""
with tempfile.TemporaryDirectory() as tmp:
    c = Path(tmp) / 'rx.c'
    exe = Path(tmp) / 'rx'
    c.write_text(code)
    for array in (False, True):
        flags = ['-DCONFIG_BA_REORDER_ARRAY_SUPPORT'] if array else []
        if os.getenv('SANITIZE'):
            flags += ['-fsanitize=address,undefined', '-no-pie']
        subprocess.run(['cc', '-std=gnu11', '-O2', '-pthread', *flags, str(c), '-o', str(exe)], check=True)
        print('array' if array else 'list', flush=True)
        subprocess.run([str(exe)], check=True, timeout=15)
