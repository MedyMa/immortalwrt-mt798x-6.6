#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the kernel's WED buffer registry with synthetic pages and MMIO.

No hardware or kernel privileges. Run from either firmware source tree.
This is a lifetime/retirement test, not a DMA or RF timing simulation.
"""
from pathlib import Path
import os
import re
import subprocess
import tempfile

STUB = r"""
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint32_t u32, __le32;
typedef uint16_t u16;
typedef uint8_t u8;
typedef uint64_t dma_addr_t;
#define __iomem
#define EXPORT_SYMBOL_GPL(x)
#define cpu_to_le32(x) (x)
#define le32_to_cpu(x) (x)
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x,v) ((x) = (v))
#define dma_wmb() ((void)0)
#define dma_rmb() ((void)0)
#define upper_32_bits(x) ((uint64_t)(x) >> 32)
#define IS_ALIGNED(x,n) (!((x) & ((n) - 1)))
#define is_power_of_2(x) ((x) && !((x) & ((x) - 1)))
#define U32_MAX UINT32_MAX
#define BIT(i) (1ul << (i))
#define BITS_TO_LONGS(n) (((n) + 63) / 64)
#define set_bit(i,s) ((s)[(i)/64] |= BIT((i)%64))
#define test_bit(i,s) ((s)[(i)/64] & BIT((i)%64))
#define unlikely(x) (x)
#define BUILD_BUG_ON(x) _Static_assert(!(x), "ABI")
#define DEFINE_SPINLOCK(x) int x
#define spin_lock_irqsave(l,f) do { (f) = 0; assert(!*(l)); *(l) = 1; } while (0)
#define spin_unlock_irqrestore(l,f) do { assert(!(f) && *(l)); *(l) = 0; } while (0)
#define cond_resched() assert(!pool_lock)
#define memset_io memset
#define GFP_KERNEL 0

struct hlist_node { struct hlist_node *next, **pprev; };
struct hlist_head { struct hlist_node *first; };
#define DEFINE_HASHTABLE(h,n) struct hlist_head h[1u << (n)]
#define HASH_SIZE(h) ((int)(sizeof(h) / sizeof((h)[0])))
#define hlist_unhashed(n) (!(n)->pprev)
#define hash_add(h,n,k) insert(&(h)[(k) % HASH_SIZE(h)], (n))
#define hlist_for_each_entry(e,h,member) \
    for (struct hlist_node *it = (h)->first; \
         it && ((e) = (void *)((u8 *)it - offsetof(typeof(*(e)), member))); it = it->next)
static void insert(struct hlist_head *h, struct hlist_node *n)
{
    assert(!n->pprev);
    n->next = h->first;
    if (h->first) h->first->pprev = &n->next;
    n->pprev = &h->first;
    h->first = n;
}
static void hash_del(struct hlist_node *n)
{
    if (!n->pprev) return;
    *n->pprev = n->next;
    if (n->next) n->next->pprev = n->pprev;
    n->next = NULL;
    n->pprev = NULL;
}

static int alloc_calls, fail_at, live_allocs, bad_dma, drop_mmio;
static u32 next_dma = 0x80000000, ctrl[0x3000 / 4];
static u32 readl(const void *p) { return *(const u32 *)p; }
static void writel(u32 v, void *p)
{
    if (drop_mmio && p == (u8 *)ctrl + drop_mmio) return;
    *(u32 *)p = v;
}
struct device { int refs; };
static void get_device(struct device *d) { assert(d); ++d->refs; }
static void put_device(struct device *d) { assert(d->refs > 0); --d->refs; }
struct alloc { struct device *dev; size_t len; dma_addr_t dma; u32 magic, pad; };
static void *make(struct device *d, size_t size, dma_addr_t *dma)
{
    if (++alloc_calls == fail_at) return NULL;
    struct alloc *p = calloc(1, sizeof(*p) + size);
    assert(p && size);
    p->magic = 1234;
    p->dev = d;
    p->len = size;
    if (d) {
        *dma = p->dma = bad_dma == alloc_calls ? 1ULL << 32 : next_dma;
        next_dma += (size + 15) & ~15u;
    }
    ++live_allocs;
    return p + 1;
}
static void release(struct device *d, size_t len, void *p, dma_addr_t dma)
{
    if (!p) return;
    struct alloc *a = (struct alloc *)p - 1;
    assert(a->magic == 1234 && d == a->dev && (!d || (a->dma == dma && len == a->len)));
    a->magic = 0;
    --live_allocs;
    free(a);
}
#define dma_mapping_error(d,a) (!(d) || !(a))
#define kvzalloc(n,f) make(NULL,n,NULL)
#define kvcalloc(n,z,f) make(NULL,(n)*(z),NULL)
#define kvfree(p) release(NULL,0,p,0)
#define dma_alloc_coherent(d,n,a,f) make(d,n,a)
#define dma_free_coherent release

struct page { int refs; bool slab, reserved; };
static struct page pages[8];
static u8 ram[8 * 65536] __attribute__((aligned(65536)));
#define PageSlab(p) ((p)->slab)
#define PageReserved(p) ((p)->reserved)
#define virt_addr_valid(p) ((uintptr_t)(p) - (uintptr_t)ram < sizeof(ram))
#define virt_to_phys(p) (0x40000000ULL + ((uintptr_t)(p) - (uintptr_t)ram))
#define virt_to_head_page(p) (&pages[((uintptr_t)(p) - (uintptr_t)ram) / 65536])
static void get_page(struct page *p) { ++p->refs; }
static void put_page(struct page *p) { assert(p->refs > 0); --p->refs; }

struct sk_buff {
    struct sk_buff *next;
    u8 *data;
    u32 len, truesize, head;
    int tail, refs, nonlinear, zcopy;
};
struct sk_buff_head { struct sk_buff *list; };
#define skb_headroom(s) ((s)->head)
#define skb_tailroom(s) ((s)->tail)
#define skb_zcopy(s) ((s)->zcopy)
#define skb_is_nonlinear(s) ((s)->nonlinear)
#define skb_queue_walk(h,s) for ((s) = (h)->list; (s); (s) = (s)->next)
static struct sk_buff *skb_get(struct sk_buff *s) { ++s->refs; return s; }
static void consume_skb(struct sk_buff *s) { assert(s->refs > 0); --s->refs; }
"""

TEST = r"""
static struct device pcie, owner, tops, other;
static struct mtk_shadow_ring set[3];
static struct mtk_shadow_session *s;
static struct mtk_shadow_buffer rx, tx, hif, spare[5];
static u32 regs[3][2], mib[3], fmt = BIT(25);
static u32 denied, phase = WED_SHADOW_READY;
static dma_addr_t header = 0x4abce000;
static struct sk_buff skb = { .data = ram+66, .len = 1500, .truesize = 2048,
                              .head = 66, .tail = 32 };
static struct sk_buff_head q = { .list = &skb };
static dma_addr_t dma[2];
static void ok(void)
{
    assert(!pool_lock && !holder && !live_allocs && !rx.grant && !tx.grant && !hif.grant);
    assert(!pcie.refs && !owner.refs && !tops.refs && !other.refs && !skb.refs);
    for (int i = 0; i < 8; ++i) assert(!pages[i].refs);
}
static int claim(void)
{
    alloc_calls = 0;
    next_dma = 0x80000000;
    return mtk_shadow_claim_v2(&s, &tops, ctrl);
}
static void ack(int n)
{
    for (int i = 0; i < n; ++i)
        ctrl[SH_ACK(i)/4] = ctrl[SH_TICKET/4];
}
static void add(struct mtk_shadow_buffer *b, u32 offset, u32 len, u8 type)
{
    mtk_shadow_add(b, &pcie, ram + offset, virt_to_phys(ram + offset), len, type);
}
static void host(void) { mtk_shadow_host_tx(&pcie, header, &q, dma, 1); }
static void faults(void)
{
    assert(claim() == -ENODEV);
    for (int i = 0; i < 3; ++i) {
        regs[i][0] = 0x60000000 + i * 65536;
        regs[i][1] = 512;
        set[i] = (struct mtk_shadow_ring){ regs[i], regs[i], &mib[i], &fmt, &pcie,
                                            &owner, regs[i][0], 512, i ? 16 : 32 };
    }
    for (phase=WED_SHADOW_OFF; phase<WED_SHADOW_READY; ++phase) {
        mtk_shadow_online(0, set, &phase);
        assert(claim()==-ENODEV);
        ok();
    }
    mtk_shadow_online(0, set, NULL);
    assert(claim()==-ENODEV);
    mtk_shadow_online(0, set, &phase);
    assert(claim() == -ESTALE);
    ok();
    add(&rx, 0, 2048, 1);
    add(&tx, 65536, 2048, 2);
    add(&hif, 131072, 65536, 3);
    fmt = 0;
    assert(claim() == -ENODEV);
    fmt = BIT(25) | BIT(28);
    assert(claim() == -ENODEV);
    fmt = BIT(25);
    for (int i = 1; i <= 3 + SH_HOST_BLOCKS + 1; ++i) {
        fail_at = i;
        assert(claim() == -ENOMEM);
        ok();
    }
    fail_at = 0;
    for (int i = 4; i <= 3 + SH_HOST_BLOCKS + 1; ++i) {
        bad_dma = i;
        assert(claim() == -ERANGE);
        ok();
    }
    bad_dma = 0;
    drop_mmio = SH_HOST_DIR(7);
    assert(claim() == -EIO);
    ok();
    drop_mmio = SH_TABLE(SH_FIRST);
    assert(claim() == -EIO);
    ok();
    drop_mmio = 0;
    printf("PASS no rings/grants, invalid format, %u allocation, %u range, 2 publication faults\n",
           SH_HOST_BLOCKS + 4, SH_HOST_BLOCKS + 1);
}
static void grants(void)
{
    assert(!claim() && s->online == 7 && s->pins == 3 && !s->denied);
    assert(claim() == -EBUSY && holder == s);
    assert(rx.grant && tx.grant && hif.grant);
    assert(*rx.grant == ((2047u << 12) | 1));
    assert(*hif.grant == ((65535u << 12) | 3));
    for (int i = 0; i < 5; ++i) {
        add(&spare[i], 196608 + i * 4, 1024, 1);
        assert(!!spare[i].grant == (i < 4));
    }
    assert(s->denied == 1 && pages[3].refs == 4);
    for (int i = 0; i < 5; ++i) mtk_shadow_del(&spare[i]);
    pages[4].slab = true;
    add(spare, 262144, 1024, 1);
    assert(!spare->grant);
    pages[4].slab = false;
    add(spare, 262144 - 256, 1024, 1);
    assert(!spare->grant);
    mtk_shadow_add(spare, &other, ram, virt_to_phys(ram), 1024, 1);
    assert(!spare->grant);
    mtk_shadow_del(spare);
    u32 *p = rx.grant, tag = p[1];
    mtk_shadow_del(&rx);
    mtk_shadow_del(&rx);
    assert(!p[0] && pages[0].refs == 1);
    s->ticket = UINT32_MAX;
    assert(!mtk_shadow_reap(s, &denied) && denied == 1 && s->ticket == 1);
    add(&rx, 0, 2048, 1);
    assert(rx.grant == p && p[1] != tag && pages[0].refs == 2);
    ack(2);
    assert(mtk_shadow_reap(s, &denied) == -EAGAIN && pages[0].refs == 2);
    mtk_shadow_del(&tx);
    ack(3);
    assert(!mtk_shadow_reap(s, &denied) && pages[0].refs == 1 && pages[1].refs == 1);
    ack(3);
    assert(!mtk_shadow_reap(s, &denied) && !pages[1].refs && !pages[3].refs);
    add(&tx, 65536, 2048, 2);
    for (u32 i = 0; i < SH_MAX_PINS; ++i) add(&rx, 0, 2048, 1);
    assert(!rx.grant && s->pins == SH_MAX_PINS);
    assert(!mtk_shadow_reap(s, &denied));
    ack(3);
    assert(!mtk_shadow_reap(s, &denied) && !pages[0].refs && s->pins == 2);
    add(&rx, 0, 2048, 1);
    assert(rx.grant && pages[0].refs == 1);
    mtk_shadow_drop(s, true);
    ok();
    printf("PASS grant reuse, partial ACK, wrap, all %u pin credits, re-arm\n", SH_MAX_PINS);
}
static void high_keys(void)
{
    assert(!claim());
    dma[0] = virt_to_phys(skb.data);
    dma_addr_t saved = header;
    u32 ids[16];
    for (u32 i = 0; i < 16; ++i) {
        header = saved | ((dma_addr_t)i << 32);
        u32 key = host_key(header);
        assert(key == ((u32)saved | i));
        host();
        ids[i] = host_group(key) * SH_HOST_WAYS + SH_HOST_WAYS - 1;
        assert(record(s, ids[i])->address == key && skb.refs == (int)i + 1);
    }
    header = 1ULL << 36;
    host();
    assert(!host_key(header) && !host_key(saved | 1) && !host_key(0));
    assert(host_key(1ULL << 32) == 1 && skb.refs == 16);
    for (u32 i = 0; i < 16; ++i) {
        mtk_shadow_host_done(saved | ((dma_addr_t)i << 32));
        assert(!record(s, ids[i])->address);
        if (i != 15) assert(record(s, ids[i+1])->address);
    }
    assert(!mtk_shadow_reap(s, &denied));
    ack(3);
    assert(!mtk_shadow_reap(s, &denied) && !skb.refs && !s->host_packets);
    header = saved;
    dma[0] |= 1ULL << 32;
    host();
    assert(!skb.refs);
    mtk_shadow_drop(s, true);
    ok();
    puts("PASS 16 distinct equal-low-word host keys and completions, high payload rejected");
}
static void hosts(void)
{
    assert(!claim());
    dma[0] = virt_to_phys(skb.data);
    skb.zcopy = true;
    host();
    skb.zcopy = false;
    skb.tail = 0;
    host();
    skb.tail = 32;
    mtk_shadow_host_tx(&other, header, &q, dma, 1);
    mtk_shadow_host_tx(&pcie, header, &q, dma, 2);
    assert(!skb.refs && !s->host_packets);
    mib[1] = 0x123456;
    s->host_head = s->host_tail = s->host_cutoff = UINT32_MAX - 1;
    for (int i = 0; i < 16384; ++i) {
        for (int j = 0; j < SH_HOST_WAYS; ++j) {
            host();
            u32 id = host_group(header) * SH_HOST_WAYS + SH_HOST_WAYS - 1 - j;
            struct sh_host_record *rec = record(s, id);
            assert(rec->address == header && rec->inverse == ~rec->generation);
            assert(rec->count == 1 && rec->data[0][0] == dma[0] && rec->floor[1] == mib[1]);
            mtk_shadow_host_done(header);
            mtk_shadow_host_done(header);
            assert(!rec->address);
        }
        host();
        assert(s->host_packets == 4 && skb.refs == 4 && s->denied == (u32)i + 1);
        assert(!mtk_shadow_reap(s, &denied));
        ack(2);
        assert(mtk_shadow_reap(s, &denied) == -EAGAIN && skb.refs == 4);
        ack(3);
        assert(!mtk_shadow_reap(s, &denied) && !skb.refs && !s->host_bytes && !s->host_packets);
    }
    host();
    fmt |= BIT(28);
    host();
    assert(!ctrl[0] && skb.refs == 1);
    fmt = BIT(25);
    phase=WED_SHADOW_OFF;
    mtk_shadow_offline(0);
    mtk_shadow_online(0,set,&phase);
    phase=WED_SHADOW_READY;
    assert(!rings[0].desc);
    host();
    assert(!ctrl[0] && skb.refs == 1 && mtk_shadow_reap(s, &denied) == -ESTALE);
    mtk_shadow_drop(s, true);
    ok();
    puts("PASS 65536 host retirements, 16384 full buckets, powerdown with live host");
}
static void fragmented(void)
{
    mtk_shadow_online(0, set, &phase);
    assert(!claim() && s->pins == 3);
    /* Model a long-lived RX token freshly added after claim. For this
     * fixture only, move its physical address to another DDR block. */
    add(spare, 196608, 1792, 1);
    revoke(s, spare);
    spare->addr = 0xffc00000;
    grant(s, spare);
    assert(!spare->grant && s->denied == 1);
    assert(!mtk_shadow_reap(s, &denied));
    assert(spare->grant && pages[3].refs == 2);
    mtk_shadow_del(spare);
    ack(3);
    assert(!mtk_shadow_reap(s, &denied));
    ack(3);
    assert(!mtk_shadow_reap(s, &denied) && !pages[3].refs);
    /* All DDR blocks outside the MMIO region, installed on demand.
     * Fail an allocation mid-publish, then verify the complete teardown. */
    for (u32 i = SH_FIRST; i < SH_BLOCKS; ++i) set_bit(i, s->needed);
    fail_at = alloc_calls + 460;
    assert(mtk_shadow_reap(s, &denied) == -ENOMEM);
    fail_at = 0;
    mtk_shadow_drop(s, true);
    ok();
    assert(!claim());
    for (u32 i = SH_FIRST; i < SH_BLOCKS; ++i) set_bit(i, s->needed);
    assert(!mtk_shadow_reap(s, &denied));
    for (u32 i = SH_FIRST; i < SH_BLOCKS; ++i)
        assert(s->tables[i].words && ctrl[SH_TABLE(i)/4] == s->tables[i].dma);
    mtk_shadow_drop(s, true);
    ok();
    puts("PASS late grant, sparse 768-block DDR coverage, partial directory teardown");
}
static void unbind(bool idle)
{
    dma_addr_t base;
    size_t len = set[0].count * set[0].stride + 16;
    void *p = make(&owner, len, &base);
    regs[0][0] = set[0].base = base;
    set[0].desc = p;
    mtk_shadow_online(0, set, &phase);
    assert(!claim());
    int before = live_allocs;
    assert(!mtk_shadow_defer(&other, p, base, len));
    assert(mtk_shadow_defer(&owner, p, base, len));
    assert(!ctrl[0] && live_allocs == before);
    mtk_shadow_drop(s, idle);
    if (!idle) {
        assert(poisoned && holder == s && live_allocs == before && pages[0].refs);
        assert(claim() == -EBUSY);
        /* Simulated power removal; release only for LeakSanitizer. */
        holder = NULL;
        free_session(s);
    }
    mtk_shadow_offline(0);
    ok();
}
int main(void)
{
    faults();
    grants();
    high_keys();
    hosts();
    fragmented();
    unbind(true);
    unbind(false);
    mtk_shadow_del(&rx);
    mtk_shadow_del(&tx);
    mtk_shadow_del(&hif);
    ok();
    puts("PASS reset, deferred DMA free, failed-fence quarantine");
}
"""


def main():
    tree = next(p / 'target/linux/mediatek' for p in Path(__file__).resolve().parents
                if (p / 'target/linux/mediatek').is_dir())
    impl, = tree.glob('files-*/drivers/net/ethernet/mediatek/mtk_wdma_shadow.c')
    header = impl.parents[4] / 'include/linux/mtk_wdma_shadow.h'
    units = [re.sub(r'^#include .*$', '', p.read_text(), flags=re.M) for p in (header, impl)]
    with tempfile.TemporaryDirectory(prefix='wdma-lifetime-') as d:
        test = Path(d) / 'registry'
        subprocess.run([os.getenv('HOSTCC', 'cc'), '-std=gnu11', '-O1', '-g', '-no-pie',
                        '-Wall', '-Wextra', '-Werror', '-fsanitize=address,undefined',
                        '-fno-sanitize-recover=all', '-x', 'c', '-', '-o', str(test)],
                       text=True, input='\n'.join([STUB, *units, TEST]), check=True)
        subprocess.run([str(test)], check=True)


if __name__ == '__main__':
    main()
