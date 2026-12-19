#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Host replay of the v6 ioctl and CX0 reducer, including self-consistent errors."""
from pathlib import Path
import re
import subprocess
import tempfile


def section(src, first, end):
    pos = src.index(first)
    return src[pos:src.index(end, pos)]


def model(root):
    driver = (root / 'src/mirror.c').read_text()
    firmware = (root / 'firmware/mirror/mirror.c').read_text()
    firmware = firmware[firmware.index('#define DPDK_MAGIC'):]
    firmware = re.sub(r'__asm__ volatile\("memw; dhwb .*?\);', '(void)0;', firmware)
    for name, value in [('start', 10), ('end', 100)]:
        firmware = re.sub(r'__asm__ volatile\("rsr.ccount .*?\(' + name + r'\).*?;',
                          f'{name} = {value};', firmware)
    # Inject BEFORE the firmware calculates its receipt. Transport remains valid.
    before = 'out[86] = best;'
    assert firmware.count(before) == 1 and '__asm__' not in firmware
    firmware = firmware.replace(before, before + '''
    if (corrupt >= 0)
        page[TOTALS + corrupt] ^= 1;''')
    return '\n'.join([
        PREAMBLE, section(driver, '#define MIRROR_PAGE', 'static DEFINE_MUTEX'),
        firmware, MOCK,
        section(driver, 'static bool available(void)\n{', 'static int mirror_open'),
        section(driver, 'static void rx_stop(void)\n{', '/* Never wait for the watchdog'),
        section(driver, 'static bool valid_rules(', 'static bool rx_program_rules('),
        section(driver, 'static void reply(', '/* Run after all INIT replies'),
        section(driver, '/* The receipt covers' if 'static bool account_matches(' in driver
                else 'static int classify(', '/* Optional GPL symbol'),
        WRAPPER])


PREAMBLE = r'''
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <netinet/in.h>
#include "npu/mirror-abi.h"
typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;
static int corrupt;
#define CLUST_L2SRAM_COM 0
'''

MOCK = r'''
#define RX_CONTROL 0xf400
#define __user
#define sizeof_field(t, f) sizeof(((t *)0)->f)
#define BIT(x) (1U << (x))
#define NSEC_PER_MSEC 1000000ULL
#define BUILD_BUG_ON(x) _Static_assert(!(x), #x)
#define mtk_npu_is_ready() true
#define mtk_npu_mcu_alive() true
#define mtk_npu_fw_mirror_capable() true
#define lockdep_assert_held(m) assert(locked)
#define mutex_trylock(m) (!locked && (locked = true))
#define mutex_unlock(m) (locked = false)
#define pr_warn(...) ((void)0)
#define wmb() ((void)0)
#define smp_store_release(p,v) (*(p) = (v))
#define cancel_delayed_work(w) ((void)0)
#define IS_ERR(p) (!(p))
#define PTR_ERR(p) (-ENOMEM)
#define kfree_sensitive(p) free(p)
#define copy_to_user(d,s,n) (memcpy(d,s,n),0)
#define copy_from_user(d,s,n) (memcpy(d,s,n),0)
#define ktime_get_ns() now_ns
#define record_cycles(c) assert((c) == 90)
static void *memdup_user(void *p, size_t n) {
    void *copy = malloc(n);
    assert(copy);
    return memcpy(copy,p,n);
}
static struct { _Alignas(128) u8 base[65536]; u32 size; } npu;
static u32 readl(const u8 *p) { u32 v; memcpy(&v,p,4); return v; }
static void writel(u32 v, u8 *p) { memcpy(p,&v,4); }
static bool locked, running = true, fault, negotiated;
static u32 sequence, clock_hz = 100000000, rx_cx_batches, rx_active_generation;
static u64 now_ns, next_ns, rx_end_ns;
static int mirror_core, calls;
static void *rx_owner;
struct mailbox_msg { u32 msg1,msg2,msg3,msg4; };
static int mbox_send_msg(int *core, struct mailbox_msg *req, void *ack,
                         void (*reply)(void *, struct mailbox_msg *)) {
    u32 words[4];
    struct mailbox_msg result;
    assert(core == &mirror_core && locked);
    memcpy(words, req, sizeof(words));
    if (req->msg2) calls++;
    assert(mirror_net(npu.base + MIRROR_OFFSET, words));
    if (corrupt == -2 && req->msg2) words[1] ^= 1;
    memcpy(&result, words, sizeof(words));
    reply(ack, &result);
    return 0;
}
'''

WRAPPER = r'''
void reset_model(int error) {
    memset(&npu, 0, sizeof(npu));
    npu.size = sizeof(npu.base);
    writel(MIRROR_COOKIE, npu.base + MIRROR_OFFSET + 4092);
    writel(7, npu.base + RX_CONTROL);
    rx_active_generation = 7;
    rx_owner = &npu;
    rx_end_ns = 1;
    locked = fault = negotiated = false;
    calls = rx_cx_batches = now_ns = next_ns = 0;
    corrupt = error;
}
long submit(void *data, int wide) {
    now_ns += 5 * NSEC_PER_MSEC;
    return wide ? account_ioctl(data) : flow_ioctl(data);
}
int replies(void) { return rx_cx_batches; }
int requests(void) { return calls; }
'''

MAIN = r'''
static struct dpdk_delta_batch sample(u32 n) {
    struct dpdk_delta_batch a = { .count = n };
    a.rule[0] = (struct dpdk_rule){.family=4,.bits=13,.proto=6,
        .first={0,255},.last={1,0},.dst={10,0x80}};
    a.rule[1] = (struct dpdk_rule){.family=4,.last={255,255}};
    a.rule[7] = (struct dpdk_rule){.family=6,.bits=127,.last={255,255}};
    for (unsigned i=0; i<n; i++) {
        struct dpdk_delta *d = a.delta + i;
        d->tuple.family = i%4 < 2 ? 4 : 6;
        d->tuple.proto = i%4 ? 17 : 6;
        d->tuple.dport[0] = 1;
        d->tuple.pad[0] = i/2;
        d->tuple.pad[1] = i%2;
        if (d->tuple.family == 4) {
            d->tuple.dst[0] = 10;
            d->tuple.dst[1] = 0x87;
        } else d->tuple.dst[15] = i%4 == 2 ? 1 : 2;
        d->lo = 0xffffffff;
        d->hi = 0xffff;
    }
    return a;
}
int main(void) {
    static const u8 ids[] = {1,2,8,0};
    struct dpdk_delta_batch a;
    struct dpdk_totals sentinel;
    memset(&sentinel, 0xa5, sizeof(sentinel));
    reset_model(-1);
    for (unsigned i=1; i<=32; i++) {
        a = sample(i);
        assert(!submit(&a,1) && rx_cx_batches == i && !fault);
        assert(!a.totals.largest && a.totals.client[0][1]==(i==1 ? 65535 : 131071));
        for (unsigned j=0; j<32; j++)
            assert(a.totals.match[j] == (j<i ? ids[j%4] : 0));
    }
    assert(account_ioctl(&a) == -EAGAIN && calls==32 && !fault);
    a = sample(32);
    memset(a.delta, 0, sizeof(a.delta));
    for (int i=0; i<32; i++) {
        a.delta[i].tuple.family = 6;
        a.delta[i].tuple.proto = 6;
        a.delta[i].tuple.pad[0] = 31;
    }
    a.rule[7].bits = 128;
    assert(!submit(&a,1) && !a.totals.largest && a.totals.match[31]==8);
    a.delta[0].lo=1;
    assert(!submit(&a,1) && a.totals.largest==31);
    a = sample(1);
    a.delta[0].tuple.pad[0]=1;
    assert(submit(&a,1) == -EINVAL);
    a = sample(1);
    a.rule[0].bits=33;
    assert(submit(&a,1) == -EINVAL && calls==34 && !fault);
    for (int i=-2; i<(int)sizeof(sentinel); i++) {
        if (i==-1) continue;
        reset_model(i);
        a=sample(9);
        a.totals=sentinel;
        long ret=submit(&a,1);
        assert(ret==(i==-2 ? -EPROTO : -EBADMSG));
        assert(fault && !negotiated && !locked && !rx_owner && !rx_end_ns);
        assert(!rx_active_generation && !readl(npu.base+RX_CONTROL));
        assert(!memcmp(&a.totals,&sentinel,sizeof(sentinel)) && !replies());
        assert(submit(&a,1)==-EHOSTDOWN && requests()==1);
    }
    reset_model(-1);
    rx_owner=NULL;
    assert(!submit(&a,1) && !replies() && !fault);
    puts("PASS v6 batches 1..32, 48-bit carry, first-match, tie, bounds, throttle");
    puts("PASS invalid receipt and 384 consistent-but-wrong byte positions: no output, no seal, no retry");
    return 0;
}
'''


if __name__ == '__main__':
    root = Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory() as tmp:
        exe = Path(tmp) / 'account'
        subprocess.run(['cc', '-std=gnu11', '-O2', '-fno-strict-aliasing', '-Wall', '-Werror',
                        '-fsanitize=undefined,address', '-fno-sanitize-recover=all', '-no-pie',
                        '-I', root / 'src/inc', '-x', 'c', '-', '-o', exe],
                       input=model(root) + MAIN, text=True, check=True)
        subprocess.run([exe], check=True)
