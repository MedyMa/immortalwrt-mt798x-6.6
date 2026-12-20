#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Cross-build real kernel grants -> TOPS -> sysfs against emulated MMIO.

No pointers are passed between executables. Relocate the two 32-bit DMA
addresses to the test allocator, keeping all actual wire records intact.
"""
from pathlib import Path
import os
import re
import runpy
import subprocess
import tempfile

here = Path(__file__).resolve().parent
tree = next(p for p in here.parents if (p / 'target/linux/mediatek').is_dir())
registry = runpy.run_path(str(here / 'wdma_lifetime.py'))
model = runpy.run_path(str(here / 'wdma_shadow.py'))
impl, = (tree / 'target/linux/mediatek').glob('files-*/drivers/net/ethernet/mediatek/mtk_wdma_shadow.c')
header = impl.parents[4] / 'include/linux/mtk_wdma_shadow.h'
ap = here.parent / 'src/wdma-shadow.c'
shape = (tree / 'package/mtk/drivers/warp/src/warp_wdma_format.h').read_text()
shape = shape[shape.index('struct warp_dma_shape {'):shape.index('static void warp_dma_shape_dump')]


def code(path):
    return re.sub(r'^#include .*$', '', path.read_text(), flags=re.M)


producer = registry['STUB'].replace('0x40000000ULL', '0x44200000ULL').replace(
    'ram[8 *', 'ram[20 *').replace('pages[8]', 'pages[20]')
producer += code(header) + code(impl)
producer += registry['TEST'].split('int main(void)')[0] + r'''
int main(void)
{
    for (int i = 0; i < 3; ++i) {
        regs[i][0] = 0x44080000 + i * 65536;
        regs[i][1] = i ? 2048 : 512;
        set[i] = (struct mtk_shadow_ring){ regs[i], regs[i], &mib[i], &fmt, &pcie,
                   &owner, regs[i][0], regs[i][1], i ? 16 : 32 };
    }
    mtk_shadow_online(0, set, &phase);
    add(&rx, 0, 2048, 1);
    add(&tx, 4096, 2048, 2);
    add(&hif, 0x100000, 65536, 3);
    assert(!claim() && s->pins == 3 && s->online == 7);
    header = 0x4439f000;
    skb.data = ram + 0x20002;
    skb.len = 120;
    dma[0] = virt_to_phys(skb.data);
    mib[1] = 0xffffffffu; /* after one PAO frame, before host TX */
    host();
    assert(skb.refs == 1 && s->host_packets == 1 && !s->denied);
    u32 block = host_group(header) * SH_HOST_WAYS / SH_HOST_BLOCK;
    u32 page = dma[0] >> 22;
    assert(ctrl[SH_TABLE(page)/4] == s->tables[page].dma);
    assert(ctrl[SH_HOST_DIR(block)/4] == s->host[block].dma);
    ctrl[SH_TABLE(page)/4] = 0x44380000;
    ctrl[SH_HOST_DIR(block)/4] = 0x44340000;
    assert(fwrite(ctrl, sizeof(ctrl), 1, stdout) == 1);
    assert(fwrite(s->tables[page].words, SH_TABLE_BYTES, 1, stdout) == 1);
    assert(fwrite(s->host[block].records, SH_TABLE_BYTES, 1, stdout) == 1);
    mtk_shadow_host_done(header);
    mtk_shadow_del(&rx);
    mtk_shadow_del(&tx);
    mtk_shadow_del(&hif);
    mtk_shadow_drop(s, true);
    mtk_shadow_offline(0);
    ok();
    assert(!pages[16].refs);
    return 0;
}
'''

reader = model['source'].split('int main(void)')[0] + r'''
#include <stdbool.h>
typedef u32 __le32;
#define WDMA_PORT3 3
#define le32_to_cpu(x) (x)
#define BIT(i) (1u << (i))
#define dma_rmb() memw()
#define READ_ONCE(x) (x)
''' + shape + r'''
static void layout(void)
{
    struct warp_dma_shape s = {};
    const u32 rx = D_LS0 | D_LEN(64), tx = D_LS0 | (128u << 16);
    u32 a[8] = { DATA, rx, 0, 0, WDMA_PORT3 << 16 };
    u32 b[4] = { HDR, tx };

    warp_dma_shape_read(&s, a, true);
    a[1] |= D_DDONE;
    warp_dma_shape_read(&s, a, true);
    a[1] = 0;
    warp_dma_shape_read(&s, a, true);
    a[1] = rx | 4;
    warp_dma_shape_read(&s, a, true);
    a[4] = 0;
    warp_dma_shape_read(&s, a, true);
    a[4] = WDMA_PORT3 << 16;
    a[1] = D_LS0 | D_LEN(1537);
    warp_dma_shape_read(&s, a, true);
    a[1] = rx;
    a[0] = 0u - 64;
    warp_dma_shape_read(&s, a, true);
    a[0]++;
    warp_dma_shape_read(&s, a, true);
    assert(s.stable == 8 && s.done == 1 && s.split == 1 && s.port_mismatch == 1);
    assert(s.extended == 1 && s.size_mismatch == 1 && s.crossing == 1 && s.low_ok == 2);
    warp_dma_shape_read(&s, b, false);
    b[1] = tx | 1;
    warp_dma_shape_read(&s, b, false);
    b[1] = D_LS0 | (96u << 16);
    warp_dma_shape_read(&s, b, false);
    b[1] = tx;
    b[0] |= 1;
    warp_dma_shape_read(&s, b, false);
    b[0] = 0;
    warp_dma_shape_read(&s, b, false);
    b[3] = 1;
    warp_dma_shape_read(&s, b, false);
    b[3] = 16;
    warp_dma_shape_read(&s, b, false);
    b[1] |= D_DDONE;
    warp_dma_shape_read(&s, b, false);
    assert(s.stable == 16 && s.done == 2 && s.split == 2 && s.size_mismatch == 2);
    assert(s.unaligned == 1 && s.metadata == 1 && s.low_ok == 3 && s.high_ok == 1 && s.below == 1);
    assert(s.stable == s.done + s.split + s.port_mismatch + s.extended + s.size_mismatch +
           s.metadata + s.unaligned + s.below + s.crossing + s.low_ok + s.high_ok);
}
int main(void)
{
    layout();
    assert(SHCTL == 0x09811000u && SHCTL + 0x3000 == TXRING);
    assert(SH_STAT(0) - SHCTL == 0x900 && SH_QUEUE(3,0) <= TXRING);
    assert(STATS(0) > COOKIE && STATS(NRX) <= RECEIVED(0,0));
    reset_all();
    assert(fread(word(SHCTL), 0x3000, 1, stdin) == 1);
    assert(fread(word(DIR), 32768, 1, stdin) == 1);
    assert(fread(word(HOST), 32768, 1, stdin) == 1 && getchar() == EOF);
    assert(rd(SH_ACTIVE) == 7);
    SET(SH_READY, 17);
    SET(SH_TEST, 17);
    x[0].mask = o.mask = rd(SH_ACTIVE);
    o.token = 0x12345678;
    for (u32 i = 0; i < 3; i++) {
        o.mark[i].token = o.token;
        assert(!sh_init_queue(&x[0], i));
        assert(!sh_poll(&x[0], &x[0].q[i]));
    }
    marker(0,0,0,o.token,0);
    marker(1,0,1,o.token,0);
    u32 d = offer(0,1,120,0,1);
    SET(d,KEY);
    fill(DATA+0x20002,120,7);
    assert(!sh_poll(&x[0], &x[0].q[1]));
    assert(!sh_consume(&o,0));
    assert(writes==4 && o.frames[0]==1 && o.frames[1]==2 && !o.frames[2]);
    struct warp_dma_shape s = {};
    u32 a = RINGS + 510 * 32;
    warp_dma_shape_read(&s,word(a),true);
    assert(s.v3 == 1 && s.v3_port3 == 1 && !s.legacy && !s.overlap);
    SET(a+4,D_LS0 | (1024u << 16));
    warp_dma_shape_read(&s,word(a),true);
    assert(s.legacy_port3 == 1 && s.legacy==1 && !s.overlap && s.v3==1);
    warp_dma_shape_read(&s,word(d),false);
    SET(d+12,1);
    warp_dma_shape_read(&s,word(d),false);
    SET(d,0);
    warp_dma_shape_read(&s,word(d),false);
    SET(d+12,0);
    warp_dma_shape_read(&s,word(d),false);
    SET(d,KEY);
    SET(d+12,16);
    warp_dma_shape_read(&s,word(d),false);
    assert(s.stable==7 && s.header==1 && s.high==3 && s.high_header==2 && s.head==6);
    sh_report(&x[0]);
    sh_output_report(&o);
    assert(fwrite(word(SHCTL),0x3000,1,stdout)==1);
    return 0;
}
'''

report = registry['STUB'] + code(header) + r'''
#undef cond_resched
#define cond_resched() ((void)0)
static u32 *tear_on, *tear_target, tears;
static u32 moving_readl(const void *p) {
    if (p == tear_on && tears) {
        *tear_target += 2;
        --tears;
    }
    return readl(p);
}
#define readl moving_readl
#define CLUST_L2SRAM_COM 0
#define CLUST_L2SRAM_PKT 0x100000
#define kzalloc(n,f) calloc(1,n)
#define kfree free
#define ARRAY_SIZE(x) (sizeof(x)/sizeof(x[0]))
#define PAGE_SIZE 4096
#define sysfs_emit(b,...) snprintf(b,PAGE_SIZE,__VA_ARGS__)
#define sysfs_emit_at(b,n,...) snprintf((b)+(n),PAGE_SIZE-(n),__VA_ARGS__)
typedef unsigned long long u64;
''' + code(ap) + r'''
static u32 space[0x40000/4];
int main(void)
{
    char text[PAGE_SIZE];
    struct wdma_shadow s = { .base = space, .ctl = space + SH_MAILBOX/4, .active = 7 };
    assert(SH_MAILBOX == 0x11000 && SH_STATS(0) == 0x900);
    assert(MTK_SHADOW_CONTROL_BYTES == 0x3000);
    assert(fread(s.ctl,MTK_SHADOW_CONTROL_BYTES,1,stdin)==1 && getchar()==EOF);
    assert(wdma_shadow_stats(&s,text,true) > 0);
    fputs(text,stdout);
    u32 *seq = s.ctl + SH_STATS(1);
    tear_on = s.ctl + SH_STATS(2) + 64;
    tear_target = seq;
    tears = 1;
    assert(wdma_shadow_stats(&s,text,true)>0 && !tears);
    tears = 4;
    assert(wdma_shadow_stats(&s,text,true)==-EAGAIN && !tears);
    *seq |= 1;
    assert(wdma_shadow_stats(&s,text,true)==-EAGAIN);
    *seq ^= 1;
    space[SH_FAULT(2)/4] = 1;
    assert(wdma_shadow_stats(&s,text,true)>0 && strstr(text,"failed=1"));
    return 0;
}
'''


# Exercise the complete AP claim/release in one synthetic address space.
# Mark everything except the compact mailbox and the exclusive packet windows.
# The entire stock control area, including RX3, must survive both operations.
guard = report.split('static u32 space[')[0] + code(impl)
guard += registry['TEST'].split('int main(void)')[0] + r'''
static u8 sram[0x200000];

static void check_guard(bool released)
{
    for (unsigned i = 0; i < sizeof(sram); i++) {
        unsigned p = i - CLUST_L2SRAM_PKT;
        bool mailbox = i >= 0x11000 && i < 0x14000;
        bool packets = (p >= 0x24000 && p < 0x32000) ||
                       (p >= 0x60000 && p < 0x80000) ||
                       (p >= 0x9c000 && p < 0x9c080) ||
                       (p >= 0xa0000 && p < 0xc0000) ||
                       (p >= 0xe0000 && p < 0x100000);

        if (released || !mailbox)
            assert(sram[i] == (released && (mailbox || packets) ? 0 : 0xa5));
    }
}

int main(void)
{
    struct wdma_shadow *shadow = NULL;

    memset(sram, 0xa5, sizeof(sram));
    for (int i = 0; i < 3; i++) {
        regs[i][0] = 0x60000000 + i * 65536;
        regs[i][1] = 512;
        set[i] = (struct mtk_shadow_ring){ regs[i], regs[i], &mib[i], &fmt, &pcie,
                   &owner, regs[i][0], 512, i ? 16 : 32 };
    }
    mtk_shadow_online(0, set, &phase);
    add(&rx, 0, 2048, 1);
    add(&tx, 65536, 2048, 2);
    add(&hif, 131072, 65536, 3);
    assert(!wdma_shadow_start(&shadow, &tops, sram, true));
    assert(shadow->ctl == sram + 0x11000);
    check_guard(false);
    /* A clean start must not hide a short release after a queue was used. */
    for (unsigned i = 0x13000; i < 0x14000; i++) {
        assert(!sram[i]);
        sram[i] = 0x5a;
    }
    wdma_shadow_release(shadow, true);
    check_guard(true);
    mtk_shadow_del(&rx);
    mtk_shadow_del(&tx);
    mtk_shadow_del(&hif);
    mtk_shadow_offline(0);
    ok();
    return 0;
}
'''


def run(tmp, name, src, data=b''):
    exe = Path(tmp) / name
    subprocess.run([os.environ.get('HOSTCC', 'cc'), '-std=gnu11', '-Wall', '-Wextra',
                    '-Werror', '-Wno-unused-function', '-Wno-unused-variable',
                    '-fno-strict-aliasing', '-O1', '-no-pie', '-ffunction-sections',
                    '-Wl,--gc-sections', '-fsanitize=address,undefined', '-fno-sanitize-recover=all',
                    '-I', str(model['fw']), '-x', 'c', '-', '-o', exe],
                   text=True, input=src, check=True)
    return subprocess.run([exe], input=data, stdout=subprocess.PIPE, check=True).stdout


if __name__ == '__main__':
    with tempfile.TemporaryDirectory(prefix='wdma-abi-') as tmp:
        run(tmp, 'guard', guard)
        print('PASS compact control, packet windows and stock RX guards on start/release')
        msg = run(tmp, 'registry', producer)
        stats = run(tmp, 'observer', reader, msg)
        output = run(tmp, 'ap', report, stats).decode()
    rows = [dict(item.split('=') for item in line.split()) for line in output.splitlines()]
    hdr, train, up, down, quiet = rows
    assert hdr['mask'] == '7' and hdr['tdma_rx'] == '0,1,1,1'
    assert train['s07_token'] == str(0x12345678) and train['canary_id'] == '17'
    assert train['ring_up'] == '00000000,00000001,00000000,00000000'
    assert train['ring_down'] == '00000000,00000000,00000002,00000000'
    assert [q['rx'] for q in rows[2:]] == ['1', '2', '0']
    assert up['up'] == '00000001' and up['bytes'] == '92'
    assert down['down'] == '00000002' and down['bytes'] == '292'
    assert down['pao'] == down['host'] == '1' and not int(quiet['produced'])
    print('PASS registry -> TOPS -> sysfs, WDMA format, Wi-Fi RX, PAO, host TX, torn snapshot and fault')
