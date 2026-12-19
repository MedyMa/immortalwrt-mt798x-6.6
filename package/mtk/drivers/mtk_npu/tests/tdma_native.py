#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Fault-inject TDMA_GLO_CFG0 in the real RX window and live snapshot handlers."""
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1] / 'src'
tdma = (root / 'tdma.c').read_text()
header = (root / 'inc/npu/tdma.h').read_text()
mirror = (root / 'mirror.c').read_text()


def section(src, begin, end):
    return src[src.index(begin):src.index(end, src.index(begin))]


# Reuse only the fake kernel definitions, without running the progress suite.
progress = Path(__file__).with_name('tdma_progress.py').read_text()
stub = section(progress, '#include <stdint.h>', 'static int reset_at;')
mmio = r'''
static u64 started_ns;
static unsigned cfg_read, fail_on;
static u32 bad_cfg;
static u32 tdma_read(unsigned off)
{
    assert(off % 4 == 0 && off / 4 < ARRAY_SIZE(regs));
    if (off == TDMA_GLO_CFG0 && ++cfg_read == fail_on)
        return bad_cfg;
    return regs[off / 4];
}
static bool mtk_npu_netsys_tdma_pages(u32 *pages)
{
    *pages = 0;
    return true;
}
'''
tests = r'''
int main(void)
{
    const u32 valid = TX_DMA_EN | TX_DMA_BUSY | RX_DMA_EN | RX_DMA_BUSY | PKT_WCOMP;
    const u32 invalid[] = {valid | LB_MODE, U32_MAX, 0, valid & ~RX_DMA_EN};
    struct file f = {.id = 1};
    struct seq_file s = {.file = &f};
    u32 before[ARRAY_SIZE(regs)], live[24], masks[3];
    unsigned int cmd = _IOR('R', 0x76, __u32[3]);
    struct rx_sample *sample = (void *)((char *)memory + RX_CONTROL + RX_LINE);

    f.private_data = &s;
    regs[TDMA_GLO_CFG0 / 4] = valid;
    for (unsigned i = 0; i < TDMA_RING_NUM; i++) {
        regs[TDMA_RX_BASE_X(i) / 4] = 0x09818000 + i * 0x3250;
        regs[TDMA_RX_MAX_CNT_X(i) / 4] = 52;
        regs[TDMA_RX_CRX_IDX_X(i) / 4] = 51;
    }
    memcpy(before, regs, sizeof(regs));

    for (unsigned i = 0; i < ARRAY_SIZE(invalid); i++) {
        bad_cfg = invalid[i];
        for (unsigned n = 1; n <= 2; n++) {
            now += 2 * NSEC_PER_SEC;
            cfg_read = 0;
            fail_on = n;
            assert(rx_open(NULL, &f) == -EOPNOTSUPP && cfg_read == n);
            assert(!rx_owner && !rx_active_generation && !memory[RX_CONTROL / 4]);

            fail_on = cfg_read = 0;
            assert(!rx_open(NULL, &f) && cfg_read == 2);
            *sample = (struct rx_sample){
                .generation = rx_generation, .end = ~rx_generation, .attempts = 1,
                .candidates = 1, .frames = 1, .bytes = 64, .peak_pending = 1,
                .wdma = 1, .from_wdma = 1, .wifi_bytes = 64
            };
            cfg_read = 0;
            fail_on = n;
            assert(rx_show(&s, NULL) == -ENODATA && cfg_read == n);
            assert(!rx_owner && !rx_active_generation && !memory[RX_CONTROL / 4]);
            assert(rx_progress_show(&s, NULL) == -ENODATA);
            assert(rx_progress_ioctl(&f, cmd, (unsigned long)masks) == -ENODATA);
        }
        /* rx_live takes two complete layout snapshots on either side of DDONE. */
        for (unsigned n = 1; n <= 4; n++) {
            cfg_read = 0;
            fail_on = n;
            memset(live, 0x5a, sizeof(live));
            assert(rx_live(live) == (n <= 2 ? -EOPNOTSUPP : -EAGAIN));
            assert(cfg_read == n);
            for (unsigned j = 0; j < ARRAY_SIZE(live); j++)
                assert(live[j] == 0x5a5a5a5a);
        }
        assert(!memcmp(before, regs, sizeof(regs)));
    }

    /* Transient faults do not prevent later native captures, even while busy. */
    fail_on = cfg_read = 0;
    now += 2 * NSEC_PER_SEC;
    assert(!rx_open(NULL, &f));
    sample->generation = rx_generation;
    sample->end = ~rx_generation;
    regs[TDMA_RX_DRX_IDX_X(0) / 4] = 1;
    assert(!rx_show(&s, NULL) && cfg_read == 4);
    assert(!rx_progress_ioctl(&f, cmd, (unsigned long)masks));
    assert(masks[0] == rx_generation && !masks[1] && masks[2] == 1);
    assert(!rx_live(live) && cfg_read == 8 && live[4] == 15);
    puts("PASS native TDMA open/seal/live: LB_MODE, all ones, stopped RX and recovery");
}
'''
code = (stub + (root / 'inc/npu/mirror-abi.h').read_text() +
        section(header, '/* TDMA */', 'bool mtk_npu_tdma_rx_layout') + mmio +
        section(tdma, 'bool mtk_npu_tdma_rx_layout', 'static int tdma_trm_hw_dump') +
        section(mirror, '#define RX_CONTROL', '/* Never wait for the watchdog') +
        section(mirror, 'static bool rx_collect(', 'static const struct proc_ops rx_ops') +
        section(mirror, '#define RX_LIVE', 'static long mirror_ioctl') + tests)
with tempfile.TemporaryDirectory() as tmp:
    prog = Path(tmp) / 'native'
    subprocess.run(['cc', '-Werror', '-fsanitize=undefined,address', '-no-pie',
                    '-fno-sanitize-recover=all', '-x', 'c', '-', '-o', prog],
                   input=code, text=True, check=True)
    subprocess.run([prog], check=True)
