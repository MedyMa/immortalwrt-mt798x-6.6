#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile the real cold-boot selector against a mock firmware loader."""
from pathlib import Path
import subprocess
import tempfile
import sys
import errno
import struct
from unittest.mock import patch, mock_open

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import verify_account as v
import verify_cooperation as joint


def pin_blob(pins):
    return b"".join(s.encode() + b"\0" for s in pins.values())


for pins in (v.REBB_F195E6C, v.REBB_RX7):
    assert v.rebb_pins(pin_blob(pins)) == pins
for mix in (b"", pin_blob(v.REBB_RX7)[:-1], pin_blob(v.REBB_RX7) + pin_blob(v.REBB_F195E6C)):
    try:
        v.rebb_pins(mix)
    except ValueError:
        pass
    else:
        raise AssertionError("accepted ambiguous or incomplete ReBB profile")
print("PASS independent v6/v7 firmware sets, ambiguous and incomplete module rejected")

# Exercise both real reader ABIs without opening any device.
def snapshot(*answers):
    with patch('builtins.open', mock_open()), patch.object(joint.fcntl, 'ioctl', side_effect=answers) as call:
        try:
            return joint.rx_snapshot()
        finally:
            expected = [0x80605282, 0x80605275][:len(answers)]
            assert [row.args[1] for row in call.call_args_list] == expected


words = [1, 0, 0, 0, 15, 0, 0, 0] + [51]*4 + [0]*12
sample = struct.pack('<24I', *words)
assert snapshot(sample) == snapshot(OSError(errno.ENOTTY, 'old'), sample)
for error in (errno.EPROTO, errno.EOPNOTSUPP, errno.EPERM, errno.EAGAIN):
    try:
        snapshot(OSError(error, 'unavailable'))
    except OSError as ex:
        assert ex.errno == error
    else:
        raise AssertionError('silenced checked RX failure')
for idx, bad in ((3, 0xffffffff), (4, 16), (5, 1), (6, 1), (7, 1), (12, 52)):
    row = words.copy()
    row[idx] = bad
    try:
        snapshot(struct.pack('<24I', *row))
    except ValueError:
        continue
    raise AssertionError('accepted invalid TDMA head')
print('PASS checked/legacy cooperation reader, four errors and six malformed snapshots')


source = (Path(__file__).resolve().parents[1] / 'src/firmware.c').read_text()
selector = source[source.index('static bool try_extension('):
                  source.index('static int mtk_npu_fw_bring_up_core(')]
mock = r'''
#include <assert.h>
#include <stdbool.h>
#include <string.h>
#define NPU_MGMT_IMG "management"
#define NPU_OFFLOAD_IMG "stock"
#define NPU_RX_IMG "combined"
#define NPU_MIRROR_IMG "classifier"
#define NPU_NOTICE(...) ((void)0)
static struct {int dev;} npu;
static bool rx_observer;
struct firmware {int state; int refs;};
static struct firmware images[3];
static int requests;
static bool image_matches(const struct firmware *fw, const char *digest)
{
    assert(strlen(digest) == 64);
    return fw->state == 2;
}
static int request_firmware_direct(const struct firmware **out, const char *path, int dev)
{
    int i = !strcmp(path, NPU_RX_IMG) ? 2 : 1;
    assert(dev == npu.dev && (i == 2 || !strcmp(path, NPU_MIRROR_IMG)));
    assert(!(requests & (1 << i)));
    requests |= 1 << i;
    if (!images[i].state) return -1;
    ++images[i].refs;
    *out = &images[i];
    return 0;
}
static void release_firmware(const struct firmware *fw)
{
    assert(fw->refs == 1);
    --images[fw-images].refs;
}
'''
tests = r'''
int main(void)
{
    const struct firmware *fw = images;
    assert(!select_mirror(NPU_MGMT_IMG, &fw));
    images[0].state = 2;
    assert(select_mirror(NPU_MGMT_IMG, &fw));
    assert(!select_mirror("unrelated", &fw) && !requests);
    for (int stock = 1; stock <= 2; ++stock)
    for (int base = 0; base <= 2; ++base)
    for (int rx = 0; rx <= 2; ++rx)
    for (int enabled = 0; enabled <= 1; ++enabled) {
        rx_observer = enabled;
        requests = 0;
        images[0] = (struct firmware){stock, 1};
        images[1].state = base;
        images[2].state = rx;
        fw = images;
        int expect = stock != 2 ? 0 : enabled && rx == 2 ? 2 : base == 2;
        assert(select_mirror(NPU_OFFLOAD_IMG, &fw) == (expect != 0));
        assert(fw == images+expect);
        if (expect) assert(rx_observer == (expect == 2));
        assert(requests == (stock != 2 ? 0 : !enabled ? 2 : rx == 2 ? 4 : 6));
        release_firmware(fw);
        for (int i = 0; i < 3; ++i) assert(!images[i].refs);
    }
}
'''
with tempfile.TemporaryDirectory() as tmp:
    exe = Path(tmp) / 'test'
    subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-x', 'c', '-', '-o', exe],
                   input=mock + selector + tests, text=True, check=True)
    subprocess.run([exe], check=True)
print('PASS management validation, 36 image selections and release accounting')
