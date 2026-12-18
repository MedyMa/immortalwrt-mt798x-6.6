#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Build an optional, independently pinned RX observer over the normal v6 image."""
import argparse
import hashlib
import os
import struct
import subprocess
import tempfile
from pathlib import Path
from zlib import crc32
import build

ROOT = Path(__file__).resolve().parent
SITE = 0x5b7f
SOURCES = '81888be3607d3966aeedb1c3f6d30d68ecd9628e9251708896f6ca062dd4721a'
EXPECTED = '402a8d802699601f0ef7f6a2d7788d90a6f3d18040a0e9e10b40b909c12e4cb2'


def assemble(prefix, tmp):
    def run(tool, *args):
        subprocess.run([prefix + tool, *args], cwd=tmp, check=True)

    for src in ('tdma.S', 'tdma.c'):
        # Keep the RX entry at the previous 112 bytes with dc233c SDK 0.17.
        run('gcc', '-Os', '-fno-tree-dominator-opts', '-fno-tree-loop-optimize', '-fno-tree-forwprop',
            '-mabi=windowed', '-mtext-section-literals', '-mno-longcalls',
            '-ffreestanding', '-fno-builtin', '-fno-jump-tables', '-nostdlib',
            '-Wall', '-Wframe-larger-than=96', '-Werror', '-c', ROOT / src, '-o', src + '.o')
    run('ld', '--no-relax', '-T', ROOT / 'tdma.ld', 'tdma.S.o', 'tdma.c.o', '-o', 'rx.elf')
    code = b''
    for part in ('rxsite', 'rxtap'):
        run('objcopy', '-O', 'binary', '-j', '.' + part, 'rx.elf', part)
        code += (Path(tmp) / part).read_bytes()
    return code


def image(original, code):
    if hashlib.sha256(original).hexdigest() != build.EXPECTED:
        raise ValueError('wrong CX0 image')
    hdr = bytearray(original[:112])
    off = 112 + sum((struct.unpack_from('<I', hdr, i)[0] + 31) & ~31 for i in (52, 68))
    if (struct.unpack_from('<I', hdr, 84)[0] != 0xe000 or
            original[off+SITE-5:off+SITE+6].hex() != '0c1a257e03167aff30e603' or
            not 3 < len(code) <= 5123):
        raise ValueError('RX task or reserved SRAM layout changed')
    payload = bytearray(original[112:off+0xe000])
    payload[off-112+SITE:off-112+SITE+3] = code[:3]
    payload += code[3:].ljust(5120, b'\0') + bytes(3072)
    payload += original[off+0xe000:].replace(b'cx0-net-v6-', b'cx0-rxt-v6-')
    struct.pack_into('<I', hdr, 84, 0x10000)
    struct.pack_into('<4I', hdr, 32, crc32(hdr[48:]), len(payload), crc32(payload), 112+len(payload))
    struct.pack_into('<I', hdr, 8, 0)
    struct.pack_into('<I', hdr, 8, crc32(hdr[:48]))
    return hdr + payload


def sources():
    return hashlib.sha256(b''.join((ROOT / name).read_bytes() + b'\0'
                                   for name in ('tdma.S', 'tdma.ld', 'tdma.c'))).hexdigest()


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('base', type=Path)
    ap.add_argument('output', type=Path)
    ap.add_argument('--prebuilt', action='store_true')
    args = ap.parse_args()
    code = (ROOT / 'tdma.bin').read_bytes()
    if sources() != SOURCES:
        raise SystemExit('RX sources changed')
    if not args.prebuilt:
        with tempfile.TemporaryDirectory() as tmp:
            if code != assemble(os.getenv('MTK_XTENSA_CROSS', 'xtensa-dc233c_zephyr-elf-'), tmp):
                raise SystemExit('RX machine code differs')
    result = image(args.base.read_bytes(), code)
    if hashlib.sha256(result).hexdigest() != EXPECTED:
        raise SystemExit('RX image differs')
    with args.output.open('xb') as out:
        out.write(result)
    print(EXPECTED, args.output)
