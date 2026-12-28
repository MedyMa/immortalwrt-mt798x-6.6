#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Build an optional, independently pinned RX observer over the normal v6 image."""
import argparse
import hashlib
import os
import re
import struct
import subprocess
import tempfile
from pathlib import Path
from zlib import crc32
import build

ROOT = Path(__file__).resolve().parent
SITE = 0x5ca3
SOURCES = '97d50c0fc0d9da9266346f5b1c377658c4387de9acc87a07f77cd2cc9912e87a'
EXPECTED = '507e945e05927522c844d3966ae2f90f2f493033654dc08039f64a96ef9f3f25'


def assemble(prefix, tmp):
    def run(tool, *args):
        subprocess.run([prefix + tool, *args], cwd=tmp, check=True)

    for src in ('tdma.S', 'tdma.c'):
        # Keep the RX entry at the previous 112 bytes with dc233c SDK 0.17.
        run('gcc', '-Os', '-fno-tree-dominator-opts', '-fno-tree-loop-optimize',
            '-fno-tree-forwprop', '-fno-code-hoisting', '-fno-thread-jumps',
            '-save-temps=obj', '-fstack-usage',
            '-mabi=windowed', '-mtext-section-literals', '-mno-longcalls',
            '-ffreestanding', '-fno-builtin', '-fno-jump-tables', '-nostdlib',
            '-Wall', '-Wframe-larger-than=80', '-Werror', '-c', ROOT / src, '-o', src + '.o')
    # Frame warnings exclude ABI overhead. Require a single leaf and
    # include the Xtensa register window in the stock RX stack budget.
    usage = (Path(tmp) / 'tdma.c.su').read_text().splitlines()
    if len(usage) != 1 or not usage[0].endswith(':observe_rx\t112\tstatic'):
        raise SystemExit('unexpected RX call or stack usage')
    # Only the vendor dispatch stub uses sub-word accesses. Use the
    # compiler output here, since the linked text also embeds literals.
    asm = (Path(tmp) / 'tdma.c.s').read_text()
    if re.search(r'(?m)^\s*(?:l8ui|l16ui|l16si|s8i|s16i)\b', asm):
        raise SystemExit('RX observer must use word-only memory accesses')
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
            original[off+SITE-5:off+SITE+6].hex() != '0c1aa59603167aff30e603' or
            not 3 < len(code) <= 5123):
        raise ValueError('RX task or reserved SRAM layout changed')
    payload = bytearray(original[112:off+0xe000])
    payload[off-112+SITE:off-112+SITE+3] = code[:3]
    payload += code[3:].ljust(5120, b'\0') + bytes(3072)
    payload += original[off+0xe000:].replace(b'cx0-net-v6-', b'cx0-rxt-v7-')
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
