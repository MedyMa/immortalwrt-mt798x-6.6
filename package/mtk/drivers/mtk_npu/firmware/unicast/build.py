#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Embed the matched pair. Without --prebuilt also reproduce with Zephyr SDK 0.17."""
import argparse
import hashlib
import os
from pathlib import Path
import struct
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent
SOURCES = ('start.S', 'link.ld', 'platform.h', 'unicast.h', 'flow.h', 'shadow.h', 'shadow_rx.h', 'mgmt.c', 'offload.c')
IMAGES = ('mgmt', 'offload')
# SHA-256 of the ordered binary SHA-256 digests of SOURCES, mgmt.bin and
# offload.bin. Keep the source and prebuilt images pinned as a unit.
EXPECTED = '21083852ad40b39403e800de8c71a8323f115590031070339cd1969f4dfaa25e'
FLAGS = ('-O2 -mabi=call0 -mtext-section-literals -ffreestanding -fno-builtin '
         '-fno-jump-tables -fno-tree-loop-distribute-patterns -fno-strict-aliasing '
         '-nostdlib -Wall -Werror -Wextra').split()


def rebuild(folder, inputs):
    cross = os.environ.get('MTK_XTENSA_CROSS', 'xtensa-dc233c_zephyr-elf-')

    def run(tool, *args):
        subprocess.run([cross + tool, *args], cwd=folder, check=True)

    for name in SOURCES:
        (folder / name).write_bytes(inputs[name])
        if name.endswith(('.c', '.S')):
            run('gcc', *FLAGS, '-fstack-usage', '-c', name, '-o', Path(name).stem + '.o')
    for name in IMAGES:
        # call0, interrupts masked, no recursion. Sum even mutually exclusive
        # frames and keep the bottom 3 KiB of each 32 KiB DTCM off the stack.
        frames = (folder / (name + '.su')).read_text().splitlines()
        used = 0
        for line in frames:
            _, size, kind = line.rsplit('\t', 2)
            if kind != 'static':
                raise SystemExit('Non-static stack in ' + name)
            used += int(size)
        if not used or used > 32768 - 3072:
            raise SystemExit(f'Invalid stack budget for {name}: {used}')
        run('ld', '-nostdlib', '-T', 'link.ld', '-o', name + '.elf', 'start.o', name + '.o')
        run('objcopy', '-O', 'binary', '-j', '.text', name + '.elf', name + '.bin')
        if (folder / (name + '.bin')).read_bytes() != inputs[name + '.bin']:
            raise SystemExit('Xtensa rebuild differs for ' + name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--prebuilt', action='store_true')
    parser.add_argument('header', type=Path)
    args = parser.parse_args()
    names = SOURCES + tuple(name + '.bin' for name in IMAGES)
    inputs = {name: (ROOT / name).read_bytes() for name in names}
    digest = hashlib.sha256()
    for data in inputs.values():
        digest.update(hashlib.sha256(data).digest())
    if digest.hexdigest() != EXPECTED:
        raise SystemExit('Mismatched MT7988 unicast source or firmware')
    if not args.prebuilt:
        with tempfile.TemporaryDirectory() as tmp:
            rebuild(Path(tmp), inputs)
    header = ['/* SPDX-License-Identifier: GPL-2.0-only */']
    for name in IMAGES:
        data = inputs[name + '.bin']
        if not data or len(data) % 4 or len(data) > 32768:
            raise SystemExit('Invalid ITCM image ' + name)
        header.append('static const u32 ' + name + '_code[] = {')
        for i in range(0, len(data), 24):
            words = struct.iter_unpack('<I', data[i:i+24])
            header.append('\t' + ', '.join('0x%08x' % w for w in words) + ',')
        header.append('};')
    args.header.write_text('\n'.join(header) + '\n')


if __name__ == '__main__':
    main()
