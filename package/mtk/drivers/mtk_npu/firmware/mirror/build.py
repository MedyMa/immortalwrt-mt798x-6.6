#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Build a separate unsigned MT7988 ReBB offload image for the DPDK sampler."""
import argparse
import hashlib
import os
from pathlib import Path
import struct
import subprocess
import tempfile
from zlib import crc32

HERE = Path(__file__).resolve().parent
OFFLOAD = 'afab55917f3b9c3e55fbe8deb9696442218f182157e76e3789a726f9d11372e2'
MGMT = 'a328f61c31d6a4f6f30bf416b78be29159bceeba7883875d6714d3be9924d5de'
# Pin the complete candidate, including the generated Xtensa machine code.
EXPECTED = 'd83e9b5c44860bb11d80658b7835976f2aa514ef2472191a8687904f0a3bee8a'
SITE = 0x56e0
SOURCES = 'a1743763d5b90b32db7b1a830c8d9c566d24c4ab7eed153caf69962037b335fd'


def vendor(role, digest):
    path = HERE.parent / 'rebb' / ('mt7988_' + role) / ('tops-' + role + '.img')
    blob = path.read_bytes()
    if hashlib.sha256(blob).hexdigest() != digest:
        raise SystemExit(f'Unsupported ReBB image: {path}')
    return blob


def assemble(prefix, directory):
    def run(tool, *args):
        subprocess.run([prefix + tool, *args], cwd=directory, check=True)

    objects = []
    for src in ('dispatch.S', 'mirror.c'):
        objects.append(src + '.o')
        run('gcc', '-Os', '-mabi=windowed', '-mtext-section-literals', '-mno-longcalls',
            '-ffreestanding', '-fno-builtin', '-fno-jump-tables', '-nostdlib',
            '-Wall', '-Werror', '-c', HERE / src, '-o', objects[-1])
    run('ld', '--no-relax', '-T', HERE / 'layout.ld', *objects, '-o', 'mirror.elf')
    sections = []
    for name in ('site', 'extension', 'mailbox'):
        run('objcopy', '-O', 'binary', '-j', '.' + name, 'mirror.elf', name)
        sections.append((Path(directory) / name).read_bytes())
    return sections


def build(image, site, code, page):
    header = bytearray(image[:112])
    parts = []
    offset = len(header)
    for i in range(4):
        size, = struct.unpack_from('<I', header, 52 + i * 16)
        parts.append(image[offset:offset + size])
        offset += (size + 31) & ~31
    l2 = bytearray(parts[2])
    # ReBB f195e6c clears its BSS immediately after L2. Check both the
    # reserved window and the literal addresses of the displaced loads.
    if (len(l2) != 0xa8e0 or struct.unpack_from('<II', l2, 0x64) != (0x4e10a8e0, 0x4e10b8f0) or
            struct.unpack_from('<II', l2, 0x154) != (0x09610b00, 0x09610b04) or
            l2[SITE:SITE+6] != bytes.fromhex('319dea419dea') or
            site != bytes.fromhex('064b1af02000') or not 0 < len(code) <= 4096 or
            page != bytes(4092) + struct.pack('<I', 0x52345031)):
        raise SystemExit('Unexpected ReBB dispatch site or CX0 section layout')
    l2[SITE:SITE+6] = site
    parts[2] = l2.ljust(0xc000, b'\0') + code.ljust(4096, b'\0') + page

    # One additional property pair shifts each existing string by eight bytes.
    meta = parts[3]
    offsets = [n + 8 for n in struct.unpack_from('<8I', meta, 4)]
    key = b'r4-mirror\0'
    pos = len(meta) + 8
    parts[3] = (struct.pack('<11I', 5, *offsets, pos, pos + len(key)) +
                meta[36:] + key + b'cx0-net-v6-clust-com-d000\0')

    payload = bytearray()
    for i, part in enumerate(parts):
        struct.pack_into('<I', header, 52 + i * 16, len(part))
        payload.extend(part)
        payload.extend(bytes(-len(part) % 32))
    struct.pack_into('<4I', header, 32, crc32(header[48:]), len(payload),
                     crc32(payload), len(header) + len(payload))
    struct.pack_into('<I', header, 8, 0)
    struct.pack_into('<I', header, 8, crc32(header[:48]))
    return header + payload


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    parser.add_argument('--prebuilt', action='store_true',
                        help='Use bundled CX0 code instead of the Zephyr 0.17.0 dc233c SDK')
    args = parser.parse_args()
    vendor('mgmt', MGMT)
    image = vendor('offload', OFFLOAD)
    if args.prebuilt:
        # cx0.bin contains just the six-byte branch and the linked extension.
        # Rebuild without --prebuilt to verify the same full image digest.
        sources = hashlib.sha256()
        for name in ('dispatch.S', 'layout.ld', 'mirror.c', 'mirror.h'):
            sources.update((HERE / name).read_bytes() + b'\0')
        if sources.hexdigest() != SOURCES:
            raise SystemExit('CX0 sources changed. Rebuild and revalidate cx0.bin.')
        blob = (HERE / 'cx0.bin').read_bytes()
        result = build(image, blob[:6], blob[6:], bytes(4092) + struct.pack('<I', 0x52345031))
    else:
        prefix = os.getenv('MTK_XTENSA_CROSS', 'xtensa-dc233c_zephyr-elf-')
        with tempfile.TemporaryDirectory() as tmp:
            site, code, page = assemble(prefix, tmp)
            result = build(image, site, code, page)
            if (HERE / 'cx0.bin').read_bytes() != site + code:
                raise SystemExit('Bundled cx0.bin differs from the rebuilt extension.')
    if hashlib.sha256(result).hexdigest() != EXPECTED:
        raise SystemExit('Unexpected CX0 image. Check the SDK and revalidate changes.')
    with args.output.open('xb') as f:
        f.write(result)
    print(EXPECTED, args.output)


if __name__ == '__main__':
    main()
