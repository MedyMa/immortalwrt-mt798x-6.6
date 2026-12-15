#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Simulate the hardware contract, optionally replay completed slots on Xtensa."""
from pathlib import Path
import hashlib
import os
import random
import re
import struct
import subprocess as sp
import tempfile

ROOT = Path(__file__).resolve().parent
PORTS = (8, 9, 13)
rng = random.Random(7988)
stream = []
expected = []


def beat(rst=0, enable=1, accepted=0, sop=0, eop=0, copy=0, src=0, dst=0,
         n=0, ready=1, online=15, retire=1, word=b''):
    raw = int.from_bytes(word.ljust(16, b'\xf1'), 'little')
    stream.append(f'{rst} {enable} {accepted} {sop} {eop} {copy} {src} {dst} '
                  f'{n} {ready} {online} {retire} {raw:032x}\n')


def begin():
    stream.clear()
    expected.clear()
    beat(rst=1)


def frame(tag, src, dst, size, copy=0, enable=1, jitter=False, **kwargs):
    proto = (b'\x08\x00', b'\x86\xdd', b'\x08\x06', b'\x88\xb5')[tag % 4]
    vlan = (b'', b'\x81\x00\x00\x01', b'\x88\xa8\x00\x02\x81\x00\x00\x03')[tag % 3]
    data = (tag.to_bytes(4, 'little') + b'\x11'*8 + vlan + proto + rng.randbytes(size))[:size]
    for i in range(0, size, 16):
        if jitter and rng.randrange(5) == 1:
            beat(sop=1, ready=0, **kwargs)
        w = data[i:i+16]
        ready = int(rng.randrange(7) != 0) if jitter else kwargs.get('ready', 1)
        beat(accepted=1, sop=int(i == 0), eop=int(i+16 >= size), copy=copy,
             enable=enable if not i or not jitter else 1-enable,
             src=src if not i else 0, dst=dst if not i else 0, n=len(w), word=w,
             **dict(kwargs, ready=ready))
    if enable and not copy and (src in PORTS or dst in PORTS) and 16 <= size <= 1600:
        expected.append((src, dst, data))


def check(name, full=0, bad=0, pending=0, drain=900, **kwargs):
    for _ in range(drain):
        beat(**kwargs)
    Path('input.txt').write_text(''.join(stream))
    sp.run(['vvp', 'sim'], check=True, stdout=sp.DEVNULL, timeout=60)
    lines = Path('output.txt').read_text().splitlines()
    label, *nums = lines.pop().split()
    assert label == 'counts'
    selected, committed, sent, missed, malformed = map(int, nums)
    assert (selected, committed, sent, missed, malformed) == (
        len(expected)+bad, len(expected)-full, len(expected)-full-pending, full, bad
    ), (name, nums, len(expected), full, bad)
    frames, idx, buf, current, due = [], 0, b'', None, None
    producer = [0]*4
    for line in lines:
        fields = line.split()
        if fields[0] == 'done':
            t, r, s = map(int, fields[1:4])
            a, b, c = (int(x, 16) for x in fields[4:])
            assert (t,r,s,a,b,c) == due, (line, due)
            assert producer[r] == s
            producer[r] = (s+1) % 52
            if kwargs.get('retire') == 0:
                assert s < 51 and len(frames) < 204
            frames.append((r,s,a,b,c,buf))
            due, current, buf = None, None, b''
            continue
        assert fields[0] == 'beat' and due is None
        t,r,s,offset,start,last,src,dst,length,count = map(int,fields[1:-1])
        word = int(fields[-1],16).to_bytes(16,'little')
        assert (start == (offset == 0)) and (offset*16 == len(buf))
        if start:
            assert current is None
            current = (r,s,src,dst,length)
        assert current == (r,s,src,dst,length)
        assert 1 <= count <= 16 and (last or count == 16)
        assert word[count:] == bytes(16-count)
        buf += word[:count]
        if last:
            assert len(buf) == length
            while idx < len(expected) and expected[idx] != (src,dst,buf):
                idx += 1
            assert idx < len(expected), (name,t,r,s,src,dst,length)
            idx += 1
            due = (t+1,r,s,0xc0000000 | length << 8,dst << 8,src << 16)
    assert len(frames) == sent and not buf and due is None
    print(f'PASS {name}: selected={selected} sent={sent} full={full} malformed={bad} pending={pending}',flush=True)
    return frames


def scenarios():
    begin()
    for i in range(256):
        frame(i, i//16, i%16, 64)
        frame(i+256, i//16, i%16, 64, copy=1)
        frame(i+512, i//16, i%16, 64, enable=0)
    assert len(expected) == 87
    check('all port pairs, feedback and disabled')
    begin()
    for i in range(1600-16+1):
        frame(i,PORTS[i%3],5,i+16)
    check('all lengths, no bubbles')
    begin()
    frame(0,8,5,1600)
    for i in range(1,151):
        frame(i,5,13,16)
    check('long frame followed by minimum frames')
    begin()
    for i in range(32):
        frame(i,8,1,1600,ready=0)
    check('word capacity and recovery',full=22,drain=1100)
    begin()
    for i in range(420):
        frame(i,5,PORTS[i%3],64,retire=0)
    slots = check('four saturated rings',full=88,pending=128,retire=0)
    assert len(slots) == 204
    begin()
    for i in range(64):
        frame(i,8,9,64,online=0)
    check('offline then recover')
    begin()
    for i in range(86):
        frame(i,13,9,64,online=4)
    assert all(r == 2 for r,*_ in check('single online ring',online=4))
    begin()
    for i in range(200):
        frame(i,8,1,16,ready=0)
    check('sink stalled at last beat',full=71)
    begin()
    for i in range(512):
        frame(i,PORTS[i%3],5,rng.randint(24,1600),jitter=True)
    check('random stalls and enable changes', full=60,drain=1100)
    begin()
    for n in (0,1,15,17):
        beat(accepted=1,sop=1,eop=1,n=n,src=8)
    beat(accepted=1,sop=1,n=3,dst=9)
    frame(5,9,5,1601)
    beat(accepted=1,sop=1,n=16,src=8)
    beat(accepted=1,sop=1,eop=1,n=0,src=13)
    frame(99,13,8,33)
    check('short, oversize, partial, missing EOP',bad=8)
    begin()
    frame(1,8,9,64,ready=0)
    beat(accepted=1,sop=1,n=16,src=8,ready=0)
    expected.clear()
    beat(rst=1)
    beat(accepted=1,eop=1,n=16)
    frame(2,8,9,64)
    check('flush pending and incomplete packet on reset')
    begin()
    for i in range(204):
        src,dst = ((8,5),(5,9),(13,8),(9,2),(1,13),(8,13),(9,5))[i%7]
        frame(i,src,dst,(64,128,256,512,1024,1500,1600)[i%7],retire=0)
    return check('independent TDMA image',retire=0)


def xtensa(slots):
    # The same two machine-code sections that build_tdma.py installs.
    code = (ROOT.parents[1]/'firmware/mirror/tdma.bin').read_bytes()
    assert hashlib.sha256(code).hexdigest() == 'f1fcc55ba7c6e4172ae1b2b613342d5d324a6f9f409f8a1123a6d4496a9b7d4a'
    Path('hook.bin').write_bytes(code[:3])
    Path('rxtap.bin').write_bytes(code[3:])
    blob = bytearray()
    expect = []
    for j in range(4):
        rows = [row for row in slots if row[0] == j]
        assert len(rows) == 51
        from_w = to_w = both = qdma = size = vlan = 0
        types = {0x800:0,0x86dd:0,0x806:0}
        for k,(_,s,a,b,c,data) in enumerate(rows):
            assert k == s
            blob.extend(struct.pack('<III1600s',a,b,c,data))
            src,dst = c>>16,b>>8
            from_w += src in PORTS
            to_w += dst in PORTS
            both += src in PORTS and dst in PORTS
            qdma += 5 in (src,dst)
            size += len(data)
            off = 12
            while data[off:off+2] in (b'\x81\0',b'\x88\xa8'):
                off += 4
            vlan += off > 12
            kind = int.from_bytes(data[off:off+2],'big')
            if kind in types:
                types[kind] += 1
        expect.append((size,qdma,from_w,to_w,both,*types.values(),vlan))
    Path('slots.bin').write_bytes(blob)
    cross = os.environ.get('MTK_XTENSA_CROSS','xtensa-dc233c_zephyr-elf-')
    def tool(name,*args):
        sp.run([cross+name,*args],check=True)
    tool('gcc','-S','-Os','-ffreestanding','-mabi=windowed','-mtext-section-literals',
         '-fno-jump-tables',ROOT/'replay.c','-o','test.s')
    # Bare jump into test(), without an OS register-window spill handler.
    # Convert only the harness entry/exit. Never patch the RX binary.
    asm = Path('test.s').read_text()
    asm, entries = re.subn(r'(?m)^([ \t]*)entry\s+(?:a1|sp),\s*(\d+)\s*$',
                          r'\1addi a1, a1, -\2', asm)
    asm, returns = re.subn(r'\bretw(?:\.n)?\b','j finish',asm)
    assert entries == 1 and returns, 'unexpected harness prologue or return'
    Path('test.s').write_text(asm)
    tool('gcc','-c','-mtext-section-literals','test.s','-o','test.o')
    tool('gcc','-c','-mtext-section-literals',ROOT/'boot.S','-o','boot.o')
    tool('ld','--no-relax','-T',ROOT/'boot.ld','boot.o','test.o','-o','test.elf')
    output = sp.check_output([os.environ['QEMU_XTENSA'],'-M','sim','-cpu','dc233c',
                               '-m','1408M','-nographic','-monitor','none','-semihosting',
                               '-device','loader,file=test.elf,cpu-num=0'],timeout=20)
    assert len(output) == 512
    for j,(size,qdma,up,down,both,ip4,ip6,arp,vlan) in enumerate(expect):
        row = struct.unpack_from('<32I',output,128*j)
        assert row[:10] == (7988,51,size,qdma,51,ip4,ip6,arp,vlan,0)
        assert row[12:22] == (0xffffffff^7988,up,down,both,size,ip4,ip6,arp,vlan,51)
        assert row[10] == 52 and row[11] and row[22] < 51
    print('PASS Xtensa tdma.bin', hashlib.sha256(code).hexdigest(),
          '4 rings x 51, bytes',sum(row[0] for row in expect),
          'from/to/both',*[sum(row[i] for row in expect) for i in (2,3,4)])

def run():
    if not __debug__:
        raise RuntimeError("Run without -O so assertions are active")
    with tempfile.TemporaryDirectory() as td:
        os.chdir(td)
        sp.run(['iverilog','-g2012','-Wall','-s','sim','-o','sim',
                ROOT/'wifi_tap.sv',ROOT/'rx_writer.sv',ROOT/'top.sv',ROOT/'sim.sv'],check=True)
        slots = scenarios()
        if os.getenv('QEMU_XTENSA'):
            xtensa(slots)

if __name__ == '__main__':
    run()
