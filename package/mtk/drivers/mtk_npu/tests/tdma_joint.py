#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare joint RX with the exclusive classifier on the same bounded inputs."""
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
# Use the same MMIO/CCOUNT substitutions as the ring test.
runner = (root / 'tests/tdma_rx.py').read_text().split("test=r'''")[0]
model = {'__file__': str(root / 'tests/tdma_rx.py')}
exec(runner.replace('if len(sys.argv)>1', 'if False'), model)
driver = r'''
#define REPORT_WORDS 54u
#define MHZ 800u
static unsigned packet[400], ring, head, length, from, to;
static unsigned rd(unsigned addr)
{
    assert(!(addr & 3) && addr < length);
    return packet[addr / 4];
}
#include "flow.h"
static unsigned readword(unsigned addr)
{
    unsigned r = TDMA + 0x100 + ring * 16, b = 0x09818000 + 0x3640 * ring;
    unsigned slot = (head + 1) % 52, d = b + 32 * slot;
    unsigned p = 0x09700200 + 0x40000 * ring + 2048 * slot;
    if (addr == TDMA + 0x204) return 4;
    if (addr == r) return b;
    if (addr == r+4) return 52;
    if (addr == r+8) return head;
    if (addr == r+12) return (head+2)%52;
    if (addr == d) return p;
    if (addr == d+4) return DONE | (length << 8);
    if (addr == d+8) return to << 8;
    if (addr == d+16) return from << 16;
    return rd(addr-p);
}
static void put16(unsigned char *p, unsigned n)
{
    p[0] = n >> 8;
    p[1] = n;
}
int main(void)
{
    unsigned ctl[24*32] = {}, seq = 0, gen = 0;
    unsigned *bank = ctl+17*32;
    unsigned char *p = (void *)packet;
    for (ring = 0; ring < 4; ++ring) {
        struct stats *s = (void *)(ctl + (1+ring)*32);
        struct hits *hits = (void *)(ctl + (13+ring)*32);
        for (unsigned batch = 0; batch < 32; batch++) {
            struct classifier c = {};
            struct report v = {};
            head = 51;
            ctl[0] = ctl[3] = ++gen;
            ctl[5] = ~gen;
            for (unsigned k = 0; k < 8; k++) {
                unsigned char *b = (void *)(bank + k*6);
                b[0] = k & 1 ? 6 : 4;
                b[1] = k == 0 ? 25 : k == 1 ? 65 : 0;
                b[2] = k < 4 ? 17 : 6;
                put16(b+4, 443); put16(b+6, 443);
            }
            for (unsigned i = 0; i < 48; i++)
                c.bank[i] = __builtin_bswap32(bank[i]);
            for (unsigned i = 0; i < 96; ++i, ++seq) {
                unsigned v6 = (i+batch) & 1, tcp = (i/2)&1, l2 = 14 + 4*((i/4)%3);
                unsigned ip = l2, l4 = ip+(v6 ? 40 : 20), proto = tcp ? 6 : 17;
                length = i%11 == 0 ? 1600 : l4 + (tcp ? 20 : 8) + i%13;
                memset(packet, 0, sizeof(packet));
                from = i%3 == 0 ? 5 : 8;
                to = i%3 == 1 ? 5 : (batch%3 == 0 ? 9 : batch%3 == 1 ? 13 : 8);
                p[0] = 2; p[4] = batch; p[5] = i%5;
                for (unsigned j = 12; j < l2-2; j+=4)
                    put16(p+j, 0x8100);
                put16(p+l2-2, v6 ? 0x86dd : 0x800);
                p[ip] = v6 ? 0x60 : 0x45;
                put16(p+ip+(v6 ? 4 : 2), length-ip-(v6 ? 40 : 0));
                p[ip+(v6 ? 6 : 9)] = proto;
                p[ip+(v6 ? 32 : 19)] = i%7 ? 0 : 128;
                put16(p+l4+2, i%9 ? 443 : 80);
                if (tcp) p[l4+12] = 0x50;
                else put16(p+l4+4, length-l4);
                if (i%13 == 0) {
                    if (v6) p[ip+6] = 44;
                    else p[ip+6] = 32;
                }
                classify(&c, &v, 0, length, l2, v6 ? 0xdd86 : 8, to != 5);
                observe_rx(ring, ctl, gen);
                observe_rx(ring, ctl, gen);
                head = (head+1)%52;
                assert(!s->partial && s->frames == i+1 && hits->end == ~gen);
                assert(s->tcp == v.tcp && s->udp == v.udp && s->frames == v.tcp+v.udp+v.unknown);
                for (unsigned j = 0; j < 9; j++)
                    assert(hits->frames[j] == v.matches[j] && hits->bytes[j] == v.bytes[j].lo);
                for (unsigned j = 0; j < 3; j++) {
                    assert(hits->dest[j].mac == __builtin_bswap32(v.station[j].mac));
                    assert(hits->dest[j].tail == __builtin_bswap16(v.station[j].tail));
                    assert((hits->dest[j].volume & 0xfffff) == v.station[j].bytes.lo);
                }
            }
        }
    }
    printf("PASS joint and dedicated classification, 0..2 VLANs, IPv4/6, TCP/UDP, fragments, stations, %u frames\n", seq);
}
'''
with tempfile.TemporaryDirectory() as tmp:
    exe = Path(tmp)/'joint'
    subprocess.run(['cc', '-O2', '-fno-strict-aliasing', '-Wall', '-Werror', '-Wno-unused-function',
                    '-fsanitize=undefined,bounds', '-fno-sanitize-recover=all', '-I', root/'firmware/unicast',
                    '-x', 'c', '-', '-o', exe], input=model['preamble'].replace(',*window', '') + model['code'] + driver,
                   check=True, text=True)
    subprocess.run([exe], check=True)
