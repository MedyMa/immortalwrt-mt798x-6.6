#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Isolated standard R4 only. Couple one S07 ASM observation to one ACC6 reply."""
import argparse
import errno
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import time

import verify_account as acc
from verify_account import check

# Use the adjacent lab kit, or the S07 sources from this same firmware tree.
HERE = Path(__file__).resolve().parent
if not (HERE/'multicast.py').is_file():
    sys.path.insert(0, str(HERE.parents[2]/'applications/luci-app-dpdk/tools/s07'))
import multicast as asm
import sequence

COMMAND = 0xc8985281
MODULE = acc.MODULE
RPC_HASHES = (
    '7909bd1d4cc8d3b2b5d56fa71e333270853a1fb1eccca69b88d4513e3fad2c88',  # r60/r61
    'eea38b57c861519daed0aa09bc928cd0c63e1c52956c617657d3be6db3b63739',  # r62/r63
    'd6802d4cf3febfb16b1b7d040c2332fb93959ce90a44230b8d80209f38a63d87',  # r64-r66
)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def reference(root):
    releases, files, traced = acc.reference_profile(root, with_features=True)
    blob = acc.read_node(root/MODULE[1:], 8 << 20)
    check(traced and digest(blob) == files[MODULE], 'need the matching r63 or newer trace module')
    acc.RELEASES, acc.FILES = releases, files
    return b'\x00mtk_asm_receipt=1\x00' in blob


class Observation:
    def __init__(self, row, native):
        check(sequence.ring_status(row) == 'correlated' and
              row['marked'] == 32 and row['up'] == 0xffffffff and row['asm_source'] and
              row['unique'] == 32 and not (row['peer'] or row['down']),
              'need one complete WDMA ASM ingress train')
        self.rings = row['window']['train_rings'][:]
        self.command = COMMAND if native else acc.TRACE_COMMAND
        # The challenge covers the fresh listener request, monitor arm and
        # exact exported window. This correlation is not device authentication.
        label = bytes.fromhex(asm.nonce(row['request_id']) + asm.nonce(row['arm_id']))
        self.challenge = digest(b'S07-ACC6-v1' + bytes([native]) + label + struct.pack('<56I', *self.rings))[:32]
        self.selector = (struct.pack('<III16s', *self.rings[1:4], bytes.fromhex(self.challenge))
                         if native else b'')
        self.mode = 'kernel-sealed' if native else 'userspace-relay'

    def check_age(self, e):
        observed = acc.integer(e['observed_ns'])
        check(observed <= acc.integer(e['begin_ns']) <= acc.integer(e['issue_ns']) and
              acc.integer(e.get('return_ns', e['issue_ns'])) - observed
              < (4999-self.rings[4])*1_000_000, 'expired observation')

    def vector(self):
        # Independent wire-format reconstruction from the S07 readback.
        buf = bytearray(2116)
        dst = ipaddress.IPv4Address(asm.GROUP).packed
        gen, token, src = self.rings[1:4]
        struct.pack_into('!BBBBHH4s', buf, 4, 4, 32, 17, 0, asm.DPORT, asm.DPORT, dst)
        struct.pack_into('<4sIII', buf, 36, b'ASM1', gen, token, src)
        buf[60:76] = bytes.fromhex(self.challenge)
        struct.pack_into('<4I', buf, 84, *self.rings[15::12])
        sizes = [n for n in self.rings[12::12] if n]
        struct.pack_into('<I', buf, 0, len(sizes))
        totals = [0]*43
        for i, size in enumerate(sizes):
            struct.pack_into('!BBHH16s16sBB', buf, 196+48*i, 4, 17, asm.SPORT, asm.DPORT,
                             struct.pack('<I', src), dst, i, 0)
            struct.pack_into('<Q', buf, 236+48*i, size)
            totals[i] = size
        totals[33] = totals[35] = sum(sizes)
        result = struct.pack('<43QI32s4x', *totals, sizes.index(max(sizes)), bytes([1])*len(sizes))
        return buf, result


def rx_snapshot():
    # RX_LIVE is a read of the stock cursors. Opening mirror-rx would
    # instead start a second observation and invalidate the first one.
    with open(acc.BASE+'mirror', 'rb', buffering=0) as f:
        try:
            data = fcntl.ioctl(f.fileno(), 0x80605282, bytes(96))
        except OSError as err:
            if err.errno != errno.ENOTTY:
                raise
            data = fcntl.ioctl(f.fileno(), 0x80605275, bytes(96))
        values = struct.unpack('<24I', data)
    epoch = values[0] | values[1] << 32
    stable, done, src, dst = values[4:8]
    check(epoch and values[2] < 4096 and stable < 16 and not (done & ~stable)
          and not ((src | dst) & ~done) and values[3] != 0xffffffff
          and all(x < 52 for x in values[8:16])
          and all(not (done & (1 << i)) or (values[12+i] - values[8+i] - 1) % 52
                  for i in range(4)), 'invalid native TDMA layout')
    return dict(epoch=epoch, active=values[3], stable_mask=values[4])


def dma_inventory():
    # A registered platform driver or a visible virtual channel does not
    # confer ownership of a physical HPDMA channel on the AP or on CX0.
    root = Path('/sys/bus/platform/drivers/mediatek,hpdma')
    try:
        bound = sum(entry.is_symlink() and (entry/'of_node').is_dir()
                    for entry in root.iterdir())
    except FileNotFoundError:
        return dict(registered=False, bound=None)
    except OSError:
        return dict(registered=None, bound=None)
    return dict(registered=True, bound=bound)


def inspect(native):
    # No monitor launch, traffic generator, TRM/NET submission, registry
    # mutation, memory mapping or channel acquisition in this subcommand.
    path, _ = acc.board()
    acc.state(acc.parse(acc.read_node(path)))
    snapshot = dict(module=acc.FILES[MODULE], sealed_ioctl=native, hpdma=dma_inventory(),
                    hpdma_grant_verified=False, hardware_fork_verified=False)
    try:
        snapshot['rx_live'] = rx_snapshot()
    except (OSError, ValueError) as err:
        snapshot['rx_live'] = None
        snapshot['rx_error'] = getattr(err, 'errno', None) or 'invalid-layout'
    try:
        asm.ordinary(asm.get_state())
        snapshot['asm_idle'] = True
    except (OSError, ValueError, KeyError):
        snapshot['asm_idle'] = False
    try:
        preflight()
        snapshot['admission'] = 'confirmed'
    except (OSError, ValueError, KeyError) as err:
        snapshot['admission'] = str(err)
    return snapshot


def preflight():
    check(digest(acc.read_node(asm.RPC, 256*1024)) in RPC_HASHES, 'need the matching DPDK monitor')
    acc.check_veto()
    board = acc.board()
    admission = acc.boot_gate()
    grant, reason = admission()
    check(grant is not None and reason is None, reason or 'boot approval missing')
    challenge = os.urandom(16).hex()
    boot = acc.boot_profile(challenge)

    def stable():
        check(admission() == (grant, None) and acc.boot_profile(challenge) == boot
              and acc.board() == board, 'approval, driver files or boot changed')
    stable()
    return stable


def canonical(e):
    return json.dumps(e, sort_keys=True, separators=(',', ':'), allow_nan=False).encode() + b'\n'


def router(args, native):
    stable = preflight()
    epoch = rx_snapshot()['epoch']
    used = False
    with os.fdopen(os.open(args.record, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                           0o600), 'wb') as out:
        def submit(row):
            nonlocal used
            check(not used, 'duplicate submission')
            used = True
            observed = time.monotonic_ns()
            check(row['request_id'] == os.environ['S07_REQUEST_ID'] and
                  row['asm_source'] == asm.selector(args.source), 'wrong request or sender')
            obs = Observation(row, native)
            stable()
            e = dict(challenge=obs.challenge, observed_ns=observed, rx_before=rx_snapshot())
            check(e['rx_before']['epoch'] == epoch and not e['rx_before']['active'],
                  'RX firmware changed or new observer active')
            try:
                acc.capture(e, traced=True, observation=obs)
                e['rx_after'] = rx_snapshot()
                check(e['rx_after']['epoch'] == epoch and not e['rx_after']['active'],
                      'RX firmware changed or observer overlapped')
                stable()
            except Exception as exc:
                e['failure'] = dict(error=type(exc).__name__, errno=getattr(exc, 'errno', None))
                out.write(canonical(e))
                raise
            data = canonical(e)
            out.write(data)
            out.flush()
            return dict(mode=obs.mode, sha256=digest(data))

        # The original router owns the WDMA/PPE lock, topology checks,
        # timeout and finally/off path, including exceptions in submit().
        asm.router(args.source, not args.split, args.listeners, on_seal=submit)
        check(used, 'missing ASM callback')


def compare(files, record, native):
    data = []
    for path in files:
        lines = acc.read_node(path, 128*1024).splitlines()
        data.append([acc.parse(line) for line in lines])
    if len(data) == 3:
        data.insert(1, None)
    result = asm.compare(*data)
    row = data[-1][-1]
    obs = Observation(row, native)
    if data[1] is not None:
        asm.ordinary(row['cleanup'])
        check(acc.integer(row['cleanup']['epoch']) == row['before']['epoch'],
              'cleanup session changed')
    else:
        check('cleanup' not in row, 'unexpected cleanup in stock run')
    raw = acc.read_node(record, 32768)
    e = acc.parse(raw)
    check(e['kind'] == 'isolated-r4' and
          row['cooperation'] == dict(mode=obs.mode, sha256=digest(raw)),
          'wrong origin, mode or detached evidence')
    for key in ('rx_before', 'rx_after'):
        snap = e[key]
        check(0 < acc.integer(snap['epoch']) <= acc.integer(e['observed_ns']) and
              acc.integer(snap['active']) == 0 and acc.integer(snap['stable_mask']) < 16 and
              snap['epoch'] == e['rx_before']['epoch'], 'mixed RX epoch or overlapping window')
    receipt = acc.verify(e, obs.challenge, traced=True, observation=obs)
    return dict(result, transfer=obs.mode, acc6=receipt, hpdma_verified=False,
                hardware_fork_verified=False, unicast_verified=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reference-root', type=Path, required=True)
    parser.add_argument('--require-native', action='store_true')
    sub = parser.add_subparsers(dest='action', required=True)
    sub.add_parser('profile')
    p = sub.add_parser('inspect')
    p.add_argument('--isolated-recovery-board', action='store_true', required=True)
    p = sub.add_parser('router')
    p.add_argument('--isolated-recovery-board', action='store_true', required=True)
    p.add_argument('--split', action='store_true', help='temporarily arm the two-listener PPE test')
    p.add_argument('source', type=asm.address)
    p.add_argument('record')
    p.add_argument('--listeners', nargs='+', required=True)
    for name, count in [('compare-stock', 3), ('compare', 4)]:
        p = sub.add_parser(name)
        p.add_argument('record')
        p.add_argument('files', nargs=count)
    args = parser.parse_args()
    native = reference(args.reference_root)
    check(native or not args.require_native, 'no sealed ASM ioctl in this image')
    if args.action == 'profile':
        asm.emit(dict(releases=acc.RELEASES, module=acc.FILES[MODULE], sealed_ioctl=native))
    elif args.action == 'inspect':
        asm.emit(inspect(native))
    elif args.action == 'router':
        router(args, native)
    else:
        asm.emit(compare(args.files, args.record, native))


if __name__ == '__main__':
    try:
        main()
    except (ValueError, KeyError, IndexError, TypeError, AttributeError, OSError,
            subprocess.SubprocessError, RecursionError) as err:
        sys.exit('unverified ASM / ACC6 run: ' + str(err))
