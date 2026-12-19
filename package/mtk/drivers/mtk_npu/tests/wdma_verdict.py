#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check the host-only S07 verifier. Loopback is never RF evidence."""
from pathlib import Path
import concurrent.futures
import copy
import runpy
import socket


tool = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'tools/verify_shadow.py'))
token = 0x12345678


def exchange(stall):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as a, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as b, \
            concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        for s in (a, b):
            s.bind(('127.0.0.1', 0))
        a.connect(b.getsockname())
        b.connect(a.getsockname())
        rx = pool.submit(tool['exchange'], b, token, 'rx', stall)
        tx = tool['exchange'](a, token, 'tx', stall)
        return tx, rx.result(timeout=5)


def report(stall, direction, start=False):
    up = not start and direction != 'down'
    down = not start and direction != 'up'
    n = 32 * (up + down)
    size = sum(len(tool['packet'](token, i)) + 42 for i in range(32))
    mark = ['00000000', 'ffffffff']
    header = (f"mode=shadow active=1 mask=3 canary=1 denied=0 stall_ms={500*stall} "
              f"stall_state={int(stall and not start)*2} tdma_rx={n},0,0,0\n"
              f"s07_token={token} canary_id=19 ring_up={mark[up]},00000000,00000000,00000000 "
              f"ring_down={mark[down]},00000000,00000000,00000000 "
              f"stall_up={126*stall*up:08x} stall_down={126*stall*down:08x} dup_up=0 dup_down=0 bad=0\n")
    for i, active in enumerate((up, down)):
        header += (f"q={i} produced={32*active} overrun=0 stale=0 denied=0 unsupported=0 split=0 group=0 "
                   f"full=0 offered={32*active} resets=0 pending=0 host={16*i*active} pao={16*i*active} "
                   f"rx={32*active} bytes={size*active} up={mark[up and i == 0]} down={mark[down and i == 1]} "
                   "duplicate=0 corrupt=0\n")
    return header


def reject(*args):
    try:
        tool['compare'](*args)
    except ValueError:
        return 1
    raise AssertionError('inconsistent copy report accepted')


def main():
    bad = 0
    tool['pair']('192.168.2.9', '192.168.1.5')
    tool['pair']('fd00:1::3', 'fd00:2::4')
    for a in ('0.0.0.0', '127.0.0.1', '2001:db8::1', '192.168.1.5', '224.0.0.1'):
        try:
            tool['pair'](a, '192.168.1.5')
        except ValueError:
            continue
        raise AssertionError('invalid endpoint accepted')
    for stall in (True, False):
        tx, rx = exchange(stall)
        for direction in ('up', 'down', 'peer'):
            before = report(stall, direction, True)
            after = report(stall, direction)
            verdict = tool['compare'](tx, rx, before, after, direction)
            assert not verdict['hardware_fork_verified']
            assert verdict['original_echoes'] == 32 and verdict['during_pause_echo_chain'] == stall
            cases = [('full=0', 'full=1'), ('q=0', 'q=2'), ('canary_id=19', 'canary_id=18'),
                     ('mask=3', 'mask=7'), ('dup_up=0', 'dup_up=1'), ('corrupt=0', 'corrupt=1'),
                     ('pending=0', 'pending=1'), ('denied=0', 'denied=1'), ('bytes=', 'b='),
                     ('ffffffff', 'fffffffe'), ('produced=32', 'produced=0'),
                     ('tdma_rx=', 'tdma_rx=0,'), ('overrun=0', 'overrun=0 overrun=0')]
            if stall:
                cases += [('stall_state=2', 'stall_state=1'), ('0000007e', '00000000')]
            for key, value in cases:
                assert key in after
                bad += reject(tx, rx, before, after.replace(key, value, 1), direction)
            bad += reject(tx, rx, after, after, direction)
            bad += reject(tx, rx, before, after, 'up' if direction != 'up' else 'down')
            for key, value in [('sha256', '0'*64), ('seq', True), ('begin', -1)]:
                alt = copy.deepcopy(rx)
                alt['rows'][1][key] = value
                bad += reject(tx, alt, before, after, direction)
            bad += reject(tx, dict(rx, rows=rx['rows'][1:]), before, after, direction)
            bad += reject(rx, tx, before, after, direction)
            bad += reject(dict(tx, stall=not stall), rx, before, after, direction)
    print(f'PASS local UDP echo and post-recovery, 6 synthetic direction/pause cases, {bad} false claims rejected')


if __name__ == '__main__':
    main()
