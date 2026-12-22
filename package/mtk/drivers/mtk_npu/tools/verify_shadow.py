#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare a 32-datagram S07 train on a private lab LAN to WDMA observer stats.

Run send and receive on two independent physical endpoints. The router only
supplies stats, never a synthetic original or an endpoint acknowledgement.
No administrative operations, configuration changes or packet captures.
"""
import argparse
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import runpy
import secrets
import socket
import stat
import struct
import sys
import time


def load_sequence():
    base = Path(__file__).resolve()
    for path in [base.with_name('sequence.py')] + [
            root / 'package/mtk/applications/luci-app-dpdk/tools/s07/sequence.py'
            for root in base.parents if (root / 'package/mtk').is_dir()]:
        if path.is_file():
            return runpy.run_path(str(path))
    raise FileNotFoundError('place the matching luci-app-dpdk/tools/s07/sequence.py beside this tool')


seq = load_sequence()
packet, receipt, port = seq['packet'], seq['receipt'], seq['PORT']
full = 0xffffffff
nets = [ipaddress.ip_network(x) for x in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fd00::/8')]


def require(test, reason):
    if not test:
        raise ValueError(reason)


def pair(local, peer):
    a, b = ipaddress.ip_address(local), ipaddress.ip_address(peer)
    for addr in (a, b):
        require(any(addr in n and addr not in (n.network_address, n.broadcast_address)
                    for n in nets) and '%' not in str(addr), 'use private unicast endpoint addresses')
    require(a != b and a.version == b.version, 'need separate endpoints of one family')
    return socket.AF_INET if a.version == 4 else socket.AF_INET6


# Preserve the original S07 payload. Only the return datagram carries
# the observer's canary ID and a fresh receiver-generated exchange ID.
# These correlate lab records. They do not authenticate a device.
reply = struct.Struct('<2sI16s')


def echo_bytes(canary_id, exchange_id, data):
    return reply.pack(b'OK', canary_id, exchange_id) + data


def row_for(token, i, data, side, begin, end, acknowledgement):
    return dict(receipt(token, i, data, side), begin=begin, end=end,
                echo_sha256=hashlib.sha256(acknowledgement).hexdigest())


def exchange(sock, token, side, stall, canary_id):
    require(type(canary_id) is int and 0 < canary_id <= full, 'invalid observer ID')
    require(side in ('tx', 'rx'), 'invalid endpoint')
    exchange_id = secrets.token_bytes(16) if side == 'rx' else None
    require(exchange_id != bytes(16), 'invalid exchange ID')
    rows = []
    start = time.monotonic_ns()
    if side == 'tx':
        sock.settimeout(2)
        for i in range(32):
            if i == 1 and stall:
                # Allow TDMA to complete the trigger even on a fast local peer.
                time.sleep(0.025)
            if i == 7 and stall:
                # Test recovery with the same sockets, cookie and session.
                time.sleep(0.65)
            data = packet(token, i)
            begin = time.monotonic_ns() - start
            require(sock.send(data) == len(data), 'short send')
            ack = sock.recv(2048)
            end = time.monotonic_ns()-start
            require(len(ack) == reply.size + len(data), 'wrong echo length or old endpoint')
            if exchange_id is None:
                exchange_id = reply.unpack_from(ack)[2]
                require(exchange_id != bytes(16), 'invalid exchange ID')
            require(ack == echo_bytes(canary_id, exchange_id, data), 'mismatched exchange or peer echo')
            rows.append(row_for(token, i, data, side, begin, end, ack))
        # A duplicate of the final echo has no following request to catch it.
        sock.settimeout(0.5)
        try:
            sock.recv(2048)
        except socket.timeout:
            pass
        else:
            raise ValueError('unexpected trailing echo')
    else:
        limit = end = start + 60_000_000_000
        while time.monotonic_ns() < end:
            sock.settimeout(max(0.001, (end-time.monotonic_ns()) / 1e9))
            try:
                data = sock.recv(2048)
            except socket.timeout:
                break
            begin = time.monotonic_ns()-start
            require(len(data) >= 14 and data[:2] == b'TD', 'unexpected datagram')
            tok, i = struct.unpack_from('<II', data, 2)
            require(tok == token and i < 32 and data == packet(token, i), 'unexpected token or payload')
            require(i == len(rows), 'duplicate or reordered request')
            ack = echo_bytes(canary_id, exchange_id, data)
            require(sock.send(ack) == len(ack), 'short echo')
            rows.append(row_for(token, i, data, side, begin, time.monotonic_ns()-start, ack))
            # Refresh the inter-packet deadline. A slow train must still
            # receive the complete duplicate window after its final packet.
            now = time.monotonic_ns()
            end = min(limit, now + 2_000_000_000) if i < 31 else now + 500_000_000
    require(len(rows) == 32, 'incomplete exchange')
    return dict(version=2, side=side, token=token, stall=stall, ipv6=sock.family == socket.AF_INET6,
                canary_id=canary_id, exchange_id=exchange_id.hex(), rows=rows)


def endpoint(args):
    af = pair(args.local, args.peer)
    require(0 < args.token <= full, 'invalid token')
    side = 'tx' if args.command == 'send' else 'rx'
    with socket.socket(af, socket.SOCK_DGRAM) as sock:
        sock.bind((args.local, port+int(side == 'tx')))
        sock.connect((args.peer, port+int(side == 'rx')))
        return exchange(sock, args.token, side, args.stall, args.canary_id)


def parse_line(line, required):
    row = {}
    for item in line.split():
        key, sep, val = item.partition('=')
        require(sep and val and key not in row, 'invalid or duplicate stats field')
        row[key] = val
    require(set(row) == set(required.split()), 'unknown or incomplete stats format')
    return row


def uint(value, bits=32, base=10):
    require(re.fullmatch('[0-9a-f]{8}' if base == 16 else '[0-9]{1,20}', value), 'bad counter')
    n = int(value, base)
    require(n < (1 << bits), 'counter out of range')
    return n


def pop(n):
    return bin(n).count('1')


def snapshot(text):
    rows = text.splitlines()
    require(3 <= len(rows) <= 11, 'no live shadow report')
    hdr = parse_line(rows[0], 'mode active mask canary denied stall_ms stall_state tdma_rx')
    names = 's07_token canary_id ring_up ring_down stall_up stall_down dup_up dup_down bad'
    ordered = any(field.startswith('start_id=') for field in rows[1].split())
    train = parse_line(rows[1], names + (' start_id order_up order_down' if ordered else ''))
    require(hdr['mode'] == 'shadow' and hdr['active'] == hdr['canary'] == '1', 'inactive observer')
    require(re.fullmatch('[1-9a-f][0-9a-f]{0,2}', hdr['mask']), 'bad queue mask')
    mask = int(hdr['mask'], 16)
    require(0 < mask < 512, 'bad queue mask')
    result = dict(mask=mask, queues={}, denied=uint(hdr['denied']), token=uint(train['s07_token']),
                  nonce=uint(train['canary_id']), stall=uint(hdr['stall_ms']), phase=uint(hdr['stall_state']),
                  bad=uint(train['bad']), rings=[uint(i) for i in hdr['tdma_rx'].split(',')])
    result['start_id'] = uint(train['start_id'], 31) if ordered else None
    if ordered:
        require((result['start_id'] & 1) and (result['nonce'] & 1), 'invalid DMA start or canary ID')
    require(result['token'] and result['nonce'] and len(result['rings']) == 4, 'no S07 session')
    require(result['stall'] in (0, 500) and result['phase'] in (0, 1, 2), 'bad pause')
    require(result['stall'] or not result['phase'], 'unexpected pause')
    fields = ('q produced overrun stale denied unsupported split group full offered resets '
              'pending host pao rx bytes up down duplicate corrupt')
    for line in rows[2:]:
        q = {k: uint(v, 64 if k == 'bytes' else 32, 16 if k in ('up', 'down') else 10)
             for k, v in parse_line(line, fields).items()}
        i = q['q']
        require(i < 9 and mask & (1 << i) and i not in result['queues'], 'wrong queue')
        require(not q['up' if i % 3 else 'down'], 'queue direction mismatch')
        require(q['host'] + q['pao'] == (q['offered'] if i % 3 else 0), 'wrong producer accounting')
        require(q['rx'] == q['offered'] and not q['pending'], 'unsettled queue')
        require(14*q['rx'] <= q['bytes'] <= 1536*q['rx'], 'invalid byte count')
        result['queues'][i] = q
    require(len(result['queues']) == pop(mask), 'missing queue')
    require(sum(result['rings']) == sum(q['rx'] for q in result['queues'].values()), 'unsettled TDMA total')
    for key in ('up', 'down'):
        bits = 0
        ring = [uint(i, base=16) for i in train['ring_'+key].split(',')]
        require(len(ring) == 4, 'missing ring')
        for i, val in enumerate(ring):
            require(not bits & val and pop(val) <= result['rings'][i], 'ring reuse or count mismatch')
            bits |= val
        queue_bits = 0
        for q in result['queues'].values():
            require(not queue_bits & q[key] and pop(q[key]) <= q['rx'], 'duplicate marker or bad queue count')
            queue_bits |= q[key]
        paused = uint(train['stall_'+key], base=16)
        require(bits == queue_bits and not paused & ~bits, 'queue/TDMA mismatch')
        require(result['stall'] or not paused, 'unrequested stall markers')
        order = None
        if ordered:
            text = train['order_'+key]
            require(re.fullmatch('[0-9a-f]{64}', text), 'bad CX3 order encoding')
            raw = bytes.fromhex(text)
            order = raw[:pop(bits)]
            require(not any(raw[len(order):]) and
                    sorted(order) == [i+1 for i in range(32) if bits & (1 << i)],
                    'CX3 order disagrees with marker set')
        result[key] = dict(bits=bits, paused=paused, ring=ring, order=order,
                           duplicates=uint(train['dup_'+key]))
    return result


def check_endpoint(e, side, token, stall, canary_id):
    require(type(e) is dict and e.keys() == {'version', 'side', 'token', 'stall', 'ipv6',
                                            'canary_id', 'exchange_id', 'rows'} and
            type(e['version']) is int and e['version'] == 2 and e['side'] == side and
            type(e['canary_id']) is int and e['canary_id'] == canary_id and
            type(e['exchange_id']) is str and re.fullmatch('[0-9a-f]{32}', e['exchange_id']) and
            e['exchange_id'] != '0'*32 and
            type(e['token']) is int and e['token'] == token and e['stall'] is stall and
            type(e['ipv6']) is bool and type(e['rows']) is list, 'wrong endpoint or session')
    require(len(e['rows']) == 32, 'incomplete endpoint or duplicate')
    end = 0
    for i, row in enumerate(e['rows']):
        require(isinstance(row, dict) and all(type(row.get(k)) is int
                for k in ('begin', 'end', 'seq', 'token', 'size')), 'invalid endpoint report')
        require(end <= row['begin'] < row['end'] < 65_000_000_000, 'invalid endpoint timing')
        if side == 'tx' and stall and i == 1:
            require(row['begin']-end >= 20_000_000, 'missing trigger interval')
        if side == 'tx' and stall and i == 7:
            require(row['begin']-end >= 600_000_000, 'missing recovery interval')
        end = row['end']
        data = packet(token, i)
        ack = echo_bytes(canary_id, bytes.fromhex(e['exchange_id']), data)
        require(row == row_for(token, i, data, side, row['begin'], end, ack),
                'wrong payload or echo digest, duplicate or reordered endpoint')


def compare(tx, rx, before, after, direction, *, require_order=False):
    a, b = snapshot(before), snapshot(after)
    require(direction in ('up', 'down', 'peer'), 'invalid direction')
    require(all(a[k] == b[k] for k in ('mask', 'token', 'nonce', 'stall', 'start_id')), 'session changed')
    ordered = b['start_id'] is not None
    require(ordered or not require_order, 'legacy bitmap has no CX3 order')
    stall = b['stall'] == 500
    require(a['phase'] == 0 and b['phase'] == (2 if stall else 0), 'pause not observed to completion')
    for side, endpoint_data in (('tx', tx), ('rx', rx)):
        check_endpoint(endpoint_data, side, a['token'], stall, a['nonce'])
    require(tx['exchange_id'] == rx['exchange_id'], 'reports from different exchanges')
    require(tx['ipv6'] == rx['ipv6'], 'different address families')
    require(a['denied'] == b['denied'] and not a['bad'] and not b['bad'], 'denial or corrupt marker')
    deltas = [y-x for x, y in zip(a['rings'], b['rings'])]
    misses = ('overrun', 'stale', 'denied', 'unsupported', 'split', 'full', 'resets')
    for i, old in a['queues'].items():
        q = b['queues'][i]
        require(not any(s['duplicate'] or s['corrupt'] for s in (q, old)), 'duplicate or corrupt marker')
        require(all(q[k] >= old[k] for k in q), 'queue reset or wrap')
        require(all(q[k] == old[k] for k in misses), 'missed or uncertain copy')
        frames, size = q['rx']-old['rx'], q['bytes']-old['bytes']
        ids = q['up'] | q['down']
        minimum = sum(len(packet(a['token'], j)) + (62 if tx['ipv6'] else 42)
                      for j in range(32) if (ids >> j) & 1)
        require(pop(ids) <= frames and minimum + 14*(frames-pop(ids)) <= size <= 1536*frames,
                'TDMA frame or byte delta too small')
        desc = q['produced']-old['produced']
        n = frames + q['group']-old['group']
        require(desc <= n <= desc*(13 if i % 3 else 1), 'producer count does not reconcile')
    for i in range(4):
        marks = pop(b['up']['ring'][i])+pop(b['down']['ring'][i])
        require(deltas[i] >= marks, 'TDMA ring delta too small')
    for k in ('up', 'down'):
        require(not (a[k]['bits'] or a[k]['duplicates'] or b[k]['duplicates']), 'replayed train')
        need = k == direction or direction == 'peer'
        require(b[k]['bits'] == (full if need else 0), 'missing or unexpected direction')
        if ordered and need:
            require(b[k]['order'] == bytes(range(1, 33)), 'reordered CX3 copies')
        if stall and need:
            # IDs 1..6 must have entered the private queue while stopped.
            # Each next ID was sent only after the previous echo completed.
            # ID zero may enter the second path after a peer train triggers.
            require(b[k]['paused'] in ((0x7e, 0x7f) if direction == 'peer' else (0x7e,)),
                    'missing pause or post-recovery evidence')
    if stall:
        # One same-radio peer exchange can use *four* entries including
        # the echo. 6*4 plus the trigger leaves room in 64 slots.
        require(not (b['up']['paused'] & b['down']['paused'] & 1), 'no initial trigger')
        for e in (tx, rx):
            require(e['rows'][6]['end'] - e['rows'][1]['begin'] < 500_000_000,
                    'peer echo window too long')
    return dict(original_echoes=32, exchange_matched=True, direction=direction, tdma_up=pop(b['up']['bits']),
                tdma_down=pop(b['down']['bits']), ring_deltas=deltas,
                during_pause_echo_chain=stall, after_resume=25 if stall else None,
                cx3_order_verified=ordered, start_id=b['start_id'], hardware_fork_verified=False,
                independent_dma_verified=False, original_unaffected_verified=False)


def parse_report(text):
    def checked(pairs):
        values = dict(pairs)
        require(len(values) == len(pairs), 'duplicate JSON key')
        return values
    return json.loads(text, object_pairs_hook=checked)


def read_report(path):
    return parse_report(path.read_text(encoding='utf-8'))


def series(root, *, require_order=False):
    """Reconcile three independent shadow sessions. Never arm a device or open a socket."""
    phases = ('normal', 'paused', 'recovery')
    seen = set()

    def load(path, limit):
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= limit, 'invalid input file')
        identity = info.st_dev, info.st_ino
        require(identity not in seen, 'reused file')
        seen.add(identity)
        with path.open('rb') as stream:
            raw = stream.read(limit + 1)
        require(len(raw) == info.st_size, 'changed or oversized evidence')
        return raw

    plan = parse_report(load(root / 'plan.json', 4096).decode('utf-8'))
    require(type(plan) is dict and set(plan) == {'direction', 'ipv6', 'tokens', 'max_echo_ns'}
            and plan['direction'] in ('up', 'down', 'peer') and type(plan['ipv6']) is bool
            and type(plan['max_echo_ns']) is int and 0 < plan['max_echo_ns'] <= 2_000_000_000,
            'invalid shadow series plan')
    tokens = plan['tokens']
    require(type(tokens) is dict and tokens.keys() == set(phases)
            and all(type(t) is int and 0 < t <= full for t in tokens.values())
            and len(set(tokens.values())) == len(phases), 'expected three distinct tokens')
    canaries, exchanges, starts, results = set(), set(), set(), {}
    baseline = None
    for label in phases:
        folder = root / label
        require(stat.S_ISDIR(folder.lstat().st_mode), 'missing or redirected phase')
        files = {name: load(folder / name, 4096 if name.endswith('.txt') else 32768)
                 for name in ('tx.json', 'rx.json', 'before.txt', 'after.txt')}
        tx, rx = (parse_report(files[name].decode('utf-8')) for name in ('tx.json', 'rx.json'))
        before, after = (files[name].decode('ascii') for name in ('before.txt', 'after.txt'))
        result = compare(tx, rx, before, after, plan['direction'], require_order=require_order)
        if result['cx3_order_verified']:
            require(result['start_id'] not in starts, 'reused DMA start ID')
            starts.add(result['start_id'])
        require(tx['token'] == tokens[label] and tx['ipv6'] == plan['ipv6']
                and tx['stall'] == (label == 'paused'), 'phase mismatch')
        require(tx['canary_id'] not in canaries and tx['exchange_id'] not in exchanges,
                'reused observer or echo session')
        canaries.add(tx['canary_id'])
        exchanges.add(tx['exchange_id'])
        a, b = snapshot(before), snapshot(after)
        marked = sorted(i for i, q in b['queues'].items() if q['up'] or q['down'])
        signature = b['mask'], marked, result['cx3_order_verified']
        if baseline is None:
            baseline = signature
        require(signature == baseline, 'changed queue coverage')
        echoes = [row['end'] - row['begin'] for row in tx['rows']]
        require(max(echoes) <= plan['max_echo_ns'], 'echo exceeded plan')
        result.update(max_echo_ns=max(echoes), queue_mask=b['mask'], marked_queues=marked,
                      queue_deltas={i: {k: q[k] - a['queues'][i][k]
                                       for k in ('produced', 'offered', 'host', 'pao', 'rx', 'bytes')}
                                    for i, q in b['queues'].items()},
                      raw_sha256={k: hashlib.sha256(v).hexdigest() for k, v in files.items()})
        results[label] = result
    return dict(phases=results, observed_echoes=96, cx3_order_verified=len(starts)==len(phases),
                hardware_fork_verified=False,
                independent_dma_verified=False, original_unaffected_verified=False,
                provenance_authenticated=False, capture_freshness_authenticated=False,
                physical_stall_verified=False, phase_order_verified=False)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest='command', required=True)
    sub.add_parser('token')
    for action in ('send', 'receive'):
        q = sub.add_parser(action)
        q.add_argument('local')
        q.add_argument('peer')
        q.add_argument('token', type=int)
        q.add_argument('--canary-id', type=int, required=True, help='canary_id in the live before report')
        q.add_argument('--stall', action='store_true')
    s = sub.add_parser('series', help='offline normal/paused/recovery evidence')
    s.add_argument('folder', type=Path)
    c = sub.add_parser('compare')
    c.add_argument('direction', choices=['up', 'down', 'peer'])
    for k in ('tx', 'rx', 'before', 'after'):
        c.add_argument(k, type=Path)
    for cmd in (s, c):
        cmd.add_argument('--require-order', action='store_true',
                         help='require same-session CX3 copy order, reject legacy bitmaps')
    args = p.parse_args()
    if args.command == 'token':
        print(secrets.randbelow(full)+1)
        return
    if args.command == 'series':
        result = series(args.folder, require_order=args.require_order)
    elif args.command == 'compare':
        result = compare(read_report(args.tx), read_report(args.rx),
                         args.before.read_text(), args.after.read_text(), args.direction,
                         require_order=args.require_order)
    else:
        result = endpoint(args)
    print(json.dumps(result, separators=(',', ':')))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
        sys.exit('No evidence: '+str(exc))
