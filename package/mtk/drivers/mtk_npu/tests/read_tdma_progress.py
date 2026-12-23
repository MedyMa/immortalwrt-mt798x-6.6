#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read sealed RX windows or passive TDMA heads with --live. Never opens mirror-rx or starts monitoring."""
import errno
import sys
import time

PATH = '/proc/npu/mirror-rx-progress'
HEADER = ('# tdma-progress-v1 generation age_ms ring crx_start crx_end '
          'drx_start drx_end attempts frames wdma')


def parse(text):
    header, *lines = text.splitlines()
    if header != HEADER or len(lines) != 4:
        raise ValueError('unsupported RX snapshot')
    rows = []
    for i, line in enumerate(lines):
        gen, age, ring, c0, c1, d0, d1, attempts, frames, wifi = map(int, line.split())
        if not (0 < gen < 2**32 and 0 <= age <= 5000 and ring == i and
                all(0 <= j < 52 for j in (c0, c1, d0, d1)) and
                0 <= wifi <= frames <= attempts <= 512):
            raise ValueError('invalid RX snapshot')
        if i and key != (gen, age):
            raise ValueError('inconsistent RX snapshot')
        key = gen, age
        rows.append((c0 != c1, d0 != d1, attempts, frames, wifi))
    return gen, rows


def describe(gen, rows):
    crx, drx, checks, frames, wifi = map(sum, zip(*rows))
    checked = sum(row[2] > 0 for row in rows)
    # v1 lacks rejection/partial counters. Even a moving cursor does not
    # prove reception; only a sealed, classified frame is positive evidence.
    state = ('wdma-seen' if wifi else 'rx-seen' if frames else
             'no-frame-confirmed' if checks else 'unobserved')
    return (f'window={gen} CRX_changed_rings={crx} DRX_changed_rings={drx} '
            f'attempts={checks} checked_rings={checked}/4 state={state} '
            f'frames={frames if checks else "NA"} WDMA={wifi if checks else "NA"}')


def decode_live(data):
    import struct
    v = struct.unpack('=24I', data)
    epoch, high, pages, active, stable, done, src, dst = v[:8]
    crx, drx = v[8:12], v[12:16]
    if (pages > 4095 or stable > 15 or done & ~stable or (src | dst) & ~done or
            max(crx + drx) >= 52 or active == 0xffffffff):
        raise ValueError('invalid TDMA head snapshot')
    pending = tuple((d - c - 1) % 52 for c, d in zip(crx, drx))
    if any(done & (1 << i) and not n for i, n in enumerate(pending)):
        raise ValueError('completed descriptor outside the producer interval')
    gen, attempts, frames, wifi, group, pre, copied, limited = v[16:]
    if (not 0 <= wifi <= frames <= attempts <= 2048 or group + pre + copied != wifi
            or limited > 15 or (not gen and any(v[17:])) or gen == 0xffffffff
            or (active and gen >= active)):
        raise ValueError('invalid sealed unicast counters')
    return epoch | high << 32, pages, active, stable, done, src, dst, crx, drx, pending, v[16:]


def observe(read, emit, count=3000, delay=0.02):
    # A head can remain completed for many polls. Report masks and maxima
    # only. Never count observations as packets, or bridge a reset or gap.
    prev = epoch = seal = None
    samples = skipped = pages_max = consumed = produced = active_mask = 0
    confirmed = from_wifi = to_wifi = unstable = 0
    source_only = destination_only = both = 0
    peak = [0] * 4
    for step in range(count):
        if step:
            time.sleep(delay)
        try:
            row = decode_live(read())
        except OSError as exc:
            if exc.errno != errno.EAGAIN:
                raise
            skipped += 1
            prev = None
            continue
        boot, pages, active, stable, done, src, dst, c, d, depth, window = row
        if epoch is not None and boot != epoch:
            raise ValueError('NPU restarted, discard this series')
        epoch = boot
        samples += 1
        pages_max = max(pages_max, pages)
        unstable |= 15 ^ stable
        confirmed |= done
        from_wifi |= src
        to_wifi |= dst
        # A ring can change direction between reads. Classify the two
        # endpoints of each stable head before merging any observations.
        source_only |= src & ~dst
        destination_only |= dst & ~src
        both |= src & dst
        if active:
            active_mask |= done
        for i in range(4):
            bit = 1 << i
            if stable & bit:
                peak[i] = max(peak[i], depth[i])
                if prev and prev[0] & bit:
                    if c[i] != prev[1][i]:
                        consumed |= bit
                    if d[i] != prev[2][i]:
                        produced |= bit
        prev = stable, c, d
        gen, checks, frames, wifi, group, pre, copied, limited = window
        if gen and window != seal:
            if seal and seal[0] >= gen:
                raise ValueError('inconsistent unicast seal')
            seal = window
            known = checks and (frames or not limited)
            emit(dict(unicast_window=gen, attempts=checks, frames=frames if known else None,
                      wdma=wifi if known else None, group=group if known else None,
                      pre_arm=pre if known else None, copies=copied if known else None,
                      limited_mask=limited))
    if not samples:
        raise ValueError('no usable snapshots')
    emit(dict(samples=samples, skipped=skipped, max_pse_pages=pages_max, peak_pending=peak,
              unstable_mask=unstable, crx_changed_mask=consumed, drx_changed_mask=produced,
              completed_head_mask=confirmed, from_wdma_mask=from_wifi, to_wdma_mask=to_wifi,
              wdma_src_only_mask=source_only, wdma_dst_only_mask=destination_only,
              wdma_both_mask=both, during_observer_mask=active_mask,
              state='wdma-head' if from_wifi | to_wifi else
              'completed-head' if confirmed else 'no-completed-head-observed'))


def live_reader(ioctl, fd):
    # Negotiate once per open file. Never downgrade a real layout or
    # ownership failure, and never combine data from different snapshots.
    checked = 0x80605282
    legacy = 0x80605275
    cmd = checked
    stages = {errno.ENODEV: 'NPU runtime unavailable',
              errno.EOPNOTSUPP: 'firmware lacks the RX observer',
              errno.ERANGE: 'descriptor mapping too small',
              errno.EPROTO: 'native TDMA RX layout or cursor unavailable',
              errno.EIO: 'NETSYS TDMA page read unavailable'}

    def read():
        nonlocal cmd
        try:
            return ioctl(fd, cmd, bytes(96))
        except OSError as exc:
            if cmd == checked and exc.errno == errno.ENOTTY:
                cmd = legacy
                return read()
            if cmd == checked and exc.errno in stages:
                raise ValueError('RX_LIVE: ' + stages[exc.errno]) from exc
            if cmd == legacy and exc.errno == errno.EOPNOTSUPP:
                raise ValueError('RX_LIVE: legacy driver, failed prerequisite unknown') from exc
            raise
    return read


def live():
    import fcntl
    import json
    try:
        with open('/proc/npu/mirror', 'rb', buffering=0) as fd:
            observe(live_reader(fcntl.ioctl, fd.fileno()),
                    lambda row: print(json.dumps(row), flush=True))
    except OSError as exc:
        if exc.errno in (errno.ENOTTY, errno.EOPNOTSUPP, errno.ENOENT):
            raise SystemExit('Live view unavailable. Check the NPU mirror endpoint and driver version.')
        raise
    except ValueError as exc:
        raise SystemExit(str(exc))


def main():
    seen = set()
    for _ in range(240):
        try:
            with open(PATH, encoding='ascii') as stream:
                gen, rows = parse(stream.read(1024))
        except OSError as exc:
            if exc.errno != errno.ENODATA:
                raise
        else:
            if gen not in seen:
                seen.add(gen)
                print(describe(gen, rows), flush=True)
        time.sleep(0.25)
    if not seen:
        raise SystemExit('No sealed RX windows available. Packet count unknown.')


if __name__ == '__main__':
    if sys.argv[1:] == ['--live']:
        live()
    elif len(sys.argv) == 1:
        main()
    else:
        raise SystemExit('usage: read_tdma_progress.py [--live]')
