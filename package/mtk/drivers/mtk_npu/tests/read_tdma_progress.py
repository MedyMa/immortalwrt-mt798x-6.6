#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read only sealed RX windows. Never opens mirror-rx or starts monitoring."""
import errno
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
    main()
