#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Check that the loader's ROM header copy in RAM holds the clean ROM's
values after boot (the boot stub puts back the ARM7 location and size, the
used ROM size and the header CRC, so DS Download Play sends the original
signed program).

usage: check_header.py LOG CLEAN_ROM [LABEL]
"""
import re
import sys


def peeks(log):
    out = {}
    for m in re.finditer(r'\[peek\] frame \d+ ([0-9A-F]{8}):\n((?:  [0-9A-F ]+\n)+)', log):
        out[int(m.group(1), 16)] = bytes(int(x, 16) for x in m.group(2).split())
    return out


def main():
    log = open(sys.argv[1], errors='replace').read()
    with open(sys.argv[2], 'rb') as f:
        hdr = f.read(0x200)
    label = sys.argv[3] if len(sys.argv) > 3 else 'header'
    got = peeks(log)
    errors = []
    for addr, off, n in ((0x027FFE30, 0x30, 16), (0x027FFE80, 0x80, 4),
                         (0x027FFF5C, 0x15C, 4)):
        if addr not in got:
            errors.append('no peek at %08X' % addr)
        elif got[addr][:n] != hdr[off:off + n]:
            errors.append('header %#x: RAM %s, clean ROM %s'
                          % (off, got[addr][:n].hex(), hdr[off:off + n].hex()))
    for e in errors:
        print('%s: FAIL: %s' % (label, e))
    if not errors:
        print('%s: PASS (RAM header = clean ROM header)' % label)
    return 1 if errors else 0


if __name__ == '__main__':
    sys.exit(main())
