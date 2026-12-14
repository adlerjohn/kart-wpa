#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Tiles headless-harness screenshots (256x384 RGB PNGs) into one contact sheet.
#   contact.py OUT.png COLS IN1.png IN2.png ...

import struct
import sys
import zlib


def read_png(path):
    d = open(path, 'rb').read()
    i, idat, w, h = 8, b'', 0, 0
    while i < len(d):
        n = struct.unpack('>I', d[i:i + 4])[0]
        t = d[i + 4:i + 8]
        if t == b'IHDR':
            w, h = struct.unpack('>II', d[i + 8:i + 16])
        elif t == b'IDAT':
            idat += d[i + 8:i + 8 + n]
        i += 12 + n
    raw = zlib.decompress(idat)
    rows = []
    stride = 1 + w * 3
    for y in range(h):
        rows.append(raw[y * stride + 1:(y + 1) * stride])  # filter 0 only
    return w, h, rows


def write_png(path, w, h, rows):
    def chunk(t, data):
        c = struct.pack('>I', len(data)) + t + data
        return c + struct.pack('>I', zlib.crc32(t + data) & 0xFFFFFFFF)
    raw = b''.join(b'\0' + r for r in rows)
    png = b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', w, h, 8, 2, 0, 0, 0))
    png += chunk(b'IDAT', zlib.compress(raw, 6)) + chunk(b'IEND', b'')
    open(path, 'wb').write(png)


def main():
    out, cols, ins = sys.argv[1], int(sys.argv[2]), sys.argv[3:]
    imgs = [read_png(p) for p in ins]
    w, h = imgs[0][0], imgs[0][1]
    gap = 4
    rows_n = (len(imgs) + cols - 1) // cols
    W, H = cols * w + (cols - 1) * gap, rows_n * h + (rows_n - 1) * gap
    canvas = [bytearray(b'\x40\x00\x40' * W) for _ in range(H)]
    for k, (_, _, rows) in enumerate(imgs):
        ox, oy = (k % cols) * (w + gap), (k // cols) * (h + gap)
        for y in range(h):
            canvas[oy + y][ox * 3:(ox + w) * 3] = rows[y]
    write_png(out, W, H, [bytes(r) for r in canvas])


if __name__ == '__main__':
    main()
