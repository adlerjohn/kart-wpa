#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check a kart-wpa BPS patch before distributing it.

usage: check_bps.py PATCH.bps CLEAN_ROM.nds

1. Parses the BPS and verifies its own CRC.
2. Applies it in memory to the clean ROM and verifies the source and target
   CRC32s recorded in the patch (the patched ROM is never written to disk);
   prints the patched image's SHA-1.
3. Collects every literal byte run the patch carries (TargetRead actions) and
   searches the clean ROM for each non-trivial 32-byte window of them
   (stride 16). A hit means the patch embeds game data; this must not happen
   with --bps-delta patches, whose game content is expressed as copies.
"""
import hashlib
import mmap
import sys
import zlib


def varint(b, i):
    v, shift = 0, 1
    while True:
        x = b[i]
        i += 1
        v += (x & 0x7F) * shift
        if x & 0x80:
            return v, i
        shift <<= 7
        v += shift


def main():
    patch = open(sys.argv[1], 'rb').read()
    with open(sys.argv[2], 'rb') as f:
        src = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)

    if patch[:4] != b'BPS1':
        sys.exit('not a BPS patch')
    if zlib.crc32(patch[:-4]) != int.from_bytes(patch[-4:], 'little'):
        sys.exit('patch CRC mismatch')
    src_crc = int.from_bytes(patch[-12:-8], 'little')
    tgt_crc = int.from_bytes(patch[-8:-4], 'little')

    i = 4
    src_size, i = varint(patch, i)
    tgt_size, i = varint(patch, i)
    meta_size, i = varint(patch, i)
    i += meta_size
    if src_size != len(src) or zlib.crc32(src) != src_crc:
        sys.exit('clean ROM does not match the patch source')

    out = bytearray(tgt_size)
    o = 0
    src_rel = tgt_rel = 0
    literals = []
    end = len(patch) - 12
    while i < end:
        data, i = varint(patch, i)
        cmd, n = data & 3, (data >> 2) + 1
        if cmd == 0:            # SourceRead
            out[o:o + n] = src[o:o + n]
        elif cmd == 1:          # TargetRead
            out[o:o + n] = patch[i:i + n]
            literals.append(bytes(patch[i:i + n]))
            i += n
        else:
            d, i = varint(patch, i)
            d = -(d >> 1) if d & 1 else d >> 1
            if cmd == 2:        # SourceCopy
                src_rel += d
                out[o:o + n] = src[src_rel:src_rel + n]
                src_rel += n
            else:               # TargetCopy (may overlap)
                tgt_rel += d
                for k in range(n):
                    out[o + k] = out[tgt_rel + k]
                tgt_rel += n
        o += n
    if o != tgt_size or zlib.crc32(out) != tgt_crc:
        sys.exit('applying the patch did not reproduce the target CRC')

    lit_total = sum(len(x) for x in literals)
    hits = 0
    checked = 0
    for run in literals:
        for k in range(0, max(len(run) - 31, 0), 16):
            w = run[k:k + 32]
            if len(set(w)) < 6:   # padding, fills, tiny tables
                continue
            checked += 1
            if src.find(w) >= 0:
                hits += 1
                print('literal window found in the clean ROM: %s' % w.hex())
    print('%s: %d literal bytes, %d windows checked, %d found in the ROM; '
          'target SHA-1 %s' % (sys.argv[1], lit_total, checked, hits,
                               hashlib.sha1(out).hexdigest()))
    return 1 if hits else 0


if __name__ == '__main__':
    sys.exit(main())
