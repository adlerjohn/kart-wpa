#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Minimal BPS patch writer (format: Flips' bps_spec.md, "BPS1").

The patch builder knows where every byte of the patched ROM comes from, so
instead of searching for matches it passes the copies it made: everything
else is either unchanged (SourceRead) or new (TargetRead). Game content is
therefore always expressed as copies from the user's own ROM, never as
literal bytes in the patch (patch/check_bps.py checks this independently).
"""
import zlib

SOURCE_READ, TARGET_READ, SOURCE_COPY = 0, 1, 2


def _num(n):
    out = bytearray()
    while True:
        x = n & 0x7F
        n >>= 7
        if n == 0:
            out.append(0x80 | x)
            return bytes(out)
        out.append(x)
        n -= 1


def _signed(n):
    return _num((abs(n) << 1) | (1 if n < 0 else 0))


def create(source, target, copies=(), metadata=b''):
    """BPS patch turning `source` into `target`. `copies` lists
    (target_offset, source_offset, length) ranges where target bytes were
    copied from elsewhere in the source; they must be byte-identical."""
    ops = []  # (target_offset, kind, length, source_offset)
    for t, s, n in sorted(copies):
        if target[t:t + n] != source[s:s + n]:
            raise ValueError('copy hint %#x <- %#x (%#x bytes) does not match' % (t, s, n))
        ops.append((t, SOURCE_COPY, n, s))

    # Fill the gaps: SourceRead where the target equals the source at the same
    # offset, TargetRead elsewhere.
    filled = []
    pos = 0
    for t, kind, n, s in ops + [(len(target), None, 0, 0)]:
        if t < pos:
            raise ValueError('overlapping copy hints at %#x' % t)
        filled += _gap(source, target, pos, t)
        if kind is not None:
            filled.append((t, kind, n, s))
        pos = t + n

    out = bytearray(b'BPS1')
    out += _num(len(source)) + _num(len(target)) + _num(len(metadata)) + metadata
    src_rel = 0
    for t, kind, n, s in _merge(filled):
        out += _num(((n - 1) << 2) | kind)
        if kind == TARGET_READ:
            out += target[t:t + n]
        elif kind == SOURCE_COPY:
            out += _signed(s - src_rel)
            src_rel = s + n
    out += zlib.crc32(source).to_bytes(4, 'little')
    out += zlib.crc32(target).to_bytes(4, 'little')
    out += zlib.crc32(bytes(out)).to_bytes(4, 'little')
    return bytes(out)


def _gap(source, target, start, end, chunk=4096):
    """SourceRead/TargetRead actions for target[start:end]. Equal runs shorter
    than 4 bytes inside changed data are sent as literals."""
    runs = []  # (offset, equal, length)

    def add(off, eq, n):
        if runs and runs[-1][1] == eq and runs[-1][0] + runs[-1][2] == off:
            runs[-1] = (runs[-1][0], eq, runs[-1][2] + n)
        else:
            runs.append((off, eq, n))

    i = start
    while i < end:
        j = min(i + chunk, end)
        if j <= len(source) and source[i:j] == target[i:j]:
            add(i, True, j - i)
        else:
            for k in range(i, j):
                add(k, k < len(source) and source[k] == target[k], 1)
        i = j
    acts = []
    for off, eq, n in runs:
        if eq and n < 4 and acts:
            eq = False
        kind = SOURCE_READ if eq else TARGET_READ
        if acts and acts[-1][1] == kind and acts[-1][0] + acts[-1][2] == off:
            acts[-1] = (acts[-1][0], kind, acts[-1][2] + n, acts[-1][3])
        else:
            acts.append((off, kind, n, off if eq else None))
    return acts


def _merge(ops):
    """Join adjacent actions of the same kind (SourceRead, TargetRead)."""
    merged = []
    for op in ops:
        if (merged and op[1] in (SOURCE_READ, TARGET_READ) and merged[-1][1] == op[1]
                and merged[-1][0] + merged[-1][2] == op[0]):
            t, kind, n, s = merged[-1]
            merged[-1] = (t, kind, n + op[2], s)
        else:
            merged.append(op)
    return merged
