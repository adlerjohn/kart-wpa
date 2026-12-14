#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
#
# Small helpers to analyse a NitroSDK "ichneumon" ARM7 binary: split it into
# its autoload blocks, disassemble them with arm-none-eabi-objdump, and
# resolve calls (including EXT->WRAM long-branch veneers).

import re
import struct
import subprocess
import tempfile

ARM7_LOAD = 0x02380000


class Block:
    def __init__(self, name, dest, data, file_off, bss):
        self.name = name
        self.dest = dest
        self.data = data
        self.file_off = file_off
        self.bss = bss
        self._insns = None

    def contains(self, addr):
        return self.dest <= addr < self.dest + len(self.data)

    def word(self, addr):
        return struct.unpack_from('<I', self.data, addr - self.dest)[0]

    @property
    def insns(self):
        """List of (addr, word, mnemonic, operands) for ARM-mode disassembly."""
        if self._insns is None:
            with tempfile.NamedTemporaryFile(suffix='.bin') as f:
                f.write(self.data)
                f.flush()
                out = subprocess.run(
                    ['arm-none-eabi-objdump', '-D', '-b', 'binary', '-marm',
                     '--adjust-vma=%#x' % self.dest, f.name],
                    check=True, capture_output=True, text=True).stdout
            insns = []
            for line in out.splitlines():
                m = re.match(r'\s*([0-9a-f]+):\s+([0-9a-f]{8})\s+(\S+)\s*(.*)', line)
                if m:
                    insns.append((int(m.group(1), 16), int(m.group(2), 16),
                                  m.group(3), m.group(4)))
            self._insns = insns
        return self._insns


def split_arm7(arm7):
    """Returns (descriptor address, [Block...]) from the crt0 autoload table."""
    desc = None
    for off in range(0, 0x400, 4):
        w = struct.unpack_from('<4I', arm7, off)
        if ((w[0] & 0xFFFFF000) == 0xE59F0000 and w[1] == 0xE5901000 and
                w[2] == 0xE5902004 and w[3] == 0xE5903008):
            lit = off + 8 + (w[0] & 0xFFF)
            desc = struct.unpack_from('<I', arm7, lit)[0]
            break
    if desc is None:
        raise ValueError('autoload descriptor not found')
    lst, lst_end, src = struct.unpack_from('<3I', arm7, desc - ARM7_LOAD)
    blocks = []
    p = lst
    s = src
    names = {0x027E0000: 'MAIN', 0x037F8000: 'WRAM', 0x06000000: 'EXT'}
    while p < lst_end:
        dst, size, bss = struct.unpack_from('<3I', arm7, p - ARM7_LOAD)
        off = s - ARM7_LOAD
        blocks.append(Block(names.get(dst, '%#x' % dst), dst,
                            arm7[off:off + size], off, bss))
        s += size
        p += 12
    return desc, blocks


class Image:
    def __init__(self, arm7):
        self.raw = arm7
        self.desc, self.blocks = split_arm7(arm7)
        self.by_name = {b.name: b for b in self.blocks}

    def block_of(self, addr):
        for b in self.blocks:
            if b.contains(addr):
                return b
        return None

    def word(self, addr):
        b = self.block_of(addr)
        return b.word(addr) if b else None

    def resolve(self, addr):
        """Follows 'ldr pc, [pc, #-4]; .word target' veneers."""
        for _ in range(4):
            b = self.block_of(addr)
            if not b:
                return addr
            if b.word(addr) == 0xE51FF004:
                addr = b.word(addr + 4)
                continue
            break
        return addr

    def file_offset(self, addr):
        """Offset in arm7.bin of the byte that will be loaded at `addr`."""
        b = self.block_of(addr)
        return b.file_off + (addr - b.dest)

    def calls(self, start, end):
        """BL targets (resolved) in [start, end)."""
        b = self.block_of(start)
        out = []
        for a, w, mn, ops in b.insns:
            if start <= a < end and mn == 'bl':
                tgt = int(ops.split()[0], 16)
                out.append((a, self.resolve(tgt)))
        return out

    def literal_refs(self, value):
        """Addresses of literal words equal to `value` in all blocks."""
        refs = []
        pat = struct.pack('<I', value)
        for b in self.blocks:
            i = b.data.find(pat)
            while i != -1:
                if i % 4 == 0:
                    refs.append(b.dest + i)
                i = b.data.find(pat, i + 1)
        return refs

    def function_start(self, addr):
        """Walks back to the nearest 'push {..., lr}' / 'stmdb sp!' prologue."""
        b = self.block_of(addr)
        a = addr & ~3
        while a >= b.dest:
            w = b.word(a)
            if (w & 0xFFFF4000) == 0xE92D4000:  # stmfd sp!, {..., lr}
                return a
            a -= 4
        return None

    def ldr_users(self, lit_addr):
        """Instructions 'ldr rX, [pc, #imm]' that load the literal at lit_addr."""
        b = self.block_of(lit_addr)
        users = []
        for a, w, mn, ops in b.insns:
            if (w & 0x0F7F0000) == 0x051F0000 and a < lit_addr < a + 0x1010:
                imm = w & 0xFFF
                tgt = a + 8 + imm if (w & 0x00800000) else a + 8 - imm
                if tgt == lit_addr:
                    users.append(a)
        return users
