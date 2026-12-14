#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
#
# Builds the kart-wpa patch for a user-supplied ROM.
#
#   patch/build.py ROM.nds [--rom-out OUT.nds] [--bps-out OUT.bps]
#
# Steps:
#   1. identify the dump by SHA-1 (patch/games.json)
#   2. locate hook points in its ARM7 (patch/locate_arm7.py)
#   3. build the ARM7 payload for those addresses (arm7/Makefile)
#   4. append boot stub + descriptor + payload to a copy of the ARM7 binary,
#      place it in the unused tail of the ROM and repoint the header
#   5. write the patched ROM (only if --rom-out is given) and/or a BPS patch
#      (patch/bps.py; no external tools)

import argparse
import hashlib
import json
import os
import struct
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)

import bps  # noqa: E402
import locate_arm7  # noqa: E402

ARM7_LOAD = 0x02380000

# WM API ids served by the payload (see arm7/src/wm_twl.c)
HOOKED_APIS = {
    0: 'h_initialize',
    1: 'h_reset',
    2: 'h_end',
    3: 'h_enable',
    6: 'h_power_off',
    11: 'h_end_scan',
    12: 'h_start_connect',
    13: 'h_disconnect',
    18: 'h_set_dcf_data',
    19: 'h_end_dcf',
    38: 'h_start_scan_ex',
}

NVRAM_HOOKS = {
    'READ': 'h_nvram_read',
    'FAST_READ': 'h_nvram_read',
    'PW': 'h_nvram_page_write',
    'PP': 'h_nvram_page_program',
    'PE': 'h_nvram_page_erase',
}


def crc16_modbus(data, crc=0xFFFF):
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA001 if crc & 1 else crc >> 1
    return crc


def load_games():
    with open(os.path.join(HERE, 'games.json')) as f:
        return json.load(f)['games']


def identify(rom):
    """The games.json entry for this dump. A ROM whose SHA-1 is unknown is
    accepted if its ARM7 binary is a known one (for example a dump that a
    replacement-server patcher changed: those patch the ARM9), with a
    warning, since only the ARM7 is patched and checked."""
    if len(rom) < 0x200:
        raise SystemExit('not an NDS ROM (%d bytes)' % len(rom))
    sha1 = hashlib.sha1(rom).hexdigest()
    games = load_games()
    for g in games:
        if g['sha1'] == sha1:
            return g
    a7off, _, _, a7size = struct.unpack_from('<4I', rom, 0x30)
    a7sha1 = hashlib.sha1(rom[a7off:a7off + a7size]).hexdigest()
    for g in games:
        if g.get('arm7_sha1') == a7sha1:
            print('warning: ROM SHA-1 %s is not the clean %s dump, but its '
                  'ARM7 is; building for a modified ROM' % (sha1, g['name']),
                  file=sys.stderr)
            return g
    raise SystemExit('unsupported or modified ROM (SHA-1 %s, ARM7 SHA-1 %s); '
                     'see patch/games.json' % (sha1, a7sha1))


def read_syms(path):
    syms = {}
    with open(path) as f:
        for line in f:
            parts = line.split()
            if len(parts) == 3:
                syms[parts[2]] = int(parts[0], 16)
    return syms


def arm_bl(site, target):
    off = target - (site + 8)
    if off & 3 or not (-0x2000000 <= off < 0x2000000):
        raise ValueError('BL out of range %#x -> %#x' % (site, target))
    return 0xEB000000 | ((off >> 2) & 0x00FFFFFF)


def build_payload(game_id, outdir, hooks):
    subprocess.run(['make', '-s', '-C', os.path.join(ROOT, 'arm7'),
                    'GAME=' + game_id, 'OUT=' + outdir,
                    'SYMS=' + os.path.join(outdir, 'game_syms.h')],
                   check=True)
    with open(os.path.join(outdir, 'payload.bin'), 'rb') as f:
        image = f.read()
    syms = read_syms(os.path.join(outdir, 'payload.syms'))
    return image, syms


CLONEBOOT_MAGIC = b'ac\x01\x00'   # 0x00016361: DS Download Play signature
CLONEBOOT_SIZE = 0x88
HW_ROM_HEADER_BUF = 0x027FFE00   # the loader's copy of the ROM header


def arm_b(site, target):
    off = target - (site + 8)
    if off & 3 or not (-0x2000000 <= off < 0x2000000):
        raise ValueError('B out of range %#x -> %#x' % (site, target))
    return 0xEA000000 | ((off >> 2) & 0x00FFFFFF)


def plan_rom(rom, arm7_size):
    """Where the grown ARM7 (and, for cloneboot games, a copy of the
    download-play signature) go in the ROM's 0xFF padding. The original ARM7
    and signature stay where they are."""
    used = struct.unpack_from('<I', rom, 0x80)[0]
    cloneboot = rom[used:used + 4] == CLONEBOOT_MAGIC
    free = used + (CLONEBOOT_SIZE if cloneboot else 0)
    off = (free + 0x1FF) & ~0x1FF
    arm7_end = off + arm7_size
    end = arm7_end + (CLONEBOOT_SIZE if cloneboot else 0)
    if end > len(rom):
        raise ValueError('not enough free space at the end of the ROM')
    if any(b != 0xFF for b in rom[free:end]):
        raise ValueError('ROM tail is not free (0xFF)')
    return {'used': used, 'cloneboot': cloneboot, 'arm7_off': off,
            'rom_size': arm7_end, 'end': end}


def make_arm7(orig_arm7, stub, payload, psyms, hooks, payload_addr, rom):
    if len(payload) % 4:
        payload += b'\0' * (4 - len(payload) % 4)
    if psyms['__image_end'] != payload_addr + len(payload) or \
            psyms['__bss_start'] != psyms['__image_end']:
        raise ValueError('payload image/bss layout mismatch')
    bss = psyms['__bss_end'] - psyms['__bss_start']
    if psyms['__bss_end'] > payload_addr + 0x18000:
        raise ValueError('payload exceeds the 96KB window')

    patches = []
    table_file = hooks['wm_request_table_file_off']
    orig_req = psyms['g_orig_req']
    for api, fn in sorted(HOOKED_APIS.items()):
        if api >= hooks['wm_api_count']:
            raise ValueError('WM API %d not in this SDK' % api)
        patches.append((ARM7_LOAD + table_file + 4 * api, psyms[fn],
                        orig_req + 4 * api))
    for name, fn in NVRAM_HOOKS.items():
        site = hooks['nvram_sites'][name]
        insn_load_addr = ARM7_LOAD + site['file_off']
        orig = struct.unpack_from('<I', orig_arm7, site['file_off'])[0]
        if (orig & 0xFF000000) != 0xEB000000:
            raise ValueError('NVRAM %s site is not a BL' % name)
        patches.append((insn_load_addr, arm_bl(site['site'], psyms[fn]), 0))

    base = bytearray(orig_arm7)
    while len(base) % 4:
        base.append(0)
    stub_off = len(base)

    # The header keeps the original entry point; the copy's first
    # instruction branches to the stub, which puts it back.
    first = struct.unpack_from('<I', base, 0)[0]
    branch = arm_b(ARM7_LOAD, ARM7_LOAD + stub_off)
    struct.pack_into('<I', base, 0, branch)
    restores = [(ARM7_LOAD, branch, first)]

    # Download play reads the ROM header copy in RAM (MB_ReadSegment): give
    # it back the original ARM7 location and size, used size and CRC.
    n_header = 4 if rom[struct.unpack_from('<I', rom, 0x80)[0]:][:4] == CLONEBOOT_MAGIC else 0
    size = len(base) + len(stub) + 24 + 12 * (len(patches) + 1 + n_header) + len(payload)
    plan = plan_rom(rom, size)
    header = new_header(rom, plan, size)
    if plan['cloneboot']:
        for field in (0x30, 0x3C, 0x80, 0x15C):
            restores.append((HW_ROM_HEADER_BUF + field,
                             struct.unpack_from('<I', header, field)[0],
                             struct.unpack_from('<I', rom, field)[0]))

    desc = struct.pack('<6I', ARM7_LOAD, payload_addr, len(payload), bss,
                       len(patches), len(restores))
    for entry in patches + restores:
        desc += struct.pack('<3I', *entry)

    # The stub's descriptor label is at the end of stub.bin.
    new = bytes(base) + stub + desc + payload
    if len(new) != size:
        raise ValueError('ARM7 layout size mismatch')
    return new, patches, restores, plan, header


def new_header(rom, plan, arm7_size):
    h = bytearray(rom[0:0x200])
    struct.pack_into('<I', h, 0x30, plan['arm7_off'])
    struct.pack_into('<I', h, 0x3C, arm7_size)
    struct.pack_into('<I', h, 0x80, plan['rom_size'])
    struct.pack_into('<H', h, 0x15E, crc16_modbus(h[0:0x15E]))
    return bytes(h)


def patch_rom(rom, new_arm7, plan, header):
    rom = bytearray(rom)
    off = plan['arm7_off']
    rom[off:off + len(new_arm7)] = new_arm7
    if plan['cloneboot']:
        used, sig = plan['used'], plan['rom_size']
        rom[sig:sig + CLONEBOOT_SIZE] = rom[used:used + CLONEBOOT_SIZE]
    rom[0:0x200] = header
    return bytes(rom)


def download_image(rom, header):
    """What MB_ReadSegment sends when the game sends itself (cloneboot):
    the header copy from RAM, the signature at own_size, ARM9 and ARM7 at the
    header's offsets (NitroSDK libraries/mb/src/mb_fileinfo.c)."""
    h = bytearray(header[0:0x160])
    struct.pack_into('<I', h, 0x60, struct.unpack_from('<I', h, 0x60)[0] | 0x00406000)
    own = struct.unpack_from('<I', h, 0x80)[0]
    a9o, a9s = struct.unpack_from('<I', h, 0x20)[0], struct.unpack_from('<I', h, 0x2C)[0]
    a7o, a7s = struct.unpack_from('<I', h, 0x30)[0], struct.unpack_from('<I', h, 0x3C)[0]
    return (bytes(h) + rom[own:own + CLONEBOOT_SIZE] + rom[a9o:a9o + a9s] +
            rom[a7o:a7o + a7s])


def check_cloneboot(clean, patched, restores):
    """After the stub's restores, the patched ROM must send exactly what the
    clean ROM sends."""
    ram = bytearray(patched[0:0x200])
    for addr, new, orig in restores:
        if HW_ROM_HEADER_BUF <= addr < HW_ROM_HEADER_BUF + 0x200:
            off = addr - HW_ROM_HEADER_BUF
            if struct.unpack_from('<I', ram, off)[0] != new:
                raise ValueError('header restore guard does not match at %#x' % off)
            struct.pack_into('<I', ram, off, orig)
    if download_image(patched, ram) != download_image(clean, clean[0:0x200]):
        raise ValueError('download play image differs from the clean ROM')


def make_bps(rom, new_rom, plan, orig_arm7_off, orig_arm7_size):
    """BPS delta patch. The grown ARM7 and the signature copy are given as
    copies from the original ARM7 and signature, so the patch carries only
    header fields, the entry branch and the kart-wpa code."""
    copies = [(plan['arm7_off'] + 4, orig_arm7_off + 4, orig_arm7_size - 4)]
    if plan['cloneboot']:
        copies.append((plan['rom_size'], plan['used'], CLONEBOOT_SIZE))
    return bps.create(rom, new_rom, copies)


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('rom')
    ap.add_argument('--rom-out', help='also keep the patched ROM here')
    ap.add_argument('--bps-out', help='write a BPS patch here')
    ap.add_argument('--build-dir', default=os.path.join(ROOT, 'build'))
    ap.add_argument('--payload-addr', type=lambda x: int(x, 0), default=0x027C0000)
    args = ap.parse_args()

    with open(args.rom, 'rb') as f:
        rom = f.read()
    game = identify(rom)
    outdir = os.path.join(os.path.abspath(args.build_dir), game["id"])
    os.makedirs(outdir, exist_ok=True)

    a7off, a7entry, a7ram, a7size = struct.unpack_from('<4I', rom, 0x30)
    if a7entry != ARM7_LOAD or a7ram != ARM7_LOAD:
        raise SystemExit('unexpected ARM7 load address')
    arm7 = rom[a7off:a7off + a7size]

    hooks = locate_arm7.locate(arm7)
    locate_arm7.write_outputs(hooks, outdir)

    payload, psyms = build_payload(game['id'], outdir, hooks)
    with open(os.path.join(outdir, 'stub.bin'), 'rb') as f:
        stub = f.read()

    new_arm7, patches, restores, plan, header = make_arm7(
        arm7, stub, payload, psyms, hooks, args.payload_addr, rom)
    new_rom = patch_rom(rom, new_arm7, plan, header)
    if plan['cloneboot']:
        check_cloneboot(rom, new_rom, restores)

    print('%s: ARM7 %#x -> %#x bytes at %#x, payload %#x bytes, %d patches, '
          '%d restores%s' % (game['name'], a7size, len(new_arm7), plan['arm7_off'],
                             len(payload), len(patches), len(restores),
                             ', cloneboot image verified' if plan['cloneboot'] else ''))

    if args.rom_out:
        with open(args.rom_out, 'wb') as f:
            f.write(new_rom)
    if args.bps_out:
        with open(args.bps_out, 'wb') as f:
            f.write(make_bps(rom, new_rom, plan, a7off, a7size))
        print('wrote', args.bps_out)
    return 0


if __name__ == '__main__':
    sys.exit(main())
