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
#
# The patched ROM is an intermediate: by default it is written to a
# temporary file that is deleted once the BPS patch has been created.

import argparse
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)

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
    sha1 = hashlib.sha1(rom).hexdigest()
    for g in load_games():
        if g['sha1'] == sha1:
            return g
    raise SystemExit('unsupported or modified ROM (SHA-1 %s); see patch/games.json' % sha1)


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


def make_arm7(orig_arm7, stub, payload, psyms, hooks, payload_addr):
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
    desc = struct.pack('<5I', ARM7_LOAD, payload_addr, len(payload), bss,
                       len(patches))
    for a, v, s in patches:
        desc += struct.pack('<3I', a, v, s)

    # The stub's descriptor label is at the end of stub.bin.
    new = bytes(base) + stub + desc + payload
    entry = ARM7_LOAD + stub_off
    return new, entry, patches


def patch_rom(rom, new_arm7, entry):
    rom = bytearray(rom)
    used = struct.unpack_from('<I', rom, 0x80)[0]
    off = (used + 0x1FF) & ~0x1FF
    end = off + len(new_arm7)
    if end > len(rom):
        raise ValueError('not enough free space at the end of the ROM')
    if any(b != 0xFF for b in rom[used:end]):
        raise ValueError('ROM tail is not free (0xFF)')
    rom[off:end] = new_arm7
    struct.pack_into('<4I', rom, 0x30, off, entry, ARM7_LOAD, len(new_arm7))
    struct.pack_into('<I', rom, 0x80, end)
    struct.pack_into('<H', rom, 0x15E, crc16_modbus(rom[0:0x15E]))
    return bytes(rom)


def make_bps(orig_path, new_path, bps_path):
    flips = os.environ.get('FLIPS', 'flips')
    subprocess.run([flips, '--create', '--bps-delta', orig_path, new_path,
                    bps_path], check=True, stdout=subprocess.DEVNULL)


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

    new_arm7, entry, patches = make_arm7(arm7, stub, payload, psyms, hooks,
                                         args.payload_addr)
    new_rom = patch_rom(rom, new_arm7, entry)

    print('%s: ARM7 %#x -> %#x bytes, entry %#x, payload %#x bytes, %d patches'
          % (game['name'], a7size, len(new_arm7), entry, len(payload), len(patches)))

    if args.rom_out:
        with open(args.rom_out, 'wb') as f:
            f.write(new_rom)
    if args.bps_out:
        if args.rom_out:
            make_bps(args.rom, args.rom_out, args.bps_out)
        else:
            with tempfile.NamedTemporaryFile(suffix='.nds', delete=True) as t:
                t.write(new_rom)
                t.flush()
                make_bps(args.rom, t.name, args.bps_out)
        print('wrote', args.bps_out)
    return 0


if __name__ == '__main__':
    sys.exit(main())
