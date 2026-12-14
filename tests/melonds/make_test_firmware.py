#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Derives a test firmware image from a real DSi firmware dump: all six Wi-Fi
# connection slots are rewritten so no real network names or passwords are
# used during emulator tests.
#
#   make_test_firmware.py IN.bin OUT.bin --ssid melonAP [--wpa2 PASSPHRASE]
#   make_test_firmware.py IN.bin OUT.bin --ssid melonAP --ds-slot
#
# DSi connection 4 gets the test network (open, or WPA2-PSK/AES with a
# precomputed PMK); connections 1-3 and 5-6 are cleared. With --ds-slot the
# (open) network goes into DS connection 1 instead and 4-6 are cleared.

import argparse
import hashlib
import struct


def crc16(data, crc=0):
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA001 if crc & 1 else crc >> 1
    return crc


def set_crc(page, at, start, end):
    struct.pack_into('<H', page, at, crc16(page[start:end]))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('inp')
    ap.add_argument('out')
    ap.add_argument('--ssid', default='melonAP')
    ap.add_argument('--wpa2', metavar='PASSPHRASE')
    ap.add_argument('--no-pmk', action='store_true',
                    help='leave the precomputed PMK empty (forces PBKDF2)')
    ap.add_argument('--ds-slot', action='store_true',
                    help='store the (open) network in DS connection 1')
    a = ap.parse_args()

    fw = bytearray(open(a.inp, 'rb').read())
    if len(fw) != 0x20000 or fw[0x1D] != 0x57:
        raise SystemExit('not a DSi firmware image')
    user = struct.unpack_from('<H', fw, 0x20)[0] * 8
    ds_base, twl_base = user - 0x400, user - 0xA00

    for i in range(3):
        p = bytearray(0x100)
        p[0xE7] = 0xFF                          # not configured
        p[0xF0:0xFE] = fw[ds_base + i * 0x100 + 0xF0: ds_base + i * 0x100 + 0xFE]
        if i == 0 and a.ds_slot:
            ssid = a.ssid.encode()
            p[0x40:0x40 + len(ssid)] = ssid
            p[0xE6] = 0                            # no WEP
            p[0xE7] = 0x00                         # configured
            p[0xE8] = len(ssid)
            struct.pack_into('<H', p, 0xEA, 1400)  # MTU
            p[0xEF] = 0x01
        set_crc(p, 0xFE, 0, 0xFE)
        fw[ds_base + i * 0x100: ds_base + (i + 1) * 0x100] = p

    for i in range(3):
        p = bytearray(0x200)
        p[0xE7] = 0xFF
        p[0xEF] = 0x01 if i < 2 else 0x00
        if i == 0 and not a.ds_slot:
            ssid = a.ssid.encode()
            p[0x40:0x40 + len(ssid)] = ssid
            p[0xE8] = len(ssid)
            struct.pack_into('<H', p, 0xEA, 1400)  # MTU
            p[0xE6] = 0                            # no WEP
            if a.wpa2:
                p[0xE7] = 0x10                     # WPA/WPA2
                p[0x181] = 7                       # WPA2-AES
                pw = a.wpa2.encode()
                p[0x120:0x120 + len(pw)] = pw
                if not a.no_pmk:
                    p[0x100:0x120] = hashlib.pbkdf2_hmac('sha1', pw, ssid, 4096, 32)
            else:
                p[0xE7] = 0x00
        set_crc(p, 0xFE, 0, 0xFE)
        set_crc(p, 0x1FE, 0x100, 0x1FE)
        fw[twl_base + i * 0x200: twl_base + (i + 1) * 0x200] = p

    open(a.out, 'wb').write(fw)
    if a.ds_slot:
        print('wrote %s: connection 1 = %r (open)' % (a.out, a.ssid))
    else:
        print('wrote %s: connection 4 = %r (%s)' % (a.out, a.ssid, 'WPA2-PSK' if a.wpa2 else 'open'))


if __name__ == '__main__':
    main()
