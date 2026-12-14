#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Check a melonds-headless log from a Nintendo WFC connection test.

usage: check_run.py CASE LOG [LABEL]
  CASE open     open melonAP: data must go over the DSi Atheros path
  CASE wpa2     WPA2-PSK melonAP: handshake and keys verified, then data
  CASE badpsk   AP passphrase differs: handshake must fail, no data at all
  CASE ntr      DS mode: the original NTR wireless code must carry the data
  CASE online   game's own online code, open melonAP: DHCP, DNS and TCP over
                the DSi Atheros path (the login itself cannot succeed)
  CASE online_wpa2  the same through a WPA2-PSK melonAP, handshake verified
"""
import re
import sys


def stats(log):
    m = re.search(r'\[stats\] end (.*)', log)
    if not m:
        return {}
    return {k: int(v) for k, v in re.findall(r'(\w+)=(\d+)', m.group(1))}


def main():
    case, path = sys.argv[1], sys.argv[2]
    label = sys.argv[3] if len(sys.argv) > 3 else case
    log = open(path, errors='replace').read()
    st = stats(log)
    errors = []

    def need(cond, what):
        if not cond:
            errors.append(what)

    dsi = '[path] first data frame sent via DSi Atheros' in log
    ntr = '[path] first data frame sent via NTR wifi' in log
    need(st, 'emulator did not finish (no [stats] line)')
    if case == 'ntr':
        need(ntr, 'no data over the NTR radio')
        need(not dsi, 'the DSi Atheros path was used in DS mode')
        need('[wpa]' not in log or 'associated' not in log, 'WPA code ran')
    else:
        need(not ntr, 'data went over the NTR radio (fallback)')

    if case in ('open', 'wpa2', 'ntr'):
        if case != 'ntr':
            need(dsi, 'no data over the DSi Atheros path')
        for k in ('dhcp_disc', 'dhcp_req', 'dns', 'syn', 'http'):
            need(st.get(k, 0) >= 1, 'fake network saw no %s' % k)
    if case in ('online', 'online_wpa2'):
        need(dsi, 'no data over the DSi Atheros path')
        for k in ('dhcp_disc', 'dhcp_req', 'dns', 'syn'):
            need(st.get(k, 0) >= 1, 'fake network saw no %s' % k)
    if case in ('wpa2', 'online_wpa2'):
        for s in ('<- msg2 OK', '<- msg4 OK', 'pairwise key OK',
                  'group key OK', 'port authorized'):
            need('[wpa] ' + s in log, 'missing "[wpa] %s"' % s)
        need('[wpa] FAIL' not in log, 'authenticator reported a failure')
        need('dropped data frame' not in log, 'data sent before keys were installed')
    if case == 'badpsk':
        need('[wpa] FAIL: msg2 MIC mismatch' in log, 'no MIC mismatch reported')
        need('port authorized' not in log, 'port was authorized')
        need(not dsi and st.get('tx', 0) == 0, 'data was sent')
    if case not in ('open', 'wpa2', 'badpsk', 'ntr', 'online', 'online_wpa2'):
        errors.append('unknown case %s' % case)

    for e in errors:
        print('%s: FAIL: %s' % (label, e))
    if not errors:
        print('%s: PASS' % label)
    return 1 if errors else 0


if __name__ == '__main__':
    sys.exit(main())
