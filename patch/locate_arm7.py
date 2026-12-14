#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
#
# Locates the functions, data and call sites the DSi Wi-Fi payload needs in a
# NitroSDK ARM7 binary ("ichneumon" component, as in Mario Kart DS), using
# structural signatures derived from the NitroSDK sources rather than fixed
# addresses. Writes:
#   game_syms.h   addresses for the payload build
#   hooks.json    request-table and NVRAM call-site locations for the patcher
#
# Usage: locate_arm7.py arm7.bin OUTDIR

import json
import os
import re
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from arm7dis import Image  # noqa: E402

# The request table has 44 entries in NitroSDK 3.0 (Mario Kart DS) and 46 in
# 4.x (Gen IV Pokemon); the real count is read from WMSP_RequestThread's
# bounds check. Everything the payload hooks has an id below 39.
WM_API_MIN = 40
WM_APIID_START_SCAN_EX = 38

# WMStatus layouts, told apart by where WMSP_StartScanEx stores pInfoBuf and
# reads enableChannel. 3: NitroSDK 3.0 (Mario Kart DS); 4: NitroSDK 4.x.
WMSTATUS_LAYOUTS = {3: (0x180, 0x1F0), 4: (0x184, 0x1F4)}


class LocateError(Exception):
    pass


def bl_target(img, insn):
    a, w, mn, ops = insn
    return img.resolve(int(ops.split()[0], 16))


def find_request_table(img):
    ext = img.by_name['EXT']
    base, size = ext.dest, len(ext.data)
    hits = []
    for off in range(0, size - WM_API_MIN * 4, 4):
        w = struct.unpack_from('<%dI' % WM_API_MIN, ext.data, off)
        if (all(base <= x < base + size for x in w) and
                w[21] == w[22] == w[23] and len(set(w)) >= WM_API_MIN - 4):
            hits.append(base + off)
    if len(hits) != 1:
        raise LocateError('WM request table: %d candidates' % len(hits))
    return hits[0]


def request_count(img, req_thread):
    """WMSP_RequestThread: 'cmp rN, #COUNT; bcs <reject>' before the table
    call."""
    blk = img.block_of(req_thread)
    body = [x for x in blk.insns if req_thread <= x[0] < req_thread + 0x100]
    for i, (a, w, mn, ops) in enumerate(body[:-1]):
        m = re.match(r'r\d+, #(\d+)', ops)
        if mn == 'cmp' and m and body[i + 1][2] in ('bcs', 'bhs'):
            n = int(m.group(1))
            if WM_API_MIN <= n <= 64:
                return n
    raise LocateError('WM request count not found')


def wmstatus_layout(img, scan_ex):
    """Which WMStatus layout WMSP_StartScanEx uses: it stores args->scanBuf
    to status->pInfoBuf ('str rX, [rS, #off]') and reads
    status->enableChannel ('add rT, rS, #256; ldrh rU, [rT, #off - 256]')."""
    blk = img.block_of(scan_ex)
    body = [(a, w, mn, re.sub(r'\s*@.*', '', ops)) for a, w, mn, ops in blk.insns
            if scan_ex <= a < scan_ex + 0x200]
    word_stores = set()
    halfword_loads = set()
    for a, w, mn, ops in body:
        m = re.match(r'r\d+, \[r\d+, #(\d+)\]$', ops)
        if m and mn == 'str':
            word_stores.add(int(m.group(1)))
        if m and mn == 'ldrh':
            halfword_loads.add(int(m.group(1)) + 0x100)
    found = [k for k, (pinfo, chan) in WMSTATUS_LAYOUTS.items()
             if pinfo in word_stores and chan in halfword_loads]
    if len(found) != 1:
        raise LocateError('unknown WMStatus layout (StartScanEx stores %s)'
                          % sorted(hex(x) for x in word_stores))
    return found[0]


def function_calls(img, start, limit=0x2000):
    """Calls in the function starting at `start` (until the next prologue)."""
    blk = img.block_of(start)
    out = []
    started = False
    for insn in blk.insns:
        a, w, mn, ops = insn
        if a < start:
            continue
        if a > start and (w & 0xFFFF4000) == 0xE92D4000:
            break
        if a >= start + limit:
            break
        started = True
        if mn == 'bl':
            out.append((a, bl_target(img, insn)))
    if not started:
        raise LocateError('no code at %#x' % start)
    return out


def is_getter(img, addr):
    """'ldr r0, [pc, #imm]; bx lr': an accessor such as WMSP_GetSystemWork,
    which older SDKs (Mario Kart DS) call out of line."""
    w0, w1 = img.word(addr), img.word(addr + 4)
    return (w0 is not None and (w0 & 0xFFFFF000) == 0xE59F0000 and
            w1 == 0xE12FFF1E)


def real_calls(img, start, limit=0x2000):
    """function_calls() without calls to getters."""
    return [(a, t) for a, t in function_calls(img, start, limit)
            if not is_getter(img, t)]


def preceding_insns(img, addr, n):
    blk = img.block_of(addr)
    idx = next(i for i, x in enumerate(blk.insns) if x[0] == addr)
    return blk.insns[max(0, idx - n):idx]


def find_wm_sp_init(img):
    """WM_sp_init: four OS_InitMessageQueue calls with counts 2, 4, 4, 32."""
    ext = img.by_name['EXT']
    ins = ext.insns
    for i, (a, w, mn, ops) in enumerate(ins):
        if mn != 'bl':
            continue
        tgt = bl_target(img, ins[i])
        seq = [i]
        j = i + 1
        while j < len(ins) and len(seq) < 4 and ins[j][0] < a + 0x60:
            if ins[j][2] == 'bl' and bl_target(img, ins[j]) == tgt:
                seq.append(j)
            j += 1
        if len(seq) != 4:
            continue
        counts = []
        for k in seq:
            imm = None
            for pa, pw, pmn, pops in reversed(ins[max(0, k - 4):k]):
                m = re.match(r'r2, #(\d+)', pops)
                if pmn == 'mov' and m:
                    imm = int(m.group(1))
                    break
            counts.append(imm)
        if counts == [2, 4, 4, 32]:
            return img.function_start(a), tgt
    raise LocateError('WM_sp_init not found')


def find_get_tick(img):
    """OS_GetTick: 'bl X' immediately followed by 'orr rN, r0, #1'."""
    ext = img.by_name['EXT']
    ins = ext.insns
    found = {}
    for i, insn in enumerate(ins[:-2]):
        if insn[2] == 'bl':
            for nxt in ins[i + 1:i + 3]:
                if nxt[2] == 'orr' and re.match(r'r\d+, r0, #1$', nxt[3]):
                    t = bl_target(img, insn)
                    found[t] = found.get(t, 0) + 1
    if not found:
        raise LocateError('OS_GetTick not found')
    return max(found, key=found.get)


def find_alarm_api(img):
    """WMSP_InitAlarm / WMSP_CancelAllAlarms: two calls to the same target
    with two alarm addresses; OS_SetAlarm is called elsewhere with them."""
    ext = img.by_name['EXT']
    ins = ext.insns
    pairs = {}
    for i in range(len(ins) - 5):
        a = ins[i]
        if not (a[2] == 'ldr' and re.match(r'r0, \[pc', a[3])):
            continue
        # ldr r0,=A ; bl T ; ldr r0,=B ; bl T
        if ins[i + 1][2] == 'bl' and ins[i + 2][2] == 'ldr' and ins[i + 3][2] == 'bl':
            t1, t2 = bl_target(img, ins[i + 1]), bl_target(img, ins[i + 3])
            if t1 != t2 or not re.match(r'r0, \[pc', ins[i + 2][3]):
                continue
            la = img.word(a[0] + 8 + int(re.search(r'#(\d+)', a[3]).group(1)))
            lb = img.word(ins[i + 2][0] + 8 + int(re.search(r'#(\d+)', ins[i + 2][3]).group(1)))
            pairs.setdefault((la, lb), set()).add(t1)
    for (la, lb), targets in pairs.items():
        if len(targets) != 2:
            continue
        create = cancel = None
        for t in targets:
            body = [x for x in img.block_of(t).insns if t <= x[0] < t + 0x40]
            has_bl = any(x[2] == 'bl' for x in body[:12])
            if not has_bl:
                create = t
            else:
                cancel = t
        if not (create and cancel):
            continue
        # OS_SetAlarm: other callee receiving r0 = la or lb
        set_alarm = {}
        for lit_val in (la, lb):
            for lit in img.literal_refs(lit_val):
                for u in img.ldr_users(lit):
                    for ca, ct in img.calls(u, u + 0x30)[:1]:
                        if ct not in (create, cancel):
                            set_alarm[ct] = set_alarm.get(ct, 0) + 1
        if set_alarm:
            return create, cancel, max(set_alarm, key=set_alarm.get)
    return find_alarm_api_by_object(img)


def _is_create_alarm(img, t):
    """OS_CreateAlarm: a short leaf that stores zero to alarm->handler."""
    b = img.block_of(t)
    if not b:
        return False
    body = [x for x in b.insns if t <= x[0] < t + 0x20]
    zero = None
    for a, w, mn, ops in body:
        ops = re.sub(r'\s*@.*', '', ops)
        if mn == 'bl' or (w & 0xFFFF4000) == 0xE92D4000:
            return False
        m = re.match(r'(r\d+), #0$', ops)
        if mn == 'mov' and m:
            zero = m.group(1)
        if mn == 'str' and zero and ops == '%s, [r0]' % zero:
            return True
        if mn == 'bx':
            return False
    return False


def find_alarm_api_by_object(img):
    """Older SDKs (Mario Kart DS, SDK 3.0) keep WM's alarm inside a work
    structure: 'add r0, rN, #K; bl OS_xxxAlarm'. Group WM call sites by the
    expression that sets r0 (a literal or a base+offset) and, for an object
    passed to OS_CreateAlarm, tell OS_SetAlarm (called with a handler in r3)
    from OS_CancelAlarm."""
    ext = img.by_name['EXT']
    ins = ext.insns
    groups = {}
    for i, insn in enumerate(ins):
        if insn[2] != 'bl':
            continue
        key = None
        r3 = False
        for a, w, mn, ops in reversed(ins[max(0, i - 4):i]):
            ops = re.sub(r'\s*@.*', '', ops)
            if ops.startswith('r3,'):
                r3 = True
            if key is None and ops.startswith('r0,'):
                m = re.match(r'r0, \[pc, #(\d+)\]$', ops)
                if mn == 'ldr' and m:
                    key = ('lit', img.word(a + 8 + int(m.group(1))))
                m = re.match(r'r0, r\d+, #(\d+)$', ops)
                if mn == 'add' and m:
                    key = ('off', int(m.group(1)))
                if key is None:
                    key = False
        if not key:
            continue
        g = groups.setdefault(key, {})
        t = bl_target(img, insn)
        g.setdefault(t, set()).add(r3)
    found = set()
    for key, targets in groups.items():
        creates = [t for t in targets if _is_create_alarm(img, t)]
        if len(creates) != 1:
            continue
        rest = [t for t in targets if t != creates[0]]
        sets = [t for t in rest if all(targets[t])]
        cancels = [t for t in rest if not any(targets[t])]
        if len(sets) == 1 and len(cancels) == 1:
            found.add((creates[0], cancels[0], sets[0]))
    if len(found) != 1:
        raise LocateError('alarm API not found (%d candidates)' % len(found))
    return found.pop()


def find_nvram(img):
    wram = img.by_name['WRAM']
    ins = wram.insns
    read = None
    for i, (a, w, mn, ops) in enumerate(ins):
        if mn == 'mov' and ops.startswith('r0, #54'):
            win = ins[i:i + 6]
            if any(m == 'mov' and o.startswith('r1, #6') for _, _, m, o in win):
                for insn in win:
                    if insn[2] == 'bl':
                        read = bl_target(img, insn)
                        break
        if read:
            break
    if not read:
        raise LocateError('NVRAM_ReadDataBytes not found')

    # NVRAM_ExecuteProcess: calls `read` with r0-r2 = entry->arg[0..2]
    exec_fn = None
    for i, insn in enumerate(ins):
        if insn[2] == 'bl' and bl_target(img, insn) == read:
            prev = [x[3] for x in ins[i - 3:i]]
            if (len(prev) == 3 and re.match(r'r0, \[r(\d+), #8\]', prev[0]) and
                    re.match(r'r1, \[r\d+, #12\]', prev[1]) and
                    re.match(r'r2, \[r\d+, #16\]', prev[2])):
                exec_fn = img.function_start(insn[0])
                break
    if not exec_fn:
        raise LocateError('NVRAM_ExecuteProcess not found')

    # Jump table: 'sub r0, r0, #32 ; cmp r0, #N ; addls pc, pc, r0, lsl #2 ;
    # b default ; b case0 ; b case1 ...'
    body = [x for x in ins if exec_fn <= x[0] < exec_fn + 0x400]
    jt = next(i for i, x in enumerate(body) if x[2] == 'addls' and 'pc, pc' in x[3])
    cases = []
    k = jt + 2
    while k < len(body) and body[k][2] == 'b':
        cases.append(int(body[k][3].split()[0], 16))
        k += 1

    ordered = sorted(set(cases))

    def op_call(case_addr):
        # The operation is the call that consumes entry->arg[0]
        # ('ldr r0, [rN, #8]' shortly before the bl). Case blocks also contain
        # ready checks and error reporting calls, which do not.
        nxt = [c for c in ordered if c > case_addr]
        end = nxt[0] if nxt else case_addr + 0x80
        start = next(i for i, x in enumerate(ins) if x[0] == case_addr)
        found = []
        for i in range(start, len(ins)):
            x = ins[i]
            if x[0] >= end:
                break
            if x[2] == 'bl':
                prev = ins[max(start, i - 5):i]
                if any(p[2] == 'ldr' and re.match(r'r0, \[r\d+, #8\]', p[3]) for p in prev):
                    found.append(x)
        if len(found) != 1:
            raise LocateError('NVRAM case %#x: %d operation calls' % (case_addr, len(found)))
        return found[0][0], bl_target(img, found[0])

    # Command codes (SPI_PXI_COMMAND_NVRAM_*) minus 0x20
    names = {3: 'READ', 4: 'FAST_READ', 5: 'PW', 6: 'PP', 7: 'PE'}
    sites = {}
    for idx, name in names.items():
        site, tgt = op_call(cases[idx])
        sites[name] = {'site': site, 'target': tgt}
    if sites['READ']['target'] != read:
        raise LocateError('NVRAM READ case does not call NVRAM_ReadDataBytes')

    # Each operation sends its SPI flash command byte with 'mov rN, #cmd'.
    expect = {'READ': 0x03, 'FAST_READ': 0x0B, 'PW': 0x0A, 'PP': 0x02, 'PE': 0xDB}
    for name, s in sites.items():
        imms = set()
        for a, w, mn, ops in ins:
            if s['target'] <= a < s['target'] + 0x100 and mn == 'mov':
                m = re.match(r'(?:r\d+|sl|fp|ip|lr), #(\d+)\b', ops)
                if m:
                    imms.add(int(m.group(1)))
        if expect[name] not in imms:
            raise LocateError('NVRAM %s target %#x does not send command %#x'
                              % (name, s['target'], expect[name]))
    return exec_fn, read, sites


def locate(arm7):
    img = Image(arm7)
    res = {'blocks': [{'name': b.name, 'dest': b.dest, 'size': len(b.data),
                       'bss': b.bss, 'file_off': b.file_off} for b in img.blocks]}

    table = find_request_table(img)
    res['wm_request_table'] = table

    sp_init, init_mq = find_wm_sp_init(img)
    calls = function_calls(img, sp_init)
    targets = [t for a, t in calls]
    i = targets.index(init_mq)
    seq = [t for t in targets[i + 4:]]
    syms = {
        'OS_InitMessageQueue': init_mq,
        'OS_InitMutex': seq[0],
        'OS_CreateThread': seq[1],
        'OS_WakeupThreadDirect': seq[2],
    }
    if seq[3] != seq[1] or seq[4] != seq[2]:
        raise LocateError('WM_sp_init thread creation pattern mismatch')

    # PXI_SetFifoRecvCallback(PXI_FIFO_TAG_WM=10, WmspPxiCallback)
    blk = img.block_of(sp_init)
    pxi_cb = None
    for a, t in calls:
        prev = preceding_insns(img, a, 3)
        if any(x[2] == 'mov' and x[3] == 'r0, #10' for x in prev):
            for x in prev:
                m = re.match(r'r1, \[pc, #(\d+)\]', x[3])
                if x[2] == 'ldr' and m:
                    pxi_cb = img.word(x[0] + 8 + int(m.group(1)))
    if not pxi_cb:
        raise LocateError('WmspPxiCallback not found')
    syms['OS_SendMessage'] = real_calls(img, pxi_cb)[0][1]

    # WMSP_RequestThread: loads the request table; first call receives
    req_thread = None
    for lit in img.literal_refs(table):
        for u in img.ldr_users(lit):
            req_thread = img.function_start(u)
    syms['OS_ReceiveMessage'] = real_calls(img, req_thread)[0][1]

    count = request_count(img, req_thread)
    entries = [img.word(table + 4 * i) for i in range(count)]
    ext = img.by_name['EXT']
    if not all(ext.contains(e) for e in entries):
        raise LocateError('WM request table entry outside EXT')
    res['wm_api_count'] = count
    res['wmstatus_layout'] = wmstatus_layout(img, entries[WM_APIID_START_SCAN_EX])

    # WMSP_Disable: GetBuffer4Callback2Wm9, ReturnResult2Wm9, ...
    dis = real_calls(img, entries[4])
    syms['WMSP_GetBuffer4Callback2Wm9'] = dis[0][1]
    syms['WMSP_ReturnResult2Wm9'] = dis[1][1]

    syms['OS_GetTick'] = find_get_tick(img)
    create, cancel, set_alarm = find_alarm_api(img)
    syms['OS_CreateAlarm'] = create
    syms['OS_CancelAlarm'] = cancel
    syms['OS_SetAlarm'] = set_alarm

    exec_fn, read, sites = find_nvram(img)
    syms['NVRAM_ReadDataBytes'] = read
    syms['NVRAM_PageWrite'] = sites['PW']['target']
    syms['NVRAM_PageProgram'] = sites['PP']['target']
    syms['NVRAM_PageErase'] = sites['PE']['target']
    res['nvram_execute_process'] = exec_fn
    res['nvram_sites'] = sites
    res['syms'] = syms
    res['wm_request_entries'] = entries

    # File offsets for the patcher
    res['wm_request_table_file_off'] = img.file_offset(table)
    for s in sites.values():
        s['file_off'] = img.file_offset(s['site'])
    return res


def write_outputs(res, outdir):
    os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, 'hooks.json'), 'w') as f:
        json.dump(res, f, indent=2, sort_keys=True)
    with open(os.path.join(outdir, 'game_syms.h'), 'w') as f:
        f.write('// Generated by patch/locate_arm7.py. Do not edit.\n')
        f.write('#ifndef KARTWPA_GAME_SYMS_H\n#define KARTWPA_GAME_SYMS_H\n')
        for k in sorted(res['syms']):
            f.write('#define G_%-30s 0x%08X\n' % (k, res['syms'][k]))
        f.write('#define G_WMSTATUS_LAYOUT %d\n' % res['wmstatus_layout'])
        f.write('#endif\n')


def main():
    if len(sys.argv) != 3:
        print(__doc__ or 'usage: locate_arm7.py arm7.bin OUTDIR', file=sys.stderr)
        return 2
    arm7 = open(sys.argv[1], 'rb').read()
    try:
        res = locate(arm7)
    except LocateError as e:
        print('error:', e, file=sys.stderr)
        return 1
    write_outputs(res, sys.argv[2])
    for k in sorted(res['syms']):
        print('%-30s %#010x' % (k, res['syms'][k]))
    print('%-30s %#010x (%d entries)' % ('wm_request_table', res['wm_request_table'],
                                         res['wm_api_count']))
    print('%-30s %d' % ('wmstatus_layout', res['wmstatus_layout']))
    for n, s in res['nvram_sites'].items():
        print('nvram %-24s site %#010x -> %#010x' % (n, s['site'], s['target']))
    return 0


if __name__ == '__main__':
    sys.exit(main())
