@ SPDX-License-Identifier: Apache-2.0
@
@ ARM7 boot stub. The patch builder appends this stub, followed by a
@ descriptor and the payload image, to a copy of the game's ARM7 binary, and
@ replaces the first instruction of that copy (the ARM7 entry point, which the
@ ROM header keeps) with a branch here.
@
@ In every mode it first applies the restore list: for each { addr, patched,
@ original } it writes `original` to `addr` if `addr` holds `patched`. This
@ puts back the entry instruction it was branched from and, for games that
@ send themselves over DS Download Play ("cloneboot", e.g. Mario Kart DS), the
@ ARM7 fields of the ROM header copy in RAM, so the download sends the
@ untouched original ARM7 with its valid signature.
@
@ Then, on a DSi/3DS in DSi mode (SCFG unlocked and 16MB main RAM mapped, i.e.
@ as set up by nds-bootstrap for "DSi mode" DS games) it:
@   1. copies the payload to its link address (0x027C0000) and clears .bss,
@   2. applies the patch list (word writes into the not-yet-relocated ARM7
@      image: WM request table entries, NVRAM call sites), saving the
@      original words where requested,
@ and in every case jumps to the game's original ARM7 entry point.
@
@ The stub is position independent and uses no stack.

    .arm
    .section .text.stub, "ax"
    .global stub_entry
stub_entry:
    adr     r12, desc

    @ --- restore list (all modes)
    ldr     r2, [r12, #20]          @ restore count
    ldr     r0, [r12, #16]          @ patch count
    add     r3, r12, #24
    add     r3, r3, r0, lsl #3      @ skip patches (12 bytes each)
    add     r3, r3, r0, lsl #2
restore:
    subs    r2, r2, #1
    blt     restored
    ldmia   r3!, {r0, r1, r5}       @ addr, patched, original
    ldr     r4, [r0]
    cmp     r4, r1
    streq   r5, [r0]
    b       restore
restored:

    @ --- DSi mode? SCFG_EXT7 bit 31 = SCFG registers still accessible
    ldr     r0, =0x04004008
    ldr     r0, [r0]
    tst     r0, #0x80000000
    beq     run_game

    @ --- 16MB main RAM? 0x027C0000 must not mirror 0x023C0000
    ldr     r0, =0x023C0000
    ldr     r1, =0x027C0000
    ldr     r2, [r0]                @ save word that may alias
    ldr     r3, =0x5A3C96E1
    mvn     r4, r3
    str     r3, [r1]
    str     r4, [r0]
    ldr     r5, [r1]
    str     r2, [r0]                @ restore
    cmp     r5, r3
    bne     run_game

    @ --- copy payload image (after the patch and restore lists)
    ldr     r0, [r12, #4]           @ dst
    ldr     r1, [r12, #8]           @ size (bytes, multiple of 4)
    ldr     r2, [r12, #16]          @ patch count
    ldr     r4, [r12, #20]          @ restore count
    add     r2, r2, r4
    add     r3, r12, #24
    add     r3, r3, r2, lsl #3      @ 12 bytes per entry
    add     r3, r3, r2, lsl #2
copy:
    subs    r1, r1, #4
    ldrge   r4, [r3], #4
    strge   r4, [r0], #4
    bgt     copy

    @ --- clear .bss (immediately follows the image)
    ldr     r1, [r12, #12]
    mov     r4, #0
zero:
    subs    r1, r1, #4
    strge   r4, [r0], #4
    bgt     zero

    @ --- apply patches: { addr, value, save_addr }
    ldr     r2, [r12, #16]
    add     r3, r12, #24
patch:
    subs    r2, r2, #1
    blt     run_game
    ldmia   r3!, {r0, r1, r5}
    cmp     r5, #0
    ldrne   r4, [r0]
    strne   r4, [r5]
    str     r1, [r0]
    b       patch

run_game:
    ldr     pc, [r12]               @ original ARM7 entry

    .ltorg

    .align 2
desc:
    @ Filled in by patch/build.py:
    @   +0  original entry
    @   +4  payload destination
    @   +8  payload image size
    @   +12 payload .bss size
    @   +16 patch count
    @   +20 restore count
    @   +24 patches[count] { addr, value, save_addr }
    @   ... restores[count] { addr, patched, original }
    @   ... payload image
