/* SPDX-License-Identifier: Apache-2.0
 *
 * Payload layout. PAYLOAD_ADDR / PAYLOAD_MAX are passed by the Makefile.
 * On DSi-mode nds-bootstrap launches, 0x027C0000-0x027D7FFF lies between the
 * (patched) end of the game's ARM9 heap and nds-bootstrap's cache tables.
 */

OUTPUT_FORMAT("elf32-littlearm")
OUTPUT_ARCH(arm)
ENTRY(h_initialize)

MEMORY
{
    payload (rwx) : ORIGIN = PAYLOAD_ADDR, LENGTH = PAYLOAD_MAX
}

SECTIONS
{
    .text : ALIGN(4)
    {
        KEEP(*(.diag))      /* at PAYLOAD_ADDR, see ath_diag in ath.h */
        KEEP(*(.text.h_*))
        *(.text .text.* .glue_7 .glue_7t .vfp11_veneer .v4_bx)
        . = ALIGN(4);
    } > payload

    .rodata : ALIGN(4)
    {
        *(.rodata .rodata.*)
        . = ALIGN(4);
    } > payload

    .data : ALIGN(4)
    {
        *(.data .data.*)
        . = ALIGN(4);
    } > payload

    __image_end = .;

    .bss (NOLOAD) : ALIGN(4)
    {
        __bss_start = .;
        *(.bss .bss.* COMMON)
        . = ALIGN(4);
        __bss_end = .;
    } > payload

    /DISCARD/ : { *(.ARM.exidx*) *(.ARM.attributes) *(.comment) }
}
