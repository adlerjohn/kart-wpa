@ SPDX-License-Identifier: Apache-2.0
@
@ Interrupt masking helpers (CPSR access needs ARM state on ARMv4T).

    .arm
    .section .text.irq, "ax"

    .global irq_disable
    .type irq_disable, %function
irq_disable:
    mrs     r0, cpsr
    orr     r1, r0, #0x80
    msr     cpsr_c, r1
    and     r0, r0, #0x80
    bx      lr

    .global irq_restore
    .type irq_restore, %function
irq_restore:
    mrs     r1, cpsr
    bic     r1, r1, #0x80
    and     r0, r0, #0x80
    orr     r1, r1, r0
    msr     cpsr_c, r1
    bx      lr
