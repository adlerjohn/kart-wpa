// SPDX-License-Identifier: Apache-2.0
//
// DSi ARM7 hardware registers used by the payload (see GBATEK "DSi" sections).

#ifndef KARTWPA_HW_H
#define KARTWPA_HW_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int8_t s8;
typedef int16_t s16;
typedef int32_t s32;
typedef volatile u8 vu8;
typedef volatile u16 vu16;
typedef volatile u32 vu32;

#define REG8(a)  (*(vu8 *)(a))
#define REG16(a) (*(vu16 *)(a))
#define REG32(a) (*(vu32 *)(a))

// Legacy
#define REG_VCOUNT          REG16(0x04000006)
#define REG_IME             REG32(0x04000208)
#define REG_IE              REG32(0x04000210)
#define REG_IF              REG32(0x04000214)
#define REG_RTC             REG16(0x04000138)
#define REG_TM0CNT_L        REG16(0x04000100)
#define REG_TM1CNT_L        REG16(0x04000104)

// DSi SCFG (ARM7)
#define REG_SCFG_ROM        REG16(0x04004000)
#define REG_SCFG_CLK        REG16(0x04004004)
#define REG_SCFG_EXT        REG32(0x04004008)
#define REG_SCFG_WL         REG16(0x04004020)

#define SCFG_CLK_SDIO_WIFI  (1u << 0)   // SD/MMC (and SDIO) controller clock
#define SCFG_EXT_SDIO_WIFI  (1u << 19)  // access to SDIO wifi (0x04004A00)
#define SCFG_EXT_GPIO       (1u << 23)
#define SCFG_EXT_UNLOCKED   (1u << 31)
#define SCFG_WL_OFFB        (1u << 0)

// DSi GPIO
#define REG_GPIO_WIFI       REG16(0x04004C04)
#define GPIO_WIFI_NTR_MODE  (1u << 8)    // 1 = old NDS wifi, 0 = Atheros/SDIO

// DSi I2C
#define REG_I2C_DATA        REG8(0x04004500)
#define REG_I2C_CNT         REG8(0x04004501)
#define I2C_DEV_BPTWL       0x4A        // power management microcontroller
#define BPTWL_REG_WIFI_LED  0x30

// DSi SDIO controller (second TMIO block, Atheros wifi)
#define SDIO_BASE               0x04004A00
#define SDIO_CMD                0x000
#define SDIO_PORT_SEL           0x002
#define SDIO_CMD_PARAM0         0x004
#define SDIO_CMD_PARAM1         0x006
#define SDIO_STOP               0x008
#define SDIO_DATA16_BLK_CNT     0x00A
#define SDIO_RESP0              0x00C
#define SDIO_IRQ_STAT0          0x01C
#define SDIO_IRQ_STAT1          0x01E
#define SDIO_IRQ_MASK           0x020
#define SDIO_CLK_CNT            0x024
#define SDIO_DATA16_BLK_LEN     0x026
#define SDIO_CARD_OPT           0x028
#define SDIO_ERR_DETAIL0        0x02C
#define SDIO_ERR_DETAIL1        0x02E
#define SDIO_CARDIRQ_CTL        0x034
#define SDIO_CARDIRQ_STAT       0x036
#define SDIO_CARDIRQ_MASK       0x038
#define SDIO_DATA16_CNT         0x0D8
#define SDIO_RESET              0x0E0
#define SDIO_IRQ32              0x100
#define SDIO_DATA32_BLK_LEN     0x104
#define SDIO_DATA32_BLK_CNT     0x108
#define SDIO_DATA32_FIFO        0x10C

#define SDIO_STAT0_CMDRESPEND   0x0001
#define SDIO_STAT0_DATAEND      0x0004
#define SDIO_STAT1_CMD_BUSY     0x4000
#define SDIO_STAT1_RXRDY        0x0100
#define SDIO_STAT1_TXRQ         0x0200
#define SDIO_STAT1_ERR_MASK     0x807F

// Thumb-callable interrupt control implemented in ARM mode (stub.S).
u32 irq_disable(void);
void irq_restore(u32 state);

static inline u16 be16(const u8 *p)
{
    return (u16)((p[0] << 8) | p[1]);
}

static inline void put_be16(u8 *p, u16 v)
{
    p[0] = (u8)(v >> 8);
    p[1] = (u8)v;
}

static inline u16 le16(const u8 *p)
{
    return (u16)(p[0] | (p[1] << 8));
}

static inline u32 le32(const u8 *p)
{
    return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}

static inline void put_le16(u8 *p, u16 v)
{
    p[0] = (u8)v;
    p[1] = (u8)(v >> 8);
}

static inline void put_le32(u8 *p, u32 v)
{
    p[0] = (u8)v;
    p[1] = (u8)(v >> 8);
    p[2] = (u8)(v >> 16);
    p[3] = (u8)(v >> 24);
}

// Busy wait, roughly `n` loop iterations (~4 cycles each at 33MHz).
static inline void spin(u32 n)
{
    while (n--)
        __asm__ volatile("" ::: "memory");
}

#endif // KARTWPA_HW_H
