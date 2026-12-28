// SPDX-License-Identifier: MIT AND Apache-2.0
//
// TMIO SDIO host controller driver for the DSi Atheros module.
//
// Derived from BlocksDS DSWiFi source/arm7/twl/sdio.twl.c
//   Copyright (C) 2021 Max Thomas (MIT license, see THIRD_PARTY.md)
// Changes: CPU-driven 32-bit FIFO transfers only (no NDMA: nds-bootstrap
// owns NDMA channels 0/1 while a game runs), FIFO handshake as used by the
// DSi SD/MMC drivers, bounded timeouts with controller recovery, no logging.

#include "sdio.h"

// How long to wait for the controller, in polling loop iterations. One
// iteration is a few microseconds on the ARM7 (code in main RAM), so this is
// roughly 0.1 s. Commands normally finish well within a millisecond. The
// controller's own data timeout is no help: about 8 s with SDIO_CARD_OPT's
// 0x40EE.
#define SDIO_POLL_LIMIT 0x8000

// For commands without data or busy signalling. The controller reports a
// missing response after 640 card clocks, 2.5 ms at the slowest clock.
#define SDIO_POLL_LIMIT_CMD 0x1000

// See the completion check in sdio_command().
#define SDIO_GRACE_READ  0x40
#define SDIO_GRACE_WRITE 0x800

#ifdef HOST_TEST
// tests/test_sdio.c simulates the controller.
u16 rd16(u32 reg);
u32 rd32(u32 reg);
void wr16(u32 reg, u16 v);
void wr32(u32 reg, u32 v);
#else
static inline u16 rd16(u32 reg)
{
    return REG16(SDIO_BASE + reg);
}

static inline u32 rd32(u32 reg)
{
    return REG32(SDIO_BASE + reg);
}

static inline void wr16(u32 reg, u16 v)
{
    REG16(SDIO_BASE + reg) = v;
}

static inline void wr32(u32 reg, u32 v)
{
    REG32(SDIO_BASE + reg) = v;
}
#endif

static inline void mask16(u32 reg, u16 clear, u16 set)
{
    wr16(reg, (u16)((rd16(reg) & ~clear) | set));
}

void sdio_controller_init(void)
{
    // Reset (mirrors the DSi system software / DSWiFi sequence)
    mask16(SDIO_IRQ32, 0x0800, 0x0000);
    mask16(SDIO_IRQ32, 0x1000, 0x0000);
    mask16(SDIO_IRQ32, 0x0000, 0x0402);
    mask16(SDIO_DATA16_CNT, 0x0022, 0x0002);
    mask16(SDIO_DATA16_CNT, 0x0020, 0x0000);
    wr16(SDIO_DATA32_BLK_LEN, SDIO_BLOCK_SIZE);
    wr16(SDIO_DATA32_BLK_CNT, 1);
    mask16(SDIO_RESET, 0x0003, 0x0000);
    mask16(SDIO_RESET, 0x0000, 0x0003);
    wr32(SDIO_IRQ_MASK, 0xFFFFFFFF);
    mask16(0x0FC, 0x0000, 0x00DB);
    mask16(0x0FE, 0x0000, 0x00DB);
    mask16(SDIO_PORT_SEL, 0x0003, 0);
    wr16(SDIO_CLK_CNT, 0x0020);
    wr16(SDIO_CARD_OPT, 0x40EE);
    mask16(SDIO_IRQ32, 0x8000, 0x0000);
    mask16(SDIO_IRQ32, 0x0000, 0x0100);
    mask16(SDIO_IRQ32, 0x0100, 0x0000);
    mask16(SDIO_PORT_SEL, 0x0003, 0);
    wr16(SDIO_DATA16_BLK_LEN, SDIO_BLOCK_SIZE);
    wr16(SDIO_STOP, 0x0100);
}

void sdio_set_clock(u16 div)
{
    mask16(SDIO_CLK_CNT, 0x100, 0);
    mask16(SDIO_CLK_CNT, 0x2FF, (u16)(div & 0x2FF));
    mask16(SDIO_CLK_CNT, 0x0, 0x100);
}

void sdio_select(sdio_ctx *ctx)
{
    mask16(SDIO_PORT_SEL, 0x0003, ctx->port);
    sdio_set_clock(ctx->clk_div);
    if (ctx->bus_width == 4)
        mask16(SDIO_CARD_OPT, 1u << 15, 0);
    else
        mask16(SDIO_CARD_OPT, 0, 1u << 15);
}

void sdio_stop(void)
{
    wr16(SDIO_STOP, 0x100);
}

// Abort whatever the controller is doing. Soft reset also clears SDIO_STOP,
// the clock enable and the card options, so set them up again.
static void sdio_recover(sdio_ctx *ctx)
{
    mask16(SDIO_RESET, 0x0003, 0x0000);
    mask16(SDIO_RESET, 0x0000, 0x0003);
    sdio_stop();
    sdio_select(ctx);
}

static bool wait_not_busy(void)
{
    for (u32 t = SDIO_POLL_LIMIT; t; t--)
    {
        if (!(rd16(SDIO_IRQ_STAT1) & SDIO_STAT1_CMD_BUSY))
            return true;
    }
    return false;
}

// cmd: TMIO command word (index | response type | data flags)
// For data commands `buf` must be 4-byte aligned and `len` a multiple of the
// block size (or the byte count for single-block CMD53 byte mode).
//
// May be preempted: the controller stops the card clock while its FIFOs are
// full or empty, and the timeouts count polls, not time.
int sdio_command(sdio_ctx *ctx, u16 cmd, u32 arg, void *buf, u32 len,
                 u16 blk_size)
{
    const u32 resp_type = (cmd >> 8) & 7;
    const bool has_resp = resp_type != SDIO_RESP_NONE;
    const bool data = (cmd & SDIO_CMD_DATA) != 0;
    const bool rd = (cmd & SDIO_CMD_READ) != 0;
    const bool multi = (cmd & SDIO_CMD_MULTI) != 0;
    u32 *p = buf;
    u32 remain = data ? len : 0;
    u32 chunk = blk_size;

    ctx->status = SDIO_STATUS_ERROR;
    if (data && (((uintptr_t)buf & 3) || !blk_size))
        return -1;

    if (!wait_not_busy())
    {
        sdio_recover(ctx);
        if (!wait_not_busy())
        {
            ctx->status |= SDIO_STATUS_TIMEOUT;
            return -1;
        }
    }
    ctx->status = 0;

    wr16(SDIO_IRQ_STAT0, 0);
    wr16(SDIO_IRQ_STAT1, 0);
    // Disable FIFO IRQ sources and clear the 32-bit FIFO.
    mask16(SDIO_IRQ32, 0x1800, 0x0400);

    wr16(SDIO_CMD_PARAM0, (u16)arg);
    wr16(SDIO_CMD_PARAM1, (u16)(arg >> 16));

    if (data)
    {
        u16 count = multi ? (u16)(len / blk_size) : 1;
        // The block counter only works with SDIO_STOP bit 8 set, which has to
        // happen before the count is written (GBATEK, SD_STOP_INTERNAL_ACTION).
        sdio_stop();
        wr16(SDIO_DATA16_BLK_LEN, blk_size);
        wr16(SDIO_DATA16_BLK_CNT, count);
        wr16(SDIO_DATA32_BLK_LEN, blk_size);
        wr16(SDIO_DATA32_BLK_CNT, count);
        wr16(SDIO_DATA16_CNT, 0x0002); // use 32-bit FIFO
        mask16(SDIO_IRQ32, 0x0000, 0x0002);
        if (!multi)
            chunk = len;
    }

    wr16(SDIO_CMD, cmd);

    const u32 limit = data || resp_type == SDIO_RESP_48_BUSY
                          ? SDIO_POLL_LIMIT : SDIO_POLL_LIMIT_CMD;
    u32 timeout = limit;
    u32 grace = rd ? SDIO_GRACE_READ : SDIO_GRACE_WRITE;
    for (;;)
    {
        u16 stat1 = rd16(SDIO_IRQ_STAT1);

        if (remain)
        {
            u16 ctl32 = rd16(SDIO_IRQ32);
            if (rd ? (ctl32 & 0x0100) != 0    // RX FIFO holds one block
                   : (ctl32 & 0x0200) == 0)   // TX FIFO is empty
            {
                u32 n = (chunk + 3) / 4;
                for (u32 i = 0; i < n; i++)
                {
                    if (rd)
                        *p++ = rd32(SDIO_DATA32_FIFO);
                    else
                        wr32(SDIO_DATA32_FIFO, *p++);
                }
                remain = remain > chunk ? remain - chunk : 0;
                timeout = limit;
            }
        }

        if (stat1 & SDIO_STAT1_ERR_MASK)
        {
            ctx->status |= SDIO_STATUS_ERROR;
            break;
        }

        u16 stat0 = rd16(SDIO_IRQ_STAT0);
        if (stat0 & SDIO_STAT0_CMDRESPEND)
            ctx->status |= SDIO_STATUS_RESP;
        if (stat0 & SDIO_STAT0_DATAEND)
            ctx->status |= SDIO_STATUS_DATAEND;

        if (remain == 0 && (!has_resp || (stat0 & SDIO_STAT0_CMDRESPEND)))
        {
            // Normally the controller goes idle and, after data, sets
            // DATAEND. All data has been moved at this point, so if only one
            // of the two shows up, carry on after a short while instead of
            // running into the timeout: DSWiFi, which is known to work on
            // consoles, does not wait for either after a block transfer. The
            // next command waits for the controller to be idle.
            bool idle = !(stat1 & SDIO_STAT1_CMD_BUSY);
            bool end = !data || (stat0 & SDIO_STAT0_DATAEND);
            if (idle && end)
                break;
            if ((idle || end) && --grace == 0)
                break;
        }

        if (--timeout == 0)
        {
            ctx->status |= SDIO_STATUS_ERROR | SDIO_STATUS_TIMEOUT;
            break;
        }
    }

    ctx->stat0 = rd16(SDIO_IRQ_STAT0);
    ctx->stat1 = rd16(SDIO_IRQ_STAT1);
    wr16(SDIO_IRQ_STAT0, 0);
    wr16(SDIO_IRQ_STAT1, 0);

    if (has_resp)
        ctx->resp = (u32)rd16(SDIO_RESP0) | ((u32)rd16(SDIO_RESP0 + 2) << 16);

    if (data)
    {
        mask16(SDIO_IRQ32, 0x0000, 0x0400); // clear FIFO (stay in 32-bit mode)
        sdio_stop();
    }

    if (ctx->status & SDIO_STATUS_TIMEOUT)
        sdio_recover(ctx);

    return (ctx->status & SDIO_STATUS_ERROR) ? -1 : 0;
}

void sdio_enable_card_irq(bool enable)
{
    if (enable)
    {
        mask16(SDIO_CARDIRQ_CTL, 0, 0x0001);
        mask16(SDIO_CARDIRQ_MASK, 0x0003, 0);
    }
    else
    {
        mask16(SDIO_CARDIRQ_CTL, 0x0001, 0);
        mask16(SDIO_CARDIRQ_MASK, 0, 0x0003);
    }
}
