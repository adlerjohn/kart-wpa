// SPDX-License-Identifier: MIT AND Apache-2.0
//
// Atheros module access over SDIO.
//
// Derived from BlocksDS DSWiFi source/arm7/twl/card.twl.c and ath/htc.twl.c
//   Copyright (C) 2015-2016 Daz Jones, (C) 2021 Max Thomas,
//   (C) 2025 Antonio Niño Díaz (MIT license, see THIRD_PARTY.md)
// Changes: no libnds (own I2C/RTC/GPIO helpers), polling instead of the
// SDIO card IRQ, no NDMA, byte-mode fallback for TX, bounded waits,
// firmware upload removed (the DSi menu leaves the firmware loaded).
//
// Everything here runs on the payload's worker thread (wm_twl.c), the only
// user of this SDIO controller, so SDIO needs no locking. It must not run
// with interrupts masked either: the game's sound thread, its PXI handlers
// and nds-bootstrap's card engine (which loads ROM data for the ARM9) all
// depend on ARM7 interrupts. They are masked only for the short accesses to
// hardware that is shared with those: SCFG, GPIO, RTC and I2C.

#include <string.h>

#include "ath.h"
#include "sdio.h"
#include "wifi.h"

#define CHIP_ID_AR6002 0x02000001
#define AR6002_HOST_INTEREST 0x00500400
#define AR601X_HOST_INTEREST 0x00520000

#define F1_HOST_INT_STATUS   0x400
#define F1_RX_LOOKAHEAD_VALID 0x405
#define F1_RX_LOOKAHEAD0     0x408
#define F1_INT_STATUS_ENABLE 0x418
#define F1_WINDOW_DATA       0x474
#define F1_WINDOW_WRITE_ADDR 0x478
#define F1_WINDOW_READ_ADDR  0x47C

#define BMI_DONE             0x01
#define BMI_WRITE_MEMORY     0x03
#define BMI_READ_SOC_REG     0x06
#define BMI_WRITE_SOC_REG    0x07
#define BMI_GET_TARGET_ID    0x08

#define HTC_MSG_READY          1
#define HTC_MSG_CONN_SVC       2
#define HTC_MSG_SETUP_COMPLETE 4

#define MBOX_BUF_SIZE 0x600

// Give up on the card after this many failed commands in a row. Bringing it
// up normally fails two (the probe and CMD5).
#define CARD_MAX_FAILURES 8

static sdio_ctx card;
static u32 chip_id;
static u32 host_interest;
static bool byte_mode_tx;
static bool initialized;
static bool card_dead;
static u32 fail_streak;
static u16 wmi_hdr_word;

// See ath.h. The linker script puts this section first.
ath_diag_t ath_diag __attribute__((section(".diag"), used)) = {
    .magic = { 'K', 'W', 'P', 'A' },
    .version = 1,
};

static u8 tx_buf[MBOX_BUF_SIZE] __attribute__((aligned(4)));
static u8 rx_buf[MBOX_BUF_SIZE] __attribute__((aligned(4)));

static bool lookahead_valid;
static u32 lookahead;

static inline u32 round_up(u32 v, u32 a)
{
    return (v + a - 1) & ~(a - 1);
}

// ---------------------------------------------------------------------------
// Board helpers (replacements for the libnds functions DSWiFi uses)
// ---------------------------------------------------------------------------

static void i2c_wait(void)
{
    // A byte takes well under 0.1 ms; this is a few times 10 ms.
    u32 t = 0x4000;
    while ((REG_I2C_CNT & 0x80) && --t)
        ;
}

static int i2c_result(void)
{
    i2c_wait();
    return (REG_I2C_CNT >> 4) & 1;
}

static void i2c_delay(u32 d)
{
    i2c_wait();
    spin(d);
}

static int i2c_write_reg(u8 dev, u8 reg, u8 val)
{
    const u32 delay = (dev == I2C_DEV_BPTWL) ? 0x180 : 0;
    for (int tries = 0; tries < 8; tries++)
    {
        i2c_wait();
        REG_I2C_DATA = dev;
        REG_I2C_CNT = 0xC2;
        if (i2c_result())
        {
            i2c_delay(delay);
            REG_I2C_DATA = reg;
            REG_I2C_CNT = 0xC0;
            if (i2c_result())
            {
                i2c_delay(delay);
                REG_I2C_DATA = val;
                if (delay)
                {
                    REG_I2C_CNT = 0xC0;
                    i2c_delay(delay);
                    REG_I2C_CNT = 0xC5;
                }
                else
                {
                    REG_I2C_CNT = 0xC1;
                }
                if (i2c_result())
                    return 0;
            }
        }
        REG_I2C_CNT = 0xC5;
    }
    return -1;
}

// Serial RTC transaction (write only). Command byte MSB first, parameter
// bytes LSB first (same protocol as libnds rtcTransaction()).
#define RTC_CS_0  (1u << 6)
#define RTC_CS_1  ((1u << 6) | (1u << 2))
#define RTC_SCK_0 (1u << 5)
#define RTC_SCK_1 ((1u << 5) | (1u << 1))
#define RTC_SIO_1 ((1u << 4) | (1u << 0))
#define RTC_SIO_O (1u << 4)
#define RTC_DELAY 48

static void rtc_write(const u8 *cmd, u32 len)
{
    vu8 *rtc = (vu8 *)0x04000138;

    *rtc = RTC_CS_0 | RTC_SCK_1 | RTC_SIO_1;
    spin(RTC_DELAY);
    *rtc = RTC_CS_1 | RTC_SCK_1 | RTC_SIO_1;
    spin(RTC_DELAY);

    u8 data = cmd[0];
    for (int bit = 0; bit < 8; bit++)
    {
        *rtc = (u8)(RTC_CS_1 | RTC_SCK_0 | RTC_SIO_O | (data >> 7));
        spin(RTC_DELAY);
        *rtc = (u8)(RTC_CS_1 | RTC_SCK_1 | RTC_SIO_O | (data >> 7));
        spin(RTC_DELAY);
        data = (u8)(data << 1);
    }
    for (u32 i = 1; i < len; i++)
    {
        data = cmd[i];
        for (int bit = 0; bit < 8; bit++)
        {
            *rtc = (u8)(RTC_CS_1 | RTC_SCK_0 | RTC_SIO_O | (data & 1));
            spin(RTC_DELAY);
            *rtc = (u8)(RTC_CS_1 | RTC_SCK_1 | RTC_SIO_O | (data & 1));
            spin(RTC_DELAY);
            data = (u8)(data >> 1);
        }
    }

    *rtc = RTC_CS_0 | RTC_SCK_1;
    spin(RTC_DELAY);
}

// ---------------------------------------------------------------------------
// SDIO function 0/1 access
// ---------------------------------------------------------------------------

#define CMD52        SDIO_MKCMD(52, SDIO_RESP_48)
#define CMD53_BLK    (SDIO_MKCMD(53, SDIO_RESP_48) | SDIO_CMD_DATA | SDIO_CMD_MULTI | SDIO_CMD_SECURE)
#define CMD53_RD_BLK (CMD53_BLK | SDIO_CMD_READ)
#define CMD53_WR_BLK CMD53_BLK

static int card_command(u16 cmd, u32 arg, void *buf, u32 len, u16 blk_size)
{
    if (card_dead)
    {
        card.status = SDIO_STATUS_ERROR;
        return -1;
    }

    int r = sdio_command(&card, cmd, arg, buf, len, blk_size);
    if (r == 0)
    {
        fail_streak = 0;
        return 0;
    }

    ath_diag.errors++;
    if (card.status & SDIO_STATUS_TIMEOUT)
        ath_diag.timeouts++;
    ath_diag.err_cmd = cmd;
    ath_diag.err_arg = arg;
    ath_diag.err_stat0 = card.stat0;
    ath_diag.err_stat1 = card.stat1;
    if (++fail_streak >= CARD_MAX_FAILURES)
        card_dead = true;
    return r;
}

static int func_write_u8(u8 func, u32 addr, u8 val)
{
    return card_command(CMD52,
                        (1u << 31) | ((u32)func << 28) | ((addr & 0x1FFFF) << 9) | val,
                        NULL, 0, 0);
}

static u8 func_read_u8(u8 func, u32 addr)
{
    if (card_command(CMD52, ((u32)func << 28) | ((addr & 0x1FFFF) << 9),
                     NULL, 0, 0) != 0)
        return 0xFF;
    return (u8)card.resp;
}

// True if the register could be read and has any of `bits` set.
static bool f1_test(u32 addr, u8 bits)
{
    u8 v = func_read_u8(1, addr);
    return !(card.status & SDIO_STATUS_ERROR) && (v & bits);
}

static u32 f1_read_u32(u32 addr)
{
    // Byte by byte like DSWiFi, not as a 4-byte CMD53: its experiment with
    // that has to stop waiting as soon as the data has arrived, which
    // suggests that such short transfers do not complete normally on a
    // console (melonDS completes them).
    u32 v = 0;
    for (int i = 0; i < 4; i++)
        v |= (u32)func_read_u8(1, addr + i) << (8 * i);
    return v;
}

static void f1_write_u32(u32 addr, u32 val)
{
    // MSB first: the write of the lowest byte triggers the access
    for (int i = 3; i >= 0; i--)
        func_write_u8(1, addr + i, (u8)(val >> (8 * i)));
}

static int f1_read_block(u32 addr, void *buf, u32 len)
{
    return card_command(CMD53_RD_BLK,
                        (1u << 28) | (1u << 27) | (1u << 26) |
                            ((addr & 0x1FFFF) << 9) | (len / SDIO_BLOCK_SIZE),
                        buf, len, SDIO_BLOCK_SIZE);
}

static int f1_write_block(u32 addr, const void *buf, u32 len)
{
    return card_command(CMD53_WR_BLK,
                        (1u << 31) | (1u << 28) | (1u << 27) | (1u << 26) |
                            ((addr & 0x1FFFF) << 9) | (len / SDIO_BLOCK_SIZE),
                        (void *)buf, len, SDIO_BLOCK_SIZE);
}

u32 ath_read_intern(u32 addr)
{
    f1_write_u32(F1_WINDOW_READ_ADDR, addr);
    return f1_read_u32(F1_WINDOW_DATA);
}

void ath_write_intern(u32 addr, u32 val)
{
    f1_write_u32(F1_WINDOW_DATA, val);
    f1_write_u32(F1_WINDOW_WRITE_ADDR, addr);
}

u32 ath_chip_id(void)
{
    return chip_id;
}

u32 ath_host_interest(void)
{
    return host_interest;
}

bool ath_failed(void)
{
    return card_dead;
}

// ---------------------------------------------------------------------------
// Mailbox 0
// ---------------------------------------------------------------------------

static void mbox_write_u32(u32 val, bool last)
{
    for (int i = 0; i < 4; i++)
    {
        u32 addr = (i == 3 && last) ? 0xFF : 0;
        func_write_u8(1, addr, (u8)val);
        val >>= 8;
    }
}

static bool mbox_read_u32(u32 *out)
{
    // The boot loader answers right away; allow it about half a second.
    for (u32 t = 0; !f1_test(F1_RX_LOOKAHEAD_VALID, 1); t++)
    {
        if (card_dead || t >= 600)
            return false;
        if (t >= 100)
            twl_sleep_ms(1);
    }
    u32 v = 0;
    for (int i = 0; i < 4; i++)
        v |= (u32)func_read_u8(1, 0xFF) << (8 * i);
    *out = v;
    return true;
}

static void mbox_send_bytes(const u8 *data, u32 len)
{
    // Messages are addressed so that their last byte lands at the end of the
    // mailbox window (0x3FFF), which marks the end of the message.
    u32 addr = 0x4000 - len;

    if (!byte_mode_tx && f1_write_block(addr, data, len) == 0)
        return;

    byte_mode_tx = true;
    for (u32 i = 0; i < len; i++)
    {
        func_write_u8(1, addr, data[i]);
        addr++;
        if (addr >= 0x4000)
            addr = 0x3F80;
    }
}

static void mbox_send(u8 type, u8 ack, const u8 *data, u16 len, u16 hdr)
{
    if (len > MBOX_BUF_SIZE - 6)
        len = MBOX_BUF_SIZE - 6;
    tx_buf[0] = type;
    tx_buf[1] = ack;
    put_le16(tx_buf + 2, len);
    put_le16(tx_buf + 4, hdr);
    if (data && len)
        memcpy(tx_buf + 6, data, len);
    u32 total = round_up((u32)len + 6, SDIO_BLOCK_SIZE);
    memset(tx_buf + 6 + len, 0, total - 6 - len);
    mbox_send_bytes(tx_buf, total);
}

void ath_wmi_set_hdr(u16 v)
{
    wmi_hdr_word = v;
}

void ath_wmi_send(u16 cmd, const void *data, u16 len)
{
    static u8 buf[0x100] __attribute__((aligned(4)));
    if (len > sizeof(buf) - 2)
        len = sizeof(buf) - 2;
    put_le16(buf, cmd);
    if (data && len)
        memcpy(buf + 2, data, len);
    mbox_send(MBOXPKT_WMI, MBOXPKT_REQACK, buf, (u16)(len + 2), wmi_hdr_word);
}

void ath_data_send(const u8 *pkt, u16 len, u16 hdr)
{
    mbox_send(MBOXPKT_DATA, MBOXPKT_NOACK, pkt, len, hdr);
}

static void htc_send(u16 msg, const u8 *data, u16 len)
{
    u8 buf[16] __attribute__((aligned(4)));
    put_le16(buf, msg);
    if (data && len)
        memcpy(buf + 2, data, len);
    mbox_send(MBOXPKT_HTC, MBOXPKT_NOACK, buf, (u16)(len + 2), 0);
}

static void handle_htc(u16 msg);

// Reads one packet from the card and dispatches it. Returns its length, or 0
// if there was nothing to read.
static u32 mbox_read_packet(void)
{
    if (!f1_test(F1_HOST_INT_STATUS, 1))
        return 0;

    u32 header;
    if (lookahead_valid)
    {
        header = lookahead;
        lookahead_valid = false;
    }
    else
    {
        header = f1_read_u32(F1_RX_LOOKAHEAD0);
    }

    u8 type = (u8)header;
    u8 flags = (u8)(header >> 8);
    u16 len = (u16)(header >> 16);

    if (len > MBOX_BUF_SIZE - 8)
    {
        // Desynchronised; drain a few bytes and give up on this one.
        for (int i = 0; i < 4; i++)
        {
            if (!f1_test(F1_HOST_INT_STATUS, 1))
                break;
            func_read_u8(1, 0xFF);
        }
        return 0;
    }

    u32 full = round_up((u32)len + 6, SDIO_BLOCK_SIZE);
    if (f1_read_block(0x4000 - full, rx_buf, full) != 0)
        return 0;

    u8 trailer_len = flags ? rx_buf[4] : 0;
    if (trailer_len > len)
        trailer_len = 0;
    u16 body_len = (u16)(len - trailer_len);
    u16 cmd = le16(rx_buf + 6);
    const u8 *body = rx_buf + 8;
    const u8 *trailer = rx_buf + 6 + body_len;

    // Parse the trailer first: it may carry the next packet's lookahead.
    for (u32 i = 0; i + 2 <= trailer_len;)
    {
        u8 rec = trailer[i], rec_len = trailer[i + 1];
        if (rec == 2 && rec_len == 6 && !lookahead_valid &&
            trailer[i + 2] == 0xAA && trailer[i + 7] == 0x55)
        {
            lookahead_valid = true;
            lookahead = le32(trailer + i + 3);
        }
        i += 2u + rec_len;
    }

    if (type == MBOXPKT_HTC)
    {
        handle_htc(cmd);
    }
    else if (type == MBOXPKT_WMI)
    {
        if (body_len >= 2)
            wifi_on_wmi_event(cmd, body, body_len - 2u);
    }
    else if (type >= 2 && type <= 5)
    {
        // Data endpoints: payload starts with the 2-byte RX info field
        // (rssi, flags) right after the 6-byte HTC header.
        wifi_on_data(rx_buf + 6, body_len);
    }

    return len;
}

static void enable_card_irqs(void)
{
    // The payload polls and leaves the host side of the card IRQ off, but
    // the firmware expects its interrupt sources to be enabled.
    f1_write_u32(F1_INT_STATUS_ENABLE, 0x010300D1);
    func_write_u8(0, 0x04, 0x03); // CCCR: IRQ enable master + function 1
}

static void handle_htc(u16 msg)
{
    if (msg != HTC_MSG_READY)
        return;

    // Connect the control (0x0001) and WMI data services (0x0101..0x0104).
    static const u8 svc[5][6] = {
        { 0x00, 0x01, 0x00, 0, 0, 0 },
        { 0x01, 0x01, 0x05, 0, 0, 0 },
        { 0x02, 0x01, 0x05, 0, 0, 0 },
        { 0x03, 0x01, 0x05, 0, 0, 0 },
        { 0x04, 0x01, 0x05, 0, 0, 0 },
    };
    for (int i = 0; i < 5; i++)
    {
        htc_send(HTC_MSG_CONN_SVC, svc[i], 6);
        for (int t = 0; t < 200 && !mbox_read_packet() && !card_dead; t++)
            twl_sleep_ms(1);
    }
    htc_send(HTC_MSG_SETUP_COMPLETE, NULL, 0);

    enable_card_irqs();
}

void ath_poll(void)
{
    if (!initialized || card_dead)
        return;

    // Usually there is nothing to do; find that out with a single command.
    if (!f1_test(F1_HOST_INT_STATUS, 0xFF))
        return;

    u32 st = f1_read_u32(F1_HOST_INT_STATUS);
    f1_write_u32(F1_HOST_INT_STATUS, st);

    for (int n = 0; n < 16; n++)
    {
        if (!mbox_read_packet())
            break;
    }
}

// ---------------------------------------------------------------------------
// Initialisation
// ---------------------------------------------------------------------------

static int sdio_card_bringup(void)
{
    card.port = 0;
    card.address = 0;
    card.clk_div = 0;
    card.bus_width = 4;
    sdio_select(&card);
    twl_sleep_ms(10);

    // Probe: if the card does not answer at 4-bit, fall back to 1-bit.
    func_read_u8(0, 0x00);
    if (card.status & SDIO_STATUS_ERROR)
    {
        card.bus_width = 1;
        sdio_select(&card);
    }

    sdio_stop();

    // CMD5 (IO_SEND_OP_COND) until ready. If the card is already initialised
    // (as left by the DSi menu) CMD5 fails and we skip to configuration.
    u32 ocr = 0;
    bool skip = false;
    for (int tries = 0; tries < 64; tries++)
    {
        if (card_command(SDIO_MKCMD(5, SDIO_RESP_48_OCR), ocr, NULL, 0, 0) != 0)
        {
            skip = true;
            break;
        }
        ocr = card.resp & 0xFFFFFF;
        if (card.resp & 0x80000000)
            break;
    }

    if (!skip)
    {
        if (card_command(SDIO_MKCMD(3, SDIO_RESP_48), 0, NULL, 0, 0) != 0)
            return -1;
        card.address = (u16)(card.resp >> 16);
        if (card_command(SDIO_MKCMD(7, SDIO_RESP_48_BUSY),
                         (u32)card.address << 16, NULL, 0, 0) != 0)
            return -1;
    }

    func_read_u8(0, 0x00);
    if (card.status & SDIO_STATUS_ERROR)
        return -1;

    // Disable and re-enable function 1. Keep the two writes together:
    // DSWiFi notes that a delay in between may lose the loaded firmware.
    u32 ime = irq_disable();
    if (func_write_u8(0, 0x02, 0x00) == 0)
        func_write_u8(0, 0x02, 0x02);
    irq_restore(ime);
    twl_sleep_ms(10);

    u8 bic = func_read_u8(0, 0x07);
    if (card.status & SDIO_STATUS_ERROR)
        return -1;
    if (func_write_u8(0, 0x07, (u8)(bic | 0x82)) != 0) // 4-bit, CD disable
        return -1;
    card.bus_width = 4;
    sdio_select(&card);

    if (func_write_u8(0, 0x12, 0x02) != 0)              // power control
        return -1;
    if (func_write_u8(0, 0x110, SDIO_BLOCK_SIZE & 0xFF) != 0 ||
        func_write_u8(0, 0x111, SDIO_BLOCK_SIZE >> 8) != 0 ||
        func_write_u8(0, 0x10, SDIO_BLOCK_SIZE & 0xFF) != 0 ||
        func_write_u8(0, 0x11, SDIO_BLOCK_SIZE >> 8) != 0)
        return -1;

    twl_sleep_ms(10);
    func_read_u8(0, 0x00);
    if (card.status & SDIO_STATUS_ERROR)
        return -1;

    func_write_u8(0, 0x02, 0x02); // enable function 1
    for (int t = 0; t < 500 && !card_dead; t++)
    {
        if (func_read_u8(0, 0x03) == 0x02)
            return 0;
        twl_sleep_ms(1);
    }
    return -1;
}

static int init_failed(int r)
{
    ath_diag.result = (s8)r;
    return r;
}

int ath_init(void)
{
    initialized = false;
    lookahead_valid = false;
    byte_mode_tx = false;
    card_dead = false;
    fail_streak = 0;
    wmi_hdr_word = 0;

    ath_diag.starts++;
    ath_diag.result = 0;
    ath_diag.stage = ATH_STAGE_SDIO;

    // Route the module to the Atheros (DSi) side and enable SDIO access.
    u32 ime = irq_disable();
    if (REG_SCFG_EXT & SCFG_EXT_UNLOCKED)
    {
        REG_SCFG_EXT |= SCFG_EXT_SDIO_WIFI | SCFG_EXT_GPIO;
        REG_SCFG_CLK |= SCFG_CLK_SDIO_WIFI;
    }
    REG_GPIO_WIFI &= (u16)~GPIO_WIFI_NTR_MODE;
    irq_restore(ime);
    twl_sleep_ms(5);

    static const u8 fout1[2] = { 0x72, 0x80 };
    static const u8 fout2[2] = { 0x74, 0x00 };
    ime = irq_disable();
    rtc_write(fout1, 2);
    rtc_write(fout2, 2);
    irq_restore(ime);

    ime = irq_disable();
    i2c_write_reg(I2C_DEV_BPTWL, BPTWL_REG_WIFI_LED, 0x13);
    irq_restore(ime);

    REG_SCFG_WL = SCFG_WL_OFFB;

    sdio_controller_init();
    if (sdio_card_bringup() != 0)
        return init_failed(-1);

    ath_diag.stage = ATH_STAGE_BOOTLOADER;
    chip_id = ath_read_intern(0x40EC);
    host_interest = (chip_id == CHIP_ID_AR6002) ? AR6002_HOST_INTEREST
                                                : AR601X_HOST_INTEREST;
    ath_diag.chip_id = chip_id;
    ath_diag.fw_state = ath_read_intern(host_interest + 0x58);

    // The firmware is normally still resident (loaded by the DSi menu). We do
    // not carry firmware images; like DSWiFi we restart whatever is there and
    // rely on the readiness timeout below if that fails.
    // Reset into the bootloader, then restart the firmware through BMI.
    ath_write_intern(0x4000, 0x00000100);
    twl_sleep_ms(20);

    u32 ver = 0;
    mbox_write_u32(BMI_GET_TARGET_ID, true);
    if (!mbox_read_u32(&ver))
        return init_failed(-2);
    if (ver == 0xFFFFFFFF)
    {
        u32 n = 0, dummy;
        if (mbox_read_u32(&n) && n != 0xFFFFFFFF)
        {
            mbox_read_u32(&ver);
            for (u32 i = 0; n >= 8 && i < n / 4 - 2; i++)
            {
                if (!mbox_read_u32(&dummy))
                    break;
            }
        }
    }

    // host_interest->hi_app_host_interest = 2
    ath_write_intern(host_interest, 2);

    u32 v;
    mbox_write_u32(BMI_READ_SOC_REG, false);
    mbox_write_u32(0x0180C0, true);
    if (mbox_read_u32(&v))
    {
        mbox_write_u32(BMI_WRITE_SOC_REG, false);
        mbox_write_u32(0x0180C0, false);
        mbox_write_u32(v | 0x8, true);
    }
    mbox_write_u32(BMI_READ_SOC_REG, false);
    mbox_write_u32(0x0040C4, true);
    if (mbox_read_u32(&v))
    {
        mbox_write_u32(BMI_WRITE_SOC_REG, false);
        mbox_write_u32(0x0040C4, false);
        mbox_write_u32(v | 1, true);
    }
    mbox_write_u32(BMI_WRITE_SOC_REG, false);
    mbox_write_u32(0x004028, false);
    mbox_write_u32(0x5, true);
    mbox_write_u32(BMI_WRITE_SOC_REG, false);
    mbox_write_u32(0x004020, false);
    mbox_write_u32(0x0, true);

    ath_write_intern(host_interest + 0x6C, 0x80);
    ath_write_intern(host_interest + 0x74, 0x63);

    ath_diag.stage = ATH_STAGE_FIRMWARE;
    mbox_write_u32(BMI_DONE, true);

    for (int t = 0; t < 2000 && !card_dead; t++)
    {
        if (ath_read_intern(host_interest + 0x58) == 1)
        {
            // Like DSWiFi, before the first HTC message as well as after the
            // handshake.
            enable_card_irqs();
            initialized = true;
            ath_diag.stage = ATH_STAGE_HANDSHAKE;
            return 0;
        }
        twl_sleep_ms(1);
    }
    return init_failed(-4);
}

void ath_shutdown(void)
{
    if (initialized)
    {
        f1_write_u32(F1_INT_STATUS_ENABLE, 0);
        func_write_u8(0, 0x04, 0x00);
    }
    initialized = false;
    lookahead_valid = false;

    u32 ime = irq_disable();
    REG_GPIO_WIFI |= GPIO_WIFI_NTR_MODE;
    irq_restore(ime);

    // On DWM-W024 modules the old wifi unit has no clock while the module is
    // in DSi mode, and the game's wireless library has wait loops without a
    // timeout. Give the clock time to come back before it runs again.
    twl_sleep_ms(5);
}
