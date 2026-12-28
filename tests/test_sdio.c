// SPDX-License-Identifier: Apache-2.0
//
// Host test for the SDIO host driver and the Atheros bring-up
// (arm7/src/sdio.c, ath.c) against a simulated TMIO controller and AR600x
// module.
//
// melonDS completes every SDIO command at once and never reports the
// controller as busy. A healthy console need not behave like that, and the
// emulator cannot show what the driver then does. This simulation can: each
// case below makes the controller or the card differ from melonDS in one way
// (some plausible on a console, some plain stress tests). It checks that the
// driver either copes or gives up quickly, and that it never keeps interrupts
// masked for long (which stops the game's sound and, under nds-bootstrap, its
// file loading).
//
// Time is counted in microseconds: one per register access, plus sleeps. The
// ARM7, running from main RAM, needs more than that per access.

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#include "ath.h"
#include "sdio.h"

static int failures;
#define EXPECT(cond, ...)                                             \
    do {                                                              \
        if (!(cond)) {                                                \
            printf("FAIL %s:%d ", __FILE__, __LINE__);                \
            printf(__VA_ARGS__);                                      \
            printf("\n");                                             \
            failures++;                                               \
        }                                                             \
    } while (0)

// --- what differs from melonDS -------------------------------------------------------

static struct
{
    bool short_read_hangs;   // CMD53 without block mode never completes
    bool no_dataend;         // block transfers never set DATAEND
    bool busy_until_stop;    // CMD_BUSY stays set after a block transfer until
                             // SDIO_STOP is written
    bool no_block_write;     // block writes hang
    bool stop_required;      // multi-block needs SDIO_STOP bit 8 beforehand
    bool irq_gated;          // HOST_INT_STATUS shows enabled sources only
    bool no_card;            // nobody answers (controller reports CMDTIMEOUT)
    bool stuck;              // the controller hangs on every command
    u32 stuck_after;         // ... from this command on
    bool no_firmware;        // boot loader works, firmware never gets ready
} quirk;

// --- clock and interrupt mask ----------------------------------------------

static u64 now, masked_since, masked_max;
static bool masked;

static void tick(u64 us)
{
    now += us;
    if (masked && now - masked_since > masked_max)
        masked_max = now - masked_since;
}

u32 irq_disable(void)
{
    u32 was = masked;
    if (!masked)
    {
        masked = true;
        masked_since = now;
    }
    return was;
}

void irq_restore(u32 state)
{
    masked = state != 0;
}

void twl_sleep_ms(u32 ms)
{
    EXPECT(!masked, "sleeping with interrupts masked");
    tick(ms * 1000u);
}

u32 twl_ticks_ms(void)
{
    return (u32)(now / 1000);
}

// --- AR600x module ---------------------------------------------------------

static struct
{
    u8 f0[0x200];
    u32 window_data, read_addr;
    u32 int_enable;
    u32 ready;               // host_interest + 0x58
    bool in_bootloader, running;
    u8 rx[0x4000];           // host <- card mailbox
    u32 rx_len;
    u8 tx[0x1000];           // host -> card message being assembled
    u32 tx_len;
    int services, setup_complete;
} ar;

static u32 commands;
static int wmi_events;

static void card_push(const void *p, u32 len)
{
    if (ar.rx_len + len > sizeof(ar.rx))
        abort();
    memcpy(ar.rx + ar.rx_len, p, len);
    ar.rx_len += len;
}

static u8 card_pop(void)
{
    u8 v = ar.rx[0];
    if (ar.rx_len)
        memmove(ar.rx, ar.rx + 1, --ar.rx_len);
    return v;
}

static void card_packet(u8 type, u16 id, const void *body, u16 len)
{
    u8 p[0x80] = { type, 0, (u8)(len + 2), 0, 0, 0, (u8)id, (u8)(id >> 8) };
    memcpy(p + 8, body, len);
    card_push(p, sizeof(p));
}

// A complete message arrived in mailbox 0.
static void card_message(void)
{
    if (ar.in_bootloader)
    {
        u32 w[3] = { 0, 0, 0 };
        memcpy(w, ar.tx, ar.tx_len < 12 ? ar.tx_len : 12);
        static const u32 id[] = { 0xFFFFFFFF, 12, 0x20000188, 2 };
        static const u32 reg = 0x55;
        if (w[0] == 8)
            card_push(id, sizeof(id));
        else if (w[0] == 6)
            card_push(&reg, 4);
        else if (w[0] == 1)
        {
            ar.in_bootloader = false;
            if (!quirk.no_firmware)
            {
                ar.running = true;
                ar.ready = 1;
                u8 credits[4] = { 6, 0, 0, 6 };
                card_packet(MBOXPKT_HTC, 1, credits, 4);
            }
        }
        ar.tx_len = 0;
        return;
    }
    if (!ar.running)
    {
        ar.tx_len = 0;
        return;
    }
    u16 id = le16(ar.tx + 6);
    if (ar.tx[0] == MBOXPKT_HTC && id == 2)
    {
        ar.services++;
        u8 resp[6] = { ar.tx[8], ar.tx[9], 0, (u8)ar.services, 0, 6 };
        card_packet(MBOXPKT_HTC, 3, resp, 6);
    }
    else if (ar.tx[0] == MBOXPKT_HTC && id == 4)
    {
        ar.setup_complete++;
        u8 mac[6] = { 0, 1, 2, 3, 4, 5 };
        card_packet(MBOXPKT_WMI, 0x1001, mac, 6);
    }
    ar.tx_len = 0;
}

static void f1_write(u32 addr, u8 v)
{
    if (addr < 0x400 || addr >= 0x800)
    {
        if (ar.tx_len < sizeof(ar.tx))
            ar.tx[ar.tx_len++] = v;
        if (addr == 0xFF || addr == 0x3FFF)
            card_message();
        return;
    }
    u32 sh = 8 * (addr & 3);
    switch (addr & ~3u)
    {
        case 0x418:
            ar.int_enable = (ar.int_enable & ~(0xFFu << sh)) | ((u32)v << sh);
            break;
        case 0x474:
            ar.window_data = (ar.window_data & ~(0xFFu << sh)) | ((u32)v << sh);
            break;
        case 0x478:
        case 0x47C:
            ar.read_addr = (ar.read_addr & ~(0xFFu << sh)) | ((u32)v << sh);
            if (sh)
                break;
            if ((addr & ~3u) == 0x47C)
                ar.window_data = ar.read_addr == 0x40EC ? 0x0D000001
                                 : ar.read_addr == 0x520058 ? ar.ready : 0;
            else if (ar.read_addr == 0x4000)
            {
                ar.in_bootloader = true;
                ar.running = false;
                ar.ready = 0;
                ar.rx_len = ar.tx_len = 0;
            }
            break;
    }
}

static u8 f1_read(u32 addr)
{
    if (addr < 0x400 || addr >= 0x800)
        return card_pop();
    if (addr == 0x400)
    {
        u8 st = ar.rx_len ? 1 : 0;
        return quirk.irq_gated && !ar.in_bootloader ? st & (u8)ar.int_enable : st;
    }
    if (addr == 0x405)
        return ar.rx_len >= 4;
    if (addr >= 0x408 && addr < 0x40C)
        return ar.rx[addr & 3];
    if (addr >= 0x474 && addr < 0x478)
        return (u8)(ar.window_data >> (8 * (addr & 3)));
    return 0;
}

// --- TMIO controller -------------------------------------------------------

static struct
{
    u16 reg[0x200 / 2];
    u16 stat0, stat1;
    u32 resp;
    u64 done;                // when the pending command finishes
    bool pending, hung;
    u32 fifo[SDIO_BLOCK_SIZE / 4], fifo_n;
    u32 blocks, addr;        // left in the current data transfer
    bool data, rd, multi;
} hc;

static void load_block(void)
{
    u32 words = hc.reg[SDIO_DATA32_BLK_LEN / 2] / 4;
    for (u32 i = 0; i < words; i++)
    {
        u32 w = 0;
        for (int b = 0; b < 4; b++)
            w |= (u32)f1_read(hc.addr++) << (8 * b);
        hc.fifo[i] = w;
    }
    hc.fifo_n = words;
}

static void data_done(void)
{
    hc.data = false;
    if (!(quirk.no_dataend && hc.multi))
        hc.stat0 |= SDIO_STAT0_DATAEND;
    if (!(quirk.busy_until_stop && hc.multi))
        hc.stat1 &= (u16)~SDIO_STAT1_CMD_BUSY;
}

static void start_command(u16 cmd)
{
    EXPECT(!(hc.stat1 & SDIO_STAT1_CMD_BUSY), "command while busy (ILL_ACCESS)");
    u32 arg = hc.reg[SDIO_CMD_PARAM0 / 2] | ((u32)hc.reg[SDIO_CMD_PARAM1 / 2] << 16);
    u32 func = (arg >> 28) & 7, addr = (arg >> 9) & 0x1FFFF, idx = cmd & 0x3F;

    commands++;
    hc.stat1 |= SDIO_STAT1_CMD_BUSY;
    hc.pending = true;
    hc.done = now + 5;
    hc.data = false;
    hc.hung = quirk.stuck || (quirk.stuck_after && commands >= quirk.stuck_after);
    if (hc.hung)
        return;
    // Like a module the DSi menu has already set up: CMD5 is not answered.
    if (quirk.no_card || idx == 5)
    {
        hc.stat1 |= 0x0040; // CMDTIMEOUT
        return;
    }

    hc.resp = 0x1000;
    if (idx == 52)
    {
        u8 v = (u8)arg;
        if (arg >> 31)
        {
            if (func == 1)
                f1_write(addr, v);
            else
                ar.f0[addr & 0x1FF] = v;
        }
        else
        {
            v = func == 1 ? f1_read(addr) : addr == 3 ? ar.f0[2] : ar.f0[addr & 0x1FF];
        }
        hc.resp |= v;
        return;
    }

    EXPECT(idx == 53 && func == 1, "unexpected CMD%u", idx);
    hc.data = true;
    hc.rd = (cmd & SDIO_CMD_READ) != 0;
    hc.multi = (cmd & SDIO_CMD_MULTI) != 0;
    hc.blocks = hc.multi ? hc.reg[SDIO_DATA16_BLK_CNT / 2] : 1;
    hc.addr = addr;
    if ((!hc.multi && quirk.short_read_hangs) ||
        (hc.multi && !hc.rd && quirk.no_block_write) ||
        (hc.multi && quirk.stop_required && !(hc.reg[SDIO_STOP / 2] & 0x100)))
    {
        // The data moves (reads), but the command never ends.
        hc.hung = true;
        if (hc.rd)
            load_block();
        return;
    }
    if (hc.rd)
        load_block();
}

static void run_controller(void)
{
    tick(1);
    if (!hc.pending || hc.hung || now < hc.done)
        return;
    hc.pending = false;
    if (!(hc.stat1 & 0x0040))
        hc.stat0 |= SDIO_STAT0_CMDRESPEND;
    if (!hc.data)
        hc.stat1 &= (u16)~SDIO_STAT1_CMD_BUSY;
}

u16 rd16(u32 reg)
{
    run_controller();
    switch (reg)
    {
        case SDIO_IRQ_STAT0: return hc.stat0;
        case SDIO_IRQ_STAT1: return hc.stat1;
        case SDIO_RESP0:     return (u16)hc.resp;
        case SDIO_RESP0 + 2: return (u16)(hc.resp >> 16);
        case SDIO_IRQ32:
        {
            u32 words = hc.reg[SDIO_DATA32_BLK_LEN / 2] / 4;
            return (u16)((hc.reg[reg / 2] & 0x1802) |
                         (hc.fifo_n && hc.fifo_n >= words ? 0x100 : 0) |
                         (hc.fifo_n ? 0x200 : 0));
        }
        default: return hc.reg[reg / 2];
    }
}

void wr16(u32 reg, u16 v)
{
    run_controller();
    switch (reg)
    {
        case SDIO_IRQ_STAT0: hc.stat0 &= v; return;
        case SDIO_IRQ_STAT1: hc.stat1 &= (u16)(v | SDIO_STAT1_CMD_BUSY); return;
        case SDIO_CMD:       start_command(v); return;
        case SDIO_IRQ32:
            if (v & 0x400)
                hc.fifo_n = 0;
            break;
        case SDIO_STOP:
            if (quirk.busy_until_stop && !hc.data && !hc.pending)
                hc.stat1 &= (u16)~SDIO_STAT1_CMD_BUSY;
            break;
        case SDIO_RESET:
            if (!(v & 1))
            {
                hc.stat0 = hc.stat1 = 0;
                hc.pending = hc.data = false;
                hc.reg[SDIO_STOP / 2] = 0;
                hc.reg[SDIO_CARD_OPT / 2] = 0x40EE;
                hc.reg[SDIO_CLK_CNT / 2] &= (u16)~0x500;
            }
            break;
    }
    hc.reg[reg / 2] = v;
}

u32 rd32(u32 reg)
{
    run_controller();
    if (reg != SDIO_DATA32_FIFO || !hc.fifo_n)
    {
        EXPECT(reg != SDIO_DATA32_FIFO, "read from the empty FIFO");
        return 0;
    }
    u32 words = hc.reg[SDIO_DATA32_BLK_LEN / 2] / 4;
    u32 v = hc.fifo[words - hc.fifo_n];
    if (--hc.fifo_n == 0 && hc.data && !hc.hung)
    {
        if (--hc.blocks)
            load_block();
        else
            data_done();
    }
    return v;
}

void wr32(u32 reg, u32 v)
{
    run_controller();
    if (reg != SDIO_DATA32_FIFO)
        return;
    u32 words = hc.reg[SDIO_DATA32_BLK_LEN / 2] / 4;
    EXPECT(hc.fifo_n < words, "write to the full FIFO");
    hc.fifo[hc.fifo_n++] = v;
    if (hc.fifo_n < words || !hc.data || hc.hung)
        return;
    for (u32 i = 0; i < words; i++)
    {
        for (int b = 0; b < 4; b++)
            f1_write(hc.addr++, (u8)(hc.fifo[i] >> (8 * b)));
    }
    hc.fifo_n = 0;
    if (--hc.blocks == 0)
        data_done();
}

// --- upcalls ---------------------------------------------------------------

void wifi_on_wmi_event(u16 id, const u8 *data, u32 len)
{
    static const u8 mac[6] = { 0, 1, 2, 3, 4, 5 };
    EXPECT(!masked, "WMI event delivered with interrupts masked");
    EXPECT(id == 0x1001 && len == 6 && memcmp(data, mac, 6) == 0, "bad WMI event");
    wmi_events++;
}

void wifi_on_data(const u8 *pkt, u32 len)
{
    (void)pkt;
    (void)len;
    EXPECT(!masked, "data delivered with interrupts masked");
}

// --- cases -----------------------------------------------------------------

#define MAX_MASKED_US 10000  // shared hardware only (RTC, I2C)

static int start(void)
{
    memset(&hc, 0, sizeof(hc));
    memset(&ar, 0, sizeof(ar));
    ar.running = true;
    ar.ready = 1;
    commands = 0;
    wmi_events = 0;
    now = masked_max = 0;
    masked = false;

    int r = ath_init();
    if (r != 0)
        ath_shutdown();
    return r;
}

static void report(const char *name, int before)
{
    EXPECT(masked_max <= MAX_MASKED_US, "interrupts masked for %llu us",
           (unsigned long long)masked_max);
    EXPECT(!masked, "interrupts left masked");
    EXPECT(memcmp(ath_diag.magic, "KWPA", 4) == 0, "status block");
    printf("%s %s (%u ms, masked at most %u us)\n", failures == before ? "ok  " : "FAIL",
           name, (unsigned)(now / 1000), (unsigned)masked_max);
}

static void expect_up(const char *name)
{
    int before = failures;
    int r = start();
    EXPECT(r == 0, "ath_init() = %d, stage %u", r, ath_diag.stage);
    if (r == 0)
    {
        for (int i = 0; i < 20 && !wmi_events; i++)
        {
            ath_poll();
            twl_sleep_ms(2);
        }
        EXPECT(ar.services == 5 && ar.setup_complete == 1, "HTC handshake: %d services",
               ar.services);
        EXPECT(wmi_events == 1, "%d WMI events", wmi_events);
        EXPECT(now < 2000000, "took %u ms", (unsigned)(now / 1000));
        EXPECT((ar.int_enable & 0xFF) == 0xD1 && ar.f0[4] == 3, "card interrupts not enabled");

        // An idle poll costs one command.
        u32 c = commands;
        ath_poll();
        EXPECT(commands - c == 1, "idle poll: %u commands", commands - c);
        ath_shutdown();
        EXPECT(REG_GPIO_WIFI & GPIO_WIFI_NTR_MODE, "old wifi unit not switched back on");
    }
    report(name, before);
    memset(&quirk, 0, sizeof(quirk));
}

static void expect_down(const char *name, int result, u32 max_ms)
{
    int before = failures;
    int r = start();
    EXPECT(r == result, "ath_init() = %d", r);
    EXPECT(ath_diag.result == r, "status block says %d", ath_diag.result);
    EXPECT(now / 1000 <= max_ms, "took %u ms to give up", (unsigned)(now / 1000));
    EXPECT(REG_GPIO_WIFI & GPIO_WIFI_NTR_MODE, "old wifi unit not switched back on");
    report(name, before);
    memset(&quirk, 0, sizeof(quirk));
}

// Hang the controller for good at each command of a start in turn.
static void expect_down_anywhere(void)
{
    int before = failures;
    u64 worst = 0, masked_worst = 0;
    u32 n;
    for (n = 1;; n++)
    {
        quirk.stuck_after = n;
        if (start() == 0)
            break;
        EXPECT(ath_diag.result < 0, "hang at command %u: not in the status block", n);
        if (now > worst)
            worst = now;
        if (masked_max > masked_worst)
            masked_worst = masked_max;
        if (failures != before)
            break;
    }
    EXPECT(n > 50, "start succeeded with a hang at command %u", n);
    EXPECT(worst < 1500000, "took %u ms to give up", (unsigned)(worst / 1000));
    ath_shutdown();
    now = worst;
    masked_max = masked_worst;
    report("controller hangs at any point of a start", before);
    memset(&quirk, 0, sizeof(quirk));
}

int main(void)
{
    // SCFG, GPIO, I2C and RTC are plain memory here.
    if (mmap((void *)0x04000000, 0x5000, PROT_READ | PROT_WRITE,
             MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0) != (void *)0x04000000)
    {
        perror("mmap");
        return 1;
    }
    REG_SCFG_EXT = 0x93F00000;
    REG_GPIO_WIFI = GPIO_WIFI_NTR_MODE;

    expect_up("everything completes normally");
    quirk.short_read_hangs = true;
    expect_up("4-byte CMD53 never completes");
    quirk.no_dataend = true;
    expect_up("no DATAEND after block transfers");
    quirk.busy_until_stop = true;
    expect_up("controller stays busy after block transfers");
    quirk.stop_required = true;
    expect_up("block counter needs SDIO_STOP");
    quirk.irq_gated = true;
    expect_up("HOST_INT_STATUS shows enabled interrupts only");
    quirk.no_block_write = true;
    expect_up("block writes hang (byte-wise fallback)");

    quirk.no_card = true;
    expect_down("card does not answer", -1, 200);
    quirk.stuck = true;
    expect_down("controller hangs from the start", -1, 1500);
    expect_down_anywhere();
    quirk.no_firmware = true;
    expect_down("firmware does not start", -4, 4000);

    if (failures == 0)
        printf("PASSED (0 failures)\n");
    else
        printf("FAILED (%d failures)\n", failures);
    return failures != 0;
}
