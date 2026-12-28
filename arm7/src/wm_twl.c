// SPDX-License-Identifier: Apache-2.0
//
// DSi-mode backend for the game's ARM7 wireless manager (NitroSDK WM).
//
// The boot stub (stub.S) redirects some entries of the WM request table to
// the h_* functions below. While the game uses infrastructure mode (WCM/DWC:
// scan -> connect -> DCF data), those requests are served by the DSi Atheros
// module (wifi.c) instead of the old NDS wifi hardware. Everything else
// (multi-card play, DS Download Play, ...)
// keeps using the original code.
//
// All Atheros access happens on one worker thread; request handlers post a
// command and block until it completes, like the original handlers block on
// the WL library.

#include <string.h>

#include "apcfg.h"
#include "eapol.h"
#include "game.h"
#include "wifi.h"

#define ARM_FN __attribute__((target("arm"), used))

typedef void (*wm_req_fn)(void *msg);

// Filled by the boot stub with the original table entries.
wm_req_fn g_orig_req[WM_APIID_ASYNC_KIND_MAX];

static u8 *wm_status;    // WMStatus *
static u8 *wm7buf;       // WMArm7Buf *
static bool infra;       // Atheros serving infrastructure mode
static bool twl_failed;  // Atheros init failed this session: use NTR path

static apcfg_state ap;

// ---------------------------------------------------------------------------
// OS glue: worker thread, timers
// ---------------------------------------------------------------------------

#define WORKER_PRIO 13 // below the RTC thread (12): never preempts it mid-I/O
#define WORKER_STACK 0x1000

enum
{
    CMD_START = 1,
    CMD_STOP,
    CMD_SCAN,
    CMD_CONNECT,
    CMD_DISCONNECT,
    CMD_SEND,
};

typedef struct
{
    u8 cmd;
    s8 result;
    void *arg;
} twl_req;

#define MSG_TICK ((os_msg_t)1)

static bool os_ready;
static os_thread_t worker_thread;
static u32 worker_stack[WORKER_STACK / 4] __attribute__((aligned(8)));
static os_msgq_t work_q, done_q, sleep_q;
static os_msg_t work_q_buf[8], done_q_buf[2], sleep_q_buf[2];
static os_alarm_t tick_alarm, sleep_alarm;
static volatile bool tick_armed;

static void tick_cb(void *arg)
{
    (void)arg;
    tick_armed = false;
    OS_SendMessage(&work_q, MSG_TICK, OS_MESSAGE_NOBLOCK);
}

static void sleep_cb(void *arg)
{
    (void)arg;
    OS_SendMessage(&sleep_q, (os_msg_t)1, OS_MESSAGE_NOBLOCK);
}

static void arm_tick(u32 ms)
{
    u32 ime = irq_disable();
    if (!tick_armed)
    {
        tick_armed = true;
        OS_SetAlarm(&tick_alarm, OS_MS_TO_TICKS(ms), tick_cb, NULL);
    }
    irq_restore(ime);
}

void twl_sleep_ms(u32 ms)
{
    os_msg_t m;
    OS_SetAlarm(&sleep_alarm, OS_MS_TO_TICKS(ms ? ms : 1), sleep_cb, NULL);
    OS_ReceiveMessage(&sleep_q, &m, OS_MESSAGE_BLOCK);
}

u32 twl_ticks_ms(void)
{
    return (u32)((OS_GetTick() * 64u) / 33514u);
}

// ---------------------------------------------------------------------------
// Callbacks to the ARM9
// ---------------------------------------------------------------------------

static void *cb_begin(u16 apiid, u16 errcode)
{
    u8 *cb = WMSP_GetBuffer4Callback2Wm9();
    memset(cb, 0, 0x80);
    put_le16(cb + 0, apiid);
    put_le16(cb + 2, errcode);
    return cb;
}

static void cb_simple(u16 apiid, u16 errcode)
{
    WMSP_ReturnResult2Wm9(cb_begin(apiid, errcode));
}

static u16 link_level(u8 snr)
{
    if (snr >= 20)
        return 3;
    if (snr >= 14)
        return 2;
    if (snr >= 8)
        return 1;
    return 0;
}

// ---------------------------------------------------------------------------
// Worker side (runs on worker_thread)
// ---------------------------------------------------------------------------

typedef struct
{
    u16 channels;      // bit (ch-1)
    u16 dwell;
    const u8 *ssid;
    u8 ssid_len;
} scan_args;

typedef struct
{
    wifi_bss bss;
    const apcfg_entry *cfg;
    apcfg_entry wep_cfg;
    bool wep_shared;
} connect_args;

typedef struct
{
    const u8 *dst;
    const u8 *data;
    u16 len;
} send_args;

static void exec(twl_req *r)
{
    switch (r->cmd)
    {
        case CMD_START:
            r->result = (s8)wifi_start();
            break;

        case CMD_STOP:
            wifi_stop();
            r->result = 0;
            break;

        case CMD_SCAN:
        {
            scan_args *a = r->arg;
            r->result = 0;
            wifi_scan_begin();
            for (int ch = 1; ch <= 14; ch++)
            {
                if (a->channels & (1u << (ch - 1)))
                {
                    if (wifi_scan_channel(ch, a->ssid, a->ssid_len, a->dwell) != 0)
                        r->result = -1;
                }
            }
            break;
        }

        case CMD_CONNECT:
        {
            connect_args *a = r->arg;
            r->result = (s8)wifi_connect(&a->bss, a->cfg, a->wep_shared);
            break;
        }

        case CMD_DISCONNECT:
            wifi_disconnect();
            r->result = 0;
            break;

        case CMD_SEND:
        {
            send_args *a = r->arg;
            r->result = (s8)wifi_send(a->dst, a->data, a->len);
            break;
        }
    }
}

static void worker_main(void *arg)
{
    (void)arg;
    for (;;)
    {
        os_msg_t m;
        OS_ReceiveMessage(&work_q, &m, OS_MESSAGE_BLOCK);

        if (m != MSG_TICK)
        {
            twl_req *r = m;
            exec(r);
            OS_SendMessage(&done_q, r, OS_MESSAGE_BLOCK);
        }

        if (wifi_state() != WIFI_STATE_OFF)
        {
            wifi_poll();
            if (wm_status && wifi_state() == WIFI_STATE_CONNECTED)
                ST16(wm_status, WMST_linkLevel) = link_level(wifi_link_snr());
            arm_tick(4);
        }
    }
}

static void os_setup(void)
{
    if (os_ready)
        return;
    OS_InitMessageQueue(&work_q, work_q_buf, 8);
    OS_InitMessageQueue(&done_q, done_q_buf, 2);
    OS_InitMessageQueue(&sleep_q, sleep_q_buf, 2);
    OS_CreateAlarm(&tick_alarm);
    OS_CreateAlarm(&sleep_alarm);
    OS_CreateThread(&worker_thread, worker_main, NULL,
                    (u8 *)worker_stack + sizeof(worker_stack),
                    sizeof(worker_stack), WORKER_PRIO);
    OS_WakeupThreadDirect(&worker_thread);
    os_ready = true;
}

// Called from the WM request thread.
static int run(u8 cmd, void *arg)
{
    twl_req r = { cmd, 0, arg };
    os_msg_t m;
    os_setup();
    OS_SendMessage(&work_q, &r, OS_MESSAGE_BLOCK);
    OS_ReceiveMessage(&done_q, &m, OS_MESSAGE_BLOCK);
    return r.result;
}

// ---------------------------------------------------------------------------
// Upcalls from wifi.c (worker thread)
// ---------------------------------------------------------------------------

void wm_twl_on_rx(const u8 *dst, const u8 *src, const u8 *payload, u16 len,
                  u8 rssi)
{
    u8 *st = wm_status;
    if (!st || len > WM_DCF_MAX_SIZE)
        return;

    // The request thread may end the DCF session at any time, and the ARM9
    // then takes its buffers back: check and copy in one go.
    u32 ime = irq_disable();
    if (!ST32(st, WMST_dcf_flag) || ST16(st, WMST_state) != WM_STATE_DCF_CHILD ||
        memcmp(src, STP(st, WMST_MacAddress), 6) == 0 ||
        (u32)DCF_data + len > ST16(st, WMST_dcf_recvBufSize))
    {
        irq_restore(ime);
        return;
    }

    u16 sel = ST16(st, WMST_dcf_recvBufSel) ^ 1;
    ST16(st, WMST_dcf_recvBufSel) = sel;
    u8 *buf = (u8 *)ST32(st, WMST_dcf_recvBuf + 4 * sel);
    if (!buf)
    {
        irq_restore(ime);
        return;
    }

    memset(buf, 0, DCF_data);
    put_le16(buf + DCF_length, len);
    put_le16(buf + DCF_rate_rssi, (u16)(((rssi > 63 ? 63 : rssi) << 2) | 2));
    memcpy(buf + DCF_destAdrs, dst, 6);
    memcpy(buf + DCF_srcAdrs, src, 6);
    memcpy(buf + DCF_data, payload, len);

    ST16(st, WMST_linkLevel) = link_level(rssi);
    irq_restore(ime);

    // Never with interrupts masked: this waits for the ARM9 to release the
    // callback buffer, and the ARM9 may itself be waiting for an ARM7
    // interrupt handler.
    u8 *cb = cb_begin(WM_APIID_START_DCF, WM_ERRCODE_SUCCESS);
    put_le16(cb + 4, WM_STATECODE_DCF_IND);
    put_le32(cb + 8, (u32)buf);
    WMSP_ReturnResult2Wm9(cb);
}

// Status bookkeeping shared by "AP went away" and "we disconnected".
static void clear_child_state(u8 *st, u16 new_state)
{
    u32 ime = irq_disable();
    ST16(st, WMST_child_bitmap) = 0;
    ST16(st, WMST_mp_readyBitmap) = 0;
    ST32(st, WMST_ks_flag) = 0;
    ST32(st, WMST_dcf_flag) = 0;
    ST32(st, WMST_VSyncFlag) = 0;
    ST32(st, WMST_wep_flag) = 0;
    ST16(st, WMST_wepMode) = 0;
    memset(STP(st, WMST_wepKey), 0, 80);
    ST16(st, WMST_beaconIndicateFlag) = 0;
    ST16(st, WMST_state) = new_state;
    irq_restore(ime);
}

static void send_connect_ind(u16 state, u16 reason, const u8 *mac)
{
    u8 *st = wm_status;
    u8 *cb = cb_begin(WM_APIID_START_CONNECT, WM_ERRCODE_SUCCESS);
    put_le16(cb + 8, state);
    put_le16(cb + 10, ST16(st, WMST_aid));
    put_le16(cb + 12, reason);
    memcpy(cb + 16, mac, 6);
    put_le16(cb + 22, ST16(st, WMST_mp_parentSize));
    put_le16(cb + 24, ST16(st, WMST_mp_childSize));
    WMSP_ReturnResult2Wm9(cb);
}

void wm_twl_on_link_lost(u16 reason)
{
    u8 *st = wm_status;
    if (!st || ST16(st, WMST_child_bitmap) == 0)
        return;
    u8 mac[6];
    memcpy(mac, STP(st, WMST_parentMacAddress), 6);
    clear_child_state(st, WM_STATE_CLASS1);
    send_connect_ind(WM_STATECODE_DISCONNECTED, reason, mac);
}

// ---------------------------------------------------------------------------
// Infrastructure session control
// ---------------------------------------------------------------------------

static bool infra_begin(void)
{
    if (infra)
        return true;
    if (twl_failed || !wm_status)
        return false;
    if (run(CMD_START, NULL) != 0)
    {
        twl_failed = true;
        return false;
    }
    infra = true;
    return true;
}

static void infra_end(void)
{
    if (infra)
        run(CMD_STOP, NULL);
    infra = false;
}

// ---------------------------------------------------------------------------
// WM request hooks (called by WMSP_RequestThread)
// ---------------------------------------------------------------------------

static void capture_buffers(void *msg)
{
    const u32 *req = msg;
    wm7buf = (u8 *)req[1];
    wm_status = (u8 *)req[2];
}

ARM_FN void h_initialize(void *msg)
{
    capture_buffers(msg);
    twl_failed = false;
    g_orig_req[WM_APIID_INITIALIZE](msg);
}

ARM_FN void h_enable(void *msg)
{
    capture_buffers(msg);
    twl_failed = false;
    g_orig_req[WM_APIID_ENABLE](msg);
}

ARM_FN void h_reset(void *msg)
{
    if (infra)
    {
        run(CMD_DISCONNECT, NULL);
        infra_end();
    }
    g_orig_req[WM_APIID_RESET](msg);
}

ARM_FN void h_end(void *msg)
{
    infra_end();
    twl_failed = false;
    g_orig_req[WM_APIID_END](msg);
}

ARM_FN void h_power_off(void *msg)
{
    infra_end();
    twl_failed = false;
    g_orig_req[WM_APIID_POWER_OFF](msg);
}

static bool bss_is_wpa(const wifi_bss *b)
{
    return b->proto != 0;
}

static void write_bssdesc(u8 *d, const wifi_bss *b)
{
    memset(d, 0, BSS_FIXED_SIZE);
    put_le16(d + BSS_length, BSS_FIXED_SIZE / 2);
    put_le16(d + BSS_rssi, (u16)(((b->snr > 63 ? 63 : b->snr) << 2) | 2));
    memcpy(d + BSS_bssid, b->bssid, 6);
    put_le16(d + BSS_ssidLength, b->ssid_len);
    memcpy(d + BSS_ssid, b->ssid, b->ssid_len);

    u16 cap = b->capability;
    // WPA/WPA2 networks that are configured in DSi System Settings appear in
    // the (virtual) WFC slots as open networks; present them consistently.
    const apcfg_entry *e = apcfg_find(&ap, b->ssid, b->ssid_len);
    if (bss_is_wpa(b) && e && e->security >= APSEC_WPA_TKIP)
        cap &= (u16)~0x0010;
    put_le16(d + BSS_capaInfo, cap);
    put_le16(d + BSS_rateBasic, 0x0003);
    put_le16(d + BSS_rateSupport, 0x0003);
    put_le16(d + BSS_beaconPeriod, b->beacon_period ? b->beacon_period : 100);
    put_le16(d + BSS_dtimPeriod, b->dtim_period ? b->dtim_period : 1);
    put_le16(d + BSS_channel, b->channel);
}

ARM_FN void h_start_scan_ex(void *msg)
{
    u8 *st = wm_status;
    const u8 *req = msg;

    if (!st || !infra_begin())
    {
        g_orig_req[WM_APIID_START_SCAN_EX](msg);
        return;
    }

    u16 state = ST16(st, WMST_state);
    u16 channels = le16(req + SCANEX_channelList);
    u8 *scan_buf = (u8 *)le32(req + SCANEX_scanBuf);
    u16 buf_size = le16(req + SCANEX_scanBufSize);

    if (state != WM_STATE_IDLE && state != WM_STATE_CLASS1 && state != WM_STATE_SCAN)
    {
        u8 *cb = cb_begin(WM_APIID_START_SCAN_EX, WM_ERRCODE_ILLEGAL_STATE);
        put_le16(cb + 8, WM_STATECODE_PARENT_NOT_FOUND);
        WMSP_ReturnResult2Wm9(cb);
        return;
    }

    channels &= (u16)(ST16(st, WMST_enableChannel) >> 1);
    if (!channels || !scan_buf || ((u32)scan_buf & 3) || buf_size < BSS_FIXED_SIZE)
    {
        u8 *cb = cb_begin(WM_APIID_START_SCAN_EX, WM_ERRCODE_INVALID_PARAM);
        put_le16(cb + 8, WM_STATECODE_PARENT_NOT_FOUND);
        WMSP_ReturnResult2Wm9(cb);
        return;
    }

    ST32(st, WMST_pInfoBuf) = (u32)scan_buf;
    ST16(st, WMST_scan_channel) = le16(req + SCANEX_channelList);
    ST16(st, WMST_state) = WM_STATE_SCAN;

    u8 ssid_len = (u8)le16(req + SCANEX_ssidLength);
    if (ssid_len > 32)
        ssid_len = 32;
    u16 scan_type = le16(req + SCANEX_scanType);
    u16 match_len = (scan_type >= 2) ? le16(req + SCANEX_ssidMatchLength) : ssid_len;
    if (match_len > ssid_len)
        match_len = ssid_len;

    scan_args a = {
        .channels = channels,
        .dwell = le16(req + SCANEX_maxChannelTime),
        .ssid = ssid_len ? req + SCANEX_ssid : NULL,
        .ssid_len = ssid_len,
    };
    run(CMD_SCAN, &a);

    static const u8 bcast[6] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
    const u8 *want_bssid = req + SCANEX_bssid;
    bool any_bssid = memcmp(want_bssid, bcast, 6) == 0;

    const wifi_bss *list;
    int n = wifi_scan_results(&list);
    u32 max = buf_size / BSS_FIXED_SIZE;
    if (max > 16)
        max = 16;

    u8 *cb = cb_begin(WM_APIID_START_SCAN_EX, WM_ERRCODE_SUCCESS);
    u16 count = 0;
    memset(scan_buf, 0, buf_size);

    for (int i = 0; i < n && count < max; i++)
    {
        const wifi_bss *b = &list[i];
        if (!wifi_bss_fresh(b))
            continue;
        if (!(channels & (1u << (b->channel - 1))))
            continue;
        if (!any_bssid && memcmp(b->bssid, want_bssid, 6) != 0)
            continue;
        if (match_len && (b->ssid_len < match_len ||
                          memcmp(b->ssid, req + SCANEX_ssid, match_len) != 0))
            continue;

        u8 *d = scan_buf + count * BSS_FIXED_SIZE;
        write_bssdesc(d, b);
        put_le32(cb + 16 + 4 * count, (u32)d);
        put_le16(cb + 80 + 2 * count, link_level(b->snr));
        count++;
    }

    put_le16(cb + 8, count ? WM_STATECODE_PARENT_FOUND : WM_STATECODE_PARENT_NOT_FOUND);
    put_le16(cb + 10, le16(req + SCANEX_channelList) & channels);
    put_le16(cb + 14, count);
    WMSP_ReturnResult2Wm9(cb);
}

ARM_FN void h_end_scan(void *msg)
{
    u8 *st = wm_status;
    if (!infra)
    {
        g_orig_req[WM_APIID_END_SCAN](msg);
        return;
    }
    if (ST16(st, WMST_state) != WM_STATE_SCAN)
    {
        cb_simple(WM_APIID_END_SCAN, WM_ERRCODE_ILLEGAL_STATE);
        return;
    }
    ST16(st, WMST_state) = WM_STATE_IDLE;
    cb_simple(WM_APIID_END_SCAN, WM_ERRCODE_SUCCESS);
}

static wifi_bss reconnect_bss;
static bool have_reconnect_bss;

ARM_FN void h_start_connect(void *msg)
{
    u8 *st = wm_status;
    const u8 *req = msg;
    const u8 *pinfo = (const u8 *)le32(req + CONN_pInfo);

    if (!infra)
    {
        // WCM may reset WM after a failed attempt and reconnect without a new
        // scan. An access point from our own scan table belongs to the
        // Atheros path, so bring that back up instead of handing the request
        // to the NTR code (which is only right for DS-to-DS parents).
        const wifi_bss *seen = (st && pinfo && le16(pinfo + BSS_gameInfoLength) == 0)
                                   ? wifi_scan_find(pinfo + BSS_bssid) : NULL;
        if (seen)
        {
            // wifi_start() clears the scan table; keep what we parsed.
            reconnect_bss = *seen;
            have_reconnect_bss = true;
        }
        if (!seen || !infra_begin())
        {
            // Never let the NTR path join a network that is configured as
            // WPA: it can only do open/WEP, so it would accept an open
            // look-alike with the same SSID.
            if (pinfo && st)
            {
                u16 sl = le16(pinfo + BSS_ssidLength);
                const apcfg_entry *e = apcfg_find(&ap, pinfo + BSS_ssid,
                                                  sl > 32 ? 32 : sl);
                if (e && e->security >= APSEC_WPA_TKIP)
                {
                    u8 *cb = cb_begin(WM_APIID_START_CONNECT, WM_ERRCODE_FAILED);
                    put_le16(cb + 8, WM_STATECODE_CONNECT_START);
                    WMSP_ReturnResult2Wm9(cb);
                    return;
                }
            }
            g_orig_req[WM_APIID_START_CONNECT](msg);
            return;
        }
    }

    if (ST16(st, WMST_state) != WM_STATE_IDLE || !pinfo)
    {
        u8 *cb = cb_begin(WM_APIID_START_CONNECT, WM_ERRCODE_ILLEGAL_STATE);
        put_le16(cb + 8, WM_STATECODE_CONNECT_START);
        WMSP_ReturnResult2Wm9(cb);
        return;
    }

    memcpy(wm7buf + WM7BUF_connectPInfo, pinfo, WM_BSS_DESC_SIZE);

    {
        u8 *cb = cb_begin(WM_APIID_START_CONNECT, WM_ERRCODE_SUCCESS);
        put_le16(cb + 8, WM_STATECODE_CONNECT_START);
        WMSP_ReturnResult2Wm9(cb);
    }

    static connect_args a;
    memset(&a, 0, sizeof(a));

    const wifi_bss *known = wifi_scan_find(pinfo + BSS_bssid);
    if (!known && have_reconnect_bss &&
        memcmp(reconnect_bss.bssid, pinfo + BSS_bssid, 6) == 0)
        known = &reconnect_bss;
    have_reconnect_bss = false;
    if (known)
    {
        a.bss = *known;
    }
    else
    {
        memcpy(a.bss.bssid, pinfo + BSS_bssid, 6);
        a.bss.ssid_len = (u8)le16(pinfo + BSS_ssidLength);
        if (a.bss.ssid_len > 32)
            a.bss.ssid_len = 32;
        memcpy(a.bss.ssid, pinfo + BSS_ssid, a.bss.ssid_len);
        a.bss.channel = (u8)le16(pinfo + BSS_channel);
        a.bss.capability = le16(pinfo + BSS_capaInfo);
    }

    a.cfg = apcfg_find(&ap, a.bss.ssid, a.bss.ssid_len);
    a.wep_shared = le16(req + CONN_authMode) == 1;
    if ((!a.cfg || a.cfg->security == APSEC_OPEN) && ST32(st, WMST_wep_flag))
    {
        // WEP key provided by the game via WM_SetWEPKeyEx (DS slot settings)
        a.wep_cfg.valid = true;
        a.wep_cfg.security = APSEC_WEP;
        a.wep_cfg.wep_mode = (u8)ST16(st, WMST_wepMode);
        memcpy(a.wep_cfg.wep_key, STP(st, WMST_wepKey), 16);
        a.cfg = &a.wep_cfg;
    }

    if (run(CMD_CONNECT, &a) != 0)
    {
        // Same shape as WmspError() in the original: errcode FAILED.
        WMSP_ReturnResult2Wm9(cb_begin(WM_APIID_START_CONNECT, WM_ERRCODE_FAILED));
        return;
    }

    u32 ime = irq_disable();
    ST16(st, WMST_aid) = 1;
    memcpy(STP(st, WMST_parentMacAddress), a.bss.bssid, 6);
    ST16(st, WMST_curr_tgid) = 0;
    ST16(st, WMST_linkLevel) = link_level(a.bss.snr);
    ST16(st, WMST_child_bitmap) = 1;
    ST16(st, WMST_mp_readyBitmap) = 1;
    ST16(st, WMST_state) = WM_STATE_CHILD;
    ST16(st, WMST_beaconIndicateFlag) = 1;
    irq_restore(ime);

    send_connect_ind(WM_STATECODE_CONNECTED, 0, a.bss.bssid);
}

ARM_FN void h_disconnect(void *msg)
{
    u8 *st = wm_status;
    const u32 *req = msg;

    if (!infra)
    {
        g_orig_req[WM_APIID_DISCONNECT](msg);
        return;
    }

    u16 try_bmp = (u16)req[1];
    u16 state = ST16(st, WMST_state);
    if ((state != WM_STATE_CHILD && state != WM_STATE_DCF_CHILD) ||
        ST16(st, WMST_child_bitmap) == 0)
    {
        u8 *cb = cb_begin(WM_APIID_DISCONNECT, WM_ERRCODE_ILLEGAL_STATE);
        put_le16(cb + 8, try_bmp);
        WMSP_ReturnResult2Wm9(cb);
        return;
    }

    u8 mac[6];
    memcpy(mac, STP(st, WMST_parentMacAddress), 6);
    run(CMD_DISCONNECT, NULL);
    clear_child_state(st, WM_STATE_IDLE);

    send_connect_ind(WM_STATECODE_DISCONNECTED_FROM_MYSELF, 0, mac);

    u8 *cb = cb_begin(WM_APIID_DISCONNECT, WM_ERRCODE_SUCCESS);
    put_le16(cb + 8, try_bmp);
    put_le16(cb + 10, 1);
    WMSP_ReturnResult2Wm9(cb);
}

ARM_FN void h_set_dcf_data(void *msg)
{
    const u8 *req = msg;
    u8 *st = wm_status;

    if (!infra)
    {
        g_orig_req[WM_APIID_SET_DCF_DATA](msg);
        return;
    }

    send_args a = {
        .dst = req + 4,
        .data = (const u8 *)le32(req + 12),
        .len = (u16)le32(req + 16),
    };
    memcpy(STP(st, WMST_dcf_destAdr), a.dst, 6);

    int r = 0;
    if (a.len > 0)
        r = run(CMD_SEND, &a);
    cb_simple(WM_APIID_SET_DCF_DATA, r == 0 ? WM_ERRCODE_SUCCESS : WM_ERRCODE_FAILED);
}

ARM_FN void h_end_dcf(void *msg)
{
    u8 *st = wm_status;
    if (!infra)
    {
        g_orig_req[WM_APIID_END_DCF](msg);
        return;
    }
    u32 ime = irq_disable();
    if (ST16(st, WMST_state) != WM_STATE_DCF_CHILD)
    {
        irq_restore(ime);
        cb_simple(WM_APIID_END_DCF, WM_ERRCODE_ILLEGAL_STATE);
        return;
    }
    ST32(st, WMST_dcf_flag) = 0;
    ST16(st, WMST_state) = WM_STATE_CHILD;
    irq_restore(ime);
    cb_simple(WM_APIID_END_DCF, WM_ERRCODE_SUCCESS);
}

// ---------------------------------------------------------------------------
// NVRAM hooks (called from the SPI thread, NVRAM exclusive access held)
// ---------------------------------------------------------------------------

static void nv_read(u32 addr, u32 size, void *buf)
{
    NVRAM_ReadDataBytes(addr, size, buf);
}

ARM_FN void h_nvram_read(u32 addr, u32 size, u8 *buf)
{
    NVRAM_ReadDataBytes(addr, size, buf);
    if (!ap.loaded)
        apcfg_load(&ap, nv_read);
    apcfg_patch_read(&ap, addr, buf, size);
}

// Page write (erase + program in one command).
ARM_FN void h_nvram_page_write(u32 addr, u16 size, const u8 *buf)
{
    static u8 merged[APCFG_PAGE_SIZE] __attribute__((aligned(4)));
    u32 out_addr;

    if (!ap.loaded)
        apcfg_load(&ap, nv_read);

    switch (apcfg_filter_write(&ap, nv_read, addr, buf, size, merged, &out_addr))
    {
        case APCFG_WRITE_PASS:
            NVRAM_PageWrite(addr, size, buf);
            break;
        case APCFG_WRITE_MERGED:
            NVRAM_PageWrite(out_addr, APCFG_PAGE_SIZE, merged);
            break;
        default:
            break;
    }
}

static bool in_virtual_pages(u32 addr)
{
    return ap.loaded && ap.virtualize && addr >= ap.ds_base &&
           addr < ap.ds_base + APCFG_NUM_SLOTS * APCFG_PAGE_SIZE;
}

// Page erase: never erase a real connection page while it is virtualized.
// The page program that follows is turned into a merged page write.
ARM_FN void h_nvram_page_erase(u32 addr)
{
    if (!ap.loaded)
        apcfg_load(&ap, nv_read);
    if (in_virtual_pages(addr))
        return;
    NVRAM_PageErase(addr);
}

// Page program (bits 1 -> 0 only, after an erase).
ARM_FN void h_nvram_page_program(u32 addr, u16 size, const u8 *buf)
{
    static u8 merged[APCFG_PAGE_SIZE] __attribute__((aligned(4)));
    u32 out_addr;

    if (!ap.loaded)
        apcfg_load(&ap, nv_read);

    switch (apcfg_filter_write(&ap, nv_read, addr, buf, size, merged, &out_addr))
    {
        case APCFG_WRITE_PASS:
            NVRAM_PageProgram(addr, size, buf);
            break;
        case APCFG_WRITE_MERGED:
            // The real page was not erased (see h_nvram_page_erase), so use
            // a page write, which erases and programs.
            NVRAM_PageWrite(out_addr, APCFG_PAGE_SIZE, merged);
            break;
        default:
            break;
    }
}
