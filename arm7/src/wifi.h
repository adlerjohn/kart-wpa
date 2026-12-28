// SPDX-License-Identifier: Apache-2.0
//
// Station-mode driver on top of the Atheros WMI interface: scanning,
// association (open/WEP/WPA/WPA2-PSK) and data transfer. All functions must
// be called from the single worker thread (see wm_twl.c).

#ifndef KARTWPA_WIFI_H
#define KARTWPA_WIFI_H

#include "apcfg.h"
#include "hw.h"

#define WIFI_MAX_BSS 32

typedef struct
{
    u8 bssid[6];
    u8 ssid[32];
    u8 ssid_len;
    u8 channel;
    u8 snr;
    u8 privacy;          // capability privacy bit
    u8 proto;            // 0 none, 1 WPA, 2 RSN (preferred if both)
    u8 group_cipher;     // CIPHER_* (eapol.h)
    u8 pairwise_cipher;  // best supported pairwise cipher
    u8 psk;              // AKM includes PSK
    u16 capability;
    u16 beacon_period;
    u8 dtim_period;
    u8 seq;              // scan generation that last saw this BSS
} wifi_bss;

enum
{
    WIFI_STATE_OFF = 0,
    WIFI_STATE_IDLE,
    WIFI_STATE_CONNECTING,
    WIFI_STATE_CONNECTED,   // associated and keys installed
};

// Bring the module up. Returns 0 on success.
int wifi_start(void);
void wifi_stop(void);
int wifi_state(void);
// Handle whatever the module has sent; call every few ms while it is up.
void wifi_poll(void);
const u8 *wifi_mac(void);

// Scanning. The BSS table persists for the whole session (so a later
// connect can find the AP's security parameters); wifi_scan_begin() starts a
// new scan generation and wifi_bss_fresh() tells whether an entry was seen
// during the current one.
// wifi_scan_channel() scans one channel (1-14); `ssid` may be NULL for a
// broadcast scan. It blocks until the firmware reports completion or
// `dwell_ms` + margin elapses.
void wifi_scan_begin(void);
int wifi_scan_channel(int channel, const u8 *ssid, int ssid_len, u32 dwell_ms);
int wifi_scan_results(const wifi_bss **list);
bool wifi_bss_fresh(const wifi_bss *b);
const wifi_bss *wifi_scan_find(const u8 *bssid);

// Connect to `bss` using the credentials in `cfg` (NULL = open network).
// `wep_shared` selects shared-key authentication for WEP. Blocks until
// connected (keys installed) or failure/timeout. Returns 0 on success.
int wifi_connect(const wifi_bss *bss, const apcfg_entry *cfg, bool wep_shared);
void wifi_disconnect(void);

// Send an 802.2 (LLC/SNAP) payload to `dst`.
int wifi_send(const u8 *dst, const u8 *llc_payload, u16 len);

// Last measured signal (SNR, dB) of the associated AP.
u8 wifi_link_snr(void);

// Upcalls into the WM layer
void wm_twl_on_rx(const u8 *dst, const u8 *src, const u8 *payload, u16 len,
                  u8 rssi);
void wm_twl_on_link_lost(u16 reason);

// Platform services (wm_twl.c)
void twl_sleep_ms(u32 ms);
u32 twl_ticks_ms(void);

#endif // KARTWPA_WIFI_H
