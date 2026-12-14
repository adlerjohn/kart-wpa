// SPDX-License-Identifier: Apache-2.0
//
// Access point configuration handling.
//
// Nintendo WFC games (via DWC) only know the three "DS" connection slots of
// the firmware user area (open/WEP only). On a DSi/3DS, WPA/WPA2 connections
// are stored in the three extended DSi slots ("connections 4-6"), which DS
// games never look at.
//
// In DSi mode this module presents a *virtual* view of the three DS slots to
// the ARM9 (and therefore to DWC): the configured extended slots first, then
// any configured DS slots, at most three in total. WPA/WPA2 entries are shown
// as open networks; the real security parameters (PMK etc.) stay on the ARM7
// and are used by the DSi Wi-Fi backend when the game connects.
//
// Writes from the ARM9 to the DS slots are filtered so that only the WFC
// user-ID bytes (0xF0-0xFD of each page) ever reach the real flash. Other
// changes are applied to the virtual pages only (so DWC's read-back
// verification succeeds) and are lost when the game is restarted. The user's
// real connection settings are therefore never modified in DSi mode.

#ifndef KARTWPA_APCFG_H
#define KARTWPA_APCFG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define APCFG_PAGE_SIZE      0x100
#define APCFG_EXT_SIZE       0x200
#define APCFG_NUM_SLOTS      3

// Offsets inside a DS (NTR) connection page.
#define AP_SSID              0x40
#define AP_WEP_KEY1          0x80
#define AP_WEP_MODE          0xE6
#define AP_STATUS            0xE7 // NTR: 00=normal 01=AOSS FF=unused
#define AP_TWL_WPA_MODE      0xE7 // TWL: 00=normal 10=WPA 13=WPS+WPA FF=unused
#define AP_TWL_SSID_LEN      0xE8
#define AP_CONFIGURED        0xEF
#define AP_UID_START         0xF0 // WFC user ID / misc (14 bytes)
#define AP_UID_END           0xFE
#define AP_CRC               0xFE
#define AP_TWL_PMK           0x100
#define AP_TWL_PASS          0x120
#define AP_TWL_WPA_TYPE      0x181
#define AP_TWL_CRC           0x1FE

// Security of a resolved access point entry.
enum
{
    APSEC_OPEN = 0,
    APSEC_WEP = 1,
    APSEC_WPA_TKIP = 4,  // values 4..7 match the DSi "wpa_type" byte
    APSEC_WPA2_TKIP = 5,
    APSEC_WPA_AES = 6,
    APSEC_WPA2_AES = 7,
};

typedef struct
{
    bool valid;
    uint8_t source;       // 0..2 = DS slot 1-3, 3..5 = DSi slot 4-6
    uint8_t ssid[32];
    uint8_t ssid_len;
    uint8_t security;     // APSEC_*
    uint8_t wep_mode;     // firmware WEP mode byte (for APSEC_WEP)
    uint8_t wep_key[16];
    uint8_t pmk[32];      // valid for WPA/WPA2 (may be all-zero: compute)
    char pass[65];        // WPA passphrase, NUL-terminated
} apcfg_entry;

typedef struct
{
    bool loaded;
    bool virtualize;      // true if at least one DSi slot is configured
    uint32_t user_area;   // firmware user settings address (from 0x20 * 8)
    uint32_t ds_base;     // address of DS slot 1 page
    uint32_t twl_base;    // address of DSi slot 4
    apcfg_entry entry[APCFG_NUM_SLOTS];   // virtual slots, in DWC order
    uint8_t vpage[APCFG_NUM_SLOTS][APCFG_PAGE_SIZE];
} apcfg_state;

typedef void (*apcfg_read_fn)(uint32_t addr, uint32_t size, void *buf);

uint16_t apcfg_crc16(const uint8_t *data, size_t len);

// Reads the firmware and (re)builds the virtual pages. `nvram_size` is the
// flash size (0x20000 on DSi/3DS). Returns true if the state is usable.
bool apcfg_load(apcfg_state *st, apcfg_read_fn rd);

// Overlays the virtual pages over `buf`, which holds the real contents of
// flash range [addr, addr + size).
void apcfg_patch_read(const apcfg_state *st, uint32_t addr, uint8_t *buf,
                      uint32_t size);

// Decides what to do with an ARM9 page write of `size` bytes at `addr`.
//   APCFG_WRITE_PASS:  not ours, perform the original write.
//   APCFG_WRITE_DROP:  virtual-only change; nothing to write to flash.
//   APCFG_WRITE_MERGED: write `merged` (APCFG_PAGE_SIZE bytes) at *out_addr.
// `rd` is used to fetch the current real page.
enum { APCFG_WRITE_PASS = 0, APCFG_WRITE_DROP = 1, APCFG_WRITE_MERGED = 2 };
int apcfg_filter_write(apcfg_state *st, apcfg_read_fn rd, uint32_t addr,
                       const uint8_t *data, uint32_t size, uint8_t *merged,
                       uint32_t *out_addr);

// Finds the virtual entry for an SSID (as requested by the game).
const apcfg_entry *apcfg_find(const apcfg_state *st, const uint8_t *ssid,
                              size_t ssid_len);

#endif // KARTWPA_APCFG_H
