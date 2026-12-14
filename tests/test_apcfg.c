// SPDX-License-Identifier: Apache-2.0
//
// Host test for arm7/src/apcfg.c using a simulated 128KB DSi firmware image.

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "apcfg.h"

static int failures;
#define EXPECT(cond, msg)                                             \
    do {                                                              \
        if (!(cond)) {                                                \
            printf("FAIL %s:%d %s\n", __FILE__, __LINE__, msg);       \
            failures++;                                               \
        }                                                             \
    } while (0)

static uint8_t flash[0x20000];

static void rd(uint32_t addr, uint32_t size, void *buf)
{
    memcpy(buf, flash + addr, size);
}

#define USER_AREA 0x1FE00
#define DS_BASE   (USER_AREA - 0x400)
#define TWL_BASE  (USER_AREA - 0xA00)

static void crc_page(uint8_t *p)
{
    uint16_t c = apcfg_crc16(p, 0xFE);
    p[0xFE] = (uint8_t)c;
    p[0xFF] = (uint8_t)(c >> 8);
}

static void make_ds_slot(int i, const char *ssid, uint8_t wep_mode,
                         const char *key, const uint8_t uid[14])
{
    uint8_t *p = flash + DS_BASE + i * 0x100;
    memset(p, 0, 0x100);
    if (ssid)
    {
        strcpy((char *)p + 0x40, ssid);
        p[0xE6] = wep_mode;
        if (key)
            memcpy(p + 0x80, key, strlen(key));
        p[0xC0] = 192; p[0xC1] = 168; p[0xC2] = 1; p[0xC3] = 50; // static IP
        p[0xE7] = 0x00;
        p[0xEF] = (uint8_t)(1 << i);
    }
    else
    {
        p[0xE7] = 0xFF;
    }
    if (uid)
        memcpy(p + 0xF0, uid, 14);
    crc_page(p);
}

static void make_twl_slot(int i, const char *ssid, uint8_t wpa_type,
                          const uint8_t pmk[32], const char *pass)
{
    uint8_t *p = flash + TWL_BASE + i * 0x200;
    memset(p, 0, 0x200);
    if (ssid)
    {
        strcpy((char *)p + 0x00, "proxyuser");
        strcpy((char *)p + 0x40, ssid);
        p[0xE7] = wpa_type ? 0x10 : 0x00;
        p[0xE8] = (uint8_t)strlen(ssid);
        p[0xEA] = 0xDC; p[0xEB] = 0x05; // MTU 1500
        p[0xEF] = 0x01; // real DSi firmware uses 0x01 for slots 4-6
        if (pmk)
            memcpy(p + 0x100, pmk, 32);
        if (pass)
            strcpy((char *)p + 0x120, pass);
        p[0x181] = wpa_type;
    }
    else
    {
        // Seen on real consoles: an emptied slot keeps 0xEF = 0x01 but has
        // wpa_mode 0xFF and no SSID. It must be treated as unconfigured.
        p[0xE7] = 0xFF;
        p[0xEF] = 0x01;
    }
    crc_page(p);
    uint16_t c = apcfg_crc16(p + 0x100, 0xFE);
    p[0x1FE] = (uint8_t)c;
    p[0x1FF] = (uint8_t)(c >> 8);
}

static void reset_flash(void)
{
    memset(flash, 0xFF, sizeof(flash));
    flash[0x20] = (uint8_t)((USER_AREA / 8) & 0xFF);
    flash[0x21] = (uint8_t)((USER_AREA / 8) >> 8);
}

int main(void)
{
    static apcfg_state st;
    const uint8_t uid0[14] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14 };
    const uint8_t uid1[14] = { 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34 };
    uint8_t pmk[32];
    for (int i = 0; i < 32; i++)
        pmk[i] = (uint8_t)(0x40 + i);

    // ---- Case 1: only DS slots configured -> no virtualization
    reset_flash();
    make_ds_slot(0, "OldWEP", 1, "abcde", uid0);
    make_ds_slot(1, NULL, 0, NULL, uid1);
    make_ds_slot(2, NULL, 0, NULL, NULL);
    make_twl_slot(0, NULL, 0, NULL, NULL);
    make_twl_slot(1, NULL, 0, NULL, NULL);
    make_twl_slot(2, NULL, 0, NULL, NULL);
    EXPECT(apcfg_load(&st, rd), "load failed");
    EXPECT(!st.virtualize, "virtualized without DSi slots");
    {
        uint8_t buf[0x300];
        rd(DS_BASE, sizeof(buf), buf);
        apcfg_patch_read(&st, DS_BASE, buf, sizeof(buf));
        EXPECT(memcmp(buf, flash + DS_BASE, sizeof(buf)) == 0,
               "read modified without virtualization");
        const apcfg_entry *e = apcfg_find(&st, (const uint8_t *)"OldWEP", 6);
        EXPECT(e && e->security == APSEC_WEP && e->source == 0 &&
                   memcmp(e->wep_key, "abcde", 5) == 0,
               "DS WEP slot not resolvable");
    }
    printf("ok   DS-only firmware passes through\n");

    // ---- Case 2: WPA2 in slot 5 and 6, WEP in DS slot 1
    reset_flash();
    make_ds_slot(0, "OldWEP", 1, "abcde", uid0);
    make_ds_slot(1, NULL, 0, NULL, uid1);
    make_ds_slot(2, NULL, 0, NULL, NULL);
    make_twl_slot(0, NULL, 0, NULL, NULL);
    make_twl_slot(1, "HomeWPA2", 7, pmk, "hunter22");
    make_twl_slot(2, "CafeWPA", 4, NULL, "coffee123");
    uint8_t before[0x20000];
    memcpy(before, flash, sizeof(flash));

    EXPECT(apcfg_load(&st, rd), "load failed");
    EXPECT(st.virtualize, "not virtualized");
    EXPECT(memcmp(before, flash, sizeof(flash)) == 0, "load modified flash");

    uint8_t v[0x300];
    rd(DS_BASE, sizeof(v), v);
    apcfg_patch_read(&st, DS_BASE, v, sizeof(v));

    for (int i = 0; i < 3; i++)
        EXPECT(apcfg_crc16(v + i * 0x100, 0x100) == 0, "virtual page CRC bad");

    EXPECT(strcmp((char *)v + 0x40, "HomeWPA2") == 0, "slot1 != HomeWPA2");
    EXPECT(v[0xE6] == 0 && v[0xE7] == 0 && v[0xEF] == 1, "slot1 flags");
    EXPECT(v[0x00] == 0, "proxy user leaked into DS page");
    EXPECT(v[0xEA] == 0xDC && v[0xEB] == 0x05, "MTU not kept");
    EXPECT(memcmp(v + 0xF0, uid0, 14) == 0, "slot1 uid not from real page 0");

    EXPECT(strcmp((char *)v + 0x140, "CafeWPA") == 0, "slot2 != CafeWPA");
    EXPECT(v[0x1E6] == 0 && v[0x1E7] == 0 && v[0x1EF] == 2, "slot2 flags");
    EXPECT(memcmp(v + 0x1F0, uid1, 14) == 0, "slot2 uid not from real page 1");

    EXPECT(strcmp((char *)v + 0x240, "OldWEP") == 0, "slot3 != OldWEP");
    EXPECT(v[0x2E6] == 1 && memcmp(v + 0x280, "abcde", 5) == 0, "slot3 WEP");
    EXPECT(v[0x2C0] == 192 && v[0x2C3] == 50, "slot3 static IP lost");

    {
        const apcfg_entry *e = apcfg_find(&st, (const uint8_t *)"HomeWPA2", 8);
        EXPECT(e && e->security == APSEC_WPA2_AES && e->source == 4 &&
                   memcmp(e->pmk, pmk, 32) == 0 && strcmp(e->pass, "hunter22") == 0,
               "HomeWPA2 entry");
        e = apcfg_find(&st, (const uint8_t *)"CafeWPA", 7);
        EXPECT(e && e->security == APSEC_WPA_TKIP && e->source == 5 &&
                   strcmp(e->pass, "coffee123") == 0,
               "CafeWPA entry");
        EXPECT(apcfg_find(&st, (const uint8_t *)"Nope", 4) == NULL, "bogus find");
    }

    // Unaligned partial read across a page boundary.
    {
        uint8_t part[0x40];
        rd(DS_BASE + 0xE0, sizeof(part), part);
        apcfg_patch_read(&st, DS_BASE + 0xE0, part, sizeof(part));
        EXPECT(memcmp(part, v + 0xE0, sizeof(part)) == 0, "partial read");
        // Read that only overlaps the tail of the virtual area.
        uint8_t tail[0x200];
        rd(DS_BASE + 0x200, sizeof(tail), tail);
        apcfg_patch_read(&st, DS_BASE + 0x200, tail, sizeof(tail));
        EXPECT(memcmp(tail, v + 0x200, 0x100) == 0, "tail virtual part");
        EXPECT(memcmp(tail + 0x100, flash + DS_BASE + 0x300, 0x100) == 0,
               "data after virtual area modified");
    }
    printf("ok   DSi slots presented as virtual DS slots\n");

    // ---- DWC-style read-modify-write of the user ID into pages 0 and 1
    const uint8_t newuid[14] = { 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11,
                                 0x99, 0x88, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE };
    for (int page = 0; page < 2; page++)
    {
        uint8_t w[0x100], merged[0x100];
        uint32_t out_addr;
        memcpy(w, v + page * 0x100, 0x100);
        memcpy(w + 0xF0, newuid, 14);
        crc_page(w);

        int r = apcfg_filter_write(&st, rd, DS_BASE + page * 0x100, w, 0x100,
                                   merged, &out_addr);
        EXPECT(r == APCFG_WRITE_MERGED, "uid write not merged");
        EXPECT(out_addr == DS_BASE + (uint32_t)page * 0x100, "merged addr");
        // Real page keeps its own SSID etc.; only the uid bytes change.
        EXPECT(memcmp(merged, flash + DS_BASE + page * 0x100, 0xF0) == 0,
               "merged page changed non-uid bytes");
        EXPECT(memcmp(merged + 0xF0, newuid, 14) == 0, "merged uid");
        EXPECT(apcfg_crc16(merged, 0x100) == 0, "merged CRC");
        memcpy(flash + out_addr, merged, 0x100); // "write" it

        // DWC verifies by reading back: must equal what it wrote.
        uint8_t back[0x100];
        rd(DS_BASE + page * 0x100, 0x100, back);
        apcfg_patch_read(&st, DS_BASE + page * 0x100, back, 0x100);
        EXPECT(memcmp(back, w, 0x100) == 0, "read-back verify mismatch");
    }
    EXPECT(strcmp((char *)flash + DS_BASE + 0x40, "OldWEP") == 0,
           "real slot 1 SSID overwritten");
    printf("ok   user-ID writes merged into real pages only\n");

    // ---- A settings-utility write that changes the SSID stays virtual
    {
        uint8_t w[0x100], merged[0x100], real_before[0x100];
        uint32_t out_addr;
        memcpy(real_before, flash + DS_BASE + 0x200, 0x100);
        memcpy(w, v + 0x200, 0x100);
        strcpy((char *)w + 0x40, "Hacked");
        crc_page(w);
        // First half (no uid bytes): nothing reaches the flash ...
        int r = apcfg_filter_write(&st, rd, DS_BASE + 0x200, w, 0x80, merged,
                                   &out_addr);
        EXPECT(r == APCFG_WRITE_DROP, "non-uid write not dropped");
        // ... second half (has uid bytes): only uid bytes are merged.
        r = apcfg_filter_write(&st, rd, DS_BASE + 0x280, w + 0x80, 0x80, merged,
                               &out_addr);
        EXPECT(r == APCFG_WRITE_MERGED, "uid half not merged");
        EXPECT(memcmp(merged, real_before, 0xF0) == 0, "real page body changed");
        memcpy(flash + out_addr, merged, 0x100);
        // Read-back (DWC verify) must match what was written.
        uint8_t back[0x100];
        rd(DS_BASE + 0x200, 0x100, back);
        apcfg_patch_read(&st, DS_BASE + 0x200, back, 0x100);
        EXPECT(memcmp(back, w, 0x100) == 0, "verify of virtual-only write");
        EXPECT(strcmp((char *)flash + DS_BASE + 0x240, "Hacked") != 0,
               "SSID change reached the flash");
        // Erase-all style write of a full page of zeros: virtual only,
        // except the uid bytes which become zero on the real page too.
        memset(w, 0, sizeof(w));
        r = apcfg_filter_write(&st, rd, DS_BASE + 0x100, w, 0x100, merged,
                               &out_addr);
        EXPECT(r == APCFG_WRITE_MERGED, "erase write");
        EXPECT(strcmp((char *)merged + 0x40, (char *)flash + DS_BASE + 0x140) == 0,
               "erase wiped real page body");
        memcpy(flash + out_addr, merged, 0x100);
        rd(DS_BASE + 0x100, 0x100, back);
        apcfg_patch_read(&st, DS_BASE + 0x100, back, 0x100);
        EXPECT(memcmp(back, w, 0x100) == 0, "verify of erase write");
        // Writes outside the AP pages pass through
        r = apcfg_filter_write(&st, rd, USER_AREA, w, 0x70, merged, &out_addr);
        EXPECT(r == APCFG_WRITE_PASS, "user settings write not passed");
        r = apcfg_filter_write(&st, rd, DS_BASE - 0x100, w, 0x100, merged,
                               &out_addr);
        EXPECT(r == APCFG_WRITE_PASS, "write below AP pages not passed");
    }
    printf("ok   virtual-only writes verify and never touch real settings\n");

    // ---- Corrupted DSi slot (bad CRC) is ignored
    reset_flash();
    make_ds_slot(0, NULL, 0, NULL, uid0);
    make_ds_slot(1, NULL, 0, NULL, NULL);
    make_ds_slot(2, NULL, 0, NULL, NULL);
    make_twl_slot(0, "Broken", 7, pmk, "x");
    flash[TWL_BASE + 0x150] ^= 0xFF; // corrupt second half
    make_twl_slot(1, NULL, 0, NULL, NULL);
    make_twl_slot(2, NULL, 0, NULL, NULL);
    EXPECT(apcfg_load(&st, rd), "load failed");
    EXPECT(!st.virtualize, "corrupted DSi slot accepted");
    printf("ok   corrupted DSi slot ignored\n");

    // ---- Non-DSi layout (DS 256KB firmware pointer) still loads sanely
    reset_flash();
    flash[0x20] = (uint8_t)((0x3FE00 / 8) & 0xFF);
    flash[0x21] = (uint8_t)((0x3FE00 / 8) >> 8);
    EXPECT(!apcfg_load(&st, rd), "out-of-range user area accepted");
    printf("ok   out-of-range firmware layout rejected\n");

    printf("%s (%d failure%s)\n", failures ? "FAILED" : "PASSED", failures,
           failures == 1 ? "" : "s");
    return failures ? 1 : 0;
}
