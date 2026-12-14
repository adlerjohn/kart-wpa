// SPDX-License-Identifier: Apache-2.0
//
// Access point configuration virtualization. See apcfg.h.

#include <string.h>

#include "apcfg.h"

#define FW_USER_AREA_PTR 0x20

uint16_t apcfg_crc16(const uint8_t *data, size_t len)
{
    // CRC-16 (poly 0xA001 reflected, init 0) as used by the firmware for
    // connection settings.
    uint16_t crc = 0;
    for (size_t i = 0; i < len; i++)
    {
        crc ^= data[i];
        for (int j = 0; j < 8; j++)
            crc = (crc & 1) ? (uint16_t)((crc >> 1) ^ 0xA001) : (uint16_t)(crc >> 1);
    }
    return crc;
}

static bool all_bytes(const uint8_t *p, size_t len, uint8_t v)
{
    for (size_t i = 0; i < len; i++)
    {
        if (p[i] != v)
            return false;
    }
    return true;
}

static uint8_t ssid_length(const uint8_t *ssid)
{
    uint8_t n = 0;
    while (n < 32 && ssid[n])
        n++;
    return n;
}

static void set_crc(uint8_t *page)
{
    uint16_t crc = apcfg_crc16(page, AP_CRC);
    page[AP_CRC] = (uint8_t)crc;
    page[AP_CRC + 1] = (uint8_t)(crc >> 8);
}

static size_t wep_key_len(uint8_t mode)
{
    switch (mode & 3)
    {
        case 1:
            return 5;
        case 2:
            return 13;
        case 3:
            return 16;
        default:
            return 0;
    }
}

// Parses a DS-format slot (256 bytes). Returns true if configured.
static bool parse_ds_slot(const uint8_t *p, apcfg_entry *e, uint8_t source)
{
    if (all_bytes(p, APCFG_PAGE_SIZE, 0x00) || all_bytes(p, APCFG_PAGE_SIZE, 0xFF))
        return false;
    if (apcfg_crc16(p, APCFG_PAGE_SIZE) != 0)
        return false;
    if (p[AP_STATUS] != 0x00) // AOSS or unused
        return false;
    if (p[AP_WEP_MODE] > 7)
        return false;
    uint8_t len = ssid_length(p + AP_SSID);
    if (len == 0)
        return false;

    memset(e, 0, sizeof(*e));
    e->valid = true;
    e->source = source;
    memcpy(e->ssid, p + AP_SSID, 32);
    e->ssid_len = len;
    e->wep_mode = p[AP_WEP_MODE];
    if (wep_key_len(e->wep_mode))
    {
        e->security = APSEC_WEP;
        memcpy(e->wep_key, p + AP_WEP_KEY1, 16);
    }
    else
    {
        e->security = APSEC_OPEN;
    }
    return true;
}

// Parses a DSi-format extended slot (512 bytes). Returns true if configured.
static bool parse_twl_slot(const uint8_t *p, apcfg_entry *e, uint8_t source)
{
    if (all_bytes(p, APCFG_EXT_SIZE, 0x00) || all_bytes(p, APCFG_EXT_SIZE, 0xFF))
        return false;
    if (apcfg_crc16(p, APCFG_PAGE_SIZE) != 0)
        return false;
    if (apcfg_crc16(p + APCFG_PAGE_SIZE, APCFG_PAGE_SIZE) != 0)
        return false;
    if (p[AP_CONFIGURED] == 0x00)
        return false;
    if (p[AP_TWL_WPA_MODE] == 0xFF)
        return false;
    if (p[AP_WEP_MODE] > 7)
        return false;

    uint8_t len = p[AP_TWL_SSID_LEN];
    if (len == 0 || len > 32)
        len = ssid_length(p + AP_SSID);
    if (len == 0)
        return false;

    memset(e, 0, sizeof(*e));
    e->valid = true;
    e->source = source;
    memcpy(e->ssid, p + AP_SSID, len);
    e->ssid_len = len;

    uint8_t wpa_type = p[AP_TWL_WPA_TYPE];
    if (p[AP_TWL_WPA_MODE] != 0x00 && wpa_type >= APSEC_WPA_TKIP &&
        wpa_type <= APSEC_WPA2_AES)
    {
        e->security = wpa_type;
        memcpy(e->pmk, p + AP_TWL_PMK, 32);
        memcpy(e->pass, p + AP_TWL_PASS, 64);
        e->pass[64] = '\0';
    }
    else if (wep_key_len(p[AP_WEP_MODE]))
    {
        e->security = APSEC_WEP;
        e->wep_mode = p[AP_WEP_MODE];
        memcpy(e->wep_key, p + AP_WEP_KEY1, 16);
    }
    else
    {
        e->security = APSEC_OPEN;
    }
    return true;
}

// Builds a DS-format page for virtual slot `i` from the source data. The
// WFC user-ID bytes are always taken from the real page `real`.
static void build_vpage(uint8_t *out, const uint8_t *src_page,
                        const apcfg_entry *e, const uint8_t *real, int i)
{
    memset(out, 0, APCFG_PAGE_SIZE);

    if (e->valid)
    {
        // The first 0xE6 bytes (proxy, SSID, WEP keys, IP/DNS, subnet, ...)
        // share the same layout in both formats.
        memcpy(out, src_page, AP_WEP_MODE);
        // DSi slots keep proxy user/password at 0x00-0x3F, which has no
        // meaning in the DS format: keep that area clean.
        if (e->source >= 3)
            memset(out, 0, 0x40);
        if (e->security == APSEC_WEP)
        {
            out[AP_WEP_MODE] = e->wep_mode;
        }
        else
        {
            out[AP_WEP_MODE] = 0;
            memset(out + AP_WEP_KEY1, 0, 0x40);
            memset(out + AP_SSID + 32, 0, 32); // ssid_wep64
        }
        // MTU (0xEA) is meaningful in both formats.
        out[0xEA] = src_page[0xEA];
        out[0xEB] = src_page[0xEB];
        out[AP_STATUS] = 0x00;
        out[AP_CONFIGURED] = (uint8_t)(1u << i);
    }
    else
    {
        out[AP_STATUS] = 0xFF;
    }

    memcpy(out + AP_UID_START, real + AP_UID_START, AP_UID_END - AP_UID_START);
    set_crc(out);
}

bool apcfg_load(apcfg_state *st, apcfg_read_fn rd)
{
    // Static, not on the stack: on the DS this runs on the game's SPI thread
    // (from the NVRAM hooks), whose stack is only 512 bytes in Mario Kart DS.
    // The buffers need about 2.2 KB. Only that thread calls this function.
    static uint8_t ds[APCFG_NUM_SLOTS][APCFG_PAGE_SIZE];
    static uint8_t twl[APCFG_EXT_SIZE];
    static apcfg_entry found[6];
    static const uint8_t *found_src[6];
    static uint8_t twl_pages[APCFG_NUM_SLOTS][APCFG_PAGE_SIZE];
    int nfound = 0;
    uint16_t ptr;

    memset(st, 0, sizeof(*st));

    rd(FW_USER_AREA_PTR, 2, &ptr);
    st->user_area = (uint32_t)ptr * 8;
    // DSi/3DS: 128KB flash, user area at 0x1FE00. Anything else is not a DSi
    // firmware layout and is left untouched.
    if (st->user_area < 0xA00 || st->user_area >= 0x20000)
        return false;
    st->ds_base = st->user_area - 0x400;
    st->twl_base = st->user_area - 0xA00;

    rd(st->ds_base, sizeof(ds), ds);

    // DSi slots 4-6 first: they are the ones DS games could never use.
    for (int i = 0; i < APCFG_NUM_SLOTS; i++)
    {
        rd(st->twl_base + (uint32_t)i * APCFG_EXT_SIZE, APCFG_EXT_SIZE, twl);
        memcpy(twl_pages[i], twl, APCFG_PAGE_SIZE);
        if (parse_twl_slot(twl, &found[nfound], (uint8_t)(3 + i)))
        {
            found_src[nfound] = twl_pages[i];
            nfound++;
        }
    }

    st->virtualize = nfound > 0;

    for (int i = 0; i < APCFG_NUM_SLOTS; i++)
    {
        if (parse_ds_slot(ds[i], &found[nfound], (uint8_t)i))
        {
            found_src[nfound] = ds[i];
            nfound++;
        }
    }

    for (int i = 0; i < APCFG_NUM_SLOTS; i++)
    {
        if (i < nfound)
            st->entry[i] = found[i];
        else
            memset(&st->entry[i], 0, sizeof(st->entry[i]));
        build_vpage(st->vpage[i], i < nfound ? found_src[i] : ds[i],
                    &st->entry[i], ds[i], i);
    }

    st->loaded = true;
    return true;
}

void apcfg_patch_read(const apcfg_state *st, uint32_t addr, uint8_t *buf,
                      uint32_t size)
{
    if (!st->loaded || !st->virtualize)
        return;

    uint32_t vstart = st->ds_base;
    uint32_t vend = st->ds_base + APCFG_NUM_SLOTS * APCFG_PAGE_SIZE;
    uint32_t end = addr + size;

    if (end <= vstart || addr >= vend)
        return;

    uint32_t from = addr > vstart ? addr : vstart;
    uint32_t to = end < vend ? end : vend;
    const uint8_t *v = &st->vpage[0][0];

    memcpy(buf + (from - addr), v + (from - vstart), to - from);
}

int apcfg_filter_write(apcfg_state *st, apcfg_read_fn rd, uint32_t addr,
                       const uint8_t *data, uint32_t size, uint8_t *merged,
                       uint32_t *out_addr)
{
    if (!st->loaded || !st->virtualize)
        return APCFG_WRITE_PASS;

    uint32_t vstart = st->ds_base;
    uint32_t vend = st->ds_base + APCFG_NUM_SLOTS * APCFG_PAGE_SIZE;

    if (addr + size <= vstart || addr >= vend)
        return APCFG_WRITE_PASS;

    // Flash page writes never cross a 256-byte page.
    uint32_t page = (addr - vstart) / APCFG_PAGE_SIZE;
    uint32_t page_addr = vstart + page * APCFG_PAGE_SIZE;
    uint32_t off = addr - page_addr;
    if (off + size > APCFG_PAGE_SIZE)
        size = APCFG_PAGE_SIZE - off;

    // The virtual view always reflects what the ARM9 wrote, so that DWC's
    // write-then-verify loops terminate. Changes other than the user ID only
    // live until the game is restarted.
    memcpy(st->vpage[page] + off, data, size);

    // Which part of the user-ID range does this write cover?
    uint32_t from = off > AP_UID_START ? off : AP_UID_START;
    uint32_t to = (off + size) < AP_UID_END ? (off + size) : AP_UID_END;
    if (from >= to)
        return APCFG_WRITE_DROP;

    rd(page_addr, APCFG_PAGE_SIZE, merged);
    memcpy(merged + from, data + (from - off), to - from);
    set_crc(merged);

    *out_addr = page_addr;
    return APCFG_WRITE_MERGED;
}

const apcfg_entry *apcfg_find(const apcfg_state *st, const uint8_t *ssid,
                              size_t ssid_len)
{
    if (!st->loaded)
        return NULL;
    for (int i = 0; i < APCFG_NUM_SLOTS; i++)
    {
        const apcfg_entry *e = &st->entry[i];
        if (e->valid && e->ssid_len == ssid_len &&
            memcmp(e->ssid, ssid, ssid_len) == 0)
            return e;
    }
    return NULL;
}
