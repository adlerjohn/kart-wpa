// SPDX-License-Identifier: Apache-2.0
//
// Host test for arm7/src/eapol.c: runs the supplicant against a small
// simulated authenticator implementing IEEE 802.11i (RSN, CCMP and TKIP) and
// WPA1 (TKIP) 4-way + group key handshakes. The authenticator side is written
// independently from the supplicant and checks every MIC, nonce, IE and
// replay counter the supplicant produces.

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "crypto.h"
#include "eapol.h"

static int failures;
#define EXPECT(cond, msg)                                             \
    do {                                                              \
        if (!(cond)) {                                                \
            printf("FAIL %s:%d %s\n", __FILE__, __LINE__, msg);       \
            failures++;                                               \
        }                                                             \
    } while (0)

// ---------------------------------------------------------------------------
// Platform hooks captured by the test
// ---------------------------------------------------------------------------

static uint8_t last_tx[512];
static size_t last_tx_len;
static int tx_count;

struct installed_key {
    int valid;
    uint8_t idx, cipher;
    uint8_t key[32];
    size_t len;
    uint8_t rsc[8];
};
static struct installed_key ptk_inst, gtk_inst;

void eapol_platform_send(const uint8_t *frame, size_t len)
{
    memcpy(last_tx, frame, len);
    last_tx_len = len;
    tx_count++;
}

void eapol_platform_install_key(bool group, uint8_t idx, uint8_t cipher,
                                const uint8_t *key, size_t key_len,
                                const uint8_t *rsc)
{
    struct installed_key *k = group ? &gtk_inst : &ptk_inst;
    k->valid = 1;
    k->idx = idx;
    k->cipher = cipher;
    memcpy(k->key, key, key_len);
    k->len = key_len;
    if (rsc)
        memcpy(k->rsc, rsc, 8);
}

void eapol_platform_random(uint8_t *out, size_t len)
{
    for (size_t i = 0; i < len; i++)
        out[i] = (uint8_t)rand();
}

// ---------------------------------------------------------------------------
// Authenticator (independent implementation)
// ---------------------------------------------------------------------------

static void aes_wrap(const uint8_t kek[16], const uint8_t *in, size_t n8,
                     uint8_t *out)
{
    // RFC 3394 section 2.2.1
    uint8_t a[8], b[16], r[256];
    aes128_ctx c;
    aes128_set_key(&c, kek);
    memset(a, 0xA6, 8);
    memcpy(r, in, n8 * 8);
    for (int j = 0; j <= 5; j++)
    {
        for (size_t i = 1; i <= n8; i++)
        {
            memcpy(b, a, 8);
            memcpy(b + 8, r + (i - 1) * 8, 8);
            aes128_encrypt_block(&c, b, b);
            uint32_t t = (uint32_t)(n8 * j + i);
            memcpy(a, b, 8);
            a[7] ^= (uint8_t)t;
            a[6] ^= (uint8_t)(t >> 8);
            memcpy(r + (i - 1) * 8, b + 8, 8);
        }
    }
    memcpy(out, a, 8);
    memcpy(out + 8, r, n8 * 8);
}

typedef struct {
    int rsn;        // 1 = RSN, 0 = WPA1
    int version;    // 1 = MD5/RC4, 2 = SHA1/AES
    uint8_t pairwise, group;
    uint8_t pmk[32], aa[6], spa[6];
    uint8_t anonce[32], snonce[32];
    uint8_t ptk[64];
    uint64_t replay;
    uint8_t gtk[32];
    uint8_t gtk_idx;
} ap_t;

static size_t cipher_len(uint8_t c)
{
    return c == CIPHER_TKIP ? 32 : 16;
}

static void ap_ptk(ap_t *ap)
{
    uint8_t d[76];
    int aa_first = memcmp(ap->aa, ap->spa, 6) < 0;
    memcpy(d, aa_first ? ap->aa : ap->spa, 6);
    memcpy(d + 6, aa_first ? ap->spa : ap->aa, 6);
    int an_first = memcmp(ap->anonce, ap->snonce, 32) < 0;
    memcpy(d + 12, an_first ? ap->anonce : ap->snonce, 32);
    memcpy(d + 44, an_first ? ap->snonce : ap->anonce, 32);
    prf_sha1(ap->pmk, 32, "Pairwise key expansion", d, sizeof(d), ap->ptk,
             32 + cipher_len(ap->pairwise));
}

static void ap_mic(const ap_t *ap, const uint8_t *f, size_t len, uint8_t out[16])
{
    if (ap->version == 1)
        hmac_md5(ap->ptk, 16, f, len, out);
    else
    {
        uint8_t h[20];
        hmac_sha1(ap->ptk, 16, f, len, h);
        memcpy(out, h, 16);
    }
}

static size_t ap_build(ap_t *ap, uint16_t ki, const uint8_t *nonce,
                       const uint8_t *data, size_t dlen, uint16_t keylen,
                       const uint8_t *iv, const uint8_t *rsc, uint8_t *f)
{
    size_t len = 99 + dlen;
    memset(f, 0, len);
    f[0] = 2;
    f[1] = 3;
    f[2] = (uint8_t)((len - 4) >> 8);
    f[3] = (uint8_t)(len - 4);
    f[4] = ap->rsn ? 2 : 254;
    f[5] = (uint8_t)(ki >> 8);
    f[6] = (uint8_t)ki;
    f[7] = (uint8_t)(keylen >> 8);
    f[8] = (uint8_t)keylen;
    ap->replay++;
    for (int i = 0; i < 8; i++)
        f[9 + i] = (uint8_t)(ap->replay >> (56 - 8 * i));
    if (nonce)
        memcpy(f + 17, nonce, 32);
    if (iv)
        memcpy(f + 49, iv, 16);
    if (rsc)
        memcpy(f + 65, rsc, 8);
    f[97] = (uint8_t)(dlen >> 8);
    f[98] = (uint8_t)dlen;
    if (dlen)
        memcpy(f + 99, data, dlen);
    if (ki & 0x0100)
        ap_mic(ap, f, len, f + 81);
    return len;
}

// Validates a supplicant frame: MIC, replay counter echo, key info bits.
static int ap_check(const ap_t *ap, const uint8_t *f, size_t len,
                    uint16_t want_ki_mask, uint16_t want_ki)
{
    if (len < 99 || f[1] != 3)
        return 0;
    uint16_t ki = (uint16_t)((f[5] << 8) | f[6]);
    if ((ki & want_ki_mask) != want_ki)
    {
        printf("    key info %04x, want %04x under mask %04x\n", ki, want_ki,
               want_ki_mask);
        return 0;
    }
    uint64_t r = 0;
    for (int i = 0; i < 8; i++)
        r = (r << 8) | f[9 + i];
    if (r != ap->replay)
    {
        printf("    replay counter mismatch\n");
        return 0;
    }
    uint8_t copy[512], mic[16];
    memcpy(copy, f, len);
    memset(copy + 81, 0, 16);
    ap_mic(ap, copy, len, mic);
    if (memcmp(mic, f + 81, 16) != 0)
    {
        printf("    bad MIC\n");
        return 0;
    }
    return 1;
}

static void run_handshake(const char *name, int rsn, int version,
                          uint8_t pairwise, uint8_t group)
{
    printf("-- %s\n", name);
    int start_failures = failures;

    ap_t ap;
    memset(&ap, 0, sizeof(ap));
    ap.rsn = rsn;
    ap.version = version;
    ap.pairwise = pairwise;
    ap.group = group;
    pbkdf2_sha1((const uint8_t *)"correct horse battery staple", 28,
                (const uint8_t *)"PokeNet", 7, 4096, ap.pmk, 32);
    memcpy(ap.aa, "\x00\x11\x22\x33\x44\x55", 6);
    memcpy(ap.spa, "\x00\x09\xbf\x12\x34\x56", 6);
    for (int i = 0; i < 32; i++)
        ap.anonce[i] = (uint8_t)(0xA0 + i);
    for (size_t i = 0; i < cipher_len(group); i++)
        ap.gtk[i] = (uint8_t)(0x50 + i);
    ap.gtk_idx = 1;

    eapol_ctx sta;
    eapol_start(&sta, ap.pmk, ap.spa, ap.aa,
                rsn ? EAPOL_PROTO_RSN : EAPOL_PROTO_WPA, pairwise, group);
    memset(&ptk_inst, 0, sizeof(ptk_inst));
    memset(&gtk_inst, 0, sizeof(gtk_inst));

    uint8_t f[512];
    size_t len;

    // Message 1
    tx_count = 0;
    len = ap_build(&ap, (uint16_t)(version | 0x0008 | 0x0080), ap.anonce, NULL,
                   0, (uint16_t)cipher_len(pairwise), NULL, NULL, f);
    EXPECT(eapol_rx(&sta, f, len) == 0, "msg1 rejected");
    EXPECT(tx_count == 1, "no msg2 sent");

    // Message 2: learn SNonce, derive PTK, check MIC and IE
    memcpy(ap.snonce, last_tx + 17, 32);
    ap_ptk(&ap);
    EXPECT(ap_check(&ap, last_tx, last_tx_len, 0x1FCF,
                    (uint16_t)(version | 0x0008 | 0x0100)),
           "msg2 invalid");
    {
        uint8_t ie[32];
        size_t ie_len = eapol_build_ie(&sta, ie);
        size_t dlen = (size_t)((last_tx[97] << 8) | last_tx[98]);
        EXPECT(dlen == ie_len && memcmp(last_tx + 99, ie, ie_len) == 0,
               "msg2 IE mismatch");
        EXPECT(ie[0] == (rsn ? 0x30 : 0xDD), "wrong IE type");
    }

    // A retransmitted msg1 (same ANonce) must give the same SNonce.
    {
        uint8_t prev_snonce[32];
        memcpy(prev_snonce, ap.snonce, 32);
        len = ap_build(&ap, (uint16_t)(version | 0x0008 | 0x0080), ap.anonce,
                       NULL, 0, (uint16_t)cipher_len(pairwise), NULL, NULL, f);
        EXPECT(eapol_rx(&sta, f, len) == 0, "msg1 retransmit rejected");
        EXPECT(memcmp(last_tx + 17, prev_snonce, 32) == 0,
               "SNonce changed on retransmit");
    }

    // A forged msg3 (bad MIC) must be rejected with no reply.
    {
        uint8_t bogus[16] = { 0 };
        len = ap_build(&ap, (uint16_t)(version | 0x0008 | 0x0040 | 0x0080 | 0x0100),
                       ap.anonce, NULL, 0, (uint16_t)cipher_len(pairwise),
                       NULL, NULL, f);
        memcpy(f + 81, bogus, 16);
        int before = tx_count;
        EXPECT(eapol_rx(&sta, f, len) < 0, "forged msg3 accepted");
        EXPECT(tx_count == before, "replied to forged msg3");
    }

    // Message 3
    uint8_t rsc[8] = { 0x10, 0x20, 0, 0, 0, 0, 0, 0 };
    if (rsn)
    {
        uint8_t kd[80];
        size_t kdl = 0;
        // AP RSN IE first (like real APs), then the GTK KDE, then padding.
        uint8_t ie[32];
        size_t ie_len = eapol_build_ie(&sta, ie);
        memcpy(kd, ie, ie_len);
        kdl = ie_len;
        kd[kdl++] = 0xDD;
        kd[kdl++] = (uint8_t)(6 + cipher_len(group));
        kd[kdl++] = 0x00;
        kd[kdl++] = 0x0F;
        kd[kdl++] = 0xAC;
        kd[kdl++] = 0x01;
        kd[kdl++] = ap.gtk_idx;
        kd[kdl++] = 0x00;
        memcpy(kd + kdl, ap.gtk, cipher_len(group));
        kdl += cipher_len(group);
        if (kdl % 8)
        {
            kd[kdl++] = 0xDD;
            while (kdl % 8)
                kd[kdl++] = 0;
        }
        uint8_t enc[96];
        size_t enc_len;
        uint8_t iv[16] = { 0 };
        if (version == 2)
        {
            aes_wrap(ap.ptk + 16, kd, kdl / 8, enc);
            enc_len = kdl + 8;
        }
        else
        {
            for (int i = 0; i < 16; i++)
                iv[i] = (uint8_t)(0xC0 + i);
            uint8_t key[32];
            memcpy(key, iv, 16);
            memcpy(key + 16, ap.ptk + 16, 16);
            memcpy(enc, kd, kdl);
            rc4_skip(key, 32, 256, enc, kdl);
            enc_len = kdl;
        }
        len = ap_build(&ap,
                       (uint16_t)(version | 0x0008 | 0x0040 | 0x0080 | 0x0100 |
                                  0x0200 | 0x1000),
                       ap.anonce, enc, enc_len, (uint16_t)cipher_len(pairwise),
                       iv, rsc, f);
    }
    else
    {
        uint8_t ie[32];
        size_t ie_len = eapol_build_ie(&sta, ie);
        len = ap_build(&ap, (uint16_t)(version | 0x0008 | 0x0040 | 0x0080 | 0x0100),
                       ap.anonce, ie, ie_len, (uint16_t)cipher_len(pairwise),
                       NULL, NULL, f);
    }
    EXPECT(eapol_rx(&sta, f, len) == 0, "msg3 rejected");

    // Message 4
    EXPECT(ap_check(&ap, last_tx, last_tx_len, 0x1FCF,
                    (uint16_t)(version | 0x0008 | 0x0100 | (rsn ? 0x0200 : 0))),
           "msg4 invalid");
    EXPECT(ptk_inst.valid && ptk_inst.len == cipher_len(pairwise) &&
               memcmp(ptk_inst.key, ap.ptk + 32, ptk_inst.len) == 0,
           "PTK not installed correctly");

    if (rsn)
    {
        EXPECT(gtk_inst.valid && gtk_inst.idx == ap.gtk_idx &&
                   gtk_inst.len == cipher_len(group) &&
                   memcmp(gtk_inst.key, ap.gtk, gtk_inst.len) == 0 &&
                   memcmp(gtk_inst.rsc, rsc, 8) == 0,
               "GTK (from msg3) not installed correctly");
    }
    else
    {
        EXPECT(!gtk_inst.valid, "GTK installed before group handshake");
    }

    // Replay of msg3 must be rejected.
    {
        int before = tx_count;
        EXPECT(eapol_rx(&sta, f, len) < 0, "replayed msg3 accepted");
        EXPECT(tx_count == before, "replied to replayed msg3");
    }

    // Group key handshake (rekey with a new GTK / index)
    for (size_t i = 0; i < cipher_len(group); i++)
        ap.gtk[i] = (uint8_t)(0x90 + i);
    ap.gtk_idx = 2;
    {
        uint8_t kd[64], enc[96];
        size_t kdl = 0, enc_len;
        uint8_t iv[16] = { 0 };
        if (rsn)
        {
            kd[kdl++] = 0xDD;
            kd[kdl++] = (uint8_t)(6 + cipher_len(group));
            kd[kdl++] = 0x00;
            kd[kdl++] = 0x0F;
            kd[kdl++] = 0xAC;
            kd[kdl++] = 0x01;
            kd[kdl++] = ap.gtk_idx;
            kd[kdl++] = 0x00;
            memcpy(kd + kdl, ap.gtk, cipher_len(group));
            kdl += cipher_len(group);
            if (kdl % 8)
            {
                kd[kdl++] = 0xDD;
                while (kdl % 8)
                    kd[kdl++] = 0;
            }
        }
        else
        {
            memcpy(kd, ap.gtk, cipher_len(group));
            kdl = cipher_len(group);
        }
        if (version == 2)
        {
            aes_wrap(ap.ptk + 16, kd, kdl / 8, enc);
            enc_len = kdl + 8;
        }
        else
        {
            for (int i = 0; i < 16; i++)
                iv[i] = (uint8_t)(0x30 + i);
            uint8_t key[32];
            memcpy(key, iv, 16);
            memcpy(key + 16, ap.ptk + 16, 16);
            memcpy(enc, kd, kdl);
            rc4_skip(key, 32, 256, enc, kdl);
            enc_len = kdl;
        }
        uint16_t ki = (uint16_t)(version | 0x0080 | 0x0100 | 0x0200 |
                                 (rsn ? 0x1000 : (ap.gtk_idx << 4)));
        len = ap_build(&ap, ki, NULL, enc, enc_len,
                       (uint16_t)(rsn ? 0 : cipher_len(group)), iv, rsc, f);
        EXPECT(eapol_rx(&sta, f, len) == 0, "group msg1 rejected");
        EXPECT(ap_check(&ap, last_tx, last_tx_len, 0x1FCF & ~0x0030,
                        (uint16_t)(version | 0x0100 | 0x0200)),
               "group msg2 invalid");
        EXPECT(gtk_inst.valid && gtk_inst.idx == ap.gtk_idx &&
                   gtk_inst.len == cipher_len(group) &&
                   memcmp(gtk_inst.key, ap.gtk, gtk_inst.len) == 0,
               "rekeyed GTK not installed correctly");
    }

    EXPECT(eapol_is_complete(&sta), "handshake not complete");

    if (failures == start_failures)
        printf("ok   %s\n", name);
}

int main(void)
{
    srand(1234);
    run_handshake("WPA2-PSK CCMP/CCMP", 1, 2, CIPHER_CCMP, CIPHER_CCMP);
    run_handshake("WPA2-PSK CCMP/TKIP (mixed)", 1, 2, CIPHER_CCMP, CIPHER_TKIP);
    run_handshake("WPA2-PSK TKIP/TKIP (v1 descriptors)", 1, 1, CIPHER_TKIP,
                  CIPHER_TKIP);
    run_handshake("WPA-PSK TKIP/TKIP", 0, 1, CIPHER_TKIP, CIPHER_TKIP);
    run_handshake("WPA-PSK CCMP/CCMP (v2 descriptors)", 0, 2, CIPHER_CCMP,
                  CIPHER_CCMP);

    printf("%s (%d failure%s)\n", failures ? "FAILED" : "PASSED", failures,
           failures == 1 ? "" : "s");
    return failures ? 1 : 0;
}
