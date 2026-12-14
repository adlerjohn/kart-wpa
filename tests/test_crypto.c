// SPDX-License-Identifier: Apache-2.0
//
// Host-side known-answer tests for arm7/src/crypto. Build and run with
// `make -C tests`.

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "crypto.h"

static int failures;

static void hex2bin(const char *hex, uint8_t *out, size_t *len)
{
    size_t n = 0;
    while (hex[0] && hex[1])
    {
        if (hex[0] == ' ')
        {
            hex++;
            continue;
        }
        unsigned v;
        sscanf(hex, "%2x", &v);
        out[n++] = (uint8_t)v;
        hex += 2;
    }
    *len = n;
}

static void check(const char *name, const uint8_t *got, const char *exp_hex)
{
    uint8_t exp[256];
    size_t n;
    hex2bin(exp_hex, exp, &n);
    if (memcmp(got, exp, n) != 0)
    {
        printf("FAIL %s\n  got: ", name);
        for (size_t i = 0; i < n; i++)
            printf("%02x", got[i]);
        printf("\n  exp: %s\n", exp_hex);
        failures++;
    }
    else
    {
        printf("ok   %s\n", name);
    }
}

int main(void)
{
    uint8_t out[128];

    // FIPS 180-2 SHA-1
    {
        sha1_ctx c;
        sha1_init(&c);
        sha1_update(&c, "abc", 3);
        sha1_final(&c, out);
        check("sha1 abc", out, "a9993e364706816aba3e25717850c26c9cd0d89d");

        const char *m = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        sha1_init(&c);
        sha1_update(&c, m, strlen(m));
        sha1_final(&c, out);
        check("sha1 448-bit", out, "84983e441c3bd26ebaae4aa1f95129e5e54670f1");

        sha1_init(&c);
        for (int i = 0; i < 1000000; i += 1000)
        {
            char a[1000];
            memset(a, 'a', sizeof(a));
            sha1_update(&c, a, sizeof(a));
        }
        sha1_final(&c, out);
        check("sha1 million a", out, "34aa973cd4c4daa4f61eeb2bdbad27316534016f");

        // Padding boundaries in sha1_final: 0x80 and the length fit in the
        // last block (55, 119), need one more block (56, 63, 120), or start
        // a fresh one (64). Message byte i = 7i + 1; digests from Python's
        // hashlib.
        static const struct
        {
            size_t len;
            const char *sha1;
        } pad[] = {
            { 55, "04bb34aef4880b625e6b1564a014abd25fc02bfe" },
            { 63, "ab15090e8dbe512f3733350f9623ab11f9b5165b" },
            { 64, "54305ee7e4c7bc5a96afc6d1994fc52d9bcb665f" },
            { 65, "5985422a25357371ebd2a7f6ecd7eebed43db42c" },
            { 119, "6839d6c27f22ed884ac43ae6bd3bfcee9e04b938" },
            { 120, "8c40517a14ab8b78fd4b8958f4e31254a34c3fb0" },
        };
        for (size_t t = 0; t < sizeof(pad) / sizeof(pad[0]); t++)
        {
            uint8_t m[128];
            char name[32];
            for (size_t i = 0; i < pad[t].len; i++)
                m[i] = (uint8_t)(i * 7 + 1);
            sha1_init(&c);
            sha1_update(&c, m, pad[t].len);
            sha1_final(&c, out);
            snprintf(name, sizeof(name), "sha1 %zu bytes", pad[t].len);
            check(name, out, pad[t].sha1);
        }
    }

    // RFC 1321 MD5
    {
        md5_ctx c;
        md5_init(&c);
        md5_update(&c, "abc", 3);
        md5_final(&c, out);
        check("md5 abc", out, "900150983cd24fb0d6963f7d28e17f72");

        const char *m = "12345678901234567890123456789012345678901234567890123456789012345678901234567890";
        md5_init(&c);
        md5_update(&c, m, strlen(m));
        md5_final(&c, out);
        check("md5 80 digits", out, "57edf4a22be3c955ac49da2e2107b67a");
    }

    // RFC 2202 HMAC-SHA1 / HMAC-MD5
    {
        uint8_t key[80];
        memset(key, 0x0b, 20);
        hmac_sha1(key, 20, "Hi There", 8, out);
        check("hmac-sha1 tc1", out, "b617318655057264e28bc0b6fb378c8ef146be00");

        hmac_sha1((const uint8_t *)"Jefe", 4, "what do ya want for nothing?", 28, out);
        check("hmac-sha1 tc2", out, "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79");

        memset(key, 0xaa, 80);
        hmac_sha1(key, 80, "Test Using Larger Than Block-Size Key - Hash Key First", 54, out);
        check("hmac-sha1 tc6", out, "aa4ae5e15272d00e95705637ce8a3b55ed402112");

        memset(key, 0x0b, 16);
        hmac_md5(key, 16, "Hi There", 8, out);
        check("hmac-md5 tc1", out, "9294727a3638bb1c13f48ef8158bfc9d");

        hmac_md5((const uint8_t *)"Jefe", 4, "what do ya want for nothing?", 28, out);
        check("hmac-md5 tc2", out, "750c783e6ab0b503eaa86e310a5db738");
    }

    // IEEE 802.11i-2004 Annex H.4.1 (PSK -> PMK)
    {
        pbkdf2_sha1((const uint8_t *)"password", 8, (const uint8_t *)"IEEE", 4, 4096, out, 32);
        check("pbkdf2 password/IEEE", out,
              "f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e");

        pbkdf2_sha1((const uint8_t *)"ThisIsAPassword", 15,
                    (const uint8_t *)"ThisIsASSID", 11, 4096, out, 32);
        check("pbkdf2 ThisIsAPassword", out,
              "0dc0d6eb90555ed6419756b9a15ec3e3209b63df707dd508d14581f8982721af");

        pbkdf2_sha1((const uint8_t *)"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 32,
                    (const uint8_t *)"ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ", 32, 4096, out, 32);
        check("pbkdf2 32 a / 32 Z", out,
              "becb93866bb8c3832cb777c2f559807c8c59afcb6eae734885001300a981cc62");
    }

    // PBKDF2 key lengths around the HMAC block size: the longest WPA
    // passphrase (63), a full block (64) and a key HMAC hashes first (100).
    // Expected values from Python's hashlib.pbkdf2_hmac.
    {
        const char *p63 = "!\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_";
        pbkdf2_sha1((const uint8_t *)p63, strlen(p63),
                    (const uint8_t *)"melonAP", 7, 4096, out, 32);
        check("pbkdf2 63-char passphrase", out,
              "c7e229d47337572ce4aeb588b8534bade31e21f63a30be559e2f7fb8f0da9dac");

        const char *p64 = "0123456789abcdef0123456789abcdef"
                          "0123456789abcdef0123456789abcdef";
        pbkdf2_sha1((const uint8_t *)p64, strlen(p64),
                    (const uint8_t *)"melonAP", 7, 4096, out, 32);
        check("pbkdf2 64-byte key", out,
              "0fecabb29497f3e51c5d3f5e4c115ca4becc5e7fbd2e1467018b59b801ac08d6");

        uint8_t p100[100];
        memset(p100, 'x', sizeof(p100));
        pbkdf2_sha1(p100, sizeof(p100), (const uint8_t *)"melonAP", 7, 4096, out, 32);
        check("pbkdf2 100-byte key", out,
              "85ac2e6de4d670f10549589449e748c4655a4e7c52902f168501ad138a75e96f");
    }

    // IEEE 802.11i-2004 Annex H.3 (PRF test vectors)
    {
        uint8_t key[20];
        memset(key, 0x0b, 20);
        prf_sha1(key, 20, "prefix", (const uint8_t *)"Hi There", 8, out, 64);
        check("prf tc1", out,
              "bcd4c650b30b9684951829e0d75f9d54b862175ed9f00606e17d8da35402ffee"
              "75df78c3d31e0f889f012120c0862beb67753e7439ae242edb8373698356cf5a");

        prf_sha1((const uint8_t *)"Jefe", 4, "prefix",
                 (const uint8_t *)"what do ya want for nothing?", 28, out, 64);
        check("prf tc2", out,
              "51f4de5b33f249adf81aeb713a3c20f4fe631446fabdfa58244759ae58ef9009"
              "a99abf4eac2ca5fa87e692c440eb40023e7babb206d61de7b92f41529092b8fc");
    }

    // FIPS-197 Appendix C.1 AES-128
    {
        uint8_t key[16], pt[16];
        size_t n;
        hex2bin("000102030405060708090a0b0c0d0e0f", key, &n);
        hex2bin("00112233445566778899aabbccddeeff", pt, &n);
        aes128_ctx c;
        aes128_set_key(&c, key);
        aes128_encrypt_block(&c, pt, out);
        check("aes128 encrypt", out, "69c4e0d86a7b0430d8cdb78070b4c55a");
        aes128_decrypt_block(&c, out, out);
        check("aes128 decrypt", out, "00112233445566778899aabbccddeeff");
    }

    // RFC 3394 section 4.1 / 4.2 (128-bit KEK)
    {
        uint8_t kek[16], wrapped[40];
        size_t n;
        hex2bin("000102030405060708090A0B0C0D0E0F", kek, &n);
        hex2bin("1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5", wrapped, &n);
        int r = aes_key_unwrap(kek, wrapped, n, out);
        check("aes unwrap 128/128", out, "00112233445566778899AABBCCDDEEFF");
        if (r != 0)
        {
            printf("FAIL aes unwrap integrity\n");
            failures++;
        }
        wrapped[3] ^= 1;
        if (aes_key_unwrap(kek, wrapped, n, out) == 0)
        {
            printf("FAIL aes unwrap accepted corrupted input\n");
            failures++;
        }
        else
        {
            printf("ok   aes unwrap rejects corruption\n");
        }

        // RFC 3394 section 4.2: wrap 192 bits of key data with a 128-bit KEK
        // is not specified, but 4.1 is the case WPA2 uses for a 16-byte GTK.
        // A 32-byte TKIP GTK unwraps through the same code path (n = 4).
    }

    // RC4 (RFC 6229, key 0x0102030405, offset 0 and offset 256)
    {
        uint8_t key[5] = { 1, 2, 3, 4, 5 };
        memset(out, 0, 32);
        rc4_skip(key, 5, 0, out, 16);
        check("rc4 off0", out, "b2396305f03dc027ccc3524a0a1118a8");
        memset(out, 0, 32);
        rc4_skip(key, 5, 256, out, 16);
        check("rc4 off256", out, "1cfcf62b03eddb641d77dfcf7f8d8c93");
    }

    printf("%s (%d failure%s)\n", failures ? "FAILED" : "PASSED", failures,
           failures == 1 ? "" : "s");
    return failures ? 1 : 0;
}
