/*
 * CryptoPro key wrap (RFC 4357 6.3, 6.4) and the key wrap of RFC 7836
 *
 * Contents licensed under the terms of the OpenSSL license
 * See https://www.openssl.org/source/license.html for details
 */
#if defined(_MSC_VER) && !defined(GOST_NO_APPLINK)
# pragma warning(push, 3)
# include <openssl/applink.c>
# pragma warning(pop)
#endif
#include <stdio.h>
#include <string.h>
#include "gost89.h"
#include "gost_keywrap.h"

static int expect_eq(const char *test_name, const unsigned char *result,
                     const unsigned char *expected, size_t len)
{
    size_t i;

    if (memcmp(result, expected, len) == 0) {
        printf("%s: ok\n", test_name);
        return 0;
    }
    printf("%s: FAILED\n got     ", test_name);
    for (i = 0; i < len; i++)
        printf(" %02x", result[i]);
    printf("\n expected");
    for (i = 0; i < len; i++)
        printf(" %02x", expected[i]);
    printf("\n");
    return 1;
}

/* RFC 9189 A.2.2: the premaster secret wrapped with the key made by VKO */
static int test_cryptopro_wrap(void)
{
    static const unsigned char kek[] = {
        0x3F, 0xD9, 0x99, 0xD1, 0x68, 0x4A, 0x15, 0xCC,
        0x9B, 0xDD, 0x5A, 0x35, 0x06, 0x7A, 0xF6, 0x98,
        0x17, 0x15, 0x00, 0x22, 0xE0, 0x95, 0x54, 0xAC,
        0x79, 0x1A, 0x60, 0xF1, 0x61, 0xF5, 0x53, 0x49
    };
    /* the first 8 bytes of wrapped */
    static const unsigned char ukm[] = {
        0xFB, 0xF3, 0x9D, 0x10, 0xE8, 0x00, 0xAF, 0x70
    };
    static const unsigned char pms[] = {
        0xCE, 0x0D, 0xD6, 0xB6, 0x70, 0x42, 0x12, 0x15,
        0x2B, 0xE4, 0x69, 0x5A, 0x7E, 0x89, 0xF6, 0x4C,
        0x89, 0x29, 0xA4, 0x0D, 0xBF, 0x0A, 0x5A, 0x55,
        0xC2, 0xCE, 0x00, 0x2B, 0x06, 0xBA, 0xB6, 0x2F
    };
    static const unsigned char wrapped[] = {
        0xFB, 0xF3, 0x9D, 0x10, 0xE8, 0x00, 0xAF, 0x70,
        0xD6, 0x22, 0xD1, 0x67, 0xA5, 0x64, 0x2E, 0x29,
        0x52, 0x5A, 0x29, 0x5C, 0xB9, 0xF2, 0x8F, 0x96,
        0xF2, 0x8B, 0x0E, 0xFA, 0xA7, 0xD3, 0xA2, 0xBE,
        0xE1, 0x49, 0xB0, 0x11, 0x78, 0xC2, 0xDF, 0xD5,
        0x4C, 0x93, 0x36, 0x57
    };
    unsigned char buf[44], key[32];
    gost_ctx ctx;
    int ret = 0, bit, accepted = 0;

    gost_init(&ctx, &Gost28147_TC26ParamSetZ);
    if (!keyWrapCryptoPro(&ctx, kek, ukm, pms, buf)) {
        printf("keyWrapCryptoPro FAILED\n");
        ret = 1;
    }
    ret |= expect_eq("RFC 9189 A.2.2 key wrap", buf, wrapped, sizeof(wrapped));

    memset(key, 0, sizeof(key));
    if (!keyUnwrapCryptoPro(&ctx, kek, wrapped, key)) {
        printf("keyUnwrapCryptoPro FAILED\n");
        ret = 1;
    }
    ret |= expect_eq("RFC 9189 A.2.2 key unwrap", key, pms, sizeof(pms));

    /* a change of any bit must be detected */
    for (bit = 0; bit < 8 * (int)sizeof(wrapped); bit++) {
        memcpy(buf, wrapped, sizeof(wrapped));
        buf[bit / 8] ^= 1 << (bit % 8);
        if (keyUnwrapCryptoPro(&ctx, kek, buf, key)) {
            printf("bit %d changed: accepted\n", bit);
            accepted++;
        }
    }
    printf("Unwrap of a changed key: %s\n", accepted ? "FAILED" : "ok");
    gost_destroy(&ctx);

    return ret | (accepted != 0);
}

/*
 * RFC 7836 B.11: the key is encrypted and its MAC computed with KEK_e(seed),
 * which is the result of the KDF and not of the CryptoPro diversification
 */
static int test_rfc7836_wrap(void)
{
    static const unsigned char kek[] = {
        0xA1, 0xAA, 0x5F, 0x7D, 0xE4, 0x02, 0xD7, 0xB3,
        0xD3, 0x23, 0xF2, 0x99, 0x1C, 0x8D, 0x45, 0x34,
        0x01, 0x31, 0x37, 0x01, 0x0A, 0x83, 0x75, 0x4F,
        0xD0, 0xAF, 0x6D, 0x7C, 0xD4, 0x92, 0x2E, 0xD9
    };
    static const unsigned char seed[] = {
        0xAF, 0x21, 0x43, 0x41, 0x45, 0x65, 0x63, 0x78
    };
    static const unsigned char key[] = {
        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
        0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F
    };
    static const unsigned char cek_enc[] = {
        0xD1, 0x55, 0x47, 0xF8, 0xEE, 0x85, 0x12, 0x1B,
        0xC8, 0x7D, 0x4B, 0x10, 0x27, 0xD2, 0x60, 0x27,
        0xEC, 0xC0, 0x71, 0xBB, 0xA6, 0xE7, 0x2F, 0x3F,
        0xEC, 0x6F, 0x62, 0x0F, 0x56, 0x83, 0x4C, 0x5A
    };
    static const unsigned char cek_mac[] = {
        0xBE, 0x33, 0xF0, 0x52
    };
    unsigned char enc[32], dec[32], mac[4];
    gost_ctx ctx;
    int ret = 0;

    gost_init(&ctx, &Gost28147_TC26ParamSetZ);
    if (!gost_key(&ctx, kek)) {
        printf("RFC 7836 B.11: no key mask: FAILED\n");
        gost_destroy(&ctx);
        return 1;
    }
    gost_enc(&ctx, key, enc, 4);
    gost_mac_iv(&ctx, 32, seed, key, 32, mac);
    ret |= expect_eq("RFC 7836 B.11 CEK_ENC", enc, cek_enc, sizeof(cek_enc));
    ret |= expect_eq("RFC 7836 B.11 CEK_MAC", mac, cek_mac, sizeof(cek_mac));
    gost_dec(&ctx, cek_enc, dec, 4);
    ret |= expect_eq("RFC 7836 B.11 unwrapped key", dec, key, sizeof(key));
    gost_destroy(&ctx);

    return ret;
}

int main(void)
{
    int ret = 0;

    ret |= test_cryptopro_wrap();
    ret |= test_rfc7836_wrap();

    printf(ret ? "Some tests FAILED!\n" : "All tests passed!\n");
    return ret;
}
