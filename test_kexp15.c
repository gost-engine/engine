/*
 * KExp15 and KImp15 (R 1323565.1.017-2018, B.1 and B.2) through the
 * ciphers magma-kexp15 and kuznyechik-kexp15, with the engine or with the
 * provider.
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
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>

#define cRED    "\033[1;31m"
#define cGREEN  "\033[1;32m"
#define cNORM   "\033[m"

/* The MAC key followed by the key of the cipher */
static const unsigned char keys[64] = {
    0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
    0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
    0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F,
    0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F,
    0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
};

static const unsigned char shared_key[32] = {
    0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
    0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10,
    0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF
};

static const unsigned char magma_iv[] = { 0x67, 0xBE, 0xD6, 0x54 };

static const unsigned char magma_export[40] = {
    0xCF, 0xD5, 0xA1, 0x2D, 0x5B, 0x81, 0xB6, 0xE1,
    0xE9, 0x9C, 0x91, 0x6D, 0x07, 0x90, 0x0C, 0x6A,
    0xC1, 0x27, 0x03, 0xFB, 0x3A, 0xBD, 0xED, 0x55,
    0x56, 0x7B, 0xF3, 0x74, 0x2C, 0x89, 0x9C, 0x75,
    0x5D, 0xAF, 0xE7, 0xB4, 0x2E, 0x3A, 0x8B, 0xD9
};

static const unsigned char kuznyechik_iv[] = {
    0x09, 0x09, 0x47, 0x2D, 0xD9, 0xF2, 0x6B, 0xE8
};

static const unsigned char kuznyechik_export[48] = {
    0xE3, 0x61, 0x84, 0xE8, 0x4E, 0x8D, 0x73, 0x6F,
    0xF3, 0x6C, 0xC2, 0xE5, 0xAE, 0x06, 0x5D, 0xC6,
    0x56, 0xB2, 0x3C, 0x20, 0xF5, 0x49, 0xB0, 0x2F,
    0xDF, 0xF8, 0x8E, 0x1F, 0x3F, 0x30, 0xD8, 0xC2,
    0x9A, 0x53, 0xF3, 0xCA, 0x55, 0x4D, 0xBA, 0xD8,
    0x0D, 0xE1, 0x52, 0xB9, 0xA4, 0x62, 0x5B, 0x32
};

static const struct test {
    const char *name;
    const unsigned char *iv;
    int ivlen;
    const unsigned char *exported;
    int explen;
} tests[] = {
    { SN_magma_kexp15, magma_iv, sizeof(magma_iv),
      magma_export, sizeof(magma_export) },
    { SN_kuznyechik_kexp15, kuznyechik_iv, sizeof(kuznyechik_iv),
      kuznyechik_export, sizeof(kuznyechik_export) },
};

static int failures;

static void check(int ok, const char *name, const char *what)
{
    printf("%s %s: %s\n", ok ? cGREEN "ok" cNORM : cRED "FAILED" cNORM,
           name, what);
    if (!ok) {
        ERR_print_errors_fp(stderr);
        failures++;
    }
    ERR_clear_error();
}

/*
 * Gives |in| in pieces of |piece| bytes (all of it if 0), then the final
 * call. Returns the length of the output, -1 on an error.
 */
static int run(const EVP_CIPHER *ciph, const struct test *t, int enc,
               const unsigned char *in, int inl, int piece,
               unsigned char *out)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int len = 0, total = 0, n, ret = -1;

    if (ctx == NULL)
        return -1;
    /* the legacy (engine) path needs this for a wrap cipher */
    EVP_CIPHER_CTX_set_flags(ctx, EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);
    if (EVP_CipherInit_ex(ctx, ciph, NULL, keys, t->iv, enc) <= 0)
        goto end;
    if (piece == 0)
        piece = inl;
    for (n = 0; n < inl; n += piece) {
        int l = inl - n < piece ? inl - n : piece;

        if (EVP_CipherUpdate(ctx, out + total, &len, in + n, l) <= 0)
            goto end;
        total += len;
    }
    if (EVP_CipherFinal_ex(ctx, out + total, &len) <= 0)
        goto end;
    ret = total + len;
 end:
    EVP_CIPHER_CTX_free(ctx);
    return ret;
}

static void test_cipher(const struct test *t)
{
    EVP_CIPHER *fetched = NULL;
    const EVP_CIPHER *ciph = EVP_get_cipherbyname(t->name);
    EVP_CIPHER_CTX *ctx;
    unsigned char out[64], bad[64];
    int len = 0, piece;

    if (ciph == NULL)
        ciph = fetched = EVP_CIPHER_fetch(NULL, t->name, NULL);
    check(ciph != NULL, t->name, "the cipher is there");
    if (ciph == NULL)
        return;

    check(EVP_CIPHER_get_key_length(ciph) == 64
          && EVP_CIPHER_get_iv_length(ciph) == t->ivlen
          && EVP_CIPHER_get_mode(ciph) == EVP_CIPH_WRAP_MODE,
          t->name, "key 64, IV half of the block, wrap mode");
    /* the tests below change and add a byte to a copy of the exported key */
    check(t->explen > 0 && t->explen < (int)sizeof(bad), t->name,
          "the exported key fits the buffers");
    if (t->explen <= 0 || t->explen >= (int)sizeof(bad)) {
        EVP_CIPHER_free(fetched);
        return;
    }

    for (piece = 0; piece <= 7; piece += 7) {
        const char *how = piece ? " (in pieces)" : "";
        char what[80];

        memset(out, 0, sizeof(out));
        len = run(ciph, t, 1, shared_key, sizeof(shared_key), piece, out);
        snprintf(what, sizeof(what), "KExp15 of the standard%s", how);
        check(len == t->explen && memcmp(out, t->exported, len) == 0,
              t->name, what);

        memset(out, 0, sizeof(out));
        len = run(ciph, t, 0, t->exported, t->explen, piece, out);
        snprintf(what, sizeof(what), "KImp15 of the standard%s", how);
        check(len == 32 && memcmp(out, shared_key, 32) == 0, t->name, what);
    }

    /* A changed byte of the key or of its MAC */
    memcpy(bad, t->exported, t->explen);
    bad[3] ^= 1;
    check(run(ciph, t, 0, bad, t->explen, 0, out) < 0, t->name,
          "KImp15 rejects a changed key");
    memcpy(bad, t->exported, t->explen);
    bad[t->explen - 1] ^= 0x80;
    check(run(ciph, t, 0, bad, t->explen, 0, out) < 0, t->name,
          "KImp15 rejects a changed MAC");

    /* Too much input */
    check(run(ciph, t, 1, t->exported, 33, 0, out) < 0, t->name,
          "KExp15 rejects 33 bytes");
    memcpy(bad, t->exported, t->explen);
    bad[t->explen] = 0;
    check(run(ciph, t, 0, bad, t->explen + 1, 0, out) < 0, t->name,
          "KImp15 rejects more than the key and its MAC");

    /* No input after the output is given */
    ctx = EVP_CIPHER_CTX_new();
    if (ctx != NULL) {
        EVP_CIPHER_CTX_set_flags(ctx, EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);
        check(EVP_CipherInit_ex(ctx, ciph, NULL, keys, t->iv, 1) > 0
              && EVP_CipherUpdate(ctx, out, &len, shared_key, 32) > 0
              && len == t->explen
              && EVP_CipherUpdate(ctx, out, &len, shared_key, 1) <= 0,
              t->name, "no more input after the output");
        /* the size of the output when there is no buffer (CMS asks so) */
        check(EVP_CipherInit_ex(ctx, ciph, NULL, keys, t->iv, 1) > 0
              && EVP_CipherUpdate(ctx, NULL, &len, shared_key, 32) > 0
              && len == t->explen, t->name, "length of the output");
        EVP_CIPHER_CTX_free(ctx);
    }
    EVP_CIPHER_free(fetched);
}

int main(void)
{
    size_t i;

    OPENSSL_add_all_algorithms_conf();
    for (i = 0; i < sizeof(tests) / sizeof(tests[0]); i++)
        test_cipher(&tests[i]);
    if (failures)
        printf(cRED "%d test(s) failed" cNORM "\n", failures);
    else
        printf(cGREEN "All tests passed" cNORM "\n");
    return failures != 0;
}
