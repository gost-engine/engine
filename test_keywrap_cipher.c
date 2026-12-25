/*
 * The key wraps of RFC 4357 6.1 (id-Gost28147-89-None-KeyWrap) and 6.3
 * (id-Gost28147-89-CryptoPro-KeyWrap) as ciphers, with the engine or with
 * the provider.
 *
 * The vectors come from the CMS examples of RFC 4490: 9.2 (key agreement)
 * wraps its CEK with None-KeyWrap, 9.3 (key transport) with CryptoPro-KeyWrap,
 * both with the S-box CryptoPro-A. The KEK is VKO GOST R 34.10-2001 of the
 * key of the recipient (RFC 4490 9.1) and of the key of the sender with the
 * UKM of the message; the MAC of the wrapped key checks it.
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
#include <openssl/asn1.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>

#define cRED    "\033[1;31m"
#define cGREEN  "\033[1;32m"
#define cNORM   "\033[m"

struct test {
    const char *name;
    unsigned char kek[32];
    unsigned char ukm[8];
    unsigned char cek[32];
    unsigned char wrapped[36];  /* the encrypted CEK and its MAC */
};

static const struct test tests[] = {
    {
        "id-Gost28147-89-None-KeyWrap",   /* RFC 4490 9.2 */
        {
            0x97, 0x93, 0x4e, 0x03, 0xe1, 0xa5, 0x93, 0xd2,
            0xae, 0x57, 0x28, 0x70, 0xe7, 0x68, 0x66, 0xd3,
            0xd8, 0x62, 0x2a, 0x6e, 0xf8, 0x09, 0xeb, 0x0c,
            0xfe, 0x48, 0x5d, 0xfc, 0x27, 0x8f, 0xb9, 0xda
        },
        { 0x2f, 0xf0, 0xf6, 0xd1, 0x86, 0x4b, 0x32, 0x8a },
        {
            0xa5, 0x79, 0xfb, 0x2b, 0xfc, 0x66, 0x9d, 0x41,
            0xa3, 0xcb, 0xe2, 0x6c, 0xcd, 0xbe, 0x74, 0x9c,
            0x8f, 0xd1, 0x5d, 0xe3, 0x1f, 0x74, 0xf2, 0x8c,
            0x45, 0x3d, 0x68, 0x3a, 0xb8, 0xf0, 0x6e, 0x35
        },
        {
            0x16, 0xa3, 0x1c, 0xe7, 0xce, 0x4e, 0xe9, 0x0d,
            0xf1, 0xec, 0x74, 0x69, 0x04, 0x68, 0x1e, 0xc7,
            0x9f, 0x3a, 0xed, 0xb8, 0x3b, 0x1f, 0x1d, 0x4a,
            0x7e, 0xf9, 0xa5, 0xd9, 0xcb, 0x19, 0xd5, 0xe8,
            0x93, 0xfd, 0x86, 0x7e
        }
    },
    {
        "id-Gost28147-89-CryptoPro-KeyWrap",  /* RFC 4490 9.3 */
        {
            0xf9, 0x3c, 0x14, 0xda, 0x5c, 0xef, 0x67, 0xbe,
            0xdd, 0x6a, 0xe3, 0xa0, 0x0e, 0xe7, 0x8e, 0x96,
            0xff, 0x45, 0x8d, 0x4c, 0xce, 0x88, 0x5b, 0x74,
            0x54, 0x50, 0xe7, 0x54, 0x63, 0x0d, 0x6f, 0x57
        },
        { 0x97, 0x95, 0xe3, 0x2c, 0x2b, 0xad, 0x2b, 0x0c },
        {
            0x7b, 0x55, 0xd0, 0xdf, 0x8e, 0x70, 0x9b, 0x26,
            0xac, 0xb1, 0x58, 0x07, 0xa6, 0x37, 0x9a, 0xd8,
            0x66, 0x13, 0x9e, 0x23, 0x2c, 0x37, 0xa6, 0xeb,
            0x67, 0xbe, 0x5a, 0xff, 0x12, 0x0a, 0x08, 0x27
        },
        {
            0x6a, 0x2f, 0xa8, 0x21, 0x06, 0x95, 0x68, 0x9f,
            0x9f, 0xe4, 0x47, 0xaa, 0x9e, 0xcb, 0x61, 0x15,
            0x2b, 0x7e, 0x41, 0x60, 0xbc, 0x5d, 0x8d, 0xfb,
            0xf5, 0x3d, 0x28, 0x1b, 0x18, 0x9a, 0xf9, 0x75,
            0x36, 0x6d, 0x98, 0xb7
        }
    },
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
 * One update with all of |in|, then the final call. |params| (DER of
 * Gost28147-89-KeyWrapParameters) is given before the key; |iv| can be
 * NULL then. Returns the length of the output, -1 on an error.
 */
static int run(const EVP_CIPHER *ciph, const struct test *t, int enc,
               const unsigned char *params, long paramslen,
               const unsigned char *iv, const unsigned char *in, int inl,
               unsigned char *out)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    ASN1_TYPE *type = NULL;
    int len = 0, total, ret = -1;

    if (ctx == NULL)
        return -1;
    /* the legacy (engine) path needs this for a wrap cipher */
    EVP_CIPHER_CTX_set_flags(ctx, EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);
    if (params != NULL
        && (EVP_CipherInit_ex(ctx, ciph, NULL, NULL, NULL, enc) <= 0
            || (type = d2i_ASN1_TYPE(NULL, &params, paramslen)) == NULL
            || EVP_CIPHER_asn1_to_param(ctx, type) <= 0))
        goto end;
    if (EVP_CipherInit_ex(ctx, params != NULL ? NULL : ciph, NULL, t->kek, iv,
                          enc) <= 0
        || EVP_CipherUpdate(ctx, out, &len, in, inl) <= 0)
        goto end;
    total = len;
    if (EVP_CipherFinal_ex(ctx, out + total, &len) <= 0)
        goto end;
    ret = total + len;
 end:
    ASN1_TYPE_free(type);
    EVP_CIPHER_CTX_free(ctx);
    return ret;
}

/* SEQUENCE { OID of the S-box, OCTET STRING ukm OPTIONAL } */
static long make_params(unsigned char *buf, int nid, const unsigned char *ukm)
{
    const ASN1_OBJECT *obj = OBJ_nid2obj(nid);
    int olen = (int)OBJ_length(obj);
    long len = 2 + olen + (ukm != NULL ? 10 : 0);

    buf[0] = 0x30;
    buf[1] = (unsigned char)len;
    buf[2] = 0x06;
    buf[3] = (unsigned char)olen;
    memcpy(buf + 4, OBJ_get0_data(obj), olen);
    if (ukm != NULL) {
        buf[4 + olen] = 0x04;
        buf[5 + olen] = 8;
        memcpy(buf + 6 + olen, ukm, 8);
    }
    return len + 2;
}

static void test_cipher(const struct test *t)
{
    EVP_CIPHER *fetched = NULL;
    const EVP_CIPHER *ciph = EVP_get_cipherbyname(t->name);
    EVP_CIPHER_CTX *ctx;
    ASN1_TYPE *type, *got;
    unsigned char out[64], bad[64], der[64], params[64], wrapped_b[36];
    const unsigned char *p;
    int len = 0, i;
    long plen;

    if (ciph == NULL)
        ciph = fetched = EVP_CIPHER_fetch(NULL, t->name, NULL);
    check(ciph != NULL, t->name, "the cipher is there");
    if (ciph == NULL)
        return;

    check(EVP_CIPHER_get_key_length(ciph) == 32
          && EVP_CIPHER_get_iv_length(ciph) == 8
          && EVP_CIPHER_get_mode(ciph) == EVP_CIPH_WRAP_MODE,
          t->name, "key 32, IV (the UKM) 8, wrap mode");

    memset(out, 0, sizeof(out));
    len = run(ciph, t, 1, NULL, 0, t->ukm, t->cek, 32, out);
    check(len == 36 && memcmp(out, t->wrapped, 36) == 0, t->name,
          "wraps the key of RFC 4490");
    memset(out, 0, sizeof(out));
    len = run(ciph, t, 0, NULL, 0, t->ukm, t->wrapped, 36, out);
    check(len == 32 && memcmp(out, t->cek, 32) == 0, t->name,
          "unwraps the key of RFC 4490");

    /* Gost28147-89-EncryptedKey, as CMS gives it */
    der[0] = 0x30; der[1] = 40; der[2] = 0x04; der[3] = 32;
    memcpy(der + 4, t->wrapped, 32);
    der[36] = 0x04; der[37] = 4;
    memcpy(der + 38, t->wrapped + 32, 4);
    memset(out, 0, sizeof(out));
    len = run(ciph, t, 0, NULL, 0, t->ukm, der, 42, out);
    check(len == 32 && memcmp(out, t->cek, 32) == 0, t->name,
          "unwraps Gost28147-89-EncryptedKey");

    /* A changed byte of the key, of its MAC, or another UKM */
    memcpy(bad, t->wrapped, 36);
    bad[5] ^= 1;
    memset(out, 0, sizeof(out));
    check(run(ciph, t, 0, NULL, 0, t->ukm, bad, 36, out) < 0, t->name,
          "rejects a changed key");
    for (i = 0; i < 32 && out[i] == 0; i++)
        ;
    check(i == 32, t->name, "gives no key when the MAC is wrong");
    memcpy(bad, t->wrapped, 36);
    bad[35] ^= 0x80;
    check(run(ciph, t, 0, NULL, 0, t->ukm, bad, 36, out) < 0, t->name,
          "rejects a changed MAC");
    memcpy(bad, t->ukm, 8);
    bad[0] ^= 1;
    check(run(ciph, t, 0, NULL, 0, bad, t->wrapped, 36, out) < 0, t->name,
          "rejects another UKM");

    /* Wrong lengths */
    check(run(ciph, t, 1, NULL, 0, t->ukm, t->wrapped, 33, out) < 0, t->name,
          "wrapping rejects 33 bytes");
    memcpy(bad, t->wrapped, 36);
    bad[36] = 0;
    check(run(ciph, t, 0, NULL, 0, t->ukm, bad, 37, out) < 0, t->name,
          "unwrapping rejects 37 bytes");
    der[1] = 41;
    check(run(ciph, t, 0, NULL, 0, t->ukm, der, 42, out) < 0, t->name,
          "unwrapping rejects a broken SEQUENCE");

    /* The S-box and the UKM from Gost28147-89-KeyWrapParameters */
    plen = make_params(params, NID_id_Gost28147_89_CryptoPro_A_ParamSet,
                       t->ukm);
    memset(out, 0, sizeof(out));
    len = run(ciph, t, 1, params, plen, NULL, t->cek, 32, out);
    check(len == 36 && memcmp(out, t->wrapped, 36) == 0, t->name,
          "CryptoPro-A and the UKM from the parameters");
    plen = make_params(params, NID_id_Gost28147_89_CryptoPro_B_ParamSet,
                       NULL);
    len = run(ciph, t, 1, params, plen, t->ukm, t->cek, 32, wrapped_b);
    check(len == 36 && memcmp(wrapped_b, t->wrapped, 36) != 0, t->name,
          "CryptoPro-B wraps otherwise");
    memset(out, 0, sizeof(out));
    len = run(ciph, t, 0, params, plen, t->ukm, wrapped_b, 36, out);
    check(len == 32 && memcmp(out, t->cek, 32) == 0, t->name,
          "and unwraps with CryptoPro-B");
    check(run(ciph, t, 0, NULL, 0, t->ukm, wrapped_b, 36, out) < 0, t->name,
          "but not with CryptoPro-A");

    /* The parameters it gives: the S-box and the UKM */
    ctx = EVP_CIPHER_CTX_new();
    type = ASN1_TYPE_new();
    got = ASN1_TYPE_new();
    if (ctx != NULL && type != NULL && got != NULL) {
        ASN1_STRING *seq;

        EVP_CIPHER_CTX_set_flags(ctx, EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);
        plen = make_params(params, NID_id_Gost28147_89_CryptoPro_B_ParamSet,
                           t->ukm);
        p = params;
        check(EVP_CipherInit_ex(ctx, ciph, NULL, NULL, NULL, 1) > 0
              && d2i_ASN1_TYPE(&type, &p, plen) != NULL
              && EVP_CIPHER_asn1_to_param(ctx, type) > 0
              && EVP_CipherInit_ex(ctx, NULL, NULL, t->kek, NULL, 1) > 0
              && EVP_CIPHER_param_to_asn1(ctx, got) > 0
              && ASN1_TYPE_get(got) == V_ASN1_SEQUENCE
              && (seq = got->value.sequence) != NULL
              && ASN1_STRING_length(seq) == plen
              && memcmp(ASN1_STRING_get0_data(seq), params, plen) == 0,
              t->name, "gives back its parameters");
        /* the size of the output when there is no buffer (CMS asks so) */
        check(EVP_CipherInit_ex(ctx, NULL, NULL, t->kek, t->ukm, 1) > 0
              && EVP_CipherUpdate(ctx, NULL, &len, t->cek, 32) > 0
              && len == 36, t->name, "length of the output");
    }
    ASN1_TYPE_free(type);
    ASN1_TYPE_free(got);
    EVP_CIPHER_CTX_free(ctx);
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
