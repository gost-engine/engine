/*
 * CTR-ACPKM-OMAC ciphers (kuznyechik-ctr-acpkm-omac, magma-ctr-acpkm-omac)
 * used through plain EVP: the engine used directly, neither configured nor
 * registered as default, and the provider loaded into a library context of
 * its own. Regression vectors (made by OpenSSL's CMAC with the earlier,
 * EVP-based MAC of these ciphers, the same with the upstream code; no
 * published vector covers these lengths), streaming, in-place, copy of the context, new key
 * and new message on the same context, wrong tag and no key. Also the
 * control examples of R 1323565.1.025-2019 (TC 26, GOST algorithms in CMS),
 * appendix A, that use these ciphers: A.9.1 through EVP in both modes, and
 * A.7.1 and A.7.4 through CMS with the engine, with one more message of
 * the A.7.4 kind that the CMS tests of this project have used.
 *
 * Arguments: the modes to test, "engine" and/or "provider", or "cms" and
 * the directory of the CMS examples (tcl_tests/tc26_cms), with the engine
 * configured.
 *
 * Contents licensed under the terms of the OpenSSL license
 * See https://www.openssl.org/source/license.html for details
 */
#if defined(_MSC_VER) && !defined(GOST_NO_APPLINK)
/* the program passes stdout to OpenSSL (ERR_print_errors_fp) */
# pragma warning(push, 3)
# include <openssl/applink.c>
# pragma warning(pop)
#endif
#include <openssl/asn1.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/pem.h>      /* before cms.h, for PEM_read_bio_CMS */
#include <openssl/cms.h>
#include <openssl/provider.h>
#ifndef OPENSSL_NO_ENGINE
# include <openssl/engine.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PT_MAX 300000

static int failures;

/* on a failure: report it and go to the cleanup at "err" */
#define CHECK(e) do {                                                   \
        if (!(e)) {                                                     \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #e);         \
            ERR_print_errors_fp(stdout);                                \
            failures++;                                                 \
            goto err;                                                   \
        }                                                               \
    } while (0)

static const unsigned char key[32] = {
    0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
    0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10,
    0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF
};

/* UKM = IV | kdf_seed: the last 16 bytes for Kuznyechik, 12 for Magma */
static const unsigned char ukm[16] = {
    0x12, 0x34, 0x56, 0x78, 0x90, 0xAB, 0xCE, 0xF0,
    0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18
};

/*
 * Regression vectors, not from a standard: the key and the IV are those of
 * the examples of GOST R 34.12-2015 and GOST R 34.13-2015, the kdf_seed and
 * the plaintext are arbitrary, ciphertexts and tags are the output of the
 * earlier implementation. Message lengths; plaintext byte i is i * 7 + 3.
 */
static const size_t lens[] = { 0, 1, 7, 8, 9, 15, 16, 17, 32, 67, PT_MAX };
#define NLENS (sizeof(lens) / sizeof(lens[0]))

/* ciphertexts of 67 bytes (shorter ones are prefixes) and tags */
static const unsigned char kz_ct[67] = {
    0x00, 0x4A, 0xAD, 0x16, 0x05, 0x87, 0xA4, 0xA6, 0x8C, 0x96, 0x0B, 0xFF,
    0xC4, 0xDE, 0x6F, 0x76, 0xF7, 0x2F, 0xD4, 0xC1, 0xBC, 0x0F, 0xF9, 0xCC,
    0x4D, 0x5D, 0x05, 0xEC, 0x74, 0x7E, 0xF5, 0x44, 0x02, 0x05, 0x62, 0x08,
    0x30, 0x7C, 0x06, 0x27, 0xD4, 0x07, 0x9E, 0x67, 0xCA, 0xA4, 0xB5, 0x45,
    0xAA, 0x72, 0x83, 0x01, 0x80, 0x91, 0xDE, 0x7C, 0xA2, 0x3C, 0xC1, 0xA6,
    0xD6, 0x4C, 0x97, 0x98, 0x2F, 0xDB, 0xB5
};

static const unsigned char kz_tags[][16] = {
    { 0xC3, 0x4D, 0x88, 0x26, 0xAA, 0x6D, 0x82, 0xDC, 0xC3, 0xDF, 0x16, 0xD6, 0x63, 0x7C, 0x39, 0x87 } /* 0 */,
    { 0xBD, 0x8B, 0xC6, 0x7A, 0xC6, 0x39, 0x35, 0x16, 0xAE, 0x48, 0x19, 0xE9, 0xE3, 0x39, 0x38, 0x91 } /* 1 */,
    { 0xA3, 0xD2, 0xDC, 0xA1, 0x0F, 0x9D, 0xE6, 0xC1, 0x17, 0xAE, 0x0C, 0x42, 0x39, 0xBD, 0x99, 0x1E } /* 7 */,
    { 0x75, 0x8D, 0x40, 0xD2, 0xA7, 0x4A, 0xE9, 0x6F, 0x30, 0xC2, 0x79, 0x22, 0x0A, 0xE2, 0x88, 0xCD } /* 8 */,
    { 0xFE, 0x37, 0xF7, 0x22, 0x9E, 0xFB, 0x02, 0xA4, 0xA1, 0x20, 0x2B, 0x41, 0x01, 0x2D, 0x47, 0x1A } /* 9 */,
    { 0xDC, 0x09, 0x6B, 0xDF, 0x32, 0x97, 0x4C, 0x29, 0x49, 0x81, 0xC9, 0xCE, 0xA1, 0x6F, 0x00, 0xAF } /* 15 */,
    { 0x03, 0xB6, 0xBA, 0x22, 0x4A, 0xD9, 0xE2, 0xC3, 0x14, 0x89, 0x61, 0x01, 0x2A, 0x2D, 0x25, 0x9F } /* 16 */,
    { 0xBA, 0xD7, 0xB8, 0xED, 0x63, 0x32, 0x2C, 0x8F, 0x3E, 0xC6, 0x5E, 0xA8, 0x87, 0x43, 0x46, 0xE2 } /* 17 */,
    { 0x78, 0x06, 0xD6, 0x60, 0xB8, 0x26, 0xFA, 0xC2, 0x2F, 0xF9, 0x22, 0x7C, 0x71, 0xE1, 0x7F, 0xED } /* 32 */,
    { 0x72, 0x87, 0xAE, 0x6F, 0x08, 0xDA, 0x4E, 0x8D, 0x2E, 0x6D, 0x83, 0xAA, 0xB4, 0x47, 0xDD, 0x33 } /* 67 */,
    { 0x42, 0x93, 0x56, 0xA3, 0xD7, 0xDA, 0x2E, 0xCA, 0x37, 0x66, 0x3F, 0x7F, 0x2C, 0x89, 0x0E, 0xA7 } /* 300000 */
};

static const unsigned char mg_ct[67] = {
    0x84, 0x57, 0xB7, 0x26, 0x1A, 0x9B, 0xFA, 0x3D, 0xD2, 0x68, 0xAC, 0x6F,
    0xF4, 0x4B, 0x5B, 0xB5, 0xA3, 0x34, 0x05, 0xD5, 0x12, 0x8C, 0x1D, 0xFD,
    0x49, 0x0F, 0x1B, 0x6D, 0xCF, 0x91, 0xC8, 0x05, 0xE0, 0x54, 0x12, 0x1E,
    0x06, 0x5A, 0x5F, 0xCF, 0x59, 0xDA, 0x2F, 0x31, 0x7B, 0x51, 0x78, 0x43,
    0xA5, 0xAA, 0x95, 0x51, 0x90, 0xFF, 0x0A, 0x1B, 0xDF, 0x6A, 0xE2, 0x2B,
    0x32, 0xFF, 0xF7, 0xDA, 0xE2, 0x36, 0x19
};

static const unsigned char mg_tags[][8] = {
    { 0x7F, 0x7B, 0xCE, 0xED, 0xB7, 0x53, 0x04, 0x48 } /* 0 */,
    { 0xC6, 0x04, 0x63, 0x6C, 0x7D, 0xFA, 0xEE, 0x4B } /* 1 */,
    { 0x2A, 0xB2, 0x8C, 0xFF, 0xF4, 0xE3, 0x82, 0x4A } /* 7 */,
    { 0x6C, 0xB7, 0x0E, 0x8E, 0xEA, 0x28, 0x7F, 0x96 } /* 8 */,
    { 0x7F, 0x4B, 0x29, 0x6F, 0x31, 0xB5, 0xC9, 0x16 } /* 9 */,
    { 0x84, 0xAD, 0xBD, 0x02, 0x21, 0xDC, 0x31, 0x71 } /* 15 */,
    { 0x20, 0x0B, 0x5E, 0xD1, 0xA9, 0x7E, 0xDA, 0x73 } /* 16 */,
    { 0xE4, 0xD8, 0x11, 0xDC, 0xF7, 0xA6, 0x0C, 0x23 } /* 17 */,
    { 0x1C, 0x82, 0x33, 0xC0, 0xBE, 0xDA, 0xF3, 0x57 } /* 32 */,
    { 0xE5, 0xB3, 0x0F, 0xF9, 0x6B, 0x48, 0xAA, 0x8C } /* 67 */,
    { 0x0D, 0xD0, 0xA5, 0x68, 0xD7, 0xCA, 0x4F, 0x54 } /* 300000 */
};

typedef struct {
    const char *name;
    size_t ukm_len, iv_len, tag_len;
    const unsigned char *ct;
    const unsigned char *tags;      /* NLENS tags of tag_len bytes */
} omac_kat;

static const omac_kat kats[] = {
    { "kuznyechik-ctr-acpkm-omac", 16, 8, 16, kz_ct, kz_tags[0] },
    { "magma-ctr-acpkm-omac", 12, 4, 8, mg_ct, mg_tags[0] },
};

/* irregular update sizes, used in turn */
static const size_t chunks[] = { 1, 15, 17, 4095, 8, 65536, 3, 16, 100000 };

static unsigned char *pt, *buf, *buf2;

typedef struct {
    const char *mode;
    const EVP_CIPHER *cipher;
    ENGINE *impl;
} source;

static const unsigned char *kat_tag(const omac_kat *k, size_t i)
{
    return k->tags + i * k->tag_len;
}

/* IV and kdf_seed from a UKM, as from AlgorithmIdentifier parameters */
static int set_params(EVP_CIPHER_CTX *ctx, const unsigned char *u, size_t len)
{
    unsigned char der[4 + 16];
    const unsigned char *p = der;
    ASN1_TYPE *t;
    int ret;

    der[0] = 0x30;
    der[1] = (unsigned char)(2 + len);
    der[2] = 0x04;
    der[3] = (unsigned char)len;
    memcpy(der + 4, u, len);
    t = d2i_ASN1_TYPE(NULL, &p, (long)(4 + len));
    ret = t != NULL && EVP_CIPHER_asn1_to_param(ctx, t) > 0;
    ASN1_TYPE_free(t);
    return ret;
}

static int set_ukm(EVP_CIPHER_CTX *ctx, const omac_kat *k)
{
    return set_params(ctx, ukm + sizeof(ukm) - k->ukm_len, k->ukm_len);
}

static int start(EVP_CIPHER_CTX *ctx, const source *s, const omac_kat *k,
                 int enc)
{
    return EVP_CipherInit_ex(ctx, s->cipher, s->impl, NULL, NULL, enc)
        && set_ukm(ctx, k)
        && EVP_CipherInit_ex(ctx, NULL, NULL, key, NULL, enc);
}

/* in and out may be the same; chunked when step is set */
static int run(EVP_CIPHER_CTX *ctx, unsigned char *out,
               const unsigned char *in, size_t len, int step)
{
    size_t done = 0, i = 0;
    int ol;

    while (done < len) {
        size_t n = step ? chunks[i++ % (sizeof(chunks) / sizeof(chunks[0]))]
                        : len;

        if (n > len - done)
            n = len - done;
        if (!EVP_CipherUpdate(ctx, out + done, &ol, in + done, (int)n)
            || ol != (int)n)
            return 0;
        done += n;
    }
    return 1;
}

static int finish(EVP_CIPHER_CTX *ctx, int enc, const omac_kat *k,
                  unsigned char *tag)
{
    unsigned char dummy[16];
    int ol = -1;

    if (!enc && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG,
                                    (int)k->tag_len, tag) <= 0)
        return 0;
    if (!EVP_CipherFinal_ex(ctx, dummy, &ol) || ol != 0)
        return 0;
    return !enc || EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG,
                                       (int)k->tag_len, tag) > 0;
}

static int test_kat(const source *s, const omac_kat *k)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int ret = 0;
    unsigned char tag[16];
    size_t i;
    int step;

    CHECK(ctx != NULL);
    for (step = 0; step < 2; step++)
        for (i = 0; i < NLENS; i++) {
            size_t n = lens[i];

            CHECK(start(ctx, s, k, 1));
            CHECK(run(ctx, buf, pt, n, step));
            CHECK(finish(ctx, 1, k, tag));
            CHECK(memcmp(buf, k->ct, n < 67 ? n : 67) == 0);
            CHECK(memcmp(tag, kat_tag(k, i), k->tag_len) == 0);

            CHECK(start(ctx, s, k, 0));
            CHECK(run(ctx, buf2, buf, n, step));
            memcpy(tag, kat_tag(k, i), k->tag_len);
            CHECK(finish(ctx, 0, k, tag));
            CHECK(memcmp(buf2, pt, n) == 0);
        }
    ret = 1;
err:
    EVP_CIPHER_CTX_free(ctx);
    return ret;
}

static int test_in_place(const source *s, const omac_kat *k)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int ret = 0;
    unsigned char tag[16];

    CHECK(ctx != NULL);
    memcpy(buf, pt, PT_MAX);
    CHECK(start(ctx, s, k, 1));
    CHECK(run(ctx, buf, buf, PT_MAX, 1));
    CHECK(finish(ctx, 1, k, tag));
    CHECK(memcmp(tag, kat_tag(k, NLENS - 1), k->tag_len) == 0);
    CHECK(start(ctx, s, k, 0));
    CHECK(run(ctx, buf, buf, PT_MAX, 1));
    CHECK(finish(ctx, 0, k, tag));
    CHECK(memcmp(buf, pt, PT_MAX) == 0);
    ret = 1;
err:
    EVP_CIPHER_CTX_free(ctx);
    return ret;
}

/* a copy made in the middle of a message finishes it on its own */
static int test_copy(const source *s, const omac_kat *k)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new(), *ctx2 = EVP_CIPHER_CTX_new();
    unsigned char tag[16], tag2[16];
    const size_t half = 100003;
    int ret = 0;

    CHECK(ctx != NULL && ctx2 != NULL);
    CHECK(start(ctx, s, k, 1));
    CHECK(run(ctx, buf, pt, half, 1));
    CHECK(EVP_CIPHER_CTX_copy(ctx2, ctx));
    CHECK(run(ctx, buf + half, pt + half, PT_MAX - half, 1));
    CHECK(run(ctx2, buf2 + half, pt + half, PT_MAX - half, 0));
    /* the original is freed first: the copy keeps no reference to it */
    CHECK(finish(ctx, 1, k, tag));
    EVP_CIPHER_CTX_free(ctx);
    ctx = NULL;
    CHECK(finish(ctx2, 1, k, tag2));
    CHECK(memcmp(tag, kat_tag(k, NLENS - 1), k->tag_len) == 0);
    CHECK(memcmp(tag2, tag, k->tag_len) == 0);
    CHECK(memcmp(buf2 + half, buf + half, PT_MAX - half) == 0);
    ret = 1;
err:
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_CTX_free(ctx2);
    return ret;
}

/* new keys and new messages on one context: same answers, nothing leaks */
static int test_reinit(const source *s, const omac_kat *k)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int ret = 0;
    unsigned char tag[16], iv[8];
    int r;

    CHECK(ctx != NULL);
    memcpy(iv, ukm + sizeof(ukm) - k->ukm_len, k->iv_len);
    CHECK(start(ctx, s, k, 1));
    for (r = 0; r < 6; r++) {
        /* every other message with the same key set again */
        if (r % 2 == 0)
            CHECK(EVP_EncryptInit_ex(ctx, NULL, NULL, key, NULL));
        CHECK(run(ctx, buf, pt, 67, 0));
        CHECK(finish(ctx, 1, k, tag));
        CHECK(memcmp(buf, k->ct, 67) == 0);
        CHECK(memcmp(tag, kat_tag(k, NLENS - 2), k->tag_len) == 0);
        /* a new message: the IV again, without the key */
        CHECK(EVP_EncryptInit_ex(ctx, NULL, NULL, NULL, iv));
    }
    ret = 1;
err:
    EVP_CIPHER_CTX_free(ctx);
    return ret;
}

static int test_bad_tag(const source *s, const omac_kat *k)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int ret = 0;
    unsigned char tag[16], dummy[16];
    int ol;

    CHECK(ctx != NULL);
    /* a changed tag */
    CHECK(start(ctx, s, k, 0));
    CHECK(run(ctx, buf2, k->ct, 67, 0));
    memcpy(tag, kat_tag(k, NLENS - 2), k->tag_len);
    tag[k->tag_len - 1] ^= 1;
    CHECK(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, (int)k->tag_len,
                              tag) > 0);
    CHECK(!EVP_DecryptFinal_ex(ctx, dummy, &ol));
    ERR_clear_error();
    /* a changed ciphertext */
    memcpy(buf, k->ct, 67);
    buf[30] ^= 0x80;
    CHECK(start(ctx, s, k, 0));
    CHECK(run(ctx, buf2, buf, 67, 0));
    memcpy(tag, kat_tag(k, NLENS - 2), k->tag_len);
    CHECK(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, (int)k->tag_len,
                              tag) > 0);
    CHECK(!EVP_DecryptFinal_ex(ctx, dummy, &ol));
    ERR_clear_error();
    ret = 1;
err:
    EVP_CIPHER_CTX_free(ctx);
    return ret;
}

/* data or the final call before a key is set: an error, not a crash */
static int test_no_key(const source *s, const omac_kat *k)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int ret = 0;
    unsigned char dummy[16];
    int ol;

    (void)k;
    CHECK(ctx != NULL);
    CHECK(EVP_EncryptInit_ex(ctx, s->cipher, s->impl, NULL, NULL));
    CHECK(!EVP_EncryptUpdate(ctx, buf, &ol, pt, 16));
    CHECK(!EVP_EncryptFinal_ex(ctx, dummy, &ol));
    ERR_clear_error();
    ret = 1;
err:
    EVP_CIPHER_CTX_free(ctx);
    return ret;
}

/*
 * R 1323565.1.025-2019, A.9.1 "encrypted data" for Magma: the content is
 * encrypted with magma-ctr-acpkm-omac and the key given in A.9. The cipher
 * takes that key with its bytes in reverse of the printed order (as for
 * A.9.2, Kuznyechik without the MAC); the printed key also ends with a
 * stray "16" after its 32 bytes. UKM, ciphertext and the content-mac
 * attribute (the encrypted tag) are those of the example's EncryptedData.
 */
static const unsigned char a91_key_printed[32] = {
    0x8F, 0x5E, 0xEF, 0x88, 0x14, 0xD2, 0x28, 0xFB,
    0x2B, 0xBC, 0x56, 0x12, 0x32, 0x37, 0x30, 0xCF,
    0xA3, 0x3D, 0xB7, 0x26, 0x3C, 0xC2, 0xC0, 0xA0,
    0x1A, 0x6C, 0x69, 0x53, 0xF3, 0x3D, 0x61, 0xD5
};
static const unsigned char a91_ukm[12] = {
    0xBA, 0x77, 0x0E, 0xBB, 0x7B, 0x98, 0x3D, 0xB2, 0x37, 0xD2, 0xF1, 0x42
};
static const unsigned char a91_ct[47] = {
    0x4D, 0xB3, 0x0B, 0x38, 0x47, 0x4F, 0x72, 0x2E, 0x9E, 0xA3, 0x52, 0xD6,
    0x9D, 0x9D, 0xC5, 0x94, 0x3D, 0x91, 0xA6, 0x08, 0x6A, 0x4F, 0x2A, 0x75,
    0xC6, 0x80, 0xD1, 0xEF, 0x12, 0x65, 0x00, 0xAE, 0x02, 0x89, 0xBE, 0xEE,
    0x05, 0x3C, 0x7B, 0x4B, 0x90, 0x7B, 0x8B, 0x79, 0x05, 0xD9, 0x83
};
static const unsigned char a91_tag[8] = {
    0xC2, 0x6D, 0x0A, 0x07, 0xEB, 0x7D, 0xA8, 0x18
};
/* "Kontrolnyj primer dlya struktury EncryptedData." in CP1251 */
static const unsigned char a91_pt[47] = {
    0xCA, 0xEE, 0xED, 0xF2, 0xF0, 0xEE, 0xEB, 0xFC, 0xED, 0xFB, 0xE9, 0x20,
    0xEF, 0xF0, 0xE8, 0xEC, 0xE5, 0xF0, 0x20, 0xE4, 0xEB, 0xFF, 0x20, 0xF1,
    0xF2, 0xF0, 0xF3, 0xEA, 0xF2, 0xF3, 0xF0, 0xFB, 0x20, 0x45, 0x6E, 0x63,
    0x72, 0x79, 0x70, 0x74, 0x65, 0x64, 0x44, 0x61, 0x74, 0x61, 0x2E
};

static int a91_start(EVP_CIPHER_CTX *ctx, const source *s, int enc)
{
    unsigned char k[32];
    size_t i;
    int ret;

    for (i = 0; i < sizeof(k); i++)
        k[i] = a91_key_printed[sizeof(k) - 1 - i];
    ret = EVP_CipherInit_ex(ctx, s->cipher, s->impl, NULL, NULL, enc)
        && set_params(ctx, a91_ukm, sizeof(a91_ukm))
        && EVP_CipherInit_ex(ctx, NULL, NULL, k, NULL, enc);
    OPENSSL_cleanse(k, sizeof(k));
    return ret;
}

static int test_a91(const source *s)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int ret = 0;
    unsigned char out[47], tag[8], dummy[16];
    int ol, fl;

    CHECK(ctx != NULL);
    /* decryption verifies the tag of the example */
    CHECK(a91_start(ctx, s, 0));
    CHECK(EVP_DecryptUpdate(ctx, out, &ol, a91_ct, sizeof(a91_ct))
          && ol == (int)sizeof(a91_ct));
    memcpy(tag, a91_tag, sizeof(tag));
    CHECK(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, sizeof(tag),
                              tag) > 0);
    CHECK(EVP_DecryptFinal_ex(ctx, dummy, &fl));
    CHECK(memcmp(out, a91_pt, sizeof(a91_pt)) == 0);
    /* encryption gives its ciphertext and tag */
    CHECK(a91_start(ctx, s, 1));
    CHECK(EVP_EncryptUpdate(ctx, out, &ol, a91_pt, sizeof(a91_pt))
          && ol == (int)sizeof(a91_pt));
    CHECK(EVP_EncryptFinal_ex(ctx, dummy, &fl));
    CHECK(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, sizeof(tag),
                              tag) > 0);
    CHECK(memcmp(out, a91_ct, sizeof(a91_ct)) == 0);
    CHECK(memcmp(tag, a91_tag, sizeof(a91_tag)) == 0);
    /* a changed tag is rejected */
    CHECK(a91_start(ctx, s, 0));
    CHECK(EVP_DecryptUpdate(ctx, out, &ol, a91_ct, sizeof(a91_ct)));
    memcpy(tag, a91_tag, sizeof(tag));
    tag[0] ^= 0x01;
    CHECK(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, sizeof(tag),
                              tag) > 0);
    CHECK(!EVP_DecryptFinal_ex(ctx, dummy, &fl));
    ERR_clear_error();
    ret = 1;
err:
    EVP_CIPHER_CTX_free(ctx);
    return ret;
}

static void test_source(const source *s, const omac_kat *k)
{
    static const struct {
        const char *name;
        int (*fn)(const source *, const omac_kat *);
    } tests[] = {
        { "regression vectors", test_kat },
        { "in place", test_in_place },
        { "context copy", test_copy },
        { "new key, new message", test_reinit },
        { "wrong tag", test_bad_tag },
        { "no key", test_no_key },
    };
    size_t i;

    for (i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        int before = failures;

        tests[i].fn(s, k);
        printf("  %-8s %-26s %-22s %s\n", s->mode, k->name, tests[i].name,
               failures == before ? "ok" : "FAILED");
    }
    if (strcmp(k->name, "magma-ctr-acpkm-omac") == 0) {
        int before = failures;

        test_a91(s);
        printf("  %-8s %-26s %-22s %s\n", s->mode, k->name,
               "R 1323565.1.025 A.9.1", failures == before ? "ok" : "FAILED");
    }
}

static int test_engine(void)
{
#ifndef OPENSSL_NO_ENGINE
    ENGINE *e = ENGINE_by_id("gost");
    size_t i;

    if (e == NULL || !ENGINE_init(e)) {
        printf("FAIL: the gost engine is not available\n");
        ERR_print_errors_fp(stdout);
        ENGINE_free(e);
        return 0;
    }
    /* the case of the bug: no legacy digest for the MAC of the cipher */
    printf("  engine: kuznyechik-mac digest %sregistered\n",
           EVP_get_digestbyname("kuznyechik-mac") != NULL ? "" : "not ");
    for (i = 0; i < sizeof(kats) / sizeof(kats[0]); i++) {
        source s;

        s.mode = "engine";
        s.impl = e;
        s.cipher = ENGINE_get_cipher(e, OBJ_sn2nid(kats[i].name));
        if (s.cipher == NULL) {
            printf("FAIL: engine has no %s\n", kats[i].name);
            failures++;
            continue;
        }
        test_source(&s, &kats[i]);
    }
    ENGINE_finish(e);
    ENGINE_free(e);
    return 1;
#else
    printf("FAIL: OpenSSL is built without engines\n");
    return 0;
#endif
}

static int test_provider(void)
{
    OSSL_LIB_CTX *libctx = OSSL_LIB_CTX_new();
    OSSL_PROVIDER *prov = NULL;
    size_t i;

    if (libctx == NULL
        || (prov = OSSL_PROVIDER_load(libctx, "gostprov")) == NULL) {
        printf("FAIL: the gost provider is not available\n");
        ERR_print_errors_fp(stdout);
        OSSL_LIB_CTX_free(libctx);
        return 0;
    }
    for (i = 0; i < sizeof(kats) / sizeof(kats[0]); i++) {
        EVP_CIPHER *c = EVP_CIPHER_fetch(libctx, kats[i].name, NULL);
        source s;

        if (c == NULL) {
            printf("FAIL: provider has no %s\n", kats[i].name);
            ERR_print_errors_fp(stdout);
            failures++;
            continue;
        }
        s.mode = "provider";
        s.impl = NULL;
        s.cipher = c;
        test_source(&s, &kats[i]);
        EVP_CIPHER_free(c);
    }
    OSSL_PROVIDER_unload(prov);
    OSSL_LIB_CTX_free(libctx);
    return 1;
}

/* "Kontrolnyj primer dlya struktury EnvelopedData." in CP1251 */
static const unsigned char a7_pt[47] = {
    0xCA, 0xEE, 0xED, 0xF2, 0xF0, 0xEE, 0xEB, 0xFC, 0xED, 0xFB, 0xE9, 0x20,
    0xEF, 0xF0, 0xE8, 0xEC, 0xE5, 0xF0, 0x20, 0xE4, 0xEB, 0xFF, 0x20, 0xF1,
    0xF2, 0xF0, 0xF3, 0xEA, 0xF2, 0xF3, 0xF0, 0xFB, 0x20, 0x45, 0x6E, 0x76,
    0x65, 0x6C, 0x6F, 0x70, 0x65, 0x64, 0x44, 0x61, 0x74, 0x61, 0x2E
};

/*
 * content-mac attributes (encrypted tags) of A.7.1, A.7.4 and of the other
 * message of the A.7.4 kind (encrypted_keytrans_a241.pem: not the one of
 * the document, its UKM and tag differ)
 */
static const unsigned char a71_tag[16] = {
    0xB3, 0x5B, 0x7A, 0x0F, 0x72, 0x77, 0x58, 0x21,
    0x2F, 0xC6, 0xE9, 0xE7, 0x10, 0x4D, 0x79, 0x35
};
static const unsigned char a74_tag[8] = {
    0xCB, 0x23, 0xA9, 0x80, 0x17, 0xCC, 0x1F, 0x13
};
static const unsigned char a241_tag[8] = {
    0x55, 0x7F, 0xE8, 0xE1, 0x59, 0x59, 0xB4, 0x27
};

static void *read_pem(const char *dir, const char *name, int what)
{
    char path[1024];
    BIO *b;
    void *r = NULL;

    if (name == NULL)
        return NULL;
    snprintf(path, sizeof(path), "%s/%s", dir, name);
    if ((b = BIO_new_file(path, "r")) == NULL)
        return NULL;
    if (what == 0)
        r = PEM_read_bio_CMS(b, NULL, NULL, NULL);
    else if (what == 1)
        r = PEM_read_bio_PrivateKey(b, NULL, NULL, NULL);
    else
        r = PEM_read_bio_X509(b, NULL, NULL, NULL);
    BIO_free(b);
    return r;
}

/* the first byte of the tag in the DER of the message changed */
static CMS_ContentInfo *change_tag(CMS_ContentInfo *cms,
                                   const unsigned char *tag, size_t len)
{
    unsigned char *der = NULL;
    const unsigned char *p;
    CMS_ContentInfo *r = NULL;
    int n = i2d_CMS_ContentInfo(cms, &der), i;

    for (i = 0; i + (int)len <= n; i++)
        if (memcmp(der + i, tag, len) == 0) {
            der[i] ^= 0x01;
            p = der;
            r = d2i_CMS_ContentInfo(NULL, &p, n);
            break;
        }
    OPENSSL_free(der);
    CMS_ContentInfo_free(cms);
    return r;
}

/*
 * A CMS message decrypted as given (the text of the examples, which the
 * document does not print; the tag authenticates it), with a changed
 * ciphertext and with a changed tag (both rejected by the MAC).
 */
static int cms_example_one(const char *dir, const char *title,
                           const char *file, const char *recip,
                           const char *originator, const unsigned char *tag,
                           size_t tag_len, int change)
{
    CMS_ContentInfo *cms = read_pem(dir, file, 0);
    EVP_PKEY *pkey = read_pem(dir, "recipient512_key.pem", 1);
    X509 *rcert = read_pem(dir, recip, 2);
    X509 *ocert = read_pem(dir, originator, 2);
    BIO *out = BIO_new(BIO_s_mem());
    const unsigned char *text = NULL;
    long text_len = 0;
    int ok, ret = 0;

    CHECK(cms != NULL && pkey != NULL && out != NULL);
    CHECK(recip == NULL || rcert != NULL);
    CHECK(originator == NULL || ocert != NULL);
    if (change == 1) {
        ASN1_OCTET_STRING **ct = CMS_get0_content(cms);
        unsigned char c[64];
        int n;

        CHECK(ct != NULL && *ct != NULL);
        n = ASN1_STRING_length(*ct);
        CHECK(n > 10 && n <= (int)sizeof(c));
        memcpy(c, ASN1_STRING_get0_data(*ct), n);
        c[10] ^= 0x80;
        CHECK(ASN1_OCTET_STRING_set(*ct, c, n));
    } else if (change == 2) {
        CHECK((cms = change_tag(cms, tag, tag_len)) != NULL);
    }
    /* no random key on a failure to decrypt it, an error instead */
    ok = CMS_decrypt(cms, NULL, NULL, NULL, NULL, CMS_DEBUG_DECRYPT)
        && CMS_decrypt_set1_pkey_and_peer(cms, pkey, rcert, ocert)
        && CMS_decrypt(cms, NULL, NULL, NULL, out, CMS_DEBUG_DECRYPT);
    if (ok)
        text_len = BIO_get_mem_data(out, (char **)&text);
    printf("  cms      %-48s %s\n", change == 0 ? title
           : change == 1 ? "  changed ciphertext" : "  changed tag",
           change == 0 ? (ok && text_len == (long)sizeof(a7_pt)
                          && memcmp(text, a7_pt, sizeof(a7_pt)) == 0
                          ? "ok" : "FAILED")
                       : (ok ? "FAILED (accepted)" : "ok (rejected)"));
    if (change == 0)
        CHECK(ok && text_len == (long)sizeof(a7_pt)
              && memcmp(text, a7_pt, sizeof(a7_pt)) == 0);
    else
        CHECK(!ok);
    ret = 1;
err:
    ERR_clear_error();
    CMS_ContentInfo_free(cms);
    EVP_PKEY_free(pkey);
    X509_free(rcert);
    X509_free(ocert);
    BIO_free(out);
    return ret;
}

static int cms_example(const char *dir, const char *title, const char *file,
                       const char *recip, const char *originator,
                       const unsigned char *tag, size_t tag_len)
{
    int change, ret = 1;

    for (change = 0; change < 3; change++)
        ret &= cms_example_one(dir, title, file, recip, originator, tag,
                               tag_len, change);
    return ret;
}

static int test_cms(const char *dir)
{
    int before = failures;

    cms_example(dir, "R 1323565.1.025 A.7.1 (kuznyechik, key agree)",
                "encrypted_keyagree_a211.pem", "recipient512_cert.pem",
                "sender512_cert.pem", a71_tag, sizeof(a71_tag));
    cms_example(dir, "R 1323565.1.025 A.7.4 (magma, key transport)",
                "encrypted_keytrans_r1323565_a74.pem", NULL, NULL,
                a74_tag, sizeof(a74_tag));
    cms_example(dir, "magma, key transport (a241, not in the document)",
                "encrypted_keytrans_a241.pem", NULL, NULL,
                a241_tag, sizeof(a241_tag));
    return failures == before;
}

int main(int argc, char **argv)
{
    size_t i;
    int a;

    pt = malloc(PT_MAX);
    buf = malloc(PT_MAX);
    buf2 = malloc(PT_MAX);
    if (pt == NULL || buf == NULL || buf2 == NULL)
        return 1;
    for (i = 0; i < PT_MAX; i++)
        pt[i] = (unsigned char)(i * 7 + 3);

    if (argc < 2) {
        printf("usage: %s engine|provider... | cms DIR\n", argv[0]);
        return 1;
    }
    for (a = 1; a < argc; a++) {
        if (strcmp(argv[a], "cms") == 0 && a + 1 < argc) {
            if (!test_cms(argv[++a]))
                failures++;
        } else if (strcmp(argv[a], "engine") == 0) {
            if (!test_engine())
                failures++;
        } else if (strcmp(argv[a], "provider") == 0) {
            if (!test_provider())
                failures++;
        } else {
            printf("unknown mode %s\n", argv[a]);
            failures++;
        }
    }

    free(pt);
    free(buf);
    free(buf2);
    if (failures) {
        printf("%d failure(s)\n", failures);
        return 1;
    }
    printf("all CTR-ACPKM-OMAC tests passed\n");
    return 0;
}
