/*
 * Copyright (c) 2019-2020 Dmitry Belyavskiy <beldmit@gmail.com>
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
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/provider.h>

#define T(e) \
    if (!(e)) { \
        ERR_print_errors_fp(stderr); \
        OpenSSLDie(__FILE__, __LINE__, #e); \
    }

#ifdef EVP_MD_CTRL_TLSTREE
/* The test runs with the engine or with the provider */
static int provider;
/*
 * How the number of the record is given: with a ctrl, as libssl does, or
 * with the "tlstree" parameter of the provider. OpenSSL makes the parameter
 * of the ctrl only with patches/openssl-tls1.{2,3}-*.patch.
 */
static int use_ctrl;

static void check(const char *name, const unsigned char *got,
                  const unsigned char *expected, size_t len)
{
    if (memcmp(got, expected, len) == 0)
        return;
    fprintf(stderr, "%s mismatch\n", name);
    BIO_dump_indent_fp(stderr, got, (int)(len > 64 ? 64 : len), 2);
    fprintf(stderr, "expected\n");
    BIO_dump_indent_fp(stderr, expected, (int)(len > 64 ? 64 : len), 2);
    exit(1);
}

static EVP_MD_CTX *mac_new(int nid, const unsigned char key[32])
{
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_PKEY *pkey = NULL;

    T(ctx);
    if (provider) {
        EVP_PKEY_CTX *gen =
            EVP_PKEY_CTX_new_from_name(NULL, OBJ_nid2sn(nid), NULL);
        OSSL_PARAM params[2];

        params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PRIV_KEY,
                                                      (void *)key, 32);
        params[1] = OSSL_PARAM_construct_end();
        T(gen);
        T(EVP_PKEY_keygen_init(gen) > 0);
        T(EVP_PKEY_CTX_set_params(gen, params) > 0);
        T(EVP_PKEY_generate(gen, &pkey) > 0);
        EVP_PKEY_CTX_free(gen);
        T(EVP_DigestSignInit_ex(ctx, NULL, OBJ_nid2sn(nid), NULL, NULL, pkey,
                                NULL) > 0);
    } else {
        const EVP_MD *md = EVP_get_digestbynid(nid);

        T(md);
        T(pkey = EVP_PKEY_new_mac_key(nid, NULL, key, 32));
        T(EVP_DigestSignInit(ctx, NULL, md, NULL, pkey) > 0);
    }
    EVP_PKEY_free(pkey);
    return ctx;
}

static void mac_set_record(EVP_MD_CTX *ctx, unsigned char seq[8])
{
    if (use_ctrl) {
        T(EVP_MD_CTX_ctrl(ctx, EVP_MD_CTRL_TLSTREE, 0, seq) > 0);
    } else {
        OSSL_PARAM params[2];

        params[0] = OSSL_PARAM_construct_octet_string("tlstree", seq, 0);
        params[1] = OSSL_PARAM_construct_end();
        T(EVP_MD_CTX_set_params(ctx, params) > 0);
    }
}

/* The MAC of a record, with a copy of the context as in libssl */
static size_t mac_record(const EVP_MD_CTX *base, int tlstree,
                         unsigned char seq[8],
                         const unsigned char *header, size_t header_len,
                         const unsigned char *data, size_t data_len,
                         unsigned char mac[16])
{
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    size_t len = 16;

    T(ctx);
    T(EVP_MD_CTX_copy_ex(ctx, base) > 0);
    if (tlstree)
        mac_set_record(ctx, seq);
    T(EVP_DigestSignUpdate(ctx, seq, 8) > 0);
    T(EVP_DigestSignUpdate(ctx, header, header_len) > 0);
    T(EVP_DigestSignUpdate(ctx, data, data_len) > 0);
    T(EVP_DigestSignFinal(ctx, mac, &len) > 0);
    EVP_MD_CTX_free(ctx);
    return len;
}

static EVP_CIPHER_CTX *cipher_new(int nid, const unsigned char key[32],
                                  const unsigned char *iv)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    EVP_CIPHER *fetched = NULL;
    const EVP_CIPHER *cipher;

    if (provider)
        cipher = fetched = EVP_CIPHER_fetch(NULL, OBJ_nid2sn(nid), NULL);
    else
        cipher = EVP_get_cipherbynid(nid);
    T(ctx);
    T(cipher);
    T(EVP_EncryptInit_ex(ctx, cipher, NULL, key, iv) > 0);
    EVP_CIPHER_free(fetched);
    return ctx;
}

/*
 * When libssl sends a record, the sequence number is already incremented
 * after the MAC: decrement = 1 tells the cipher to use the previous value.
 * In the parameter it is the length of the string.
 */
static void cipher_set_record(EVP_CIPHER_CTX *ctx, const unsigned char seq[8],
                              int decrement)
{
    unsigned char next[8];
    int i;

    memcpy(next, seq, 8);
    for (i = 7; decrement && i >= 0; i--)
        if (++next[i] != 0)
            break;

    if (use_ctrl) {
        T(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_TLSTREE, decrement, next) > 0);
    } else {
        OSSL_PARAM params[2];

        params[0] = OSSL_PARAM_construct_octet_string("tlstree", next,
                                                      decrement);
        params[1] = OSSL_PARAM_construct_end();
        T(EVP_CIPHER_CTX_set_params(ctx, params) > 0);
    }
}

static void encrypt(EVP_CIPHER_CTX *ctx, unsigned char *out,
                    const unsigned char *in, int len)
{
    int outlen = 0;

    T(EVP_EncryptUpdate(ctx, out, &outlen, in, len) > 0 && outlen == len);
}

/* RFC 9189 A.1.2 */
static const unsigned char rfc_mac_key[32] = {
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
    0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xEE, 0xFF, 0x0A,
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
    0x99, 0xAA, 0xBB, 0xCC, 0xEE, 0xFF, 0x0A, 0x00
};

static const unsigned char rfc_enc_key[32] = {
    0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99,
    0xAA, 0xBB, 0xCC, 0xEE, 0xFF, 0x0A, 0x00, 0x11,
    0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA,
    0xBB, 0xCC, 0xEE, 0xFF, 0x0A, 0x00, 0x11, 0x22
};

/* The older examples of this test: correct, but their source is not known */
static const unsigned char old_mac_key[32] = {
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
};

static const unsigned char old_enc_key[32] = { 0 };

/* The data is zeros, the header is 17 03 03 and the length */
static const struct {
    const char *name;
    int cipher, mac_nid;
    const unsigned char *mac_key, *enc_key;
    size_t count;
    struct {
        int seq, len;
        unsigned char mac[16];
        /* the beginning and the end of the encrypted data and MAC */
        size_t head_len, tail_len;
        unsigned char head[43], tail[61];
    } records[3];
} examples[] = {
    { "RFC 9189 A.1.2, Magma",
      NID_id_tc26_cipher_gostr3412_2015_magma_ctracpkm, NID_magma_mac,
      rfc_mac_key, rfc_enc_key, 3, {
        { 0, 7, {
            0xF3, 0x3E, 0xB6, 0x89, 0x6F, 0xEC, 0xE2, 0x86
        }, 15, 0, {
            0x9B, 0x42, 0x0D, 0xA8, 0x6F, 0xAF, 0x36, 0x7F,
            0x05, 0x14, 0x43, 0xCE, 0x9C, 0x10, 0x72
        }, {
            0x00
        } },
        { 4095, 1024, {
            0x58, 0xD3, 0xBB, 0x60, 0x8F, 0xBC, 0x98, 0xB8
        }, 43, 61, {
            0xB7, 0x11, 0x43, 0x8B, 0x16, 0x20, 0x1F, 0x3C,
            0x49, 0x33, 0x95, 0x21, 0xC9, 0xC8, 0xCA, 0x75,
            0x66, 0xD4, 0xC2, 0x0F, 0xD3, 0x3E, 0x58, 0x1F,
            0x80, 0x07, 0xDC, 0x76, 0x04, 0x3E, 0x2B, 0x35,
            0xC8, 0xE8, 0x4B, 0xB2, 0x55, 0x08, 0x27, 0x66,
            0x13, 0x59, 0x6F
        }, {
            0xE7, 0x77, 0x70, 0xBF, 0x45, 0x17, 0xE1, 0xF8,
            0xDD, 0x1B, 0x2C, 0x05, 0x64, 0xAD, 0x68, 0xFC,
            0x4A, 0x88, 0x9A, 0x48, 0xB8, 0xB1, 0xFF, 0x0E,
            0xA4, 0xE1, 0xBB, 0x70, 0x4D, 0x56, 0xA4, 0x75,
            0x2F, 0x51, 0xA5, 0x82, 0xCC, 0x54, 0x1A, 0x80,
            0x8F, 0x8C, 0x8B, 0x62, 0x97, 0x68, 0x88, 0xC8,
            0x10, 0x59, 0xDE, 0x41, 0x27, 0x63, 0xA3, 0xE0,
            0x99, 0x9A, 0xCD, 0xDA, 0x77
        } },
        { 4096, 2048, {
            0x50, 0x55, 0xA2, 0x6A, 0xBE, 0x19, 0x63, 0x81
        }, 43, 61, {
            0x99, 0x95, 0x26, 0x07, 0x03, 0x47, 0x1D, 0xED,
            0xA2, 0xE6, 0x55, 0xB6, 0xB3, 0x93, 0x83, 0x5E,
            0x33, 0x8B, 0x1E, 0xD0, 0x0E, 0xDD, 0x22, 0x47,
            0xA2, 0xFB, 0x88, 0xFB, 0xB7, 0xA8, 0x94, 0x80,
            0x62, 0x08, 0x8A, 0xF3, 0x2C, 0xAE, 0xB6, 0xAA,
            0x2C, 0x4F, 0x2A
        }, {
            0x7F, 0x0B, 0x24, 0x61, 0xE7, 0x5F, 0xE1, 0x06,
            0x34, 0xB8, 0x4D, 0xC5, 0x70, 0x35, 0x72, 0x5A,
            0xCA, 0x4F, 0x0C, 0xBC, 0xA9, 0xB0, 0x6C, 0xB9,
            0xF7, 0x6F, 0xBD, 0x2F, 0x80, 0x46, 0x2B, 0x8D,
            0x77, 0x5E, 0xBD, 0x41, 0x6F, 0x63, 0x41, 0x39,
            0xAC, 0x89, 0xC2, 0xED, 0x3D, 0xF1, 0x9F, 0xE2,
            0x4E, 0xF8, 0xC0, 0x5A, 0xA8, 0x90, 0x93, 0x1B,
            0x01, 0x86, 0xFD, 0x7D, 0xDF
        } },
    } },
    { "RFC 9189 A.1.2, Kuznyechik",
      NID_id_tc26_cipher_gostr3412_2015_kuznyechik_ctracpkm, NID_kuznyechik_mac,
      rfc_mac_key, rfc_enc_key, 3, {
        { 0, 15, {
            0xFD, 0x17, 0x19, 0xDD, 0x95, 0x08, 0x37, 0xEB,
            0x7C, 0x7B, 0xB8, 0xF5, 0x00, 0x37, 0x99, 0x81
        }, 31, 0, {
            0x4D, 0x1A, 0x30, 0x52, 0x36, 0x57, 0x3B, 0xFF,
            0xC1, 0x4E, 0x46, 0xDC, 0xBE, 0x74, 0x6D, 0xB6,
            0xC9, 0x9A, 0x17, 0x5A, 0x81, 0xC4, 0x71, 0x1E,
            0x2F, 0x84, 0xC3, 0x92, 0xC5, 0x40, 0x7C
        }, {
            0x00
        } },
        { 63, 4096, {
            0x98, 0x46, 0x27, 0x61, 0xD0, 0x26, 0x24, 0x4A,
            0x2C, 0x0B, 0x7D, 0x1B, 0xCC, 0xCB, 0xE7, 0xB0
        }, 43, 53, {
            0x12, 0x93, 0x51, 0xD2, 0x6E, 0x14, 0x07, 0x13,
            0xA2, 0x1B, 0x37, 0x68, 0x24, 0xA2, 0x23, 0x17,
            0xCD, 0xC0, 0xD8, 0x8E, 0x01, 0xCF, 0xA3, 0xFE,
            0x21, 0x41, 0x5F, 0x5C, 0x5E, 0x05, 0x86, 0x9C,
            0xCF, 0x38, 0xA5, 0x1B, 0xC2, 0xE0, 0xED, 0x68,
            0x94, 0x46, 0xA8
        }, {
            0x19, 0xAD, 0x99, 0x8C, 0x06, 0x25, 0x21, 0xE6,
            0x7B, 0x63, 0x59, 0xA4, 0xF5, 0xC8, 0x16, 0xF9,
            0x47, 0x6B, 0xA7, 0x13, 0x26, 0x82, 0xBB, 0xA8,
            0xCE, 0x0B, 0xED, 0xAD, 0x65, 0xE4, 0x20, 0xA2,
            0x97, 0xB6, 0xE2, 0xC6, 0x1F, 0xA4, 0x06, 0xD9,
            0xB8, 0xCA, 0x36, 0xFD, 0x9F, 0xCD, 0x3A, 0xEE,
            0x24, 0x78, 0xF4, 0xD1, 0x96
        } },
        { 64, 8192, {
            0xEA, 0xC3, 0x97, 0x87, 0x84, 0x2B, 0x1D, 0xBD,
            0x60, 0x80, 0xCC, 0x3F, 0xBF, 0xAE, 0x5C, 0x2F
        }, 43, 53, {
            0xE6, 0x66, 0xBB, 0x98, 0xAC, 0x5B, 0x0F, 0x39,
            0x31, 0xD8, 0x55, 0x1B, 0x93, 0x36, 0x85, 0x96,
            0xEE, 0xF0, 0xEB, 0xA8, 0x26, 0x9C, 0xB8, 0xBD,
            0xAA, 0xE7, 0xEB, 0x80, 0xC8, 0x30, 0xD7, 0x5A,
            0xB7, 0xD4, 0x6C, 0x25, 0x06, 0xDC, 0x8B, 0x83,
            0xE1, 0xF2, 0xD3
        }, {
            0xB3, 0x02, 0x67, 0x2C, 0xCB, 0x02, 0x86, 0xCD,
            0x40, 0x48, 0xFB, 0xD5, 0x38, 0x1A, 0x65, 0x55,
            0x26, 0x11, 0x25, 0x51, 0x01, 0x4F, 0xA8, 0xED,
            0xF5, 0xC2, 0x1B, 0x7D, 0x1D, 0xB3, 0x9D, 0x6B,
            0xAD, 0xEC, 0x0D, 0x7C, 0x07, 0x05, 0x34, 0x8B,
            0x5C, 0x55, 0x6C, 0x4D, 0x50, 0x81, 0x69, 0x1A,
            0xA9, 0xEC, 0x36, 0xF8, 0xB5
        } },
    } },
    { "older example, Kuznyechik",
      NID_id_tc26_cipher_gostr3412_2015_kuznyechik_ctracpkm, NID_kuznyechik_mac,
      old_mac_key, old_enc_key, 2, {
        { 0, 15, {
            0x75, 0x53, 0x09, 0xCB, 0xC7, 0x3B, 0xB9, 0x49,
            0xC5, 0x0E, 0xBB, 0x86, 0x16, 0x0A, 0x0F, 0xEE
        }, 31, 0, {
            0xF3, 0x17, 0xA7, 0x1D, 0x3A, 0xCE, 0x43, 0x3B,
            0x01, 0xD4, 0xE7, 0xD4, 0xEF, 0x61, 0xAE, 0x00,
            0xD5, 0x3B, 0x41, 0x52, 0x7A, 0x26, 0x1E, 0xDF,
            0xC2, 0xBA, 0x78, 0x57, 0xC1, 0x93, 0x2D
        }, {
            0x00
        } },
        { 63, 4096, {
            0x0A, 0x3B, 0xFD, 0x43, 0x0F, 0xCD, 0xD8, 0xD8,
            0x5C, 0x96, 0x46, 0x86, 0x81, 0x78, 0x4F, 0x7D
        }, 32, 48, {
            0x6A, 0x18, 0x38, 0xB0, 0xA0, 0xD5, 0xA0, 0x4D,
            0x1F, 0x29, 0x64, 0x89, 0x6D, 0x08, 0x5F, 0xB7,
            0xDA, 0x84, 0xD7, 0x76, 0xC3, 0x9F, 0x5C, 0xDC,
            0x37, 0x20, 0xB7, 0xB5, 0x59, 0xEF, 0x13, 0x9D
        }, {
            0x0A, 0x81, 0x29, 0x9B, 0x35, 0x98, 0x19, 0x5D,
            0xD4, 0x51, 0x68, 0xA6, 0x38, 0x50, 0xA7, 0x6E,
            0x1A, 0x4F, 0x1E, 0x6D, 0xD5, 0xEF, 0x72, 0x59,
            0x3F, 0xAE, 0x76, 0x55, 0x71, 0xEC, 0x37, 0xE7,
            0x17, 0xF5, 0xB8, 0x62, 0x85, 0xBB, 0x5B, 0xFD,
            0x83, 0xB6, 0x6A, 0xB7, 0x63, 0x86, 0x52, 0x08
        } },
    } },
};

static void test_records(void)
{
    static const unsigned char iv[16] = { 0 }, data[8192] = { 0 };
    static unsigned char out[8192 + 16];
    size_t i, r, len, out_len;

    for (i = 0; i < sizeof(examples) / sizeof(examples[0]); i++) {
        /* one context for all the records, as in a connection */
        EVP_MD_CTX *mac_ctx = mac_new(examples[i].mac_nid, examples[i].mac_key);
        EVP_CIPHER_CTX *enc = cipher_new(examples[i].cipher, examples[i].enc_key,
                                         iv);

        for (r = 0; r < examples[i].count; r++) {
            int seqnum = examples[i].records[r].seq;
            int data_len = examples[i].records[r].len;
            unsigned char seq[8] = { 0 }, header[5] = { 0x17, 0x03, 0x03 };
            unsigned char mac[16];

            fprintf(stderr, "%s, record %d\n",
                    examples[i].name, seqnum);
            seq[6] = (unsigned char)(seqnum >> 8);
            seq[7] = (unsigned char)seqnum;
            header[3] = (unsigned char)(data_len >> 8);
            header[4] = (unsigned char)data_len;

            len = mac_record(mac_ctx, 1, seq, header, sizeof(header), data,
                             data_len, mac);
            T(len == (examples[i].mac_nid == NID_magma_mac ? 8 : 16));
            check("MAC", mac, examples[i].records[r].mac, len);

            cipher_set_record(enc, seq, 1);
            encrypt(enc, out, data, data_len);
            encrypt(enc, out + data_len, mac, (int)len);
            out_len = data_len + len;
            check("ENC head", out, examples[i].records[r].head,
                  examples[i].records[r].head_len);
            check("ENC tail",
                  out + out_len - examples[i].records[r].tail_len,
                  examples[i].records[r].tail,
                  examples[i].records[r].tail_len);
        }
        EVP_CIPHER_CTX_free(enc);
        EVP_MD_CTX_free(mac_ctx);
    }
}

/*
 * The same with an IV, all the data and both ways to give the number: the
 * result must be the same as without TLSTREE, but with the key (RFC 9189
 * A.1.1) and the IV of the record.
 */
static const unsigned char tlstree_root[32] = {
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
    0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xEE, 0xFF, 0x0A,
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
    0x99, 0xAA, 0xBB, 0xCC, 0xEE, 0xFF, 0x0A, 0x00
};

static const struct {
    const char *name;
    int cipher, mac;
    size_t iv_len;              /* the part the sequence number is added to */
    struct {
        unsigned char seq[8];
        unsigned char key[32];
    } records[2];
} changes[] = {
    { "Magma", NID_id_tc26_cipher_gostr3412_2015_magma_ctracpkm, NID_magma_mac, 4, {
        { { 0, 0, 0, 0, 0, 0, 0x0F, 0xFF }, {
          0x19, 0xA7, 0x6E, 0xD3, 0x0F, 0x4D, 0x6D, 0x1F,
          0x5B, 0x72, 0x63, 0xEC, 0x49, 0x1A, 0xD8, 0x38,
          0x17, 0xC0, 0xB5, 0x7D, 0x8A, 0x03, 0x56, 0x12,
          0x71, 0x40, 0xFB, 0x4F, 0x74, 0x25, 0x49, 0x4D
        } },
        { { 0, 0, 0, 0, 0, 0, 0x10, 0x00 }, {
          0xFB, 0x30, 0xEE, 0x53, 0xCF, 0xCF, 0x89, 0xD7,
          0x48, 0xFC, 0x0C, 0x72, 0xEF, 0x16, 0x0B, 0x8B,
          0x53, 0xCB, 0xBB, 0xFD, 0x03, 0x12, 0x82, 0xB0,
          0x26, 0x21, 0x4A, 0xB2, 0xE0, 0x77, 0x58, 0xFF
        } },
    } },
    { "Kuznyechik", NID_id_tc26_cipher_gostr3412_2015_kuznyechik_ctracpkm, NID_kuznyechik_mac, 8, {
        { { 0, 0, 0, 0, 0, 0, 0x00, 0x3F }, {
          0x19, 0xA7, 0x6E, 0xD3, 0x0F, 0x4D, 0x6D, 0x1F,
          0x5B, 0x72, 0x63, 0xEC, 0x49, 0x1A, 0xD8, 0x38,
          0x17, 0xC0, 0xB5, 0x7D, 0x8A, 0x03, 0x56, 0x12,
          0x71, 0x40, 0xFB, 0x4F, 0x74, 0x25, 0x49, 0x4D
        } },
        { { 0, 0, 0, 0, 0, 0, 0x00, 0x40 }, {
          0xAE, 0xBE, 0x1E, 0xF4, 0x18, 0x71, 0x3B, 0xF0,
          0x44, 0xB9, 0xFC, 0xD9, 0xE5, 0x72, 0xD4, 0x37,
          0xFB, 0x38, 0xB5, 0xD8, 0x29, 0x56, 0x7A, 0x6F,
          0x79, 0x18, 0x39, 0x6D, 0x9F, 0x4E, 0x09, 0x6B
        } },
    } },
};

static void test_key_change(void)
{
    /* the addition of the sequence number has a carry */
    static const unsigned char iv[16] = {
        0x12, 0x34, 0xEF, 0xFF, 0x00, 0x00, 0xFF, 0xF0
    };
    static unsigned char data[5000], out[5000], expected[5000];
    unsigned char mac[16], expected_mac[16];
    size_t i, r, len;
    int j, carry, decrement;

    for (i = 0; i < sizeof(data); i++)
        data[i] = (unsigned char)(i * 7);

    for (i = 0; i < sizeof(changes) / sizeof(changes[0]); i++) {
        /* one context for all the records, as in a connection */
        EVP_MD_CTX *mac_ctx = mac_new(changes[i].mac, tlstree_root);
        EVP_CIPHER_CTX *enc = cipher_new(changes[i].cipher, tlstree_root, iv);

        for (r = 0; r < 2; r++) {
            unsigned char seq[8], record_iv[16] = { 0 };
            EVP_MD_CTX *plain_mac = mac_new(changes[i].mac,
                                            changes[i].records[r].key);
            EVP_CIPHER_CTX *plain_enc;

            memcpy(seq, changes[i].records[r].seq, 8);
            len = mac_record(plain_mac, 0, seq, data, 5, data, sizeof(data),
                             expected_mac);
            T(mac_record(mac_ctx, 1, seq, data, 5, data, sizeof(data), mac)
              == len);
            fprintf(stderr, "%s, record %d\n", changes[i].name,
                    seq[6] * 256 + seq[7]);
            check("MAC", mac, expected_mac, len);

            for (j = (int)changes[i].iv_len - 1, carry = 0; j >= 0; j--) {
                carry += iv[j] + seq[8 - changes[i].iv_len + j];
                record_iv[j] = (unsigned char)carry;
                carry >>= 8;
            }
            plain_enc = cipher_new(changes[i].cipher,
                                   changes[i].records[r].key, record_iv);
            encrypt(plain_enc, expected, data, sizeof(data));
            for (decrement = 0; decrement < 2; decrement++) {
                cipher_set_record(enc, seq, decrement);
                encrypt(enc, out, data, sizeof(data));
                check("ENC", out, expected, sizeof(expected));
            }
            EVP_CIPHER_CTX_free(plain_enc);
            EVP_MD_CTX_free(plain_mac);
        }
        EVP_CIPHER_CTX_free(enc);
        EVP_MD_CTX_free(mac_ctx);
    }
}

/*
 * A context with a new key must not use the TLSTREE keys of the old one. The
 * record has the same number, so only the key tells that they have changed.
 */
static void test_new_key(void)
{
    static const unsigned char iv1[16] = { 0x12, 0x34, 0xEF, 0xFF };
    static const unsigned char iv2[16] = { 0x56, 0x78 };
    static const unsigned char data[100] = { 0 };
    unsigned char seq[8] = { 0, 0, 0, 0, 0, 0, 0, 5 };
    unsigned char out[100], expected[100];
    size_t i;

    for (i = 0; i < sizeof(changes) / sizeof(changes[0]); i++) {
        EVP_CIPHER_CTX *fresh = cipher_new(changes[i].cipher, tlstree_root, iv2);
        EVP_CIPHER_CTX *enc = cipher_new(changes[i].cipher, rfc_enc_key, iv1);

        fprintf(stderr, "%s, a new key in the same context\n", changes[i].name);
        cipher_set_record(fresh, seq, 0);
        encrypt(fresh, expected, data, sizeof(data));

        cipher_set_record(enc, seq, 0);
        encrypt(enc, out, data, sizeof(data));
        T(memcmp(out, expected, sizeof(out)) != 0);
        T(EVP_EncryptInit_ex(enc, NULL, NULL, tlstree_root, iv2) > 0);
        cipher_set_record(enc, seq, 0);
        encrypt(enc, out, data, sizeof(data));
        check("ENC", out, expected, sizeof(expected));

        EVP_CIPHER_CTX_free(fresh);
        EVP_CIPHER_CTX_free(enc);
    }
}

static void test_all(int ctrl)
{
    use_ctrl = ctrl;
    fprintf(stderr, "%s, %s\n", provider ? "provider" : "engine",
            ctrl ? "ctrl" : "parameter");
    test_records();
    test_key_change();
    test_new_key();
}
#endif

int main(void)
{
#ifdef EVP_MD_CTRL_TLSTREE
    T(OPENSSL_init_crypto(OPENSSL_INIT_LOAD_CONFIG, NULL));
    provider = OSSL_PROVIDER_available(NULL, "gostprov");

    if (!provider) {
        test_all(1);
    } else {
        test_all(0);
# if defined(OSSL_DIGEST_PARAM_TLSTREE) && defined(OSSL_CIPHER_PARAM_TLSTREE)
        test_all(1);
# endif
    }
#endif
    return 0;
}
