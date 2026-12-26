/*
 * Wrong private keys, key transport messages and cipher parameters: they can
 * come from anybody and must give an error, not a crash and not a key made
 * of other bytes of the memory.
 *
 * This file is distributed under the same license as OpenSSL
 */
#if defined(_MSC_VER) && !defined(GOST_NO_APPLINK)
# pragma warning(push, 3)
# include <openssl/applink.c>
# pragma warning(pop)
#endif

#include <stdio.h>
#include <string.h>
#include <openssl/asn1.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/pem.h>
#include <openssl/objects.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include "gost_lcl.h"

#define T(e) \
    if (!(e)) { \
        ERR_print_errors_fp(stderr); \
        OpenSSLDie(__FILE__, __LINE__, #e); \
    }

static int errors;

static void check(const char *what, int got, int expected)
{
    printf("%s: %s%s\n", what, got ? "accepted" : "rejected",
           got == expected ? "" : ", it is WRONG");
    errors += got != expected;
    ERR_clear_error();
}

static EVP_PKEY *keygen(const char *alg, const char *paramset)
{
    EVP_PKEY_CTX *ctx;
    EVP_PKEY *pkey = NULL;

    T(ctx = EVP_PKEY_CTX_new_from_name(NULL, alg, NULL));
    if (ctx == NULL || EVP_PKEY_keygen_init(ctx) <= 0) {
        /* the engine */
        ERR_clear_error();
        EVP_PKEY_CTX_free(ctx);
        T(ctx = EVP_PKEY_CTX_new_id(OBJ_txt2nid(alg), NULL));
        T(EVP_PKEY_keygen_init(ctx) > 0);
    }
    T(EVP_PKEY_CTX_ctrl_str(ctx, "paramset", paramset) > 0);
    T(EVP_PKEY_keygen(ctx, &pkey) > 0);
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

/* --- private keys --- */

/* PrivateKeyInfo of |good| with another value of the key */
static void try_private_key(const PKCS8_PRIV_KEY_INFO *good, const char *what,
                            const unsigned char *value, int len, int expected)
{
    PKCS8_PRIV_KEY_INFO *p8;
    const X509_ALGOR *alg;
    const ASN1_OBJECT *obj;
    const void *param;
    unsigned char *copy;
    EVP_PKEY *pkey;
    int type;

    T(PKCS8_pkey_get0(NULL, NULL, NULL, &alg, good));
    X509_ALGOR_get0(&obj, &type, &param, alg);
    T(type == V_ASN1_SEQUENCE);
    T(p8 = PKCS8_PRIV_KEY_INFO_new());
    /* the exact size, for the memory checkers */
    T(copy = OPENSSL_malloc(len > 0 ? len : 1));
    memcpy(copy, value, len);
    T(PKCS8_pkey_set0(p8, OBJ_dup(obj), 0, type, ASN1_STRING_dup(param), copy,
                      len));
    pkey = EVP_PKCS82PKEY(p8);
    check(what, pkey != NULL, expected);
    EVP_PKEY_free(pkey);
    PKCS8_PRIV_KEY_INFO_free(p8);
}

static void test_private_keys(const char *alg, const char *paramset, int size)
{
    unsigned char buf[4 * 64 + 16] = { 0 }, *key = buf + 8;
    EVP_PKEY *pkey = keygen(alg, paramset);
    PKCS8_PRIV_KEY_INFO *good;
    /* MaskedKey: SEQUENCE of two empty strings */
    static const unsigned char empty_masked[] = {
        0x30, 0x04, 0x04, 0x00, 0x04, 0x00
    };
    /* only the tag and the length */
    static const unsigned char no_value[] = { 0x04, 0x20 };

    printf("Private keys, %s\n", alg);
    T(good = EVP_PKEY2PKCS8(pkey));
    memset(key, 0x11, sizeof(buf) - 8);
    try_private_key(good, "  the right length", key, size, 1);
    try_private_key(good, "  empty", key, 0, 0);
    try_private_key(good, "  one byte", key, 1, 0);
    try_private_key(good, "  one byte less", key, size - 1, 0);
    try_private_key(good, "  one byte more", key, size + 1, 0);
    try_private_key(good, "  MaskedKey with empty strings", empty_masked,
                    sizeof(empty_masked), 0);
    try_private_key(good, "  string without the value", no_value,
                    sizeof(no_value), 0);
    memset(key, 0, size);
    try_private_key(good, "  zero", key, size, 0);
    memset(key, 0xff, size);
    try_private_key(good, "  not less than the order", key, size, 0);
    memset(key, 0x11, size);
    memset(key + size, 0, size);
    try_private_key(good, "  zero mask", key, 2 * size, 0);

    PKCS8_PRIV_KEY_INFO_free(good);
    EVP_PKEY_free(pkey);
}

/* --- key transport --- */

static int decrypt(EVP_PKEY *pkey, const char *cipher, const unsigned char *in,
                   size_t inlen)
{
    EVP_PKEY_CTX *ctx;
    unsigned char key[32], *copy;
    size_t keylen = sizeof(key);
    int ret;

    T(copy = OPENSSL_memdup(in, inlen));
    T(ctx = EVP_PKEY_CTX_new(pkey, NULL));
    T(EVP_PKEY_decrypt_init(ctx) > 0);
    if (cipher != NULL)
        T(EVP_PKEY_CTX_ctrl_str(ctx, "cipher", cipher) > 0);
    ret = EVP_PKEY_decrypt(ctx, key, &keylen, copy, inlen) > 0;
    EVP_PKEY_CTX_free(ctx);
    OPENSSL_free(copy);
    return ret;
}

static size_t encrypt(EVP_PKEY *pkey, const char *cipher, unsigned char *out,
                      size_t outlen)
{
    EVP_PKEY_CTX *ctx;
    unsigned char key[32] = { 1 };

    T(ctx = EVP_PKEY_CTX_new(pkey, NULL));
    T(EVP_PKEY_encrypt_init(ctx) > 0);
    if (cipher != NULL)
        T(EVP_PKEY_CTX_ctrl_str(ctx, "cipher", cipher) > 0);
    T(EVP_PKEY_encrypt(ctx, out, &outlen, key, sizeof(key)) > 0);
    EVP_PKEY_CTX_free(ctx);
    return outlen;
}

/* Another length of a string in the message */
static void change_length(ASN1_OCTET_STRING *s, int len)
{
    unsigned char *buf;

    T(buf = OPENSSL_zalloc(len + 1));
    memcpy(buf, ASN1_STRING_get0_data(s),
           len < ASN1_STRING_length(s) ? len : ASN1_STRING_length(s));
    T(ASN1_STRING_set(s, buf, len));
    OPENSSL_free(buf);
}

static void set_rsa_key(X509_PUBKEY **pub)
{
    EVP_PKEY *rsa;

    T(rsa = EVP_RSA_gen(2048));
    T(X509_PUBKEY_set(pub, rsa));
    EVP_PKEY_free(rsa);
}

static void set_gost_key(X509_PUBKEY **pub, const char *alg,
                         const char *paramset)
{
    EVP_PKEY *pkey = keygen(alg, paramset);

    T(X509_PUBKEY_set(pub, pkey));
    EVP_PKEY_free(pkey);
}

static void test_gkt(void)
{
    static const struct {
        const char *what;
        int eph_iv, key, imit;
    } tests[] = {
        { "  the right message", 8, 32, 4 },
        { "  UKM, empty", 0, 32, 4 },
        { "  UKM, short", 7, 32, 4 },
        { "  UKM, long", 100, 32, 4 },
        { "  key, empty", 8, 0, 4 },
        { "  key, short", 8, 31, 4 },
        { "  key, long", 8, 200, 4 },
        { "  MAC, empty", 8, 32, 0 },
        { "  MAC, short", 8, 32, 3 },
        { "  MAC, long", 8, 32, 100 },
        { "  RSA key", -1, 0, 0 },
        { "  key of another length", -2, 0, 0 },
        { "  key of another curve", -3, 0, 0 },
    };
    EVP_PKEY *pkey = keygen("gost2012_256", "TCA");
    unsigned char msg[512];
    size_t len = encrypt(pkey, NULL, msg, sizeof(msg)), i;

    printf("Key transport, GOST 28147-89\n");
    for (i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        const unsigned char *p = msg;
        unsigned char *der = NULL;
        GOST_KEY_TRANSPORT *gkt;
        X509_PUBKEY **eph;
        int derlen;

        T(gkt = d2i_GOST_KEY_TRANSPORT(NULL, &p, (long)len));
        eph = &gkt->key_agreement_info->ephem_key;
        if (tests[i].eph_iv >= 0) {
            change_length(gkt->key_agreement_info->eph_iv, tests[i].eph_iv);
            change_length(gkt->key_info->encrypted_key, tests[i].key);
            change_length(gkt->key_info->imit, tests[i].imit);
        } else if (tests[i].eph_iv == -1) {
            set_rsa_key(eph);
        } else if (tests[i].eph_iv == -2) {
            set_gost_key(eph, "gost2012_512", "A");
        } else {
            set_gost_key(eph, "gost2012_256", "TCB");
        }
        T((derlen = i2d_GOST_KEY_TRANSPORT(gkt, &der)) > 0);
        check(tests[i].what, decrypt(pkey, NULL, der, derlen), i == 0);
        OPENSSL_free(der);
        GOST_KEY_TRANSPORT_free(gkt);
    }
    EVP_PKEY_free(pkey);
}

static void test_pskt(const char *cipher)
{
    static const struct {
        const char *what;
        int psexp, ukm;         /* changes of the lengths */
    } tests[] = {
        { "  the right message", 0, 0 },
        { "  key, empty", -1000, 0 },
        { "  key, short", -1, 0 },
        { "  key, long", 1, 0 },
        { "  key, very long", 1000, 0 },
        { "  UKM, empty", 0, -32 },
        { "  UKM, short", 0, -8 },
        { "  UKM, long", 0, 1 },
        { "  RSA key", -1, -1 },
        { "  key of another length", -2, -2 },
        { "  key of another curve", -3, -3 },
    };
    EVP_PKEY *pkey = keygen("gost2012_256", "TCA");
    unsigned char msg[512];
    size_t len = encrypt(pkey, cipher, msg, sizeof(msg)), i;

    printf("Key transport, %s\n", cipher);
    for (i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        const unsigned char *p = msg;
        unsigned char *der = NULL;
        PSKeyTransport_gost *pst;
        int derlen;

        T(pst = d2i_PSKeyTransport_gost(NULL, &p, (long)len));
        if (tests[i].ukm < 0 && tests[i].psexp == tests[i].ukm) {
            if (tests[i].ukm == -1)
                set_rsa_key(&pst->ephem_key);
            else if (tests[i].ukm == -2)
                set_gost_key(&pst->ephem_key, "gost2012_512", "A");
            else
                set_gost_key(&pst->ephem_key, "gost2012_256", "TCB");
        } else {
            int n = ASN1_STRING_length(pst->psexp) + tests[i].psexp;

            change_length(pst->psexp, n > 0 ? n : 0);
            if (tests[i].ukm != 0) {
                T(pst->ukm != NULL);
                change_length(pst->ukm, 32 + tests[i].ukm);
            }
        }
        T((derlen = i2d_PSKeyTransport_gost(pst, &der)) > 0);
        check(tests[i].what, decrypt(pkey, cipher, der, derlen), i == 0);
        OPENSSL_free(der);
        PSKeyTransport_gost_free(pst);
    }
    EVP_PKEY_free(pkey);
}

/* --- key agreement without the key of the other side --- */

static void test_no_peer(void)
{
    static const char *const ukm[] = {
        "0102030405060708",
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    };
    EVP_PKEY *pkey = keygen("gost2012_256", "TCA");
    unsigned char key[64];
    size_t i;

    printf("Key agreement\n");
    for (i = 0; i < sizeof(ukm) / sizeof(ukm[0]); i++) {
        size_t len = sizeof(key);
        EVP_PKEY_CTX *ctx;

        T(ctx = EVP_PKEY_CTX_new(pkey, NULL));
        T(EVP_PKEY_derive_init(ctx) > 0);
        /* the names of the engine and of the provider */
        T(EVP_PKEY_CTX_ctrl_str(ctx, "ukmhex", ukm[i]) > 0
          || EVP_PKEY_CTX_ctrl_str(ctx, "hexkdf-ukm", ukm[i]) > 0);
        check("  no key of the other side",
              EVP_PKEY_derive(ctx, key, &len) > 0, 0);
        EVP_PKEY_CTX_free(ctx);
    }
    EVP_PKEY_free(pkey);
}

/* --- parameters of the ciphers in CMS, for the engine --- */

static void test_cipher_params(const char *name)
{
    /* the contents of the SEQUENCE are not what is expected */
    static const unsigned char bad[][6] = {
        { 0x30, 0x00 },
        { 0x30, 0x02, 0x05, 0x00 },
        { 0x30, 0x02, 0x04, 0x00 },
        { 0x30, 0x04, 0x04, 0x00, 0x06, 0x00 },
    };
    const EVP_CIPHER *cipher = EVP_get_cipherbyname(name);
    size_t i;

    if (cipher == NULL) {
        ERR_clear_error();
        return;
    }
    printf("Cipher parameters, %s\n", name);
    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        const unsigned char *p = bad[i];
        EVP_CIPHER_CTX *ctx;
        ASN1_TYPE *type;

        T(type = d2i_ASN1_TYPE(NULL, &p, bad[i][1] + 2));
        T(ctx = EVP_CIPHER_CTX_new());
        T(EVP_DecryptInit_ex(ctx, cipher, NULL, NULL, NULL) > 0);
        check("  wrong contents", EVP_CIPHER_asn1_to_param(ctx, type) > 0, 0);
        EVP_CIPHER_CTX_free(ctx);
        ASN1_TYPE_free(type);
    }
}

/* --- the nonce of MGM --- */

/*
 * The nonce is a block: with a shorter IV length the IV given to the init
 * was read past its end (16 bytes of a 12-byte IV)
 */
static void test_mgm_ivlen(const char *name, int block)
{
    static const unsigned char key[32] = { 0 };
    /* the provider, else the engine */
    EVP_CIPHER *fetched = EVP_CIPHER_fetch(NULL, name, NULL);
    const EVP_CIPHER *cipher = fetched;
    int lens[] = { 1, 12, 0, 32 }, i;

    if (cipher == NULL)
        cipher = EVP_get_cipherbyname(name);
    if (cipher == NULL) {
        ERR_clear_error();
        return;
    }
    printf("IV length, %s\n", name);
    lens[2] = block == 16 ? 8 : 16;
    for (i = 0; i < (int)(sizeof(lens) / sizeof(lens[0])); i++) {
        EVP_CIPHER_CTX *ctx;
        char what[64];

        T(ctx = EVP_CIPHER_CTX_new());
        T(EVP_EncryptInit_ex(ctx, cipher, NULL, NULL, NULL) > 0);
        snprintf(what, sizeof(what), "  %d bytes", lens[i]);
        check(what, EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, lens[i],
                                        NULL) > 0, 0);
        EVP_CIPHER_CTX_free(ctx);
    }
    {
        EVP_CIPHER_CTX *ctx;
        unsigned char iv[16] = { 0 };

        T(ctx = EVP_CIPHER_CTX_new());
        T(EVP_EncryptInit_ex(ctx, cipher, NULL, NULL, NULL) > 0);
        check("  a block", EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN,
                                              block, NULL) > 0
              && EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv) > 0, 1);
        EVP_CIPHER_CTX_free(ctx);
    }
    EVP_CIPHER_free(fetched);
}

/* --- keys without a part --- */

/*
 * A public key has no private key to write, a key of parameters no public
 * key to print: an error or nothing, but not a crash.
 */
static void test_partial_keys(const char *alg, const char *paramset,
                              const char *params_pem)
{
    EVP_PKEY *pkey = keygen(alg, paramset), *pub, *params;
    unsigned char *der = NULL;
    const unsigned char *p;
    BIO *bio, *null;
    int len;

    printf("Keys without a part, %s\n", alg);
    T((len = i2d_PUBKEY(pkey, &der)) > 0);
    p = der;
    T(pub = d2i_PUBKEY(NULL, &p, len));
    OPENSSL_free(der);
    der = NULL;
    check("  private key of a public key", i2d_PrivateKey(pub, &der) > 0, 0);
    OPENSSL_free(der);

    T(bio = BIO_new_mem_buf(params_pem, -1));
    T(null = BIO_new(BIO_s_null()));
    params = PEM_read_bio_Parameters(bio, NULL);
    if (params != NULL) {
        /* the result is not checked: the parameters may be printed */
        printf("  public key of parameters: printed %d\n",
               EVP_PKEY_print_public(null, params, 0, NULL));
        ERR_clear_error();
    } else {
        printf("  parameters: not read\n");
        ERR_clear_error();
    }
    EVP_PKEY_free(params);
    BIO_free(null);
    BIO_free(bio);
    EVP_PKEY_free(pub);
    EVP_PKEY_free(pkey);
}

int main(void)
{
    T(OPENSSL_init_crypto(OPENSSL_INIT_LOAD_CONFIG, NULL));
    test_private_keys("gost2001", "A", 32);
    test_private_keys("gost2012_256", "TCA", 32);
    test_private_keys("gost2012_512", "A", 64);
    test_gkt();
    test_pskt("magma-ctr");
    test_pskt("kuznyechik-ctr");
    test_no_peer();
    test_cipher_params(SN_id_Gost28147_89);
    test_cipher_params(SN_magma_ctr_acpkm);
    test_cipher_params(SN_kuznyechik_ctr_acpkm);
    test_mgm_ivlen("kuznyechik-mgm", 16);
    test_mgm_ivlen("magma-mgm", 8);
    test_partial_keys("gost2012_256", "TCA",
                      "-----BEGIN GOST2012_256 PARAMETERS-----\n"
                      "BgkqhQMHAQIBAQE=\n"
                      "-----END GOST2012_256 PARAMETERS-----\n");
    test_partial_keys("gost2012_512", "A",
                      "-----BEGIN GOST2012_512 PARAMETERS-----\n"
                      "BgkqhQMHAQIBAgE=\n"
                      "-----END GOST2012_512 PARAMETERS-----\n");
    if (errors != 0)
        fprintf(stderr, "%d wrong results\n", errors);
    return errors != 0;
}
