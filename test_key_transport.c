/*
 * Key transport of the provider: the algorithm of the key encryption is
 * selected with its AlgorithmIdentifier ("key-enc-algorithm-id"), as the CMS
 * code does it for a KeyTransRecipientInfo. The CMS code of the released
 * OpenSSL versions does not do it yet, so it is tested without CMS.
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
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/objects.h>
#include <openssl/params.h>
#include <openssl/x509.h>

#define T(e) \
    if (!(e)) { \
        ERR_print_errors_fp(stderr); \
        OpenSSLDie(__FILE__, __LINE__, #e); \
    }

#define KEY_ENC_ALGORITHM_ID "key-enc-algorithm-id"

static const struct {
    const char *cipher;         /* "cipher" for the encryption */
    int alg_nid;                /* keyEncryptionAlgorithm of the message */
    size_t ukm_len;
} wraps[] = {
    { SN_id_Gost28147_89, NID_id_GostR3410_2012_256, 8 },
    { SN_magma_ctr_acpkm, NID_magma_kexp15, 32 },
    { SN_kuznyechik_ctr_acpkm, NID_kuznyechik_kexp15, 32 },
};
#define N_WRAPS (sizeof(wraps) / sizeof(wraps[0]))

static EVP_PKEY *keygen(void)
{
    EVP_PKEY_CTX *ctx;
    EVP_PKEY *pkey = NULL;

    T(ctx = EVP_PKEY_CTX_new_from_name(NULL, "gost2012_256", NULL));
    T(EVP_PKEY_keygen_init(ctx) > 0);
    T(EVP_PKEY_CTX_ctrl_str(ctx, "paramset", "TCA") > 0);
    T(EVP_PKEY_keygen(ctx, &pkey) > 0);
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

static int set_octets(EVP_PKEY_CTX *ctx, const char *name,
                      const unsigned char *data, size_t len)
{
    OSSL_PARAM params[2];
    unsigned char *copy;
    int ret;

    /* a copy of the exact size, for the memory checkers */
    T(copy = OPENSSL_memdup(data, len));
    params[0] = OSSL_PARAM_construct_octet_string(name, copy, len);
    params[1] = OSSL_PARAM_construct_end();
    ret = EVP_PKEY_CTX_set_params(ctx, params);
    T(memcmp(copy, data, len) == 0);
    OPENSSL_free(copy);
    return ret;
}

static int set_algorithm(EVP_PKEY_CTX *ctx, int nid)
{
    X509_ALGOR *alg;
    unsigned char *der = NULL;
    int len, ret;

    T(alg = X509_ALGOR_new());
    T(X509_ALGOR_set0(alg, OBJ_nid2obj(nid), V_ASN1_UNDEF, NULL));
    T((len = i2d_X509_ALGOR(alg, &der)) > 0);
    ret = set_octets(ctx, KEY_ENC_ALGORITHM_ID, der, len);
    OPENSSL_free(der);
    X509_ALGOR_free(alg);
    return ret;
}

static int decrypt(EVP_PKEY *pkey, int alg_nid, const unsigned char *in,
                   size_t inlen, unsigned char key[32])
{
    EVP_PKEY_CTX *ctx;
    size_t keylen = 32;
    int ret;

    T(ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL));
    T(EVP_PKEY_decrypt_init(ctx) > 0);
    T(set_algorithm(ctx, alg_nid) > 0);
    ret = EVP_PKEY_decrypt(ctx, key, &keylen, in, inlen) > 0 && keylen == 32;
    EVP_PKEY_CTX_free(ctx);
    return ret;
}

static void test_algorithms(EVP_PKEY *pkey)
{
    unsigned char key[32], ukm[32], out[512], got[32];
    size_t i, j, outlen;

    for (i = 0; i < sizeof(key); i++) {
        key[i] = (unsigned char)i;
        ukm[i] = (unsigned char)(0xa0 + i);
    }

    for (i = 0; i < N_WRAPS; i++) {
        OSSL_PARAM params[2];
        EVP_PKEY_CTX *ctx;

        T(ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL));
        T(EVP_PKEY_encrypt_init(ctx) > 0);
        params[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_CIPHER,
                                                     (char *)wraps[i].cipher, 0);
        params[1] = OSSL_PARAM_construct_end();
        T(EVP_PKEY_CTX_set_params(ctx, params) > 0);
        T(set_octets(ctx, OSSL_EXCHANGE_PARAM_KDF_UKM, ukm, wraps[i].ukm_len) > 0);
        outlen = sizeof(out);
        T(EVP_PKEY_encrypt(ctx, out, &outlen, key, sizeof(key)) > 0);
        EVP_PKEY_CTX_free(ctx);

        for (j = 0; j < N_WRAPS; j++) {
            int ok;

            memset(got, 0, sizeof(got));
            ok = decrypt(pkey, wraps[j].alg_nid, out, outlen, got)
                && memcmp(got, key, sizeof(key)) == 0;
            printf("%s, decrypted as %s: %s\n", wraps[i].cipher,
                   OBJ_nid2sn(wraps[j].alg_nid), ok ? "key" : "error");
            T(ok == (i == j));
            ERR_clear_error();
        }
    }
}

static void test_wrong_values(EVP_PKEY *pkey)
{
    /* SEQUENCE { OBJECT IDENTIFIER, cut */
    static const unsigned char cut[] = { 0x30, 0x0a, 0x06, 0x08, 0x2a };
    EVP_PKEY_CTX *ctx;

    T(ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL));
    T(EVP_PKEY_decrypt_init(ctx) > 0);
    T(set_algorithm(ctx, NID_rsaEncryption) <= 0);
    T(set_octets(ctx, KEY_ENC_ALGORITHM_ID, cut, sizeof(cut)) <= 0);
    EVP_PKEY_CTX_free(ctx);
    ERR_clear_error();
    printf("wrong algorithm identifiers: rejected\n");
}

/* A copy of a context has the key, the cipher and the UKM */
static void test_copies(EVP_PKEY *pkey)
{
    unsigned char key[32] = { 1 }, ukm[32] = { 2 }, out[512], got[32];
    unsigned char *der = NULL;
    const unsigned char *p;
    EVP_PKEY *pub;
    size_t i;
    int derlen;

    /* only the public key is known for encryption */
    T((derlen = i2d_PUBKEY(pkey, &der)) > 0);
    p = der;
    T(pub = d2i_PUBKEY(NULL, &p, derlen));
    OPENSSL_free(der);

    for (i = 0; i < N_WRAPS; i++) {
        OSSL_PARAM params[2];
        EVP_PKEY_CTX *ctx, *copy;
        size_t outlen = sizeof(out), gotlen = sizeof(got);

        T(ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pub, NULL));
        T(EVP_PKEY_encrypt_init(ctx) > 0);
        params[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_CIPHER,
                                                     (char *)wraps[i].cipher, 0);
        params[1] = OSSL_PARAM_construct_end();
        T(EVP_PKEY_CTX_set_params(ctx, params) > 0);
        T(set_octets(ctx, OSSL_EXCHANGE_PARAM_KDF_UKM, ukm, wraps[i].ukm_len) > 0);
        T(copy = EVP_PKEY_CTX_dup(ctx));
        EVP_PKEY_CTX_free(ctx);
        T(EVP_PKEY_encrypt(copy, out, &outlen, key, sizeof(key)) > 0);
        EVP_PKEY_CTX_free(copy);

        T(ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL));
        T(EVP_PKEY_decrypt_init(ctx) > 0);
        T(set_algorithm(ctx, wraps[i].alg_nid) > 0);
        T(copy = EVP_PKEY_CTX_dup(ctx));
        EVP_PKEY_CTX_free(ctx);
        T(EVP_PKEY_decrypt(copy, got, &gotlen, out, outlen) > 0);
        EVP_PKEY_CTX_free(copy);
        T(gotlen == sizeof(key) && memcmp(got, key, sizeof(key)) == 0);
        printf("%s: copies of the contexts work\n", wraps[i].cipher);
    }
    EVP_PKEY_free(pub);
}

int main(void)
{
    EVP_PKEY *pkey;

    T(OPENSSL_init_crypto(OPENSSL_INIT_LOAD_CONFIG, NULL));
    pkey = keygen();
    test_algorithms(pkey);
    test_wrong_values(pkey);
    test_copies(pkey);
    EVP_PKEY_free(pkey);
    return 0;
}
