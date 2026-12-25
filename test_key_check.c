/*
 * The checks of keys in the provider (EVP_PKEY_check() and others): a wrong
 * key has to be found, see also "openssl pkey -check" in test/04-pkey.t
 *
 * This file is distributed under the same license as OpenSSL
 */
#if defined(_MSC_VER) && !defined(GOST_NO_APPLINK)
# pragma warning(push, 3)
# include <openssl/applink.c>
# pragma warning(pop)
#endif

#include <stdio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/x509.h>

#define T(e) \
    if (!(e)) { \
        ERR_print_errors_fp(stderr); \
        OpenSSLDie(__FILE__, __LINE__, #e); \
    }

typedef int check_fn(EVP_PKEY_CTX *ctx);

static EVP_PKEY *keygen(const char *alg, const char *paramset)
{
    EVP_PKEY_CTX *ctx;
    EVP_PKEY *pkey = NULL;

    T(ctx = EVP_PKEY_CTX_new_from_name(NULL, alg, NULL));
    T(EVP_PKEY_keygen_init(ctx) > 0);
    T(EVP_PKEY_CTX_ctrl_str(ctx, "paramset", paramset) > 0);
    T(EVP_PKEY_keygen(ctx, &pkey) > 0);
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

static int check(EVP_PKEY *pkey, check_fn *fn)
{
    EVP_PKEY_CTX *ctx;
    int ret;

    T(ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL));
    ret = fn(ctx) > 0;
    EVP_PKEY_CTX_free(ctx);
    ERR_clear_error();
    return ret;
}

static void check_all(EVP_PKEY *pkey, int params, int pub, int priv, int pair)
{
    T(check(pkey, EVP_PKEY_param_check) == params);
    T(check(pkey, EVP_PKEY_public_check) == pub);
    T(check(pkey, EVP_PKEY_private_check) == priv);
    T(check(pkey, EVP_PKEY_pairwise_check) == pair);
    T(check(pkey, EVP_PKEY_check) == pair);
}

static void test_key(const char *alg, const char *paramset)
{
    EVP_PKEY *pkey = keygen(alg, paramset), *other = keygen(alg, paramset);
    EVP_PKEY *pub;
    unsigned char *der = NULL, *point = NULL;
    const unsigned char *p;
    size_t pointlen;
    int derlen;

    check_all(pkey, 1, 1, 1, 1);

    /* only the public key */
    T((derlen = i2d_PUBKEY(pkey, &der)) > 0);
    p = der;
    T(pub = d2i_PUBKEY(NULL, &p, derlen));
    check_all(pub, 1, 1, 0, 0);
    EVP_PKEY_free(pub);
    OPENSSL_free(der);

    /* the public key of another pair */
    T((pointlen = EVP_PKEY_get1_encoded_public_key(other, &point)) > 0);
    T(EVP_PKEY_set1_encoded_public_key(pkey, point, pointlen) > 0);
    check_all(pkey, 1, 1, 1, 0);
    OPENSSL_free(point);

    EVP_PKEY_free(other);
    EVP_PKEY_free(pkey);
    printf("%s, %s: wrong keys are found\n", alg, paramset);
}

int main(void)
{
    T(OPENSSL_init_crypto(OPENSSL_INIT_LOAD_CONFIG, NULL));
    test_key("gost2001", "A");
    test_key("gost2012_256", "TCA");
    test_key("gost2012_256", "TCB");
    test_key("gost2012_512", "A");
    test_key("gost2012_512", "C");
    return 0;
}
