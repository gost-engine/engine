/*
 * Test what is done without random numbers: the generator for the secrets
 * (RAND_priv_bytes) is stopped, the public one works.
 *
 * Contents licensed under the terms of the OpenSSL license
 * See https://www.openssl.org/source/license.html for details
 */

#include <stdio.h>
#include <string.h>
#include <openssl/crypto.h>
#include <openssl/engine.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#define T(e) \
    if (!(e)) { \
        ERR_print_errors_fp(stderr); \
        OpenSSLDie(__FILE__, __LINE__, #e); \
    }

/* Replace it with the test generator, which has no data to give */
static void stop_private(void)
{
    EVP_RAND *rand = EVP_RAND_fetch(NULL, "TEST-RAND", NULL);
    EVP_RAND_CTX *ctx;
    unsigned char byte;

    T(rand);
    T(ctx = EVP_RAND_CTX_new(rand, NULL));
    EVP_RAND_free(rand);
    T(EVP_RAND_instantiate(ctx, 0, 0, NULL, 0, NULL) > 0);
    T(RAND_set0_private(NULL, ctx) > 0);
    T(RAND_priv_bytes(&byte, 1) <= 0);
    T(RAND_bytes(&byte, 1) > 0);
    ERR_clear_error();
}

/* The next call creates the usual one */
static void start_private(void)
{
    unsigned char byte;

    T(RAND_set0_private(NULL, NULL) > 0);
    T(RAND_priv_bytes(&byte, 1) > 0);
}

/* The same for the public generator (RAND_bytes) */
static void stop_public(void)
{
    EVP_RAND *rand = EVP_RAND_fetch(NULL, "TEST-RAND", NULL);
    EVP_RAND_CTX *ctx;
    unsigned char byte;

    T(rand);
    T(ctx = EVP_RAND_CTX_new(rand, NULL));
    EVP_RAND_free(rand);
    T(EVP_RAND_instantiate(ctx, 0, 0, NULL, 0, NULL) > 0);
    T(RAND_set0_public(NULL, ctx) > 0);
    T(RAND_bytes(&byte, 1) <= 0);
    ERR_clear_error();
}

static void start_public(void)
{
    unsigned char byte;

    T(RAND_set0_public(NULL, NULL) > 0);
    T(RAND_bytes(&byte, 1) > 0);
}

static EVP_PKEY *generate(const char *algo, const char *paramset)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, algo, NULL);
    EVP_PKEY *pkey = NULL;

    T(ctx);
    T(EVP_PKEY_keygen_init(ctx) > 0);
    T(EVP_PKEY_CTX_ctrl_str(ctx, "paramset", paramset) > 0);
    if (EVP_PKEY_keygen(ctx, &pkey) <= 0)
        pkey = NULL;
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

static int sign(EVP_PKEY *pkey)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
    unsigned char digest[64] = { 1, 2, 3 }, sig[128];
    size_t len = sizeof(sig);
    int ret;

    T(ctx);
    T(EVP_PKEY_sign_init(ctx) > 0);
    ret = EVP_PKEY_sign(ctx, sig, &len, digest, EVP_PKEY_size(pkey) / 2) > 0;
    EVP_PKEY_CTX_free(ctx);
    return ret;
}

static void test_keys(const char *algo, const char *paramset)
{
    EVP_PKEY *pkey;

    T(pkey = generate(algo, paramset));
    T(sign(pkey));
    stop_private();
    T(generate(algo, paramset) == NULL);
    T(!sign(pkey));
    start_private();
    T(sign(pkey));
    EVP_PKEY_free(pkey);
    ERR_clear_error();
    printf("%s: passed\n", algo);
}

static const unsigned char key[32] = { 5, 4, 3, 2, 1 }, iv[16] = { 7, 8, 9 };
static unsigned char plain[20000];

static int crypt(const EVP_CIPHER *cipher, unsigned char *out, int stop)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int len, ret;

    T(ctx);
    ret = EVP_EncryptInit_ex(ctx, cipher, NULL, key, iv) > 0;
    if (ret) {
        if (stop)
            stop_private();
        ret = EVP_EncryptUpdate(ctx, out, &len, plain, sizeof(plain)) > 0
            && len == (int)sizeof(plain);
        if (stop)
            start_private();
    }
    EVP_CIPHER_CTX_free(ctx);
    return ret;
}

/*
 * The key is masked in memory. Without a mask it cannot be set, but a change
 * of the key inside of a message does not break the message.
 */
static void test_cipher(const char *name)
{
    static unsigned char out[sizeof(plain) + 16], out2[sizeof(plain) + 16];
    EVP_CIPHER *fetched = NULL;
    const EVP_CIPHER *cipher = EVP_get_cipherbyname(name);

    if (cipher == NULL)
        cipher = fetched = EVP_CIPHER_fetch(NULL, name, NULL);
    T(cipher);

    T(crypt(cipher, out, 0));
    T(crypt(cipher, out2, 1));
    T(memcmp(out, out2, sizeof(plain)) == 0);

    stop_private();
    T(!crypt(cipher, out2, 0));
    start_private();
    T(crypt(cipher, out2, 0));
    T(memcmp(out, out2, sizeof(plain)) == 0);

    EVP_CIPHER_free(fetched);
    ERR_clear_error();
    printf("%s: passed\n", name);
}

/*
 * CTR-ACPKM takes random bytes for the parameters of the algorithm when the
 * encryption starts. Without them it must not go on: the key is not set yet.
 */
static void test_acpkm(const char *name)
{
    static unsigned char out[sizeof(plain) + 16], out2[sizeof(plain) + 16];
    EVP_CIPHER *fetched = NULL;
    const EVP_CIPHER *cipher = EVP_get_cipherbyname(name);

    if (cipher == NULL)
        cipher = fetched = EVP_CIPHER_fetch(NULL, name, NULL);
    T(cipher);

    T(crypt(cipher, out, 0));
    stop_public();
    T(!crypt(cipher, out2, 0));
    start_public();
    T(crypt(cipher, out2, 0));
    T(memcmp(out, out2, sizeof(plain)) == 0);

    EVP_CIPHER_free(fetched);
    ERR_clear_error();
    printf("%s without the public generator: passed\n", name);
}

int main(void)
{
    OPENSSL_init_crypto(OPENSSL_INIT_LOAD_CONFIG, NULL);

    test_keys("gost2001", "A");
    test_keys("gost2012_256", "TCA");
    test_keys("gost2012_512", "A");
    test_cipher("gost89");
    test_cipher("gost89-cnt-12");
    test_cipher("magma-ctr");
    test_cipher("magma-ctr-acpkm");
    test_cipher("magma-mgm");
    test_acpkm("magma-ctr-acpkm");
    test_acpkm("kuznyechik-ctr-acpkm");
    return 0;
}
