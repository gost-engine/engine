/*
 * The provider in several library contexts: freed in any order, by several
 * threads at the same time. The default library context does not have the
 * provider (test/plain.cnf), so nothing is taken from it unnoticed.
 *
 * Run it with AddressSanitizer or ThreadSanitizer (-DASAN=1, -DTSAN=1 of
 * cmake) to find more.
 *
 * This file is distributed under the same license as OpenSSL
 */
#if defined(_MSC_VER) && !defined(GOST_NO_APPLINK)
# pragma warning(push, 3)
# include <openssl/applink.c>
# pragma warning(pop)
#endif

#ifdef _WIN32
# include <windows.h>
#else
# include <pthread.h>
#endif

#include <stdio.h>
#include <string.h>
#include <openssl/asn1.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include <openssl/rand.h>

#define T(e) \
    if (!(e)) { \
        ERR_print_errors_fp(stderr); \
        OpenSSLDie(__FILE__, __LINE__, #e); \
    }

#define PROVIDER "gostprov"
#define THREADS 8
#define LOADS 10

/* A library context with the provider */
struct context {
    OSSL_LIB_CTX *libctx;
    OSSL_PROVIDER *gost;
    OSSL_PROVIDER *deflt;
};

static void context_load(struct context *c)
{
    T(c->libctx = OSSL_LIB_CTX_new());
    T(c->deflt = OSSL_PROVIDER_load(c->libctx, "default"));
    T(c->gost = OSSL_PROVIDER_load(c->libctx, PROVIDER));
}

static void context_free(struct context *c)
{
    T(OSSL_PROVIDER_unload(c->gost));
    T(OSSL_PROVIDER_unload(c->deflt));
    OSSL_LIB_CTX_free(c->libctx);
}

static const unsigned char msg[] = "message";

static void digest(const struct context *c, unsigned char out[32])
{
    EVP_MD *md;
    EVP_MD_CTX *ctx;
    unsigned int len = 0;

    T(md = EVP_MD_fetch(c->libctx, "md_gost12_256", NULL));
    T(ctx = EVP_MD_CTX_new());
    T(EVP_DigestInit_ex(ctx, md, NULL) > 0);
    T(EVP_DigestUpdate(ctx, msg, sizeof(msg)) > 0);
    T(EVP_DigestFinal_ex(ctx, out, &len) > 0 && len == 32);
    EVP_MD_CTX_free(ctx);
    EVP_MD_free(md);
}

static EVP_PKEY *keygen(const struct context *c, const char *alg,
                        const char *paramset)
{
    EVP_PKEY_CTX *ctx;
    EVP_PKEY *pkey = NULL;

    T(ctx = EVP_PKEY_CTX_new_from_name(c->libctx, alg, NULL));
    T(EVP_PKEY_keygen_init(ctx) > 0);
    T(EVP_PKEY_CTX_ctrl_str(ctx, "paramset", paramset) > 0);
    T(EVP_PKEY_keygen(ctx, &pkey) > 0);
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

static void sign_verify(const struct context *c, EVP_PKEY *pkey)
{
    unsigned char sig[128];
    size_t len = sizeof(sig);
    EVP_MD_CTX *ctx;

    T(ctx = EVP_MD_CTX_new());
    T(EVP_DigestSignInit_ex(ctx, NULL, "md_gost12_256", c->libctx, NULL, pkey,
                            NULL) > 0);
    T(EVP_DigestSign(ctx, sig, &len, msg, sizeof(msg)) > 0);
    EVP_MD_CTX_free(ctx);
    T(ctx = EVP_MD_CTX_new());
    T(EVP_DigestVerifyInit_ex(ctx, NULL, "md_gost12_256", c->libctx, NULL,
                              pkey, NULL) > 0);
    T(EVP_DigestVerify(ctx, sig, len, msg, sizeof(msg)) > 0);
    EVP_MD_CTX_free(ctx);
}

/* The provider has to raise an error, with the text of it */
static void raise_error(const struct context *c, EVP_PKEY *pkey)
{
    OSSL_PARAM params[2];
    EVP_PKEY_CTX *ctx;
    const char *reason;

    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_CIPHER,
                                                 (char *)"no such cipher", 0);
    params[1] = OSSL_PARAM_construct_end();
    T(ctx = EVP_PKEY_CTX_new_from_pkey(c->libctx, pkey, NULL));
    T(EVP_PKEY_encrypt_init(ctx) > 0);
    ERR_clear_error();
    T(EVP_PKEY_CTX_set_params(ctx, params) <= 0);
    reason = ERR_reason_error_string(ERR_peek_error());
    T(reason != NULL && strcmp(reason, "invalid cipher") == 0);
    ERR_clear_error();
    EVP_PKEY_CTX_free(ctx);
}

static void use(const struct context *c)
{
    unsigned char md[32];
    EVP_PKEY *pkey = keygen(c, "gost2012_256", "TCA");

    digest(c, md);
    sign_verify(c, pkey);
    raise_error(c, pkey);
    EVP_PKEY_free(pkey);
}

/* One of two contexts is freed, the other one works as before */
static void test_free_order(int freed)
{
    struct context c[2];
    const struct context *left = &c[!freed];
    unsigned char expected[32], out[32];
    unsigned int len = 0;
    EVP_PKEY *pkey;
    EVP_MD *md;
    EVP_MD_CTX *ctx;

    context_load(&c[0]);
    context_load(&c[1]);
    digest(left, expected);
    pkey = keygen(left, "gost2012_256", "TCA");
    T(md = EVP_MD_fetch(left->libctx, "md_gost12_256", NULL));
    T(ctx = EVP_MD_CTX_new());
    T(EVP_DigestInit_ex(ctx, md, NULL) > 0);

    context_free(&c[freed]);

    T(EVP_DigestUpdate(ctx, msg, sizeof(msg)) > 0);
    T(EVP_DigestFinal_ex(ctx, out, &len) > 0 && len == sizeof(out));
    T(memcmp(out, expected, sizeof(out)) == 0);
    sign_verify(left, pkey);
    raise_error(left, pkey);
    use(left);

    EVP_MD_CTX_free(ctx);
    EVP_MD_free(md);
    EVP_PKEY_free(pkey);
    context_free(&c[!freed]);
    printf("the %s of two contexts is freed: the other one works\n",
           freed ? "second" : "first");
}

/* The last instance is freed and the provider is loaded again */
static void test_reload(void)
{
    struct context c;
    int i;

    for (i = 0; i < 3; i++) {
        context_load(&c);
        use(&c);
        context_free(&c);
    }
    printf("loaded again: works\n");
}

static void thread_run(void)
{
    struct context c;
    int i;

    for (i = 0; i < LOADS; i++) {
        context_load(&c);
        use(&c);
        context_free(&c);
    }
}

#ifdef _WIN32
static DWORD WINAPI thread_main(LPVOID arg)
{
    (void)arg;
    thread_run();
    OPENSSL_thread_stop();
    return 0;
}
#else
static void *thread_main(void *arg)
{
    (void)arg;
    thread_run();
    return NULL;
}
#endif

static void test_threads(void)
{
    int i;
#ifdef _WIN32
    HANDLE thread[THREADS];

    for (i = 0; i < THREADS; i++)
        T((thread[i] = CreateThread(NULL, 0, thread_main, NULL, 0, NULL)) != NULL);
    for (i = 0; i < THREADS; i++) {
        T(WaitForSingleObject(thread[i], INFINITE) == WAIT_OBJECT_0);
        CloseHandle(thread[i]);
    }
#else
    pthread_t thread[THREADS];

    for (i = 0; i < THREADS; i++)
        T(pthread_create(&thread[i], NULL, thread_main, NULL) == 0);
    for (i = 0; i < THREADS; i++)
        T(pthread_join(thread[i], NULL) == 0);
#endif
    printf("%d threads with their own contexts: work\n", THREADS);
}

/*
 * Everything that the provider has works in a context of its own, with the
 * algorithms that it needs itself taken from there
 */
static void use_mac(EVP_MAC *mac, void *arg)
{
    unsigned char key[32], out[64];
    size_t len = 0;
    EVP_MAC_CTX *ctx, *dup;

    if (strcmp(OSSL_PROVIDER_get0_name(EVP_MAC_get0_provider(mac)), PROVIDER) != 0)
        return;
    memset(key, 1, sizeof(key));
    T(ctx = EVP_MAC_CTX_new(mac));
    T(EVP_MAC_init(ctx, key, sizeof(key), NULL) > 0);
    T(EVP_MAC_update(ctx, msg, sizeof(msg)) > 0);
    T(dup = EVP_MAC_CTX_dup(ctx));
    T(EVP_MAC_final(ctx, out, &len, sizeof(out)) > 0 && len > 0);
    EVP_MAC_CTX_free(ctx);
    T(EVP_MAC_final(dup, out, &len, sizeof(out)) > 0 && len > 0);
    EVP_MAC_CTX_free(dup);
    ++*(int *)arg;
}

static void use_md(EVP_MD *md, void *arg)
{
    unsigned char out[EVP_MAX_MD_SIZE];
    EVP_MD_CTX *ctx;

    if (strcmp(OSSL_PROVIDER_get0_name(EVP_MD_get0_provider(md)), PROVIDER) != 0
        /* the MACs for TLS are here too, they need a key */
        || EVP_MD_get_size(md) < 32)
        return;
    T(ctx = EVP_MD_CTX_new());
    T(EVP_DigestInit_ex(ctx, md, NULL) > 0);
    T(EVP_DigestUpdate(ctx, msg, sizeof(msg)) > 0);
    T(EVP_DigestFinal_ex(ctx, out, NULL) > 0);
    EVP_MD_CTX_free(ctx);
    ++*(int *)arg;
}

static void transport(const struct context *c, EVP_PKEY *pkey,
                      const char *cipher, size_t ukm_len)
{
    unsigned char key[32], got[32], out[512], ukm[32];
    size_t outlen = sizeof(out), len = sizeof(got);
    OSSL_PARAM params[3];
    EVP_PKEY_CTX *ctx;

    memset(key, 2, sizeof(key));
    memset(ukm, 3, sizeof(ukm));
    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_CIPHER,
                                                 (char *)cipher, 0);
    params[1] = OSSL_PARAM_construct_octet_string(OSSL_EXCHANGE_PARAM_KDF_UKM,
                                                  ukm, ukm_len);
    params[2] = OSSL_PARAM_construct_end();
    T(ctx = EVP_PKEY_CTX_new_from_pkey(c->libctx, pkey, NULL));
    T(EVP_PKEY_encrypt_init(ctx) > 0);
    T(EVP_PKEY_CTX_set_params(ctx, params) > 0);
    T(EVP_PKEY_encrypt(ctx, out, &outlen, key, sizeof(key)) > 0);
    EVP_PKEY_CTX_free(ctx);

    params[1] = OSSL_PARAM_construct_end();
    T(ctx = EVP_PKEY_CTX_new_from_pkey(c->libctx, pkey, NULL));
    T(EVP_PKEY_decrypt_init(ctx) > 0);
    T(EVP_PKEY_CTX_set_params(ctx, params) > 0);
    T(EVP_PKEY_decrypt(ctx, got, &len, out, outlen) > 0);
    T(len == sizeof(key) && memcmp(got, key, sizeof(key)) == 0);
    EVP_PKEY_CTX_free(ctx);
}

static size_t derive(const struct context *c, EVP_PKEY *pkey, EVP_PKEY *peer,
                     size_t ukm_len, unsigned char *out, size_t outlen)
{
    unsigned char ukm[32];
    OSSL_PARAM params[2];
    EVP_PKEY_CTX *ctx;

    memset(ukm, 4, sizeof(ukm));
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_EXCHANGE_PARAM_KDF_UKM,
                                                  ukm, ukm_len);
    params[1] = OSSL_PARAM_construct_end();
    T(ctx = EVP_PKEY_CTX_new_from_pkey(c->libctx, pkey, NULL));
    T(EVP_PKEY_derive_init(ctx) > 0);
    T(EVP_PKEY_CTX_set_params(ctx, params) > 0);
    T(EVP_PKEY_derive_set_peer(ctx, peer) > 0);
    T(EVP_PKEY_derive(ctx, out, &outlen) > 0);
    EVP_PKEY_CTX_free(ctx);
    return outlen;
}

/*
 * The encrypted key of a PFX of CryptoPro CSP (PBE 1.2.840.113549.1.12.1.80).
 * Made for this test: password "password", salt 10..1f, 5 iterations, the
 * private key is 01..20
 */
static const unsigned char keybag[] = {
    0x2a, 0x07, 0x23, 0x55, 0xd7, 0x4b, 0x45, 0x4c, 0xaa, 0x14, 0x17, 0x44,
    0xcc, 0x58, 0x56, 0x6f, 0x8e, 0xf1, 0x9f, 0xda, 0xc4, 0xde, 0x58, 0x03,
    0x4a, 0x7c, 0x61, 0xf5, 0x86, 0x75, 0x61, 0x42, 0x9c, 0x8e, 0x4b, 0xaf,
    0x0c, 0xf0, 0x9a, 0xe3, 0x2c, 0x5b, 0xed, 0x8b, 0xad, 0x37, 0x64, 0x95,
    0xe6, 0x12, 0xbd, 0xa8, 0x74, 0xb2, 0xa9, 0xaa, 0x8a, 0x7e, 0x8b, 0xdc,
    0x1b, 0xc1, 0x20, 0x7e, 0x2d, 0x33, 0x0d, 0xb0, 0x3a, 0x80, 0x35, 0x0f,
    0x21, 0xf0, 0x85, 0x75, 0x90, 0x39, 0x8a, 0x97, 0x94, 0x88, 0xe8, 0xd7,
    0x03, 0x1c, 0xf0, 0x25, 0xe8, 0x0e, 0x64, 0xa2, 0x63, 0x56, 0x52, 0x3b,
    0xe0, 0xbc, 0x55, 0xc2, 0x9c, 0x76, 0xe2, 0xd4, 0x26, 0xfa, 0x6d, 0xca,
    0xb4, 0x44, 0x35, 0x11, 0x1c, 0xf2, 0x88, 0x58, 0xc9, 0xa0, 0x29, 0xc4,
    0x9e, 0x02, 0x89, 0xb4, 0x28, 0x1a
};

/* The same with a key of 512 bits: 01..40 */
static const unsigned char keybag_512[] = {
    0x2a, 0xfa, 0x81, 0x56, 0xd6, 0x7b, 0x75, 0x48, 0xc7, 0xea, 0xd3, 0x9b,
    0x76, 0x44, 0x7f, 0x5c, 0x2c, 0x94, 0x1c, 0x34, 0x6d, 0x3a, 0xb3, 0x2c,
    0x83, 0x9a, 0x22, 0x10, 0xa8, 0xe4, 0xc1, 0xa4, 0xf7, 0x54, 0xa0, 0x8c,
    0xf2, 0x67, 0xe9, 0xc9, 0x6c, 0xbb, 0x23, 0x0b, 0x0c, 0xce, 0xc4, 0xb8,
    0xdc, 0xfb, 0x93, 0x35, 0xfd, 0xe0, 0x93, 0xa6, 0xce, 0xc0, 0x7d, 0x1e,
    0xf0, 0xfc, 0x51, 0x14, 0x7c, 0xbd, 0x84, 0xbf, 0xea, 0x94, 0x4d, 0x8f,
    0x24, 0x38, 0x47, 0xb1, 0xa3, 0xbd, 0xad, 0x7b, 0x43, 0x25, 0x34, 0x4d,
    0x82, 0xc0, 0xb4, 0x40, 0x54, 0x80, 0xb3, 0x5e, 0xf8, 0xee, 0xd7, 0x4f,
    0x70, 0xe2, 0xc5, 0x56, 0xf8, 0xc1, 0xa7, 0x5e, 0xb4, 0x35, 0x51, 0x72,
    0xb7, 0xfa, 0x0e, 0x2a, 0x52, 0xf7, 0x44, 0xbb, 0x57, 0xd9, 0x42, 0xde,
    0xeb, 0xec, 0x53, 0x06, 0xe9, 0xd1, 0x9d, 0xd2, 0xa4, 0xae, 0x08, 0xef,
    0x44, 0x3e, 0x4b, 0x52, 0x56, 0x79, 0xb8, 0x1a, 0x2b, 0x2b, 0x77, 0xa8,
    0x03, 0x14, 0x58, 0xf2, 0xdb, 0x49, 0xef, 0x0d, 0x82, 0x61, 0x67, 0xa0,
    0x6a, 0xb7, 0x58, 0x96, 0x5b, 0x90, 0xa5
};

/* Returns the length of the decrypted key, 0 for an error */
static int decrypt_keybag(const struct context *c, const char *password,
                          const unsigned char *in, size_t inlen,
                          unsigned char out[512])
{
    /* SEQUENCE { OCTET STRING salt, INTEGER 5 } */
    static const unsigned char pbe_params[] = {
        0x30, 0x15, 0x04, 0x10, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x02, 0x01, 0x05
    };
    const unsigned char *p = pbe_params;
    unsigned char *copy;
    EVP_CIPHER_CTX *ctx;
    ASN1_OBJECT *pbe;
    ASN1_TYPE *type;
    int ret, len = 0;

    /* the exact size, for the memory checkers */
    T(copy = OPENSSL_memdup(in, inlen));
    T(pbe = OBJ_txt2obj("1.2.840.113549.1.12.1.80", 1));
    T(type = d2i_ASN1_TYPE(NULL, &p, sizeof(pbe_params)));
    T(ctx = EVP_CIPHER_CTX_new());
    T(EVP_PBE_CipherInit_ex(pbe, password, (int)strlen(password), type, ctx, 0,
                            c->libctx, NULL) > 0);
    ret = EVP_DecryptUpdate(ctx, out, &len, copy, (int)inlen) > 0 ? len : 0;
    EVP_CIPHER_CTX_free(ctx);
    ASN1_TYPE_free(type);
    ASN1_OBJECT_free(pbe);
    OPENSSL_free(copy);
    return ret;
}

static void read_keybag(const struct context *c)
{
    unsigned char out[512], key[64];
    int i, len;

    for (i = 0; i < (int)sizeof(key); i++)
        key[i] = (unsigned char)(i + 1);
    /* PrivateKeyInfo, the key is the last */
    len = decrypt_keybag(c, "password", keybag, sizeof(keybag), out);
    T(len > 32 && memcmp(out + len - 32, key, 32) == 0);
    len = decrypt_keybag(c, "password", keybag_512, sizeof(keybag_512), out);
    T(len > 64 && memcmp(out + len - 64, key, 64) == 0);
}

/*
 * Damaged keybags: an error or another key, but nothing else (it is for the
 * memory checkers mostly). There is no MAC that could find every change.
 */
static void test_damaged_keybags(void)
{
    static const struct {
        const unsigned char *data;
        size_t len;
    } bags[] = {
        { keybag, sizeof(keybag) }, { keybag_512, sizeof(keybag_512) }
    };
    unsigned char out[512], copy[sizeof(keybag_512)];
    struct context c;
    size_t i, j;
    int bit;

    context_load(&c);
    for (i = 0; i < sizeof(bags) / sizeof(bags[0]); i++) {
        T(decrypt_keybag(&c, "Password", bags[i].data, bags[i].len, out) == 0);
        for (j = 1; j < bags[i].len; j++)
            T(decrypt_keybag(&c, "password", bags[i].data, j, out) == 0);
        for (j = 0; j < bags[i].len; j++) {
            for (bit = 0; bit < 8; bit++) {
                memcpy(copy, bags[i].data, bags[i].len);
                copy[j] ^= 1 << bit;
                decrypt_keybag(&c, "password", copy, bags[i].len, out);
            }
        }
        ERR_clear_error();
    }
    context_free(&c);
    printf("damaged keybags: no crash\n");
}

static void test_own_context(void)
{
    static const struct {
        const char *alg, *paramset;
    } keys[] = {
        { "gost2012_256", "TCA" },
        { "gost2012_512", "A" },
    };
    struct context c;
    int macs = 0, mds = 0;
    size_t i;

    context_load(&c);
    EVP_MAC_do_all_provided(c.libctx, use_mac, &macs);
    EVP_MD_do_all_provided(c.libctx, use_md, &mds);
    T(macs >= 6 && mds >= 3);
    read_keybag(&c);

    for (i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
        EVP_PKEY *a = keygen(&c, keys[i].alg, keys[i].paramset);
        EVP_PKEY *b = keygen(&c, keys[i].alg, keys[i].paramset);
        unsigned char s1[64], s2[64];
        size_t len;

        transport(&c, a, "gost89", 8);
        transport(&c, a, "magma-ctr-acpkm", 32);
        transport(&c, a, "kuznyechik-ctr-acpkm", 32);
        /* VKO and KEG */
        len = derive(&c, a, b, 8, s1, sizeof(s1));
        T(len == 32 && derive(&c, b, a, 8, s2, sizeof(s2)) == len);
        T(memcmp(s1, s2, len) == 0);
        len = derive(&c, a, b, 32, s1, sizeof(s1));
        T(len == 64 && derive(&c, b, a, 32, s2, sizeof(s2)) == len);
        T(memcmp(s1, s2, len) == 0);
        EVP_PKEY_free(a);
        EVP_PKEY_free(b);
    }
    context_free(&c);
    printf("in its own context: %d digests, %d MACs, key transport, "
           "key agreement and keybag work\n", mds, macs);
}

/*
 * A generator that is not ready: it makes the random numbers of the context
 * fail. Without |stop| the context gets a usual generator again.
 */
static void stop_generator(OSSL_LIB_CTX *libctx, int stop)
{
    EVP_RAND_CTX *rand[2] = { NULL, NULL };
    int i;

    if (stop) {
        EVP_RAND *test;

        T(test = EVP_RAND_fetch(libctx, "TEST-RAND", NULL));
        for (i = 0; i < 2; i++)
            T(rand[i] = EVP_RAND_CTX_new(test, NULL));
        EVP_RAND_free(test);
    }
    T(RAND_set0_public(libctx, rand[0]));
    T(RAND_set0_private(libctx, rand[1]));
}

static int try_keygen(const struct context *c, const char *alg,
                      const char *paramset)
{
    EVP_PKEY_CTX *ctx;
    EVP_PKEY *pkey = NULL;
    int ret;

    T(ctx = EVP_PKEY_CTX_new_from_name(c->libctx, alg, NULL));
    T(EVP_PKEY_keygen_init(ctx) > 0);
    if (paramset != NULL)
        T(EVP_PKEY_CTX_ctrl_str(ctx, "paramset", paramset) > 0);
    ret = EVP_PKEY_keygen(ctx, &pkey) > 0;
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(ctx);
    return ret;
}

static int try_sign(const struct context *c, EVP_PKEY *pkey)
{
    EVP_MD_CTX *ctx;
    unsigned char sig[128];
    size_t len = sizeof(sig);
    int ret;

    T(ctx = EVP_MD_CTX_new());
    T(EVP_DigestSignInit_ex(ctx, NULL, "md_gost12_256", c->libctx, NULL, pkey,
                            NULL) > 0);
    ret = EVP_DigestSign(ctx, sig, &len, msg, sizeof(msg)) > 0;
    EVP_MD_CTX_free(ctx);
    return ret;
}

/* |alg_cipher| is NULL for GOST 28147-89 */
static int try_transport(const struct context *c, EVP_PKEY *pkey,
                         const char *alg_cipher)
{
    EVP_PKEY_CTX *ctx;
    unsigned char key[32] = { 1 }, out[512];
    size_t len = sizeof(out);
    int ret;

    T(ctx = EVP_PKEY_CTX_new_from_pkey(c->libctx, pkey, NULL));
    T(EVP_PKEY_encrypt_init(ctx) > 0);
    if (alg_cipher != NULL) {
        OSSL_PARAM params[2];

        params[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_CIPHER,
                                                     (char *)alg_cipher, 0);
        params[1] = OSSL_PARAM_construct_end();
        T(EVP_PKEY_CTX_set_params(ctx, params) > 0);
    }
    ret = EVP_PKEY_encrypt(ctx, out, &len, key, sizeof(key)) > 0;
    EVP_PKEY_CTX_free(ctx);
    return ret;
}

/* The random key of a cipher and the seed of CTR-ACPKM */
static int try_cipher(const struct context *c, const char *name, int seed)
{
    EVP_CIPHER *cipher;
    EVP_CIPHER_CTX *ctx;
    unsigned char key[32] = { 1 }, iv[16] = { 0 };
    int ret;

    T(cipher = EVP_CIPHER_fetch(c->libctx, name, NULL));
    T(ctx = EVP_CIPHER_CTX_new());
    if (seed) {
        ret = EVP_EncryptInit_ex2(ctx, cipher, key, iv, NULL) > 0;
    } else {
        /* Magma takes a seed here already */
        ret = EVP_EncryptInit_ex2(ctx, cipher, NULL, NULL, NULL) > 0
            && EVP_CIPHER_CTX_rand_key(ctx, key) > 0;
    }
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);
    return ret;
}

/*
 * Secrets are made with the generator of the application's context: if it
 * fails, nothing else is used instead. Other contexts do not notice that.
 */
static void test_generator(void)
{
    static const char *const ciphers[] = {
        "gost89", "magma-cbc", "kuznyechik-cbc"
    };
    static const char *const seeds[] = {
        "magma-ctr-acpkm", "magma-ctr-acpkm-omac",
        "kuznyechik-ctr-acpkm", "kuznyechik-ctr-acpkm-omac"
    };
    struct context c, other;
    EVP_PKEY *pkey;
    unsigned int stop, i;

    context_load(&c);
    context_load(&other);
    pkey = keygen(&c, "gost2012_256", "A");
    for (stop = 0; stop < 3; stop++) {
        int works = stop != 1;

        stop_generator(c.libctx, !works);
#define CHECK(e) \
        do { \
            int got = (e); \
            printf("generator %s: %s %s\n", works ? "works" : "fails", #e, \
                   got ? "works" : "fails"); \
            T(got == works); \
            ERR_clear_error(); \
        } while (0)
        CHECK(try_keygen(&c, "gost2001", "A"));
        CHECK(try_keygen(&c, "gost2012_256", "A"));
        CHECK(try_keygen(&c, "gost2012_512", "A"));
        CHECK(try_keygen(&c, "magma-mac", NULL));
        CHECK(try_sign(&c, pkey));
        CHECK(try_transport(&c, pkey, NULL));
        CHECK(try_transport(&c, pkey, "magma-ctr"));
        CHECK(try_transport(&c, pkey, "kuznyechik-ctr"));
        for (i = 0; i < sizeof(ciphers) / sizeof(ciphers[0]); i++)
            CHECK(try_cipher(&c, ciphers[i], 0));
        for (i = 0; i < sizeof(seeds) / sizeof(seeds[0]); i++)
            CHECK(try_cipher(&c, seeds[i], 1));
#undef CHECK
        T(try_keygen(&other, "gost2012_256", "A"));
    }
    EVP_PKEY_free(pkey);
    context_free(&other);
    context_free(&c);
}

/* GOST-HASH-DRBG is selected for one context only */
static void test_gost_generator(void)
{
    struct context c;
    EVP_RAND_CTX *rand;
    EVP_PKEY *pkey;

    context_load(&c);
    T(RAND_set_DRBG_type(c.libctx, "GOST-HASH-DRBG", NULL, NULL, NULL));
    use(&c);
    pkey = keygen(&c, "gost2012_512", "A");
    EVP_PKEY_free(pkey);
    T(try_cipher(&c, "kuznyechik-ctr-acpkm", 1));
    T(rand = RAND_get0_private(c.libctx));
    T(EVP_RAND_is_a(EVP_RAND_CTX_get0_rand(rand), "GOST-HASH-DRBG"));
    T(rand = RAND_get0_private(NULL));
    T(!EVP_RAND_is_a(EVP_RAND_CTX_get0_rand(rand), "GOST-HASH-DRBG"));
    context_free(&c);
}

/*
 * A context without the "default" provider has no generator: the one of the
 * default library context is used. But not if a generator is selected there
 * and fails.
 */
static void test_no_generator(void)
{
    struct context c = { NULL, NULL, NULL };
    OSSL_PROVIDER *deflt;
    unsigned char byte;

    T(c.libctx = OSSL_LIB_CTX_new());
    T(c.gost = OSSL_PROVIDER_load(c.libctx, PROVIDER));
    T(RAND_bytes_ex(c.libctx, &byte, 1, 0) <= 0);
    ERR_clear_error();
    T(try_keygen(&c, "gost2012_256", "A"));
    T(try_cipher(&c, "magma-ctr-acpkm", 1));
    T(ERR_peek_error() == 0);
    OSSL_PROVIDER_unload(c.gost);
    OSSL_LIB_CTX_free(c.libctx);

    /* the application has selected a generator that cannot be loaded */
    T(c.libctx = OSSL_LIB_CTX_new());
    T(RAND_set_DRBG_type(c.libctx, "no-such-generator", NULL, NULL, NULL));
    T(deflt = OSSL_PROVIDER_load(c.libctx, "default"));
    T(c.gost = OSSL_PROVIDER_load(c.libctx, PROVIDER));
    T(!try_keygen(&c, "gost2012_256", "A"));
    T(!try_cipher(&c, "magma-ctr-acpkm", 1));
    ERR_clear_error();
    OSSL_PROVIDER_unload(c.gost);
    OSSL_PROVIDER_unload(deflt);
    OSSL_LIB_CTX_free(c.libctx);
}

int main(void)
{
    T(OPENSSL_init_crypto(OPENSSL_INIT_LOAD_CONFIG, NULL));
    /* first, when nothing is initialized yet */
    test_threads();
    test_reload();
    test_free_order(0);
    test_free_order(1);
    test_own_context();
    test_damaged_keybags();
    test_generator();
    test_gost_generator();
    test_no_generator();
    T(!OSSL_PROVIDER_available(NULL, PROVIDER));
    return 0;
}
