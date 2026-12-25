/*
 * Several threads use the algorithms and the same keys at the same time, with
 * the engine or with the provider in the default library context. Nothing is
 * used before the threads start, except what the keys need. Library contexts
 * of the threads' own are in test_libctx.c (provider only).
 *
 * Most errors are seen only by ThreadSanitizer (-DTSAN=1 of cmake).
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
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#ifndef OPENSSL_NO_ENGINE
# include <openssl/engine.h>
#endif
#include <openssl/objects.h>
#include <openssl/provider.h>
#include <openssl/x509.h>

#define T(e) \
    if (!(e)) { \
        ERR_print_errors_fp(stderr); \
        OpenSSLDie(__FILE__, __LINE__, #e); \
    }

#define N(a) (sizeof(a) / sizeof((a)[0]))

#define THREADS 8
#define LOOPS 12

static const char *const digests[] = {
    "md_gost94", "md_gost12_256", "md_gost12_512"
};
static const char *const ciphers[] = {
    "gost89", "gost89-cnt-12", "gost89-cbc", "magma-cbc", "magma-ctr",
    "magma-ctr-acpkm", "kuznyechik-ecb", "kuznyechik-cbc", "kuznyechik-ofb",
    "kuznyechik-cfb", "kuznyechik-ctr", "kuznyechik-ctr-acpkm"
};
/* These take a random seed, the result is always another one */
static const char *const seeded_ciphers[] = {
    "magma-ctr-acpkm-omac", "kuznyechik-ctr-acpkm-omac"
};
static const struct {
    const char *alg, *paramset, *digest;
} keys[] = {
    { "gost2001", "A", "md_gost94" },
    { "gost2012_256", "TCA", "md_gost12_256" },
    { "gost2012_512", "A", "md_gost12_512" },
};

static const unsigned char msg[96] = "message";

/* Used by all the threads, not changed */
static EVP_PKEY *shared[N(keys)];
static unsigned char *shared_pub[N(keys)];
static int shared_pub_len[N(keys)];

/* Every thread has to get the same */
static struct result {
    unsigned char md[N(digests)][EVP_MAX_MD_SIZE];
    unsigned char ct[N(ciphers)][sizeof(msg)];
} results[THREADS];

static int provider;

static EVP_MD *md_get(const char *name)
{
    return provider ? EVP_MD_fetch(NULL, name, NULL)
                    : (EVP_MD *)EVP_get_digestbyname(name);
}

static EVP_CIPHER *cipher_get(const char *name)
{
    return provider ? EVP_CIPHER_fetch(NULL, name, NULL)
                    : (EVP_CIPHER *)EVP_get_cipherbyname(name);
}

static EVP_PKEY *keygen(size_t i)
{
    EVP_PKEY_CTX *ctx;
    EVP_PKEY *pkey = NULL;

    T(ctx = provider ? EVP_PKEY_CTX_new_from_name(NULL, keys[i].alg, NULL)
                     : EVP_PKEY_CTX_new_id(OBJ_txt2nid(keys[i].alg), NULL));
    T(EVP_PKEY_keygen_init(ctx) > 0);
    T(EVP_PKEY_CTX_ctrl_str(ctx, "paramset", keys[i].paramset) > 0);
    T(EVP_PKEY_keygen(ctx, &pkey) > 0);
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

static void use_digests(struct result *r)
{
    size_t i;

    for (i = 0; i < N(digests); i++) {
        EVP_MD *md;

        T(md = md_get(digests[i]));
        T(EVP_Digest(msg, sizeof(msg), r->md[i], NULL, md, NULL) > 0);
        EVP_MD_free(md);
    }
}

static void encrypt(const char *name, unsigned char out[sizeof(msg)])
{
    static const unsigned char key[32] = { 1 }, iv[16] = { 2 };
    EVP_CIPHER *cipher;
    EVP_CIPHER_CTX *ctx;
    int len;

    T(cipher = cipher_get(name));
    T(ctx = EVP_CIPHER_CTX_new());
    T(EVP_EncryptInit_ex(ctx, cipher, NULL, key, iv) > 0);
    T(EVP_CIPHER_CTX_set_padding(ctx, 0) > 0);
    T(EVP_EncryptUpdate(ctx, out, &len, msg, sizeof(msg)) > 0);
    T(len == sizeof(msg));
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);
}

/* The signature of |priv| is checked with |pub| */
static void sign_verify(EVP_PKEY *priv, EVP_PKEY *pub, const char *digest)
{
    unsigned char sig[128];
    size_t len = sizeof(sig);
    EVP_MD_CTX *ctx;
    EVP_MD *md;

    T(md = md_get(digest));
    T(ctx = EVP_MD_CTX_new());
    T(EVP_DigestSignInit(ctx, NULL, md, NULL, priv) > 0);
    T(EVP_DigestSign(ctx, sig, &len, msg, sizeof(msg)) > 0);
    EVP_MD_CTX_free(ctx);
    T(ctx = EVP_MD_CTX_new());
    T(EVP_DigestVerifyInit(ctx, NULL, md, NULL, pub) > 0);
    T(EVP_DigestVerify(ctx, sig, len, msg, sizeof(msg)) > 0);
    EVP_MD_CTX_free(ctx);
    EVP_MD_free(md);
}

static void key_transport(EVP_PKEY *pkey)
{
    unsigned char key[32] = { 3 }, got[32], out[512];
    size_t len = sizeof(out), gotlen = sizeof(got);
    EVP_PKEY_CTX *ctx;

    T(ctx = EVP_PKEY_CTX_new(pkey, NULL));
    T(EVP_PKEY_encrypt_init(ctx) > 0);
    T(EVP_PKEY_encrypt(ctx, out, &len, key, sizeof(key)) > 0);
    EVP_PKEY_CTX_free(ctx);
    T(ctx = EVP_PKEY_CTX_new(pkey, NULL));
    T(EVP_PKEY_decrypt_init(ctx) > 0);
    T(EVP_PKEY_decrypt(ctx, got, &gotlen, out, len) > 0);
    EVP_PKEY_CTX_free(ctx);
    T(gotlen == sizeof(key) && memcmp(got, key, sizeof(key)) == 0);
}

static void use_keys(size_t i)
{
    const unsigned char *p = shared_pub[i];
    unsigned char *der = NULL;
    EVP_PKEY *own, *pub;
    int len;

    /* the key of all the threads, as the key of a server */
    T(pub = d2i_PUBKEY(NULL, &p, shared_pub_len[i]));
    sign_verify(shared[i], pub, keys[i].digest);
    sign_verify(shared[i], shared[i], keys[i].digest);
    EVP_PKEY_free(pub);
    key_transport(shared[i]);

    T(own = keygen(i));
    sign_verify(own, own, keys[i].digest);
    T((len = i2d_PrivateKey(own, &der)) > 0);
    OPENSSL_clear_free(der, len);
    EVP_PKEY_free(own);
}

static void use_all(int id)
{
    struct result *r = &results[id];
    unsigned char out[sizeof(msg)];
    size_t i;
    int loop;

    for (loop = 0; loop < LOOPS; loop++) {
        use_digests(r);
        for (i = 0; i < N(ciphers); i++)
            encrypt(ciphers[i], r->ct[i]);
        for (i = 0; i < N(seeded_ciphers); i++)
            encrypt(seeded_ciphers[i], out);
        use_keys((size_t)(id + loop) % N(keys));
    }
}

#ifndef OPENSSL_NO_ENGINE
/*
 * One thread changes the default S-boxes, the others use them. It is not
 * defined which of them are used, the results are not compared.
 */
static void change_params(int id)
{
    static const char *const params[] = {
        "id-Gost28147-89-CryptoPro-A-ParamSet",
        "id-Gost28147-89-CryptoPro-B-ParamSet",
        "id-tc26-gost-28147-param-Z"
    };
    unsigned char out[sizeof(msg)];
    ENGINE *e = NULL;
    int i;

    if (id == 0)
        T(e = ENGINE_by_id("gost"));
    for (i = 0; i < 300; i++) {
        if (id == 0) {
            T(ENGINE_ctrl_cmd_string(e, "CRYPT_PARAMS", params[i % N(params)],
                                     0) > 0);
        } else {
            encrypt("gost89", out);
        }
    }
    ENGINE_free(e);
}
#endif

/* --- threads --- */

static struct thread_arg {
    void (*fn)(int id);
    int id;
} args[THREADS];

#ifdef _WIN32
static DWORD WINAPI thread_main(LPVOID arg)
{
    struct thread_arg *a = arg;

    a->fn(a->id);
    OPENSSL_thread_stop();
    return 0;
}
#else
static void *thread_main(void *arg)
{
    struct thread_arg *a = arg;

    a->fn(a->id);
    return NULL;
}
#endif

static void run(void (*fn)(int id))
{
#ifdef _WIN32
    HANDLE thread[THREADS];
#else
    pthread_t thread[THREADS];
#endif
    int i;

    for (i = 0; i < THREADS; i++) {
        args[i].fn = fn;
        args[i].id = i;
#ifdef _WIN32
        T((thread[i] = CreateThread(NULL, 0, thread_main, &args[i], 0, NULL)) != NULL);
#else
        T(pthread_create(&thread[i], NULL, thread_main, &args[i]) == 0);
#endif
    }
    for (i = 0; i < THREADS; i++) {
#ifdef _WIN32
        T(WaitForSingleObject(thread[i], INFINITE) == WAIT_OBJECT_0);
        CloseHandle(thread[i]);
#else
        T(pthread_join(thread[i], NULL) == 0);
#endif
    }
}

int main(void)
{
    size_t i;

    T(OPENSSL_init_crypto(OPENSSL_INIT_LOAD_CONFIG, NULL));
    provider = OSSL_PROVIDER_available(NULL, "gostprov");
    for (i = 0; i < N(keys); i++) {
        T(shared[i] = keygen(i));
        T((shared_pub_len[i] = i2d_PUBKEY(shared[i], &shared_pub[i])) > 0);
    }

    run(use_all);
    for (i = 1; i < THREADS; i++)
        T(memcmp(&results[0], &results[i], sizeof(results[0])) == 0);
    printf("%s, %d threads: the results are the same\n",
           provider ? "provider" : "engine", THREADS);

#ifndef OPENSSL_NO_ENGINE
    if (!provider) {
        run(change_params);
        printf("engine: a parameter is changed while it is used\n");
    }
#endif

    for (i = 0; i < N(keys); i++) {
        EVP_PKEY_free(shared[i]);
        OPENSSL_free(shared_pub[i]);
    }
    return 0;
}
