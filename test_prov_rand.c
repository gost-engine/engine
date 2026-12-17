/*
 * Test the random generator of the provider, R 1323565.1.006-2017.
 *
 * The recommendation has no control examples. The blocks U_j are made here
 * from its formulas and hashed with EVP_Digest(), which test_digest checks
 * with the examples of GOST R 34.11-2012.
 *
 * Contents licensed under the terms of the OpenSSL license
 * See https://www.openssl.org/source/license.html for details
 */

#include <stdio.h>
#include <string.h>
#ifndef _WIN32
# include <sys/types.h>
# include <sys/wait.h>
# include <unistd.h>
#endif
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/rand.h>

#define T(e) \
    if (!(e)) { \
        ERR_print_errors_fp(stderr); \
        OpenSSLDie(__FILE__, __LINE__, #e); \
    }

#define NAME "GOST-HASH-DRBG"
#define K_SIZE 48
#define MAX_OUT 200

/* C_first || C_(first+1) || ..., in the order of bytes in memory */
static void expected(const char *digest, const unsigned char *k,
                     unsigned int first, unsigned char *out, size_t len)
{
    EVP_MD *md = EVP_MD_fetch(NULL, digest, NULL);
    unsigned char u[63], c[64];
    unsigned int c_len;

    T(md);
    for (; len > 0; first++) {
        size_t n;

        /* the counter of l = 512 - 384 - 8 = 120 bits and K */
        memset(u, 0, sizeof(u));
        u[0] = (unsigned char)first;
        u[1] = (unsigned char)(first >> 8);
        memcpy(u + 15, k, K_SIZE);
        T(EVP_Digest(u, sizeof(u), c, &c_len, md, NULL));
        n = len < c_len ? len : c_len;
        memcpy(out, c, n);
        out += n;
        len -= n;
    }
    EVP_MD_free(md);
}

/* A source that gives the bytes one after another */
static EVP_RAND_CTX *new_source(unsigned char *entropy, size_t len)
{
    EVP_RAND *rand = EVP_RAND_fetch(NULL, "TEST-RAND", NULL);
    EVP_RAND_CTX *ctx;
    unsigned int strength = 256;
    OSSL_PARAM params[3];

    T(rand);
    T(ctx = EVP_RAND_CTX_new(rand, NULL));
    EVP_RAND_free(rand);
    params[0] = OSSL_PARAM_construct_uint(OSSL_RAND_PARAM_STRENGTH, &strength);
    params[1] = OSSL_PARAM_construct_octet_string(OSSL_RAND_PARAM_TEST_ENTROPY,
                                                  entropy, len);
    params[2] = OSSL_PARAM_construct_end();
    T(EVP_RAND_instantiate(ctx, 256, 0, NULL, 0, params));
    return ctx;
}

static EVP_RAND_CTX *new_ctx(EVP_RAND_CTX *parent)
{
    EVP_RAND *rand = EVP_RAND_fetch(NULL, NAME, NULL);
    EVP_RAND_CTX *ctx;

    T(rand);
    T(ctx = EVP_RAND_CTX_new(rand, parent));
    EVP_RAND_free(rand);
    return ctx;
}

static void test_sequence(const char *digest, size_t size)
{
    unsigned char k[K_SIZE], out[MAX_OUT], exp[MAX_OUT];
    EVP_RAND_CTX *source, *ctx;
    OSSL_PARAM params[3];
    unsigned int blocks, no_limit = 0;
    size_t i;

    for (i = 0; i < sizeof(k); i++)
        k[i] = (unsigned char)(i * 5 + 1);
    source = new_source(k, sizeof(k));
    ctx = new_ctx(source);

    /* not seeded yet */
    T(EVP_RAND_generate(ctx, out, 1, 0, 0, NULL, 0) <= 0);
    ERR_clear_error();

    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_DRBG_PARAM_DIGEST,
                                                 (char *)digest, 0);
    params[1] = OSSL_PARAM_construct_uint(OSSL_DRBG_PARAM_RESEED_REQUESTS,
                                          &no_limit);
    params[2] = OSSL_PARAM_construct_end();
    T(EVP_RAND_instantiate(ctx, 256, 0, NULL, 0, params) > 0);

    /* q = 0; q > 0 and r = 0; q > 0 and r > 0 */
    blocks = 1;
    for (i = 0; i < 3; i++) {
        const size_t lens[] = { size - 7, 2 * size, 3 * size + 5 };
        size_t len = lens[i] < MAX_OUT ? lens[i] : MAX_OUT;

        memset(out, 0xa5, sizeof(out));
        T(EVP_RAND_generate(ctx, out, len, 256, 0, NULL, 0) > 0);
        expected(digest, k, blocks, exp, len);
        T(memcmp(out, exp, len) == 0);
        T(len == MAX_OUT || out[len] == 0xa5);
        /* the next request starts with a new block */
        blocks += (unsigned int)((len + size - 1) / size);
    }

    /* the carry of the counter */
    for (; blocks < 300; blocks++) {
        T(EVP_RAND_generate(ctx, out, 8, 0, 0, NULL, 0) > 0);
        expected(digest, k, blocks, exp, 8);
        T(memcmp(out, exp, 8) == 0);
    }

    T(EVP_RAND_uninstantiate(ctx) > 0);
    T(EVP_RAND_verify_zeroization(ctx) > 0);
    EVP_RAND_CTX_free(ctx);
    EVP_RAND_CTX_free(source);
    printf("%s: passed\n", digest);
}

static void set_entropy(EVP_RAND_CTX *source, unsigned char *entropy, size_t len)
{
    OSSL_PARAM params[2];

    params[0] = OSSL_PARAM_construct_octet_string(OSSL_RAND_PARAM_TEST_ENTROPY,
                                                  entropy, len);
    params[1] = OSSL_PARAM_construct_end();
    T(EVP_RAND_CTX_set_params(source, params) > 0);
}

static void check_next(EVP_RAND_CTX *ctx, const unsigned char *k,
                       unsigned int block)
{
    unsigned char out[32], exp[32];

    T(EVP_RAND_generate(ctx, out, sizeof(out), 0, 0, NULL, 0) > 0);
    expected("md_gost12_512", k, block, exp, sizeof(exp));
    T(memcmp(out, exp, sizeof(out)) == 0);
}

static void test_reseed(void)
{
    unsigned char k1[K_SIZE], k2[K_SIZE], k3[K_SIZE + 1], h[64], out[32];
    EVP_RAND_CTX *source, *ctx;
    unsigned int requests = 2, i;
    OSSL_PARAM params[2];
    EVP_MD *md = EVP_MD_fetch(NULL, "md_gost12_512", NULL);

    T(md);
    for (i = 0; i < K_SIZE; i++) {
        k1[i] = (unsigned char)(i * 3 + 7);
        k2[i] = (unsigned char)(i * 9 + 2);
    }
    for (i = 0; i < sizeof(k3); i++)
        k3[i] = (unsigned char)(i * 11 + 5);

    source = new_source(k1, K_SIZE);
    ctx = new_ctx(source);
    params[0] = OSSL_PARAM_construct_uint(OSSL_DRBG_PARAM_RESEED_REQUESTS,
                                          &requests);
    params[1] = OSSL_PARAM_construct_end();
    T(EVP_RAND_instantiate(ctx, 0, 0, NULL, 0, params) > 0);

    /* a new K after two requests */
    set_entropy(source, k2, K_SIZE);
    check_next(ctx, k1, 1);
    check_next(ctx, k1, 2);
    check_next(ctx, k2, 1);

    /* the data of the caller is added to the entropy and does not replace it */
    T(EVP_RAND_reseed(ctx, 0, (const unsigned char *)"abc", 3,
                      (const unsigned char *)"de", 2) > 0);
    T(EVP_Digest("abcde", 5, h, NULL, md, NULL));
    for (i = 0; i < K_SIZE; i++)
        h[i] ^= k2[i];
    check_next(ctx, h, 1);

    /* a longer seed is hashed */
    set_entropy(source, k3, sizeof(k3));
    T(EVP_RAND_reseed(ctx, 0, NULL, 0, NULL, 0) > 0);
    T(EVP_Digest(k3, sizeof(k3), h, NULL, md, NULL));
    check_next(ctx, h, 1);

    /* a short one is an error: there is no output until a good seed */
    set_entropy(source, k3, K_SIZE - 1);
    T(EVP_RAND_reseed(ctx, 0, NULL, 0, NULL, 0) <= 0);
    T(EVP_RAND_get_state(ctx) == EVP_RAND_STATE_ERROR);
    memset(out, 0xa5, sizeof(out));
    T(EVP_RAND_generate(ctx, out, sizeof(out), 0, 0, NULL, 0) <= 0);
    T(out[0] == 0xa5 && memcmp(out, out + 1, sizeof(out) - 1) == 0);
    set_entropy(source, k1, K_SIZE);
    check_next(ctx, k1, 1);

    /* a wrong hash function */
    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_DRBG_PARAM_DIGEST,
                                                 "SHA256", 0);
    T(EVP_RAND_CTX_set_params(ctx, params) <= 0);

    EVP_MD_free(md);
    EVP_RAND_CTX_free(ctx);
    EVP_RAND_CTX_free(source);
    ERR_clear_error();
    printf("reseed: passed\n");
}

/* With no parent the entropy is of libcrypto */
static void test_no_parent(void)
{
    static unsigned char big[3 * 65536 + 1];
    unsigned char out[2][32];
    EVP_RAND_CTX *ctx[2];
    int i;

    for (i = 0; i < 2; i++) {
        ctx[i] = new_ctx(NULL);
        T(EVP_RAND_instantiate(ctx[i], 0, 0, NULL, 0, NULL) > 0);
        T(EVP_RAND_generate(ctx[i], out[i], 32, 0, 0, NULL, 0) > 0);
    }
    T(memcmp(out[0], out[1], 32) != 0);
    /* longer than the limit of one request */
    T(EVP_RAND_generate(ctx[0], big, sizeof(big), 0, 0, NULL, 0) > 0);
    T(memcmp(big, big + 65536, 64) != 0);
    EVP_RAND_CTX_free(ctx[0]);
    EVP_RAND_CTX_free(ctx[1]);
    printf("no parent: passed\n");
}

/* As the generator of RAND_bytes() */
static void test_default(void)
{
    unsigned char a[32], b[32];
    EVP_RAND_CTX *list[3];
    unsigned int count[2];
    OSSL_PARAM params[2];
    int i;

    T(RAND_set_DRBG_type(NULL, NAME, NULL, NULL, NULL) > 0);
    T(RAND_bytes(a, sizeof(a)) > 0);
    T(RAND_priv_bytes(b, sizeof(b)) > 0);
    T(memcmp(a, b, sizeof(a)) != 0);
    T(list[0] = RAND_get0_primary(NULL));
    T(list[1] = RAND_get0_public(NULL));
    T(list[2] = RAND_get0_private(NULL));
    for (i = 0; i < 3; i++)
        T(EVP_RAND_is_a(EVP_RAND_CTX_get0_rand(list[i]), NAME));

    /* a new seed of the primary generator reaches the others */
    for (i = 0; i < 2; i++) {
        params[0] = OSSL_PARAM_construct_uint(OSSL_DRBG_PARAM_RESEED_COUNTER,
                                              &count[i]);
        params[1] = OSSL_PARAM_construct_end();
        T(EVP_RAND_CTX_get_params(list[1], params) > 0);
        RAND_seed("some data", 9);
        T(RAND_bytes(a, sizeof(a)) > 0);
    }
    T(count[1] == count[0] + 1);

#ifndef _WIN32
    {
        int fd[2], status;
        pid_t pid;

        T(pipe(fd) == 0);
        T((pid = fork()) >= 0);
        if (pid == 0) {
            if (RAND_bytes(b, sizeof(b)) <= 0
                || write(fd[1], b, sizeof(b)) != sizeof(b))
                _exit(1);
            _exit(0);
        }
        T(RAND_bytes(a, sizeof(a)) > 0);
        T(read(fd[0], b, sizeof(b)) == sizeof(b));
        T(waitpid(pid, &status, 0) == pid && status == 0);
        close(fd[0]);
        close(fd[1]);
        T(memcmp(a, b, sizeof(a)) != 0);
    }
#endif
    printf("RAND_bytes: passed\n");
}

int main(void)
{
    OPENSSL_init_crypto(OPENSSL_INIT_LOAD_CONFIG, NULL);

    test_sequence("md_gost12_512", 64);
    test_sequence("md_gost12_256", 32);
    test_reseed();
    test_no_parent();
    test_default();
    return 0;
}
