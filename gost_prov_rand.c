/**********************************************************************
 *                       gost_prov_rand.c                             *
 *                                                                    *
 *       Provider random generator (OSSL_OP_RAND): the hash based     *
 *       generator of R 1323565.1.006-2017 with GOST R 34.11-2012     *
 *                                                                    *
 *     This file is distributed under the same license as OpenSSL     *
 **********************************************************************/

/*
 * R 1323565.1.006-2017, section 4, with m = 512 and s = 384:
 *
 *   U_0 = K || 0^l,  l = m - s - 8
 *   U_j = U_{j-1} + 1 (mod 2^(m-8))
 *   C_j = H(U_j),  R = C_j || R
 *   the last block is LSB_r(C_j)
 *
 * The strings are written there from right to left, as in GOST R 34.11-2012:
 * the rightmost byte is the first one in memory. So in memory U is the
 * counter of l bits, little endian, and then K; the blocks C_j follow each
 * other in the output, the last one gives its first bytes.
 *
 * The length of U is m - 8 bits, so that the hash takes it, with the
 * padding, as a single block.
 */

#include <string.h>
#include <time.h>
#ifndef _WIN32
# include <sys/types.h>
# include <unistd.h>
#endif
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/params.h>
#include "gost_prov.h"
#include "gost_lcl.h"
#include "gosthash2012.h"
#include "e_gost_err.h"

#define GOST_RAND_U_SIZE    63              /* (m - 8) / 8 */
#define GOST_RAND_K_SIZE    48              /* s / 8 */
#define GOST_RAND_CTR_SIZE  (GOST_RAND_U_SIZE - GOST_RAND_K_SIZE)
#define GOST_RAND_STRENGTH  256
#define GOST_RAND_MAX_REQUEST   (1 << 16)
/* a source may need more bytes to give 8 * GOST_RAND_K_SIZE bits of entropy */
#define GOST_RAND_MAX_SEED  1024

/* The defaults of OpenSSL, it sets its own for the generators of RAND_bytes() */
#define GOST_RAND_RESEED_REQUESTS       (1 << 8)
#define GOST_RAND_RESEED_TIME_INTERVAL  (60 * 60)

typedef struct {
    PROV_CTX *provctx;
    CRYPTO_RWLOCK *lock;        /* NULL until the locking is enabled */

    void *parent;
    OSSL_FUNC_rand_enable_locking_fn *parent_enable_locking;
    OSSL_FUNC_rand_lock_fn *parent_lock;
    OSSL_FUNC_rand_unlock_fn *parent_unlock;
    OSSL_FUNC_rand_get_ctx_params_fn *parent_get_ctx_params;
    OSSL_FUNC_rand_get_seed_fn *parent_get_seed;
    OSSL_FUNC_rand_clear_seed_fn *parent_clear_seed;

    int state;
    unsigned int hash_size;     /* in bytes: 64 or 32 */
    unsigned char u[GOST_RAND_U_SIZE];

    unsigned int requests;      /* since the last seeding */
    unsigned int reseed_requests;       /* 0: no limit */
    time_t seed_time;
    time_t reseed_time_interval;        /* 0: no limit */
    unsigned int reseed_counter;
    unsigned int parent_reseed_counter;
#ifndef _WIN32
    pid_t pid;
#endif
} GOST_RAND_CTX;

static OSSL_FUNC_rand_newctx_fn gost_rand_newctx;
static OSSL_FUNC_rand_freectx_fn gost_rand_freectx;
static OSSL_FUNC_rand_instantiate_fn gost_rand_instantiate;
static OSSL_FUNC_rand_uninstantiate_fn gost_rand_uninstantiate;
static OSSL_FUNC_rand_generate_fn gost_rand_generate;
static OSSL_FUNC_rand_reseed_fn gost_rand_reseed;
static OSSL_FUNC_rand_enable_locking_fn gost_rand_enable_locking;
static OSSL_FUNC_rand_lock_fn gost_rand_lock;
static OSSL_FUNC_rand_unlock_fn gost_rand_unlock;
static OSSL_FUNC_rand_gettable_ctx_params_fn gost_rand_gettable_ctx_params;
static OSSL_FUNC_rand_get_ctx_params_fn gost_rand_get_ctx_params;
static OSSL_FUNC_rand_settable_ctx_params_fn gost_rand_settable_ctx_params;
static OSSL_FUNC_rand_set_ctx_params_fn gost_rand_set_ctx_params;
static OSSL_FUNC_rand_verify_zeroization_fn gost_rand_verify_zeroization;
static OSSL_FUNC_rand_get_seed_fn gost_rand_get_seed;
static OSSL_FUNC_rand_clear_seed_fn gost_rand_clear_seed;

static void gost_rand_hash(const unsigned char *data, size_t len,
                           const unsigned char *data2, size_t len2,
                           unsigned char *out, unsigned int size)
{
    gost2012_hash_ctx hash;

    init_gost2012_hash_ctx(&hash, size * 8);
    if (len > 0)
        gost2012_hash_block(&hash, data, len);
    if (len2 > 0)
        gost2012_hash_block(&hash, data2, len2);
    gost2012_finish_hash(&hash, out);
    OPENSSL_cleanse(&hash, sizeof(hash));
}

/* R of the standard for the next t = 8 * outlen bits */
static void gost_rand_next(GOST_RAND_CTX *ctx, unsigned char *out, size_t outlen)
{
    unsigned char block[64];
    int i;

    while (outlen > 0) {
        size_t n = outlen < ctx->hash_size ? outlen : ctx->hash_size;

        for (i = 0; i < GOST_RAND_CTR_SIZE; i++) {
            if (++ctx->u[i] != 0)
                break;
        }
        gost_rand_hash(ctx->u, sizeof(ctx->u), NULL, 0, block, ctx->hash_size);
        memcpy(out, block, n);
        out += n;
        outlen -= n;
    }
    OPENSSL_cleanse(block, sizeof(block));
}

static int parent_lock(GOST_RAND_CTX *ctx)
{
    return ctx->parent_lock == NULL || ctx->parent_lock(ctx->parent);
}

static void parent_unlock(GOST_RAND_CTX *ctx)
{
    if (ctx->parent_unlock != NULL)
        ctx->parent_unlock(ctx->parent);
}

/* 0 if the parent does not count: a source of entropy */
static unsigned int parent_reseed_counter(GOST_RAND_CTX *ctx)
{
    OSSL_PARAM params[2];
    unsigned int counter = 0;

    if (ctx->parent == NULL || ctx->parent_get_ctx_params == NULL)
        return 0;

    params[0] = OSSL_PARAM_construct_uint(OSSL_DRBG_PARAM_RESEED_COUNTER,
                                          &counter);
    params[1] = OSSL_PARAM_construct_end();
    if (!parent_lock(ctx))
        return 0;
    if (!ctx->parent_get_ctx_params(ctx->parent, params))
        counter = 0;
    parent_unlock(ctx);
    return counter;
}

static int parent_is_strong(GOST_RAND_CTX *ctx)
{
    OSSL_PARAM params[2];
    unsigned int strength = 0;
    int ret;

    if (ctx->parent_get_ctx_params == NULL)
        return 0;

    params[0] = OSSL_PARAM_construct_uint(OSSL_RAND_PARAM_STRENGTH, &strength);
    params[1] = OSSL_PARAM_construct_end();
    if (!parent_lock(ctx))
        return 0;
    ret = ctx->parent_get_ctx_params(ctx->parent, params);
    parent_unlock(ctx);
    return ret && strength >= GOST_RAND_STRENGTH;
}

/*
 * Make K from the parent, or from the entropy source of libcrypto without a
 * parent. The data of the caller (RAND_add() for example) is only added to
 * K, modulo 2: it never replaces the entropy.
 */
static int gost_rand_seed(GOST_RAND_CTX *ctx, int prediction_resistance,
                          const unsigned char *data, size_t len,
                          const unsigned char *data2, size_t len2)
{
    unsigned char *seed = NULL, *k = ctx->u + GOST_RAND_CTR_SIZE;
    unsigned char digest[64];
    unsigned int counter = 0;
    size_t seed_len = 0, i;

    ctx->state = EVP_RAND_STATE_ERROR;

    if (ctx->parent != NULL) {
        if (ctx->parent_get_seed == NULL || !parent_is_strong(ctx))
            goto err;
        if (!parent_lock(ctx))
            goto err;
        seed_len = ctx->parent_get_seed(ctx->parent, &seed,
                                        GOST_RAND_K_SIZE * 8, GOST_RAND_K_SIZE,
                                        GOST_RAND_MAX_SEED,
                                        prediction_resistance,
                                        (unsigned char *)&ctx, sizeof(ctx));
        parent_unlock(ctx);
        /* the seeding may have made the parent reseed itself */
        counter = parent_reseed_counter(ctx);
    } else if (ctx->provctx->get_entropy != NULL) {
        seed_len = ctx->provctx->get_entropy(ctx->provctx->core_handle, &seed,
                                             GOST_RAND_K_SIZE * 8,
                                             GOST_RAND_K_SIZE,
                                             GOST_RAND_MAX_SEED);
    }

    memset(ctx->u, 0, GOST_RAND_CTR_SIZE);
    if (seed != NULL && seed_len == GOST_RAND_K_SIZE) {
        memcpy(k, seed, GOST_RAND_K_SIZE);
    } else if (seed != NULL && seed_len > GOST_RAND_K_SIZE) {
        gost_rand_hash(seed, seed_len, NULL, 0, digest, sizeof(digest));
        memcpy(k, digest, GOST_RAND_K_SIZE);
    }

    if (seed != NULL && seed_len > 0) {
        if (ctx->parent == NULL) {
            if (ctx->provctx->cleanup_entropy != NULL)
                ctx->provctx->cleanup_entropy(ctx->provctx->core_handle,
                                              seed, seed_len);
        } else if (ctx->parent_clear_seed != NULL && parent_lock(ctx)) {
            ctx->parent_clear_seed(ctx->parent, seed, seed_len);
            parent_unlock(ctx);
        }
    }
    if (seed_len < GOST_RAND_K_SIZE)
        goto err;

    if (len > 0 || len2 > 0) {
        gost_rand_hash(data, len, data2, len2, digest, sizeof(digest));
        for (i = 0; i < GOST_RAND_K_SIZE; i++)
            k[i] ^= digest[i];
    }
    OPENSSL_cleanse(digest, sizeof(digest));

    ctx->requests = 0;
    ctx->seed_time = time(NULL);
    ctx->parent_reseed_counter = counter;
    /* 0 is for the parents that do not count */
    if (++ctx->reseed_counter == 0)
        ctx->reseed_counter = 1;
#ifndef _WIN32
    ctx->pid = getpid();
#endif
    ctx->state = EVP_RAND_STATE_READY;
    return 1;

 err:
    OPENSSL_cleanse(ctx->u, sizeof(ctx->u));
    GOSTerr(GOST_F_GOST_CIPHER_CTL, GOST_R_RNG_ERROR);
    return 0;
}

static int gost_rand_needs_seed(GOST_RAND_CTX *ctx)
{
    if (ctx->state != EVP_RAND_STATE_READY)     /* try again after an error */
        return 1;
#ifndef _WIN32
    if (ctx->pid != getpid())                   /* after fork() */
        return 1;
#endif
    if (ctx->reseed_requests > 0 && ctx->requests >= ctx->reseed_requests)
        return 1;
    if (ctx->reseed_time_interval > 0) {
        time_t now = time(NULL);

        if (now < ctx->seed_time
            || now - ctx->seed_time >= ctx->reseed_time_interval)
            return 1;
    }
    return parent_reseed_counter(ctx) != ctx->parent_reseed_counter;
}

static void *gost_rand_newctx(void *provctx, void *parent,
                              const OSSL_DISPATCH *parent_dispatch)
{
    GOST_RAND_CTX *ctx = OPENSSL_secure_zalloc(sizeof(*ctx));

    if (ctx == NULL)
        return NULL;

    ctx->provctx = provctx;
    ctx->parent = parent;
    ctx->state = EVP_RAND_STATE_UNINITIALISED;
    ctx->hash_size = 64;
    ctx->reseed_requests = GOST_RAND_RESEED_REQUESTS;
    ctx->reseed_time_interval = GOST_RAND_RESEED_TIME_INTERVAL;

    if (parent == NULL || parent_dispatch == NULL)
        return ctx;

    for (; parent_dispatch->function_id != 0; parent_dispatch++) {
        switch (parent_dispatch->function_id) {
        case OSSL_FUNC_RAND_ENABLE_LOCKING:
            ctx->parent_enable_locking =
                OSSL_FUNC_rand_enable_locking(parent_dispatch);
            break;
        case OSSL_FUNC_RAND_LOCK:
            ctx->parent_lock = OSSL_FUNC_rand_lock(parent_dispatch);
            break;
        case OSSL_FUNC_RAND_UNLOCK:
            ctx->parent_unlock = OSSL_FUNC_rand_unlock(parent_dispatch);
            break;
        case OSSL_FUNC_RAND_GET_CTX_PARAMS:
            ctx->parent_get_ctx_params =
                OSSL_FUNC_rand_get_ctx_params(parent_dispatch);
            break;
        case OSSL_FUNC_RAND_GET_SEED:
            ctx->parent_get_seed = OSSL_FUNC_rand_get_seed(parent_dispatch);
            break;
        case OSSL_FUNC_RAND_CLEAR_SEED:
            ctx->parent_clear_seed = OSSL_FUNC_rand_clear_seed(parent_dispatch);
            break;
        }
    }
    return ctx;
}

static void gost_rand_freectx(void *vctx)
{
    GOST_RAND_CTX *ctx = vctx;

    if (ctx == NULL)
        return;

    CRYPTO_THREAD_lock_free(ctx->lock);
    OPENSSL_secure_clear_free(ctx, sizeof(*ctx));
}

static int gost_rand_instantiate(void *vctx, unsigned int strength,
                                 int prediction_resistance,
                                 const unsigned char *pstr, size_t pstr_len,
                                 const OSSL_PARAM params[])
{
    GOST_RAND_CTX *ctx = vctx;

    if (strength > GOST_RAND_STRENGTH || !gost_rand_set_ctx_params(ctx, params))
        return 0;
    return gost_rand_seed(ctx, prediction_resistance, pstr, pstr_len, NULL, 0);
}

static int gost_rand_uninstantiate(void *vctx)
{
    GOST_RAND_CTX *ctx = vctx;

    OPENSSL_cleanse(ctx->u, sizeof(ctx->u));
    ctx->state = EVP_RAND_STATE_UNINITIALISED;
    return 1;
}

/* The standard has no additional input: it goes to the new K, if any */
static int gost_rand_generate(void *vctx, unsigned char *out, size_t outlen,
                              unsigned int strength, int prediction_resistance,
                              const unsigned char *addin, size_t addin_len)
{
    GOST_RAND_CTX *ctx = vctx;

    if (ctx->state == EVP_RAND_STATE_UNINITIALISED
        || strength > GOST_RAND_STRENGTH || outlen > GOST_RAND_MAX_REQUEST) {
        GOSTerr(GOST_F_GOST_CIPHER_CTL, GOST_R_RNG_ERROR);
        return 0;
    }

    if ((prediction_resistance || gost_rand_needs_seed(ctx))
        && !gost_rand_seed(ctx, prediction_resistance, addin, addin_len,
                           NULL, 0))
        return 0;

    gost_rand_next(ctx, out, outlen);
    ctx->requests++;
    return 1;
}

static int gost_rand_reseed(void *vctx, int prediction_resistance,
                            const unsigned char *ent, size_t ent_len,
                            const unsigned char *addin, size_t addin_len)
{
    GOST_RAND_CTX *ctx = vctx;

    if (ctx->state == EVP_RAND_STATE_UNINITIALISED)
        return 0;
    return gost_rand_seed(ctx, prediction_resistance, ent, ent_len,
                          addin, addin_len);
}

static int gost_rand_enable_locking(void *vctx)
{
    GOST_RAND_CTX *ctx = vctx;

    if (ctx->lock != NULL)
        return 1;
    if (ctx->parent_enable_locking != NULL
        && !ctx->parent_enable_locking(ctx->parent))
        return 0;
    ctx->lock = CRYPTO_THREAD_lock_new();
    return ctx->lock != NULL;
}

/* Taken by EVP_RAND_*() and by the children around the calls of the others */
static int gost_rand_lock(void *vctx)
{
    GOST_RAND_CTX *ctx = vctx;

    return ctx == NULL || ctx->lock == NULL || CRYPTO_THREAD_write_lock(ctx->lock);
}

static void gost_rand_unlock(void *vctx)
{
    GOST_RAND_CTX *ctx = vctx;

    if (ctx != NULL && ctx->lock != NULL)
        CRYPTO_THREAD_unlock(ctx->lock);
}

static const OSSL_PARAM *gost_rand_gettable_ctx_params(void *vctx, void *provctx)
{
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_int(OSSL_RAND_PARAM_STATE, NULL),
        OSSL_PARAM_uint(OSSL_RAND_PARAM_STRENGTH, NULL),
        OSSL_PARAM_size_t(OSSL_RAND_PARAM_MAX_REQUEST, NULL),
        OSSL_PARAM_utf8_string(OSSL_DRBG_PARAM_DIGEST, NULL, 0),
        OSSL_PARAM_uint(OSSL_DRBG_PARAM_RESEED_COUNTER, NULL),
        OSSL_PARAM_uint(OSSL_DRBG_PARAM_RESEED_REQUESTS, NULL),
        OSSL_PARAM_time_t(OSSL_DRBG_PARAM_RESEED_TIME, NULL),
        OSSL_PARAM_time_t(OSSL_DRBG_PARAM_RESEED_TIME_INTERVAL, NULL),
        OSSL_PARAM_END
    };

    return params;
}

static int gost_rand_get_ctx_params(void *vctx, OSSL_PARAM params[])
{
    GOST_RAND_CTX *ctx = vctx;
    OSSL_PARAM *p;

    if ((p = OSSL_PARAM_locate(params, OSSL_RAND_PARAM_STATE)) != NULL
        && !OSSL_PARAM_set_int(p, ctx->state))
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_RAND_PARAM_STRENGTH)) != NULL
        && !OSSL_PARAM_set_uint(p, GOST_RAND_STRENGTH))
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_RAND_PARAM_MAX_REQUEST)) != NULL
        && !OSSL_PARAM_set_size_t(p, GOST_RAND_MAX_REQUEST))
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_DRBG_PARAM_DIGEST)) != NULL
        && !OSSL_PARAM_set_utf8_string(p, ctx->hash_size == 64 ?
                                       SN_id_GostR3411_2012_512 :
                                       SN_id_GostR3411_2012_256))
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_DRBG_PARAM_RESEED_COUNTER)) != NULL
        && !OSSL_PARAM_set_uint(p, ctx->reseed_counter))
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_DRBG_PARAM_RESEED_REQUESTS)) != NULL
        && !OSSL_PARAM_set_uint(p, ctx->reseed_requests))
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_DRBG_PARAM_RESEED_TIME)) != NULL
        && !OSSL_PARAM_set_time_t(p, ctx->seed_time))
        return 0;
    if ((p = OSSL_PARAM_locate(params,
                               OSSL_DRBG_PARAM_RESEED_TIME_INTERVAL)) != NULL
        && !OSSL_PARAM_set_time_t(p, ctx->reseed_time_interval))
        return 0;
    return 1;
}

static const OSSL_PARAM *gost_rand_settable_ctx_params(void *vctx, void *provctx)
{
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_utf8_string(OSSL_DRBG_PARAM_DIGEST, NULL, 0),
        OSSL_PARAM_uint(OSSL_DRBG_PARAM_RESEED_REQUESTS, NULL),
        OSSL_PARAM_time_t(OSSL_DRBG_PARAM_RESEED_TIME_INTERVAL, NULL),
        OSSL_PARAM_END
    };

    return params;
}

static int gost_rand_set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
    GOST_RAND_CTX *ctx = vctx;
    const OSSL_PARAM *p;

    if (params == NULL)
        return 1;

    if ((p = OSSL_PARAM_locate_const(params, OSSL_DRBG_PARAM_DIGEST)) != NULL) {
        const char *name = NULL;

        if (!OSSL_PARAM_get_utf8_string_ptr(p, &name) || name == NULL)
            return 0;
        if (OPENSSL_strcasecmp(name, SN_id_GostR3411_2012_512) == 0
            || OPENSSL_strcasecmp(name, "streebog512") == 0) {
            ctx->hash_size = 64;
        } else if (OPENSSL_strcasecmp(name, SN_id_GostR3411_2012_256) == 0
                   || OPENSSL_strcasecmp(name, "streebog256") == 0) {
            ctx->hash_size = 32;
        } else {
            GOSTerr(GOST_F_GOST_CIPHER_CTL, GOST_R_INVALID_DIGEST_TYPE);
            return 0;
        }
    }
    if ((p = OSSL_PARAM_locate_const(params,
                                     OSSL_DRBG_PARAM_RESEED_REQUESTS)) != NULL
        && !OSSL_PARAM_get_uint(p, &ctx->reseed_requests))
        return 0;
    if ((p = OSSL_PARAM_locate_const(params,
                                     OSSL_DRBG_PARAM_RESEED_TIME_INTERVAL)) != NULL
        && !OSSL_PARAM_get_time_t(p, &ctx->reseed_time_interval))
        return 0;
    return 1;
}

static int gost_rand_verify_zeroization(void *vctx)
{
    GOST_RAND_CTX *ctx = vctx;
    unsigned char sum = 0;
    size_t i;

    for (i = 0; i < sizeof(ctx->u); i++)
        sum |= ctx->u[i];
    return sum == 0;
}

/* For the children: the caller holds the lock */
static size_t gost_rand_get_seed(void *vctx, unsigned char **pout, int entropy,
                                 size_t min_len, size_t max_len,
                                 int prediction_resistance,
                                 const unsigned char *adin, size_t adin_len)
{
    size_t len = entropy > 0 ? ((size_t)entropy + 7) / 8 : 0;
    unsigned char *seed;

    if (len < min_len)
        len = min_len;
    if (len > max_len)
        len = max_len;
    if (len == 0 || (seed = OPENSSL_secure_malloc(len)) == NULL)
        return 0;
    if (!gost_rand_generate(vctx, seed, len, GOST_RAND_STRENGTH,
                            prediction_resistance, adin, adin_len)) {
        OPENSSL_secure_clear_free(seed, len);
        return 0;
    }
    *pout = seed;
    return len;
}

static void gost_rand_clear_seed(void *vctx, unsigned char *out, size_t outlen)
{
    OPENSSL_secure_clear_free(out, outlen);
}

typedef void (*fptr_t)(void);
static const OSSL_DISPATCH gost_rand_functions[] = {
    { OSSL_FUNC_RAND_NEWCTX, (fptr_t)gost_rand_newctx },
    { OSSL_FUNC_RAND_FREECTX, (fptr_t)gost_rand_freectx },
    { OSSL_FUNC_RAND_INSTANTIATE, (fptr_t)gost_rand_instantiate },
    { OSSL_FUNC_RAND_UNINSTANTIATE, (fptr_t)gost_rand_uninstantiate },
    { OSSL_FUNC_RAND_GENERATE, (fptr_t)gost_rand_generate },
    { OSSL_FUNC_RAND_RESEED, (fptr_t)gost_rand_reseed },
    { OSSL_FUNC_RAND_ENABLE_LOCKING, (fptr_t)gost_rand_enable_locking },
    { OSSL_FUNC_RAND_LOCK, (fptr_t)gost_rand_lock },
    { OSSL_FUNC_RAND_UNLOCK, (fptr_t)gost_rand_unlock },
    { OSSL_FUNC_RAND_GETTABLE_CTX_PARAMS, (fptr_t)gost_rand_gettable_ctx_params },
    { OSSL_FUNC_RAND_GET_CTX_PARAMS, (fptr_t)gost_rand_get_ctx_params },
    { OSSL_FUNC_RAND_SETTABLE_CTX_PARAMS, (fptr_t)gost_rand_settable_ctx_params },
    { OSSL_FUNC_RAND_SET_CTX_PARAMS, (fptr_t)gost_rand_set_ctx_params },
    { OSSL_FUNC_RAND_VERIFY_ZEROIZATION, (fptr_t)gost_rand_verify_zeroization },
    { OSSL_FUNC_RAND_GET_SEED, (fptr_t)gost_rand_get_seed },
    { OSSL_FUNC_RAND_CLEAR_SEED, (fptr_t)gost_rand_clear_seed },
    { 0, NULL }
};

const OSSL_ALGORITHM GOST_prov_rands[] = {
    { "GOST-HASH-DRBG", NULL, gost_rand_functions,
      "R 1323565.1.006-2017 with GOST R 34.11-2012" },
    { NULL, NULL, NULL }
};
