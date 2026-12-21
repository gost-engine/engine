/**********************************************************************
 *                        gost_ctl.c                                  *
 *             Copyright (c) 2005-2006 Cryptocom LTD                  *
 *       This file is distributed under the same license as OpenSSL   *
 *                                                                    *
 *        Implementation of control commands for GOST engine          *
 *            OpenSSL 0.9.9 libraries required                        *
 **********************************************************************/
#include <stdlib.h>
#include <string.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/buffer.h>
#include "gost_lcl.h"

/*
 * A value that was set. Other threads can still use a value after it is
 * replaced, so all of them are kept until the module is cleaned up. Equal
 * values are kept once.
 */
struct param_value {
    struct param_value *next;
    char str[1];
};

static struct param_value *values;
static const char *gost_params[GOST_PARAM_MAX + 1] = { NULL };
static const char *gost_envnames[] =
    { "CRYPT_PARAMS", "GOST_PBE_HMAC", "GOST_PK_FORMAT" };

/* For |values| and |gost_params|, made as the one in gost_ec_sign.c */
static CRYPTO_RWLOCK *params_lock;
static CRYPTO_ONCE params_lock_once = CRYPTO_ONCE_STATIC_INIT;

static void params_lock_free(void)
{
    CRYPTO_THREAD_lock_free(params_lock);
    params_lock = NULL;
}

static void params_lock_new(void)
{
    params_lock = CRYPTO_THREAD_lock_new();
    if (params_lock != NULL)
        (void)atexit(params_lock_free);
}

/* NULL if there is no memory, or at the exit of the process */
static CRYPTO_RWLOCK *get_params_lock(void)
{
    if (!CRYPTO_THREAD_run_once(&params_lock_once, params_lock_new))
        return NULL;
    return params_lock;
}

/* Nothing of the module is in use any more */
void gost_param_free()
{
    struct param_value *next;
    int i;

    for (i = 0; i <= GOST_PARAM_MAX; i++)
        gost_params[i] = NULL;
    for (; values != NULL; values = next) {
        next = values->next;
        OPENSSL_free(values);
    }
}

const char *get_gost_engine_param(int param)
{
    CRYPTO_RWLOCK *lock;
    const char *value = NULL;

    if (param < 0 || param >= GOST_PARAM_MAX)
        return NULL;
    /* Nothing can be set without the lock */
    lock = get_params_lock();
    if (lock != NULL && CRYPTO_THREAD_read_lock(lock)) {
        value = gost_params[param];
        CRYPTO_THREAD_unlock(lock);
    }
    if (value != NULL)
        return value;
    /* Not kept: several threads can be here */
    return getenv(gost_envnames[param]);
}

/* Returns the kept copy of |str|, NULL for an error. Under the lock. */
static const char *keep_value(const char *str)
{
    struct param_value *v;
    size_t len = strlen(str);

    for (v = values; v != NULL; v = v->next)
        if (strcmp(v->str, str) == 0)
            return v->str;
    if ((v = OPENSSL_malloc(sizeof(*v) + len)) == NULL)
        return NULL;
    memcpy(v->str, str, len + 1);
    v->next = values;
    values = v;
    return v->str;
}

int gost_set_default_param(int param, const char *value)
{
    CRYPTO_RWLOCK *lock;
    const char *tmp;
    int ret = 1;

    if (param < 0 || param >= GOST_PARAM_MAX)
        return 0;
    tmp = getenv(gost_envnames[param]);

    /*
     * if there is value in the environment, use it, else -passed string *
     */
    if (!tmp) {
        tmp = value;
    }
    lock = get_params_lock();
    if (lock == NULL || !CRYPTO_THREAD_write_lock(lock))
        return 0;
    if (tmp != NULL && (tmp = keep_value(tmp)) == NULL)
        ret = 0;                /* the old value stays */
    else
        gost_params[param] = tmp;
    CRYPTO_THREAD_unlock(lock);

    return ret;
}
