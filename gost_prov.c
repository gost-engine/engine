/**********************************************************************
 *                 gost_prov.c - The provider itself                  *
 *                                                                    *
 *      Copyright (c) 2021 Richard Levitte <richard@levitte.org>      *
 *     This file is distributed under the same license as OpenSSL     *
 *                                                                    *
 *                Requires OpenSSL 3.0 for compilation                *
 **********************************************************************/

#ifdef _WIN32
# define WIN32_LEAN_AND_MEAN
# include <windows.h>
#else
# ifndef _GNU_SOURCE
#  define _GNU_SOURCE           /* dladdr() */
# endif
# include <dlfcn.h>
#endif
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <stdlib.h>
#include "gost_prov.h"
#include "gost_prov_tls.h"
#include "gost_prov_digest.h"
#include "gost_prov_mac.h"
#include "gost_cryptopro_keybag.h"
#include "gost_lcl.h"

/*********************************************************************
 *
 *  Errors
 *
 *****/

/*
 * The errors are raised by functions that do not know the instance of the
 * provider. As in the FIPS provider of OpenSSL, they do not belong to an
 * instance: the number of the error library is common for the process. The
 * strings are registered as the engine does it. An instance cannot own them:
 * another thread can free it while the text of an error is being read.
 */
#include "e_gost_err.c"

static ERR_STRING_DATA gost_prov_lib_name[] = {
    {0, "gostprov"},
    {0, NULL}
};

static void gost_prov_load_strings(void)
{
    ERR_load_GOST_strings();
    gost_prov_lib_name[0].error = ERR_PACK(lib_code, 0, 0);
    ERR_load_strings(0, gost_prov_lib_name);
}

static void gost_prov_unload_strings(void)
{
    ERR_unload_strings(0, gost_prov_lib_name);
    ERR_unload_GOST_strings();
}

/*********************************************************************
 *
 *  State of the process
 *
 *  Every library context loads an instance of the provider of its own,
 *  but the tables of digests, the strings of errors, the parameters and
 *  the registrations in libcrypto are common for all the instances. They
 *  are made by the first instance and cleared with the last one: the
 *  contexts are freed in any order and by any thread.
 *
 *  As the lock of the EC caches (gost_ec_sign.c), this one lives until the
 *  process exits.
 *
 *****/

static CRYPTO_RWLOCK *instances_lock;
static CRYPTO_ONCE instances_once = CRYPTO_ONCE_STATIC_INIT;
static int instances;           /* How many are loaded */

static void instances_lock_free(void)
{
    CRYPTO_RWLOCK *lock = instances_lock;

    instances_lock = NULL;
    CRYPTO_THREAD_lock_free(lock);
}

static void instances_lock_new(void)
{
    instances_lock = CRYPTO_THREAD_lock_new();
    if (instances_lock != NULL)
        (void)atexit(instances_lock_free);
}

/*
 * Keep this library in memory until the process exits: libcrypto has
 * pointers to it that cannot be taken back, see instance_add(). It fails if
 * the provider is a part of the program, and is not needed then.
 */
static void pin_library(void)
{
#ifdef _WIN32
    HMODULE module;

    (void)GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS
                             | GET_MODULE_HANDLE_EX_FLAG_PIN,
                             (LPCSTR)&instances, &module);
#else
    /*
     * The handle is kept and never closed: that is what keeps the library
     * where there is no RTLD_NODELETE. It is kept in a variable, not
     * dropped, so that it is not taken for a leak.
     */
    static void *pinned;
    Dl_info info;

    if (pinned == NULL && dladdr(&instances, &info) != 0)
        pinned = dlopen(info.dli_fname, RTLD_NOW
# ifdef RTLD_NODELETE
                        | RTLD_NODELETE
# endif
                        );
#endif
}

/* Returns 0 if the provider cannot be loaded */
static int instance_add(void)
{
    static int keybag_registered;
    int ok = 1;

    /*
     * The functions of libcrypto for objects (OBJ_create() etc.) load its
     * configuration first, and this can load the provider in the default
     * library context: do it without the lock.
     */
    (void)OPENSSL_init_crypto(OPENSSL_INIT_LOAD_CONFIG, NULL);

    if (!CRYPTO_THREAD_run_once(&instances_once, instances_lock_new)
        || instances_lock == NULL
        || !CRYPTO_THREAD_write_lock(instances_lock))
        return 0;

    /*
     * CryptoPro proprietary keybag PBE — wires OID 1.2.840.113549.1.12.1.80
     * into libcrypto's EVP_PBE table so `openssl pkcs12 -in csp.pfx`
     * dispatches through our cipher (15a-5). OID/NID registration
     * happens first, then the EVP_PBE_alg_add_type tuple binds the keygen.
     * The table is common for the process and nothing is removed from it:
     * if the library is unloaded, the next reader of such a file crashes.
     */
    if (!keybag_registered) {
        pin_library();
        ok = keybag_registered = bind_cryptopro_keybag_oids()
            && register_cryptopro_keybag_pbe();
    }

    if (ok && instances++ == 0) {
        gost_prov_load_strings();
        GOST_prov_init_digests();
        GOST_prov_init_macs();
    }
    CRYPTO_THREAD_unlock(instances_lock);
    return ok;
}

static void instance_remove(void)
{
    /* NULL when the process exits, there are no other threads then */
    CRYPTO_RWLOCK *lock = instances_lock;

    if (lock != NULL && !CRYPTO_THREAD_write_lock(lock))
        lock = NULL;
    if (--instances == 0) {
        GOST_prov_deinit_digests();
        GOST_prov_deinit_macs();
        gost_param_free();
        free_cached_groups();
        gost_prov_unload_strings();
    }
    if (lock != NULL)
        CRYPTO_THREAD_unlock(lock);
}

/*********************************************************************
 *
 *  Provider context
 *
 *****/

static void provider_ctx_free(PROV_CTX *ctx)
{
    if (ctx != NULL) {
        OSSL_LIB_CTX_free(ctx->libctx);
    }
    OPENSSL_free(ctx);
}
/*
 * The library context of the application that loads the provider.
 *
 * Keys have to be made with the generator that the application has selected
 * (GOST-HASH-DRBG for example). It belongs to the context of the application,
 * the child context of the provider has generators of its own and does not
 * follow the selection. There is no function of the core for random numbers.
 *
 * The core gives its context, but a provider may use it as OSSL_LIB_CTX only
 * if both have the same libcrypto, see provider-base(7). Otherwise the result
 * is NULL: the generator of the default library context.
 *
 * The libcrypto is the same if the core can remove an error from the queue
 * that is used here. Addresses of functions are not compared: on Windows a
 * module can see the address of its import table.
 */
static OSSL_LIB_CTX *application_libctx(const OSSL_CORE_HANDLE *core,
                                        const OSSL_DISPATCH *in)
{
    OSSL_FUNC_core_get_libctx_fn *get_libctx = NULL;
    OSSL_FUNC_core_set_error_mark_fn *set_mark = NULL;
    OSSL_FUNC_core_pop_error_to_mark_fn *pop_to_mark = NULL;
    const unsigned long probe = ERR_PACK(ERR_LIB_USER, 0, 0x5a5a);
    int same;

    for (; in->function_id != 0; in++) {
        switch (in->function_id) {
        case OSSL_FUNC_CORE_GET_LIBCTX:
            get_libctx = OSSL_FUNC_core_get_libctx(in);
            break;
        case OSSL_FUNC_CORE_SET_ERROR_MARK:
            set_mark = OSSL_FUNC_core_set_error_mark(in);
            break;
        case OSSL_FUNC_CORE_POP_ERROR_TO_MARK:
            pop_to_mark = OSSL_FUNC_core_pop_error_to_mark(in);
            break;
        }
    }
    if (get_libctx == NULL || set_mark == NULL || pop_to_mark == NULL)
        return NULL;

    ERR_set_mark();
    set_mark(core);
    ERR_raise(ERR_LIB_USER, 0x5a5a);
    pop_to_mark(core);
    same = ERR_peek_last_error() != probe;
    ERR_pop_to_mark();

    return same ? (OSSL_LIB_CTX *)get_libctx(core) : NULL;
}

static PROV_CTX *provider_ctx_new(const OSSL_CORE_HANDLE *core,
                                  const OSSL_DISPATCH *in)
{
    PROV_CTX *ctx;

    if ((ctx = OPENSSL_zalloc(sizeof(*ctx))) != NULL
        && (ctx->libctx = OSSL_LIB_CTX_new_child(core, in)) != NULL) {
        ctx->core_handle = core;
        ctx->rand_libctx = application_libctx(core, in);
        for (; in->function_id != 0; in++) {
            if (in->function_id == OSSL_FUNC_GET_ENTROPY)
                ctx->get_entropy = OSSL_FUNC_get_entropy(in);
            else if (in->function_id == OSSL_FUNC_CLEANUP_ENTROPY)
                ctx->cleanup_entropy = OSSL_FUNC_cleanup_entropy(in);
        }
    } else {
        provider_ctx_free(ctx);
        ctx = NULL;
    }
    return ctx;
}

/*********************************************************************
 *
 *  Setup
 *
 *****/

typedef void (*fptr_t)(void);

/* The function that returns the appropriate algorithm table per operation */
static const OSSL_ALGORITHM *gost_operation(void *vprovctx,
                                                int operation_id,
                                                const int *no_cache)
{
    switch (operation_id) {
    case OSSL_OP_CIPHER:
        return GOST_prov_ciphers;
    case OSSL_OP_DIGEST:
        return GOST_prov_digests;
    case OSSL_OP_MAC:
        return GOST_prov_macs;
    case OSSL_OP_KEYMGMT:
        return GOST_prov_keymgmt;
    case OSSL_OP_ENCODER:
        return GOST_prov_encoder;
    case OSSL_OP_SIGNATURE:
        return GOST_prov_signature;
    case OSSL_OP_DECODER:
        return GOST_prov_decoder;
    case OSSL_OP_KEYEXCH:
        return GOST_prov_keyexch;
    case OSSL_OP_ASYM_CIPHER:
        return GOST_prov_asym_cipher;
    case OSSL_OP_RAND:
        return GOST_prov_rands;
    case OSSL_OP_KDF:
        return GOST_prov_kdfs;
    }
    return NULL;
}

static int gost_get_params(void *provctx, OSSL_PARAM *params)
{
    OSSL_PARAM *p;

    p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_NAME);
    if (p != NULL && !OSSL_PARAM_set_utf8_ptr(p, "OpenSSL GOST Provider"))
        return 0;
    p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_STATUS);
    if (p != NULL && !OSSL_PARAM_set_int(p, 1)) /* We never fail. */
        return 0;

    return 1;
}

/* The function that tears down this provider */
static void gost_teardown(void *vprovctx)
{
    instance_remove();
    provider_ctx_free(vprovctx);
}

int gost_prov_get_capabilities(void *provctx, const char *capability,
                               OSSL_CALLBACK *cb, void *arg)
{
    if (!cb)
        return 0;

    if (OPENSSL_strcasecmp(capability, "TLS-GROUP") == 0)
        return gost_prov_get_tls_group_capability(cb, arg);

    if (OPENSSL_strcasecmp(capability, "TLS-SIGALG") == 0)
        return gost_prov_get_tls_sigalg_capability(cb, arg);

    return 0;
}

/* The base dispatch table */
static const OSSL_DISPATCH provider_functions[] = {
    { OSSL_FUNC_PROVIDER_QUERY_OPERATION, (fptr_t)gost_operation },
    { OSSL_FUNC_PROVIDER_GET_PARAMS, (fptr_t)gost_get_params },
    { OSSL_FUNC_PROVIDER_TEARDOWN, (fptr_t)gost_teardown },
    { OSSL_FUNC_PROVIDER_GET_CAPABILITIES, (fptr_t)gost_prov_get_capabilities },
    { 0, NULL }
};

#ifdef BUILDING_PROVIDER_AS_LIBRARY
/*
 * This allows the provider to be built in library form.  In this case, the
 * application must add it explicitly like this:
 *
 * OSSL_PROVIDER_add_builtin(NULL, "gost", GOST_provider_init);
 */
# define OSSL_provider_init GOST_provider_init
#endif

OPENSSL_EXPORT
int OSSL_provider_init(const OSSL_CORE_HANDLE *core,
                       const OSSL_DISPATCH *in,
                       const OSSL_DISPATCH **out,
                       void **vprovctx)
{
    if ((*vprovctx = provider_ctx_new(core, in)) == NULL)
        return 0;

    if (!instance_add()) {
        provider_ctx_free(*vprovctx);
        *vprovctx = NULL;
        return 0;
    }

    init_cached_groups();
    *out = provider_functions;
    return 1;
}
