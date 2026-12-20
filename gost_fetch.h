/*
 * Lookup of the algorithms that the code of the engine and the provider needs
 * itself.
 *
 * The provider passes its library context: the algorithms are fetched from
 * it only. The default one may have no such provider, or another one.
 *
 * The engine passes NULL: the registered algorithms (those of the engine)
 * are the first, then the default library context.
 *
 * Free the result with EVP_CIPHER_free() and EVP_MD_free(), they ignore the
 * registered algorithms.
 *
 * This file is distributed under the same license as OpenSSL
 */
#ifndef GOST_FETCH_H
# define GOST_FETCH_H

# include <openssl/err.h>
# include <openssl/evp.h>
# include <openssl/rand.h>

static inline EVP_CIPHER *gost_fetch_cipher(OSSL_LIB_CTX *libctx,
                                            const char *name)
{
    EVP_CIPHER *cipher = NULL;

    if (name == NULL)
        return NULL;
    if (libctx == NULL)
        cipher = (EVP_CIPHER *)EVP_get_cipherbyname(name);
    return cipher != NULL ? cipher : EVP_CIPHER_fetch(libctx, name, NULL);
}

static inline EVP_MD *gost_fetch_md(OSSL_LIB_CTX *libctx, const char *name)
{
    EVP_MD *md = NULL;

    if (name == NULL)
        return NULL;
    if (libctx == NULL)
        md = (EVP_MD *)EVP_get_digestbyname(name);
    return md != NULL ? md : EVP_MD_fetch(libctx, name, NULL);
}

/*
 * The library context to take random numbers from: |rand_libctx|, it belongs
 * to the application.
 *
 * Only if it has no generator at all, as there is no "default" provider in it,
 * the result is NULL: the generator of the default library context. If there
 * is one that fails, or if the selected one cannot be loaded, the random
 * numbers fail, another generator must not be used instead.
 */
static inline OSSL_LIB_CTX *gost_rand_libctx(OSSL_LIB_CTX *rand_libctx)
{
    EVP_RAND *rand;

    if (rand_libctx == NULL)
        return NULL;

    ERR_set_mark();
    if (RAND_get0_private(rand_libctx) == NULL) {
        rand = EVP_RAND_fetch(rand_libctx, "CTR-DRBG", NULL);
        if (rand == NULL)
            rand_libctx = NULL;
        EVP_RAND_free(rand);
    }
    ERR_pop_to_mark();
    return rand_libctx;
}

#endif
