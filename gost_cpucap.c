/**********************************************************************
 *                          gost_cpucap.c                             *
 *         This file is distributed under the same license as OpenSSL *
 *                                                                    *
 *            CPU features for the architecture-specific code         *
 **********************************************************************/
#include <stdlib.h>
#include <openssl/crypto.h>
#include "gost_cpucap.h"
#if defined(__linux__)
# include <sys/auxv.h>
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) \
    || defined(__NetBSD__) || defined(__DragonFly__) || defined(__unix__)
# include <unistd.h>
#endif

unsigned int gost_cpucap_value = 0;
static CRYPTO_ONCE gost_cpucap_once = CRYPTO_ONCE_STATIC_INIT;

/*
 * GOST_CPUCAP, ignored in a process that runs with privileges its caller
 * does not have (setuid, setgid, file capabilities), as OpenSSL does for
 * its own variables: the mask can only remove features, but whoever sets
 * the environment of such a process could force the generic code, whose
 * table lookups depend on keys and data.
 */
static const char *gost_cpucap_getenv(void)
{
#if defined(__linux__) && defined(AT_SECURE)
    /* the test of glibc's secure_getenv(), without its feature macro */
    if (getauxval(AT_SECURE) != 0)
        return NULL;
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) \
    || defined(__NetBSD__) || defined(__DragonFly__)
    if (issetugid() != 0)
        return NULL;
#elif defined(__unix__)
    if (getuid() != geteuid() || getgid() != getegid())
        return NULL;
#endif
    return getenv("GOST_CPUCAP");
}

static void gost_cpucap_detect(void)
{
    unsigned int cap = 0;
    const char *env;

#if defined(GOST_HW_X86_64)
    cap = gost_cpucap_x86_64();
#elif defined(GOST_HW_AARCH64)
    cap = gost_cpucap_aarch64();
#elif defined(GOST_HW_RISCV64)
    cap = gost_cpucap_riscv64();
#endif
    env = gost_cpucap_getenv();
    if (env != NULL && *env != '\0')
        cap &= (unsigned int)strtoul(env, NULL, 16);
    GOST_STORE_RELAXED(unsigned int, &gost_cpucap_value,
                       (cap & ~GOST_CPUCAP_INIT) | GOST_CPUCAP_INIT);
}

unsigned int gost_cpucap_init(void)
{
    if (!CRYPTO_THREAD_run_once(&gost_cpucap_once, gost_cpucap_detect))
        return GOST_CPUCAP_INIT;
    return GOST_LOAD_RELAXED(unsigned int, &gost_cpucap_value);
}
