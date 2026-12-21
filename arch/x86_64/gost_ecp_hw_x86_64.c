/**********************************************************************
 *                     gost_ecp_hw_x86_64.c                           *
 *         This file is distributed under the same license as OpenSSL *
 *                                                                    *
 *   Which form of the scalar multiplication of ecp_ifma_id_*.c is    *
 *   used on this CPU, and the check of the FMA form                  *
 **********************************************************************/
#include <stddef.h>
#include <stdint.h>
#include "gost_ecp_hw.h"
#include "gost_cpucap.h"
#include "gost_ec_ifma_cpu.h"

#if defined(GOST_EC_FMA)
# include <openssl/crypto.h>
# include "gost_ec_fma.h"

/* low and high halves of the products of four pairs, as IFMA gives them */
GOST_EC_FMA_TARGET GOST_EC_FMA_NOINLINE
static void gost_ec_fma_four(uint64_t *lo, uint64_t *hi,
                             const uint64_t *a, const uint64_t *b)
{
    __m256i x = _mm256_loadu_si256((const __m256i *)a);
    __m256i y = _mm256_loadu_si256((const __m256i *)b);
    __m256i z = _mm256_setzero_si256();

    _mm256_storeu_si256((__m256i *)lo, gost_ec_fma_madd52lo(z, x, y));
    _mm256_storeu_si256((__m256i *)hi, gost_ec_fma_madd52hi(z, x, y));
}

static int gost_ec_fma_good;
static CRYPTO_ONCE gost_ec_fma_once = CRYPTO_ONCE_STATIC_INIT;

/*
 * Products of edge values (also with bits above 52, which IFMA ignores)
 * and of pseudo-random ones against 128-bit integer products
 */
static void gost_ec_fma_check(void)
{
    static const uint64_t edge[] = {
        0, 1, 2, 3, 0xFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFEULL,
        0x8000000000000ULL, 0x7FFFFFFFFFFFFULL, 0x4000000ULL, 0x3FFFFFFULL,
        0x4000001ULL, 0xFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL,
        0xFFF0000000000001ULL
    };
    const int ne = sizeof(edge) / sizeof(edge[0]);
    const uint64_t m52 = 0xFFFFFFFFFFFFFULL;
    uint64_t a[4], b[4], lo[4], hi[4], s = 0x9E3779B97F4A7C15ULL;
    unsigned __int128 p;
    unsigned int csr;
    int i, k, bad = 0;

    csr = gost_ec_fma_enter();
    for (i = 0; i < ne * ne + 256; i += 4) {
        for (k = 0; k < 4; k++) {
            if (i + k < ne * ne) {
                a[k] = edge[(i + k) / ne];
                b[k] = edge[(i + k) % ne];
            } else {
                s ^= s << 13;
                s ^= s >> 7;
                s ^= s << 17;
                a[k] = s;
                b[k] = s * 0x2545F4914F6CDD1DULL;
            }
        }
        gost_ec_fma_four(lo, hi, a, b);
        for (k = 0; k < 4; k++) {
            p = (unsigned __int128)(a[k] & m52) * (b[k] & m52);
            bad |= lo[k] != ((uint64_t)p & m52) || hi[k] != (uint64_t)(p >> 52);
        }
    }
    gost_ec_fma_leave(csr);
    gost_ec_fma_good = !bad;
}

int gost_ec_fma_ok(void)
{
    return GOST_CPUCAP_HAS(GOST_EC_FMA_CPUCAP)
        && CRYPTO_THREAD_run_once(&gost_ec_fma_once, gost_ec_fma_check)
        && gost_ec_fma_good;
}
#endif

const char *gost_ecp_hw_x86_64(void)
{
#if defined(GOST_EC_AVX512IFMA)
    if (GOST_CPUCAP_HAS(GOST_EC_AVX512IFMA_CPUCAP))
        return "avx512-ifma";
#endif
#if defined(GOST_EC_AVXIFMA)
    if (GOST_CPUCAP_HAS(GOST_EC_AVXIFMA_CPUCAP))
        return "avx-ifma";
#endif
#if defined(GOST_EC_FMA)
    if (gost_ec_fma_ok())
        return "avx2-fma";
#endif
    return NULL;
}
