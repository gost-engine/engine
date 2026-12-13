/**********************************************************************
 *                     gosthash_hw_x86_64.c                           *
 *         This file is distributed under the same license as OpenSSL *
 *                                                                    *
 *   GOST R 34.11-94 for x86-64: the output transform with AVX2, and  *
 *   with SSSE3 on CPUs without AVX2                                  *
 **********************************************************************/
#include <string.h>
#include "gosthash_hw.h"
#include "gost89_avx2.h"
#include "gost89_ssse3.h"
#include "gost_cpucap.h"

#ifdef GOST89_AVX2
# include <immintrin.h>
# if defined(_MSC_VER) && !defined(__clang__)
#  define GOSTHASH_AVX2_TARGET
# else
#  define GOSTHASH_AVX2_TARGET __attribute__((target("avx2")))
# endif

/* psi_transform() of gosthash.c with all 16 output words in one register */
GOSTHASH_AVX2_TARGET
static void gosthash_psi_avx2(byte * H, const byte * M, const byte * S)
{
    __m256i o = _mm256_setzero_si256(), m;
    const byte *in[3];
    int x, j;

    in[0] = H;
    in[1] = M;
    in[2] = S;
    for (x = 0; x < 3; x++) {
        for (j = 0; j < 16; j++) {
            unsigned short w;

            memcpy(&w, in[x] + 2 * j, 2);
            memcpy(&m, gost_hash_psi[x][j], 32);
            o = _mm256_xor_si256(o, _mm256_and_si256(_mm256_set1_epi16((short)w), m));
        }
    }
    memcpy(H, &o, 32);
}

static const GOSTHASH_HW gosthash_hw_avx2 = { "avx2", gosthash_psi_avx2 };
#endif

#ifdef GOST89_SSSE3
# include <immintrin.h>
# if defined(_MSC_VER) && !defined(__clang__)
#  define GOSTHASH_SSSE3_TARGET
# else
#  define GOSTHASH_SSSE3_TARGET __attribute__((target("ssse3")))
# endif

/* The same with the 16 output words in two 128-bit registers */
GOSTHASH_SSSE3_TARGET
static void gosthash_psi_ssse3(byte * H, const byte * M, const byte * S)
{
    __m128i o0 = _mm_setzero_si128(), o1 = o0, m0, m1, w;
    const byte *in[3];
    int x, j;

    in[0] = H;
    in[1] = M;
    in[2] = S;
    for (x = 0; x < 3; x++) {
        for (j = 0; j < 16; j++) {
            unsigned short v;

            memcpy(&v, in[x] + 2 * j, 2);
            w = _mm_set1_epi16((short)v);
            memcpy(&m0, gost_hash_psi[x][j], 16);
            memcpy(&m1, &gost_hash_psi[x][j][2], 16);
            o0 = _mm_xor_si128(o0, _mm_and_si128(w, m0));
            o1 = _mm_xor_si128(o1, _mm_and_si128(w, m1));
        }
    }
    memcpy(H, &o0, 16);
    memcpy(H + 16, &o1, 16);
}

static const GOSTHASH_HW gosthash_hw_ssse3 = { "ssse3", gosthash_psi_ssse3 };
#endif

const GOSTHASH_HW *gosthash_hw_x86_64(void)
{
#ifdef GOST89_AVX2
    if (GOST_CPUCAP_HAS(GOST_CPUCAP_X86_AVX2))
        return &gosthash_hw_avx2;
#endif
#ifdef GOST89_SSSE3
    if (GOST_CPUCAP_HAS(GOST_CPUCAP_X86_SSSE3))
        return &gosthash_hw_ssse3;
#endif
    return NULL;
}
