/*
 * GOST R 34.11-2012 core functions definitions.
 *
 * Copyright (c) 2013 Cryptocom LTD.
 * This file is distributed under the same license as OpenSSL.
 *
 * Author: Alexey Degtyarev <alexey@renatasystems.org>
 *
 */

#include <string.h>
#include "gost_visibility.h"

#ifdef __SSE2__
# define __GOST3411_HAS_SSE2__
# if !defined(__x86_64__) && !defined(__e2k__)
/*
 * x86-64 bit Linux and Windows ABIs provide malloc function that returns
 * 16-byte alignment memory buffers required by SSE load/store instructions.
 * Other platforms require special trick for proper gost2012_hash_ctx structure
 * allocation. It will be easier to switch to unaligned loadu/storeu memory
 * access instructions in this case.
 */
#  define UNALIGNED_SIMD_ACCESS
#  pragma message "Use unaligned SIMD memory access"
# endif
#endif

#ifdef __GOST3411_HAS_SSE2__
# if (__GNUC__ < 4) || (__GNUC__ == 4 && __GNUC_MINOR__ < 2)
#  undef __GOST3411_HAS_SSE2__
# endif
#endif

#ifndef L_ENDIAN
# define __GOST3411_BIG_ENDIAN__
#endif

#if defined __GOST3411_HAS_SSE2__
# include "gosthash2012_sse2.h"
#else
# include "gosthash2012_ref.h"
#endif

# if defined(__GNUC__) || defined(__clang__)
#  define RESTRICT __restrict__
# else
#  define RESTRICT
# endif

#ifdef _MSC_VER
# define ALIGN(x) __declspec(align(x))
#else
# define ALIGN(x) __attribute__ ((__aligned__(x)))
#endif

union ALIGN(16) uint512_u {
    unsigned long long QWORD[8];
    unsigned char B[64];
};

typedef union uint512_u uint512_u;

#include "gosthash2012_const.h"
#include "gosthash2012_precalc.h"

/* GOST R 34.11-2012 hash context */
typedef struct gost2012_hash_ctx {
    union uint512_u buffer;
    union uint512_u h;
    union uint512_u N;
    union uint512_u Sigma;
    size_t bufsize;
    unsigned int digest_size;
} gost2012_hash_ctx;

void init_gost2012_hash_ctx(gost2012_hash_ctx * CTX,
                            const unsigned int digest_size);
void gost2012_hash_block(gost2012_hash_ctx * CTX,
                         const unsigned char *data, size_t len);
void gost2012_finish_hash(gost2012_hash_ctx * CTX, unsigned char *digest);

/* Two messages of the same length at once, compressions are interleaved */
GOST_INTERNAL void gost2012_hash_block2(gost2012_hash_ctx * c0, const unsigned char *d0,
                          gost2012_hash_ctx * c1, const unsigned char *d1,
                          size_t len);
GOST_INTERNAL void gost2012_finish_hash2(gost2012_hash_ctx * c0, unsigned char *digest0,
                           gost2012_hash_ctx * c1, unsigned char *digest1);
/* Four messages of the same length at once */
GOST_INTERNAL void gost2012_hash_block4(gost2012_hash_ctx *const c[4],
                                        const unsigned char *const d[4],
                                        size_t len);
GOST_INTERNAL void gost2012_finish_hash4(gost2012_hash_ctx *const c[4],
                                         unsigned char *const digest[4]);
/*
 * How many messages are hashed at once in less time than one after another
 * (1, 2 or 4): the gain of gost2012_hash_block2() and gost2012_hash_block4()
 */
GOST_INTERNAL int gost2012_hash_ways(void);
