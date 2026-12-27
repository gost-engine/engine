/*
 * GOST R 34.11-2012 core functions.
 *
 * Copyright (c) 2013 Cryptocom LTD.
 * This file is distributed under the same license as OpenSSL.
 *
 * Author: Alexey Degtyarev <alexey@renatasystems.org>
 *
 */

#include "gosthash2012.h"
#include "gost_simd_wipe.h"
#include "gosthash2012_hw.h"
#include "gost_cpucap.h"
#if defined(__x86_64__) || defined(__e2k__)
# ifdef _MSC_VER
#  include <intrin.h>
# else
#  include <x86intrin.h>
# endif
#endif

#if defined(_WIN32) || defined(_WINDOWS)
# define INLINE __inline
#else
# define INLINE inline
#endif

#define BSWAP64(x) \
    (((x & 0xFF00000000000000ULL) >> 56) | \
     ((x & 0x00FF000000000000ULL) >> 40) | \
     ((x & 0x0000FF0000000000ULL) >> 24) | \
     ((x & 0x000000FF00000000ULL) >>  8) | \
     ((x & 0x00000000FF000000ULL) <<  8) | \
     ((x & 0x0000000000FF0000ULL) << 24) | \
     ((x & 0x000000000000FF00ULL) << 40) | \
     ((x & 0x00000000000000FFULL) << 56))

/*
 * Initialize gost2012 hash context structure
 */
void init_gost2012_hash_ctx(gost2012_hash_ctx * CTX,
                            const unsigned int digest_size)
{
    memset(CTX, 0, sizeof(gost2012_hash_ctx));

    CTX->digest_size = digest_size;
    /*
     * IV for 512-bit hash should be 0^512
     * IV for 256-bit hash should be (00000001)^64
     *
     * It's already zeroed when CTX is cleared above, so we only
     * need to set it to 0x01-s for 256-bit hash.
     */
    if (digest_size == 256)
        memset(&CTX->h, 0x01, sizeof(uint512_u));
}

static INLINE void pad(gost2012_hash_ctx * CTX)
{
    memset(&(CTX->buffer.B[CTX->bufsize]), 0, sizeof(CTX->buffer) - CTX->bufsize);
    CTX->buffer.B[CTX->bufsize] = 1;

}

static INLINE void add512(union uint512_u * RESTRICT x,
                          const union uint512_u * RESTRICT y)
{
#ifndef __GOST3411_BIG_ENDIAN__
    unsigned int CF = 0;
    unsigned int i;

# ifdef HAVE_ADDCARRY_U64
    for (i = 0; i < 8; i++)
        CF = _addcarry_u64(CF, x->QWORD[i] , y->QWORD[i], &(x->QWORD[i]));
# else
    for (i = 0; i < 8; i++) {
        const unsigned long long left = x->QWORD[i];
        unsigned long long sum;

        sum = left + y->QWORD[i] + CF;
        /*
         * (sum == left): is noop, because it's possible only
         * when `left' is added with `0 + 0' or with `ULLONG_MAX + 1',
         * in that case `CF' (carry) retain previous value, which is correct,
         * because when `left + 0 + 0' there was no overflow (thus no carry),
         * and when `left + ULLONG_MAX + 1' value is wrapped back to
         * itself with overflow, thus creating carry.
         *
         * (sum != left):
         * if `sum' is not wrapped (sum > left) there should not be carry,
         * if `sum' is wrapped (sum < left) there should be carry.
         */
        if (sum != left)
            CF = (sum < left);
        x->QWORD[i] = sum;
    }
# endif /* !__x86_64__ */
#else /* __GOST3411_BIG_ENDIAN__ */
    const unsigned char *yp;
    unsigned char *xp;
    unsigned int i;
    int buf;

    xp = (unsigned char *)&x[0];
    yp = (const unsigned char *)&y[0];

    buf = 0;
    for (i = 0; i < 64; i++) {
        buf = xp[i] + yp[i] + (buf >> 8);
        xp[i] = (unsigned char)buf & 0xFF;
    }
#endif /* __GOST3411_BIG_ENDIAN__ */
}

static void g_tables(union uint512_u *h, const union uint512_u * RESTRICT N,
                     const union uint512_u * RESTRICT m)
{
#ifdef __GOST3411_HAS_SSE2__
    __m128i xmm0, xmm2, xmm4, xmm6; /* XMMR0-quadruple */
    __m128i xmm1, xmm3, xmm5, xmm7; /* XMMR1-quadruple */
    unsigned int i;

    LOAD(N, xmm0, xmm2, xmm4, xmm6);
    XLPS128M(h, xmm0, xmm2, xmm4, xmm6);

    ULOAD(m, xmm1, xmm3, xmm5, xmm7);
    XLPS128R(xmm0, xmm2, xmm4, xmm6, xmm1, xmm3, xmm5, xmm7);

    for (i = 0; i < 11; i++)
        ROUND128(i, xmm0, xmm2, xmm4, xmm6, xmm1, xmm3, xmm5, xmm7);

    XLPS128M((&C[11]), xmm0, xmm2, xmm4, xmm6);
    X128R(xmm0, xmm2, xmm4, xmm6, xmm1, xmm3, xmm5, xmm7);

    X128M(h, xmm0, xmm2, xmm4, xmm6);
    ULOAD(m, xmm1, xmm3, xmm5, xmm7);
    X128R(xmm0, xmm2, xmm4, xmm6, xmm1, xmm3, xmm5, xmm7);

    STORE(h, xmm0, xmm2, xmm4, xmm6);
# ifndef __i386__
    /* Restore the Floating-point status on the CPU */
    /* This is only required on MMX, but EXTRACT32 is using MMX */
    _mm_empty();
# endif
#else
    union uint512_u Ki, data;
    unsigned int i;

    XLPS(h, N, (&data));

    /* Starting E() */
    Ki = data;
    XLPS((&Ki), ((const union uint512_u *)&m[0]), (&data));

    for (i = 0; i < 11; i++)
        ROUND(i, (&Ki), (&data));

    XLPS((&Ki), (&C[11]), (&Ki));
    X((&Ki), (&data), (&data));
    /* E() done */

    X((&data), h, (&data));
    X((&data), m, h);
#endif
}

/* The table for this CPU, chosen once (see gost_cpucap.h) */
static const GOSTHASH2012_HW gosthash2012_hw_unset = { 0 };
static const GOSTHASH2012_HW *gosthash2012_hw_selected = &gosthash2012_hw_unset;

const GOSTHASH2012_HW *gosthash2012_hw(void)
{
    const GOSTHASH2012_HW *hw =
        GOST_LOAD_RELAXED(const GOSTHASH2012_HW *, &gosthash2012_hw_selected);

    /* a reader that sees it before it is set chooses again */
    if (hw == &gosthash2012_hw_unset) {
#if defined(GOST_HW_X86_64)
        hw = gosthash2012_hw_x86_64();
#elif defined(GOST_HW_RISCV64)
        hw = gosthash2012_hw_riscv64();
#else
        hw = NULL;
#endif
        GOST_STORE_RELAXED(const GOSTHASH2012_HW *, &gosthash2012_hw_selected,
                           hw);
    }
    return hw;
}

static GOST_SIMD_WIPE void g(union uint512_u *h, const union uint512_u * RESTRICT N,
              const union uint512_u * RESTRICT m)
{
    const GOSTHASH2012_HW *hw = gosthash2012_hw();

    if (hw != NULL) {
        hw->g(h, N, m);
        return;
    }
    g_tables(h, N, m);
}

/* g() of two independent states */
static GOST_SIMD_WIPE void g2(union uint512_u *h0, const union uint512_u * RESTRICT N0,
               const union uint512_u * RESTRICT m0,
               union uint512_u *h1, const union uint512_u * RESTRICT N1,
               const union uint512_u * RESTRICT m1)
{
    const GOSTHASH2012_HW *hw = gosthash2012_hw();

    if (hw != NULL && hw->g2 != NULL) {
        hw->g2(h0, N0, m0, h1, N1, m1);
    } else if (hw != NULL) {
        hw->g(h0, N0, m0);
        hw->g(h1, N1, m1);
    } else {
        g_tables(h0, N0, m0);
        g_tables(h1, N1, m1);
    }
}

/* g() of four independent states */
static GOST_SIMD_WIPE void g4(union uint512_u *const h[4],
               const union uint512_u *const N[4],
               const union uint512_u *const m[4])
{
    const GOSTHASH2012_HW *hw = gosthash2012_hw();
    int i;

    if (hw != NULL && hw->g4 != NULL) {
        hw->g4(h, N, m);
        return;
    }
    for (i = 0; i < 4; i += 2)
        g2(h[i], N[i], m[i], h[i + 1], N[i + 1], m[i + 1]);
}

int gost2012_hash_ways(void)
{
    const GOSTHASH2012_HW *hw = gosthash2012_hw();

    /* without g2(), the compressions are computed one after another */
    if (hw == NULL || hw->g2 == NULL)
        return 1;
    return hw->g4 != NULL ? 4 : 2;
}

static INLINE void stage2(gost2012_hash_ctx * CTX, const union uint512_u *data)
{
    g(&(CTX->h), &(CTX->N), data);

    add512(&(CTX->N), &buffer512);
    add512(&(CTX->Sigma), data);
}

static INLINE void stage3(gost2012_hash_ctx * CTX)
{
    pad(CTX);
    g(&(CTX->h), &(CTX->N), &(CTX->buffer));
    add512(&(CTX->Sigma), &CTX->buffer);

    memset(&(CTX->buffer.B[0]), 0, sizeof(uint512_u));
#ifndef __GOST3411_BIG_ENDIAN__
    CTX->buffer.QWORD[0] = CTX->bufsize << 3;
#else
    CTX->buffer.QWORD[0] = BSWAP64(CTX->bufsize << 3);
#endif
    add512(&(CTX->N), &(CTX->buffer));

    g(&(CTX->h), &buffer0, &(CTX->N));
    g(&(CTX->h), &buffer0, &(CTX->Sigma));
}

/*
 * Hash block of arbitrary length
 *
 */
void gost2012_hash_block(gost2012_hash_ctx * CTX,
                         const unsigned char *data, size_t len)
{
    register size_t bufsize = CTX->bufsize;

    if (bufsize == 0) {
        while (len >= 64) {
            memcpy(&CTX->buffer.B[0], data, 64);
            stage2(CTX, &(CTX->buffer));
            data += 64;
            len -= 64;
        }
    }

    while (len) {
        register size_t chunksize = 64 - bufsize;
        if (chunksize > len)
            chunksize = len;

        memcpy(&CTX->buffer.B[bufsize], data, chunksize);

        bufsize += chunksize;
        len -= chunksize;
        data += chunksize;

        if (bufsize == 64) {
            stage2(CTX, &(CTX->buffer) );
            bufsize = 0;
        }
    }
    CTX->bufsize = bufsize;
}

/*
 * Compute hash value from current state of ctx
 * state of hash ctx becomes invalid and cannot be used for further
 * hashing.
 */
void gost2012_finish_hash(gost2012_hash_ctx * CTX, unsigned char *digest)
{
    stage3(CTX);

    CTX->bufsize = 0;

    if (CTX->digest_size == 256)
        memcpy(digest, &(CTX->h.QWORD[4]), 32);
    else
        memcpy(digest, &(CTX->h.QWORD[0]), 64);
}

/* stage2() of two contexts */
static void stage2_2(gost2012_hash_ctx * c0, const union uint512_u *d0,
                     gost2012_hash_ctx * c1, const union uint512_u *d1)
{
    g2(&(c0->h), &(c0->N), d0, &(c1->h), &(c1->N), d1);

    add512(&(c0->N), &buffer512);
    add512(&(c0->Sigma), d0);
    add512(&(c1->N), &buffer512);
    add512(&(c1->Sigma), d1);
}

/* stage3() of two contexts with the same bufsize */
static void stage3_2(gost2012_hash_ctx * c0, gost2012_hash_ctx * c1)
{
    gost2012_hash_ctx *c[2];
    int i;

    c[0] = c0;
    c[1] = c1;
    for (i = 0; i < 2; i++)
        pad(c[i]);
    g2(&(c0->h), &(c0->N), &(c0->buffer), &(c1->h), &(c1->N), &(c1->buffer));
    for (i = 0; i < 2; i++) {
        add512(&(c[i]->Sigma), &c[i]->buffer);
        memset(&(c[i]->buffer.B[0]), 0, sizeof(uint512_u));
#ifndef __GOST3411_BIG_ENDIAN__
        c[i]->buffer.QWORD[0] = c[i]->bufsize << 3;
#else
        c[i]->buffer.QWORD[0] = BSWAP64(c[i]->bufsize << 3);
#endif
        add512(&(c[i]->N), &(c[i]->buffer));
    }
    g2(&(c0->h), &buffer0, &(c0->N), &(c1->h), &buffer0, &(c1->N));
    g2(&(c0->h), &buffer0, &(c0->Sigma), &(c1->h), &buffer0, &(c1->Sigma));
}

/*
 * Two messages of the same length are hashed at once, both contexts must
 * have buffered the same number of bytes. With AVX-512 the compressions
 * are interleaved, which is faster than two calls of gost2012_hash_block().
 */
void gost2012_hash_block2(gost2012_hash_ctx * c0, const unsigned char *d0,
                          gost2012_hash_ctx * c1, const unsigned char *d1,
                          size_t len)
{
    size_t bufsize = c0->bufsize;

    if (bufsize != c1->bufsize) {
        gost2012_hash_block(c0, d0, len);
        gost2012_hash_block(c1, d1, len);
        return;
    }

    while (len) {
        size_t chunksize = 64 - bufsize;

        if (chunksize > len)
            chunksize = len;

        memcpy(&c0->buffer.B[bufsize], d0, chunksize);
        memcpy(&c1->buffer.B[bufsize], d1, chunksize);

        bufsize += chunksize;
        len -= chunksize;
        d0 += chunksize;
        d1 += chunksize;

        if (bufsize == 64) {
            stage2_2(c0, &(c0->buffer), c1, &(c1->buffer));
            bufsize = 0;
        }
    }
    c0->bufsize = bufsize;
    c1->bufsize = bufsize;
}

/* gost2012_finish_hash() of two contexts */
void gost2012_finish_hash2(gost2012_hash_ctx * c0, unsigned char *digest0,
                           gost2012_hash_ctx * c1, unsigned char *digest1)
{
    if (c0->bufsize != c1->bufsize) {
        gost2012_finish_hash(c0, digest0);
        gost2012_finish_hash(c1, digest1);
        return;
    }

    stage3_2(c0, c1);

    c0->bufsize = 0;
    c1->bufsize = 0;

    if (c0->digest_size == 256)
        memcpy(digest0, &(c0->h.QWORD[4]), 32);
    else
        memcpy(digest0, &(c0->h.QWORD[0]), 64);
    if (c1->digest_size == 256)
        memcpy(digest1, &(c1->h.QWORD[4]), 32);
    else
        memcpy(digest1, &(c1->h.QWORD[0]), 64);
}

/* stage2() of four contexts */
static void stage2_4(gost2012_hash_ctx *const c[4])
{
    union uint512_u *h[4];
    const union uint512_u *N[4], *m[4];
    int i;

    for (i = 0; i < 4; i++) {
        h[i] = &(c[i]->h);
        N[i] = &(c[i]->N);
        m[i] = &(c[i]->buffer);
    }
    g4(h, N, m);
    for (i = 0; i < 4; i++) {
        add512(&(c[i]->N), &buffer512);
        add512(&(c[i]->Sigma), &(c[i]->buffer));
    }
}

/* stage3() of four contexts with the same bufsize */
static void stage3_4(gost2012_hash_ctx *const c[4])
{
    union uint512_u *h[4];
    const union uint512_u *N[4], *m[4];
    int i;

    for (i = 0; i < 4; i++) {
        pad(c[i]);
        h[i] = &(c[i]->h);
        N[i] = &(c[i]->N);
        m[i] = &(c[i]->buffer);
    }
    g4(h, N, m);
    for (i = 0; i < 4; i++) {
        add512(&(c[i]->Sigma), &c[i]->buffer);
        memset(&(c[i]->buffer.B[0]), 0, sizeof(uint512_u));
#ifndef __GOST3411_BIG_ENDIAN__
        c[i]->buffer.QWORD[0] = c[i]->bufsize << 3;
#else
        c[i]->buffer.QWORD[0] = BSWAP64(c[i]->bufsize << 3);
#endif
        add512(&(c[i]->N), &(c[i]->buffer));
        N[i] = &buffer0;
        m[i] = &(c[i]->N);
    }
    g4(h, N, m);
    for (i = 0; i < 4; i++)
        m[i] = &(c[i]->Sigma);
    g4(h, N, m);
}

/*
 * Four messages of the same length at once, all contexts must have
 * buffered the same number of bytes
 */
void gost2012_hash_block4(gost2012_hash_ctx *const c[4],
                          const unsigned char *const d[4], size_t len)
{
    size_t bufsize = c[0]->bufsize, off = 0;
    int i;

    for (i = 1; i < 4; i++) {
        if (c[i]->bufsize != bufsize) {
            for (i = 0; i < 4; i++)
                gost2012_hash_block(c[i], d[i], len);
            return;
        }
    }

    while (len) {
        size_t chunksize = 64 - bufsize;

        if (chunksize > len)
            chunksize = len;

        for (i = 0; i < 4; i++)
            memcpy(&c[i]->buffer.B[bufsize], d[i] + off, chunksize);

        bufsize += chunksize;
        len -= chunksize;
        off += chunksize;

        if (bufsize == 64) {
            stage2_4(c);
            bufsize = 0;
        }
    }
    for (i = 0; i < 4; i++)
        c[i]->bufsize = bufsize;
}

/* gost2012_finish_hash() of four contexts */
void gost2012_finish_hash4(gost2012_hash_ctx *const c[4],
                           unsigned char *const digest[4])
{
    int i;

    for (i = 1; i < 4; i++) {
        if (c[i]->bufsize != c[0]->bufsize) {
            for (i = 0; i < 4; i++)
                gost2012_finish_hash(c[i], digest[i]);
            return;
        }
    }

    stage3_4(c);

    for (i = 0; i < 4; i++) {
        c[i]->bufsize = 0;
        if (c[i]->digest_size == 256)
            memcpy(digest[i], &(c[i]->h.QWORD[4]), 32);
        else
            memcpy(digest[i], &(c[i]->h.QWORD[0]), 64);
    }
}
