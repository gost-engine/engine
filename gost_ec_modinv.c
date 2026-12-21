/*
 * Constant-time modular inversion by the "safegcd" algorithm of Bernstein
 * and Yang ("Fast constant-time gcd computation and modular inversion",
 * 2019), for odd moduli of up to 512 bits
 * This file is distributed under the same license as OpenSSL
 *
 * The divsteps of the paper (delta = 1 at the start; for up to 256 bits
 * the "hddivsteps" with delta = 1/2, which need fewer) are done 62 (59) at
 * a time on the low 64 bits of f and g, which gives a 2x2 transition
 * matrix (scaled by 2^62); the matrix is then applied to f and g and to the
 * coefficients d and e of the inverse, f = d x and g = e x modulo m. Numbers are kept in signed 62-bit limbs. After the number of
 * divsteps the paper proves sufficient, g = 0 and f = +/-1 (x != 0), so
 * 1 / x = +/-d. Everything runs for a fixed number of steps with masks
 * instead of branches.
 */
#include <string.h>
#include <openssl/crypto.h>
#include "gost_ec_modinv.h"
#include "gost_value_barrier.h"
#include "gost_simd_wipe.h"

#if defined(__SIZEOF_INT128__)

#define M62 (UINT64_MAX >> 2)

/* little-endian bytes (at most 64) to signed 62-bit limbs (non-negative) */
static void from_bytes(int64_t *x, int n, const unsigned char *b, size_t len)
{
    uint64_t w[GOST_MODINV_LIMBS + 1];
    size_t j;
    int i, pos;

    memset(w, 0, sizeof(w));
    for (j = 0; j < len; j++)
        w[j / 8] |= (uint64_t)b[j] << (8 * (j % 8));
    for (i = 0; i < n; i++) {
        pos = 62 * i;
        x[i] = (int64_t)(((w[pos / 64] >> (pos % 64))
                          | (pos % 64 > 2 ? w[pos / 64 + 1] << (64 - pos % 64) : 0))
                         & M62);
    }
    OPENSSL_cleanse(w, sizeof(w));
}

/* limbs (normalized, non-negative, below 2^(8 len)) to little-endian bytes */
static void to_bytes(unsigned char *b, size_t len, const int64_t *x, int n)
{
    uint64_t w[GOST_MODINV_LIMBS + 1];
    size_t j;
    int i, pos;

    memset(w, 0, sizeof(w));
    for (i = 0; i < n; i++) {
        pos = 62 * i;
        w[pos / 64] |= (uint64_t)x[i] << (pos % 64);
        if (pos % 64 > 2)
            w[pos / 64 + 1] |= (uint64_t)x[i] >> (64 - pos % 64);
    }
    for (j = 0; j < len; j++)
        b[j] = (unsigned char)(w[j / 8] >> (8 * (j % 8)));
    OPENSSL_cleanse(w, sizeof(w));
}

int gost_modinv_init(gost_modinv_ctx *c, const unsigned char *m, size_t len)
{
    uint64_t x, m0;
    int bits, i;

    if (len == 0 || len > 64 || (m[0] & 1) == 0)
        return 0;
    for (bits = (int)(8 * len); bits > 0; bits--)
        if ((m[(bits - 1) / 8] >> ((bits - 1) % 8)) & 1)
            break;
    if (bits < 46)
        return 0;
    c->len = len;
    c->n = (bits + 1 + 61) / 62;
    from_bytes(c->m, GOST_MODINV_LIMBS, m, len);
    /* Newton: x = 1 / m0 modulo 2^3, 2^6, ..., 2^96 */
    m0 = (uint64_t)c->m[0];
    x = m0;
    for (i = 0; i < 5; i++)
        x *= 2 - m0 * x;
    c->minv = x & M62;
    if (bits <= 256) {
        /*
         * 590 hddivsteps (delta = 1/2 at the start) suffice for inputs of
         * up to 256 bits, as computed for libsecp256k1 (its
         * doc/safegcd_implementation.md)
         */
        c->hd = 1;
        c->batches = 590 / 59;
    } else {
        /* Theorem 11.2: floor((49 d + 57) / 17) divsteps for d >= 46 bits */
        c->hd = 0;
        c->batches = ((49 * bits + 57) / 17 + 61) / 62;
    }
    return 1;
}

/* the low 32 bits of x as a signed number */
static inline int64_t low32_signed(uint64_t x)
{
    return (int64_t)((x & 0xFFFFFFFFu) ^ 0x80000000u) - 0x80000000;
}

/*
 * n divsteps (n <= 21) on the low 64 bits of *pf and *pg. eta is -delta
 * for the divsteps of the paper, -(delta + 1/2) for the "hddivsteps"
 * (delta = 1/2 at the start) with hd set; either way delta > 0 is eta < 0.
 * One divstep: if delta > 0 and g is odd (swap), (f, g) = (g, (g - f) / 2)
 * and delta = 1 - delta; otherwise g = (g + (g odd) f) / 2 and
 * delta = delta + 1. The new f is a selection that does not wait for the
 * new g. The rows (u, v), (q, r) of the transition matrix are kept packed
 * as u + 2^32 v (|u|, |v| < 2^21), and returned in m:
 * 2^n (f', g') = (u f + v g, q f + r g).
 */
static inline __attribute__((always_inline))
int64_t divsteps_n(int64_t eta, uint64_t *pf, uint64_t *pg, int n, int hd,
                   int64_t m[4])
{
    uint64_t f = *pf, g = *pg, fr = 1, gr = (uint64_t)1 << 32;
    uint64_t c1, c2, sw, gn, grn;
    int i;

    for (i = 0; i < n; i++) {
        c1 = gost_value_barrier_u64((uint64_t)(eta >> 63));
        c2 = gost_value_barrier_u64(0 - (g & 1));
        sw = c1 & c2;
        gn = g + (((f ^ c1) - c1) & c2);
        grn = gr + (((fr ^ c1) - c1) & c2);
        f ^= (f ^ g) & sw;
        fr ^= (fr ^ gr) & sw;
        /* swap: eta = -eta - 1 (hd: -eta - 2); else eta = eta - 1 */
        eta = hd ? (int64_t)(((uint64_t)eta ^ sw) - 1)
                 : (int64_t)(((uint64_t)eta ^ sw) - (sw + 1));
        g = gn >> 1;
        gr = grn;
        fr <<= 1;
    }
    *pf = f;
    *pg = g;
    m[0] = low32_signed(fr);
    m[1] = (int64_t)(fr - (uint64_t)m[0]) >> 32;
    m[2] = low32_signed(gr);
    m[3] = (int64_t)(gr - (uint64_t)m[2]) >> 32;
    return eta;
}

/* r = a b, 2x2 */
static inline __attribute__((always_inline))
void mat_mul(int64_t r[4], const int64_t a[4], const int64_t b[4])
{
    int64_t r0 = a[0] * b[0] + a[1] * b[2], r1 = a[0] * b[1] + a[1] * b[3];
    int64_t r2 = a[2] * b[0] + a[3] * b[2], r3 = a[2] * b[1] + a[3] * b[3];

    r[0] = r0;
    r[1] = r1;
    r[2] = r2;
    r[3] = r3;
}

/*
 * A batch of divsteps on the low 64 bits of f and g: 62 divsteps, or 59
 * hddivsteps (10 batches are the 590 needed for 256 bits). Returns the new
 * eta; t is the transition matrix (u, v, q, r) scaled by 2^62,
 * 2^62 (f', g') = (u f + v g, q f + r g), |u| + |v| and |q| + |r| at most
 * 2^62. Three chunks keep the packed rows from overflowing; their matrices
 * are multiplied.
 */
static inline __attribute__((always_inline))
int64_t divsteps_batch(int64_t eta, uint64_t f, uint64_t g, int64_t t[4],
                       int hd)
{
    int64_t m1[4], m2[4], m3[4];
    int i;

    eta = divsteps_n(eta, &f, &g, hd ? 20 : 21, hd, m1);
    eta = divsteps_n(eta, &f, &g, hd ? 20 : 21, hd, m2);
    eta = divsteps_n(eta, &f, &g, hd ? 19 : 20, hd, m3);
    mat_mul(m2, m2, m1);
    mat_mul(t, m3, m2);
    if (hd)
        for (i = 0; i < 4; i++)
            t[i] *= 8;          /* 2^59 to 2^62 */
    return eta;
}

/* (f, g) = (u f + v g, q f + r g) / 2^62, exact */
static void update_fg(int64_t *f, int64_t *g, int n, const int64_t t[4])
{
    __int128 cf, cg;
    int i;

    cf = (__int128)t[0] * f[0] + (__int128)t[1] * g[0];
    cg = (__int128)t[2] * f[0] + (__int128)t[3] * g[0];
    cf >>= 62;
    cg >>= 62;
    for (i = 1; i < n; i++) {
        cf += (__int128)t[0] * f[i] + (__int128)t[1] * g[i];
        cg += (__int128)t[2] * f[i] + (__int128)t[3] * g[i];
        f[i - 1] = (int64_t)((uint64_t)cf & M62);
        g[i - 1] = (int64_t)((uint64_t)cg & M62);
        cf >>= 62;
        cg >>= 62;
    }
    f[n - 1] = (int64_t)cf;
    g[n - 1] = (int64_t)cg;
}

/* carries of signed limbs; the value keeps its sign in the top limb */
static void carry(int64_t *x, int n)
{
    int i;

    for (i = 0; i < n - 1; i++) {
        x[i + 1] += x[i] >> 62;     /* arithmetic shift */
        x[i] = (int64_t)((uint64_t)x[i] & M62);
    }
}

/* x in (-m, 2m) to [0, m) */
static void normalize(int64_t *x, const gost_modinv_ctx *c)
{
    int64_t y[GOST_MODINV_LIMBS], mask;
    int i, n = c->n;

    mask = gost_value_barrier_i64(x[n - 1] >> 63);
    for (i = 0; i < n; i++)
        x[i] += c->m[i] & mask;
    carry(x, n);
    for (i = 0; i < n; i++)
        y[i] = x[i] - c->m[i];
    carry(y, n);
    mask = gost_value_barrier_i64(~(y[n - 1] >> 63));
    for (i = 0; i < n; i++)
        x[i] = (y[i] & mask) | (x[i] & ~mask);
}

/*
 * (d, e) = (u d + v e, q d + r e) / 2^62 mod m, d and e in (-2 m, m) on
 * input and output: m is added to the terms of a negative d or e, which
 * makes the sum below 2^62 m in magnitude, then a multiple of m in
 * (-2^62, 0] makes it divisible by 2^62, the quotient is in (-2 m, m).
 */
static void update_de(int64_t *d, int64_t *e, const int64_t t[4],
                      const gost_modinv_ctx *c)
{
    const int64_t u = t[0], v = t[1], q = t[2], r = t[3];
    int64_t sd = gost_value_barrier_i64(d[c->n - 1] >> 63);
    int64_t se = gost_value_barrier_i64(e[c->n - 1] >> 63), md, me;
    __int128 cd, ce;
    int i, n = c->n;

    md = (u & sd) + (v & se);
    me = (q & sd) + (r & se);
    md -= (int64_t)(((uint64_t)u * (uint64_t)d[0] + (uint64_t)v * (uint64_t)e[0])
                    * c->minv + (uint64_t)md) & M62;
    me -= (int64_t)(((uint64_t)q * (uint64_t)d[0] + (uint64_t)r * (uint64_t)e[0])
                    * c->minv + (uint64_t)me) & M62;
    cd = (__int128)u * d[0] + (__int128)v * e[0] + (__int128)md * c->m[0];
    ce = (__int128)q * d[0] + (__int128)r * e[0] + (__int128)me * c->m[0];
    cd >>= 62;
    ce >>= 62;
    for (i = 1; i < n; i++) {
        cd += (__int128)u * d[i] + (__int128)v * e[i] + (__int128)md * c->m[i];
        ce += (__int128)q * d[i] + (__int128)r * e[i] + (__int128)me * c->m[i];
        d[i - 1] = (int64_t)((uint64_t)cd & M62);
        e[i - 1] = (int64_t)((uint64_t)ce & M62);
        cd >>= 62;
        ce >>= 62;
    }
    d[n - 1] = (int64_t)cd;
    e[n - 1] = (int64_t)ce;
}

GOST_SIMD_WIPE void gost_modinv(const gost_modinv_ctx *c, unsigned char *out,
                 const unsigned char *in)
{
    int64_t f[GOST_MODINV_LIMBS], g[GOST_MODINV_LIMBS];
    int64_t d[GOST_MODINV_LIMBS], e[GOST_MODINV_LIMBS], t[4], eta = -1, s;
    int i, b, n = c->n;

    memcpy(f, c->m, sizeof(f));
    from_bytes(g, n, in, c->len);
    memset(d, 0, sizeof(d));
    memset(e, 0, sizeof(e));
    e[0] = 1;
    for (b = 0; b < c->batches; b++) {
        eta = c->hd ? divsteps_batch(eta, (uint64_t)f[0], (uint64_t)g[0], t, 1)
                    : divsteps_batch(eta, (uint64_t)f[0], (uint64_t)g[0], t, 0);
        update_de(d, e, t, c);
        update_fg(f, g, n, t);
    }
    /* f = +/-1, 1 / x = f d, d in (-2 m, m): to [0, m) */
    s = gost_value_barrier_i64(f[n - 1] >> 63);
    for (i = 0; i < n; i++)
        d[i] = (d[i] ^ s) - s;
    carry(d, n);
    for (b = 0; b < 2; b++) {
        s = gost_value_barrier_i64(d[n - 1] >> 63);
        for (i = 0; i < n; i++)
            d[i] += c->m[i] & s;
        carry(d, n);
    }
    normalize(d, c);
    to_bytes(out, c->len, d, n);
    OPENSSL_cleanse(f, sizeof(f));
    OPENSSL_cleanse(g, sizeof(g));
    OPENSSL_cleanse(d, sizeof(d));
    OPENSSL_cleanse(e, sizeof(e));
    OPENSSL_cleanse(t, sizeof(t));
}

int gost_bn_mod_inverse(BIGNUM *r, const BIGNUM *a, const BIGNUM *m)
{
    unsigned char bm[64], ba[64];
    gost_modinv_ctx c;
    int len = BN_num_bytes(m), ok = 0;

    if (len > 64 || BN_is_negative(a) || BN_is_zero(a) || BN_ucmp(a, m) >= 0
        || BN_bn2lebinpad(m, bm, len) != len
        || BN_bn2lebinpad(a, ba, len) != len
        || !gost_modinv_init(&c, bm, (size_t)len))
        goto end;
    gost_modinv(&c, ba, ba);
    ok = BN_lebin2bn(ba, len, r) != NULL;
 end:
    OPENSSL_cleanse(ba, sizeof(ba));
    return ok;
}
#else                           /* __SIZEOF_INT128__ */
/* callers fall back to BN_mod_inverse() */
int gost_bn_mod_inverse(BIGNUM *r, const BIGNUM *a, const BIGNUM *m)
{
    return 0;
}
#endif
