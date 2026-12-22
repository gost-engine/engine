/*
 * The KDFs of the provider: KDF_TREE_GOSTR3411_2012_256 and
 * KDF_GOSTR3411_2012_256 (RFC 7836 4.4, 4.5) through EVP_KDF: the example of
 * the RFC, the limits and the errors. test/07-standards.t has the examples
 * with the command line.
 *
 * Contents licensed under the terms of the OpenSSL license
 * See https://www.openssl.org/source/license.html for details
 */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/kdf.h>
#include <openssl/params.h>

#define cRED    "\033[1;31m"
#define cGREEN  "\033[1;32m"
#define cNORM   "\033[m"

static unsigned char key[32];
static unsigned char label[] = { 0x26, 0xbd, 0xb8, 0x78 };
static unsigned char seed[] = { 0xaf, 0x21, 0x43, 0x41, 0x45, 0x65, 0x63, 0x78 };

/* RFC 7836 B.10, K1 | K2 */
static const unsigned char tree512[64] = {
    0x22, 0xb6, 0x83, 0x78, 0x45, 0xc6, 0xbe, 0xf6, 0x5e, 0xa7, 0x16, 0x72,
    0xb2, 0x65, 0x83, 0x10, 0x86, 0xd3, 0xc7, 0x6a, 0xeb, 0xe6, 0xda, 0xe9,
    0x1c, 0xad, 0x51, 0xd8, 0x3f, 0x79, 0xd1, 0x6b, 0x07, 0x4c, 0x93, 0x30,
    0x59, 0x9d, 0x7f, 0x8d, 0x71, 0x2f, 0xca, 0x54, 0x39, 0x2f, 0x4d, 0xdd,
    0xe9, 0x37, 0x51, 0x20, 0x6b, 0x35, 0x84, 0xc8, 0xf4, 0x3f, 0x9e, 0x6d,
    0xc5, 0x15, 0x31, 0xf9
};

static int failures;

static void check(int ok, const char *what)
{
    printf("%s %s\n", ok ? cGREEN "ok" cNORM : cRED "FAILED" cNORM, what);
    if (!ok) {
        ERR_print_errors_fp(stderr);
        failures++;
    }
    ERR_clear_error();
}

/* the parameters, with r in bits if r_bits is not 0 */
static OSSL_PARAM *params(OSSL_PARAM *p, int with_key, int *r_bits)
{
    int n = 0;

    if (with_key)
        p[n++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, key,
                                                   sizeof(key));
    p[n++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_LABEL, label,
                                               sizeof(label));
    p[n++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SEED, seed,
                                               sizeof(seed));
    if (r_bits != NULL)
        p[n++] = OSSL_PARAM_construct_int("r", r_bits);
    p[n] = OSSL_PARAM_construct_end();
    return p;
}

int main(void)
{
    EVP_KDF *tree = EVP_KDF_fetch(NULL, "KDF_TREE_GOSTR3411_2012_256", NULL);
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "KDF-GOSTR3411-2012-256", NULL);
    EVP_KDF_CTX *ctx = NULL, *dup = NULL;
    OSSL_PARAM p[6];
    unsigned char out[8200], out2[64];
    size_t i;
    int r;

    for (i = 0; i < sizeof(key); i++)
        key[i] = (unsigned char)i;

    check(tree != NULL && kdf != NULL, "the KDFs are there");
    if (tree == NULL || kdf == NULL)
        goto end;

    ctx = EVP_KDF_CTX_new(tree);
    check(ctx != NULL && EVP_KDF_derive(ctx, out, 64, params(p, 1, NULL)) > 0
          && memcmp(out, tree512, 64) == 0, "RFC 7836 B.10");

    /* a copy, and a derivation of a part: L is in the message */
    dup = EVP_KDF_CTX_dup(ctx);
    check(dup != NULL && EVP_KDF_derive(dup, out2, 64, NULL) > 0
          && memcmp(out2, tree512, 64) == 0, "a copy of the context");
    check(EVP_KDF_derive(ctx, out, 48, NULL) > 0
          && memcmp(out, tree512, 32) != 0, "another L, other keys");
    check(EVP_KDF_CTX_get_kdf_size(ctx) == SIZE_MAX, "any size of the tree");

    /* R = 1: at most 255 blocks */
    check(EVP_KDF_derive(ctx, out, 255 * 32, NULL) > 0, "R = 1, 255 blocks");
    check(EVP_KDF_derive(ctx, out, 255 * 32 + 1, NULL) <= 0,
          "R = 1, more than 255 blocks is rejected");
    r = 16;
    check(EVP_KDF_derive(ctx, out, 255 * 32 + 1, params(p, 0, &r)) > 0,
          "R = 2, more than 255 blocks");
    r = 12;
    check(EVP_KDF_CTX_set_params(ctx, params(p, 0, &r)) <= 0,
          "r of 12 bits is rejected");
    check(EVP_KDF_derive(ctx, out, 0, NULL) <= 0, "L = 0 is rejected");

    EVP_KDF_CTX_reset(ctx);
    check(EVP_KDF_derive(ctx, out, 32, NULL) <= 0, "no key after reset");
    EVP_KDF_CTX_free(ctx);

    ctx = EVP_KDF_CTX_new(kdf);
    check(ctx != NULL && EVP_KDF_derive(ctx, out, 32, params(p, 1, NULL)) > 0
          && memcmp(out, "\xa1\xaa\x5f\x7d\xe4\x02\xd7\xb3", 8) == 0,
          "RFC 7836 B.9");
    check(EVP_KDF_derive(ctx, out, 64, NULL) <= 0,
          "KDF_GOSTR3411_2012_256 gives 32 bytes only");
    r = 16;
    check(EVP_KDF_CTX_set_params(ctx, params(p, 0, &r)) <= 0,
          "KDF_GOSTR3411_2012_256 has no r");
    check(EVP_KDF_CTX_get_kdf_size(ctx) == 32, "size 32");

 end:
    EVP_KDF_CTX_free(dup);
    EVP_KDF_CTX_free(ctx);
    EVP_KDF_free(tree);
    EVP_KDF_free(kdf);
    if (failures)
        printf(cRED "%d test(s) failed" cNORM "\n", failures);
    else
        printf(cGREEN "All tests passed" cNORM "\n");
    return failures != 0;
}
