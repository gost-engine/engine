/*
 * The parameter set (S-box) of the GOST 28147-89 MAC in the provider:
 * gost-mac and gost-mac-12 with the parameter "paramset".
 *
 * Contents licensed under the terms of the OpenSSL license
 * See https://www.openssl.org/source/license.html for details
 */
#include <stdio.h>
#include <string.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>

#define cRED    "\033[1;31m"
#define cGREEN  "\033[1;32m"
#define cNORM   "\033[m"

/* "0123456789abcdef" twice, without the NUL of a string (MSVC C4295) */
static const unsigned char key[32] = {
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
};
static unsigned char data[1024];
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

static OSSL_PARAM *paramset(OSSL_PARAM *p, const char *name)
{
    p[0] = OSSL_PARAM_construct_utf8_string("paramset", (char *)name, 0);
    p[1] = OSSL_PARAM_construct_end();
    return p;
}

/* The MAC of |data| as hex, NULL on an error */
static const char *mac_hex(EVP_MAC_CTX *ctx, char *hex, size_t hexsize)
{
    unsigned char out[8];
    size_t len = 0, i;

    if (!EVP_MAC_update(ctx, data, sizeof(data))
        || !EVP_MAC_final(ctx, out, &len, sizeof(out))
        || hexsize < 2 * len + 1)
        return NULL;
    for (i = 0; i < len; i++)
        snprintf(hex + 2 * i, hexsize - 2 * i, "%02x", out[i]);
    return hex;
}

static int same(const char *a, const char *b)
{
    return a != NULL && b != NULL && strcmp(a, b) == 0;
}

int main(void)
{
    EVP_MAC *mac = EVP_MAC_fetch(NULL, "gost-mac", NULL);
    EVP_MAC *mac12 = EVP_MAC_fetch(NULL, "gost-mac-12", NULL);
    EVP_MAC *omac = EVP_MAC_fetch(NULL, "magma-mac", NULL);
    EVP_MAC_CTX *ctx = NULL, *dup = NULL;
    OSSL_PARAM p[2];
    char h1[17], h2[17];
    size_t i;

    for (i = 0; i < sizeof(data); i++)
        data[i] = "12345670"[i % 8];

    check(mac != NULL && mac12 != NULL && omac != NULL, "the MACs are there");
    if (mac == NULL || mac12 == NULL || omac == NULL)
        goto end;

    /* the same values as test/02-mac.t */
    ctx = EVP_MAC_CTX_new(mac);
    check(ctx != NULL && EVP_MAC_init(ctx, key, 32, paramset(p, "1.2.643.2.2.31.2"))
          && same(mac_hex(ctx, h1, sizeof(h1)), "1f0d453b"),
          "gost-mac, parameter set B with the key");

    /* the parameter set after the key: the key is set again */
    check(EVP_MAC_init(ctx, key, 32, NULL)
          && EVP_MAC_CTX_set_params(ctx, paramset(p, "1.2.643.2.2.31.3"))
          && EVP_MAC_init(ctx, NULL, 0, NULL)
          && same(mac_hex(ctx, h1, sizeof(h1)), "a37880fe"),
          "gost-mac, parameter set C after the key");

    /* a copy keeps the parameter set */
    check(EVP_MAC_init(ctx, key, 32, paramset(p, "1.2.643.2.2.31.4"))
          && (dup = EVP_MAC_CTX_dup(ctx)) != NULL
          && same(mac_hex(dup, h1, sizeof(h1)), "66ec7e82")
          && same(mac_hex(ctx, h2, sizeof(h2)), "66ec7e82"),
          "gost-mac, a copy of the context with parameter set D");
    EVP_MAC_CTX_free(dup);
    EVP_MAC_CTX_free(ctx);

    ctx = EVP_MAC_CTX_new(mac12);
    check(ctx != NULL
          && EVP_MAC_init(ctx, key, 32,
                          paramset(p, "id-Gost28147-89-CryptoPro-A-ParamSet"))
          && same(mac_hex(ctx, h1, sizeof(h1)), "2ee8d13d"),
          "gost-mac-12, parameter set A by name");
    check(EVP_MAC_init(ctx, key, 32, NULL)
          && same(mac_hex(ctx, h1, sizeof(h1)), "2ee8d13d"),
          "gost-mac-12, the parameter set stays for a new key");

    /* errors */
    check(!EVP_MAC_CTX_set_params(ctx, paramset(p, "no-such-paramset")),
          "an unknown name is rejected");
    check(!EVP_MAC_CTX_set_params(ctx, paramset(p, "1.2.643.7.1.1.1.1")),
          "an OID that is not a parameter set is rejected");
    EVP_MAC_CTX_free(ctx);

    ctx = EVP_MAC_CTX_new(omac);
    check(ctx != NULL
          && !EVP_MAC_CTX_set_params(ctx, paramset(p, "1.2.643.2.2.31.1")),
          "magma-mac has no parameter set");
    EVP_MAC_CTX_free(ctx);

 end:
    EVP_MAC_free(mac);
    EVP_MAC_free(mac12);
    EVP_MAC_free(omac);
    if (failures)
        printf(cRED "%d test(s) failed" cNORM "\n", failures);
    else
        printf(cGREEN "All tests passed" cNORM "\n");
    return failures != 0;
}
