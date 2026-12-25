/*
 * Memory of the provider:
 *
 * - every allocation fails in turn: the operation has to return an error (or
 *   the right result, when it can do without the memory), not to crash. After
 *   that it has to work again. AddressSanitizer finds the leaks;
 * - no freed block may have bytes of a secret key.
 *
 * The allocations are all those of libcrypto, its own ones too: most of the
 * memory of the provider is allocated by the functions that it calls.
 *
 * This file is distributed under the same license as OpenSSL
 */
#if defined(_MSC_VER) && !defined(GOST_NO_APPLINK)
# pragma warning(push, 3)
# include <openssl/applink.c>
# pragma warning(pop)
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/pem.h>
#include <openssl/provider.h>
#include <openssl/x509.h>

#define T(e) \
    if (!(e)) { \
        ERR_print_errors_fp(stderr); \
        OpenSSLDie(__FILE__, __LINE__, #e); \
    }

#define PROVIDER "gostprov"

/* Before every block, keeps its alignment */
#define HEADER 16
/* So many bytes of a key in a row are not a coincidence */
#define WINDOW 12

static long allocations;        /* since the start of the operation */
static long fail_at = -1;       /* the number of the one that fails */
static const char *failed_file;
static int failed_line;

static const unsigned char *secret;     /* searched in the freed blocks */
static size_t secret_len;
static int secrets_found;

/* OpenSSL itself leaves keys in the blocks freed by its PEM and DER code */
static const char *const openssl_files[] = {
    "encode.c", "decode_pem2der.c", "decode_spki2typespki.c"
};

/* |file| is a path with '/' or, on Windows, with '\\' */
static int is_openssl_file(const char *file)
{
    const char *name = file;
    size_t i;

    if (file == NULL)
        return 0;
    for (; *file != '\0'; file++)
        if (*file == '/' || *file == '\\')
            name = file + 1;
    for (i = 0; i < sizeof(openssl_files) / sizeof(openssl_files[0]); i++)
        if (strcmp(name, openssl_files[i]) == 0)
            return 1;
    return 0;
}

static void check_block(const unsigned char *p, size_t len, const char *file,
                        int line)
{
    size_t i, j, k;

    if (secret == NULL || is_openssl_file(file))
        return;
    for (i = 0; i + WINDOW <= len; i++) {
        for (j = 0; j + WINDOW <= secret_len; j++) {
            /* numbers are in the reverse order */
            for (k = 0; k < WINDOW && p[i + k] == secret[j + k]; k++)
                continue;
            if (k < WINDOW)
                for (k = 0; k < WINDOW && p[i + k] == secret[j + WINDOW - 1 - k];
                     k++)
                    continue;
            if (k == WINDOW) {
                fprintf(stderr, "# %s:%d: the key is in a freed block of %d bytes\n",
                        file, line, (int)len);
                secrets_found++;
                return;
            }
        }
    }
}

static void *test_malloc(size_t len, const char *file, int line)
{
    unsigned char *p;

    if (len == 0)
        return NULL;
    if (allocations++ == fail_at) {
        failed_file = file;
        failed_line = line;
        return NULL;
    }
    if ((p = malloc(len + HEADER)) == NULL)
        return NULL;
    memcpy(p, &len, sizeof(len));
    return p + HEADER;
}

static void test_free(void *ptr, const char *file, int line)
{
    unsigned char *p = ptr;
    size_t len;

    if (p == NULL)
        return;
    memcpy(&len, p - HEADER, sizeof(len));
    check_block(p, len, file, line);
    free(p - HEADER);
}

static void *test_realloc(void *ptr, size_t len, const char *file, int line)
{
    unsigned char *p = ptr, *n;
    size_t old;

    if (p == NULL)
        return test_malloc(len, file, line);
    if (len == 0) {
        test_free(p, file, line);
        return NULL;
    }
    if ((n = test_malloc(len, file, line)) == NULL)
        return NULL;
    memcpy(&old, p - HEADER, sizeof(old));
    memcpy(n, p, old < len ? old : len);
    test_free(p, file, line);
    return n;
}

static OSSL_LIB_CTX *libctx;
static EVP_PKEY *key256, *key512, *peer256, *peer512;
static unsigned char sym_key[32];
static const unsigned char msg[100] = "message";

/*
 * The operations: 1 for a success, 0 for an error. A wrong result stops the
 * test.
 */
static int op_digest(void)
{
    unsigned char out[EVP_MAX_MD_SIZE], out2[EVP_MAX_MD_SIZE];
    EVP_MD *md = EVP_MD_fetch(libctx, "md_gost12_512", NULL);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new(), *dup = EVP_MD_CTX_new();
    int ok = md != NULL && ctx != NULL && dup != NULL
        && EVP_DigestInit_ex(ctx, md, NULL) > 0
        && EVP_DigestUpdate(ctx, msg, sizeof(msg)) > 0
        && EVP_MD_CTX_copy_ex(dup, ctx) > 0
        && EVP_DigestFinal_ex(ctx, out, NULL) > 0
        && EVP_DigestFinal_ex(dup, out2, NULL) > 0;

    if (ok)
        T(memcmp(out, out2, 64) == 0);
    EVP_MD_CTX_free(ctx);
    EVP_MD_CTX_free(dup);
    EVP_MD_free(md);
    return ok;
}

static int mac(const char *name)
{
    unsigned char out[16], out2[16];
    size_t len = 0, len2 = 0;
    EVP_MAC *mac = EVP_MAC_fetch(libctx, name, NULL);
    EVP_MAC_CTX *ctx = mac == NULL ? NULL : EVP_MAC_CTX_new(mac);
    EVP_MAC_CTX *dup = NULL;
    int ok = ctx != NULL
        && EVP_MAC_init(ctx, sym_key, sizeof(sym_key), NULL) > 0
        && EVP_MAC_update(ctx, msg, sizeof(msg)) > 0
        && (dup = EVP_MAC_CTX_dup(ctx)) != NULL
        && EVP_MAC_final(ctx, out, &len, sizeof(out)) > 0
        && EVP_MAC_final(dup, out2, &len2, sizeof(out2)) > 0;

    if (ok)
        T(len == len2 && memcmp(out, out2, len) == 0);
    EVP_MAC_CTX_free(ctx);
    EVP_MAC_CTX_free(dup);
    EVP_MAC_free(mac);
    return ok;
}

static int op_mac_gost89(void) { return mac("gost-mac"); }
static int op_mac_magma(void) { return mac("magma-mac"); }
static int op_mac_kuznyechik(void) { return mac("kuznyechik-mac"); }
static int op_mac_magma_acpkm(void) { return mac("1.2.643.7.1.1.5.1.2"); }
static int op_mac_kuznyechik_acpkm(void) { return mac("1.2.643.7.1.1.5.2.2"); }

static int crypt_buffer(EVP_CIPHER *cipher, int enc, const unsigned char *in, int inl,
                 unsigned char *out, int *outl)
{
    static const unsigned char iv[16] = { 1 };
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new(), *dup = EVP_CIPHER_CTX_new();
    int len = 0;
    int ok = ctx != NULL && dup != NULL
        && EVP_CipherInit_ex(ctx, cipher, NULL, sym_key, iv, enc) > 0
        && EVP_CipherUpdate(ctx, out, outl, in, inl) > 0
        && EVP_CIPHER_CTX_copy(dup, ctx) > 0
        && EVP_CipherFinal_ex(dup, out + *outl, &len) > 0;

    if (ok)
        *outl += len;
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_CTX_free(dup);
    return ok;
}

static int cipher(const char *name)
{
    unsigned char ct[200], pt[200];
    int clen = 0, plen = 0;
    EVP_CIPHER *c = EVP_CIPHER_fetch(libctx, name, NULL);
    int ok = c != NULL && crypt_buffer(c, 1, msg, sizeof(msg), ct, &clen)
        && crypt_buffer(c, 0, ct, clen, pt, &plen);

    if (ok)
        T(plen == (int)sizeof(msg) && memcmp(pt, msg, sizeof(msg)) == 0);
    EVP_CIPHER_free(c);
    return ok;
}

static int op_cipher_gost89(void) { return cipher("gost89"); }
static int op_cipher_magma(void) { return cipher("magma-cbc"); }
static int op_cipher_kuznyechik(void) { return cipher("kuznyechik-cbc"); }
static int op_cipher_magma_acpkm(void) { return cipher("magma-ctr-acpkm"); }
static int op_cipher_kuznyechik_acpkm(void) { return cipher("kuznyechik-ctr-acpkm"); }

static EVP_PKEY *keygen(const char *alg, const char *paramset)
{
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(libctx, alg, NULL);

    if (ctx == NULL || EVP_PKEY_keygen_init(ctx) <= 0
        || EVP_PKEY_CTX_ctrl_str(ctx, "paramset", paramset) <= 0
        || EVP_PKEY_keygen(ctx, &pkey) <= 0) {
        EVP_PKEY_free(pkey);
        pkey = NULL;
    }
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

static int op_keygen(void)
{
    EVP_PKEY *pkey = keygen("gost2012_256", "TCA");
    int ok = pkey != NULL;

    EVP_PKEY_free(pkey);
    return ok;
}

static int sign(EVP_PKEY *pkey, const char *md)
{
    unsigned char sig[128];
    size_t len = sizeof(sig);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new(), *vctx = EVP_MD_CTX_new();
    int ok = ctx != NULL && vctx != NULL
        && EVP_DigestSignInit_ex(ctx, NULL, md, libctx, NULL, pkey, NULL) > 0
        && EVP_DigestSign(ctx, sig, &len, msg, sizeof(msg)) > 0
        && EVP_DigestVerifyInit_ex(vctx, NULL, md, libctx, NULL, pkey, NULL) > 0
        && EVP_DigestVerify(vctx, sig, len, msg, sizeof(msg)) > 0;

    EVP_MD_CTX_free(ctx);
    EVP_MD_CTX_free(vctx);
    return ok;
}

static int op_sign_256(void) { return sign(key256, "md_gost12_256"); }
static int op_sign_512(void) { return sign(key512, "md_gost12_512"); }

static int transport(const char *cipher, size_t ukm_len)
{
    unsigned char out[512], got[32], ukm[32];
    size_t outlen = sizeof(out), len = sizeof(got);
    OSSL_PARAM params[3];
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(libctx, key256, NULL);
    EVP_PKEY_CTX *dctx = EVP_PKEY_CTX_new_from_pkey(libctx, key256, NULL);
    int ok;

    memset(ukm, 3, sizeof(ukm));
    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_CIPHER,
                                                 (char *)cipher, 0);
    params[1] = OSSL_PARAM_construct_octet_string(OSSL_EXCHANGE_PARAM_KDF_UKM,
                                                  ukm, ukm_len);
    params[2] = OSSL_PARAM_construct_end();
    ok = ctx != NULL && dctx != NULL
        && EVP_PKEY_encrypt_init(ctx) > 0
        && EVP_PKEY_CTX_set_params(ctx, params) > 0
        && EVP_PKEY_encrypt(ctx, out, &outlen, sym_key, sizeof(sym_key)) > 0;
    params[1] = OSSL_PARAM_construct_end();
    ok = ok && EVP_PKEY_decrypt_init(dctx) > 0
        && EVP_PKEY_CTX_set_params(dctx, params) > 0
        && EVP_PKEY_decrypt(dctx, got, &len, out, outlen) > 0;
    if (ok)
        T(len == 32 && memcmp(got, sym_key, 32) == 0);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_CTX_free(dctx);
    return ok;
}

static int op_transport_gost89(void) { return transport("gost89", 8); }
static int op_transport_magma(void) { return transport("magma-ctr-acpkm", 32); }
static int op_transport_kuznyechik(void) { return transport("kuznyechik-ctr-acpkm", 32); }

/* |ukm_len|: 0 is ECDHE, 8 is VKO, 32 is KEG */
static int derive(EVP_PKEY *pkey, EVP_PKEY *peer, size_t ukm_len,
                  unsigned char *out, size_t *outlen)
{
    unsigned char ukm[32];
    OSSL_PARAM params[2];
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(libctx, pkey, NULL);
    int ok;

    memset(ukm, 4, sizeof(ukm));
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_EXCHANGE_PARAM_KDF_UKM,
                                                  ukm, ukm_len);
    params[1] = OSSL_PARAM_construct_end();
    ok = ctx != NULL && EVP_PKEY_derive_init(ctx) > 0
        && (ukm_len == 0 || EVP_PKEY_CTX_set_params(ctx, params) > 0)
        && EVP_PKEY_derive_set_peer(ctx, peer) > 0
        && EVP_PKEY_derive(ctx, out, outlen) > 0;
    EVP_PKEY_CTX_free(ctx);
    return ok;
}

static int agree(EVP_PKEY *a, EVP_PKEY *b, size_t ukm_len)
{
    unsigned char s1[64], s2[64];
    size_t l1 = sizeof(s1), l2 = sizeof(s2);
    int ok = derive(a, b, ukm_len, s1, &l1) && derive(b, a, ukm_len, s2, &l2);

    if (ok)
        T(l1 == l2 && memcmp(s1, s2, l1) == 0);
    return ok;
}

static int op_ecdhe(void) { return agree(key256, peer256, 0); }
static int op_vko(void) { return agree(key512, peer512, 8); }
static int op_keg_256(void) { return agree(key256, peer256, 32); }
static int op_keg_512(void) { return agree(key512, peer512, 32); }

static int encode_decode(EVP_PKEY *pkey)
{
    unsigned char *priv = NULL, *pub = NULL;
    const unsigned char *p;
    int privlen = i2d_PrivateKey(pkey, &priv), publen = i2d_PUBKEY(pkey, &pub);
    EVP_PKEY *k1 = NULL, *k2 = NULL;
    int ok = 0;

    if (privlen > 0 && publen > 0) {
        p = priv;
        k1 = d2i_AutoPrivateKey_ex(NULL, &p, privlen, libctx, NULL);
        p = pub;
        k2 = d2i_PUBKEY_ex(NULL, &p, publen, libctx, NULL);
        ok = k1 != NULL && k2 != NULL;
    }
    OPENSSL_clear_free(priv, privlen > 0 ? privlen : 0);
    OPENSSL_free(pub);
    EVP_PKEY_free(k1);
    EVP_PKEY_free(k2);
    return ok;
}

static int encode_decode_pem(EVP_PKEY *pkey)
{
    EVP_PKEY *got = NULL;
    BIO *bio = BIO_new(BIO_s_secmem());
    int ok = bio != NULL
        && PEM_write_bio_PrivateKey_ex(bio, pkey, NULL, NULL, 0, NULL, NULL,
                                       libctx, NULL) > 0
        && (got = PEM_read_bio_PrivateKey_ex(bio, NULL, NULL, NULL, libctx,
                                             NULL)) != NULL;

    if (ok) {
        fail_at = -1;           /* not in the comparison */
        T(EVP_PKEY_eq(got, pkey) == 1);
    }
    EVP_PKEY_free(got);
    BIO_free(bio);
    return ok;
}

static int op_pem_256(void) { return encode_decode_pem(key256); }
static int op_pem_512(void) { return encode_decode_pem(key512); }
static int op_encode_256(void) { return encode_decode(key256); }
static int op_encode_512(void) { return encode_decode(key512); }

static const struct {
    const char *name;
    int (*run)(void);
    EVP_PKEY **pkey;            /* the private key used, or sym_key */
} ops[] = {
    { "digest", op_digest, NULL },
    { "GOST 28147-89 MAC", op_mac_gost89, NULL },
    { "Magma MAC", op_mac_magma, NULL },
    { "Kuznyechik MAC", op_mac_kuznyechik, NULL },
    { "Magma ACPKM MAC", op_mac_magma_acpkm, NULL },
    { "Kuznyechik ACPKM MAC", op_mac_kuznyechik_acpkm, NULL },
    { "GOST 28147-89", op_cipher_gost89, NULL },
    { "Magma", op_cipher_magma, NULL },
    { "Kuznyechik", op_cipher_kuznyechik, NULL },
    { "Magma ACPKM", op_cipher_magma_acpkm, NULL },
    { "Kuznyechik ACPKM", op_cipher_kuznyechik_acpkm, NULL },
    { "key generation", op_keygen, NULL },
    { "signature, 256 bits", op_sign_256, &key256 },
    { "signature, 512 bits", op_sign_512, &key512 },
    { "key transport, GOST 28147-89", op_transport_gost89, &key256 },
    { "key transport, Magma", op_transport_magma, &key256 },
    { "key transport, Kuznyechik", op_transport_kuznyechik, &key256 },
    { "ECDHE", op_ecdhe, &key256 },
    { "VKO", op_vko, &key512 },
    { "KEG, 256 bits", op_keg_256, &key256 },
    { "KEG, 512 bits", op_keg_512, &key512 },
    { "key encoding, 256 bits", op_encode_256, &key256 },
    { "key encoding, 512 bits", op_encode_512, &key512 },
    { "key in PEM, 256 bits", op_pem_256, &key256 },
    { "key in PEM, 512 bits", op_pem_512, &key512 },
};
#define N_OPS (sizeof(ops) / sizeof(ops[0]))

static void test_failures(void)
{
    size_t i;
    long n, total;

    for (i = 0; i < N_OPS; i++) {
        T(ops[i].run());        /* algorithms are cached */
        allocations = 0;
        T(ops[i].run());
        total = allocations;
        for (n = 0; n < total; n++) {
            failed_file = NULL;
            allocations = 0;
            fail_at = n;
            if (getenv("TEST_MEMORY_VERBOSE") != NULL)
                fprintf(stderr, "# %s: allocation %ld\n", ops[i].name, n);
            (void)ops[i].run();
            fail_at = -1;
            ERR_clear_error();
            if (!ops[i].run()) {
                fprintf(stderr, "# %s does not work after a failure at %s:%d\n",
                        ops[i].name, failed_file, failed_line);
                T(0);
            }
        }
        printf("%s: %ld allocations\n", ops[i].name, total);
    }
}

static void test_secrets(void)
{
    unsigned char priv[64];
    size_t i;

    for (i = 0; i < N_OPS; i++) {
        int j;

        for (j = 0; j < 2; j++) {
            if (j == 1) {
                unsigned char *der = NULL;
                int len;

                if (ops[i].pkey == NULL)
                    break;
                /* the key is the last in PrivateKeyInfo */
                secret_len = EVP_PKEY_get_bits(*ops[i].pkey) / 8;
                T((len = i2d_PrivateKey(*ops[i].pkey, &der)) > (int)secret_len);
                memcpy(priv, der + len - secret_len, secret_len);
                OPENSSL_clear_free(der, len);
                secret = priv;
            } else {
                secret = sym_key;
                secret_len = sizeof(sym_key);
            }
            T(ops[i].run());
            secret = NULL;
        }
        if (secrets_found > 0)
            fprintf(stderr, "# ^ %s\n", ops[i].name);
    }
    OPENSSL_cleanse(priv, sizeof(priv));
}

int main(int argc, char **argv)
{
    OSSL_PROVIDER *gost, *deflt;
    size_t i;

    T(CRYPTO_set_mem_functions(test_malloc, test_realloc, test_free));
    T(OPENSSL_init_crypto(OPENSSL_INIT_LOAD_CONFIG, NULL));
    for (i = 0; i < sizeof(sym_key); i++)
        sym_key[i] = (unsigned char)(0x51 + 7 * i);

    T(libctx = OSSL_LIB_CTX_new());
    T(deflt = OSSL_PROVIDER_load(libctx, "default"));
    T(gost = OSSL_PROVIDER_load(libctx, PROVIDER));
    T(key256 = keygen("gost2012_256", "TCA"));
    T(peer256 = keygen("gost2012_256", "TCA"));
    T(key512 = keygen("gost2012_512", "A"));
    T(peer512 = keygen("gost2012_512", "A"));

    if (argc < 2 || strcmp(argv[1], "failures") == 0)
        test_failures();
    if (argc < 2 || strcmp(argv[1], "secrets") == 0)
        test_secrets();

    EVP_PKEY_free(key256);
    EVP_PKEY_free(peer256);
    EVP_PKEY_free(key512);
    EVP_PKEY_free(peer512);
    OSSL_PROVIDER_unload(gost);
    OSSL_PROVIDER_unload(deflt);
    OSSL_LIB_CTX_free(libctx);
    T(secrets_found == 0);
    return 0;
}
