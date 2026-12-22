/*
 * The signature OIDs as algorithms of the provider: fetched by the OID text
 * (as OpenSSL is to do without OBJ_find_sigid_algs), signing the message with
 * EVP_PKEY_sign_message_* / EVP_PKEY_verify_message_* and the digest with
 * EVP_PKEY_sign. The signatures are checked against EVP_DigestSign and
 * EVP_DigestVerify with the key type and the digest.
 *
 * Contents licensed under the terms of the OpenSSL license
 * See https://www.openssl.org/source/license.html for details
 */
#include <stdio.h>
#include <string.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/params.h>

#define cRED    "\033[1;31m"
#define cGREEN  "\033[1;32m"
#define cNORM   "\033[m"

static int failures;

static void check(int ok, const char *name, const char *what)
{
    printf("%s %s: %s\n", ok ? cGREEN "ok" cNORM : cRED "FAILED" cNORM,
           name, what);
    if (!ok) {
        ERR_print_errors_fp(stderr);
        failures++;
    }
    ERR_clear_error();
}

static const struct test {
    const char *oid;        /* of the signature */
    const char *sn;         /* its short name */
    const char *keytype;
    const char *paramset;
    const char *digest;
} tests[] = {
    { "1.2.643.2.2.3", SN_id_GostR3411_94_with_GostR3410_2001,
      SN_id_GostR3410_2001, "A", SN_id_GostR3411_94 },
    { "1.2.643.7.1.1.3.2", SN_id_tc26_signwithdigest_gost3410_2012_256,
      SN_id_GostR3410_2012_256, "A", SN_id_GostR3411_2012_256 },
    { "1.2.643.7.1.1.3.3", SN_id_tc26_signwithdigest_gost3410_2012_512,
      SN_id_GostR3410_2012_512, "A", SN_id_GostR3411_2012_512 },
};

static const unsigned char msg[] =
    "The signature algorithm is fetched by the OID of the signature";

static EVP_PKEY *keygen(const char *type, const char *paramset)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, type, NULL);
    EVP_PKEY *pkey = NULL;

    if (ctx == NULL || EVP_PKEY_keygen_init(ctx) <= 0
        || EVP_PKEY_CTX_ctrl_str(ctx, "paramset", paramset) <= 0
        || EVP_PKEY_keygen(ctx, &pkey) <= 0)
        pkey = NULL;
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

/* Signs |msg| with the algorithm in two pieces */
static int sign_message(EVP_SIGNATURE *alg, EVP_PKEY *pkey,
                        unsigned char *sig, size_t *siglen)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
    size_t len = 0;
    int ok = ctx != NULL
        && EVP_PKEY_sign_message_init(ctx, alg, NULL) > 0
        && EVP_PKEY_sign_message_update(ctx, msg, 10) > 0
        && EVP_PKEY_sign_message_update(ctx, msg + 10, sizeof(msg) - 10) > 0
        && EVP_PKEY_sign_message_final(ctx, NULL, &len) > 0
        && len <= *siglen
        && EVP_PKEY_sign_message_final(ctx, sig, siglen) > 0;

    EVP_PKEY_CTX_free(ctx);
    return ok;
}

static int verify_message(EVP_SIGNATURE *alg, EVP_PKEY *pkey,
                          const unsigned char *sig, size_t siglen,
                          const unsigned char *m, size_t mlen)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
    int ok = ctx != NULL
        && EVP_PKEY_verify_message_init(ctx, alg, NULL) > 0
        && EVP_PKEY_CTX_set_signature(ctx, sig, siglen) > 0
        && EVP_PKEY_verify_message_update(ctx, m, mlen) > 0
        && EVP_PKEY_verify_message_final(ctx) > 0;

    EVP_PKEY_CTX_free(ctx);
    return ok;
}

static int digest_sign(EVP_PKEY *pkey, const char *md,
                       unsigned char *sig, size_t *siglen)
{
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    int ok = ctx != NULL
        && EVP_DigestSignInit_ex(ctx, NULL, md, NULL, NULL, pkey, NULL) > 0
        && EVP_DigestSign(ctx, sig, siglen, msg, sizeof(msg)) > 0;

    EVP_MD_CTX_free(ctx);
    return ok;
}

static int digest_verify(EVP_PKEY *pkey, const char *md,
                         const unsigned char *sig, size_t siglen)
{
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    int ok = ctx != NULL
        && EVP_DigestVerifyInit_ex(ctx, NULL, md, NULL, NULL, pkey, NULL) > 0
        && EVP_DigestVerify(ctx, sig, siglen, msg, sizeof(msg)) > 0;

    EVP_MD_CTX_free(ctx);
    return ok;
}

static void test(const struct test *t, EVP_PKEY *other)
{
    EVP_SIGNATURE *alg = EVP_SIGNATURE_fetch(NULL, t->oid, NULL);
    EVP_SIGNATURE *bysn = EVP_SIGNATURE_fetch(NULL, t->sn, NULL);
    EVP_SIGNATURE *bykey = EVP_SIGNATURE_fetch(NULL, t->keytype, NULL);
    EVP_PKEY *pkey = keygen(t->keytype, t->paramset);
    EVP_PKEY_CTX *ctx = NULL;
    EVP_MD *md = EVP_MD_fetch(NULL, t->digest, NULL);
    unsigned char sig[128], sig2[128], dgst[64], bad[sizeof(msg)];
    size_t siglen = sizeof(sig), siglen2 = sizeof(sig2), len = 0;
    unsigned int dlen = 0;

    check(alg != NULL && bysn != NULL && pkey != NULL, t->sn,
          "fetched by the OID text and by the name, a key");
    if (alg == NULL || pkey == NULL)
        goto end;
    check(EVP_SIGNATURE_is_a(alg, t->sn) && EVP_SIGNATURE_is_a(alg, t->oid)
          && (bykey == NULL || !EVP_SIGNATURE_is_a(bykey, t->oid)),
          t->sn, "the OID is its own algorithm, not the one of the key type");

    check(sign_message(alg, pkey, sig, &siglen)
          && verify_message(alg, pkey, sig, siglen, msg, sizeof(msg)),
          t->sn, "sign and verify the message");
    check(digest_verify(pkey, t->digest, sig, siglen), t->sn,
          "EVP_DigestVerify with the key type and the digest");
    check(digest_sign(pkey, t->digest, sig2, &siglen2)
          && verify_message(alg, pkey, sig2, siglen2, msg, sizeof(msg)),
          t->sn, "EVP_DigestSign verified by the OID");

    memcpy(bad, msg, sizeof(msg));
    bad[0] ^= 1;
    check(!verify_message(alg, pkey, sig, siglen, bad, sizeof(bad)), t->sn,
          "a changed message is rejected");
    sig2[siglen2 - 1] ^= 1;
    check(!verify_message(alg, pkey, sig2, siglen2, msg, sizeof(msg)), t->sn,
          "a changed signature is rejected");

    /* one call: EVP_PKEY_sign after sign_message_init takes the message */
    ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
    len = sizeof(sig);
    check(ctx != NULL && EVP_PKEY_sign_message_init(ctx, alg, NULL) > 0
          && EVP_PKEY_sign(ctx, sig, &len, msg, sizeof(msg)) > 0
          && EVP_PKEY_verify_message_init(ctx, alg, NULL) > 0
          && EVP_PKEY_verify(ctx, sig, len, msg, sizeof(msg)) > 0,
          t->sn, "EVP_PKEY_sign and EVP_PKEY_verify of the message");

    /* EVP_PKEY_sign_init with the algorithm takes the digest */
    check(md != NULL
          && EVP_Digest(msg, sizeof(msg), dgst, &dlen, md, NULL)
          && EVP_PKEY_sign_init_ex2(ctx, alg, NULL) > 0
          && (len = sizeof(sig)) > 0
          && EVP_PKEY_sign(ctx, sig, &len, dgst, dlen) > 0
          && verify_message(alg, pkey, sig, len, msg, sizeof(msg))
          && EVP_PKEY_sign(ctx, sig, &len, dgst, dlen - 1) <= 0,
          t->sn, "EVP_PKEY_sign of the digest, only of its length");

    /* the digest belongs to the algorithm */
    {
        OSSL_PARAM p[2];

        p[0] = OSSL_PARAM_construct_utf8_string(OSSL_SIGNATURE_PARAM_DIGEST,
                                                "md5", 0);
        p[1] = OSSL_PARAM_construct_end();
        check(EVP_PKEY_sign_message_init(ctx, alg, p) <= 0, t->sn,
              "another digest is rejected");
    }

    /* the key of another type */
    EVP_PKEY_CTX_free(ctx);
    ctx = EVP_PKEY_CTX_new_from_pkey(NULL, other, NULL);
    check(ctx != NULL && EVP_PKEY_sign_message_init(ctx, alg, NULL) <= 0,
          t->sn, "a key of another type is rejected");

 end:
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    EVP_SIGNATURE_free(alg);
    EVP_SIGNATURE_free(bysn);
    EVP_SIGNATURE_free(bykey);
    EVP_MD_free(md);
}

int main(void)
{
    EVP_PKEY *k256 = keygen(SN_id_GostR3410_2012_256, "A");
    EVP_PKEY *k512 = keygen(SN_id_GostR3410_2012_512, "A");
    size_t i;

    check(k256 != NULL && k512 != NULL, "keys", "generated");
    for (i = 0; i < sizeof(tests) / sizeof(tests[0]); i++)
        test(&tests[i], i == 2 ? k256 : k512);
    EVP_PKEY_free(k256);
    EVP_PKEY_free(k512);
    if (failures)
        printf(cRED "%d test(s) failed" cNORM "\n", failures);
    else
        printf(cGREEN "All tests passed" cNORM "\n");
    return failures != 0;
}
