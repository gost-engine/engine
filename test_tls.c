/*
 * Simple Client/Server connection test
 *
 * Based on OpenSSL example code.
 * Copyright (C) 2019 vt@altlinux.org. All Rights Reserved.
 *
 * Contents licensed under the terms of the OpenSSL license
 * See https://www.openssl.org/source/license.html for details
 */

#if defined(_MSC_VER) && !defined(GOST_NO_APPLINK)
# pragma warning(push, 3)
# include <openssl/applink.c>
# pragma warning(pop)
#endif
#include "e_gost_err.h"
#include "gost_lcl.h"
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/ssl.h>
#include <openssl/bio.h>
#include <openssl/rand.h>
#include <openssl/err.h>
#include <openssl/asn1.h>
#include <openssl/obj_mac.h>
#include <openssl/x509v3.h>
#include <openssl/ec.h>
#include <openssl/bn.h>
#include <string.h>
#include <stdlib.h>
#include <sys/types.h>

#ifdef __GNUC__
/* For X509_NAME_add_entry_by_txt */
# pragma GCC diagnostic ignored "-Wpointer-sign"
#endif

#define T(e) \
    if (!(e)) { \
        ERR_print_errors_fp(stderr); \
        OpenSSLDie(__FILE__, __LINE__, #e); \
    }
#define TE(e) \
    if (!(e)) { \
        ERR_print_errors_fp(stderr); \
        fprintf(stderr, "Error at %s:%d %s\n", __FILE__, __LINE__, #e); \
        return -1; \
    }

#define cRED	"\033[1;31m"
#define cDRED	"\033[0;31m"
#define cGREEN	"\033[1;32m"
#define cDGREEN	"\033[0;32m"
#define cBLUE	"\033[1;34m"
#define cDBLUE	"\033[0;34m"
#define cNORM	"\033[m"
#define TEST_ASSERT(e) {test = (e); if (test) \
		 printf(cRED "  Test FAILED\n" cNORM); \
	     else \
		 printf(cGREEN "  Test passed\n" cNORM);}

struct certkey {
    EVP_PKEY *pkey;
    X509 *cert;
};

/* The test runs with the engine or with the provider */
static int provider;

/* Generate a key, the providers do not know the NIDs of the algorithms */
static EVP_PKEY_CTX *keygen_ctx(const char *algname)
{
    EVP_PKEY_CTX *ctx;

    if (provider) {
	T(ctx = EVP_PKEY_CTX_new_from_name(NULL, algname, NULL));
    } else {
	EVP_PKEY *type;

	T(type = EVP_PKEY_new());
	T(EVP_PKEY_set_type_str(type, algname, strlen(algname)));
	T(ctx = EVP_PKEY_CTX_new(type, NULL));
	EVP_PKEY_free(type);
    }
    T(EVP_PKEY_keygen_init(ctx) > 0);
    return ctx;
}

static int verbose;

static void err(int eval, const char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    printf(": %s\n", strerror(errno));
    exit(eval);
}

/*
 * Generate simple cert+key pair, self-signed if there is no ca. Based on req.c
 */
static void certgen(const char *algname, const char *paramset,
                    struct certkey *ca, struct certkey *ck)
{
    /* Keygen. */
    EVP_PKEY_CTX *ctx = keygen_ctx(algname);
    if (paramset)
	T(EVP_PKEY_CTX_ctrl_str(ctx, "paramset", paramset) > 0);
    EVP_PKEY *pkey = NULL;
    T((EVP_PKEY_keygen(ctx, &pkey)) == 1);
    EVP_PKEY_CTX_free(ctx);

    /* REQ. */
    X509_REQ *req = NULL;
    T(req = X509_REQ_new());
    T(X509_REQ_set_version(req, 0L));
    X509_NAME *name;
    T(name = X509_NAME_new());
    T(X509_NAME_add_entry_by_txt(name, "O", MBSTRING_ASC, (unsigned char *)"Test", -1, -1, 0));
    T(X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (unsigned char *)(ca ? "Test Key" : "Test CA"), -1, -1, 0));
    T(X509_REQ_set_subject_name(req, name));
    T(X509_REQ_set_pubkey(req, pkey));
    X509_NAME_free(name);

    /* Cert. */
    X509 *x509ss = NULL;
    T(x509ss = X509_new());
    T(X509_set_version(x509ss, 2));
    BIGNUM *brnd = BN_new();
    T(BN_rand(brnd, 20 * 8 - 1, -1, 0));
    T(BN_to_ASN1_INTEGER(brnd, X509_get_serialNumber(x509ss)));
    T(X509_set_issuer_name(x509ss, ca ? X509_get_subject_name(ca->cert)
					: X509_REQ_get_subject_name(req)));
    T(X509_gmtime_adj(X509_getm_notBefore(x509ss), 0));
    T(X509_time_adj_ex(X509_getm_notAfter(x509ss), 1, 0, NULL));
    T(X509_set_subject_name(x509ss, X509_REQ_get_subject_name(req)));
    T(X509_set_pubkey(x509ss, X509_REQ_get0_pubkey(req)));
    X509_REQ_free(req);
    BN_free(brnd);

    X509V3_CTX v3ctx;
    X509V3_set_ctx_nodb(&v3ctx);
    X509V3_set_ctx(&v3ctx, ca ? ca->cert : x509ss, x509ss, NULL, NULL, 0);
    X509_EXTENSION *ext;
    T(ext = X509V3_EXT_conf_nid(NULL, &v3ctx, NID_basic_constraints,
				  ca ? "critical,CA:FALSE" : "critical,CA:TRUE"));
    T(X509_add_ext(x509ss, ext, 0));
    X509_EXTENSION_free(ext);
    T(ext = X509V3_EXT_conf_nid(NULL, &v3ctx, NID_subject_key_identifier, "hash"));
    T(X509_add_ext(x509ss, ext, 1));
    X509_EXTENSION_free(ext);
    T(ext = X509V3_EXT_conf_nid(NULL, &v3ctx, NID_authority_key_identifier, "keyid:always,issuer"));
    T(X509_add_ext(x509ss, ext, 2));
    X509_EXTENSION_free(ext);

    EVP_MD_CTX *mctx;
    T(mctx = EVP_MD_CTX_new());
    T(EVP_DigestSignInit(mctx, NULL, NULL, NULL, ca ? ca->pkey : pkey));
    T(X509_sign_ctx(x509ss, mctx));
    EVP_MD_CTX_free(mctx);
#if 0
    /* Print cert in text format. */
    X509_print_fp(stdout, x509ss);
#endif
#if 0
    /* Print cert in PEM format. */
    BIO *out = BIO_new_fp(stdout, BIO_NOCLOSE | BIO_FP_TEXT);
    PEM_write_bio_X509(out, x509ss);
    BIO_free_all(out);
#endif
    ck->pkey = pkey;
    ck->cert = x509ss;
}

/* Send records of len bytes in both directions */
static void transfer(SSL *clientssl, SSL *serverssl, int len, int records)
{
    int i;

    for (i = 0; i < records; i++) {
        char pbuf[512], lbuf[512];

        T(len <= (int)sizeof(pbuf));
        memset(pbuf, 'c' + i % 16, sizeof(pbuf));
        T(SSL_write(serverssl, pbuf, len) == len);
        T(SSL_read(clientssl, lbuf, sizeof(lbuf)) == len);
        T(memcmp(pbuf, lbuf, len) == 0);

        memset(lbuf, 's' + i % 8, sizeof(lbuf));
        T(SSL_write(clientssl, lbuf, len) == len);
        T(SSL_read(serverssl, pbuf, sizeof(pbuf)) == len);
        T(memcmp(pbuf, lbuf, len) == 0);
    }
}

/* Process the messages of the handshake, there must be no data */
static void process_handshake(SSL *ssl)
{
    unsigned char buf;
    size_t readbytes;

    T(!SSL_read_ex(ssl, &buf, sizeof(buf), &readbytes));
    T(SSL_get_error(ssl, 0) == SSL_ERROR_WANT_READ);
}

/*
 * A new handshake in the connection, the client or the server starts it. It is
 * a full one from the client. From the server the client resumes the session:
 * the master secret is the same, but the keys of the records are new.
 */
static void renegotiate(SSL *clientssl, SSL *serverssl, int from_server)
{
    SSL *starter = from_server ? serverssl : clientssl;
    unsigned char before[SSL_MAX_MASTER_KEY_LENGTH];
    unsigned char after[SSL_MAX_MASTER_KEY_LENGTH];
    unsigned char peer[SSL_MAX_MASTER_KEY_LENGTH];
    size_t len;
    int i;

    len = SSL_SESSION_get_master_key(SSL_get_session(clientssl), before, sizeof(before));
    T(len == sizeof(before));

    /* The client sends ClientHello, the server sends HelloRequest */
    T(SSL_renegotiate(starter) == 1);
    i = SSL_do_handshake(starter);
    T(i == 1 || SSL_get_error(starter, i) == SSL_ERROR_WANT_READ);

    /* More than enough for all the flights */
    for (i = 0; i < 5; i++) {
        process_handshake(serverssl);
        process_handshake(clientssl);
    }
    T(SSL_is_init_finished(clientssl) && !SSL_renegotiate_pending(clientssl));
    T(SSL_is_init_finished(serverssl) && !SSL_renegotiate_pending(serverssl));

    T(SSL_session_reused(clientssl) == from_server);
    T(SSL_session_reused(serverssl) == from_server);
    len = SSL_SESSION_get_master_key(SSL_get_session(clientssl), after, sizeof(after));
    T(len == sizeof(after));
    len = SSL_SESSION_get_master_key(SSL_get_session(serverssl), peer, sizeof(peer));
    T(len == sizeof(peer));
    T((memcmp(before, after, sizeof(after)) == 0) == from_server);
    T(memcmp(after, peer, sizeof(after)) == 0);

    T(SSL_get_secure_renegotiation_support(clientssl) == 1);
    T(SSL_get_secure_renegotiation_support(serverssl) == 1);
    printf("Renegotiation: %s\n", from_server ? "server, resumed" : "client, full");
}

/* Non-blocking BIO test mechanic is based on sslapitest.c */
int test(const char *algname, const char *paramset, const char *cipher)
{
    int ret = 0;

    printf(cBLUE "Test %s", algname);
    if (paramset)
	printf(cBLUE ":%s", paramset);
    printf(cNORM "\n");

    /*
     * libssl checks the digest of the signature of a certificate only if it is
     * not self-signed, so issue it from a CA.
     */
    struct certkey ca, ck;
    certgen(algname, paramset, NULL, &ca);
    certgen(algname, paramset, &ca, &ck);

    SSL_CTX *cctx, *sctx;

    T(sctx = SSL_CTX_new(TLS_server_method()));
    T(SSL_CTX_use_certificate(sctx, ck.cert));
    T(SSL_CTX_use_PrivateKey(sctx, ck.pkey));
    T(SSL_CTX_check_private_key(sctx));
    T(X509_STORE_add_cert(SSL_CTX_get_cert_store(sctx), ca.cert));
    SSL_CTX_set_verify(sctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
                       NULL);
    T(SSL_CTX_set_min_proto_version(sctx, TLS1_2_VERSION));
    T(SSL_CTX_set_max_proto_version(sctx, TLS1_2_VERSION));
    /* Off by default since OpenSSL 3.0 */
    SSL_CTX_set_options(sctx, SSL_OP_ALLOW_CLIENT_RENEGOTIATION);
    /* To resume a session with a certificate of the client */
    T(SSL_CTX_set_session_id_context(sctx, (const unsigned char *)"test", 4));

    /* The client has a certificate too, both parties verify the other one */
    T(cctx = SSL_CTX_new(TLS_client_method()));
    T(SSL_CTX_use_certificate(cctx, ck.cert));
    T(SSL_CTX_use_PrivateKey(cctx, ck.pkey));
    T(X509_STORE_add_cert(SSL_CTX_get_cert_store(cctx), ca.cert));
    SSL_CTX_set_verify(cctx, SSL_VERIFY_PEER, NULL);
    if (cipher)
	T(SSL_CTX_set_cipher_list(cctx, cipher));

    /* create_ssl_objects */
    SSL *serverssl, *clientssl;
    T(serverssl = SSL_new(sctx));
    T(clientssl = SSL_new(cctx));
    BIO *s_to_c_bio, *c_to_s_bio;
    T(s_to_c_bio = BIO_new(BIO_s_mem()));
    T(c_to_s_bio = BIO_new(BIO_s_mem()));
    /* Non-blocking IO. */
    BIO_set_mem_eof_return(s_to_c_bio, -1);
    BIO_set_mem_eof_return(c_to_s_bio, -1);
    /* Transfer BIOs to SSL objects. */
    SSL_set_bio(serverssl, c_to_s_bio, s_to_c_bio);
    BIO_up_ref(s_to_c_bio);
    BIO_up_ref(c_to_s_bio);
    SSL_set_bio(clientssl, s_to_c_bio, c_to_s_bio);
    c_to_s_bio = NULL;
    c_to_s_bio = NULL;

    /* create_ssl_connection */
    int retc = -1, rets = -1, err;
    do {
        err = SSL_ERROR_WANT_WRITE;
        while (retc <= 0 && err == SSL_ERROR_WANT_WRITE) {
            retc = SSL_connect(clientssl);
            if (retc <= 0)
                err = SSL_get_error(clientssl, retc);
            if (verbose)
                printf("SSL_connect: %d %d\n", retc, err);
        }
        if (retc <= 0 && err != SSL_ERROR_WANT_READ) {
            ERR_print_errors_fp(stderr);
            OpenSSLDie(__FILE__, __LINE__, "SSL_connect");
        }
        err = SSL_ERROR_WANT_WRITE;
        while (rets <= 0 && err == SSL_ERROR_WANT_WRITE) {
            rets = SSL_accept(serverssl);
            if (rets <= 0)
                err = SSL_get_error(serverssl, rets);
            if (verbose)
                printf("SSL_accept: %d %d\n", rets, err);
        }
        if (rets <= 0 && err != SSL_ERROR_WANT_READ &&
            err != SSL_ERROR_WANT_X509_LOOKUP) {
            ERR_print_errors_fp(stderr);
            OpenSSLDie(__FILE__, __LINE__, "SSL_accept");
        }
    } while (retc <=0 || rets <= 0);

    /* Two SSL_read_ex should fail. */
    unsigned char buf;
    size_t readbytes;
    T(!SSL_read_ex(clientssl, &buf, sizeof(buf), &readbytes));
    T(!SSL_read_ex(clientssl, &buf, sizeof(buf), &readbytes));

    /* Connect client to the server. */
    T(SSL_do_handshake(clientssl) == 1);
    printf("Protocol: %s\n", SSL_get_version(clientssl));
    printf("Cipher:   %s\n", SSL_get_cipher_name(clientssl));
    if (cipher)
	T(strcmp(SSL_get_cipher_name(clientssl), cipher) == 0);
    if (verbose) {
        SSL_SESSION *sess = SSL_get0_session(clientssl);
        SSL_SESSION_print_fp(stdout, sess);
    }

    /* Transfer some data. */
    transfer(clientssl, serverssl, 512, 16);

    /* RFC 5746: both parties have the renegotiation_info extension */
    T(SSL_get_secure_renegotiation_support(clientssl) == 1);
    T(SSL_get_secure_renegotiation_support(serverssl) == 1);

    /*
     * The renegotiation starts the numbers of the records and the keys again.
     * Go over a change of the key of TLSTREE before and after it.
     */
    int records = 16;
    if (cipher && strstr(cipher, "KUZNYECHIK"))
        records = 64 + 2;
    else if (cipher && strstr(cipher, "MAGMA"))
        records = 4096 + 2;
    transfer(clientssl, serverssl, 16, records);
    renegotiate(clientssl, serverssl, 0);
    if (cipher)
        T(strcmp(SSL_get_cipher_name(clientssl), cipher) == 0);
    transfer(clientssl, serverssl, 16, records);
    renegotiate(clientssl, serverssl, 1);
    if (cipher)
        T(strcmp(SSL_get_cipher_name(clientssl), cipher) == 0);
    transfer(clientssl, serverssl, 16, records);

    SSL_shutdown(clientssl);
    SSL_shutdown(serverssl);

    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    /* Every responsible process should free this. */
    X509_free(ck.cert);
    EVP_PKEY_free(ck.pkey);
    X509_free(ca.cert);
    EVP_PKEY_free(ca.pkey);
    return ret;
}

/*
 * A server with a 256-bit and a 512-bit GOST certificate: the client
 * key exchange is decrypted with the key of the certificate sent.
 */
static int test_two_certs(const char *cipher, const char *sigalg, int bits)
{
    struct certkey ca, ck256, ck512;
    SSL_CTX *cctx, *sctx;
    SSL *serverssl, *clientssl;
    BIO *s_to_c, *c_to_s;
    X509 *peer;
    int i, cdone = 0, sdone = 0;

    printf(cBLUE "Test two certificates, %s, %s" cNORM "\n", cipher, sigalg);
    certgen("gost2012_256", "A", NULL, &ca);
    certgen("gost2012_256", "A", &ca, &ck256);
    certgen("gost2012_512", "A", &ca, &ck512);

    T(sctx = SSL_CTX_new(TLS_server_method()));
    T(SSL_CTX_use_certificate(sctx, ck256.cert));
    T(SSL_CTX_use_PrivateKey(sctx, ck256.pkey));
    T(SSL_CTX_use_certificate(sctx, ck512.cert));
    T(SSL_CTX_use_PrivateKey(sctx, ck512.pkey));
    T(SSL_CTX_set_min_proto_version(sctx, TLS1_2_VERSION));
    T(SSL_CTX_set_max_proto_version(sctx, TLS1_2_VERSION));

    T(cctx = SSL_CTX_new(TLS_client_method()));
    T(X509_STORE_add_cert(SSL_CTX_get_cert_store(cctx), ca.cert));
    SSL_CTX_set_verify(cctx, SSL_VERIFY_PEER, NULL);
    T(SSL_CTX_set_cipher_list(cctx, cipher));
    /* which certificate the server sends */
    T(SSL_CTX_set1_sigalgs_list(cctx, sigalg));

    T(serverssl = SSL_new(sctx));
    T(clientssl = SSL_new(cctx));
    T(s_to_c = BIO_new(BIO_s_mem()));
    T(c_to_s = BIO_new(BIO_s_mem()));
    BIO_set_mem_eof_return(s_to_c, -1);
    BIO_set_mem_eof_return(c_to_s, -1);
    SSL_set_bio(serverssl, c_to_s, s_to_c);
    T(BIO_up_ref(s_to_c) && BIO_up_ref(c_to_s));
    SSL_set_bio(clientssl, s_to_c, c_to_s);
    SSL_set_connect_state(clientssl);
    SSL_set_accept_state(serverssl);
    for (i = 0; i < 10 && !(cdone && sdone); i++) {
        if (!cdone)
            cdone = SSL_do_handshake(clientssl) == 1;
        if (!sdone)
            sdone = SSL_do_handshake(serverssl) == 1;
    }
    if (!(cdone && sdone))
        ERR_print_errors_fp(stderr);
    T(cdone && sdone);
    T(peer = SSL_get0_peer_certificate(clientssl));
    printf("Cipher:   %s, a %d-bit certificate\n",
           SSL_get_cipher_name(clientssl),
           EVP_PKEY_get_bits(X509_get0_pubkey(peer)));
    T(EVP_PKEY_get_bits(X509_get0_pubkey(peer)) == bits);
    transfer(clientssl, serverssl, 16, 2);

    SSL_shutdown(clientssl);
    SSL_shutdown(serverssl);
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    X509_free(ck512.cert);
    EVP_PKEY_free(ck512.pkey);
    X509_free(ck256.cert);
    EVP_PKEY_free(ck256.pkey);
    X509_free(ca.cert);
    EVP_PKEY_free(ca.pkey);
    return 0;
}

int main(int argc, char **argv)
{
    int ret = 0;

    OPENSSL_add_all_algorithms_conf();
    provider = OSSL_PROVIDER_available(NULL, "gostprov");

    char *p;
    if ((p = getenv("VERBOSE")))
	verbose = atoi(p);

    ret |= test("rsa", NULL, NULL);

    static const char *const ciphers[] = {
	"GOST2012-KUZNYECHIK-KUZNYECHIKOMAC",
	"GOST2012-MAGMA-MAGMAOMAC",
	"IANA-GOST2012-GOST8912-GOST8912",
	"LEGACY-GOST2012-GOST8912-GOST8912",
    };
    size_t i;
    for (i = 0; i < sizeof(ciphers) / sizeof(ciphers[0]); i++) {
	ret |= test("gost2012_256", "A", ciphers[i]);
	ret |= test("gost2012_256", "B", ciphers[i]);
	ret |= test("gost2012_256", "C", ciphers[i]);
	ret |= test("gost2012_256", "TCA", ciphers[i]);
	ret |= test("gost2012_512", "A", ciphers[i]);
	ret |= test("gost2012_512", "B", ciphers[i]);
	ret |= test("gost2012_512", "C", ciphers[i]);
    }
    if ((p = getenv("TLS12_PATCHED_OPENSSL")) != NULL && *p != '\0'
        && strcmp(p, "0") != 0) {
	for (i = 0; i < sizeof(ciphers) / sizeof(ciphers[0]); i++) {
	    ret |= test_two_certs(ciphers[i], "gost2012_256", 256);
	    ret |= test_two_certs(ciphers[i], "gost2012_512", 512);
	}
    }

    if (ret)
	printf(cDRED "= Some tests FAILED!\n" cNORM);
    else
	printf(cDGREEN "= All tests passed!\n" cNORM);
    return ret;
}
