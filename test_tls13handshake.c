/*
 * Test TLS 1.3 connections with the GOST cipher suites, groups and signature
 * algorithms of RFC 9367. The records and the key schedule have the examples
 * of the RFC in test_tls13_records.c and test/07-standards.t: here both
 * parties are this code, so only the agreement of them is checked.
 *
 * Contents licensed under the terms of the OpenSSL license
 * See https://www.openssl.org/source/license.html for details
 */

#include <stdio.h>
#include <string.h>
#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#define T(e) \
    do { \
        if (!(e)) { \
            ERR_print_errors_fp(stderr); \
            OpenSSLDie(__FILE__, __LINE__, #e); \
        } \
    } while (0)

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

static const char *const suites[] = {
    "TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_L",
    "TLS_GOSTR341112_256_WITH_MAGMA_MGM_L",
    "TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_S",
    "TLS_GOSTR341112_256_WITH_MAGMA_MGM_S",
};

static const char *const groups[] = {
    "GC256A", "GC256B", "GC256C", "GC256D", "GC512A", "GC512B", "GC512C",
};

struct cert {
    EVP_PKEY *pkey;
    X509 *x509;
};

/* A certificate and its CA for each signature algorithm */
static struct identity {
    const char *sigalg;
    const char *algname;
    const char *paramset;
    struct cert ca, cert;
} ids[] = {
    { "gostr34102012_256a", "gost2012_256", "TCA" },
    { "gostr34102012_256b", "gost2012_256", "TCB" },
    { "gostr34102012_256c", "gost2012_256", "TCC" },
    { "gostr34102012_256d", "gost2012_256", "TCD" },
    { "gostr34102012_512a", "gost2012_512", "A" },
    { "gostr34102012_512b", "gost2012_512", "B" },
    { "gostr34102012_512c", "gost2012_512", "C" },
};

/* The other identifiers of the curves, and the schemes for them */
static struct identity aliases[] = {
    { "gostr34102012_256b", "gost2012_256", "A" },
    { "gostr34102012_256b", "gost2012_256", "XA" },
    { "gostr34102012_256c", "gost2012_256", "B" },
    { "gostr34102012_256d", "gost2012_256", "C" },
    { "gostr34102012_256d", "gost2012_256", "XB" },
};

static const char all_sigalgs[] =
    "gostr34102012_256a:gostr34102012_256b:gostr34102012_256c:"
    "gostr34102012_256d:gostr34102012_512a:gostr34102012_512b:"
    "gostr34102012_512c";

/* The messages that the server received */
static int client_hellos, key_updates;
static SSL_SESSION *session;

static void certgen(const struct identity *id, const char *cn,
                    const struct cert *ca, struct cert *out)
{
    EVP_PKEY_CTX *pctx;
    EVP_MD_CTX *mctx;
    X509_EXTENSION *ext;
    X509_NAME *name;
    X509 *x509;

    out->pkey = NULL;
    T(pctx = EVP_PKEY_CTX_new_from_name(NULL, id->algname, NULL));
    T(EVP_PKEY_keygen_init(pctx) > 0);
    T(EVP_PKEY_CTX_ctrl_str(pctx, "paramset", id->paramset) > 0);
    T(EVP_PKEY_keygen(pctx, &out->pkey) > 0);
    EVP_PKEY_CTX_free(pctx);

    T(x509 = X509_new());
    T(X509_set_version(x509, X509_VERSION_3));
    T(ASN1_INTEGER_set(X509_get_serialNumber(x509), ca != NULL ? 2 : 1));
    T(X509_gmtime_adj(X509_getm_notBefore(x509), -60 * 60));
    T(X509_gmtime_adj(X509_getm_notAfter(x509), 24 * 60 * 60));
    T(name = X509_NAME_new());
    T(X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                 (const unsigned char *)cn, -1, -1, 0));
    T(X509_set_subject_name(x509, name));
    T(X509_set_issuer_name(x509, ca != NULL ? X509_get_subject_name(ca->x509)
                                            : name));
    X509_NAME_free(name);
    T(X509_set_pubkey(x509, out->pkey));
    T(ext = X509V3_EXT_conf_nid(NULL, NULL, NID_basic_constraints,
                                ca != NULL ? "critical,CA:FALSE"
                                           : "critical,CA:TRUE"));
    T(X509_add_ext(x509, ext, -1));
    X509_EXTENSION_free(ext);

    T(mctx = EVP_MD_CTX_new());
    T(EVP_DigestSignInit(mctx, NULL, NULL, NULL,
                         ca != NULL ? ca->pkey : out->pkey) > 0);
    T(X509_sign_ctx(x509, mctx) > 0);
    EVP_MD_CTX_free(mctx);
    out->x509 = x509;
}

static void identity_new(struct identity *id)
{
    certgen(id, id->sigalg, NULL, &id->ca);
    certgen(id, "Test", &id->ca, &id->cert);
}

static void identity_free(struct identity *id)
{
    X509_free(id->ca.x509);
    X509_free(id->cert.x509);
    EVP_PKEY_free(id->ca.pkey);
    EVP_PKEY_free(id->cert.pkey);
}

static void on_message(int write_p, int version, int content_type,
                       const void *buf, size_t len, SSL *ssl, void *arg)
{
    const unsigned char *msg = buf;

    (void)version;
    (void)ssl;
    (void)arg;
    if (write_p || content_type != SSL3_RT_HANDSHAKE || len == 0)
        return;
    if (msg[0] == SSL3_MT_CLIENT_HELLO)
        client_hellos++;
    else if (msg[0] == SSL3_MT_KEY_UPDATE)
        key_updates++;
}

static int on_session(SSL *ssl, SSL_SESSION *sess)
{
    (void)ssl;
    SSL_SESSION_free(session);
    session = sess;
    return 1;
}

/* A party with the certificate of "id" that trusts the CA of "peer" */
static SSL_CTX *ctx_new(int server, const char *suite, const char *group,
                        const struct identity *id, const struct identity *peer)
{
    SSL_CTX *ctx;

    T(ctx = SSL_CTX_new(server ? TLS_server_method() : TLS_client_method()));
    T(SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION));
    T(SSL_CTX_set_ciphersuites(ctx, suite));
    T(SSL_CTX_set1_groups_list(ctx, group));
    T(SSL_CTX_use_certificate(ctx, id->cert.x509) == 1);
    T(SSL_CTX_use_PrivateKey(ctx, id->cert.pkey) == 1);
    T(SSL_CTX_check_private_key(ctx) == 1);
    T(X509_STORE_add_cert(SSL_CTX_get_cert_store(ctx), peer->ca.x509));
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
                       NULL);
    /* Offer all: the peer has to take the one for the curve of its key */
    T(SSL_CTX_set1_sigalgs_list(ctx, all_sigalgs));
    T(SSL_CTX_set1_client_sigalgs_list(ctx, all_sigalgs));
    if (server) {
        SSL_CTX_set_msg_callback(ctx, on_message);
        T(SSL_CTX_set_session_id_context(ctx, (const unsigned char *)"t", 1));
    } else {
        SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_CLIENT);
        SSL_CTX_sess_set_new_cb(ctx, on_session);
    }
    return ctx;
}

static void pair_new(SSL_CTX *sctx, SSL_CTX *cctx, SSL **server, SSL **client)
{
    BIO *to_client, *to_server;

    client_hellos = key_updates = 0;
    T(*server = SSL_new(sctx));
    T(*client = SSL_new(cctx));
    T(to_client = BIO_new(BIO_s_mem()));
    T(to_server = BIO_new(BIO_s_mem()));
    BIO_set_mem_eof_return(to_client, -1);
    BIO_set_mem_eof_return(to_server, -1);
    T(BIO_up_ref(to_client));
    T(BIO_up_ref(to_server));
    SSL_set_bio(*server, to_server, to_client);
    SSL_set_bio(*client, to_client, to_server);
}

static void pair_free(SSL *server, SSL *client)
{
    SSL_shutdown(client);
    SSL_shutdown(server);
    SSL_free(server);
    SSL_free(client);
}

static int handshake(SSL *server, SSL *client)
{
    int i, s = 0, c = 0;

    for (i = 0; i < 10 && (s <= 0 || c <= 0); i++) {
        if (c <= 0 && (c = SSL_do_handshake(client)) <= 0
            && SSL_get_error(client, c) != SSL_ERROR_WANT_READ)
            return 0;
        if (s <= 0 && (s = SSL_do_handshake(server)) <= 0
            && SSL_get_error(server, s) != SSL_ERROR_WANT_READ)
            return 0;
    }
    return s > 0 && c > 0;
}

static void connect_pair(SSL_CTX *sctx, SSL_CTX *cctx, SSL **server,
                         SSL **client)
{
    pair_new(sctx, cctx, server, client);
    SSL_set_accept_state(*server);
    SSL_set_connect_state(*client);
    T(handshake(*server, *client));
}

/* Send records in one direction */
static void transfer(SSL *from, SSL *to, int records, int len)
{
    static unsigned char in[SSL3_RT_MAX_PLAIN_LENGTH];
    static unsigned char out[SSL3_RT_MAX_PLAIN_LENGTH];
    int i;

    for (i = 0; i < records; i++) {
        memset(in, i, len);
        T(SSL_write(from, in, len) == len);
        T(SSL_read(to, out, sizeof(out)) == len);
        T(memcmp(in, out, len) == 0);
    }
}

static void check_peer(SSL *ssl, const struct identity *peer)
{
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
    const char *name = NULL;

    T(SSL_get0_peer_signature_name(ssl, &name));
    T(strcmp(name, peer->sigalg) == 0);
#endif
    T(SSL_get_verify_result(ssl) == X509_V_OK);
    T(X509_cmp(SSL_get0_peer_certificate(ssl), peer->cert.x509) == 0);
}

static void test_handshake(const char *suite, const char *group,
                           const struct identity *sid,
                           const struct identity *cid)
{
    SSL_CTX *sctx = ctx_new(1, suite, group, sid, cid);
    SSL_CTX *cctx = ctx_new(0, suite, group, cid, sid);
    SSL *server, *client;

    connect_pair(sctx, cctx, &server, &client);
    T(SSL_version(client) == TLS1_3_VERSION);
    T(strcmp(SSL_get_cipher_name(client), suite) == 0);
    T(strcmp(SSL_get_cipher_name(server), suite) == 0);
    T(OPENSSL_strcasecmp(SSL_get0_group_name(client), group) == 0);
    T(OPENSSL_strcasecmp(SSL_get0_group_name(server), group) == 0);
    check_peer(client, sid);
    check_peer(server, cid);
    T(client_hellos == 1);
    transfer(server, client, 2, 100);
    transfer(client, server, 2, 100);

    pair_free(server, client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
}

/* The client sends a key of another group at first */
static void test_hello_retry(const char *suite)
{
    SSL_CTX *sctx = ctx_new(1, suite, "GC512C", &ids[0], &ids[0]);
    SSL_CTX *cctx = ctx_new(0, suite, "GC256A:GC512C", &ids[0], &ids[0]);
    SSL *server, *client;

    connect_pair(sctx, cctx, &server, &client);
    T(client_hellos == 2);
    T(OPENSSL_strcasecmp(SSL_get0_group_name(client), "GC512C") == 0);
    transfer(client, server, 1, 100);

    pair_free(server, client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
}

static void test_data(const char *suite)
{
    SSL_CTX *sctx = ctx_new(1, suite, "GC256A", &ids[0], &ids[0]);
    SSL_CTX *cctx = ctx_new(0, suite, "GC256A", &ids[0], &ids[0]);
    unsigned char key1[32], key2[32];
    SSL *server, *client;

    connect_pair(sctx, cctx, &server, &client);
    /* All the suites have changed the key of the records after 2^13 */
    transfer(client, server, (1 << 13) + 10, 16);
    transfer(server, client, (1 << 13) + 10, 16);
    transfer(client, server, 10, SSL3_RT_MAX_PLAIN_LENGTH);
    transfer(server, client, 10, SSL3_RT_MAX_PLAIN_LENGTH);

    /* The client changes its keys, the server has to change its own too */
    T(SSL_key_update(client, SSL_KEY_UPDATE_REQUESTED));
    transfer(client, server, 2, 100);
    T(key_updates == 1);
    transfer(server, client, 2, 100);
    transfer(client, server, 2, 100);

    T(SSL_export_keying_material(client, key1, sizeof(key1), "label", 5,
                                 NULL, 0, 0) == 1);
    T(SSL_export_keying_material(server, key2, sizeof(key2), "label", 5,
                                 NULL, 0, 0) == 1);
    T(memcmp(key1, key2, sizeof(key1)) == 0);

    pair_free(server, client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
}

/* The server asks for the certificate of the client after the handshake */
static void test_post_handshake_auth(const char *suite,
                                     const struct identity *sid,
                                     const struct identity *cid)
{
    SSL_CTX *sctx = ctx_new(1, suite, "GC256A", sid, cid);
    SSL_CTX *cctx = ctx_new(0, suite, "GC256A", cid, sid);
    SSL *server, *client;

    SSL_CTX_set_verify(sctx, SSL_VERIFY_NONE, NULL);
    SSL_CTX_set_post_handshake_auth(cctx, 1);
    connect_pair(sctx, cctx, &server, &client);
    transfer(client, server, 2, 100);
    transfer(server, client, 2, 100);
    T(SSL_get0_peer_certificate(server) == NULL);

    SSL_set_verify(server, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
                   NULL);
    T(SSL_verify_client_post_handshake(server) == 1);
    T(SSL_do_handshake(server) == 1);
    /* both process the messages of the other one when they read the data */
    transfer(server, client, 1, 100);
    transfer(client, server, 1, 100);
    check_peer(server, cid);
    transfer(server, client, 2, 100);

    pair_free(server, client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
}

/* The server does not know the CA of the client, or the client has no support */
static void test_post_handshake_auth_refused(const char *suite)
{
    SSL_CTX *sctx = ctx_new(1, suite, "GC256A", &ids[0], &ids[1]);
    SSL_CTX *cctx = ctx_new(0, suite, "GC256A", &ids[0], &ids[0]);
    SSL *server, *client;
    char buf[100] = { 0 };

    SSL_CTX_set_verify(sctx, SSL_VERIFY_NONE, NULL);
    connect_pair(sctx, cctx, &server, &client);
    SSL_set_verify(server, SSL_VERIFY_PEER, NULL);
    ERR_clear_error();
    T(SSL_verify_client_post_handshake(server) == 0);
    T(ERR_GET_REASON(ERR_peek_last_error()) == SSL_R_EXTENSION_NOT_RECEIVED);
    pair_free(server, client);

    SSL_CTX_set_post_handshake_auth(cctx, 1);
    connect_pair(sctx, cctx, &server, &client);
    SSL_set_verify(server, SSL_VERIFY_PEER, NULL);
    T(SSL_verify_client_post_handshake(server) == 1);
    T(SSL_do_handshake(server) == 1);
    transfer(server, client, 1, 100);
    T(SSL_write(client, buf, sizeof(buf)) == sizeof(buf));
    ERR_clear_error();
    T(SSL_read(server, buf, sizeof(buf)) <= 0);
    T(ERR_GET_REASON(ERR_peek_last_error()) == SSL_R_CERTIFICATE_VERIFY_FAILED);
    ERR_clear_error();
    SSL_free(server);
    SSL_free(client);

    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
}

static void test_resumption(const char *suite)
{
    static const char early[] = "early data";
    SSL_CTX *sctx = ctx_new(1, suite, "GC256A", &ids[0], &ids[0]);
    SSL_CTX *cctx = ctx_new(0, suite, "GC256A", &ids[0], &ids[0]);
    SSL_SESSION *sess;
    SSL *server, *client;
    char buf[100];
    size_t len;

    T(SSL_CTX_set_max_early_data(sctx, 1000));
    connect_pair(sctx, cctx, &server, &client);
    T(!SSL_session_reused(client));
    /* the client reads the tickets with the data */
    transfer(server, client, 1, 100);
    pair_free(server, client);
    T(session != NULL);
    sess = session;
    session = NULL;

    pair_new(sctx, cctx, &server, &client);
    T(SSL_set_session(client, sess));
    T(SSL_write_early_data(client, early, sizeof(early), &len));
    T(len == sizeof(early));
    T(SSL_read_early_data(server, buf, sizeof(buf), &len)
      == SSL_READ_EARLY_DATA_SUCCESS);
    T(len == sizeof(early) && memcmp(buf, early, len) == 0);
    T(SSL_connect(client) == 1);
    T(SSL_read_early_data(server, buf, sizeof(buf), &len)
      == SSL_READ_EARLY_DATA_FINISH);
    T(handshake(server, client));
    T(SSL_session_reused(client) && SSL_session_reused(server));
    T(SSL_get_early_data_status(client) == SSL_EARLY_DATA_ACCEPTED);
    T(strcmp(SSL_get_cipher_name(client), suite) == 0);
    transfer(client, server, 2, 100);
    transfer(server, client, 2, 100);

    pair_free(server, client);
    SSL_SESSION_free(sess);
    SSL_SESSION_free(session);
    session = NULL;
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
}

/* A handshake that must not succeed, with the reason of the error */
static void test_refused(const char *descr, SSL_CTX *sctx, SSL_CTX *cctx,
                         int reason)
{
    SSL *server, *client;
    unsigned long err;

    printf("%s: ", descr);
    pair_new(sctx, cctx, &server, &client);
    SSL_set_accept_state(server);
    SSL_set_connect_state(client);
    ERR_clear_error();
    T(!handshake(server, client));
    /* other errors may be before it */
    while ((err = ERR_get_error()) != 0 && ERR_GET_REASON(err) != reason)
        ;
    T(err != 0);
    ERR_clear_error();
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    printf("refused\n");
}

static void test_failures(const char *suite, const char *other_suite)
{
    const struct identity *a = &ids[0], *b = &ids[1];
    SSL_CTX *sctx, *cctx;

    test_refused("No common cipher suite",
                 ctx_new(1, suite, "GC256A", a, a),
                 ctx_new(0, other_suite, "GC256A", a, a),
                 SSL_R_NO_SHARED_CIPHER);
    test_refused("No common group",
                 ctx_new(1, suite, "GC256A", a, a),
                 ctx_new(0, suite, "GC256B", a, a),
                 SSL_R_NO_SUITABLE_KEY_SHARE);
    sctx = ctx_new(1, suite, "GC256A", a, a);
    cctx = ctx_new(0, suite, "GC256A", a, a);
    T(SSL_CTX_set1_sigalgs_list(sctx, a->sigalg));
    T(SSL_CTX_set1_sigalgs_list(cctx, b->sigalg));
    test_refused("No common signature algorithm", sctx, cctx,
                 SSL_R_NO_SHARED_SIGNATURE_ALGORITHMS);
    /* the same type of key, but another curve */
    sctx = ctx_new(1, suite, "GC256A", b, a);
    cctx = ctx_new(0, suite, "GC256A", a, b);
    T(SSL_CTX_set1_sigalgs_list(cctx, a->sigalg));
    test_refused("No signature algorithm for the key of the server", sctx,
                 cctx, SSL_R_NO_SUITABLE_SIGNATURE_ALGORITHM);
    sctx = ctx_new(1, suite, "GC256A", a, b);
    cctx = ctx_new(0, suite, "GC256A", b, a);
    T(SSL_CTX_set1_client_sigalgs_list(sctx, a->sigalg));
    test_refused("No signature algorithm for the key of the client", sctx,
                 cctx, SSL_R_PEER_DID_NOT_RETURN_A_CERTIFICATE);
    test_refused("The client does not know the CA",
                 ctx_new(1, suite, "GC256A", a, a),
                 ctx_new(0, suite, "GC256A", a, b),
                 SSL_R_CERTIFICATE_VERIFY_FAILED);
    test_refused("The server does not know the CA",
                 ctx_new(1, suite, "GC256A", a, b),
                 ctx_new(0, suite, "GC256A", a, a),
                 SSL_R_CERTIFICATE_VERIFY_FAILED);
}

/* Change a byte of a record on its way */
static void test_changed_record(const char *suite, int from_end)
{
    SSL_CTX *sctx = ctx_new(1, suite, "GC256A", &ids[0], &ids[0]);
    SSL_CTX *cctx = ctx_new(0, suite, "GC256A", &ids[0], &ids[0]);
    SSL *server, *client;
    char msg[100] = { 0 }, *data;
    long len;

    connect_pair(sctx, cctx, &server, &client);
    transfer(client, server, 1, 100);
    T(SSL_write(client, msg, sizeof(msg)) == sizeof(msg));
    len = BIO_get_mem_data(SSL_get_rbio(server), &data);
    T(len > (long)sizeof(msg));
    data[len - 1 - from_end] ^= 1;
    ERR_clear_error();
    T(SSL_read(server, msg, sizeof(msg)) <= 0);
    T(ERR_GET_REASON(ERR_peek_error())
      == SSL_R_DECRYPTION_FAILED_OR_BAD_RECORD_MAC);
    ERR_clear_error();

    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
}

int main(void)
{
    size_t i, j, k;

    /* The provider is activated by OPENSSL_CONF */
    T(OPENSSL_init_ssl(OPENSSL_INIT_LOAD_CONFIG, NULL));

    for (i = 0; i < COUNT(ids); i++)
        identity_new(&ids[i]);
    for (i = 0; i < COUNT(aliases); i++)
        identity_new(&aliases[i]);

    for (i = 0; i < COUNT(suites); i++) {
        printf("%s\n", suites[i]);
        for (j = 0; j < COUNT(groups); j++) {
            /* the client has a certificate of another algorithm */
            for (k = 0; k < COUNT(ids); k++)
                test_handshake(suites[i], groups[j], &ids[k],
                               &ids[(k + i + 1) % COUNT(ids)]);
        }
        printf("  handshakes passed\n");
        test_hello_retry(suites[i]);
        printf("  HelloRetryRequest passed\n");
        test_data(suites[i]);
        printf("  data, KeyUpdate and exporter passed\n");
        test_resumption(suites[i]);
        printf("  resumption and early data passed\n");
        for (k = 0; k < COUNT(ids); k++)
            test_post_handshake_auth(suites[i], &ids[k],
                                     &ids[(k + i + 1) % COUNT(ids)]);
        test_post_handshake_auth_refused(suites[i]);
        printf("  post-handshake authentication passed\n");
        test_changed_record(suites[i], 0);
        test_changed_record(suites[i], 50);
        printf("  changed records refused\n");
    }
    for (i = 0; i < COUNT(aliases); i++)
        test_handshake(suites[0], groups[0], &aliases[i], &aliases[i]);
    printf("Other identifiers of the curves passed\n");
    test_failures(suites[0], suites[1]);

    for (i = 0; i < COUNT(ids); i++)
        identity_free(&ids[i]);
    for (i = 0; i < COUNT(aliases); i++)
        identity_free(&aliases[i]);
    printf("All tests passed!\n");
    return 0;
}
