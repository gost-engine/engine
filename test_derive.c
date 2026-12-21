/*
 * Test derive operations: VKO, KEG and, with the provider, ECDHE
 *
 * Copyright (C) 2020 Vitaly Chikunov <vt@altlinux.org>. All Rights Reserved.
 *
 * Contents licensed under the terms of the OpenSSL license
 * See https://www.openssl.org/source/license.html for details
 */

#ifdef _MSC_VER
# pragma warning(push, 3)
# include <openssl/applink.c>
# pragma warning(pop)
#endif
#include <stdio.h>
#include <string.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include <openssl/x509.h>
#include "gost_lcl.h"

#define T(e) \
    if (!(e)) { \
        ERR_print_errors_fp(stderr); \
        OpenSSLDie(__FILE__, __LINE__, #e); \
    }

/* The longest secret and a byte to see that nothing is written after it */
#define OUT_SIZE 65

/* The test runs with the engine or with the provider */
static int provider;

static const char party_a_priv[] =
    "\xc9\x90\xec\xd9\x72\xfc\xe8\x4e\xc4\xdb\x02\x27\x78\xf5\x0f\xca"
    "\xc7\x26\xf4\x67\x08\x38\x4b\x8d\x45\x83\x04\x96\x2d\x71\x47\xf8"
    "\xc2\xdb\x41\xce\xf2\x2c\x90\xb1\x02\xf2\x96\x84\x04\xf9\xb9\xbe"
    "\x6d\x47\xc7\x96\x92\xd8\x18\x26\xb3\x2b\x8d\xac\xa4\x3c\xb6\x67";
static const char party_a_pub[] =
    "\xaa\xb0\xed\xa4\xab\xff\x21\x20\x8d\x18\x79\x9f\xb9\xa8\x55\x66"
    "\x54\xba\x78\x30\x70\xeb\xa1\x0c\xb9\xab\xb2\x53\xec\x56\xdc\xf5"
    "\xd3\xcc\xba\x61\x92\xe4\x64\xe6\xe5\xbc\xb6\xde\xa1\x37\x79\x2f"
    "\x24\x31\xf6\xc8\x97\xeb\x1b\x3c\x0c\xc1\x43\x27\xb1\xad\xc0\xa7"
    "\x91\x46\x13\xa3\x07\x4e\x36\x3a\xed\xb2\x04\xd3\x8d\x35\x63\x97"
    "\x1b\xd8\x75\x8e\x87\x8c\x9d\xb1\x14\x03\x72\x1b\x48\x00\x2d\x38"
    "\x46\x1f\x92\x47\x2d\x40\xea\x92\xf9\x95\x8c\x0f\xfa\x4c\x93\x75"
    "\x64\x01\xb9\x7f\x89\xfd\xbe\x0b\x5e\x46\xe4\xa4\x63\x1c\xdb\x5a";
static const char party_b_priv[] =
    "\x48\xc8\x59\xf7\xb6\xf1\x15\x85\x88\x7c\xc0\x5e\xc6\xef\x13\x90"
    "\xcf\xea\x73\x9b\x1a\x18\xc0\xd4\x66\x22\x93\xef\x63\xb7\x9e\x3b"
    "\x80\x14\x07\x0b\x44\x91\x85\x90\xb4\xb9\x96\xac\xfe\xa4\xed\xfb"
    "\xbb\xcc\xcc\x8c\x06\xed\xd8\xbf\x5b\xda\x92\xa5\x13\x92\xd0\xdb";
static const char party_b_pub[] =
    "\x19\x2f\xe1\x83\xb9\x71\x3a\x07\x72\x53\xc7\x2c\x87\x35\xde\x2e"
    "\xa4\x2a\x3d\xbc\x66\xea\x31\x78\x38\xb6\x5f\xa3\x25\x23\xcd\x5e"
    "\xfc\xa9\x74\xed\xa7\xc8\x63\xf4\x95\x4d\x11\x47\xf1\xf2\xb2\x5c"
    "\x39\x5f\xce\x1c\x12\x91\x75\xe8\x76\xd1\x32\xe9\x4e\xd5\xa6\x51"
    "\x04\x88\x3b\x41\x4c\x9b\x59\x2e\xc4\xdc\x84\x82\x6f\x07\xd0\xb6"
    "\xd9\x00\x6d\xda\x17\x6c\xe4\x8c\x39\x1e\x3f\x97\xd1\x02\xe0\x3b"
    "\xb5\x98\xbf\x13\x2a\x22\x8a\x45\xf7\x20\x1a\xba\x08\xfc\x52\x4a"
    "\x2d\x77\xe4\x3a\x36\x2a\xb0\x22\xad\x40\x28\xf7\x5b\xde\x3b\x79";

/* RFC 9189 A.1.3.1, id-GostR3410-2001-CryptoPro-A-ParamSet */
static const char magma_client_priv[] =
    "\x1e\x6c\x5e\xa2\xe8\xc9\x06\xb7\xb8\x09\x07\x2c\xff\x93\x14\x47"
    "\x78\x7f\xce\x3c\xf7\xa6\xe4\x6c\xe1\x3d\x37\x82\x74\x7c\xc7\xa5";
static const char magma_client_pub[] =
    "\x93\x07\xe0\x98\xc1\x71\x88\xf1\xf1\x47\x7f\xef\xb8\x7f\xae\xf1"
    "\xbb\xcd\x95\x67\x3b\x1b\x8f\x97\x03\xa2\x62\xd2\x63\x6d\xf3\xa8"
    "\x87\xf8\x14\x1f\xea\xc2\x5a\x17\xcc\xb5\x96\x04\x61\xed\x16\xb0"
    "\xf8\xb1\xbe\x93\x59\x43\x95\xa1\x0e\x64\x85\x44\x6b\x5d\xca\x34";
static const char magma_server_priv[] =
    "\x4c\x14\x27\x05\x7f\x75\x67\x39\x7d\xf2\x8e\xb7\x29\xfb\x63\x6d"
    "\x1f\x3b\x0a\x10\x7b\x83\xe0\xae\xac\xa8\xd6\xdf\x55\x83\x30\x5f";
static const char magma_server_pub[] =
    "\x67\x81\xbf\xe0\x60\x8c\x14\x66\x73\x9b\xc4\xd5\x10\xbf\xfa\x82"
    "\x02\x07\x26\x3b\x29\x94\xfb\x9d\xfc\x5b\x65\x2e\xa7\xd4\x31\x65"
    "\xb8\xa5\x53\xb5\x77\x3e\x36\xd4\x6c\xc2\x66\xc2\xff\xb4\x70\x82"
    "\x50\x27\xe7\x26\x78\x6f\xa6\xc4\x7f\x91\x5d\xdc\x71\xcc\xf8\x37";

/* RFC 9189 A.1.3.2, id-tc26-gost-3410-2012-512-paramSetC */
static const char kuznyechik_client_priv[] =
    "\x31\x48\x6e\x5a\xf9\x8c\xa4\x22\x92\x68\x9d\x84\x17\xea\x26\x7e"
    "\x4b\x2f\x87\xeb\xf7\xfc\xb0\x20\xe1\x92\x30\x1d\xd0\xa0\x3a\xdc"
    "\xfa\xb1\x5b\x17\xe3\x6e\x82\xbc\xaa\x36\x45\xa2\xdc\x29\x7e\x6b"
    "\x63\xdc\xa2\xa7\x8f\x41\x18\xad\x95\xd6\x6d\xb6\x11\xcd\x0a\x15";
static const char kuznyechik_client_pub[] =
    "\xc6\x5b\xd7\x05\xb6\x86\x01\x98\xba\xd4\xa7\x0e\xb9\x37\xb6\xb4"
    "\x80\x84\xe2\x60\xad\xf7\xb1\x07\x4a\x89\x18\x28\x62\xc5\xbf\xfe"
    "\x64\x86\x28\x35\x41\x33\x0b\x15\x0f\xe4\x8a\x73\x7c\xb3\xe5\xbb"
    "\x04\x3e\x4a\x11\x34\x03\x5a\x6d\x47\x9b\x18\x93\x51\xbe\x41\xc9"
    "\xbe\x9a\x7e\x2a\xfc\x24\x62\x76\xfe\x4e\x23\x56\x84\x52\x93\xb0"
    "\x31\x78\xe2\xec\x00\x3c\xa8\xa8\x14\x32\x4f\x16\x35\x0b\xc0\xab"
    "\x53\x41\x87\xde\x86\xc7\x6b\xe2\x9a\x94\x0a\x8d\xb2\xad\x71\x64"
    "\x6a\xa0\xc9\x52\xfd\xf4\x11\x20\x65\x48\x81\x3e\xb9\xf7\x54\xa1";
static const char kuznyechik_server_priv[] =
    "\x01\x2e\x19\x45\xd4\xc6\x1a\x8e\x52\xcf\x37\xe1\xbf\xfb\x7d\xd2"
    "\x8d\xc0\x5f\x0d\x64\xae\xcc\xa8\x89\x89\x2d\x5a\x36\xed\x05\x30"
    "\x4b\x64\x01\x26\x40\x8b\x6f\x80\x79\x2d\xc7\x3c\xfd\xab\xc7\xfb"
    "\xad\x34\x55\xa2\xf9\x59\x6c\xf6\xa0\x79\x74\x06\x70\x7a\xfd\x12";
static const char kuznyechik_server_pub[] =
    "\x3a\x83\xeb\x1d\xf1\xb8\x39\xfd\xe4\xd2\x5b\xb3\x52\x27\x2d\xc2"
    "\x10\x33\x7e\x7c\x0d\x9f\x23\x4e\x9b\x3c\x70\x67\xb2\x06\x97\x7a"
    "\x24\x97\x3e\x13\xc3\xf6\x9f\xcd\x47\xf4\x8b\x28\x0a\xa3\xe6\x92"
    "\x80\xf5\x3f\x9b\x66\x63\x65\xc6\x72\xd9\x9a\x47\xda\x89\x45\xf1"
    "\xea\xf4\x11\x7a\x58\xbe\x6a\xb1\xeb\x67\xd5\xb3\xe3\xe1\x78\xbd"
    "\xe6\x2b\x61\x1d\xa0\xa7\x01\x41\xcb\x1c\x5e\x6a\xe6\xdf\xf2\x99"
    "\xf2\x13\x04\x3b\xb5\xdd\xdf\xb1\x04\x2c\x3a\x7f\x72\x95\x7c\xfc"
    "\x0b\xb3\x0a\xb2\x9f\x05\xa1\x60\x4e\x2d\x50\x36\x5b\xe9\x05\xf3";

/* RFC 9367 A.1, id-tc26-gost-3410-2012-512-paramSetC */
static const char tls13_512_client_priv[] =
    "\x04\x04\x04\x04\x04\x04\x04\x04\x04\x04\x04\x04\x04\x04\x04\x04"
    "\x04\x04\x04\x04\x04\x04\x04\x04\x04\x04\x04\x04\x04\x04\x04\x04"
    "\x04\x04\x04\x04\x04\x04\x04\x04\x04\x04\x04\x04\x04\x04\x04\x04"
    "\x04\x04\x04\x04\x04\x04\x04\x04\x04\x04\x04\x04\x04\x04\x04\x04";
static const char tls13_512_client_pub[] =
    "\x05\xee\xbd\xf3\xdd\xc1\xd2\xf5\xf3\x82\x24\x33\x24\x12\x84\xe7"
    "\x76\x41\x48\x79\x38\xea\x88\x72\x1f\x26\x20\x3e\x97\x92\xb5\xcb"
    "\x97\xeb\x70\xef\x02\xe8\xf7\x2b\x74\x91\xd4\xf2\xcf\xdc\x33\x2a"
    "\xdf\x7f\x17\x78\xe8\x54\xa8\x8d\xdc\x21\x13\xfe\xc5\x27\xa1\x51"
    "\x71\xa0\x4c\xb0\xc5\x73\x79\x3a\x7a\xef\x9b\xbc\xa4\x86\xb6\xb0"
    "\x46\xb2\x14\x9b\x46\xf4\x33\x29\x03\xe5\xb7\xc4\x38\xad\xd0\x5e"
    "\x18\x5e\xfb\xf4\x55\x57\x47\x5a\x8c\xcb\xf6\xac\xed\x1a\x2e\xb4"
    "\x16\xf9\x16\x72\x9d\x7c\xef\x9c\xbd\x83\x34\x98\x93\x04\xaf\xae";
static const char tls13_512_server_priv[] =
    "\xaa\x3c\xa4\xf4\xa5\x0a\xc0\x5b\x37\x42\xb1\x35\xb5\x30\xa9\xf2"
    "\x2a\xe4\xf5\xe1\x85\x30\x1d\xec\x83\x2e\x77\xba\x3b\xcd\x6a\xf1"
    "\x84\x84\x84\x84\x84\x84\x84\x84\x84\x84\x84\x84\x84\x84\x84\x84"
    "\x84\x84\x84\x84\x84\x84\x84\x84\x84\x84\x84\x84\x84\x84\x84\x04";
static const char tls13_512_server_pub[] =
    "\x2f\x3c\x66\x3f\xe7\x47\x35\xa1\xc4\x21\x16\x0d\xf0\xf4\x32\x66"
    "\x18\x5f\xd3\x0b\x6e\x5d\x6e\x88\xfc\x40\x61\xfa\xea\xca\xb3\x38"
    "\xb1\x0a\x1b\xd2\x0c\xb0\xb4\xee\x75\x7e\x74\xa0\x02\x7d\x40\x9f"
    "\xe9\x37\xf0\x16\x33\xa1\xe3\xf9\xa5\x51\x8d\xef\xd0\xf8\x9f\x9d"
    "\x3d\x9f\x6c\xc6\x51\x41\x3d\xec\x2c\x74\x36\x6d\x83\xc4\x7e\xe1"
    "\xde\x4e\x42\x1f\x65\xcd\x11\x63\xe9\x4e\xa0\xc2\xe1\x9e\xd4\x5d"
    "\x35\x55\x8b\x93\x7d\x9b\xfd\xc5\xec\xc2\xb2\xa2\x1b\x4e\xc3\xd5"
    "\x3b\x29\x57\x9a\x8f\xd5\xe0\x74\x81\x10\x28\xfb\xcf\x17\x99\x4f";

/* RFC 9367 A.2, id-tc26-gost-3410-2012-256-paramSetB */
static const char tls13_256_client_priv[] =
    "\x02\x02\x02\x02\x02\x02\x02\x02\x02\x02\x02\x02\x02\x02\x02\x02"
    "\x02\x02\x02\x02\x02\x02\x02\x02\x02\x02\x02\x02\x02\x02\x02\x02";
static const char tls13_256_client_pub[] =
    "\xd3\x5a\xa7\x95\xc4\x52\x45\x09\x49\x59\x1d\x60\xe7\xd5\xc0\x76"
    "\x05\x6d\x66\x46\xf3\xb8\x07\x08\xcd\xc2\xe7\x03\x4d\xe8\x5f\x68"
    "\xd1\x12\x2d\xc3\x2a\x3b\x98\x6d\x40\xff\x91\x06\x22\xa0\x6c\x12"
    "\x26\xd9\xec\x3a\x7d\x3a\x52\xe0\xa3\x7c\x28\x2c\x47\x60\x2a\x43";
static const char tls13_256_server_priv[] =
    "\x83\x83\x83\x83\x83\x83\x83\x83\x83\x83\x83\x83\x83\x83\x83\x83"
    "\x83\x83\x83\x83\x83\x83\x83\x83\x83\x83\x83\x83\x83\x83\x83\x83";
static const char tls13_256_server_pub[] =
    "\x3d\x2f\xb0\x67\xe1\x06\xcc\x99\x80\xfb\x88\x42\x81\x11\x64\xba"
    "\x70\x8b\xbb\x50\x38\xd5\xed\xfb\xee\x1d\x5e\x5d\xfb\xe6\xf7\x4f"
    "\x19\x31\x21\x7c\x67\xc2\xbd\xf4\x62\x53\xdb\x9c\xe3\x48\x72\x41"
    "\xf2\xdb\xd8\x4e\x2d\xab\xdf\x65\x45\x58\x51\xb0\xb1\x9a\xef\xec";

/* Not from a standard, id-tc26-gost-3410-2012-256-paramSetA */
static const char own_client_priv[] =
    "\x04\x04\x04\x04\x04\x04\x04\x04\x04\x04\x04\x04\x04\x04\x04\x04"
    "\x04\x04\x04\x04\x04\x04\x04\x04\x04\x04\x04\x04\x04\x04\x04\x04";
static const char own_client_pub[] =
    "\x9e\x44\x41\x7a\x31\x6b\x95\xc5\x4b\xc0\x04\x63\x05\xfa\x60\x9c"
    "\x85\xe5\x05\x78\x2d\x26\x1b\xa9\x87\xbf\xf8\xc7\x4b\xee\x51\xd8"
    "\x3b\xf9\xe8\x35\xb9\x33\x18\x2c\x70\xf4\xde\x50\x04\x75\xb1\x36"
    "\xbc\xe4\xd3\x48\xc3\x05\x19\x0a\x60\x8e\xc1\xb1\x28\x70\x56\xeb";
static const char own_server_priv[] =
    "\xb6\x6b\x18\xac\xd9\x25\x59\x02\x19\xb8\x8d\xf3\xc4\xe8\xd2\x64"
    "\x84\x84\x84\x84\x84\x84\x84\x84\x84\x84\x84\x84\x84\x84\x84\x04";
static const char own_server_pub[] =
    "\xf8\x55\xf9\x3a\xe4\x0b\xc3\xdd\x2b\xcf\xdb\xac\x99\xd4\xc3\xf9"
    "\xd6\xcf\x16\xed\xb8\x1f\x87\xc6\x84\x68\xb6\x1b\xaf\x2e\xf6\xb2"
    "\x0c\x18\x4e\xd5\xec\xb5\x46\x2b\x1e\x18\x7c\x7e\xcb\x84\x40\xaf"
    "\x41\xd7\x28\xaa\x45\x84\x2f\xc7\xdb\xd2\xc4\x74\x74\x85\x9f\xd2";

/* The first 8 bytes are the UKM of the examples */
static const unsigned char ukm[33] = {
    0x1d, 0x80, 0x60, 0x3c, 0x85, 0x44, 0xc7, 0x27,
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
    0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x31
};

/* H of RFC 9189 A.1.3: a UKM of 32 bytes selects KEG */
static const unsigned char keg_ukm[32] = {
    0xc3, 0xef, 0x04, 0x28, 0xd4, 0xb7, 0xa1, 0xf4,
    0xc5, 0x02, 0x5f, 0x2e, 0x65, 0xdd, 0x2b, 0x2e,
    0xa5, 0x83, 0xae, 0xef, 0xdb, 0x67, 0xc7, 0xf4,
    0x21, 0x4a, 0x6a, 0x29, 0x8e, 0x99, 0xe3, 0x25
};

/* AlgorithmIdentifier of the keys */
typedef struct {
    size_t size;                /* Of a private key */
    size_t der_len;
    unsigned char der[25];
} ALG;

#define DEFINE_ALG_TC26(name, size, oid, paramset) \
static const ALG name = { \
    size, 25, \
    { 0x30, 0x17, \
      0x06, 0x08, 0x2a, 0x85, 0x03, 0x07, 0x01, 0x01, 0x01, oid, \
      0x30, 0x0b, \
      0x06, 0x09, 0x2a, 0x85, 0x03, 0x07, 0x01, 0x02, 0x01, oid, paramset } \
}

DEFINE_ALG_TC26(alg_256_A, 32, 1, 1);
DEFINE_ALG_TC26(alg_256_B, 32, 1, 2);
DEFINE_ALG_TC26(alg_512_A, 64, 2, 1);
DEFINE_ALG_TC26(alg_512_C, 64, 2, 3);
static const ALG alg_256_CPA = {
    32, 23,
    { 0x30, 0x15,
      0x06, 0x08, 0x2a, 0x85, 0x03, 0x07, 0x01, 0x01, 0x01, 0x01,
      0x30, 0x09,
      0x06, 0x07, 0x2a, 0x85, 0x03, 0x02, 0x02, 0x23, 0x01 }
};

/* Examples of both parties */
static const struct {
    const char *descr;          /* Source of test vector. */
    int provider_only;          /* The engine has no ECDHE */
    const ALG *alg;
    const char *a_priv, *a_pub, *b_priv, *b_pub; /* Little-endian */
    const void *ukm;
    size_t ukm_len;             /* 0 for ECDHE */
    int vko;                    /* -1 for no such parameter */
    size_t len;
    const char *secret;
} examples[] = {
    { "VKO_GOSTR3410_2012_256 from R 50.1.113-2016 A.9 (p.18)", 0, &alg_512_A,
      party_a_priv, party_a_pub,
      party_b_priv, party_b_pub,
      ukm, 8, 256, 32,
      "\xc9\xa9\xa7\x73\x20\xe2\xcc\x55\x9e\xd7\x2d\xce\x6f\x47\xe2\x19"
      "\x2c\xce\xa9\x5f\xa6\x48\x67\x05\x82\xc0\x54\xc0\xef\x36\xc2\x21"
    },
    { "VKO_GOSTR3410_2012_512 from R 50.1.113-2016 A.10 (p.19)", 0, &alg_512_A,
      party_a_priv, party_a_pub,
      party_b_priv, party_b_pub,
      ukm, 8, 512, 64,
      "\x79\xf0\x02\xa9\x69\x40\xce\x7b\xde\x32\x59\xa5\x2e\x01\x52\x97"
      "\xad\xaa\xd8\x45\x97\xa0\xd2\x05\xb5\x0e\x3e\x17\x19\xf9\x7b\xfa"
      "\x7e\xe1\xd2\x66\x1f\xa9\x97\x9a\x5a\xa2\x35\xb5\x58\xa7\xe6\xd9"
      "\xf8\x8f\x98\x2d\xd6\x3f\xc3\x5a\x8e\xc0\xdd\x5e\x24\x2d\x3b\xdf"
    },
    /* KEG_256 is VKO_GOSTR3410_2012_256 and KDF_TREE */
    { "KEG_256 from RFC 9189 A.1.3.1", 0, &alg_256_CPA,
      magma_client_priv, magma_client_pub,
      magma_server_priv, magma_server_pub,
      keg_ukm, sizeof(keg_ukm), -1, 64,
      "\x2d\x8b\xa8\xc8\x4c\xb2\x32\xff\x41\xf1\x0c\x3a\xd9\x24\x13\x42"
      "\x23\x25\x4f\x71\xe5\x69\x6d\x3d\x29\xc3\xe4\xc9\xda\xa6\xb2\x93"
      "\x84\x9e\xb6\x34\x0b\xff\xae\x69\x28\xa3\xc3\xe4\xff\x92\xec\xcb"
      "\x1e\x8f\x0c\xf7\xa1\x88\x36\x8e\x6b\x74\x8e\x52\xea\x37\x8b\x0c"
    },
    { "KEG_512 from RFC 9189 A.1.3.2", 0, &alg_512_C,
      kuznyechik_client_priv, kuznyechik_client_pub,
      kuznyechik_server_priv, kuznyechik_server_pub,
      keg_ukm, sizeof(keg_ukm), -1, 64,
      "\x7d\xac\x56\xe4\x8a\x4d\xc1\x70\xfa\xa8\xfc\xba\xe2\x0d\xb8\x45"
      "\x45\x0c\xcc\xc4\xc6\x32\x8b\xdc\x8d\x01\x15\x7c\xef\xa2\xa5\xf1"
      "\x1f\x1c\xba\xd8\x86\x61\x66\xf0\x1f\xfa\xab\x01\x52\xe2\x4b\xf4"
      "\x60\x9d\x5f\x46\xa5\xc8\x99\xc7\x87\x90\x0d\x08\xb9\xfc\xad\x24"
    },
    /*
     * The secret was calculated apart from this code, as
     * H_256((m/q * UKM * x mod q) * (y * P)) of RFC 7836 4.3.1
     */
    { "VKO_GOSTR3410_2012_256, 256-bit keys", 0, &alg_256_A,
      own_client_priv, own_client_pub,
      own_server_priv, own_server_pub,
      ukm, 8, 256, 32,
      "\xef\x59\x38\xa6\x25\xa7\x85\xb1\x9f\xda\x48\x1e\x94\x1d\x75\x29"
      "\x1b\x3c\x57\x58\x01\x0c\x3b\x25\xee\x8e\x95\xff\x94\xbb\xf3\x8d"
    },
    { "ECDHE, 256-bit keys", 1, &alg_256_A,
      own_client_priv, own_client_pub,
      own_server_priv, own_server_pub,
      NULL, 0, -1, 32,
      "\xd5\x56\xb0\xbc\x8f\x86\xe1\x46\x6c\xf1\x30\xd9\xe7\xdb\x80\x69"
      "\x73\xc1\x8e\xe0\x73\x8c\x33\xc6\x73\xe0\x16\x17\x70\xe3\x6b\x80"
    },
    { "ECDHE from RFC 9367 A.1", 1, &alg_512_C,
      tls13_512_client_priv, tls13_512_client_pub,
      tls13_512_server_priv, tls13_512_server_pub,
      NULL, 0, -1, 64,
      "\x4d\xe6\x0d\x21\xea\x8f\xb9\x22\x0d\x14\x64\x23\xb4\x90\xda\x40"
      "\xcc\xeb\xc4\x3b\xc5\x89\xdb\x79\xb8\x31\xa4\x7d\x6b\x06\x30\x07"
      "\xdd\x03\x40\x5a\x1b\x79\x76\xb6\x23\xdc\xaa\x69\xb0\x11\xae\x10"
      "\x6e\x7e\x41\x74\x38\x5f\x86\x26\xe1\x21\xb5\x99\x43\x63\xc9\x9f"
    },
    { "ECDHE from RFC 9367 A.2", 1, &alg_256_B,
      tls13_256_client_priv, tls13_256_client_pub,
      tls13_256_server_priv, tls13_256_server_pub,
      NULL, 0, -1, 32,
      "\x98\x5a\x86\x59\xd5\x5a\x8d\x48\xe0\xe6\x77\x13\x96\x58\x0b\x2c"
      "\xdc\xda\x37\xe9\x2a\xee\x18\x14\xd1\x0e\x1b\xf2\xa4\x4f\x0d\x24"
    },
};

/* Put a tag and a length in DER, return the number of bytes */
static size_t put_header(unsigned char *out, int tag, size_t len)
{
    size_t n = 0;

    out[n++] = (unsigned char)tag;
    if (len >= 0x80)
        out[n++] = 0x81;
    out[n++] = (unsigned char)len;
    return n;
}

static EVP_PKEY *load_private_key(const ALG *alg, const char *priv)
{
    static const unsigned char version[] = { 0x02, 0x01, 0x00 };
    unsigned char der[128], *q = der;
    const unsigned char *p = der;
    PKCS8_PRIV_KEY_INFO *p8;
    EVP_PKEY *pkey;

    q += put_header(q, 0x30, sizeof(version) + alg->der_len + 2 + alg->size);
    memcpy(q, version, sizeof(version));
    q += sizeof(version);
    memcpy(q, alg->der, alg->der_len);
    q += alg->der_len;
    q += put_header(q, 0x04, alg->size);
    memcpy(q, priv, alg->size);
    q += alg->size;
    T(p8 = d2i_PKCS8_PRIV_KEY_INFO(NULL, &p, (long)(q - der)));
    T(pkey = EVP_PKCS82PKEY(p8));
    PKCS8_PRIV_KEY_INFO_free(p8);
    return pkey;
}

static EVP_PKEY *load_public_key(const ALG *alg, const char *pub)
{
    unsigned char der[192], bits[8], *q = der;
    const unsigned char *p = der;
    size_t size = 2 * alg->size, octets_len, bits_len;
    EVP_PKEY *pkey;

    /* an OCTET STRING in a BIT STRING */
    octets_len = put_header(bits, 0x04, size) + size;
    bits_len = put_header(bits, 0x03, 1 + octets_len) + 1 + octets_len;
    q += put_header(q, 0x30, alg->der_len + bits_len);
    memcpy(q, alg->der, alg->der_len);
    q += alg->der_len;
    q += put_header(q, 0x03, 1 + octets_len);
    *q++ = 0;                   /* no unused bits */
    q += put_header(q, 0x04, size);
    memcpy(q, pub, size);
    q += size;
    T(pkey = d2i_PUBKEY(NULL, &p, (long)(q - der)));
    return pkey;
}

static EVP_PKEY *generate(const char *algo, const char *paramset)
{
    EVP_PKEY_CTX *ctx;
    EVP_PKEY *pkey = NULL;

    if (provider) {
        ctx = EVP_PKEY_CTX_new_from_name(NULL, algo, NULL);
    } else {
        EVP_PKEY *type = EVP_PKEY_new();

        T(type);
        T(EVP_PKEY_set_type_str(type, algo, -1) > 0);
        ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_id(type), NULL);
        EVP_PKEY_free(type);
    }
    T(ctx);
    T(EVP_PKEY_keygen_init(ctx) > 0);
    T(EVP_PKEY_CTX_ctrl_str(ctx, "paramset", paramset) > 0);
    T(EVP_PKEY_keygen(ctx, &pkey) > 0);
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

/* data_len is 0 for no UKM, vko is -1 for no such parameter */
static int set_ukm(EVP_PKEY_CTX *ctx, const void *data, size_t data_len,
                   int vko)
{
    if (provider) {
        OSSL_PARAM params[3], *p = params;

        if (data_len != 0)
            *p++ =
                OSSL_PARAM_construct_octet_string(OSSL_EXCHANGE_PARAM_KDF_UKM,
                                                  (void *)data, data_len);
        if (vko != -1)
            *p++ = OSSL_PARAM_construct_int("vko", &vko);
        *p = OSSL_PARAM_construct_end();
        return EVP_PKEY_CTX_set_params(ctx, params);
    }

    if (vko != -1) {
        int nid = vko == 256 ? NID_id_GostR3411_2012_256
            : vko == 512 ? NID_id_GostR3411_2012_512
            : vko == 0 ? NID_undef : NID_sha256;

        if (EVP_PKEY_CTX_ctrl(ctx, -1, -1, EVP_PKEY_CTRL_SET_VKO, nid,
                              NULL) <= 0)
            return 0;
    }
    return data_len == 0
        || EVP_PKEY_CTX_ctrl(ctx, -1, -1, EVP_PKEY_CTRL_SET_IV, (int)data_len,
                             (void *)data) > 0;
}

static int set_params(EVP_PKEY_CTX *ctx, size_t ukm_len, int vko)
{
    return set_ukm(ctx, ukm, ukm_len, vko);
}

static EVP_PKEY_CTX *new_ctx(EVP_PKEY *key, EVP_PKEY *peer)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);

    T(ctx);
    T(EVP_PKEY_derive_init(ctx) > 0);
    T(EVP_PKEY_derive_set_peer(ctx, peer) > 0);
    return ctx;
}

static void derive(EVP_PKEY_CTX *ctx, unsigned char out[OUT_SIZE],
                   size_t expected_len)
{
    size_t len = 0;

    T(EVP_PKEY_derive(ctx, NULL, &len) > 0);
    T(len == expected_len);
    memset(out, 0xa5, OUT_SIZE);
    if (provider) {
        /* a short buffer is an error and is not written to */
        len = expected_len - 1;
        T(EVP_PKEY_derive(ctx, out, &len) <= 0);
        T(out[0] == 0xa5 && memcmp(out, out + 1, OUT_SIZE - 1) == 0);
        ERR_clear_error();
    }
    len = expected_len;
    T(EVP_PKEY_derive(ctx, out, &len) > 0);
    T(len == expected_len);
    T(out[expected_len] == 0xa5);
}

/* Both parties and a copy of the context get the same secret */
static void test_mode(EVP_PKEY *a, EVP_PKEY *b, size_t ukm_len, int vko,
                      size_t expected_len, unsigned char out[OUT_SIZE])
{
    EVP_PKEY_CTX *ctx_a = new_ctx(a, b), *ctx_b = new_ctx(b, a), *dup;
    unsigned char out_b[OUT_SIZE], out_dup[OUT_SIZE];

    if (ukm_len != 0 || vko != -1) {
        T(set_params(ctx_a, ukm_len, vko) > 0);
        T(set_params(ctx_b, ukm_len, vko) > 0);
    }
    T(dup = EVP_PKEY_CTX_dup(ctx_a));
    derive(ctx_a, out, expected_len);
    EVP_PKEY_CTX_free(ctx_a);
    derive(ctx_b, out_b, expected_len);
    derive(dup, out_dup, expected_len);
    T(memcmp(out, out_b, expected_len) == 0);
    T(memcmp(out, out_dup, expected_len) == 0);
    EVP_PKEY_CTX_free(ctx_b);
    EVP_PKEY_CTX_free(dup);
}

static void test_derive_fails(EVP_PKEY *a, EVP_PKEY *b, size_t ukm_len, int vko)
{
    EVP_PKEY_CTX *ctx = new_ctx(a, b);
    unsigned char out[64];
    size_t len = sizeof(out);

    if (ukm_len != 0 || vko != -1)
        T(set_params(ctx, ukm_len, vko) > 0);
    /* the engine may find it out only when it derives */
    if (provider)
        T(EVP_PKEY_derive(ctx, NULL, &len) <= 0);
    len = sizeof(out);
    T(EVP_PKEY_derive(ctx, out, &len) <= 0);
    EVP_PKEY_CTX_free(ctx);
    ERR_clear_error();
}

static void test_example(size_t i)
{
    const ALG *alg = examples[i].alg;
    EVP_PKEY *a = load_private_key(alg, examples[i].a_priv);
    EVP_PKEY *b = load_private_key(alg, examples[i].b_priv);
    EVP_PKEY *a_pub = load_public_key(alg, examples[i].a_pub);
    EVP_PKEY *b_pub = load_public_key(alg, examples[i].b_pub);
    int party;

    printf("%s: ", examples[i].descr);

    /* The public keys are of these private ones */
    T(EVP_PKEY_eq(a, a_pub) == 1);
    T(EVP_PKEY_eq(b, b_pub) == 1);
    T(EVP_PKEY_eq(a, b_pub) == 0);
    /* the decoders of the default provider do not know the engine keys */
    ERR_clear_error();

    for (party = 0; party < 2; party++) {
        EVP_PKEY_CTX *ctx = party == 0 ? new_ctx(a, b_pub) : new_ctx(b, a_pub);
        unsigned char out[OUT_SIZE];

        if (examples[i].ukm_len != 0)
            T(set_ukm(ctx, examples[i].ukm, examples[i].ukm_len,
                      examples[i].vko) > 0);
        derive(ctx, out, examples[i].len);
        T(memcmp(out, examples[i].secret, examples[i].len) == 0);
        EVP_PKEY_CTX_free(ctx);
    }

    EVP_PKEY_free(a);
    EVP_PKEY_free(b);
    EVP_PKEY_free(a_pub);
    EVP_PKEY_free(b_pub);
    printf("passed\n");
}

static void test_key(const char *algo, const char *paramset)
{
    EVP_PKEY *a = generate(algo, paramset), *b = generate(algo, paramset);
    int is_2001 = strcmp(algo, "gost2001") == 0;
    size_t size = strcmp(algo, "gost2012_512") == 0 ? 64 : 32;
    unsigned char ecdhe[OUT_SIZE], vko[OUT_SIZE], out[OUT_SIZE];
    EVP_PKEY_CTX *ctx;

    printf("%s %s: ", algo, paramset);

    /* VKO, the UKM is of any size */
    test_mode(a, b, 1, 256, 32, out);
    test_mode(a, b, 1, 512, 64, out);
    test_mode(a, b, 8, 256, 32, vko);
    test_mode(a, b, 8, 512, 64, out);
    test_mode(a, b, 16, 256, 32, out);
    T(memcmp(out, vko, 32) != 0);
    /* without "vko" the hash is the one of the key, but 256 bits long */
    test_mode(a, b, 8, -1, 32, out);
    T((memcmp(out, vko, 32) == 0) == !is_2001);
    test_mode(a, b, 8, 0, 32, out);
    T((memcmp(out, vko, 32) == 0) == !is_2001);

    /* KEG is defined for the keys of 2012 */
    if (is_2001)
        test_derive_fails(a, b, 32, -1);
    else
        test_mode(a, b, 32, -1, 64, out);

    test_derive_fails(a, b, 16, -1);    /* neither VKO nor KEG */
    test_derive_fails(a, b, 0, 256);    /* no UKM */

    ctx = new_ctx(a, b);
    T(set_params(ctx, 33, -1) <= 0);
    T(set_params(ctx, 8, 128) <= 0);    /* no such hash */
    EVP_PKEY_CTX_free(ctx);

    if (provider) {
        /* ECDHE */
        test_mode(a, b, 0, -1, size, ecdhe);
        test_mode(a, b, 0, 0, size, out);
        T(memcmp(out, ecdhe, size) == 0);
        T(memcmp(vko, ecdhe, 32) != 0);

        /* the parameters do not outlive the initialization */
        ctx = new_ctx(a, b);
        T(set_params(ctx, 8, 512) > 0);
        T(EVP_PKEY_derive_init(ctx) > 0);
        T(EVP_PKEY_derive_set_peer(ctx, b) > 0);
        derive(ctx, out, size);
        T(memcmp(out, ecdhe, size) == 0);
        EVP_PKEY_CTX_free(ctx);
    } else {
        /* the engine has no ECDHE */
        test_derive_fails(a, b, 0, -1);
    }

    EVP_PKEY_free(a);
    EVP_PKEY_free(b);
    ERR_clear_error();
    printf("passed\n");
}

int main(void)
{
    size_t i;

    T(OPENSSL_init_crypto(OPENSSL_INIT_LOAD_CONFIG, NULL));
    provider = OSSL_PROVIDER_available(NULL, "gostprov");
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("%s\n", provider ? "provider" : "engine");

    for (i = 0; i < sizeof(examples) / sizeof(examples[0]); i++) {
        if (provider || !examples[i].provider_only)
            test_example(i);
    }

    test_key("gost2001", "A");
    test_key("gost2001", "B");
    test_key("gost2001", "C");
    test_key("gost2012_256", "A");
    test_key("gost2012_256", "B");
    test_key("gost2012_256", "C");
    test_key("gost2012_256", "TCA");
    test_key("gost2012_512", "A");
    test_key("gost2012_512", "B");
    test_key("gost2012_512", "C");
    return 0;
}
