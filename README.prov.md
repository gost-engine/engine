# GOST provider

The GOST provider is currently built in parallell with the GOST
engine, and is implemented like a wrapper around the engine code.

## Currently implemented

Symmetric ciphers:

-   gost89
-   gost89-cnt
-   gost89-cnt-12
-   gost89-cbc
-   kuznyechik-ecb
-   kuznyechik-cbc
-   kuznyechik-cfb
-   kuznyechik-ofb
-   kuznyechik-ctr
-   magma-ecb
-   magma-cbc
-   magma-ofb
-   magma-cfb
-   magma-ctr
-   magma-ctr-acpkm
-   magma-ctr-acpkm-omac
-   kuznyechik-ctr-acpkm
-   kuznyechik-ctr-acpkm-omac
-   magma-kexp15, kuznyechik-kexp15 (KExp15/KImp15 of R 1323565.1.017-2018;
    the key is the MAC key followed by the key of the cipher, 64 bytes)
-   id-Gost28147-89-None-KeyWrap, id-Gost28147-89-CryptoPro-KeyWrap (the key
    wraps of RFC 4357 6.1 and 6.3; the key is the KEK, the IV is the UKM, the
    S-box comes from Gost28147-89-KeyWrapParameters, CryptoPro-A by default;
    the wrapped key is followed by its MAC, 36 bytes)

Hashes:

-   id-tc26-gost3411-12-256 (md_gost12_256)
-   id-tc26-gost3411-12-512 (md_gost12_512)
-   id-GostR3411-94 (md_gost94)

MACs:

-   gost-mac, gost-mac-12 (the parameter `paramset` selects the S-box, a name
    or an OID of RFC 4357 or RFC 7836)
-   magma-mac
-   kuznyechik-mac
-   kuznyechik-ctr-acpkm-omac

Keymgmt:

- id-GostR3410-2001 ("GOST R 34.10-2001", "1.2.643.2.2.19")
- id-GostR3410-2001DH ("GOST R 34.10-2001 DH", "1.2.643.2.2.98")
- gost2012_256 ("GOST R 34.10-2012 with 256 bit modulus", "1.2.643.7.1.1.1.1")
- gost2012_512 ("GOST R 34.10-2012 with 512 bit modulus", "1.2.643.7.1.1.1.2")

Encoder:
- id-GostR3410-2001 ("GOST R 34.10-2001", "1.2.643.2.2.19") with structure format = pem/der/text
- id-GostR3410-2001DH ("GOST R 34.10-2001 DH", "1.2.643.2.2.98") with structure format = pem/der/text
- gost2012_256 ("GOST R 34.10-2012 with 256 bit modulus", "1.2.643.7.1.1.1.1") with structure format = pem/der/text
- gost2012_512 ("GOST R 34.10-2012 with 512 bit modulus", "1.2.643.7.1.1.1.2") with structure format = pem/der/text

PrivateKeyInfo can only be saved in pkcs8 format without encryption.

Decoder:
- id-GostR3410-2001 ("GOST R 34.10-2001", "1.2.643.2.2.19") with structure format = der
- id-GostR3410-2001DH ("GOST R 34.10-2001 DH", "1.2.643.2.2.98") with structure format = der
- gost2012_256 ("GOST R 34.10-2012 with 256 bit modulus", "1.2.643.7.1.1.1.1") with structure format = der
- gost2012_512 ("GOST R 34.10-2012 with 512 bit modulus", "1.2.643.7.1.1.1.2") with structure format = der

pem2der decoder already implemented by OpenSSL default provider.

PrivateKeyInfo can only be loaded in pkcs8 format without decryption.

Signature, by key type (the digest is set by the caller, as with
`EVP_DigestSign*` and `EVP_PKEY_sign`):
- gost2001, gost2012_256, gost2012_512

Signature, by the OID of the signature (the digest is part of the algorithm;
`EVP_PKEY_sign_message_*`, `EVP_PKEY_verify_message_*`, and `EVP_PKEY_sign`
of the digest):
- "id-GostR3411-94-with-GostR3410-2001", "GOST R 34.11-94 with GOST R 34.10-2001", "1.2.643.2.2.3"
- "id-tc26-signwithdigest-gost3410-2012-256", "GOST R 34.10-2012 with GOST R 34.11-2012 (256 bit)", "1.2.643.7.1.1.3.2"
- "id-tc26-signwithdigest-gost3410-2012-512", "GOST R 34.10-2012 with GOST R 34.11-2012 (512 bit)", "1.2.643.7.1.1.3.3"

Keyexchange:
- ECDHE, the default: the shared secret of TLS 1.3
- VKO R 34.10-2001/2012, with the parameter `kdf-ukm` of 8 bytes, or of 1 to 32
  bytes with the integer parameter `vko`, the length of the hash: 256 or 512
- KEG, with the parameter `kdf-ukm` of 32 bytes and without `vko`

With the `openssl` command:

    openssl pkeyutl -derive -inkey my.pem -peerkey peer.pem -pkeyopt hexkdf-ukm:1d80603c8544c727 -pkeyopt vko:256

Key derivation functions (`openssl kdf`, `EVP_KDF`), RFC 7836 4.4 and 4.5
(R 50.1.113-2016):
- KDF_TREE_GOSTR3411_2012_256: parameters `key`, `label`, `seed` and `r`, the
  length of the counter in bits (8, 16, 24 or 32, 8 by default); any length
  of the output up to the limit of `r`
- KDF_GOSTR3411_2012_256: the same with R = 1, 32 bytes of output

    openssl kdf -keylen 64 -kdfopt hexkey:... -kdfopt hexlabel:26bdb878 -kdfopt hexseed:... KDF_TREE_GOSTR3411_2012_256

Random generator:
- GOST-HASH-DRBG: R 1323565.1.006-2017 with GOST R 34.11-2012

It is used only when the configuration asks for it, then it makes all the
random numbers of OpenSSL, the keys included:

    openssl_conf = openssl_def

    [openssl_def]
    providers = providers
    random = random

    [random]
    random = GOST-HASH-DRBG
    # md_gost12_512 is the default, md_gost12_256 is the other choice
    # digest = md_gost12_512

The seed (384 bits) is taken from the entropy source of OpenSSL, usually the
one of the operating system. The `seed` option of this section selects another.

A generator selected for an `OSSL_LIB_CTX` also makes the keys, signatures and
seeds of the provider in this context. It needs the same libcrypto in the
application and in the provider; with another one, for example linked statically
into the application, the provider uses the default generator of its libcrypto.
The default generator is also used if the context has none at all, because the
`default` provider is not loaded in it.

TLS1.3:
- OpenSSL patch has been implemented that allows to connect TLS1.3 using a provider.

CMS:

| Operation                                      | OpenSSL 3.x | 4.0 | 4.1 |
|------------------------------------------------|-------------|-----|-----|
| Verify signatures and digests                  | yes | yes | yes |
| Sign                                           | no | patches 1 | yes |
| EncryptedData, without a MAC                   | no | patches 1 | yes |
| Encrypt for a certificate (key transport)      | no | patches 1 and 2 | no |
| Key agreement; EncryptedData with a MAC        | no | no | no |

With OpenSSL 3.x use the engine, all of that works with it except EncryptedData with
a MAC. The engine decrypts the key agreement of R 1323565.1.025-2019 (KExp15) and of
RFC 4490 (id-GostR3410-2001-CryptoPro-ESDH with the key wraps of RFC 4357). Build with
`-DCMS_PATCHED_OPENSSL=1` to run the tests that need the patches.

PKCS#7 signatures and time stamps (`openssl smime`, `openssl ts`, RFC 3161) need
OpenSSL 4.0 with the patches of the CI: `patches/openssl-pkcs7-provider-sign-4.0.patch`
and `patches/openssl-ts-provider-digests-4.0.patch`. They are not in OpenSSL, 4.1
neither. The first one is a backport of https://github.com/openssl/openssl/pull/34227
(PKCS#7 with ML-DSA, SLH-DSA and Ed25519, not merged yet) and on top of it the
keys of a provider that sign a digest, and PKCS#7 encryption (`openssl smime
-encrypt`, key transport of RFC 4490) for the keys of a provider. With OpenSSL 3.x use the engine for them. Build
with `-DPKCS7_PATCHED_OPENSSL=1` to run `test/09-pkcs7-ts.t` and the Tcl tests
`smime`, `smime2` and `ts` with the provider.
In the SignerInfo the provider writes the signature OID
(`id-tc26-signwithdigest-gost3410-2012-*`), the engine the OID of the key
(RFC 4490 3.2); each verifies the other.

## TODO, which requires additional OpenSSL support

-   CMS with key agreement (KeyAgreeRecipientInfo), and the MAC of the
    CTR-ACPKM-OMAC ciphers in EncryptedData.

## TODO, far future

-   Refactor the code into being just a provider.  This is to be done
    when engines aren't supported any more.
