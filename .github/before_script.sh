#!/bin/bash -efux

if command -v apt-get > /dev/null; then
    sudo apt-get update
fi

# Test2::V0 for the perl tests: core since Perl 5.40, the system package
# on Ubuntu, otherwise cpanm. cpanm is taken from its GitHub repository
# at a fixed commit, not from https://cpanmin.us (which has been down).
if ! perl -MTest2::V0 -e 1 2> /dev/null; then
    if command -v apt-get > /dev/null; then
        sudo apt-get install -y libtest2-suite-perl
    else
        curl -fsSL -o cpanm \
            https://raw.githubusercontent.com/miyagawa/cpanminus/99cef089c7fc3188a19822f594515dbd5295b855/cpanm
        sudo perl cpanm --notest Test2::V0 > build.log 2>&1 \
            || (cat build.log && exit 1)
    fi
fi
perl -MTest2::V0 -e 'print "Test2::V0 $Test2::V0::VERSION\n"'

if [ "${APT_INSTALL-}" ]; then
    sudo apt-get install -y $APT_INSTALL
fi

git clone --depth 1 -b $OPENSSL_BRANCH https://github.com/openssl/openssl.git

# OpenSSL 3.x is patched with PATCH_OPENSSL=1 only. 4.0 is patched always:
# it has no engines, and the provider needs the patches.
# pkcs12: RFC 9337/9548 libcrypto fallbacks (see patches/pkcs12/README.md).
case "$OPENSSL_BRANCH" in
    openssl-3.5.*)
        if [ "${PATCH_OPENSSL}" == "1" ]; then
            git apply patches/openssl-tls1.3-3.5.patch
            git apply patches/openssl-tls1.3-sigalg-of-key-3.5.patch
            git apply patches/openssl-tls1.2-3.5.patch
            git apply patches/openssl-asn1_item_verify_ctx-3.5.patch
            git apply patches/openssl-x509_sig_info_init-3.5.patch
            git apply patches/pkcs12/openssl-pkcs12-provider-pbe-3.5.patch
        fi
        ;;
    openssl-3.6.0)
        if [ "${PATCH_OPENSSL}" == "1" ]; then
            git apply patches/openssl-tls1.3-3.6.patch
            git apply patches/openssl-tls1.3-sigalg-of-key-3.6.patch
            git apply patches/openssl-tls1.2-3.6.patch
            git apply patches/openssl-asn1_item_verify_ctx-3.6.patch
            git apply patches/openssl-x509_sig_info_init-3.6.patch
            git apply patches/openssl-aes_cfb128_vaes_x64-3.6.patch
            git apply patches/pkcs12/openssl-pkcs12-provider-pbe-3.6.patch
        fi
        ;;
    openssl-4.0.0)
        git apply patches/pkcs12/openssl-pkcs12-provider-pbe-4.0.patch
        # Verification of X.509 signatures with provider digests, fixed in 4.1
        git apply patches/openssl-asn1_item_verify-4.0.patch
        # Certificates signed with provider digests in libssl, fixed in 4.1
        git apply patches/openssl-x509_md_fetch-4.0.patch
        # TLS 1.2 and 1.3 with the provider, script.sh enables their tests
        git apply patches/openssl-tls1.2-4.0.patch
        git apply patches/openssl-tls1.3-4.0.patch
        git apply patches/openssl-tls1.3-sigalg-of-key-4.0.patch
        # CMS with the provider, fixed in 4.1
        git apply patches/openssl-cms-md_fetch-4.0.patch
        git apply patches/openssl-cms-digest_name-4.0.patch
        git apply patches/openssl-cms-null_digest-4.0.patch
        git apply patches/openssl-cms-cipher_fetch-4.0.patch
        # The same, not merged to OpenSSL (PR 30163)
        git apply patches/openssl-cms-key_enc_algorithm-4.0.patch
        git apply patches/openssl-cms-unprotected_attrs-4.0.patch
        # PKCS#7 signatures and time stamps, not in OpenSSL (4.1 neither);
        # 3.x signs them with the engine
        git apply patches/openssl-pkcs7-provider-sign-4.0.patch
        git apply patches/openssl-ts-provider-digests-4.0.patch
        ;;
esac
cd openssl
git describe --always --long

PREFIX=$HOME/opt

# Sanitizer jobs (ASAN env var set, value "-DASAN=1") need an instrumented
# OpenSSL: otherwise the CLI cannot dlopen the instrumented provider module
# ("undefined symbol: __asan_option_...").
SANITIZER=
if [ -n "${ASAN-}" ]; then
    SANITIZER=enable-asan
fi
# The same for ThreadSanitizer (TSAN, "-DTSAN=1"): it has to see the locks
# and the atomic operations of OpenSSL.
if [ -n "${TSAN-}" ]; then
    SANITIZER=-fsanitize=thread
fi

${SETARCH-} ./config shared -d $SANITIZER --prefix=$PREFIX --libdir=lib --openssldir=$PREFIX ${USE_RPATH:+-Wl,-rpath=$PREFIX/lib}
${SETARCH-} make -s -j$(nproc) build_libs
${SETARCH-} make -s -j$(nproc) build_programs
make -s install_sw
