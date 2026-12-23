#!/bin/bash -efux

PREFIX=$HOME/opt
PATH=$PREFIX/bin:$PATH
BUILD_ENGINE=${GOST_BUILD_ENGINE:+-DGOST_BUILD_ENGINE=$GOST_BUILD_ENGINE}
BUILD_PROVIDER=${GOST_BUILD_PROVIDER:+-DGOST_BUILD_PROVIDER=$GOST_BUILD_PROVIDER}

# GOST_CMAKE_ARGS: more CMake options (e.g. -DGOST_ENABLE_AVX512=OFF)
# GOST_TEST_LAUNCHER: command list running the test programs, e.g.
#     "sde64;-spr;--" (Intel SDE emulating a CPU)
# GOST_CPUCAP_LEVELS: run the tests again with each of these CPU feature
#     masks (GOST_CPUCAP, see arch/README.md)
# GOST_SKIP_TCL_TESTS: do not run the TCL tests

# before_script.sh patches TLS of OpenSSL 4.0.0 always
TLS_PATCHED=$PATCH_OPENSSL
# CMS is patched for 4.0.0 only: 3.x has a working CMS with the engine
CMS_PATCHED=
# PKCS#7 and time stamps are patched for 4.0.0 only: 3.x has them with the engine
PKCS7_PATCHED=
if [ "${OPENSSL_BRANCH}" = "openssl-4.0.0" ]; then
    TLS_PATCHED=1
    CMS_PATCHED=1
    PKCS7_PATCHED=1
fi

mkdir build
cd build
cmake -DTLS13_PATCHED_OPENSSL=$TLS_PATCHED -DTLS12_PATCHED_OPENSSL=$TLS_PATCHED \
    -DCMS_PATCHED_OPENSSL=$CMS_PATCHED -DPKCS7_PATCHED_OPENSSL=$PKCS7_PATCHED \
    -DOPENSSL_ROOT_DIR=$PREFIX \
    -DOPENSSL_ENGINES_DIR=$PREFIX/engines ${ASAN-} ${TSAN-} \
    $BUILD_ENGINE $BUILD_PROVIDER ${GOST_CMAKE_ARGS-} \
    ${GOST_TEST_LAUNCHER:+"-DGOST_TEST_LAUNCHER=$GOST_TEST_LAUNCHER"} ..

run_tests() {
    if [ "${OPENSSL_BRANCH}" = "master" ]; then
        make test ARGS="-E test_pkcs12_rfc9337" CTEST_OUTPUT_ON_FAILURE=1
    else
        make test CTEST_OUTPUT_ON_FAILURE=1
    fi
}

# Warnings of the tests, e.g. that a server of the online tests does not respond
export GOST_TEST_WARNINGS=$PWD/test-warnings.txt
show_warnings() {
    if [ -s "$GOST_TEST_WARNINGS" ]; then
        sort -u "$GOST_TEST_WARNINGS" | sed 's/^/::warning::/'
    fi
}
trap show_warnings EXIT

make
if [ -z "${COVERITY_BUILD_ONLY-}" ]; then
    run_tests
    for cap in ${GOST_CPUCAP_LEVELS-}; do
        # with no features, every algorithm must use the generic code
        if [ "$cap" = "0" ]; then
            expect="magma=generic kuznyechik=generic mgm=generic streebog=generic gost94=generic ec=generic"
        else
            expect=
        fi
        GOST_CPUCAP=$cap GOST_TEST_HW_EXPECT=$expect run_tests
    done
    if [ -z "${GOST_SKIP_TCL_TESTS-}" ]; then
        make tcl_tests
    fi
fi
