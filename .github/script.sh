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

# before_script.sh patches TLS 1.2 (but not TLS 1.3) of OpenSSL 4.0.0 always
TLS12_PATCHED=$PATCH_OPENSSL
if [ "${OPENSSL_BRANCH}" = "openssl-4.0.0" ]; then
    TLS12_PATCHED=1
fi

mkdir build
cd build
cmake -DTLS13_PATCHED_OPENSSL=$PATCH_OPENSSL -DTLS12_PATCHED_OPENSSL=$TLS12_PATCHED \
    -DOPENSSL_ROOT_DIR=$PREFIX \
    -DOPENSSL_ENGINES_DIR=$PREFIX/engines ${ASAN-} \
    $BUILD_ENGINE $BUILD_PROVIDER ${GOST_CMAKE_ARGS-} \
    ${GOST_TEST_LAUNCHER:+"-DGOST_TEST_LAUNCHER=$GOST_TEST_LAUNCHER"} ..

run_tests() {
    if [ "${OPENSSL_BRANCH}" = "master" ]; then
        make test ARGS="-E test_pkcs12_rfc9337" CTEST_OUTPUT_ON_FAILURE=1
    else
        make test CTEST_OUTPUT_ON_FAILURE=1
    fi
}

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
    if [ -z "${ASAN-}" ] && [ -z "${GOST_SKIP_TCL_TESTS-}" ]; then
        make tcl_tests
    fi
fi
