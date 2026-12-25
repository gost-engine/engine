enable_testing()

# A command that runs the test programs, as CMake 3.29's CMAKE_TEST_LAUNCHER
# (a list, e.g. "sde64;-spr;--" to run them on an emulated CPU); the perl and
# shell tests are not affected.
set(GOST_TEST_LAUNCHER "" CACHE STRING "Command list that runs the test programs")

set(TEST_ENVIRONMENT_COMMON
        TLS13_PATCHED_OPENSSL=${TLS13_PATCHED_OPENSSL}
        TLS12_PATCHED_OPENSSL=${TLS12_PATCHED_OPENSSL}
        CMS_PATCHED_OPENSSL=${CMS_PATCHED_OPENSSL}
        PKCS7_PATCHED_OPENSSL=${PKCS7_PATCHED_OPENSSL}
        CMAKE_CURRENT_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}
        PERL5LIB=${CMAKE_CURRENT_SOURCE_DIR}/test
        OPENSSL_PROGRAM=${OPENSSL_PROGRAM}
        OPENSSL_MODULES=${CMAKE_RUNTIME_OUTPUT_DIRECTORY}
        OPENSSL_CRYPTO_LIBRARY=${OPENSSL_CRYPTO_LIBRARY}
        )
if (TSAN)
  list(APPEND TEST_ENVIRONMENT_COMMON
       TSAN_OPTIONS=suppressions=${CMAKE_CURRENT_SOURCE_DIR}/test/tsan.supp)
endif()

set(TEST_ENVIRONMENT_ENGINE
        ${TEST_ENVIRONMENT_COMMON}
        OPENSSL_ENGINES=${CMAKE_RUNTIME_OUTPUT_DIRECTORY}
        OPENSSL_CONF=${CMAKE_CURRENT_SOURCE_DIR}/test/engine.cnf
        )

set(TEST_ENVIRONMENT_PROVIDER
        ${TEST_ENVIRONMENT_COMMON}
        OPENSSL_MODULES=${CMAKE_RUNTIME_OUTPUT_DIRECTORY}
        OPENSSL_CONF=${CMAKE_CURRENT_SOURCE_DIR}/test/provider.cnf
        )

# Function depends on global TEST_ENVIRONMENT_ENGINE and TEST_ENVIRONMENT_PROVIDER
function(add_integration_test)
    set(_options WITH_ENGINE WITH_PROVIDER)
    set(_oneValueArgs NAME)
    set(_multiValueArgs SOURCES LINK_LIBS)

    include(CMakeParseArguments)
    cmake_parse_arguments(_CRT "${_options}" "${_oneValueArgs}" "${_multiValueArgs}" ${ARGN})

    if(NOT _CRT_NAME)
        message(FATAL_ERROR "add_integration_test(): NAME is required")
    endif()
    if(NOT _CRT_SOURCES)
        set(_CRT_SOURCES ${_CRT_NAME}.c)
    endif()

    if(NOT _CRT_LINK_LIBS)
        set(_CRT_LINK_LIBS OpenSSL::Crypto)
    endif()

    add_executable(${_CRT_NAME} ${_CRT_SOURCES})
    target_link_libraries(${_CRT_NAME} PRIVATE ${_CRT_LINK_LIBS})

    function(_add_one_test TEST_SUFFIX ENV_VAR)
        set(TEST_NAME "${_CRT_NAME}-${TEST_SUFFIX}")
        add_test(NAME ${TEST_NAME} COMMAND ${GOST_TEST_LAUNCHER} $<TARGET_FILE:${_CRT_NAME}>)
        set_tests_properties(${TEST_NAME}
            PROPERTIES ENVIRONMENT "${${ENV_VAR}}")
    endfunction()

    if(_CRT_WITH_ENGINE)
        _add_one_test("with-engine" "TEST_ENVIRONMENT_ENGINE")
    endif()

    if(_CRT_WITH_PROVIDER)
        _add_one_test("with-provider" "TEST_ENVIRONMENT_PROVIDER")
    endif()
endfunction()

function(add_unit_test)
    set(_oneValueArgs NAME)
    set(_multiValueArgs SOURCES LINK_LIBS)

    include(CMakeParseArguments)
    cmake_parse_arguments(_CRT "${_options}" "${_oneValueArgs}" "${_multiValueArgs}" ${ARGN})

    if(NOT _CRT_NAME)
        message(FATAL_ERROR "add_unit_test(): NAME is required")
    endif()
    if(NOT _CRT_SOURCES)
        set(_CRT_SOURCES ${_CRT_NAME}.c)
    endif()

    if(NOT _CRT_LINK_LIBS)
        set(_CRT_LINK_LIBS OpenSSL::Crypto gost_core gost_core_additional_for_unittests)
    endif()

    add_executable(${_CRT_NAME} ${_CRT_SOURCES})
    target_link_libraries(${_CRT_NAME} PRIVATE ${_CRT_LINK_LIBS})
    add_test(NAME ${_CRT_NAME} COMMAND ${GOST_TEST_LAUNCHER} $<TARGET_FILE:${_CRT_NAME}>)
endfunction()

if (GOST_BUILD_ENGINE)
  set(WITH_ENGINE WITH_ENGINE)
endif()

if (GOST_BUILD_PROVIDER)
  set(WITH_PROVIDER WITH_PROVIDER)
endif()

add_integration_test(NAME test_digest ${WITH_ENGINE} ${WITH_PROVIDER})
add_integration_test(NAME test_ciphers ${WITH_ENGINE} ${WITH_PROVIDER})
add_integration_test(NAME test_params ${WITH_ENGINE} ${WITH_PROVIDER})
add_integration_test(NAME test_derive ${WITH_ENGINE} ${WITH_PROVIDER})
add_integration_test(NAME test_prov_rand ${WITH_PROVIDER})
add_integration_test(NAME test_rand_failure ${WITH_ENGINE} ${WITH_PROVIDER})
add_integration_test(NAME test_sign ${WITH_ENGINE} ${WITH_PROVIDER})
# libssl finds the GOST cipher suites of a provider only with the patch
if(TLS12_PATCHED_OPENSSL)
  add_integration_test(NAME test_tls ${WITH_ENGINE} ${WITH_PROVIDER} LINK_LIBS OpenSSL::Crypto OpenSSL::SSL)
else()
  add_integration_test(NAME test_tls ${WITH_ENGINE} LINK_LIBS OpenSSL::Crypto OpenSSL::SSL)
endif()
add_integration_test(NAME test_context ${WITH_ENGINE} ${WITH_PROVIDER})
add_integration_test(NAME test_tlstree ${WITH_ENGINE} ${WITH_PROVIDER})

find_package(Threads REQUIRED)
add_integration_test(NAME test_threads ${WITH_ENGINE} ${WITH_PROVIDER}
                     LINK_LIBS OpenSSL::Crypto Threads::Threads)
add_integration_test(NAME test_kexp15 ${WITH_ENGINE} ${WITH_PROVIDER})
add_integration_test(NAME test_keywrap_cipher ${WITH_ENGINE} ${WITH_PROVIDER})
add_integration_test(NAME test_tls12additional ${WITH_ENGINE} ${WITH_PROVIDER}
                     LINK_LIBS OpenSSL::Crypto gost_core gost_core_additional_for_unittests)
add_integration_test(NAME test_bad_input ${WITH_ENGINE} ${WITH_PROVIDER}
                     LINK_LIBS OpenSSL::Crypto gost_core gost_core_additional_for_unittests)
add_integration_test(NAME test_pkcs12_rfc9337 ${WITH_ENGINE} ${WITH_PROVIDER})
add_integration_test(NAME test_mac_paramset ${WITH_PROVIDER})
add_integration_test(NAME test_kdf ${WITH_PROVIDER})
add_integration_test(NAME test_sign_message ${WITH_PROVIDER})
add_integration_test(NAME test_raw_sign_prehash ${WITH_PROVIDER}
                     LINK_LIBS OpenSSL::Crypto)
add_integration_test(NAME test_key_transport ${WITH_PROVIDER})
add_integration_test(NAME test_key_check ${WITH_PROVIDER})

# The provider in library contexts of their own: the default one does not
# have it, test/plain.cnf configures nothing
if (GOST_BUILD_PROVIDER)
  find_package(Threads REQUIRED)
  add_executable(test_libctx test_libctx.c)
  target_link_libraries(test_libctx PRIVATE OpenSSL::Crypto Threads::Threads)
  add_executable(test_memory test_memory.c)
  target_link_libraries(test_memory PRIVATE OpenSSL::Crypto)
  add_test(NAME test_libctx
           COMMAND ${GOST_TEST_LAUNCHER} $<TARGET_FILE:test_libctx>)
  set_tests_properties(test_libctx PROPERTIES TIMEOUT 300 ENVIRONMENT
      "${TEST_ENVIRONMENT_COMMON};OPENSSL_CONF=${CMAKE_CURRENT_SOURCE_DIR}/test/plain.cnf;OPENSSL_MODULES=$<TARGET_FILE_DIR:gost_prov>")
  foreach(_MEMORY_TEST failures secrets)
    add_test(NAME test_memory-${_MEMORY_TEST}
             COMMAND ${GOST_TEST_LAUNCHER} $<TARGET_FILE:test_memory> ${_MEMORY_TEST})
    set_tests_properties(test_memory-${_MEMORY_TEST} PROPERTIES ENVIRONMENT
        "${TEST_ENVIRONMENT_COMMON};OPENSSL_CONF=${CMAKE_CURRENT_SOURCE_DIR}/test/plain.cnf;OPENSSL_MODULES=$<TARGET_FILE_DIR:gost_prov>")
  endforeach()
endif()

# CTR-ACPKM-OMAC through plain EVP: test/plain.cnf configures nothing, the
# test uses the engine directly and loads the provider into a library
# context of its own
add_executable(test_acpkm_omac test_acpkm_omac.c)
target_link_libraries(test_acpkm_omac PRIVATE OpenSSL::Crypto)
# The engine and the provider are found in the directories of their
# modules: with the multi-configuration generators (Visual Studio) these
# are bin/<config>, not CMAKE_RUNTIME_OUTPUT_DIRECTORY
set(_ACPKM_OMAC_MODES)
set(_ACPKM_OMAC_ENV ${TEST_ENVIRONMENT_COMMON}
    OPENSSL_CONF=${CMAKE_CURRENT_SOURCE_DIR}/test/plain.cnf)
if (GOST_BUILD_ENGINE)
  list(APPEND _ACPKM_OMAC_MODES engine)
  list(APPEND _ACPKM_OMAC_ENV OPENSSL_ENGINES=$<TARGET_FILE_DIR:gost_engine>)
endif()
if (GOST_BUILD_PROVIDER)
  list(APPEND _ACPKM_OMAC_MODES provider)
  list(APPEND _ACPKM_OMAC_ENV OPENSSL_MODULES=$<TARGET_FILE_DIR:gost_prov>)
endif()
add_test(NAME test_acpkm_omac
         COMMAND ${GOST_TEST_LAUNCHER} $<TARGET_FILE:test_acpkm_omac>
                 ${_ACPKM_OMAC_MODES})
set_tests_properties(test_acpkm_omac PROPERTIES ENVIRONMENT
    "${_ACPKM_OMAC_ENV}")
# the CMS control examples of R 1323565.1.025-2019 with these ciphers,
# through the engine as configured for the openssl cms command
if (GOST_BUILD_ENGINE)
  add_test(NAME test_acpkm_omac_cms
           COMMAND ${GOST_TEST_LAUNCHER} $<TARGET_FILE:test_acpkm_omac>
                   cms ${CMAKE_CURRENT_SOURCE_DIR}/tcl_tests/tc26_cms)
  set_tests_properties(test_acpkm_omac_cms PROPERTIES ENVIRONMENT
      "${TEST_ENVIRONMENT_ENGINE};OPENSSL_ENGINES=$<TARGET_FILE_DIR:gost_engine>")
endif()

if (NOT MSVC)
    if (GOST_BUILD_ENGINE AND GOST_BUILD_PROVIDER)
        # Phase 16d: confirm engine.cnf and provider.cnf produce
        # structurally equivalent PFXes (same OIDs + length fields, no
        # divergence in PBES2/PBKDF2/cipher-params/MAC layout).
        add_test(NAME test_pkcs12_rfc9337_cross_mode
                 COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/test/pkcs12_cross_mode_parity.sh
                         $<TARGET_FILE:test_pkcs12_rfc9337>
                         ${CMAKE_CURRENT_SOURCE_DIR}/test/engine.cnf
                         ${CMAKE_CURRENT_SOURCE_DIR}/test/provider.cnf)
        set_tests_properties(test_pkcs12_rfc9337_cross_mode
            PROPERTIES ENVIRONMENT "${TEST_ENVIRONMENT_ENGINE}")
    endif()

    if (GOST_BUILD_ENGINE)
        add_test(NAME test_pkcs12_rfc9337_cli-with-engine
                 COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/test/pkcs12_rfc9337.sh)
        set_tests_properties(test_pkcs12_rfc9337_cli-with-engine
            PROPERTIES ENVIRONMENT "${TEST_ENVIRONMENT_ENGINE}")
    endif()
    if (GOST_BUILD_PROVIDER)
        add_test(NAME test_pkcs12_rfc9337_cli-with-provider
                 COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/test/pkcs12_rfc9337.sh)
        set_tests_properties(test_pkcs12_rfc9337_cli-with-provider
            PROPERTIES ENVIRONMENT "${TEST_ENVIRONMENT_PROVIDER}")
    endif()
endif()

# MGM does not depend on the patches of OpenSSL
add_integration_test(NAME test_mgm ${WITH_ENGINE} ${WITH_PROVIDER})
add_integration_test(NAME test_tls13_records ${WITH_ENGINE} ${WITH_PROVIDER})

# libssl has the GOST cipher suites of TLS 1.3 only with the patch
if(TLS13_PATCHED_OPENSSL)
  add_integration_test(NAME test_tls13handshake ${WITH_PROVIDER} LINK_LIBS OpenSSL::Crypto OpenSSL::SSL)
endif()

# Under ASAN, enumerate everything the loaded gost provider/engine exposes
# through `openssl list`; malformed OSSL_DISPATCH tables (e.g. missing
# terminator entry) show up as global-buffer-overflow in these walks.
if(ASAN AND OPENSSL_PROGRAM)
    execute_process(COMMAND ${OPENSSL_PROGRAM} list -help
        OUTPUT_VARIABLE _list_help ERROR_VARIABLE _list_help_err)
    set(_list_help "${_list_help}\n${_list_help_err}")
    set(_asan_list_options
        digest-algorithms cipher-algorithms mac-algorithms kdf-algorithms
        random-generators encoders decoders key-managers
        key-exchange-algorithms kem-algorithms signature-algorithms
        asymcipher-algorithms store-loaders public-key-algorithms
        public-key-methods providers)
    foreach(_opt ${_asan_list_options})
        if(NOT _list_help MATCHES "-${_opt}[ \t\r\n]")
            continue()
        endif()
        if(GOST_BUILD_PROVIDER)
            add_test(NAME asan_list_${_opt}-with-provider
                     COMMAND ${OPENSSL_PROGRAM} list -${_opt})
            set_tests_properties(asan_list_${_opt}-with-provider
                PROPERTIES ENVIRONMENT "${TEST_ENVIRONMENT_PROVIDER}")
        endif()
        if(GOST_BUILD_ENGINE)
            add_test(NAME asan_list_${_opt}-with-engine
                     COMMAND ${OPENSSL_PROGRAM} list -${_opt})
            set_tests_properties(asan_list_${_opt}-with-engine
                PROPERTIES ENVIRONMENT "${TEST_ENVIRONMENT_ENGINE}")
        endif()
    endforeach()
endif()

add_unit_test(NAME test_curves)
# the cache test of test_subgroup runs threads
find_package(Threads REQUIRED)
add_unit_test(NAME test_subgroup
              LINK_LIBS OpenSSL::Crypto gost_core gost_core_additional_for_unittests
                        Threads::Threads)
# with the cache lock freed under its users it hangs: fail instead of waiting
set_tests_properties(test_subgroup PROPERTIES TIMEOUT 300)
add_unit_test(NAME test_gost89)
add_unit_test(NAME test_keywrap)
add_unit_test(NAME test_gosthash)
add_unit_test(NAME test_gosthash2012)
# the architecture-specific code selected (GOST_TEST_HW_EXPECT, see test_hw.c)
add_unit_test(NAME test_hw)

if(NOT SKIP_PERL_TESTS)
    find_program(PERL_FOR_TESTS perl)
    execute_process(COMMAND perl -MTest2::V0 -e ""
       ERROR_QUIET RESULT_VARIABLE MISSING_TEST2_V0)
    # the prove script itself, not prove.bat of Windows: it is run by perl.
    # Looked for where this perl installs its scripts first: the PATH can
    # have the scripts of another perl, or none (Windows)
    execute_process(COMMAND perl -MConfig -le "print for @Config{qw(installscript installbin bin)}"
       OUTPUT_VARIABLE PERL_SCRIPT_DIRS ERROR_QUIET OUTPUT_STRIP_TRAILING_WHITESPACE)
    string(REPLACE "\n" ";" PERL_SCRIPT_DIRS "${PERL_SCRIPT_DIRS}")
    find_program(HAVE_PROVE NAMES prove NAMES_PER_DIR HINTS ${PERL_SCRIPT_DIRS})
    if(MISSING_TEST2_V0)
      message(STATUS "Perl tests: ${PERL_FOR_TESTS} has no Test2::V0")
    elseif(NOT HAVE_PROVE)
      message(STATUS "Perl tests: no prove script of ${PERL_FOR_TESTS} (in ${PERL_SCRIPT_DIRS} or the PATH)")
    else()
      message(STATUS "Perl tests: ${PERL_FOR_TESTS}, ${HAVE_PROVE}")
    endif()
    if(NOT MISSING_TEST2_V0 AND HAVE_PROVE)
      # gostsum and gost12sum with the examples of the standards (etalon/)
      add_test(NAME test_sum_tools
          COMMAND perl ${CMAKE_CURRENT_SOURCE_DIR}/test/sumtools.pl
                  $<TARGET_FILE:gostsum> $<TARGET_FILE:gost12sum>
                  ${CMAKE_CURRENT_SOURCE_DIR}/etalon)
      # The scripts use the same names of temporary files for the engine and for
      # the provider. They have different directories, to run at the same time.
      if (GOST_BUILD_ENGINE)
        file(MAKE_DIRECTORY ${CMAKE_BINARY_DIR}/test-engine)
        add_test(NAME engine
            COMMAND perl ${HAVE_PROVE} --merge -PWrapOpenSSL ${CMAKE_CURRENT_SOURCE_DIR}/test :: engine
            WORKING_DIRECTORY ${CMAKE_BINARY_DIR}/test-engine)
        set_tests_properties(engine PROPERTIES ENVIRONMENT "${TEST_ENVIRONMENT_ENGINE}")
      endif()
      if (GOST_BUILD_PROVIDER)
        file(MAKE_DIRECTORY ${CMAKE_BINARY_DIR}/test-provider)
        add_test(NAME provider
            COMMAND perl ${HAVE_PROVE} --merge -PWrapOpenSSL ${CMAKE_CURRENT_SOURCE_DIR}/test :: provider
            WORKING_DIRECTORY ${CMAKE_BINARY_DIR}/test-provider)
        set_tests_properties(provider PROPERTIES ENVIRONMENT "${TEST_ENVIRONMENT_PROVIDER}")
      endif()
    else()
      message(STATUS "Perl tests skipped (engine, provider, test_sum_tools)")
    endif()
endif()

add_custom_target(tcl_tests_provider
    COMMAND TLS13_PATCHED_OPENSSL=${TLS13_PATCHED_OPENSSL}
            PKCS7_PATCHED_OPENSSL=${PKCS7_PATCHED_OPENSSL}
            CMS_PATCHED_OPENSSL=${CMS_PATCHED_OPENSSL}
            OPENSSL_LIBCRYPTO=${OPENSSL_CRYPTO_LIBRARY}
            OPENSSL_APP=${OPENSSL_PROGRAM}
            TESTSRC=${CMAKE_SOURCE_DIR}/tcl_tests
            TESTDIR=${CMAKE_BINARY_DIR}/tcl_tests_provider
            OPENSSL_MODULES_DIR=${CMAKE_RUNTIME_OUTPUT_DIRECTORY}
            OPENSSL_CONF=${CMAKE_SOURCE_DIR}/tcl_tests/openssl-gost-provider.cnf
            sh ./runtest.sh
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}/tcl_tests)

add_custom_target(tcl_tests_engine
  COMMAND TLS13_PATCHED_OPENSSL=${TLS13_PATCHED_OPENSSL}
          OPENSSL_LIBCRYPTO=${OPENSSL_CRYPTO_LIBRARY}
          OPENSSL_APP=${OPENSSL_PROGRAM}
          TESTSRC=${CMAKE_SOURCE_DIR}/tcl_tests
          TESTDIR=${CMAKE_BINARY_DIR}/tcl_tests
          ENGINE_DIR=${CMAKE_RUNTIME_OUTPUT_DIRECTORY}
          OPENSSL_CONF=${CMAKE_SOURCE_DIR}/tcl_tests/openssl-gost-engine.cnf
          sh ./runtest.sh
  WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}/tcl_tests)

add_custom_target(tcl_tests)
if (GOST_BUILD_PROVIDER)
  add_dependencies(tcl_tests tcl_tests_provider)
endif()
if (GOST_BUILD_ENGINE)
  add_dependencies(tcl_tests tcl_tests_engine)
endif()
