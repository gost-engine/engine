cmake_minimum_required(VERSION 3.18 FATAL_ERROR)
project(gost-engine LANGUAGES C)

include(GNUInstallDirs)
include(CheckLibraryExists)
include(CheckFunctionExists)
include(CheckCSourceRuns)
include(CheckCSourceCompiles)

if(NOT DEFINED OPENSSL_ROOT_DIR)
  message(FATAL_ERROR "OPENSSL_ROOT_DIR is required")
endif()

find_package(OpenSSL 3.4 REQUIRED)

get_filename_component(GOST_OPENSSL_ROOT "${OPENSSL_ROOT_DIR}" REALPATH)
get_filename_component(GOST_OPENSSL_INCLUDE "${OPENSSL_INCLUDE_DIR}" REALPATH)
get_filename_component(GOST_OPENSSL_CRYPTO "${OPENSSL_CRYPTO_LIBRARY}" REALPATH)
get_filename_component(GOST_OPENSSL_SSL "${OPENSSL_SSL_LIBRARY}" REALPATH)
foreach(path IN ITEMS GOST_OPENSSL_INCLUDE GOST_OPENSSL_CRYPTO GOST_OPENSSL_SSL)
  string(FIND "${${path}}/" "${GOST_OPENSSL_ROOT}/" pos)
  if(NOT pos EQUAL 0)
    message(FATAL_ERROR "OpenSSL path escapes OPENSSL_ROOT_DIR: ${${path}}")
  endif()
endforeach()

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  message(STATUS "Setting build type to 'RelWithDebInfo' as none was specified.")
  set(CMAKE_BUILD_TYPE "RelWithDebInfo" CACHE STRING "Choose the type of build." FORCE)
endif()

find_program(OPENSSL_PROGRAM openssl
  PATHS ${OPENSSL_ROOT_DIR} PATH_SUFFIXES apps bin NO_DEFAULT_PATH)
message(STATUS "Found OpenSSL application: ${OPENSSL_PROGRAM}")
include_directories(${OPENSSL_INCLUDE_DIR})
# The test programs include openssl/applink.c with MSVC. OpenSSL installs it
# only where it has "uplink" (x86, x64), not for Windows on Arm (VC-WIN64-ARM)
if(MSVC AND NOT EXISTS "${OPENSSL_INCLUDE_DIR}/openssl/applink.c")
  message(STATUS "No openssl/applink.c in ${OPENSSL_INCLUDE_DIR}: not used")
  add_compile_definitions(GOST_NO_APPLINK)
endif()
set(OPENSSL_MODULES_DIR ${CMAKE_INSTALL_LIBDIR}/ossl-modules)

include("cmake/utils.cmake")
check_have_engine_api(HAVE_ENGINE_API)

option(GOST_BUILD_ENGINE        "Build gost engine module"         ${HAVE_ENGINE_API})
option(GOST_BUILD_STATIC_ENGINE "Build gost engine static library" OFF)
option(GOST_BUILD_PROVIDER      "Build gost provider module"       ON)

if((GOST_BUILD_ENGINE OR GOST_BUILD_STATIC_ENGINE) AND NOT HAVE_ENGINE_API)
  message(FATAL_ERROR
    "GOST engine requested, but libcrypto has no ENGINE API. "
    "Rebuild OpenSSL without no-engine, or disable GOST engine builds.")
endif()

if(NOT GOST_BUILD_ENGINE AND NOT GOST_BUILD_STATIC_ENGINE)
  # We may depend on ENGINE API only if there is an engine target
  add_compile_definitions(OPENSSL_NO_ENGINE)
  set(HAVE_ENGINE_API FALSE)
endif()

add_compile_definitions(HAVE_ENGINE=$<BOOL:${HAVE_ENGINE_API}>)

# Architecture-specific code (arch/<arch>/), selected at run time by the
# CPU features of gost_cpucap.c. arch/<arch>/<arch>.cmake defines
# GOST_HW_<ARCH>, its options and these lists of files:
#   GOST_ARCH_CPUCAP_FILES   CPU feature detection, gost_cpucap_<arch>()
#   GOST_ARCH_89_FILES       GOST 28147-89 / Magma (gost89_hw.h)
#   GOST_ARCH_HASH_FILES     GOST R 34.11-94 (gosthash_hw.h)
#   GOST_ARCH_HASH_2012_FILES GOST R 34.11-2012 (gosthash2012_hw.h)
#   GOST_ARCH_CORE_FILES     Kuznyechik (gost_grasshopper_hw.h), MGM
#                            (gost_mgm_gf_hw.h)
#   GOST_ARCH_ECP_FILES      replacements of the ECCKiila files ecp_id_*.c,
#                            which include them unchanged
#   GOST_ARCH_SIMD_FILES, GOST_ARCH_SIMD_AVX512_FILES
#                            files with vector code (register clearing)
# Without them only the generic code is built.
foreach(l CPUCAP 89 HASH HASH_2012 CORE ECP SIMD SIMD_AVX512)
  set(GOST_ARCH_${l}_FILES)
endforeach()

# Clearing of the registers on return from the vector code
# (gost_simd_wipe.h), as OpenSSL's assembly modules do; tail calls would
# skip the clearing. Off by default.
option(GOST_SIMD_WIPE_REGS "Clear the registers on return from the SIMD code" OFF)
if(GOST_SIMD_WIPE_REGS AND CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
  add_compile_definitions(GOST_SIMD_WIPE_REGS)
endif()

if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64|amd64|x64)$"
   AND CMAKE_SIZEOF_VOID_P EQUAL 8)
  include(arch/x86_64/x86_64.cmake)
endif()
if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64|ARM64)$"
   AND CMAKE_SIZEOF_VOID_P EQUAL 8)
  include(arch/aarch64/aarch64.cmake)
endif()
if(CMAKE_SYSTEM_PROCESSOR MATCHES "^riscv64$"
   AND CMAKE_SIZEOF_VOID_P EQUAL 8)
  include(arch/riscv64/riscv64.cmake)
endif()

# the architecture-specific files include the generic headers
set_property(SOURCE ${GOST_ARCH_CPUCAP_FILES} ${GOST_ARCH_89_FILES}
  ${GOST_ARCH_HASH_FILES} ${GOST_ARCH_HASH_2012_FILES} ${GOST_ARCH_CORE_FILES}
  ${GOST_ARCH_ECP_FILES} APPEND PROPERTY INCLUDE_DIRECTORIES
  ${CMAKE_CURRENT_SOURCE_DIR})

if(GOST_SIMD_WIPE_REGS AND CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
  include(CheckCCompilerFlag)
  check_c_compiler_flag("-fno-optimize-sibling-calls" HAVE_C_NO_SIBLING_CALLS)
  if(HAVE_C_NO_SIBLING_CALLS)
    set_property(SOURCE ${GOST_ARCH_SIMD_FILES} gost_mgm_gf.c gost_ec_modinv.c
      gosthash2012.c APPEND PROPERTY COMPILE_OPTIONS -fno-optimize-sibling-calls)
  endif()
endif()

# Elliptic curves: the ECCKiila files ecp_id_*.c as they are, or the
# architecture-specific files which include them unchanged
set(GOST_ECP_ECCKIILA_FILES
  ecp_id_GostR3410_2001_CryptoPro_A_ParamSet.c
  ecp_id_GostR3410_2001_CryptoPro_B_ParamSet.c
  ecp_id_GostR3410_2001_CryptoPro_C_ParamSet.c
  ecp_id_GostR3410_2001_TestParamSet.c
  ecp_id_tc26_gost_3410_2012_256_paramSetA.c
  ecp_id_tc26_gost_3410_2012_512_paramSetA.c
  ecp_id_tc26_gost_3410_2012_512_paramSetB.c
  ecp_id_tc26_gost_3410_2012_512_paramSetC.c)
if(GOST_ARCH_ECP_FILES)
  set_source_files_properties(${GOST_ECP_ECCKIILA_FILES} PROPERTIES
    HEADER_FILE_ONLY TRUE)
  add_compile_definitions(GOST_ECP_HW)
  set(GOST_ECP_SOURCE_FILES ${GOST_ARCH_ECP_FILES} ${GOST_ECP_ECCKIILA_FILES})
else()
  set(GOST_ECP_SOURCE_FILES ${GOST_ECP_ECCKIILA_FILES})
endif()

if (CMAKE_C_COMPILER_ID MATCHES "Clang"
    AND CMAKE_C_COMPILER_FRONTEND_VARIANT STREQUAL "MSVC")
  # clang-cl (Windows, the AArch64 code needs it: arch/aarch64): the options
  # of cl.exe; /W3 of clang-cl is -Wall of clang, its -Wall would be
  # -Weverything
  add_definitions(-D_CRT_SECURE_NO_WARNINGS)
  add_definitions(-D_CRT_DEPRECATED_NO_WARNINGS)
  add_definitions(-D_CRT_NONSTDC_NO_WARNINGS)
  add_compile_options(/W3 /WX -Wno-unused-parameter -Wno-unused-function
    -Wno-error=deprecated-declarations -Wno-error=\#warnings)
elseif (CMAKE_C_COMPILER_ID MATCHES "Clang")
  set(CMAKE_C_FLAGS_RELEASE -O2)
  set(CMAKE_C_FLAGS_DEBUG "-O0 -ggdb")
  set(CMAKE_C_FLAGS_RELWITHDEBINFO "-O2 -ggdb")
  add_compile_options(-Werror -Wall -Wno-unused-parameter -Wno-unused-function -Qunused-arguments -Wno-error=deprecated-declarations -Wno-error=\#warnings)
elseif(CMAKE_C_COMPILER_ID MATCHES "GNU")
  set(CMAKE_C_FLAGS_RELEASE -O2)
  set(CMAKE_C_FLAGS_DEBUG "-O0 -ggdb")
  set(CMAKE_C_FLAGS_RELWITHDEBINFO "-O2 -ggdb")
  add_compile_options(-Werror -Wall -Wno-unused-parameter -Wno-unused-function -Wno-error=unknown-pragmas -Wno-error=pragmas -Wno-error=deprecated-declarations -Wno-error=cpp)
elseif(CMAKE_C_COMPILER_ID MATCHES "MSVC")
  add_definitions(-D_CRT_SECURE_NO_WARNINGS)
  add_definitions(-D_CRT_DEPRECATED_NO_WARNINGS)
  add_definitions(-D_CRT_NONSTDC_NO_WARNINGS)
  add_compile_options(/MP /WX /W4 /wd4100 /wd4267 /wd4206 /wd4706 /wd4244 /wd4115 /wd4996)
endif()

# The files that still use APIs deprecated by OpenSSL: the engine (the
# ENGINE and EVP_PKEY_METHOD interfaces), the keys as EC_KEY (to be replaced
# by keys of our own on EC_GROUP, EC_POINT and BIGNUM) and their tests. The
# deprecation warnings are hidden there; anywhere else they are shown (not
# errors), so a new use, or a function that OpenSSL deprecates next, is seen.
set(GOST_DEPRECATED_API_SOURCES
        # engine
        gost_eng.c
        gost_eng_cipher.c
        gost_eng_digest.c
        gost_eng_pmeth.c
        gost_ameth.c
        gost_pmeth.c
        gost_cipher_ctx_evp.c
        # EC_KEY
        gost_ec_keyx.c
        gost_ec_sign.c
        gost_prov_asym_cipher.c
        gost_prov_decoder.c
        gost_prov_keyexch.c
        gost_prov_keymgmt.c
        # tests of the above
        test_acpkm_omac.c
        test_ciphers.c
        test_curves.c
        test_hw.c
        test_params.c
        test_sign.c
        test_subgroup.c
        test_threads.c
        )
set_property(SOURCE ${GOST_DEPRECATED_API_SOURCES} APPEND PROPERTY
             COMPILE_DEFINITIONS OPENSSL_SUPPRESS_DEPRECATED)

if (ASAN)
  message(STATUS "address and undefined behavior sanitizers enabled")
  # without -fno-sanitize-recover undefined behavior is only printed and the tests pass
  set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fsanitize=address,undefined -fno-sanitize-recover=undefined -g3 -fno-omit-frame-pointer")
endif()

# ThreadSanitizer, for the tests with threads. It cannot be used with ASAN.
if (TSAN)
  if (ASAN)
    message(FATAL_ERROR "ASAN and TSAN cannot be used together")
  endif()
  message(STATUS "thread sanitizer enabled")
  set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fsanitize=thread -g3 -fno-omit-frame-pointer")
endif()

set(CMAKE_C_STANDARD 90)
CHECK_FUNCTION_EXISTS(clock_gettime HAVE_CLOCK_GETTIME_C)
CHECK_LIBRARY_EXISTS(rt clock_gettime "" HAVE_CLOCK_GETTIME_RT)
if(HAVE_CLOCK_GETTIME_RT AND NOT HAVE_CLOCK_GETTIME_C)
  set(CLOCK_GETTIME_LIB rt)
endif()

include (TestBigEndian)
TEST_BIG_ENDIAN(IS_BIG_ENDIAN)
if(IS_BIG_ENDIAN)
 message(STATUS "BIG_ENDIAN")
else()
 message(STATUS "LITTLE_ENDIAN")
 add_definitions(-DL_ENDIAN)
endif()

check_c_source_runs("
  #ifdef _MSC_VER
  # include <intrin.h>
  #else
  # include <x86intrin.h>
  #endif
  int main(void) {
    unsigned long long x = -1, y = 1, r;
    unsigned char cf;
    cf = _addcarry_u64(1, x, y, &r);
    return !(cf == 1 && r == 1);
  }
  " ADDCARRY_U64)
if (ADDCARRY_U64)
  add_definitions(-DHAVE_ADDCARRY_U64)
endif()

check_c_source_runs("
  int main(void) {
    char buf[16] = { 0, 1, 2 };
    int *p = (int *)(buf + 1);
    int *q = (int *)(buf + 2);
    return (*p == *q);
  }
  " RELAXED_ALIGNMENT)
if (NOT RELAXED_ALIGNMENT)
  add_definitions(-DSTRICT_ALIGNMENT)
endif()

if(MSVC)
  set(BIN_DIRECTORY bin/$<CONFIG>/)
else()
  set(BIN_DIRECTORY bin)
endif()

set(OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/${BIN_DIRECTORY})

#set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY ${OUTPUT_DIRECTORY})
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY ${OUTPUT_DIRECTORY})
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${OUTPUT_DIRECTORY})

# Remove when https://gitlab.kitware.com/cmake/cmake/issues/18525 is addressed
set(OPENSSL_ENGINES_DIR "" CACHE PATH "OpenSSL Engines Directory")
if("${OPENSSL_ENGINES_DIR}" STREQUAL "")
  message(FATAL_ERROR "OPENSSL_ENGINES_DIR is required")
endif()

set(GOST_89_SOURCE_FILES
        gost89.c
        gost89.h
        gost89_hw.c
        gost89_hw.h
        ${GOST_ARCH_89_FILES}
        )

set(GOST_HASH_SOURCE_FILES
        gosthash.c
        gosthash.h
        gosthash_hw.c
        gosthash_hw.h
        ${GOST_ARCH_HASH_FILES}
        )

set(GOST_HASH_2012_SOURCE_FILES
        gosthash2012.c
        gosthash2012.h
        gosthash2012_const.h
        gosthash2012_precalc.h
        gosthash2012_ref.h
        gosthash2012_sse2.h
        gosthash2012_hw.h
        ${GOST_ARCH_HASH_2012_FILES}
        )

set(GOST_TLS12_ADDITIONAL_SOURCE_FILES
        gost_tls12_additional_kdftree.c
        gost_tls12_additional_kexpimp.c
        gost_tls12_additional_tlstree.c
        )

set(GOST_GRASSHOPPER_SOURCE_FILES
        gost_grasshopper.h
        gost_grasshopper_core.h
        gost_grasshopper_core.c
        gost_grasshopper_hw.c
        gost_grasshopper_hw.h
        gost_grasshopper_defines.h
        gost_grasshopper_defines.c
        gost_grasshopper_math.h
        gost_grasshopper_galois_precompiled.c
        gost_grasshopper_precompiled.c
        gost_grasshopper_cipher.h
        gost_grasshopper_cipher.c
        )

set(GOST_ERR_SOURCE_FILES
        e_gost_err.c
        e_gost_err.h
        )

set(GOST_CORE_SOURCE_FILES
        gost_ameth.c
        gost_pmeth.c
        gost_ctl.c
        gost_asn1.c
        gost_crypt.c
        gost_keywrap.c
        gost_keywrap.h
        gost_md.c
        gost_md2012.c
        gost_omac.c
        gost_cmac.c
        gost_cmac.h
        gost_omac_acpkm.c
        gost_gost2015.c
        gost_gost2015_omac.h
        gost_mgm_gf.c
        gost_mgm_gf.h
        gost_mgm_gf_hw.h
        ${GOST_ARCH_CORE_FILES}
        gost_lcl.h
        gost_params.c
        gost_keyexpimp.c
        gost_keywrap_cipher.c
        gost_digest.c
        gost_digest_ctx.c
        gost_cipher.c
        )

set(GOST_EC_SOURCE_FILES
        gost_ec_keyx.c
        gost_ec_sign.c
        gost_ec_modinv.c
        gost_ec_modinv.h
        gost_value_barrier.h
        gost_fetch.h
        gost_lsan.h
        gost_visibility.h
        gost_ecp_hw.h
        gost_simd_wipe.h
        ${GOST_ECP_SOURCE_FILES}
        )

set (GOST_OMAC_SOURCE_FILES
        gost_omac.c
        gost_cmac.c
        gost_omac_acpkm.c
        )

set(GOST_LIB_SOURCE_FILES
        ${GOST_CORE_SOURCE_FILES}
        ${GOST_GRASSHOPPER_SOURCE_FILES}
        ${GOST_EC_SOURCE_FILES}
        ${GOST_OMAC_SOURCE_FILES}
        )

# CPU features for the architecture-specific code of the libraries below
add_library(gost_cpucap STATIC gost_cpucap.c gost_cpucap.h ${GOST_ARCH_CPUCAP_FILES})
set_target_properties(gost_cpucap PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_link_libraries(gost_cpucap PRIVATE OpenSSL::Crypto)

add_library(gost89 STATIC ${GOST_89_SOURCE_FILES})
set_target_properties(gost89 PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_link_libraries(gost89 PRIVATE OpenSSL::Crypto gost_cpucap)

add_library(gosthash STATIC ${GOST_HASH_SOURCE_FILES})
set_target_properties(gosthash PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_link_libraries(gosthash PRIVATE OpenSSL::Crypto gost89 gost_cpucap)

add_library(gosthash2012 STATIC ${GOST_HASH_2012_SOURCE_FILES})
set_target_properties(gosthash2012 PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_link_libraries(gosthash2012 PRIVATE OpenSSL::Crypto gost_cpucap)

add_library(gosttls12additional STATIC ${GOST_TLS12_ADDITIONAL_SOURCE_FILES})
set_target_properties(gosttls12additional PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_link_libraries(gosttls12additional PRIVATE OpenSSL::Crypto gost_err gosthash2012)

add_library(gost_core STATIC ${GOST_LIB_SOURCE_FILES})
set_target_properties(gost_core PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_link_libraries(gost_core PRIVATE OpenSSL::Crypto gost89 gosthash gosthash2012 gosttls12additional gost_cpucap)

add_library(gost_core_additional_for_unittests STATIC gost_cipher_ctx.c)
set_target_properties(gost_core_additional_for_unittests PROPERTIES POSITION_INDEPENDENT_CODE ON)

add_library(gost_err STATIC ${GOST_ERR_SOURCE_FILES})
set_target_properties(gost_err PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_link_libraries(gost_err PRIVATE OpenSSL::Crypto)

set(GOST_SUM_SOURCE_FILES
        gostsum.c
        )

add_executable(gostsum ${GOST_SUM_SOURCE_FILES})
target_link_libraries(gostsum gost89 gosthash)

set(GOST_12_SUM_SOURCE_FILES
        gost12sum.c
        )

add_executable(gost12sum ${GOST_12_SUM_SOURCE_FILES})
target_link_libraries(gost12sum gosthash2012)

set_source_files_properties(tags PROPERTIES GENERATED true)
add_custom_target(tags
    COMMAND ctags -R . ${OPENSSL_ROOT_DIR}
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})

list(APPEND CMAKE_MODULE_PATH ${CMAKE_CURRENT_SOURCE_DIR}/cmake)
if(GOST_BUILD_ENGINE OR GOST_BUILD_STATIC_ENGINE)
  include(engine)
endif()
if(GOST_BUILD_PROVIDER)
  include(provider)
endif()
include(tests)

if(NOT MSVC)
  add_executable(sign benchmark/sign.c)
  target_link_libraries(sign gost_core gost_core_additional_for_unittests gost_err ${CLOCK_GETTIME_LIB})
endif()

# install programs and manuals
install(TARGETS gostsum gost12sum RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(FILES gostsum.1 gost12sum.1 DESTINATION ${CMAKE_INSTALL_MANDIR}/man1)
