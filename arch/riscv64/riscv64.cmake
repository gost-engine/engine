# RISC-V (RV64) code: RVV 1.0 (the V extension) for Kuznyechik and
# GOST 28147-89/Magma, of any vector length, the vector cryptography (Zvbc,
# Zvkg) and the scalar carry-less multiplication Zbc for MGM, and the table
# code of Magma and GOST R 34.11-2012 compiled with Zba and Zbb, selected at
# run time by the CPU features of gost_cpucap.c. Off by default:
# -DGOST_ENABLE_RVV=ON -DGOST_ENABLE_ZBC=ON -DGOST_ENABLE_ZBB=ON builds it.
#
# Included by CMakeLists.txt, sets the GOST_ARCH_*_FILES lists described
# there and the definitions of this architecture.

option(GOST_ENABLE_RVV "Build RVV (RISC-V vector) implementations of Kuznyechik and GOST 28147-89/Magma, for any vector length, and of MGM with Zvbc and Zvkg (selected at run time)" OFF)
option(GOST_ENABLE_ZBC "Build the Zbc (carry-less multiplication) implementation of MGM (selected at run time)" OFF)
option(GOST_ENABLE_ZBB "Build the table code of GOST 28147-89/Magma and GOST R 34.11-2012 with Zba and Zbb (selected at run time, on CPUs without V)" OFF)
# For experiments: registers per vector of the RVV code (1 or 2)
set(GOST_RVV_LMUL 1 CACHE STRING "Registers grouped by the RVV code (1 or 2)")

if(NOT GOST_ENABLE_RVV AND NOT GOST_ENABLE_ZBC AND NOT GOST_ENABLE_ZBB)
  return()
endif()

set(GOST_ARCH_DIR arch/riscv64)
add_compile_definitions(GOST_HW_RISCV64)

# The files are compiled with the extension for the whole file: the
# compilers accept the RVV types and intrinsics only so (GCC before 14 has
# no target attribute for RISC-V). -march replaces the default, so the
# base is RV64GC, which every RISC-V Linux distribution needs. The
# functions that choose the code (*_hw_riscv64.c, gost_cpucap_riscv64.c)
# are in files compiled for RV64GC, the compilers could use the extensions
# anywhere in a file.
set(GOST_ARCH_RVV_FLAGS -march=rv64gcv)
set(GOST_ARCH_ZBC_FLAGS -march=rv64gc_zbc)
set(GOST_ARCH_ZBB_FLAGS -march=rv64gc_zba_zbb)

include(CheckCSourceCompiles)
if(GOST_ENABLE_RVV)
  set(CMAKE_REQUIRED_FLAGS "${GOST_ARCH_RVV_FLAGS}")
  check_c_source_compiles("
#include <riscv_vector.h>
int main(void) {
    size_t vl = __riscv_vsetvlmax_e8m1();
    vuint8m1_t a = __riscv_vmv_v_x_u8m1(1, vl);
    vbool8_t c = __riscv_vmadc_vx_u8m1_b8(a, 255, vl);
    a = __riscv_vadc_vxm_u8m1(__riscv_vrgather_vv_u8m1(a, a, vl), 1, c, vl);
    return (int)__riscv_vmv_x_s_u8m1_u8(a);
}" HAVE_C_RVV)
  # segment loads with tuple types (GCC 14, clang 18)
  check_c_source_compiles("
#include <riscv_vector.h>
unsigned char b[64];
int main(void) {
    vuint8m1x8_t t = __riscv_vlsseg8e8_v_u8m1x8(b, 8, 4);
    vuint8m1_t x = __riscv_vget_v_u8m1x8_u8m1(t, 1);
    __riscv_vssseg8e8_v_u8m1x8(b, 8, __riscv_vcreate_v_u8m1x8(x, x, x, x, x, x, x, x), 4);
    return b[0];
}" HAVE_C_RVV_SEGMENT)
  unset(CMAKE_REQUIRED_FLAGS)
  if(NOT HAVE_C_RVV)
    message(WARNING "The compiler does not build RVV code (${GOST_ARCH_RVV_FLAGS}), it is not built")
  endif()
endif()

# The vector cryptography intrinsics (GCC 14, clang 19; clang 18 with
# -menable-experimental-extensions)
set(GOST_ARCH_RVV_CRYPTO_MARCH)
set(GOST_ARCH_RVV_CRYPTO_EXTRA)
set(GOST_RVV_ZVBC_SRC "
#include <riscv_vector.h>
int main(void) {
    size_t vl = __riscv_vsetvlmax_e64m1();
    vuint64m1_t a = __riscv_vmv_v_x_u64m1(3, vl);
    a = __riscv_vclmulh_vv_u64m1(__riscv_vclmul_vv_u64m1(a, a, vl), a, vl);
    return (int)__riscv_vmv_x_s_u64m1_u64(a);
}")
set(GOST_RVV_ZVKG_SRC "
#include <riscv_vector.h>
int main(void) {
    size_t vl = __riscv_vsetvlmax_e32m1();
    vuint32m1_t a = __riscv_vmv_v_x_u32m1(3, vl);
    vuint8m1_t b = __riscv_vbrev8_v_u8m1(__riscv_vreinterpret_v_u32m1_u8m1(a), vl * 4);
    a = __riscv_vgmul_vv_u32m1(a, __riscv_vreinterpret_v_u8m1_u32m1(b), vl);
    return (int)__riscv_vmv_x_s_u32m1_u32(a);
}")
if(GOST_ENABLE_RVV AND HAVE_C_RVV)
  set(CMAKE_REQUIRED_FLAGS "-march=rv64gcv_zvbc")
  check_c_source_compiles("${GOST_RVV_ZVBC_SRC}" HAVE_C_ZVBC)
  set(CMAKE_REQUIRED_FLAGS "-march=rv64gcv_zvkg_zvkb")
  check_c_source_compiles("${GOST_RVV_ZVKG_SRC}" HAVE_C_ZVKG)
  if(NOT HAVE_C_ZVBC AND NOT HAVE_C_ZVKG
     AND CMAKE_C_COMPILER_ID MATCHES "Clang")
    set(CMAKE_REQUIRED_FLAGS "-march=rv64gcv_zvbc -menable-experimental-extensions")
    check_c_source_compiles("${GOST_RVV_ZVBC_SRC}" HAVE_C_ZVBC_EXPERIMENTAL)
    set(CMAKE_REQUIRED_FLAGS "-march=rv64gcv_zvkg_zvkb -menable-experimental-extensions")
    check_c_source_compiles("${GOST_RVV_ZVKG_SRC}" HAVE_C_ZVKG_EXPERIMENTAL)
    if(HAVE_C_ZVBC_EXPERIMENTAL OR HAVE_C_ZVKG_EXPERIMENTAL)
      set(HAVE_C_ZVBC ${HAVE_C_ZVBC_EXPERIMENTAL})
      set(HAVE_C_ZVKG ${HAVE_C_ZVKG_EXPERIMENTAL})
      set(GOST_ARCH_RVV_CRYPTO_EXTRA -menable-experimental-extensions)
    endif()
  endif()
  unset(CMAKE_REQUIRED_FLAGS)
  if(HAVE_C_ZVBC)
    string(APPEND GOST_ARCH_RVV_CRYPTO_MARCH "_zvbc")
  endif()
  if(HAVE_C_ZVKG)
    string(APPEND GOST_ARCH_RVV_CRYPTO_MARCH "_zvkg_zvkb")
  endif()
  if(NOT HAVE_C_ZVBC OR NOT HAVE_C_ZVKG)
    message(STATUS "The compiler lacks the RVV intrinsics of Zvbc or Zvkg: MGM is built without them")
  endif()
endif()
if(GOST_ENABLE_ZBC)
  set(CMAKE_REQUIRED_FLAGS "${GOST_ARCH_ZBC_FLAGS}")
  check_c_source_compiles("
#include <stdint.h>
#if defined(__has_include)
# if __has_include(<riscv_bitmanip.h>)
#  include <riscv_bitmanip.h>
#  define CLMUL(a, b) __riscv_clmul_64((a), (b))
# endif
#endif
#ifndef CLMUL
# define CLMUL(a, b) __builtin_riscv_clmul((a), (b))
#endif
volatile uint64_t x = 3;
int main(void) { return (int)CLMUL(x, x); }" HAVE_C_ZBC)
  unset(CMAKE_REQUIRED_FLAGS)
  if(NOT HAVE_C_ZBC)
    message(WARNING "The compiler does not build Zbc code (${GOST_ARCH_ZBC_FLAGS}), it is not built")
  endif()
endif()
if(GOST_ENABLE_ZBB)
  set(CMAKE_REQUIRED_FLAGS "${GOST_ARCH_ZBB_FLAGS}")
  check_c_source_compiles("
volatile unsigned int x = 3;
int main(void) { return (int)(x << 11 | x >> 21); }" HAVE_C_ZBB)
  unset(CMAKE_REQUIRED_FLAGS)
  if(NOT HAVE_C_ZBB)
    message(WARNING "The compiler does not build Zba and Zbb code (${GOST_ARCH_ZBB_FLAGS}), it is not built")
  endif()
endif()

set(GOST_ARCH_RVV_FILES)
if(GOST_ENABLE_RVV AND HAVE_C_RVV)
  set(GOST_ARCH_RVV_FILES
    ${GOST_ARCH_DIR}/gost89_rvv.c
    ${GOST_ARCH_DIR}/gost_grasshopper_rvv.c)
  set_property(SOURCE ${GOST_ARCH_RVV_FILES} APPEND PROPERTY COMPILE_OPTIONS
    ${GOST_ARCH_RVV_FLAGS})
  set_property(SOURCE ${GOST_ARCH_RVV_FILES} APPEND PROPERTY COMPILE_DEFINITIONS
    GOST_RVV_LMUL=${GOST_RVV_LMUL})
  if(NOT HAVE_C_RVV_SEGMENT)
    set_property(SOURCE ${GOST_ARCH_RVV_FILES} APPEND PROPERTY COMPILE_DEFINITIONS
      GOST_RVV_NO_SEGMENT)
  endif()
else()
  add_compile_definitions(GOST_RISCV64_NO_RVV)
endif()
set(GOST_ARCH_ZBC_FILES)
if(GOST_ENABLE_ZBC AND HAVE_C_ZBC)
  set(GOST_ARCH_ZBC_FILES ${GOST_ARCH_DIR}/gost_mgm_gf_riscv64.c)
  set_property(SOURCE ${GOST_ARCH_ZBC_FILES} APPEND PROPERTY COMPILE_OPTIONS
    ${GOST_ARCH_ZBC_FLAGS})
else()
  add_compile_definitions(GOST_RISCV64_NO_ZBC)
endif()
set(GOST_ARCH_RVV_CRYPTO_FILES)
if(GOST_ARCH_RVV_CRYPTO_MARCH)
  set(GOST_ARCH_RVV_CRYPTO_FILES ${GOST_ARCH_DIR}/gost_mgm_gf_rvv.c)
  set_property(SOURCE ${GOST_ARCH_RVV_CRYPTO_FILES} APPEND PROPERTY COMPILE_OPTIONS
    -march=rv64gcv${GOST_ARCH_RVV_CRYPTO_MARCH} ${GOST_ARCH_RVV_CRYPTO_EXTRA})
endif()
if(NOT HAVE_C_ZVBC OR NOT GOST_ARCH_RVV_FILES)
  add_compile_definitions(GOST_RISCV64_NO_ZVBC)
endif()
if(NOT HAVE_C_ZVKG OR NOT GOST_ARCH_RVV_FILES)
  add_compile_definitions(GOST_RISCV64_NO_ZVKG)
endif()
set(GOST_ARCH_ZBB_FILES)
if(GOST_ENABLE_ZBB AND HAVE_C_ZBB)
  set(GOST_ARCH_ZBB_FILES
    ${GOST_ARCH_DIR}/gost89_zbb.c
    ${GOST_ARCH_DIR}/gosthash2012_zbb.c)
  set_property(SOURCE ${GOST_ARCH_ZBB_FILES} APPEND PROPERTY COMPILE_OPTIONS
    ${GOST_ARCH_ZBB_FLAGS})
else()
  add_compile_definitions(GOST_RISCV64_NO_ZBB)
endif()

set(GOST_ARCH_CPUCAP_FILES ${GOST_ARCH_DIR}/gost_cpucap_riscv64.c)
set(GOST_ARCH_89_FILES
  ${GOST_ARCH_DIR}/gost_riscv64.h
  ${GOST_ARCH_DIR}/gost89_rvv.h
  ${GOST_ARCH_DIR}/gost_zbb.h
  ${GOST_ARCH_DIR}/gost89_hw_riscv64.c)
set(GOST_ARCH_HASH_2012_FILES ${GOST_ARCH_DIR}/gosthash2012_hw_riscv64.c)
set(GOST_ARCH_CORE_FILES
  ${GOST_ARCH_DIR}/gost_grasshopper_rvv.h
  ${GOST_ARCH_DIR}/gost_grasshopper_hw_riscv64.c
  ${GOST_ARCH_DIR}/gost_mgm_gf_rvv.h
  ${GOST_ARCH_DIR}/gost_mgm_gf_riscv64.c
  ${GOST_ARCH_RVV_CRYPTO_FILES})
if(GOST_ARCH_RVV_FILES)
  list(APPEND GOST_ARCH_89_FILES ${GOST_ARCH_DIR}/gost89_rvv.c)
  list(APPEND GOST_ARCH_CORE_FILES ${GOST_ARCH_DIR}/gost_grasshopper_rvv.c)
endif()
if(GOST_ARCH_ZBB_FILES)
  list(APPEND GOST_ARCH_89_FILES ${GOST_ARCH_DIR}/gost89_zbb.c)
  list(APPEND GOST_ARCH_HASH_2012_FILES ${GOST_ARCH_DIR}/gosthash2012_zbb.c)
endif()

# Files with vector code (register clearing, gost_simd_wipe.h)
set(GOST_ARCH_SIMD_FILES ${GOST_ARCH_RVV_FILES} ${GOST_ARCH_ZBC_FILES}
  ${GOST_ARCH_RVV_CRYPTO_FILES})

# At -O2 GCC does not fully unroll the kernels; raised for these files
# only, not in Debug
if(CMAKE_C_COMPILER_ID STREQUAL "GNU" AND GOST_ARCH_RVV_FILES)
  set_property(SOURCE ${GOST_ARCH_RVV_FILES} APPEND PROPERTY COMPILE_OPTIONS
    "$<$<NOT:$<CONFIG:Debug>>:-O3>")
endif()
