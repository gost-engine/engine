# AArch64 code: NEON (with PMULL for MGM and EOR3 for Kuznyechik) and SVE2
# of any vector length, selected at run time by the CPU features of
# gost_cpucap.c. Off by default: -DGOST_ENABLE_NEON=ON -DGOST_ENABLE_SVE2=ON
# builds it. The SVE2 code needs the NEON code (its modes, the rest of a
# vector pass and the tables).
#
# Included by CMakeLists.txt, sets the GOST_ARCH_*_FILES lists described
# there and the definitions of this architecture.

option(GOST_ENABLE_NEON "Build NEON implementations of Kuznyechik (also with EOR3), GOST 28147-89/Magma, and PMULL for MGM (selected at run time)" OFF)
option(GOST_ENABLE_SVE2 "Build SVE2 implementations of Kuznyechik, GOST 28147-89/Magma and MGM, for any vector length (selected at run time, needs GOST_ENABLE_NEON)" OFF)

if(NOT GOST_ENABLE_NEON)
  if(GOST_ENABLE_SVE2)
    message(WARNING "GOST_ENABLE_SVE2 needs GOST_ENABLE_NEON, no AArch64 code is built")
  endif()
  return()
endif()

set(GOST_ARCH_DIR arch/aarch64)
add_compile_definitions(GOST_HW_AARCH64)

# The SVE2 files are compiled with SVE2 for the whole file: the compilers
# accept the SVE types and intrinsics only so (GCC before 14 at least)
set(GOST_ARCH_SVE2_FILES
  ${GOST_ARCH_DIR}/gost_mgm_gf_sve2.c
  ${GOST_ARCH_DIR}/gost89_sve2.c
  ${GOST_ARCH_DIR}/gost_grasshopper_sve2.c)
set(GOST_ARCH_SVE2_FLAGS -march=armv8.2-a+sve2+sve2-aes)
if(GOST_ENABLE_SVE2)
  include(CheckCSourceCompiles)
  set(CMAKE_REQUIRED_FLAGS "${GOST_ARCH_SVE2_FLAGS}")
  check_c_source_compiles("
#include <arm_sve.h>
int main(void) {
    svuint64_t a = svdup_n_u64(1);
    svuint8_t b = svtbl2_u8(svcreate2_u8(svdup_n_u8(1), svdup_n_u8(2)), svdup_n_u8(3));
    return (int)svaddv_u64(svptrue_b64(), svpmullb_pair_u64(a, a)) + (int)svaddv_u8(svptrue_b8(), b);
}" HAVE_C_SVE2)
  unset(CMAKE_REQUIRED_FLAGS)
  if(NOT HAVE_C_SVE2)
    message(WARNING "The compiler does not build SVE2 code (${GOST_ARCH_SVE2_FLAGS}), it is not built")
  endif()
endif()
if(NOT GOST_ENABLE_SVE2 OR NOT HAVE_C_SVE2)
  add_compile_definitions(GOST_AARCH64_NO_SVE2)
  set(GOST_ARCH_SVE2_FILES)
endif()

set(GOST_ARCH_CPUCAP_FILES ${GOST_ARCH_DIR}/gost_cpucap_aarch64.c)
set(GOST_ARCH_89_FILES
  ${GOST_ARCH_DIR}/gost_aarch64.h
  ${GOST_ARCH_DIR}/gost89_aarch64.h
  ${GOST_ARCH_DIR}/gost89_hw_aarch64.c
  ${GOST_ARCH_DIR}/gost89_neon.c)
set(GOST_ARCH_CORE_FILES
  ${GOST_ARCH_DIR}/gost_grasshopper_aarch64.h
  ${GOST_ARCH_DIR}/gost_grasshopper_hw_aarch64.c
  ${GOST_ARCH_DIR}/gost_grasshopper_neon.c
  ${GOST_ARCH_DIR}/gost_grasshopper_neon_kernel.h
  ${GOST_ARCH_DIR}/gost_mgm_gf_aarch64.c)
if(GOST_ARCH_SVE2_FILES)
  list(APPEND GOST_ARCH_89_FILES ${GOST_ARCH_DIR}/gost89_sve2.c)
  list(APPEND GOST_ARCH_CORE_FILES ${GOST_ARCH_DIR}/gost_grasshopper_sve2.c
    ${GOST_ARCH_DIR}/gost_mgm_gf_sve2.c)
  set_property(SOURCE ${GOST_ARCH_SVE2_FILES} APPEND PROPERTY COMPILE_OPTIONS
    ${GOST_ARCH_SVE2_FLAGS})
endif()

# Files with vector code (register clearing, gost_simd_wipe.h)
set(GOST_ARCH_SIMD_FILES
  ${GOST_ARCH_DIR}/gost89_neon.c ${GOST_ARCH_DIR}/gost_grasshopper_neon.c
  ${GOST_ARCH_DIR}/gost_mgm_gf_aarch64.c ${GOST_ARCH_SVE2_FILES})

# At -O2 GCC does not fully unroll the kernels (the state would leave the
# registers); clang does at -O2. Raised for these files only, not in Debug.
if(CMAKE_C_COMPILER_ID STREQUAL "GNU")
  set_property(SOURCE ${GOST_ARCH_DIR}/gost89_neon.c ${GOST_ARCH_DIR}/gost_grasshopper_neon.c
    ${GOST_ARCH_SVE2_FILES} APPEND PROPERTY COMPILE_OPTIONS
    "$<$<NOT:$<CONFIG:Debug>>:-O3>")
endif()
