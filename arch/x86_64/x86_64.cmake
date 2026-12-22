# x86-64 code: SSSE3, AVX2 (with GFNI, AVX-IFMA or FMA), AVX-512 (with GFNI,
# VPCLMULQDQ and IFMA) and PCLMULQDQ, built with per-function target
# attributes and selected at run time by the CPU features of gost_cpucap.c.
# Off by default: -DGOST_ENABLE_SSSE3=ON -DGOST_ENABLE_AVX2=ON
# -DGOST_ENABLE_AVX512=ON builds it.
#
# Included by CMakeLists.txt, sets the GOST_ARCH_*_FILES lists described
# there and the definitions of this architecture.

option(GOST_ENABLE_SSSE3 "Build SSSE3 implementations of Kuznyechik and GOST 28147-89/Magma for CPUs without AVX2, and PCLMULQDQ for MGM (selected at run time)" OFF)
option(GOST_ENABLE_AVX2 "Build AVX2 implementations of Kuznyechik (also with GFNI), GOST 28147-89/Magma, MGM (with VPCLMULQDQ) and elliptic curve scalar multiplication (with AVX-IFMA or FMA), and PCLMULQDQ for MGM (selected at run time)" OFF)
option(GOST_ENABLE_AVX512 "Build AVX-512 implementations of Kuznyechik and Streebog (with GFNI), GOST 28147-89/Magma, MGM (with VPCLMULQDQ) and elliptic curve scalar multiplication (with IFMA) (selected at run time)" OFF)

if(NOT GOST_ENABLE_SSSE3 AND NOT GOST_ENABLE_AVX2 AND NOT GOST_ENABLE_AVX512)
  return()
endif()

set(GOST_ARCH_DIR arch/x86_64)
add_compile_definitions(GOST_HW_X86_64)
if(NOT GOST_ENABLE_SSSE3)
  add_compile_definitions(GRASSHOPPER_NO_SSSE3 GOST89_NO_SSSE3)
endif()
if(NOT GOST_ENABLE_AVX2)
  add_compile_definitions(GRASSHOPPER_NO_AVX2 GOST89_NO_AVX2 GOST_MGM_NO_AVX2)
endif()
# PCLMULQDQ (SSSE3 era) for MGM comes with either
if(NOT GOST_ENABLE_SSSE3 AND NOT GOST_ENABLE_AVX2)
  add_compile_definitions(GOST_MGM_NO_CLMUL)
endif()
# AVX-512 cipher code is called from the AVX2 batch functions
if(NOT GOST_ENABLE_AVX2 OR NOT GOST_ENABLE_AVX512)
  add_compile_definitions(GRASSHOPPER_NO_AVX512 GOST89_NO_AVX512 GOSTHASH2012_NO_AVX512
    GOST_MGM_NO_AVX512)
endif()
if(NOT GOST_ENABLE_AVX2)
  add_compile_definitions(GOST_EC_NO_AVXIFMA GOST_EC_NO_FMA)
endif()
if(NOT GOST_ENABLE_AVX512)
  add_compile_definitions(GOST_EC_NO_AVX512IFMA)
endif()

set(GOST_ARCH_CPUCAP_FILES ${GOST_ARCH_DIR}/gost_cpucap_x86_64.c)
set(GOST_ARCH_89_FILES
  ${GOST_ARCH_DIR}/gost89_hw_x86_64.c
  ${GOST_ARCH_DIR}/gost89_avx2.c
  ${GOST_ARCH_DIR}/gost89_avx2.h
  ${GOST_ARCH_DIR}/gost89_avx512.c
  ${GOST_ARCH_DIR}/gost89_avx512.h
  ${GOST_ARCH_DIR}/gost89_ssse3.c
  ${GOST_ARCH_DIR}/gost89_ssse3.h
  ${GOST_ARCH_DIR}/gost89_x86_128_kernel.h)
set(GOST_ARCH_HASH_FILES ${GOST_ARCH_DIR}/gosthash_hw_x86_64.c)
set(GOST_ARCH_HASH_2012_FILES ${GOST_ARCH_DIR}/gosthash2012_hw_x86_64.c)
set(GOST_ARCH_CORE_FILES
  ${GOST_ARCH_DIR}/gost_grasshopper_hw_x86_64.c
  ${GOST_ARCH_DIR}/gost_grasshopper_avx2.c
  ${GOST_ARCH_DIR}/gost_grasshopper_avx2.h
  ${GOST_ARCH_DIR}/gost_grasshopper_avx2_kernel.h
  ${GOST_ARCH_DIR}/gost_grasshopper_avx512.c
  ${GOST_ARCH_DIR}/gost_grasshopper_avx512.h
  ${GOST_ARCH_DIR}/gost_grasshopper_ssse3.c
  ${GOST_ARCH_DIR}/gost_grasshopper_ssse3.h
  ${GOST_ARCH_DIR}/gost_mgm_gf_x86_64.c)

# Elliptic curves: ecp_ifma_id_*.c include the ECCKiila files unchanged and
# add the AVX-512 IFMA scalar multiplication, ecp_avxifma_id_*.c and
# ecp_fma_id_*.c build them again for AVX-IFMA and for FMA (the forms the
# compiler and options allow, gost_ec_ifma_cpu.h)
set(GOST_ARCH_ECP_FILES
  ${GOST_ARCH_DIR}/ecp_ifma_id_GostR3410_2001_CryptoPro_A_ParamSet.c
  ${GOST_ARCH_DIR}/ecp_ifma_id_GostR3410_2001_CryptoPro_B_ParamSet.c
  ${GOST_ARCH_DIR}/ecp_ifma_id_GostR3410_2001_CryptoPro_C_ParamSet.c
  ${GOST_ARCH_DIR}/ecp_ifma_id_GostR3410_2001_TestParamSet.c
  ${GOST_ARCH_DIR}/ecp_ifma_id_tc26_gost_3410_2012_256_paramSetA.c
  ${GOST_ARCH_DIR}/ecp_ifma_id_tc26_gost_3410_2012_512_paramSetA.c
  ${GOST_ARCH_DIR}/ecp_ifma_id_tc26_gost_3410_2012_512_paramSetB.c
  ${GOST_ARCH_DIR}/ecp_ifma_id_tc26_gost_3410_2012_512_paramSetC.c
  ${GOST_ARCH_DIR}/ecp_avxifma_id_GostR3410_2001_CryptoPro_A_ParamSet.c
  ${GOST_ARCH_DIR}/ecp_avxifma_id_GostR3410_2001_CryptoPro_B_ParamSet.c
  ${GOST_ARCH_DIR}/ecp_avxifma_id_GostR3410_2001_CryptoPro_C_ParamSet.c
  ${GOST_ARCH_DIR}/ecp_avxifma_id_GostR3410_2001_TestParamSet.c
  ${GOST_ARCH_DIR}/ecp_avxifma_id_tc26_gost_3410_2012_256_paramSetA.c
  ${GOST_ARCH_DIR}/ecp_avxifma_id_tc26_gost_3410_2012_512_paramSetA.c
  ${GOST_ARCH_DIR}/ecp_avxifma_id_tc26_gost_3410_2012_512_paramSetB.c
  ${GOST_ARCH_DIR}/ecp_avxifma_id_tc26_gost_3410_2012_512_paramSetC.c
  ${GOST_ARCH_DIR}/ecp_fma_id_GostR3410_2001_CryptoPro_A_ParamSet.c
  ${GOST_ARCH_DIR}/ecp_fma_id_GostR3410_2001_CryptoPro_B_ParamSet.c
  ${GOST_ARCH_DIR}/ecp_fma_id_GostR3410_2001_CryptoPro_C_ParamSet.c
  ${GOST_ARCH_DIR}/ecp_fma_id_GostR3410_2001_TestParamSet.c
  ${GOST_ARCH_DIR}/ecp_fma_id_tc26_gost_3410_2012_256_paramSetA.c
  ${GOST_ARCH_DIR}/ecp_fma_id_tc26_gost_3410_2012_512_paramSetA.c
  ${GOST_ARCH_DIR}/ecp_fma_id_tc26_gost_3410_2012_512_paramSetB.c
  ${GOST_ARCH_DIR}/ecp_fma_id_tc26_gost_3410_2012_512_paramSetC.c)
list(APPEND GOST_ARCH_CORE_FILES
  ${GOST_ARCH_DIR}/gost_ecp_hw_x86_64.c
  ${GOST_ARCH_DIR}/gost_ec_ifma_cpu.h
  ${GOST_ARCH_DIR}/gost_ec_ifma.h
  ${GOST_ARCH_DIR}/gost_ec_fma.h
  ${GOST_ARCH_DIR}/gost_ec_ifma_edwards.h
  ${GOST_ARCH_DIR}/gost_ec_ifma_weierstrass.h
  ${GOST_ARCH_DIR}/gost_ec_ifma_names.h
  ${GOST_ARCH_DIR}/gost_ec_ifma_glue.h)

# Files with vector code (register clearing, gost_simd_wipe.h)
set(GOST_ARCH_SIMD_FILES
  ${GOST_ARCH_DIR}/gost89_avx2.c ${GOST_ARCH_DIR}/gost89_avx512.c
  ${GOST_ARCH_DIR}/gost89_ssse3.c ${GOST_ARCH_DIR}/gost_grasshopper_ssse3.c
  ${GOST_ARCH_DIR}/gosthash_hw_x86_64.c ${GOST_ARCH_DIR}/gosthash2012_hw_x86_64.c
  ${GOST_ARCH_DIR}/gost_grasshopper_avx2.c ${GOST_ARCH_DIR}/gost_grasshopper_avx512.c
  ${GOST_ARCH_DIR}/gost_mgm_gf_x86_64.c ${GOST_ARCH_ECP_FILES})
set(GOST_ARCH_SIMD_AVX512_FILES
  ${GOST_ARCH_DIR}/gost89_avx512.c ${GOST_ARCH_DIR}/gosthash2012_hw_x86_64.c
  ${GOST_ARCH_DIR}/gost_grasshopper_avx512.c ${GOST_ARCH_DIR}/gost_mgm_gf_x86_64.c
  ${GOST_ARCH_ECP_FILES})

if(CMAKE_C_COMPILER_ID STREQUAL "GNU")
  include(CheckCCompilerFlag)
  check_c_compiler_flag("-fsched-pressure" HAVE_C_SCHED_PRESSURE)
endif()
set(GOST_ARCH_NOT_DEBUG "$<NOT:$<CONFIG:Debug>>")

# At -O2 GCC neither fully unrolls the SSSE3, AVX2 and AVX-512 kernels nor
# schedules them for register pressure before allocation (clang does both at
# -O2), which costs 20-30% of their speed. Optimization is raised for these
# files only and not in Debug builds.
if(HAVE_C_SCHED_PRESSURE)
  set_source_files_properties(${GOST_ARCH_DIR}/gost89_avx2.c
    ${GOST_ARCH_DIR}/gost_grasshopper_avx2.c ${GOST_ARCH_DIR}/gost_grasshopper_avx512.c
    ${GOST_ARCH_DIR}/gost89_ssse3.c ${GOST_ARCH_DIR}/gost_grasshopper_ssse3.c
    PROPERTIES COMPILE_OPTIONS
    "$<${GOST_ARCH_NOT_DEBUG}:-O3>;$<${GOST_ARCH_NOT_DEBUG}:-fschedule-insns>;$<${GOST_ARCH_NOT_DEBUG}:-fsched-pressure>")
  # there are enough ZMM registers, scheduling for pressure only hurts
  set_source_files_properties(${GOST_ARCH_DIR}/gost89_avx512.c
    PROPERTIES COMPILE_OPTIONS "$<${GOST_ARCH_NOT_DEBUG}:-O3>")
  # The same for the elliptic curve code (the AVX-512 IFMA versions and the
  # fiat-crypto code they include): measured 5-14% faster for the IFMA
  # scalar multiplications of the 512-bit curves and up to 24% for the fiat
  # code.
  if(GOST_ARCH_ECP_FILES)
    set_source_files_properties(${GOST_ARCH_ECP_FILES}
      PROPERTIES COMPILE_OPTIONS
      "$<${GOST_ARCH_NOT_DEBUG}:-O3>;$<${GOST_ARCH_NOT_DEBUG}:-fschedule-insns>;$<${GOST_ARCH_NOT_DEBUG}:-fsched-pressure>")
  endif()
endif()

# Register clearing: GCC does not clear zmm16-31, so it is kept from using
# them in the files with AVX-512 code (up to 19% slower on the 512-bit
# curves, about 7% on bulk Kuznyechik and Magma). Clang clears them from
# 21.1.5 on; older clang emits a wrong clearing sequence for zmm16-31 and the
# mask registers (LLVM issue 163053), so the clearing is incomplete there.
if(GOST_SIMD_WIPE_REGS)
  if(CMAKE_C_COMPILER_ID STREQUAL "GNU")
    set(GOST_FIXED_ZMM16_31)
    foreach(r RANGE 16 31)
      list(APPEND GOST_FIXED_ZMM16_31 -ffixed-xmm${r})
    endforeach()
    set_property(SOURCE ${GOST_ARCH_SIMD_AVX512_FILES} APPEND PROPERTY COMPILE_OPTIONS
      ${GOST_FIXED_ZMM16_31})
  endif()
  if(CMAKE_C_COMPILER_ID STREQUAL "Clang"
     AND CMAKE_C_COMPILER_VERSION VERSION_LESS 21.1.5)
    message(WARNING "Clang ${CMAKE_C_COMPILER_VERSION} does not clear zmm16-31 "
      "and the mask registers on return from the AVX-512 code (LLVM issue "
      "163053, fixed in 21.1.5)")
  endif()
endif()
