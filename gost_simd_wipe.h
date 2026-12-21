/*
 * Clearing of the registers on return from the SIMD code
 * This file is distributed under the same license as OpenSSL
 *
 * The assembly modules of OpenSSL clear the vector registers that held key
 * material or data before they return. The SIMD code here is C with
 * intrinsics, so the compilers do it: functions marked GOST_SIMD_WIPE get
 * zero_call_used_regs("all") (GCC 11, clang 15 and later), which clears
 * the call-used registers on return: general-purpose, xmm/ymm/zmm, the
 * AVX-512 mask registers and x87/MMX. They are not inlined, so the clearing
 * stays at the boundary of the SIMD code. The registers cleared are those
 * of the function's target, so the marked functions are compiled for the
 * instruction set of their code (an AVX-512 function clears k0-k7 and the
 * full zmm registers); dispatchers that also run on older CPUs leave the
 * clearing to the marked ISA-specific functions they call.
 *
 * Two compiler details are handled by CMakeLists.txt for these files:
 *  - a function that ends with a tail call returns without the clearing,
 *    so tail calls are disabled (-fno-optimize-sibling-calls);
 *  - GCC (13 at least) clears zmm0-15 with vzeroall but not zmm16-31, so
 *    it is kept from using them (-ffixed-xmm16 ... -ffixed-xmm31) in the
 *    files with AVX-512 code. This costs up to 19% on the 512-bit curves
 *    and about 7% on bulk Kuznyechik and Magma.
 * Clang before 21.1.5 encodes the clearing of zmm16-31 and of the mask
 * registers wrongly (LLVM issue 163053), so it is incomplete there.
 * The clearing is off by default; define GOST_SIMD_WIPE_REGS (CMake:
 * -DGOST_SIMD_WIPE_REGS=ON) to turn it on. Compilers without the attribute
 * leave the registers as they are.
 */
#ifndef GOST_SIMD_WIPE_H
# define GOST_SIMD_WIPE_H

# if defined(GOST_SIMD_WIPE_REGS) && defined(__has_attribute)
#  if __has_attribute(zero_call_used_regs)
#   define GOST_SIMD_WIPE __attribute__((zero_call_used_regs("all"), noinline))
#  endif
# endif
# ifndef GOST_SIMD_WIPE
#  define GOST_SIMD_WIPE
# endif

#endif
