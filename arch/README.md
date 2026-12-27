# Architecture-specific code

The generic C code builds and works everywhere. Faster code for a
particular CPU lives in `arch/<arch>/`, is built only for that
architecture and is selected at run time by the features of the CPU,
the same way OpenSSL organizes its platform code
(`OPENSSL_ia32cap_P`/`OPENSSL_armcap_P`, `PROV_CIPHER_HW` tables).
It is off by default; on x86-64 `-DGOST_ENABLE_AVX2=ON
-DGOST_ENABLE_AVX512=ON` builds it, on RISC-V `-DGOST_ENABLE_RVV=ON
-DGOST_ENABLE_ZBC=ON -DGOST_ENABLE_ZBB=ON`.

## Interfaces

| Algorithm | Table (generic header) | Selector | Used by |
|---|---|---|---|
| GOST 28147-89 / Magma | `GOST89_HW` (`gost89_hw.h`) | `gost89_hw()` | `gost89.c`, `gost_crypt.c`, `gosthash.c` |
| GOST R 34.11-94 | `GOSTHASH_HW` (`gosthash_hw.h`) | `gosthash_hw()` | `gosthash.c` |
| GOST R 34.11-2012 | `GOSTHASH2012_HW` (`gosthash2012_hw.h`) | `gosthash2012_hw()` | `gosthash2012.c` |
| Kuznyechik | `GRASSHOPPER_HW` (`gost_grasshopper_hw.h`) | `grasshopper_hw()` | `gost_grasshopper_cipher.c`, `gost_grasshopper_core.c` |
| MGM GF(2^n) sums | `GOST_MGM_GF_HW` (`gost_mgm_gf_hw.h`) | `gost_mgm_gf_hw()` | `gost_mgm_gf.c` |
| Elliptic curves | replacement of `ecp_id_*.c` | build time, and the CPU at run time | `gost_ec_sign.c` and the rest |

A table holds the functions for several blocks at once (ECB, CBC
decryption, CTR, ...) and the shortest input they are used for. The
selector returns the table for this CPU, or NULL for the generic code;
it is chosen once. The mode logic (key meshing, CFB and CNT batching,
MGM) stays in the generic files and calls the table. A table entry may
be NULL where the generic code is used (as `encrypt_block` in
`GRASSHOPPER_HW`).

CPU features are detected once by `gost_cpucap.c`
(`gost_cpucap()`, `GOST_CPUCAP_HAS()`); the environment variable
`GOST_CPUCAP` (hexadecimal) masks them, `GOST_CPUCAP=0` runs the generic
code only, which is how the tests cover every path on one machine. The
variable is ignored in processes with privileges their caller does not
have (setuid, setgid, file capabilities). The features and the tables
chosen from them are shared words, read and written with relaxed atomic
accesses (`GOST_LOAD_RELAXED`, `GOST_STORE_RELAXED`).

Functions and data shared between files but not part of the interface
are declared `GOST_INTERNAL` (`gost_visibility.h`, ELF hidden
visibility), so the shared libraries export nothing more than without
this code.

The ECCKiila files `ecp_id_*.c` are not modified: an
architecture-specific file includes one of them, renames its OpenSSL
wrappers with `#define` before the include and defines the wrappers
itself, calling the renamed ones when the CPU lacks the features (see
`x86_64/ecp_ifma_id_*.c`, `x86_64/gost_ec_ifma_glue.h`). Other
instruction sets for the same code are the same file compiled again with a
macro (`x86_64/ecp_avxifma_id_*.c`: AVX-IFMA, the VEX forms of IFMA, for
CPUs without AVX-512; `x86_64/ecp_fma_id_*.c`: the IFMA multiply-adds done
exactly with double-precision FMA, for CPUs without IFMA, see
`x86_64/gost_ec_fma.h`); the wrappers are chained, each calling the next
when the CPU lacks its instructions (`x86_64/gost_ec_ifma_names.h`).

## Adding an architecture

1. `arch/<arch>/<arch>.cmake`: options, `add_compile_definitions(GOST_HW_<ARCH>)`
   and the `GOST_ARCH_*_FILES` lists (see `CMakeLists.txt`); include it
   from `CMakeLists.txt` for the matching `CMAKE_SYSTEM_PROCESSOR`.
2. `gost_cpucap.h`: feature bits `GOST_CPUCAP_<ARCH>_*` and the declaration
   of `gost_cpucap_<arch>()`; `arch/<arch>/gost_cpucap_<arch>.c` detects
   them (CPUID, `getauxval(AT_HWCAP)`, `sysctlbyname`, `riscv_hwprobe`, ...);
   its branch in `gost_cpucap.c`.
3. For each algorithm: `arch/<arch>/<alg>_hw_<arch>.c` with the tables and
   `<alg>_hw_<arch>()`, declared in the `*_hw.h` header, and its branch in
   the selector.
4. Intrinsics only (`arm_neon.h`, `arm_sve.h`, `riscv_vector.h`, ...), with
   per-function target attributes or per-file flags in `<arch>.cmake`.

x86-64 (`x86_64/`) is the example: AVX2, AVX-512, GFNI, PCLMULQDQ,
VPCLMULQDQ, IFMA, AVX-IFMA and FMA.

RISC-V (`riscv64/`, experimental) has RVV 1.0 code for Magma and
Kuznyechik, vector and scalar carry-less multiplication for MGM, and the
table code compiled with Zba and Zbb for CPUs without V:

| Algorithm | Code |
|---|---|
| GOST 28147-89 / Magma | V: byte-sliced, `vrgather` S-boxes, the 32-bit addition with `vadc`/`vmadc`; ECB, CBC decryption, CTR (`gost89_rvv.c`). Without V, with Zba and Zbb: the table rounds of `gost89.c` (`sh2add` lookups, `roriw`) for the same modes (`gost89_zbb.c`), about 15% fewer instructions |
| Kuznyechik | byte-sliced, the S-box in 256 / VLEN-bytes `vrgather` lookups (one from VLEN 2048 on), L by nibble `vrgather` tables; ECB, CBC decryption, CTR (`gost_grasshopper_rvv.c`) |
| GOST R 34.11-2012 | with Zba and Zbb: the compression function of `gosthash2012.c` (`sh3add` lookups, `gosthash2012_zbb.c`), about 5% fewer instructions |
| MGM | Zvkg: `vgmul` for 16-byte blocks (the polynomial of GCM; the bytes reversed and `vbrev8` of Zvkb for its bit order), Zvbc: `vclmul`/`vclmulh` for both sizes (`gost_mgm_gf_rvv.c`); Zbc: `clmul`/`clmulh`, Karatsuba (`gost_mgm_gf_riscv64.c`) |

The vector code does not assume a vector length (VLA): register j holds
byte j of V blocks, V = VLMAX for 8-bit elements (at most 256), so a pass
covers 32 blocks with VLEN 256 (SpacemiT K1 and X100). The blocks are loaded and
stored with segment loads (`vlsseg8e8`/`vlsseg4e8`), or with strided
loads when the compiler has no tuple types (GCC 13,
`GOST_RVV_NO_SEGMENT`); the arithmetic runs at vl = V and the loads and
stores at the length of the input, so the last pass needs no padding.
`-DGOST_RVV_LMUL=2` uses register groups of two (twice the blocks per
pass, half the registers). Inputs shorter than `GOST89_RVV_MIN_BLOCKS` (4)
and `GRASSHOPPER_RVV_MIN_BLOCKS` (8) blocks go to the table code.

The features (`GOST_CPUCAP_RISCV_*`) come from `getauxval(AT_HWCAP)` (V)
and the `riscv_hwprobe` system call (Zba and Zbb from Linux 6.4, Zbc and
the vector cryptography from 6.8; or the `isa` lines of `/proc/cpuinfo` of
all harts) on Linux and from `elf_aux_info()` (V) on FreeBSD: V `0x1`, Zbc
`0x2`, Zba with Zbb `0x4`, Zvbc `0x8`, Zvkg with Zvkb `0x10` (the vector
ones only with V). MGM uses Zvkg (with Zvbc or Zbc for 8-byte blocks), else
Zvbc, else Zbc; Magma and GOST R 34.11-2012 use the Zba/Zbb code only when
V is absent or masked. The RVV files are compiled with `-march=rv64gcv`,
the others with `-march=rv64gc_zbc`, `-march=rv64gc_zba_zbb` and
`-march=rv64gcv_zvbc_zvkg_zvkb` (GCC before 14 has no target attribute for
RISC-V; clang 18 needs `-menable-experimental-extensions` for the vector
cryptography intrinsics, GCC 13 has none), and only called when the CPU
has the extensions; the functions that choose them are in files compiled
for RV64GC. Zkt makes the timing of `clmul`/`clmulh` independent of the
data, Zvkt that of `vclmul`, `vadc`, the logic and shifts, `vbrev8` and the
table operand of `vrgather`, but not of its index operand, which the S-box
lookups take from the data, nor of the reductions (`vredxor`, which the
MGM code uses once per call); the SpacemiT K1 and X100 have both. clang 18 ignores `zero_call_used_regs` on
RISC-V, so `GOST_SIMD_WIPE` clears no registers there.  There, 16 KB with GCC: Magma CTR 187 MB/s
(the table code 29), GOST 28147-89 CNT 113 (27), Kuznyechik CTR 49, Magma
MGM 74 with Zbc and Zvkg (14), Kuznyechik MGM 23, GOST R 34.11-2012 43 with
Zba and Zbb (36). Zbc gives most of the MGM gain, Zvbc and Zvkg 1-4% more,
Karatsuba as fast as four products (`GOST_MGM_ZBC_SCHOOLBOOK`); LMUL 2 is
21% slower for Magma and from 2% slower to 13% faster for Kuznyechik
(clang), strided loads (`GOST_RVV_NO_SEGMENT`) 4-5% faster for Magma.

