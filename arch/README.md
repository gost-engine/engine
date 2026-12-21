# Architecture-specific code

The generic C code builds and works everywhere. Faster code for a
particular CPU lives in `arch/<arch>/`, is built only for that
architecture and is selected at run time by the features of the CPU,
the same way OpenSSL organizes its platform code
(`OPENSSL_ia32cap_P`/`OPENSSL_armcap_P`, `PROV_CIPHER_HW` tables).
It is off by default; on x86-64 `-DGOST_ENABLE_AVX2=ON
-DGOST_ENABLE_AVX512=ON` builds it (the CI jobs of
`.github/workflows/hw.yml` do).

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
