/*
 * CPU features of RISC-V (RV64) for gost_cpucap.c
 * This file is distributed under the same license as OpenSSL
 *
 *  - V (RVV 1.0): the V bit of AT_HWCAP, which the kernel sets only if it
 *    supports the vector state of the processes (Linux, FreeBSD).
 *  - The multi-letter extensions, Linux only: the riscv_hwprobe system
 *    call (Zba and Zbb since Linux 6.4, Zbc and the vector cryptography
 *    since 6.8), or the isa lines of /proc/cpuinfo, for older and vendor
 *    kernels (all the harts must have the extension). Zbc, Zba with Zbb,
 *    Zvbc, Zvkg with Zvkb (or Zvbb, which contains it); the vector ones
 *    only with V.
 */
#include "gost_cpucap.h"

#if defined(__linux__)
# include <stdint.h>
# include <stdio.h>
# include <string.h>
# include <sys/auxv.h>
# include <sys/syscall.h>
# include <unistd.h>
#elif defined(__FreeBSD__)
# include <sys/auxv.h>
#endif

/* single-letter extensions in AT_HWCAP */
#define GOST_RISCV_HWCAP_V (1UL << ('V' - 'A'))

#if defined(__linux__)
/* struct riscv_hwprobe of <asm/hwprobe.h>, which older systems lack */
struct gost_riscv_hwprobe {
    int64_t key;
    uint64_t value;
};
# define GOST_RISCV_NR_HWPROBE 258
# define GOST_RISCV_HWPROBE_KEY_IMA_EXT_0 4

/* the extensions used: their bits in RISCV_HWPROBE_KEY_IMA_EXT_0 */
static const struct {
    const char *name;
    uint64_t hwprobe;
} gost_riscv_exts[] = {
    { "zba", 1ULL << 3 },
    { "zbb", 1ULL << 4 },
    { "zbc", 1ULL << 7 },
    { "zvbb", 1ULL << 17 },
    { "zvbc", 1ULL << 18 },
    { "zvkb", 1ULL << 19 },
    { "zvkg", 1ULL << 20 },
};
# define GOST_RISCV_NEXTS (sizeof(gost_riscv_exts) / sizeof(gost_riscv_exts[0]))

static uint64_t gost_riscv_hwprobe_ext0(void)
{
    struct gost_riscv_hwprobe p;

    p.key = GOST_RISCV_HWPROBE_KEY_IMA_EXT_0;
    p.value = 0;
    /* all online CPUs; -1 (ENOSYS) before Linux 6.4, key -1 if unknown */
    if (syscall(GOST_RISCV_NR_HWPROBE, &p, 1, 0, NULL, 0) != 0
        || p.key != GOST_RISCV_HWPROBE_KEY_IMA_EXT_0)
        return 0;
    return p.value;
}

/*
 * The isa lines of /proc/cpuinfo ("isa : rv64imafdcv_zicbom_..._zbc_..."):
 * the bit i of the result is set if gost_riscv_exts[i] is in all of them
 */
static unsigned int gost_riscv_cpuinfo_exts(void)
{
    FILE *f = fopen("/proc/cpuinfo", "r");
    char line[2048];
    unsigned int all = 0;
    int lines = 0;
    size_t i;

    if (f == NULL)
        return 0;
    while (fgets(line, sizeof(line), f) != NULL) {
        char *p, *tok, *save = NULL;
        unsigned int found = 0;

        if (strncmp(line, "isa", 3) != 0 || (p = strchr(line, ':')) == NULL)
            continue;
        for (tok = strtok_r(p + 1, "_ \t\n", &save); tok != NULL;
             tok = strtok_r(NULL, "_ \t\n", &save)) {
            for (i = 0; i < GOST_RISCV_NEXTS; i++) {
                if (strcmp(tok, gost_riscv_exts[i].name) == 0)
                    found |= 1U << i;
            }
        }
        all = lines++ == 0 ? found : all & found;
    }
    fclose(f);
    return all;
}

/* the extension name: from riscv_hwprobe or /proc/cpuinfo */
static int gost_riscv_has(uint64_t probe, unsigned int cpuinfo,
                          const char *name)
{
    size_t i;

    for (i = 0; i < GOST_RISCV_NEXTS; i++) {
        if (strcmp(gost_riscv_exts[i].name, name) == 0)
            return (probe & gost_riscv_exts[i].hwprobe) != 0
                || (cpuinfo & (1U << i)) != 0;
    }
    return 0;
}
#endif

unsigned int gost_cpucap_riscv64(void)
{
    unsigned int cap = 0;

#if defined(__linux__)
    uint64_t probe = gost_riscv_hwprobe_ext0();
    unsigned int cpuinfo = gost_riscv_cpuinfo_exts();

    if ((getauxval(AT_HWCAP) & GOST_RISCV_HWCAP_V) != 0)
        cap |= GOST_CPUCAP_RISCV_V;
    if (gost_riscv_has(probe, cpuinfo, "zbc"))
        cap |= GOST_CPUCAP_RISCV_ZBC;
    if (gost_riscv_has(probe, cpuinfo, "zba")
        && gost_riscv_has(probe, cpuinfo, "zbb"))
        cap |= GOST_CPUCAP_RISCV_ZBB;
    if ((cap & GOST_CPUCAP_RISCV_V) != 0) {
        if (gost_riscv_has(probe, cpuinfo, "zvbc"))
            cap |= GOST_CPUCAP_RISCV_ZVBC;
        if (gost_riscv_has(probe, cpuinfo, "zvkg")
            && (gost_riscv_has(probe, cpuinfo, "zvkb")
                || gost_riscv_has(probe, cpuinfo, "zvbb")))
            cap |= GOST_CPUCAP_RISCV_ZVKG;
    }
#elif defined(__FreeBSD__)
    unsigned long hwcap = 0;

    if (elf_aux_info(AT_HWCAP, &hwcap, sizeof(hwcap)) == 0
        && (hwcap & GOST_RISCV_HWCAP_V) != 0)
        cap |= GOST_CPUCAP_RISCV_V;
#endif
    return cap;
}
