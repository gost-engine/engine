/**********************************************************************
 *                          gost89_hw.c                               *
 *         This file is distributed under the same license as OpenSSL *
 *                                                                    *
 *   Selects the architecture-specific GOST 28147-89 / Magma code     *
 **********************************************************************/
#include "gost89_hw.h"
#include "gost_cpucap.h"

/* The table for this CPU, chosen once (see gost_cpucap.h) */
static const GOST89_HW gost89_hw_unset = { 0 };
static const GOST89_HW *gost89_hw_selected = &gost89_hw_unset;

const GOST89_HW *gost89_hw(void)
{
    const GOST89_HW *hw =
        GOST_LOAD_RELAXED(const GOST89_HW *, &gost89_hw_selected);

    /* a reader that sees it before it is set chooses again */
    if (hw == &gost89_hw_unset) {
#if defined(GOST_HW_X86_64)
        hw = gost89_hw_x86_64();
#elif defined(GOST_HW_AARCH64)
        hw = gost89_hw_aarch64();
#elif defined(GOST_HW_RISCV64)
        hw = gost89_hw_riscv64();
#else
        hw = NULL;
#endif
        GOST_STORE_RELAXED(const GOST89_HW *, &gost89_hw_selected, hw);
    }
    return hw;
}
