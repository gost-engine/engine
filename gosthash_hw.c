/**********************************************************************
 *                          gosthash_hw.c                             *
 *         This file is distributed under the same license as OpenSSL *
 *                                                                    *
 *   Selects the architecture-specific GOST R 34.11-94 code           *
 **********************************************************************/
#include "gosthash_hw.h"
#include "gost_cpucap.h"

/* The table for this CPU, chosen once (see gost_cpucap.h) */
static const GOSTHASH_HW gosthash_hw_unset = { 0 };
static const GOSTHASH_HW *gosthash_hw_selected = &gosthash_hw_unset;

const GOSTHASH_HW *gosthash_hw(void)
{
    const GOSTHASH_HW *hw =
        GOST_LOAD_RELAXED(const GOSTHASH_HW *, &gosthash_hw_selected);

    /* a reader that sees it before it is set chooses again */
    if (hw == &gosthash_hw_unset) {
#if defined(GOST_HW_X86_64)
        hw = gosthash_hw_x86_64();
#else
        hw = NULL;
#endif
        GOST_STORE_RELAXED(const GOSTHASH_HW *, &gosthash_hw_selected, hw);
    }
    return hw;
}
