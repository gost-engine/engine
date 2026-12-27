/*
 * Selects the architecture-specific Kuznyechik code
 * This file is distributed under the same license as OpenSSL
 */
#include "gost_grasshopper_hw.h"
#include "gost_cpucap.h"

// the table for this CPU, chosen once (see gost_cpucap.h)
static const GRASSHOPPER_HW grasshopper_hw_unset = {0};
static const GRASSHOPPER_HW* grasshopper_hw_selected = &grasshopper_hw_unset;

const GRASSHOPPER_HW* grasshopper_hw(void) {
    const GRASSHOPPER_HW *hw =
        GOST_LOAD_RELAXED(const GRASSHOPPER_HW *, &grasshopper_hw_selected);

    // a reader that sees it before it is set chooses again
    if (hw == &grasshopper_hw_unset) {
#if defined(GOST_HW_X86_64)
        hw = grasshopper_hw_x86_64();
#elif defined(GOST_HW_AARCH64)
        hw = grasshopper_hw_aarch64();
#elif defined(GOST_HW_RISCV64)
        hw = grasshopper_hw_riscv64();
#else
        hw = NULL;
#endif
        GOST_STORE_RELAXED(const GRASSHOPPER_HW *, &grasshopper_hw_selected,
                           hw);
    }
    return hw;
}
