/**********************************************************************
 *                          test_hw.c                                 *
 *         This file is distributed under the same license as OpenSSL *
 *                                                                    *
 *   Prints the implementations selected for this CPU (see            *
 *   arch/README.md). With GOST_TEST_HW_EXPECT set, fails unless the  *
 *   selection is exactly that, so a CI job for a CPU (or an emulated *
 *   one, or a GOST_CPUCAP mask) cannot fall back unnoticed.          *
 *   Then signs and verifies on every curve with the code selected,   *
 *   on x86-64 with a floating-point rounding mode and MXCSR flags    *
 *   the EC code must neither depend on nor change.                   *
 **********************************************************************/
#if defined(_MSC_VER) && !defined(GOST_NO_APPLINK)
# pragma warning(push, 3)
# include <openssl/applink.c>
# pragma warning(pop)
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "gost_cpucap.h"
#include "gost89_hw.h"
#include "gosthash_hw.h"
#include "gosthash2012_hw.h"
#include "gost_grasshopper_hw.h"
#include "gost_mgm_gf_hw.h"
#include "gost_ecp_hw.h"
#include "gost_lcl.h"
#include <openssl/ec.h>
#include <openssl/obj_mac.h>
#if defined(__x86_64__) || defined(_M_X64)
# include <xmmintrin.h>
/* rounding up, all exceptions masked, the precision flag set */
# define TEST_MXCSR (0x4000U | 0x1f80U | 0x20U)
#endif

#define NAME(p) ((p) != NULL ? (p)->name : "generic")

/* key generation, signing and verification on every curve */
static int test_curves(void)
{
    static const int nids[] = {
        NID_id_GostR3410_2001_CryptoPro_A_ParamSet,
        NID_id_GostR3410_2001_CryptoPro_B_ParamSet,
        NID_id_GostR3410_2001_CryptoPro_C_ParamSet,
        NID_id_GostR3410_2001_TestParamSet,
        NID_id_tc26_gost_3410_2012_256_paramSetA,
        NID_id_tc26_gost_3410_2012_512_paramSetA,
        NID_id_tc26_gost_3410_2012_512_paramSetB,
        NID_id_tc26_gost_3410_2012_512_paramSetC
    };
    unsigned char dgst[64];
    size_t i;
    int j, bad = 0;

    for (i = 0; i < sizeof(nids) / sizeof(nids[0]); i++) {
        EC_KEY *ec = EC_KEY_new();
        int len = 32, ok;

        if (ec == NULL || !fill_GOST_EC_params(ec, nids[i])
            || !gost_ec_keygen(NULL, ec)) {
            printf("FAIL: key generation, %s\n", OBJ_nid2sn(nids[i]));
            EC_KEY_free(ec);
            bad = 1;
            continue;
        }
        if (EC_GROUP_get_degree(EC_KEY_get0_group(ec)) > 256)
            len = 64;
        for (j = 0; j < 4; j++) {
            ECDSA_SIG *sig;

            memset(dgst, 0x5a + j, sizeof(dgst));
            sig = gost_ec_sign(NULL, dgst, len, ec);
            ok = sig != NULL && gost_ec_verify(dgst, len, sig, ec) == 1;
            dgst[0] ^= 1;
            ok = ok && gost_ec_verify(dgst, len, sig, ec) != 1;
            ECDSA_SIG_free(sig);
            if (!ok) {
                printf("FAIL: sign/verify, %s\n", OBJ_nid2sn(nids[i]));
                bad = 1;
                break;
            }
        }
        EC_KEY_free(ec);
    }
    return bad;
}

int main(void)
{
    char sel[256];
    const char *expect = getenv("GOST_TEST_HW_EXPECT");
    const char *ecp = gost_ecp_hw();

    snprintf(sel, sizeof(sel),
             "magma=%s kuznyechik=%s mgm=%s streebog=%s gost94=%s ec=%s",
             NAME(gost89_hw()), NAME(grasshopper_hw()), NAME(gost_mgm_gf_hw()),
             NAME(gosthash2012_hw()), NAME(gosthash_hw()),
             ecp != NULL ? ecp : "generic");
    printf("CPU features (gost_cpucap): %#x\n",
           gost_cpucap() & ~GOST_CPUCAP_INIT);
    printf("Selected: %s\n", sel);
    if (expect != NULL && *expect != '\0') {
        if (strcmp(expect, sel) != 0) {
            printf("FAIL: expected %s\n", expect);
            return 1;
        }
        printf("As expected\n");
    }
#if defined(TEST_MXCSR)
    {
        unsigned int saved = _mm_getcsr(), csr;
        int bad;

        _mm_setcsr(TEST_MXCSR);
        bad = test_curves();
        csr = _mm_getcsr();
        _mm_setcsr(saved);
        if (bad)
            return 1;
        if (csr != TEST_MXCSR) {
            printf("FAIL: MXCSR %#x after the EC code, was %#x\n", csr,
                   TEST_MXCSR);
            return 1;
        }
        printf("EC: sign and verify on all curves, MXCSR kept\n");
    }
#else
    if (test_curves())
        return 1;
    printf("EC: sign and verify on all curves\n");
#endif
    return 0;
}
