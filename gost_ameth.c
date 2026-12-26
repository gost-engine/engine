/**********************************************************************
 *                          gost_ameth.c                              *
 *             Copyright (c) 2005-2006 Cryptocom LTD                  *
 *         This file is distributed under the same license as OpenSSL *
 *                                                                    *
 *       Implementation of RFC 4490/4491 ASN1 method                  *
 *       for OpenSSL                                                  *
 *          Requires OpenSSL 0.9.9 for compilation                    *
 **********************************************************************/
#include <string.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/engine.h>
#include <openssl/evp.h>
#include <openssl/asn1.h>
#ifndef OPENSSL_NO_CMS
# include <openssl/cms.h>
#endif
#include "gost_ameth.h"
#include "gost_lcl.h"
#include "e_gost_err.h"

#define PK_WRAP_PARAM "LEGACY_PK_WRAP"

/*
 * Pack bignum into byte buffer of given size, filling all leading bytes by
 * zeros
 */
int store_bignum(const BIGNUM *bn, unsigned char *buf, int len)
{
    int bytes;

    /* a key without its private part */
    if (bn == NULL)
        return 0;
    bytes = BN_num_bytes(bn);
    if (bytes > len)
        return 0;
    memset(buf, 0, len);
    BN_bn2bin(bn, buf + len - bytes);
    return 1;
}

static int internal_pkey_bits(int key_type)
{
    switch (key_type) {
    case NID_id_GostR3410_2001:
    case NID_id_GostR3410_2001DH:
    case NID_id_GostR3410_2012_256:
        return 256;
    case NID_id_GostR3410_2012_512:
        return 512;
    }

    return -1;
}

int pkey_bits_gost(const EVP_PKEY *pk)
{
    int key_type = (pk == NULL) ? NID_undef : EVP_PKEY_base_id(pk);

    return internal_pkey_bits(key_type);
}

static ASN1_STRING *internal_encode_algor_params(EC_KEY *key_ptr,
                                                 int key_type)
{
    ASN1_STRING *params = ASN1_STRING_type_new(V_ASN1_SEQUENCE);
    GOST_KEY_PARAMS *gkp = GOST_KEY_PARAMS_new();
    int pkey_param_nid = NID_undef;
    int result = 0;

    if (!key_ptr)
        goto err;
    if (!params || !gkp) {
        GOSTerr(GOST_F_ENCODE_GOST_ALGOR_PARAMS, ERR_R_MALLOC_FAILURE);
        goto err;
    }
    switch (key_type) {
    case NID_id_GostR3410_2012_256:
        pkey_param_nid = EC_GROUP_get_curve_name(EC_KEY_get0_group(key_ptr));
	switch (pkey_param_nid) {
	    case NID_id_GostR3410_2001_TestParamSet:
	    case NID_id_GostR3410_2001_CryptoPro_A_ParamSet:
	    case NID_id_GostR3410_2001_CryptoPro_B_ParamSet:
	    case NID_id_GostR3410_2001_CryptoPro_C_ParamSet:
	    case NID_id_GostR3410_2001_CryptoPro_XchA_ParamSet:
	    case NID_id_GostR3410_2001_CryptoPro_XchB_ParamSet:
		gkp->hash_params = OBJ_nid2obj(NID_id_GostR3411_2012_256);
	}
        break;
    case NID_id_GostR3410_2012_512:
        pkey_param_nid = EC_GROUP_get_curve_name(EC_KEY_get0_group(key_ptr));
	switch (pkey_param_nid) {
	    case NID_id_tc26_gost_3410_2012_512_paramSetTest:
	    case NID_id_tc26_gost_3410_2012_512_paramSetA:
	    case NID_id_tc26_gost_3410_2012_512_paramSetB:
		gkp->hash_params = OBJ_nid2obj(NID_id_GostR3411_2012_512);
	}
        break;
    case NID_id_GostR3410_2001:
    case NID_id_GostR3410_2001DH:
        pkey_param_nid = EC_GROUP_get_curve_name(EC_KEY_get0_group(key_ptr));
        gkp->hash_params = OBJ_nid2obj(NID_id_GostR3411_94_CryptoProParamSet);
        break;
    }

    if (pkey_param_nid == NID_undef) {
        GOSTerr(GOST_F_ENCODE_GOST_ALGOR_PARAMS, GOST_R_INVALID_PARAMSET);
        goto err;
    }

    gkp->key_params = OBJ_nid2obj(pkey_param_nid);
    /*
     * gkp->cipher_params = OBJ_nid2obj(cipher_param_nid);
     */
    uint8_t* out_param = NULL;
    int param_length = i2d_GOST_KEY_PARAMS(gkp, &out_param);
    if (param_length <= 0) {
        GOSTerr(GOST_F_ENCODE_GOST_ALGOR_PARAMS, ERR_R_MALLOC_FAILURE);
        goto err;
    }
    ASN1_STRING_set0(params, out_param, param_length);
    result = 1;
 err:
    if (gkp)
        GOST_KEY_PARAMS_free(gkp);
    if (result == 0) {          /* if error */
        if (params)
            ASN1_STRING_free(params);
        return NULL;
    }
    return params;
}

static ASN1_STRING *encode_gost_algor_params(const EVP_PKEY *key)
{
    EC_KEY *ec = EVP_PKEY_get0((EVP_PKEY *)key);
    int key_type = (key == NULL) ? NID_undef : EVP_PKEY_base_id(key);

    if (!ec)
        return 0;
    return internal_encode_algor_params(ec, key_type);
}

static int internal_is_gost_pkey_nid(int pkey_nid)
{
    switch (pkey_nid) {
    case NID_id_GostR3410_2012_256:
    case NID_id_GostR3410_2012_512:
    case NID_id_GostR3410_2001:
    case NID_id_GostR3410_2001DH:
        return 1;
    }
    return 0;
}

/*
 * Parses GOST algorithm parameters from X509_ALGOR and modifies pkey setting
 * NID and parameters
 */
static int decode_gost_algor_params(EC_KEY *ec, int *key_type,
                                    const X509_ALGOR *palg)
{
    const ASN1_OBJECT *palg_obj = NULL;
    int ptype = V_ASN1_UNDEF;
    int pkey_nid = NID_undef, param_nid = NID_undef;
    ASN1_STRING *pval = NULL;
    const unsigned char *p;
    GOST_KEY_PARAMS *gkp = NULL;

    if (!ec || !palg || !key_type)
        return 0;
    X509_ALGOR_get0(&palg_obj, &ptype, (const void **)&pval, palg);
    if (ptype != V_ASN1_SEQUENCE) {
        GOSTerr(GOST_F_DECODE_GOST_ALGOR_PARAMS,
                GOST_R_BAD_KEY_PARAMETERS_FORMAT);
        return 0;
    }
    p = ASN1_STRING_get0_data(pval);
    pkey_nid = OBJ_obj2nid(palg_obj);
    if (!internal_is_gost_pkey_nid(pkey_nid))
        return 0;
    *key_type = pkey_nid;
    gkp = d2i_GOST_KEY_PARAMS(NULL, &p, ASN1_STRING_length(pval));
    if (!gkp) {
        GOSTerr(GOST_F_DECODE_GOST_ALGOR_PARAMS,
                GOST_R_BAD_PKEY_PARAMETERS_FORMAT);
        return 0;
    }
    param_nid = OBJ_obj2nid(gkp->key_params);
    GOST_KEY_PARAMS_free(gkp);

    return fill_GOST_EC_params(ec, param_nid);
}

static int gost_set_priv_key(EC_KEY *ec, BIGNUM *priv, int key_type)
{
    switch (key_type) {
    case NID_id_GostR3410_2012_512:
    case NID_id_GostR3410_2012_256:
    case NID_id_GostR3410_2001:
    case NID_id_GostR3410_2001DH:
        {
            if (!EC_KEY_set_private_key(ec, priv))
                return 0;
            if (!gost_ec_compute_public(ec))
                return 0;
            if (!EC_KEY_check_key(ec))
                return 0;
            break;
        }
    default:
        return 0;
    }
    return 1;
}

BIGNUM *gost_get0_priv_key(const EVP_PKEY *pkey)
{
    switch (EVP_PKEY_base_id(pkey)) {
    case NID_id_GostR3410_2012_512:
    case NID_id_GostR3410_2012_256:
    case NID_id_GostR3410_2001:
    case NID_id_GostR3410_2001DH:
        {
            EC_KEY *ec = EVP_PKEY_get0((EVP_PKEY *)pkey);
            if (ec)
                return (BIGNUM *)EC_KEY_get0_private_key(ec);
            break;
        }
    }
    return NULL;
}

/*
 * GOST CMS processing functions
 */
/* FIXME reaarange declarations */
int pub_decode_gost_ec(EVP_PKEY *pk, const X509_PUBKEY *pub);

/*
 * The key agreement of RFC 4490 5.2: id-GostR3410-2001-CryptoPro-ESDH with
 * the key wrap as its parameter (KeyWrapAlgorithm), an 8-byte UKM, and the
 * KEK from VKO GOST R 34.10-2001 with GOST R 34.11-94. Gives the key wrap
 * cipher and its parameters, or NULL for another algorithm.
 */
static const EVP_CIPHER *gost_cms_kari_rfc4490(const X509_ALGOR *alg,
                                               X509_ALGOR **wrap)
{
	ASN1_OBJECT *esdh = OBJ_txt2obj(OID_gost2001_cryptopro_esdh, 1);
	const EVP_CIPHER *cipher = NULL;
	int nid;

	*wrap = NULL;
	if (esdh == NULL || OBJ_cmp(alg->algorithm, esdh) != 0
	    || alg->parameter == NULL
	    || alg->parameter->type != V_ASN1_SEQUENCE)
		goto end;
	*wrap = ASN1_TYPE_unpack_sequence(ASN1_ITEM_rptr(X509_ALGOR),
	                                  alg->parameter);
	if (*wrap == NULL)
		goto end;
	nid = OBJ_obj2nid((*wrap)->algorithm);
	if (nid != NID_undef && (nid == GOST_cipher_nid(&gost89_none_keywrap_cipher)
	        || nid == GOST_cipher_nid(&gost89_cryptopro_keywrap_cipher)))
		cipher = EVP_get_cipherbynid(nid);
	if (cipher == NULL) {
		X509_ALGOR_free(*wrap);
		*wrap = NULL;
	}
 end:
	ASN1_OBJECT_free(esdh);
	return cipher;
}

static int gost_cms_set_kari_shared_info(EVP_PKEY_CTX *pctx, CMS_RecipientInfo *ri)
{
	int ret = 0;
	X509_ALGOR *alg;
	ASN1_OCTET_STRING *ukm;

	/* Deal with originator */
	X509_ALGOR *pubalg = NULL;
	ASN1_BIT_STRING *pubkey = NULL;

	EVP_PKEY *peer_key = NULL;
	X509_PUBKEY *tmp   = NULL;

	int nid;
	unsigned char shared_key[64];
	size_t shared_key_size = 64;
	const EVP_CIPHER *cipher = NULL;
	X509_ALGOR *wrap = NULL;	/* RFC 4490: the key wrap */
	int ukm_len = 32, iv_offset = 24;
	EVP_CIPHER_CTX *kari_ctx = CMS_RecipientInfo_kari_get0_ctx(ri);

	if (CMS_RecipientInfo_kari_get0_alg(ri, &alg, &ukm) == 0)
		goto err;

	if (CMS_RecipientInfo_kari_get0_orig_id(ri, &pubalg, &pubkey, NULL, NULL, NULL) == 0)
		  goto err;

	nid = OBJ_obj2nid(alg->algorithm);
	if (alg->parameter == NULL || alg->parameter->type != V_ASN1_SEQUENCE)
		  goto err;

	switch (nid) {
		case NID_kuznyechik_kexp15:
		case NID_magma_kexp15:
			cipher = EVP_get_cipherbynid(nid);
			break;
		default:
			/* the UKM is the IV of the key wrap */
			cipher = gost_cms_kari_rfc4490(alg, &wrap);
			ukm_len = 8;
			iv_offset = 0;
			break;
	}

	if (cipher == NULL) {
			GOSTerr(GOST_F_GOST_CMS_SET_KARI_SHARED_INFO, GOST_R_CIPHER_NOT_FOUND);
		  goto err;
  }

	/*
	 * It is optional in CMS, but needed here. R 1323565.1.025: 32 bytes,
	 * the IV of the key wrap starts at the byte 24; RFC 4490: 8 bytes
	 */
	if (ukm == NULL || ASN1_STRING_length(ukm) != ukm_len) {
		GOSTerr(GOST_F_GOST_CMS_SET_KARI_SHARED_INFO, GOST_R_UKM_NOT_SET);
		goto err;
	}

	if (EVP_PKEY_CTX_ctrl(pctx, -1, -1, EVP_PKEY_CTRL_SET_IV,
		ASN1_STRING_length(ukm), (void *)ASN1_STRING_get0_data(ukm)) <= 0)
			goto err;

	if (pubkey != NULL && pubalg != NULL) {
		const ASN1_OBJECT *paobj = NULL;
		int ptype = 0;
		const void *param = NULL;
		ASN1_OBJECT *aobj = NULL;
		void *pval = NULL;
		unsigned char *penc = NULL;
		int penclen = ASN1_STRING_length(pubkey);

		peer_key = EVP_PKEY_new();
		tmp = X509_PUBKEY_new();

		if ((peer_key == NULL) || (tmp == NULL)) {
			GOSTerr(GOST_F_GOST_CMS_SET_KARI_SHARED_INFO, ERR_R_MALLOC_FAILURE);
			goto err;
		}

		X509_ALGOR_get0(&paobj, &ptype, &param, pubalg);

		/*
		 * tmp gets copies: X509_PUBKEY_set0_param() takes what it is
		 * given, and the originator key belongs to the CMS structure
		 */
		aobj = OBJ_dup(paobj);
		if (ptype == V_ASN1_SEQUENCE)
			pval = ASN1_STRING_dup(param);
		else if (ptype == V_ASN1_OBJECT)
			pval = OBJ_dup(param);
		else if (ptype != V_ASN1_UNDEF && ptype != V_ASN1_NULL)
			ptype = -1;
		if (penclen > 0)
			penc = OPENSSL_memdup(ASN1_STRING_get0_data(pubkey), penclen);
		if (aobj == NULL || ptype == -1 || (param != NULL && pval == NULL)
			|| penc == NULL
			|| X509_PUBKEY_set0_param(tmp, aobj, ptype, pval,
			                          penc, penclen) == 0) {
				ASN1_OBJECT_free(aobj);
				if (ptype == V_ASN1_SEQUENCE)
					ASN1_STRING_free(pval);
				else if (ptype == V_ASN1_OBJECT)
					ASN1_OBJECT_free(pval);
				OPENSSL_free(penc);
				GOSTerr(GOST_F_GOST_CMS_SET_KARI_SHARED_INFO, GOST_R_PUBLIC_KEY_UNDEFINED);
				goto err;
		}

		if (pub_decode_gost_ec(peer_key, tmp) <= 0) {
				GOSTerr(GOST_F_GOST_CMS_SET_KARI_SHARED_INFO, GOST_R_ERROR_DECODING_PUBLIC_KEY);
				goto err;
		}

		if (EVP_PKEY_derive_set_peer(pctx, peer_key) <= 0) {
				GOSTerr(GOST_F_GOST_CMS_SET_KARI_SHARED_INFO, GOST_R_ERROR_SETTING_PEER_KEY);
				goto err;
		}
	}

	if (EVP_PKEY_derive(pctx, shared_key, &shared_key_size) <= 0) {
		GOSTerr(GOST_F_GOST_CMS_SET_KARI_SHARED_INFO, GOST_R_ERROR_COMPUTING_SHARED_KEY);
		goto err;
	}

	EVP_CIPHER_CTX_set_flags(kari_ctx, EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);
	/* RFC 4490: the S-box from Gost28147-89-KeyWrapParameters */
	if (wrap != NULL
	    && (EVP_DecryptInit_ex(kari_ctx, cipher, NULL, NULL, NULL) == 0
	        || EVP_CIPHER_asn1_to_param(kari_ctx, wrap->parameter) <= 0))
		goto err;
	if (EVP_DecryptInit_ex(kari_ctx, wrap != NULL ? NULL : cipher, NULL,
		shared_key, ASN1_STRING_get0_data(ukm) + iv_offset) == 0)
			goto err;

	ret = 1;
err:
	EVP_PKEY_free(peer_key);
	X509_PUBKEY_free(tmp);
	X509_ALGOR_free(wrap);
	OPENSSL_cleanse(shared_key, sizeof(shared_key));

	return ret;
}

static int gost_cms_set_ktri_shared_info(EVP_PKEY_CTX *pctx, CMS_RecipientInfo *ri)
{
	X509_ALGOR *alg;
	struct gost_pmeth_data *gctx = EVP_PKEY_CTX_get_data(pctx);

	CMS_RecipientInfo_ktri_get0_algs(ri, NULL, NULL, &alg);

	switch (OBJ_obj2nid(alg->algorithm)) {
		case NID_kuznyechik_kexp15:
			gctx->cipher_nid = NID_kuznyechik_ctr;
			break;

		case NID_magma_kexp15:
			gctx->cipher_nid = NID_magma_ctr;
			break;

		case NID_id_GostR3410_2001:
		case NID_id_GostR3410_2001DH:
		case NID_id_GostR3410_2012_256:
		case NID_id_GostR3410_2012_512:
			gctx->cipher_nid = NID_id_Gost28147_89;
			break;

		default:
			GOSTerr(GOST_F_GOST_CMS_SET_KTRI_SHARED_INFO, GOST_R_UNSUPPORTED_RECIPIENT_INFO);
			return 0;
	}

	return 1;
}

static int gost_cms_set_shared_info(EVP_PKEY_CTX *pctx, CMS_RecipientInfo *ri)
{
	switch(CMS_RecipientInfo_type(ri)) {
		case CMS_RECIPINFO_AGREE:
			return gost_cms_set_kari_shared_info(pctx, ri);
		break;
		case CMS_RECIPINFO_TRANS:
			return gost_cms_set_ktri_shared_info(pctx, ri);
		break;
	}

	GOSTerr(GOST_F_GOST_CMS_SET_SHARED_INFO, GOST_R_UNSUPPORTED_RECIPIENT_INFO);
	return 0;
}

static ASN1_STRING *gost_encode_cms_params(int ka_nid)
{
	ASN1_STRING *ret = NULL;
	ASN1_STRING *params = ASN1_STRING_type_new(V_ASN1_SEQUENCE);

	/* It's a hack. We have only one OID here, so we can use
	 * GOST_KEY_PARAMS which is a sequence of 3 OIDs,
	 * the 1st one is mandatory and the rest are optional */
	GOST_KEY_PARAMS *gkp = GOST_KEY_PARAMS_new();

	if (params == NULL || gkp == NULL) {
		  GOSTerr(GOST_F_GOST_ENCODE_CMS_PARAMS, ERR_R_MALLOC_FAILURE);
			goto end;
	}

	gkp->key_params = OBJ_nid2obj(ka_nid);

	uint8_t* out_param = NULL;
	int param_length = i2d_GOST_KEY_PARAMS(gkp, &out_param);
	if (param_length < 0) {
		  GOSTerr(GOST_F_GOST_ENCODE_CMS_PARAMS, ERR_R_MALLOC_FAILURE);
			goto end;
	}
	ASN1_STRING_set0(params, out_param, param_length);

	ret = params;

end:
	GOST_KEY_PARAMS_free(gkp);

	if (ret == NULL)
		ASN1_STRING_free(params);

	return ret;
}

int gost_set_raw_pub_key(EVP_PKEY *pk, const unsigned char *pub, size_t len)
{
    int ret = 0;
    BIGNUM *X = NULL;
    BIGNUM *Y = NULL;
    EC_POINT *pub_key = NULL;
    EC_KEY *ec;
    const EC_GROUP *group;
    const BIGNUM *order;
    int half;

    if (pub == NULL || len == 0) {
        return 0;
    }

    if ((ec = EVP_PKEY_get0(pk)) == NULL
        || (group = EC_KEY_get0_group(ec)) == NULL
        || (order = EC_GROUP_get0_order(group)) == NULL) {
        return 0;
    }

    if (len != (size_t)(2 * BN_num_bytes(order))) {
        GOSTerr(GOST_F_GOST_SET_RAW_PUB_KEY, GOST_R_ERROR_DECODING_PUBLIC_KEY);
        return 0;
    }

    half = len / 2;
    if ((X = BN_lebin2bn(pub, half, NULL)) == NULL
        || (Y = BN_lebin2bn(pub + half, half, NULL)) == NULL
        || (pub_key = EC_POINT_new(group)) == NULL) {
            goto end;
    }

    if (EC_POINT_set_affine_coordinates(group, pub_key, X, Y, NULL) != 1) {
        goto end;
    }

    if (!gost_ec_pub_key_subgroup_check(group, pub_key)) {
        GOSTerr(GOST_F_GOST_SET_RAW_PUB_KEY, GOST_R_PUBLIC_KEY_NOT_IN_SUBGROUP);
        goto end;
    }

    if (EC_KEY_set_public_key(ec, pub_key) != 1) {
        goto end;
    }

    ret = 1;
end:
    EC_POINT_free(pub_key);
    BN_free(Y);
    BN_free(X);
    return ret;
}

int gost_get_raw_priv_key(const EVP_PKEY *pk, unsigned char *priv, size_t *len)
{
    const EC_KEY *ec;
    const EC_GROUP *group;
    const BIGNUM *order;
    const BIGNUM *priv_key;
    int half;

    if (len == NULL) {
        return 0;
    }

    if ((ec = EVP_PKEY_get0(pk)) == NULL
        || (group = EC_KEY_get0_group(ec)) == NULL
        || (order = EC_GROUP_get0_order(group)) == NULL
        || (priv_key = EC_KEY_get0_private_key(ec)) == NULL) {
        return 0;
    }

    half = BN_num_bytes(order);
    if (priv == NULL) {
        *len = half;
        return 1;
    }

    if (BN_bn2lebinpad(priv_key, priv, half) != half) {
        return 0;
    }

    return 1;
}

int gost_get_raw_pub_key(const EVP_PKEY *pk, unsigned char *pub, size_t *len)
{
    int ret = 0;
    BIGNUM *X = NULL;
    BIGNUM *Y = NULL;
    const EC_KEY *ec;
    const EC_GROUP *group;
    const BIGNUM *order;
    const EC_POINT *pub_key;
    int half;

    if (len == NULL) {
        return 0;
    }

    if ((ec = EVP_PKEY_get0(pk)) == NULL
        || (group = EC_KEY_get0_group(ec)) == NULL
        || (order = EC_GROUP_get0_order(group)) == NULL
        || (pub_key = EC_KEY_get0_public_key(ec)) == NULL) {
        return 0;
    }

    half = BN_num_bytes(order);
    if (pub == NULL) {
        *len = 2 * half;
        return 1;
    }

    if (*len < 2 * half) {
        return 0;
    }

    if ((X = BN_new()) == NULL
        || (Y = BN_new()) == NULL) {
        goto end;
    }

    if (EC_POINT_get_affine_coordinates(group, pub_key, X, Y, NULL) != 1) {
        goto end;
    }

    if (BN_bn2lebinpad(X, pub, half) != half
        || BN_bn2lebinpad(Y, pub + half, half) != half) {
        goto end;
    }

    ret = 1;
 end:
    BN_free(Y);
    BN_free(X);
    return ret;
}

/*
 * Control function
 */
int pkey_ctrl_gost(EVP_PKEY *pkey, int op, long arg1, void *arg2)
{
    int nid = EVP_PKEY_base_id(pkey), md_nid = NID_undef;
    X509_ALGOR *alg1 = NULL, *alg2 = NULL;

    switch (nid) {
    case NID_id_GostR3410_2012_512:
        md_nid = NID_id_GostR3411_2012_512;
        break;
    case NID_id_GostR3410_2012_256:
        md_nid = NID_id_GostR3411_2012_256;
        break;
    case NID_id_GostR3410_2001:
    case NID_id_GostR3410_2001DH:
    case NID_id_GostR3410_94:
        md_nid = NID_id_GostR3411_94;
        break;
    default:
        return -1;
    }

    switch (op) {
    case ASN1_PKEY_CTRL_PKCS7_SIGN:
        if (arg1 == 0) {
            PKCS7_SIGNER_INFO_get0_algs((PKCS7_SIGNER_INFO *)arg2, NULL,
                                        &alg1, &alg2);
            X509_ALGOR_set0(alg1, OBJ_nid2obj(md_nid), V_ASN1_NULL, 0);
            X509_ALGOR_set0(alg2, OBJ_nid2obj(nid), V_ASN1_NULL, 0);
        }
        return 1;
#ifndef OPENSSL_NO_CMS
    case ASN1_PKEY_CTRL_CMS_SIGN:
        if (arg1 == 0) {
            CMS_SignerInfo_get0_algs((CMS_SignerInfo *)arg2, NULL, NULL,
                                     &alg1, &alg2);
            X509_ALGOR_set0(alg1, OBJ_nid2obj(md_nid), V_ASN1_NULL, 0);
            X509_ALGOR_set0(alg2, OBJ_nid2obj(nid), V_ASN1_NULL, 0);
        }
        return 1;
#endif
    case ASN1_PKEY_CTRL_PKCS7_ENCRYPT:
        if (arg1 == 0) { /* Encryption */
            ASN1_STRING *params = encode_gost_algor_params(pkey);
            if (!params) {
                return -1;
            }
            PKCS7_RECIP_INFO_get0_alg((PKCS7_RECIP_INFO *)arg2, &alg1);
            X509_ALGOR_set0(alg1, OBJ_nid2obj(EVP_PKEY_id(pkey)),
                            V_ASN1_SEQUENCE, params);
				}
        return 1;
#ifndef OPENSSL_NO_CMS
    case ASN1_PKEY_CTRL_CMS_ENVELOPE:
        if (arg1 == 0) {
          EVP_PKEY_CTX *pctx;
          CMS_RecipientInfo *ri = arg2;

          struct gost_pmeth_data *gctx = NULL;
          ASN1_STRING *params = NULL;

          pctx = CMS_RecipientInfo_get0_pkey_ctx(ri);
          if (!pctx)
            return 0;

          gctx = EVP_PKEY_CTX_get_data(pctx);

          switch (gctx->cipher_nid) {
            case NID_magma_ctr:
            case NID_kuznyechik_ctr:
              {
                int ka_nid;

                nid = (gctx->cipher_nid == NID_magma_ctr) ? NID_magma_kexp15 :
                  NID_kuznyechik_kexp15;

                ka_nid = (EVP_PKEY_base_id(pkey) == NID_id_GostR3410_2012_256) ?
                  NID_id_tc26_agreement_gost_3410_2012_256 : NID_id_tc26_agreement_gost_3410_2012_512;

                params = gost_encode_cms_params(ka_nid);
              }
              break;
            default:
                params = encode_gost_algor_params(pkey);
              break;
          }

          if (params == NULL)
              return -1;

          CMS_RecipientInfo_ktri_get0_algs((CMS_RecipientInfo *)arg2, NULL,
              NULL, &alg1);
          X509_ALGOR_set0(alg1, OBJ_nid2obj(nid), V_ASN1_SEQUENCE, params);
        } else {
          EVP_PKEY_CTX *pctx;
          CMS_RecipientInfo *ri = arg2;
          pctx = CMS_RecipientInfo_get0_pkey_ctx(ri);
          if (!pctx)
              return 0;
          return gost_cms_set_shared_info(pctx, ri);
        }
        return 1;
#ifdef ASN1_PKEY_CTRL_CMS_RI_TYPE
  case ASN1_PKEY_CTRL_CMS_RI_TYPE:
        *(int *)arg2 = CMS_RECIPINFO_TRANS;
        return 1;
	case ASN1_PKEY_CTRL_CMS_IS_RI_TYPE_SUPPORTED:
			if (arg1 == CMS_RECIPINFO_AGREE || arg1 == CMS_RECIPINFO_TRANS) {
          *(int *)arg2 = 1;
				  return 1;
      }
			else
				  return 0;
			break;
#endif
#endif
    case ASN1_PKEY_CTRL_DEFAULT_MD_NID:
        *(int *)arg2 = md_nid;
        return 2;
    case ASN1_PKEY_CTRL_GET1_TLS_ENCPT:
    {
        unsigned char **dup = (unsigned char **)arg2;
        unsigned char *buf = NULL;
        size_t len;

        if (dup == NULL
            || gost_get_raw_pub_key(pkey, NULL, &len) != 1
            || (buf = OPENSSL_malloc(len)) == NULL
            || gost_get_raw_pub_key(pkey, buf, &len) != 1) {
            if (buf)
                OPENSSL_free(buf);
            return 0;
        }

        *dup = buf;
        return len;
    }
    case ASN1_PKEY_CTRL_SET1_TLS_ENCPT:
        return gost_set_raw_pub_key(pkey, (const unsigned char *)arg2, arg1);
    }

    return -2;
}

/* --------------------- free functions * ------------------------------*/
void pkey_free_gost_ec(EVP_PKEY *key)
{
    EC_KEY_free((EC_KEY *)EVP_PKEY_get0(key));
}

/* ------------------ private key functions  -----------------------------*/
/* A little-endian secret number, BN_lebin2bn() does not free |bn| on an error */
static BIGNUM *secret_lebin2bn(const unsigned char *buf, int len)
{
    BIGNUM *bn = BN_secure_new();

    if (bn != NULL && BN_lebin2bn(buf, len, bn) == NULL) {
        BN_clear_free(bn);
        bn = NULL;
    }
    return bn;
}

static BIGNUM *internal_unmask_priv_key(const EC_KEY *key_ptr,
                                        const unsigned char *buf, int len, int num_masks)
{
    BIGNUM *pknum_masked = NULL, *q = NULL;
    const EC_GROUP *group = (key_ptr) ? EC_KEY_get0_group(key_ptr) : NULL;

    pknum_masked = secret_lebin2bn(buf, len);
    if (!pknum_masked)
        return NULL;

    if (num_masks > 0) {
        /*
         * XXX Remove sign by gost94
         */
        const unsigned char *p = buf + num_masks * len;

        q = BN_new();
        if (!q || !group || EC_GROUP_get_order(group, q, NULL) <= 0) {
            BN_clear_free(pknum_masked);
            pknum_masked = NULL;
            goto end;
        }

        for (; p != buf; p -= len) {
            BIGNUM *mask = secret_lebin2bn(p, len);
            BN_CTX *ctx = BN_CTX_secure_new();
            int ok = mask != NULL && ctx != NULL
                && BN_mod_mul(pknum_masked, pknum_masked, mask, q, ctx);

            BN_CTX_free(ctx);
            BN_clear_free(mask);
            if (!ok) {
                BN_clear_free(pknum_masked);
                pknum_masked = NULL;
                goto end;
            }
        }
    }

 end:
    if (q)
        BN_free(q);
    return pknum_masked;
}

int internal_priv_decode(EC_KEY *ec, int *key_type,
                         const PKCS8_PRIV_KEY_INFO *p8inf)
{
    const unsigned char *pkey_buf = NULL, *p = NULL;
    int priv_len = 0;
    BIGNUM *pk_num = NULL;
    int ret = 0;
    const X509_ALGOR *palg = NULL;
    const ASN1_OBJECT *palg_obj = NULL;
    ASN1_INTEGER *priv_key = NULL;
    int expected_key_len;

    if (!key_type || !ec)
        return 0;
    if (!PKCS8_pkey_get0(&palg_obj, &pkey_buf, &priv_len, &palg, p8inf))
        return 0;
    p = pkey_buf;
    if (!decode_gost_algor_params(ec, key_type, palg))
        return 0;
    expected_key_len = internal_pkey_bits(*key_type) > 0 ? internal_pkey_bits(*key_type) / 8 : 0;
    if (expected_key_len == 0) {
        GOSTerr(GOST_F_PRIV_DECODE_GOST, EVP_R_DECODE_ERROR);
        return 0;
    }

    /* Zero is a multiple of the length too: there would be no key to read */
    if (priv_len <= 0) {
        GOSTerr(GOST_F_PRIV_DECODE_GOST, EVP_R_DECODE_ERROR);
        return 0;
    }

    if (priv_len % expected_key_len == 0) {
        /* Key is not wrapped but masked */
        pk_num = internal_unmask_priv_key(ec, pkey_buf, expected_key_len,
                                          priv_len / expected_key_len - 1);
    } else if (V_ASN1_OCTET_STRING == *p) {
        /* New format - Little endian octet string */
        ASN1_OCTET_STRING *s = d2i_ASN1_OCTET_STRING(NULL, &p, priv_len);
        if (!s) {
            GOSTerr(GOST_F_PRIV_DECODE_GOST, EVP_R_DECODE_ERROR);
            return 0;
        }
        const int s_length = ASN1_STRING_length(s);
        if ((s_length != 32) && (s_length != 64)) {
            ASN1_STRING_free(s);
            GOSTerr(GOST_F_PRIV_DECODE_GOST, EVP_R_DECODE_ERROR);
            return 0;
        }
        pk_num = BN_lebin2bn(ASN1_STRING_get0_data(s), s_length, BN_secure_new());
        ASN1_STRING_free(s);
    } else if (V_ASN1_INTEGER == *p) {
        priv_key = d2i_ASN1_INTEGER(NULL, &p, priv_len);
        if (!priv_key) {
            GOSTerr(GOST_F_PRIV_DECODE_GOST, EVP_R_DECODE_ERROR);
            return 0;
        }
        pk_num = ASN1_INTEGER_to_BN(priv_key, BN_secure_new());
        ASN1_INTEGER_free(priv_key);
    } else if ((V_ASN1_SEQUENCE | V_ASN1_CONSTRUCTED) == *p) {
        MASKED_GOST_KEY *mgk = d2i_MASKED_GOST_KEY(NULL, &p, priv_len);

        if (!mgk) {
            GOSTerr(GOST_F_PRIV_DECODE_GOST, EVP_R_DECODE_ERROR);
            return 0;
        }

        priv_len = ASN1_STRING_length(mgk->masked_priv_key);
        if (priv_len <= 0 || priv_len % expected_key_len) {
            MASKED_GOST_KEY_free(mgk);
            GOSTerr(GOST_F_PRIV_DECODE_GOST, EVP_R_DECODE_ERROR);
            return 0;
        }

        pk_num = internal_unmask_priv_key(ec, ASN1_STRING_get0_data(mgk->masked_priv_key),
                                          expected_key_len,
                                          priv_len / expected_key_len - 1);
        MASKED_GOST_KEY_free(mgk);
    } else {
        GOSTerr(GOST_F_PRIV_DECODE_GOST, EVP_R_DECODE_ERROR);
        return 0;
    }

    if (pk_num == NULL) {
        GOSTerr(GOST_F_PRIV_DECODE_GOST, EVP_R_DECODE_ERROR);
        return 0;
    }

    ret = gost_set_priv_key(ec, pk_num, *key_type);
    BN_free(pk_num);
    return ret;
}

int priv_decode_gost(EVP_PKEY *pk, const PKCS8_PRIV_KEY_INFO *p8inf)
{
    int ret = 0;
    int key_type = NID_undef;
    EC_KEY *ec = NULL;

    ec = EC_KEY_new();
    if (!ec)
        goto exit;
    if (!internal_priv_decode(ec, &key_type, p8inf))
        goto exit;
    if (!EVP_PKEY_assign(pk, key_type, ec))
        goto exit;
    ret = 1;
exit:
    if (!ret)
        EC_KEY_free(ec);
    return ret;
}

/* ---------------------------------------------------------------------- */
int internal_priv_encode(PKCS8_PRIV_KEY_INFO *p8, EC_KEY *ec, int key_type)
{
    ASN1_OBJECT *algobj = OBJ_nid2obj(key_type);
    ASN1_STRING *params = NULL;
    unsigned char *buf = NULL;
    int key_len = internal_pkey_bits(key_type), i = 0;
    /* unmasked private key */
    const char *pk_format = get_gost_engine_param(GOST_PARAM_PK_FORMAT);

    if (!ec || !internal_is_gost_pkey_nid(key_type))
        return 0;

    key_len = (key_len < 0) ? 0 : key_len / 8;
    if (key_len == 0 || !(buf = OPENSSL_malloc(key_len))) {
        return 0;
    }

    if (!store_bignum(EC_KEY_get0_private_key(ec), buf, key_len)) {
        OPENSSL_clear_free(buf, key_len);
        return 0;
    }

    params = internal_encode_algor_params(ec, key_type);
    if (!params) {
        OPENSSL_clear_free(buf, key_len);
        return 0;
    }

    /* Convert buf to Little-endian */
    for (i = 0; i < key_len / 2; i++) {
        unsigned char tmp = buf[i];
        buf[i] = buf[key_len - 1 - i];
        buf[key_len - 1 - i] = tmp;
    }

    if (pk_format != NULL && strcmp(pk_format, PK_WRAP_PARAM) == 0) {
        ASN1_STRING *octet = ASN1_STRING_new();
        int priv_len = 0;
        unsigned char *priv_buf = NULL;
        if (!octet || !ASN1_OCTET_STRING_set(octet, buf, key_len)) {
            ASN1_STRING_clear_free(octet);
            ASN1_STRING_free(params);
            OPENSSL_clear_free(buf, key_len);
            return 0;
        }
        priv_len = i2d_ASN1_OCTET_STRING(octet, &priv_buf);
        ASN1_STRING_clear_free(octet);
        OPENSSL_clear_free(buf, key_len);
        if (priv_len <= 0) {
            ASN1_STRING_free(params);
            return 0;
        }
        buf = priv_buf;
        key_len = priv_len;
    }

    /* |p8| frees |buf| with OPENSSL_free(), it cannot be secure memory */
    if (!PKCS8_pkey_set0(p8, algobj, 0, V_ASN1_SEQUENCE, params, buf, key_len)) {
        ASN1_STRING_free(params);
        OPENSSL_clear_free(buf, key_len);
        return 0;
    }
    return 1;
}

int priv_encode_gost(PKCS8_PRIV_KEY_INFO *p8, const EVP_PKEY *pk)
{
    int key_type = (pk == NULL) ? NID_undef : EVP_PKEY_base_id(pk);
    EC_KEY *ec = EVP_PKEY_get0((EVP_PKEY *)pk);

    return internal_priv_encode(p8, ec, key_type);
}

/* --------- printing keys -------------------------------- */
int internal_print_gost_priv(BIO *out, const EC_KEY *ec, int indent, int pkey_nid)
{
    const BIGNUM *key;

    if (!BIO_indent(out, indent, 128))
        return 0;

    BIO_printf(out, "Private key: ");
    key = ec ? EC_KEY_get0_private_key(ec) : NULL;
    if (!key || !internal_is_gost_pkey_nid(pkey_nid))
        BIO_printf(out, "<undefined>");
    else
        BN_print(out, key);

    BIO_printf(out, "\n");
    return 1;
}

int internal_print_gost_ec_pub(BIO *out, const EC_KEY *ec, int indent, int pkey_nid)
{
    if (!ec)
        return 0;
    if (!internal_is_gost_pkey_nid(pkey_nid))
        return 0;

    BN_CTX *ctx = NULL;
    BIGNUM *X = NULL, *Y = NULL;
    const EC_POINT *pubkey = EC_KEY_get0_public_key(ec);
    const EC_GROUP *group = EC_KEY_get0_group(ec);
    int ret = 0;

    /* a key with the parameters only has no public key to print */
    if (!pubkey || !group || !(ctx = BN_CTX_new()))
        return 0;

    BN_CTX_start(ctx);
    X = BN_CTX_get(ctx);
    Y = BN_CTX_get(ctx);
    if (!X || !Y)
        goto err;

    if (!EC_POINT_get_affine_coordinates(group, pubkey, X, Y, ctx))
        goto err;

    if (!BIO_indent(out, indent, 128))
        goto err;
    BIO_printf(out, "Public key:\n");

    if (!BIO_indent(out, indent + 3, 128))
        goto err;
    BIO_printf(out, "X:");
    BN_print(out, X);
    BIO_printf(out, "\n");

    if (!BIO_indent(out, indent + 3, 128))
        goto err;
    BIO_printf(out, "Y:");
    BN_print(out, Y);
    BIO_printf(out, "\n");

    ret = 1;
err:
    BN_CTX_end(ctx);
    BN_CTX_free(ctx);
    return ret;
}

int internal_print_gost_ec_param(BIO *out, const EC_KEY *ec, int indent)
{
    if (!ec)
        return 0;

    const EC_GROUP *group = EC_KEY_get0_group(ec);
    int param_nid;

    if (!group)
        return 0;

    param_nid = EC_GROUP_get_curve_name(group);
    if (!BIO_indent(out, indent, 128))
        return 0;

    BIO_printf(out, "Parameter set: %s\n", OBJ_nid2ln(param_nid));
    return 1;
}

static int print_gost_ec(BIO *out, const EVP_PKEY *pkey, int indent,
                         ASN1_PCTX *pctx, int type)
{
    const EC_KEY *ec = EVP_PKEY_get0((EVP_PKEY *)pkey);
    int pkey_nid = EVP_PKEY_base_id(pkey);

    if (type == 2 && !internal_print_gost_priv(out, ec, indent, pkey_nid))
        return 0;

    if (type >= 1 && !internal_print_gost_ec_pub(out, ec, indent, pkey_nid))
        return 0;

    return internal_print_gost_ec_param(out, ec, indent);
}

int param_print_gost_ec(BIO *out, const EVP_PKEY *pkey, int indent,
                               ASN1_PCTX *pctx)
{
    return print_gost_ec(out, pkey, indent, pctx, 0);
}

int pub_print_gost_ec(BIO *out, const EVP_PKEY *pkey, int indent,
                             ASN1_PCTX *pctx)
{
    return print_gost_ec(out, pkey, indent, pctx, 1);
}

int priv_print_gost_ec(BIO *out, const EVP_PKEY *pkey, int indent,
                              ASN1_PCTX *pctx)
{
    return print_gost_ec(out, pkey, indent, pctx, 2);
}

/* ---------------------------------------------------------------------*/
int param_missing_gost_ec(const EVP_PKEY *pk)
{
    const EC_KEY *ec = EVP_PKEY_get0((EVP_PKEY *)pk);
    if (!ec)
        return 1;
    if (!EC_KEY_get0_group(ec))
        return 1;
    return 0;
}

int param_copy_gost_ec(EVP_PKEY *to, const EVP_PKEY *from)
{
    EC_KEY *eto = EVP_PKEY_get0(to);
    const EC_KEY *efrom = EVP_PKEY_get0((EVP_PKEY *)from);
    if (EVP_PKEY_base_id(from) != EVP_PKEY_base_id(to)) {
        GOSTerr(GOST_F_PARAM_COPY_GOST_EC, GOST_R_INCOMPATIBLE_ALGORITHMS);
        return 0;
    }
    if (!efrom) {
        GOSTerr(GOST_F_PARAM_COPY_GOST_EC, GOST_R_KEY_PARAMETERS_MISSING);
        return 0;
    }
    if (!eto) {
        eto = EC_KEY_new();
        if (!eto) {
            GOSTerr(GOST_F_PARAM_COPY_GOST_EC, ERR_R_MALLOC_FAILURE);
            return 0;
        }
        if (!EVP_PKEY_assign(to, EVP_PKEY_base_id(from), eto)) {
            GOSTerr(GOST_F_PARAM_COPY_GOST_EC, ERR_R_INTERNAL_ERROR);
            EC_KEY_free(eto);
            return 0;
        }
    }
    if (!EC_KEY_set_group(eto, EC_KEY_get0_group(efrom))) {
        GOSTerr(GOST_F_PARAM_COPY_GOST_EC, ERR_R_INTERNAL_ERROR);
        return 0;
    }
    if (EC_KEY_get0_private_key(eto)) {
        return gost_ec_compute_public(eto);
    }
    return 1;
}

int param_cmp_gost_ec(const EVP_PKEY *a, const EVP_PKEY *b)
{
    const EC_GROUP *group_a, *group_b;
    EC_KEY *ec_a = EVP_PKEY_get0((EVP_PKEY *)a);
    EC_KEY *ec_b = EVP_PKEY_get0((EVP_PKEY *)b);
    if (!ec_a || !ec_b)
        return 0;

    group_a = EC_KEY_get0_group(ec_a);
    group_b = EC_KEY_get0_group(ec_b);
    if (!group_a || !group_b)
        return 0;

    if (EC_GROUP_get_curve_name(group_a) == EC_GROUP_get_curve_name(group_b)) {
        return 1;
    }
    return 0;
}

/* ---------- Public key functions * --------------------------------------*/
int internal_pub_decode_ec(EC_KEY *ec, int *key_type, X509_ALGOR *palg,
                           const unsigned char *pubkey_buf, int pub_len)
{
    unsigned char *databuf = NULL;
    EC_POINT *pub_key = NULL;
    BIGNUM *X = NULL, *Y = NULL, *order = NULL;
    ASN1_OCTET_STRING *octet = NULL;
    size_t len;
    const EC_GROUP *group;
    int retval = 0;

    if (!key_type || !ec)
        goto ret;

    if (!decode_gost_algor_params(ec, key_type, palg))
        goto ret;

    group = EC_KEY_get0_group(ec);
    octet = d2i_ASN1_OCTET_STRING(NULL, &pubkey_buf, pub_len);
    order = BN_new();

    if (!octet || !order) {
        GOSTerr(GOST_F_PUB_DECODE_GOST_EC, ERR_R_MALLOC_FAILURE);
        goto ret;
    }
    const int octet_length = ASN1_STRING_length(octet);
    if (!EC_GROUP_get_order(group, order, NULL)
        || octet_length != 2 * BN_num_bytes(order)) {
        GOSTerr(GOST_F_PUB_DECODE_GOST_EC, GOST_R_ERROR_DECODING_PUBLIC_KEY);
        goto ret;
    }
    databuf = OPENSSL_malloc(octet_length);
    if (!databuf) {
        GOSTerr(GOST_F_PUB_DECODE_GOST_EC, ERR_R_MALLOC_FAILURE);
        goto ret;
    }

    BUF_reverse(databuf, ASN1_STRING_get0_data(octet), octet_length);
    len = octet_length / 2;

    Y = BN_bin2bn(databuf, len, NULL);
    X = BN_bin2bn(databuf + len, len, NULL);
    if (!X || !Y) {
        GOSTerr(GOST_F_PUB_DECODE_GOST_EC, ERR_R_BN_LIB);
        goto ret;
    }
    pub_key = EC_POINT_new(group);
    if (!pub_key
        || !EC_POINT_set_affine_coordinates(group, pub_key, X, Y, NULL)) {
        GOSTerr(GOST_F_PUB_DECODE_GOST_EC, ERR_R_EC_LIB);
        goto ret;
    }

    if (!gost_ec_pub_key_subgroup_check(group, pub_key)) {
        GOSTerr(GOST_F_PUB_DECODE_GOST_EC, GOST_R_PUBLIC_KEY_NOT_IN_SUBGROUP);
        goto ret;
    }

    retval = EC_KEY_set_public_key(ec, pub_key);
    if (!retval)
        GOSTerr(GOST_F_PUB_DECODE_GOST_EC, ERR_R_EC_LIB);

ret:
    EC_POINT_free(pub_key);
    BN_free(X);
    BN_free(Y);
    BN_free(order);
    OPENSSL_free(databuf);
    ASN1_OCTET_STRING_free(octet);
    return retval;
}

int pub_decode_gost_ec(EVP_PKEY *pk, const X509_PUBKEY *pub)
{
    int ret = 0;
    int key_type = NID_undef;
    EC_KEY *ec = NULL;
    ASN1_OBJECT *palgobj = NULL;
    const unsigned char *pubkey_buf = NULL;
    int pubkey_len = 0;
    X509_ALGOR *palg = NULL;

    if (!pub)
        goto exit;

    ec = EC_KEY_new();
    if (!ec)
        goto exit;

    if (!X509_PUBKEY_get0_param(&palgobj, &pubkey_buf, &pubkey_len, &palg, pub))
        goto exit;

    if (!internal_pub_decode_ec(ec, &key_type, palg, pubkey_buf, pubkey_len))
        goto exit;

    if (!EVP_PKEY_assign(pk, key_type, ec))
        goto exit;
    ret = 1;
exit:
    if (!ret)
        EC_KEY_free(ec);
    return ret;
}

int internal_pub_encode_ec(X509_PUBKEY *pub, EC_KEY *ec, int key_type)
{
    ASN1_OBJECT *algobj = NULL;
    ASN1_OCTET_STRING *octet = NULL;
    unsigned char *buf = NULL, *databuf = NULL;
    int data_len, buf_len, ret = 0;
    const EC_POINT *pub_key;
    BIGNUM *X = NULL, *Y = NULL, *order = NULL;
    int ptype = V_ASN1_SEQUENCE;
    ASN1_STRING *params = NULL;

    if (!ec)
        goto err;

    algobj = OBJ_nid2obj(key_type);
    params = internal_encode_algor_params(ec, key_type);
    if (!params) {
        GOSTerr(GOST_F_PUB_ENCODE_GOST_EC, ERR_R_INTERNAL_ERROR);
        goto err;
    }

    order = BN_new();
    if (order == NULL || EC_GROUP_get_order(EC_KEY_get0_group(ec), order, NULL) == 0) {
        GOSTerr(GOST_F_PUB_ENCODE_GOST_EC, ERR_R_MALLOC_FAILURE);
        goto err;
    }
    if (EC_GROUP_get_order(EC_KEY_get0_group(ec), order, NULL) == 0) {
        GOSTerr(GOST_F_PUB_ENCODE_GOST_EC, ERR_R_INTERNAL_ERROR);
        goto err;
    }
    pub_key = EC_KEY_get0_public_key(ec);
    if (!pub_key) {
        GOSTerr(GOST_F_PUB_ENCODE_GOST_EC, GOST_R_PUBLIC_KEY_UNDEFINED);
        goto err;
    }
    X = BN_new();
    Y = BN_new();
    if (!X || !Y) {
        GOSTerr(GOST_F_PUB_ENCODE_GOST_EC, ERR_R_MALLOC_FAILURE);
        goto err;
    }
    if (!EC_POINT_get_affine_coordinates(EC_KEY_get0_group(ec),
                                             pub_key, X, Y, NULL)) {
        GOSTerr(GOST_F_PUB_ENCODE_GOST_EC, ERR_R_INTERNAL_ERROR);
        goto err;
    }
    data_len = 2 * BN_num_bytes(order);
    databuf = OPENSSL_zalloc(data_len);
    if (databuf == NULL) {
        GOSTerr(GOST_F_PUB_ENCODE_GOST_EC, ERR_R_MALLOC_FAILURE);
        goto err;
    }

    store_bignum(X, databuf + data_len / 2, data_len / 2);
    store_bignum(Y, databuf, data_len / 2);

    BUF_reverse(databuf, NULL, data_len);

    octet = ASN1_OCTET_STRING_new();
    if (octet == NULL) {
        GOSTerr(GOST_F_PUB_ENCODE_GOST_EC, ERR_R_MALLOC_FAILURE);
        goto err;
    }

    if (0 == ASN1_STRING_set(octet, databuf, data_len)) {
        GOSTerr(GOST_F_PUB_ENCODE_GOST_EC, ERR_R_MALLOC_FAILURE);
        goto err;
    }

    buf_len = i2d_ASN1_OCTET_STRING(octet, &buf);
    if (buf_len < 0) {
        GOSTerr(GOST_F_PUB_ENCODE_GOST_EC, ERR_R_INTERNAL_ERROR);
        goto err;
    }

    ret = X509_PUBKEY_set0_param(pub, algobj, ptype, params, buf, buf_len);
    if (!ret) {
        GOSTerr(GOST_F_PUB_ENCODE_GOST_EC, ERR_R_INTERNAL_ERROR);
        goto err;
    }

 err:
    if (!ret) {
        ASN1_STRING_free(params);
        OPENSSL_free(buf);
    }
    ASN1_BIT_STRING_free(octet);
    if (X)
        BN_free(X);
    if (Y)
        BN_free(Y);
    if (order)
        BN_free(order);
    if (databuf)
        OPENSSL_free(databuf);

    return ret;
}

int pub_encode_gost_ec(X509_PUBKEY *pub, const EVP_PKEY *pk)
{
    EC_KEY *ec = EVP_PKEY_get0((EVP_PKEY *)pk);
    int key_type = (pk == NULL) ? NID_undef : EVP_PKEY_base_id(pk);

    if (!ec)
        return 0;
    return internal_pub_encode_ec(pub, ec, key_type);
}

int pub_cmp_gost_ec(const EVP_PKEY *a, const EVP_PKEY *b)
{
    const EC_KEY *ea = EVP_PKEY_get0((EVP_PKEY *)a);
    const EC_KEY *eb = EVP_PKEY_get0((EVP_PKEY *)b);
    const EC_POINT *ka, *kb;
    if (!ea || !eb)
        return 0;
    ka = EC_KEY_get0_public_key(ea);
    kb = EC_KEY_get0_public_key(eb);
    if (!ka || !kb)
        return 0;
    return (0 == EC_POINT_cmp(EC_KEY_get0_group(ea), ka, kb, NULL));
}

int pkey_size_gost(const EVP_PKEY *pk)
{
    if (!pk)
        return -1;

    switch (EVP_PKEY_base_id(pk)) {
    case NID_id_GostR3410_94:
    case NID_id_GostR3410_2001:
    case NID_id_GostR3410_2001DH:
    case NID_id_GostR3410_2012_256:
        return 64;
    case NID_id_GostR3410_2012_512:
        return 128;
    }

    return -1;
}

/* ---------------------- ASN1 METHOD for GOST MAC  -------------------*/
void mackey_free_gost(EVP_PKEY *pk)
{
    OPENSSL_free(EVP_PKEY_get0(pk));
}

int mac_ctrl_gost(EVP_PKEY *pkey, int op, long arg1, void *arg2)
{
    switch (op) {
    case ASN1_PKEY_CTRL_DEFAULT_MD_NID:
        if (arg2) {
            *(int *)arg2 = NID_id_Gost28147_89_MAC;
            return 2;
        }
    }
    return -2;
}

int mac_ctrl_gost_12(EVP_PKEY *pkey, int op, long arg1, void *arg2)
{
    switch (op) {
    case ASN1_PKEY_CTRL_DEFAULT_MD_NID:
        if (arg2) {
            *(int *)arg2 = NID_gost_mac_12;
            return 2;
        }
    }
    return -2;
}

int mac_ctrl_magma(EVP_PKEY *pkey, int op, long arg1, void *arg2)
{
    switch (op) {
    case ASN1_PKEY_CTRL_DEFAULT_MD_NID:
        if (arg2) {
            *(int *)arg2 = NID_magma_mac;
            return 2;
        }
    }
    return -2;
}

int mac_ctrl_grasshopper(EVP_PKEY *pkey, int op, long arg1, void *arg2)
{
    switch (op) {
    case ASN1_PKEY_CTRL_DEFAULT_MD_NID:
        if (arg2) {
            *(int *)arg2 = NID_grasshopper_mac;
            return 2;
        }
    }
    return -2;
}

int internal_gost2001_param_encode(const EC_KEY *ec, unsigned char **pder)
{
    int nid = EC_GROUP_get_curve_name(EC_KEY_get0_group(ec));

    return i2d_ASN1_OBJECT(OBJ_nid2obj(nid), pder);
}

int gost2001_param_encode(const EVP_PKEY *pkey, unsigned char **pder)
{
    EC_KEY *ec = EVP_PKEY_get0(pkey);

    if (!ec)
        return 0;
    return internal_gost2001_param_encode(ec, pder);
}

int internal_gost2001_param_decode(EC_KEY *ec, const unsigned char **pder,
                                   int derlen)
{
    ASN1_OBJECT *obj = NULL;
    if (d2i_ASN1_OBJECT(&obj, pder, derlen) == NULL) {
        return 0;
    }
    int nid = OBJ_obj2nid(obj);
    ASN1_OBJECT_free(obj);

    return fill_GOST_EC_params(ec, nid);
}

int gost2001_param_decode(EVP_PKEY *pkey, const unsigned char **pder,
                                 int derlen)
{
    int ret = 0;
    int key_type = NID_id_GostR3410_2001;
    EC_KEY *ec = NULL;

    ec = EC_KEY_new();
    if (!ec)
        goto exit;
    if (!internal_gost2001_param_decode(ec, pder, derlen))
        goto exit;
    if (!EVP_PKEY_assign(pkey, key_type, ec))
        goto exit;
    ret = 1;
exit:
    if (!ret)
        EC_KEY_free(ec);
    return ret;
}
