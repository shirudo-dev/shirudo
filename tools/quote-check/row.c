// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The checks a backend runs on a keepalive quote: the attestation key
 * signed it as an endorsement primary, and it covers the SHA-256 of the
 * body the record carries.
 */

#include <errno.h>
#include <stdbool.h>
#include <string.h>

#include <shirudo/string.h>

#include "crypto.h"
#include "field.h"
#include "hex.h"
#include "json.h"
#include "row.h"

enum {
	FIELD_ATTEST,
	FIELD_SIG,
	FIELD_AK,
	FIELD_BODY_SHA256,
	FIELD_COUNT,
};

static bool ak_is_p384_ecdsa(const struct tpm_public *ak)
{
	return ak->type == TPM_ALG_ECC && ak->curve == TPM_ECC_NIST_P384 &&
	       ak->name_alg == TPM_ALG_SHA256 && ak->scheme == TPM_ALG_ECDSA &&
	       ak->scheme_hash == TPM_ALG_SHA384;
}

/*
 * shirudo attest signs its quotes with the same key over a nonce the
 * caller chooses and refuses an empty PCR selection, so the empty one
 * is what makes a quote a keepalive's.
 */
static bool attest_is_keepalive_quote(const struct tpm_attest *attest)
{
	return attest->type == TPM_ST_ATTEST_QUOTE && !attest->pcr_mask;
}

int quote_row_check(const char *row, size_t len, struct quote_result *res)
{
	__u8 attest[TPM_ATTEST_MAX], sig[TPM_SIGNATURE_MAX];
	__u8 body_sha256[TPM_DIGEST_LEN];
	struct field fields[FIELD_COUNT];
	size_t attest_len, sig_len;
	struct tpm_attest quote;
	struct tpm_public ak;
	bool signer;
	int ret;

	memset(res, 0, sizeof(*res));
	res->verdict = QUOTE_MALFORMED;
	if (!fields_split(row, len, fields, FIELD_COUNT) ||
	    field_base64(&fields[FIELD_ATTEST], attest, sizeof(attest),
			 &attest_len) ||
	    field_base64(&fields[FIELD_SIG], sig, sizeof(sig), &sig_len) ||
	    field_base64(&fields[FIELD_AK], res->ak_public,
			 sizeof(res->ak_public), &res->ak_public_len) ||
	    field_sha256_hex(&fields[FIELD_BODY_SHA256], body_sha256))
		return 0;
	if (tpm_public_parse(res->ak_public, res->ak_public_len, &ak) ||
	    !ak_is_p384_ecdsa(&ak))
		return 0;
	if (tpm_attest_parse(attest, attest_len, &quote) ||
	    !attest_is_keepalive_quote(&quote))
		return 0;

	ret = tpm_object_name(res->ak_public, res->ak_public_len,
			      res->ak_name);
	if (!ret)
		ret = tpm_attest_signer(&quote, res->ak_name, &signer);
	if (ret)
		return ret;
	if (!signer) {
		res->verdict = QUOTE_BAD_SIGNATURE;
		return 0;
	}

	ret = tpm_attest_verify(attest, attest_len, sig, sig_len, ak.x, ak.y);
	if (ret == -EBADMSG)
		return 0;
	if (ret == -EKEYREJECTED) {
		res->verdict = QUOTE_BAD_SIGNATURE;
		return 0;
	}
	if (ret)
		return ret;

	if (quote.extra_len != sizeof(body_sha256) ||
	    memcmp(quote.extra, body_sha256, sizeof(body_sha256))) {
		res->verdict = QUOTE_BODY_MISMATCH;
		return 0;
	}
	res->verdict = QUOTE_OK;
	res->reset_count = quote.reset_count;
	res->clock = quote.clock;
	return 0;
}

static const char *const reject_reason[] = {
	[QUOTE_BAD_SIGNATURE]	= "bad_signature",
	[QUOTE_BODY_MISMATCH]	= "body_mismatch",
	[QUOTE_MALFORMED]	= "malformed",
};

static int emit_accept(struct json_emit *e, const struct quote_result *res)
{
	char ak_public[BASE64_LEN(TPM_PUBLIC_MAX) + 1];
	char ak_name[2 * TPM_NAME_LEN + 1];
	int ret;

	ret = base64_encode(res->ak_public, res->ak_public_len, ak_public,
			    sizeof(ak_public));
	if (ret)
		return ret;
	hex_encode(res->ak_name, sizeof(res->ak_name), ak_name);
	json_kv_int(e, "ok", 1);
	json_kv_string(e, "ak_name", ak_name);
	json_kv_string(e, "ak_public", ak_public);
	json_kv_int(e, "reset_count", res->reset_count);
	json_kv_u64(e, "clock", res->clock);
	return 0;
}

int quote_row_emit(const struct quote_result *res, char *line, size_t cap)
{
	struct json_emit e = { .buf = line, .cap = cap };
	int ret = 0;

	json_obj_open(&e);
	if (res->verdict == QUOTE_OK) {
		ret = emit_accept(&e, res);
	} else if ((size_t)res->verdict < ARRAY_SIZE(reject_reason)) {
		json_kv_int(&e, "ok", 0);
		json_kv_string(&e, "reason", reject_reason[res->verdict]);
	} else {
		ret = -EINVAL;
	}
	json_obj_close(&e);
	return ret ? ret : e.err;
}
