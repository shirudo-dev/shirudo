// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The checks a backend runs on a keepalive its node key signed: the key
 * the backend holds for the node signed the SHA-256 of the body the
 * record carries and the place the record claims among the node's.
 */

#include <errno.h>
#include <stdint.h>
#include <string.h>

#include <shirudo/string.h>

#include "crypto.h"
#include "field.h"
#include "hex.h"
#include "json.h"
#include "keepalive_sign.h"
#include "node_key.h"
#include "signature.h"

enum {
	FIELD_PUBLIC_KEY,
	FIELD_BOOT,
	FIELD_SEQ,
	FIELD_SIG,
	FIELD_BODY_SHA256,
	FIELD_COUNT,
};

/*
 * The node writes a number without a leading zero, and only that
 * spelling is taken, so that the text of a record follows from what its
 * key signed.
 */
static int number_field(const struct field *field, __u64 max, __u64 *out)
{
	if (field->len > 1 && field->text[0] == '0')
		return -EINVAL;
	return parse_u64(field->text, field->len, max, out);
}

static int order_fields(const struct field *boot, const struct field *seq,
			struct keepalive_order *order)
{
	__u64 boot_count;
	int ret;

	ret = number_field(boot, UINT32_MAX, &boot_count);
	if (ret)
		return ret;
	order->boot_count = (__u32)boot_count;
	return number_field(seq, UINT64_MAX, &order->seq);
}

/* Whether the field holds all of the cap bytes, and nothing else. */
static int whole_field(const struct field *field, __u8 *out, size_t cap)
{
	size_t len;

	if (field_base64(field, out, cap, &len) || len != cap)
		return -EINVAL;
	return 0;
}

int signature_row_check(const char *row, size_t len,
			struct signature_result *res)
{
	__u8 public[NODE_KEY_PUBLIC_LEN], sig[NODE_KEY_SIGNATURE_LEN];
	__u8 body_sha256[CRYPTO_SHA256_LEN];
	struct field fields[FIELD_COUNT];
	struct keepalive_order order;
	int ret;

	memset(res, 0, sizeof(*res));
	res->verdict = SIGNATURE_MALFORMED;
	if (!fields_split(row, len, fields, FIELD_COUNT) ||
	    order_fields(&fields[FIELD_BOOT], &fields[FIELD_SEQ], &order) ||
	    whole_field(&fields[FIELD_SIG], sig, sizeof(sig)) ||
	    field_sha256_hex(&fields[FIELD_BODY_SHA256], body_sha256))
		return 0;
	/* The backend found no key under the ID the record names. */
	if (!fields[FIELD_PUBLIC_KEY].len) {
		res->verdict = SIGNATURE_UNKNOWN_KEY;
		return 0;
	}
	if (whole_field(&fields[FIELD_PUBLIC_KEY], public, sizeof(public)))
		return 0;

	ret = keepalive_signature_verify(public, &order, body_sha256, sig,
					 res->node_key);
	if (ret == -EINVAL)
		return 0;
	if (ret == -EKEYREJECTED) {
		res->verdict = SIGNATURE_BAD_SIGNATURE;
		return 0;
	}
	if (ret)
		return ret;
	res->verdict = SIGNATURE_OK;
	res->boot = order.boot_count;
	res->seq = order.seq;
	return 0;
}

static const char *const reject_reason[] = {
	[SIGNATURE_BAD_SIGNATURE]	= "bad_signature",
	[SIGNATURE_UNKNOWN_KEY]		= "unknown_key",
	[SIGNATURE_MALFORMED]		= "malformed",
};

static void emit_accept(struct json_emit *e,
			const struct signature_result *res)
{
	char node_key[2 * NODE_KEY_ID_LEN + 1];

	hex_encode(res->node_key, sizeof(res->node_key), node_key);
	json_kv_int(e, "ok", 1);
	json_kv_string(e, "node_key", node_key);
	json_kv_int(e, "boot", res->boot);
	json_kv_u64(e, "seq", res->seq);
}

int signature_row_emit(const struct signature_result *res, char *line,
		       size_t cap)
{
	struct json_emit e = { .buf = line, .cap = cap };
	int ret = 0;

	json_obj_open(&e);
	if (res->verdict == SIGNATURE_OK) {
		emit_accept(&e, res);
	} else if ((size_t)res->verdict < ARRAY_SIZE(reject_reason)) {
		json_kv_int(&e, "ok", 0);
		json_kv_string(&e, "reason", reject_reason[res->verdict]);
	} else {
		ret = -EINVAL;
	}
	json_obj_close(&e);
	return ret ? ret : e.err;
}
