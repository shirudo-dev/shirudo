// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <string.h>

#include <shirudo/string.h>

#include "crypto.h"
#include "field.h"
#include "hex.h"
#include "tpm.h"

bool fields_split(const char *row, size_t len, struct field *fields,
		  size_t count)
{
	size_t i;

	for (i = 0; i < count; i++) {
		const char *tab = memchr(row, '\t', len);
		bool last = i == count - 1;

		if (last != !tab)
			return false;
		fields[i].text = row;
		fields[i].len = tab ? (size_t)(tab - row) : len;
		if (tab) {
			len -= fields[i].len + 1;
			row = tab + 1;
		}
	}
	return true;
}

/*
 * OpenSSL's decoder skips white space and stops at a '-', so only a
 * field that encodes back to itself is standard base64 with padding.
 */
int field_base64(const struct field *field, __u8 *out, size_t cap,
		 size_t *len)
{
	__u8 bytes[BASE64_LEN(FIELD_BYTES_MAX) / 4 * 3];
	char again[BASE64_LEN(FIELD_BYTES_MAX) + 1];

	BUILD_BUG_ON(TPM_ATTEST_MAX > FIELD_BYTES_MAX);
	if (field->len > BASE64_LEN(cap) ||
	    base64_decode(field->text, field->len, bytes, sizeof(bytes),
			  len) ||
	    *len > cap ||
	    base64_encode(bytes, *len, again, sizeof(again)) ||
	    strlen(again) != field->len ||
	    memcmp(again, field->text, field->len))
		return -EINVAL;
	memcpy(out, bytes, *len);
	return 0;
}

int field_sha256_hex(const struct field *field, __u8 out[CRYPTO_SHA256_LEN])
{
	char hex[FIELD_SHA256_HEX_LEN + 1];

	if (field->len != FIELD_SHA256_HEX_LEN)
		return -EINVAL;
	memcpy(hex, field->text, FIELD_SHA256_HEX_LEN);
	hex[FIELD_SHA256_HEX_LEN] = '\0';
	return hex_decode(hex, out, CRYPTO_SHA256_LEN);
}
