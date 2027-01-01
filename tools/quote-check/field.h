/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The fields of one TabSeparated row of shirudo-quote-check.
 */

#ifndef SHIRUDO_QUOTE_CHECK_FIELD_H
#define SHIRUDO_QUOTE_CHECK_FIELD_H

#include <stdbool.h>
#include <stddef.h>

#include <shirudo/misc.h>
#include <shirudo/types.h>

#include "crypto.h"
#include "node_key.h"

#define FIELD_SHA256_HEX_LEN	(2 * CRYPTO_SHA256_LEN)
/* The most bytes a base64 field of any row encodes: a signature's. */
#define FIELD_BYTES_MAX		NODE_KEY_SIGNATURE_LEN

struct field {
	const char	*text;
	size_t		len;
};

/*
 * Whether the len bytes at row are count fields with a tab between
 * them, which fields then holds.
 */
bool fields_split(const char *row, size_t len, struct field *fields,
		  size_t count) __must_check;

/*
 * The bytes a field encodes in standard base64 with padding, at most
 * cap of them: 0, or -EINVAL for any other text. cap is at most
 * FIELD_BYTES_MAX.
 */
int field_base64(const struct field *field, __u8 *out, size_t cap,
		 size_t *len) __must_check;

/* The digest a field gives as 64 hex digits, or -EINVAL. */
int field_sha256_hex(const struct field *field,
		     __u8 out[CRYPTO_SHA256_LEN]) __must_check;

#endif /* SHIRUDO_QUOTE_CHECK_FIELD_H */
