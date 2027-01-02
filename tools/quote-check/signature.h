/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * One row of shirudo-quote-check --signature: the node key's signature
 * of a keepalive, the key a backend holds for it and the SHA-256 of the
 * body it must cover, checked without a key list or state.
 */

#ifndef SHIRUDO_QUOTE_CHECK_SIGNATURE_H
#define SHIRUDO_QUOTE_CHECK_SIGNATURE_H

#include <stddef.h>

#include <shirudo/misc.h>
#include <shirudo/types.h>

#include "crypto.h"
#include "field.h"
#include "node_key.h"

/* public_key, boot, seq, sig and body_sha256 with the four tabs. */
#define SIGNATURE_ROW_MAX						\
	(BASE64_LEN(NODE_KEY_PUBLIC_LEN) + sizeof("4294967295") - 1 +	\
	 sizeof("18446744073709551615") - 1 +				\
	 BASE64_LEN(NODE_KEY_SIGNATURE_LEN) + FIELD_SHA256_HEX_LEN + 4)
#define SIGNATURE_LINE_MAX	256

enum signature_verdict {
	SIGNATURE_OK,
	SIGNATURE_BAD_SIGNATURE,
	SIGNATURE_UNKNOWN_KEY,
	SIGNATURE_MALFORMED,
};

/* What follows the verdict describes a SIGNATURE_OK row alone. */
struct signature_result {
	enum signature_verdict	verdict;
	__u8			node_key[NODE_KEY_ID_LEN];
	__u32			boot;
	__u64			seq;
};

/*
 * The len bytes at row are one TabSeparated row without its newline.
 * 0 with the verdict in *res, whatever the row holds, or a negative
 * errno when the check itself could not run and there is no verdict.
 */
int signature_row_check(const char *row, size_t len,
			struct signature_result *res) __must_check;

/*
 * The verdict as its JSON object, without a newline, in the cap bytes at
 * line; SIGNATURE_LINE_MAX holds any of them. 0 or a negative errno.
 */
int signature_row_emit(const struct signature_result *res,
		       char *line, size_t cap) __must_check;

#endif /* SHIRUDO_QUOTE_CHECK_SIGNATURE_H */
