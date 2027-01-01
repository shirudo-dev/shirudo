// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * One row of shirudo-quote-check --signature as a backend hands it over:
 * its verdict, the fields a row needs for any verdict but malformed, and
 * the line the verdict is written as, which must read back as JSON with
 * the numbers the row gave.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#include "fuzz.h"

#include <shirudo/string.h>

#include "crypto.h"
#include "hex.h"
#include "json.h"
#include "tools/quote-check/signature.h"

enum {
	ROW_PUBLIC_KEY,
	ROW_BOOT,
	ROW_SEQ,
	ROW_SIG,
	ROW_BODY_SHA256,
	ROW_FIELDS,
};

struct span {
	const char	*text;
	size_t		len;
};

/* What the line of one verdict holds, as json_walk() reports it. */
struct line {
	char	key[16];
	char	node_key[2 * NODE_KEY_ID_LEN + 1];
	char	boot[24];
	char	seq[24];
	int	objects;
	int	ok;
	bool	has_ok;
	bool	has_reason;
	bool	has_node_key;
};

static bool row_fields(const __u8 *data, size_t size,
		       struct span fields[ROW_FIELDS])
{
	const char *row = (const char *)data;
	size_t start = 0, n = 0, i;

	for (i = 0; i <= size; i++) {
		if (i < size && row[i] != '\t')
			continue;
		if (n == ROW_FIELDS)
			return false;
		fields[n].text = row + start;
		fields[n].len = i - start;
		n++;
		start = i + 1;
	}
	return n == ROW_FIELDS;
}

static int base64_digit(char c)
{
	if (c >= 'A' && c <= 'Z')
		return c - 'A';
	if (c >= 'a' && c <= 'z')
		return c - 'a' + 26;
	if (c >= '0' && c <= '9')
		return c - '0' + 52;
	if (c == '+')
		return 62;
	if (c == '/')
		return 63;
	return -1;
}

/*
 * RFC 4648 section 4 without the decoder the checker uses: whole groups
 * of four digits, padding at the end alone, and zero in the bits of the
 * last digit that no byte takes. bytes is how many it encodes.
 */
static bool is_base64_of(const struct span *field, size_t bytes)
{
	size_t len = field->len, pad = 0, i;
	const char *s = field->text;

	if (len != BASE64_LEN(bytes))
		return false;
	while (pad < 2 && pad < len && s[len - 1 - pad] == '=')
		pad++;
	if (pad != (3 - bytes % 3) % 3)
		return false;
	for (i = 0; i < len - pad; i++) {
		if (base64_digit(s[i]) < 0)
			return false;
	}
	if (pad == 1)
		return !(base64_digit(s[len - 2]) & 0x03);
	if (pad == 2)
		return !(base64_digit(s[len - 3]) & 0x0f);
	return true;
}

static bool is_sha256_hex(const struct span *field)
{
	size_t i;

	if (field->len != FIELD_SHA256_HEX_LEN)
		return false;
	for (i = 0; i < field->len; i++) {
		if (hex_nibble((__u8)field->text[i]) < 0)
			return false;
	}
	return true;
}

/* Decimal digits without a leading zero, at most max of them. */
static bool is_number(const struct span *field, size_t max)
{
	size_t i;

	if (!field->len || field->len > max ||
	    (field->len > 1 && field->text[0] == '0'))
		return false;
	for (i = 0; i < field->len; i++) {
		if (field->text[i] < '0' || field->text[i] > '9')
			return false;
	}
	return true;
}

static int line_open(void *ctx, bool array)
{
	struct line *line = ctx;

	line->objects++;
	return array ? -EINVAL : 0;
}

static int line_key(void *ctx, const char *key)
{
	struct line *line = ctx;

	return strscpy(line->key, key, sizeof(line->key)) < 0 ? -E2BIG : 0;
}

static int line_string(void *ctx, const char *s)
{
	struct line *line = ctx;

	if (!strcmp(line->key, "reason")) {
		line->has_reason = true;
	} else if (!strcmp(line->key, "node_key")) {
		line->has_node_key = true;
		if (strscpy(line->node_key, s, sizeof(line->node_key)) < 0)
			return -E2BIG;
	}
	return 0;
}

static int number_text(char *out, size_t cap, const char *text, size_t len)
{
	if (len >= cap)
		return -E2BIG;
	memcpy(out, text, len);
	out[len] = '\0';
	return 0;
}

static int line_number(void *ctx, const char *text, size_t len, bool integer)
{
	struct line *line = ctx;

	if (!strcmp(line->key, "boot"))
		return number_text(line->boot, sizeof(line->boot), text, len);
	if (!strcmp(line->key, "seq"))
		return number_text(line->seq, sizeof(line->seq), text, len);
	if (strcmp(line->key, "ok"))
		return 0;
	if (line->has_ok || len != 1 || (text[0] != '0' && text[0] != '1'))
		return -EINVAL;
	line->has_ok = true;
	line->ok = text[0] - '0';
	return 0;
}

static const struct json_visitor line_visitor = {
	.open	= line_open,
	.key	= line_key,
	.string	= line_string,
	.number	= line_number,
};

static bool same_result(const struct signature_result *a,
			const struct signature_result *b)
{
	return a->verdict == b->verdict &&
	       !memcmp(a->node_key, b->node_key, sizeof(a->node_key)) &&
	       a->boot == b->boot && a->seq == b->seq;
}

static bool same_text(const char *s, const struct span *field)
{
	return strlen(s) == field->len && !memcmp(s, field->text, field->len);
}

/*
 * The line is one JSON object on one line within SIGNATURE_LINE_MAX, its
 * "ok" is the verdict, a reject alone names a reason, and an accepted
 * row's numbers come back in the spelling the row gave them.
 */
static void check_line(const struct signature_result *res,
		       const struct span fields[ROW_FIELDS])
{
	bool accepted = res->verdict == SIGNATURE_OK;
	char text[SIGNATURE_LINE_MAX + 1];
	struct line line = {};
	size_t len;

	memset(text, 'x', sizeof(text));
	if (signature_row_emit(res, text, SIGNATURE_LINE_MAX))
		abort();
	len = strnlen(text, sizeof(text));
	if (len >= SIGNATURE_LINE_MAX || memchr(text, '\n', len) ||
	    json_walk(text, len, &line_visitor, &line) ||
	    line.objects != 1 || !line.has_ok || line.ok != accepted ||
	    line.has_reason == accepted || line.has_node_key != accepted)
		abort();
	if (accepted &&
	    (strlen(line.node_key) != 2 * NODE_KEY_ID_LEN ||
	     !same_text(line.boot, &fields[ROW_BOOT]) ||
	     !same_text(line.seq, &fields[ROW_SEQ])))
		abort();
}

int LLVMFuzzerTestOneInput(const __u8 *data, size_t size)
{
	struct span fields[ROW_FIELDS] = {};
	struct signature_result res, again;
	bool known;
	int ret;

	ret = signature_row_check((const char *)data, size, &res);
	if (signature_row_check((const char *)data, size, &again) != ret)
		abort();
	if (ret)
		return 0;
	if (!same_result(&res, &again))
		abort();

	switch (res.verdict) {
	case SIGNATURE_MALFORMED:
		break;
	case SIGNATURE_OK:
	case SIGNATURE_BAD_SIGNATURE:
	case SIGNATURE_UNKNOWN_KEY:
		/* Nothing is checked of a row that is not all five fields. */
		if (!row_fields(data, size, fields) ||
		    !is_number(&fields[ROW_BOOT], sizeof("4294967295") - 1) ||
		    !is_number(&fields[ROW_SEQ],
			       sizeof("18446744073709551615") - 1) ||
		    !is_base64_of(&fields[ROW_SIG], NODE_KEY_SIGNATURE_LEN) ||
		    !is_sha256_hex(&fields[ROW_BODY_SHA256]))
			abort();
		known = res.verdict != SIGNATURE_UNKNOWN_KEY;
		if (known != !!fields[ROW_PUBLIC_KEY].len ||
		    (known && !is_base64_of(&fields[ROW_PUBLIC_KEY],
					    NODE_KEY_PUBLIC_LEN)))
			abort();
		break;
	default:
		abort();
	}
	check_line(&res, fields);
	return 0;
}
