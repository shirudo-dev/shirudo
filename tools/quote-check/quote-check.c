// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * shirudo-quote-check: rows of keepalive quotes, or of the signatures
 * node keys made of keepalives, on standard input, one JSON verdict per
 * row on standard output, for as long as rows come.
 */

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "help.h"
#include "io.h"
#include "malloc.h"
#include "options.h"
#include "row.h"
#include "signature.h"

enum {
	QUOTE_CHECK_SIGNATURE,
};

static const struct opt_spec quote_check_opts[] = {
	[QUOTE_CHECK_SIGNATURE] = { "--signature", 0, 0, NULL,
		"check node key signatures in place of TPM quotes" },
};

static const struct help quote_check_help = {
	.usage	    = "shirudo-quote-check [--signature]",
	.summary    = "Reads TabSeparated rows from standard input until it ends:\n"
		      "  <attest>\\t<sig>\\t<ak>\\t<body_sha256>\n"
		      "attest, sig and ak are a keepalive quote's TPMS_ATTEST and\n"
		      "TPMT_SIGNATURE and the signing key's TPMT_PUBLIC, in standard\n"
		      "base64. body_sha256 is the SHA-256 of the record's body, 64\n"
		      "hex digits. Writes one JSON line per row, in order:\n"
		      "  {\"ok\":1,\"ak_name\":\"<hex>\",\"ak_public\":\"<base64>\",\n"
		      "   \"reset_count\":<n>,\"clock\":<n>}\n"
		      "  {\"ok\":0,\"reason\":\"bad_signature\"|\"body_mismatch\"|\n"
		      "   \"malformed\"}\n"
		      "\n"
		      "With --signature the rows are those of keepalives a node key\n"
		      "signed:\n"
		      "  <public_key>\\t<boot>\\t<seq>\\t<sig>\\t<body_sha256>\n"
		      "public_key is the key the backend holds for the node, a DER\n"
		      "SubjectPublicKeyInfo in standard base64, or empty when it holds\n"
		      "none. boot, seq and sig are those fields of shirudo.signature.\n"
		      "The lines are:\n"
		      "  {\"ok\":1,\"node_key\":\"<hex>\",\"boot\":<n>,\"seq\":<n>}\n"
		      "  {\"ok\":0,\"reason\":\"bad_signature\"|\"unknown_key\"|\n"
		      "   \"malformed\"}",
	.sections   = (const struct help_section[]) {
		HELP_OPTIONS("options:", quote_check_opts),
	},
	.n_sections = 1,
	.footer	    = "Examples:\n"
		      "  shirudo-quote-check <quotes.tsv\n"
		      "  shirudo-quote-check --signature <signatures.tsv",
};

/*
 * One kind of row: its longest one, and the JSON line that answers a
 * row. A row of NULL is a line that is not text or is longer than that.
 */
struct row_kind {
	size_t	row_max;
	int	(*answer)(const char *row, size_t len, char *json, size_t cap);
};

static int quote_answer(const char *row, size_t len, char *json, size_t cap)
{
	struct quote_result res = { .verdict = QUOTE_MALFORMED };
	int ret = row ? quote_row_check(row, len, &res) : 0;

	return ret ? ret : quote_row_emit(&res, json, cap);
}

static int signature_answer(const char *row, size_t len, char *json,
			    size_t cap)
{
	struct signature_result res = { .verdict = SIGNATURE_MALFORMED };
	int ret = row ? signature_row_check(row, len, &res) : 0;

	return ret ? ret : signature_row_emit(&res, json, cap);
}

static const struct row_kind quote_rows = {
	.row_max = QUOTE_ROW_MAX,
	.answer	 = quote_answer,
};

static const struct row_kind signature_rows = {
	.row_max = SIGNATURE_ROW_MAX,
	.answer	 = signature_answer,
};

/* got is what read_text_line() returned for line, never 0. */
static int line_answer(const struct row_kind *kind, const char *line, int got,
		       char *json, size_t cap)
{
	size_t len;

	/* A NUL in the line, or more bytes than the longest row has. */
	if (got == -EINVAL || got == -E2BIG)
		return kind->answer(NULL, 0, json, cap);
	if (got < 0)
		return got;
	len = strlen(line);
	if (len && line[len - 1] == '\n')
		len--;
	return kind->answer(line, len, json, cap);
}

/* The caller waits for each row's answer before it sends the next. */
static int line_write(const char *json)
{
	if (puts(json) == EOF || fflush(stdout) == EOF)
		return -EIO;
	return 0;
}

static int rows_answer(const struct row_kind *kind)
{
	char json[QUOTE_LINE_MAX];
	char *line = NULL;
	size_t cap = 0;
	int got, ret;

	BUILD_BUG_ON(SIGNATURE_LINE_MAX > QUOTE_LINE_MAX);
	do {
		got = read_text_line(stdin, &line, &cap, kind->row_max);
		if (!got) {
			ret = 0;
			break;
		}
		ret = line_answer(kind, line, got, json, sizeof(json));
		if (!ret)
			ret = line_write(json);
	} while (!ret);
	libc_free(line);
	return ret;
}

int main(int argc, char **argv)
{
	const struct row_kind *kind = &quote_rows;
	struct opt_parser p;
	int ret, opt;

	OPT_INIT(&p, "shirudo-quote-check", quote_check_opts,
		 &quote_check_help, argc, (const char **)argv, 1);
	while ((opt = opt_next(&p)) != OPT_END) {
		switch (opt) {
		case QUOTE_CHECK_SIGNATURE:
			kind = &signature_rows;
			break;
		case OPT_DONE:
			return 0;
		case OPT_ARG:
			opt_usage(&p, "takes no argument, got '%s'", p.value);
			return EXIT_USAGE;
		default:
			return EXIT_USAGE;
		}
	}

	ret = rows_answer(kind);
	if (ret) {
		fprintf(stderr, "shirudo-quote-check: %s\n", strerror(-ret));
		return 1;
	}
	return 0;
}
