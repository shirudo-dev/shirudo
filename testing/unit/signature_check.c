// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The rows of shirudo-quote-check --signature, on keepalives a node key
 * made from a fixed seed signs.
 */

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include <shirudo/string.h>

#include "crypto.h"
#include "hex.h"
#include "keepalive_sign.h"
#include "node_key.h"
#include "tools/quote-check/signature.h"
#include "unit.h"

#define BOOT	2147483649U
#define SEQ	7

static const char keepalive_body[] = "{\"schema\":\"shirudo.keepalive/1\"}";

/* What a test sets before signed_row() makes a row from it. */
struct signed_keepalive {
	struct node_key		key;
	struct keepalive_order	order;
	char			public[BASE64_LEN(NODE_KEY_PUBLIC_LEN) + 1];
	char			sig[BASE64_LEN(NODE_KEY_SIGNATURE_LEN) + 1];
	char			body_sha256[FIELD_SHA256_HEX_LEN + 1];
};

static void node_key_of(__u8 first_seed_byte, struct node_key *key)
{
	__u8 seed[NODE_KEY_SEED_LEN] = { first_seed_byte };

	ASSERT_EQ(node_key_from_seed(seed, key), 0);
}

/* The keepalive body, signed at the place k->order names. */
static void keepalive_signed(struct signed_keepalive *k)
{
	char signature[KEEPALIVE_SIGNATURE_MAX];
	__u8 digest[CRYPTO_SHA256_LEN];
	const char *sig;

	ASSERT_EQ(keepalive_sign(&k->key, &k->order, keepalive_body,
				 strlen(keepalive_body), signature,
				 sizeof(signature)), 0);
	sig = strrchr(signature, ';');
	ASSERT_TRUE(sig && str_skip_prefix(&sig, ";sig="));
	ASSERT_TRUE(strscpy(k->sig, sig, sizeof(k->sig)) > 0);
	ASSERT_EQ(base64_encode(k->key.public, sizeof(k->key.public),
				k->public, sizeof(k->public)), 0);
	ASSERT_EQ(sha256_buffer(keepalive_body, strlen(keepalive_body),
				digest), 0);
	hex_encode(digest, sizeof(digest), k->body_sha256);
}

static void keepalive_init(struct signed_keepalive *k)
{
	memset(k, 0, sizeof(*k));
	node_key_of(0, &k->key);
	k->order = (struct keepalive_order){ .boot_count = BOOT, .seq = SEQ };
	keepalive_signed(k);
}

static void fields_row(const char *public, const char *boot, const char *seq,
		       const char *sig, const char *body_sha256, char *row,
		       size_t cap)
{
	ASSERT_TRUE(strsprintf(row, cap, "%s\t%s\t%s\t%s\t%s", public, boot,
			       seq, sig, body_sha256) > 0);
}

static void signed_row(const struct signed_keepalive *k, char *row, size_t cap)
{
	ASSERT_TRUE(strsprintf(row, cap, "%s\t%u\t%llu\t%s\t%s", k->public,
			       k->order.boot_count, k->order.seq, k->sig,
			       k->body_sha256) > 0);
}

static enum signature_verdict row_verdict(const char *row)
{
	struct signature_result res;

	ASSERT_EQ(signature_row_check(row, strlen(row), &res), 0);
	return res.verdict;
}

static enum signature_verdict keepalive_verdict(const struct signed_keepalive *k)
{
	char row[SIGNATURE_ROW_MAX + 1];

	signed_row(k, row, sizeof(row));
	return row_verdict(row);
}

/* The verdict of k's row with other text for its boot and seq. */
static enum signature_verdict
numbers_verdict(const struct signed_keepalive *k, const char *boot,
		const char *seq)
{
	char row[SIGNATURE_ROW_MAX + 8];

	fields_row(k->public, boot, seq, k->sig, k->body_sha256, row,
		   sizeof(row));
	return row_verdict(row);
}

static void row_line(const char *row, char *line, size_t cap)
{
	struct signature_result res;

	ASSERT_EQ(signature_row_check(row, strlen(row), &res), 0);
	ASSERT_EQ(signature_row_emit(&res, line, cap), 0);
}

static void signed_row_is_accepted(void)
{
	char want[SIGNATURE_LINE_MAX], line[SIGNATURE_LINE_MAX];
	char row[SIGNATURE_ROW_MAX + 1];
	char id[2 * NODE_KEY_ID_LEN + 1];
	struct signature_result res;
	struct signed_keepalive k;

	keepalive_init(&k);
	signed_row(&k, row, sizeof(row));
	ASSERT_EQ(signature_row_check(row, strlen(row), &res), 0);
	ASSERT_EQ(res.verdict, SIGNATURE_OK);
	EXPECT_MEMEQ(res.node_key, k.key.id, sizeof(k.key.id));
	EXPECT_UEQ(res.boot, BOOT);
	EXPECT_UEQ(res.seq, SEQ);

	hex_encode(k.key.id, sizeof(k.key.id), id);
	ASSERT_TRUE(strsprintf(want, sizeof(want),
			       "{\"ok\":1,\"node_key\":\"%s\",\"boot\":%u,\"seq\":%u}",
			       id, BOOT, SEQ) > 0);
	ASSERT_EQ(signature_row_emit(&res, line, sizeof(line)), 0);
	EXPECT_STREQ(line, want);
	node_key_clear(&k.key);
}

static void the_largest_numbers_fill_the_longest_row(void)
{
	char row[SIGNATURE_ROW_MAX + 1], line[SIGNATURE_LINE_MAX];
	struct signature_result res;
	struct signed_keepalive k;

	keepalive_init(&k);
	k.order = (struct keepalive_order){
		.boot_count = UINT32_MAX,
		.seq = UINT64_MAX,
	};
	keepalive_signed(&k);
	signed_row(&k, row, sizeof(row));
	EXPECT_UEQ(strlen(row), SIGNATURE_ROW_MAX);
	ASSERT_EQ(signature_row_check(row, strlen(row), &res), 0);
	ASSERT_EQ(res.verdict, SIGNATURE_OK);
	EXPECT_UEQ(res.boot, UINT32_MAX);
	EXPECT_UEQ(res.seq, UINT64_MAX);
	ASSERT_EQ(signature_row_emit(&res, line, sizeof(line)), 0);
	EXPECT_STREQ(strrchr(line, ','), ",\"seq\":18446744073709551615}");
	node_key_clear(&k.key);
}

static void rejects_are_one_reason_each(void)
{
	char row[SIGNATURE_ROW_MAX + 1], line[SIGNATURE_LINE_MAX];
	struct signed_keepalive k;

	row_line("", line, sizeof(line));
	EXPECT_STREQ(line, "{\"ok\":0,\"reason\":\"malformed\"}");

	keepalive_init(&k);
	fields_row("", "2147483649", "7", k.sig, k.body_sha256, row,
		   sizeof(row));
	row_line(row, line, sizeof(line));
	EXPECT_STREQ(line, "{\"ok\":0,\"reason\":\"unknown_key\"}");

	k.body_sha256[0] = k.body_sha256[0] == '0' ? '1' : '0';
	signed_row(&k, row, sizeof(row));
	row_line(row, line, sizeof(line));
	EXPECT_STREQ(line, "{\"ok\":0,\"reason\":\"bad_signature\"}");
	node_key_clear(&k.key);
}

static void another_place_or_body_is_a_bad_signature(void)
{
	struct signed_keepalive k;

	keepalive_init(&k);
	EXPECT_EQ(numbers_verdict(&k, "2147483649", "7"), SIGNATURE_OK);
	EXPECT_EQ(numbers_verdict(&k, "2147483649", "8"),
		  SIGNATURE_BAD_SIGNATURE);
	EXPECT_EQ(numbers_verdict(&k, "2147483650", "7"),
		  SIGNATURE_BAD_SIGNATURE);
	EXPECT_EQ(numbers_verdict(&k, "7", "2147483649"),
		  SIGNATURE_BAD_SIGNATURE);

	k.body_sha256[63] = k.body_sha256[63] == 'f' ? 'e' : 'f';
	EXPECT_EQ(keepalive_verdict(&k), SIGNATURE_BAD_SIGNATURE);
	node_key_clear(&k.key);
}

static void the_key_of_another_node_is_a_bad_signature(void)
{
	struct signed_keepalive k;
	struct node_key other;

	keepalive_init(&k);
	node_key_of(1, &other);
	ASSERT_EQ(base64_encode(other.public, sizeof(other.public), k.public,
				sizeof(k.public)), 0);
	EXPECT_EQ(keepalive_verdict(&k), SIGNATURE_BAD_SIGNATURE);
	node_key_clear(&other);
	node_key_clear(&k.key);
}

static void a_number_in_another_spelling_is_malformed(void)
{
	struct signed_keepalive k;

	keepalive_init(&k);
	EXPECT_EQ(numbers_verdict(&k, "02147483649", "7"),
		  SIGNATURE_MALFORMED);
	EXPECT_EQ(numbers_verdict(&k, "2147483649", "07"),
		  SIGNATURE_MALFORMED);
	EXPECT_EQ(numbers_verdict(&k, "+2147483649", "7"),
		  SIGNATURE_MALFORMED);
	EXPECT_EQ(numbers_verdict(&k, "2147483649", " 7"),
		  SIGNATURE_MALFORMED);
	EXPECT_EQ(numbers_verdict(&k, "", "7"), SIGNATURE_MALFORMED);
	EXPECT_EQ(numbers_verdict(&k, "2147483649", ""), SIGNATURE_MALFORMED);
	EXPECT_EQ(numbers_verdict(&k, "0x80000001", "7"),
		  SIGNATURE_MALFORMED);
	EXPECT_EQ(numbers_verdict(&k, "4294967296", "7"),
		  SIGNATURE_MALFORMED);
	EXPECT_EQ(numbers_verdict(&k, "2147483649", "18446744073709551616"),
		  SIGNATURE_MALFORMED);
	node_key_clear(&k.key);
}

static void a_key_that_is_not_one_ml_dsa_87_key_is_malformed(void)
{
	__u8 public[NODE_KEY_PUBLIC_LEN];
	struct signed_keepalive k;

	keepalive_init(&k);
	memcpy(public, k.key.public, sizeof(public));
	public[16] ^= 1;
	ASSERT_EQ(base64_encode(public, sizeof(public), k.public,
				sizeof(k.public)), 0);
	EXPECT_EQ(keepalive_verdict(&k), SIGNATURE_MALFORMED);

	ASSERT_EQ(base64_encode(k.key.public, sizeof(k.key.public) - 3,
				k.public, sizeof(k.public)), 0);
	EXPECT_EQ(keepalive_verdict(&k), SIGNATURE_MALFORMED);
	node_key_clear(&k.key);
}

static void a_field_that_is_not_its_bytes_in_base64_is_malformed(void)
{
	struct signed_keepalive k;
	char was;

	keepalive_init(&k);
	was = k.sig[0];
	k.sig[0] = '*';
	EXPECT_EQ(keepalive_verdict(&k), SIGNATURE_MALFORMED);
	k.sig[0] = ' ';
	EXPECT_EQ(keepalive_verdict(&k), SIGNATURE_MALFORMED);
	k.sig[0] = was;
	ASSERT_EQ(keepalive_verdict(&k), SIGNATURE_OK);

	/* A signature one group of four digits short. */
	k.sig[strlen(k.sig) - 4] = '\0';
	EXPECT_EQ(keepalive_verdict(&k), SIGNATURE_MALFORMED);

	keepalive_signed(&k);
	was = k.public[0];
	k.public[0] = '-';
	EXPECT_EQ(keepalive_verdict(&k), SIGNATURE_MALFORMED);
	k.public[0] = was;

	k.body_sha256[0] = 'g';
	EXPECT_EQ(keepalive_verdict(&k), SIGNATURE_MALFORMED);
	node_key_clear(&k.key);
}

static void a_row_that_does_not_split_is_malformed(void)
{
	char row[SIGNATURE_ROW_MAX + 8], *tab;
	struct signed_keepalive k;
	size_t len;

	keepalive_init(&k);
	signed_row(&k, row, sizeof(row));
	len = strlen(row);
	row[len] = '\t';
	row[len + 1] = '\0';
	EXPECT_EQ(row_verdict(row), SIGNATURE_MALFORMED);
	row[len] = '\n';
	EXPECT_EQ(row_verdict(row), SIGNATURE_MALFORMED);

	signed_row(&k, row, sizeof(row));
	tab = strchr(row, '\t');
	*tab = ' ';
	EXPECT_EQ(row_verdict(row), SIGNATURE_MALFORMED);

	EXPECT_EQ(row_verdict("\t\t\t"), SIGNATURE_MALFORMED);
	EXPECT_EQ(row_verdict("\t\t\t\t"), SIGNATURE_MALFORMED);
	EXPECT_EQ(row_verdict("\t\t\t\t\t"), SIGNATURE_MALFORMED);
	node_key_clear(&k.key);
}

static const struct unit_case cases[] = {
	UNIT_CASE(signed_row_is_accepted),
	UNIT_CASE(the_largest_numbers_fill_the_longest_row),
	UNIT_CASE(rejects_are_one_reason_each),
	UNIT_CASE(another_place_or_body_is_a_bad_signature),
	UNIT_CASE(the_key_of_another_node_is_a_bad_signature),
	UNIT_CASE(a_number_in_another_spelling_is_malformed),
	UNIT_CASE(a_key_that_is_not_one_ml_dsa_87_key_is_malformed),
	UNIT_CASE(a_field_that_is_not_its_bytes_in_base64_is_malformed),
	UNIT_CASE(a_row_that_does_not_split_is_malformed),
	{}
};

UNIT_SUITE(signature_check, cases);
