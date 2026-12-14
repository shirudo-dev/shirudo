// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include <shirudo/string.h>

#include "attest.h"
#include "chain.h"
#include "hex.h"
#include "io.h"
#include "json.h"
#include "malloc.h"
#include "unit.h"

#define EVIDENCE "fuzz/corpus/attest/snapshot"
/* The same evidence with a TPM's endorsement key on RSA-2048. */
#define EVIDENCE_RSA "fuzz/corpus/attest/snapshot-rsa"
/* The nonce both were collected for. */
#define EVIDENCE_NONCE "16d6049c2b417417b78cef381abb1051dd243a5e5e8fd5dc2125698f066b228a"

#define ON_P384		"  OK    endorsement key: on P-384\n"
#define NOTED_RSA	"  NOTE  endorsement key: on RSA-2048, not on P-384 (--require-p384-ek)\n"
#define FAILED_RSA	"  FAIL  endorsement key: on RSA-2048, not on P-384\n"

static void pcrs_are_a_list_up_to_23(void)
{
	__u32 mask;

	ASSERT_EQ(attest_parse_pcrs("0", &mask), 0);
	EXPECT_EQ(mask, 1U);
	ASSERT_EQ(attest_parse_pcrs("0,9,23", &mask), 0);
	EXPECT_EQ(mask, 1U | 1U << 9 | 1U << 23);
	ASSERT_EQ(attest_parse_pcrs("9,9", &mask), 0);
	EXPECT_EQ(mask, 1U << 9);
	EXPECT_EQ(attest_parse_pcrs("", &mask), -EINVAL);
	EXPECT_EQ(attest_parse_pcrs("24", &mask), -EINVAL);
	EXPECT_EQ(attest_parse_pcrs("1,,2", &mask), -EINVAL);
	EXPECT_EQ(attest_parse_pcrs(",1", &mask), -EINVAL);
	EXPECT_EQ(attest_parse_pcrs("1,", &mask), -EINVAL);
	EXPECT_EQ(attest_parse_pcrs("1,2,", &mask), -EINVAL);
	EXPECT_EQ(attest_parse_pcrs("1 ", &mask), -EINVAL);
	EXPECT_EQ(attest_parse_pcrs("+1", &mask), -EINVAL);
	EXPECT_EQ(attest_parse_pcrs("0x1", &mask), -EINVAL);
}

static void pcr_value_is_a_pcr_and_an_equals(void)
{
	const char *value;
	__u64 pcr;

	ASSERT_EQ(attest_parse_pcr_value("15=ab", &pcr, &value), 0);
	EXPECT_EQ(pcr, 15);
	EXPECT_STREQ(value, "ab");
	ASSERT_EQ(attest_parse_pcr_value("0=", &pcr, &value), 0);
	EXPECT_STREQ(value, "");
	EXPECT_EQ(attest_parse_pcr_value("24=ab", &pcr, &value), -EINVAL);
	EXPECT_EQ(attest_parse_pcr_value("=ab", &pcr, &value), -EINVAL);
	EXPECT_EQ(attest_parse_pcr_value("15", &pcr, &value), -EINVAL);
	EXPECT_EQ(attest_parse_pcr_value("1 5=ab", &pcr, &value), -EINVAL);
}

#define D64 "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

static void name_digest_is_a_name_and_64_digits(void)
{
	char name[UPATCH_NAME_MAX + 1], longest[UPATCH_NAME_MAX + 3 + 64];
	__u8 digest[32];

	ASSERT_EQ(attest_parse_name_digest("fix=" D64, name, digest), 0);
	EXPECT_STREQ(name, "fix");
	EXPECT_EQ(digest[1], 0x11);
	ASSERT_EQ(attest_parse_name_digest("a:b=" D64, name, digest), 0);
	EXPECT_STREQ(name, "a:b");
	EXPECT_EQ(attest_parse_name_digest("=" D64, name, digest), -EINVAL);
	EXPECT_EQ(attest_parse_name_digest("fix" D64, name, digest), -EINVAL);
	EXPECT_EQ(attest_parse_name_digest("fix=" D64 "0", name, digest),
		  -EINVAL);
	EXPECT_EQ(attest_parse_name_digest("fix==" D64, name, digest),
		  -EINVAL);
	memset(longest, 'n', UPATCH_NAME_MAX);
	ASSERT_TRUE(strscpy(longest + UPATCH_NAME_MAX, "=" D64,
			    sizeof(longest) - UPATCH_NAME_MAX) > 0);
	EXPECT_EQ(attest_parse_name_digest(longest, name, digest), 0);
	EXPECT_EQ(strlen(name), UPATCH_NAME_MAX);
	memset(longest, 'n', UPATCH_NAME_MAX + 1);
	ASSERT_TRUE(strscpy(longest + UPATCH_NAME_MAX + 1, "=" D64,
			    sizeof(longest) - UPATCH_NAME_MAX - 1) > 0);
	EXPECT_EQ(attest_parse_name_digest(longest, name, digest), -EINVAL);
}

static void a_refused_link_is_a_name_digest_and_three_fields(void)
{
	char longest[UPATCH_NAME_MAX + 2 + 64 + sizeof(":p:1:c")];
	struct attest_link_refused link;

	ASSERT_EQ(attest_parse_link_refused("fix=" D64 ":xdp_main:7:xdp_device_occupied",
					    &link), 0);
	EXPECT_STREQ(link.name, "fix");
	EXPECT_EQ(link.payload[1], 0x11);
	EXPECT_STREQ(link.program, "xdp_main");
	EXPECT_UEQ(link.ifindex, 7);
	EXPECT_STREQ(link.build_id, "");
	EXPECT_STREQ(link.category, "xdp_device_occupied");
	ASSERT_EQ(attest_parse_link_refused("a:b=" D64 ":p:4294967295:c",
					    &link), 0);
	EXPECT_STREQ(link.name, "a:b");
	EXPECT_UEQ(link.ifindex, UINT32_MAX);
	ASSERT_EQ(attest_parse_link_refused("fix=" D64 ":p:00000000007:a",
					    &link), 0);
	EXPECT_UEQ(link.ifindex, 7);
	EXPECT_STREQ(link.category, "a");
	memset(longest, 'n', UPATCH_NAME_MAX);
	ASSERT_TRUE(strscpy(longest + UPATCH_NAME_MAX, "=" D64 ":p:1:c",
			    sizeof(longest) - UPATCH_NAME_MAX) > 0);
	EXPECT_EQ(attest_parse_link_refused(longest, &link), 0);
	EXPECT_EQ(strlen(link.name), UPATCH_NAME_MAX);
	memset(longest, 'n', UPATCH_NAME_MAX + 1);
	ASSERT_TRUE(strscpy(longest + UPATCH_NAME_MAX + 1, "=" D64 ":p:1:c",
			    sizeof(longest) - UPATCH_NAME_MAX - 1) > 0);
	EXPECT_EQ(attest_parse_link_refused(longest, &link), -EINVAL);
}

/* A fourth field makes it a link into a file: a build ID and an offset in place of the index. */
static void a_link_a_file_refused_is_a_name_digest_and_four_fields(void)
{
	char longest[sizeof("fix=" D64 ":p:") + CHAIN_LINK_BUILD_ID_MAX + sizeof("0:1:c")];
	size_t at = sizeof("fix=" D64 ":p:") - 1;
	struct attest_link_refused link;

	ASSERT_EQ(attest_parse_link_refused("fix=" D64 ":on_call:9512711d:219424:uprobe_refused",
					    &link), 0);
	EXPECT_STREQ(link.name, "fix");
	EXPECT_EQ(link.payload[1], 0x11);
	EXPECT_STREQ(link.program, "on_call");
	EXPECT_STREQ(link.build_id, "9512711d");
	EXPECT_UEQ(link.offset, 219424);
	EXPECT_UEQ(link.ifindex, 0);
	EXPECT_STREQ(link.category, "uprobe_refused");
	ASSERT_EQ(attest_parse_link_refused("a:b=" D64 ":p:7:0:c", &link), 0);
	EXPECT_STREQ(link.name, "a:b");
	EXPECT_STREQ(link.build_id, "7");
	EXPECT_UEQ(link.offset, 0);
	ASSERT_EQ(attest_parse_link_refused("fix=" D64 ":p:0f:4294967295:c",
					    &link), 0);
	EXPECT_UEQ(link.offset, UINT32_MAX);

	memcpy(longest, "fix=" D64 ":p:", at);
	memset(longest + at, 'a', CHAIN_LINK_BUILD_ID_MAX);
	memcpy(longest + at + CHAIN_LINK_BUILD_ID_MAX, ":1:c", sizeof(":1:c"));
	EXPECT_EQ(attest_parse_link_refused(longest, &link), 0);
	EXPECT_EQ(strlen(link.build_id), CHAIN_LINK_BUILD_ID_MAX);
	memset(longest + at, 'a', CHAIN_LINK_BUILD_ID_MAX + 1);
	memcpy(longest + at + CHAIN_LINK_BUILD_ID_MAX + 1, ":1:c", sizeof(":1:c"));
	EXPECT_EQ(attest_parse_link_refused(longest, &link), -EINVAL);
}

static void a_refused_link_wants_every_field_within_its_bounds(void)
{
	static const char *const refused[] = {
		"",
		"fix=" D64,
		"fix=" D64 ":",
		"fix=" D64 ":p",
		"fix=" D64 ":p:1",
		"fix=" D64 ":p:1:",
		"fix=" D64 "::1:c",
		"fix=" D64 ":p::c",
		"fix=" D64 ":p:0:c",
		"fix=" D64 ":p:1:c:",
		"fix=" D64 ":p:0f:1:c:",
		"fix=" D64 ":p:0f:1:c:d",
		"fix=" D64 ":p:0f:1:",
		"fix=" D64 ":p:0f::c",
		"fix=" D64 ":p::1:c",
		"fix=" D64 "::0f:1:c",
		"fix=" D64 ":p:0f:-1:c",
		"fix=" D64 ":p:0f:0x1:c",
		"fix=" D64 ":p:0f:4294967296:c",
		"fix=" D64 ":p:0f:1:01234567890123456789012345678901",
		"fix=" D64 ":p:-1:c",
		"fix=" D64 ":p:99999999999999999999:c",
		"fix=" D64 ":p:4294967296:c",
		"fix=" D64 ":p:+1:c",
		"fix=" D64 ":p:1 :c",
		"fix=" D64 ":p:0x1:c",
		"fix=" D64 "0:p:1:c",
		"fix:" D64 ":p:1:c",
		"=" D64 ":p:1:c",
		"fix=" D64 ":0123456789012345678901234567890123456789012345678901234567890123:1:c",
		"fix=" D64 ":p:1:01234567890123456789012345678901",
	};
	struct attest_link_refused link;
	size_t i;

	for (i = 0; i < ARRAY_SIZE(refused); i++) {
		EXPECT_EQ(attest_parse_link_refused(refused[i], &link),
			  -EINVAL);
	}
	EXPECT_EQ(attest_parse_link_refused("fix=" D64 ":012345678901234567890123456789012345678901234567890123456789012:1:0123456789012345678901234567890",
					    &link), 0);
	EXPECT_EQ(strlen(link.program), CHAIN_LINK_PROGRAM_MAX);
	EXPECT_EQ(strlen(link.category), CHAIN_LINK_CATEGORY_MAX);
}

/* make -C testing runs from testing/, and by hand from the top of the tree. */
static char *read_seed(const char *path, const char *from_top, size_t *len)
{
	static char buf[1 << 16];
	FILE *f = fopen(path, "r");

	if (!f)
		f = fopen(from_top, "r");
	ASSERT_TRUE(f);
	*len = fread(buf, 1, sizeof(buf), f);
	fclose(f);
	return buf;
}

static char *read_evidence(size_t *len)
{
	return read_seed(EVIDENCE, "testing/" EVIDENCE, len);
}

static char *read_evidence_rsa(size_t *len)
{
	return read_seed(EVIDENCE_RSA, "testing/" EVIDENCE_RSA, len);
}

static void report_ends_its_last_line_at_any_size(void)
{
	static const __u8 nonce[16] = {
		0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
		0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
	};
	struct attest_expect expect = {
		.nonce = nonce,
		.nonce_len = sizeof(nonce),
	};
	static char report[ATTEST_REPORT_MAX], whole[ATTEST_REPORT_MAX];
	size_t len, full, cap, n;
	const char *doc;

	doc = read_evidence(&len);
	ASSERT_EQ(attest_verify(doc, len, &expect, whole, sizeof(whole)),
		  -EKEYREJECTED);
	full = strlen(whole);
	ASSERT_TRUE(full && whole[full - 1] == '\n');
	/*
	 * Each call verifies the quote again, which under MemorySanitizer
	 * takes a tenth of a second. The lines that fit change only where
	 * one ends, so take the sizes either side of each line's end, and
	 * every 13th size between them.
	 */
	for (cap = 1; cap <= full; cap++) {
		if (cap % 13 != 1 && whole[cap - 1] != '\n' &&
		    (cap < 2 || whole[cap - 2] != '\n') &&
		    (cap < 3 || whole[cap - 3] != '\n'))
			continue;
		EXPECT_EQ(attest_verify(doc, len, &expect, report, cap),
			  -EKEYREJECTED);
		n = strlen(report);
		EXPECT_TRUE(n < cap);
		EXPECT_TRUE(!n || report[n - 1] == '\n');
	}
}

/* What a verifier expects of the evidence seeds, and nothing else. */
static void expect_seed(struct attest_expect *expect)
{
	static __u8 nonce[32];

	memset(expect, 0, sizeof(*expect));
	ASSERT_EQ(hex_decode(EVIDENCE_NONCE, nonce, sizeof(nonce)), 0);
	expect->nonce = nonce;
	expect->nonce_len = sizeof(nonce);
}

static void verify_passes_an_endorsement_key_on_p384(void)
{
	static char report[ATTEST_REPORT_MAX];
	static struct attest_expect expect;
	const char *doc;
	size_t len;

	expect_seed(&expect);
	doc = read_evidence(&len);
	ASSERT_EQ(attest_verify(doc, len, &expect, report, sizeof(report)), 0);
	EXPECT_TRUE(str_contains(report, ON_P384));

	expect.require_p384_ek = true;
	ASSERT_EQ(attest_verify(doc, len, &expect, report, sizeof(report)), 0);
	EXPECT_TRUE(str_contains(report, ON_P384));
	EXPECT_FALSE(str_contains(report, "not on P-384"));
}

/* The key on RSA-2048 has a 34-byte name. */
static void verify_notes_an_endorsement_key_on_rsa_or_fails_on_request(void)
{
	static const char pinned[] =
		"  OK    endorsement key: the pinned key\n";
	char name_hex[2 * TPM_EK_NAME_LEN + 1] = "";
	struct json_field ek[] = {
		{ "name", JSON_T_STRING, name_hex, sizeof(name_hex), 0, NULL,
		  0 },
	};
	struct json_field top[] = {
		{ "ek", JSON_T_OBJECT, NULL, 0, 0, ek, ARRAY_SIZE(ek) },
	};
	static char report[ATTEST_REPORT_MAX];
	static struct attest_expect expect;
	const char *doc;
	size_t len;

	expect_seed(&expect);
	doc = read_evidence_rsa(&len);
	ASSERT_EQ(attest_verify(doc, len, &expect, report, sizeof(report)), 0);
	EXPECT_TRUE(str_contains(report, NOTED_RSA));
	EXPECT_FALSE(str_contains(report, FAILED_RSA));

	expect.require_p384_ek = true;
	ASSERT_EQ(attest_verify(doc, len, &expect, report, sizeof(report)),
		  -EKEYREJECTED);
	EXPECT_TRUE(str_contains(report, FAILED_RSA));
	EXPECT_FALSE(str_contains(report, NOTED_RSA));

	expect.require_p384_ek = false;
	ASSERT_EQ(json_parse(doc, len, top, ARRAY_SIZE(top)), 0);
	ASSERT_EQ(attest_parse_ek_name(name_hex, expect.ek_name,
				       &expect.ek_name_len), 0);
	EXPECT_UEQ(expect.ek_name_len, TPM_NAME_LEN);
	expect.have_ek_name = true;
	ASSERT_EQ(attest_verify(doc, len, &expect, report, sizeof(report)), 0);
	EXPECT_TRUE(str_contains(report, pinned));

	/* The same bytes as the start of a longer name are another key's. */
	expect.ek_name_len = TPM_EK_NAME_LEN;
	ASSERT_EQ(attest_verify(doc, len, &expect, report, sizeof(report)),
		  -EKEYREJECTED);
	EXPECT_TRUE(str_contains(report, "  FAIL  endorsement key: the pinned key\n"));
}

/* Evidence without an endorsement key shows none on P-384. */
static void verify_wants_an_endorsement_key_once_p384_is_required(void)
{
	static char doc[8192], report[ATTEST_REPORT_MAX];
	static struct attest_expect expect;
	char *ek, *end;
	const char *full;
	size_t len;

	expect_seed(&expect);
	full = read_evidence(&len);
	ASSERT_TRUE(len < sizeof(doc));
	memcpy(doc, full, len);
	ek = span_find(doc, len, "\"ek\":{");
	ASSERT_TRUE(ek);
	end = span_find(ek, len - (size_t)(ek - doc), "},");
	ASSERT_TRUE(end);
	end += 2;
	memmove(ek, end, len - (size_t)(end - doc));
	len -= (size_t)(end - ek);

	ASSERT_EQ(attest_verify(doc, len, &expect, report, sizeof(report)), 0);
	EXPECT_TRUE(str_contains(report, "  NOTE  no endorsement key in the evidence\n"));
	expect.require_p384_ek = true;
	ASSERT_EQ(attest_verify(doc, len, &expect, report, sizeof(report)),
		  -EKEYREJECTED);
	EXPECT_TRUE(str_contains(report, "  FAIL  no endorsement key in the evidence\n"));
}

/* A record without a digest has none: it takes no digest from the last. */
static void record_without_digest_is_refused(void)
{
	static const __u8 nonce[16] = {
		0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
		0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
	};
	struct attest_expect expect = {
		.nonce = nonce,
		.nonce_len = sizeof(nonce),
	};
	static const char key[] = "\"digest\":\"";
	static char doc[8192], report[ATTEST_REPORT_MAX];
	char *load, *digest = NULL, *at;
	const char *full;
	size_t len, cut;

	full = read_evidence(&len);
	ASSERT_TRUE(len < sizeof(doc));
	memcpy(doc, full, len);
	load = span_find(doc, len, "\"type\":\"upatch_load\"");
	ASSERT_TRUE(load);
	for (at = doc;
	     (at = span_find(at, len - (size_t)(at - doc), key)) && at < load;
	     at++)
		digest = at;
	ASSERT_TRUE(digest);
	cut = sizeof(key) - 1 + 64 + 2;
	memmove(digest, digest + cut, len - (size_t)(digest - doc) - cut);
	len -= cut;
	EXPECT_EQ(attest_verify(doc, len, &expect, report, sizeof(report)),
		  -EINVAL);
}

#define REFUSED_PAYLOAD "4fdb179e6358b88ab55c81ca31643eff13435fc74b12a1178c3612aefcf9374a"

#define REFUSAL_NOTED	"  NOTE  event after boot: link_refused foo program xdp_main ifindex 7 xdp_device_occupied\n"
#define OTHER_DEVICE	"  FAIL  eventlog: event 2 (link_refused foo program xdp_main ifindex 8 xdp_device_occupied) digest does not derive from its fields\n"
#define OTHER_CATEGORY	"  FAIL  eventlog: event 2 (link_refused foo program xdp_main ifindex 7 xdp_driver_refused) digest does not derive from its fields\n"
#define NO_CATEGORY	"  FAIL  eventlog: event 2 (link_refused foo) digest does not derive from its fields\n"

/*
 * The evidence with a link_refused record of foo after its last, with
 * event as its digest and link as the fields of its link object.
 */
static size_t evidence_with_link(char *doc, size_t cap, const __u8 event[32],
				 const char *link)
{
	static const char end[] = "}],\"config\":";
	char record[1024], digest_hex[65];
	const char *full, *tail;
	size_t len, at;
	int n;

	full = read_evidence(&len);
	hex_encode(event, 32, digest_hex);
	n = strsprintf(record, sizeof(record),
		       ",{\"schema\":1,\"digest\":\"%s\",\"type\":\"link_refused\",\"upatch\":{\"name\":\"foo\",\"payload_sha256\":\"%s\"},\"link\":{%s}}",
		       digest_hex, REFUSED_PAYLOAD, link);
	ASSERT_TRUE(n > 0);
	tail = span_find(full, len, end);
	ASSERT_TRUE(tail);
	at = (size_t)(tail - full) + 1;
	ASSERT_TRUE(len + (size_t)n < cap);
	memcpy(doc, full, at);
	memcpy(doc + at, record, (size_t)n);
	memcpy(doc + at + (size_t)n, full + at, len - at);
	return len + (size_t)n;
}

/*
 * A record of a link a device refused, whose digest is the event of
 * measured_ifindex and "xdp_device_occupied".
 */
static size_t evidence_with_refusal(char *doc, size_t cap, __u32 ifindex,
				    __u32 measured_ifindex,
				    const char *category)
{
	__u8 payload[32], event[32];
	char link[256];

	ASSERT_EQ(hex_decode(REFUSED_PAYLOAD, payload, sizeof(payload)), 0);
	ASSERT_EQ(chain_link_refused_event("foo", payload, "xdp_main",
					   measured_ifindex,
					   "xdp_device_occupied", event), 0);
	ASSERT_TRUE(strsprintf(link, sizeof(link),
			       "\"program\":\"xdp_main\",\"ifindex\":%u,\"device\":\"eth0\",\"category\":\"%s\"",
			       ifindex, category) > 0);
	return evidence_with_link(doc, cap, event, link);
}

#define REFUSED_BUILD	"9512711d7e2d4f6c8a3b5d0e1f2a3b4c5d6e7f80"
#define OTHER_BUILD	"8512711d7e2d4f6c8a3b5d0e1f2a3b4c5d6e7f80"
#define REFUSED_OFFSET	0x35920

/*
 * A record of a link a file refused, whose digest is the event of
 * REFUSED_BUILD, REFUSED_OFFSET and "uprobe_refused"; fields are those of
 * its link object after the program.
 */
static size_t evidence_with_file_refusal(char *doc, size_t cap,
					 const char *fields)
{
	__u8 payload[32], event[32];
	char link[512];

	ASSERT_EQ(hex_decode(REFUSED_PAYLOAD, payload, sizeof(payload)), 0);
	ASSERT_EQ(chain_uprobe_refused_event("foo", payload, "on_call",
					     REFUSED_BUILD, REFUSED_OFFSET,
					     "uprobe_refused", event), 0);
	ASSERT_TRUE(strsprintf(link, sizeof(link), "\"program\":\"on_call\",%s",
			       fields) > 0);
	return evidence_with_link(doc, cap, event, link);
}

/*
 * The register no longer replays, as no TPM took the event; what the
 * report says of the record is what a case reads.
 */
static void a_refused_link_derives_from_what_its_digest_covers(void)
{
	static char doc[16384], report[ATTEST_REPORT_MAX];
	static struct attest_expect expect;
	size_t len;

	expect_seed(&expect);
	len = evidence_with_refusal(doc, sizeof(doc), 7, 7,
				    "xdp_device_occupied");
	EXPECT_EQ(attest_verify(doc, len, &expect, report, sizeof(report)),
		  -EKEYREJECTED);
	EXPECT_TRUE(str_contains(report, REFUSAL_NOTED));
	EXPECT_FALSE(str_contains(report, "does not derive"));

	len = evidence_with_refusal(doc, sizeof(doc), 8, 7,
				    "xdp_device_occupied");
	EXPECT_EQ(attest_verify(doc, len, &expect, report, sizeof(report)),
		  -EKEYREJECTED);
	EXPECT_TRUE(str_contains(report, OTHER_DEVICE));

	len = evidence_with_refusal(doc, sizeof(doc), 7, 7,
				    "xdp_driver_refused");
	EXPECT_EQ(attest_verify(doc, len, &expect, report, sizeof(report)),
		  -EKEYREJECTED);
	EXPECT_TRUE(str_contains(report, OTHER_CATEGORY));
}

/* A category that is none of the writer's is not printed back. */
static void a_refused_link_names_only_the_writers_words(void)
{
	static char doc[16384], report[ATTEST_REPORT_MAX];
	static struct attest_expect expect;
	size_t len;

	expect_seed(&expect);
	len = evidence_with_refusal(doc, sizeof(doc), 7, 7, "\\u001b[31m");
	EXPECT_EQ(attest_verify(doc, len, &expect, report, sizeof(report)),
		  -EKEYREJECTED);
	EXPECT_TRUE(str_contains(report, NO_CATEGORY));
	EXPECT_TRUE(str_contains(report, "  NOTE  event after boot: link_refused foo\n"));
	EXPECT_FALSE(str_contains(report, "[31m"));
}

#define IN_FILE(build, offset, category) \
	"\"build_id\":\"" build "\",\"offset\":" offset ",\"category\":\"" category "\""
#define FILE_LABEL(offset, category) \
	"link_refused foo program on_call build 9512711d7e2d4f6c.. offset " offset " " category
#define DOES_NOT_DERIVE(label) \
	"  FAIL  eventlog: event 2 (" label ") digest does not derive from its fields\n"

/* The digest of a link a file refused covers its build ID, offset and category. */
static void a_link_a_file_refused_derives_from_what_its_digest_covers(void)
{
	static const char other_build[] =
		"build 8512711d7e2d4f6c.. offset 0x35920 uprobe_refused) digest does not derive";
	static char doc[16384], report[ATTEST_REPORT_MAX];
	static struct attest_expect expect;
	size_t len;

	expect_seed(&expect);
	len = evidence_with_file_refusal(doc, sizeof(doc),
					 IN_FILE(REFUSED_BUILD, "219424", "uprobe_refused"));
	EXPECT_EQ(attest_verify(doc, len, &expect, report, sizeof(report)),
		  -EKEYREJECTED);
	EXPECT_TRUE(str_contains(report, "  NOTE  event after boot: "
				 FILE_LABEL("0x35920", "uprobe_refused") "\n"));
	EXPECT_FALSE(str_contains(report, "does not derive"));

	len = evidence_with_file_refusal(doc, sizeof(doc),
					 IN_FILE(REFUSED_BUILD, "219425", "uprobe_refused"));
	EXPECT_EQ(attest_verify(doc, len, &expect, report, sizeof(report)),
		  -EKEYREJECTED);
	EXPECT_TRUE(str_contains(report,
				 DOES_NOT_DERIVE(FILE_LABEL("0x35921", "uprobe_refused"))));

	len = evidence_with_file_refusal(doc, sizeof(doc),
					 IN_FILE(REFUSED_BUILD, "219424", "uprobe_site_mismatch"));
	EXPECT_EQ(attest_verify(doc, len, &expect, report, sizeof(report)),
		  -EKEYREJECTED);
	EXPECT_TRUE(str_contains(report,
				 DOES_NOT_DERIVE(FILE_LABEL("0x35920", "uprobe_site_mismatch"))));

	len = evidence_with_file_refusal(doc, sizeof(doc),
					 IN_FILE(OTHER_BUILD, "219424", "uprobe_refused"));
	EXPECT_EQ(attest_verify(doc, len, &expect, report, sizeof(report)),
		  -EKEYREJECTED);
	EXPECT_TRUE(str_contains(report, other_build));
}

/*
 * A build ID that is no lower-case hex, a category of a device, an offset
 * no __u32 holds and a record that names a device as well give no event
 * and no label.
 */
static void a_link_a_file_refused_names_only_the_writers_words(void)
{
	static const char *const fields[] = {
		IN_FILE("\\u001b[31m", "219424", "uprobe_refused"),
		IN_FILE("9512711D", "219424", "uprobe_refused"),
		IN_FILE(REFUSED_BUILD, "219424", "xdp_device_occupied"),
		IN_FILE(REFUSED_BUILD, "4294967296", "uprobe_refused"),
		IN_FILE(REFUSED_BUILD, "-5", "uprobe_refused"),
		"\"ifindex\":7," IN_FILE(REFUSED_BUILD, "219424", "uprobe_refused"),
	};
	static char doc[16384], report[ATTEST_REPORT_MAX];
	static struct attest_expect expect;
	size_t len, i;

	expect_seed(&expect);
	for (i = 0; i < ARRAY_SIZE(fields); i++) {
		len = evidence_with_file_refusal(doc, sizeof(doc), fields[i]);
		EXPECT_EQ(attest_verify(doc, len, &expect, report, sizeof(report)),
			  -EKEYREJECTED);
		EXPECT_TRUE(str_contains(report, DOES_NOT_DERIVE("link_refused foo")));
		EXPECT_FALSE(str_contains(report, "[31m"));
	}
}

/* The digest covers one shape alone, so the fields of the other are no part of it. */
static void a_link_a_device_refused_names_no_build_id(void)
{
	static char doc[16384], report[ATTEST_REPORT_MAX];
	static struct attest_expect expect;
	__u8 payload[32], event[32];
	size_t len;

	expect_seed(&expect);
	ASSERT_EQ(hex_decode(REFUSED_PAYLOAD, payload, sizeof(payload)), 0);
	ASSERT_EQ(chain_link_refused_event("foo", payload, "xdp_main", 7,
					   "xdp_device_occupied", event), 0);
	len = evidence_with_link(doc, sizeof(doc), event,
				 "\"program\":\"xdp_main\",\"build_id\":\"0f\",\"ifindex\":7,\"device\":\"eth0\",\"category\":\"xdp_device_occupied\"");
	EXPECT_EQ(attest_verify(doc, len, &expect, report, sizeof(report)),
		  -EKEYREJECTED);
	EXPECT_TRUE(str_contains(report, DOES_NOT_DERIVE("link_refused foo")));
}

/* What attest challenge writes, attest --challenge on the target reads. */
static void a_challenge_reads_back_as_the_target_takes_it(void)
{
	struct attest_challenge_policy pol = { .trust_presented = true };
	static char report[ATTEST_REPORT_MAX];
	__u8 credential[TPM_CREDENTIAL_LEN];
	struct attest_challenge challenge;
	size_t len, out_len, cap;
	struct unit_tmpdir tmp;
	const char *doc;
	char *out;
	int fd;

	doc = read_evidence(&len);
	ASSERT_EQ(attest_challenge_make(doc, len, &pol, credential, &out,
					&out_len, &cap, report,
					sizeof(report)), 0);
	unit_tmpdir_enter(&tmp, "attest");
	fd = open("challenge.json", O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC,
		  0600);
	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ(write_complete(fd, out, out_len), 0);
	ASSERT_EQ(close(fd), 0);
	xfree(out, cap);
	EXPECT_EQ(attest_challenge_read("challenge.json", &challenge), 0);
	EXPECT_FALSE(challenge.ek_rsa);
	EXPECT_UEQ(challenge.ek_name_len, TPM_EK_NAME_LEN);
	EXPECT_UEQ(challenge.blob_len, TPM_ID_OBJECT_SHA384_LEN);
	EXPECT_UEQ(challenge.secret_len, 4 + 2 * TPM_P384_BYTES);
	EXPECT_EQ(unlink("challenge.json"), 0);
	unit_tmpdir_leave(&tmp);
}

#define AK_NAME	"000b1111111111111111111111111111111111111111111111111111111111111111"

/*
 * attest_challenge_read() on a challenge for the endorsement key of a
 * type with a name of name_len bytes, none for 0, and a blob of
 * blob_len bytes.
 */
static int challenge_read(const char *type, size_t name_len, size_t blob_len,
			  struct attest_challenge *c)
{
	char name[2 * TPM_EK_NAME_LEN + 1], blob[2 * TPM_ID_OBJECT_SHA384_LEN + 3];
	__u8 bytes[TPM_ID_OBJECT_SHA384_LEN + 1] = {};
	char doc[1024], path[64];
	int fd, len, ret;

	hex_encode(bytes, name_len, name);
	hex_encode(bytes, blob_len, blob);
	len = strsprintf(doc, sizeof(doc),
			 "{\"schema\":1,\"kind\":\"shirudo-credential\","
			 "\"ek\":{\"type\":\"%s\"%s%s%s},\"ak_name\":\"" AK_NAME "\","
			 "\"credential_blob\":\"%s\",\"secret\":\"0001ff\"}",
			 type, name_len ? ",\"name\":\"" : "", name,
			 name_len ? "\"" : "", blob);
	fd = memfd_create("challenge", MFD_CLOEXEC);
	if (len < 0 || fd < 0 || write_complete(fd, doc, (size_t)len) ||
	    strsprintf(path, sizeof(path), "/proc/self/fd/%d", fd) < 0)
		ret = -EIO;
	else
		ret = attest_challenge_read(path, c);
	if (fd >= 0)
		close(fd);
	return ret;
}

/*
 * The type names the key, and each key has a name and a blob of one
 * length: the blob's HMAC is the size of the name's digest.
 */
static void a_challenge_names_its_endorsement_key(void)
{
	struct attest_challenge c;

	ASSERT_EQ(challenge_read("ecc-p384", TPM_EK_NAME_LEN,
				 TPM_ID_OBJECT_SHA384_LEN, &c), 0);
	EXPECT_FALSE(c.ek_rsa);
	EXPECT_UEQ(c.ek_name_len, TPM_EK_NAME_LEN);
	EXPECT_UEQ(c.blob_len, TPM_ID_OBJECT_SHA384_LEN);
	EXPECT_UEQ(c.secret_len, 3);
	ASSERT_EQ(challenge_read("rsa", TPM_NAME_LEN, TPM_ID_OBJECT_LEN, &c),
		  0);
	EXPECT_TRUE(c.ek_rsa);
	EXPECT_UEQ(c.ek_name_len, TPM_NAME_LEN);
	EXPECT_UEQ(c.blob_len, TPM_ID_OBJECT_LEN);

	EXPECT_EQ(challenge_read("ecc-p384", TPM_EK_NAME_LEN,
				 TPM_ID_OBJECT_LEN, &c), -EINVAL);
	EXPECT_EQ(challenge_read("ecc-p384", TPM_NAME_LEN,
				 TPM_ID_OBJECT_SHA384_LEN, &c), -EINVAL);
	EXPECT_EQ(challenge_read("ecc-p384", TPM_NAME_LEN, TPM_ID_OBJECT_LEN,
				 &c), -EINVAL);
	EXPECT_EQ(challenge_read("ecc-p384", TPM_EK_NAME_LEN,
				 TPM_ID_OBJECT_SHA384_LEN + 1, &c), -EINVAL);
	EXPECT_EQ(challenge_read("ecc-p384", 0, TPM_ID_OBJECT_SHA384_LEN,
				 &c), -EINVAL);
	EXPECT_EQ(challenge_read("rsa", TPM_NAME_LEN,
				 TPM_ID_OBJECT_SHA384_LEN, &c), -EINVAL);
	EXPECT_EQ(challenge_read("rsa", TPM_EK_NAME_LEN, TPM_ID_OBJECT_LEN,
				 &c), -EINVAL);
	EXPECT_EQ(challenge_read("rsa", TPM_NAME_LEN - 1, TPM_ID_OBJECT_LEN,
				 &c), -EINVAL);
	EXPECT_EQ(challenge_read("rsa", 0, TPM_ID_OBJECT_LEN, &c), -EINVAL);
	EXPECT_EQ(challenge_read("ecc-p256", TPM_NAME_LEN, TPM_ID_OBJECT_LEN,
				 &c), -EINVAL);
	EXPECT_EQ(challenge_read("ecc", TPM_EK_NAME_LEN,
				 TPM_ID_OBJECT_SHA384_LEN, &c), -EINVAL);
}

/* attest challenge on the evidence at doc, and whether it made one. */
static int challenge(const char *doc, size_t len, bool require_p384_ek,
		     char *report, size_t report_cap)
{
	const struct attest_challenge_policy pol = {
		.trust_presented = true,
		.require_p384_ek = require_p384_ek,
	};
	__u8 credential[TPM_CREDENTIAL_LEN];
	size_t out_len, cap = 0;
	char *out = NULL;
	int ret;

	ret = attest_challenge_make(doc, len, &pol, credential, &out,
				    &out_len, &cap, report, report_cap);
	EXPECT_EQ(!out, ret != 0);
	xfree(out, cap);
	memzero_explicit(credential, sizeof(credential));
	return ret;
}

static void challenge_notes_an_endorsement_key_on_rsa_or_refuses_on_request(void)
{
	static char report[ATTEST_REPORT_MAX];
	const char *doc;
	size_t len;

	doc = read_evidence(&len);
	ASSERT_EQ(challenge(doc, len, false, report, sizeof(report)), 0);
	EXPECT_TRUE(str_contains(report, ON_P384));
	ASSERT_EQ(challenge(doc, len, true, report, sizeof(report)), 0);
	EXPECT_TRUE(str_contains(report, ON_P384));

	doc = read_evidence_rsa(&len);
	ASSERT_EQ(challenge(doc, len, false, report, sizeof(report)), 0);
	EXPECT_TRUE(str_contains(report, NOTED_RSA));
	EXPECT_EQ(challenge(doc, len, true, report, sizeof(report)),
		  -EKEYREJECTED);
	EXPECT_TRUE(str_contains(report, FAILED_RSA));
	EXPECT_FALSE(str_contains(report, NOTED_RSA));
}

static void an_endorsement_key_name_is_34_or_50_bytes(void)
{
	char hex[2 * TPM_EK_NAME_LEN + 3];
	__u8 name[TPM_EK_NAME_LEN];
	size_t len;

	memset(hex, 'a', sizeof(hex));
	hex[2 * TPM_NAME_LEN] = '\0';
	ASSERT_EQ(attest_parse_ek_name(hex, name, &len), 0);
	EXPECT_UEQ(len, TPM_NAME_LEN);
	hex[2 * TPM_NAME_LEN] = 'a';
	hex[2 * TPM_EK_NAME_LEN] = '\0';
	ASSERT_EQ(attest_parse_ek_name(hex, name, &len), 0);
	EXPECT_UEQ(len, TPM_EK_NAME_LEN);

	hex[2 * TPM_EK_NAME_LEN] = 'a';
	hex[2 * TPM_EK_NAME_LEN + 2] = '\0';
	EXPECT_EQ(attest_parse_ek_name(hex, name, &len), -EINVAL);
	hex[2 * TPM_EK_NAME_LEN - 2] = '\0';
	EXPECT_EQ(attest_parse_ek_name(hex, name, &len), -EINVAL);
	hex[2 * TPM_NAME_LEN + 2] = '\0';
	EXPECT_EQ(attest_parse_ek_name(hex, name, &len), -EINVAL);
	hex[2 * TPM_NAME_LEN - 1] = '\0';
	EXPECT_EQ(attest_parse_ek_name(hex, name, &len), -EINVAL);
	hex[0] = 'g';
	hex[2 * TPM_NAME_LEN - 1] = 'a';
	hex[2 * TPM_NAME_LEN] = '\0';
	EXPECT_EQ(attest_parse_ek_name(hex, name, &len), -EINVAL);
	EXPECT_EQ(attest_parse_ek_name("", name, &len), -EINVAL);
}

/* The blob of a credential for the RSA key and for the P-384 one, in hex. */
#define RSA_BLOB_HEX_LEN	(2 * TPM_ID_OBJECT_LEN)
#define BLOB_HEX_LEN	(2 * TPM_ID_OBJECT_SHA384_LEN)

/* A challenge with the given kind, key type and blob length in hex digits. */
static size_t challenge_doc(char *doc, size_t cap, const char *kind,
			    const char *type, size_t blob_digits)
{
	static const char fmt[] =
		"{\"kind\":\"%s\",\"ek\":{\"type\":\"%s\",\"name\":\"%s\"},"
		"\"ak_name\":\"000b%064d\",\"credential_blob\":\"%s\","
		"\"secret\":\"0102\"}";
	char blob[BLOB_HEX_LEN + 3], name[2 * TPM_EK_NAME_LEN + 1];
	size_t name_digits;
	int len;

	/* Each key has a name of one length, as it has a blob of one. */
	name_digits = 2 * (strcmp(type, "rsa") ? TPM_EK_NAME_LEN : TPM_NAME_LEN);
	memset(name, 'a', name_digits);
	name[name_digits] = '\0';
	memset(blob, 'a', blob_digits);
	blob[blob_digits] = '\0';
	len = strsprintf(doc, cap, fmt, kind, type, name, 0, blob);
	return len > 0 ? (size_t)len : 0;
}

static void challenge_parses_from_a_buffer(void)
{
	static char big[ATTEST_CHALLENGE_MAX + 2];
	struct attest_challenge c;
	char doc[512];
	size_t len;

	len = challenge_doc(doc, sizeof(doc), "shirudo-credential", "rsa",
			    RSA_BLOB_HEX_LEN);
	ASSERT_TRUE(len > 0);
	ASSERT_EQ(attest_challenge_parse(doc, len, &c), 0);
	EXPECT_TRUE(c.ek_rsa);
	EXPECT_EQ(c.blob_len, (size_t)TPM_ID_OBJECT_LEN);
	EXPECT_EQ(c.secret_len, 2U);
	EXPECT_EQ(c.secret[1], 2);
	EXPECT_EQ(c.ak_name[1], 0x0b);

	len = challenge_doc(doc, sizeof(doc), "shirudo-credential", "ecc-p384",
			    BLOB_HEX_LEN);
	ASSERT_EQ(attest_challenge_parse(doc, len, &c), 0);
	EXPECT_TRUE(!c.ek_rsa);

	len = challenge_doc(doc, sizeof(doc), "shirudo-evidence", "ecc-p384",
			    BLOB_HEX_LEN);
	EXPECT_EQ(attest_challenge_parse(doc, len, &c), -EINVAL);
	len = challenge_doc(doc, sizeof(doc), "shirudo-credential", "dsa",
			    BLOB_HEX_LEN);
	EXPECT_EQ(attest_challenge_parse(doc, len, &c), -EINVAL);
	len = challenge_doc(doc, sizeof(doc), "shirudo-credential", "ecc-p384",
			    BLOB_HEX_LEN - 2);
	EXPECT_EQ(attest_challenge_parse(doc, len, &c), -EINVAL);
	len = challenge_doc(doc, sizeof(doc), "shirudo-credential", "ecc-p384",
			    BLOB_HEX_LEN + 2);
	EXPECT_EQ(attest_challenge_parse(doc, len, &c), -EINVAL);
	/* A blob of the other key's size. */
	len = challenge_doc(doc, sizeof(doc), "shirudo-credential", "ecc-p384",
			    RSA_BLOB_HEX_LEN);
	EXPECT_EQ(attest_challenge_parse(doc, len, &c), -EINVAL);
	EXPECT_EQ(attest_challenge_parse("{}", 2, &c), -EINVAL);
	EXPECT_EQ(attest_challenge_parse("", 0, &c), -EINVAL);

	memset(big, ' ', sizeof(big) - 1);
	len = challenge_doc(doc, sizeof(doc), "shirudo-credential", "ecc-p384",
			    BLOB_HEX_LEN);
	memcpy(big, doc, len);
	EXPECT_EQ(attest_challenge_parse(big, ATTEST_CHALLENGE_MAX, &c), 0);
	EXPECT_EQ(attest_challenge_parse(big, ATTEST_CHALLENGE_MAX + 1, &c),
		  -EINVAL);
}

static const struct unit_case cases[] = {
	UNIT_CASE(pcrs_are_a_list_up_to_23),
	UNIT_CASE(pcr_value_is_a_pcr_and_an_equals),
	UNIT_CASE(name_digest_is_a_name_and_64_digits),
	UNIT_CASE(a_refused_link_is_a_name_digest_and_three_fields),
	UNIT_CASE(a_link_a_file_refused_is_a_name_digest_and_four_fields),
	UNIT_CASE(a_refused_link_wants_every_field_within_its_bounds),
	UNIT_CASE(report_ends_its_last_line_at_any_size),
	UNIT_CASE(verify_passes_an_endorsement_key_on_p384),
	UNIT_CASE(verify_notes_an_endorsement_key_on_rsa_or_fails_on_request),
	UNIT_CASE(verify_wants_an_endorsement_key_once_p384_is_required),
	UNIT_CASE(record_without_digest_is_refused),
	UNIT_CASE(a_refused_link_derives_from_what_its_digest_covers),
	UNIT_CASE(a_refused_link_names_only_the_writers_words),
	UNIT_CASE(a_link_a_file_refused_derives_from_what_its_digest_covers),
	UNIT_CASE(a_link_a_file_refused_names_only_the_writers_words),
	UNIT_CASE(a_link_a_device_refused_names_no_build_id),
	UNIT_CASE(a_challenge_reads_back_as_the_target_takes_it),
	UNIT_CASE(a_challenge_names_its_endorsement_key),
	UNIT_CASE(challenge_notes_an_endorsement_key_on_rsa_or_refuses_on_request),
	UNIT_CASE(an_endorsement_key_name_is_34_or_50_bytes),
	UNIT_CASE(challenge_parses_from_a_buffer),
	{}
};

UNIT_SUITE(attest, cases);
