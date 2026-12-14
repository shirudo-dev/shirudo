// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

#include <shirudo/string.h>

#include "chain.h"
#include "crypto.h"
#include "unit.h"

static void sha256_2_hashes_the_concatenation(void)
{
	__u8 one[32], two[32];

	ASSERT_EQ(sha256_buffer("abc", 3, one), 0);
	ASSERT_EQ(sha256_2("ab", 2, "c", 1, two), 0);
	EXPECT_MEMEQ(two, one, sizeof(one));
	ASSERT_EQ(sha256_2("abc", 3, NULL, 0, two), 0);
	EXPECT_MEMEQ(two, one, sizeof(one));
}

/* A failure must be reported, not left to a zeroed digest to mismatch. */
static void sha256_2_reports_a_failure(void)
{
	__u8 out[32], zero[32] = {};

	memset(out, 0xff, sizeof(out));
	EXPECT_NE(sha256_2(NULL, 3, "c", 1, out), 0);
	EXPECT_MEMEQ(out, zero, sizeof(out));
}

static void chain_events_hash_their_documented_input(void)
{
	static const char tag[] = "shirudo-key-revoke";
	__u8 cert[32], buf[sizeof(tag) + 32], want[32], event[32];

	memset(cert, 0xa5, sizeof(cert));
	memcpy(buf, tag, sizeof(tag));
	memcpy(buf + sizeof(tag), cert, sizeof(cert));
	ASSERT_EQ(sha256_buffer(buf, sizeof(buf), want), 0);
	ASSERT_EQ(chain_key_event(tag, cert, event), 0);
	EXPECT_MEMEQ(event, want, sizeof(want));
}

/* Each payload type and direction has a tag of its own. */
static void upatch_tags_are_distinct(void)
{
	const char *const tags[] = {
		chain_upatch_tag(UPATCH_TYPE_SIGNED_BPF, true),
		chain_upatch_tag(UPATCH_TYPE_SIGNED_BPF, false),
		chain_upatch_tag(UPATCH_TYPE_JAVA, true),
		chain_upatch_tag(UPATCH_TYPE_JAVA, false),
	};

	EXPECT_STREQ(tags[0], "shirudo-upatch");
	EXPECT_STREQ(tags[1], "shirudo-unload");
	EXPECT_STREQ(tags[2], "shirudo-java");
	EXPECT_STREQ(tags[3], "shirudo-java-unload");
	EXPECT_FALSE(chain_upatch_tag(3, true));
}

/* The longest tag, with its NUL, the digest and a whole name. */
static void java_unload_event_hashes_its_documented_input(void)
{
	static const char tag[] = "shirudo-java-unload";
	__u8 payload[32], buf[sizeof(tag) + 32 + UPATCH_NAME_MAX];
	char name[UPATCH_NAME_MAX + 1];
	__u8 want[32], event[32];

	memset(payload, 0x3c, sizeof(payload));
	memset(name, 'n', UPATCH_NAME_MAX);
	name[UPATCH_NAME_MAX] = '\0';
	memcpy(buf, tag, sizeof(tag));
	memcpy(buf + sizeof(tag), payload, sizeof(payload));
	memcpy(buf + sizeof(tag) + 32, name, UPATCH_NAME_MAX);
	ASSERT_EQ(sha256_buffer(buf, sizeof(buf), want), 0);
	ASSERT_EQ(chain_upatch_event(tag, name, payload, event), 0);
	EXPECT_MEMEQ(event, want, sizeof(want));
}

/*
 * The tag with its NUL, the cursor most significant byte first, the root
 * and the tree ID without its NUL, cut at CHAIN_TREE_ID_MAX bytes.
 */
static void tree_leave_event_hashes_its_documented_input(void)
{
	static const char tag[] = "shirudo-tree-leave";
	static const char id[] = "fleet-base";
	__u8 buf[sizeof(tag) + 8 + 32 + CHAIN_TREE_ID_MAX] = {};
	char longest[CHAIN_TREE_ID_MAX + 2];
	__u8 root[32], want[32], event[32];

	memset(root, 0x6d, sizeof(root));
	memcpy(buf, tag, sizeof(tag));
	buf[sizeof(tag) + 6] = 0x01;
	buf[sizeof(tag) + 7] = 0x02;
	memcpy(buf + sizeof(tag) + 8, root, sizeof(root));
	memcpy(buf + sizeof(tag) + 40, id, strlen(id));
	ASSERT_EQ(sha256_buffer(buf, sizeof(tag) + 40 + strlen(id), want), 0);
	ASSERT_EQ(chain_tree_leave_event(id, 0x0102, root, event), 0);
	EXPECT_MEMEQ(event, want, sizeof(want));

	memset(longest, 't', sizeof(longest) - 1);
	longest[sizeof(longest) - 1] = '\0';
	memset(buf + sizeof(tag) + 40, 't', CHAIN_TREE_ID_MAX);
	ASSERT_EQ(sha256_buffer(buf, sizeof(buf), want), 0);
	ASSERT_EQ(chain_tree_leave_event(longest, 0x0102, root, event), 0);
	EXPECT_MEMEQ(event, want, sizeof(want));
}

/*
 * The ifindex most significant byte first, then the category and the
 * program, each with its NUL, and the name to the end.
 */
static void link_refused_event_hashes_its_documented_input(void)
{
	static const __u8 fields[] =
		"shirudo-link-refused\0"
		"PPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPP"
		"\1\2\3\4"
		"xdp_device_occupied\0"
		"xdp_main\0"
		"uplink-filter";
	__u8 payload[32], want[32], event[32];

	memset(payload, 'P', sizeof(payload));
	ASSERT_EQ(sha256_buffer(fields, sizeof(fields) - 1, want), 0);
	ASSERT_EQ(chain_link_refused_event("uplink-filter", payload, "xdp_main",
					   0x01020304, "xdp_device_occupied",
					   event), 0);
	EXPECT_MEMEQ(event, want, sizeof(want));
}

static void link_refused_event_takes_its_writers_words_alone(void)
{
	char program[CHAIN_LINK_PROGRAM_MAX + 2];
	__u8 payload[32] = {}, event[32], zero[32] = {};

	EXPECT_TRUE(chain_link_refusal("xdp_native_unsupported"));
	EXPECT_TRUE(chain_link_refusal("xdp_multibuf_unsupported"));
	EXPECT_TRUE(chain_link_refusal("xdp_driver_refused"));
	EXPECT_TRUE(chain_link_refusal("xdp_device_occupied"));
	EXPECT_TRUE(chain_link_refusal("tcx_chain_full"));
	EXPECT_FALSE(chain_link_refusal("attach_scope_mismatch"));
	EXPECT_FALSE(chain_link_refusal(""));

	memset(event, 0xff, sizeof(event));
	EXPECT_EQ(chain_link_refused_event("u", payload, "p", 1, "unknown",
					   event), -EINVAL);
	EXPECT_MEMEQ(event, zero, sizeof(zero));
	EXPECT_EQ(chain_link_refused_event("u", payload, "p", 0,
					   "xdp_device_occupied", event),
		  -EINVAL);
	EXPECT_EQ(chain_link_refused_event("u", payload, "", 1,
					   "xdp_device_occupied", event),
		  -EINVAL);
	EXPECT_EQ(chain_link_refused_event("u", payload, "p q", 1,
					   "xdp_device_occupied", event),
		  -EINVAL);
	EXPECT_EQ(chain_link_refused_event("u", payload, "p\x1b[31m", 1,
					   "xdp_device_occupied", event),
		  -EINVAL);

	memset(program, 'p', sizeof(program) - 1);
	program[sizeof(program) - 1] = '\0';
	EXPECT_EQ(chain_link_refused_event("u", payload, program, 1,
					   "xdp_device_occupied", event),
		  -EINVAL);
	program[CHAIN_LINK_PROGRAM_MAX] = '\0';
	EXPECT_EQ(chain_link_refused_event("u", payload, program, 1,
					   "xdp_device_occupied", event), 0);
}

/* A field that moves from one string to the next changes the event. */
static void link_refused_event_keeps_its_fields_apart(void)
{
	__u8 payload[32] = {}, one[32], two[32];

	ASSERT_EQ(chain_link_refused_event("ab", payload, "c", 1,
					   "xdp_device_occupied", one), 0);
	ASSERT_EQ(chain_link_refused_event("b", payload, "ca", 1,
					   "xdp_device_occupied", two), 0);
	EXPECT_TRUE(memcmp(one, two, sizeof(one)) != 0);
	ASSERT_EQ(chain_link_refused_event("ab", payload, "c", 2,
					   "xdp_device_occupied", two), 0);
	EXPECT_TRUE(memcmp(one, two, sizeof(one)) != 0);
	ASSERT_EQ(chain_link_refused_event("ab", payload, "c", 1,
					   "xdp_driver_refused", two), 0);
	EXPECT_TRUE(memcmp(one, two, sizeof(one)) != 0);
}

/*
 * The offset most significant byte first, then the category, the program
 * and the build ID, each with its NUL, and the name to the end.
 */
static void uprobe_refused_event_hashes_its_documented_input(void)
{
	static const __u8 fields[] =
		"shirudo-uprobe-refused\0"
		"PPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPP"
		"\1\2\3\4"
		"uprobe_site_mismatch\0"
		"on_call\0"
		"9512711d\0"
		"tls-pqc-kex";
	__u8 payload[32], want[32], event[32];

	memset(payload, 'P', sizeof(payload));
	ASSERT_EQ(sha256_buffer(fields, sizeof(fields) - 1, want), 0);
	ASSERT_EQ(chain_uprobe_refused_event("tls-pqc-kex", payload, "on_call",
					     "9512711d", 0x01020304,
					     "uprobe_site_mismatch", event), 0);
	EXPECT_MEMEQ(event, want, sizeof(want));
}

static void uprobe_refused_event_takes_its_writers_words_alone(void)
{
	char build_id[CHAIN_LINK_BUILD_ID_MAX + 3];
	__u8 payload[32] = {}, event[32], zero[32] = {};

	EXPECT_TRUE(chain_uprobe_refusal("uprobe_refused"));
	EXPECT_TRUE(chain_uprobe_refusal("uprobe_site_mismatch"));
	EXPECT_TRUE(chain_uprobe_refusal("attach_target_overlay"));
	EXPECT_FALSE(chain_uprobe_refusal("xdp_device_occupied"));
	EXPECT_FALSE(chain_uprobe_refusal("binary_mismatch"));
	EXPECT_FALSE(chain_uprobe_refusal(""));

	memset(event, 0xff, sizeof(event));
	EXPECT_EQ(chain_uprobe_refused_event("u", payload, "p", "ab", 0,
					     "xdp_device_occupied", event),
		  -EINVAL);
	EXPECT_MEMEQ(event, zero, sizeof(zero));
	EXPECT_EQ(chain_uprobe_refused_event("u", payload, "p q", "ab", 0,
					     "uprobe_refused", event), -EINVAL);
	EXPECT_EQ(chain_uprobe_refused_event("u", payload, "p", "", 0,
					     "uprobe_refused", event), -EINVAL);
	EXPECT_EQ(chain_uprobe_refused_event("u", payload, "p", "abc", 0,
					     "uprobe_refused", event), -EINVAL);
	EXPECT_EQ(chain_uprobe_refused_event("u", payload, "p", "AB", 0,
					     "uprobe_refused", event), -EINVAL);
	EXPECT_EQ(chain_uprobe_refused_event("u", payload, "p", "a:", 0,
					     "uprobe_refused", event), -EINVAL);
	EXPECT_EQ(chain_uprobe_refused_event("u", payload, "p", "ab", 0,
					     "uprobe_refused", event), 0);

	memset(build_id, 'a', sizeof(build_id) - 1);
	build_id[sizeof(build_id) - 1] = '\0';
	EXPECT_EQ(chain_uprobe_refused_event("u", payload, "p", build_id, 0,
					     "uprobe_refused", event), -EINVAL);
	build_id[CHAIN_LINK_BUILD_ID_MAX] = '\0';
	EXPECT_EQ(chain_uprobe_refused_event("u", payload, "p", build_id, 0,
					     "uprobe_refused", event), 0);
}

/* A field that moves from one string to the next changes the event. */
static void uprobe_refused_event_keeps_its_fields_apart(void)
{
	__u8 payload[32] = {}, one[32], two[32];

	ASSERT_EQ(chain_uprobe_refused_event("ab", payload, "c", "ab", 1,
					     "uprobe_refused", one), 0);
	ASSERT_EQ(chain_uprobe_refused_event("", payload, "c", "abab", 1,
					     "uprobe_refused", two), 0);
	EXPECT_TRUE(memcmp(one, two, sizeof(one)) != 0);
	ASSERT_EQ(chain_uprobe_refused_event("ab", payload, "ca", "ab", 1,
					     "uprobe_refused", two), 0);
	EXPECT_TRUE(memcmp(one, two, sizeof(one)) != 0);
	ASSERT_EQ(chain_uprobe_refused_event("ab", payload, "c", "ab", 2,
					     "uprobe_refused", two), 0);
	EXPECT_TRUE(memcmp(one, two, sizeof(one)) != 0);
	ASSERT_EQ(chain_uprobe_refused_event("ab", payload, "c", "ab", 1,
					     "uprobe_site_mismatch", two), 0);
	EXPECT_TRUE(memcmp(one, two, sizeof(one)) != 0);
}

/* The index of a device and the offset in a file do not pass for each other. */
static void a_refusal_of_a_device_is_no_refusal_of_a_file(void)
{
	__u8 payload[32] = {}, device[32], file[32];

	ASSERT_EQ(chain_link_refused_event("u", payload, "p", 7,
					   "xdp_device_occupied", device), 0);
	ASSERT_EQ(chain_uprobe_refused_event("u", payload, "p", "ab", 7,
					     "uprobe_refused", file), 0);
	EXPECT_TRUE(memcmp(device, file, sizeof(device)) != 0);
	EXPECT_EQ(chain_link_refused_event("u", payload, "p", 7,
					   "uprobe_refused", device), -EINVAL);
}

static void chain_fold_extends_like_the_register(void)
{
	__u8 chain[32] = {}, event[32], cat[64] = {}, want[32];

	memset(event, 0x5a, sizeof(event));
	memcpy(cat + 32, event, sizeof(event));
	ASSERT_EQ(sha256_buffer(cat, sizeof(cat), want), 0);
	ASSERT_EQ(chain_fold(chain, event), 0);
	EXPECT_MEMEQ(chain, want, sizeof(want));
}

/* The anchor is appended to systemd's log in systemd's own record shape. */
static void chain_log_anchor_appends_a_systemd_record(void)
{
	static const char anchor[] = "nvpcr-init:shirudo:0x1818e00:000b01";
	char path[] = "/tmp/shirudo-unit-measure-XXXXXX", buf[2048] = {}, hex[65];
	const char *rec, *boot;
	struct stat st;
	__u8 digest[32];
	ssize_t n;
	int fd;

	fd = mkstemp(path);
	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ(setenv("SYSTEMD_MEASURE_LOG_USERSPACE", path, 1), 0);
	ASSERT_EQ(sha256_buffer(anchor, strlen(anchor), digest), 0);
	hex_encode(digest, sizeof(digest), hex);
	ASSERT_EQ(chain_log_anchor(anchor, digest), 0);
	ASSERT_EQ(chain_log_anchor(anchor, digest), 0);
	n = read(fd, buf, sizeof(buf) - 1);
	ASSERT_TRUE(n > 0);
	EXPECT_EQ(buf[0], 0x1e);
	rec = strchr(buf + 1, 0x1e);
	ASSERT_TRUE(rec);
	EXPECT_EQ(rec[-1], '\n');
	EXPECT_TRUE(span_find(buf, strlen(buf),
			      "{\"pcr\":9,\"digests\":[{\"hashAlg\":"
			      "\"sha256\",\"digest\":\"") == buf + 1);
	EXPECT_TRUE(str_contains(buf, hex));
	EXPECT_TRUE(str_contains(buf, "\"content_type\":\"systemd\",\"content\":"
				 "{\"string\":\"nvpcr-init:shirudo:0x1818e00:"
				 "000b01\",\"bootId\":\""));
	EXPECT_TRUE(str_contains(buf, "\"eventType\":\"nvpcr-init\"}}\n"));
	boot = span_find(buf, strlen(buf), "\"bootId\":\"");
	ASSERT_TRUE(boot);
	EXPECT_TRUE(hex_is_lower(boot + 10, 32));
	EXPECT_EQ(boot[42], '"');
	ASSERT_EQ(fstat(fd, &st), 0);
	EXPECT_EQ(st.st_mode & 07777, 0600);

	/* A record cut short marks the log aborted: nothing more is appended. */
	ASSERT_EQ(fchmod(fd, 0600 | S_ISVTX), 0);
	EXPECT_EQ(chain_log_anchor(anchor, digest), -ESTALE);
	ASSERT_EQ(fstat(fd, &st), 0);
	EXPECT_EQ(st.st_size, n);
	/* Nothing that would need JSON escaping is written. */
	EXPECT_EQ(chain_log_anchor("nvpcr-init:\"x", digest), -EINVAL);
	close(fd);
	unlink(path);
	unsetenv("SYSTEMD_MEASURE_LOG_USERSPACE");
}

static const struct unit_case cases[] = {
	UNIT_CASE(sha256_2_hashes_the_concatenation),
	UNIT_CASE(sha256_2_reports_a_failure),
	UNIT_CASE(chain_events_hash_their_documented_input),
	UNIT_CASE(upatch_tags_are_distinct),
	UNIT_CASE(java_unload_event_hashes_its_documented_input),
	UNIT_CASE(tree_leave_event_hashes_its_documented_input),
	UNIT_CASE(link_refused_event_hashes_its_documented_input),
	UNIT_CASE(link_refused_event_takes_its_writers_words_alone),
	UNIT_CASE(link_refused_event_keeps_its_fields_apart),
	UNIT_CASE(uprobe_refused_event_hashes_its_documented_input),
	UNIT_CASE(uprobe_refused_event_takes_its_writers_words_alone),
	UNIT_CASE(uprobe_refused_event_keeps_its_fields_apart),
	UNIT_CASE(a_refusal_of_a_device_is_no_refusal_of_a_file),
	UNIT_CASE(chain_fold_extends_like_the_register),
	UNIT_CASE(chain_log_anchor_appends_a_systemd_record),
	{}
};

UNIT_SUITE(chain, cases);
