// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The event encoders of util/chain.c and util/chain_history.c against
 * testing/proofs/lean4/Shirudo/Events.lean, with SHA-256 modelled as
 * recording what it is given: for every name of LEN bytes, payload,
 * digest, sequence number and register, chain_upatch_event(),
 * chain_key_event(), chain_tree_event(), chain_tree_leave_event() with
 * a tree ID of LEN bytes, chain_fold(),
 * chain_history_step() and chain_init_event() of an empty set hand SHA-256
 * exactly the bytes of the model, and give its digest, or zeros and its
 * error. So does chain_link_refused_event() for each of its categories
 * with every device index, and before a name of one byte for every program
 * of up to PROGRAM bytes, and it hashes nothing and gives -EINVAL and zeros
 * for a program that is no identifier of up to 63 bytes, the index 0 and
 * any other category. So does chain_uprobe_refused_event() for each of its
 * categories with every offset, and before a name of one byte for every
 * build ID of up to BUILD_ID bytes, and it hashes nothing and gives -EINVAL
 * and zeros for a build ID that is not an even count of up to 128
 * lower-case hex digits, such a program and any other category.
 */

#include "proof.h"
#include "../../../util/malloc.c"
#include "../../../util/string.c"
/* The C converts a __s64 and cuts a __u64 to bytes on purpose. */
#pragma CPROVER check push
#pragma CPROVER check disable "conversion"
#include "../../../util/chain.c"
#include "../../../util/chain_history.c"
#pragma CPROVER check pop

/* The longest string an event hashes: a link a file refused, of a 256-byte name. */
#define HASHED_MAX	(sizeof("shirudo-uprobe-refused") + 32 + sizeof(__be32) + \
			 CHAIN_LINK_CATEGORY_MAX + 1 + CHAIN_LINK_PROGRAM_MAX + 1 + \
			 CHAIN_LINK_BUILD_ID_MAX + 1 + UPATCH_NAME_MAX)

/* The longest program a symbolic one is; the bound is checked on constants. */
#define PROGRAM		3
/* And the longest symbolic build ID. */
#define BUILD_ID	4

/* What the last hash was given and gave, and the one before it. */
static __u8 hashed[HASHED_MAX];
static size_t hashed_len, prev_len, calls;
static __u8 digest[32], prev_digest[32];

static int any_result(void)
{
	int ret;

	return ret;
}

static void begin(void)
{
	__CPROVER_assert(calls < 2, "no more than the hashes of an event");
	prev_len = hashed_len;
	memcpy(prev_digest, digest, 32);
	hashed_len = 0;
}

static void record(const void *data, size_t len)
{
	__CPROVER_assert(__CPROVER_r_ok(data, len), "hashes only its input");
	__CPROVER_assert(hashed_len + len <= HASHED_MAX,
			 "no more than the longest event");
	memcpy(hashed + hashed_len, data, len);
	hashed_len += len;
}

/* A fresh digest each call, or a failure that leaves anything. */
static int give_digest(__u8 out[32])
{
	int ret = any_result();

	__CPROVER_assert(__CPROVER_w_ok(out, 32), "a digest's room");
	__CPROVER_havoc_slice(digest, 32);
	if (ret)
		__CPROVER_havoc_slice(out, 32);
	else
		memcpy(out, digest, 32);
	calls++;
	return ret;
}

int sha256_init(struct sha256_ctx *ctx)
{
	begin();
	return any_result();
}

int sha256_update(struct sha256_ctx *ctx, const void *data, size_t len)
{
	record(data, len);
	return any_result();
}

int sha256_final(struct sha256_ctx *ctx, __u8 out[32])
{
	return give_digest(out);
}

void sha256_free(struct sha256_ctx *ctx)
{
}

/* As util/crypto.h promises: where it fails, out is all zeros. */
int sha256_buffer(const void *data, size_t len, __u8 out[32])
{
	int ret;

	begin();
	record(data, len);
	ret = give_digest(out);
	if (ret)
		memset(out, 0, 32);
	return ret;
}

static void start(void)
{
	calls = 0;
	hashed_len = 0;
}

/* The last digest on success, zeros on failure. */
static void check_result(int ret, size_t n_calls, const __u8 event[32])
{
	size_t i;

	__CPROVER_assert(ret || calls == n_calls, "the last hash is the event");
	for (i = 0; i < 32; i++)
		__CPROVER_assert(event[i] == (ret ? 0 : digest[i]),
				 "the digest, or zeros on failure");
}

/* hashed[*at..] holds the tag's bytes and its NUL. */
static void check_tag(const char *tag, size_t *at)
{
	size_t i;

	for (i = 0; tag[i]; i++)
		__CPROVER_assert(hashed[*at + i] == (__u8)tag[i], "the tag");
	__CPROVER_assert(hashed[*at + i] == 0, "the tag's NUL");
	*at += i + 1;
}

static void check_bytes(const void *want, size_t len, size_t *at)
{
	const __u8 *w = want;
	size_t i;

	for (i = 0; i < len; i++)
		__CPROVER_assert(hashed[*at + i] == w[i], "the field's bytes");
	*at += len;
}

static void check_end(size_t at)
{
	__CPROVER_assert(hashed_len == at, "nothing more");
}

static char *any_name(void)
{
	char *name = any_bytes(LEN + 1);

	__CPROVER_assume(!name[LEN] && strnlen(name, LEN) == LEN);
	return name;
}

/*
 * upatchBytes: the tag and its NUL, the payload, and the name up to
 * strnlen(name, UPATCH_NAME_MAX).
 */
static void upatch_event(const char *tag)
{
	size_t cut = min_t(size_t, LEN, UPATCH_NAME_MAX), at = 0;
	__u8 *payload = any_bytes(32), event[32];
	char *name = any_name();
	int ret;

	start();
	ret = chain_upatch_event(tag, name, payload, event);
	if (!ret) {
		check_tag(tag, &at);
		check_bytes(payload, 32, &at);
		check_bytes(name, cut, &at);
		check_end(at);
	}
	check_result(ret, 1, event);
}

/* The tag each payload type and direction takes, as the model names it. */
static void upatch_tags(void)
{
	__CPROVER_assert(!strcmp(chain_upatch_tag(UPATCH_TYPE_SIGNED_BPF, true),
				 "shirudo-upatch") &&
			 !strcmp(chain_upatch_tag(UPATCH_TYPE_SIGNED_BPF,
						  false),
				 "shirudo-unload") &&
			 !strcmp(chain_upatch_tag(UPATCH_TYPE_JAVA, true),
				 "shirudo-java") &&
			 !strcmp(chain_upatch_tag(UPATCH_TYPE_JAVA, false),
				 "shirudo-java-unload"),
			 "tagUpatch, tagUnload, tagJava and tagJavaUnload");
}

/* keyBytes: the tag and its NUL, then the certificate's digest. */
static void key_event(void)
{
	static const char tag[] = "shirudo-key-revoke";
	__u8 *cert = any_bytes(32), event[32];
	size_t at = 0;
	int ret;

	start();
	ret = chain_key_event(tag, cert, event);
	if (!ret) {
		check_tag(tag, &at);
		check_bytes(cert, 32, &at);
		check_end(at);
	}
	check_result(ret, 1, event);
}

/*
 * treeBytes: the tag and its NUL, be64 (u64OfS64 seq), which read back
 * most significant byte first is seq modulo 2^64, and the digest.
 */
static void tree_event(void)
{
	__u8 *operation = any_bytes(32), event[32];
	size_t at = 0, i;
	__u64 u, v = 0;
	__s64 seq;
	int ret;

	u = seq >= 0 ? (__u64)seq :
	    (__u64)(seq + INT64_MAX + 1) + ((__u64)INT64_MAX + 1);
	start();
	ret = chain_tree_event(seq, operation, event);
	if (!ret) {
		check_tag("shirudo-tree", &at);
		for (i = 0; i < 8; i++)
			v = v * 256 + hashed[at + i];
		__CPROVER_assert(v == u,
				 "seq modulo 2^64, most significant first");
		at += 8;
		check_bytes(operation, 32, &at);
		check_end(at);
	}
	check_result(ret, 1, event);
}

/*
 * leaveBytes: the tag and its NUL, be64 (u64OfS64 seq), the projection
 * root, and the tree ID up to strnlen(tree_id, CHAIN_TREE_ID_MAX).
 */
static void tree_leave_event(void)
{
	size_t cut = min_t(size_t, LEN, CHAIN_TREE_ID_MAX), at = 0, i;
	__u8 *root = any_bytes(32), event[32];
	char *tree_id = any_name();
	__u64 u, v = 0;
	__s64 seq;
	int ret;

	u = seq >= 0 ? (__u64)seq :
	    (__u64)(seq + INT64_MAX + 1) + ((__u64)INT64_MAX + 1);
	start();
	ret = chain_tree_leave_event(tree_id, seq, root, event);
	if (!ret) {
		check_tag("shirudo-tree-leave", &at);
		for (i = 0; i < 8; i++)
			v = v * 256 + hashed[at + i];
		__CPROVER_assert(v == u,
				 "seq modulo 2^64, most significant first");
		at += 8;
		check_bytes(root, 32, &at);
		check_bytes(tree_id, cut, &at);
		check_end(at);
	}
	check_result(ret, 1, event);
}

static bool program_char(char c)
{
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
	       (c >= '0' && c <= '9') || c == '_';
}

/*
 * linkBytes: the tag and its NUL, the payload, be32 ifindex, the category
 * and the program each with its NUL, and the name up to
 * strnlen(name, UPATCH_NAME_MAX).
 */
static void check_link(const __u8 *payload, __u32 ifindex, const char *category,
		       const char *program, const char *name)
{
	size_t cut = min_t(size_t, LEN, UPATCH_NAME_MAX), at = 0, i;
	__u32 v = 0;

	check_tag("shirudo-link-refused", &at);
	check_bytes(payload, 32, &at);
	for (i = 0; i < 4; i++)
		v = v * 256 + hashed[at + i];
	__CPROVER_assert(v == ifindex, "ifindex, most significant first");
	at += 4;
	check_tag(category, &at);
	check_tag(program, &at);
	check_bytes(name, cut, &at);
	check_end(at);
}

static void check_link_refusal(int ret, const __u8 event[32])
{
	size_t i;

	__CPROVER_assert(ret == -EINVAL && !calls,
			 "refuses what it cannot spell, and hashes nothing");
	for (i = 0; i < 32; i++)
		__CPROVER_assert(!event[i], "zeros for a refusal");
}

/*
 * One category and any device index, with a program whose length is a
 * constant, which keeps every offset behind it one. category is a literal,
 * one call each: CBMC 5.95 copies wrong bytes from a literal the data
 * chooses.
 */
static void link_refused_category(const char *category, bool known)
{
	__u8 *payload = any_bytes(32), event[32];
	char *name = any_name();
	__u32 ifindex;
	int ret;

	start();
	ret = chain_link_refused_event(name, payload, "p", ifindex, category,
				       event);
	if (!known || !ifindex) {
		check_link_refusal(ret, event);
		return;
	}
	if (!ret)
		check_link(payload, ifindex, category, "p", name);
	check_result(ret, 1, event);
}

/* Any program of up to PROGRAM bytes, under one category. */
static void link_refused_program(void)
{
	__u8 *payload = any_bytes(32), event[32];
	char *program = any_bytes(PROGRAM + 1);
	char *name = any_name();
	bool valid = true;
	size_t n;
	int ret;

	__CPROVER_assume(!program[PROGRAM]);
	for (n = 0; n < PROGRAM && program[n]; n++)
		valid = valid && program_char(program[n]);
	start();
	ret = chain_link_refused_event(name, payload, program, 1,
				       "xdp_device_occupied", event);
	if (!valid || !n) {
		check_link_refusal(ret, event);
		return;
	}
	if (!ret)
		check_link(payload, 1, "xdp_device_occupied", program, name);
	check_result(ret, 1, event);
}

/* A program of CHAIN_LINK_PROGRAM_MAX bytes is the longest. */
static void link_refused_program_bound(void)
{
	static const char longest[] =
		"ppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppp";
	static const char longer[] =
		"pppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppp";
	__u8 *payload = any_bytes(32), event[32];
	char *name = any_name();
	int ret;

	__CPROVER_assert(sizeof(longest) == CHAIN_LINK_PROGRAM_MAX + 1 &&
			 sizeof(longer) == CHAIN_LINK_PROGRAM_MAX + 2,
			 "63 and 64 bytes");
	start();
	ret = chain_link_refused_event(name, payload, longer, 1,
				       "xdp_device_occupied", event);
	__CPROVER_assert(ret == -EINVAL && !calls, "a 64-byte program");
	start();
	ret = chain_link_refused_event(name, payload, longest, 1,
				       "xdp_device_occupied", event);
	__CPROVER_assert(ret || calls == 1, "a 63-byte program is hashed");
	check_result(ret, 1, event);
}

/*
 * uprobeBytes: the tag and its NUL, the payload, be32 offset, then the
 * category, the program and the build ID each with its NUL, and the name
 * up to strnlen(name, UPATCH_NAME_MAX).
 */
static void check_uprobe(const __u8 *payload, __u32 offset, const char *category,
			 const char *program, const char *build_id,
			 const char *name)
{
	size_t cut = min_t(size_t, LEN, UPATCH_NAME_MAX), at = 0, i;
	__u32 v = 0;

	check_tag("shirudo-uprobe-refused", &at);
	check_bytes(payload, 32, &at);
	for (i = 0; i < 4; i++)
		v = v * 256 + hashed[at + i];
	__CPROVER_assert(v == offset, "offset, most significant first");
	at += 4;
	check_tag(category, &at);
	check_tag(program, &at);
	check_tag(build_id, &at);
	check_bytes(name, cut, &at);
	check_end(at);
}

/* One category and any offset; category is a literal, as for a device. */
static void uprobe_refused_category(const char *category, bool known)
{
	__u8 *payload = any_bytes(32), event[32];
	char *name = any_name();
	__u32 offset;
	int ret;

	start();
	ret = chain_uprobe_refused_event(name, payload, "p", "0f", offset,
					 category, event);
	if (!known) {
		check_link_refusal(ret, event);
		return;
	}
	if (!ret)
		check_uprobe(payload, offset, category, "p", "0f", name);
	check_result(ret, 1, event);
}

static bool build_id_char(char c)
{
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
}

/* Any build ID of up to BUILD_ID bytes, under one category. */
static void uprobe_refused_build_id(void)
{
	__u8 *payload = any_bytes(32), event[32];
	char *build_id = any_bytes(BUILD_ID + 1);
	char *name = any_name();
	bool valid = true;
	size_t n;
	int ret;

	__CPROVER_assume(!build_id[BUILD_ID]);
	for (n = 0; n < BUILD_ID && build_id[n]; n++)
		valid = valid && build_id_char(build_id[n]);
	start();
	ret = chain_uprobe_refused_event(name, payload, "p", build_id, 1,
					 "uprobe_refused", event);
	if (!valid || !n || n % 2) {
		check_link_refusal(ret, event);
		return;
	}
	if (!ret)
		check_uprobe(payload, 1, "uprobe_refused", "p", build_id, name);
	check_result(ret, 1, event);
}

#define HEX16	"0123456789abcdef"
#define HEX64	HEX16 HEX16 HEX16 HEX16

/*
 * A build ID of CHAIN_LINK_BUILD_ID_MAX digits is the longest, and the
 * program is held to the bound of a device's.
 */
static void uprobe_refused_bounds(void)
{
	static const char longest[] = HEX64 HEX64;
	static const char longer[] = HEX64 HEX64 "01";
	static const char program[] =
		"pppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppp";
	__u8 *payload = any_bytes(32), event[32];
	char *name = any_name();
	int ret;

	__CPROVER_assert(sizeof(longest) == CHAIN_LINK_BUILD_ID_MAX + 1 &&
			 sizeof(longer) == CHAIN_LINK_BUILD_ID_MAX + 3 &&
			 sizeof(program) == CHAIN_LINK_PROGRAM_MAX + 2,
			 "128 and 130 digits, and a 64-byte program");
	start();
	ret = chain_uprobe_refused_event(name, payload, "p", longer, 1,
					 "uprobe_refused", event);
	__CPROVER_assert(ret == -EINVAL && !calls, "a build ID of 130 digits");
	start();
	ret = chain_uprobe_refused_event(name, payload, program, "0f", 1,
					 "uprobe_refused", event);
	__CPROVER_assert(ret == -EINVAL && !calls, "a 64-byte program");
	start();
	ret = chain_uprobe_refused_event(name, payload, "p", longest, 1,
					 "uprobe_refused", event);
	__CPROVER_assert(ret || calls == 1, "a build ID of 128 digits is hashed");
	check_result(ret, 1, event);
}

/* fold: the register and the event. */
static void fold(void)
{
	__u8 *chain = any_bytes(32), *event = any_bytes(32), was[32];
	size_t at = 0;
	int ret;

	memcpy(was, chain, 32);
	start();
	ret = chain_fold(chain, event);
	if (!ret) {
		check_bytes(was, 32, &at);
		check_bytes(event, 32, &at);
		check_end(at);
	}
	check_result(ret, 1, chain);
}

/* historyBytes: the tag and its NUL, the root before and the digest. */
static void history_step(void)
{
	__u8 *prev = any_bytes(32), *operation = any_bytes(32), root[32];
	size_t at = 0;
	int ret;

	start();
	ret = chain_history_step(prev, operation, root);
	if (!ret) {
		check_tag("shirudo-tree-history", &at);
		check_bytes(prev, 32, &at);
		check_bytes(operation, 32, &at);
		check_end(at);
	}
	check_result(ret, 1, root);
}

/*
 * chain_init_event() of an empty set: initBytes, the tag and its NUL, the
 * certificate digest, the digest of the empty listing and the tree root.
 */
static void init_event(void)
{
	__u8 *cert = any_bytes(32), *root = any_bytes(32);
	__u8 set_digest[32], event[32];
	struct measured_upatch set[1];
	size_t at = 0, i;
	int ret;

	start();
	ret = chain_init_event(cert, set, 0, root, set_digest, event);
	if (ret) {
		check_result(ret, 2, event);
		return;
	}
	__CPROVER_assert(prev_len == 0, "an empty listing");
	for (i = 0; i < 32; i++)
		__CPROVER_assert(set_digest[i] == prev_digest[i],
				 "the listing's digest");
	check_tag("shirudo-init", &at);
	check_bytes(cert, 32, &at);
	check_bytes(prev_digest, 32, &at);
	check_bytes(root, 32, &at);
	check_end(at);
	check_result(ret, 2, event);
}

void harness(void)
{
	upatch_tags();
	upatch_event("shirudo-upatch");
	upatch_event("shirudo-unload");
	upatch_event("shirudo-java");
	upatch_event("shirudo-java-unload");
	key_event();
	tree_event();
	tree_leave_event();
	link_refused_category("xdp_device_occupied", true);
	/* The name's cut needs one category; the rest go with short names. */
	if (LEN + 1 < UPATCH_NAME_MAX) {
		link_refused_category("xdp_native_unsupported", true);
		link_refused_category("xdp_multibuf_unsupported", true);
		link_refused_category("xdp_driver_refused", true);
		link_refused_category("tcx_chain_full", true);
		link_refused_category("attach_scope_mismatch", false);
		link_refused_category("", false);
	}
	/* A program's length moves the name behind it, which one byte of name shows. */
	if (LEN == 1)
		link_refused_program();
	link_refused_program_bound();
	uprobe_refused_category("uprobe_refused", true);
	if (LEN + 1 < UPATCH_NAME_MAX) {
		uprobe_refused_category("uprobe_site_mismatch", true);
		uprobe_refused_category("attach_target_overlay", true);
		uprobe_refused_category("xdp_device_occupied", false);
		uprobe_refused_category("", false);
	}
	if (LEN == 1)
		uprobe_refused_build_id();
	uprobe_refused_bounds();
	fold();
	history_step();
	init_event();
}
