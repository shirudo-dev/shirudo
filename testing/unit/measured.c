// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <unistd.h>

#include <shirudo/string.h>

#include "chain.h"
#include "crypto.h"
#include "eventlog.h"
#include "hex.h"
#include "io.h"
#include "json.h"
#include "measured.h"
#include "measured_test.h"
#include "unit.h"

#define BPF	UPATCH_TYPE_SIGNED_BPF
#define JAVA	UPATCH_TYPE_JAVA
#define PAYLOAD "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
#define OTHER	"ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100"

/* The register a case's log folds to, as the TPM would report it. */
static struct chain_live live;
static char dir[4096], log_path[4200], pending_path[4200];
static int log_fd = -1;

int __wrap_chain_live(struct chain_live *out)
{
	*out = live;
	return 0;
}

static void use_log(void)
{
	const char *tmp = getenv("TMPDIR");

	ASSERT_TRUE(strsprintf(dir, sizeof(dir),
			       "%s/shirudo-unit-measured-XXXXXX",
			       tmp && tmp[0] ? tmp : "/tmp") > 0);
	ASSERT_TRUE(mkdtemp(dir));
	ASSERT_TRUE(strsprintf(log_path, sizeof(log_path), "%s/eventlog",
			       dir) > 0);
	ASSERT_TRUE(strsprintf(pending_path, sizeof(pending_path),
			       "%s/pending", dir) > 0);
	ASSERT_EQ(setenv("SHIRUDO_EVENTLOG_PATH", log_path, 1), 0);
	ASSERT_EQ(setenv("SHIRUDO_EVENTLOG_PENDING_PATH", pending_path, 1), 0);
	log_fd = open(log_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	ASSERT_TRUE(log_fd >= 0);
	memset(&live, 0, sizeof(live));
	memset(live.name, 0x5a, sizeof(live.name));
	live.reset_count = 7;
}

static void drop_log(void)
{
	close(log_fd);
	unlink(log_path);
	rmdir(dir);
}

/* Appends the record e holds, which the register takes as event. */
static void log_record(struct json_emit *e, const __u8 event[32], bool fold)
{
	json_obj_close(e);
	ASSERT_EQ(e->err, 0);
	ASSERT_EQ(write_complete(log_fd, e->buf, strlen(e->buf)), 0);
	ASSERT_EQ(write_complete(log_fd, "\n", 1), 0);
	if (fold)
		ASSERT_EQ(chain_fold(live.value, event), 0);
}

/* An init record of the live register, which starts the fold over. */
static void log_init(void)
{
	__u8 cert[32] = {}, root[32] = {}, set_digest[32], event[32];
	char buf[1024], name_hex[2 * TPM_NAME_LEN + 1], zero_hex[65];
	struct json_emit e = { .buf = buf, .cap = sizeof(buf) };

	ASSERT_EQ(chain_init_event(cert, NULL, 0, root, set_digest, event), 0);
	hex_encode(live.name, sizeof(live.name), name_hex);
	hex_encode(cert, sizeof(cert), zero_hex);
	eventlog_record_open(&e, "init", event);
	json_kv_int(&e, "tpm_reset_count", live.reset_count);
	json_kv_string(&e, "cert_sha256", zero_hex);
	json_kv_string(&e, "tree_root", zero_hex);
	json_arr_open(&e, "set");
	json_arr_close(&e);
	json_kv_string(&e, "nv_name", name_hex);
	memset(live.value, 0, sizeof(live.value));
	log_record(&e, event, true);
}

static void upatch_fields(struct json_emit *e, const char *name,
			  const char *payload_hex)
{
	json_obj_open_key(e, "upatch");
	json_kv_string(e, "name", name);
	json_kv_string(e, "payload_sha256", payload_hex);
	json_obj_close(e);
}

static void log_load(const char *name, const char *payload_hex)
{
	__u8 payload[32], event[32];
	char buf[1024];
	struct json_emit e = { .buf = buf, .cap = sizeof(buf) };

	ASSERT_EQ(hex_decode(payload_hex, payload, sizeof(payload)), 0);
	ASSERT_EQ(chain_upatch_event("shirudo-upatch", name, payload, event),
		  0);
	eventlog_record_open(&e, "upatch_load", event);
	upatch_fields(&e, name, payload_hex);
	log_record(&e, event, true);
}

/*
 * A link_refused record whose digest is the event of measured_ifindex:
 * the record's own, unless a case writes one that does not derive.
 */
static void log_refused(const char *name, const char *payload_hex,
			const char *program, __u32 ifindex,
			__u32 measured_ifindex, const char *category)
{
	__u8 payload[32], event[32];
	char buf[1024];
	struct json_emit e = { .buf = buf, .cap = sizeof(buf) };

	ASSERT_EQ(hex_decode(payload_hex, payload, sizeof(payload)), 0);
	ASSERT_EQ(chain_link_refused_event(name, payload, program,
					   measured_ifindex,
					   "xdp_device_occupied", event), 0);
	if (chain_link_refusal(category))
		ASSERT_EQ(chain_link_refused_event(name, payload, program,
						   measured_ifindex, category,
						   event), 0);
	eventlog_record_open(&e, "link_refused", event);
	upatch_fields(&e, name, payload_hex);
	json_obj_open_key(&e, "link");
	json_kv_string(&e, "program", program);
	json_kv_int(&e, "ifindex", ifindex);
	json_kv_string(&e, "device", "eth0");
	json_kv_string(&e, "category", category);
	json_obj_close(&e);
	log_record(&e, event, true);
}

/*
 * The same of a link into a file, with the event of measured_offset. An
 * ifindex other than 0 gives a record that names a device as well, which
 * no writer does.
 */
static void log_file_refused(const char *name, const char *payload_hex,
			     const char *program, const char *build_id,
			     __u32 offset, __u32 measured_offset,
			     const char *category, __u32 ifindex)
{
	__u8 payload[32], event[32];
	char buf[1024];
	struct json_emit e = { .buf = buf, .cap = sizeof(buf) };

	ASSERT_EQ(hex_decode(payload_hex, payload, sizeof(payload)), 0);
	ASSERT_EQ(chain_uprobe_refused_event(name, payload, program, build_id,
					     measured_offset, "uprobe_refused",
					     event), 0);
	if (chain_uprobe_refusal(category))
		ASSERT_EQ(chain_uprobe_refused_event(name, payload, program,
						     build_id, measured_offset,
						     category, event), 0);
	eventlog_record_open(&e, "link_refused", event);
	upatch_fields(&e, name, payload_hex);
	json_obj_open_key(&e, "link");
	json_kv_string(&e, "program", program);
	if (ifindex)
		json_kv_int(&e, "ifindex", ifindex);
	json_kv_string(&e, "build_id", build_id);
	json_kv_int(&e, "offset", offset);
	json_kv_string(&e, "category", category);
	json_obj_close(&e);
	log_record(&e, event, true);
}

/* An init event lists each upatch once, by a name a upatch can have. */
static void set_takes_each_upatch_once(void)
{
	struct measured_upatch set[2];
	size_t n = 0;

	EXPECT_EQ(measured_set_add(set, &n, 2, "a", PAYLOAD, BPF), 0);
	EXPECT_EQ(measured_set_add(set, &n, 2, "a", PAYLOAD, BPF), -EEXIST);
	EXPECT_EQ(measured_set_add(set, &n, 2, "a", PAYLOAD, JAVA), -EEXIST);
	EXPECT_EQ(measured_set_add(set, &n, 2, "a\n" PAYLOAD " b", PAYLOAD,
				   BPF), -EINVAL);
	EXPECT_EQ(measured_set_add(set, &n, 2, "b", "00", BPF), -EINVAL);
	EXPECT_EQ(measured_set_add(set, &n, 2, "b", PAYLOAD, 3), -EINVAL);
	EXPECT_EQ(measured_set_add(set, &n, 2, "b", PAYLOAD, JAVA), 0);
	EXPECT_EQ(measured_set_add(set, &n, 2, "c", PAYLOAD, BPF), -E2BIG);
	ASSERT_EQ(n, 2);
	EXPECT_STREQ(set[0].name, "a");
	EXPECT_UEQ(set[0].type, BPF);
	EXPECT_STREQ(set[1].payload_hex, PAYLOAD);
	EXPECT_UEQ(set[1].type, JAVA);
}

static void member_type_is_bpf_or_java(void)
{
	__u32 type = 0;

	EXPECT_EQ(measured_member_type("", &type), 0);
	EXPECT_UEQ(type, BPF);
	EXPECT_EQ(measured_member_type("java", &type), 0);
	EXPECT_UEQ(type, JAVA);
	EXPECT_EQ(measured_member_type("bpf", &type), -EINVAL);
	EXPECT_EQ(measured_member_type("Java", &type), -EINVAL);
}

/*
 * A Java member lists with its prefix, so a set that differs only in a
 * member's type gives another init event.
 */
static void init_event_tells_java_from_bpf(void)
{
	__u8 cert[32] = {}, root[32] = {}, digest[32], want[32];
	__u8 bpf_event[32], java_event[32];
	static const char listing[] = "java " PAYLOAD " a\n";
	struct measured_upatch set[1] = {
		{ .name = "a", .payload_hex = PAYLOAD, .type = BPF },
	};

	ASSERT_EQ(chain_init_event(cert, set, 1, root, digest, bpf_event), 0);
	set[0].type = JAVA;
	ASSERT_EQ(chain_init_event(cert, set, 1, root, digest, java_event), 0);
	EXPECT_TRUE(memcmp(bpf_event, java_event, sizeof(bpf_event)));
	ASSERT_EQ(sha256_buffer(listing, sizeof(listing) - 1, want), 0);
	EXPECT_MEMEQ(digest, want, sizeof(want));
}

/*
 * A boot notes a refusal once for a upatch's program and its category,
 * whatever device gave it, and a refusal leaves the loaded set alone.
 */
static void boot_set_holds_each_kind_of_refusal(void)
{
	struct measured_set *set;

	use_log();
	log_init();
	log_load("foo", PAYLOAD);
	log_refused("foo", PAYLOAD, "xdp_a", 3, 3, "xdp_device_occupied");
	log_refused("foo", PAYLOAD, "xdp_a", 4, 4, "xdp_device_occupied");
	log_refused("foo", PAYLOAD, "xdp_b", 3, 3, "xdp_driver_refused");
	ASSERT_EQ(measured_set_boot(&set), 0);
	EXPECT_TRUE(measured_holds(set, "foo", PAYLOAD));
	EXPECT_TRUE(measured_link_refused(set, "foo", PAYLOAD, "xdp_a",
					  "xdp_device_occupied"));
	EXPECT_TRUE(measured_link_refused(set, "foo", PAYLOAD, "xdp_b",
					  "xdp_driver_refused"));
	EXPECT_FALSE(measured_link_refused(set, "foo", PAYLOAD, "xdp_a",
					   "xdp_driver_refused"));
	EXPECT_FALSE(measured_link_refused(set, "foo", PAYLOAD, "xdp_b",
					   "xdp_device_occupied"));
	EXPECT_FALSE(measured_link_refused(set, "foo", OTHER, "xdp_a",
					   "xdp_device_occupied"));
	EXPECT_FALSE(measured_link_refused(set, "bar", PAYLOAD, "xdp_a",
					   "xdp_device_occupied"));
	measured_set_free(set);
	drop_log();
}

/* A refusal of a upatch that is not loaded, as a load it failed leaves. */
static void refusal_needs_no_load_record(void)
{
	struct measured_set *set;

	use_log();
	log_init();
	log_refused("foo", PAYLOAD, "xdp_a", 3, 3, "xdp_native_unsupported");
	ASSERT_EQ(measured_set_boot(&set), 0);
	EXPECT_FALSE(measured_holds(set, "foo", PAYLOAD));
	EXPECT_TRUE(measured_link_refused(set, "foo", PAYLOAD, "xdp_a",
					  "xdp_native_unsupported"));
	measured_set_free(set);
	drop_log();
}

/* The register's init record starts the refusals over, as it does the set. */
static void refusals_before_the_init_record_do_not_count(void)
{
	struct measured_set *set;

	use_log();
	log_init();
	log_refused("foo", PAYLOAD, "xdp_a", 3, 3, "xdp_device_occupied");
	log_init();
	ASSERT_EQ(measured_set_boot(&set), 0);
	EXPECT_FALSE(measured_link_refused(set, "foo", PAYLOAD, "xdp_a",
					   "xdp_device_occupied"));
	measured_set_free(set);
	drop_log();
}

/*
 * The digest covers the device's index and the category: a record that
 * names another of either is refused, though the fold closes.
 */
static void refusal_record_must_derive(void)
{
	struct measured_set *set = NULL;

	use_log();
	log_init();
	log_refused("foo", PAYLOAD, "xdp_a", 4, 3, "xdp_device_occupied");
	EXPECT_EQ(measured_set_boot(&set), -EBADMSG);
	EXPECT_FALSE(set);
	drop_log();

	use_log();
	log_init();
	log_refused("foo", PAYLOAD, "xdp_a", 3, 3, "attach_scope_mismatch");
	EXPECT_EQ(measured_set_boot(&set), -EINVAL);
	EXPECT_FALSE(set);
	drop_log();
}

#define BUILD_ID	"9512711d7e2d4f6c8a3b5d0e1f2a3b4c5d6e7f80"

/* A file's refusal is noted as a device's is, by program and category. */
static void boot_set_holds_a_refusal_of_a_file(void)
{
	struct measured_set *set = NULL;

	use_log();
	log_init();
	log_load("foo", PAYLOAD);
	log_file_refused("foo", PAYLOAD, "on_call", BUILD_ID, 0x35920, 0x35920,
			 "uprobe_refused", 0);
	log_file_refused("foo", PAYLOAD, "on_ret", BUILD_ID, 0, 0,
			 "uprobe_site_mismatch", 0);
	ASSERT_EQ(measured_set_boot(&set), 0);
	EXPECT_TRUE(measured_holds(set, "foo", PAYLOAD));
	EXPECT_TRUE(measured_link_refused(set, "foo", PAYLOAD, "on_call",
					  "uprobe_refused"));
	EXPECT_TRUE(measured_link_refused(set, "foo", PAYLOAD, "on_ret",
					  "uprobe_site_mismatch"));
	EXPECT_FALSE(measured_link_refused(set, "foo", PAYLOAD, "on_call",
					   "uprobe_site_mismatch"));
	measured_set_free(set);
	drop_log();
}

/*
 * The digest covers the offset, the build ID and the category, and a
 * record names a device or a place in a file, never both.
 */
static void file_refusal_record_must_derive(void)
{
	struct measured_set *set = NULL;

	use_log();
	log_init();
	log_file_refused("foo", PAYLOAD, "on_call", BUILD_ID, 0x35921, 0x35920,
			 "uprobe_refused", 0);
	EXPECT_EQ(measured_set_boot(&set), -EBADMSG);
	EXPECT_FALSE(set);
	drop_log();

	use_log();
	log_init();
	log_file_refused("foo", PAYLOAD, "on_call", BUILD_ID, 0x35920, 0x35920,
			 "xdp_device_occupied", 0);
	EXPECT_EQ(measured_set_boot(&set), -EINVAL);
	EXPECT_FALSE(set);
	drop_log();

	use_log();
	log_init();
	log_file_refused("foo", PAYLOAD, "on_call", BUILD_ID, 0x35920, 0x35920,
			 "uprobe_refused", 3);
	EXPECT_EQ(measured_set_boot(&set), -EINVAL);
	EXPECT_FALSE(set);
	drop_log();
}

static const struct unit_case cases[] = {
	UNIT_CASE(set_takes_each_upatch_once),
	UNIT_CASE(member_type_is_bpf_or_java),
	UNIT_CASE(init_event_tells_java_from_bpf),
	UNIT_CASE(boot_set_holds_each_kind_of_refusal),
	UNIT_CASE(refusal_needs_no_load_record),
	UNIT_CASE(refusals_before_the_init_record_do_not_count),
	UNIT_CASE(refusal_record_must_derive),
	UNIT_CASE(boot_set_holds_a_refusal_of_a_file),
	UNIT_CASE(file_refusal_record_must_derive),
	{}
};

UNIT_SUITE(measured, cases);
