# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo

from pathlib import Path
import re
import sys

from slice_source import block_pattern, function_pattern

repo = Path(sys.argv[1])

def definition(file, name):
    text = (repo / file).read_text()
    match = re.search(function_pattern(re.escape(name)), text, re.M | re.S)
    if match is None:
        raise ValueError(f"{name} in {file}")
    return match.group()

def block(file, head):
    text = (repo / file).read_text()
    return re.search(block_pattern(re.escape(head)), text, re.M | re.S).group()

def macro(file, name):
    text = (repo / file).read_text()
    return re.search(rf"^#define\s+{name}\b[^\n]*(?<=\\)\n[^\n]*|^#define\s+{name}\b[^\n]*", text, re.M).group()

def defs(file, *names):
    return [definition(file, name) for name in names]

def write(name, *parts):
    Path(name + ".c").write_text(base + "\n\n".join(parts) + "\n")

base = """typedef __SIZE_TYPE__ size_t;
typedef __PTRDIFF_TYPE__ ssize_t;
typedef unsigned char __u8;
typedef unsigned int __u32;
typedef unsigned long long __u64;
typedef _Bool bool;
#define false 0
#define true 1
#define NULL ((void *)0)
#define EINVAL 22
#define E2BIG 7
#define ENOSPC 28
#define ERANGE 34
#define ENAMETOOLONG 36
extern size_t strlen(const char *);
extern size_t strnlen(const char *, size_t);
extern int strcmp(const char *, const char *);
extern int strncmp(const char *, const char *, size_t);
extern char *strchr(const char *, int);
extern void *memcpy(void *, const void *, size_t);
extern void *memset(void *, int, size_t);
extern int sha256_buffer(const void *, size_t, __u8 *);
"""
sh = "include/shirudo/string.h"
over = "include/shirudo/overflow.h"
up = "include/shirudo/upatch.h"
write("hex_encoder", *defs("util/hex.c", "hex_encode"))
write("pin_codec", *defs("util/paths.h", "upatch_bpffs_name", "upatch_name_from_bpffs"),
      "int (*retain_encode)(char *, size_t, const char *) = upatch_bpffs_name;",
      "int (*retain_decode)(char *, size_t, const char *) = upatch_name_from_bpffs;")
write("archive_paths", macro(sh, "span_equals"), macro(sh, "str_has_prefix"),
      *defs("util/bpm_package.c", "bpm_archive_rel_ok", "package_member_name_ok"),
      "bool (*retain_member)(const char *, const char *) = package_member_name_ok;")
write("release_prefix", *defs(sh, "str_after_prefix"),
      *defs("util/kernel_release.c", "kernel_release_prefix_matches"))
write("upatch_name", "#define NAME_MAX 255", *defs("util/upatch.c", "upatch_name_valid"))
write("utf8", *defs("util/string.c", "utf8_width"))
write("json_reader", macro("util/json.h", "JSON_MAX_STRING_BYTES"),
      block("util/json.c", "struct pctx"), *defs("util/hex.c", "hex_nibble"),
      *defs("util/string.c", "utf8_width"),
      *defs("util/json.c", "hex4", "emit_byte", "utf8_emit", "parse_string"),
      "int (*retain_reader)(struct pctx *, char *, size_t) = parse_string;")
write("measured", *(macro(up, name) for name in ("UPATCH_NAME_MAX", "UPATCH_PAYLOAD_HASH_LEN")),
      macro("util/measured.h", "MEASURED_MAX"), "extern ssize_t strscpy(char *, const char *, size_t);",
      block("util/eventlog.h", "enum eventlog_upatch_event"),
      *(block("util/measured.c", "struct " + name) for name in ("measured_entry", "measured_set")),
      *defs("util/measured.c", "measured_event", "measured_holds"),
      "int (*retain_event)(enum eventlog_upatch_event, const char *, const char *, void *) = measured_event;")
write("chain_history", *defs("util/chain_history.c", "chain_history_step"))
write("chain_upatch", macro(up, "UPATCH_NAME_MAX"), *defs("util/chain.c", "chain_upatch_event"))
write("number", "#define EXPORT_FOR_CLIGHT",
      (Path(__file__).resolve().parent / "overflow_shim.h").read_text().rstrip(),
      "#define __must_check", *(macro(over, name) for name in ("check_mul_overflow", "check_add_overflow")),
      *defs(over, "__must_check_overflow"), *defs("util/string.c", "digit_value", "parse_base",
      "parse_u64", "parse_x64"))

Path("fold.c").write_text(
    "typedef unsigned char __u8;\n"
    "typedef __SIZE_TYPE__ size_t;\n"
    "extern void *memcpy(void *, const void *, size_t);\n"
    "extern int sha256_buffer(const void *, size_t, __u8 *);\n\n"
    + definition("util/chain.c", "chain_fold") + "\n"
)
Path("tag.c").write_text(
    "typedef unsigned int __u32;\n"
    "typedef _Bool bool;\n"
    "#define NULL ((void *)0)\n"
    + block(up, "enum upatch_type") + "\n"
    + definition("util/chain.c", "chain_upatch_tag") + "\n"
)

eventlog = "util/eventlog.c"
membership = []
membership_hex = "extern void hex_encode(const __u8 *, size_t, char *);"
if re.search(function_pattern("upatches_member"), (repo / eventlog).read_text(), re.M | re.S):
    membership = [
        membership_hex,
        definition(eventlog, "upatches_member"),
    ]
write("eventlog_member", macro(up, "UPATCH_PAYLOAD_HASH_LEN"),
      "extern bool upatch_name_valid(const char *);",
      "extern int hex_decode(const char *, __u8 *, size_t);",
      *defs("util/upatch.c", "upatch_member_valid"), macro(up, "UPATCH_NAME_MAX"),
      block("util/eventlog.h", "enum eventlog_upatch_event"),
      block("util/json.h", "enum json_vtype"), block("util/json.h", "struct json_field"),
      block(eventlog, "struct upatches_ctx"), block(eventlog, "struct upatches_set"),
      *membership,
      *defs(eventlog, "upatches_set_entry"),
      "int (*retain_set_entry)(void *) = upatches_set_entry;")

records = re.search(r"^static const struct \{\n.*?^\};",
                    (repo / eventlog).read_text(), re.M | re.S).group()
assert "upatch_records[]" in records
write("eventlog_types", "#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))",
      block(up, "enum upatch_type"), records,
      *defs(eventlog, "eventlog_upatch_record_parse", "eventlog_upatch_record"))

json = "util/json.h"
write("eventlog_line", "#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))",
      *(macro(up, name) for name in ("UPATCH_NAME_MAX", "UPATCH_PAYLOAD_HASH_LEN")),
      block("util/eventlog.h", "enum eventlog_upatch_event"),
      block(json, "enum json_vtype"),
      *(block(json, "struct " + name) for name in ("json_array", "json_field")),
      *(block(eventlog, "struct " + name) for name in ("upatches_ctx", "upatches_set")),
      "extern int json_parse(const char *, size_t, struct json_field *, size_t);",
      "extern bool eventlog_upatch_record_parse(const char *, __u32 *, bool *);",
      *(
          ["extern bool upatch_name_valid(const char *);",
           "extern int hex_decode(const char *, __u8 *, size_t);", *membership]
          if membership else ["extern bool upatch_member_valid(const char *, const char *);"]
      ),
      *defs(eventlog, "upatches_set_entry", "upatches_line"),
      "int (*retain_line)(const char *, size_t, bool, void *) = upatches_line;")

write("semver_compare", block("util/bpm_package.c", "struct semver"),
      "extern bool semver_parse(const char *, struct semver *);",
      "extern int prerelease_compare(const char *, size_t, const char *, size_t);",
      *defs("util/bpm_package.c", "bpm_semver_compare"))

write("prerelease_compare", "#define min(a, b) ((a) < (b) ? (a) : (b))",
      "extern void *memchr(const void *, int, size_t);",
      "extern int memcmp(const void *, const void *, size_t);",
      "extern size_t digits(const char *, size_t);",
      *defs("util/bpm_package.c", "prerelease_compare"),
      "int (*retain_prerelease)(const char *, size_t, const char *, size_t) = prerelease_compare;")

write("semver_parse", "#define UINT64_MAX 18446744073709551615ULL",
      block("util/bpm_package.c", "struct semver"),
      "extern int isalnum(int);",
      "extern size_t digits(const char *, size_t);",
      "extern size_t span_until(const char *, size_t, const char *);",
      "extern int parse_u64(const char *, size_t, __u64, __u64 *);",
      *defs("util/bpm_package.c", "semver_identifiers", "semver_parse"),
      "bool (*retain_semver_parse)(const char *, struct semver *) = semver_parse;")

write("hex_decode", "extern size_t size_mul(size_t, size_t);",
      "extern size_t size_add(size_t, size_t);",
      *defs("util/hex.c", "hex_nibble", "hex_decode", "hex_decode_max"))

attest = "util/attest.c"
attest_prefix = ["typedef long long __s64;", "#define UINT32_MAX 4294967295U"]
for header, names in (
    (up, ("UPATCH_NAME_MAX",)),
    ("include/shirudo/tpm.h", ("TPM_NV_RSA_BYTES", "TPM_NAME_LEN")),
    ("util/tpm.h", ("TPM_PUBLIC_MAX", "TPM_ATTEST_MAX", "TPM_SIGNATURE_MAX")),
    ("util/tpm_wire.h", ("TPM_CREDENTIAL_LEN",)),
    ("util/attest.h", ("ATTEST_NONCE_MAX",)),
    ("util/chain.h", ("CHAIN_ANCHOR_MAX",)),
    (attest, ("RECORDS_MAX",)),
):
    attest_prefix.extend(macro(header, name) for name in names)
wire = "util/tpm_wire.h"
wire_text = (repo / wire).read_text()
for name in ("TPM_SHA384_LEN", "TPM_EK_NAME_LEN", "TPM_P384_BYTES"):
    if re.search(r"^#define\s+" + name + r"\b", wire_text, re.M):
        attest_prefix.append(macro(wire, name))
attest_signed = []
if re.search(block_pattern("struct signed_fields"), (repo / attest).read_text(), re.M | re.S):
    attest_signed = [
        block("util/tpm.h", "struct tpm_attestation"),
        block(attest, "struct signed_fields"),
    ]
record_callback = definition(attest, "on_record")
for fmt, adapter in (
    ("seq %lld", "format_record_seq"),
    ("seq %lld operation %.12s", "format_record_operation"),
    ("certificate %.12s", "format_record_certificate"),
):
    # CLean's argument evaluator requires a complete, fixed signature.
    record_callback, replaced = re.subn(
        r'\bstrsprintf(?=\(r->label, sizeof\(r->label\),\s*"' + re.escape(fmt) + r'")',
        adapter, record_callback,
    )
    assert replaced == 1
write("attest_record", *attest_prefix, *attest_signed,
      *(block(attest, "struct " + name) for name in ("record", "init_record", "parse")),
      "extern ssize_t strscpy(char *, const char *, size_t);",
      '#define strscpy_literal(dst, lit) do { memcpy(dst, "" lit, sizeof(lit)); } while (0)',
      "extern int hex_decode(const char *, __u8 *, size_t);",
      "extern int sha256_digest_decode(const char *, __u8 *);",
      "extern bool upatch_name_valid(const char *);",
      "extern bool eventlog_upatch_record_parse(const char *, __u32 *, bool *);",
      "extern const char *chain_upatch_tag(__u32, bool);",
      "extern int chain_upatch_event(const char *, const char *, const __u8 *, __u8 *);",
      "extern int chain_tree_event(__s64, const __u8 *, __u8 *);",
      "extern int chain_key_event(const char *, const __u8 *, __u8 *);",
      "extern int memneq_explicit(const void *, const void *, size_t);",
      "extern int format_record_seq(char *, size_t, const char *, __s64);",
      "extern int format_record_operation(char *, size_t, const char *, __s64, const char *);",
      "extern int format_record_certificate(char *, size_t, const char *, const char *);",
      definition(attest, "record_word"), record_callback,
      "int (*retain_record)(void *) = on_record;")

attest_checks_prefix = (
    "typedef unsigned short __u16;", macro(wire, "TPM_DIGEST_LEN"), *attest_prefix, *attest_signed,
    *(block(attest, "struct " + name) for name in ("record", "init_record", "parse", "reporter")),
    block("util/config_attest.h", "struct config_evidence"),
    block(wire, "struct tpm_ecc_public"), block(wire, "struct tpm_attest"),
    block(attest, "struct verify"),
)
write("attest_checks", *attest_checks_prefix,
      "extern void report_status(struct reporter *, bool, const char *);",
      "extern void report_epoch_count(struct reporter *, bool, const char *, __u32);",
      "#define REPORT_SITE(a,b,c,d,fn,...) fn\n"
      "#define say(...) REPORT_SITE(__VA_ARGS__, report_epoch_count, report_status, unused)(__VA_ARGS__)",
      *defs(attest, "verify_epoch"),
      "void (*retain_epoch)(struct verify *) = verify_epoch;")

write("attest_derived", *attest_checks_prefix,
      "extern void report_derived_failure(struct reporter *, bool, const char *,\n"
      "                                   size_t, const char *, const char *);",
      "#define say report_derived_failure",
      *defs(attest, "verify_derived"),
      "void (*retain_derived)(struct verify *) = verify_derived;")

write("attest_replay", *attest_checks_prefix, "#define __sensitive",
      block("util/attest.h", "struct attest_expect"),
      "extern int memneq_explicit(const void *, const void *, size_t);",
      "extern void report_status(struct reporter *, bool, const char *);",
      "extern void report_count(struct reporter *, bool, const char *, size_t, const char *);",
      "extern void note_one(struct reporter *, const char *, const char *);",
      "extern void note_two(struct reporter *, const char *, const char *, const char *);",
      "#define SAY_SITE(a,b,c,d,e,fn,...) fn\n"
      "#define say(...) SAY_SITE(__VA_ARGS__, report_count, unused, report_status, unused)(__VA_ARGS__)\n"
      "#define NOTE_SITE(a,b,c,d,fn,...) fn\n"
      "#define note(...) NOTE_SITE(__VA_ARGS__, note_two, note_one, unused)(__VA_ARGS__)",
      definition("util/chain.c", "chain_fold"),
      *(body.replace(" = {};", " = {0};")
        for body in defs(attest, "verify_replay", "verify_state")),
      "void (*retain_replay)(struct verify *) = verify_replay;",
      "void (*retain_state)(struct verify *) = verify_state;")
