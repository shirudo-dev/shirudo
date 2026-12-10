// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The attach script build_attach_script_blob() of package.c writes for
 * LEN sources, of a manifest parse_attach_manifest() takes from .rodata
 * with any function name, sources named in 2 bytes and short sources,
 * for PROGRAMS programs named in 2 bytes with short section names, and
 * for ORDERS orders, one of each program, either way, against upatches
 * named in 2 bytes: the section has the length the format gives,
 * parse_attach_script() of util/upatch.c takes it, and the views show
 * the manifest's language, API version, function name and export
 * function name, each source
 * under its name, each program under its own with its section name and
 * each order with its program, its way and its upatch.
 * upatch-writer-attach-orders.c has how the orders come to be.
 */

#define ATTACH_SCRIPT
#include "upatch-writer-decoders.c"

#define PROGRAMS	2
#define ORDERS		2
#define ORDER_NAME_SIZE	3
#define ENTRIES_END	(sizeof(struct upatch_attach_script) + \
			 LEN * sizeof(struct upatch_attach_source) + \
			 PROGRAMS * sizeof(struct upatch_attach_program) + \
			 ORDERS * sizeof(struct upatch_attach_order))

static const __u32 source_len[UPATCH_ATTACH_SOURCES_MAX] = { 3, 1, 2, 1 };
static const __u32 section_len[PROGRAMS] = { 2, 1 };

void pr_err(const char *fmt, ...)
{
}

/*
 * A manifest of any bytes that names LEN sources, each in 2 bytes:
 * relpath_unsafe() walks a name once per component, which any 64 bytes
 * make more than CBMC's solver holds.
 */
static const struct attach_manifest *any_manifest(void)
{
	struct attach_manifest *m = any_bytes(sizeof(*m));
	__u32 i;

	for (i = 0; i < UPATCH_ATTACH_SOURCES_MAX; i++) {
		if (i < LEN)
			short_name(m->sources[i], 's', i);
		else
			m->sources[i][0] = '\0';
	}
	return m;
}

static void viewed(const struct upatch *u, __u32 idx, const char *name,
		   const char *source, __u32 source_off)
{
	struct upatch_attach_source_view src;
	__u32 i;

	__CPROVER_assert(!upatch_attach_source_view(u, idx, &src), "viewed");
	__CPROVER_assert(same_name(src.name, name,
				   sizeof_field(struct attach_manifest,
						sources[0])),
			 "the name of the manifest");
	__CPROVER_assert((const __u8 *)src.source == u->map + source_off &&
			 src.source_len == source_len[idx],
			 "a source behind the entries and the sources before");
	for (i = 0; i < source_len[idx]; i++)
		__CPROVER_assert(u->map[source_off + i] == (__u8)source[i],
				 "the bytes of the source");
}

static void program_viewed(const struct upatch *u, __u32 idx,
			   const struct attach_program_name *want,
			   __u32 section_off)
{
	struct upatch_attach_program_view prog;
	__u32 i;

	__CPROVER_assert(!upatch_attach_program_view(u, idx, &prog), "viewed");
	/*
	 * At each index, not at any one as same_name() asks: CBMC 5.95 reads
	 * an index it does not know from the name of the first program.
	 */
	for (i = 0; i < sizeof(want->name); i++)
		__CPROVER_assert(prog.name[i] == want->name[i],
				 "the name of the program");
	__CPROVER_assert((const __u8 *)prog.section == u->map + section_off &&
			 prog.section_len == section_len[idx],
			 "a section name behind the sources and the names before");
	for (i = 0; i < section_len[idx]; i++)
		__CPROVER_assert(u->map[section_off + i] ==
				 (__u8)want->section[i],
				 "the bytes of the section name");
}

static void order_viewed(const struct upatch *u, __u32 idx,
			 const struct attach_order_name *want, __u32 name_off)
{
	struct upatch_attach_order_view order;
	__u32 i;

	__CPROVER_assert(!upatch_attach_order_view(u, idx, &order), "viewed");
	__CPROVER_assert(order.program == want->program &&
			 order.before ==
			 (want->relation == UPATCH_ATTACH_ORDER_BEFORE),
			 "the program of the order and its way");
	__CPROVER_assert((const __u8 *)order.upatch == u->map + name_off,
			 "a name behind the section names and the names before");
	for (i = 0; i < ORDER_NAME_SIZE; i++)
		__CPROVER_assert(order.upatch[i] == want->upatch[i],
				 "the name of the upatch and its NUL");
}

/* The shortest source with which a section passes what its length holds. */
static void refused(void)
{
	struct attach_script big = {
		.sources[0].source_len = UINT32_MAX - 127,
		.nr_sources = 1,
	};
	__u32 len = 0xdeadbeef;
	void *out = (void *)1;

	__CPROVER_assert(build_attach_script_blob(&big, &out, &len) ==
			 -EOVERFLOW && !out && !len,
			 "no section past what a length field holds");
}

void harness(void)
{
	struct attach_program_name programs[PROGRAMS] = {};
	struct attach_order_name orders[ORDERS] = {};
	__u32 len = 0xdeadbeef, off = ENTRIES_END, i;
	char order_names[ORDERS][ORDER_NAME_SIZE];
	__u32 relation[ORDERS];
	struct upatch_attach_script_view view;
	const struct attach_manifest *m;
	struct attach_script script = {};
	void *blob = (void *)1;
	struct upatch u = {};

	if (LEN) {
		m = any_manifest();
		/* collect_attach_manifest() fails the build on any other. */
		__CPROVER_assume(!parse_attach_manifest(m, &script));
		__CPROVER_assert(script.nr_sources == LEN,
				 "every source the manifest names");
		/* As just shown, so that CBMC takes it for the constant it is. */
		script.nr_sources = LEN;
	}
	for (i = 0; i < LEN; i++) {
		/* read_attach_sources() refuses an empty source. */
		script.sources[i].source = any_bytes(source_len[i]);
		script.sources[i].source_len = source_len[i];
		off += source_len[i];
	}
	for (i = 0; i < PROGRAMS; i++) {
		if (!LEN)
			break;
		/* collect_attach_programs() refuses an empty name of either. */
		short_name(programs[i].name, 'p', i);
		programs[i].section = any_bytes(section_len[i]);
		programs[i].section_len = section_len[i];
		off += section_len[i];
	}
	for (i = 0; i < ORDERS; i++) {
		if (!LEN)
			break;
		/* As sort_attach_orders() leaves them: by program, then by name. */
		__CPROVER_assume(relation[i] == UPATCH_ATTACH_ORDER_BEFORE ||
				 relation[i] == UPATCH_ATTACH_ORDER_AFTER);
		orders[i].program = i;
		orders[i].relation = relation[i];
		short_name(order_names[i], 'u', i);
		orders[i].upatch = order_names[i];
		off += ORDER_NAME_SIZE;
	}
	if (LEN) {
		script.programs = programs;
		script.nr_programs = PROGRAMS;
		script.orders = orders;
		script.nr_orders = ORDERS;
	}
	__CPROVER_assert(!build_attach_script_blob(&script, &blob, &len),
			 "built");
	if (!LEN) {
		__CPROVER_assert(!blob && !len, "no section without a source");
		refused();
		return;
	}
	__CPROVER_assert(blob && len == off,
			 "a section of the length the format gives");
	/* As just shown, so that CBMC takes both for the constants they are. */
	__CPROVER_assume(blob && len == off);
	u.map = blob;
	u.map_size = len;
	__CPROVER_assert(parse_attach_script(&u, blob, len) &&
			 u.nr_attach_sources == LEN &&
			 u.nr_attach_programs == PROGRAMS &&
			 u.nr_attach_orders == ORDERS,
			 "the reader takes what the writer wrote");
	if (!u.attach_script)
		return;
	__CPROVER_assert(!upatch_attach_script_view(&u, &view) &&
			 view.language == get_le16(&m->language) &&
			 view.api_version == get_le16(&m->api_version) &&
			 view.nr_sources == LEN && view.nr_programs == PROGRAMS &&
			 view.nr_orders == ORDERS,
			 "the language, API and count of the manifest, the programs and the orders");
	__CPROVER_assert(same_name(view.entrypoint, m->entrypoint,
				   sizeof(m->entrypoint)),
			 "the function name of the manifest");
	__CPROVER_assert(same_name(view.export, m->export, sizeof(m->export)),
			 "the export function name of the manifest, or none");
	off = ENTRIES_END;
	for (i = 0; i < LEN; i++) {
		viewed(&u, i, m->sources[i], script.sources[i].source, off);
		off += source_len[i];
	}
	for (i = 0; i < PROGRAMS; i++) {
		program_viewed(&u, i, &programs[i], off);
		off += section_len[i];
	}
	for (i = 0; i < ORDERS; i++) {
		order_viewed(&u, i, &orders[i], off);
		off += ORDER_NAME_SIZE;
	}
	xfree(blob, len);
}
