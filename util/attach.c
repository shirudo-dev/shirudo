// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Runs a upatch's attach script in a sandboxed state. The script reads
 * device facts through netlink dumps and returns a plan, which is checked
 * here and carried out by the caller: a script attaches nothing itself.
 */

#ifdef HAVE_LUAJIT

#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>

#include <lua.h>
#include <lauxlib.h>

#include <bpf/btf.h>

#include <shirudo/byteorder.h>
#include <shirudo/misc.h>
#include <shirudo/overflow.h>
#include <shirudo/string.h>

#include "attach.h"
#include "attach_recording.h"
#include "elf_target.h"
#include "format.h"
#include "hex.h"
#include "json.h"
#include "log.h"
#include "lua_sandbox.h"
#include "malloc.h"
#include "netlink.h"
#include "seal.h"
#include "upatch.h"
#include "upatch_rodata.h"

#define ATTACH_INPUT_SCHEMA		1
#define ATTACH_RUN_SECONDS		30u
#define ATTACH_DUMPS_MAX		16u
#define ATTACH_BUILD_IDS_MAX		16u
#define ATTACH_ANSWER_BYTES_MAX		(16u << 20)
#define ATTACH_DUMP_ATTEMPTS		5u
#define ATTACH_INSNS_PER_ANSWER		1000u
#define ATTACH_INSNS_PER_LINK		100u
#define ANSWERS_ROOM_MIN		65536u

struct attach_run {
	const struct attach_script	*script;
	enum attach_reason		reason;
	struct lua_sandbox		*sb;
	struct attach_plan		*plan;
	/* Of an export run: the rows it reads and where its table goes. */
	const struct attach_export_link	*attached;
	__u32				nr_attached;
	struct json_emit		*body;
	const struct upatch		*upatch;
	/* Where the run reads the build ID of a file, -1 for the caller's root. */
	int				root_fd;
	/* The BTF of the upatch, NULL for a run without one. */
	struct btf			*btf;
	struct rodata_vars		rodata;
	__u32				dumps;
	__u32				build_ids;
	/* Bytes of answers the run may still take, netlink headers included. */
	size_t				answer_room;
	/* Answers the dumps and names the build IDs in the node's stead, when not NULL. */
	struct attach_recording		*recording;
	/* Takes each dump the kernel answered and each build ID read, when not NULL. */
	struct attach_recorder		*recorder;
};

/* The answers of one dump, each behind its length, a __le32 as a recording has it. */
struct answers {
	struct attach_run	*run;
	__u8			*bytes;
	size_t			len;
	size_t			cap;
	__u32			count;
	size_t			taken;
};

/* The answers a script is handed, the kernel's or a recording's. */
struct answer_list {
	const __u8	*bytes;
	__u32		count;
};

static bool whole_number(lua_Number n, __u32 max, __u32 *out)
{
	if (!(n >= 0 && n <= (lua_Number)max) || n != (lua_Number)(__u32)n)
		return false;
	*out = (__u32)n;
	return true;
}

static __u32 check_whole_number(lua_State *L, int arg, __u32 max)
{
	__u32 value = 0;

	if (!whole_number(luaL_checknumber(L, arg), max, &value))
		luaL_argerror(L, arg, "not a whole number in range");
	return value;
}

static int answers_room(struct answers *answers, size_t need)
{
	size_t cap = max(need, max(answers->cap * 2, ANSWERS_ROOM_MIN));
	__u8 *grown;

	if (need <= answers->cap)
		return 0;
	grown = xreallocarray(answers->bytes, answers->cap, cap, 1);
	if (!grown)
		return -ENOMEM;
	answers->bytes = grown;
	answers->cap = cap;
	return 0;
}

/*
 * No Lua here: an error it raised would leave netlink_exchange() without
 * closing its socket.
 */
static int keep_answer(const void *data, size_t len, void *ctx)
{
	struct answers *answers = ctx;
	struct attach_run *run = answers->run;
	size_t room = run->answer_room - answers->taken;
	int ret;

	if (!lua_sandbox_time_left(run->sb))
		return -ETIMEDOUT;
	if (len > room || room - len < NLMSG_HDRLEN)
		return -EMSGSIZE;
	ret = answers_room(answers, answers->len + sizeof(__le32) + len);
	if (ret)
		return ret;
	put_le32(answers->bytes + answers->len, (__u32)len);
	memcpy(answers->bytes + answers->len + sizeof(__le32), data, len);
	answers->len += sizeof(__le32) + len;
	answers->taken += NLMSG_HDRLEN + len;
	answers->count++;
	return 0;
}

/* A dump the kernel asks to start over gives its answers back to the run. */
static int dump_answers(struct nl_request *req, int protocol,
			struct answers *answers)
{
	int ret = -EAGAIN;
	__u32 attempt;

	for (attempt = 0; ret == -EAGAIN && attempt < ATTACH_DUMP_ATTEMPTS;
	     attempt++) {
		answers->len = 0;
		answers->count = 0;
		answers->taken = 0;
		ret = netlink_exchange(protocol, req, keep_answer, answers);
	}
	return ret;
}

/* Called protected with the result table and the answers. */
static int push_answers(lua_State *L)
{
	const struct answer_list *answers = lua_touserdata(L, 2);
	size_t off = 0;
	__u32 size, i;

	for (i = 1; i <= answers->count; i++) {
		size = get_le32(answers->bytes + off);
		lua_push_slot(L, answers->bytes + off + sizeof(__le32), size);
		lua_rawseti(L, 1, (int)i);
		off += sizeof(__le32) + size;
	}
	return 0;
}

/*
 * What the answers of a recorded dump cost a run, as keep_answer() counts
 * those of the kernel, so a replay fails where the run on the node would.
 */
static int recorded_cost(const struct attach_run *run,
			 const struct attach_recorded_dump *dump, size_t *cost)
{
	size_t headers;

	if (check_mul_overflow((size_t)dump->nr_answers, (size_t)NLMSG_HDRLEN,
			       &headers) ||
	    check_add_overflow(headers, dump->answers_len -
			       dump->nr_answers * sizeof(__le32), cost) ||
	    *cost > run->answer_room)
		return -EMSGSIZE;
	return 0;
}

/* The answers of the dump: the kernel's in bytes the caller frees, or the recording's. */
static int read_answers(struct attach_run *run, struct nl_request *req,
			__u32 protocol, struct answers *kernel,
			struct answer_list *list, size_t *cost)
{
	size_t len = req->hdr.nlmsg_len - NLMSG_HDRLEN;
	const struct attach_recorded_dump *dump;
	int ret;

	BUILD_BUG_ON(ATTACH_DUMPS_MAX > ATTACH_RECORDING_DUMPS_MAX);
	BUILD_BUG_ON(sizeof_field(struct nl_request, data) !=
		     ATTACH_RECORDING_REQUEST_MAX);
	if (run->recording) {
		dump = attach_recording_answer(run->recording, protocol,
					       req->hdr.nlmsg_type, req->data,
					       len);
		if (!dump)
			return -ENODATA;
		*list = (struct answer_list){ dump->answers, dump->nr_answers };
		return recorded_cost(run, dump, cost);
	}
	ret = dump_answers(req, (int)protocol, kernel);
	if (ret)
		return ret;
	if (run->recorder)
		attach_recorder_dump(run->recorder, protocol,
				     req->hdr.nlmsg_type, req->data, len,
				     kernel->bytes, kernel->len, kernel->count);
	*list = (struct answer_list){ kernel->bytes, kernel->count };
	*cost = kernel->taken;
	return 0;
}

/* -ENODATA is the kernel's own answer to a dump too, but for a replay, which asks it nothing. */
static const char *dump_error(const struct attach_run *run, int err)
{
	if (run->recording && err == -ENODATA)
		return "the recording holds no answer to this request";
	return strerror(-err);
}

static void check_dump_request(lua_State *L, struct attach_run *run,
			       __u32 protocol, __u32 type, size_t len)
{
	if (protocol != NETLINK_ROUTE && protocol != NETLINK_GENERIC)
		luaL_error(L, "nl_dump: protocol %d is not offered", (int)protocol);
	if (type < NLMSG_MIN_TYPE)
		luaL_error(L, "nl_dump: type %d is a control message", (int)type);
	/* The kernel starts an rtnetlink dump for a GET kind alone. */
	if (protocol == NETLINK_ROUTE && (type & 3) != 2)
		luaL_error(L, "nl_dump: rtnetlink type %d is not a read", (int)type);
	if (len > sizeof_field(struct nl_request, data))
		luaL_error(L, "nl_dump: request longer than %d bytes",
			   (int)sizeof_field(struct nl_request, data));
	if (run->dumps == ATTACH_DUMPS_MAX)
		luaL_error(L, "nl_dump: more than %d dumps in one run",
			   (int)ATTACH_DUMPS_MAX);
}

/*
 * shirudo.nl_dump(protocol, type, request): the answers of one dump, each
 * a slot over the bytes behind its netlink header. The flags are those of
 * a dump whatever the script wants, so no request changes anything.
 */
static int host_nl_dump(lua_State *L)
{
	struct attach_run *run = lua_touserdata(L, lua_upvalueindex(1));
	__u32 protocol = check_whole_number(L, 1, INT_MAX);
	__u32 type = check_whole_number(L, 2, USHRT_MAX);
	struct answers answers = { .run = run };
	struct nl_request req = {};
	struct answer_list list;
	const char *request;
	size_t len, cost;
	int ret;

	request = luaL_checklstring(L, 3, &len);
	check_dump_request(L, run, protocol, type, len);
	run->dumps++;
	req.hdr.nlmsg_len = (__u32)NLMSG_LENGTH(len);
	req.hdr.nlmsg_type = (__u16)type;
	req.hdr.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
	memcpy(req.data, request, len);
	lua_newtable(L);
	lua_pushcfunction(L, push_answers);
	lua_pushvalue(L, -2);

	ret = read_answers(run, &req, protocol, &answers, &list, &cost);
	if (ret) {
		xfree(answers.bytes, answers.cap);
		return luaL_error(L, "nl_dump: %s", dump_error(run, ret));
	}
	lua_pushlightuserdata(L, &list);
	ret = lua_pcall(L, 2, 0, 0);
	xfree(answers.bytes, answers.cap);
	if (ret)
		return lua_error(L);
	run->answer_room -= cost;
	lua_sandbox_grant(run->sb, (__u64)list.count * ATTACH_INSNS_PER_ANSWER);
	return 1;
}

/*
 * The build ID of the regular file at the path, of no bytes when no file
 * is there or the file is no ELF file with one. A file of another kind is
 * -ESTALE.
 */
static int file_build_id(int root_fd, const char *path, __u8 id[UPATCH_BUILD_ID_MAX],
			 __u32 *id_len)
{
	struct stat st;
	int fd;

	*id_len = 0;
	fd = elf_target_open(root_fd, path, &st);
	if (fd == -ENOENT || fd == -ENOTDIR)
		return 0;
	if (fd < 0)
		return fd;
	if (elf_build_id_fd(fd, id, id_len))
		*id_len = 0;
	close(fd);
	return 0;
}

/* The build ID the node has for the path, or the recording's. */
static int read_build_id(struct attach_run *run, const char *path, size_t path_len,
			 __u8 id[UPATCH_BUILD_ID_MAX], __u32 *id_len)
{
	const struct attach_recorded_build_id *recorded;
	int ret;

	BUILD_BUG_ON(ATTACH_BUILD_IDS_MAX > ATTACH_RECORDING_BUILD_IDS_MAX);
	BUILD_BUG_ON(UPATCH_BUILD_ID_MAX != ATTACH_RECORDING_BUILD_ID_MAX);
	if (run->recording) {
		recorded = attach_recording_build_id(run->recording, path, path_len);
		if (!recorded)
			return -ENODATA;
		memcpy(id, recorded->id, recorded->id_len);
		*id_len = recorded->id_len;
		return 0;
	}
	ret = file_build_id(run->root_fd, path, id, id_len);
	if (ret)
		return ret;
	if (run->recorder)
		attach_recorder_build_id(run->recorder, path, path_len, id, *id_len);
	return 0;
}

static void check_build_id_path(lua_State *L, struct attach_run *run,
				const char *path, size_t len)
{
	if (len > ATTACH_RECORDING_PATH_MAX)
		luaL_error(L, "build_id: path longer than %d bytes",
			   (int)ATTACH_RECORDING_PATH_MAX);
	if (strlen(path) != len)
		luaL_error(L, "build_id: a path holds a NUL byte");
	if (path[0] != '/')
		luaL_error(L, "build_id: %s is not an absolute path", path);
	if (run->build_ids == ATTACH_BUILD_IDS_MAX)
		luaL_error(L, "build_id: more than %d files in one run",
			   (int)ATTACH_BUILD_IDS_MAX);
}

/*
 * shirudo.build_id(path): the GNU build ID of the regular file at an
 * absolute path as hexadecimal text, or nil when no file is there or the
 * file has none. Nothing else of the file reaches the script, and the
 * answer binds nothing: root can replace the file once the script has it.
 */
static int host_build_id(lua_State *L)
{
	struct attach_run *run = lua_touserdata(L, lua_upvalueindex(1));
	char hex[2 * UPATCH_BUILD_ID_MAX + 1];
	__u8 id[UPATCH_BUILD_ID_MAX];
	const char *path;
	__u32 id_len;
	size_t len;
	int ret;

	path = luaL_checklstring(L, 1, &len);
	check_build_id_path(L, run, path, len);
	run->build_ids++;
	ret = read_build_id(run, path, len, id, &id_len);
	if (ret == -ESTALE)
		return luaL_error(L, "build_id: %s is not a regular file", path);
	if (ret == -ENODATA)
		return luaL_error(L, "build_id: the recording holds no build ID of %s", path);
	if (ret)
		return luaL_error(L, "build_id: %s: %s", path, strerror(-ret));
	if (!id_len) {
		lua_pushnil(L);
		return 1;
	}
	hex_encode(id, id_len, hex);
	lua_pushstring(L, hex);
	return 1;
}

static int host_u16le(lua_State *L)
{
	__u32 value = check_whole_number(L, 1, USHRT_MAX);
	char bytes[2] = { (char)value, (char)(value >> 8) };

	lua_pushlstring(L, bytes, sizeof(bytes));
	return 1;
}

static int host_u32le(lua_State *L)
{
	__u32 value = check_whole_number(L, 1, UINT_MAX);
	char bytes[4] = {
		(char)value, (char)(value >> 8), (char)(value >> 16),
		(char)(value >> 24),
	};

	lua_pushlstring(L, bytes, sizeof(bytes));
	return 1;
}

/* slot:attr(type [, offset]): the first attribute's payload, or nil. */
static int slot_attr(lua_State *L)
{
	struct lua_slot *slot = lua_check_slot(L);
	__u32 type = check_whole_number(L, 2, NLA_TYPE_MASK & USHRT_MAX);
	const __u8 *payload;
	size_t len = 0;
	__u32 off = 0;

	if (!lua_isnoneornil(L, 3))
		off = check_whole_number(L, 3, UINT_MAX);
	if (off > slot->len)
		return 0;
	payload = netlink_attr_first(slot->data + off, slot->len - off,
				     (__u16)type, &len);
	if (!payload)
		return 0;
	lua_push_slot(L, payload, len);
	return 1;
}

static int slot_len(lua_State *L)
{
	lua_pushinteger(L, lua_check_slot(L)->len);
	return 1;
}

/* Called protected with the run. */
static int install_host_api(lua_State *L)
{
	lua_newtable(L);
	lua_pushvalue(L, 1);
	lua_pushcclosure(L, host_nl_dump, 1);
	lua_setfield(L, -2, "nl_dump");
	lua_pushvalue(L, 1);
	lua_pushcclosure(L, host_build_id, 1);
	lua_setfield(L, -2, "build_id");
	lua_pushcfunction(L, host_u16le);
	lua_setfield(L, -2, "u16le");
	lua_pushcfunction(L, host_u32le);
	lua_setfield(L, -2, "u32le");
	lua_setglobal(L, "shirudo");
	lua_slot_method(L, "attr", slot_attr);
	lua_slot_method(L, "len", slot_len);
	return 0;
}

/* The variables of the upatch's .rodata, each a slot over its signed bytes. */
static void push_rodata(lua_State *L, const struct rodata_vars *rodata)
{
	__u32 i;

	lua_createtable(L, 0, (int)rodata->nr);
	for (i = 0; i < rodata->nr; i++) {
		lua_push_slot(L, rodata->vars[i].bytes, rodata->vars[i].size);
		lua_setfield(L, -2, rodata->vars[i].name);
	}
}

/* The input table with what both functions read, left on the stack. */
static void push_input(lua_State *L, const struct attach_run *run)
{
	const struct attach_script *script = run->script;
	__u32 i;

	lua_createtable(L, 0, 4);
	push_rodata(L, &run->rodata);
	lua_setfield(L, -2, "rodata");
	lua_pushinteger(L, ATTACH_INPUT_SCHEMA);
	lua_setfield(L, -2, "schema");
	lua_createtable(L, (int)script->nr_programs, 0);
	for (i = 0; i < script->nr_programs; i++) {
		lua_createtable(L, 0, 2);
		lua_pushstring(L, script->programs[i].name);
		lua_setfield(L, -2, "name");
		lua_pushstring(L, script->programs[i].section);
		lua_setfield(L, -2, "section");
		lua_rawseti(L, -2, (int)i + 1);
	}
	lua_setfield(L, -2, "programs");
}

static void push_reason(lua_State *L, enum attach_reason reason)
{
	static const char *const reasons[] = {
		[ATTACH_REASON_LOAD] = "load",
		[ATTACH_REASON_BOOT] = "boot",
		[ATTACH_REASON_EVENT] = "event",
	};

	lua_pushstring(L, reasons[reason]);
	lua_setfield(L, -2, "reason");
}

static void push_file_link(lua_State *L, const struct attach_export_link *link)
{
	if (link->file) {
		lua_pushstring(L, link->file);
		lua_setfield(L, -2, "file");
		lua_pushstring(L, link->build_id);
		lua_setfield(L, -2, "build_id");
	}
	lua_pushnumber(L, link->offset);
	lua_setfield(L, -2, "offset");
	lua_pushnumber(L, (lua_Number)link->cookie);
	lua_setfield(L, -2, "cookie");
}

static void push_attached(lua_State *L, const struct attach_run *run)
{
	__u32 i;

	lua_createtable(L, (int)run->nr_attached, 0);
	for (i = 0; i < run->nr_attached; i++) {
		const struct attach_export_link *link = &run->attached[i];

		lua_createtable(L, 0, 7);
		if (link->program) {
			lua_pushstring(L, link->program);
			lua_setfield(L, -2, "program");
		}
		if (link->in_file) {
			push_file_link(L, link);
		} else {
			lua_pushnumber(L, link->ifindex);
			lua_setfield(L, -2, "ifindex");
		}
		lua_pushstring(L, link->state);
		lua_setfield(L, -2, "state");
		if (link->reason) {
			lua_pushstring(L, link->reason);
			lua_setfield(L, -2, "reason");
		}
		lua_rawseti(L, -2, (int)i + 1);
	}
	lua_setfield(L, -2, "attached");
}

/*
 * A plan is read with raw accesses alone: a metamethod would be script
 * code that runs while the plan is checked.
 */
static void raw_field(lua_State *L, int table, const char *name)
{
	lua_pushstring(L, name);
	lua_rawget(L, table);
}

/* Raises for a field of the table at the index that is none of the names. */
static void known_fields_only(lua_State *L, int table, const char *what,
			      const char *const *names, size_t nr_names)
{
	size_t i;

	lua_pushnil(L);
	while (lua_next(L, table)) {
		const char *name = NULL;

		if (lua_type(L, -2) == LUA_TSTRING)
			name = lua_tostring(L, -2);
		for (i = 0; name && i < nr_names; i++) {
			if (!strcmp(name, names[i]))
				break;
		}
		if (!name)
			luaL_error(L, "%s has a field without a name", what);
		if (i == nr_names)
			luaL_error(L, "%s has the field %s, which shirudo does not know",
				   what, name);
		lua_pop(L, 1);
	}
}

/* The entries of a table, which are those of a list when the count is its length. */
static size_t table_entries(lua_State *L, int table)
{
	size_t n = 0;

	lua_pushnil(L);
	while (lua_next(L, table)) {
		n++;
		lua_pop(L, 1);
	}
	return n;
}

static bool places_in_files(const struct attach_script *script)
{
	__u32 i;

	for (i = 0; i < script->nr_programs; i++) {
		if (script->programs[i].site == ATTACH_SITE_FILE)
			return true;
	}
	return false;
}

static __u32 link_program(lua_State *L, int entry, int nr,
			  const struct attach_script *script)
{
	__u32 i, found = 0, program = 0;
	const char *name;
	size_t len;

	raw_field(L, entry, "program");
	if (lua_type(L, -1) != LUA_TSTRING)
		luaL_error(L, "link %d names no program", nr);
	name = lua_tolstring(L, -1, &len);
	for (i = 0; i < script->nr_programs; i++) {
		if (span_equals_str(name, len, script->programs[i].name)) {
			program = i;
			found++;
		}
	}
	if (!found)
		luaL_error(L, "link %d names %s, which is no program of the upatch",
			   nr, name);
	if (found > 1)
		luaL_error(L, "link %d names %s, which is more than one program of the upatch",
			   nr, name);
	if (script->programs[program].site == ATTACH_SITE_NONE)
		luaL_error(L, "link %d names %s, and a plan places no %s program",
			   nr, name, script->programs[program].section);
	lua_pop(L, 1);
	return program;
}

static __u32 link_ifindex(lua_State *L, int entry, int nr)
{
	__u32 ifindex = 0;

	raw_field(L, entry, "ifindex");
	if (lua_type(L, -1) != LUA_TNUMBER ||
	    !whole_number(lua_tonumber(L, -1), INT_MAX, &ifindex) || !ifindex)
		luaL_error(L, "link %d names no device by its ifindex", nr);
	lua_pop(L, 1);
	return ifindex;
}

/* A link that says nothing fails the pass when the kernel refuses it. */
static bool link_skips_refusal(lua_State *L, int entry, int nr)
{
	const char *choice = "";
	bool skip = false;
	size_t len = 0;

	raw_field(L, entry, "on_refusal");
	if (lua_type(L, -1) == LUA_TSTRING)
		choice = lua_tolstring(L, -1, &len);
	if (!lua_isnil(L, -1)) {
		skip = span_equals(choice, len, "skip");
		if (!skip && !span_equals(choice, len, "fail"))
			luaL_error(L, "link %d has an on_refusal that is neither fail nor skip",
				   nr);
	}
	lua_pop(L, 1);
	return skip;
}

static void probe_file(lua_State *L, int entry, int nr, struct attach_probe *out)
{
	const char *file = NULL;
	size_t len = 0;

	raw_field(L, entry, "file");
	if (lua_type(L, -1) == LUA_TSTRING)
		file = lua_tolstring(L, -1, &len);
	if (!file || len >= sizeof(out->file) || file[0] != '/' || strlen(file) != len)
		luaL_error(L, "link %d names no file by an absolute path of at most %d bytes",
			   nr, (int)sizeof(out->file) - 1);
	memcpy(out->file, file, len + 1);
	lua_pop(L, 1);
}

/*
 * The build ID that the value at the top of the stack names, in lower
 * case alone, so that a script compares what it wrote with what shirudo
 * reports.
 */
static bool build_id_named(lua_State *L, __u8 id[UPATCH_BUILD_ID_MAX], __u32 *id_len)
{
	size_t len, bytes = 0;
	const char *hex;

	if (lua_type(L, -1) != LUA_TSTRING)
		return false;
	hex = lua_tolstring(L, -1, &len);
	if (strlen(hex) != len || !hex_is_lower(hex, len) ||
	    hex_decode_max(hex, id, UPATCH_BUILD_ID_MAX, &bytes) || !bytes)
		return false;
	*id_len = (__u32)bytes;
	return true;
}

static int build_id_compare(const __u8 *a, __u32 a_len, const __u8 *b, __u32 b_len)
{
	if (a_len != b_len)
		return a_len < b_len ? -1 : 1;
	return memcmp(a, b, a_len);
}

static void probe_build_id(lua_State *L, int entry, int nr, struct attach_probe *out)
{
	raw_field(L, entry, "build_id");
	if (!build_id_named(L, out->build_id, &out->build_id_len))
		luaL_error(L, "link %d names no build ID of 1 to %d bytes in lower-case hexadecimal",
			   nr, (int)sizeof(out->build_id));
	lua_pop(L, 1);
}

/* Below 4 GiB, as the kernel reports the offset of a uprobe link in 32 bits. */
static void probe_offset(lua_State *L, int entry, int nr, struct attach_probe *out)
{
	raw_field(L, entry, "offset");
	if (lua_type(L, -1) != LUA_TNUMBER ||
	    !whole_number(lua_tonumber(L, -1), UINT_MAX, &out->offset))
		luaL_error(L, "link %d names no offset in its file as a whole number below 2^32",
			   nr);
	lua_pop(L, 1);
}

/* A link without a cookie has the cookie 0, as the kernel gives a program without one. */
static void probe_cookie(lua_State *L, int entry, int nr, struct attach_probe *out)
{
	lua_Number n;

	raw_field(L, entry, "cookie");
	n = lua_tonumber(L, -1);
	if (lua_type(L, -1) == LUA_TNUMBER && n >= 0 && n <= (lua_Number)ATTACH_PROBE_COOKIE_MAX &&
	    n == (lua_Number)(__u64)n)
		out->cookie = (__u64)n;
	else if (!lua_isnil(L, -1))
		luaL_error(L, "link %d has a cookie that is no whole number up to 2^53", nr);
	lua_pop(L, 1);
}

static void probe_expect(lua_State *L, int entry, int nr, struct attach_probe *out)
{
	const char *bytes = NULL;
	size_t len = 0;

	raw_field(L, entry, "expect");
	if (lua_type(L, -1) == LUA_TSTRING)
		bytes = lua_tolstring(L, -1, &len);
	if (!lua_isnil(L, -1)) {
		if (!bytes || !len || len > sizeof(out->expect))
			luaL_error(L, "link %d expects no string of 1 to %d bytes at its offset",
				   nr, (int)sizeof(out->expect));
		memcpy(out->expect, bytes, len);
		out->expect_len = (__u32)len;
	}
	lua_pop(L, 1);
}

static void read_probe(lua_State *L, int entry, int nr, __u32 program,
		       struct attach_plan *plan)
{
	static const char *const fields[] = {
		"program", "file", "build_id", "offset", "cookie", "expect", "on_refusal",
	};
	struct attach_probe *out;

	if (plan->nr_probes == ATTACH_PROBES_MAX)
		luaL_error(L, "the plan puts more than %d links into files",
			   (int)ATTACH_PROBES_MAX);
	known_fields_only(L, entry, "a link into a file", fields, ARRAY_SIZE(fields));
	out = &plan->probes[plan->nr_probes];
	out->program = program;
	probe_file(L, entry, nr, out);
	probe_build_id(L, entry, nr, out);
	probe_offset(L, entry, nr, out);
	probe_cookie(L, entry, nr, out);
	probe_expect(L, entry, nr, out);
	out->skip_refused = link_skips_refusal(L, entry, nr);
	plan->nr_probes++;
}

static void read_device_link(lua_State *L, int entry, int nr, __u32 program,
			     struct attach_plan *plan)
{
	static const char *const fields[] = { "program", "ifindex", "on_refusal" };
	struct attach_link *out = &plan->links[plan->nr_links];

	known_fields_only(L, entry, "a link on a device", fields, ARRAY_SIZE(fields));
	out->program = program;
	out->ifindex = link_ifindex(L, entry, nr);
	out->skip_refused = link_skips_refusal(L, entry, nr);
	plan->nr_links++;
}

/* The site of its program says which fields a link has. */
static void read_link(lua_State *L, int nr, const struct attach_script *script,
		      struct attach_plan *plan)
{
	int entry = lua_gettop(L);
	__u32 program;

	if (!lua_istable(L, entry))
		luaL_error(L, "link %d is no table", nr);
	program = link_program(L, entry, nr, script);
	if (script->programs[program].site == ATTACH_SITE_FILE)
		read_probe(L, entry, nr, program, plan);
	else
		read_device_link(L, entry, nr, program, plan);
}

static int link_compare(const void *a, const void *b)
{
	const struct attach_link *x = a, *y = b;

	if (x->program != y->program)
		return x->program < y->program ? -1 : 1;
	if (x->ifindex != y->ifindex)
		return x->ifindex < y->ifindex ? -1 : 1;
	return 0;
}

int attach_probe_compare(const struct attach_probe *a, const struct attach_probe *b)
{
	int order;

	if (a->program != b->program)
		return a->program < b->program ? -1 : 1;
	order = strcmp(a->file, b->file);
	if (order)
		return order;
	order = build_id_compare(a->build_id, a->build_id_len, b->build_id, b->build_id_len);
	if (order)
		return order;
	if (a->offset != b->offset)
		return a->offset < b->offset ? -1 : 1;
	if (a->cookie != b->cookie)
		return a->cookie < b->cookie ? -1 : 1;
	return 0;
}

static int probe_compare(const void *a, const void *b)
{
	return attach_probe_compare(a, b);
}

static void sort_links(lua_State *L, const struct attach_script *script,
		       struct attach_plan *plan)
{
	__u32 i;

	qsort(plan->links, plan->nr_links, sizeof(*plan->links), link_compare);
	for (i = 1; i < plan->nr_links; i++) {
		const struct attach_link *entry = &plan->links[i];

		if (!link_compare(entry - 1, entry))
			luaL_error(L, "the plan puts %s on device %d twice",
				   script->programs[entry->program].name,
				   (int)entry->ifindex);
	}
	if (plan->nr_probes)
		qsort(plan->probes, plan->nr_probes, sizeof(*plan->probes), probe_compare);
	for (i = 1; i < plan->nr_probes; i++) {
		const struct attach_probe *entry = &plan->probes[i];

		if (!probe_compare(entry - 1, entry))
			luaL_error(L, "the plan puts %s into %s twice at one offset with one cookie",
				   script->programs[entry->program].name, entry->file);
	}
}

static bool map_name_valid(const char *name, size_t len)
{
	size_t i;

	if (!len || len >= ATTACH_MAP_NAME_SIZE)
		return false;
	for (i = 0; i < len; i++) {
		char c = name[i];

		if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		      (c >= '0' && c <= '9') || c == '_'))
			return false;
	}
	return true;
}

static int map_compare(const void *a, const void *b)
{
	const struct attach_map *x = a, *y = b;

	return strcmp(x->name, y->name);
}

static struct attach_map *named_map(const struct attach_plan *plan,
				    const char *name, size_t len)
{
	struct attach_map key = {};

	if (!plan->nr_maps)
		return NULL;
	memcpy(key.name, name, len);
	return bsearch(&key, plan->maps, plan->nr_maps, sizeof(key),
		       map_compare);
}

/* The name of the map an entry or the plan's list of owned maps gives. */
static const char *map_name(lua_State *L, const char *what, int nr,
			    size_t *len)
{
	const char *name;

	if (lua_type(L, -1) != LUA_TSTRING)
		luaL_error(L, "%s %d names no map", what, nr);
	name = lua_tolstring(L, -1, len);
	if (!map_name_valid(name, *len))
		luaL_error(L, "%s %d names a map by what is not 1 to 15 letters, digits and underscores",
			   what, nr);
	return name;
}

/* The maps stay in the order they come in until the last one is known. */
static struct attach_map *note_map(lua_State *L, struct attach_plan *plan,
				   const char *name, size_t len)
{
	struct attach_map *map;
	__u32 i;

	for (i = 0; i < plan->nr_maps; i++) {
		if (span_equals_str(name, len, plan->maps[i].name))
			return &plan->maps[i];
	}
	if (plan->nr_maps == ATTACH_MAPS_MAX)
		luaL_error(L, "the plan names more than %d maps",
			   (int)ATTACH_MAPS_MAX);
	map = &plan->maps[plan->nr_maps++];
	memcpy(map->name, name, len);
	return map;
}

#define ENCODE_DEPTH_MAX	8
/* Below this a Lua number is one whole number and no other rounds to it. */
#define LUA_WHOLE_END		9007199254740992.0

enum entry_part {
	ENTRY_KEY,
	ENTRY_VALUE,
};

static const char *const part_names[] = {
	[ENTRY_KEY] = "key",
	[ENTRY_VALUE] = "value",
};

/* What is encoded, for the error a value raises that its type does not take. */
struct encoding {
	const struct btf	*btf;
	int			entry;
	enum entry_part		part;
	/* The innermost member on the way to the value, or NULL. */
	const char		*member;
};

static int refuse(lua_State *L, const struct encoding *enc, const char *why)
{
	const char *part = part_names[enc->part];

	if (enc->member)
		return luaL_error(L, "map entry %d has a %s whose member %s %s",
				  enc->entry, part, enc->member, why);
	return luaL_error(L, "map entry %d has a %s that %s", enc->entry, part,
			  why);
}

struct whole {
	__u64	magnitude;
	bool	negative;
};

/*
 * The whole number on top of the stack: a number, or a string of decimal
 * digits, which slot:u64() returns and which holds what a number cannot.
 */
static bool read_whole(lua_State *L, struct whole *out)
{
	const char *text;
	lua_Number n;
	size_t len;

	switch (lua_type(L, -1)) {
	case LUA_TNUMBER:
		n = lua_tonumber(L, -1);
		if (!(n > -LUA_WHOLE_END && n < LUA_WHOLE_END) ||
		    shirudo_trunc(n) != n)
			return false;
		out->negative = n < 0;
		out->magnitude = (__u64)(out->negative ? -n : n);
		return true;
	case LUA_TSTRING:
		text = lua_tolstring(L, -1, &len);
		out->negative = len && text[0] == '-';
		if (out->negative) {
			text++;
			len--;
		}
		return !parse_u64(text, len, UINT64_MAX, &out->magnitude);
	default:
		return false;
	}
}

/* The number in the size bytes of an integer, when one of that size holds it. */
static bool store_whole(const struct whole *w, bool is_signed, __u8 *out,
			size_t size)
{
	__u32 bits = (__u32)size * 8;
	__u64 max, raw;
	size_t i;

	if (is_signed) {
		max = ((__u64)1 << (bits - 1)) - 1;
		if (w->magnitude > max + w->negative)
			return false;
	} else {
		max = bits == 64 ? UINT64_MAX : ((__u64)1 << bits) - 1;
		if (w->magnitude > max || (w->negative && w->magnitude))
			return false;
	}
	raw = w->negative ? 0 - w->magnitude : w->magnitude;
	for (i = 0; i < size; i++)
		out[i] = (__u8)(raw >> (8 * i));
	return true;
}

static void encode_int(lua_State *L, const struct encoding *enc,
		       const struct btf_type *t, __u8 *out, size_t size)
{
	struct whole w;

	if (!t->size || t->size > sizeof(__u64) || t->size > size ||
	    btf_int_offset(t) || btf_int_bits(t) != t->size * 8)
		refuse(L, enc, "has an integer type that shirudo does not encode");
	if (btf_int_encoding(t) & BTF_INT_BOOL) {
		if (!lua_isboolean(L, -1))
			refuse(L, enc, "takes true or false");
		out[0] = (__u8)lua_toboolean(L, -1);
		return;
	}
	if (!read_whole(L, &w) ||
	    !store_whole(&w, btf_int_encoding(t) & BTF_INT_SIGNED, out, t->size))
		refuse(L, enc, "takes a whole number in the range of its type");
}

/* The value of the enumerator with the name, signed where the type is. */
static bool enumerator(const struct btf *btf, const struct btf_type *t,
		       const char *name, size_t len, struct whole *out)
{
	__u32 i;

	for (i = 0; i < btf_vlen(t); i++) {
		const char *have;
		__u64 raw;

		if (btf_is_enum64(t)) {
			have = btf__name_by_offset(btf, btf_enum64(t)[i].name_off);
			raw = btf_enum64_value(&btf_enum64(t)[i]);
		} else {
			have = btf__name_by_offset(btf, btf_enum(t)[i].name_off);
			raw = btf_kflag(t) ? (__u64)(__s64)btf_enum(t)[i].val :
					     (__u32)btf_enum(t)[i].val;
		}
		if (!have || !span_equals_str(name, len, have))
			continue;
		out->negative = btf_kflag(t) && (__s64)raw < 0;
		out->magnitude = out->negative ? 0 - raw : raw;
		return true;
	}
	return false;
}

static void encode_enum(lua_State *L, const struct encoding *enc,
			const struct btf_type *t, __u8 *out, size_t size)
{
	bool known = false;
	const char *name;
	struct whole w;
	size_t len;

	if (!t->size || t->size > sizeof(__u64) || t->size > size)
		refuse(L, enc, "has an enumeration type that shirudo does not encode");
	/* No enumerator has the name of a number, which starts with a digit or a sign. */
	if (lua_type(L, -1) == LUA_TSTRING) {
		name = lua_tolstring(L, -1, &len);
		known = enumerator(enc->btf, t, name, len, &w);
	}
	if ((!known && !read_whole(L, &w)) ||
	    !store_whole(&w, btf_kflag(t), out, t->size))
		refuse(L, enc, "takes the name of an enumerator or a whole number in the range of its type");
}

static void encode_value(lua_State *L, const struct encoding *enc, __u32 type_id,
			 __u8 *out, size_t size, __u32 depth);

static int refuse_array(lua_State *L, const struct encoding *enc)
{
	return refuse(L, enc,
		      "takes a list of no more elements than its array has, or a string where they are bytes");
}

/* A string for an array of bytes, a list for any, each no longer than the array. */
static void encode_array(lua_State *L, const struct encoding *enc,
			 const struct btf_type *t, __u8 *out, size_t size,
			 __u32 depth)
{
	const struct btf_array *array = btf_array(t);
	__s64 elem_size = btf__resolve_size(enc->btf, array->type);
	int value = lua_gettop(L), elem_id;
	const struct btf_type *elem;
	const char *bytes;
	size_t total, n, i;

	if (elem_size <= 0 ||
	    check_mul_overflow((size_t)elem_size, (size_t)array->nelems, &total) ||
	    total > size)
		refuse(L, enc, "has an array type that shirudo does not encode");
	if (lua_type(L, value) == LUA_TSTRING) {
		elem_id = btf__resolve_type(enc->btf, array->type);
		elem = elem_id > 0 ? btf__type_by_id(enc->btf, (__u32)elem_id) : NULL;
		bytes = lua_tolstring(L, value, &n);
		if (!elem || !btf_is_int(elem) || elem_size != 1 || n > array->nelems)
			refuse_array(L, enc);
		memcpy(out, bytes, n);
		return;
	}
	if (!lua_istable(L, value))
		refuse_array(L, enc);
	n = lua_objlen(L, value);
	if (n > array->nelems || table_entries(L, value) != n)
		refuse_array(L, enc);
	for (i = 0; i < n; i++) {
		lua_rawgeti(L, value, (int)i + 1);
		encode_value(L, enc, array->type, out + i * (size_t)elem_size,
			     (size_t)elem_size, depth + 1);
		lua_pop(L, 1);
	}
}

/* Raises for the field of the table that names no member of the type. */
static void refuse_field(lua_State *L, const struct encoding *enc,
			 const struct btf_type *t, int table)
{
	const struct btf_member *m = btf_members(t);
	__u32 i;

	lua_pushnil(L);
	while (lua_next(L, table)) {
		const char *field = NULL, *name;

		if (lua_type(L, -2) == LUA_TSTRING)
			field = lua_tostring(L, -2);
		for (i = 0; field && i < btf_vlen(t); i++) {
			name = btf__name_by_offset(enc->btf, m[i].name_off);
			if (name && name[0] && !strcmp(name, field))
				break;
		}
		if (!field)
			refuse(L, enc, "has a field without a name");
		if (i == btf_vlen(t))
			luaL_error(L, "map entry %d has a %s with the field %s, which its type has no member for",
				   enc->entry, part_names[enc->part], field);
		lua_pop(L, 1);
	}
	refuse(L, enc, "has fields that are not the members of its type");
}

/*
 * The members the table names, as a C initializer sets them: one the table
 * leaves out stays zero, and so does a member without a name.
 */
static void encode_members(lua_State *L, const struct encoding *enc,
			   const struct btf_type *t, __u8 *out, size_t size,
			   __u32 depth)
{
	const struct btf_member *m = btf_members(t);
	struct encoding at = *enc;
	int table = lua_gettop(L);
	size_t found = 0;
	__u32 i;

	if (!lua_istable(L, table))
		refuse(L, enc, "takes a table of its members");
	for (i = 0; i < btf_vlen(t); i++) {
		const char *name = btf__name_by_offset(enc->btf, m[i].name_off);
		size_t off = btf_member_bit_offset(t, i) / 8;
		__s64 member_size;

		if (!name || !name[0])
			continue;
		raw_field(L, table, name);
		if (lua_isnil(L, -1)) {
			lua_pop(L, 1);
			continue;
		}
		found++;
		at.member = name;
		if (btf_member_bitfield_size(t, i) || btf_member_bit_offset(t, i) % 8)
			refuse(L, &at, "is a bitfield, which shirudo does not encode");
		member_size = btf__resolve_size(enc->btf, m[i].type);
		if (member_size < 0 || off > size || (size_t)member_size > size - off)
			refuse(L, &at, "has a type that shirudo does not encode");
		encode_value(L, &at, m[i].type, out + off, (size_t)member_size,
			     depth + 1);
		lua_pop(L, 1);
	}
	if (btf_is_union(t) && found > 1)
		refuse(L, enc, "sets more than one member of a union");
	if (found != table_entries(L, table))
		refuse_field(L, enc, t, table);
}

/* The value on top of the stack in the size bytes at out, which are zero. */
static void encode_value(lua_State *L, const struct encoding *enc, __u32 type_id,
			 __u8 *out, size_t size, __u32 depth)
{
	int id = btf__resolve_type(enc->btf, type_id);
	const struct btf_type *t;

	t = id > 0 ? btf__type_by_id(enc->btf, (__u32)id) : NULL;
	if (!t || depth >= ENCODE_DEPTH_MAX)
		refuse(L, enc, "has a type that shirudo does not encode");
	luaL_checkstack(L, 4, "a map entry nests too deep");
	switch (btf_kind(t)) {
	case BTF_KIND_INT:
		encode_int(L, enc, t, out, size);
		break;
	case BTF_KIND_ENUM:
	case BTF_KIND_ENUM64:
		encode_enum(L, enc, t, out, size);
		break;
	case BTF_KIND_STRUCT:
	case BTF_KIND_UNION:
		encode_members(L, enc, t, out, size, depth);
		break;
	case BTF_KIND_ARRAY:
		encode_array(L, enc, t, out, size, depth);
		break;
	default:
		refuse(L, enc, "has a type that shirudo does not encode");
	}
}

/*
 * The type the upatch declares for the keys or the values of a map, and
 * its size, for an entry that gives one as something other than bytes.
 */
static __u32 entry_type(lua_State *L, const struct btf *btf, const char *map,
			int nr, enum entry_part part, size_t *size)
{
	__u32 types[ARRAY_SIZE(part_names)] = {};
	__s64 type_size;
	int ret = -ENOENT;

	if (btf)
		ret = upatch_btf_map_types(btf, map, &types[ENTRY_KEY],
					   &types[ENTRY_VALUE]);
	if (ret == -ENOTUNIQ)
		luaL_error(L, "map entry %d has a %s that is no string of bytes, and two maps of its upatch have the name %s",
			   nr, part_names[part], map);
	type_size = !ret && types[part] ? btf__resolve_size(btf, types[part]) :
					   -ENOENT;
	if (type_size <= 0 || type_size > ATTACH_MAP_BYTES_MAX)
		luaL_error(L, "map entry %d has a %s that is no string of bytes, and its upatch declares no type for the %ss of the map %s",
			   nr, part_names[part], part_names[part], map);
	*size = (size_t)type_size;
	return types[part];
}

/*
 * The maps the entries name and the bytes of their keys and values
 * together. No script code runs between this pass over the list and the
 * next, so both read the same entries.
 */
static size_t survey_entries(lua_State *L, int list, size_t n,
			     const struct btf *btf, struct attach_plan *plan)
{
	int entry = lua_gettop(L) + 1;
	struct attach_map *map;
	size_t total = 0, len, i;
	enum entry_part part;
	const char *name;

	for (i = 0; i < n; i++) {
		lua_rawgeti(L, list, (int)i + 1);
		if (!lua_istable(L, entry))
			luaL_error(L, "map entry %d is no table", (int)i + 1);
		raw_field(L, entry, "map");
		name = map_name(L, "map entry", (int)i + 1, &len);
		map = note_map(L, plan, name, len);
		lua_pop(L, 1);
		for (part = ENTRY_KEY; part <= ENTRY_VALUE; part++) {
			raw_field(L, entry, part_names[part]);
			if (lua_type(L, -1) == LUA_TSTRING)
				len = lua_objlen(L, -1);
			else
				entry_type(L, btf, map->name, (int)i + 1, part,
					   &len);
			total += len;
			if (total > ATTACH_MAP_BYTES_MAX)
				luaL_error(L, "the keys and values of the plan are more than %d bytes",
					   (int)ATTACH_MAP_BYTES_MAX);
			lua_pop(L, 1);
		}
		lua_pop(L, 1);
	}
	return total;
}

/* A plan without the field owns no map. An owned map may have no entry. */
static void note_owned(lua_State *L, int list, struct attach_plan *plan)
{
	struct attach_map *map;
	const char *name;
	size_t i, n, len;

	if (lua_isnil(L, list))
		return;
	if (!lua_istable(L, list))
		luaL_error(L, "the owned maps of the plan are no list");
	n = lua_objlen(L, list);
	if (table_entries(L, list) != n)
		luaL_error(L, "the owned maps of the plan are no list");
	for (i = 0; i < n; i++) {
		lua_rawgeti(L, list, (int)i + 1);
		name = map_name(L, "owned map", (int)i + 1, &len);
		map = note_map(L, plan, name, len);
		if (map->owned)
			luaL_error(L, "the plan owns the map %s twice", map->name);
		map->owned = true;
		lua_pop(L, 1);
	}
}

/*
 * The key or the value on top of the stack behind the bytes at *at: a
 * string as it is, anything else encoded by the type its map has for it.
 */
static const __u8 *keep_bytes(lua_State *L, const struct encoding *enc,
			      const char *map, __u8 **at, __u32 *len_out)
{
	const char *bytes;
	__u8 *kept = *at;
	__u32 type;
	size_t len;

	if (lua_type(L, -1) == LUA_TSTRING) {
		bytes = lua_tolstring(L, -1, &len);
		memcpy(kept, bytes, len);
	} else {
		type = entry_type(L, enc->btf, map, enc->entry, enc->part, &len);
		memset(kept, 0, len);
		encode_value(L, enc, type, kept, len, 0);
	}
	*at += len;
	*len_out = (__u32)len;
	return kept;
}

static void read_entry(lua_State *L, const struct btf *btf, int nr,
		       struct attach_plan *plan, __u8 **at,
		       struct attach_map_entry *out)
{
	static const char *const fields[] = { "map", "key", "value" };
	struct encoding enc = { .btf = btf, .entry = nr };
	int entry = lua_gettop(L);
	const char *name, *map;
	size_t len;

	known_fields_only(L, entry, "a map entry", fields, ARRAY_SIZE(fields));
	raw_field(L, entry, "map");
	name = lua_tolstring(L, -1, &len);
	out->map = (__u32)(named_map(plan, name, len) - plan->maps);
	map = plan->maps[out->map].name;
	raw_field(L, entry, "key");
	enc.part = ENTRY_KEY;
	out->key = keep_bytes(L, &enc, map, at, &out->key_len);
	raw_field(L, entry, "value");
	enc.part = ENTRY_VALUE;
	out->value = keep_bytes(L, &enc, map, at, &out->value_len);
	lua_pop(L, 3);
}

static int entry_compare(const void *a, const void *b)
{
	const struct attach_map_entry *x = a, *y = b;

	if (x->map != y->map)
		return x->map < y->map ? -1 : 1;
	return attach_key_compare(x, y->key, y->key_len);
}

static void sort_entries(lua_State *L, struct attach_plan *plan)
{
	__u32 i;

	qsort(plan->entries, plan->nr_entries, sizeof(*plan->entries),
	      entry_compare);
	for (i = 0; i < plan->nr_entries; i++) {
		const struct attach_map_entry *entry = &plan->entries[i];
		struct attach_map *map = &plan->maps[entry->map];

		if (i && !entry_compare(entry - 1, entry))
			luaL_error(L, "the plan writes one key of the map %s twice",
				   map->name);
		if (!map->nr_entries++)
			map->entries = entry;
	}
}

/* A double holds each of the 64 values with one bit set exactly. */
static bool policy_bit(lua_Number n, __u64 *bit)
{
	__u32 shift;

	for (shift = 0; shift < 64; shift++) {
		if (n == (lua_Number)(1ULL << shift)) {
			*bit = 1ULL << shift;
			return true;
		}
	}
	return false;
}

static void read_label(lua_State *L, int nr, struct attach_label *out)
{
	static const char *const fields[] = { "path", "bit", "build_id" };
	int entry = lua_gettop(L);
	const char *path;
	size_t len;

	BUILD_BUG_ON(sizeof(out->path) != UPATCH_POLICY_PATH_LEN_MAX + 1);
	if (!lua_istable(L, entry))
		luaL_error(L, "label %d is no table", nr);
	known_fields_only(L, entry, "a label", fields, ARRAY_SIZE(fields));
	raw_field(L, entry, "path");
	if (lua_type(L, -1) != LUA_TSTRING)
		luaL_error(L, "label %d names no path", nr);
	path = lua_tolstring(L, -1, &len);
	if (span_to_str(out->path, sizeof(out->path), path, len) ||
	    !policy_path_valid(out->path, sizeof(out->path)))
		luaL_error(L, "label %d names a path that is not absolute, ends in a slash, has a wildcard in a directory or is longer than %d bytes",
			   nr, (int)UPATCH_POLICY_PATH_LEN_MAX);
	raw_field(L, entry, "bit");
	if (lua_type(L, -1) != LUA_TNUMBER ||
	    !policy_bit(lua_tonumber(L, -1), &out->bit))
		luaL_error(L, "label %d has a bit that is not a number with one of 64 bits set",
			   nr);
	raw_field(L, entry, "build_id");
	if (!lua_isnil(L, -1) && !build_id_named(L, out->build_id, &out->build_id_len))
		luaL_error(L, "label %d names a build ID that is not 1 to %d bytes in lower-case hexadecimal",
			   nr, (int)sizeof(out->build_id));
	lua_pop(L, 3);
}

static int label_files_compare(const struct attach_label *a, const struct attach_label *b)
{
	int order = strcmp(a->path, b->path);

	if (order)
		return order;
	return build_id_compare(a->build_id, a->build_id_len, b->build_id, b->build_id_len);
}

static int label_compare(const void *a, const void *b)
{
	const struct attach_label *x = a, *y = b;
	int order = label_files_compare(x, y);

	if (order)
		return order;
	if (x->bit != y->bit)
		return x->bit < y->bit ? -1 : 1;
	return 0;
}

static void sort_labels(lua_State *L, struct attach_plan *plan)
{
	__u32 i;

	qsort(plan->labels, plan->nr_labels, sizeof(*plan->labels),
	      label_compare);
	for (i = 1; i < plan->nr_labels; i++) {
		if (!label_compare(&plan->labels[i - 1], &plan->labels[i]))
			luaL_error(L, "the plan labels %s with one bit twice",
				   plan->labels[i].path);
	}
}

/* A plan without the field labels no file. */
static void read_labels(lua_State *L, int returned,
			const struct attach_script *script,
			struct attach_plan *plan)
{
	int list = lua_gettop(L) + 1;
	size_t i, n;

	raw_field(L, returned, "labels");
	if (lua_isnil(L, list)) {
		lua_pop(L, 1);
		return;
	}
	if (!lua_istable(L, list))
		luaL_error(L, "the labels of the plan are no list");
	n = lua_objlen(L, list);
	if (table_entries(L, list) != n)
		luaL_error(L, "the labels of the plan are no list");
	if (n > ATTACH_LABELS_MAX)
		luaL_error(L, "the plan has more than %d labels",
			   (int)ATTACH_LABELS_MAX);
	if (!n) {
		lua_pop(L, 1);
		return;
	}
	if (!script->policy)
		luaL_error(L, "the plan labels a file, and the upatch does not declare shirudo's policy maps");
	plan->labels = xcalloc(n, sizeof(*plan->labels));
	if (!plan->labels)
		luaL_error(L, "out of memory for the plan");
	for (i = 0; i < n; i++) {
		lua_rawgeti(L, list, (int)i + 1);
		read_label(L, (int)i + 1, &plan->labels[i]);
		plan->nr_labels++;
		lua_pop(L, 1);
	}
	sort_labels(L, plan);
	lua_pop(L, 1);
}

/* The length of the plan's list of map entries, 0 for a plan without one. */
static size_t entry_list(lua_State *L, int list)
{
	size_t n;

	if (lua_isnil(L, list))
		return 0;
	if (!lua_istable(L, list))
		luaL_error(L, "the maps of the plan are no list");
	n = lua_objlen(L, list);
	if (table_entries(L, list) != n)
		luaL_error(L, "the maps of the plan are no list");
	if (n > ATTACH_MAP_ENTRIES_MAX)
		luaL_error(L, "the plan has more than %d map entries",
			   (int)ATTACH_MAP_ENTRIES_MAX);
	return n;
}

/* A plan without the fields writes no map and owns none. */
static void read_maps(lua_State *L, int returned, const struct btf *btf,
		      struct attach_plan *plan)
{
	int list = lua_gettop(L) + 1, owned = list + 1;
	size_t i, n, total;
	__u8 *at;

	raw_field(L, returned, "maps");
	raw_field(L, returned, "owned");
	if (lua_isnil(L, list) && lua_isnil(L, owned)) {
		lua_pop(L, 2);
		return;
	}
	n = entry_list(L, list);
	plan->maps = xcalloc(ATTACH_MAPS_MAX, sizeof(*plan->maps));
	if (!plan->maps)
		luaL_error(L, "out of memory for the plan");
	total = survey_entries(L, list, n, btf, plan);
	note_owned(L, owned, plan);
	qsort(plan->maps, plan->nr_maps, sizeof(*plan->maps), map_compare);
	/* Entries without a byte still copy from and to an allocation. */
	plan->bytes_len = total ? total : 1;
	plan->entries = xcalloc(n, sizeof(*plan->entries));
	plan->bytes = xmalloc(plan->bytes_len);
	if (!plan->entries || !plan->bytes)
		luaL_error(L, "out of memory for the plan");
	at = plan->bytes;
	for (i = 0; i < n; i++) {
		lua_rawgeti(L, list, (int)i + 1);
		read_entry(L, btf, (int)i + 1, plan, &at, &plan->entries[i]);
		plan->nr_entries++;
		lua_pop(L, 1);
	}
	sort_entries(L, plan);
	lua_pop(L, 2);
}

/*
 * Reads the plan on top of the stack. What it allocates is the plan's,
 * which the caller frees whether or not an error is raised here.
 */
static void read_plan(lua_State *L, const struct attach_script *script,
		      const struct btf *btf, struct attach_plan *plan)
{
	static const char *const fields[] = { "links", "maps", "owned", "labels" };
	int returned = lua_gettop(L), links = returned + 1;
	size_t i, n, room;

	if (!lua_istable(L, returned))
		luaL_error(L, "%s returned no plan", script->entrypoint);
	known_fields_only(L, returned, "the plan", fields, ARRAY_SIZE(fields));
	raw_field(L, returned, "links");
	if (!lua_istable(L, links))
		luaL_error(L, "the plan has no links, which a plan without any says with an empty list");
	n = lua_objlen(L, links);
	if (table_entries(L, links) != n)
		luaL_error(L, "the links of the plan are no list");
	if (n > ATTACH_LINKS_MAX)
		luaL_error(L, "the plan has more than %d links", (int)ATTACH_LINKS_MAX);
	plan->links = xcalloc(n, sizeof(*plan->links));
	room = places_in_files(script) ? n : 0;
	if (room > ATTACH_PROBES_MAX)
		room = ATTACH_PROBES_MAX;
	plan->probes = xcalloc(room, sizeof(*plan->probes));
	if (!plan->links || !plan->probes)
		luaL_error(L, "out of memory for the plan");
	for (i = 0; i < n; i++) {
		lua_rawgeti(L, links, (int)i + 1);
		read_link(L, (int)i + 1, script, plan);
		lua_pop(L, 1);
	}
	sort_links(L, script, plan);
	lua_pop(L, 1);
	read_maps(L, returned, btf, plan);
	read_labels(L, returned, script, plan);
}

/* Called protected with the run. */
static int call_entrypoint(lua_State *L)
{
	struct attach_run *run = lua_touserdata(L, 1);

	lua_getglobal(L, run->script->entrypoint);
	if (!lua_isfunction(L, -1))
		return luaL_error(L, "no function %s", run->script->entrypoint);
	push_input(L, run);
	push_reason(L, run->reason);
	lua_call(L, 1, 1);
	/*
	 * The map entries are sized in one pass and copied in a second, and
	 * a collection between the two takes the entries out of a list that
	 * holds them weakly: the collector rests until the state is closed.
	 */
	lua_gc(L, LUA_GCSTOP, 0);
	read_plan(L, run->script, run->btf, run->plan);
	return 0;
}

static const char *body_refusal(int err)
{
	switch (err) {
	case -E2BIG:
		return "is larger than a log record may be, or nests more tables than one holds";
	case -EINVAL:
		return "holds a value or a key that a log record cannot";
	default:
		return "could not be written for lack of memory";
	}
}

/*
 * Called protected with the run. The table is written under the same
 * call, as reading it can raise the memory limit's error.
 */
static int call_export(lua_State *L)
{
	struct attach_run *run = lua_touserdata(L, 1);
	const char *export = run->script->export;

	lua_getglobal(L, export);
	if (!lua_isfunction(L, -1))
		return luaL_error(L, "no function %s", export);
	push_input(L, run);
	push_attached(L, run);
	lua_sandbox_grant(run->sb, (__u64)run->nr_attached * ATTACH_INSNS_PER_LINK);
	lua_call(L, 1, 1);
	if (!lua_istable(L, -1))
		return luaL_error(L, "%s returned no table", export);
	if (lua_emit_otel(L, -1, run->body))
		return luaL_error(L, "the table %s returned %s", export,
				  body_refusal(run->body->err));
	return 0;
}

static int load_sources(struct lua_sandbox *sb,
			const struct attach_script *script)
{
	__u32 i;
	int ret;

	for (i = 0; i < script->nr_sources; i++) {
		const struct attach_source *source = &script->sources[i];

		ret = lua_sandbox_load(sb, source->text, source->len,
				       source->name);
		if (ret)
			return ret;
		lua_pop(sb->L, 1);
	}
	return 0;
}

void attach_plan_free(struct attach_plan *plan)
{
	xfree(plan->links, (size_t)plan->nr_links * sizeof(*plan->links));
	xfree(plan->probes, (size_t)plan->nr_probes * sizeof(*plan->probes));
	xfree(plan->maps, ATTACH_MAPS_MAX * sizeof(*plan->maps));
	xfree(plan->entries, (size_t)plan->nr_entries * sizeof(*plan->entries));
	xfree(plan->bytes, plan->bytes_len);
	xfree(plan->labels, (size_t)plan->nr_labels * sizeof(*plan->labels));
	*plan = (struct attach_plan){};
}

/* As many bytes of a key or a value as a row of the report shows. */
#define PLAN_CELL_BYTES	32u

struct plan_cell {
	char	text[2 * PLAN_CELL_BYTES + sizeof("..")];
};

static size_t plan_cell_width(__u32 len)
{
	if (!len)
		return strlen("none");
	if (len > PLAN_CELL_BYTES)
		return 2 * PLAN_CELL_BYTES + strlen("..");
	return 2 * (size_t)len;
}

static const char *plan_cell(const __u8 *bytes, __u32 len, struct plan_cell *cell)
{
	if (!len)
		return "none";
	hex_encode(bytes, min(len, PLAN_CELL_BYTES), cell->text);
	if (len > PLAN_CELL_BYTES)
		memcpy(cell->text + 2 * PLAN_CELL_BYTES, "..", sizeof(".."));
	return cell->text;
}

/* A name as the unverified file of a replay has it, in a column of the width. */
static void print_name(FILE *out, const char *name, size_t width)
{
	size_t len = strlen(name);

	fputs_sanitized(name, out);
	fprintf(out, "%*s  ", (int)(width - min(width, len)), "");
}

static void print_links(FILE *out, const struct attach_script *script,
			const struct attach_plan *plan)
{
	size_t program = NAME_COLUMN_MIN, section = strlen("SECTION");
	const struct attach_program *prog;
	__u32 i;

	fprintf(out, "\nDevice links (%u):\n", plan->nr_links);
	if (!plan->nr_links) {
		fputs("  none\n", out);
		return;
	}
	for (i = 0; i < plan->nr_links; i++) {
		prog = &script->programs[plan->links[i].program];
		program = max(program, strlen(prog->name));
		section = max(section, strlen(prog->section));
	}
	fprintf(out, "  %-*s  %-*s  %-10s  %s\n", (int)program, "PROGRAM",
		(int)section, "SECTION", "IFINDEX", "ON REFUSAL");
	for (i = 0; i < plan->nr_links; i++) {
		prog = &script->programs[plan->links[i].program];
		fputs("  ", out);
		print_name(out, prog->name, program);
		print_name(out, prog->section, section);
		fprintf(out, "%-10u  %s\n", plan->links[i].ifindex,
			plan->links[i].skip_refused ? "skip" : "fail");
	}
}

/* The widest columns last: a build ID has up to 128 digits, a path 4095 bytes. */
static void print_probes(FILE *out, const struct attach_script *script,
			 const struct attach_plan *plan)
{
	size_t program = NAME_COLUMN_MIN, section = strlen("SECTION"), id = strlen("BUILD ID");
	char hex[2 * UPATCH_BUILD_ID_MAX + 1];
	const struct attach_program *prog;
	__u32 i;

	fprintf(out, "\nUprobe links (%u):\n", plan->nr_probes);
	if (!plan->nr_probes) {
		fputs("  none\n", out);
		return;
	}
	for (i = 0; i < plan->nr_probes; i++) {
		prog = &script->programs[plan->probes[i].program];
		program = max(program, strlen(prog->name));
		section = max(section, strlen(prog->section));
		id = max(id, 2 * (size_t)plan->probes[i].build_id_len);
	}
	fprintf(out, "  %-*s  %-*s  %-10s  %-18s  %-10s  %-*s  %s\n", (int)program, "PROGRAM",
		(int)section, "SECTION", "OFFSET", "COOKIE", "ON REFUSAL", (int)id, "BUILD ID",
		"FILE");
	for (i = 0; i < plan->nr_probes; i++) {
		const struct attach_probe *probe = &plan->probes[i];

		prog = &script->programs[probe->program];
		hex_encode(probe->build_id, probe->build_id_len, hex);
		fputs("  ", out);
		print_name(out, prog->name, program);
		print_name(out, prog->section, section);
		fprintf(out, "0x%-8x  0x%-16llx  %-10s  %-*s  ", probe->offset, probe->cookie,
			probe->skip_refused ? "skip" : "fail", (int)id, hex);
		fputs_sanitized(probe->file, out);
		fputc('\n', out);
	}
}

static void print_map_entries(FILE *out, const struct attach_plan *plan)
{
	size_t name = NAME_COLUMN_MIN, key = strlen("KEY");
	const struct attach_map_entry *entry;
	struct plan_cell cell;
	__u32 i;

	fprintf(out, "\nMap entries (%u):\n", plan->nr_entries);
	if (!plan->nr_entries) {
		fputs("  none\n", out);
		return;
	}
	for (i = 0; i < plan->nr_entries; i++) {
		entry = &plan->entries[i];
		name = max(name, strlen(plan->maps[entry->map].name));
		key = max(key, plan_cell_width(entry->key_len));
	}
	fprintf(out, "  %-*s  %-*s  %s\n", (int)name, "MAP", (int)key, "KEY",
		"VALUE");
	for (i = 0; i < plan->nr_entries; i++) {
		entry = &plan->entries[i];
		fputs("  ", out);
		print_name(out, plan->maps[entry->map].name, name);
		fprintf(out, "%-*s  ", (int)key,
			plan_cell(entry->key, entry->key_len, &cell));
		fprintf(out, "%s\n",
			plan_cell(entry->value, entry->value_len, &cell));
	}
}

static void print_owned_maps(FILE *out, const struct attach_plan *plan)
{
	__u32 owned = 0, i;

	for (i = 0; i < plan->nr_maps; i++)
		owned += plan->maps[i].owned;
	fprintf(out, "\nOwned maps (%u):\n", owned);
	if (!owned)
		fputs("  none\n", out);
	for (i = 0; i < plan->nr_maps; i++) {
		if (!plan->maps[i].owned)
			continue;
		fputs("  ", out);
		fputs_sanitized(plan->maps[i].name, out);
		fputc('\n', out);
	}
}

static void print_labels(FILE *out, const struct attach_plan *plan)
{
	size_t path = NAME_COLUMN_MIN, id = strlen("BUILD ID");
	char hex[2 * UPATCH_BUILD_ID_MAX + 1];
	__u32 i;

	fprintf(out, "\nPolicy labels (%u):\n", plan->nr_labels);
	if (!plan->nr_labels) {
		fputs("  none\n", out);
		return;
	}
	for (i = 0; i < plan->nr_labels; i++) {
		path = max(path, strlen(plan->labels[i].path));
		id = max(id, 2 * (size_t)plan->labels[i].build_id_len);
	}
	fprintf(out, "  %-*s  %-*s  %s\n", (int)path, "PATH", (int)id, "BUILD ID", "BIT");
	for (i = 0; i < plan->nr_labels; i++) {
		const struct attach_label *label = &plan->labels[i];

		hex_encode(label->build_id, label->build_id_len, hex);
		fputs("  ", out);
		print_name(out, label->path, path);
		fprintf(out, "%-*s  0x%llx\n", (int)id, label->build_id_len ? hex : "none",
			label->bit);
	}
}

void attach_plan_print(FILE *out, const struct attach_script *script,
		       const struct attach_plan *plan)
{
	print_links(out, script, plan);
	if (places_in_files(script))
		print_probes(out, script, plan);
	print_map_entries(out, plan);
	print_owned_maps(out, plan);
	print_labels(out, plan);
}

static void emit_hex(struct json_emit *e, const char *key, const __u8 *bytes,
		     __u32 len)
{
	char *hex = hex_alloc(bytes, len);

	if (!hex) {
		if (!e->err)
			e->err = -ENOMEM;
		return;
	}
	json_kv_string(e, key, hex);
	xfree(hex, 2 * (size_t)len + 1);
}

static void emit_probe(struct json_emit *e, const struct attach_script *script,
		       const struct attach_probe *probe)
{
	json_obj_open(e);
	json_kv_string_lossy(e, "program", script->programs[probe->program].name);
	json_kv_string_lossy(e, "section", script->programs[probe->program].section);
	json_kv_string_lossy(e, "file", probe->file);
	emit_hex(e, "build_id", probe->build_id, probe->build_id_len);
	json_kv_u64(e, "offset", probe->offset);
	json_kv_u64(e, "cookie", probe->cookie);
	if (probe->expect_len)
		emit_hex(e, "expect", probe->expect, probe->expect_len);
	else
		json_kv_null(e, "expect");
	json_kv_string(e, "on_refusal", probe->skip_refused ? "skip" : "fail");
	json_obj_close(e);
}

void attach_plan_emit(struct json_emit *e, const struct attach_script *script,
		      const struct attach_plan *plan)
{
	__u32 i;

	json_arr_open(e, "links");
	for (i = 0; i < plan->nr_links; i++) {
		const struct attach_link *link = &plan->links[i];

		json_obj_open(e);
		json_kv_string_lossy(e, "program", script->programs[link->program].name);
		json_kv_string_lossy(e, "section", script->programs[link->program].section);
		json_kv_u64(e, "ifindex", link->ifindex);
		json_kv_string(e, "on_refusal", link->skip_refused ? "skip" : "fail");
		json_obj_close(e);
	}
	json_arr_close(e);
	json_arr_open(e, "uprobe_links");
	for (i = 0; i < plan->nr_probes; i++)
		emit_probe(e, script, &plan->probes[i]);
	json_arr_close(e);
	json_arr_open(e, "map_entries");
	for (i = 0; i < plan->nr_entries; i++) {
		const struct attach_map_entry *entry = &plan->entries[i];

		json_obj_open(e);
		json_kv_string_lossy(e, "map", plan->maps[entry->map].name);
		emit_hex(e, "key", entry->key, entry->key_len);
		emit_hex(e, "value", entry->value, entry->value_len);
		json_obj_close(e);
	}
	json_arr_close(e);
	json_arr_open(e, "owned_maps");
	for (i = 0; i < plan->nr_maps; i++)
		if (plan->maps[i].owned)
			json_str_lossy(e, plan->maps[i].name, strlen(plan->maps[i].name));
	json_arr_close(e);
	json_arr_open(e, "policy_labels");
	for (i = 0; i < plan->nr_labels; i++) {
		json_obj_open(e);
		json_kv_string_lossy(e, "path", plan->labels[i].path);
		if (plan->labels[i].build_id_len)
			emit_hex(e, "build_id", plan->labels[i].build_id,
				 plan->labels[i].build_id_len);
		else
			json_kv_null(e, "build_id");
		json_kv_u64(e, "bit", plan->labels[i].bit);
		json_obj_close(e);
	}
	json_arr_close(e);
}

const struct attach_link *attach_plan_find(const struct attach_plan *plan,
					   __u32 program, __u32 ifindex)
{
	struct attach_link key = { .program = program, .ifindex = ifindex };

	if (!plan->nr_links)
		return NULL;
	return bsearch(&key, plan->links, plan->nr_links, sizeof(key),
		       link_compare);
}

/*
 * The build ID is read from regular files alone: a directory has none,
 * and a read from a device or a FIFO that root put at the path can do
 * more than answer.
 */
static bool label_names_build(int fd, const void *arg)
{
	const struct attach_label *label = arg;
	struct stat st;

	return !fstat(fd, &st) && S_ISREG(st.st_mode) &&
	       !elf_build_id_verify_fd(fd, label->build_id, label->build_id_len);
}

__u32 attach_plan_label(const struct attach_plan *plan, __u32 first,
			struct policy_label *label)
{
	const struct attach_label *files = &plan->labels[first];
	__u64 bits = 0;
	__u32 i;

	for (i = first; i < plan->nr_labels && !label_files_compare(&plan->labels[i], files); i++)
		bits |= plan->labels[i].bit;
	*label = (struct policy_label){
		.path = files->path,
		.pattern = policy_path_pattern(files->path),
		.bits = bits,
		.names = files->build_id_len ? label_names_build : NULL,
		.arg = files,
	};
	return i;
}

static size_t script_strings_size(const struct upatch *u,
				  const struct upatch_attach_script_view *view)
{
	struct upatch_attach_program_view prog;
	struct upatch_attach_source_view src;
	size_t size = sizeof(view->entrypoint) + sizeof(view->export);
	__u32 i;

	size = size_add(size, size_mul(view->nr_sources, sizeof(src.name)));
	for (i = 0; !upatch_attach_program_view(u, i, &prog); i++)
		size = size_add(size, sizeof(prog.name) +
				      (size_t)prog.section_len + 1);
	return size;
}

/* The size bytes of a field that holds a string, which stay one at *at. */
static const char *keep_field(char **at, const char *field, size_t size)
{
	char *kept = *at;

	memcpy(kept, field, size);
	*at += size;
	return kept;
}

static int script_programs(const struct upatch *u,
			   const struct prog_spec *specs, char **at,
			   struct attach_upatch_script *s)
{
	struct upatch_attach_program_view prog;
	__u32 i;

	for (i = 0; !upatch_attach_program_view(u, i, &prog); i++) {
		size_t size = (size_t)prog.section_len + 1;

		s->programs[i].name = keep_field(at, prog.name,
						 sizeof(prog.name));
		if (span_to_str(*at, size, prog.section, prog.section_len))
			return -EINVAL;
		s->programs[i].section = *at;
		*at += size;
		if (specs[i].role != UPATCH_PROG_ROLE_ATTACH)
			continue;
		if (kind_is_device(specs[i].kind))
			s->programs[i].site = ATTACH_SITE_DEVICE;
		else if (kind_is_uprobe_plan(specs[i].kind))
			s->programs[i].site = ATTACH_SITE_FILE;
	}
	return 0;
}

int attach_script_open(const struct upatch *u, const struct prog_spec *specs,
		       __u32 nr_progs, struct attach_upatch_script *out)
{
	struct upatch_attach_script_view view;
	struct upatch_attach_source_view src;
	char *at;
	__u32 i;
	int ret;

	*out = (struct attach_upatch_script){};
	ret = upatch_attach_script_view(u, &view);
	if (ret)
		return ret;
	if (view.nr_programs != nr_progs || !upatch_attach_orders_fit(u, specs, nr_progs))
		return -EINVAL;
	out->strings_size = script_strings_size(u, &view);
	out->strings = xmalloc(out->strings_size);
	out->sources = xcalloc(view.nr_sources, sizeof(*out->sources));
	out->programs = xcalloc(nr_progs, sizeof(*out->programs));
	if (!out->strings || !out->sources || !out->programs) {
		attach_script_close(out);
		return -ENOMEM;
	}
	at = out->strings;
	out->script.entrypoint = keep_field(&at, view.entrypoint,
					    sizeof(view.entrypoint));
	if (view.export[0])
		out->script.export = keep_field(&at, view.export,
						sizeof(view.export));
	for (i = 0; !upatch_attach_source_view(u, i, &src); i++) {
		out->sources[i].name = keep_field(&at, src.name,
						  sizeof(src.name));
		out->sources[i].text = src.source;
		out->sources[i].len = src.source_len;
	}
	ret = script_programs(u, specs, &at, out);
	if (ret) {
		attach_script_close(out);
		return ret;
	}
	out->script.sources = out->sources;
	out->script.nr_sources = view.nr_sources;
	out->script.programs = out->programs;
	out->script.nr_programs = nr_progs;
	out->script.policy = upatch_shares_policy_maps(u);
	return 0;
}

void attach_script_close(struct attach_upatch_script *s)
{
	xfree(s->strings, s->strings_size);
	xfree(s->sources, size_mul(s->script.nr_sources, sizeof(*s->sources)));
	xfree(s->programs,
	      size_mul(s->script.nr_programs, sizeof(*s->programs)));
	*s = (struct attach_upatch_script){};
}

int attach_pins_add(struct attach_pins *pins, const struct attach_pinned *link)
{
	if (pins->nr_links == pins->room) {
		struct attach_pinned *grown;
		__u32 room = 16;

		if (pins->room && check_mul_overflow(pins->room, 2, &room))
			return -EOVERFLOW;
		grown = xreallocarray(pins->links, pins->room, room,
				      sizeof(*grown));
		if (!grown)
			return -ENOMEM;
		pins->links = grown;
		pins->room = room;
	}
	pins->links[pins->nr_links++] = *link;
	pins->sorted = false;
	return 0;
}

void attach_pins_free(struct attach_pins *pins)
{
	xfree(pins->links, size_mul(pins->room, sizeof(*pins->links)));
	*pins = (struct attach_pins){};
}

static int pinned_place_compare(const void *a, const void *b)
{
	const struct attach_pinned *x = a, *y = b;

	if (x->program != y->program)
		return x->program < y->program ? -1 : 1;
	if (x->ifindex != y->ifindex)
		return x->ifindex < y->ifindex ? -1 : 1;
	return 0;
}

/* Two links can share a place, so the rest decides and the order is one. */
static int pinned_compare(const void *a, const void *b)
{
	const struct attach_pinned *x = a, *y = b;
	int diff = pinned_place_compare(a, b);

	if (diff)
		return diff;
	if (x->away != y->away)
		return x->away < y->away ? -1 : 1;
	if (x->pin != y->pin)
		return x->pin < y->pin ? -1 : 1;
	return 0;
}

void attach_pins_sort(struct attach_pins *pins)
{
	if (pins->sorted || !pins->nr_links)
		return;
	qsort(pins->links, pins->nr_links, sizeof(*pins->links), pinned_compare);
	pins->sorted = true;
}

bool attach_pins_hold(struct attach_pins *pins, __u32 program, __u32 ifindex)
{
	struct attach_pinned key = { .program = program, .ifindex = ifindex };

	if (!pins->nr_links)
		return false;
	attach_pins_sort(pins);
	return bsearch(&key, pins->links, pins->nr_links, sizeof(key),
		       pinned_place_compare);
}

bool attach_pin_ambiguous(const struct attach_pins *pins, __u32 i)
{
	const struct attach_pinned *pinned = &pins->links[i];
	__u32 j;

	if (!pinned->ifindex)
		return false;
	for (j = 0; j < pins->nr_links; j++) {
		const struct attach_pinned *other = &pins->links[j];

		if (j != i && other->program == pinned->program &&
		    other->ifindex == pinned->ifindex)
			return true;
	}
	return false;
}

bool attach_pin_confirmed(const struct attach_plan *plan,
			  const struct attach_pins *pins, __u32 i)
{
	const struct attach_pinned *pinned = &pins->links[i];

	return pinned->ifindex &&
	       attach_plan_find(plan, pinned->program, pinned->ifindex) &&
	       !attach_pin_ambiguous(pins, i);
}

bool attach_plan_applied(const struct attach_plan *plan,
			 struct attach_pins *pins)
{
	__u32 i;

	for (i = 0; i < pins->nr_links; i++) {
		const struct attach_pinned *pinned = &pins->links[i];

		if (pinned->away)
			continue;
		if (!pinned->ifindex ||
		    !attach_plan_find(plan, pinned->program, pinned->ifindex))
			return false;
	}
	for (i = 0; i < plan->nr_links; i++)
		if (!attach_pins_hold(pins, plan->links[i].program,
				      plan->links[i].ifindex))
			return false;
	return true;
}

/* A upatch without BTF has none for the run, and one without .rodata no variable. */
static int read_btf(struct attach_run *run)
{
	int ret;

	if (!run->upatch)
		return 0;
	ret = upatch_btf(run->upatch, &run->btf);
	if (ret == -ENOENT)
		return 0;
	if (ret) {
		pr_err("attach script: cannot read the BTF of its upatch: %s",
		       strerror(-ret));
		return -EINVAL;
	}
	ret = upatch_rodata_vars(run->upatch, run->btf, &run->rodata);
	if (!ret || ret == -ENOENT)
		return 0;
	pr_err("attach script: cannot read the .rodata of its upatch: %s",
	       strerror(-ret));
	return ret == -ENOMEM ? ret : -EINVAL;
}

static void drop_btf(struct attach_run *run)
{
	upatch_rodata_vars_free(&run->rodata);
	upatch_btf_free(run->btf);
	run->btf = NULL;
}

/* The sources in a state of their own, then call, protected, with the run. */
static int run_script(struct attach_run *run, lua_CFunction call)
{
	struct lua_sandbox sb;
	int ret;

	ret = read_btf(run);
	if (!ret)
		ret = lua_sandbox_open(&sb, "attach script");
	if (ret) {
		drop_btf(run);
		return ret;
	}
	run->sb = &sb;
	run->answer_room = ATTACH_ANSWER_BYTES_MAX;
	lua_sandbox_deadline(&sb, ATTACH_RUN_SECONDS);
	if (lua_cpcall(sb.L, install_host_api, run))
		ret = -EINVAL;
	if (!ret)
		ret = load_sources(&sb, run->script);
	if (!ret && lua_cpcall(sb.L, call, run))
		ret = -EINVAL;
	if (ret)
		lua_sandbox_report(sb.L, "attach script");
	lua_sandbox_close(&sb);
	run->sb = NULL;
	drop_btf(run);
	return ret;
}

static int plan_of_run(struct attach_run *run, struct attach_plan *plan)
{
	struct attach_plan returned = {};
	int ret;

	run->plan = &returned;
	ret = run_script(run, call_entrypoint);
	run->plan = NULL;
	if (ret) {
		attach_plan_free(&returned);
		return ret;
	}
	*plan = returned;
	return 0;
}

int attach_script_plan(int root_fd, const struct attach_script *script,
		       const struct upatch *u, enum attach_reason reason,
		       struct attach_plan *plan)
{
	struct attach_run run = {
		.script = script,
		.upatch = u,
		.root_fd = root_fd,
		.reason = reason,
	};

	return plan_of_run(&run, plan);
}

int attach_script_record(const struct attach_script *script,
			 const struct upatch *u, enum attach_reason reason,
			 struct attach_recorder *recorder,
			 struct attach_plan *plan)
{
	struct attach_run run = {
		.script = script,
		.upatch = u,
		.reason = reason,
		.root_fd = -1,
		.recorder = recorder,
	};

	return plan_of_run(&run, plan);
}

int attach_script_replay(const struct attach_script *script,
			 const struct upatch *u, enum attach_reason reason,
			 struct attach_recording *recording,
			 struct attach_plan *plan)
{
	struct attach_run run = {
		.script = script,
		.upatch = u,
		.reason = reason,
		.root_fd = -1,
		.recording = recording,
	};

	memset(recording->given, 0, sizeof(recording->given));
	return plan_of_run(&run, plan);
}

int attach_script_export(const struct attach_script *script,
			 const struct upatch *u,
			 const struct attach_export_link *links, __u32 nr_links,
			 size_t max_bytes, char **out, size_t *out_len)
{
	struct json_emit body = { .max = max_bytes };
	struct attach_run run = {
		.script = script,
		.upatch = u,
		.attached = links,
		.nr_attached = nr_links,
		.root_fd = -1,
		.body = &body,
	};
	int ret;

	if (!script->export)
		return -ENODATA;
	ret = run_script(&run, call_export);
	if (ret) {
		xfree(body.buf, body.cap);
		return ret;
	}
	*out = body.buf;
	*out_len = body.len;
	return 0;
}

#endif /* HAVE_LUAJIT */
