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
#include <stdlib.h>
#include <string.h>

#include <lua.h>
#include <lauxlib.h>

#include <shirudo/misc.h>
#include <shirudo/overflow.h>
#include <shirudo/string.h>

#include "attach.h"
#include "json.h"
#include "log.h"
#include "lua_sandbox.h"
#include "malloc.h"
#include "netlink.h"
#include "upatch.h"
#include "upatch_rodata.h"

#define ATTACH_INPUT_SCHEMA		1
#define ATTACH_RUN_SECONDS		30u
#define ATTACH_DUMPS_MAX		16u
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
	/* The BTF of the upatch, NULL for a run without one. */
	struct btf			*btf;
	struct rodata_vars		rodata;
	__u32				dumps;
	/* Bytes of answers the run may still take, netlink headers included. */
	size_t				answer_room;
};

/* The answers of one dump, each behind its length, a __u32. */
struct answers {
	struct attach_run	*run;
	__u8			*bytes;
	size_t			len;
	size_t			cap;
	__u32			count;
	size_t			taken;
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
	__u32 size = (__u32)len;
	int ret;

	if (!lua_sandbox_time_left(run->sb))
		return -ETIMEDOUT;
	if (len > room || room - len < NLMSG_HDRLEN)
		return -EMSGSIZE;
	ret = answers_room(answers, answers->len + sizeof(size) + len);
	if (ret)
		return ret;
	memcpy(answers->bytes + answers->len, &size, sizeof(size));
	memcpy(answers->bytes + answers->len + sizeof(size), data, len);
	answers->len += sizeof(size) + len;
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
	const struct answers *answers = lua_touserdata(L, 2);
	size_t off = 0;
	__u32 size, i;

	for (i = 1; i <= answers->count; i++) {
		memcpy(&size, answers->bytes + off, sizeof(size));
		lua_push_slot(L, answers->bytes + off + sizeof(size), size);
		lua_rawseti(L, 1, (int)i);
		off += sizeof(size) + size;
	}
	return 0;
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
	const char *request;
	size_t len;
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

	ret = dump_answers(&req, (int)protocol, &answers);
	if (ret) {
		xfree(answers.bytes, answers.cap);
		return luaL_error(L, "nl_dump: %s", strerror(-ret));
	}
	lua_pushlightuserdata(L, &answers);
	ret = lua_pcall(L, 2, 0, 0);
	xfree(answers.bytes, answers.cap);
	if (ret)
		return lua_error(L);
	run->answer_room -= answers.taken;
	lua_sandbox_grant(run->sb, (__u64)answers.count * ATTACH_INSNS_PER_ANSWER);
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

static void push_attached(lua_State *L, const struct attach_run *run)
{
	__u32 i;

	lua_createtable(L, (int)run->nr_attached, 0);
	for (i = 0; i < run->nr_attached; i++) {
		const struct attach_export_link *link = &run->attached[i];

		lua_createtable(L, 0, 4);
		lua_pushstring(L, link->program);
		lua_setfield(L, -2, "program");
		lua_pushnumber(L, link->ifindex);
		lua_setfield(L, -2, "ifindex");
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
	if (!script->programs[program].device)
		luaL_error(L, "link %d puts %s on a device, which a %s program does not attach to",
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

static void read_link(lua_State *L, int nr, const struct attach_script *script,
		      struct attach_link *out)
{
	static const char *const fields[] = { "program", "ifindex", "on_refusal" };
	int entry = lua_gettop(L);

	if (!lua_istable(L, entry))
		luaL_error(L, "link %d is no table", nr);
	known_fields_only(L, entry, "a link", fields, ARRAY_SIZE(fields));
	out->program = link_program(L, entry, nr, script);
	out->ifindex = link_ifindex(L, entry, nr);
	out->skip_refused = link_skips_refusal(L, entry, nr);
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

/*
 * The maps the entries name and the bytes of their keys and values
 * together. No script code runs between this pass over the list and the
 * next, so both read the same entries.
 */
static size_t survey_entries(lua_State *L, int list, size_t n,
			     struct attach_plan *plan)
{
	static const char *const bytes[] = { "key", "value" };
	size_t total = 0, len, i, f;
	int entry = lua_gettop(L) + 1;
	const char *name;

	for (i = 0; i < n; i++) {
		lua_rawgeti(L, list, (int)i + 1);
		if (!lua_istable(L, entry))
			luaL_error(L, "map entry %d is no table", (int)i + 1);
		raw_field(L, entry, "map");
		name = map_name(L, "map entry", (int)i + 1, &len);
		note_map(L, plan, name, len);
		lua_pop(L, 1);
		for (f = 0; f < ARRAY_SIZE(bytes); f++) {
			raw_field(L, entry, bytes[f]);
			if (lua_type(L, -1) != LUA_TSTRING)
				luaL_error(L, "map entry %d has a %s that is no string of bytes",
					   (int)i + 1, bytes[f]);
			total += lua_objlen(L, -1);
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

/* The bytes of the string on top of the stack, behind those at *at. */
static const __u8 *keep_bytes(lua_State *L, __u8 **at, __u32 *len_out)
{
	const char *bytes;
	__u8 *kept = *at;
	size_t len;

	bytes = lua_tolstring(L, -1, &len);
	memcpy(kept, bytes, len);
	*at += len;
	*len_out = (__u32)len;
	return kept;
}

static void read_entry(lua_State *L, struct attach_plan *plan, __u8 **at,
		       struct attach_map_entry *out)
{
	static const char *const fields[] = { "map", "key", "value" };
	int entry = lua_gettop(L);
	const char *name;
	size_t len;

	known_fields_only(L, entry, "a map entry", fields, ARRAY_SIZE(fields));
	raw_field(L, entry, "map");
	name = lua_tolstring(L, -1, &len);
	out->map = (__u32)(named_map(plan, name, len) - plan->maps);
	raw_field(L, entry, "key");
	out->key = keep_bytes(L, at, &out->key_len);
	raw_field(L, entry, "value");
	out->value = keep_bytes(L, at, &out->value_len);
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
static void read_maps(lua_State *L, int returned, struct attach_plan *plan)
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
	total = survey_entries(L, list, n, plan);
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
		read_entry(L, plan, &at, &plan->entries[i]);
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
		      struct attach_plan *plan)
{
	static const char *const fields[] = { "links", "maps", "owned" };
	int returned = lua_gettop(L), links = returned + 1;
	size_t i, n;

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
	if (!plan->links)
		luaL_error(L, "out of memory for the plan");
	for (i = 0; i < n; i++) {
		lua_rawgeti(L, links, (int)i + 1);
		read_link(L, (int)i + 1, script, &plan->links[i]);
		plan->nr_links++;
		lua_pop(L, 1);
	}
	sort_links(L, script, plan);
	lua_pop(L, 1);
	read_maps(L, returned, plan);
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
	read_plan(L, run->script, run->plan);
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
	xfree(plan->maps, ATTACH_MAPS_MAX * sizeof(*plan->maps));
	xfree(plan->entries, (size_t)plan->nr_entries * sizeof(*plan->entries));
	xfree(plan->bytes, plan->bytes_len);
	*plan = (struct attach_plan){};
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
		s->programs[i].device =
			specs[i].role == UPATCH_PROG_ROLE_ATTACH &&
			kind_is_device(specs[i].kind);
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

int attach_script_plan(const struct attach_script *script,
		       const struct upatch *u, enum attach_reason reason,
		       struct attach_plan *plan)
{
	struct attach_plan returned = {};
	struct attach_run run = {
		.script = script,
		.upatch = u,
		.reason = reason,
		.plan = &returned,
	};
	int ret;

	ret = run_script(&run, call_entrypoint);
	if (ret) {
		attach_plan_free(&returned);
		return ret;
	}
	*plan = returned;
	return 0;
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
