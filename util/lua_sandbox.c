// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The LuaJIT state a signed script runs in: source text only, a memory
 * limit, an instruction budget, no compiler and no way out to the system.
 */

#ifdef HAVE_LUAJIT

#include <errno.h>
#include <limits.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <lua.h>
#include <lauxlib.h>
#include <lualib.h>
#include <luajit.h>

#include <shirudo/misc.h>
#include <shirudo/overflow.h>
#include <shirudo/string.h>

#include "json.h"
#include "log.h"
#include "lua_sandbox.h"

#define LUA_INSN_LIMIT		1000000
#define LUA_HOOK_COUNT		100
#define NSEC_PER_SEC		1000000000ULL
#define NSEC_PER_MSEC		1000000ULL
#define LUA_MEMORY_LIMIT	(32u * 1024u * 1024u)
#define LUA_CSTACK_LIMIT	(256u * 1024u)
#define LUA_SLOT_MT		"shirudo.slot"

/*
 * Wraps LuaJIT's own allocator rather than xmalloc(): a GC64 state must
 * live below 2^47, which LuaJIT's allocator guarantees and a PIE's heap
 * on arm64 does not meet. What is freed is scrubbed first, as xfree()
 * would.
 */
static void *lua_limited_alloc(void *ud, void *ptr, size_t old_size,
			       size_t new_size)
{
	struct lua_memory *memory = &((struct lua_sandbox *)ud)->memory;
	size_t base = ptr && memory->used >= old_size ?
		memory->used - old_size : memory->used;
	size_t total;
	void *next;

	if (new_size == 0) {
		if (ptr) {
			memzero_explicit(ptr, old_size);
			memory->inner(memory->inner_ud, ptr, old_size, 0);
			memory->used = base;
		}
		return NULL;
	}
	if (check_add_overflow(base, new_size, &total) ||
	    total > memory->limit)
		return NULL;
	next = memory->inner(memory->inner_ud, NULL, 0, new_size);
	if (!next)
		return NULL;
	memset(next, 0, new_size);
	if (ptr) {
		memcpy(next, ptr, min(old_size, new_size));
		memzero_explicit(ptr, old_size);
		memory->inner(memory->inner_ud, ptr, old_size, 0);
	}
	memory->used = total;
	return next;
}

struct lua_slot *lua_check_slot(lua_State *L)
{
	return luaL_checkudata(L, 1, LUA_SLOT_MT);
}

int lua_check_c_int(lua_State *L, int arg)
{
	lua_Integer value = luaL_checkinteger(L, arg);

	if (value < INT_MIN || value > INT_MAX)
		return luaL_argerror(L, arg, "integer out of range");
	return (int)value;
}

static int lua_slot_u8(lua_State *L)
{
	struct lua_slot *slot = lua_check_slot(L);
	int off = lua_check_c_int(L, 2);

	lua_pushinteger(L, off >= 0 && off < (int)slot->len ?
			slot->data[off] : 0);
	return 1;
}

static __u16 rd_u16(const __u8 *p)
{
	return (__u16)p[0] | ((__u16)p[1] << 8);
}

static __u32 rd_u32(const __u8 *p)
{
	return (__u32)p[0] | ((__u32)p[1] << 8) |
	       ((__u32)p[2] << 16) | ((__u32)p[3] << 24);
}

static __u64 rd_u64(const __u8 *p)
{
	return (__u64)rd_u32(p) | ((__u64)rd_u32(p + 4) << 32);
}

static int lua_slot_u16(lua_State *L)
{
	struct lua_slot *slot = lua_check_slot(L);
	int off = lua_check_c_int(L, 2);

	lua_pushinteger(L, off >= 0 && off <= (int)slot->len - 2 ?
			rd_u16(slot->data + off) : 0);
	return 1;
}

static int lua_slot_u32(lua_State *L)
{
	struct lua_slot *slot = lua_check_slot(L);
	int off = lua_check_c_int(L, 2);

	lua_pushnumber(L, off >= 0 && off <= (int)slot->len - 4 ?
		       (lua_Number)rd_u32(slot->data + off) : 0);
	return 1;
}

static int lua_slot_u64(lua_State *L)
{
	struct lua_slot *slot = lua_check_slot(L);
	char buf[32];
	int off = lua_check_c_int(L, 2);
	__u64 v = 0;

	if (off >= 0 && off <= (int)slot->len - 8)
		v = rd_u64(slot->data + off);
	if (strsprintf(buf, sizeof(buf), "%llu", v) < 0)
		lua_pushnil(L);
	else
		lua_pushstring(L, buf);
	return 1;
}

static int lua_slot_cstring(lua_State *L)
{
	struct lua_slot *slot = lua_check_slot(L);
	int off = lua_check_c_int(L, 2);
	int len = lua_gettop(L) >= 3 ? lua_check_c_int(L, 3) : 0;
	int max = lua_gettop(L) >= 4 ? lua_check_c_int(L, 4) : len;
	int n = 0;

	if (off < 0 || off >= (int)slot->len || max <= 0) {
		lua_pushliteral(L, "");
		return 1;
	}
	if (len <= 0 || len > max)
		len = max;
	if (len > (int)slot->len - off)
		len = (int)slot->len - off;
	while (n < len && slot->data[off + n] != '\0')
		n++;
	lua_pushlstring(L, (const char *)slot->data + off, (size_t)n);
	return 1;
}

void lua_push_slot(lua_State *L, const __u8 *data, size_t len)
{
	struct lua_slot *slot;

	slot = lua_newuserdata(L, sizeof(*slot) + len);
	slot->len = (__u32)len;
	memcpy(slot->data, data, len);
	luaL_getmetatable(L, LUA_SLOT_MT);
	lua_setmetatable(L, -2);
}

void lua_slot_method(lua_State *L, const char *name, lua_CFunction method)
{
	luaL_getmetatable(L, LUA_SLOT_MT);
	lua_getfield(L, -1, "__index");
	lua_pushcfunction(L, method);
	lua_setfield(L, -2, name);
	lua_pop(L, 2);
}

static void lua_register_slot(lua_State *L)
{
	luaL_newmetatable(L, LUA_SLOT_MT);
	lua_newtable(L);
	lua_pushcfunction(L, lua_slot_u8);
	lua_setfield(L, -2, "u8");
	lua_pushcfunction(L, lua_slot_u16);
	lua_setfield(L, -2, "u16");
	lua_pushcfunction(L, lua_slot_u32);
	lua_setfield(L, -2, "u32");
	lua_pushcfunction(L, lua_slot_u64);
	lua_setfield(L, -2, "u64");
	lua_pushcfunction(L, lua_slot_cstring);
	lua_setfield(L, -2, "cstring");
	lua_setfield(L, -2, "__index");
	/* A __gc a script added to it would run with hooks off. */
	lua_pushliteral(L, LUA_SLOT_MT);
	lua_setfield(L, -2, "__metatable");
	lua_pop(L, 1);
}

/*
 * LuaJIT runs a finalizer with hooks off, so newproxy(), which makes a
 * userdata that takes one, would run code past the budget, and so does
 * the handler xpcall() calls for the error the budget hook raises, from
 * inside the hook. A pattern match is one C call the count hook never
 * interrupts, and backtracks for as long as the subject, a string a map
 * recorded, makes it.
 */
static void lua_disable_globals(lua_State *L)
{
	static const char *const deny[] = {
		"io", "os", "package", "require", "debug", "jit", "ffi",
		"dofile", "loadfile", "load", "loadstring", "module",
		"collectgarbage", "newproxy", "xpcall", "print",
	};
	static const char *const patterns[] = {
		"find", "match", "gmatch", "gsub",
	};
	size_t i;

	for (i = 0; i < ARRAY_SIZE(deny); i++) {
		lua_pushnil(L);
		lua_setglobal(L, deny[i]);
	}
	lua_getglobal(L, "string");
	for (i = 0; i < ARRAY_SIZE(patterns); i++) {
		lua_pushnil(L);
		lua_setfield(L, -2, patterns[i]);
	}
	lua_pop(L, 1);
}

static __u64 monotonic_ns(void)
{
	struct timespec now;

	clock_gettime(CLOCK_MONOTONIC, &now);
	return (__u64)now.tv_sec * NSEC_PER_SEC + (__u64)now.tv_nsec;
}

void lua_sandbox_grant(struct lua_sandbox *sb, __u64 insns)
{
	if (sb->insns_left <= 0)
		return;
	if (insns > (__u64)(LLONG_MAX - sb->insns_left))
		insns = (__u64)(LLONG_MAX - sb->insns_left);
	sb->insns_left += (__s64)insns;
}

void lua_sandbox_deadline(struct lua_sandbox *sb, __u32 seconds)
{
	sb->deadline = monotonic_ns() + (__u64)seconds * NSEC_PER_SEC;
}

int lua_sandbox_time_left(const struct lua_sandbox *sb)
{
	__u64 now, left;

	if (!sb->deadline)
		return -1;
	now = monotonic_ns();
	if (now >= sb->deadline)
		return 0;
	left = (sb->deadline - now + NSEC_PER_MSEC - 1) / NSEC_PER_MSEC;
	return left > INT_MAX ? INT_MAX : (int)left;
}

/*
 * A call from Lua to Lua takes no C stack, but one that passes a C
 * function does, a comparison of table.sort() or the body of a coroutine,
 * and LuaJIT bounds only the Lua stack, which every coroutine has anew.
 * The stack grows down on every architecture shirudo runs on.
 */
static bool lua_cstack_spent(const struct lua_sandbox *sb)
{
	__u64 here = ptr_to_u64(__builtin_frame_address(0));

	return here < sb->stack_top && sb->stack_top - here > LUA_CSTACK_LIMIT;
}

/*
 * Called from the hook. pcall() catches the error, so the hook then runs
 * at every instruction and raises it again: no protected call runs past a
 * spent budget or a deadline.
 */
static void lua_end_script(lua_State *L, const struct lua_sandbox *sb,
			   const char *why)
{
	lua_sethook(L, lua_gethook(L), LUA_MASKCALL | LUA_MASKCOUNT, 1);
	luaL_error(L, "%s %s", sb->what, why);
}

/*
 * Runs at every call and every LUA_HOOK_COUNT instructions. The clock is
 * read at both: a function of the library is one call however long it
 * runs, and an instruction that joins two strings takes as long as they
 * are. The error for the C stack is raised again by the next call down.
 */
static void lua_budget_hook(lua_State *L, lua_Debug *ar)
{
	struct lua_sandbox *sb;
	void *ud;

	lua_getallocf(L, &ud);
	sb = ud;
	if (ar->event != LUA_HOOKCOUNT) {
		if (lua_cstack_spent(sb))
			luaL_error(L, "%s calls nest too deep", sb->what);
	} else {
		if (sb->insns_left > 0)
			sb->insns_left -= LUA_HOOK_COUNT;
		if (sb->insns_left <= 0) {
			sb->insns_left = 0;
			lua_end_script(L, sb, "instruction limit exceeded");
		}
	}
	if (!lua_sandbox_time_left(sb))
		lua_end_script(L, sb, "ran past its deadline");
}

/*
 * Restoring the native allocator before close would let finalizers bypass
 * the memory limit and skip scrubbing. A separate state owns the arena so
 * the script's state keeps its wrapper until close has freed all its
 * objects.
 */
int lua_sandbox_open(struct lua_sandbox *sb, const char *what)
{
	lua_State *L;

	*sb = (struct lua_sandbox){
		.memory.limit = LUA_MEMORY_LIMIT,
		.insns_left = LUA_INSN_LIMIT,
		.stack_top = ptr_to_u64(__builtin_frame_address(0)),
		.what = what,
	};
	sb->allocator = luaL_newstate();
	if (!sb->allocator)
		return -ENOMEM;
	sb->memory.inner = lua_getallocf(sb->allocator, &sb->memory.inner_ud);
	L = lua_newstate(lua_limited_alloc, sb);
	if (!L) {
		lua_close(sb->allocator);
		return -ENOMEM;
	}
	luaL_openlibs(L);
	lua_disable_globals(L);
	/* Instruction hooks must observe every instruction; do not run traces. */
	if (!luaJIT_setmode(L, 0, LUAJIT_MODE_ENGINE | LUAJIT_MODE_OFF)) {
		lua_close(L);
		lua_close(sb->allocator);
		return -EINVAL;
	}
	lua_register_slot(L);
	lua_sethook(L, lua_budget_hook, LUA_MASKCALL | LUA_MASKCOUNT,
		    LUA_HOOK_COUNT);
	sb->L = L;
	return 0;
}

void lua_sandbox_close(struct lua_sandbox *sb)
{
	lua_sethook(sb->L, NULL, 0, 0);
	lua_close(sb->L);
	lua_close(sb->allocator);
}

int lua_sandbox_load(struct lua_sandbox *sb, const char *source, size_t len,
		     const char *name)
{
	/* LuaJIT checks no bytecode it loads; a script is source text. */
	if (luaL_loadbufferx(sb->L, source, len, name, "t") ||
	    lua_pcall(sb->L, 0, 1, 0))
		return -EINVAL;
	return 0;
}

/* The message is the script's, and may carry what it read. */
void lua_sandbox_report(lua_State *L, const char *what)
{
	const char *message = "unknown Lua error";
	char shown[256];
	ssize_t len;

	if (lua_type(L, -1) == LUA_TSTRING)
		message = lua_tostring(L, -1);
	len = strscpy(shown, message, sizeof(shown));
	if (len < 0)
		len = sizeof(shown) - 1;
	text_sanitize(shown, len, false);
	pr_err("%s: %s", what, shown);
}

#define LUA_EMIT_DEPTH_MAX	32

static int lua_table_is_array(lua_State *L, int idx, size_t *len_out)
{
	size_t count = 0, max = 0;
	int is_array = 1;

	idx = lua_absindex(L, idx);
	lua_pushnil(L);
	while (lua_next(L, idx) != 0) {
		if (lua_type(L, -2) == LUA_TNUMBER) {
			lua_Number n = lua_tonumber(L, -2);
			size_t k;

			if (!isfinite((double)n) || n < 1 || n > INT_MAX) {
				is_array = 0;
			} else {
				k = (size_t)n;
				if ((lua_Number)k != n) {
					is_array = 0;
					lua_pop(L, 1);
					continue;
				}
				if (k > max)
					max = k;
				count++;
			}
		} else {
			is_array = 0;
		}
		lua_pop(L, 1);
	}
	if (is_array && count == max) {
		*len_out = max;
		return 1;
	}
	*len_out = 0;
	return 0;
}

/*
 * A table key as text: a string as it is, a number and a boolean
 * spelled out. Names the kernel hands over are raw bytes, cut at a fixed
 * length mid-character as often as not, and one bad byte must not cost
 * the whole snapshot, which the serializer has already drained: the
 * lossy writers export it as U+FFFD.
 */
static void lua_json_emit_key(lua_State *L, int idx, struct json_emit *e,
			      bool as_key)
{
	const char *s = "unsupported_key";
	size_t n = strlen(s);
	char num[64];

	switch (lua_type(L, idx)) {
	case LUA_TSTRING:
		s = lua_tolstring(L, idx, &n);
		if (!s) {
			s = "";
			n = 0;
		}
		break;
	case LUA_TNUMBER:
		if (strsprintf(num, sizeof(num), "%.17g",
			       (double)lua_tonumber(L, idx)) < 0) {
			e->err = -E2BIG;
			return;
		}
		s = num;
		n = strlen(num);
		break;
	case LUA_TBOOLEAN:
		s = lua_toboolean(L, idx) ? "true" : "false";
		n = strlen(s);
		break;
	default:
		break;
	}
	if (as_key)
		json_key_lossy(e, s, n);
	else
		json_str_lossy(e, s, n);
}

/* A key of a table the decoder returns, and the text it is written as. */
struct lua_key {
	int		type;
	const char	*str;
	size_t		len;
	lua_Number	num;
	char		text[64];
};

static const char *lua_key_text(const struct lua_key *k, size_t *len)
{
	if (k->type == LUA_TSTRING) {
		*len = k->len;
		return k->str;
	}
	*len = strlen(k->text);
	return k->text;
}

/*
 * schema first, then the keys in the byte order of their text: lua_next()
 * walks a table in the order of its hash part, which differs from one run
 * to the next.
 */
static int lua_key_compare(const void *a, const void *b)
{
	const struct lua_key *ka = a, *kb = b;
	size_t la, lb;
	const char *ta = lua_key_text(ka, &la), *tb = lua_key_text(kb, &lb);
	bool schema_a = ka->type == LUA_TSTRING && span_equals(ta, la, "schema");
	bool schema_b = kb->type == LUA_TSTRING && span_equals(tb, lb, "schema");
	int c;

	if (schema_a != schema_b)
		return schema_a ? -1 : 1;
	c = memcmp(ta, tb, min(la, lb));
	if (c)
		return c;
	if (la != lb)
		return la < lb ? -1 : 1;
	return ka->type - kb->type;
}

static int lua_key_read(lua_State *L, int idx, struct lua_key *k)
{
	memset(k, 0, sizeof(*k));
	k->type = lua_type(L, idx);
	switch (k->type) {
	case LUA_TSTRING:
		k->str = lua_tolstring(L, idx, &k->len);
		return k->str ? 0 : -EINVAL;
	case LUA_TNUMBER:
		k->num = lua_tonumber(L, idx);
		return strsprintf(k->text, sizeof(k->text), "%.17g",
				  (double)k->num) < 0 ? -E2BIG : 0;
	case LUA_TBOOLEAN:
		k->num = lua_toboolean(L, idx);
		if (k->num)
			strscpy_literal(k->text, "true");
		else
			strscpy_literal(k->text, "false");
		return 0;
	default:
		return -EINVAL;
	}
}

/*
 * The keys of the table at idx, sorted, in a userdata pushed on the
 * stack, which the collector frees when a Lua error cuts the walk short;
 * the caller pops it, after an error too. A string key points into the
 * table, which holds it.
 */
static int lua_sorted_keys(lua_State *L, int idx, struct lua_key **keys,
			   size_t *n)
{
	size_t count = 0, i = 0;
	struct lua_key *k;
	int ret = 0;

	lua_pushnil(L);
	while (lua_next(L, idx) != 0) {
		count++;
		lua_pop(L, 1);
	}
	k = lua_newuserdata(L, size_mul(count, sizeof(*k)));
	lua_pushnil(L);
	while (lua_next(L, idx) != 0) {
		if (!ret && i < count)
			ret = lua_key_read(L, -2, &k[i++]);
		lua_pop(L, 1);
	}
	if (ret)
		return ret;
	qsort(k, i, sizeof(*k), lua_key_compare);
	*keys = k;
	*n = i;
	return 0;
}

/* Pushes the key, then its value in the table at idx. */
static void lua_push_entry(lua_State *L, int idx, const struct lua_key *k)
{
	if (k->type == LUA_TSTRING)
		lua_pushlstring(L, k->str, k->len);
	else if (k->type == LUA_TNUMBER)
		lua_pushnumber(L, k->num);
	else
		lua_pushboolean(L, k->num != 0);
	lua_pushvalue(L, -1);
	lua_rawget(L, idx);
}

static int lua_json_emit_value(lua_State *L, int idx, struct json_emit *e,
			       int depth);

static int lua_json_emit_table(lua_State *L, int idx, struct json_emit *e,
			       int depth)
{
	struct lua_key *keys = NULL;
	size_t len = 0, i;
	int ret;

	idx = lua_absindex(L, idx);
	/* The keys, a key and its value stay while the value is written. */
	luaL_checkstack(L, 3, "decoder result");
	if (lua_table_is_array(L, idx, &len)) {
		json_arr_open_value(e);
		for (i = 1; i <= len && !e->err; i++) {
			lua_rawgeti(L, idx, (int)i);
			lua_json_emit_value(L, -1, e, depth + 1);
			lua_pop(L, 1);
		}
		json_arr_close(e);
		return e->err;
	}

	json_obj_value_open(e);
	ret = lua_sorted_keys(L, idx, &keys, &len);
	if (ret)
		e->err = ret;
	for (i = 0; i < len && !e->err; i++) {
		lua_push_entry(L, idx, &keys[i]);
		lua_json_emit_key(L, -2, e, true);
		lua_json_emit_value(L, -1, e, depth + 1);
		lua_pop(L, 2);
	}
	lua_pop(L, 1);
	json_obj_close(e);
	return e->err;
}

static int lua_otel_emit_value(lua_State *L, int idx, struct json_emit *e,
			       int depth);

static int lua_otel_emit_table(lua_State *L, int idx, struct json_emit *e,
			       int depth)
{
	struct lua_key *keys = NULL;
	size_t len = 0, i;
	int ret;

	idx = lua_absindex(L, idx);
	luaL_checkstack(L, 3, "decoder result");
	json_obj_value_open(e);
	if (lua_table_is_array(L, idx, &len)) {
		json_obj_open_key(e, "arrayValue");
		json_arr_open(e, "values");
		for (i = 1; i <= len && !e->err; i++) {
			lua_rawgeti(L, idx, (int)i);
			lua_otel_emit_value(L, -1, e, depth + 1);
			lua_pop(L, 1);
		}
		json_arr_close(e);
		json_obj_close(e);
		json_obj_close(e);
		return e->err;
	}

	json_obj_open_key(e, "kvlistValue");
	json_arr_open(e, "values");
	ret = lua_sorted_keys(L, idx, &keys, &len);
	if (ret)
		e->err = ret;
	for (i = 0; i < len && !e->err; i++) {
		lua_push_entry(L, idx, &keys[i]);
		json_obj_value_open(e);
		json_key(e, "key");
		lua_json_emit_key(L, -2, e, false);
		json_key(e, "value");
		lua_otel_emit_value(L, -1, e, depth + 1);
		json_obj_close(e);
		lua_pop(L, 2);
	}
	lua_pop(L, 1);
	json_arr_close(e);
	json_obj_close(e);
	json_obj_close(e);
	return e->err;
}

static int lua_otel_emit_value(lua_State *L, int idx, struct json_emit *e,
			       int depth)
{
	const double max_exact_integer = 9007199254740991.0;
	char num[64];
	const char *s;
	double value;
	size_t n;

	if (depth > LUA_EMIT_DEPTH_MAX) {
		e->err = -E2BIG;
		return e->err;
	}

	switch (lua_type(L, idx)) {
	case LUA_TNIL:
		/* An empty AnyValue represents a Lua nil. */
		json_obj_value_open(e);
		json_obj_close(e);
		break;
	case LUA_TBOOLEAN:
		json_obj_value_open(e);
		json_kv_bool(e, "boolValue", lua_toboolean(L, idx));
		json_obj_close(e);
		break;
	case LUA_TNUMBER:
		value = (double)lua_tonumber(L, idx);
		if (!isfinite(value)) {
			e->err = -EINVAL;
			break;
		}
		json_obj_value_open(e);
		if (shirudo_trunc(value) == value &&
		    fabs(value) <= max_exact_integer) {
			if (strsprintf(num, sizeof(num), "%.0f",
				       value == 0 ? 0 : value) < 0) {
				e->err = -E2BIG;
				break;
			}
			json_kv_string(e, "intValue", num);
		} else {
			if (strsprintf(num, sizeof(num), "%.17g", value) < 0) {
				e->err = -E2BIG;
				break;
			}
			json_kv_raw(e, "doubleValue", num, strlen(num));
		}
		json_obj_close(e);
		break;
	case LUA_TSTRING:
		s = lua_tolstring(L, idx, &n);
		json_obj_value_open(e);
		json_key(e, "stringValue");
		json_str_lossy(e, s ? s : "", s ? n : 0);
		json_obj_close(e);
		break;
	case LUA_TTABLE:
		lua_otel_emit_table(L, idx, e, depth);
		break;
	default:
		e->err = -EINVAL;
		break;
	}
	return e->err;
}

static int lua_json_emit_value(lua_State *L, int idx, struct json_emit *e,
			       int depth)
{
	char num[64];
	const char *s;
	size_t n;

	if (depth > LUA_EMIT_DEPTH_MAX) {
		e->err = -E2BIG;
		return e->err;
	}

	switch (lua_type(L, idx)) {
	case LUA_TNIL:
		json_raw_value(e, "null", 4);
		break;
	case LUA_TBOOLEAN:
		s = lua_toboolean(L, idx) ? "true" : "false";
		json_raw_value(e, s, strlen(s));
		break;
	case LUA_TNUMBER:
		if (!isfinite((double)lua_tonumber(L, idx))) {
			e->err = -EINVAL;
			break;
		}
		if (strsprintf(num, sizeof(num), "%.17g",
			       (double)lua_tonumber(L, idx)) < 0) {
			e->err = -E2BIG;
			break;
		}
		json_raw_value(e, num, strlen(num));
		break;
	case LUA_TSTRING:
		s = lua_tolstring(L, idx, &n);
		json_str_lossy(e, s ? s : "", s ? n : 0);
		break;
	case LUA_TTABLE:
		lua_json_emit_table(L, idx, e, depth);
		break;
	default:
		e->err = -EINVAL;
		break;
	}
	return e->err;
}

int lua_emit_json(lua_State *L, int idx, struct json_emit *e)
{
	return lua_json_emit_value(L, idx, e, 0);
}

int lua_emit_otel(lua_State *L, int idx, struct json_emit *e)
{
	return lua_otel_emit_value(L, idx, e, 0);
}

#endif /* HAVE_LUAJIT */
