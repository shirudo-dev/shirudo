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
#include <string.h>
#include <time.h>

#include <lua.h>
#include <lauxlib.h>
#include <lualib.h>
#include <luajit.h>

#include <shirudo/misc.h>
#include <shirudo/overflow.h>
#include <shirudo/string.h>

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

#endif /* HAVE_LUAJIT */
