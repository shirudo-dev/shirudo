/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Authors of shirudo */

#ifndef SHIRUDO_LUA_SANDBOX_H
#define SHIRUDO_LUA_SANDBOX_H

#include <stddef.h>

#include <lua.h>
#include <lauxlib.h>

#include <shirudo/misc.h>

struct json_emit;

/* Bytes a script reads through the methods of the slot type, never writes. */
struct lua_slot {
	__u32		len;
	__u8		data[];
};

struct lua_memory {
	lua_Alloc	inner;
	void		*inner_ud;
	size_t		used;
	size_t		limit;
};

struct lua_sandbox {
	lua_State		*L;
	lua_State		*allocator;
	struct lua_memory	memory;
	/* Instructions left before the count hook raises the limit's error. */
	__s64			insns_left;
	/* On CLOCK_MONOTONIC in nanoseconds, 0 for a script without one. */
	__u64			deadline;
	/* The stack pointer lua_sandbox_open() ran at. */
	__u64			stack_top;
	const char		*what;
};

/*
 * luaL_error() never returns, which LuaJIT's header does not declare:
 * the analyzer otherwise follows a refused value into the code behind
 * the call.
 */
int luaL_error(lua_State *L, const char *fmt, ...) __noreturn;

/*
 * A state with the standard libraries less what reaches the system, runs
 * a finalizer or matches a pattern, and with the slot type. what names
 * the script in the errors the limits raise. The calls of the script may
 * take 256 KiB of C stack below the frame this runs in, so run the script
 * from about the depth this is called at. -ENOMEM, or -EINVAL when the
 * compiler cannot be turned off.
 */
int lua_sandbox_open(struct lua_sandbox *sb, const char *what);
void lua_sandbox_close(struct lua_sandbox *sb);

/*
 * More instructions for a script that has budget left: a host function
 * grants them for the input it hands over, which the script then has to
 * walk. A spent budget stays spent.
 */
void lua_sandbox_grant(struct lua_sandbox *sb, __u64 insns);
/*
 * The hook ends the script once seconds have passed from now. It reads
 * the clock at every call and every 100 instructions, so a script runs
 * past the deadline by what one call or 100 instructions take.
 */
void lua_sandbox_deadline(struct lua_sandbox *sb, __u32 seconds);
/* Milliseconds to the deadline, 0 once it has passed, -1 without one. */
int lua_sandbox_time_left(const struct lua_sandbox *sb);

/*
 * Runs a chunk of source text and leaves its one result on the stack.
 * On -EINVAL the error message is there instead.
 */
int lua_sandbox_load(struct lua_sandbox *sb, const char *source, size_t len,
		     const char *name);

/* Logs the error message on the stack after what. */
void lua_sandbox_report(lua_State *L, const char *what);

void lua_push_slot(lua_State *L, const __u8 *data, size_t len);
/* One more method on every slot of the state. */
void lua_slot_method(lua_State *L, const char *name, lua_CFunction method);

/* Raise a Lua error unless argument 1 is a slot, or arg fits an int. */
struct lua_slot *lua_check_slot(lua_State *L);
int lua_check_c_int(lua_State *L, int arg);

#ifndef lua_absindex
static inline int lua_absindex(lua_State *L, int idx)
{
	if (idx > 0 || idx <= LUA_REGISTRYINDEX)
		return idx;
	return lua_gettop(L) + idx + 1;
}
#endif

/*
 * Writes the value at idx as JSON, or as an OTLP AnyValue, with the keys
 * of each table sorted, schema first and the rest by the bytes of their
 * text, and returns e->err: -EINVAL for a value or a key neither form
 * holds, -E2BIG past 32 tables in one another or the room of e. Reading
 * a table can raise the memory limit's error, so the caller is under a
 * protected call.
 */
int lua_emit_json(lua_State *L, int idx, struct json_emit *e);
int lua_emit_otel(lua_State *L, int idx, struct json_emit *e);

#endif /* SHIRUDO_LUA_SANDBOX_H */
