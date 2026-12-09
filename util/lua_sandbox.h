/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Authors of shirudo */

#ifndef SHIRUDO_LUA_SANDBOX_H
#define SHIRUDO_LUA_SANDBOX_H

#include <stddef.h>

#include <lua.h>

#include <shirudo/misc.h>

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
	/* Runs of the count hook left before it raises the limit's error. */
	int			budget;
	/* The stack pointer lua_sandbox_open() ran at. */
	__u64			stack_top;
	const char		*what;
};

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
 * Runs a chunk of source text and leaves its one result on the stack.
 * On -EINVAL the error message is there instead.
 */
int lua_sandbox_load(struct lua_sandbox *sb, const char *source, size_t len,
		     const char *name);

/* Logs the error message on the stack after what. */
void lua_sandbox_report(lua_State *L, const char *what);

void lua_push_slot(lua_State *L, const __u8 *data, size_t len);

/* Raise a Lua error unless argument 1 is a slot, or arg fits an int. */
struct lua_slot *lua_check_slot(lua_State *L);
int lua_check_c_int(lua_State *L, int arg);

#endif /* SHIRUDO_LUA_SANDBOX_H */
