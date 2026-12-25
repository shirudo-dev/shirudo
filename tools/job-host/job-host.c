// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Runs a job's LuaJIT script, which the runner hands over as an open
 * file descriptor. This is not part of the authenticated runtime, so the
 * seal gives the process no authority after the exec. The state has the
 * base, table, string, math, os and io libraries and none of package,
 * debug, jit or ffi.
 */

#include <stdio.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <lauxlib.h>
#include <lua.h>
#include <lualib.h>

static void open_library(lua_State *L, lua_CFunction open, const char *name)
{
	lua_pushcfunction(L, open);
	lua_pushstring(L, name);
	lua_call(L, 1, 0);
}

static lua_State *job_state(void)
{
	lua_State *L = luaL_newstate();

	if (!L)
		return NULL;
	open_library(L, luaopen_base, "");
	open_library(L, luaopen_table, LUA_TABLIBNAME);
	open_library(L, luaopen_string, LUA_STRLIBNAME);
	open_library(L, luaopen_math, LUA_MATHLIBNAME);
	open_library(L, luaopen_os, LUA_OSLIBNAME);
	open_library(L, luaopen_io, LUA_IOLIBNAME);
	return L;
}

static int run_script(const char *script, size_t len)
{
	lua_State *L = job_state();
	int failed;

	if (!L) {
		fprintf(stderr, "job: cannot create a Lua state\n");
		return 1;
	}
	failed = luaL_loadbuffer(L, script, len, "=job") ||
		 lua_pcall(L, 0, 0, 0);
	if (failed)
		fprintf(stderr, "job: %s\n", lua_tostring(L, -1));
	lua_close(L);
	return failed ? 1 : 0;
}

int main(int argc, char **argv)
{
	struct stat st;
	void *script;
	const char *p;
	int fd = -1, ret;

	/* The descriptor is a plain decimal number the runner wrote. */
	if (argc == 2 && argv[1][0]) {
		fd = 0;
		for (p = argv[1]; *p >= '0' && *p <= '9' && fd < 1000; p++)
			fd = fd * 10 + (*p - '0');
		if (*p)
			fd = -1;
	}
	if (fd < 0) {
		fprintf(stderr, "usage: shirudo-job-host <script-fd>\n");
		return 2;
	}
	if (fstat(fd, &st) || st.st_size <= 0) {
		fprintf(stderr, "job: no script on descriptor %d\n", fd);
		return 2;
	}
	script = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
	if (script == MAP_FAILED) {
		fprintf(stderr, "job: cannot read the script\n");
		return 2;
	}
	ret = run_script(script, (size_t)st.st_size);
	munmap(script, st.st_size);
	return ret;
}
