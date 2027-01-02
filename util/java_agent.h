/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The Java agent a target runs and the shields it runs: each loaded Java
 * upatch's jar, sealed under JAVA_DIR, the index of shields beside them
 * and the JAVA_TOOL_OPTIONS that names the agent.
 */

#ifndef SHIRUDO_UTIL_JAVA_AGENT_H
#define SHIRUDO_UTIL_JAVA_AGENT_H

#include <limits.h>
#include <stdbool.h>
#include <stddef.h>

#include <shirudo/misc.h>
#include <shirudo/upatch.h>

struct upatch;

/* JAVA_DIR/<name>.jar into buf, or -ENAMETOOLONG. */
int java_agent_path(const char *name, char *buf, size_t cap) __must_check;

/*
 * JAVA_DIR made 0755 and labelled, or, when it is there, checked to be
 * root's, not writable by others, and labelled. 0, -EPERM for one of
 * someone else's making, or -errno.
 */
int __must_check java_agent_dir_prepare(void);

/*
 * The jar of name written sealed, readable by every JVM: JAVA_DIR as
 * java_agent_dir_prepare() leaves it and the jar 0644. 0 or -errno.
 */
int java_agent_install(const char *name, const void *jar,
		       size_t len) __must_check;

/*
 * The jar of name replaced by one a JVM loads as an agent that does
 * nothing: the options a user manager read before still name the jar, and
 * a JVM does not start without it. Its hold goes too. 0, also when there
 * was no jar.
 */
int java_agent_retire(const char *name) __must_check;

/*
 * The payload digest of the Java upatch loaded under name: its sealed
 * archive is a Java load and its installed jar is the archived one, byte
 * for byte. -ENOENT without such an archive, as when it is foreign,
 * malformed or another kind of upatch, -ESTALE when the jar is missing or
 * another, or another negative errno when that cannot be told.
 */
int java_agent_payload(const char *name,
		       __u8 payload[UPATCH_PAYLOAD_HASH_LEN]) __must_check;

/*
 * Whether java_agent_payload() finds name loaded. A check that cannot run
 * counts as not loaded.
 */
bool java_agent_loaded(const char *name);

/*
 * cb for each Java upatch java_agent_payload() finds loaded, in name
 * order, with its payload digest; a non-zero return of cb ends the walk
 * with that value. 0, or -errno when the jar directory cannot be read.
 */
int java_agents_each_loaded(int (*cb)(const char *name,
				      const __u8 payload[UPATCH_PAYLOAD_HASH_LEN],
				      void *ctx),
			    void *ctx);

/*
 * cb for each jar that is an agent no archive backs: neither the
 * placeholder nor the jar of the Java load archived under its name, as a
 * load stopped before its archive leaves one. Their number, or the first
 * non-zero return of cb, or -errno.
 */
int java_agents_unbacked(int (*cb)(const char *name, void *ctx), void *ctx);

/*
 * The system property the agent sets in its JVM once it runs every shield
 * of the index, to the index's SHA-256 in hex.
 */
#define JAVA_AGENTS_PROPERTY	"shirudo.agent"
#define JAVA_AGENTS_PROPERTY_MAX \
	(sizeof(JAVA_AGENTS_PROPERTY "=") + 2 * UPATCH_PAYLOAD_HASH_LEN)

/*
 * The system property the agent sets to the digest in JAVA_APPLY_PATH it
 * ran with last, whatever came of it: while it is another digest, the
 * agent has yet to read the one there.
 */
#define JAVA_AGENTS_WATCH_PROPERTY	"shirudo.watch"

struct java_shield {
	const char	*name;
	__u8		payload[UPATCH_PAYLOAD_HASH_LEN];
	/* The clock tick since boot it was loaded at when it is held, else 0. */
	__u64		held_at;
};

/*
 * The shield of name, about to be loaded with that payload, held back from
 * every JVM that runs now: the index says when, and the agent in a JVM
 * that started before leaves the shield out, whatever command has it apply
 * the index. The hold ends with the unload and the boot. 0 or -errno.
 */
int java_shield_hold(const char *name,
		     const __u8 payload[UPATCH_PAYLOAD_HASH_LEN]) __must_check;

/* Without a hold, also when there was none. 0 or -errno. */
int java_shield_release(const char *name) __must_check;

/*
 * The tick the shield of name with that payload is held at, 0 when it is
 * not held, or -errno when that cannot be told.
 */
int java_shield_held_at(const char *name,
			const __u8 payload[UPATCH_PAYLOAD_HASH_LEN],
			__u64 *tick) __must_check;

/**
 * java_hold_format() - format the hold of a shield
 * @payload: the payload the shield is loaded with
 * @tick: the clock tick since boot, not 0
 * @out: where the line goes, NUL-terminated
 * @cap: the size of @out
 *
 * One line "<payload> <tick>", the payload in lowercase hex.
 *
 * Return: the length of the line, or %-E2BIG when it does not fit.
 */
int java_hold_format(const __u8 payload[UPATCH_PAYLOAD_HASH_LEN], __u64 tick,
		     char *out, size_t cap) __must_check;

/**
 * java_hold_parse() - the tick of a hold java_hold_format() wrote
 * @text: the line
 * @len: its length
 * @payload: the payload loaded
 * @tick: where the tick goes, 0 when the hold is of another payload
 *
 * Return: 0, or %-EINVAL for anything but such a line.
 */
int java_hold_parse(const char *text, size_t len,
		    const __u8 payload[UPATCH_PAYLOAD_HASH_LEN],
		    __u64 *tick) __must_check;

/**
 * java_index_format() - format the index of shields the agent reads
 * @agent: the payload digest of the agent
 * @shields: the shields, in the order they are written
 * @n: their number
 * @out: where the index goes, NUL-terminated
 * @cap: the size of @out
 *
 * One line "shirudo-java-index 1", one "agent <payload>" and one
 * "shield <name> <payload>" for each shield, payloads in lowercase hex,
 * with " <held_at>" after it for one that is held.
 *
 * Return: the length of the index, or %-E2BIG when it does not fit.
 */
int java_index_format(const __u8 agent[UPATCH_PAYLOAD_HASH_LEN],
		      const struct java_shield *shields, size_t n,
		      char *out, size_t cap) __must_check;

/**
 * java_tool_options() - format the JAVA_TOOL_OPTIONS line of an environment.d file
 * @index_digest: the SHA-256 of the index, in lowercase hex
 * @out: where the line goes, NUL-terminated
 * @cap: the size of @out
 *
 * The line appends one -javaagent of the agent's jar, with the options
 * "<JAR_AGENT_VERSION>:shirudo.agent=<index_digest>".
 *
 * Return: the length of the line, or %-E2BIG when it does not fit.
 */
int java_tool_options(const char *index_digest, char *out, size_t cap) __must_check;

/*
 * "shirudo.agent=<digest>" into buf for the index installed now: the
 * property an agent that runs it sets, and the options an attach hands
 * the agent after JAR_AGENT_VERSION. 0, -ENOENT without an index, or
 * another -errno.
 */
int java_agents_property(char *buf, size_t cap) __must_check;

/*
 * The digest of the index installed now written to JAVA_APPLY_PATH.
 * The agent in each JVM that runs reads the file every second and
 * applies the index when the digest there changes, as an attach would
 * have it do. Rewritten only when that changes it. 0, -ENOENT without an
 * index, or another -errno.
 */
int __must_check java_index_announce(void);

/*
 * JAVA_UNASKED_PATH says that a command changed the index and has not
 * asked the running JVMs yet: java_agents_sync() writes it before an
 * index that differs. A command that is stopped before it asks leaves
 * the file, and the next that asks them does so though it changed
 * nothing itself.
 */
bool java_unasked(void);
void java_unasked_clear(void);

/*
 * The jars, the index and the options brought in line with the archive:
 * a jar whose archive is not a Java load is replaced with the
 * placeholder. While the agent is loaded, the index names every other
 * Java upatch loaded and the options name the agent with the index's
 * digest; without it neither file is there, nor JAVA_APPLY_PATH and
 * JAVA_UNASKED_PATH, which this leaves alone while the agent is loaded,
 * but that with mark it writes JAVA_UNASKED_PATH before an index that
 * differs. Each file is rewritten only when that changes it. A jar
 * whose archive cannot be read is kept, and so are the index and the
 * options as they are; a first index is written without it, unless it is
 * the agent's. 0, or the first -errno, the rest still done; the index and
 * the options are left alone when the jar directory or a hold cannot be
 * read.
 */
int __must_check java_agents_sync(bool mark);

#endif /* SHIRUDO_UTIL_JAVA_AGENT_H */
