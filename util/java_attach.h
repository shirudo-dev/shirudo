/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * A Java agent loaded into the JVMs already running, through the attach
 * listener of each: what a -javaagent option does for a JVM that starts.
 */

#ifndef SHIRUDO_UTIL_JAVA_ATTACH_H
#define SHIRUDO_UTIL_JAVA_ATTACH_H

#include <stddef.h>
#include <sys/types.h>

#include <shirudo/misc.h>
#include <shirudo/types.h>

enum java_attach_result {
	/* The JVM ran the agent's agentmain, which returned. */
	JAVA_ATTACH_RESULT_LOADED,
	/* The JVM has the agent's property with this load's value: the agent runs in it. */
	JAVA_ATTACH_RESULT_PRESENT,
	/* The JVM runs no agent and was left alone, as the attach asks only those that do. */
	JAVA_ATTACH_RESULT_NO_AGENT,
	/* The agent in the JVM set the property to this value by itself while the attach waited. */
	JAVA_ATTACH_RESULT_APPLIED,
	/* The jar's path names another file, or none, where the JVM runs. */
	JAVA_ATTACH_RESULT_JAR_UNSEEN,
	/* No handler for SIGQUIT, or no listener socket in time after one. */
	JAVA_ATTACH_RESULT_NO_LISTENER,
	/* The listener or the JVM refused the load; text says why. */
	JAVA_ATTACH_RESULT_REFUSED,
	/* The agent was found and failed; code is what it returned. */
	JAVA_ATTACH_RESULT_AGENT_FAILED,
	/* A step failed with err. */
	JAVA_ATTACH_RESULT_ERROR,
};

struct java_attach_event {
	pid_t			pid;
	enum java_attach_result	result;
	int			err;		/* errno (>0) of an ERROR */
	__s64			code;
	/* What the JVM answered, not terminated and not sanitized. */
	const char		*text;
	size_t			text_len;
};

typedef void (*java_attach_cb)(const struct java_attach_event *ev, void *ctx);

/**
 * java_attach_pids() - load a Java agent into the JVMs among some processes
 * @pids: the processes
 * @n: their number
 * @jar_path: the agent's jar, an absolute path the JVMs resolve as well
 * @property: "<key>=<value>", the system property the agent sets in its JVM
 * @watch: the system property an agent that applies values by itself sets
 *	to the value it took last, or NULL to wait for none
 * @agents_only: ask only the JVMs in which the agent runs
 * @cb: called for each process that is a JVM
 * @ctx: handed to @cb
 *
 * The agent is handed @property as its options, after JAR_AGENT_VERSION. A JVM
 * is asked only when it sees the file open on @jar_path here under that path
 * and does not have the property already. One whose @watch has another value
 * than the property's gets ten seconds to set the property before it is
 * asked. With @agents_only and @watch, a JVM whose whole answer to the
 * properties request names neither property runs no agent and is not
 * asked. A process that is no JVM, or that exits meanwhile, gets no call of
 * @cb.
 *
 * Return: 0, or a negative errno when the jar cannot be read, @property is no
 * such string, or this process could not take back its own credentials, after
 * which nothing more is attached.
 */
int java_attach_pids(const pid_t *pids, size_t n, const char *jar_path, const char *property,
		     const char *watch, bool agents_only, java_attach_cb cb,
		     void *ctx) __must_check;

/**
 * java_attach_running() - load a Java agent into every JVM that runs
 * @jar_path: the agent's jar
 * @property: the system property the agent sets
 * @watch: the system property of an agent that applies values by itself
 * @agents_only: ask only the JVMs in which the agent runs
 * @cb: called for each JVM
 * @ctx: handed to @cb
 *
 * Return: what java_attach_pids() returns for every process /proc lists but
 * this one.
 */
int java_attach_running(const char *jar_path, const char *property, const char *watch,
			bool agents_only, java_attach_cb cb, void *ctx) __must_check;

#endif /* SHIRUDO_UTIL_JAVA_ATTACH_H */
