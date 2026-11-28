/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * What a HotSpot attach listener is sent and answers for the load of a
 * Java agent, and what /proc tells of the JVM to send it to.
 */

#ifndef SHIRUDO_UTIL_JAVA_ATTACH_WIRE_H
#define SHIRUDO_UTIL_JAVA_ATTACH_WIRE_H

#include <stdbool.h>
#include <stddef.h>

#include <shirudo/misc.h>
#include <shirudo/types.h>

/* The most of a reply a load reads; a longer one is cut there. */
#define JAVA_ATTACH_REPLY_MAX	4096u

/**
 * java_attach_load_request() - format the request that has a JVM load a Java agent
 * @jar_path: the agent's jar, an absolute path without an '='
 * @options: what the agent is handed, or NULL for none
 * @out: where the request goes
 * @cap: the size of @out
 *
 * The request is one of protocol 1: the version, the command and its three
 * arguments, each ended by a NUL. A JVM would take an '=' in the path for the
 * start of the agent's options.
 *
 * Return: the length of the request, or
 * * %-EINVAL - a relative path, or one with an '='
 * * %-E2BIG - it does not fit in @cap bytes
 */
int java_attach_load_request(const char *jar_path, const char *options, char *out,
			     size_t cap) __must_check;

/**
 * java_attach_properties_request() - format the request for a JVM's system properties
 * @out: where the request of protocol 1 goes
 * @cap: the size of @out
 *
 * Return: the length of the request, or %-E2BIG when it does not fit.
 */
int java_attach_properties_request(char *out, size_t cap) __must_check;

/**
 * java_attach_property_parse() - find a property in a listener's answer
 * @buf: the answer to java_attach_properties_request()
 * @len: its length
 * @key: the property to find
 * @val: where the value goes, a pointer into @buf
 * @val_len: where its length goes
 *
 * The answer is a status line, then the properties as java.util.Properties
 * stores them, a "key=value" line each. A key or a value that Properties
 * writes with an escape is not found.
 *
 * Return: 0 with *@val and *@val_len set, or
 * * %-ENOENT - the answer has no complete line of @key
 * * %-ENOTSUP - the listener refused the request
 * * %-EPROTO - the answer has no status line
 */
int java_attach_property_parse(const char *buf, size_t len, const char *key,
			       const char **val, size_t *val_len) __must_check;

enum java_attach_outcome {
	JAVA_ATTACH_LOADED,		/* the agent's agentmain returned */
	JAVA_ATTACH_REFUSED,		/* the listener refused the command */
	JAVA_ATTACH_AGENT_FAILED,	/* the agent was found and failed */
	JAVA_ATTACH_LOAD_FAILED,	/* the JVM said why it loaded nothing */
};

struct java_attach_reply {
	enum java_attach_outcome	outcome;
	/* The listener's status when refused, the agent's return when failed. */
	__s64				code;
	/* The text after the status line, not terminated, for messages. */
	const char			*text;
	size_t				text_len;
};

/**
 * java_attach_reply_parse() - parse a listener's answer to a load request
 * @buf: the answer to java_attach_load_request()
 * @len: its length; nothing past it is read
 * @r: what the answer says, its text a pointer into @buf
 *
 * The answer is a status line, then "return code: <n>" from Java 9 on or
 * "<n>" from Java 8, or the text of an error.
 *
 * Return: 0 with *@r filled, or %-EPROTO for an answer without a status line.
 */
int java_attach_reply_parse(const char *buf, size_t len,
			    struct java_attach_reply *r) __must_check;

struct java_proc_status {
	__u32	euid;
	__u32	egid;
	__u32	tgid;
	/* The process ID in its own, innermost PID namespace. */
	__u32	nspid;
	/* Whether it has a handler for SIGQUIT, which is what starts a listener. */
	bool	catches_quit;
};

/**
 * java_proc_status_parse() - parse what /proc/<pid>/status tells of a JVM
 * @buf: the file's text
 * @len: its length
 * @st: what it says of the process
 *
 * Without an NSpid line, as on a kernel without PID namespaces, nspid is the
 * Tgid.
 *
 * Return: 0 with *@st filled, or %-EPROTO when the Uid, Gid, Tgid or SigCgt
 * line is missing, or one of them or the NSpid line is malformed.
 */
int java_proc_status_parse(const char *buf, size_t len,
			   struct java_proc_status *st) __must_check;

/**
 * java_maps_line_is_libjvm() - tell whether a maps line is a JVM's libjvm.so
 * @line: one line of /proc/<pid>/maps, without its newline
 * @len: its length
 *
 * Return: true when the line maps a file named libjvm.so executable.
 */
bool java_maps_line_is_libjvm(const char *line, size_t len);

#endif /* SHIRUDO_UTIL_JAVA_ATTACH_WIRE_H */
