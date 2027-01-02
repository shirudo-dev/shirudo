/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The manifest attributes of a jar that make it the Java agent or a shield
 * the agent runs.
 */

#ifndef SHIRUDO_UTIL_JAR_H
#define SHIRUDO_UTIL_JAR_H

#include <stddef.h>

#include <shirudo/misc.h>
#include <shirudo/types.h>

/*
 * What shirudo, the Java agent and the shields expect of each other: the
 * agent takes the options shirudo hands it, which start with this
 * version, reads the index of shields shirudo writes and sets the system
 * property the options name once it runs them; a shield names the class
 * the agent installs it with.
 */
#define JAR_AGENT_VERSION	2u

/* The Java upatch that is the agent; every other Java upatch is a shield it runs. */
#define JAVA_AGENT_NAME		"java-agent"

/**
 * jar_premain_class() - tell whether a jar's manifest names a Premain-Class
 * @jar: the jar's bytes
 * @len: their number
 *
 * A JVM given a jar without a Premain-Class as -javaagent does not start.
 *
 * Return: 0 when the manifest names one, or
 * * %-ENOENT - no manifest, or no such attribute
 * * %-ENOTSUP - a zip64 archive, or a manifest neither stored nor deflated
 * * %-EFBIG - a manifest past 1 MiB
 * * %-EPROTO - a manifest that is neither the first entry nor right after
 *   META-INF/, which the Java agent does not find
 * * %-ENOTUNIQ - a Shirudo attribute the main section gives twice
 * * %-EILSEQ - a Shirudo attribute, a Premain-Class or an Agent-Class
 *   without exactly one space before its value, or with one after it
 * * %-EINVAL - no zip archive, or a damaged one
 */
int jar_premain_class(const __u8 *jar, size_t len) __must_check;

/**
 * jar_agent_class() - tell whether a jar's manifest names an Agent-Class
 * @jar: the jar's bytes
 * @len: their number
 *
 * A running JVM refuses a jar without an Agent-Class as an agent to attach.
 *
 * Return: 0 when the manifest names one, or the errors of jar_premain_class().
 */
int jar_agent_class(const __u8 *jar, size_t len) __must_check;

/**
 * jar_shield_class() - tell whether a jar's manifest names a Shirudo-Shield-Class
 * @jar: the jar's bytes
 * @len: their number
 *
 * The Java agent installs a shield from the class its manifest names.
 *
 * Return: 0 when the manifest names one, or the errors of jar_premain_class().
 */
int jar_shield_class(const __u8 *jar, size_t len) __must_check;

/**
 * jar_shield_affects() - check the Shirudo-Shield-Affects of a jar's manifest
 * @jar: the jar's bytes
 * @len: their number
 *
 * The value, with its continuation lines, is one or more ranges
 * separated by spaces: "<low>..<high>", "<low>.." or "..<high>", each end
 * one to four decimal numbers of at most nine digits joined by dots, with
 * no leading zero and the first 8 or more, and the low end not above the
 * high end in the numbers both have. The Java agent skips a shield on a
 * JVM outside every range.
 *
 * Return: 0 when the value is of that form, or
 * * %-ENOENT - the manifest names no Shirudo-Shield-Affects
 * * %-EBADMSG - the value is not of that form
 * * the other errors of jar_premain_class()
 */
int jar_shield_affects(const __u8 *jar, size_t len) __must_check;

/**
 * jar_shield_required() - check the Shirudo-Shield-Required of a jar's manifest
 * @jar: the jar's bytes
 * @len: their number
 *
 * The Java agent stops a JVM that starts and that a shield fails in only
 * when the shield's value is "true", in lowercase.
 *
 * Return: 0 when the value is "true" or "false", or
 * * %-ENOENT - the manifest names no Shirudo-Shield-Required
 * * %-EBADMSG - the value is another
 * * the other errors of jar_premain_class()
 */
int jar_shield_required(const __u8 *jar, size_t len) __must_check;

/**
 * jar_agent_version() - read the Shirudo-Agent-Version of a jar's manifest
 * @jar: the jar's bytes
 * @len: their number
 * @version: where the version goes
 *
 * Return: 0 with *@version set, or
 * * %-ENOENT - the manifest names no version
 * * %-EBADMSG - the value is no decimal number from 1 up, on one line
 * * the other errors of jar_premain_class()
 */
int jar_agent_version(const __u8 *jar, size_t len, __u32 *version) __must_check;

/**
 * jar_manifest_fault() - say what is wrong with a manifest that is refused
 * @err: an error of the functions above
 *
 * Return: the reason for %-EPROTO, %-ENOTUNIQ and %-EILSEQ, NULL for any
 * other error.
 */
const char *jar_manifest_fault(int err);

#endif /* SHIRUDO_UTIL_JAR_H */
