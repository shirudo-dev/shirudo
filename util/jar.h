/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The manifest attributes of a jar that make it a Java agent.
 */

#ifndef SHIRUDO_UTIL_JAR_H
#define SHIRUDO_UTIL_JAR_H

#include <stddef.h>

#include <shirudo/misc.h>
#include <shirudo/types.h>

/*
 * What shirudo and a Java agent expect of each other: the agent's class is
 * the one the manifest names for a JVM to run, it takes the options
 * shirudo hands it, which start with this version, and it sets the system
 * property they name once it is installed.
 */
#define JAR_AGENT_VERSION	1u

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

#endif /* SHIRUDO_UTIL_JAR_H */
