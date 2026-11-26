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

#endif /* SHIRUDO_UTIL_JAR_H */
