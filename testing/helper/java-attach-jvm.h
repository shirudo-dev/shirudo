/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Authors of shirudo */

#ifndef SHIRUDO_JAVA_ATTACH_JVM_H
#define SHIRUDO_JAVA_ATTACH_JVM_H

#include <stdbool.h>

#define FAKE_JVM_PAGE	4096

/* The exit status of a fake JVM. */
enum {
	FAKE_OK,
	FAKE_NO_TRIGGER,
	FAKE_BAD_REQUEST,
	FAKE_FAILED,
};

/* The byte a fake JVM writes once it is set up. */
enum {
	FAKE_NOT_EXECUTABLE	= 'x',
	FAKE_READY		= 'r',
};

#define PROPERTY	"shirudo.agent.unit=0f"

struct fake_jvm {
	bool		maps_libjvm;
	bool		handles_quit;
	/* What it answers the first request for its properties, and those after it. */
	const char	*properties;
	const char	*properties_later;
	/* What it answers a load, or NULL for a JVM that must not be asked. */
	const char	*answer;
};

/* In place of the properties: every connection is closed as soon as it is there. */
#define FAKE_HANGS_UP	"hangs up"

#endif
