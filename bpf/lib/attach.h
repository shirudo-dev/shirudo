/* SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The attach manifest a BPF program declares in .rodata.
 */

#ifndef SHIRUDO_ATTACH_H
#define SHIRUDO_ATTACH_H

#define ATTACH_MANIFEST_MAGIC		0x48435441u	/* "ATCH" le */
#define UPATCH_ATTACH_SCRIPT_VERSION	1u
#define UPATCH_ATTACH_LANG_LUA		1u
#define UPATCH_ATTACH_SOURCES_MAX	4u
#define ATTACH_ORDER_MAGIC		0x44524f41u	/* "AORD" le */
#define UPATCH_ATTACH_ORDER_NAMES_MAX	4u

struct attach_manifest {
	__u32	magic;		/* ATTACH_MANIFEST_MAGIC */
	__u16	version;	/* UPATCH_ATTACH_SCRIPT_VERSION */
	__u16	language;	/* UPATCH_ATTACH_LANG_* */
	__u16	api_version;
	__u16	reserved;
	/* Loaded into one state in this order; the unused ones stay empty. */
	char	sources[UPATCH_ATTACH_SOURCES_MAX][64];
	char	entrypoint[32];	/* the function that returns the plan */
	/* The function that returns the body of its log record, or empty. */
	char	export[32];
};

/*
 * Where a tcx program runs among the tcx programs of other upatches in
 * the chain of a device and direction. A program that takes its place
 * by the name of its upatch declares none.
 */
struct attach_order {
	__u32	magic;		/* ATTACH_ORDER_MAGIC */
	__u16	version;	/* UPATCH_ATTACH_SCRIPT_VERSION */
	__u16	reserved;
	char	program[64];	/* the function */
	/* The upatches whose tcx programs run after it, and before it. */
	char	before[UPATCH_ATTACH_ORDER_NAMES_MAX][256];
	char	after[UPATCH_ATTACH_ORDER_NAMES_MAX][256];
};

#endif /* SHIRUDO_ATTACH_H */
