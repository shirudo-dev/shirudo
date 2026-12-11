/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Read the signed .rodata initial value from a gen_loader upatch.
 */

#ifndef SHIRUDO_UTIL_UPATCH_RODATA_H
#define SHIRUDO_UTIL_UPATCH_RODATA_H

#include <stdbool.h>

#include "upatch.h"

struct btf;

struct rodata_range {
	__u32 offset;
	__u32 size;
};

int upatch_rodata_print(const struct upatch *u, const char *path,
			bool json);
int upatch_rodata_symbol_range(const struct upatch *u,
			       const char *symbol,
			       struct rodata_range *range);
int upatch_rodata_data_offset(const struct upatch *u, __u32 *offset);

/* A variable of .rodata, its bytes those of the upatch's signed data. */
struct rodata_var {
	char		*name;
	const __u8	*bytes;
	__u32		size;
};

struct rodata_vars {
	struct rodata_var	*vars;
	__u32			nr;
	__u32			room;
};

/*
 * The BTF of the upatch, parsed by libbpf, so its caller has the bytes
 * of the upatch verified first. -ENOENT for a upatch without one. Free
 * it with upatch_btf_free().
 */
int upatch_btf(const struct upatch *u, struct btf **btf);
void upatch_btf_free(struct btf *btf);

/*
 * The variables of the upatch's .rodata by name, without those whose
 * name another one has. -ENOENT for a upatch without the section, which
 * has none. Free the list with upatch_rodata_vars_free().
 */
int upatch_rodata_vars(const struct upatch *u, struct btf *btf,
		       struct rodata_vars *vars);
void upatch_rodata_vars_free(struct rodata_vars *vars);

/*
 * The types the upatch declares for the key and the value of the map the
 * kernel knows by this name, 0 for one its definition gives only a size.
 * -ENOENT for a name no map of the upatch has, -ENOTUNIQ for one that two
 * have, as the kernel keeps 15 bytes of a name.
 */
int upatch_btf_map_types(const struct btf *btf, const char *name,
			 __u32 *key_type, __u32 *value_type);

#endif /* SHIRUDO_UTIL_UPATCH_RODATA_H */
