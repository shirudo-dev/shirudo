// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The variables util/upatch_rodata.c hands an attach script from the
 * .rodata of a .upatch, for a section of LEN variables of any offset
 * and size in libbpf's stead: each one it keeps has a name and lies
 * inside the bytes of the section.
 */

#include "proof.h"
#include "../../../util/malloc.c"
#include "../../../util/upatch_rodata.c"

#define SEC_ID		1
#define SEC_BYTES	16
#define NAME_LEN	3

static struct {
	struct btf_type		sec;
	struct btf_var_secinfo	infos[LEN];
} datasec;
static struct btf_type var;
static char name[NAME_LEN];

const struct btf_type *btf__type_by_id(const struct btf *btf, __u32 id)
{
	bool found;

	if (id == SEC_ID)
		return &datasec.sec;
	return found ? &var : NULL;
}

const char *btf__name_by_offset(const struct btf *btf, __u32 off)
{
	bool found;

	return found ? name : NULL;
}

void harness(void)
{
	struct btf_var_secinfo infos[LEN];
	__u8 section[SEC_BYTES];
	struct rodata_view view = {
		.btf = (struct btf *)section,
		.bytes = section,
		.type_id = SEC_ID,
	};
	struct rodata_vars vars = {};
	struct btf_type any_var;
	char any_name[NAME_LEN];
	__u32 size, i;

	__CPROVER_assume(size <= SEC_BYTES);
	__CPROVER_assume(!any_name[NAME_LEN - 1]);
	view.size = size;
	memcpy(datasec.infos, infos, sizeof(infos));
	memcpy(name, any_name, sizeof(name));
	var = any_var;
	datasec.sec.info = (BTF_KIND_DATASEC << 24) | LEN;
	if (view_vars(&view, &vars)) {
		upatch_rodata_vars_free(&vars);
		return;
	}
	__CPROVER_assert(vars.nr <= LEN && vars.room >= vars.nr,
			 "no more variables than the section has");
	for (i = 0; i < vars.nr; i++) {
		const struct rodata_var *kept = &vars.vars[i];
		size_t at = (size_t)(kept->bytes - section);

		__CPROVER_assert(kept->name && kept->name[0], "named");
		__CPROVER_assert(kept->bytes >= section && at <= view.size &&
				 kept->size <= view.size - at,
				 "inside the section");
	}
	upatch_rodata_vars_free(&vars);
}
