// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * kmod_parse() on a kernel module: what it takes lies inside the input,
 * the signature behind the ELF object and the tags inside it.
 */

#include <stdlib.h>
#include <string.h>

#include "fuzz.h"
#include "kmod.h"

static void inside(const __u8 *data, size_t size, const void *p, size_t len)
{
	const __u8 *b = p;

	if (b < data || b > data + size || len > (size_t)(data + size - b))
		abort();
}

int LLVMFuzzerTestOneInput(const __u8 *data, size_t size)
{
	char release[72];
	struct kmod m;

	if (kmod_parse(data, size, &m))
		return 0;
	if (m.elf_len > size)
		abort();
	if (m.sig && (m.sig != data + m.elf_len || !m.sig_len))
		abort();
	if (m.name)
		inside(data, m.elf_len, m.name, m.name_len);
	if (m.vermagic)
		inside(data, m.elf_len, m.vermagic, m.vermagic_len);
	if (!kmod_release(&m, release, sizeof(release)) &&
	    (!release[0] || strlen(release) >= sizeof(release)))
		abort();
	if (m.name)
		kmod_name_valid(m.name, m.name_len);
	return 0;
}
