// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * A kernel module as the target reads one from a klp upatch, for modules
 * of each length proofs.list names: util/kmod.c reads nothing outside the
 * module, a signature it takes ends the module behind the ELF object, the
 * tags and the struct module name it takes lie inside that object, the
 * name terminated, and a refusal keeps nothing.
 */

#include "proof.h"
#include "../../../util/kmod.c"

static bool inside(const __u8 *buf, size_t size, const char *p, size_t len)
{
	const __u8 *b = (const __u8 *)p;

	return b >= buf && b <= buf + size && len <= (size_t)(buf + size - b);
}

void harness(void)
{
	const size_t len = LEN;
	char release[16];
	struct kmod m;
	size_t end;
	__u8 *buf;

	buf = any_bytes(len);
	if (kmod_parse(buf, len, &m)) {
		__CPROVER_assert(!m.elf_len && !m.name && !m.vermagic &&
				 !m.livepatch && !m.module_name && !m.sig &&
				 !m.sig_len,
				 "nothing kept of a refused module");
		return;
	}
	__CPROVER_assert(m.elf_len >= EHDR_LEN && m.elf_len <= len,
			 "an ELF header inside the module");
	end = m.elf_len + m.sig_len + KMOD_SIG_INFO_LEN + KMOD_SIG_MAGIC_LEN;
	__CPROVER_assert(!m.sig ||
			 (m.sig == buf + m.elf_len && m.sig_len && end == len),
			 "a signature behind the object, ending the module");
	__CPROVER_assert(m.sig || m.elf_len == len,
			 "an unsigned module is all object");
	__CPROVER_assert(!m.name || inside(buf, m.elf_len, m.name, m.name_len),
			 "a name inside the object");
	__CPROVER_assert(!m.vermagic ||
			 inside(buf, m.elf_len, m.vermagic, m.vermagic_len),
			 "a vermagic inside the object");
	__CPROVER_assert(!m.module_name ||
			 (inside(buf, m.elf_len, m.module_name,
				 m.module_name_len + 1) &&
			  !m.module_name[m.module_name_len]),
			 "a terminated struct module name inside the object");
	if (!kmod_release(&m, release, sizeof(release)))
		__CPROVER_assert(release[0] &&
				 memchr(release, '\0', sizeof(release)),
				 "a terminated release that is not empty");
	if (m.name)
		kmod_name_valid(m.name, m.name_len);
	kmod_names_agree(&m);
}
