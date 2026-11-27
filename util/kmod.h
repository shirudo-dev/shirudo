/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * A kernel module, a .ko as init_module() takes it: its .modinfo tags and
 * the module signature appended behind the ELF object.
 */

#ifndef SHIRUDO_UTIL_KMOD_H
#define SHIRUDO_UTIL_KMOD_H

#include <stdbool.h>
#include <stddef.h>

#include <shirudo/misc.h>

/* The marker the kernel's module signature ends with, without a NUL. */
#define KMOD_SIG_MAGIC		"~Module signature appended~\n"
#define KMOD_SIG_MAGIC_LEN	(sizeof(KMOD_SIG_MAGIC) - 1)
/* struct module_signature of the kernel's include/linux/module_signature.h */
#define KMOD_SIG_INFO_LEN	12u
/* PKEY_ID_PKCS7, the one signature type a module signature has. */
#define KMOD_SIG_PKCS7		2u
/* MODULE_NAME_LEN less its NUL. */
#define KMOD_NAME_MAX		55u

struct kmod {
	/* The ELF object, the signed bytes of a signed module. */
	size_t		elf_len;
	/* Each in .modinfo, not terminated; NULL where the tag is absent. */
	const char	*name;
	size_t		name_len;
	const char	*vermagic;
	size_t		vermagic_len;
	bool		livepatch;
	/*
	 * The name in struct module of .gnu.linkonce.this_module, the one
	 * the kernel loads the module under; NULL where there is none.
	 */
	const char	*module_name;
	size_t		module_name_len;
	/* The DER PKCS#7 of the appended signature, NULL without one. */
	const __u8	*sig;
	size_t		sig_len;
};

/*
 * The module in the len bytes at buf, which kmod points into: 0, or
 * -EINVAL for what is no 64-bit little-endian relocatable ELF object with
 * at most one .modinfo, of whole entries, and at most one
 * .gnu.linkonce.this_module, with a terminated name, perhaps behind a
 * malformed signature.
 * The tags are the first of each name, as the kernel's get_modinfo()
 * takes them.
 */
int kmod_parse(const void *buf, size_t len, struct kmod *out);

/*
 * Whether the module has a name in .modinfo and in struct module, and the
 * two are one: the kernel names the module, and its livepatch's sysfs
 * directory, by the second.
 */
bool kmod_names_agree(const struct kmod *m);

/*
 * Whether a module name is one the kernel and its sysfs paths take
 * as is: 1 to KMOD_NAME_MAX bytes of [A-Za-z0-9_-].
 */
bool kmod_name_valid(const char *name, size_t len);

/*
 * The kernel release a module's vermagic starts with: the bytes before
 * its first space, at most max - 1 printable ones, copied with a NUL.
 * 0, or -EINVAL.
 */
int kmod_release(const struct kmod *m, char *out, size_t max);

#endif /* SHIRUDO_UTIL_KMOD_H */
