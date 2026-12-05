// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * permissions_parse() of util/permission.c on every text of LEN bytes: it
 * accepts exactly the texts that are permission names between blanks,
 * none of them twice, gives their bits for them and leaves the mask alone
 * for every other text. The longest LEN is the two names and a blank, a
 * text that holds both in either order.
 */

#include <errno.h>
#include <stdbool.h>

#include "proof.h"
#include "../../../util/string.c"
#include "../../../util/permission.c"

#define DEVICE_MAPPER	"device-mapper"
#define BPF		"bpf"
#define NAME_LEN(name)	(sizeof(name) - 1)
#define UNTOUCHED	0xa5a5a5a5a5a5a5a5ULL

static bool blank(char c)
{
	return c == ' ' || c == '\t';
}

/*
 * How much of name the word matches with one more byte c, after matched
 * bytes of it: one more, or past its length for a word that is not name.
 */
static size_t match(const char *name, size_t name_len, size_t matched, char c)
{
	return matched < name_len && name[matched] == c ?
	       matched + 1 : name_len + 1;
}

void harness(void)
{
	__u64 permissions = UNTOUCHED, expected = 0, bit;
	bool in_word = false, refused = false;
	size_t device_mapper = 0, bpf = 0, i;
	const char *text = any_bytes(LEN);
	int ret;

	/* The end of the text ends a word as a blank does. */
	for (i = 0; i <= LEN; i++) {
		if (i < LEN && !blank(text[i])) {
			device_mapper = match(DEVICE_MAPPER,
					      NAME_LEN(DEVICE_MAPPER),
					      device_mapper, text[i]);
			bpf = match(BPF, NAME_LEN(BPF), bpf, text[i]);
			in_word = true;
			continue;
		}
		if (in_word) {
			bit = 0;
			if (device_mapper == NAME_LEN(DEVICE_MAPPER))
				bit = PERMISSION_DEVICE_MAPPER;
			else if (bpf == NAME_LEN(BPF))
				bit = PERMISSION_BPF;
			refused = refused || !bit || (expected & bit);
			expected |= bit;
		}
		in_word = false;
		device_mapper = 0;
		bpf = 0;
	}
	refused = refused || !expected;
	ret = permissions_parse(text, LEN, &permissions);
	__CPROVER_assert(ret == 0 || ret == -EINVAL, "accepted or refused");
	__CPROVER_assert((ret == 0) == !refused,
			 "exactly names between blanks, each once, are accepted");
	__CPROVER_assert(permissions == (ret ? UNTOUCHED : expected),
			 "the bits of the names, or the mask as it was");
}
