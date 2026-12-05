// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * permissions_parse() of util/permission.c on every text of up to LEN_MAX
 * bytes: it accepts exactly the texts that are permission names between
 * blanks, none of them twice, gives their bits for them and leaves the
 * mask alone for every other text. LEN_MAX is the two names and a blank,
 * so a text here holds both in either order.
 */

#include <errno.h>
#include <stdbool.h>

#include "proof.h"
#include "../../../util/string.c"
#include "../../../util/permission.c"

#define DEVICE_MAPPER	"device-mapper"
#define BPF		"bpf"
#define NAME_LEN(name)	(sizeof(name) - 1)
#define LEN_MAX	(NAME_LEN(DEVICE_MAPPER) + 1 + NAME_LEN(BPF))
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
	size_t device_mapper = 0, bpf = 0, len, i;
	bool in_word = false, refused = false;
	char *text;
	int ret;

	__CPROVER_assume(len <= LEN_MAX);
	text = any_bytes(len);
	/* The end of the text ends a word as a blank does. */
	for (i = 0; i <= len; i++) {
		if (i < len && !blank(text[i])) {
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
	ret = permissions_parse(text, len, &permissions);
	__CPROVER_assert(ret == 0 || ret == -EINVAL, "accepted or refused");
	__CPROVER_assert((ret == 0) == !refused,
			 "exactly names between blanks, each once, are accepted");
	__CPROVER_assert(permissions == (ret ? UNTOUCHED : expected),
			 "the bits of the names, or the mask as it was");
}
