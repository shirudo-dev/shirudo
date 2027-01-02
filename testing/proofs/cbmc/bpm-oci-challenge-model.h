/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Authors of shirudo */

static bool prefix_at(const char *s, size_t len, size_t pos, const char *key)
{
	size_t n = strlen(key);

	return pos <= len && n <= len - pos && !memcmp(s + pos, key, n);
}

static int challenge_model(const char *s, size_t len, char *realm, size_t rsz,
			   char *service, size_t ssz, char *scope, size_t zsz)
{
	static const char scheme[] = "bearer";
	size_t i, pos = 6, start, cap;
	char *dst;

	if (len < 6 || (len > 6 && s[6] != ' '))
		return -EINVAL;
	for (i = 0; i < 6; i++)
		if (s[i] != scheme[i] && s[i] != scheme[i] - 'a' + 'A')
			return -EINVAL;
	while (pos < len) {
		while (pos < len && (s[pos] == ' ' || s[pos] == ','))
			pos++;
		if (prefix_at(s, len, pos, "realm=\"")) {
			dst = realm;
			cap = rsz;
			pos += 7;
		} else if (prefix_at(s, len, pos, "service=\"")) {
			dst = service;
			cap = ssz;
			pos += 9;
		} else if (prefix_at(s, len, pos, "scope=\"")) {
			dst = scope;
			cap = zsz;
			pos += 7;
		} else {
			while (pos < len && s[pos] != ',')
				pos++;
			if (pos < len)
				pos++;
			continue;
		}
		start = pos;
		while (pos < len && s[pos] != '"')
			pos++;
		if (pos == len)
			return -EINVAL;
		if (pos - start >= cap)
			return -ENAMETOOLONG;
		for (i = 0; i < pos - start; i++)
			dst[i] = s[start + i];
		dst[i] = 0;
		pos++;
	}
	return realm[0] ? 0 : -EINVAL;
}
