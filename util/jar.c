// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The manifest of a jar, read from its zip central directory, and the
 * Premain-Class and Agent-Class attributes that make it a Java agent, with
 * the version of what shirudo and the agent expect of each other and the
 * Java versions a shield names.
 */

#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <zlib.h>

#include <shirudo/byteorder.h>
#include <shirudo/misc.h>
#include <shirudo/string.h>

#include "jar.h"
#include "malloc.h"

#define ZIP_END_SIG		0x06054b50u
#define ZIP_END_LEN		22u
#define ZIP_COMMENT_MAX		65535u
#define ZIP_ENTRY_SIG		0x02014b50u
#define ZIP_ENTRY_LEN		46u
#define ZIP_LOCAL_SIG		0x04034b50u
#define ZIP_LOCAL_LEN		30u
#define ZIP_FLAG_DESCRIPTOR	(1u << 3)
#define ZIP_DESCRIPTOR_SIG	0x08074b50u
#define ZIP_DESCRIPTOR_LEN	12u
#define ZIP_STORED		0
#define ZIP_DEFLATED		8
#define JAR_MANIFEST_MAX	(1u << 20)

static const char manifest_dir[] = "META-INF/";
static const char manifest_name[] = "META-INF/MANIFEST.MF";
static const char premain_attr[] = "Premain-Class:";
static const char agent_attr[] = "Agent-Class:";
static const char version_attr[] = "Shirudo-Agent-Version:";
static const char shield_attr[] = "Shirudo-Shield-Class:";
static const char affects_attr[] = "Shirudo-Shield-Affects:";
static const char required_attr[] = "Shirudo-Shield-Required:";

#define AFFECTS_PARTS_MAX	4
#define AFFECTS_DIGITS_MAX	9
#define AFFECTS_FEATURE_MIN	8u

struct zip_entry {
	__u16	method;
	__u32	packed_len;
	__u32	len;
	__u32	local_off;
};

static bool in_bounds(size_t off, size_t need, size_t len)
{
	return off <= len && need <= len - off;
}

static char ascii_lower(char c)
{
	return c >= 'A' && c <= 'Z' ? (char)(c - 'A' + 'a') : c;
}

/* A JVM finds the manifest and its attributes whatever their case. */
static bool same_ignoring_case(const __u8 *a, const char *b, size_t len)
{
	size_t i;

	for (i = 0; i < len; i++) {
		if (ascii_lower((char)a[i]) != ascii_lower(b[i]))
			return false;
	}
	return true;
}

/* The end record is last but for a comment, so the search runs backward. */
static int zip_directory(const __u8 *zip, size_t len, size_t *off,
			 size_t *entries)
{
	size_t at, low;
	__u32 dir_off;

	if (len < ZIP_END_LEN)
		return -EINVAL;
	at = len - ZIP_END_LEN;
	low = at > ZIP_COMMENT_MAX ? at - ZIP_COMMENT_MAX : 0;
	while (get_le32(zip + at) != ZIP_END_SIG) {
		if (at == low)
			return -EINVAL;
		at--;
	}
	*entries = get_le16(zip + at + 10);
	dir_off = get_le32(zip + at + 16);
	if (*entries == 0xffff || dir_off == 0xffffffffu)
		return -ENOTSUP;
	if (dir_off > at)
		return -EINVAL;
	*off = dir_off;
	return 0;
}

/* 0 with *e the entry named name, -ENOENT for none. */
static int zip_find(const __u8 *zip, size_t len, const char *name,
		    struct zip_entry *e)
{
	size_t off, entries, name_len, skip, i;
	int ret;

	ret = zip_directory(zip, len, &off, &entries);
	if (ret)
		return ret;
	for (i = 0; i < entries; i++) {
		if (!in_bounds(off, ZIP_ENTRY_LEN, len) ||
		    get_le32(zip + off) != ZIP_ENTRY_SIG)
			return -EINVAL;
		name_len = get_le16(zip + off + 28);
		skip = (size_t)get_le16(zip + off + 30) +
		       get_le16(zip + off + 32);
		if (!in_bounds(off + ZIP_ENTRY_LEN, name_len + skip, len))
			return -EINVAL;
		if (name_len == strlen(name) &&
		    same_ignoring_case(zip + off + ZIP_ENTRY_LEN, name,
				       name_len)) {
			e->method = get_le16(zip + off + 10);
			e->packed_len = get_le32(zip + off + 20);
			e->len = get_le32(zip + off + 24);
			e->local_off = get_le32(zip + off + 42);
			return 0;
		}
		off += ZIP_ENTRY_LEN + name_len + skip;
	}
	return -ENOENT;
}

/* Where the entry's bytes start, past its local header. */
static int zip_entry_data(const __u8 *zip, size_t len,
			  const struct zip_entry *e, const __u8 **data)
{
	size_t off = e->local_off, skip;

	if (!in_bounds(off, ZIP_LOCAL_LEN, len) ||
	    get_le32(zip + off) != ZIP_LOCAL_SIG)
		return -EINVAL;
	skip = (size_t)get_le16(zip + off + 26) + get_le16(zip + off + 28);
	off += ZIP_LOCAL_LEN;
	if (!in_bounds(off, skip, len) ||
	    !in_bounds(off + skip, e->packed_len, len))
		return -EINVAL;
	*data = zip + off + skip;
	return 0;
}

static int inflate_entry(const __u8 *packed, const struct zip_entry *e,
			 __u8 *out)
{
	z_stream z = {};
	int ret;

	/* Negative window bits: a zip entry is a raw deflate stream. */
	if (inflateInit2(&z, -MAX_WBITS) != Z_OK)
		return -ENOMEM;
	z.next_in = (Bytef *)packed;
	z.avail_in = e->packed_len;
	z.next_out = out;
	z.avail_out = e->len;
	ret = inflate(&z, Z_FINISH);
	inflateEnd(&z);
	return ret == Z_STREAM_END && !z.avail_out ? 0 : -EINVAL;
}

/* The entry's bytes, xmalloc'd, e->len of them. */
static int zip_entry_read(const __u8 *zip, size_t len,
			  const struct zip_entry *e, __u8 **out)
{
	const __u8 *data;
	__u8 *buf;
	int ret;

	if (e->len > JAR_MANIFEST_MAX)
		return -EFBIG;
	if (e->method != ZIP_STORED && e->method != ZIP_DEFLATED)
		return -ENOTSUP;
	if (e->method == ZIP_STORED && e->packed_len != e->len)
		return -EINVAL;
	ret = zip_entry_data(zip, len, e, &data);
	if (ret)
		return ret;
	buf = xmalloc((size_t)e->len + 1);
	if (!buf)
		return -ENOMEM;
	if (e->method == ZIP_STORED)
		memcpy(buf, data, e->len);
	else
		ret = inflate_entry(data, e, buf);
	if (ret) {
		xfree(buf, (size_t)e->len + 1);
		return ret;
	}
	*out = buf;
	return 0;
}

static bool line_end(__u8 c)
{
	return c == '\n' || c == '\r';
}

static size_t line_after(const __u8 *m, size_t len, size_t at)
{
	if (at < len && m[at] == '\r')
		at++;
	if (at < len && m[at] == '\n')
		at++;
	return at;
}

/*
 * The value of the attribute attr, named with its colon, in the main
 * section, which the first empty line ends: where it starts, past the
 * colon and one space, and in *val_len what its line has of it. NULL when
 * the section has no such attribute.
 */
static const __u8 *manifest_attr(const __u8 *m, size_t len, const char *attr, size_t *val_len)
{
	size_t attr_len = strlen(attr), at = 0, end;

	while (at < len && !line_end(m[at])) {
		for (end = at; end < len && !line_end(m[end]); end++)
			;
		if (end - at >= attr_len && same_ignoring_case(m + at, attr, attr_len)) {
			at += attr_len;
			if (at < end && m[at] == ' ')
				at++;
			*val_len = end - at;
			return m + at;
		}
		at = line_after(m, len, end);
	}
	return NULL;
}

/*
 * A line that starts with a space continues the value before it, which a
 * JVM then reads as another number than the one on the attribute's line.
 */
static int manifest_agent_version(const __u8 *m, size_t len, __u32 *version)
{
	const __u8 *val;
	size_t val_len, next;
	__u64 n;

	val = manifest_attr(m, len, version_attr, &val_len);
	if (!val)
		return -ENOENT;
	next = line_after(m, len, (size_t)(val - m) + val_len);
	if (next < len && m[next] == ' ')
		return -EBADMSG;
	if (!val_len || val[0] == '0' ||
	    parse_u64((const char *)val, val_len, UINT32_MAX, &n))
		return -EBADMSG;
	*version = (__u32)n;
	return 0;
}

/*
 * The value of attr with the lines that continue it, each without the one
 * space it starts with, as a JVM joins them: in *val, *val_len bytes and a
 * NUL, xmalloc'd with len + 1.
 */
static int manifest_value(const __u8 *m, size_t len, const char *attr, char **val,
			  size_t *val_len)
{
	size_t first_len, at, end, n;
	const __u8 *first;
	char *buf;

	first = manifest_attr(m, len, attr, &first_len);
	if (!first)
		return -ENOENT;
	buf = xmalloc(len + 1);
	if (!buf)
		return -ENOMEM;
	memcpy(buf, first, first_len);
	n = first_len;
	at = line_after(m, len, (size_t)(first - m) + first_len);
	while (at < len && m[at] == ' ') {
		for (end = ++at; end < len && !line_end(m[end]); end++)
			;
		memcpy(buf + n, m + at, end - at);
		n += end - at;
		at = line_after(m, len, end);
	}
	buf[n] = '\0';
	*val = buf;
	*val_len = n;
	return 0;
}

static bool decimal_digit(char c)
{
	return c >= '0' && c <= '9';
}

/*
 * A version at *s, one to four numbers joined by dots, the first
 * AFFECTS_FEATURE_MIN or more, in v: how many numbers, past which *s
 * moves, or 0 when *s holds none of that form. The dot that starts ".."
 * ends it.
 */
static size_t affects_version(const char **s, __u32 v[AFFECTS_PARTS_MAX])
{
	const char *p = *s;
	size_t n = 0, digits;

	for (;;) {
		if (n == AFFECTS_PARTS_MAX || !decimal_digit(*p))
			return 0;
		v[n] = 0;
		for (digits = 0; decimal_digit(p[digits]); digits++) {
			if (digits == AFFECTS_DIGITS_MAX)
				return 0;
			v[n] = v[n] * 10 + (__u32)(p[digits] - '0');
		}
		if (digits > 1 && p[0] == '0')
			return 0;
		p += digits;
		n++;
		if (p[0] != '.' || p[1] == '.')
			break;
		p++;
	}
	if (v[0] < AFFECTS_FEATURE_MIN)
		return 0;
	*s = p;
	return n;
}

static int affects_compare(const __u32 *a, const __u32 *b, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++) {
		if (a[i] != b[i])
			return a[i] < b[i] ? -1 : 1;
	}
	return 0;
}

/*
 * Ranges "<low>..<high>", "<low>.." or "..<high>" separated by spaces, at
 * least one, each low end at most its high end in the numbers both have.
 * The Java agent reads the same form (Affects.parse() of
 * upatches/java-agent).
 */
static int affects_ranges(const char *val, size_t val_len)
{
	__u32 low[AFFECTS_PARTS_MAX], high[AFFECTS_PARTS_MAX];
	size_t low_n, high_n, ranges = 0;
	const char *s = val;

	if (memchr(val, '\0', val_len))
		return -EBADMSG;
	for (;;) {
		while (*s == ' ')
			s++;
		if (!*s)
			break;
		low_n = *s == '.' ? 0 : affects_version(&s, low);
		if (s[0] != '.' || s[1] != '.')
			return -EBADMSG;
		s += 2;
		high_n = !*s || *s == ' ' ? 0 : affects_version(&s, high);
		if ((*s && *s != ' ') || (!low_n && !high_n))
			return -EBADMSG;
		if (low_n && high_n && affects_compare(low, high, min(low_n, high_n)) > 0)
			return -EBADMSG;
		ranges++;
	}
	return ranges ? 0 : -EBADMSG;
}

/* Where the entry after e starts in an archive without gaps. */
static size_t zip_entry_end(const __u8 *zip, size_t len, const struct zip_entry *e,
			    const __u8 *data)
{
	size_t end = (size_t)(data - zip) + e->packed_len;

	if (!(get_le16(zip + e->local_off + 6) & ZIP_FLAG_DESCRIPTOR))
		return end;
	if (in_bounds(end, 4, len) && get_le32(zip + end) == ZIP_DESCRIPTOR_SIG)
		end += 4;
	return end + ZIP_DESCRIPTOR_LEN;
}

/*
 * The Java agent reads a jar from its start, with JarInputStream, which
 * takes the manifest only as the first entry or right after META-INF/.
 */
static bool manifest_leads(const __u8 *jar, size_t len, const struct zip_entry *manifest)
{
	struct zip_entry dir;
	const __u8 *data;

	if (!manifest->local_off)
		return true;
	if (zip_find(jar, len, manifest_dir, &dir) || dir.local_off ||
	    zip_entry_data(jar, len, &dir, &data))
		return false;
	return manifest->local_off == zip_entry_end(jar, len, &dir, data);
}

static bool manifest_attr_repeats(const __u8 *m, size_t len, const char *attr)
{
	size_t val_len, next;
	const __u8 *val;

	val = manifest_attr(m, len, attr, &val_len);
	if (!val)
		return false;
	next = line_after(m, len, (size_t)(val - m) + val_len);
	return manifest_attr(m + next, len - next, attr, &val_len);
}

/* Of a repeated attribute a JVM takes the last, and manifest_attr() the first. */
static bool manifest_repeats(const __u8 *m, size_t len)
{
	return manifest_attr_repeats(m, len, version_attr) ||
	       manifest_attr_repeats(m, len, shield_attr) ||
	       manifest_attr_repeats(m, len, affects_attr) ||
	       manifest_attr_repeats(m, len, required_attr);
}

/*
 * A JVM reads no manifest with a line that lacks the space after its colon,
 * and takes any other space before or after a value for a part of it.
 */
static int manifest_attr_spaced(const __u8 *m, size_t len, const char *attr)
{
	const __u8 *first;
	size_t val_len;
	char *val;
	int ret;

	first = manifest_attr(m, len, attr, &val_len);
	if (!first)
		return 0;
	if (first[-1] != ' ')
		return -EILSEQ;
	ret = manifest_value(m, len, attr, &val, &val_len);
	if (ret)
		return ret;
	if (val_len && (val[0] == ' ' || val[val_len - 1] == ' '))
		ret = -EILSEQ;
	xfree(val, len + 1);
	return ret;
}

static int manifest_spaced(const __u8 *m, size_t len)
{
	static const char *const attrs[] = {
		premain_attr, agent_attr, version_attr, shield_attr, affects_attr, required_attr,
	};
	size_t i;
	int ret;

	for (i = 0; i < ARRAY_SIZE(attrs); i++) {
		ret = manifest_attr_spaced(m, len, attrs[i]);
		if (ret)
			return ret;
	}
	return 0;
}

/* The manifest's bytes, xmalloc'd with one more, *len of them. */
static int jar_manifest(const __u8 *jar, size_t jar_len, __u8 **manifest, size_t *len)
{
	struct zip_entry e;
	int ret;

	ret = zip_find(jar, jar_len, manifest_name, &e);
	if (ret)
		return ret;
	if (!manifest_leads(jar, jar_len, &e))
		return -EPROTO;
	ret = zip_entry_read(jar, jar_len, &e, manifest);
	if (ret)
		return ret;
	ret = manifest_repeats(*manifest, e.len) ? -ENOTUNIQ : manifest_spaced(*manifest, e.len);
	if (ret) {
		xfree(*manifest, (size_t)e.len + 1);
		return ret;
	}
	*len = e.len;
	return 0;
}

const char *jar_manifest_fault(int err)
{
	if (err == -EPROTO)
		return "META-INF/MANIFEST.MF is not the first entry, where the agent looks";
	if (err == -ENOTUNIQ)
		return "the manifest gives a Shirudo attribute twice";
	if (err == -EILSEQ)
		return "the manifest does not set an attribute off with exactly one space";
	return NULL;
}

static int jar_main_attr(const __u8 *jar, size_t len, const char *attr)
{
	size_t manifest_len, val_len;
	__u8 *manifest;
	int ret;

	ret = jar_manifest(jar, len, &manifest, &manifest_len);
	if (ret)
		return ret;
	ret = manifest_attr(manifest, manifest_len, attr, &val_len) && val_len ? 0 : -ENOENT;
	xfree(manifest, manifest_len + 1);
	return ret;
}

int jar_premain_class(const __u8 *jar, size_t len)
{
	return jar_main_attr(jar, len, premain_attr);
}

int jar_agent_class(const __u8 *jar, size_t len)
{
	return jar_main_attr(jar, len, agent_attr);
}

int jar_shield_class(const __u8 *jar, size_t len)
{
	return jar_main_attr(jar, len, shield_attr);
}

int jar_shield_affects(const __u8 *jar, size_t len)
{
	size_t manifest_len, val_len;
	__u8 *manifest;
	char *val;
	int ret;

	ret = jar_manifest(jar, len, &manifest, &manifest_len);
	if (ret)
		return ret;
	ret = manifest_value(manifest, manifest_len, affects_attr, &val, &val_len);
	if (!ret) {
		ret = affects_ranges(val, val_len);
		xfree(val, manifest_len + 1);
	}
	xfree(manifest, manifest_len + 1);
	return ret;
}

int jar_shield_required(const __u8 *jar, size_t len)
{
	size_t manifest_len, val_len;
	__u8 *manifest;
	char *val;
	int ret;

	ret = jar_manifest(jar, len, &manifest, &manifest_len);
	if (ret)
		return ret;
	ret = manifest_value(manifest, manifest_len, required_attr, &val, &val_len);
	if (!ret) {
		if (!span_equals(val, val_len, "true") && !span_equals(val, val_len, "false"))
			ret = -EBADMSG;
		xfree(val, manifest_len + 1);
	}
	xfree(manifest, manifest_len + 1);
	return ret;
}

int jar_agent_version(const __u8 *jar, size_t len, __u32 *version)
{
	size_t manifest_len;
	__u8 *manifest;
	int ret;

	ret = jar_manifest(jar, len, &manifest, &manifest_len);
	if (ret)
		return ret;
	ret = manifest_agent_version(manifest, manifest_len, version);
	xfree(manifest, manifest_len + 1);
	return ret;
}
