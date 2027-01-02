// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The Java agents a target runs: the sealed jars of the loaded Java
 * upatches and the JAVA_TOOL_OPTIONS file that names them.
 */

#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <shirudo/misc.h>
#include <shirudo/string.h>

#include "crypto.h"
#include "hex.h"
#include "io.h"
#include "jar.h"
#include "java_agent.h"
#include "malloc.h"
#include "paths.h"
#include "seal.h"
#include "upatch.h"

/* What the agent reads of the index: a line for each of thousands of shields. */
#define JAVA_INDEX_MAX		(1024u * 1024u)

/* "<payload> <tick>\n", the tick at most 18 digits, as the agent reads it. */
#define JAVA_TICK_DIGITS	18
#define JAVA_TICK_MAX		999999999999999999ULL
#define JAVA_HOLD_MAX		(2 * UPATCH_PAYLOAD_HASH_LEN + 1 + JAVA_TICK_DIGITS + 1)

/*
 * A jar a JVM takes as an agent that does nothing, left in place of an
 * agent taken out: a user manager started before keeps naming the jar in
 * JAVA_TOOL_OPTIONS, and a JVM given a missing jar, or one without a
 * premain, does not start. It stores the manifest and the class of
 *
 *	package shirudo;
 *
 *	public final class Unloaded {
 *		public static void premain(String args) { }
 *	}
 *
 * built for Java 8 without debug information.
 */
static const __u8 java_placeholder[] = {
	0x50, 0x4b, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x21, 0x00, 0x6d, 0x6f, 0x09, 0xd7, 0x3a, 0x00, 0x00, 0x00, 0x3a, 0x00,
	0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x4d, 0x45, 0x54, 0x41, 0x2d, 0x49,
	0x4e, 0x46, 0x2f, 0x4d, 0x41, 0x4e, 0x49, 0x46, 0x45, 0x53, 0x54, 0x2e,
	0x4d, 0x46, 0x4d, 0x61, 0x6e, 0x69, 0x66, 0x65, 0x73, 0x74, 0x2d, 0x56,
	0x65, 0x72, 0x73, 0x69, 0x6f, 0x6e, 0x3a, 0x20, 0x31, 0x2e, 0x30, 0x0d,
	0x0a, 0x50, 0x72, 0x65, 0x6d, 0x61, 0x69, 0x6e, 0x2d, 0x43, 0x6c, 0x61,
	0x73, 0x73, 0x3a, 0x20, 0x73, 0x68, 0x69, 0x72, 0x75, 0x64, 0x6f, 0x2e,
	0x55, 0x6e, 0x6c, 0x6f, 0x61, 0x64, 0x65, 0x64, 0x0d, 0x0a, 0x0d, 0x0a,
	0x50, 0x4b, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x21, 0x00, 0xbc, 0xe2, 0x68, 0x5c, 0xc0, 0x00, 0x00, 0x00, 0xc0, 0x00,
	0x00, 0x00, 0x16, 0x00, 0x00, 0x00, 0x73, 0x68, 0x69, 0x72, 0x75, 0x64,
	0x6f, 0x2f, 0x55, 0x6e, 0x6c, 0x6f, 0x61, 0x64, 0x65, 0x64, 0x2e, 0x63,
	0x6c, 0x61, 0x73, 0x73, 0xca, 0xfe, 0xba, 0xbe, 0x00, 0x00, 0x00, 0x34,
	0x00, 0x0c, 0x0a, 0x00, 0x02, 0x00, 0x03, 0x07, 0x00, 0x04, 0x0c, 0x00,
	0x05, 0x00, 0x06, 0x01, 0x00, 0x10, 0x6a, 0x61, 0x76, 0x61, 0x2f, 0x6c,
	0x61, 0x6e, 0x67, 0x2f, 0x4f, 0x62, 0x6a, 0x65, 0x63, 0x74, 0x01, 0x00,
	0x06, 0x3c, 0x69, 0x6e, 0x69, 0x74, 0x3e, 0x01, 0x00, 0x03, 0x28, 0x29,
	0x56, 0x07, 0x00, 0x08, 0x01, 0x00, 0x10, 0x73, 0x68, 0x69, 0x72, 0x75,
	0x64, 0x6f, 0x2f, 0x55, 0x6e, 0x6c, 0x6f, 0x61, 0x64, 0x65, 0x64, 0x01,
	0x00, 0x04, 0x43, 0x6f, 0x64, 0x65, 0x01, 0x00, 0x07, 0x70, 0x72, 0x65,
	0x6d, 0x61, 0x69, 0x6e, 0x01, 0x00, 0x15, 0x28, 0x4c, 0x6a, 0x61, 0x76,
	0x61, 0x2f, 0x6c, 0x61, 0x6e, 0x67, 0x2f, 0x53, 0x74, 0x72, 0x69, 0x6e,
	0x67, 0x3b, 0x29, 0x56, 0x00, 0x31, 0x00, 0x07, 0x00, 0x02, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x02, 0x00, 0x01, 0x00, 0x05, 0x00, 0x06, 0x00, 0x01,
	0x00, 0x09, 0x00, 0x00, 0x00, 0x11, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
	0x00, 0x05, 0x2a, 0xb7, 0x00, 0x01, 0xb1, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x09, 0x00, 0x0a, 0x00, 0x0b, 0x00, 0x01, 0x00, 0x09, 0x00, 0x00, 0x00,
	0x0d, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0xb1, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x50, 0x4b, 0x01, 0x02, 0x14, 0x03, 0x14, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x21, 0x00, 0x6d, 0x6f, 0x09, 0xd7,
	0x3a, 0x00, 0x00, 0x00, 0x3a, 0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xa4, 0x01, 0x00, 0x00,
	0x00, 0x00, 0x4d, 0x45, 0x54, 0x41, 0x2d, 0x49, 0x4e, 0x46, 0x2f, 0x4d,
	0x41, 0x4e, 0x49, 0x46, 0x45, 0x53, 0x54, 0x2e, 0x4d, 0x46, 0x50, 0x4b,
	0x01, 0x02, 0x14, 0x03, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x21, 0x00, 0xbc, 0xe2, 0x68, 0x5c, 0xc0, 0x00, 0x00, 0x00, 0xc0, 0x00,
	0x00, 0x00, 0x16, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0xa4, 0x01, 0x6c, 0x00, 0x00, 0x00, 0x73, 0x68, 0x69, 0x72,
	0x75, 0x64, 0x6f, 0x2f, 0x55, 0x6e, 0x6c, 0x6f, 0x61, 0x64, 0x65, 0x64,
	0x2e, 0x63, 0x6c, 0x61, 0x73, 0x73, 0x50, 0x4b, 0x05, 0x06, 0x00, 0x00,
	0x00, 0x00, 0x02, 0x00, 0x02, 0x00, 0x86, 0x00, 0x00, 0x00, 0x60, 0x01,
	0x00, 0x00, 0x00, 0x00,
};

static int remove_file(const char *path)
{
	return unlink(path) && errno != ENOENT ? -errno : 0;
}

int java_agent_path(const char *name, char *buf, size_t cap)
{
	if (strsprintf(buf, cap, "%s/%s.jar", JAVA_DIR, name) < 0)
		return -ENAMETOOLONG;
	return 0;
}

/*
 * The label is what the seal protects: an unlabelled directory here is
 * one root made, whose jars root could swap.
 */
static int java_dir_check(void)
{
	struct stat st;

	if (lstat(JAVA_DIR, &st))
		return -errno;
	if (!S_ISDIR(st.st_mode) || st.st_uid || (st.st_mode & 0022) ||
	    !seal_parent_labeled(JAVA_DIR "/."))
		return -EPERM;
	return 0;
}

int java_agent_dir_prepare(void)
{
	int ret;

	if (mkdir(JAVA_DIR, 0755)) {
		if (errno != EEXIST)
			return -errno;
		return java_dir_check();
	}
	ret = chmod(JAVA_DIR, 0755) ? -errno : seal_label(JAVA_DIR);
	if (ret) {
		rmdir(JAVA_DIR);
		return ret;
	}
	return 0;
}

int java_agent_install(const char *name, const void *jar, size_t len)
{
	char path[PATH_MAX];
	int ret;

	ret = java_agent_path(name, path, sizeof(path));
	if (!ret)
		ret = java_agent_dir_prepare();
	if (!ret)
		ret = seal_write_file_mode(path, jar, len, 0644);
	return ret;
}

/* Whether the jar installed under name is the len bytes at jar. */
static int jar_installed(const char *name, const void *jar, size_t len)
{
	char path[PATH_MAX];
	size_t have_len = 0;
	__u8 *have;
	int fd, ret;

	ret = java_agent_path(name, path, sizeof(path));
	if (ret)
		return ret;
	fd = seal_open_read(path);
	if (fd == -ENOENT)
		return 0;
	if (fd < 0)
		return fd;
	ret = read_fd(fd, path, UPATCH_FILE_MAX, &have, &have_len);
	close(fd);
	if (ret)
		return ret;
	ret = have_len == len && !memcmp(have, jar, len);
	xfree(have, have_len + 1);
	return ret;
}

static int java_hold_path(const char *name, char *buf, size_t cap)
{
	if (strsprintf(buf, cap, "%s/%s" JAVA_HELD_SUFFIX, JAVA_DIR, name) < 0)
		return -ENAMETOOLONG;
	return 0;
}

int java_hold_format(const __u8 payload[UPATCH_PAYLOAD_HASH_LEN], __u64 tick,
		     char *out, size_t cap)
{
	char hex[2 * UPATCH_PAYLOAD_HASH_LEN + 1];

	hex_encode(payload, UPATCH_PAYLOAD_HASH_LEN, hex);
	return strsprintf(out, cap, "%s %llu\n", hex, tick);
}

int java_hold_parse(const char *text, size_t len,
		    const __u8 payload[UPATCH_PAYLOAD_HASH_LEN], __u64 *tick)
{
	const size_t hex_len = 2 * UPATCH_PAYLOAD_HASH_LEN;
	char want[2 * UPATCH_PAYLOAD_HASH_LEN + 1];
	__u64 at;

	if (len < hex_len + 3 || len > JAVA_HOLD_MAX || text[hex_len] != ' ' ||
	    text[len - 1] != '\n')
		return -EINVAL;
	if (!hex_is_lower(text, hex_len) ||
	    parse_u64(text + hex_len + 1, len - hex_len - 2, JAVA_TICK_MAX, &at) || !at)
		return -EINVAL;
	hex_encode(payload, UPATCH_PAYLOAD_HASH_LEN, want);
	*tick = memcmp(text, want, hex_len) ? 0 : at;
	return 0;
}

/* Now in the unit and on the clock of a process's start in /proc/<pid>/stat. */
static int boot_tick(__u64 *tick)
{
	const __u64 ns_per_sec = 1000000000;
	struct timespec now;
	__s64 hz;

	hz = sysconf(_SC_CLK_TCK);
	if (hz <= 0)
		return -EINVAL;
	if (clock_gettime(CLOCK_BOOTTIME, &now))
		return -errno;
	*tick = (__u64)now.tv_sec * (__u64)hz +
		(__u64)now.tv_nsec / (ns_per_sec / (__u64)hz);
	return 0;
}

int java_shield_hold(const char *name, const __u8 payload[UPATCH_PAYLOAD_HASH_LEN])
{
	char path[PATH_MAX], line[JAVA_HOLD_MAX + 1];
	__u64 tick;
	int ret, len;

	ret = java_hold_path(name, path, sizeof(path));
	if (!ret)
		ret = boot_tick(&tick);
	if (!ret)
		ret = java_agent_dir_prepare();
	if (ret)
		return ret;
	len = java_hold_format(payload, tick, line, sizeof(line));
	if (len < 0)
		return len;
	return seal_write_file_mode(path, line, (size_t)len, 0644);
}

int java_shield_release(const char *name)
{
	char path[PATH_MAX];
	int ret;

	ret = java_hold_path(name, path, sizeof(path));
	return ret ? ret : remove_file(path);
}

int java_shield_held_at(const char *name, const __u8 payload[UPATCH_PAYLOAD_HASH_LEN],
			__u64 *tick)
{
	char path[PATH_MAX], *text;
	size_t len = 0;
	int ret;

	*tick = 0;
	ret = java_hold_path(name, path, sizeof(path));
	if (ret)
		return ret;
	ret = read_file(path, JAVA_HOLD_MAX, &text, &len);
	if (ret)
		return ret == -ENOENT ? 0 : ret;
	ret = java_hold_parse(text, len, payload, tick);
	xfree(text, len + 1);
	return ret;
}

int java_agent_retire(const char *name)
{
	char path[PATH_MAX];
	int ret;

	ret = java_agent_path(name, path, sizeof(path));
	if (!ret)
		ret = java_shield_release(name);
	if (ret)
		return ret;
	if (access(path, F_OK))
		return errno == ENOENT ? 0 : -errno;
	ret = jar_installed(name, java_placeholder, sizeof(java_placeholder));
	if (ret)
		return min(ret, 0);
	return seal_write_file_mode(path, java_placeholder,
				    sizeof(java_placeholder), 0644);
}

/* The sealed archive of name, opened: its fd, or -ENOENT for none. */
static int archive_open_fd(const char *name)
{
	char path[PATH_MAX];

	if (strsprintf(path, sizeof(path), "%s/%s.upatch", UPATCHES_DIR,
		       name) < 0)
		return -ENAMETOOLONG;
	return seal_open_read(path);
}

/* The sealed archive of name, opened: 0, or -ENOENT for none. */
static int archive_open(const char *name, struct upatch *u)
{
	int fd = archive_open_fd(name);
	int ret;

	if (fd < 0)
		return fd;
	ret = upatch_open_fd(fd, u);
	close(fd);
	return ret;
}

static bool java_load(const struct upatch_host_header *h)
{
	return h->type == UPATCH_TYPE_JAVA && !(h->flags & DIRECTIVE_UNLOAD);
}

/*
 * 1 with *u open when the archive of name is a Java load; 0 when there is
 * none, or one that is foreign, malformed or of another kind, which boot
 * restore ignores too; -errno when that cannot be told.
 */
static int archived_java(const char *name, struct upatch *u)
{
	int ret = archive_open(name, u);

	if (ret == -ENOENT || ret == -EPERM || ret == -EINVAL ||
	    ret == -EFBIG)
		return 0;
	if (ret)
		return ret;
	if (java_load(&u->hdr))
		return 1;
	upatch_close(u);
	return 0;
}

/*
 * As archived_java(), from the header alone: the index needs only the
 * payload digest, and a shield's jar can be megabytes. The seal vouches
 * for the archive, as it does for the digest archived_java() reads.
 */
static int archived_java_header(const char *name, struct upatch_host_header *h)
{
	int fd = archive_open_fd(name);
	int ret;

	if (fd >= 0) {
		ret = upatch_read_header(fd, h);
		close(fd);
	} else {
		ret = fd;
	}
	if (ret == -ENOENT || ret == -EPERM || ret == -EINVAL)
		return 0;
	if (ret)
		return ret;
	return java_load(h);
}

int java_agent_payload(const char *name,
		       __u8 payload[UPATCH_PAYLOAD_HASH_LEN])
{
	struct upatch u;
	const void *jar;
	__u32 len;
	int ret;

	ret = archived_java(name, &u);
	if (ret <= 0)
		return ret ? ret : -ENOENT;
	jar = upatch_signed_jar(&u, &len);
	if (!jar) {
		upatch_close(&u);
		return -ENOENT;
	}
	ret = jar_installed(name, jar, len);
	if (ret == 1) {
		memcpy(payload, u.hdr.payload_sha256, UPATCH_PAYLOAD_HASH_LEN);
		ret = 0;
	} else if (!ret) {
		ret = -ESTALE;
	}
	upatch_close(&u);
	return ret;
}

int java_index_format(const __u8 agent[UPATCH_PAYLOAD_HASH_LEN],
		      const struct java_shield *shields, size_t n,
		      char *out, size_t cap)
{
	char hex[2 * UPATCH_PAYLOAD_HASH_LEN + 1];
	size_t off, i;
	int w;

	hex_encode(agent, UPATCH_PAYLOAD_HASH_LEN, hex);
	w = strsprintf(out, cap, "shirudo-java-index 1\nagent %s\n", hex);
	if (w < 0)
		return w;
	off = (size_t)w;
	for (i = 0; i < n; i++) {
		hex_encode(shields[i].payload, UPATCH_PAYLOAD_HASH_LEN, hex);
		if (shields[i].held_at)
			w = strsprintf(out + off, cap - off, "shield %s %s %llu\n",
				       shields[i].name, hex, shields[i].held_at);
		else
			w = strsprintf(out + off, cap - off, "shield %s %s\n",
				       shields[i].name, hex);
		if (w < 0)
			return w;
		off += (size_t)w;
	}
	return (int)off;
}

int java_tool_options(const char *index_digest, char *out, size_t cap)
{
	/* Appended, so that another environment.d file's options stay. */
	return strsprintf(out, cap,
			  "JAVA_TOOL_OPTIONS=\"${JAVA_TOOL_OPTIONS:+$JAVA_TOOL_OPTIONS }"
			  "-javaagent:%s/%s.jar=%u:%s=%s\"\n",
			  JAVA_DIR, JAVA_AGENT_NAME, JAR_AGENT_VERSION, JAVA_AGENTS_PROPERTY,
			  index_digest);
}

static int digest_hex(const void *buf, size_t len, char hex[2 * UPATCH_PAYLOAD_HASH_LEN + 1])
{
	__u8 digest[UPATCH_PAYLOAD_HASH_LEN];
	int ret;

	ret = sha256_buffer(buf, len, digest);
	if (!ret)
		hex_encode(digest, sizeof(digest), hex);
	return ret;
}

static int index_digest(char hex[2 * UPATCH_PAYLOAD_HASH_LEN + 1])
{
	size_t len = 0;
	char *index;
	int ret;

	ret = read_file(JAVA_INDEX_PATH, JAVA_INDEX_MAX, &index, &len);
	if (ret)
		return ret;
	ret = digest_hex(index, len, hex);
	xfree(index, len + 1);
	return ret;
}

int java_agents_property(char *buf, size_t cap)
{
	char hex[2 * UPATCH_PAYLOAD_HASH_LEN + 1];
	int ret;

	ret = index_digest(hex);
	if (!ret && strsprintf(buf, cap, JAVA_AGENTS_PROPERTY "=%s", hex) < 0)
		ret = -ENAMETOOLONG;
	return ret;
}

bool java_agent_loaded(const char *name)
{
	__u8 payload[UPATCH_PAYLOAD_HASH_LEN];

	return !java_agent_payload(name, payload);
}

static int jar_select(const struct dirent *e)
{
	return name_has_suffix(e->d_name, strlen(e->d_name), ".jar");
}

/* cb for each jar under JAVA_DIR whose name is a upatch's, in name order. */
static int jars_each(int (*cb)(const char *name, void *ctx), void *ctx)
{
	struct dirent **ents = NULL;
	int n, i, ret = 0;

	n = scandir(JAVA_DIR, &ents, jar_select, alphasort);
	if (n < 0)
		return errno == ENOENT ? 0 : -errno;
	for (i = 0; i < n; i++) {
		size_t len = strlen(ents[i]->d_name) - strlen(".jar");
		char name[UPATCH_NAME_MAX + 1];

		if (!ret && len < sizeof(name)) {
			memcpy(name, ents[i]->d_name, len);
			name[len] = '\0';
			if (upatch_name_valid(name))
				ret = cb(name, ctx);
		}
		libc_free(ents[i]);
	}
	libc_free(ents);
	return ret;
}

struct loaded_walk {
	int	(*cb)(const char *name,
		      const __u8 payload[UPATCH_PAYLOAD_HASH_LEN], void *ctx);
	void	*ctx;
};

static int loaded_one(const char *name, void *ctx)
{
	__u8 payload[UPATCH_PAYLOAD_HASH_LEN];
	struct loaded_walk *w = ctx;

	if (java_agent_payload(name, payload))
		return 0;
	return w->cb(name, payload, w->ctx);
}

int java_agents_each_loaded(int (*cb)(const char *name,
				      const __u8 payload[UPATCH_PAYLOAD_HASH_LEN],
				      void *ctx),
			    void *ctx)
{
	struct loaded_walk w = { .cb = cb, .ctx = ctx };

	return jars_each(loaded_one, &w);
}

struct unbacked_walk {
	int	(*cb)(const char *name, void *ctx);
	void	*ctx;
	int	n;
};

static int unbacked_one(const char *name, void *ctx)
{
	struct unbacked_walk *w = ctx;
	int ret;

	ret = jar_installed(name, java_placeholder, sizeof(java_placeholder));
	if (ret)
		return min(ret, 0);
	if (java_agent_loaded(name))
		return 0;
	w->n++;
	return w->cb ? w->cb(name, w->ctx) : 0;
}

int java_agents_unbacked(int (*cb)(const char *name, void *ctx), void *ctx)
{
	struct unbacked_walk w = { .cb = cb, .ctx = ctx };
	int ret = jars_each(unbacked_one, &w);

	return ret ? ret : w.n;
}

struct java_agents {
	char			**names;
	/*
	 * Whether each jar's archive is a Java load, and its payload then. A
	 * jar is kept without that only while its archive cannot be read.
	 */
	bool			*archived;
	struct java_shield	*shields;
	size_t			n;
	size_t			cap;
};

static void agents_free(struct java_agents *a)
{
	size_t i;

	for (i = 0; i < a->n; i++)
		xstrfree(a->names[i]);
	xfree(a->names, a->cap * sizeof(*a->names));
	xfree(a->archived, a->cap * sizeof(*a->archived));
	xfree(a->shields, a->cap * sizeof(*a->shields));
	a->names = NULL;
	a->archived = NULL;
	a->shields = NULL;
	a->n = 0;
}

/*
 * The jar file kept while its archive is a Java load, or while that cannot
 * be told: a jar retired on a passing error would leave a measured agent
 * missing with nothing measuring its removal. 0 with the first error of a
 * jar in *jar_err, or -ENOMEM when a cannot name the jar.
 */
static int agent_sync_one(struct java_agents *a, const char *file, int *jar_err)
{
	size_t len = strlen(file) - strlen(".jar");
	struct upatch_host_header h;
	char *name;
	int ret;

	name = xstrndup(file, len);
	if (!name)
		return -ENOMEM;
	ret = upatch_name_valid(name) ? archived_java_header(name, &h) : 0;
	if (ret == 1) {
		a->archived[a->n] = true;
		memcpy(a->shields[a->n].payload, h.payload_sha256, UPATCH_PAYLOAD_HASH_LEN);
	}
	if (ret) {
		a->names[a->n++] = name;
	} else {
		ret = java_agent_retire(name);
		xstrfree(name);
	}
	if (ret < 0 && !*jar_err)
		*jar_err = ret;
	return 0;
}

/*
 * The jars under JAVA_DIR brought in line with the archive and named in a,
 * in name order. 0, or -errno when the directory cannot be read or memory
 * runs out; the first error of a jar goes to *jar_err, the rest still done.
 */
static int agents_installed(struct java_agents *a, int *jar_err)
{
	struct dirent **ents = NULL;
	int n, i, ret;

	*a = (struct java_agents){};
	*jar_err = 0;
	n = scandir(JAVA_DIR, &ents, jar_select, alphasort);
	if (n < 0)
		return errno == ENOENT ? 0 : -errno;
	a->cap = (size_t)n + 1;
	a->names = xcalloc(a->cap, sizeof(*a->names));
	a->archived = xcalloc(a->cap, sizeof(*a->archived));
	a->shields = xcalloc(a->cap, sizeof(*a->shields));
	ret = a->names && a->archived && a->shields ? 0 : -ENOMEM;
	for (i = 0; i < n; i++) {
		if (!ret)
			ret = agent_sync_one(a, ents[i]->d_name, jar_err);
		libc_free(ents[i]);
	}
	libc_free(ents);
	if (ret)
		agents_free(a);
	return ret;
}

static bool file_current(const char *path, const char *want, size_t len)
{
	size_t have_len = 0;
	char *have;
	bool same;

	if (read_file(path, len + 1, &have, &have_len))
		return false;
	same = have_len == len && !memcmp(have, want, len);
	xfree(have, have_len + 1);
	return same;
}

int java_index_announce(void)
{
	char line[2 * UPATCH_PAYLOAD_HASH_LEN + 2];
	const size_t len = sizeof(line) - 1;
	int ret;

	ret = index_digest(line);
	if (ret)
		return ret;
	line[len - 1] = '\n';
	line[len] = '\0';
	if (file_current(JAVA_APPLY_PATH, line, len))
		return 0;
	return seal_write_file_mode(JAVA_APPLY_PATH, line, len, 0644);
}

static int java_unasked_set(void)
{
	static const char mark[] = "unasked\n";

	return seal_write_file_mode(JAVA_UNASKED_PATH, mark, sizeof(mark) - 1,
				    0644);
}

bool java_unasked(void)
{
	return !access(JAVA_UNASKED_PATH, F_OK);
}

void java_unasked_clear(void)
{
	unlink(JAVA_UNASKED_PATH);
}

/* User managers read the directory as their user, whoever made it. */
static int env_dir_prepare(void)
{
	if (mkdir(JAVA_ENV_DIR, 0755) && errno != EEXIST)
		return -errno;
	return chmod(JAVA_ENV_DIR, 0755) ? -errno : 0;
}

/* The shields of the index: every Java load archived but the agent's, in name order. */
static size_t index_shields(struct java_agents *a, size_t agent)
{
	size_t i, n = 0;

	for (i = 0; i < a->n; i++) {
		if (i == agent || !a->archived[i])
			continue;
		a->shields[n].name = a->names[i];
		if (n != i)
			memcpy(a->shields[n].payload, a->shields[i].payload,
			       UPATCH_PAYLOAD_HASH_LEN);
		n++;
	}
	return n;
}

static int shields_read_holds(struct java_shield *shields, size_t n)
{
	size_t i;
	int ret;

	for (i = 0; i < n; i++) {
		ret = java_shield_held_at(shields[i].name, shields[i].payload,
					  &shields[i].held_at);
		if (ret)
			return ret;
	}
	return 0;
}

/* The index before the options: a JVM that starts in between applies the index there. */
static int write_index_and_options(struct java_agents *a, size_t agent, bool mark)
{
	char hex[2 * UPATCH_PAYLOAD_HASH_LEN + 1];
	__u8 agent_payload[UPATCH_PAYLOAD_HASH_LEN];
	int len, ret;
	size_t n;
	char *buf;

	buf = xmalloc(JAVA_INDEX_MAX);
	if (!buf)
		return -ENOMEM;
	memcpy(agent_payload, a->shields[agent].payload, sizeof(agent_payload));
	n = index_shields(a, agent);
	ret = shields_read_holds(a->shields, n);
	if (!ret) {
		len = java_index_format(agent_payload, a->shields, n, buf, JAVA_INDEX_MAX);
		ret = min(len, 0);
	}
	if (!ret)
		ret = digest_hex(buf, (size_t)len, hex);
	if (!ret && !file_current(JAVA_INDEX_PATH, buf, (size_t)len)) {
		/* First, so that a command stopped from here on leaves it. */
		if (mark)
			ret = java_unasked_set();
		if (!ret)
			ret = seal_write_file_mode(JAVA_INDEX_PATH, buf, (size_t)len, 0644);
	}
	if (!ret) {
		len = java_tool_options(hex, buf, JAVA_INDEX_MAX);
		ret = min(len, 0);
	}
	if (!ret && !file_current(JAVA_ENV_PATH, buf, (size_t)len)) {
		ret = env_dir_prepare();
		if (!ret)
			ret = seal_write_file_mode(JAVA_ENV_PATH, buf, (size_t)len, 0644);
	}
	xfree(buf, JAVA_INDEX_MAX);
	return ret;
}

static int remove_index_and_options(void)
{
	int ret;

	ret = remove_file(JAVA_ENV_PATH);
	if (!ret)
		ret = remove_file(JAVA_INDEX_PATH);
	if (!ret)
		ret = remove_file(JAVA_UNASKED_PATH);
	return ret ? ret : remove_file(JAVA_APPLY_PATH);
}

/*
 * Every JVM takes out a shield the index stops naming, and all of them once
 * the index is gone. Neither may follow from an archive that cannot be
 * read: the index there stays until it can. Without one the shields known
 * are indexed, as a JVM that starts would otherwise run none.
 */
static int write_options(struct java_agents *a, bool mark)
{
	size_t i, agent = a->n;
	bool unread = false;

	for (i = 0; i < a->n; i++) {
		if (!strcmp(a->names[i], JAVA_AGENT_NAME))
			agent = i;
		if (!a->archived[i])
			unread = true;
	}
	if (agent == a->n)
		return remove_index_and_options();
	if (!a->archived[agent] || (unread && !access(JAVA_INDEX_PATH, F_OK)))
		return 0;
	return write_index_and_options(a, agent, mark);
}

int java_agents_sync(bool mark)
{
	struct java_agents a;
	int ret, jar_err;

	ret = agents_installed(&a, &jar_err);
	if (ret)
		return ret;
	ret = write_options(&a, mark);
	agents_free(&a);
	return jar_err ? jar_err : ret;
}
