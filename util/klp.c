// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The livepatch of a klp upatch in the running kernel, through
 * init_module(), /sys/kernel/livepatch and delete_module().
 */

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include <shirudo/misc.h>
#include <shirudo/string.h>

#include "crypto.h"
#include "hex.h"
#include "kernel_build_id.h"
#include "klp.h"
#include "log.h"
#include "malloc.h"
#include "paths.h"
#include "seal.h"

/* What a livepatch transition may take before the caller hears of it. */
#define KLP_TRANSITION_MS	30000
#define KLP_POLL_MS		50
/*
 * What the last user of a module may take to let it go: a BPF link that
 * attaches in it, unpinned, drops its reference from a workqueue.
 */
#define KLP_RELEASE_MS		5000

static bool build_is_running(const struct upatch_klp_view *b,
			     const __u8 *id, size_t id_len)
{
	return b->build_id_len == id_len && !memcmp(b->build_id, id, id_len);
}

static int module_check(struct klp_module *m)
{
	if (kmod_parse(m->buf, m->len, &m->kmod) || !m->kmod.sig ||
	    !m->kmod.livepatch || !kmod_names_agree(&m->kmod) ||
	    !kmod_name_valid(m->kmod.name, m->kmod.name_len) ||
	    kmod_release(&m->kmod, m->release, sizeof(m->release)))
		return -EBADMSG;
	memcpy(m->name, m->kmod.name, m->kmod.name_len);
	m->name[m->kmod.name_len] = '\0';
	return 0;
}

int klp_module_running(const struct upatch *u, struct klp_module *out)
{
	char hex[KERNEL_BUILD_ID_STRING_MAX];
	__u8 id[KERNEL_BUILD_ID_MAX];
	struct upatch_klp_view b;
	size_t id_len;
	int ret;

	memset(out, 0, sizeof(*out));
	ret = kernel_build_id_read(hex);
	if (!ret)
		ret = hex_decode_max(hex, id, sizeof(id), &id_len);
	if (ret)
		return ret;
	for (__u32 i = 0; !upatch_klp_build(u, i, &b); i++) {
		if (!build_is_running(&b, id, id_len))
			continue;
		out->buf = b.module;
		out->len = b.module_len;
		return module_check(out);
	}
	return -ENOENT;
}

int klp_module_signed_by(const struct klp_module *m, const struct cert *certs,
			 size_t n)
{
	for (size_t i = 0; i < n; i++)
		if (!verify_detached(m->buf, m->kmod.elf_len, m->kmod.sig,
				     m->kmod.sig_len, &certs[i]))
			return 0;
	return -EKEYREJECTED;
}

static int patch_path(char *out, size_t size, const char *module,
		      const char *attr)
{
	if (strsprintf(out, size, "%s/%s%s%s", KLP_SYSFS_DIR, module,
		       attr ? "/" : "", attr ?: "") < 0)
		return -ENAMETOOLONG;
	return 0;
}

int klp_patch_present(const char *module)
{
	char path[PATH_MAX];
	struct stat st;
	int ret;

	ret = patch_path(path, sizeof(path), module, NULL);
	if (ret)
		return ret;
	if (!stat(path, &st))
		return 1;
	return errno == ENOENT ? 0 : -errno;
}

/* The one digit a livepatch attribute holds: 0 or 1, or -errno. */
static int patch_attr(const char *module, const char *attr)
{
	char path[PATH_MAX], value[4];
	ssize_t n;
	int fd, ret;

	ret = patch_path(path, sizeof(path), module, attr);
	if (ret)
		return ret;
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -errno;
	n = read(fd, value, sizeof(value));
	ret = n < 0 ? -errno : 0;
	close(fd);
	if (ret)
		return ret;
	if (n < 1 || (value[0] != '0' && value[0] != '1'))
		return -EIO;
	return value[0] - '0';
}

static int patch_disable(const char *module)
{
	char path[PATH_MAX];
	int fd, ret;

	ret = patch_path(path, sizeof(path), module, "enabled");
	if (ret)
		return ret;
	fd = open(path, O_WRONLY | O_CLOEXEC);
	if (fd < 0)
		return -errno;
	ret = write(fd, "0", 1) == 1 ? 0 : -errno;
	close(fd);
	return ret;
}

static void sleep_ms(long ms)
{
	struct timespec ts = { .tv_sec = ms / 1000,
			       .tv_nsec = (ms % 1000) * 1000000L };

	while (nanosleep(&ts, &ts) && errno == EINTR)
		;
}

/*
 * Until no task runs the code the livepatch of module replaces or brings
 * back: 0, also once the livepatch is gone, or -ETIMEDOUT.
 */
static int transition_wait(const char *module)
{
	for (long waited = 0; waited < KLP_TRANSITION_MS;
	     waited += KLP_POLL_MS) {
		int ret = patch_attr(module, "transition");

		if (ret == -ENOENT || ret == 0)
			return 0;
		if (ret < 0)
			return ret;
		sleep_ms(KLP_POLL_MS);
	}
	return -ETIMEDOUT;
}

static int delete_module(const char *module)
{
	return syscall(SYS_delete_module, module, O_NONBLOCK) ? -errno : 0;
}

int klp_module_remove(const char *module)
{
	int ret = delete_module(module);

	for (long waited = 0; ret == -EWOULDBLOCK && waited < KLP_RELEASE_MS;
	     waited += KLP_POLL_MS) {
		sleep_ms(KLP_POLL_MS);
		ret = delete_module(module);
	}
	if (ret == -ENOENT)
		return 0;
	return ret == -EWOULDBLOCK ? -EBUSY : ret;
}

int klp_patch_remove(const char *module)
{
	int ret = patch_disable(module);

	/* EINVAL: the livepatch is disabled already, and on its way out. */
	if (ret == -ENOENT)
		return klp_module_remove(module);
	if (ret && ret != -EINVAL)
		return ret;
	ret = transition_wait(module);
	return ret ? ret : klp_module_remove(module);
}

int klp_patch_load(const struct klp_module *m)
{
	int ret;

	if (syscall(SYS_init_module, m->buf, m->len, ""))
		return -errno;
	ret = patch_attr(m->name, "replace");
	if (ret != 1) {
		pr_err("klp: %s does not replace the livepatches loaded before it; taken out again",
		       m->name);
		ret = klp_patch_remove(m->name);
		if (ret)
			pr_err("klp: cannot take %s out: %s", m->name,
			       strerror(-ret));
		return -EOPNOTSUPP;
	}
	return transition_wait(m->name);
}

/*
 * 1 with *u open when the archive of name is a klp load; 0 when there is
 * none, or one that is foreign, malformed or of another kind, as boot
 * restore takes it; -errno when that cannot be told.
 */
static int archived_klp(const char *name, struct upatch *u)
{
	char path[PATH_MAX];
	int fd, ret;

	if (strsprintf(path, sizeof(path), "%s/%s.upatch", UPATCHES_DIR,
		       name) < 0)
		return -ENAMETOOLONG;
	fd = seal_open_read(path);
	if (fd == -ENOENT || fd == -EPERM)
		return 0;
	if (fd < 0)
		return fd;
	ret = upatch_open_fd(fd, u);
	close(fd);
	if (ret == -EINVAL || ret == -EFBIG)
		return 0;
	if (ret)
		return ret;
	if (u->hdr.type == UPATCH_TYPE_KLP && !upatch_is_unload(u))
		return 1;
	upatch_close(u);
	return 0;
}

int klp_upatch_module(const char *name, char module[KMOD_NAME_MAX + 1])
{
	struct klp_module m;
	struct upatch u;
	int ret;

	ret = archived_klp(name, &u);
	if (ret <= 0)
		return ret ? ret : -ENOENT;
	ret = klp_module_running(&u, &m);
	if (!ret)
		memcpy(module, m.name, sizeof(m.name));
	upatch_close(&u);
	return ret;
}

int klp_upatch_payload(const char *name,
		       __u8 payload[UPATCH_PAYLOAD_HASH_LEN])
{
	struct klp_module m;
	struct upatch u;
	int ret;

	ret = archived_klp(name, &u);
	if (ret <= 0)
		return ret ? ret : -ENOENT;
	ret = klp_module_running(&u, &m);
	if (ret == -ENOENT)
		ret = KLP_DORMANT;
	else if (!ret)
		ret = klp_patch_present(m.name) == 1 ? 0 : -ESTALE;
	if (ret >= 0)
		memcpy(payload, u.hdr.payload_sha256, UPATCH_PAYLOAD_HASH_LEN);
	upatch_close(&u);
	return ret;
}

int klp_each_loaded(int (*cb)(const char *name,
			      const __u8 payload[UPATCH_PAYLOAD_HASH_LEN],
			      void *ctx),
		    void *ctx)
{
	__u8 payload[UPATCH_PAYLOAD_HASH_LEN];
	char name[UPATCH_NAME_MAX + 1];
	struct dirent **names = NULL;
	int n, ret = 0;

	n = scandir(UPATCHES_DIR, &names, upatch_select, alphasort);
	if (n < 0)
		return errno == ENOENT ? 0 : -errno;
	for (int i = 0; i < n; i++) {
		size_t len = strlen(names[i]->d_name) - strlen(".upatch");

		if (!ret && len < sizeof(name)) {
			memcpy(name, names[i]->d_name, len);
			name[len] = '\0';
			if (upatch_name_valid(name) &&
			    !klp_upatch_payload(name, payload))
				ret = cb(name, payload, ctx);
		}
		libc_free(names[i]);
	}
	libc_free(names);
	return ret;
}

int klp_upatch_retire(const char *name)
{
	char module[KMOD_NAME_MAX + 1];
	int ret = klp_upatch_module(name, module);

	if (ret == -ENOENT)
		return 0;
	return ret ? ret : klp_patch_remove(module);
}

struct klp_backed {
	char	modules[16][KMOD_NAME_MAX + 1];
	size_t	n;
};

static int backed_one(const char *name,
		      const __u8 payload[UPATCH_PAYLOAD_HASH_LEN], void *ctx)
{
	struct klp_backed *b = ctx;

	if (b->n < ARRAY_SIZE(b->modules) &&
	    !klp_upatch_module(name, b->modules[b->n]))
		b->n++;
	return 0;
}

static bool backed(const struct klp_backed *b, const char *module)
{
	for (size_t i = 0; i < b->n; i++)
		if (!strcmp(b->modules[i], module))
			return true;
	return false;
}

int klp_unbacked(int (*cb)(const char *module, void *ctx), void *ctx)
{
	struct klp_backed b = {};
	struct dirent *e;
	int n = 0, ret;
	DIR *d;

	ret = klp_each_loaded(backed_one, &b);
	if (ret)
		return ret;
	d = opendir(KLP_SYSFS_DIR);
	if (!d)
		return errno == ENOENT ? 0 : -errno;
	while ((e = readdir(d))) {
		if (e->d_name[0] == '.' || backed(&b, e->d_name))
			continue;
		n++;
		ret = cb ? cb(e->d_name, ctx) : 0;
		if (ret)
			break;
	}
	closedir(d);
	return ret ? ret : n;
}
