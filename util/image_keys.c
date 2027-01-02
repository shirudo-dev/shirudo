// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <shirudo/misc.h>
#include <shirudo/string.h>

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "hex.h"
#include "image_keys.h"
#include "image_config.h"
#include "keyring.h"
#include "keys.h"
#include "log.h"
#include "malloc.h"
#include "paths.h"

typedef int (*revoke_fn)(const __u8 *der, size_t size, bool boot);

/* The fingerprint that a record's file name, "<64 lowercase hex>.der", spells. */
static int record_name_parse(const char *file, __u8 fingerprint[32])
{
	char hex[65];

	if (strlen(file) != 68 || strcmp(file + 64, ".der") ||
	    !hex_is_lower(file, 64))
		return -EINVAL;
	memcpy(hex, file, 64);
	hex[64] = '\0';
	return hex_decode(hex, fingerprint, 32);
}

/* The certificate in the record, a regular file on the image itself. */
static int record_read(int dir_fd, const char *file, const struct stat *root,
		       __u8 **der, size_t *size)
{
	struct stat st;
	int fd, ret;

	fd = openat(dir_fd, file, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
	if (fd < 0)
		return -errno;
	ret = fstat(fd, &st) ? -errno : 0;
	if (!ret && (!S_ISREG(st.st_mode) || st.st_dev != root->st_dev ||
		     st.st_size <= 0 || st.st_size > KEYS_DER_MAX))
		ret = -EINVAL;
	if (!ret)
		ret = keys_read_der_fd(fd, der, size);
	close(fd);
	return ret;
}

/* One record checked, and its certificate handed to @revoke when given. */
static int revocation_record(int dir_fd, const char *file, const struct stat *root,
			     revoke_fn revoke, bool boot)
{
	__u8 digest[32], fingerprint[32], expected[32];
	__u8 *der = NULL;
	size_t size = 0;
	int ret;

	ret = record_name_parse(file, expected);
	if (ret)
		return ret;
	ret = record_read(dir_fd, file, root, &der, &size);
	if (!ret)
		ret = keys_digest_der(der, size, digest, fingerprint);
	if (!ret && memcmp(expected, fingerprint, sizeof(expected)))
		ret = -EKEYREJECTED;
	if (!ret && revoke)
		ret = revoke(der, size, boot);
	xfree(der, size);
	return ret;
}

/* Every record of the directory, up to the first that fails. */
static int revocation_records(DIR *dir, int dir_fd, const struct stat *root,
			      revoke_fn revoke, bool boot, size_t *records)
{
	struct dirent *entry;
	int ret;

	for (;;) {
		errno = 0;
		entry = readdir(dir);
		if (!entry)
			return -errno;
		if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, ".."))
			continue;
		ret = revocation_record(dir_fd, entry->d_name, root, revoke, boot);
		if (ret)
			return ret;
		(*records)++;
	}
}

/*
 * java-agent goes in a pass of its own, after what every revoked key
 * signed: the running JVMs are told of a shield's purge only while the
 * agent is loaded, whichever key signed it. They are asked once, after
 * every key left the keyring, so that no key waits for their answers,
 * and java-agent goes whatever failed before it: a JVM that starts
 * must not load the agent of a revoked key.
 */
static int revocations(int root_fd, bool apply, bool boot, size_t *records)
{
	size_t again = 0;
	struct stat root;
	int keys_fd, dir_fd, err, ret = 0;
	DIR *dir;

	if (fstat(root_fd, &root))
		return -errno;
	keys_fd = openat(root_fd, "keys",
			 O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
	if (keys_fd < 0)
		return errno == ENOENT ? 0 : -errno;
	dir_fd = openat(keys_fd, "revoked",
			O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
	err = dir_fd < 0 ? errno : 0;
	close(keys_fd);
	if (dir_fd < 0)
		return err == ENOENT ? 0 : -err;
	dir = fdopendir(dir_fd);
	if (!dir) {
		ret = -errno;
		close(dir_fd);
		return ret;
	}
	if (apply)
		keys_revoke_defer();
	ret = revocation_records(dir, dir_fd, &root,
				 apply ? keys_revoke_image : NULL, boot, records);
	if (apply) {
		keys_revoke_ask(boot);
		rewinddir(dir);
		err = revocation_records(dir, dir_fd, &root, keys_revoke_agent,
					 boot, &again);
		if (!ret)
			ret = err;
	}
	closedir(dir);
	return ret;
}

int keys_validate_image_set(const char *primary, int root_fd,
			    struct trusted_set *set)
{
	size_t records = 0;
	int ret;

	ret = image_config_validate(root_fd);
	if (ret) {
		pr_err("image trust set: validate config image: %s",
		       strerror(-ret));
		return ret;
	}
	ret = revocations(root_fd, false, false, &records);
	if (ret) {
		pr_err("image trust set: validate revocations: %s",
		       strerror(-ret));
		return ret;
	}
	ret = keys_load_image_root(primary, root_fd, true, set);
	if (ret) {
		pr_err("image trust set: load certificates: %s",
		       strerror(-ret));
		return ret;
	}
	if (!set->n || set->n_unvouched) {
		pr_err("image trust set: reject set with %zu certificates and %zu unvouched",
		       set->n, set->n_unvouched);
		return -EKEYREJECTED;
	}
	return 0;
}

int keys_check_image_set(const struct trusted_set *set)
{
	key_serial_t keyring;
	size_t i;
	int ret;

	keyring = keyring_bpf_serial();
	if (keyring < 0)
		return keyring;
	for (i = 0; i < set->n; i++) {
		const __u8 *der = NULL;
		size_t size = 0;

		ret = keys_cert_der(&set->certs[i], &der, &size);
		if (ret)
			return ret;
		ret = keyring_holds_cert(keyring, der, size);
		if (ret != 1)
			return ret < 0 ? ret : -ENOKEY;
	}
	return 0;
}

int keys_validate_image(int root_fd)
{
	struct trusted_set set;
	int ret;

	ret = keys_validate_image_set(RUNTIME_CERT_PATH,
				      root_fd, &set);
	return ret ? ret : keys_check_image_set(&set);
}

int keys_check_image_purge(int root_fd)
{
	size_t records = 0;
	int ret;

	ret = revocations(root_fd, false, false, &records);
	if (ret || !records)
		return ret;
	return keys_revoke_check();
}

int keys_apply_image(int root_fd, bool boot)
{
	size_t records = 0;
	int ret;

	ret = keys_validate_image(root_fd);
	if (!ret && !boot)
		ret = keys_check_image_purge(root_fd);
	return ret ? ret : revocations(root_fd, true, boot, &records);
}
