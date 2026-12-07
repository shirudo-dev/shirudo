// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The issuer one operator keeps on their own host: an Ed25519 key that
 * signs the tokens the tree service and the upatch service take, and
 * the JWK set of its public half for their key files.
 */

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

#include <shirudo/misc.h>
#include <shirudo/string.h>

#include "issuer.h"
#include "util/crypto.h"
#include "util/hex.h"
#include "util/io.h"
#include "util/log.h"
#include "util/malloc.h"

#define ED25519_KEY_LEN	32u
/* A PKCS #8 Ed25519 key in PEM is 119 bytes. */
#define KEY_FILE_MAX	4096u

struct issuer_key {
	EVP_PKEY	*pkey;
	__u8		public[ED25519_KEY_LEN];
	char		kid[ISSUER_KID_SIZE];
};

int issuer_key_create(const char *command, const char *path)
{
	EVP_PKEY *pkey;
	int fd, ret = 0;
	BIO *bio;

	fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
	if (fd < 0) {
		ret = -errno;
		pr_err("%s: cannot create the key file %s: %s", command, path,
		       strerror(errno));
		return ret;
	}
	pkey = EVP_PKEY_Q_keygen(NULL, NULL, "ED25519");
	/* Unbuffered, where a FILE would keep the key in memory freed unscrubbed. */
	bio = BIO_new_fd(fd, BIO_NOCLOSE);
	if (!pkey || !bio || fchmod(fd, 0600) ||
	    PEM_write_bio_PrivateKey(bio, pkey, NULL, NULL, 0, NULL,
				     NULL) != 1) {
		pr_err("%s: cannot write an Ed25519 key to %s", command, path);
		ret = -EIO;
	}
	BIO_free(bio);
	EVP_PKEY_free(pkey);
	if (close(fd) && !ret) {
		ret = -errno;
		pr_err("%s: cannot write the key file %s: %s", command, path,
		       strerror(errno));
	}
	if (ret)
		unlink(path);
	return ret;
}

/* The PEM text of the key file at path, for the caller to scrub and free. */
static int key_file_read(const char *command, const char *path, char **pem,
			 size_t *len)
{
	struct stat st;
	int fd, ret;

	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		ret = -errno;
		pr_err("%s: cannot open the key file %s: %s", command, path,
		       strerror(errno));
		return ret;
	}
	if (fstat(fd, &st) || !S_ISREG(st.st_mode) || (st.st_mode & 077)) {
		pr_err("%s: the key file %s is not a file its owner alone reads and writes",
		       command, path);
		close(fd);
		return -EPERM;
	}
	ret = read_fd(fd, "key file", KEY_FILE_MAX, pem, len);
	close(fd);
	if (ret)
		pr_err("%s: cannot read the key file %s: %s", command, path,
		       strerror(-ret));
	return ret;
}

/* The public half and the name of a key that is an Ed25519 key. */
static int key_identify(struct issuer_key *key)
{
	__u8 digest[CRYPTO_SHA256_LEN];
	char hex[2 * CRYPTO_SHA256_LEN + 1];
	size_t len = sizeof(key->public);

	if (!EVP_PKEY_is_a(key->pkey, "ED25519") ||
	    EVP_PKEY_get_raw_public_key(key->pkey, key->public, &len) != 1 ||
	    len != sizeof(key->public))
		return -EINVAL;
	if (sha256_buffer(key->public, sizeof(key->public), digest))
		return -EIO;
	hex_encode(digest, sizeof(digest), hex);
	memcpy(key->kid, hex, sizeof(key->kid) - 1);
	key->kid[sizeof(key->kid) - 1] = '\0';
	return 0;
}

int issuer_key_open(const char *command, const char *path,
		    struct issuer_key **out)
{
	struct issuer_key *key;
	size_t len = 0;
	char *pem;
	BIO *bio;
	int ret;

	*out = NULL;
	ret = key_file_read(command, path, &pem, &len);
	if (ret)
		return ret;
	key = xcalloc(1, sizeof(*key));
	if (!key) {
		xfree(pem, len + 1);
		return -ENOMEM;
	}
	bio = BIO_new_mem_buf(pem, (int)len);
	if (bio)
		key->pkey = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
	BIO_free(bio);
	xfree(pem, len + 1);
	ret = key->pkey ? key_identify(key) : -EINVAL;
	if (ret) {
		pr_err("%s: the key file %s does not hold an Ed25519 private key in PEM",
		       command, path);
		issuer_key_free(key);
		return ret;
	}
	*out = key;
	return 0;
}

void issuer_key_free(struct issuer_key *key)
{
	if (!key)
		return;
	EVP_PKEY_free(key->pkey);
	xfree(key, sizeof(*key));
}

/*
 * The base64url of RFC 4648 without padding, as a JWK and a JWT take
 * it, of the len bytes at data into out of BASE64_SIZE(len) bytes.
 */
static int base64url_encode(const __u8 *data, size_t len, char *out)
{
	size_t i;
	int ret;

	ret = base64_encode(data, len, out, BASE64_SIZE(len));
	if (ret)
		return ret;
	for (i = 0; out[i] && out[i] != '='; i++) {
		if (out[i] == '+')
			out[i] = '-';
		else if (out[i] == '/')
			out[i] = '_';
	}
	out[i] = '\0';
	return 0;
}

void issuer_jwks(const struct issuer_key *key, struct json_emit *e)
{
	char x[BASE64_SIZE(ED25519_KEY_LEN)];

	if (base64url_encode(key->public, sizeof(key->public), x)) {
		e->err = -EIO;
		return;
	}
	json_obj_open(e);
	json_arr_open(e, "keys");
	json_obj_value_open(e);
	json_kv_string(e, "kty", "OKP");
	json_kv_string(e, "crv", "Ed25519");
	json_kv_string(e, "kid", key->kid);
	json_kv_string(e, "x", x);
	json_obj_close(e);
	json_arr_close(e);
	json_obj_close(e);
}
