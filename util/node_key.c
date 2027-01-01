// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The node key: made, kept and used on the target. It never signs a
 * upatch: util/sign.c does, on the operator, with the operator's key.
 */

#include <errno.h>
#include <string.h>
#include <sys/random.h>
#include <unistd.h>

#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/x509.h>

#include <shirudo/string.h>

#include "crypto.h"
#include "hex.h"
#include "io.h"
#include "malloc.h"
#include "node_key.h"
#include "seal.h"

#define NODE_KEY_ALGORITHM	"ML-DSA-87"

static EVP_PKEY *pkey_from_seed(const __u8 seed[NODE_KEY_SEED_LEN])
{
	OSSL_PARAM params[] = {
		OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_DSA_SEED,
						  (void *)seed,
						  NODE_KEY_SEED_LEN),
		OSSL_PARAM_construct_end(),
	};
	EVP_PKEY_CTX *ctx;
	EVP_PKEY *pkey = NULL;

	ctx = EVP_PKEY_CTX_new_from_name(NULL, NODE_KEY_ALGORITHM, NULL);
	if (!ctx)
		return NULL;
	if (EVP_PKEY_fromdata_init(ctx) != 1 ||
	    EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_KEYPAIR, params) != 1)
		pkey = NULL;
	EVP_PKEY_CTX_free(ctx);
	return pkey;
}

static int public_from_pkey(const EVP_PKEY *pkey, struct node_key *key)
{
	__u8 *end = key->public;

	if (i2d_PUBKEY(pkey, NULL) != NODE_KEY_PUBLIC_LEN ||
	    i2d_PUBKEY(pkey, &end) != NODE_KEY_PUBLIC_LEN)
		return -EIO;
	return sha256_buffer(key->public, sizeof(key->public), key->id);
}

int node_key_from_seed(const __u8 seed[NODE_KEY_SEED_LEN],
		       struct node_key *key)
{
	int ret;

	*key = (struct node_key){ .impl = pkey_from_seed(seed) };
	if (!key->impl) {
		openssl_complain("node key");
		return -EIO;
	}
	ret = public_from_pkey(key->impl, key);
	if (ret)
		node_key_clear(key);
	return ret;
}

int node_key_parse(const char *text, size_t len,
		   __u8 seed[NODE_KEY_SEED_LEN])
{
	char hex[2 * NODE_KEY_SEED_LEN + 1] __sensitive;
	int ret = -EINVAL;

	if (len == NODE_KEY_FILE_LEN && text[len - 1] == '\n' &&
	    !span_to_str(hex, sizeof(hex), text, len - 1) &&
	    !hex_decode(hex, seed, NODE_KEY_SEED_LEN))
		ret = 0;
	if (ret)
		memzero_explicit(seed, NODE_KEY_SEED_LEN);
	memzero_explicit(hex, sizeof(hex));
	return ret;
}

int node_key_load(struct node_key *key)
{
	__u8 seed[NODE_KEY_SEED_LEN] __sensitive;
	size_t len;
	char *text;
	int fd, ret;

	*key = (struct node_key){};
	fd = seal_open_sealed(NODE_KEY_PATH);
	if (fd < 0)
		return fd;
	ret = read_fd(fd, NODE_KEY_PATH, NODE_KEY_FILE_LEN, &text, &len);
	close(fd);
	if (ret)
		return ret == -EFBIG ? -EINVAL : ret;
	ret = node_key_parse(text, len, seed);
	xfree(text, len + 1);
	if (!ret)
		ret = node_key_from_seed(seed, key);
	memzero_explicit(seed, sizeof(seed));
	return ret;
}

static int node_key_store(const __u8 seed[NODE_KEY_SEED_LEN])
{
	char text[NODE_KEY_FILE_LEN + 1] __sensitive;
	int ret;

	hex_encode(seed, NODE_KEY_SEED_LEN, text);
	text[NODE_KEY_FILE_LEN - 1] = '\n';
	ret = seal_write_file_mode(NODE_KEY_PATH, text, NODE_KEY_FILE_LEN,
				   0600);
	memzero_explicit(text, sizeof(text));
	return ret;
}

int node_key_load_or_create(struct node_key *key)
{
	__u8 seed[NODE_KEY_SEED_LEN] __sensitive;
	int ret;

	ret = node_key_load(key);
	if (ret != -ENOENT)
		return ret;
	if (getrandom(seed, sizeof(seed), 0) != sizeof(seed))
		return -EIO;
	ret = node_key_from_seed(seed, key);
	if (!ret)
		ret = node_key_store(seed);
	memzero_explicit(seed, sizeof(seed));
	if (ret)
		node_key_clear(key);
	return ret;
}

int node_key_sign(const struct node_key *key, const void *data, size_t len,
		  __u8 signature[NODE_KEY_SIGNATURE_LEN])
{
	size_t signature_len = NODE_KEY_SIGNATURE_LEN;
	EVP_MD_CTX *ctx;
	int ret = 0;

	ctx = EVP_MD_CTX_new();
	if (!ctx)
		return -ENOMEM;
	if (EVP_DigestSignInit_ex(ctx, NULL, NULL, NULL, NULL, key->impl,
				  NULL) != 1 ||
	    EVP_DigestSign(ctx, signature, &signature_len, data, len) != 1 ||
	    signature_len != NODE_KEY_SIGNATURE_LEN) {
		openssl_complain("node key signature");
		ret = -EIO;
	}
	EVP_MD_CTX_free(ctx);
	return ret;
}

/*
 * A key has one ID only while one encoding of it is taken, so the bytes
 * must be what the key encodes to.
 */
static EVP_PKEY *pkey_from_public(const __u8 public[NODE_KEY_PUBLIC_LEN])
{
	__u8 again[NODE_KEY_PUBLIC_LEN], *end = again;
	const __u8 *at = public;
	EVP_PKEY *pkey;

	pkey = d2i_PUBKEY(NULL, &at, NODE_KEY_PUBLIC_LEN);
	if (!pkey)
		return NULL;
	if (at == public + NODE_KEY_PUBLIC_LEN &&
	    EVP_PKEY_is_a(pkey, NODE_KEY_ALGORITHM) == 1 &&
	    i2d_PUBKEY(pkey, NULL) == NODE_KEY_PUBLIC_LEN &&
	    i2d_PUBKEY(pkey, &end) == NODE_KEY_PUBLIC_LEN &&
	    !memcmp(again, public, NODE_KEY_PUBLIC_LEN))
		return pkey;
	EVP_PKEY_free(pkey);
	return NULL;
}

int node_key_verify(const __u8 public[NODE_KEY_PUBLIC_LEN], const void *data,
		    size_t len, const __u8 signature[NODE_KEY_SIGNATURE_LEN])
{
	EVP_PKEY *pkey = pkey_from_public(public);
	EVP_MD_CTX *ctx;
	int ret = 0;

	if (!pkey) {
		ERR_clear_error();
		return -EINVAL;
	}
	ctx = EVP_MD_CTX_new();
	if (!ctx) {
		ret = -ENOMEM;
	} else if (EVP_DigestVerifyInit_ex(ctx, NULL, NULL, NULL, NULL, pkey,
					   NULL) != 1) {
		openssl_complain("node key verification");
		ret = -EIO;
	} else if (EVP_DigestVerify(ctx, signature, NODE_KEY_SIGNATURE_LEN,
				    data, len) != 1) {
		ERR_clear_error();
		ret = -EKEYREJECTED;
	}
	EVP_MD_CTX_free(ctx);
	EVP_PKEY_free(pkey);
	return ret;
}

void node_key_clear(struct node_key *key)
{
	EVP_PKEY_free(key->impl);
	*key = (struct node_key){};
}
