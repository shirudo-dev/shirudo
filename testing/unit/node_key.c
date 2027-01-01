// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <openssl/evp.h>
#include <openssl/x509.h>

#include <shirudo/string.h>

#include "hex.h"
#include "node_key.h"
#include "node_key_test.h"
#include "unit.h"

#define SEED_HEX	\
	"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
/* What openssl pkey -pubout -outform DER | sha256sum gives for that seed. */
#define SEED_ID	\
	"07e57c4f14dbad1267f621ec3777b4e2e6c4fbc4c22fbb87510ff8e0b3c6a642"

static const __u8 message[] = "a nonce of the service";

/* What the node key file holds. */
static const char *key_file;

int __wrap_seal_open_sealed(const char *path)
{
	size_t len = strlen(key_file);
	FILE *f = tmpfile();
	int fd;

	EXPECT_STREQ(path, NODE_KEY_PATH);
	if (!f)
		return -errno;
	fd = fwrite(key_file, 1, len, f) == len && !fflush(f) ?
	     dup(fileno(f)) : -EIO;
	fclose(f);
	return fd;
}

/* The label is a path whose owners read_fd() checks. */
int __wrap_read_fd(int fd, const char *label, size_t max, void *out,
		   size_t *len)
{
	EXPECT_STREQ(label, NODE_KEY_PATH);
	return __real_read_fd(fd, "node key", max, out, len);
}

static void a_key_file_is_64_hex_digits_and_a_newline(void)
{
	static const __u8 zero[NODE_KEY_SEED_LEN];
	__u8 seed[NODE_KEY_SEED_LEN];

	ASSERT_EQ(node_key_parse(SEED_HEX "\n", NODE_KEY_FILE_LEN, seed), 0);
	EXPECT_EQ(seed[31], 0x1f);
	EXPECT_EQ(node_key_parse(SEED_HEX, NODE_KEY_FILE_LEN - 1, seed),
		  -EINVAL);
	EXPECT_EQ(memneq_explicit(seed, zero, sizeof(seed)), 0);
	EXPECT_EQ(node_key_parse(SEED_HEX "\n\n", NODE_KEY_FILE_LEN + 1, seed),
		  -EINVAL);
	EXPECT_EQ(node_key_parse("x" SEED_HEX, NODE_KEY_FILE_LEN, seed),
		  -EINVAL);
	EXPECT_EQ(node_key_parse("", 0, seed), -EINVAL);
}

static void a_file_of_any_wrong_length_holds_no_key(void)
{
	struct node_key key;

	key_file = SEED_HEX "\n";
	ASSERT_EQ(node_key_load(&key), 0);
	node_key_clear(&key);
	key_file = SEED_HEX "\n\n";
	EXPECT_EQ(node_key_load(&key), -EINVAL);
	key_file = SEED_HEX;
	EXPECT_EQ(node_key_load(&key), -EINVAL);
	key_file = "";
	EXPECT_EQ(node_key_load(&key), -EINVAL);
}

static void a_seed_gives_one_key_named_by_its_public_half(void)
{
	char id[2 * NODE_KEY_ID_LEN + 1];
	__u8 seed[NODE_KEY_SEED_LEN];
	struct node_key key, again;

	ASSERT_EQ(node_key_parse(SEED_HEX "\n", NODE_KEY_FILE_LEN, seed), 0);
	ASSERT_EQ(node_key_from_seed(seed, &key), 0);
	hex_encode(key.id, sizeof(key.id), id);
	EXPECT_STREQ(id, SEED_ID);
	ASSERT_EQ(node_key_from_seed(seed, &again), 0);
	EXPECT_EQ(memcmp(key.id, again.id, sizeof(key.id)), 0);
	node_key_clear(&again);
	seed[0] ^= 1;
	ASSERT_EQ(node_key_from_seed(seed, &again), 0);
	EXPECT_TRUE(memcmp(key.id, again.id, sizeof(key.id)));
	node_key_clear(&again);
	node_key_clear(&key);
}

static bool verifies(const struct node_key *key, const void *data, size_t len,
		     const __u8 signature[NODE_KEY_SIGNATURE_LEN])
{
	const __u8 *der = key->public;
	EVP_PKEY *pkey = d2i_PUBKEY(NULL, &der, sizeof(key->public));
	EVP_MD_CTX *ctx = EVP_MD_CTX_new();
	bool ok;

	ok = pkey && ctx &&
	     EVP_DigestVerifyInit_ex(ctx, NULL, NULL, NULL, NULL, pkey,
				     NULL) == 1 &&
	     EVP_DigestVerify(ctx, signature, NODE_KEY_SIGNATURE_LEN, data,
			      len) == 1;
	EVP_MD_CTX_free(ctx);
	EVP_PKEY_free(pkey);
	return ok;
}

static void a_signature_verifies_under_the_public_half_alone(void)
{
	__u8 signature[NODE_KEY_SIGNATURE_LEN];
	__u8 seed[NODE_KEY_SEED_LEN] = {};
	struct node_key key, other;

	ASSERT_EQ(node_key_from_seed(seed, &key), 0);
	seed[0] = 1;
	ASSERT_EQ(node_key_from_seed(seed, &other), 0);
	ASSERT_EQ(node_key_sign(&key, message, sizeof(message), signature), 0);
	EXPECT_TRUE(verifies(&key, message, sizeof(message), signature));
	EXPECT_FALSE(verifies(&key, message, sizeof(message) - 1, signature));
	EXPECT_FALSE(verifies(&other, message, sizeof(message), signature));
	node_key_clear(&other);
	node_key_clear(&key);
}

static void verify_takes_the_key_and_its_signature_alone(void)
{
	__u8 signature[NODE_KEY_SIGNATURE_LEN];
	__u8 seed[NODE_KEY_SEED_LEN] = {};
	__u8 public[NODE_KEY_PUBLIC_LEN];
	struct node_key key, other;

	ASSERT_EQ(node_key_from_seed(seed, &key), 0);
	seed[0] = 1;
	ASSERT_EQ(node_key_from_seed(seed, &other), 0);
	ASSERT_EQ(node_key_sign(&key, message, sizeof(message), signature), 0);
	EXPECT_EQ(node_key_verify(key.public, message, sizeof(message),
				  signature), 0);
	EXPECT_EQ(node_key_verify(key.public, message, sizeof(message) - 1,
				  signature), -EKEYREJECTED);
	EXPECT_EQ(node_key_verify(other.public, message, sizeof(message),
				  signature), -EKEYREJECTED);
	signature[NODE_KEY_SIGNATURE_LEN - 1] ^= 1;
	EXPECT_EQ(node_key_verify(key.public, message, sizeof(message),
				  signature), -EKEYREJECTED);
	signature[NODE_KEY_SIGNATURE_LEN - 1] ^= 1;

	/* The length of the SubjectPublicKeyInfo, then its algorithm. */
	memcpy(public, key.public, sizeof(public));
	public[3] ^= 1;
	EXPECT_EQ(node_key_verify(public, message, sizeof(message),
				  signature), -EINVAL);
	memcpy(public, key.public, sizeof(public));
	public[16] ^= 1;
	EXPECT_EQ(node_key_verify(public, message, sizeof(message),
				  signature), -EINVAL);
	memset(public, 0, sizeof(public));
	EXPECT_EQ(node_key_verify(public, message, sizeof(message),
				  signature), -EINVAL);
	node_key_clear(&other);
	node_key_clear(&key);
}

static const struct unit_case cases[] = {
	UNIT_CASE(a_key_file_is_64_hex_digits_and_a_newline),
	UNIT_CASE(a_file_of_any_wrong_length_holds_no_key),
	UNIT_CASE(a_seed_gives_one_key_named_by_its_public_half),
	UNIT_CASE(a_signature_verifies_under_the_public_half_alone),
	UNIT_CASE(verify_takes_the_key_and_its_signature_alone),
	{}
};

UNIT_SUITE(node_key, cases);
