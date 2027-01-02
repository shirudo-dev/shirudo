// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <string.h>

#include <openssl/evp.h>
#include <openssl/x509.h>

#include <shirudo/string.h>

#include "crypto.h"
#include "keepalive_sign.h"
#include "unit.h"

#define ID_HEX	\
	"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
#define FIELDS	"key=" ID_HEX ";boot=2147483649;seq=7;sig="

static const char body[] = "{\"schema\":\"shirudo.keepalive/1\"}";
static const struct keepalive_order order = {
	.boot_count = 2147483649U,
	.seq = 7,
};

static void key_id(__u8 id[NODE_KEY_ID_LEN])
{
	size_t i;

	for (i = 0; i < NODE_KEY_ID_LEN; i++)
		id[i] = i;
}

static void the_message_is_the_tag_the_key_the_order_and_the_digest(void)
{
	static const __u8 numbers[] = {
		0x80, 0x00, 0x00, 0x01,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07,
	};
	__u8 message[KEEPALIVE_SIGN_MESSAGE_LEN];
	__u8 digest[CRYPTO_SHA256_LEN];
	__u8 id[NODE_KEY_ID_LEN];
	const __u8 *at = message;

	key_id(id);
	memset(digest, 0xd1, sizeof(digest));
	keepalive_sign_message(id, &order, digest, message);
	EXPECT_UEQ(sizeof(message), 101);
	EXPECT_MEMEQ(at, "shirudo-node-keepalive/1", 25);
	at += 25;
	EXPECT_MEMEQ(at, id, sizeof(id));
	at += sizeof(id);
	EXPECT_MEMEQ(at, numbers, sizeof(numbers));
	at += sizeof(numbers);
	EXPECT_MEMEQ(at, digest, sizeof(digest));
}

static void the_signature_names_the_key_and_the_order_before_it(void)
{
	static const __u8 raw[NODE_KEY_SIGNATURE_LEN] = { 0xfb, 0xff };
	char out[KEEPALIVE_SIGNATURE_MAX];
	__u8 id[NODE_KEY_ID_LEN];

	key_id(id);
	ASSERT_EQ(keepalive_signature_format(id, &order, raw, out,
					     sizeof(out)), 0);
	EXPECT_MEMEQ(out, FIELDS "+/8A", strlen(FIELDS "+/8A"));
	EXPECT_UEQ(strlen(out),
		   strlen(FIELDS) + BASE64_LEN(NODE_KEY_SIGNATURE_LEN));
	EXPECT_STREQ(out + strlen(out) - 4, "AA==");
}

static void the_largest_numbers_fill_the_room(void)
{
	static const struct keepalive_order last = {
		.boot_count = UINT32_MAX,
		.seq = UINT64_MAX,
	};
	static const __u8 raw[NODE_KEY_SIGNATURE_LEN];
	char out[KEEPALIVE_SIGNATURE_MAX];
	__u8 id[NODE_KEY_ID_LEN];

	key_id(id);
	ASSERT_EQ(keepalive_signature_format(id, &last, raw, out,
					     sizeof(out)), 0);
	EXPECT_UEQ(strlen(out) + 1, sizeof(out));
	EXPECT_EQ(keepalive_signature_format(id, &last, raw, out,
					     sizeof(out) - 1), -E2BIG);
}

/* The sig field of a signature, as the bytes the node key made. */
static bool signature_bytes(const char *signature,
			    __u8 raw[NODE_KEY_SIGNATURE_LEN])
{
	__u8 decoded[BASE64_LEN(NODE_KEY_SIGNATURE_LEN)];
	const char *sig = strrchr(signature, ';');

	if (!sig || !str_skip_prefix(&sig, ";sig="))
		return false;
	if (strlen(sig) != BASE64_LEN(NODE_KEY_SIGNATURE_LEN) ||
	    EVP_DecodeBlock(decoded, (const __u8 *)sig, strlen(sig)) < 0)
		return false;
	memcpy(raw, decoded, NODE_KEY_SIGNATURE_LEN);
	return true;
}

static bool verifies(const struct node_key *key,
		     const struct keepalive_order *place, const char *text,
		     const char *signature)
{
	__u8 message[KEEPALIVE_SIGN_MESSAGE_LEN];
	__u8 raw[NODE_KEY_SIGNATURE_LEN];
	__u8 digest[CRYPTO_SHA256_LEN];
	const __u8 *der = key->public;
	EVP_MD_CTX *ctx;
	EVP_PKEY *pkey;
	bool ok;

	if (!signature_bytes(signature, raw) ||
	    sha256_buffer(text, strlen(text), digest))
		return false;
	keepalive_sign_message(key->id, place, digest, message);
	pkey = d2i_PUBKEY(NULL, &der, sizeof(key->public));
	ctx = EVP_MD_CTX_new();
	ok = pkey && ctx &&
	     EVP_DigestVerifyInit_ex(ctx, NULL, NULL, NULL, NULL, pkey,
				     NULL) == 1 &&
	     EVP_DigestVerify(ctx, raw, sizeof(raw), message,
			      sizeof(message)) == 1;
	EVP_MD_CTX_free(ctx);
	EVP_PKEY_free(pkey);
	return ok;
}

static void a_signature_holds_for_its_body_and_its_place_alone(void)
{
	struct keepalive_order later = order;
	__u8 seed[NODE_KEY_SEED_LEN] = {};
	char out[KEEPALIVE_SIGNATURE_MAX];
	struct node_key key;

	ASSERT_EQ(node_key_from_seed(seed, &key), 0);
	ASSERT_EQ(keepalive_sign(&key, &order, body, strlen(body), out,
				 sizeof(out)), 0);
	EXPECT_TRUE(verifies(&key, &order, body, out));
	EXPECT_FALSE(verifies(&key, &order, "{}", out));
	later.seq++;
	EXPECT_FALSE(verifies(&key, &later, body, out));
	later = order;
	later.boot_count++;
	EXPECT_FALSE(verifies(&key, &later, body, out));
	node_key_clear(&key);
}

static void a_backend_verifies_what_the_node_signed(void)
{
	__u8 id[NODE_KEY_ID_LEN] = {}, none[NODE_KEY_ID_LEN] = {};
	struct keepalive_order later = order;
	__u8 seed[NODE_KEY_SEED_LEN] = {};
	char out[KEEPALIVE_SIGNATURE_MAX];
	__u8 raw[NODE_KEY_SIGNATURE_LEN];
	__u8 digest[CRYPTO_SHA256_LEN];
	struct node_key key;

	ASSERT_EQ(node_key_from_seed(seed, &key), 0);
	ASSERT_EQ(keepalive_sign(&key, &order, body, strlen(body), out,
				 sizeof(out)), 0);
	ASSERT_TRUE(signature_bytes(out, raw));
	ASSERT_EQ(sha256_buffer(body, strlen(body), digest), 0);

	later.seq++;
	EXPECT_EQ(keepalive_signature_verify(key.public, &later, digest, raw,
					     id), -EKEYREJECTED);
	digest[0] ^= 1;
	EXPECT_EQ(keepalive_signature_verify(key.public, &order, digest, raw,
					     id), -EKEYREJECTED);
	digest[0] ^= 1;
	EXPECT_MEMEQ(id, none, sizeof(id));
	EXPECT_EQ(keepalive_signature_verify(key.public, &order, digest, raw,
					     id), 0);
	EXPECT_MEMEQ(id, key.id, sizeof(id));
	node_key_clear(&key);
}

static const struct unit_case cases[] = {
	UNIT_CASE(the_message_is_the_tag_the_key_the_order_and_the_digest),
	UNIT_CASE(the_signature_names_the_key_and_the_order_before_it),
	UNIT_CASE(the_largest_numbers_fill_the_room),
	UNIT_CASE(a_signature_holds_for_its_body_and_its_place_alone),
	UNIT_CASE(a_backend_verifies_what_the_node_signed),
	{}
};

UNIT_SUITE(keepalive_sign, cases);
