// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <string.h>

#include <shirudo/byteorder.h>
#include <shirudo/misc.h>
#include <shirudo/string.h>

#include "crypto.h"
#include "hex.h"
#include "keepalive_sign.h"
#include "node_key.h"

void keepalive_sign_message(const __u8 key_id[NODE_KEY_ID_LEN],
			    const struct keepalive_order *order,
			    const __u8 body_sha256[CRYPTO_SHA256_LEN],
			    __u8 message[KEEPALIVE_SIGN_MESSAGE_LEN])
{
	__u8 *at = message;

	memcpy(at, KEEPALIVE_SIGN_TAG, sizeof(KEEPALIVE_SIGN_TAG));
	at += sizeof(KEEPALIVE_SIGN_TAG);
	memcpy(at, key_id, NODE_KEY_ID_LEN);
	at += NODE_KEY_ID_LEN;
	put_be32(at, order->boot_count);
	at += sizeof(__be32);
	put_be64(at, order->seq);
	at += sizeof(__be64);
	memcpy(at, body_sha256, CRYPTO_SHA256_LEN);
}

noinline_for_stack int
keepalive_signature_format(const __u8 key_id[NODE_KEY_ID_LEN],
			   const struct keepalive_order *order,
			   const __u8 signature[NODE_KEY_SIGNATURE_LEN],
			   char *out, size_t cap)
{
	char sig[BASE64_SIZE(NODE_KEY_SIGNATURE_LEN)];
	char id[2 * NODE_KEY_ID_LEN + 1];
	int ret;

	hex_encode(key_id, NODE_KEY_ID_LEN, id);
	ret = base64_encode(signature, NODE_KEY_SIGNATURE_LEN, sig,
			    sizeof(sig));
	if (!ret)
		ret = strsprintf(out, cap, "key=%s;boot=%u;seq=%llu;sig=%s",
				 id, order->boot_count, order->seq, sig);
	return min(ret, 0);
}

noinline_for_stack int
keepalive_sign(const struct node_key *key,
	       const struct keepalive_order *order, const char *body,
	       size_t len, char *signature, size_t cap)
{
	__u8 message[KEEPALIVE_SIGN_MESSAGE_LEN];
	__u8 raw[NODE_KEY_SIGNATURE_LEN];
	__u8 digest[CRYPTO_SHA256_LEN];
	int ret;

	ret = sha256_buffer(body, len, digest);
	if (ret)
		return ret;
	keepalive_sign_message(key->id, order, digest, message);
	ret = node_key_sign(key, message, sizeof(message), raw);
	if (ret)
		return ret;
	return keepalive_signature_format(key->id, order, raw, signature, cap);
}

int keepalive_signature_verify(const __u8 public[NODE_KEY_PUBLIC_LEN],
			       const struct keepalive_order *order,
			       const __u8 body_sha256[CRYPTO_SHA256_LEN],
			       const __u8 signature[NODE_KEY_SIGNATURE_LEN],
			       __u8 key_id[NODE_KEY_ID_LEN])
{
	__u8 message[KEEPALIVE_SIGN_MESSAGE_LEN];
	__u8 id[NODE_KEY_ID_LEN];
	int ret;

	ret = sha256_buffer(public, NODE_KEY_PUBLIC_LEN, id);
	if (ret)
		return ret;
	keepalive_sign_message(id, order, body_sha256, message);
	ret = node_key_verify(public, message, sizeof(message), signature);
	if (!ret)
		memcpy(key_id, id, sizeof(id));
	return ret;
}
