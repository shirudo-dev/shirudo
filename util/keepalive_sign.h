/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The shirudo.signature of a keepalive: the node key's signature of the
 * body's SHA-256 and of the record's place among the node's keepalives,
 * which a target without a TPM sends where another sends a quote.
 */

#ifndef SHIRUDO_KEEPALIVE_SIGN_H
#define SHIRUDO_KEEPALIVE_SIGN_H

#include <stddef.h>

#include <shirudo/misc.h>
#include <shirudo/types.h>

#include "crypto.h"
#include "node_key.h"

#define KEEPALIVE_SIGN_TAG	"shirudo-node-keepalive/1"

/* The tag with its NUL, the key's ID, the order and the body's SHA-256. */
#define KEEPALIVE_SIGN_MESSAGE_LEN	(sizeof(KEEPALIVE_SIGN_TAG) +	\
					 NODE_KEY_ID_LEN +		\
					 sizeof(__be32) +		\
					 sizeof(__be64) +		\
					 CRYPTO_SHA256_LEN)

/* Holds the longest signature and its terminator. */
#define KEEPALIVE_SIGNATURE_MAX	(sizeof("key=;boot=;seq=;sig=") +	\
				 2 * NODE_KEY_ID_LEN +			\
				 sizeof("4294967295") - 1 +		\
				 sizeof("18446744073709551615") - 1 +	\
				 BASE64_LEN(NODE_KEY_SIGNATURE_LEN))

/*
 * The place of a keepalive among those of one node key: a later one has
 * a higher boot count, or the same and a higher seq.
 */
struct keepalive_order {
	__u32	boot_count;
	__u64	seq;
};

/* The bytes the node key signs, both numbers big-endian. */
void keepalive_sign_message(const __u8 key_id[NODE_KEY_ID_LEN],
			    const struct keepalive_order *order,
			    const __u8 body_sha256[CRYPTO_SHA256_LEN],
			    __u8 message[KEEPALIVE_SIGN_MESSAGE_LEN]);

/*
 * Writes key=<id>;boot=<boot_count>;seq=<seq>;sig=<signature> with its
 * terminator: the ID in hex, the numbers in decimal and the signature in
 * padded base64. -E2BIG when cap does not hold it.
 */
int keepalive_signature_format(const __u8 key_id[NODE_KEY_ID_LEN],
			       const struct keepalive_order *order,
			       const __u8 signature[NODE_KEY_SIGNATURE_LEN],
			       char *out, size_t cap) __must_check;

/*
 * Signs the message of keepalive_sign_message() for the len bytes of the
 * body and writes the signature as keepalive_signature_format() does.
 */
int keepalive_sign(const struct node_key *key,
		   const struct keepalive_order *order, const char *body,
		   size_t len, char *signature, size_t cap) __must_check;

/*
 * Whether signature is the one keepalive_sign() makes for a body of that
 * SHA-256 and that place, by the key whose DER SubjectPublicKeyInfo is
 * public: what node_key_verify() returns, with the key's ID in key_id
 * on 0.
 */
int keepalive_signature_verify(const __u8 public[NODE_KEY_PUBLIC_LEN],
			       const struct keepalive_order *order,
			       const __u8 body_sha256[CRYPTO_SHA256_LEN],
			       const __u8 signature[NODE_KEY_SIGNATURE_LEN],
			       __u8 key_id[NODE_KEY_ID_LEN]) __must_check;

#endif /* SHIRUDO_KEEPALIVE_SIGN_H */
