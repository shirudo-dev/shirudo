/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The node key: the ML-DSA-87 key a target makes for itself and proves
 * to its backend that it is the install that enrolled.
 */

#ifndef SHIRUDO_NODE_KEY_H
#define SHIRUDO_NODE_KEY_H

#include <stddef.h>

#include <shirudo/misc.h>
#include <shirudo/types.h>

#include "paths.h"

#define NODE_KEY_PATH		VAR_LIB "/node.key"
#define NODE_KEY_SEED_LEN	32
#define NODE_KEY_ID_LEN		32
/* The seed in hex and a newline. */
#define NODE_KEY_FILE_LEN	(2 * NODE_KEY_SEED_LEN + 1)
/* The SubjectPublicKeyInfo: 22 bytes of DER around the 2592 of the key. */
#define NODE_KEY_PUBLIC_LEN	2614
#define NODE_KEY_SIGNATURE_LEN	4627

/*
 * id is the SHA-256 of the DER SubjectPublicKeyInfo in public, by which a
 * backend knows the key. Zero-initialize it; node_key_clear() frees it.
 */
struct node_key {
	void	*impl;
	__u8	public[NODE_KEY_PUBLIC_LEN];
	__u8	id[NODE_KEY_ID_LEN];
};

/* The key FIPS 204 derives from seed. */
int node_key_from_seed(const __u8 seed[NODE_KEY_SEED_LEN],
		       struct node_key *key) __must_check;

/*
 * The seed in the len bytes of a key file: 0, or -EINVAL for anything
 * but its 64 hex digits and newline. seed is scrubbed on failure.
 */
int node_key_parse(const char *text, size_t len,
		   __u8 seed[NODE_KEY_SEED_LEN]) __must_check;

/*
 * The key of NODE_KEY_PATH: 0, -ENOENT when the target has made none,
 * -EINVAL when the file holds no key, or why it does not read. A damaged
 * file is never replaced: the backend would take the key made in its
 * place for another node.
 */
int node_key_load(struct node_key *key) __must_check;

/*
 * node_key_load(), or a new key written to NODE_KEY_PATH on -ENOENT. Two
 * commands do not make a key each: a target command holds the config
 * operation lock from image_enter() until it ends.
 */
int node_key_load_or_create(struct node_key *key) __must_check;

/* The signature over the len bytes at data, with an empty context string. */
int node_key_sign(const struct node_key *key, const void *data, size_t len,
		  __u8 signature[NODE_KEY_SIGNATURE_LEN]) __must_check;

/*
 * Whether signature is that of the key whose DER SubjectPublicKeyInfo is
 * public, over the len bytes at data with an empty context string: 0,
 * -EKEYREJECTED when it is not, and -EINVAL when public is not the one
 * encoding of an ML-DSA-87 key.
 */
int node_key_verify(const __u8 public[NODE_KEY_PUBLIC_LEN], const void *data,
		    size_t len,
		    const __u8 signature[NODE_KEY_SIGNATURE_LEN]) __must_check;

void node_key_clear(struct node_key *key);

#endif /* SHIRUDO_NODE_KEY_H */
