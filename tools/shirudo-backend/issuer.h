/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The issuer one operator keeps on their own host: an Ed25519 key that
 * signs the tokens the tree service and the upatch service take, and
 * the JWK set of its public half for their key files.
 */

#ifndef SHIRUDO_BACKEND_ISSUER_H
#define SHIRUDO_BACKEND_ISSUER_H

#include <shirudo/compiler.h>
#include <shirudo/types.h>

#include "util/json.h"

struct issuer_key;

/* The first 16 hex digits of the SHA-256 of the public key, and a NUL. */
#define ISSUER_KID_SIZE	17u

/*
 * A new key in the file at path, which nobody but its owner reads and
 * which must not exist. 0, or a negative errno once reported under
 * command.
 */
int issuer_key_create(const char *command, const char *path);

/*
 * The key of the file at path, which issuer_key_free() scrubs and
 * frees. A file anyone but its owner can read or write is refused. 0,
 * or a negative errno once reported under command.
 */
int issuer_key_open(const char *command, const char *path,
		    struct issuer_key **key);
void issuer_key_free(struct issuer_key *key);

/* The longest token a service takes, and the bytes that hold one. */
#define ISSUER_TOKEN_MAX	4096u
#define ISSUER_TOKEN_SIZE	(ISSUER_TOKEN_MAX + 1u)

/* What a token says: who it speaks for, at which service, and when. */
struct issuer_claims {
	const char	*issuer;
	const char	*audience;
	const char	*tenant;
	const char	*operator;
	__u64		issued;		/* seconds since the epoch */
	__u64		expires;
};

/*
 * A token with claims that key signs, a JWT in the compact
 * serialization, into token of ISSUER_TOKEN_SIZE bytes. 0, -E2BIG for
 * claims no token of that size holds, or -EIO.
 */
int issuer_token(const struct issuer_key *key,
		 const struct issuer_claims *claims, char *token) __must_check;

/* The JWK set of the public key, a whole document, into e. */
void issuer_jwks(const struct issuer_key *key, struct json_emit *e);

#endif /* SHIRUDO_BACKEND_ISSUER_H */
