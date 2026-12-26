/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The enrollment service the settings name, as the commands call it.
 */

#ifndef SHIRUDO_ENROLL_SERVICE_H
#define SHIRUDO_ENROLL_SERVICE_H

#include <stddef.h>

#include "config.h"
#include "crypto.h"
#include "http.h"
#include "tenant.h"

/*
 * The exit status of an `attest enroll` that a retry repeats:
 * shirudo-enroll.service does not restart on it.
 */
#define ENROLL_EXIT_FINAL	3

/*
 * How an exchange ended short of success. Each is a word the message
 * carries in parentheses, as tpm_error is in attest's.
 */
enum enroll_failure {
	ENROLL_OK,
	ENROLL_AGAIN,		/* the session is gone: start over */
	ENROLL_NOT_READY,
	ENROLL_UNREACHABLE,
	ENROLL_REFUSED,
	ENROLL_PROTOCOL,
};

/*
 * Set who, the command every message starts with, and cfg;
 * enroll_service_open() sets the rest.
 */
struct enroll_service {
	const char		*who;
	const struct config	*cfg;
	struct cert		authority;
	struct tls_ca		ca;
};

/*
 * Read the authority enroll.ca_file names, when it names one: from the
 * config image where one is active, as the image is signed and a path is
 * root's to mount over. 0 or -errno, printed. Close it after a failure
 * too.
 */
int enroll_service_open(struct enroll_service *service) __must_check;
void enroll_service_close(struct enroll_service *service);

/* Print why under the failure's word, and return the failure. */
int enroll_fail(const struct enroll_service *service,
		enum enroll_failure failure, const char *why);
/* The same with a detail after why and a colon. */
int enroll_fail_detail(const struct enroll_service *service,
		       enum enroll_failure failure, const char *why,
		       const char *detail);

/*
 * Post len bytes to path under enroll.url. ENROLL_OK for a 200 and
 * ENROLL_REFUSED for a 403, 409 or 410, each with its body in reply and
 * the refusal left to the caller to print; anything else is printed. The
 * caller frees the reply in every case.
 */
int enroll_service_post(struct enroll_service *service, const char *path,
			const char *body, size_t len, size_t max,
			struct http_reply *reply) __must_check;

/*
 * The token tenant.token_file names, read as enroll.ca_file is, or an
 * empty one when it is unset: whether a key enrolls without one is the
 * service's to decide. -EINVAL for a file that holds none, printed.
 */
int enroll_tenant_read(const struct enroll_service *service,
		       char token[TENANT_TOKEN_SIZE]) __must_check;

#endif /* SHIRUDO_ENROLL_SERVICE_H */
