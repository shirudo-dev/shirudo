/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * /etc/shirudo/shirudo.conf reader.
 */

#ifndef SHIRUDO_CONFIG_H
#define SHIRUDO_CONFIG_H

#include <stdbool.h>
#include <stddef.h>

#include <shirudo/compiler.h>
#include <shirudo/misc.h>


#define OWNER_AUTH_MAX	256
#define TPM_TCTI_MAX	256
#define TLS_HOSTS_MAX	1024
#define MAP_EXPORT_PATH_MAX	4096
#define MAP_EXPORT_ENDPOINT_MAX	2048
#define MAP_EXPORT_URI_MAX	2048
#define MAP_EXPORT_LOG_RECORD_MAX_DEFAULT	(1u * 1024u * 1024u)
#define MAP_EXPORT_OTLP_MAX_DEFAULT		(4u * 1024u * 1024u)
#define ENROLL_URL_MAX	2048
#define ENROLL_CA_FILE_MAX	4096
#define ENROLL_PROVIDER_MAX	8
#define TENANT_TOKEN_FILE_MAX	4096
#define JOB_UIDS_MAX	256
#define JOB_DIR_MAX	4096
#define JOB_TIMEOUT_MAX_DEFAULT	600u
#define JOB_OUTPUT_MAX_DEFAULT	(256ull * 1024ull * 1024ull)
#define JOB_MEMORY_MAX_DEFAULT	(1ull << 30)
#define JOB_PIDS_MAX_DEFAULT	256u
#define JOB_PARALLEL_MAX_DEFAULT	4u
#define JOB_PARALLEL_MAX_LIMIT	64u
#define JOB_DIR_DEFAULT	"/var/tmp/shirudo-jobs"
#define JOB_DIR_MAX_DEFAULT	(256ull * 1024ull * 1024ull)

struct config {
	__u64		eventlog_max_bytes;	/* 0 = unlimited */
	/*
	 * Owner-hierarchy auth used to define the NV index on TPMs whose
	 * owner auth is set. Empty (len 0) = empty-password session.
	 */
	char		tpm_owner_auth[OWNER_AUTH_MAX] __sensitive;
	size_t		tpm_owner_auth_len;
	/*
	 * The TCTI of util/tpm.c, empty for /dev/tpmrm0; the environment
	 * overrides it.
	 */
	char		tpm_tcti[TPM_TCTI_MAX];
	/* Exact DNS names that may negotiate classical TLS key exchange. */
	bool		tls_classical_hosts_valid;
	char		tls_classical_hosts[TLS_HOSTS_MAX];
	/* Empty sinks are idle. */
	bool		map_export_valid;
	char		map_export_json_path[MAP_EXPORT_PATH_MAX];
	char		map_export_otel_endpoint[MAP_EXPORT_ENDPOINT_MAX];
	bool		map_export_otel_insecure;
	__u32		map_export_otel_retries;
	char		map_export_s3_uri[MAP_EXPORT_URI_MAX];
	__u32		map_export_log_record_max_bytes;
	__u32		map_export_otlp_max_bytes;
	/* An empty URL leaves self-enrollment off. */
	bool		enroll_valid;
	char		enroll_url[ENROLL_URL_MAX];
	char		enroll_ca_file[ENROLL_CA_FILE_MAX];
	char		enroll_provider[ENROLL_PROVIDER_MAX];
	/* The file of the token the backend's services know the tenant by. */
	bool		tenant_valid;
	char		tenant_token_file[TENANT_TOKEN_FILE_MAX];
	/* The limits of the signed config on the jobs a target runs. */
	bool		job_valid;
	bool		job_enabled;
	bool		job_allow_root;
	/* UIDs and ranges a job may run as: "1000,2000-2999". */
	char		job_uids[JOB_UIDS_MAX];
	__u32		job_timeout_max_s;
	__u64		job_output_max;
	__u64		job_memory_max;
	__u32		job_pids_max;
	__u32		job_parallel_max;
	char		job_dir[JOB_DIR_MAX];
	__u64		job_dir_max;
};

/*
 * Whether list is a job.uids value: UIDs and ranges separated by commas,
 * as 1000,2000-2999, or empty for none.
 */
bool job_uids_valid(const char *list);

/* Whether a job may run as uid under the job settings of cfg. */
bool job_uid_allowed(const struct config *cfg, __u32 uid);

/* A missing file is not an error. */
int config_load(struct config *cfg) __must_check;

/*
 * Scrub a config, which holds the TPM owner's authorization; declare one
 * on the stack with __cleanup(config_clear).
 */
void config_clear(struct config *cfg);

/* Testable path-specific loader; unlike config_load(), no env. */
int config_load_path(struct config *cfg, const char *path) __must_check;
/* The same from an open descriptor, read from its start. */
int config_load_fd(struct config *cfg, int fd, const char *label) __must_check;

#endif /* SHIRUDO_CONFIG_H */
