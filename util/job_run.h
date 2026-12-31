/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Runs one job as a UID in a cgroup of its own and a temporary directory,
 * with a time limit, and removes both when it ends.
 */

#ifndef SHIRUDO_UTIL_JOB_RUN_H
#define SHIRUDO_UTIL_JOB_RUN_H

#include <shirudo/misc.h>
#include <shirudo/types.h>

enum job_stream {
	JOB_STDOUT,
	JOB_STDERR,
};

enum job_end {
	JOB_EXITED,
	JOB_SIGNALED,
	JOB_TIMEOUT,
};

struct job_run_spec {
	const char	*name;
	/* The program that runs the script, given the script's descriptor as argument. */
	const char	*host;
	int		script_fd;
	__u32		uid;
	__u32		gid;
	__u32		timeout_s;
	__u64		output_max;
	__u64		memory_max;
	__u32		pids_max;
	/* The directory the job's working directory is made in. */
	const char	*dir;
	/*
	 * Called with each piece of the output that is kept, in the order it
	 * was read; a non-zero return is logged and the run goes on.
	 */
	int		(*output)(void *ctx, enum job_stream stream,
				  const char *buf, size_t len);
	void		*ctx;
};

struct job_run_result {
	enum job_end	end;
	int		code;		/* exit status, or the signal */
	__u64		kept;		/* bytes of output delivered */
	__u64		dropped;	/* bytes past output_max */
};

/*
 * Make the runner's own cgroup a parent of the jobs: the runner moves
 * into a leaf of it and the memory and pids controllers are enabled for
 * the jobs. Once, before the first job_run(). 0 or -errno.
 */
__must_check int job_cgroup_init(void);

#define JOB_LIMIT_MEMORY	(1u << 0)
#define JOB_LIMIT_PIDS		(1u << 1)

/*
 * The limits a job's cgroup can enforce, after job_cgroup_init(): a
 * kernel without the memory or the pids controller leaves its bit out.
 * The kill of a job and its processes does not depend on either.
 */
__u32 job_cgroup_limits(void);

/*
 * Run the job and wait for it and every process in its cgroup. 0 with the
 * result in *res, or -errno when the job could not be started, with
 * nothing left behind.
 */
int job_run(const struct job_run_spec *spec,
	    struct job_run_result *res) __must_check;

#endif /* SHIRUDO_UTIL_JOB_RUN_H */
