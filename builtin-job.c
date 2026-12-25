// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * `shirudo job`: run the loaded job upatches that are due, once, as the
 * limits of the signed config allow, and report their output and result
 * over OTLP; list them with their last result.
 */

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#include <shirudo/string.h>

#include "builtin.h"
#include "util/config.h"
#include "util/hex.h"
#include "util/help.h"
#include "util/io.h"
#include "util/job.h"
#include "util/job_run.h"
#include "util/log.h"
#include "util/malloc.h"
#include "util/options.h"
#include "util/paths.h"
#include "util/seal.h"
#include "util/tenant.h"
#include "util/upatch.h"
#include "util/upatch_maps_otel.h"
#include "util/upatch_verify.h"

#define JOB_HOST_PATH		"/usr/libexec/shirudo/shirudo-job-host"
#define JOB_STATE_DIR		VAR_LIB "/jobs"
#define JOB_STATE_MAX		512
#define JOB_OTEL_SCOPE		"shirudo.job"
#define JOB_OTEL_OUTPUT		"shirudo.job.output"
#define JOB_OTEL_RESULT		"shirudo.job.result"
#define OTEL_SEVERITY_INFO	9
#define OTEL_SEVERITY_WARN	13
#define OTEL_SEVERITY_ERROR	17
#define JOB_SANITIZED		"?"

static const struct help_item job_subcmds[] = {
	{ "run", "run the jobs that are due, report them, and exit" },
	{ "list", "list the loaded jobs with their last result" },
};

static const struct help_section job_help_sections[] = {
	HELP_ITEMS("subcommands:", job_subcmds),
};

static const struct help job_help = {
	.usage   = "shirudo job run\n"
		   "       shirudo job list",
	.summary = "Run the job upatches a target has loaded. Each job is a "
		   "signed LuaJIT script that\nruns as the UID its spec names "
		   "in a cgroup of its own and a temporary directory,\nunder "
		   "the limits of the signed config, and is killed with "
		   "everything it started when\nits time is up. The output and "
		   "the result go out over OTLP. Target-side.",
	.sections   = job_help_sections,
	.n_sections = ARRAY_SIZE(job_help_sections),
	.footer  = "Examples:\n"
		   "  shirudo job run\n"
		   "  shirudo job list",
};

/* What a run left of a job, kept under JOB_STATE_DIR. */
struct job_state {
	bool		present;
	char		payload[2 * UPATCH_PAYLOAD_HASH_LEN + 1];
	__u64		start;
	__u64		end;
	char		result[16];
};

static int state_path(const char *name, char *out, size_t cap)
{
	return strsprintf(out, cap, "%s/%s.state", JOB_STATE_DIR, name) < 0 ?
	       -ENAMETOOLONG : 0;
}

static __u64 wall_seconds(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_REALTIME, &ts);
	return (__u64)ts.tv_sec;
}

static int state_write(const char *name, const struct job_state *s)
{
	char path[PATH_MAX], text[JOB_STATE_MAX];
	int len, ret;

	ret = state_path(name, path, sizeof(path));
	if (ret)
		return ret;
	len = strsprintf(text, sizeof(text),
			 "payload=%s start=%llu end=%llu result=%s\n",
			 s->payload, (__u64)s->start,
			 (__u64)s->end, s->result);
	if (len < 0)
		return -ENAMETOOLONG;
	return seal_write_file_mode(path, text, len, 0600);
}

/* The value of the key= word of text, up to the next space. */
static bool state_word(const char *text, const char *key, char *out,
		       size_t cap)
{
	size_t klen = strlen(key);
	const char *p = text;

	while (*p) {
		const char *end = strchr(p, ' ');
		size_t len = end ? (size_t)(end - p) : strlen(p);

		if (len > klen && !memcmp(p, key, klen) && p[klen] == '=') {
			len -= klen + 1;
			if (len >= cap)
				return false;
			memcpy(out, p + klen + 1, len);
			out[len] = '\0';
			return true;
		}
		p += len + (end ? 1 : 0);
	}
	return false;
}

static void state_read(const char *name, struct job_state *s)
{
	char path[PATH_MAX], word[32], *text = NULL;
	size_t len = 0;
	__u64 v;
	int fd;

	*s = (struct job_state){};
	if (state_path(name, path, sizeof(path)))
		return;
	fd = seal_open_read(path);
	if (fd < 0)
		return;
	if (read_fd(fd, path, JOB_STATE_MAX, &text, &len)) {
		close(fd);
		return;
	}
	close(fd);
	if (state_word(text, "payload", s->payload, sizeof(s->payload)) &&
	    state_word(text, "start", word, sizeof(word)) &&
	    !parse_u64(word, strlen(word), UINT64_MAX, &v)) {
		s->start = v;
		s->present = true;
	}
	if (state_word(text, "end", word, sizeof(word)) &&
	    !parse_u64(word, strlen(word), UINT64_MAX, &v))
		s->end = v;
	state_word(text, "result", s->result, sizeof(s->result));
	xfree(text, len + 1);
}

/* Whether the job, with its last state, starts in this run. */
static bool job_due(const struct upatch_job *job, const struct job_state *s,
		    const char *payload, __u64 now)
{
	if (!s->present || strcmp(s->payload, payload))
		return true;
	if (job->schedule_s == UPATCH_JOB_SCHEDULE_ONCE)
		return false;
	return now - s->start >= job->schedule_s;
}

struct job_report {
	struct otel_opts	opts;
	bool			otel;
	const char		*name;
	__u64			chunk[2];
};

static const char *stream_name(enum job_stream stream)
{
	return stream == JOB_STDOUT ? "stdout" : "stderr";
}

/* Bytes OTLP carries as a string: ASCII, tab and newline, else '?'. */
static char *sanitize(const char *buf, size_t len)
{
	char *out = xmalloc(len + 1);
	size_t i;

	if (!out)
		return NULL;
	for (i = 0; i < len; i++) {
		__u8 c = (__u8)buf[i];

		out[i] = (c == '\n' || c == '\t' || (c >= 0x20 && c < 0x7f)) ?
			 (char)c : '?';
	}
	out[len] = '\0';
	return out;
}

static int send_output(struct job_report *r, enum job_stream stream,
		       const char *buf, size_t len)
{
	char number[24], *clean = NULL;
	struct otel_attr attrs[] = {
		{ "shirudo.job.name", r->name },
		{ "shirudo.job.stream", stream_name(stream) },
		{ "shirudo.job.chunk", number },
		{ "shirudo.job.utf8", "true" },
	};
	int ret, severity = stream == JOB_STDOUT ? OTEL_SEVERITY_INFO :
						   OTEL_SEVERITY_WARN;

	if (strsprintf(number, sizeof(number), "%llu",
		       (__u64)r->chunk[stream]++) < 0)
		return -EOVERFLOW;
	ret = otel_send_log_attrs(&r->opts, JOB_OTEL_SCOPE, JOB_OTEL_OUTPUT,
				  severity, stream == JOB_STDOUT ? "INFO" :
				  "WARN", buf, len, attrs, ARRAY_SIZE(attrs));
	if (ret != -EILSEQ)
		return ret;
	clean = sanitize(buf, len);
	if (!clean)
		return -ENOMEM;
	attrs[3].value = "false";
	ret = otel_send_log_attrs(&r->opts, JOB_OTEL_SCOPE, JOB_OTEL_OUTPUT,
				  severity, stream == JOB_STDOUT ? "INFO" :
				  "WARN", clean, len, attrs, ARRAY_SIZE(attrs));
	xfree(clean, len + 1);
	return ret;
}

/*
 * The journal gets the output through the unit's stdout and stderr, so a
 * failed upload loses nothing; OTLP gets it when an endpoint is set.
 */
static int job_output(void *ctx, enum job_stream stream, const char *buf,
		      size_t len)
{
	struct job_report *r = ctx;
	FILE *to = stream == JOB_STDOUT ? stdout : stderr;

	fwrite(buf, 1, len, to);
	fflush(to);
	return r->otel ? send_output(r, stream, buf, len) : 0;
}

static const char *end_text(const struct job_run_result *res)
{
	switch (res->end) {
	case JOB_TIMEOUT:
		return "timeout";
	case JOB_SIGNALED:
		return "signaled";
	default:
		return "exited";
	}
}

/* A result word is one of the few this file spells, so it always fits. */
static void set_result(struct job_state *s, const char *word)
{
	if (strscpy(s->result, word, sizeof(s->result)) < 0)
		strscpy_literal(s->result, "?");
}

static void set_payload(struct job_state *s, const char *hex)
{
	if (strscpy(s->payload, hex, sizeof(s->payload)) < 0)
		s->payload[0] = '\0';
}

static void send_result(struct job_report *r, const char *result,
			const char *payload, int code, const char *code_kind,
			__u64 kept, __u64 dropped, __u64 start, __u64 end)
{
	char code_text[16], kept_text[24], dropped_text[24], start_text[24],
	     end_text_buf[24];
	struct otel_attr attrs[] = {
		{ "shirudo.job.name", r->name },
		{ "shirudo.job.payload_sha256", payload },
		{ "shirudo.job.result", result },
		{ "shirudo.job.code_kind", code_kind },
		{ "shirudo.job.code", code_text },
		{ "shirudo.job.output_kept", kept_text },
		{ "shirudo.job.output_dropped", dropped_text },
		{ "shirudo.job.start", start_text },
		{ "shirudo.job.end", end_text_buf },
	};
	bool ok = !strcmp(result, "exited") && !code;
	int ret;

	if (!r->otel)
		return;
	if (strsprintf(code_text, sizeof(code_text), "%d", code) < 0 ||
	    strsprintf(kept_text, sizeof(kept_text), "%llu",
		       (__u64)kept) < 0 ||
	    strsprintf(dropped_text, sizeof(dropped_text), "%llu",
		       (__u64)dropped) < 0 ||
	    strsprintf(start_text, sizeof(start_text), "%llu",
		       (__u64)start) < 0 ||
	    strsprintf(end_text_buf, sizeof(end_text_buf), "%llu",
		       (__u64)end) < 0)
		return;
	ret = otel_send_log_attrs(&r->opts, JOB_OTEL_SCOPE, JOB_OTEL_RESULT,
				  ok ? OTEL_SEVERITY_INFO : OTEL_SEVERITY_ERROR,
				  ok ? "INFO" : "ERROR", result,
				  strlen(result), attrs, ARRAY_SIZE(attrs));
	if (ret)
		pr_warn("job: %s: the result was not delivered: %s", r->name,
			strerror(-ret));
}

static int script_fd(const struct upatch_job *job)
{
	ssize_t n;
	int fd;

	fd = memfd_create("shirudo-job", MFD_CLOEXEC);
	if (fd < 0)
		return -errno;
	n = write(fd, job->script, job->script_len);
	if (n < 0 || (size_t)n != job->script_len || lseek(fd, 0, SEEK_SET)) {
		int err = n < 0 || lseek(fd, 0, SEEK_CUR) < 0 ? -errno : -EIO;

		close(fd);
		return err;
	}
	return fd;
}

struct job_walk {
	const struct config	*cfg;
	struct job_report	report;
	__u32		ran;
	__u32		refused;
};

/* The policy of the signed config, or why the spec asks for more. */
static const char *policy_refusal(const struct config *cfg,
				  const struct upatch_job *job)
{
	if (!job_uid_allowed(cfg, job->uid))
		return "uid not allowed";
	if (job->timeout_s > cfg->job_timeout_max_s)
		return "time limit above job.timeout_max_s";
	if (job->output_max > cfg->job_output_max)
		return "output limit above job.output_max";
	return NULL;
}

static void finish(struct job_walk *w, const char *name,
		   struct job_state *s, const struct job_run_result *res)
{
	const char *text = end_text(res);

	s->end = wall_seconds();
	set_result(s, text);
	if (state_write(name, s))
		pr_warn("job: %s: cannot record the result", name);
	send_result(&w->report, text, s->payload, res->code,
		    res->end == JOB_SIGNALED ? "signal" : "status", res->kept,
		    res->dropped, s->start, s->end);
	pr_info("job: %s: %s %d, %llu bytes of output kept, %llu dropped",
		name, text, res->code, (__u64)res->kept,
		(__u64)res->dropped);
}

static void report_refused(struct job_walk *w, const char *name,
			   const char *payload, const char *why)
{
	pr_warn("job: %s: refused: %s", name, why);
	send_result(&w->report, "refused", payload, 0, "status", 0, 0, 0, 0);
	w->refused++;
}

/*
 * cb for each job upatch whose archive is a job load that verifies, in
 * name order, with its open archive and spec; a non-zero return of cb
 * ends the walk with that value. The archives that are job loads and fail
 * the verification are counted in *refused. 0, or -errno when the
 * archive directory cannot be read.
 */
static int job_each_one(const char *name,
			int (*cb)(const char *name, const struct upatch *u,
				  const struct upatch_job *job, void *ctx),
			void *ctx, __u32 *refused)
{
	struct upatch_job job;
	struct upatch u;
	int ret;

	ret = job_archive_open(name, &u);
	if (ret <= 0)
		return ret;
	if (job_upatch_verify(&u) || !upatch_signed_job(&u, &job)) {
		(*refused)++;
		upatch_close(&u);
		return 0;
	}
	ret = cb(name, &u, &job, ctx);
	upatch_close(&u);
	return ret;
}

static int jobs_each(int (*cb)(const char *name, const struct upatch *u,
			       const struct upatch_job *job, void *ctx),
		     void *ctx, __u32 *refused)
{
	struct dirent **ents;
	int n, i, ret = 0;

	*refused = 0;
	n = scandir(UPATCHES_DIR, &ents, upatch_select, alphasort);
	if (n < 0)
		return errno == ENOENT ? 0 : -errno;
	for (i = 0; i < n; i++) {
		char name[UPATCH_NAME_MAX + 1];
		size_t len = strlen(ents[i]->d_name) - strlen(".upatch");

		if (!ret && len <= UPATCH_NAME_MAX) {
			memcpy(name, ents[i]->d_name, len);
			name[len] = '\0';
			ret = job_each_one(name, cb, ctx, refused);
		}
		libc_free(ents[i]);
	}
	libc_free(ents);
	return ret;
}

static int run_one_job(const char *name, const struct upatch *u,
		       const struct upatch_job *job, void *ctx)
{
	char payload[2 * UPATCH_PAYLOAD_HASH_LEN + 1];
	struct job_walk *w = ctx;
	const struct config *cfg = w->cfg;
	struct job_run_result res;
	struct job_run_spec spec;
	struct job_state state;
	const char *why;
	__u64 now = wall_seconds();
	int ret, fd;

	hex_encode(u->hdr.payload_sha256, UPATCH_PAYLOAD_HASH_LEN, payload);
	w->report.name = name;
	w->report.chunk[0] = 0;
	w->report.chunk[1] = 0;
	state_read(name, &state);
	if (state.present && !strcmp(state.payload, payload) && !state.end) {
		set_result(&state, "interrupted");
		state.end = now;
		if (state_write(name, &state))
			pr_warn("job: %s: cannot record the interruption", name);
		send_result(&w->report, "interrupted", payload, 0, "status", 0,
			    0, state.start, state.end);
	}
	if (!job_due(job, &state, payload, now))
		return 0;
	why = policy_refusal(cfg, job);
	if (why) {
		report_refused(w, name, payload, why);
		return 0;
	}
	fd = script_fd(job);
	if (fd < 0) {
		report_refused(w, name, payload, "cannot hold the script");
		return 0;
	}
	state = (struct job_state){ .present = true, .start = now };
	set_payload(&state, payload);
	ret = state_write(name, &state);
	if (ret) {
		close(fd);
		report_refused(w, name, payload, "cannot record the start");
		return 0;
	}
	spec = (struct job_run_spec){
		.name		= name,
		.host		= JOB_HOST_PATH,
		.script_fd	= fd,
		.uid		= job->uid,
		.gid		= job->gid,
		.timeout_s	= job->timeout_s,
		.output_max	= job->output_max,
		.memory_max	= cfg->job_memory_max,
		.pids_max	= cfg->job_pids_max,
		.dir		= cfg->job_dir,
		.output		= job_output,
		.ctx		= &w->report,
	};
	ret = job_run(&spec, &res);
	close(fd);
	if (ret) {
		set_result(&state, "refused");
		state.end = wall_seconds();
		if (state_write(name, &state))
			pr_warn("job: %s: cannot record the result", name);
		report_refused(w, name, payload, strerror(-ret));
		return 0;
	}
	finish(w, name, &state, &res);
	w->ran++;
	return 0;
}

static int otel_setup(const struct config *cfg, struct job_report *r,
		      char token[TENANT_TOKEN_SIZE])
{
	r->opts = (struct otel_opts){
		.allow_insecure		= cfg->map_export_otel_insecure,
		.retries		= cfg->map_export_otel_retries,
		.log_record_max_bytes	= cfg->map_export_log_record_max_bytes,
		.otlp_max_bytes		= cfg->map_export_otlp_max_bytes,
	};
	if (!cfg->map_export_otel_endpoint[0])
		return 0;
	r->opts.endpoint = cfg->map_export_otel_endpoint;
	if (otel_tenant_token_load(cfg, "job", token))
		return -EACCES;
	r->opts.tenant_token = token[0] ? token : NULL;
	r->otel = true;
	return 0;
}

static int run_one(const char *name, const struct upatch *u,
		   const struct upatch_job *job, void *ctx)
{
	struct job_walk *w = ctx;
	int ret = run_one_job(name, u, job, ctx);

	/* name is the walk's buffer: do not keep it past this job. */
	w->report.name = NULL;
	return ret;
}

static int job_run_all(void)
{
	char token[TENANT_TOKEN_SIZE] __cleanup(otel_tenant_token_wipe) = {};
	struct config cfg __cleanup(config_clear);
	struct job_walk w = {};
	__u32 refused;
	int lock, ret;

	ret = config_load(&cfg);
	if (ret && ret != -ENOENT) {
		pr_err("job run: load the configuration: %s", strerror(-ret));
		return 1;
	}
	if (!cfg.job_valid) {
		pr_err("job run: invalid job configuration");
		return 1;
	}
	if (!cfg.job_enabled) {
		pr_info("job run: jobs are off; set job.enabled in the signed config");
		return 0;
	}
	w.cfg = &cfg;
	if (otel_setup(&cfg, &w.report, token))
		return 1;
	ret = seal_mkdir_p(JOB_STATE_DIR, 0700);
	if (ret) {
		pr_err("job run: cannot make %s: %s", JOB_STATE_DIR,
		       strerror(-ret));
		return 1;
	}
	lock = seal_lock(JOB_STATE_DIR "/lock");
	if (lock < 0) {
		pr_err("job run: cannot lock %s: %s", JOB_STATE_DIR "/lock",
		       strerror(-lock));
		return 1;
	}
	ret = job_cgroup_init();
	if (ret) {
		pr_err("job run: cannot set up the cgroup of the jobs: %s; run it from a unit with Delegate=yes",
		       strerror(-ret));
		close(lock);
		return 1;
	}
	if (!(job_cgroup_limits() & JOB_LIMIT_MEMORY))
		pr_warn("job run: the kernel has no memory cgroup controller: job.memory_max is not enforced");
	if (!(job_cgroup_limits() & JOB_LIMIT_PIDS))
		pr_warn("job run: the kernel has no pids cgroup controller: job.pids_max is not enforced");
	ret = jobs_each(run_one, &w, &refused);
	close(lock);
	if (ret) {
		pr_err("job run: cannot read the loaded jobs: %s",
		       strerror(-ret));
		return 1;
	}
	pr_info("job run: %u ran, %u refused, %u did not verify", w.ran,
		w.refused, refused);
	return 0;
}

static int list_one(const char *name, const struct upatch *u,
		    const struct upatch_job *job, void *ctx)
{
	struct job_state state;
	char schedule[32];

	state_read(name, &state);
	if (!job->schedule_s)
		strscpy_literal(schedule, "once");
	else if (strsprintf(schedule, sizeof(schedule), "every %us",
			    job->schedule_s) < 0)
		strscpy_literal(schedule, "?");
	printf("%-30s %-10s uid %-6u limit %-5us last %s\n", name, schedule,
	       job->uid, job->timeout_s,
	       !state.present ? "never run" :
	       !state.end ? "interrupted" : state.result);
	return 0;
}

static int job_list(void)
{
	__u32 refused;
	int ret = jobs_each(list_one, NULL, &refused);

	if (ret) {
		pr_err("job list: cannot read the loaded jobs: %s",
		       strerror(-ret));
		return 1;
	}
	if (refused)
		pr_warn("job list: %u archived job(s) do not verify", refused);
	return 0;
}

static int job_no_args(const char *label, int argc, const char **argv)
{
	struct opt_parser p;
	int opt;

	opt_init(&p, label, NULL, 0, &job_help, argc, argv, 1);
	for (opt = opt_next(&p); opt != OPT_END; opt = opt_next(&p)) {
		if (opt == OPT_DONE)
			return -1;
		if (opt == OPT_ARG)
			opt_usage(&p, "unexpected argument '%s'", p.value);
		return EXIT_USAGE;
	}
	return 0;
}

int cmd_job(int argc, const char **argv)
{
	const char *sub;
	int ret;

	if (argc >= 2 && is_help(argv[1])) {
		print_help(&job_help);
		return 0;
	}
	if (argc >= 2 && is_list_cmds(argv[1])) {
		print_subcmd_list(job_subcmds, ARRAY_SIZE(job_subcmds));
		return 0;
	}
	if (argc < 2) {
		print_help(&job_help);
		return EXIT_USAGE;
	}
	sub = resolve_subcommand("job", argv[1], job_subcmds,
				 ARRAY_SIZE(job_subcmds));
	if (!sub)
		return EXIT_USAGE;
	ret = job_no_args(sub, argc - 1, argv + 1);
	if (ret)
		return max(ret, 0);
	return !strcmp(sub, "run") ? job_run_all() : job_list();
}
