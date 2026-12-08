// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * One call of a backend service's API: the options every command takes
 * for it, the request, and the reply on standard output.
 */

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <shirudo/misc.h>
#include <shirudo/string.h>

#include "backend.h"
#include "call.h"
#include "session.h"
#include "util/crypto.h"
#include "util/format.h"
#include "util/http.h"
#include "util/io.h"
#include "util/json.h"
#include "util/log.h"
#include "util/malloc.h"

/* A list of 256 records of 4 KiB each, with room to spare. */
#define REPLY_MAX	(2u * 1024u * 1024u)
/* The tree service takes a token of at most 4096 bytes. */
#define TOKEN_MAX	4096u
#define URL_MAX		(CALL_PATH_MAX + 512u)
#define TENANT_HEADER_SIZE	(SESSION_TEXT_SIZE + 32u)

bool call_values_add(const struct opt_parser *p, struct call_values *values,
		     size_t max)
{
	if (values->n == max) {
		opt_usage(p, "%s is given more than %zu times",
			  p->specs[p->opt].name, max);
		return false;
	}
	values->value[values->n++] = p->value;
	return true;
}

void call_values_emit(struct json_emit *e, const char *member,
		      const struct call_values *values)
{
	size_t i;

	if (!values->n)
		return;
	json_arr_open(e, member);
	for (i = 0; i < values->n; i++)
		json_str_value(e, values->value[i]);
	json_arr_close(e);
}

bool call_option(struct call_service *service, const struct opt_parser *p,
		 int opt)
{
	switch (opt) {
	case CALL_SERVICE:
		service->url = p->value;
		return true;
	case CALL_TOKEN_FILE:
		service->token_file = p->value;
		return true;
	case CALL_CA:
		service->ca_file = p->value;
		return true;
	default:
		return false;
	}
}

static bool is_unreserved(char c)
{
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
	       (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' ||
	       c == '~' || c == '+';
}

bool call_name_valid(const char *name)
{
	size_t i;

	for (i = 0; name[i]; i++) {
		if (!is_unreserved(name[i]))
			return false;
	}
	return i > 0;
}

/* The bytes of a JWT or of another token68. */
static bool is_token_byte(char c)
{
	return is_unreserved(c) || c == '/' || c == '=';
}

/*
 * The token of the file at path, without the white space after it, in
 * *token, which the caller scrubs and frees with xfree(*token, *size).
 * The file is opened as open_trusted() does and must be a secret file.
 */
static int token_read(const struct opt_parser *p, const char *path,
		      char **token, size_t *size)
{
	size_t len = 0, i;
	int fd, ret;

	*token = NULL;
	*size = 0;
	fd = open_trusted(path, O_RDONLY);
	if (fd < 0) {
		pr_err("%s: cannot open the token file %s: %s", p->command,
		       path, strerror(-fd));
		return fd;
	}
	/* check_secret() says what it refuses. */
	ret = check_secret(fd, path);
	if (ret) {
		close(fd);
		return ret;
	}
	ret = read_fd(fd, "token file", TOKEN_MAX + 2, token, &len);
	close(fd);
	if (ret) {
		pr_err("%s: cannot read the token file %s: %s", p->command,
		       path, strerror(-ret));
		return ret;
	}
	*size = len + 1;
	while (len && ((*token)[len - 1] == '\n' || (*token)[len - 1] == '\r' ||
		       (*token)[len - 1] == ' '))
		(*token)[--len] = '\0';
	for (i = 0; i < len; i++) {
		if (!is_token_byte((*token)[i]))
			break;
	}
	if (!len || len > TOKEN_MAX || i < len) {
		pr_err("%s: the token file %s does not hold one token",
		       p->command, path);
		return -EINVAL;
	}
	return 0;
}

static const char *unanswered(int err)
{
	switch (err) {
	case -EPROTONOSUPPORT:
		return "its URL is not an https URL";
	case -EFBIG:
		return "its reply is larger than a reply may be";
	case -ETIMEDOUT:
		return "it did not answer in time";
	case -EHOSTUNREACH:
		return "it did not answer, or its certificate is not trusted";
	default:
		return strerror(-err);
	}
}

/* Whether the len bytes of a reply are text a terminal can take whole. */
static bool reply_printable(const char *body, size_t len)
{
	size_t i;

	for (i = 0; i < len; i++) {
		__u8 c = (__u8)body[i];

		if ((c < 0x20 && c != '\n' && c != '\t') || c == 0x7f)
			return false;
	}
	return true;
}

void call_refused(const char *command, const struct http_reply *reply)
{
	char line[256];
	size_t len = min(reply->len, sizeof(line) - 1);

	memcpy(line, reply->body, len);
	line[len] = '\0';
	line[span_until(line, len, "\r\n")] = '\0';
	text_sanitize(line, strlen(line), false);
	pr_err("%s: the service refused the call with status %d: %s", command,
	       reply->status, line);
}

/* The reply's exit status, once it is on standard output or reported. */
static int reply_print(const struct opt_parser *p,
		       const struct http_reply *reply)
{
	if (reply->status == 200 && reply_printable(reply->body, reply->len)) {
		if (fwrite(reply->body, 1, reply->len, stdout) != reply->len ||
		    (reply->len && reply->body[reply->len - 1] != '\n' &&
		     fputc('\n', stdout) == EOF) || fflush(stdout)) {
			pr_err("%s: cannot write the reply: %s", p->command,
			       strerror(errno));
			return 1;
		}
		return 0;
	}
	if (reply->status == 200)
		pr_err("%s: the service's reply is not text", p->command);
	else
		call_refused(p->command, reply);
	return 1;
}

int call_exchange(const char *command, const struct call_service *service,
		  const char *token, const struct call_request *request,
		  struct http_reply *reply)
{
	struct tls_ca ca = { .path = service->ca_file };
	struct http_request http = {
		.method = request->method,
		.ca = service->ca_file ? &ca : NULL,
		.bearer = token,
		.body = request->body,
		.len = request->len,
		.timeout_s = request->slow ? CALL_SLOW_SECONDS : 0,
	};
	char url[URL_MAX], tenant[TENANT_HEADER_SIZE];
	int ret;

	if (strsprintf(url, sizeof(url), "%s%s", service->url,
		       request->path) < 0) {
		pr_err("%s: the URL of the call is too long", command);
		return -ENAMETOOLONG;
	}
	http.url = url;
	if (service->tenant) {
		if (!call_name_valid(service->tenant) ||
		    strsprintf(tenant, sizeof(tenant), "Shirudo-Tenant: %s",
			       service->tenant) < 0) {
			pr_err("%s: the session's tenant is not a tenant's name: run `shirudo backend login`",
			       command);
			return -EINVAL;
		}
		http.header = tenant;
	}
	ret = http_request(&http, REPLY_MAX, reply);
	tls_ca_cleanup(&ca);
	if (ret)
		pr_err("%s: the service at %s gave no reply: %s", command,
		       service->url, unanswered(ret));
	return ret;
}

/* The service of the session that has the records under path, or -1. */
static int service_of_path(const char *path)
{
	static const struct {
		const char		*collection;
		enum session_service	service;
	} served[] = {
		{ "/v1/trees", SESSION_TREE },
		{ "/v1/groups", SESSION_TREE },
		{ "/v1/nodes", SESSION_TREE },
		{ "/v1/builds", SESSION_TREE },
		{ "/v1/tenant-tokens", SESSION_TREE },
		{ "/v1/machines", SESSION_TREE },
		{ "/v1/aws-accounts", SESSION_TREE },
		{ "/v1/upatches", SESSION_UPATCH },
		{ "/v1/publications", SESSION_UPATCH },
		{ "/v1/certificate", SESSION_UPATCH },
		{ "/v1/sboms", SESSION_SBOM },
	};
	size_t i;

	for (i = 0; i < ARRAY_SIZE(served); i++) {
		const char *rest = str_after_prefix(path, served[i].collection);

		if (rest && (!rest[0] || rest[0] == '/' || rest[0] == '?'))
			return served[i].service;
	}
	return -1;
}

/*
 * The service of the session a call without the URL of one is for: the
 * one --service names, or the one that has the records of the path.
 */
static int service_asked(const struct call_service *service,
			 const struct call_request *request)
{
	int i;

	if (!service->url)
		return service_of_path(request->path);
	for (i = 0; i < SESSION_SERVICES; i++) {
		if (!strcmp(service->url, session_service_name(i)))
			return i;
	}
	return -1;
}

/*
 * Fill what the options left out of service from the entry of the
 * session, and *token with the session's where the call takes one and
 * no --token-file names another. False, reported, for a session that
 * cannot serve the call.
 */
static bool session_serve(const struct opt_parser *p, int asked,
			  struct session *session,
			  const struct call_request *request,
			  struct call_service *service, const char **token)
{
	const struct session_entry *entry = &session->service[asked];
	const char *name = session_service_name(asked);
	int ret = -ENOKEY;

	if (!entry->url[0]) {
		pr_err("%s: the session has no %s service: log in to it with `shirudo backend login`",
		       p->command, name);
		return false;
	}
	service->url = entry->url;
	if (!service->ca_file && entry->ca[0])
		service->ca_file = entry->ca;
	if (request->anonymous || service->token_file)
		return true;
	if (session->method == SESSION_DEVICE)
		service->tenant = session->tenant;
	/* A session of an identity provider signs in again by itself. */
	if (backend_session_stale(entry))
		ret = backend_session_refresh(p->command, session);
	if (ret && ret != -ENOKEY)
		return false;
	if (entry->expires <= (__u64)time(NULL)) {
		pr_err("%s: the session's token for the %s service expired: run `shirudo backend login`",
		       p->command, name);
		return false;
	}
	*token = entry->token;
	return true;
}

/* The call under token, or the one of the token file, or none. */
static int call_make(const struct opt_parser *p,
		     const struct call_service *service, const char *token,
		     const struct call_request *request)
{
	struct http_reply reply = {};
	size_t held_size = 0;
	char *held = NULL;
	int status = 1;

	if (!request->anonymous && !token) {
		if (token_read(p, service->token_file, &held, &held_size))
			goto out;
		token = held;
	}
	if (call_exchange(p->command, service, token, request, &reply))
		goto out;
	status = request->take ? request->take(p, &reply, request->arg) :
				 reply_print(p, &reply);
out:
	http_reply_free(&reply);
	xfree(held, held_size);
	return status;
}

int call_run(const struct opt_parser *p, const struct call_service *given,
	     const struct call_request *request)
{
	int asked = service_asked(given, request);
	struct call_service service = *given;
	struct session *session = NULL;
	const char *token = NULL;
	int status = 1;
	int ret;

	if (asked >= 0) {
		session = session_new();
		if (!session)
			return 1;
		ret = session_read(p->command, session);
		if (ret == -ENOENT && given->url)
			pr_err("%s: no session to take the %s service from: run `shirudo backend login`",
			       p->command, given->url);
		if (ret == -ENOENT && !given->url)
			service.url = NULL;
		else if (ret || !session_serve(p, asked, session, request,
					       &service, &token))
			goto out;
	}
	if (!service.url) {
		opt_usage(p, "takes --service <url>");
		status = EXIT_USAGE;
	} else if (!request->anonymous && !token && !service.token_file) {
		opt_usage(p, "takes --token-file <path>");
		status = EXIT_USAGE;
	} else {
		status = call_make(p, &service, token, request);
	}
out:
	session_free(session);
	return status;
}

bool call_path(const struct opt_parser *p, char *path, const char *collection,
	       const char *what, const char *name)
{
	if (!call_name_valid(name)) {
		opt_usage(p, "'%s' is not a %s", name, what);
		return false;
	}
	if (strsprintf(path, CALL_PATH_MAX, "%s/%s", collection, name) < 0) {
		opt_usage(p, "the %s is too long", what);
		return false;
	}
	return true;
}

int call_named(const struct call_words *words, int argc, const char **argv)
{
	static const struct opt_spec opts[] = { CALL_OPTS };
	struct call_request request = {
		.method = words->method, .slow = words->slow,
	};
	struct call_service service = {};
	char path[CALL_PATH_MAX];
	const char *name = NULL;
	struct opt_parser p;
	int opt;

	OPT_INIT(&p, words->command, opts, words->help, argc, argv, 0);
	for (opt = opt_next(&p); opt != OPT_END; opt = opt_next(&p)) {
		if (opt == OPT_DONE)
			return 0;
		if (opt == OPT_ARG && !name) {
			name = p.value;
			continue;
		}
		if (opt == OPT_ARG)
			opt_usage(&p, "takes one %s", words->what);
		if (opt < 0 || !call_option(&service, &p, opt))
			return EXIT_USAGE;
	}
	if (!name) {
		opt_usage(&p, "takes a %s", words->what);
		return EXIT_USAGE;
	}
	if (!call_path(&p, path, words->collection, words->what, name))
		return EXIT_USAGE;
	request.path = path;
	return call_run(&p, &service, &request);
}

/* A name, or with version a name, a "/" and a version. */
static bool after_valid(const char *after, bool version)
{
	const char *slash = version ? strchr(after, '/') : NULL;
	char name[CALL_PATH_MAX];

	if (!version)
		return call_name_valid(after);
	if (!slash || strscpy(name, after, sizeof(name)) < 0)
		return false;
	name[slash - after] = '\0';
	return call_name_valid(name) && call_name_valid(slash + 1);
}

/* The query string of a list call into path, after the collection. */
static bool list_path(const struct opt_parser *p, char *path,
		      const struct call_words *words, const char *after,
		      const char *limit)
{
	const char *collection = words->collection;
	__u64 n = 0;
	int len;

	if (after && !after_valid(after, words->after_version)) {
		opt_usage(p, "--after takes %s, not '%s'",
			  words->after_version ? "<id>/<version>" :
			  "a name of the list", after);
		return false;
	}
	if (limit && (limit[0] == '0' ||
		      parse_u64(limit, strlen(limit), 9999, &n) || !n)) {
		opt_usage(p, "--limit takes 1 to 9999, not '%s'", limit);
		return false;
	}
	if (after && limit)
		len = strsprintf(path, CALL_PATH_MAX, "%s?after=%s&limit=%s",
				 collection, after, limit);
	else if (after)
		len = strsprintf(path, CALL_PATH_MAX, "%s?after=%s", collection,
				 after);
	else if (limit)
		len = strsprintf(path, CALL_PATH_MAX, "%s?limit=%s", collection,
				 limit);
	else
		len = strsprintf(path, CALL_PATH_MAX, "%s", collection);
	if (len < 0)
		opt_usage(p, "--after takes a shorter name");
	return len >= 0;
}

int call_list(const struct call_words *words, int argc, const char **argv)
{
	static const struct opt_spec opts[] = { CALL_LIST_OPTS };
	struct call_request request = { .method = "GET" };
	const char *after = NULL, *limit = NULL;
	struct call_service service = {};
	char path[CALL_PATH_MAX];
	struct opt_parser p;
	int opt;

	OPT_INIT(&p, words->command, opts, words->help, argc, argv, 0);
	for (opt = opt_next(&p); opt != OPT_END; opt = opt_next(&p)) {
		if (opt == OPT_DONE)
			return 0;
		if (opt == OPT_ARG)
			opt_usage(&p, "unexpected argument '%s'", p.value);
		if (opt < 0)
			return EXIT_USAGE;
		if (opt == CALL_AFTER)
			after = p.value;
		else if (opt == CALL_LIMIT)
			limit = p.value;
		else
			call_option(&service, &p, opt);
	}
	if (!list_path(&p, path, words, after, limit))
		return EXIT_USAGE;
	request.path = path;
	return call_run(&p, &service, &request);
}
