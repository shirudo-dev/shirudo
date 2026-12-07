// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The session `shirudo backend login` keeps for the user who ran it:
 * where the services are, a token for each, and what login needs to
 * get the next ones. One file that only that user reads.
 */

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <shirudo/misc.h>
#include <shirudo/string.h>

#include "session.h"
#include "util/io.h"
#include "util/json.h"
#include "util/log.h"
#include "util/malloc.h"

#define SESSION_SCHEMA		1
#define SESSION_FILE_MAX	(64u * 1024u)
#define SESSION_FILE		"backend-session.json"
#define ENTRY_MEMBERS		5u

static const char *const service_names[SESSION_SERVICES] = {
	[SESSION_TREE] = "tree",
	[SESSION_UPATCH] = "upatch",
	[SESSION_SBOM] = "sbom",
};

const char *session_service_name(enum session_service service)
{
	return service_names[service];
}

struct session *session_new(void)
{
	return xcalloc(1, sizeof(struct session));
}

void session_free(struct session *session)
{
	xfree(session, sizeof(*session));
}

/*
 * The session file into path, and in *made the length of the leading
 * part session_write() does not make directories in: all of it for a
 * file the environment names.
 */
static int session_place(const char *command, char *path, size_t *made)
{
	const char *named = getenv("SHIRUDO_BACKEND_SESSION");
	const char *config = getenv("XDG_CONFIG_HOME");
	const char *home = getenv("HOME");
	int len;

	if (named && named[0]) {
		len = strsprintf(path, PATH_MAX, "%s", named);
		*made = len < 0 ? 0 : (size_t)len;
	} else if (config && config[0] == '/') {
		len = strsprintf(path, PATH_MAX, "%s/shirudo/" SESSION_FILE,
				 config);
		*made = strlen(config);
	} else if (home && home[0] == '/') {
		len = strsprintf(path, PATH_MAX,
				 "%s/.config/shirudo/" SESSION_FILE, home);
		*made = strlen(home);
	} else {
		pr_err("%s: no place for the session file: set HOME or SHIRUDO_BACKEND_SESSION",
		       command);
		return -ENOENT;
	}
	if (len < 0) {
		pr_err("%s: the path of the session file is too long", command);
		return -ENAMETOOLONG;
	}
	return 0;
}

int session_path(const char *command, char *path)
{
	size_t made;

	return session_place(command, path, &made);
}

static void entry_fields(struct session_entry *entry, __s64 *expires,
			 struct json_field fields[ENTRY_MEMBERS])
{
	const struct json_field members[ENTRY_MEMBERS] = {
		{ .key = "url", .type = JSON_T_STRING, .dst = entry->url,
		  .dst_cap = sizeof(entry->url) },
		{ .key = "ca", .type = JSON_T_STRING, .dst = entry->ca,
		  .dst_cap = sizeof(entry->ca) },
		{ .key = "audience", .type = JSON_T_STRING,
		  .dst = entry->audience, .dst_cap = sizeof(entry->audience) },
		{ .key = "token", .type = JSON_T_STRING, .dst = entry->token,
		  .dst_cap = sizeof(entry->token) },
		{ .key = "expires", .type = JSON_T_INT, .dst = expires },
	};

	memcpy(fields, members, sizeof(members));
}

static bool all_seen(const struct json_field *fields, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++) {
		if (!fields[i].seen)
			return false;
	}
	return true;
}

static const char *const method_names[] = {
	[SESSION_KEY] = "key", [SESSION_DEVICE] = "device",
};

#define FIELD_STRING(name, array)					\
	{ .key = name, .type = JSON_T_STRING, .dst = array,		\
	  .dst_cap = sizeof(array) }

static int session_parse(const char *text, size_t len, struct session *session)
{
	struct json_field entry[SESSION_SERVICES][ENTRY_MEMBERS];
	__s64 expires[SESSION_SERVICES] = {};
	__s64 schema = 0, ttl = 0;
	char method[16] = "";
	struct json_field login[] = {
		FIELD_STRING("method", method),
		FIELD_STRING("issuer", session->issuer),
		FIELD_STRING("tenant", session->tenant),
		FIELD_STRING("operator", session->operator),
		FIELD_STRING("key", session->key),
		{ .key = "ttl", .type = JSON_T_INT, .dst = &ttl },
		FIELD_STRING("client_id", session->client_id),
		FIELD_STRING("scope", session->scope),
		FIELD_STRING("issuer_ca", session->issuer_ca),
		FIELD_STRING("refresh_token", session->refresh),
	};
	struct json_field top[] = {
		{ .key = "schema", .type = JSON_T_INT, .dst = &schema },
		{ .key = "login", .type = JSON_T_OBJECT, .sub = login,
		  .n_sub = ARRAY_SIZE(login) },
		{ .key = "tree", .type = JSON_T_OBJECT,
		  .sub = entry[SESSION_TREE], .n_sub = ENTRY_MEMBERS },
		{ .key = "upatch", .type = JSON_T_OBJECT,
		  .sub = entry[SESSION_UPATCH], .n_sub = ENTRY_MEMBERS },
		{ .key = "sbom", .type = JSON_T_OBJECT,
		  .sub = entry[SESSION_SBOM], .n_sub = ENTRY_MEMBERS },
	};
	size_t i;
	int ret;

	for (i = 0; i < SESSION_SERVICES; i++)
		entry_fields(&session->service[i], &expires[i], entry[i]);
	ret = json_parse(text, len, top, ARRAY_SIZE(top));
	if (ret)
		return ret;
	if (schema != SESSION_SCHEMA || !session->issuer[0] ||
	    !session->tenant[0] || !session->operator[0])
		return -EINVAL;
	if (!strcmp(method, method_names[SESSION_KEY]) && session->key[0] &&
	    ttl > 0)
		session->method = SESSION_KEY;
	else if (!strcmp(method, method_names[SESSION_DEVICE]) &&
		 session->client_id[0])
		session->method = SESSION_DEVICE;
	else
		return -EINVAL;
	session->ttl = (__u64)ttl;
	for (i = 0; i < SESSION_SERVICES; i++) {
		/* top[0] is the schema, top[1] the login, then the services. */
		if (!top[i + 2].seen)
			continue;
		if (!all_seen(entry[i], ENTRY_MEMBERS) || expires[i] < 0 ||
		    !session->service[i].url[0])
			return -EINVAL;
		session->service[i].expires = (__u64)expires[i];
	}
	return 0;
}

int session_read(const char *command, struct session *session)
{
	char path[PATH_MAX];
	struct stat st;
	size_t len = 0;
	char *text;
	int fd, ret;

	memzero_explicit(session, sizeof(*session));
	ret = session_path(command, path);
	if (ret)
		return ret;
	fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	if (fd < 0 && errno == ENOENT)
		return -ENOENT;
	if (fd < 0) {
		ret = -errno;
		pr_err("%s: cannot open the session file %s: %s", command, path,
		       strerror(errno));
		return ret;
	}
	if (fstat(fd, &st) || !S_ISREG(st.st_mode) ||
	    st.st_uid != geteuid() || (st.st_mode & 077)) {
		pr_err("%s: the session file %s is not a file of yours that you alone read and write",
		       command, path);
		close(fd);
		return -EPERM;
	}
	ret = read_fd(fd, "session file", SESSION_FILE_MAX, &text, &len);
	close(fd);
	if (ret) {
		pr_err("%s: cannot read the session file %s: %s", command,
		       path, strerror(-ret));
		return ret;
	}
	ret = session_parse(text, len, session);
	xfree(text, len + 1);
	if (ret) {
		memzero_explicit(session, sizeof(*session));
		pr_err("%s: the session file %s is not one `shirudo backend login` wrote",
		       command, path);
		return -EINVAL;
	}
	return 0;
}

static void session_emit(const struct session *session, struct json_emit *e)
{
	size_t i;

	json_obj_open(e);
	json_kv_int(e, "schema", SESSION_SCHEMA);
	json_obj_open_key(e, "login");
	json_kv_string(e, "method", method_names[session->method]);
	json_kv_string(e, "issuer", session->issuer);
	json_kv_string(e, "tenant", session->tenant);
	json_kv_string(e, "operator", session->operator);
	if (session->method == SESSION_KEY) {
		json_kv_string(e, "key", session->key);
		json_kv_u64(e, "ttl", session->ttl);
	} else {
		json_kv_string(e, "client_id", session->client_id);
		json_kv_string(e, "scope", session->scope);
		json_kv_string(e, "issuer_ca", session->issuer_ca);
		json_kv_string(e, "refresh_token", session->refresh);
	}
	json_obj_close(e);
	for (i = 0; i < SESSION_SERVICES; i++) {
		const struct session_entry *entry = &session->service[i];

		if (!entry->url[0])
			continue;
		json_obj_open_key(e,
				  session_service_name((enum session_service)i));
		json_kv_string(e, "url", entry->url);
		json_kv_string(e, "ca", entry->ca);
		json_kv_string(e, "audience", entry->audience);
		json_kv_string(e, "token", entry->token);
		json_kv_u64(e, "expires", entry->expires);
		json_obj_close(e);
	}
	json_obj_close(e);
}

/* The directories of path after its first made bytes, for the user alone. */
static int make_directories(char *path, size_t made)
{
	char *slash;

	for (slash = strchr(path + made + 1, '/'); slash;
	     slash = strchr(slash + 1, '/')) {
		*slash = '\0';
		if (mkdir(path, 0700) && errno != EEXIST) {
			*slash = '/';
			return -errno;
		}
		*slash = '/';
	}
	return 0;
}

/* The len bytes of text in a new file at path that the user alone reads. */
static int write_private(const char *path, const char *text, size_t len)
{
	int fd, ret;

	unlink(path);
	fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW,
		  0600);
	if (fd < 0)
		return -errno;
	ret = write_complete(fd, text, len);
	if (!ret && fsync(fd))
		ret = -errno;
	if (close(fd) && !ret)
		ret = -errno;
	return ret;
}

int session_write(const char *command, const struct session *session)
{
	struct json_emit e = { .max = SESSION_FILE_MAX };
	char path[PATH_MAX], fresh[PATH_MAX];
	size_t made;
	int ret;

	ret = session_place(command, path, &made);
	if (ret)
		return ret;
	session_emit(session, &e);
	ret = e.err;
	if (!ret && strsprintf(fresh, sizeof(fresh), "%s.new", path) < 0)
		ret = -ENAMETOOLONG;
	if (!ret && made < strlen(path))
		ret = make_directories(path, made);
	if (!ret)
		ret = write_private(fresh, e.buf, e.len);
	if (!ret && rename(fresh, path)) {
		ret = -errno;
		unlink(fresh);
	}
	xfree(e.buf, e.cap);
	if (ret)
		pr_err("%s: cannot write the session file %s: %s", command,
		       path, strerror(-ret));
	return ret;
}

int session_remove(const char *command)
{
	char path[PATH_MAX];
	int ret;

	ret = session_path(command, path);
	if (ret)
		return ret;
	if (!unlink(path) || errno == ENOENT)
		return 0;
	ret = -errno;
	pr_err("%s: cannot remove the session file %s: %s", command, path,
	       strerror(errno));
	return ret;
}
