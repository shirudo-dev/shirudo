// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The HotSpot attach of a Java agent to the JVMs already running: find
 * them in /proc, have each start its attach listener, and ask it to load
 * the jar, unless the agent in it applies the value by itself. A JVM and
 * everything it answers belong to its user.
 */

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <linux/openat2.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include <shirudo/misc.h>
#include <shirudo/string.h>

#include "io.h"
#include "jar.h"
#include "java_attach.h"
#include "java_attach_wire.h"
#include "malloc.h"

/* As many JVMs as are asked at once, each holding two descriptors. */
#define ATTACH_BATCH		64U
/* A JVM starts its listener within milliseconds of the signal. */
#define LISTENER_WAIT_MS	5000
#define LISTENER_POLL_MS	50
/* The answer comes once agentmain returns, which may transform classes. */
#define REPLY_WAIT_SEC		30
/* An agent that applies a value by itself reads it each second, then installs shields. */
#define WATCH_WAIT_MS		10000
#define WATCH_POLL_MS		200
/* A JVM's system properties take a few kilobytes; the agent's is looked for in this much. */
#define PROPERTIES_MAX		(256u * 1024u)
#define PROPERTIES_REQUEST_MAX	32
#define PROC_STATUS_MAX		(16u * 1024u)
#define MAPS_LINE_MAX		(PATH_MAX + 128)
#define REQUEST_MAX		(PATH_MAX + 32)
#define NSEC_PER_MSEC		1000000L
#define MSEC_PER_SEC		1000

struct attach {
	const char	*jar_path;
	struct stat	jar;
	char		request[REQUEST_MAX];
	size_t		request_len;
	char		properties[PROPERTIES_REQUEST_MAX];
	size_t		properties_len;
	/* The property an agent sets in its JVM, and the value this one sets. */
	char		*key;
	const char	*value;
	/* The property an agent that applies values by itself sets to the one it took. */
	const char	*watch;
	/* A JVM that runs no agent is left alone, as an unload has nothing to take out of it. */
	bool		agents_only;
	java_attach_cb	cb;
	void		*ctx;
	/* Set once this process could not take back its credentials. */
	int		fatal;
};

struct jvm {
	pid_t			pid;
	int			pidfd;
	/* Its root directory: its /tmp and the jar are resolved under it. */
	int			rootfd;
	struct java_proc_status	st;
	bool			waiting;
	/* Its agent has yet to apply the value by itself. */
	bool			watching;
	bool			trigger_made;
};

static void report(const struct attach *a, const struct jvm *j,
		   enum java_attach_result result, int err)
{
	const struct java_attach_event ev = {
		.pid	= j->pid,
		.result	= result,
		.err	= err < 0 ? -err : err,
	};

	a->cb(&ev, a->ctx);
}

static bool process_gone(int err)
{
	return err == -ESRCH || err == -ENOENT;
}

/* A step that fails because the process exited has nothing to report. */
static void report_error(const struct attach *a, const struct jvm *j, int err)
{
	if (!process_gone(err))
		report(a, j, JAVA_ATTACH_RESULT_ERROR, err);
}

static bool process_alive(int pidfd)
{
	return !syscall(SYS_pidfd_send_signal, pidfd, 0, NULL, 0);
}

/*
 * A file made in the JVM's own file system, which its user lays out: as
 * for open_in_root(), links resolve inside its root, and none leads out
 * through /proc.
 */
static int create_in_root(int rootfd, const char *path)
{
	struct open_how how = {
		.flags		= O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
		.mode		= 0600,
		.resolve	= RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS,
	};
	long fd = syscall(SYS_openat2, rootfd, path, &how, sizeof(how));

	return fd < 0 ? -errno : (int)fd;
}

/* The text of a /proc file of at most cap - 1 bytes, its length in *len. */
static int proc_read(int procfd, const char *name, char *buf, size_t cap, size_t *len)
{
	size_t got = 0;
	ssize_t n = 0;
	int fd;

	fd = openat(procfd, name, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -errno;
	while (got < cap - 1) {
		n = read(fd, buf + got, cap - 1 - got);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			break;
		got += (size_t)n;
	}
	if (n < 0)
		n = -errno;
	close(fd);
	if (n)
		return n < 0 ? (int)n : -EFBIG;
	*len = got;
	return 0;
}

static int read_status(int procfd, struct java_proc_status *st)
{
	char buf[PROC_STATUS_MAX];
	size_t len;
	int ret;

	ret = proc_read(procfd, "status", buf, sizeof(buf), &len);
	return ret ? ret : java_proc_status_parse(buf, len, st);
}

static bool maps_libjvm(int procfd)
{
	char *line = NULL;
	bool found = false;
	size_t cap = 0;
	FILE *f;
	int fd;

	fd = openat(procfd, "maps", O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return false;
	f = fdopen(fd, "r");
	if (!f) {
		close(fd);
		return false;
	}
	while (!found && read_text_line(f, &line, &cap, MAPS_LINE_MAX) > 0)
		found = java_maps_line_is_libjvm(line, span_until(line, strlen(line), "\n"));
	libc_free(line);
	fclose(f);
	return found;
}

static bool same_file(const struct stat *a, const struct stat *b)
{
	return a->st_dev == b->st_dev && a->st_ino == b->st_ino;
}

/* Whether the jar's path, where the JVM runs, names the jar installed here. */
static bool jvm_sees_jar(const struct attach *a, const struct jvm *j)
{
	struct stat st;
	bool seen;
	int fd;

	fd = open_in_root(j->rootfd, a->jar_path, O_PATH | O_NOFOLLOW);
	if (fd < 0)
		return false;
	seen = !fstat(fd, &st) && same_file(&st, &a->jar);
	close(fd);
	return seen;
}

static int tmp_name(char *buf, size_t cap, const char *what, const struct jvm *j)
{
	return strsprintf(buf, cap, "/tmp/.%s_pid%u", what, j->st.nspid) < 0 ? -ENAMETOOLONG : 0;
}

/*
 * The JVM's listener socket, O_PATH, where it is a socket of the JVM's
 * user: -ENOENT while there is none, as for a file another user put
 * under its name.
 */
static int listener_open(const struct jvm *j)
{
	char name[64];
	struct stat st;
	int fd, ret;

	ret = tmp_name(name, sizeof(name), "java", j);
	if (ret)
		return ret;
	fd = open_in_root(j->rootfd, name, O_PATH | O_NOFOLLOW);
	if (fd < 0)
		return fd;
	if (fstat(fd, &st) || !S_ISSOCK(st.st_mode) || st.st_uid != j->st.euid) {
		close(fd);
		return -ENOENT;
	}
	return fd;
}

/*
 * A JVM sent SIGQUIT starts its listener when it finds this file in its
 * /tmp, owned by its user, and prints its threads when it does not. One
 * that is there already is left to whoever made it.
 */
static int trigger_make(struct jvm *j)
{
	char name[64];
	int fd, ret;

	ret = tmp_name(name, sizeof(name), "attach", j);
	if (ret)
		return ret;
	fd = create_in_root(j->rootfd, name);
	if (fd == -EEXIST)
		return 0;
	if (fd < 0)
		return fd;
	j->trigger_made = true;
	ret = fchown(fd, j->st.euid, j->st.egid) ? -errno : 0;
	close(fd);
	return ret;
}

static void trigger_remove(struct jvm *j)
{
	char name[64];
	int tmpfd;

	if (!j->trigger_made || tmp_name(name, sizeof(name), "attach", j))
		return;
	tmpfd = open_in_root(j->rootfd, "/tmp", O_RDONLY | O_DIRECTORY);
	if (tmpfd < 0)
		return;
	unlinkat(tmpfd, name + strlen("/tmp/"), 0);
	close(tmpfd);
}

/*
 * SIGQUIT ends a process that has no handler for it, a JVM started with
 * -Xrs among them: the status is read right before the signal, and the
 * signal goes to the process the status was read of.
 */
static int listener_start(struct jvm *j, int procfd)
{
	int ret;

	ret = read_status(procfd, &j->st);
	if (ret)
		return ret;
	if (!j->st.catches_quit)
		return -ENOTCONN;
	ret = trigger_make(j);
	if (ret)
		return ret;
	if (syscall(SYS_pidfd_send_signal, j->pidfd, SIGQUIT, NULL, 0))
		return -errno;
	return 0;
}

static void jvm_close(struct jvm *j)
{
	trigger_remove(j);
	if (j->rootfd >= 0)
		close(j->rootfd);
	if (j->pidfd >= 0)
		close(j->pidfd);
}

/*
 * What of the process is checked before it is asked: that it is a JVM
 * and sees the jar. True with the JVM waiting for its
 * listener, false when it is not to be asked, reported or not.
 */
static bool jvm_examine(const struct attach *a, struct jvm *j, int procfd)
{
	int ret, fd;

	if (!maps_libjvm(procfd) || !process_alive(j->pidfd))
		return false;
	j->rootfd = openat(procfd, "root", O_PATH | O_DIRECTORY | O_CLOEXEC);
	if (j->rootfd < 0) {
		report_error(a, j, -errno);
		return false;
	}
	if (!jvm_sees_jar(a, j)) {
		report(a, j, JAVA_ATTACH_RESULT_JAR_UNSEEN, 0);
		return false;
	}
	ret = read_status(procfd, &j->st);
	if (ret) {
		report_error(a, j, ret);
		return false;
	}
	fd = listener_open(j);
	if (fd >= 0) {
		close(fd);
		return true;
	}
	ret = listener_start(j, procfd);
	if (ret == -ENOTCONN)
		report(a, j, JAVA_ATTACH_RESULT_NO_LISTENER, 0);
	else if (ret)
		report_error(a, j, ret);
	return !ret;
}

/*
 * The descriptors that pin the process: a PID could name another one by
 * the time it is signalled, a pidfd cannot, and /proc/<pid> opened
 * while the pidfd's process lives is that process's.
 */
static void jvm_prepare(const struct attach *a, struct jvm *j, pid_t pid)
{
	char path[32];
	int procfd;

	*j = (struct jvm){ .pid = pid, .pidfd = -1, .rootfd = -1 };
	j->pidfd = (int)syscall(SYS_pidfd_open, pid, 0);
	if (j->pidfd < 0 || strsprintf(path, sizeof(path), "/proc/%d", pid) < 0)
		return;
	procfd = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (procfd < 0)
		return;
	j->waiting = jvm_examine(a, j, procfd);
	close(procfd);
}

/*
 * A listener takes a client whose effective user and group are the
 * JVM's, and Java 8 takes no other, root included: the connect is made
 * as them. The real and saved IDs stay, so the JVM's user can neither
 * signal this process meanwhile nor keep it from coming back; where it
 * does not come back, nothing more may run.
 */
static int connect_as_jvm(struct attach *a, const struct jvm *j, int sock,
			  const struct sockaddr_un *addr)
{
	uid_t uid = geteuid();
	gid_t gid = getegid();
	int ret = 0;

	if (setegid(j->st.egid))
		return -errno;
	if (seteuid(j->st.euid))
		ret = -errno;
	else if (connect(sock, (const struct sockaddr *)addr, sizeof(*addr)))
		ret = -errno;
	if (seteuid(uid) || setegid(gid)) {
		a->fatal = -ENOTRECOVERABLE;
		return a->fatal;
	}
	return ret;
}

static __s64 now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (__s64)ts.tv_sec * MSEC_PER_SEC + ts.tv_nsec / NSEC_PER_MSEC;
}

/* Of connect() and send(). */
static int set_send_timeout(int sock)
{
	const struct timeval tv = { .tv_sec = REPLY_WAIT_SEC };

	return setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) ? -errno : 0;
}

/*
 * A socket connected to the listener open on listener_fd, which the path
 * of that descriptor names whatever the JVM's /tmp has become since. The
 * peer of a stream socket is the process that listens on it: another
 * one's socket under the JVM's name is refused.
 */
static int listener_connect(struct attach *a, const struct jvm *j, int listener_fd)
{
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	socklen_t len = sizeof(struct ucred);
	struct ucred peer;
	int sock, ret;

	if (strsprintf(addr.sun_path, sizeof(addr.sun_path), "/proc/self/fd/%d", listener_fd) < 0)
		return -ENAMETOOLONG;
	sock = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (sock < 0)
		return -errno;
	ret = set_send_timeout(sock);
	if (!ret)
		ret = connect_as_jvm(a, j, sock, &addr);
	if (!ret && getsockopt(sock, SOL_SOCKET, SO_PEERCRED, &peer, &len))
		ret = -errno;
	if (!ret && peer.pid != j->pid)
		ret = -ECONNREFUSED;
	if (ret) {
		close(sock);
		return ret;
	}
	return sock;
}

/* With no signal: a listener that closes early would end this process with SIGPIPE. */
static int request_send(int sock, const char *request, size_t len)
{
	ssize_t n;

	while (len) {
		n = send(sock, request, len, MSG_NOSIGNAL);
		if (n < 0 && errno == EINTR)
			continue;
		if (n < 0)
			return errno == EAGAIN ? -ETIMEDOUT : -errno;
		request += n;
		len -= (size_t)n;
	}
	return 0;
}

/* 0 once there is something to read, or the end of the answer. */
static int reply_wait(int sock, __s64 deadline)
{
	struct pollfd p = { .fd = sock, .events = POLLIN };
	__s64 left;
	int n;

	for (;;) {
		left = deadline - now_ms();
		if (left <= 0)
			return -ETIMEDOUT;
		n = poll(&p, 1, (int)left);
		if (n > 0)
			return 0;
		if (n < 0 && errno != EINTR)
			return -errno;
	}
}

/*
 * The length of the answer, read up to its end or cap bytes. The deadline
 * is for all of it: a limit on each read would let a listener that sends
 * a byte at a time hold the command for as long as it likes.
 */
static ssize_t reply_read(int sock, char *buf, size_t cap, __s64 deadline)
{
	size_t got = 0;
	ssize_t n;
	int ret;

	while (got < cap) {
		ret = reply_wait(sock, deadline);
		if (ret)
			return ret;
		n = recv(sock, buf + got, cap - got, MSG_DONTWAIT);
		if (n < 0 && (errno == EINTR || errno == EAGAIN))
			continue;
		if (n < 0)
			return -errno;
		if (!n)
			break;
		got += (size_t)n;
	}
	return (ssize_t)got;
}

/*
 * A listener takes one request on a connection and closes it after its
 * answer, whose length this returns.
 */
static ssize_t listener_ask(struct attach *a, const struct jvm *j, int listener_fd,
			    const char *request, size_t request_len, char *buf, size_t cap)
{
	ssize_t len;
	int sock;

	sock = listener_connect(a, j, listener_fd);
	if (sock < 0)
		return sock;
	len = request_send(sock, request, request_len);
	if (!len)
		len = reply_read(sock, buf, cap, now_ms() + REPLY_WAIT_SEC * MSEC_PER_SEC);
	close(sock);
	return len;
}

enum agent_state {
	/* To be asked for the load: an agent that runs in the JVM takes the options again. */
	AGENT_ASK,
	/* The agent runs in the JVM and has applied what this load would hand it. */
	AGENT_RUNS,
	/* The agent applies values by itself and has yet to take this one. */
	AGENT_WATCHES,
	/* The JVM's whole answer names neither property: no agent runs in it. */
	AGENT_NONE,
};

/* The answer as the listener sent it, not cut at the end of a line or of the buffer. */
static bool properties_whole(const char *buf, size_t len)
{
	return len && len < PROPERTIES_MAX && buf[len - 1] == '\n';
}

/*
 * A JVM whose watch property has this value, and not the agent's, has an
 * agent that took the value and failed in it: the load asks it, and its
 * answer says why.
 */
static enum agent_state properties_state(const struct attach *a, const char *buf, size_t len)
{
	const char *val;
	size_t val_len;

	if (!java_attach_property_parse(buf, len, a->key, &val, &val_len) &&
	    span_equals_str(val, val_len, a->value))
		return AGENT_RUNS;
	if (a->watch && !java_attach_property_parse(buf, len, a->watch, &val, &val_len) &&
	    !span_equals_str(val, val_len, a->value))
		return AGENT_WATCHES;
	if (a->agents_only && properties_whole(buf, len) &&
	    java_attach_property_parse(buf, len, a->key, &val, &val_len) == -ENOENT &&
	    java_attach_property_parse(buf, len, a->watch, &val, &val_len) == -ENOENT)
		return AGENT_NONE;
	return AGENT_ASK;
}

/* A JVM that does not answer, or whose answer says nothing, is to be asked. */
static enum agent_state agent_state(struct attach *a, const struct jvm *j, int listener_fd)
{
	enum agent_state state = AGENT_ASK;
	ssize_t len;
	char *buf;

	buf = xmalloc(PROPERTIES_MAX);
	if (!buf)
		return AGENT_ASK;
	len = listener_ask(a, j, listener_fd, a->properties, a->properties_len, buf,
			   PROPERTIES_MAX);
	if (len >= 0)
		state = properties_state(a, buf, (size_t)len);
	xfree(buf, PROPERTIES_MAX);
	return state;
}

static const enum java_attach_result reply_result[] = {
	[JAVA_ATTACH_LOADED]		= JAVA_ATTACH_RESULT_LOADED,
	[JAVA_ATTACH_REFUSED]		= JAVA_ATTACH_RESULT_REFUSED,
	[JAVA_ATTACH_AGENT_FAILED]	= JAVA_ATTACH_RESULT_AGENT_FAILED,
	[JAVA_ATTACH_LOAD_FAILED]	= JAVA_ATTACH_RESULT_REFUSED,
};

static int agent_load(struct attach *a, const struct jvm *j, int listener_fd)
{
	struct java_attach_event ev = { .pid = j->pid };
	char buf[JAVA_ATTACH_REPLY_MAX];
	struct java_attach_reply reply;
	ssize_t len;
	int ret;

	len = listener_ask(a, j, listener_fd, a->request, a->request_len, buf, sizeof(buf));
	if (len < 0)
		return (int)len;
	ret = java_attach_reply_parse(buf, (size_t)len, &reply);
	if (ret)
		return ret;
	ev.result = reply_result[reply.outcome];
	ev.code = reply.code;
	ev.text = reply.text;
	ev.text_len = reply.text_len;
	a->cb(&ev, a->ctx);
	return 0;
}

static void jvm_load(struct attach *a, const struct jvm *j, int listener_fd)
{
	int ret = agent_load(a, j, listener_fd);

	if (ret)
		report_error(a, j, ret);
}

/* A JVM whose agent applies the value by itself is left to watches_wait(). */
static void jvm_attach(struct attach *a, struct jvm *j, int listener_fd)
{
	enum agent_state state = agent_state(a, j, listener_fd);

	if (a->fatal)
		return;
	if (state == AGENT_RUNS)
		report(a, j, JAVA_ATTACH_RESULT_PRESENT, 0);
	else if (state == AGENT_NONE)
		report(a, j, JAVA_ATTACH_RESULT_NO_AGENT, 0);
	else if (state == AGENT_WATCHES)
		j->watching = true;
	else
		jvm_load(a, j, listener_fd);
}

/* The JVMs whose listener is there are asked; how many still wait. */
static size_t attach_ready(struct attach *a, struct jvm *jvms, size_t n)
{
	size_t waiting = 0, i;
	int fd;

	for (i = 0; i < n && !a->fatal; i++) {
		if (!jvms[i].waiting)
			continue;
		fd = listener_open(&jvms[i]);
		if (fd < 0) {
			waiting++;
			continue;
		}
		jvms[i].waiting = false;
		jvm_attach(a, &jvms[i], fd);
		close(fd);
	}
	return waiting;
}

/*
 * An attach that takes long leaves the others their time: the JVMs are
 * looked at once more after the wait is over.
 */
static void attach_waiting(struct attach *a, struct jvm *jvms, size_t n)
{
	const struct timespec pause = { .tv_nsec = LISTENER_POLL_MS * NSEC_PER_MSEC };
	__s64 deadline = now_ms() + LISTENER_WAIT_MS;
	bool expired;
	size_t i;

	do {
		expired = now_ms() >= deadline;
		if (!attach_ready(a, jvms, n) || a->fatal)
			return;
		nanosleep(&pause, NULL);
	} while (!expired);
	for (i = 0; i < n; i++) {
		if (jvms[i].waiting && process_alive(jvms[i].pidfd))
			report(a, &jvms[i], JAVA_ATTACH_RESULT_NO_LISTENER, 0);
	}
}

static void watch_check(struct attach *a, struct jvm *j, bool expired)
{
	enum agent_state state;
	int fd;

	fd = listener_open(j);
	if (fd < 0) {
		j->watching = false;
		if (process_alive(j->pidfd))
			report(a, j, JAVA_ATTACH_RESULT_NO_LISTENER, 0);
		return;
	}
	state = agent_state(a, j, fd);
	if (a->fatal) {
		close(fd);
		return;
	}
	if (state == AGENT_RUNS) {
		j->watching = false;
		report(a, j, JAVA_ATTACH_RESULT_APPLIED, 0);
	} else if (state != AGENT_WATCHES || expired) {
		j->watching = false;
		jvm_load(a, j, fd);
	}
	close(fd);
}

static size_t watches_count(const struct jvm *jvms, size_t n)
{
	size_t watching = 0, i;

	for (i = 0; i < n; i++)
		watching += jvms[i].watching;
	return watching;
}

/*
 * Every agent that applies the value by itself reads it within a second
 * of its writing, so one wait covers the batch. A JVM whose agent has not
 * set the property by its end is asked for the load: its agent has not
 * read the value, or failed in it and says why in its answer.
 *
 * An agent that went past the value, to the index of another command that
 * ran meanwhile, looks the same as one that has yet to read it and is
 * waited for to the end. Java shields are expected to change from one
 * place, the tree or an administrator, so that case is only slow.
 */
static void watches_wait(struct attach *a, struct jvm *jvms, size_t n)
{
	const struct timespec pause = { .tv_nsec = WATCH_POLL_MS * NSEC_PER_MSEC };
	__s64 deadline = now_ms() + WATCH_WAIT_MS;
	bool expired;
	size_t i;

	while (watches_count(jvms, n) && !a->fatal) {
		nanosleep(&pause, NULL);
		expired = now_ms() >= deadline;
		for (i = 0; i < n && !a->fatal; i++) {
			if (jvms[i].watching)
				watch_check(a, &jvms[i], expired);
		}
	}
}

static void attach_batch(struct attach *a, const pid_t *pids, size_t n)
{
	struct jvm jvms[ATTACH_BATCH];
	size_t i;

	for (i = 0; i < n; i++)
		jvm_prepare(a, &jvms[i], pids[i]);
	attach_waiting(a, jvms, n);
	watches_wait(a, jvms, n);
	for (i = 0; i < n; i++)
		jvm_close(&jvms[i]);
}

/* The property "key=value" an agent sets, with its key apart for the lookup. */
static int attach_property(struct attach *a, const char *property)
{
	size_t key_len = span_until(property, strlen(property), "=");

	if (!key_len || !property[key_len])
		return -EINVAL;
	a->key = xstrndup(property, key_len);
	a->value = property + key_len + 1;
	return a->key ? 0 : -ENOMEM;
}

static int attach_requests(struct attach *a, const char *jar_path, const char *property)
{
	char *options = xasprintf("%u:%s", JAR_AGENT_VERSION, property);
	int ret;

	if (!options)
		return -ENOMEM;
	ret = java_attach_load_request(jar_path, options, a->request, sizeof(a->request));
	xstrfree(options);
	if (ret < 0)
		return ret;
	a->request_len = (size_t)ret;
	ret = java_attach_properties_request(a->properties, sizeof(a->properties));
	if (ret < 0)
		return ret;
	a->properties_len = (size_t)ret;
	return 0;
}

int java_attach_pids(const pid_t *pids, size_t n, const char *jar_path, const char *property,
		     const char *watch, bool agents_only, java_attach_cb cb, void *ctx)
{
	struct attach a = {
		.jar_path	= jar_path,
		.watch		= watch,
		.agents_only	= agents_only && watch,
		.cb		= cb,
		.ctx		= ctx,
	};
	size_t done, batch;
	int ret;

	ret = attach_requests(&a, jar_path, property);
	if (ret)
		return ret;
	if (stat(jar_path, &a.jar))
		return -errno;
	ret = attach_property(&a, property);
	if (ret)
		return ret;
	for (done = 0; done < n && !a.fatal; done += batch) {
		batch = min(n - done, ATTACH_BATCH);
		attach_batch(&a, pids + done, batch);
	}
	xstrfree(a.key);
	return a.fatal;
}

static int pids_add(pid_t **pids, size_t *n, size_t *cap, pid_t pid)
{
	size_t grown = *cap ? 2 * *cap : 256;
	pid_t *next;

	if (*n == *cap) {
		next = xreallocarray(*pids, *cap, grown, sizeof(**pids));
		if (!next)
			return -ENOMEM;
		*pids = next;
		*cap = grown;
	}
	(*pids)[(*n)++] = pid;
	return 0;
}

/* The process IDs /proc lists, this process left out. */
static int running_pids(pid_t **pids, size_t *n, size_t *cap)
{
	pid_t self = getpid();
	struct dirent *e;
	int ret = 0;
	__u64 pid;
	DIR *d;

	d = opendir("/proc");
	if (!d)
		return -errno;
	while (!ret && (e = readdir(d))) {
		if (parse_u64(e->d_name, strlen(e->d_name), INT_MAX, &pid) || (pid_t)pid == self)
			continue;
		ret = pids_add(pids, n, cap, (pid_t)pid);
	}
	closedir(d);
	return ret;
}

int java_attach_running(const char *jar_path, const char *property, const char *watch,
			bool agents_only, java_attach_cb cb, void *ctx)
{
	size_t n = 0, cap = 0;
	pid_t *pids = NULL;
	int ret;

	ret = running_pids(&pids, &n, &cap);
	if (!ret)
		ret = java_attach_pids(pids, n, jar_path, property, watch, agents_only, cb,
				       ctx);
	xfree(pids, cap * sizeof(*pids));
	return ret;
}
