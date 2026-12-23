// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include <shirudo/string.h>

#include "java-attach-jvm.h"

#define REQUEST_NULS	5
/* A fake JVM leaves once no request came for this long. */
#define FAKE_IDLE_MS	1000
#define FAKE_HANGS_UP_SEC	20

static void no_handler(int sig)
{
}

static bool map_libjvm(int fd)
{
	void *mapping;

	mapping = mmap(NULL, FAKE_JVM_PAGE, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0);
	close(fd);
	return mapping != MAP_FAILED;
}

static bool request_is_load_of_jar(const char *req, size_t len, const char *jar)
{
	static const char head[] = "1\0load\0instrument\0false";
	size_t jar_len = strlen(jar);

	return len == sizeof(head) + jar_len + sizeof("=2:" PROPERTY) &&
	       !memcmp(req, head, sizeof(head)) && !memcmp(req + sizeof(head), jar, jar_len) &&
	       !memcmp(req + sizeof(head) + jar_len, "=2:" PROPERTY, sizeof("=2:" PROPERTY));
}

static bool request_is_properties(const char *req, size_t len)
{
	static const char want[] = "1\0properties\0\0\0";

	return len == sizeof(want) && !memcmp(req, want, len);
}

/* One client's request, as HotSpot's listener reads it: its length. */
static size_t request_read(int client, char *req, size_t cap)
{
	size_t len = 0, nuls = 0;

	while (nuls < REQUEST_NULS && len < cap) {
		if (read(client, req + len, 1) != 1)
			break;
		nuls += !req[len++];
	}
	return len;
}

static bool client_comes(int sock)
{
	struct pollfd p = { .fd = sock, .events = POLLIN };

	return poll(&p, 1, FAKE_IDLE_MS) == 1;
}

/*
 * What the JVM answers a request: its properties, the first time and
 * after, or the load's answer, after which it serves no more. NULL for a
 * request it must not get.
 */
static const char *answer_for(const struct fake_jvm *fake, const char *jar, const char *req,
			      size_t len, size_t asked, bool *loaded)
{
	if (request_is_properties(req, len))
		return asked && fake->properties_later ? fake->properties_later : fake->properties;
	if (!asked || !fake->answer || !request_is_load_of_jar(req, len, jar))
		return NULL;
	*loaded = true;
	return fake->answer;
}

/*
 * Never sleeps in accept(), to close the client before it has sent its
 * request. The alarm ends it when the test that started it is gone.
 */
static void hang_up_on_clients(int sock)
{
	int client;

	alarm(FAKE_HANGS_UP_SEC);
	for (;;) {
		client = accept(sock, NULL, NULL);
		if (client >= 0)
			close(client);
	}
}

/* Requests answered until a load, or until none comes for FAKE_IDLE_MS. */
static int listener_serve(const struct fake_jvm *fake, const char *jar)
{
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	char trigger[64], req[512];
	int sock, client, ret = FAKE_OK;
	bool loaded = false;
	const char *answer;
	size_t asked = 0;

	if (strsprintf(trigger, sizeof(trigger), "/tmp/.attach_pid%d", getpid()) < 0 ||
	    strsprintf(addr.sun_path, sizeof(addr.sun_path), "/tmp/.java_pid%d", getpid()) < 0 ||
	    access(trigger, F_OK))
		return FAKE_NO_TRIGGER;
	sock = socket(AF_UNIX, SOCK_STREAM, 0);
	if (sock < 0 || bind(sock, (struct sockaddr *)&addr, sizeof(addr)) || listen(sock, 1))
		return FAKE_FAILED;
	if (!strcmp(fake->properties, FAKE_HANGS_UP)) {
		if (fcntl(sock, F_SETFL, O_NONBLOCK))
			return FAKE_FAILED;
		hang_up_on_clients(sock);
	}
	while (!ret && !loaded && client_comes(sock)) {
		client = accept(sock, NULL, NULL);
		if (client < 0)
			break;
		answer = answer_for(fake, jar, req, request_read(client, req, sizeof(req)),
				    asked++, &loaded);
		if (!answer || write(client, answer, strlen(answer)) != (ssize_t)strlen(answer))
			ret = FAKE_BAD_REQUEST;
		close(client);
	}
	if (!ret && !asked)
		ret = FAKE_BAD_REQUEST;
	unlink(addr.sun_path);
	return ret;
}

static __noreturn void fake_jvm_run(const struct fake_jvm *fake, int ready,
				    const char *jar, int libjvm_fd)
{
	const struct sigaction act = {
		.sa_handler = fake->handles_quit ? no_handler : SIG_DFL,
	};
	const struct timespec patience = { .tv_sec = 20 };
	char state = FAKE_READY;
	sigset_t quit;

	sigemptyset(&quit);
	sigaddset(&quit, SIGQUIT);
	if (libjvm_fd >= 0 && !map_libjvm(libjvm_fd))
		state = FAKE_NOT_EXECUTABLE;
	if (sigprocmask(fake->handles_quit ? SIG_BLOCK : SIG_UNBLOCK, &quit, NULL) ||
	    sigaction(SIGQUIT, &act, NULL))
		_exit(FAKE_FAILED);
	if (write(ready, &state, 1) != 1 || state != FAKE_READY)
		_exit(FAKE_FAILED);
	close(ready);
	if (!fake->handles_quit || sigtimedwait(&quit, NULL, &patience) != SIGQUIT) {
		nanosleep(&patience, NULL);
		_exit(FAKE_OK);
	}
	_exit(listener_serve(fake, jar));
}

/*
 * Ready fd, jar, libjvm fd (-1 to omit), SIGQUIT handler flag, properties,
 * properties after the first request (empty for the same), load reply.
 */
int main(int argc, char **argv)
{
	__s64 ready, libjvm_fd;
	struct fake_jvm fake = {};

	if (argc != 8 || parse_s64(argv[1], strlen(argv[1]), 0, INT_MAX, &ready) ||
	    parse_s64(argv[3], strlen(argv[3]), -1, INT_MAX, &libjvm_fd))
		return FAKE_FAILED;
	fake.handles_quit = !strcmp(argv[4], "1");
	fake.properties = argv[5];
	fake.properties_later = *argv[6] ? argv[6] : NULL;
	fake.answer = *argv[7] ? argv[7] : NULL;
	fake_jvm_run(&fake, (int)ready, argv[2], (int)libjvm_fd);
}
