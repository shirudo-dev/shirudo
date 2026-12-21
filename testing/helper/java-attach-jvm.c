// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <limits.h>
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

	return len == sizeof(head) + jar_len + sizeof("=1:" PROPERTY) &&
	       !memcmp(req, head, sizeof(head)) && !memcmp(req + sizeof(head), jar, jar_len) &&
	       !memcmp(req + sizeof(head) + jar_len, "=1:" PROPERTY, sizeof("=1:" PROPERTY));
}

static bool request_is_properties(const char *req, size_t len)
{
	static const char want[] = "1\0properties\0\0\0";

	return len == sizeof(want) && !memcmp(req, want, len);
}

/* One client's request read and answered, as HotSpot's listener does: its length. */
static size_t client_serve(int sock, char *req, size_t cap, const char *answer)
{
	size_t len = 0, nuls = 0;
	int client;

	client = accept(sock, NULL, NULL);
	while (client >= 0 && nuls < REQUEST_NULS && len < cap) {
		if (read(client, req + len, 1) != 1)
			break;
		nuls += !req[len++];
	}
	if (client < 0 || write(client, answer, strlen(answer)) != (ssize_t)strlen(answer))
		len = 0;
	close(client);
	return len;
}

/* The properties to the first client, and the load's answer to a second one. */
static int listener_serve(const struct fake_jvm *fake, const char *jar)
{
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	char trigger[64], req[512];
	int sock, ret = FAKE_OK;
	size_t len;

	if (strsprintf(trigger, sizeof(trigger), "/tmp/.attach_pid%d", getpid()) < 0 ||
	    strsprintf(addr.sun_path, sizeof(addr.sun_path), "/tmp/.java_pid%d", getpid()) < 0 ||
	    access(trigger, F_OK))
		return FAKE_NO_TRIGGER;
	sock = socket(AF_UNIX, SOCK_STREAM, 0);
	if (sock < 0 || bind(sock, (struct sockaddr *)&addr, sizeof(addr)) || listen(sock, 1))
		return FAKE_FAILED;
	len = client_serve(sock, req, sizeof(req), fake->properties);
	if (!request_is_properties(req, len))
		ret = FAKE_BAD_REQUEST;
	if (!ret && fake->answer) {
		len = client_serve(sock, req, sizeof(req), fake->answer);
		if (!request_is_load_of_jar(req, len, jar))
			ret = FAKE_BAD_REQUEST;
	}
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

/* Ready fd, jar, libjvm fd (-1 to omit), SIGQUIT handler flag, properties, load reply. */
int main(int argc, char **argv)
{
	__s64 ready, libjvm_fd;
	struct fake_jvm fake = {};

	if (argc != 7 || parse_s64(argv[1], strlen(argv[1]), 0, INT_MAX, &ready) ||
	    parse_s64(argv[3], strlen(argv[3]), -1, INT_MAX, &libjvm_fd))
		return FAKE_FAILED;
	fake.handles_quit = !strcmp(argv[4], "1");
	fake.properties = argv[5];
	fake.answer = *argv[6] ? argv[6] : NULL;
	fake_jvm_run(&fake, (int)ready, argv[2], (int)libjvm_fd);
}
