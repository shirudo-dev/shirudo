// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * What shirudo does with the rtnetlink socket systemd passes it. Each
 * check queues device reports on such a socket in a network namespace of
 * its own, runs shirudo with the socket as descriptor 3 and looks at what
 * it left. Exits 77 where that namespace or a dummy device cannot be had.
 */

#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>

#include <shirudo/misc.h>
#include <shirudo/string.h>

#include "netdev.h"
#include "netlink.h"

#define EXIT_UNAVAILABLE	77
#define ACTIVATION_FD		3
#define BURST_DEVICES		32
/* DEVICE_REPORTS_QUIET_MS and DEVICE_REPORTS_WAIT_MS of shirudo.c. */
#define QUIET_MS		100
#define WAIT_MS			1000

struct left {
	__u32	reports;
	bool	overflow;
};

static int fail(const char *what)
{
	fprintf(stderr, "test-device-events: %s\n", what);
	return 1;
}

static int unavailable(const char *what, int err)
{
	fprintf(stderr, "test-device-events: %s: %s\n", what, strerror(-err));
	return EXIT_UNAVAILABLE;
}

static __s64 now_ms(void)
{
	struct timespec now;

	clock_gettime(CLOCK_MONOTONIC, &now);
	return (__s64)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

/* A socket as ListenNetlink=route 273 makes it, with room for one report when small. */
static int reports_open(bool small)
{
	struct sockaddr_nl group = {
		.nl_family = AF_NETLINK,
		.nl_groups = RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR,
	};
	int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE), room = 1, ret;

	if (fd < 0)
		return -errno;
	if ((small && setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &room, sizeof(room))) ||
	    bind(fd, (const struct sockaddr *)&group, sizeof(group))) {
		ret = -errno;
		close(fd);
		return ret;
	}
	return fd;
}

static int burst(const char *prefix)
{
	char name[IFNAMSIZ];
	__u32 i;
	int ret;

	for (i = 0; i < BURST_DEVICES; i++) {
		if (strsprintf(name, sizeof(name), "%s%u", prefix, i) < 0)
			return -ENAMETOOLONG;
		ret = dummy_add(name, 0);
		if (ret)
			return ret;
	}
	return 0;
}

static pid_t churn(void)
{
	pid_t pid = fork();

	if (pid)
		return pid;
	for (;;) {
		if (dummy_add("churn0", 0) ||
		    device_del(if_nametoindex("churn0")))
			_exit(1);
	}
}

static bool reports_pending(int fd, short events)
{
	struct pollfd queue = { .fd = fd, .events = POLLIN };

	return poll(&queue, 1, 5000) == 1 && (queue.revents & events);
}

static void reports_left(int fd, struct left *left)
{
	char byte;

	*left = (struct left){};
	for (;;) {
		if (recv(fd, &byte, sizeof(byte), MSG_DONTWAIT) >= 0)
			left->reports++;
		else if (errno == ENOBUFS)
			left->overflow = true;
		else
			return;
	}
}

/*
 * Runs `shirudo upatch reconcile --help`, which touches no state, with
 * the socket passed as systemd passes it to the process listen_pid names,
 * or to shirudo itself for a listen_pid of 0. Its exit status, or 128.
 */
static int run_shirudo(const char *shirudo, int reports, pid_t listen_pid,
		       __s64 *took_ms)
{
	__s64 start = now_ms();
	pid_t pid = fork();
	char text[16];
	int status;

	if (pid < 0)
		return 128;
	if (!pid) {
		int null = open("/dev/null", O_WRONLY);

		if (null < 0 || dup2(null, STDOUT_FILENO) < 0 ||
		    dup2(null, STDERR_FILENO) < 0 ||
		    (reports != ACTIVATION_FD &&
		     dup2(reports, ACTIVATION_FD) < 0) ||
		    strsprintf(text, sizeof(text), "%d",
			       listen_pid ? listen_pid : getpid()) < 0 ||
		    setenv("LISTEN_PID", text, 1) ||
		    setenv("LISTEN_FDS", "1", 1))
			_exit(126);
		execl(shirudo, shirudo, "upatch", "reconcile", "--help",
		      (char *)NULL);
		_exit(127);
	}
	if (waitpid(pid, &status, 0) != pid)
		return 128;
	*took_ms = now_ms() - start;
	return WIFEXITED(status) ? WEXITSTATUS(status) : 128;
}

static int check_burst(const char *shirudo)
{
	int reports = reports_open(false);
	struct left left;
	__s64 took;

	if (reports < 0 || burst("burst") || !reports_pending(reports, POLLIN))
		return fail("cannot queue a burst of device reports");
	if (run_shirudo(shirudo, reports, 0, &took))
		return fail("shirudo failed");
	reports_left(reports, &left);
	if (left.reports || left.overflow) {
		fprintf(stderr, "test-device-events: %u reports left queued\n",
			left.reports);
		return 1;
	}
	if (took < QUIET_MS)
		return fail("shirudo did not wait for the socket to stay quiet");
	return 0;
}

static int check_overflow(const char *shirudo)
{
	int reports = reports_open(true);
	struct left left;
	__s64 took;

	if (reports < 0 || burst("burst") || !reports_pending(reports, POLLERR))
		return fail("cannot overflow the socket with device reports");
	if (run_shirudo(shirudo, reports, 0, &took))
		return fail("shirudo failed");
	reports_left(reports, &left);
	if (left.overflow)
		return fail("the overflow is left on the socket");
	if (left.reports)
		return fail("reports are left queued behind the overflow");
	if (burst("later") || !reports_pending(reports, POLLIN))
		return fail("cannot overflow the socket a second time");
	if (reports_pending(reports, POLLERR))
		return fail("an overflow after shirudo took the socket is an error on it");
	reports_left(reports, &left);
	if (left.reports >= BURST_DEVICES)
		return fail("the second burst did not overflow the socket");
	return 0;
}

static int check_foreign(const char *shirudo)
{
	int reports = reports_open(false);
	struct left left;
	__s64 took;

	if (reports < 0 || burst("burst") || !reports_pending(reports, POLLIN))
		return fail("cannot queue a burst of device reports");
	if (run_shirudo(shirudo, reports, getpid(), &took))
		return fail("shirudo failed");
	reports_left(reports, &left);
	if (!left.reports)
		return fail("shirudo read a socket passed to another process");
	return 0;
}

static int check_churn(const char *shirudo)
{
	int reports = reports_open(false), status;
	pid_t pid;
	__s64 took;

	if (reports < 0)
		return fail("cannot open the socket");
	pid = churn();
	if (pid < 0 || !reports_pending(reports, POLLIN))
		return fail("cannot keep a device changing");
	status = run_shirudo(shirudo, reports, 0, &took);
	kill(pid, SIGKILL);
	waitpid(pid, NULL, 0);
	if (status)
		return fail("shirudo failed");
	if (took < WAIT_MS)
		return fail("shirudo went on while the device kept changing");
	if (took > 5 * WAIT_MS)
		return fail("shirudo waited past its limit for the device to stop changing");
	return 0;
}

int main(int argc, char **argv)
{
	static const struct {
		const char	*name;
		int		(*check)(const char *shirudo);
	} checks[] = {
		{ "burst", check_burst },
		{ "overflow", check_overflow },
		{ "foreign", check_foreign },
		{ "churn", check_churn },
	};
	__u32 i;
	int ret;

	if (argc < 2)
		return 2;
	if (unshare(CLONE_NEWNET))
		return unavailable("a network namespace", -errno);
	ret = dummy_add("probe0", 0);
	if (ret)
		return unavailable("a dummy device", ret);
	if (!strcmp(argv[1], "probe"))
		return 0;
	if (argc != 3)
		return 2;
	for (i = 0; i < ARRAY_SIZE(checks); i++) {
		if (!strcmp(argv[1], checks[i].name))
			return checks[i].check(argv[2]);
	}
	return 2;
}
