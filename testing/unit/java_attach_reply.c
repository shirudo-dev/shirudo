// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The deadline of an answer from a JVM's attach listener, against a child
 * that sends it over a socket pair.
 */

#include <errno.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* For reply_read(), which java_attach_pids() calls with a fixed wait. */
#include "util/java_attach.c"
#include "unit.h"

#define DRIP_MS		20
/* The child ends on its own when the test does not end it. */
#define DRIP_SEC	10

static void sleep_ms(long ms)
{
	const struct timespec ts = { .tv_nsec = ms * NSEC_PER_MSEC };

	nanosleep(&ts, NULL);
}

/* A child that sends the text a byte at a time, over and over when asked to. */
static pid_t drip_start(const char *text, bool forever, int *sock)
{
	int pair[2];
	size_t i;
	pid_t pid;

	ASSERT_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, pair), 0);
	pid = fork();
	ASSERT_TRUE(pid >= 0);
	if (!pid) {
		close(pair[0]);
		alarm(DRIP_SEC);
		do {
			for (i = 0; text[i]; i++) {
				if (send(pair[1], text + i, 1, MSG_NOSIGNAL) != 1)
					_exit(1);
				sleep_ms(DRIP_MS);
			}
		} while (forever);
		_exit(0);
	}
	close(pair[1]);
	*sock = pair[0];
	return pid;
}

static void drip_end(pid_t pid, int sock)
{
	close(sock);
	kill(pid, SIGKILL);
	waitpid(pid, NULL, 0);
}

static void answer_that_comes_slowly_is_read_whole(void)
{
	char buf[16] = {};
	pid_t pid;
	int sock;

	pid = drip_start("0\nok", false, &sock);
	EXPECT_EQ(reply_read(sock, buf, sizeof(buf), now_ms() + 5000), 4);
	EXPECT_STREQ(buf, "0\nok");
	drip_end(pid, sock);
}

static void answer_that_does_not_end_is_given_up_at_the_deadline(void)
{
	char buf[4096];
	__s64 start;
	pid_t pid;
	int sock;

	pid = drip_start("x", true, &sock);
	start = now_ms();
	EXPECT_EQ(reply_read(sock, buf, sizeof(buf), start + 300), -ETIMEDOUT);
	EXPECT_LT(now_ms() - start, 2000);
	drip_end(pid, sock);
}

static void answer_is_not_read_past_the_buffer(void)
{
	char buf[3];
	pid_t pid;
	int sock;

	pid = drip_start("x", true, &sock);
	EXPECT_EQ(reply_read(sock, buf, sizeof(buf), now_ms() + 5000), 3);
	drip_end(pid, sock);
}

static void deadline_that_has_passed_reads_nothing(void)
{
	char buf[4];
	pid_t pid;
	int sock;

	pid = drip_start("x", true, &sock);
	EXPECT_EQ(reply_read(sock, buf, sizeof(buf), now_ms()), -ETIMEDOUT);
	drip_end(pid, sock);
}

static const struct unit_case cases[] = {
	UNIT_CASE(answer_that_comes_slowly_is_read_whole),
	UNIT_CASE(answer_that_does_not_end_is_given_up_at_the_deadline),
	UNIT_CASE(answer_is_not_read_past_the_buffer),
	UNIT_CASE(deadline_that_has_passed_reads_nothing),
	{}
};

UNIT_SUITE(java_attach_reply, cases);
