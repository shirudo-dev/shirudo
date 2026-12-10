// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <fcntl.h>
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

#include "unit.h"
#include "netlink.h"
#include "netlink_test.h"

struct answers {
	__u32	count;
	__u32	bytes;
	__u8	first;
	int	result;
};

static int count_answer(const void *data, size_t len, void *ctx)
{
	struct answers *seen = ctx;

	if (!seen->count && len)
		seen->first = *(const __u8 *)data;
	seen->count++;
	seen->bytes += (__u32)len;
	return seen->result;
}

static int exchange_flagged(__u16 flags, struct answers *seen)
{
	struct nl_request req = {
		.hdr = {
			.nlmsg_len = NLMSG_LENGTH(4),
			.nlmsg_type = RTM_GETLINK,
			.nlmsg_flags = flags,
		},
		.data = "req",
	};

	return netlink_exchange(NETLINK_ROUTE, &req, count_answer, seen);
}

static int exchange(struct answers *seen)
{
	return exchange_flagged(NLM_F_REQUEST | NLM_F_DUMP, seen);
}

static void a_dump_hands_over_each_answer_until_done(void)
{
	struct {
		struct nlmsghdr	first;
		__u8		a[4];
		struct nlmsghdr	second;
		__u8		b[8];
	} two = {
		.first = { NLMSG_LENGTH(3), RTM_NEWLINK, NLM_F_MULTI, 1, 0 },
		.a = "abc",
		.second = { NLMSG_LENGTH(8), RTM_NEWLINK, NLM_F_MULTI, 1, 0 },
	};
	struct answers seen = {};

	fake_datagram(&two, sizeof(two));
	fake_message(RTM_NEWLINK, NLM_F_MULTI, "xy", 2);
	fake_done(0);
	fake_message(RTM_NEWLINK, NLM_F_MULTI, "left", 4);
	EXPECT_EQ(exchange(&seen), 0);
	EXPECT_UEQ(seen.count, 3);
	EXPECT_UEQ(seen.bytes, 3 + 8 + 2);
	EXPECT_UEQ(seen.first, 'a');
	EXPECT_UEQ(fake_kernel.taken, 3);
}

static void the_request_goes_out_as_given(void)
{
	struct answers seen = {};
	struct nlmsghdr sent;

	fake_done(0);
	EXPECT_EQ(exchange(&seen), 0);
	EXPECT_UEQ(fake_kernel.sockets, 1);
	EXPECT_EQ(fake_kernel.protocol, NETLINK_ROUTE);
	ASSERT_UEQ(fake_kernel.request_len, NLMSG_LENGTH(4));
	memcpy(&sent, fake_kernel.request, sizeof(sent));
	EXPECT_UEQ(sent.nlmsg_type, RTM_GETLINK);
	EXPECT_UEQ(sent.nlmsg_flags, NLM_F_REQUEST | NLM_F_DUMP);
	EXPECT_UEQ(sent.nlmsg_seq, 1);
	EXPECT_MEMEQ(fake_kernel.request + NLMSG_HDRLEN, "req", 4);
}

static void a_request_that_is_no_dump_takes_one_answer(void)
{
	struct answers seen = {};

	fake_message(RTM_NEWLINK, 0, "one", 3);
	fake_message(RTM_NEWLINK, 0, "two", 3);
	EXPECT_EQ(exchange_flagged(NLM_F_REQUEST, &seen), 0);
	EXPECT_UEQ(seen.count, 1);
	EXPECT_UEQ(fake_kernel.taken, 1);
}

/* The netdev family of generic netlink answers a dump this way. */
static void a_dump_ends_at_done_whatever_its_answers_are_flagged(void)
{
	struct answers seen = {};

	fake_message(RTM_NEWLINK, 0, "one", 3);
	fake_message(RTM_NEWLINK, NLM_F_MULTI, "two", 3);
	fake_message(RTM_NEWLINK, 0, "three", 5);
	fake_done(0);
	EXPECT_EQ(exchange(&seen), 0);
	EXPECT_UEQ(seen.count, 3);
	EXPECT_UEQ(fake_kernel.taken, 4);
}

static void the_receiver_ends_the_exchange(void)
{
	struct answers seen = { .result = -ECANCELED };

	fake_message(RTM_NEWLINK, NLM_F_MULTI, "one", 3);
	fake_message(RTM_NEWLINK, NLM_F_MULTI, "two", 3);
	fake_done(0);
	EXPECT_EQ(exchange(&seen), -ECANCELED);
	EXPECT_UEQ(seen.count, 1);
}

static int answered_with_error(int error)
{
	struct nlmsgerr err = { .error = error };
	struct answers seen = {};
	int ret;

	fake_message(NLMSG_ERROR, 0, &err, sizeof(err));
	ret = exchange(&seen);
	EXPECT_UEQ(seen.count, 0);
	return ret;
}

static void an_error_answer_is_the_result(void)
{
	EXPECT_EQ(answered_with_error(-EPERM), -EPERM);
	EXPECT_EQ(answered_with_error(0), 0);
	EXPECT_EQ(answered_with_error(EPERM), -EBADMSG);
}

static int done_with(int status)
{
	struct answers seen = {};

	fake_message(RTM_NEWLINK, NLM_F_MULTI, "one", 3);
	fake_done(status);
	return exchange(&seen);
}

static void a_dump_the_kernel_cut_short_asks_to_start_over(void)
{
	EXPECT_EQ(done_with(-EMSGSIZE), -EAGAIN);
	EXPECT_EQ(done_with(-EIO), -EIO);
	EXPECT_EQ(done_with(1), -EBADMSG);
}

static void a_dump_a_change_interrupted_asks_to_start_over(void)
{
	struct answers seen = {};

	fake_message(RTM_NEWLINK, NLM_F_MULTI, "one", 3);
	fake_message(RTM_NEWLINK, NLM_F_MULTI | NLM_F_DUMP_INTR, "two", 3);
	fake_done(0);
	EXPECT_EQ(exchange(&seen), -EAGAIN);
	EXPECT_UEQ(seen.count, 1);
}

static void a_done_without_a_status_ends_the_dump(void)
{
	struct answers seen = {};

	fake_message(NLMSG_DONE, NLM_F_MULTI, NULL, 0);
	EXPECT_EQ(exchange(&seen), 0);
}

static void only_the_kernel_answers(void)
{
	struct nlmsghdr other = {
		NLMSG_LENGTH(0), RTM_NEWLINK, NLM_F_MULTI, 2, 0,
	};
	struct nlmsghdr hdr = other;
	struct answers seen = {};

	hdr.nlmsg_seq = 1;
	fake_datagram_from(4711, &hdr, sizeof(hdr));
	EXPECT_EQ(exchange(&seen), -EBADMSG);
	fake_datagram(&other, sizeof(other));
	EXPECT_EQ(exchange(&seen), -EBADMSG);
	EXPECT_UEQ(seen.count, 0);
}

static int answered_with(const void *data, size_t len)
{
	struct answers seen = {};
	int ret;

	fake_datagram(data, len);
	ret = exchange(&seen);
	EXPECT_UEQ(seen.count, 0);
	return ret;
}

static void a_malformed_answer_is_refused(void)
{
	struct nlmsghdr hdr = { NLMSG_LENGTH(0), RTM_NEWLINK, NLM_F_MULTI, 1, 0 };
	struct {
		struct nlmsghdr	hdr;
		__u8		payload[2];
	} done = { { NLMSG_LENGTH(2), NLMSG_DONE, NLM_F_MULTI, 1, 0 }, {} };
	struct {
		struct nlmsghdr	hdr;
		__u8		payload[4];
	} error = { { NLMSG_LENGTH(4), NLMSG_ERROR, 0, 1, 0 }, {} };

	EXPECT_EQ(answered_with(&hdr, 0), -EBADMSG);
	EXPECT_EQ(answered_with(&hdr, sizeof(hdr) - 1), -EBADMSG);
	hdr.nlmsg_len = sizeof(hdr) - 1;
	EXPECT_EQ(answered_with(&hdr, sizeof(hdr)), -EBADMSG);
	hdr.nlmsg_len = sizeof(hdr) + 1;
	EXPECT_EQ(answered_with(&hdr, sizeof(hdr)), -EBADMSG);
	EXPECT_EQ(answered_with(&done, sizeof(done)), -EBADMSG);
	EXPECT_EQ(answered_with(&error, sizeof(error)), -EBADMSG);
}

static void a_silent_kernel_times_out(void)
{
	struct answers seen = {};

	EXPECT_EQ(exchange(&seen), -ETIMEDOUT);
	fake_message(RTM_NEWLINK, NLM_F_MULTI, "one", 3);
	EXPECT_EQ(exchange(&seen), -ETIMEDOUT);
	EXPECT_UEQ(seen.count, 1);
}

static void a_datagram_gets_the_room_it_needs(void)
{
	static __u8 large[(1U << 20) + NLMSG_HDRLEN];
	struct nlmsghdr hdr = { 0, RTM_NEWLINK, NLM_F_MULTI, 1, 0 };
	struct answers seen = {};

	hdr.nlmsg_len = 1U << 20;
	memcpy(large, &hdr, sizeof(hdr));
	fake_datagram(large, 1U << 20);
	fake_done(0);
	EXPECT_EQ(exchange(&seen), 0);
	EXPECT_UEQ(seen.bytes, (1U << 20) - NLMSG_HDRLEN);

	fake_datagram(large, sizeof(large));
	EXPECT_EQ(exchange(&seen), -EMSGSIZE);
}

struct attrs {
	struct nlattr	first;
	char		a[4];
	struct nlattr	nest;
	char		b[8];
	struct nlattr	again;
	char		c[4];
};

static void the_first_attribute_of_a_type_is_found(void)
{
	struct attrs attrs = {
		.first = { NLA_HDRLEN + 4, 7 },
		.a = "one",
		.nest = { NLA_HDRLEN + 8, 9 | NLA_F_NESTED },
		.b = "nested",
		.again = { NLA_HDRLEN + 3, 7 },
		.c = "two",
	};
	const __u8 *bytes = (const __u8 *)&attrs;
	size_t len = 77;

	EXPECT_TRUE(netlink_attr_first(bytes, sizeof(attrs), 7, &len) ==
		    (const __u8 *)attrs.a);
	EXPECT_UEQ(len, 4);
	EXPECT_TRUE(netlink_attr_first(bytes, sizeof(attrs), 9, &len) ==
		    (const __u8 *)attrs.b);
	EXPECT_UEQ(len, 8);
	EXPECT_TRUE(netlink_attr_first(bytes + 8, sizeof(attrs) - 8, 7, &len) ==
		    (const __u8 *)attrs.c);
	EXPECT_UEQ(len, 3);

	len = 77;
	EXPECT_TRUE(!netlink_attr_first(bytes, sizeof(attrs), 8, &len));
	EXPECT_TRUE(!netlink_attr_first(bytes, 0, 7, &len));
	EXPECT_TRUE(!netlink_attr_first(bytes, NLA_HDRLEN + 3, 7, &len));
	EXPECT_TRUE(!netlink_attr_first(bytes + 8, sizeof(attrs) - 8 - 2, 7, &len));
	EXPECT_UEQ(len, 77);
}

static void the_walk_ends_at_an_attribute_that_does_not_fit(void)
{
	struct attrs attrs = {
		.first = { NLA_HDRLEN + 4, 7 },
		.nest = { NLA_HDRLEN + 8, 9 },
		.again = { NLA_HDRLEN + 3, 5 },
	};
	const __u8 *bytes = (const __u8 *)&attrs;
	size_t len = 77;

	attrs.nest.nla_len = NLA_HDRLEN - 1;
	EXPECT_TRUE(!netlink_attr_first(bytes, sizeof(attrs), 5, &len));
	attrs.nest.nla_len = sizeof(attrs) - 8 + 1;
	EXPECT_TRUE(!netlink_attr_first(bytes, sizeof(attrs), 5, &len));
	attrs.nest.nla_len = NLA_HDRLEN + 8;
	attrs.again.nla_len = NLA_HDRLEN + 5;
	EXPECT_TRUE(!netlink_attr_first(bytes, sizeof(attrs), 5, &len));
	EXPECT_UEQ(len, 77);
	EXPECT_TRUE(netlink_attr_first(bytes, sizeof(attrs), 9, &len) ==
		    (const __u8 *)attrs.b);
}

#define ACTIVATION_FD	3

static void activation_env(pid_t pid, const char *fds)
{
	char text[32];

	snprintf(text, sizeof(text), "%d", (int)pid);
	setenv("LISTEN_PID", text, 1);
	setenv("LISTEN_FDS", fds, 1);
}

/* A socket the kernel gave, not the fake one, as descriptor 3. */
static void activation_fd(int domain, int protocol)
{
	int fd = __real_socket(domain, domain == AF_NETLINK ? SOCK_RAW : SOCK_DGRAM,
			       protocol);

	ASSERT_TRUE(fd >= 0);
	if (fd == ACTIVATION_FD)
		return;
	ASSERT_EQ(dup2(fd, ACTIVATION_FD), ACTIVATION_FD);
	close(fd);
}

static void the_activation_socket_is_the_one_systemd_names_for_this_process(void)
{
	activation_fd(AF_NETLINK, NETLINK_ROUTE);
	unsetenv("LISTEN_PID");
	unsetenv("LISTEN_FDS");
	EXPECT_EQ(netlink_activation_socket(NETLINK_ROUTE), -ENOENT);
	activation_env(getppid(), "1");
	EXPECT_EQ(netlink_activation_socket(NETLINK_ROUTE), -ENOENT);
	activation_env(getpid(), "0");
	EXPECT_EQ(netlink_activation_socket(NETLINK_ROUTE), -ENOENT);
	activation_env(getpid(), "2");
	EXPECT_EQ(netlink_activation_socket(NETLINK_ROUTE), -ENOENT);
	activation_env(getpid(), " 1");
	EXPECT_EQ(netlink_activation_socket(NETLINK_ROUTE), -ENOENT);
	unsetenv("LISTEN_FDS");
	EXPECT_EQ(netlink_activation_socket(NETLINK_ROUTE), -ENOENT);
	EXPECT_EQ(fcntl(ACTIVATION_FD, F_GETFD), 0);
	activation_env(getpid(), "1");
	EXPECT_EQ(netlink_activation_socket(NETLINK_ROUTE), ACTIVATION_FD);
	EXPECT_EQ(fcntl(ACTIVATION_FD, F_GETFD), FD_CLOEXEC);
}

static void the_activation_socket_reports_no_overflow_from_then_on(void)
{
	socklen_t len = sizeof(int);
	int on = 0;

	activation_env(getpid(), "1");
	activation_fd(AF_NETLINK, NETLINK_ROUTE);
	ASSERT_EQ(getsockopt(ACTIVATION_FD, SOL_NETLINK, NETLINK_NO_ENOBUFS, &on, &len), 0);
	EXPECT_EQ(on, 0);
	ASSERT_EQ(netlink_activation_socket(NETLINK_ROUTE), ACTIVATION_FD);
	ASSERT_EQ(getsockopt(ACTIVATION_FD, SOL_NETLINK, NETLINK_NO_ENOBUFS, &on, &len), 0);
	EXPECT_EQ(on, 1);
	close(ACTIVATION_FD);
}

static void no_activation_fd(void)
{
	close(ACTIVATION_FD);
}

static void the_activation_socket_is_a_netlink_socket_of_the_protocol(void)
{
	activation_env(getpid(), "1");
	no_activation_fd();
	EXPECT_EQ(netlink_activation_socket(NETLINK_ROUTE), -ENOTSOCK);
	activation_fd(AF_UNIX, 0);
	EXPECT_EQ(netlink_activation_socket(NETLINK_ROUTE), -ENOTSOCK);
	activation_fd(AF_NETLINK, NETLINK_GENERIC);
	EXPECT_EQ(netlink_activation_socket(NETLINK_ROUTE), -ENOTSOCK);
	EXPECT_EQ(netlink_activation_socket(NETLINK_GENERIC), ACTIVATION_FD);
}

static __s64 now_ms(void)
{
	struct timespec now;

	clock_gettime(CLOCK_MONOTONIC, &now);
	return (__s64)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

static void datagram_pair(int pair[2])
{
	ASSERT_EQ(socketpair(AF_UNIX, SOCK_DGRAM, 0, pair), 0);
}

static void expect_empty(int fd)
{
	char byte;

	EXPECT_EQ(__real_recv(fd, &byte, sizeof(byte), MSG_DONTWAIT), -1);
	EXPECT_EQ(errno, EAGAIN);
}

static void a_drain_drops_what_is_queued(void)
{
	int pair[2];

	datagram_pair(pair);
	ASSERT_EQ(write(pair[1], "first", 5), 5);
	ASSERT_EQ(write(pair[1], "", 0), 0);
	ASSERT_EQ(write(pair[1], "third", 5), 5);
	EXPECT_EQ(netlink_drain(pair[0], 20, 2000), 3);
	expect_empty(pair[0]);
}

static void a_drain_of_an_empty_socket_does_not_wait(void)
{
	__s64 start;
	int pair[2];

	datagram_pair(pair);
	start = now_ms();
	EXPECT_EQ(netlink_drain(pair[0], 20000, 20000), 0);
	EXPECT_TRUE(now_ms() - start < 10000);
}

static int closed_fd(void)
{
	int fd = open("/dev/null", O_RDONLY);

	ASSERT_TRUE(fd >= 0);
	close(fd);
	return fd;
}

static void a_drain_of_what_is_no_socket_fails(void)
{
	int fd;

	fd = open("/dev/null", O_RDONLY);
	ASSERT_TRUE(fd >= 0);
	EXPECT_EQ(netlink_drain(fd, 20, 2000), -ENOTSOCK);
	close(fd);
	EXPECT_EQ(netlink_drain(closed_fd(), 20, 2000), -EBADF);
}

/* Sends count datagrams gap_ms apart, or without an end for a count of 0. */
static pid_t sender(int fd, __u32 count, __u32 gap_ms)
{
	struct timespec gap = { .tv_nsec = (long)gap_ms * 1000000 };
	pid_t pid = fork();
	__u32 i;

	if (pid)
		return pid;
	for (i = 0; !count || i < count; i++) {
		nanosleep(&gap, NULL);
		if (write(fd, "more", 4) != 4)
			_exit(1);
	}
	_exit(0);
}

static void a_drain_waits_for_what_follows(void)
{
	int pair[2], status;
	pid_t pid;

	datagram_pair(pair);
	ASSERT_EQ(write(pair[1], "first", 5), 5);
	pid = sender(pair[1], 5, 20);
	ASSERT_TRUE(pid > 0);
	EXPECT_EQ(netlink_drain(pair[0], 2000, 30000), 6);
	EXPECT_EQ(waitpid(pid, &status, WNOHANG), pid);
	expect_empty(pair[0]);
}

static void a_drain_ends_under_a_sender_that_never_stops(void)
{
	__s64 start, took;
	int pair[2], dropped;
	pid_t pid;

	datagram_pair(pair);
	ASSERT_EQ(write(pair[1], "first", 5), 5);
	pid = sender(pair[1], 0, 0);
	ASSERT_TRUE(pid > 0);
	start = now_ms();
	dropped = netlink_drain(pair[0], 10000, 300);
	took = now_ms() - start;
	kill(pid, SIGKILL);
	waitpid(pid, NULL, 0);
	EXPECT_TRUE(dropped > 1);
	EXPECT_TRUE(took >= 300);
	EXPECT_TRUE(took < 10000);
}

#define OVERFLOW_DATAGRAMS	512

static const struct sockaddr_nl overflow_group = {
	.nl_family = AF_NETLINK,
	.nl_groups = 1,
};

/* A socket that hears the group and holds a few of the datagrams sent to it. */
static int overflow_listener(void)
{
	int fd, small = 1;

	fd = __real_socket(AF_NETLINK, SOCK_RAW, NETLINK_USERSOCK);
	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ(setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &small, sizeof(small)), 0);
	ASSERT_EQ(bind(fd, (const struct sockaddr *)&overflow_group,
		       sizeof(overflow_group)), 0);
	return fd;
}

/* The kernel answers each send for itself, whatever the listeners took. */
static void overflow_listeners(void)
{
	struct {
		struct nlmsghdr	hdr;
		__u8		payload[1024];
	} msg = { .hdr = { .nlmsg_len = sizeof(msg), .nlmsg_type = NLMSG_MIN_TYPE } };
	int fd = __real_socket(AF_NETLINK, SOCK_RAW, NETLINK_USERSOCK);
	__u32 i;

	ASSERT_TRUE(fd >= 0);
	for (i = 0; i < OVERFLOW_DATAGRAMS; i++)
		__real_sendto(fd, &msg, sizeof(msg), 0,
			      (const struct sockaddr *)&overflow_group,
			      sizeof(overflow_group));
	close(fd);
}

static bool overflow_pending(int fd)
{
	struct pollfd queue = { .fd = fd, .events = POLLIN };

	return poll(&queue, 1, 0) == 1 && (queue.revents & POLLERR);
}

/* What a socket that took the same datagrams as the drained one holds. */
static int count_queued(int fd)
{
	int queued = 0;
	char byte;

	while (__real_recv(fd, &byte, sizeof(byte), MSG_DONTWAIT) >= 0 ||
	       errno == ENOBUFS)
		queued++;
	return queued;
}

static void a_drain_takes_an_overflow_for_one_datagram(void)
{
	int drained, twin, queued;

	if (geteuid())
		unit_skip("needs root to join a netlink group");
	if (unshare(CLONE_NEWNET))
		unit_skip("needs a network namespace of its own");
	drained = overflow_listener();
	twin = overflow_listener();
	overflow_listeners();
	ASSERT_TRUE(overflow_pending(drained));
	queued = count_queued(twin);
	EXPECT_TRUE(queued > 1);
	EXPECT_TRUE(queued < OVERFLOW_DATAGRAMS);
	EXPECT_EQ(netlink_drain(drained, 20, 2000), queued);
	EXPECT_TRUE(!overflow_pending(drained));
	expect_empty(drained);
}

static const struct unit_case cases[] = {
	UNIT_CASE(a_dump_hands_over_each_answer_until_done),
	UNIT_CASE(the_request_goes_out_as_given),
	UNIT_CASE(a_request_that_is_no_dump_takes_one_answer),
	UNIT_CASE(a_dump_ends_at_done_whatever_its_answers_are_flagged),
	UNIT_CASE(the_receiver_ends_the_exchange),
	UNIT_CASE(an_error_answer_is_the_result),
	UNIT_CASE(a_dump_the_kernel_cut_short_asks_to_start_over),
	UNIT_CASE(a_dump_a_change_interrupted_asks_to_start_over),
	UNIT_CASE(a_done_without_a_status_ends_the_dump),
	UNIT_CASE(only_the_kernel_answers),
	UNIT_CASE(a_malformed_answer_is_refused),
	UNIT_CASE(a_silent_kernel_times_out),
	UNIT_CASE(a_datagram_gets_the_room_it_needs),
	UNIT_CASE(the_first_attribute_of_a_type_is_found),
	UNIT_CASE(the_walk_ends_at_an_attribute_that_does_not_fit),
	UNIT_CASE(the_activation_socket_is_the_one_systemd_names_for_this_process),
	UNIT_CASE(the_activation_socket_reports_no_overflow_from_then_on),
	UNIT_CASE(the_activation_socket_is_a_netlink_socket_of_the_protocol),
	UNIT_CASE(a_drain_drops_what_is_queued),
	UNIT_CASE(a_drain_of_an_empty_socket_does_not_wait),
	UNIT_CASE(a_drain_of_what_is_no_socket_fails),
	UNIT_CASE(a_drain_waits_for_what_follows),
	UNIT_CASE(a_drain_ends_under_a_sender_that_never_stops),
	UNIT_CASE(a_drain_takes_an_overflow_for_one_datagram),
	{}
};

UNIT_SUITE(netlink, cases);
