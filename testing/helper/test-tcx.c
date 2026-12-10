// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The tcx chain of a device against the kernel. order, rules, reorder,
 * foreign, full and place run util/tcx.c on a dummy device in a network
 * namespace of their own and exit 77 where that cannot be had; chain and
 * denied read the chain of a device of the caller's namespace on a target.
 */

#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <linux/if_link.h>
#include <linux/rtnetlink.h>
#include <bpf/bpf.h>

#include <shirudo/misc.h>

#include "netlink.h"
#include "tcx.h"
#include "xdp.h"

#define EXIT_UNAVAILABLE	77
#define DEVICE			"tcxtest0"

static int fail(const char *what, int err)
{
	fprintf(stderr, "test-tcx: %s: %s\n", what,
		err < 0 ? strerror(-err) : tcx_attach_strerror(err));
	return 1;
}

static int unavailable(const char *what, int err)
{
	fprintf(stderr, "test-tcx: %s: %s\n", what, strerror(-err));
	return EXIT_UNAVAILABLE;
}

static void link_request(struct nl_request *req, __u16 type, __u16 flags,
			 __u32 ifindex)
{
	struct ifinfomsg ifi = { .ifi_index = (int)ifindex };

	*req = (struct nl_request){};
	req->hdr.nlmsg_type = type;
	req->hdr.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | flags;
	req->hdr.nlmsg_len = NLMSG_LENGTH(sizeof(ifi));
	memcpy(req->data, &ifi, sizeof(ifi));
}

static struct rtattr *attr_put(struct nl_request *req, __u16 type,
			       const void *data, size_t len)
{
	struct rtattr *attr;

	attr = (void *)((__u8 *)req + NLMSG_ALIGN(req->hdr.nlmsg_len));
	attr->rta_type = type;
	attr->rta_len = (__u16)RTA_LENGTH(len);
	if (len)
		memcpy(RTA_DATA(attr), data, len);
	req->hdr.nlmsg_len = NLMSG_ALIGN(req->hdr.nlmsg_len) +
			     RTA_ALIGN(attr->rta_len);
	return attr;
}

static int no_answer(const void *data, size_t len, void *ctx)
{
	return 0;
}

/* A dummy device of this namespace, with the index when one is given. */
static int dummy_add(const char *name, __u32 ifindex)
{
	static const char kind[] = "dummy";
	struct rtattr *info;
	struct nl_request req;

	link_request(&req, RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL, ifindex);
	attr_put(&req, IFLA_IFNAME, name, strlen(name) + 1);
	info = attr_put(&req, IFLA_LINKINFO, NULL, 0);
	attr_put(&req, IFLA_INFO_KIND, kind, sizeof(kind) - 1);
	info->rta_len = (__u16)((__u8 *)&req + req.hdr.nlmsg_len - (__u8 *)info);
	return netlink_exchange(NETLINK_ROUTE, &req, no_answer, NULL);
}

static int device_move(__u32 ifindex, int netns)
{
	struct nl_request req;
	__u32 fd = (__u32)netns;

	link_request(&req, RTM_NEWLINK, 0, ifindex);
	attr_put(&req, IFLA_NET_NS_FD, &fd, sizeof(fd));
	return netlink_exchange(NETLINK_ROUTE, &req, no_answer, NULL);
}

static int device_del(__u32 ifindex)
{
	struct nl_request req;

	link_request(&req, RTM_DELLINK, 0, ifindex);
	return netlink_exchange(NETLINK_ROUTE, &req, no_answer, NULL);
}

static int cls_prog_load(void)
{
	/* TCX_NEXT, with which the chain goes on to its next program. */
	const struct bpf_insn insns[] = {
		{ .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = BPF_REG_0,
		  .imm = -1 },
		{ .code = BPF_JMP | BPF_EXIT },
	};

	return bpf_prog_load(BPF_PROG_TYPE_SCHED_CLS, "tcx_next",
			     "Dual BSD/GPL", insns, ARRAY_SIZE(insns), NULL);
}

static int link_info(int link_fd, struct bpf_link_info *info)
{
	__u32 len = sizeof(*info);

	*info = (struct bpf_link_info){};
	return bpf_link_get_info_by_fd(link_fd, info, &len) ? -errno : 0;
}

/*
 * A link of a program of its own, which stays open until the helper ends:
 * 0 with its id, or what the attach returned.
 */
static int foreign_attach(__u32 ifindex, __u32 flags, __u32 relative_id,
			  __u32 *id)
{
	LIBBPF_OPTS(bpf_link_create_opts, opts, .flags = flags,
		    .tcx.relative_id = relative_id);
	struct bpf_link_info info;
	int prog_fd, link_fd, ret;

	prog_fd = cls_prog_load();
	if (prog_fd < 0)
		return prog_fd;
	link_fd = bpf_link_create(prog_fd, (int)ifindex, BPF_TCX_INGRESS, &opts);
	close(prog_fd);
	if (link_fd < 0)
		return link_fd;
	ret = link_info(link_fd, &info);
	*id = info.id;
	return ret;
}

static int member_add(struct tcx_members *members, const char *upatch,
		      __u32 program, const struct bpf_link_info *info)
{
	const struct tcx_member link = {
		.link_id = info->id, .program = program,
		.ifindex = info->tcx.ifindex, .type = info->tcx.attach_type,
		.upatch = upatch,
	};

	return tcx_members_add(members, &link);
}

static int prog_attach(struct tcx_members *members, __u32 ifindex,
		       int prog_fd, const char *upatch, __u32 program,
		       struct bpf_link_info *info, int *link_fd)
{
	int ret;

	ret = tcx_link_attach(prog_fd, ifindex, BPF_TCX_INGRESS, members,
			      upatch, program, link_fd);
	if (ret)
		return ret;
	ret = link_info(*link_fd, info);
	if (!ret)
		ret = member_add(members, upatch, program, info);
	return ret;
}

/* The same at the place util/tcx.c gives the program of a upatch. */
static int member_attach(struct tcx_members *members, __u32 ifindex,
			 const char *upatch, __u32 program,
			 struct bpf_link_info *info, int *link_fd)
{
	int prog_fd, ret;

	prog_fd = cls_prog_load();
	if (prog_fd < 0)
		return prog_fd;
	ret = prog_attach(members, ifindex, prog_fd, upatch, program, info,
			  link_fd);
	close(prog_fd);
	return ret;
}

static int member_id(struct tcx_members *members, __u32 ifindex,
		     const char *upatch, __u32 program, __u32 *id)
{
	struct bpf_link_info info;
	int link_fd, ret;

	ret = member_attach(members, ifindex, upatch, program, &info, &link_fd);
	*id = info.id;
	return ret;
}

static void print_ids(const char *label, const __u32 *ids, __u32 nr)
{
	__u32 i;

	fprintf(stderr, "test-tcx: %s:", label);
	for (i = 0; i < nr; i++)
		fprintf(stderr, " %u", ids[i]);
	fprintf(stderr, "\n");
}

static int expect_chain(__u32 ifindex, const __u32 *want, __u32 nr)
{
	struct tcx_chain chain;
	int ret;

	ret = tcx_chain_read(ifindex, BPF_TCX_INGRESS, &chain);
	if (ret)
		return fail("read the chain", ret);
	if (chain.count == nr &&
	    !memcmp(chain.link_ids, want, nr * sizeof(*want)))
		return 0;
	print_ids("links wanted", want, nr);
	print_ids("links in the chain", chain.link_ids, chain.count);
	return 1;
}

/* The index of a dummy device in a network namespace of the helper's own. */
static int private_device(__u32 *ifindex)
{
	struct tcx_chain chain;
	int fd, ret;

	if (unshare(CLONE_NEWNET))
		return unavailable("a network namespace", -errno);
	ret = dummy_add(DEVICE, 0);
	if (ret)
		return unavailable("a dummy device", ret);
	*ifindex = if_nametoindex(DEVICE);
	if (!*ifindex)
		return unavailable("the index of the dummy device", -errno);
	fd = cls_prog_load();
	if (fd < 0)
		return unavailable("a classifier program", fd);
	close(fd);
	ret = tcx_chain_read(*ifindex, BPF_TCX_INGRESS, &chain);
	if (ret)
		return unavailable("the tcx chain of the dummy device", ret);
	return 0;
}

static int check_order(__u32 ifindex)
{
	struct tcx_members members = {};
	__u32 a0, a1, b0, c0;
	int ret;

	ret = member_id(&members, ifindex, "b", 0, &b0);
	if (!ret)
		ret = member_id(&members, ifindex, "a", 1, &a1);
	if (!ret)
		ret = member_id(&members, ifindex, "c", 0, &c0);
	if (!ret)
		ret = member_id(&members, ifindex, "a", 0, &a0);
	if (ret)
		ret = fail("attach a program of a upatch", ret);
	else
		ret = expect_chain(ifindex, (__u32[]){ a0, a1, b0, c0 }, 4);
	tcx_members_free(&members);
	return ret;
}

static int check_rules(__u32 ifindex)
{
	struct tcx_members members = {};
	__u32 a0, b0, c0, z0;
	int ret;

	ret = member_id(&members, ifindex, "b", 0, &b0);
	if (!ret)
		ret = member_id(&members, ifindex, "c", 0, &c0);
	if (!ret)
		ret = tcx_members_add_rule(&members, "z", 0, true, "c");
	if (!ret)
		ret = member_id(&members, ifindex, "z", 0, &z0);
	if (!ret)
		ret = tcx_members_add_rule(&members, "a", 0, false, "c");
	if (!ret)
		ret = member_id(&members, ifindex, "a", 0, &a0);
	if (ret)
		ret = fail("attach a program of a upatch", ret);
	else
		ret = expect_chain(ifindex, (__u32[]){ b0, z0, c0, a0 }, 4);
	tcx_members_free(&members);
	return ret;
}

/* A link of a upatch with its program, which is attached again. */
struct held_link {
	const char	*upatch;
	int		prog_fd;
	int		link_fd;
	__u32		id;
};

static int held_attach(struct tcx_members *members, __u32 ifindex,
		       struct held_link *held)
{
	struct bpf_link_info info;
	int ret;

	ret = prog_attach(members, ifindex, held->prog_fd, held->upatch, 0,
			  &info, &held->link_fd);
	held->id = info.id;
	return ret;
}

/*
 * What a command does with a link out of place, with the close of the
 * last descriptor for the removal of the pin: the kernel takes the link
 * out of the chain some time later, and refuses its program until then.
 */
static int held_move(struct tcx_members *members, __u32 ifindex,
		     struct held_link *held)
{
	int ret;

	close(held->link_fd);
	tcx_members_remove(members, held->id);
	ret = tcx_link_released(ifindex, BPF_TCX_INGRESS, held->id);
	if (ret)
		return ret;
	return held_attach(members, ifindex, held);
}

static struct held_link *held_find(struct held_link *held, __u32 nr, __u32 id)
{
	__u32 i;

	for (i = 0; i < nr; i++) {
		if (held[i].id == id)
			return &held[i];
	}
	return NULL;
}

static int held_arrange(struct tcx_members *members, __u32 ifindex,
			struct held_link *held, __u32 nr, __u32 *moves)
{
	const struct tcx_member *misplaced[TCX_CHAIN_ROOM];
	struct held_link *link;
	struct tcx_chain chain;
	__u32 out;
	int ret;

	for (*moves = 0; *moves <= nr; (*moves)++) {
		ret = tcx_chain_read(ifindex, BPF_TCX_INGRESS, &chain);
		if (!ret)
			ret = tcx_chain_misplaced(&chain, members, misplaced, &out);
		if (ret || !out)
			return ret;
		link = held_find(held, nr, misplaced[0]->link_id);
		if (!link)
			return -ENOENT;
		ret = held_move(members, ifindex, link);
		if (ret)
			return ret;
	}
	return -EBUSY;
}

static int count_link(const struct tcx_member *link, void *ctx)
{
	__u32 *nr = ctx;

	(*nr)++;
	return 0;
}

static int expect_misplaced(struct tcx_members *members, __u32 want)
{
	__u32 nr = 0;
	int ret;

	ret = tcx_members_misplaced(members, count_link, &nr);
	if (ret)
		return fail("look for links out of place", ret);
	if (nr == want)
		return 0;
	fprintf(stderr, "test-tcx: %u links out of place, wanted %u\n", nr, want);
	return 1;
}

/* Rules that come with a later upatch put two of four links out of place. */
static int check_reorder(__u32 ifindex)
{
	struct held_link held[] = {
		{ .upatch = "a" }, { .upatch = "b" }, { .upatch = "c" },
		{ .upatch = "d" },
	};
	__u32 before[ARRAY_SIZE(held)], after[ARRAY_SIZE(held)], moves, i;
	struct tcx_members members = {};
	int ret = 0;

	for (i = 0; !ret && i < ARRAY_SIZE(held); i++) {
		held[i].prog_fd = cls_prog_load();
		ret = held[i].prog_fd < 0 ? held[i].prog_fd :
		      held_attach(&members, ifindex, &held[i]);
		before[i] = held[i].id;
	}
	if (ret)
		return fail("attach a program of a upatch", ret);
	if (expect_chain(ifindex, before, ARRAY_SIZE(before)) ||
	    expect_misplaced(&members, 0))
		return 1;

	/* a and c wait for d, so the links run as b d a c. */
	ret = tcx_members_add_rule(&members, "d", 0, true, "a");
	if (!ret)
		ret = tcx_members_add_rule(&members, "c", 0, false, "d");
	if (ret)
		return fail("add a rule", ret);
	if (expect_misplaced(&members, 2))
		return 1;
	ret = held_arrange(&members, ifindex, held, ARRAY_SIZE(held), &moves);
	if (ret)
		return fail("put the chain in order", ret);
	if (expect_misplaced(&members, 0))
		return 1;
	if (moves != 2 || held[0].id != before[0] || held[2].id != before[2]) {
		fprintf(stderr, "test-tcx: %u links moved, a or c among them\n",
			moves);
		return 1;
	}
	after[0] = held[1].id;
	after[1] = held[3].id;
	after[2] = held[0].id;
	after[3] = held[2].id;
	ret = expect_chain(ifindex, after, ARRAY_SIZE(after));
	tcx_members_free(&members);
	return ret;
}

static int check_foreign(__u32 ifindex)
{
	__u32 a0, b0, c0, d0, e0, first, between;
	struct tcx_members members = {};
	int ret;

	ret = member_id(&members, ifindex, "b", 0, &b0);
	if (!ret)
		ret = member_id(&members, ifindex, "d", 0, &d0);
	if (!ret)
		ret = foreign_attach(ifindex, BPF_F_BEFORE, 0, &first);
	if (!ret)
		ret = foreign_attach(ifindex, BPF_F_AFTER | BPF_F_LINK, b0,
				     &between);
	if (!ret)
		ret = member_id(&members, ifindex, "c", 0, &c0);
	if (!ret)
		ret = member_id(&members, ifindex, "a", 0, &a0);
	if (!ret)
		ret = member_id(&members, ifindex, "e", 0, &e0);
	if (ret) {
		ret = fail("attach a program", ret);
	} else {
		const __u32 want[] = { first, a0, b0, between, c0, d0, e0 };

		ret = expect_chain(ifindex, want, ARRAY_SIZE(want));
	}
	tcx_members_free(&members);
	return ret;
}

static int check_full(__u32 ifindex)
{
	struct tcx_members members = {};
	struct tcx_chain chain;
	__u32 id, i;
	int ret = 0;

	for (i = 0; !ret && i < TCX_CHAIN_FULL - 1; i++)
		ret = foreign_attach(ifindex, 0, 0, &id);
	if (!ret)
		ret = tcx_chain_read(ifindex, BPF_TCX_INGRESS, &chain);
	if (ret)
		return fail("fill the chain", ret);
	if (tcx_chain_full(&chain)) {
		fprintf(stderr, "test-tcx: a chain of %u programs is full\n",
			chain.count);
		return 1;
	}
	ret = member_id(&members, ifindex, "a", 0, &id);
	if (!ret)
		ret = tcx_chain_read(ifindex, BPF_TCX_INGRESS, &chain);
	if (ret) {
		ret = fail("attach the last program the chain takes", ret);
	} else if (!tcx_chain_full(&chain)) {
		fprintf(stderr, "test-tcx: a chain of %u programs is not full\n",
			chain.count);
		ret = 1;
	} else {
		ret = member_id(&members, ifindex, "b", 0, &id);
		if (ret != TCX_ERR_CHAIN_FULL)
			ret = fail("an attach to a full chain", ret);
		else
			ret = 0;
	}
	tcx_members_free(&members);
	return ret;
}

static int expect_place(const char *what, int link_fd, int want)
{
	struct bpf_link_info info;
	int place, ret;

	ret = link_info(link_fd, &info);
	if (ret)
		return fail("read the link", ret);
	place = tcx_link_place(info.tcx.ifindex, BPF_TCX_INGRESS, info.id);
	if (place == want)
		return 0;
	fprintf(stderr, "test-tcx: %s: place %d, wanted %d, ifindex %u\n",
		what, place, want, info.tcx.ifindex);
	return 1;
}

static int check_place(__u32 ifindex)
{
	struct tcx_members members = {};
	struct bpf_link_info info;
	int home, away, link_fd, ret;

	home = open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC);
	if (home < 0 || unshare(CLONE_NEWNET))
		return unavailable("a second network namespace", -errno);
	away = open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC);
	if (away < 0 || setns(home, CLONE_NEWNET))
		return unavailable("a second network namespace", -errno);

	ret = member_attach(&members, ifindex, "a", 0, &info, &link_fd);
	tcx_members_free(&members);
	if (ret)
		return fail("attach a program of a upatch", ret);
	if (expect_place("on its device", link_fd, LINK_HERE))
		return 1;
	if (tcx_link_place(ifindex, BPF_TCX_EGRESS, info.id) != LINK_AWAY ||
	    tcx_link_place(ifindex + 1000, BPF_TCX_INGRESS, info.id) != LINK_AWAY ||
	    tcx_link_place(0, BPF_TCX_INGRESS, info.id) != LINK_GONE) {
		fprintf(stderr, "test-tcx: a link is on a chain that does not hold it\n");
		return 1;
	}

	ret = device_move(ifindex, away);
	if (ret)
		return fail("move the device", ret);
	if (expect_place("its device moved away", link_fd, LINK_AWAY))
		return 1;
	ret = dummy_add("tcxtest1", ifindex);
	if (ret)
		return fail("add a device with the index of the one that left", ret);
	if (expect_place("another device has the index", link_fd, LINK_AWAY))
		return 1;

	if (setns(away, CLONE_NEWNET))
		return fail("enter the second namespace", -errno);
	ret = device_del(ifindex);
	if (setns(home, CLONE_NEWNET))
		return fail("return to the first namespace", -errno);
	if (ret)
		return fail("delete the device", ret);
	return expect_place("its device deleted", link_fd, LINK_GONE);
}

static int parse_direction(const char *name, enum bpf_attach_type *type)
{
	if (!strcmp(name, "ingress"))
		*type = BPF_TCX_INGRESS;
	else if (!strcmp(name, "egress"))
		*type = BPF_TCX_EGRESS;
	else
		return -EINVAL;
	return 0;
}

struct prog_chain {
	__u32	prog_ids[TCX_CHAIN_ROOM];
	__u32	link_ids[TCX_CHAIN_ROOM];
	__u32	count;
	__u64	revision;
};

static int prog_chain_read(__u32 ifindex, enum bpf_attach_type type,
			   struct prog_chain *chain)
{
	LIBBPF_OPTS(bpf_prog_query_opts, opts);

	*chain = (struct prog_chain){};
	opts.prog_ids = chain->prog_ids;
	opts.link_ids = chain->link_ids;
	opts.count = TCX_CHAIN_ROOM;
	if (bpf_prog_query_opts((int)ifindex, type, &opts))
		return -errno;
	chain->count = opts.count;
	chain->revision = opts.revision;
	return 0;
}

static int print_chain(__u32 ifindex, enum bpf_attach_type type)
{
	struct prog_chain chain;
	__u32 i;
	int ret;

	ret = prog_chain_read(ifindex, type, &chain);
	if (ret)
		return fail("read the chain", ret);
	for (i = 0; i < chain.count; i++)
		printf("%s%u", i ? " " : "", chain.prog_ids[i]);
	printf("\n");
	return 0;
}

/*
 * What a task without runtime authority is refused on a chain that holds
 * a program: its descriptor, the descriptor of its link, another link and
 * the attach and detach that take no link.
 */
static int check_denied(__u32 ifindex, enum bpf_attach_type type)
{
	LIBBPF_OPTS(bpf_prog_attach_opts, attach);
	LIBBPF_OPTS(bpf_prog_detach_opts, detach);
	struct prog_chain before, after;
	int fd, ret;

	ret = prog_chain_read(ifindex, type, &before);
	if (ret)
		return fail("read the chain", ret);
	if (!before.count || !before.link_ids[0]) {
		fprintf(stderr, "test-tcx: the chain holds no link\n");
		return 2;
	}
	fd = bpf_prog_get_fd_by_id(before.prog_ids[0]);
	if (fd >= 0) {
		close(fd);
		fprintf(stderr, "test-tcx: the descriptor of a classifier program was handed out\n");
		return 1;
	}
	if (fd != -EACCES)
		return fail("the descriptor of a classifier program", fd);
	fd = bpf_link_get_fd_by_id(before.link_ids[0]);
	if (fd >= 0) {
		close(fd);
		fprintf(stderr, "test-tcx: the descriptor of a tcx link was handed out\n");
		return 1;
	}
	if (fd != -EACCES)
		return fail("the descriptor of a tcx link", fd);
	ret = bpf_link_create(-1, (int)ifindex, type, NULL);
	if (ret != -EACCES)
		return fail("a link created without authority", ret);
	ret = bpf_prog_attach_opts(-1, (int)ifindex, type, &attach);
	if (ret != -EACCES)
		return fail("an attach without authority", ret);
	ret = bpf_prog_detach_opts(-1, (int)ifindex, type, &detach);
	if (ret != -EACCES)
		return fail("a detach without authority", ret);
	ret = prog_chain_read(ifindex, type, &after);
	if (ret)
		return fail("read the chain again", ret);
	if (after.count != before.count || after.revision != before.revision) {
		fprintf(stderr, "test-tcx: the chain changed\n");
		return 1;
	}
	return 0;
}

static int on_device(int argc, char **argv)
{
	enum bpf_attach_type type;
	__u32 ifindex;

	if (argc != 4 || parse_direction(argv[3], &type))
		return 2;
	ifindex = if_nametoindex(argv[2]);
	if (!ifindex)
		return 2;
	if (!strcmp(argv[1], "chain"))
		return print_chain(ifindex, type);
	return check_denied(ifindex, type);
}

int main(int argc, char **argv)
{
	static const struct {
		const char	*name;
		int		(*check)(__u32 ifindex);
	} checks[] = {
		{ "order", check_order },
		{ "rules", check_rules },
		{ "reorder", check_reorder },
		{ "foreign", check_foreign },
		{ "full", check_full },
		{ "place", check_place },
	};
	__u32 ifindex, i;
	int ret;

	if (argc < 2)
		return 2;
	if (!strcmp(argv[1], "chain") || !strcmp(argv[1], "denied"))
		return on_device(argc, argv);
	if (argc != 2)
		return 2;
	ret = private_device(&ifindex);
	if (ret || !strcmp(argv[1], "probe"))
		return ret;
	for (i = 0; i < ARRAY_SIZE(checks); i++) {
		if (!strcmp(argv[1], checks[i].name))
			return checks[i].check(ifindex);
	}
	return 2;
}
