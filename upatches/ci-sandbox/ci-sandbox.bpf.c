// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * ci-sandbox: a task that carries a sandbox's policy bit sends only to
 * the peers its sandbox names, opens no file labeled as one of its
 * secrets, starts a program with a variable its sandbox lists only if the
 * program is bound to it, and reads no task outside its job or holding a
 * variable it does not. gen_policy.py writes sandbox_policy.
 */
#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "policy.h"

char _license[] SEC("license") = "Dual BSD/GPL";

#define SANDBOX_MAX		32
#define SANDBOX_NET_MAX		128
#define SANDBOX_UNIX_MAX	32
#define SANDBOX_PATH_MAX	108
#define SANDBOX_PATH_WORDS	14
#define SANDBOX_ENV_MAX		32
#define SANDBOX_ENV_WORDS	8
#define SANDBOX_STRING_READ	256
#define SANDBOX_STRING_READS	65536

#define ANY_PORT		(-1)

#define E2BIG			7
#define ENOMEM			12
#define EACCES			13
#define ENODATA			61
#define EOPNOTSUPP		95
#define AF_UNSPEC		0
#define AF_UNIX			1
#define AF_INET			2
#define AF_INET6		10
#define AF_NETLINK		16
#define SOCK_TYPE_MASK		0xf
#define ETH_P_IP		0x0800
#define ETH_P_IPV6		0x86dd
#define SIN6_LEN_RFC2133	24
#define SKB_DROP		0
#define SKB_PASS		1

/* gen_policy.py packs these structs byte for byte. */
struct sandbox_secret_rule {
	__u64	sandbox;
	__u64	labels;
};

/* An address in network byte order, IPv4 as ::ffff:a.b.c.d. */
union sandbox_addr {
	__u8	bytes[16];
	__be32	words[4];
	__u64	halves[2];
};

struct sandbox_net_rule {
	__u64	sandboxes;
	__u64	addr[2];
	__u64	mask[2];
	__u16	port_first;
	__u16	port_last;
	__u8	reserved[4];
};

/* sun_path as the kernel keeps it: len bytes, the rest zero. */
struct sandbox_unix_rule {
	__u64	sandboxes;
	__u32	len;
	__u32	reserved;
	__u64	path[SANDBOX_PATH_WORDS];
};

/*
 * A variable that an environment table lists, or one of env_loaders, which
 * no program gets beside a listed one. name holds "<NAME>=", or a prefix
 * alone, zero-padded, and mask covers its bytes.
 */
struct sandbox_env_rule {
	__u64	sandboxes;
	__u64	programs;
	__u64	name[SANDBOX_ENV_WORDS];
	__u64	mask[SANDBOX_ENV_WORDS];
};

struct sandbox_policy {
	__u64	sandboxes;
	__u64	net_enforced;
	__u64	unix_enforced;
	__u64	secret_enforced;
	__u64	env_enforced;
	__u64	env_loaders;
	__u32	nr_secret;
	__u32	nr_net;
	__u32	nr_unix;
	__u32	nr_env;
	struct sandbox_secret_rule	secret[SANDBOX_MAX];
	struct sandbox_net_rule		net[SANDBOX_NET_MAX];
	struct sandbox_unix_rule	peer[SANDBOX_UNIX_MAX];
	struct sandbox_env_rule		env[SANDBOX_ENV_MAX];
};

const volatile struct sandbox_policy sandbox_policy = {};

struct sandbox_label {
	__u64	bits;
};

/*
 * A task starts a job when an exec brings it a sandbox it was not in, and
 * the tasks it starts are in that job. Job 0 holds the tasks that entered
 * a sandbox before the load. A task holds the listed variables that its
 * last exec brought, or all of its sandboxes' when that exec started the
 * job, and execing has those of the exec under way.
 */
struct sandbox_job {
	__u64	id;
	__u64	sandboxes;
	__u64	held;
	__u64	execing;
};

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct sandbox_job);
} sandbox_jobs SEC(".maps");

/* The job of the task that created a Unix socket. */
struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, __u64);
} sandbox_sock_jobs SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} sandbox_last_job SEC(".maps");

/* bpf_dynptr_from_mem() takes map memory only, and the open hook sleeps. */
struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct sandbox_label);
} sandbox_label SEC(".maps");

int bpf_get_file_xattr(struct file *file, const char *name__str,
		       struct bpf_dynptr *value_p) __ksym;
void *bpf_rdonly_cast(const void *obj__ign, __u32 btf_id__k) __ksym;
int bpf_copy_from_user_mm_str(void *dst, __u32 dst__sz,
			      const void *unsafe_ptr__ign, struct mm_struct *mm,
			      __u64 flags) __ksym;

static __always_inline __u64 task_sandboxes(struct task_struct *task)
{
	struct task_policy *policy;

	policy = bpf_task_storage_get(&shirudo_task_policy, task, NULL, 0);
	return policy ? policy->active & sandbox_policy.sandboxes : 0;
}

static __always_inline __u64 current_sandboxes(void)
{
	return task_sandboxes(bpf_get_current_task_btf());
}

static __always_inline __u64 task_job(struct task_struct *task)
{
	struct sandbox_job *job;

	job = bpf_task_storage_get(&sandbox_jobs, task, NULL, 0);
	return job ? job->id : 0;
}

static __always_inline __u64 current_job(void)
{
	return task_job(bpf_get_current_task_btf());
}

static __always_inline __u64 next_job(void)
{
	__u32 key = 0;
	__u64 *last;

	last = bpf_map_lookup_elem(&sandbox_last_job, &key);
	return last ? __sync_fetch_and_add(last, 1) + 1 : 0;
}

/* The variables that the environment tables of @sandboxes list. */
static __always_inline __u64 env_rules_listed(__u64 sandboxes)
{
	__u32 nr_env = sandbox_policy.nr_env;
	__u64 listed = 0;
	__u32 i;

	for (i = 0; i < SANDBOX_ENV_MAX; i++) {
		if (i >= nr_env)
			break;
		if (sandbox_policy.env[i].sandboxes & sandboxes)
			listed |= 1ULL << i;
	}
	return listed & ~sandbox_policy.env_loaders;
}

/*
 * The seal moves the policy bits of an exec from candidate to active in
 * this hook too, and runs before or after this program, so the bits of
 * the new program are in one of the two. The program that starts a job
 * got every secret of the job from the CI service.
 */
SEC("lsm.s/bprm_committed_creds")
void BPF_PROG(sandbox_exec, const struct linux_binprm *bprm)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct task_policy *policy;
	struct sandbox_job *job;
	__u64 sandboxes;

	policy = bpf_task_storage_get(&shirudo_task_policy, task, NULL, 0);
	if (!policy)
		return;
	sandboxes = (policy->candidate | policy->active) &
		    sandbox_policy.sandboxes;
	if (!sandboxes)
		return;
	job = bpf_task_storage_get(&sandbox_jobs, task, NULL,
				   BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!job)
		return;
	if (!(sandboxes & ~job->sandboxes)) {
		job->held = job->execing;
		return;
	}
	job->sandboxes = sandboxes;
	job->id = next_job();
	job->held = env_rules_listed(sandboxes);
}

SEC("lsm/task_alloc")
int BPF_PROG(sandbox_task_alloc, struct task_struct *child, __u64 clone_flags,
	     int ret)
{
	struct sandbox_job *parent_job, job;

	if (ret)
		return ret;
	parent_job = bpf_task_storage_get(&sandbox_jobs,
					  bpf_get_current_task_btf(), NULL, 0);
	if (!parent_job || !parent_job->id)
		return 0;
	job = *parent_job;
	if (!bpf_task_storage_get(&sandbox_jobs, child, &job,
				  BPF_LOCAL_STORAGE_GET_F_CREATE))
		return -ENOMEM;
	return 0;
}

static __always_inline bool
rule_has_addr(const volatile struct sandbox_net_rule *rule,
	      const union sandbox_addr *addr)
{
	return (addr->halves[0] & rule->mask[0]) == rule->addr[0] &&
	       (addr->halves[1] & rule->mask[1]) == rule->addr[1];
}

static __always_inline bool
rule_has_port(const volatile struct sandbox_net_rule *rule, int port)
{
	return port == ANY_PORT ||
	       (port >= rule->port_first && port <= rule->port_last);
}

static __always_inline bool net_allowed(__u64 sandboxes,
					const union sandbox_addr *addr,
					int port)
{
	const volatile struct sandbox_net_rule *rule;
	__u32 nr_net = sandbox_policy.nr_net;
	__u64 allowed = 0;
	__u32 i;

	for (i = 0; i < SANDBOX_NET_MAX; i++) {
		if (i >= nr_net)
			break;
		rule = &sandbox_policy.net[i];
		if (rule_has_addr(rule, addr) && rule_has_port(rule, port))
			allowed |= rule->sandboxes;
	}
	return !(sandboxes & ~allowed);
}

static __always_inline int inet_peer_verdict(__u64 sandboxes, __u16 family,
					     const struct sockaddr *address,
					     int addrlen)
{
	union sandbox_addr addr = {};
	struct sockaddr_in6 sin6;
	struct sockaddr_in sin;
	int port;

	if (family == AF_INET) {
		if (addrlen < (int)sizeof(sin) ||
		    bpf_probe_read_kernel(&sin, sizeof(sin), address))
			return -EACCES;
		addr.words[2] = bpf_htonl(0xffff);
		addr.words[3] = sin.sin_addr.s_addr;
		port = bpf_ntohs(sin.sin_port);
	} else {
		if (addrlen < SIN6_LEN_RFC2133 ||
		    bpf_probe_read_kernel(&sin6, SIN6_LEN_RFC2133, address))
			return -EACCES;
		__builtin_memcpy(addr.bytes, &sin6.sin6_addr,
				 sizeof(addr.bytes));
		port = bpf_ntohs(sin6.sin6_port);
	}
	return net_allowed(sandboxes, &addr, port) ? 0 : -EACCES;
}

/* The Unix hooks rule on a Unix peer, and netlink ends in the kernel. */
static __always_inline int peer_verdict(__u64 sandboxes, __u16 family,
					const struct sockaddr *address,
					int addrlen)
{
	if (family == AF_INET || family == AF_INET6)
		return inet_peer_verdict(sandboxes, family, address, addrlen);
	if (family == AF_UNSPEC || family == AF_UNIX || family == AF_NETLINK)
		return 0;
	return -EACCES;
}

SEC("lsm/socket_connect")
int BPF_PROG(sandbox_connect, struct socket *sock, struct sockaddr *address,
	     int addrlen, int ret)
{
	__u64 sandboxes;
	__u16 family;

	if (ret)
		return ret;
	sandboxes = current_sandboxes() & sandbox_policy.net_enforced;
	if (!sandboxes)
		return 0;
	if (addrlen < (int)sizeof(family) ||
	    bpf_probe_read_kernel(&family, sizeof(family),
				  &address->sa_family))
		return -EACCES;
	return peer_verdict(sandboxes, family, address, addrlen);
}

SEC("lsm/socket_sendmsg")
int BPF_PROG(sandbox_sendmsg, struct socket *sock, struct msghdr *msg,
	     int size, int ret)
{
	struct sockaddr *address;
	__u64 sandboxes;
	struct sock *sk;
	__u16 family;
	int addrlen;

	if (ret)
		return ret;
	address = msg->msg_name;
	if (!address)
		return 0;
	sandboxes = current_sandboxes() & sandbox_policy.net_enforced;
	if (!sandboxes)
		return 0;
	addrlen = msg->msg_namelen;
	if (addrlen < (int)sizeof(family) ||
	    bpf_probe_read_kernel(&family, sizeof(family),
				  &address->sa_family))
		return -EACCES;
	/* IPv4 sends to an AF_UNSPEC address as to an AF_INET one. */
	sk = sock->sk;
	if (family == AF_UNSPEC && sk && sk->__sk_common.skc_family == AF_INET)
		family = AF_INET;
	return peer_verdict(sandboxes, family, address, addrlen);
}

static __always_inline bool socket_kind_allowed(int family, int type,
						int protocol)
{
	if (family != AF_INET && family != AF_INET6)
		return false;
	if (type == SOCK_STREAM)
		return !protocol || protocol == IPPROTO_TCP;
	if (type == SOCK_DGRAM)
		return !protocol || protocol == IPPROTO_UDP;
	return false;
}

/*
 * The two hooks above see every peer of a TCP or UDP socket. Other
 * protocols name peers in calls no hook covers, and other families send
 * no IP packet for the egress check below.
 */
SEC("lsm/socket_create")
int BPF_PROG(sandbox_socket_create, int family, int type, int protocol,
	     int kern, int ret)
{
	if (ret || kern || family == AF_UNIX || family == AF_NETLINK)
		return ret;
	if (!(current_sandboxes() & sandbox_policy.net_enforced))
		return 0;
	return socket_kind_allowed(family, type & SOCK_TYPE_MASK, protocol) ?
	       0 : -EACCES;
}

/*
 * A socket with an IPv6 routing header, which a task sets without any
 * privilege, sends to the first address of the header, not to the address
 * of connect() or sendmsg(). An IPv4 source route does the same for a task
 * with CAP_NET_RAW. Rule on the destination of the packet too.
 */
SEC("cgroup_skb/egress")
int sandbox_egress(struct __sk_buff *skb)
{
	struct bpf_sock *sk = skb->sk;
	union sandbox_addr addr = {};
	__u64 sandboxes;
	__u64 *bits;

	if (!sk)
		return SKB_PASS;
	bits = bpf_sk_storage_get(&shirudo_sock_policy, sk, NULL, 0);
	sandboxes = bits ? *bits & sandbox_policy.net_enforced : 0;
	if (!sandboxes)
		return SKB_PASS;
	if (skb->protocol == bpf_htons(ETH_P_IP)) {
		addr.words[2] = bpf_htonl(0xffff);
		if (bpf_skb_load_bytes(skb, offsetof(struct iphdr, daddr),
				       &addr.words[3], sizeof(addr.words[3])))
			return SKB_DROP;
	} else if (skb->protocol == bpf_htons(ETH_P_IPV6)) {
		if (bpf_skb_load_bytes(skb, offsetof(struct ipv6hdr, daddr),
				       addr.bytes, sizeof(addr.bytes)))
			return SKB_DROP;
	} else {
		return SKB_DROP;
	}
	return net_allowed(sandboxes, &addr, ANY_PORT) ? SKB_PASS : SKB_DROP;
}

static __always_inline bool
rule_has_path(const volatile struct sandbox_unix_rule *rule, const __u64 *path)
{
	__u32 i;

	for (i = 0; i < SANDBOX_PATH_WORDS; i++) {
		if (rule->path[i] != path[i])
			return false;
	}
	return true;
}

static __always_inline bool unix_peer_listed(__u64 sandboxes, struct sock *peer)
{
	const volatile struct sandbox_unix_rule *rule;
	__u32 nr_unix = sandbox_policy.nr_unix;
	__u64 path[SANDBOX_PATH_WORDS] = {};
	struct unix_address *addr;
	__u64 listed = 0;
	__u32 len, i;

	addr = BPF_CORE_READ((struct unix_sock *)peer, addr);
	if (!addr)
		return false;
	len = BPF_CORE_READ(addr, len) - offsetof(struct sockaddr_un, sun_path);
	if (!len || len > SANDBOX_PATH_MAX ||
	    bpf_core_read(path, len, &addr->name[0].sun_path))
		return false;
	for (i = 0; i < SANDBOX_UNIX_MAX; i++) {
		if (i >= nr_unix)
			break;
		rule = &sandbox_policy.peer[i];
		if (rule->len == len && rule_has_path(rule, path))
			listed |= rule->sandboxes;
	}
	return !(sandboxes & ~listed);
}

static __always_inline __u64 sock_job(struct sock *sk)
{
	__u64 *job = bpf_sk_storage_get(&sandbox_sock_jobs, sk, NULL, 0);

	return job ? *job : 0;
}

/* A socket carries the sandboxes and the job of the task that created it. */
static __always_inline int unix_peer_verdict(struct sock *peer)
{
	__u64 sandboxes = current_sandboxes() & sandbox_policy.unix_enforced;
	__u64 *peer_bits;

	if (!sandboxes)
		return 0;
	if (!peer)
		return -EACCES;
	peer_bits = bpf_sk_storage_get(&shirudo_sock_policy, peer, NULL, 0);
	if (peer_bits && sock_job(peer) == current_job())
		sandboxes &= ~*peer_bits;
	if (!sandboxes)
		return 0;
	return unix_peer_listed(sandboxes, peer) ? 0 : -EACCES;
}

SEC("lsm/socket_post_create")
int BPF_PROG(sandbox_socket_post_create, struct socket *sock, int family,
	     int type, int protocol, int kern, int ret)
{
	struct sock *sk;
	__u64 job;

	if (ret || kern || family != AF_UNIX)
		return ret;
	job = current_job();
	if (!job)
		return 0;
	sk = sock->sk;
	if (!sk)
		return -ENOMEM;
	if (!bpf_sk_storage_get(&sandbox_sock_jobs, sk, &job,
				BPF_LOCAL_STORAGE_GET_F_CREATE))
		return -ENOMEM;
	return 0;
}

SEC("lsm/unix_stream_connect")
int BPF_PROG(sandbox_unix_connect, struct sock *sock, struct sock *other,
	     struct sock *newsk, int ret)
{
	return ret ? ret : unix_peer_verdict(other);
}

SEC("lsm/unix_may_send")
int BPF_PROG(sandbox_unix_send, struct socket *sock, struct socket *other,
	     int ret)
{
	return ret ? ret : unix_peer_verdict(other->sk);
}

static __always_inline int file_policy_bits(struct file *file, __u64 *bits)
{
	struct sandbox_label *label;
	struct bpf_dynptr value;
	int len;

	label = bpf_task_storage_get(&sandbox_label,
				     bpf_get_current_task_btf(), NULL,
				     BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!label ||
	    bpf_dynptr_from_mem(&label->bits, sizeof(label->bits), 0, &value))
		return -EACCES;
	len = bpf_get_file_xattr(file, XATTR_POLICY, &value);
	if (len == -ENODATA || len == -EOPNOTSUPP) {
		*bits = 0;
		return 0;
	}
	if (len != sizeof(label->bits))
		return -EACCES;
	*bits = label->bits;
	return 0;
}

static __always_inline __u64 secret_labels(__u64 sandboxes)
{
	const volatile struct sandbox_secret_rule *rule;
	__u32 nr_secret = sandbox_policy.nr_secret;
	__u64 labels = 0;
	__u32 i;

	for (i = 0; i < SANDBOX_MAX; i++) {
		if (i >= nr_secret)
			break;
		rule = &sandbox_policy.secret[i];
		if (sandboxes & rule->sandbox)
			labels |= rule->labels;
	}
	return labels;
}

SEC("lsm.s/file_open")
int BPF_PROG(sandbox_open, struct file *file, int ret)
{
	__u64 sandboxes, file_bits;

	if (ret)
		return ret;
	sandboxes = current_sandboxes() & sandbox_policy.secret_enforced;
	if (!sandboxes)
		return 0;
	if (file_policy_bits(file, &file_bits))
		return -EACCES;
	return file_bits & secret_labels(sandboxes) ? -EACCES : 0;
}

static __always_inline bool env_rule_names(const volatile struct sandbox_env_rule *rule,
					   const __u64 *words)
{
	__u32 i;

	for (i = 0; i < SANDBOX_ENV_WORDS; i++) {
		if ((words[i] & rule->mask[i]) != rule->name[i])
			return false;
	}
	return true;
}

/* The rules of @sandboxes that name the variable at the start of @words. */
static __always_inline __u64 env_rules_named(const __u64 *words,
					     __u64 sandboxes)
{
	const volatile struct sandbox_env_rule *rule;
	__u32 nr_env = sandbox_policy.nr_env;
	__u64 named = 0;
	__u32 i;

	for (i = 0; i < SANDBOX_ENV_MAX; i++) {
		if (i >= nr_env)
			break;
		rule = &sandbox_policy.env[i];
		if ((rule->sandboxes & sandboxes) && env_rule_names(rule, words))
			named |= 1ULL << i;
	}
	return named;
}

/*
 * The strings of an exec lie one after the other from bprm->p in the new
 * address space, the arguments first, then the environment. A read that
 * fills the buffer copies all but its last byte from the string and
 * leaves the rest to the next read. A walk that runs out of reads before
 * the last variable refuses the exec.
 */
static __always_inline int env_rules_present(struct linux_binprm *bprm,
					     __u64 sandboxes, __u64 *present)
{
	__u64 words[SANDBOX_STRING_READ / sizeof(__u64)] = {};
	__u32 argc = bprm->argc, strings = argc + bprm->envc;
	struct mm_struct *mm = bprm->mm;
	unsigned long addr = bprm->p;
	bool string_start = true;
	__u32 index = 0, reads;
	int len;

	if (!mm)
		return -EACCES;
	for (reads = 0; reads < SANDBOX_STRING_READS; reads++) {
		if (index >= strings)
			return 0;
		len = bpf_copy_from_user_mm_str(words, sizeof(words),
						(const void *)addr, mm,
						BPF_F_PAD_ZEROS);
		if (len <= 0)
			return -EACCES;
		if (string_start && index >= argc)
			*present |= env_rules_named(words, sandboxes);
		string_start = (__u32)len < sizeof(words);
		if (string_start) {
			addr += len;
			index++;
		} else {
			addr += len - 1;
		}
	}
	return -E2BIG;
}

/* Whether a file with @file_bits is bound to every variable of @listed. */
static __always_inline bool env_programs_allowed(__u64 listed,
						 __u64 file_bits)
{
	__u32 nr_env = sandbox_policy.nr_env;
	__u32 i;

	for (i = 0; i < SANDBOX_ENV_MAX; i++) {
		if (i >= nr_env)
			break;
		if ((listed & (1ULL << i)) &&
		    !(sandbox_policy.env[i].programs & file_bits))
			return false;
	}
	return true;
}

/*
 * The file the task executes decides, a script by its own label, so the
 * interpreter of a bound script does not have to be bound too. The
 * address space of the exec holds its strings from before this hook on,
 * and execve() can still fail here.
 */
SEC("lsm.s/bprm_creds_for_exec")
int BPF_PROG(sandbox_exec_env, struct linux_binprm *bprm, int ret)
{
	struct task_struct *task = bpf_get_current_task_btf();
	__u64 sandboxes, present = 0, listed, file_bits;
	struct sandbox_job *job;
	int err;

	if (ret)
		return ret;
	sandboxes = current_sandboxes();
	if (!sandboxes)
		return 0;
	job = bpf_task_storage_get(&sandbox_jobs, task, NULL,
				   BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!job)
		return -ENOMEM;
	job->execing = 0;
	sandboxes &= sandbox_policy.env_enforced;
	if (!sandboxes)
		return 0;
	err = env_rules_present(bprm, sandboxes, &present);
	if (err)
		return err;
	listed = present & ~sandbox_policy.env_loaders;
	if (!listed)
		return 0;
	if (present & sandbox_policy.env_loaders)
		return -EACCES;
	if (file_policy_bits(bprm->file, &file_bits) ||
	    !env_programs_allowed(listed, file_bits))
		return -EACCES;
	job->execing = listed;
	return 0;
}

/* The current task is in a sandbox, and @task is not in its job. */
static __always_inline bool outside_job(struct task_struct *task)
{
	__u64 sandboxes = current_sandboxes();

	if (!sandboxes)
		return false;
	return (sandboxes & ~task_sandboxes(task)) ||
	       task_job(task) != current_job();
}

static __always_inline __u64 task_held(struct task_struct *task)
{
	struct sandbox_job *job;

	job = bpf_task_storage_get(&sandbox_jobs, task, NULL, 0);
	return job ? job->held : 0;
}

/* The current task is in a sandbox, and @task holds a variable it does not. */
static __always_inline bool holds_more(struct task_struct *task)
{
	if (!current_sandboxes())
		return false;
	return task_held(task) & ~task_held(bpf_get_current_task_btf());
}

/* /proc/<pid>/mem, environ and fd, process_vm_readv() and ptrace(). */
SEC("lsm/ptrace_access_check")
int BPF_PROG(sandbox_ptrace, struct task_struct *child, unsigned int mode,
	     int ret)
{
	if (ret)
		return ret;
	return outside_job(child) || holds_more(child) ? -EACCES : 0;
}

/*
 * With @cred the kernel sends for another task than the current one. The
 * verifier takes a hook's pointer argument for never NULL and removes a
 * check of it, so compare a copy it knows nothing about.
 */
SEC("lsm/task_kill")
int BPF_PROG(sandbox_kill, struct task_struct *p, struct kernel_siginfo *info,
	     int sig, const struct cred *cred, int ret)
{
	if (ret)
		return ret;
	cred = bpf_rdonly_cast(cred, bpf_core_type_id_kernel(struct cred));
	if (cred)
		return 0;
	return outside_job(p) ? -EACCES : 0;
}
