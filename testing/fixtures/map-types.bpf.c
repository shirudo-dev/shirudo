// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Maps with the key and value types that the tables of an attach script's
 * plan are encoded by. No test loads it: t3015 builds it for its BTF, and
 * testing/fuzz/corpus/rodata/map-types is this file built.
 */

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

enum verdict {
	VERDICT_PASS,
	VERDICT_DROP = 7,
};

enum level {
	LEVEL_LOW = -1,
	LEVEL_HIGH = 1,
};

enum span {
	SPAN_SHORT = 1,
	SPAN_LONG = 0x100000000ULL,
};

struct peer {
	__u8	addr[4];
	__u16	port;
};

union ident {
	__u32	id;
	char	name[8];
};

struct rule {
	__u8		u8;
	__s8		s8;
	__u16		u16;
	__s32		s32;
	__u64		u64;
	__s64		s64;
	bool		on;
	enum verdict	verdict;
	enum level	level;
	enum span	span;
	char		label[8];
	__u16		ports[3];
	struct peer	peers[2];
	union ident	ident;
	__u32		narrow:3;
	void		*ptr;
	double		ratio;
	struct {
		__u32	hidden;
	};
};

struct route {
	__u32	prefixlen;
	__u8	addr[4];
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4);
	__type(key, struct peer);
	__type(value, struct rule);
} rules SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4);
	__type(key, __u32);
	__type(value, __s64);
} by_index SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 4);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct route);
	__type(value, enum verdict);
} routes SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4);
	__type(key, char[8]);
	__type(value, __u16[2][2]);
} tags SEC(".maps");

/* Sizes without types: a plan gives this map bytes alone. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4);
	__uint(key_size, 4);
	__uint(value_size, 4);
} sized SEC(".maps");

/* The kernel keeps 15 bytes of a name, which these two share. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4);
	__type(key, __u32);
	__type(value, __u32);
} long_named_map_a SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4);
	__type(key, __u32);
	__type(value, __u32);
} long_named_map_b SEC(".maps");

SEC("fentry/do_nanosleep")
int BPF_PROG(map_types_fn)
{
	return 0;
}

char _license[] SEC("license") = "Dual BSD/GPL";
