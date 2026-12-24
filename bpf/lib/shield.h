/* SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The count of the calls a shield refuses, kept where it refuses them
 * and read back by `shirudo upatch list`. Include after vmlinux.h and
 * the libbpf headers.
 */

#ifndef SHIRUDO_SHIELD_H
#define SHIRUDO_SHIELD_H

#define SHIRUDO_SHIELD_MAP	"shirudo_shield"

#ifdef __BPF__
/*
 * A plain array, not a per-CPU one. The add runs only on the path that
 * refuses, which a shield takes rarely, and an atomic on one slot loses
 * no count when several programs of the upatch share it or when a
 * softirq run comes in between a process run on the same CPU.
 */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} shirudo_shield SEC(".maps");

/*
 * Counts one refused call and returns err, the error the caller gets:
 * return shirudo_shield_block(-EPERM) where the shield refuses.
 */
static __always_inline int shirudo_shield_block(int err)
{
	__u32 key = 0;
	__u64 *count;

	count = bpf_map_lookup_elem(&shirudo_shield, &key);
	if (count)
		__sync_fetch_and_add(count, 1);
	return err;
}
#endif /* __BPF__ */
#endif /* SHIRUDO_SHIELD_H */
