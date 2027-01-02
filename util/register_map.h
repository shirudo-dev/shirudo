/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * This boot's register in a BPF map, where a target runs without a TPM
 * (tpm.mode = none). It folds the same events as the TPM's index and
 * vouches for the eventlog to this target alone: a shirudo task can write
 * it, and nothing signs it for anyone else.
 */

#ifndef SHIRUDO_REGISTER_MAP_H
#define SHIRUDO_REGISTER_MAP_H

#include <stdbool.h>

#include <shirudo/misc.h>

struct chain_init_info;
struct chain_live;
struct chain_status;

/* The one entry of shirudo_register. */
struct register_state {
	__u8	epoch[32];		/* random, chosen by init each boot */
	__u8	value[32];
	__u8	prev[32];		/* value before an event not logged yet */
	__u8	config_value[32];	/* the config PCR's stand-in */
	__u32	boot_count;		/* the TPM reset count's stand-in */
	__u32	bound;			/* the init event is in value */
	__u64	keepalive_seq;		/* the TPM clock's stand-in */
};

BUILD_BUG_ON(sizeof(struct register_state) != 144);

/* Whether init froze tpm.mode = none; false before init and off a target. */
bool register_in_map(void);

/* The map's first content: a fresh epoch, which the config value starts at. */
int register_map_seed(int fd, __u32 boot_count) __must_check;

/*
 * Bring a register whose last event may not have been logged in step with
 * replay, the log's value. True when state changed and is to be written.
 */
bool register_settle(struct register_state *state, const __u8 replay[32]);

int register_map_boot_count(__u32 *out) __must_check;

/*
 * The place of the next keepalive among those of this node: the boot
 * count, and a number that rises with each call and starts at 1 in each
 * boot.
 */
int register_map_keepalive_next(__u32 *boot_count, __u64 *seq) __must_check;
int register_map_config_read(__u8 out[32]) __must_check;
int register_map_config_extend(const __u8 event[32]) __must_check;

/* What util/chain.h says of chain_init(), chain_extend() and the others. */
int register_map_init(const __u8 event[32], struct chain_init_info *info);
int register_map_extend(const __u8 event[32], __u8 out_chain[32]);
void register_map_logged(void);
int register_map_read(__u8 out[32]);
int register_map_live(struct chain_live *out);
bool register_map_bound(void);
int register_map_status(struct chain_status *st);

#endif /* SHIRUDO_REGISTER_MAP_H */
