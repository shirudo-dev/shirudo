// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <string.h>
#include <sys/random.h>
#include <unistd.h>

#include <bpf/bpf.h>

#include <shirudo/misc.h>
#include <shirudo/string.h>

#include "chain.h"
#include "eventlog.h"
#include "identity.h"
#include "initrd.h"
#include "log.h"
#include "paths.h"
#include "register_map.h"

bool register_in_map(void)
{
	struct identity id;

	return !identity_read(&id) && id.tpm_mode == TPM_MODE_NONE;
}

/* By way of the bpffs root init recorded, whatever is mounted over it. */
static int map_open(void)
{
	LIBBPF_OPTS(bpf_obj_get_opts, opts, .file_flags = BPF_F_PATH_FD);
	int dir, fd, ret;

	dir = bpffs_root_open();
	if (dir < 0)
		return dir;
	opts.path_fd = dir;
	fd = bpf_obj_get_opts(REGISTER_PIN_NAME, &opts);
	ret = fd < 0 ? -errno : 0;
	close(dir);
	if (ret)
		return ret;
	ret = guard_map_check(fd, &shirudo_guard_maps[GUARD_REGISTER], NULL);
	if (ret) {
		close(fd);
		return ret;
	}
	return fd;
}

static int state_read(struct register_state *state)
{
	__u32 zero = 0;
	int fd, ret;

	fd = map_open();
	if (fd < 0)
		return fd;
	ret = bpf_map_lookup_elem(fd, &zero, state) ? -errno : 0;
	close(fd);
	return ret;
}

static int state_write(const struct register_state *state)
{
	__u32 zero = 0;
	int fd, ret;

	fd = map_open();
	if (fd < 0)
		return fd;
	ret = bpf_map_update_elem(fd, &zero, state, BPF_EXIST) ? -errno : 0;
	close(fd);
	return ret;
}

int register_map_seed(int fd, __u32 boot_count)
{
	struct register_state state = { .boot_count = boot_count };
	__u32 zero = 0;

	if (getrandom(state.epoch, sizeof(state.epoch), 0) !=
	    sizeof(state.epoch))
		return -EIO;
	memcpy(state.config_value, state.epoch, sizeof(state.config_value));
	return bpf_map_update_elem(fd, &zero, &state, BPF_ANY) ? -errno : 0;
}

bool register_settle(struct register_state *state, const __u8 replay[32])
{
	if (!memcmp(state->prev, state->value, sizeof(state->prev)))
		return false;
	if (!memcmp(replay, state->value, sizeof(state->value))) {
		memcpy(state->prev, state->value, sizeof(state->prev));
		return true;
	}
	if (!memcmp(replay, state->prev, sizeof(state->prev))) {
		memcpy(state->value, state->prev, sizeof(state->value));
		return true;
	}
	return false;
}

/*
 * The bound register, without an event whose command ended between the
 * extend and the record. The map keeps that event until the next extend,
 * which holds the eventlog's lock: a reader without it could write over the
 * extend of another command. A log that cannot be replayed is left for the
 * caller's own comparison to report.
 */
static int state_current(struct register_state *state)
{
	__u8 replay[32], was[32];
	int ret;

	ret = state_read(state);
	if (ret)
		return ret;
	if (!state->bound)
		return -ENODEV;
	memcpy(was, state->value, sizeof(was));
	if (eventlog_replay(replay) || !register_settle(state, replay))
		return 0;
	if (memcmp(was, state->value, sizeof(was)))
		pr_warn("register: the last event was never logged; taken back");
	return 0;
}

static bool record_matches(const struct eventlog_init *rec,
			   const struct register_state *state)
{
	return rec->in_map &&
	       !memcmp(rec->epoch, state->epoch, sizeof(state->epoch));
}

int register_map_boot_count(__u32 *out)
{
	struct register_state state;
	int ret;

	ret = state_read(&state);
	if (!ret)
		*out = state.boot_count;
	return ret;
}

/*
 * An extend writes the whole entry under the eventlog's lock, and would
 * write an earlier count back over one taken without it.
 */
int register_map_keepalive_next(__u32 *boot_count, __u64 *seq)
{
	struct register_state state;
	int lock, ret;

	lock = eventlog_lock();
	if (lock < 0)
		return lock;
	ret = state_read(&state);
	if (!ret) {
		state.keepalive_seq++;
		ret = state_write(&state);
	}
	eventlog_unlock(lock);
	if (ret)
		return ret;
	*boot_count = state.boot_count;
	*seq = state.keepalive_seq;
	return 0;
}

int register_map_config_read(__u8 out[32])
{
	struct register_state state;
	int ret;

	ret = state_read(&state);
	if (!ret)
		memcpy(out, state.config_value, sizeof(state.config_value));
	return ret;
}

int register_map_config_extend(const __u8 event[32])
{
	struct register_state state;
	int ret;

	ret = state_read(&state);
	if (!ret)
		ret = chain_fold(state.config_value, event);
	return ret ? ret : state_write(&state);
}

int register_map_init(const __u8 event[32], struct chain_init_info *info)
{
	struct register_state state;
	struct eventlog_init rec;
	bool recorded;
	int ret;

	memset(info, 0, sizeof(*info));
	ret = eventlog_boot_init(&rec);
	if (ret && ret != -ENOENT) {
		pr_err("register: eventlog %s unreadable: %s; not binding the register",
		       eventlog_path(), strerror(-ret));
		return ret;
	}
	recorded = !ret;
	ret = state_read(&state);
	if (ret)
		return ret;
	if (recorded && (!state.bound || !record_matches(&rec, &state))) {
		pr_err("register: the register bound this boot is %s; not binding another before the next boot",
		       state.bound ? "not the recorded one" : "unwritten");
		return -EEXIST;
	}
	info->in_map = true;
	memcpy(info->epoch, state.epoch, sizeof(info->epoch));
	if (recorded) {
		info->reused = true;
		info->initrd = rec.initrd;
		return register_map_read(info->value);
	}
	/*
	 * The map is this boot's and only init binds it, so a bound
	 * register without a record is one whose record is hidden from
	 * this run or was never appended. Binding again would restart its
	 * history.
	 */
	if (state.bound) {
		pr_err("register: written this boot without a record; not binding another before the next boot");
		return -EEXIST;
	}
	info->initrd = in_initrd();
	memset(state.value, 0, sizeof(state.value));
	ret = chain_fold(state.value, event);
	if (ret)
		return ret;
	memcpy(state.prev, state.value, sizeof(state.prev));
	state.bound = 1;
	memcpy(info->value, state.value, sizeof(info->value));
	return state_write(&state);
}

int register_map_extend(const __u8 event[32], __u8 out_chain[32])
{
	struct register_state state;
	struct eventlog_init rec;
	int ret;

	if (eventlog_boot_init(&rec))
		return -ENODEV;
	ret = state_current(&state);
	if (ret)
		return ret == -ENODEV ? ret : -EIO;
	if (!record_matches(&rec, &state)) {
		pr_err("register: not the register init recorded");
		return -EACCES;
	}
	memcpy(state.prev, state.value, sizeof(state.prev));
	ret = chain_fold(state.value, event);
	if (!ret)
		ret = state_write(&state);
	if (ret)
		return -EIO;
	if (out_chain)
		memcpy(out_chain, state.value, sizeof(state.value));
	return 0;
}

/* state_current() does the same for a command that ends before this. */
void register_map_logged(void)
{
	struct register_state state;

	if (state_read(&state))
		return;
	memcpy(state.prev, state.value, sizeof(state.prev));
	if (state_write(&state))
		pr_warn("register: the last event is not marked as logged");
}

int register_map_read(__u8 out[32])
{
	struct register_state state;

	if (state_current(&state))
		return -ENODEV;
	memcpy(out, state.value, sizeof(state.value));
	return 0;
}

int register_map_live(struct chain_live *out)
{
	struct register_state state;
	int ret;

	memset(out, 0, sizeof(*out));
	ret = state_current(&state);
	if (ret)
		return ret == -ENODEV ? ret : -EIO;
	out->in_map = true;
	memcpy(out->epoch, state.epoch, sizeof(out->epoch));
	memcpy(out->value, state.value, sizeof(out->value));
	return 0;
}

bool register_map_bound(void)
{
	struct register_state state;

	return !state_read(&state) && state.bound;
}

int register_map_status(struct chain_status *st)
{
	struct register_state state;
	struct identity id;
	int ret;

	memset(st, 0, sizeof(*st));
	st->in_map = true;
	st->rollback = !identity_read(&id) && id.tpm_rollback;
	st->logged = eventlog_boot_init(&st->init) == 0;
	st->rebound = st->logged && st->init.records_epoch > 1;
	ret = state_current(&state);
	if (ret)
		return ret;
	st->defined = true;
	st->written = true;
	st->anchored = st->logged && record_matches(&st->init, &state);
	memcpy(st->epoch, state.epoch, sizeof(st->epoch));
	memcpy(st->value, state.value, sizeof(st->value));
	return 0;
}
