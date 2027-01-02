// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The upatch tree's state.json, its eventlog and its outcomes record, as
 * a target reads them back before a sync. The eventlog matches a state
 * only when the state was read, and replays the same either way.
 */

#include <stdlib.h>

#include "fuzz.h"
#include "paths.h"

static char fuzz_path[64];

#undef BPM_TREE_STATE_PATH
#define BPM_TREE_STATE_PATH fuzz_path
#undef BPM_TREE_EVENTLOG_PATH
#define BPM_TREE_EVENTLOG_PATH fuzz_path
#undef BPM_TREE_OUTCOMES_PATH
#define BPM_TREE_OUTCOMES_PATH fuzz_path

#include "bpm_tree_state.c"

/*
 * Whether a line the reader took follows the one before it, of seq
 * prev: the lines of a snapshot's operations come first, in rising seq,
 * then the line of a join that is not below them, and the history after
 * it or from seq 1 goes up by one.
 */
static bool outcome_in_place(const struct outcome_line *line, __s64 prev,
			     bool history, bool snapshots)
{
	if (line->snapshot)
		return !history && outcome_valid(line->outcome) &&
		       line->seq > prev;
	if (line->outcome == TREE_OUTCOME_JOINED)
		return !history && line->seq >= prev && line->seq > 0;
	return (history || !snapshots) && outcome_valid(line->outcome) &&
	       line->seq == prev + 1;
}

/*
 * Each line the reader takes lies within the record, follows the line
 * before it and is written again as a line it takes the same.
 */
static void outcomes_read_back_as_written(int fd, size_t size)
{
	struct outcomes o = { .fd = fd };
	bool history = false, snapshots = false;
	struct outcome_line back;
	char buf[OUTCOME_LINE_MAX];
	__s64 seq = 0;
	size_t len;

	while (!outcomes_next(&o)) {
		if (!outcome_in_place(&o.line, seq, history, snapshots))
			abort();
		history = history || !o.line.snapshot;
		snapshots = snapshots || o.line.snapshot;
		seq = o.line.seq;
		if ((size_t)o.end > size ||
		    outcome_emit(&o.line, buf, sizeof(buf), &len) ||
		    outcome_parse(buf, len, &back) ||
		    back.seq != o.line.seq || back.outcome != o.line.outcome ||
		    back.snapshot != o.line.snapshot ||
		    memcmp(back.projection_root, o.line.projection_root, 32) ||
		    memcmp(back.history_root, o.line.history_root, 32))
			abort();
	}
}

#define FUZZ_WINDOW_MAX	6

/*
 * A window over the record holds no more operations than it is wide,
 * each with the outcome of a line or none, none past the ones it
 * counts, and starts past an operation the node processed or at 0.
 */
static void window_stays_within_its_width(__s64 join_seq, __s64 last_seq,
					  __s64 head_seq, size_t window)
{
	__u8 codes[FUZZ_WINDOW_MAX + 1], zero[32] = {};
	struct tree_window w;

	memset(codes, 0xa5, sizeof(codes));
	if (tree_outcomes_window(join_seq, last_seq, head_seq, window, codes,
				 &w)) {
		if (codes[window] != 0xa5)
			abort();
		return;
	}
	if (w.n > window || w.base_seq < 0 || w.base_seq > last_seq ||
	    codes[window] != 0xa5 ||
	    (!w.base_seq && memcmp(w.base_root, zero, sizeof(zero))))
		abort();
	for (size_t i = 0; i < window; i++) {
		if (i < w.n ? codes[i] > TREE_OUTCOME_MODULE_ABSENT : codes[i])
			abort();
	}
}

/*
 * The windows of a node whose state names the join and the cursor the
 * record gives, at the cursor and behind the head.
 */
static void outcomes_windows_are_bounded(int fd)
{
	struct outcomes o = { .fd = fd };
	__s64 join_seq = 0, last_seq = 0;

	while (!outcomes_next(&o)) {
		if (o.line.snapshot)
			continue;
		if (o.line.outcome == TREE_OUTCOME_JOINED)
			join_seq = o.line.seq;
		last_seq = o.line.seq;
	}
	if (last_seq > INT64_MAX - 2)
		return;
	for (size_t window = 1; window <= FUZZ_WINDOW_MAX; window++) {
		window_stays_within_its_width(join_seq, last_seq, last_seq,
					      window);
		window_stays_within_its_width(join_seq, last_seq,
					      last_seq + 2, window);
		window_stays_within_its_width(0, last_seq, last_seq, window);
	}
}

static void eventlog_matches_a_state_read(const struct tree_state *state,
					  int state_rc)
{
	__u8 root[32], again[32];
	bool matches = false;
	int ret;

	ret = tree_event_replay(root);
	if (tree_eventlog_matches(state, state_rc, again, &matches) != ret ||
	    (!ret && memcmp(root, again, sizeof(root))) ||
	    (state_rc && matches))
		abort();
}

/*
 * A record of a leave names two trees, where the first was left and the
 * snapshot the join of the second goes through, whole and within the
 * segment that names it, or none.
 */
static void leaving_names_two_trees(const __u8 *data, size_t size)
{
	struct tree_leaving l;
	__u8 root[32];

	if (tree_leaving_parse((const char *)data, size, &l))
		return;
	if (!bpm_package_name_ok(l.tree_id) || !bpm_package_name_ok(l.to) ||
	    !strcmp(l.tree_id, l.to) || l.generation < 0 || l.last_seq < 0 ||
	    hex_decode(l.projection_root, root, sizeof(root)))
		abort();
	if (!l.join_seq) {
		if (l.join_history_root[0] || l.join_snapshot_digest[0])
			abort();
		return;
	}
	if (l.join_seq < 0 || l.join_seq > l.join_head_seq ||
	    hex_decode(l.join_history_root, root, sizeof(root)) ||
	    sha256_digest_decode(l.join_snapshot_digest, root))
		abort();
}

/* A record of the trees a node left names each once, with its mark. */
static void left_names_each_tree_once(const __u8 *data, size_t size)
{
	static struct tree_left left;
	int i, j;

	if (tree_left_parse((const char *)data, size, &left)) {
		if (left.n)
			abort();
		return;
	}
	if (left.n < 0 || left.n > TREE_LEFT_MAX)
		abort();
	for (i = 0; i < left.n; i++) {
		if (!bpm_package_name_ok(left.marks[i].tree_id) ||
		    left.marks[i].generation < 0 || left.marks[i].last_seq < 0)
			abort();
		for (j = 0; j < i; j++) {
			if (!strcmp(left.marks[i].tree_id,
				    left.marks[j].tree_id))
				abort();
		}
	}
}

int LLVMFuzzerTestOneInput(const __u8 *data, size_t size)
{
	struct tree_state state;
	int fd, rc;

	fd = fuzz_file(data, size, fuzz_path, sizeof(fuzz_path));
	if (fd < 0)
		return 0;
	leaving_names_two_trees(data, size);
	left_names_each_tree_once(data, size);
	rc = tree_state_read(&state);
	eventlog_matches_a_state_read(&state, rc);
	outcomes_read_back_as_written(fd, size);
	outcomes_windows_are_bounded(fd);
	close(fd);
	return 0;
}
