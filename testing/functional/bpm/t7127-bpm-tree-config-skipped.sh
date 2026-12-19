#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t7127 -- a tree whose node skips a base upatch for its missing uprobe
# target skips the add of that base's config upatch too, as absent, and
# goes on: the config is not refused at every sync with base_missing.
# Runs after t7117, on the publication it left the node at.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
REGISTRY="$FIXTURES/tree-oci"
TREE_DIR=/var/lib/shirudo/bpm/upatch-tree
BASE=shirudo-test-config-absent
CONFIG=shirudo-test-config-absent-a
WORK=$(mktemp -d)

for fixture in \
	"$REGISTRY/shirudo/upatch-tree/manifests/config-skipped" \
	"$SHIRUDO_TEST_KEY_FIXTURES/config-tree-config-skipped.img" \
	"./helper/test-oci-registry.py"
do
	[ -s "$fixture" ] || test_skip_all "missing tree fixture: $fixture"
done

[ "$(tree_state_field tree_id)" = shirudo-test-tree ] &&
	[ "$(tree_state_field last_seq)" = 24 ] ||
	test_skip_all "tree state is not where t7117 leaves it"
# The base probes this file, which only the upatch family's tests put
# there.
[ ! -e /tmp/shirudo-test-uprobe-target ] ||
	test_skip_all "the uprobe target of the base is present"

cleanup()
{
	tree_registry_stop
	tree_cleanup_config
	rm -rf "$WORK"
}
trap cleanup EXIT

# The outcomes of the last $1 lines of the record, oldest first.
last_outcomes() {
	python3 - "$TREE_DIR/outcomes" "$1" <<-'PY'
	import json, sys
	lines = open(sys.argv[1], encoding="utf-8").read().splitlines()
	print(" ".join(str(json.loads(l)["outcome"])
	               for l in lines[-int(sys.argv[2]):]))
	PY
}

tree_registry_start "$REGISTRY" "$WORK"

test_expect_success 'the config of a skipped base is skipped as absent' '
	tree_configure config-skipped &&
	tree_sync "$WORK/skipped.json" &&
	[ "$(report_field applied <"$WORK/skipped.json")" = 2 ] &&
	[ "$(report_field module_skipped <"$WORK/skipped.json")" = 2 ] &&
	[ "$(report_field last_seq <"$WORK/skipped.json")" = 26 ] &&
	[ ! -e "/run/shirudo/bpffs/upatches/$BASE" ] &&
	[ ! -e "/run/shirudo/bpffs/upatches/$CONFIG" ] &&
	[ ! -e "/var/lib/shirudo/upatches/$CONFIG.upatch" ] &&
	[ "$(cat "$TREE_DIR/status/$BASE")" = "skipped: module not loaded" ] &&
	[ "$(cat "$TREE_DIR/status/$CONFIG")" = "skipped: base not loaded" ] &&
	[ "$(last_outcomes 2)" = "3 3" ]
'

test_expect_success 'and the next sync has nothing left to apply' '
	tree_sync "$WORK/again.json" &&
	[ "$(report_field applied <"$WORK/again.json")" = 0 ] &&
	[ "$(report_field last_seq <"$WORK/again.json")" = 26 ]
'

test_done
