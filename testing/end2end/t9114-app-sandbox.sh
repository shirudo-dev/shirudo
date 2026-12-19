#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t9114 -- the app-sandbox upatch and its rules through the whole
# pipeline. The operator builds the two packages of upatches/app-sandbox,
# the programs with probe.Beefile, which labels a program of this test
# and the programs it may execute by a pattern, and the config upatch
# app-sandbox-policy with the rules of fixtures/app-sandbox. It publishes
# both to a namespace, where the backend lists them as available, and
# appends them to a new tree by reference and digest, the programs first.
# On the node the programs alone restrict nothing; with the rules the
# program executes, connects and writes only what its sandbox allows,
# while a program outside it is left alone. Other rules replace them
# without a load of the programs. The rules of a second application, a
# config package of their own in slot 1, restrict it beside the first.
# A child the first application starts as the second is held to the rules
# of both slots and the first to its own alone; the child keeps the
# first's rules when the operator deletes the second's, and its own when
# the operator adds them again and deletes the first's, which leaves the
# first unrestricted. The operator deletes the second's rules and the
# programs, and both applications are unrestricted again.
#
# end2end/host.sh runs it on the host last, as root, against a fresh edge
# node of its own and a registry that holds no tree.

cd "$(dirname "$0")/.."
. ./test-lib.sh

REPO=$(cd .. && pwd)
E2E=${E2E:-$REPO/build/test-vm/end2end}
S=$REPO/shirudo
CHECKS=$PWD/end2end/pipeline_checks.py
REGISTRY=${REGISTRY:-127.0.0.1:15443}
STACK_NAME=${STACK_NAME:-shirudo-end2end}
NAMESPACE=oci://$REGISTRY/sandboxes
REPOSITORY=shirudo/pipeline-tree
TREE=oci://$REGISTRY/$REPOSITORY
TREE_ID=pipeline-tree
UPATCH=app-sandbox
RULES=app-sandbox-policy
SECOND=app-sandbox-second
VERSION=1.0.0
RUNTIME=/usr/local/bin/shirudo-runtime
STATE=/var/lib/shirudo/bpm/upatch-tree
PINS=/run/shirudo/bpffs/upatches/$UPATCH
RULES_PINS=/run/shirudo/bpffs/upatches/$RULES
SECOND_PINS=/run/shirudo/bpffs/upatches/$SECOND
# The paths probe.Beefile of fixtures/app-sandbox labels are under it.
APP_DIR=/tmp/shirudo-app-sandbox
PROBE=/workspace/shirudo/testing/end2end/app_sandbox_probe.py
CLICKHOUSE_CLIENT="docker exec -i $STACK_NAME-backend-clickhouse clickhouse-client"
export CLICKHOUSE_CLIENT

[ -n "${END2END_BACKEND-}" ] && [ -n "${END2END_KEYS-}" ] ||
	test_skip_all "end2end/host.sh runs it last, with a keepalive backend"
BACKEND=$END2END_BACKEND
KEYS=$END2END_KEYS
command -v docker >/dev/null 2>&1 || test_skip_all "no docker"
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
[ -s "$E2E/ca.pem" ] || test_skip_all "no registry and collector CA in $E2E"
. ./vm/stack-lib.sh
. ./end2end/node-lib.sh
. ./end2end/pipeline-lib.sh
node_wait edge 0 || test_skip_all "the fresh edge node is not up"
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT

# Copy the package directories of upatches/app-sandbox to $W/$1 and
# $W/$1/policy, with the headers bpm build looks for beside each Beefile.
stage() {
	src=$REPO/upatches/$UPATCH
	mkdir -p "$W/$1/policy" &&
	cp "$src/Beefile" "$src/sandbox.h" "$src/$UPATCH.bpf.c" "$W/$1/" &&
	cp "$src/policy/Beefile" "$src/policy/sandbox.toml" \
		"$src/policy/gen_policy.py" "$src/policy/$RULES.bpf.c" \
		"$W/$1/policy/" &&
	ln -s "$REPO/vendor" "$REPO/bpf" "$W/$1/" &&
	ln -s "$REPO/vendor" "$REPO/bpf" "$W/$1/policy/"
}

# Stage the config package of fixtures/app-sandbox/second in $W/$1/second,
# beside the programs staged in $W/$1.
stage_second() {
	mkdir -p "$W/$1/second" &&
	cp "$REPO/upatches/$UPATCH/policy/gen_policy.py" \
		"$PWD/fixtures/$UPATCH/second/Beefile" \
		"$PWD/fixtures/$UPATCH/second/sandbox.toml" \
		"$PWD/fixtures/$UPATCH/second/$SECOND.bpf.c" "$W/$1/second/" &&
	ln -s "$REPO/vendor" "$REPO/bpf" "$W/$1/second/"
}

# Build the packages staged in $W/$1 at version $2, in $W.
build() {
	(cd "$W" && "$S" bpm build "$1" --version "$2" --keys-dir "$KEYS" &&
		"$S" bpm build "$1/policy" --version "$2" --keys-dir "$KEYS") >&2
}

# Publish the package of the rules staged in $W/$1 at version $2, and
# write the command put-shields prints for it to $W/append.$2.
publish_rules() {
	SHIRUDO=$S "$REPO/tools/put-shields" --version "$2" --keys-dir "$KEYS" \
		--catalog "$W/shields-$2.json" "$NAMESPACE" "$W/$1/policy" \
		>"$W/append.$2" &&
	"$BACKEND/jobs/shields-put" "$W/shields-$2.json" >&2
}

# Run the probe in the node with the interpreter $1 and write the checks
# the kernel denied it to $W/denied, one name per line. The probe makes
# 28 checks.
probe() {
	on edge "python3 $PROBE setup $APP_DIR && $1 $PROBE run $APP_DIR" \
		>"$W/probe" &&
	test "$(wc -l <"$W/probe")" = 28 &&
	sed -n "s/ denied\$//p" "$W/probe" >"$W/denied"
}

# Run the probe in a child the application starts as the second
# application, then in the application, and write the checks the kernel
# denied the child to $W/denied.child and the application to
# $W/denied.parent, one name per line.
probe_stack() {
	on edge "python3 $PROBE setup $APP_DIR &&
		$APP_DIR/app $PROBE stack $APP_DIR $APP_DIR/second" >"$W/probe" &&
	test "$(grep -c "^child " "$W/probe")" = 28 &&
	test "$(grep -c "^parent " "$W/probe")" = 28 &&
	sed -n "s/^child \(.*\) denied\$/\1/p" "$W/probe" >"$W/denied.child" &&
	sed -n "s/^parent \(.*\) denied\$/\1/p" "$W/probe" >"$W/denied.parent"
}

# The policy bits the node's file $1 is labeled with, in hexadecimal, or
# none for a file without the label.
policy_bits() {
	on edge "python3 -c 'import errno, os, sys
try:
    value = os.getxattr(sys.argv[1], \"security.bpf.shirudo.policy\")
except OSError as error:
    assert error.errno == errno.ENODATA, error
    print(\"none\")
else:
    print(hex(int.from_bytes(value, sys.byteorder)))' $1"
}

test_expect_success 'the node has followed no tree, and the registry holds no tree and no package' '
	on edge "[ ! -e $STATE/state.json ] && [ ! -e $STATE/outcomes ]" &&
	on edge "[ ! -e $PINS ]" &&
	test "$(manifest_status "$REPOSITORY/manifests/stable")" = 404 &&
	test "$(manifest_status sandboxes/bpm-index/manifests/stable)" = 404
'

test_expect_success 'the backend starts empty' '
	ch "DROP DATABASE IF EXISTS shirudo SYNC" &&
	ch "DROP DATABASE IF EXISTS otel SYNC" &&
	stack_backend_schema "$BACKEND" &&
	ch "INSERT INTO shirudo.settings (stale_seconds, stuck_seconds, window)
		VALUES (600, 3600, 7)" &&
	version=$(on edge "$RUNTIME version --version-id") &&
	ch "INSERT INTO shirudo.expected_builds (version_id, note)
		VALUES ('\''$version'\'', '\''t9114'\'')" &&
	test "$(ch "SELECT count() FROM shirudo.shield_catalog")" = 0
'

test_expect_success 'the node trusts the CA and reaches the registry' '
	node_reach edge
'

# The application is a copy of the interpreter, so that the label goes on
# a file of this test and python3 itself stays outside the sandbox. The
# pattern helper* matches the name of the link too, whose file it must
# not label.
test_expect_success 'the node has the application and the programs it may and may not execute' '
	on edge "rm -rf $APP_DIR && mkdir $APP_DIR &&
		cp -L /usr/bin/python3 $APP_DIR/app &&
		cp -L /usr/bin/python3 $APP_DIR/second &&
		cp -L /usr/bin/true $APP_DIR/helper-a &&
		cp -L /usr/bin/true $APP_DIR/helper-b &&
		cp -L /usr/bin/true $APP_DIR/other &&
		ln -s other $APP_DIR/helper-link"
'

test_expect_success 'without the sandbox, the application is denied nothing' '
	probe "$APP_DIR/app" &&
	test ! -s "$W/denied"
'

test_expect_success 'the packages of upatches/app-sandbox build with the rules they ship' '
	stage shipped &&
	build shipped "$VERSION" &&
	"$S" bpm info data "$W/$RULES-$VERSION.bee" "upatches/$RULES.upatch" \
		>"$W/shipped.data" &&
	grep -qF ".sandboxes = (__u64)3," "$W/shipped.data" &&
	grep -qF ".net_enforced = (__u64)3," "$W/shipped.data"
'

test_expect_success 'a sandbox the rules give no policy bit fails the build' '
	stage unknown &&
	printf "[policies]\napache = 0x1\n\n[sandbox.nobody]\nexec = []\n" \
		>"$W/unknown/policy/sandbox.toml" &&
	! build unknown "$VERSION" 2>"$W/unknown.err" &&
	grep -qF "[policies] has no policy nobody" "$W/unknown.err"
'

test_expect_success 'a policy bit the programs do not label fails the build' '
	stage other-bit &&
	sed -i "s/^apache = 0x1\$/apache = 0x4/" \
		"$W/other-bit/policy/sandbox.toml" &&
	! build other-bit "$VERSION" 2>"$W/other-bit.err" &&
	grep -qF "has no policy apache with bit 0x4" "$W/other-bit.err"
'

test_expect_success 'the operator publishes both packages, and the backend lists them as available' '
	stage "pkg/$UPATCH" &&
	cp "$PWD/fixtures/$UPATCH/probe.Beefile" "$W/pkg/$UPATCH/Beefile" &&
	cp "$PWD/fixtures/$UPATCH/sandbox.toml" "$W/pkg/$UPATCH/policy/" &&
	SHIRUDO=$S "$REPO/tools/put-shields" --version "$VERSION" --keys-dir "$KEYS" \
		--catalog "$W/shields.json" --new-index "$NAMESPACE" "$W/pkg/$UPATCH" \
		>"$W/append" &&
	test "$(wc -l <"$W/append")" = 2 &&
	sed -n 2p "$W/append" >"$W/append.$VERSION" &&
	"$BACKEND/jobs/shields-put" "$W/shields.json" >&2 &&
	while read -r _shirudo _bpm _tree _append reference _option digest _rest; do
		id=${reference#"$NAMESPACE/"} &&
		printf "%s\t%s\t%s\n" "$reference" "${id%:"$VERSION"}" \
			"${digest#sha256:}"
	done <"$W/append" >"$W/catalog" &&
	test "$(cut -f2 "$W/catalog" | tr "\n" " ")" = "$UPATCH $RULES " &&
	ch_cmp "SELECT reference, id, manifest_digest
		FROM shirudo.shield_catalog FINAL ORDER BY id" "$W/catalog" &&
	test "$(ch "SELECT count() FROM shirudo.tree_ops")" = 0
'

# The tree operations, seq, op and id, of the arguments, one per line.
ops() {
	seq=0
	for op; do
		seq=$((seq + 1))
		printf "%s\t%s\t%s\t%s\n" "$TREE_ID" "$seq" "${op%% *}" "${op#* }"
	done >"$W/ops" &&
	ch_cmp "SELECT tree_id, seq, op, id FROM shirudo.tree_ops FINAL
		ORDER BY seq" "$W/ops"
}

test_expect_success 'the operator creates the tree with the programs' '
	sed -n 1p "$W/append" >"$W/append.programs" &&
	tree_append_pushed "" "$W/append.programs" &&
	test "$(manifest_status "$REPOSITORY/manifests/stable")" = 200 &&
	"$S" bpm tree show "$TREE" --cert "$KEYS/cert.der" >"$W/show.json" &&
	tree_ingest &&
	ops "add $UPATCH"
'

test_expect_success 'the node pulls the tree, loads the programs and labels the files its paths and pattern name' '
	sync_to 1 1 &&
	on edge "[ -d $PINS ] && [ ! -e $RULES_PINS ]" &&
	test "$(policy_bits "$APP_DIR/app")" = 0x1 &&
	test "$(policy_bits "$APP_DIR/second")" = 0x100 &&
	test "$(policy_bits "$APP_DIR/helper-a")" = 0x2 &&
	test "$(policy_bits "$APP_DIR/helper-b")" = 0x2 &&
	test "$(policy_bits "$APP_DIR/other")" = none
'

test_expect_success 'without the rules, the application is denied nothing' '
	probe "$APP_DIR/app" &&
	test ! -s "$W/denied"
'

test_expect_success 'the operator appends the rules, and the node puts them in the slot' '
	tree_append_pushed "" "$W/append.$VERSION" &&
	tree_ingest &&
	ops "add $UPATCH" "add $RULES" &&
	on edge "stat -c %i $PINS" >"$W/programs.inode" &&
	sync_to 2 "1 2" &&
	on edge "[ -e $RULES_PINS/config ]"
'

test_expect_success 'the application executes, connects and writes only what its sandbox allows' '
	probe "$APP_DIR/app" &&
	cat >"$W/expected" <<-\EOT &&
	exec-helper-link
	exec-other
	connect-remote
	connect-remote-v6
	connect-remote-mapped
	send-remote
	send-remote-v6
	raw-socket
	create-php
	create-exact
	mkdir-php
	symlink-php
	link-php
	rename-to-php
	rename-from-php
	write-php
	truncate-php
	EOT
	diff -u "$W/expected" "$W/denied" >&2
'

test_expect_success 'a program outside the sandbox is denied nothing' '
	probe python3 &&
	test ! -s "$W/denied"
'

test_expect_success 'the backend sees the node at the head of the tree, both upatches loaded' '
	head_report 2 2
'

# The other rules deny no file name, so the denials of the file rules go.
test_expect_success 'other rules replace these, and the programs stay loaded' '
	sed -i "/^\[sandbox.probe.deny\]/,\$d" "$W/pkg/$UPATCH/policy/sandbox.toml" &&
	publish_rules "pkg/$UPATCH" 1.0.1 &&
	tree_append_pushed delete "$W/append.$VERSION" &&
	tree_append_pushed "" "$W/append.1.0.1" &&
	tree_ingest &&
	ops "add $UPATCH" "add $RULES" "delete $RULES" "add $RULES" &&
	sync_to 4 "1 2 3 4" &&
	on edge "stat -c %i $PINS" >"$W/programs.inode.after" &&
	diff -u "$W/programs.inode" "$W/programs.inode.after" >&2 &&
	probe "$APP_DIR/app" &&
	cat >"$W/expected" <<-\EOT &&
	exec-helper-link
	exec-other
	connect-remote
	connect-remote-v6
	connect-remote-mapped
	send-remote
	send-remote-v6
	raw-socket
	EOT
	diff -u "$W/expected" "$W/denied" >&2
'

# What the rules of slot 1 deny the second application: every program
# but its own, and every name that ends in .txt. write-txt opens the file
# create-txt could not make, which fails as missing, not as denied.
cat >"$W/expected.second" <<-\EOT
exec-helper-a
exec-helper-b
exec-helper-link
exec-other
create-txt
rename-txt
rename-to-php
rename-from-php
EOT

# What the rules 1.0.1 of slot 0 deny the first application.
cat >"$W/expected.first" <<-\EOT
exec-helper-link
exec-other
connect-remote
connect-remote-v6
connect-remote-mapped
send-remote
send-remote-v6
raw-socket
EOT

test_expect_success 'without rules of its own, the second application is denied nothing' '
	probe "$APP_DIR/second" &&
	test ! -s "$W/denied"
'

test_expect_success 'rules of slot 1 that name a bit of slot 0 fail the build' '
	stage wrong-slot &&
	cp "$PWD/fixtures/$UPATCH/probe.Beefile" "$W/wrong-slot/Beefile" &&
	stage_second wrong-slot &&
	sed -i "s/^second = 0x100\$/probe = 0x1/; s/^\\[sandbox.second/[sandbox.probe/" \
		"$W/wrong-slot/second/sandbox.toml" &&
	! (cd "$W" && "$S" bpm build wrong-slot/second --version "$VERSION" \
		--keys-dir "$KEYS") 2>"$W/wrong-slot.err" &&
	grep -qF "bit 0x1 is not in slot 1" "$W/wrong-slot.err"
'

test_expect_success 'the operator publishes the rules of the second application, for slot 1' '
	stage_second "pkg/$UPATCH" &&
	SHIRUDO=$S "$REPO/tools/put-shields" --version "$VERSION" --keys-dir "$KEYS" \
		--catalog "$W/shields-second.json" "$NAMESPACE" \
		"$W/pkg/$UPATCH/second" >"$W/append.second" &&
	"$BACKEND/jobs/shields-put" "$W/shields-second.json" >&2 &&
	tree_append_pushed "" "$W/append.second" &&
	tree_ingest &&
	ops "add $UPATCH" "add $RULES" "delete $RULES" "add $RULES" \
		"add $SECOND"
'

test_expect_success 'the node puts them in slot 1, beside the rules of slot 0' '
	sync_to 5 "1 2 3 4 5" &&
	on edge "[ -e $RULES_PINS/config ] && [ -e $SECOND_PINS/config ]"
'

test_expect_success 'the second application is held to the rules of its slot' '
	probe "$APP_DIR/second" &&
	diff -u "$W/expected.second" "$W/denied" >&2
'

test_expect_success 'the first application is held to the rules of slot 0 alone' '
	probe "$APP_DIR/app" &&
	diff -u "$W/expected.first" "$W/denied" >&2
'

# The child carries the bits of both applications, the first its own.
test_expect_success 'a child the first application starts as the second is held to the rules of both slots' '
	probe_stack &&
	sort -u "$W/expected.first" "$W/expected.second" >"$W/expected.both" &&
	sort "$W/denied.child" | diff -u "$W/expected.both" - >&2 &&
	diff -u "$W/expected.first" "$W/denied.parent" >&2
'

test_expect_success 'the operator deletes the rules of the second application, and the node unloads them' '
	tree_append_pushed delete "$W/append.second" &&
	tree_ingest &&
	ops "add $UPATCH" "add $RULES" "delete $RULES" "add $RULES" \
		"add $SECOND" "delete $SECOND" &&
	sync_to 6 "1 2 3 4 5 6" &&
	on edge "[ ! -e $SECOND_PINS ] && [ -e $RULES_PINS/config ]"
'

test_expect_success 'the child is held to the rules of the first application alone' '
	probe_stack &&
	diff -u "$W/expected.first" "$W/denied.child" >&2 &&
	diff -u "$W/expected.first" "$W/denied.parent" >&2 &&
	probe "$APP_DIR/second" &&
	test ! -s "$W/denied"
'

test_expect_success 'the operator adds the rules of the second application again, and the node puts them in slot 1' '
	tree_append_pushed "" "$W/append.second" &&
	tree_ingest &&
	ops "add $UPATCH" "add $RULES" "delete $RULES" "add $RULES" \
		"add $SECOND" "delete $SECOND" "add $SECOND" &&
	sync_to 7 "1 2 3 4 5 6 7" &&
	on edge "[ -e $RULES_PINS/config ] && [ -e $SECOND_PINS/config ]"
'

test_expect_success 'the operator deletes the rules of the first application, and the node unloads them' '
	tree_append_pushed delete "$W/append.1.0.1" &&
	tree_ingest &&
	ops "add $UPATCH" "add $RULES" "delete $RULES" "add $RULES" \
		"add $SECOND" "delete $SECOND" "add $SECOND" "delete $RULES" &&
	sync_to 8 "1 2 3 4 5 6 7 8" &&
	on edge "[ ! -e $RULES_PINS ] && [ -e $SECOND_PINS/config ] && [ -d $PINS ]"
'

test_expect_success 'the first application is denied nothing' '
	probe "$APP_DIR/app" &&
	test ! -s "$W/denied"
'

test_expect_success 'the second application is still held to the rules of its slot' '
	probe "$APP_DIR/second" &&
	diff -u "$W/expected.second" "$W/denied" >&2
'

test_expect_success 'the child is held to the rules of the second application alone, the first to none' '
	probe_stack &&
	diff -u "$W/expected.second" "$W/denied.child" >&2 &&
	test ! -s "$W/denied.parent"
'

test_expect_success 'the backend sees the node with the programs and the rules of slot 1 loaded' '
	head_report 8 2
'

test_expect_success 'the operator deletes the rules of the second application and the programs' '
	tree_append_pushed delete "$W/append.second" &&
	tree_append_pushed delete "$W/append.programs" &&
	tree_ingest &&
	ops "add $UPATCH" "add $RULES" "delete $RULES" "add $RULES" \
		"add $SECOND" "delete $SECOND" "add $SECOND" "delete $RULES" \
		"delete $SECOND" "delete $UPATCH"
'

# An unload leaves the labels, which restrict nothing without the upatch.
test_expect_success 'the node pulls the deletes and unloads both' '
	sync_to 10 "1 2 3 4 5 6 7 8 9 10" &&
	on edge "[ ! -e $PINS ] && [ ! -e $RULES_PINS ] && [ ! -e $SECOND_PINS ]" &&
	test "$(policy_bits "$APP_DIR/app")" = 0x1 &&
	test "$(policy_bits "$APP_DIR/second")" = 0x100
'

test_expect_success 'both applications are denied nothing again' '
	probe "$APP_DIR/app" &&
	test ! -s "$W/denied" &&
	probe "$APP_DIR/second" &&
	test ! -s "$W/denied"
'

test_expect_success 'the backend sees the node at the deletes, nothing loaded' '
	head_report 10 0
'

test_done
