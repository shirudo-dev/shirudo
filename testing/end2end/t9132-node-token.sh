#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t9132 -- a node its backend knows by a node token. The edge node
# activates config-assign-token, whose enrollment service, tree service
# and collector are helper/node-mock.py on the host, and the units of the
# package do the rest: shirudo-enroll.service makes the node key and
# enrolls it, shirudo-bpm-tree-sync.service asks for the tree with the
# token and loads its upatch, and shirudo-keepalive.service sends the
# quoted keepalive with it. A unit that finds the token refused or past
# half of its life renews it with the node key and goes on.
#
# The operator then blocks the node. Its units fail, it does not enroll
# again, and what it loaded stays loaded. Unblocked, it syncs what the
# operator appended meanwhile. A backend that lost its records gets the
# same key enrolled again.
#
# end2end/host.sh runs it on the host against a fresh edge node and a
# registry that holds no tree.

cd "$(dirname "$0")/.."
. ./test-lib.sh

REPO=$(cd .. && pwd)
E2E=${E2E:-$REPO/build/test-vm/end2end}
FIX=$PWD/fixtures/pipeline
S=$REPO/shirudo
REGISTRY=${REGISTRY:-127.0.0.1:15443}
TREE=oci://$REGISTRY/shirudo/node-token-tree
TREE_ID=node-token
FIXTURES=${TEST_VM_HOST_BUNDLE-}/verity
PORT=15447
URL=https://10.0.2.2:$PORT
RUNTIME=/usr/local/bin/shirudo-runtime
STATE=/var/lib/shirudo/bpm/upatch-tree
PINS=/run/shirudo/bpffs/upatches
MARKER=/var/lib/shirudo/enrolled
ENROLL=shirudo-enroll.service
SYNC=shirudo-bpm-tree-sync.service
KEEPALIVE=shirudo-keepalive.service

[ -n "${END2END_KEYS-}" ] ||
	test_skip_all "end2end/host.sh runs it on a fresh edge node"
KEYS=$END2END_KEYS
command -v openssl >/dev/null 2>&1 || test_skip_all "no openssl"
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
[ -s "$E2E/ca.pem" ] || test_skip_all "no registry CA in $E2E"
[ -s "$FIXTURES/enroll-server.pem" ] && [ -s "$FIXTURES/enroll-server.key" ] ||
	test_skip_all "the bundle holds no TLS identity for the services"
[ -s "$FIXTURES/config-assign-token.img" ] ||
	test_skip_all "the bundle holds no config-assign-token image"
. ./end2end/node-lib.sh
. ./end2end/pipeline-lib.sh
node_wait edge 0 || test_skip_all "the fresh edge node is not up"
W=$(mktemp -d)
LOG=$W/mock

# Under the library's errexit a failing step would end the cleanup.
cleanup() {
	mock_stop || true
	rm -rf "$W"
}
trap cleanup EXIT

# asked <request>...: the services got these requests since the last
# call, each "<path>: <status>" without the /v1/.
asked() {
	: >>"$LOG/log" &&
	sed "s|^/v1/||" "$LOG/log" >"$W/asked" &&
	: >"$LOG/log" &&
	: >"$W/want" &&
	for request in "$@"; do
		printf "%s\n" "$request" >>"$W/want"
	done &&
	diff -u "$W/want" "$W/asked" >&2
}

# The number of the last request the services got.
last() {
	find "$LOG" -name "*-request" | sed "s|.*/||; s|-request||" |
		sort -n | tail -n 1
}

# Print the key $1 of the edge node's upatch tree state.
state() {
	on edge cat "$STATE/state.json" >"$W/state.json" &&
	python3 -c "import json, sys
print(json.load(open(sys.argv[1]))[sys.argv[2]])" "$W/state.json" "$1"
}

# The upatches the edge node holds pinned, one after the other.
pinned() {
	on edge "ls $PINS" | sort | tr "\n" " "
}

# unit_fails <unit> <text>: the unit fails on the edge node, and this run
# of it said why.
unit_fails() {
	on edge "journalctl -n 0 --show-cursor" |
		sed -n "s/^-- cursor: //p" >"$W/cursor" &&
	[ -s "$W/cursor" ] &&
	on edge "! systemctl start $1" &&
	on edge "journalctl --sync &&
		journalctl -u $1 --no-pager --after-cursor='$(cat "$W/cursor")'" \
		>"$W/failed" &&
	grep -Fq "$2" "$W/failed" || {
		cat "$W/failed" >&2
		return 1
	}
}

# Start the services of the config on the host, which the node reaches as
# 10.0.2.2, with the tenant token of the image.
services_start() {
	python3 helper/node-mock.py "$PORT" "$W/mock.port" "$LOG" \
		"$W/tenant-token" t9132-node "$TREE_ID" "$TREE" stable \
		"$FIXTURES/enroll-server.pem" "$FIXTURES/enroll-server.key" \
		>"$W/mock.out" 2>&1 &
	echo $! >"$W/mock.pid"
	i=0
	until [ -s "$W/mock.port" ]; do
		i=$((i + 1))
		[ "$i" -lt 100 ] || {
			cat "$W/mock.out" >&2
			return 1
		}
		sleep 0.1
	done
}

# Wait up to $1 seconds for the enroll unit, whose start job ends before
# its command does.
enrolled_wait() {
	i=0
	until on edge "test -e /run/shirudo/node-token && test -e $MARKER"; do
		i=$((i + 1))
		[ "$i" -lt "$1" ] || {
			on edge "journalctl -u $ENROLL --no-pager | tail -n 20" >&2
			return 1
		}
		sleep 1
	done
}

# A test that waits for the token counts from here.
issued() {
	date +%s >"$W/issued"
}

wait_age() {
	left=$(($(cat "$W/issued") + $1 - $(date +%s)))
	[ "$left" -le 0 ] || sleep "$left"
}

test_expect_success 'the operator publishes a tree with xfs-fix' '
	packages_build 1.0.0/xfs-fix 1.0.0/net-guard &&
	"$S" bpm tree create "$TREE" --tree-id "$TREE_ID" --keys-dir "$KEYS" >&2 &&
	"$S" bpm tree append "$W/pkg/1.0.0/xfs-fix-1.0.0.bee" "$TREE" \
		--keys-dir "$KEYS" --tree-id "$TREE_ID" >&2 &&
	node_reach edge
'

test_expect_success 'the node activates the config of the token provider and has no key yet' '
	on edge "systemctl stop shirudo-bpm-tree-sync.timer shirudo-keepalive.timer" &&
	mkdir "$LOG" &&
	on edge "$RUNTIME image update /var/lib/shirudo/images/config-assign-token" &&
	on edge cat /run/shirudo/config/etc/shirudo/tenant-token >"$W/tenant-token" &&
	services_start &&
	on edge "test ! -e /var/lib/shirudo/node.key" &&
	unit_fails "$SYNC" "this node has no node key yet" &&
	asked
'

test_expect_success 'the enroll unit makes the node key and enrolls it' '
	on edge "systemctl restart $ENROLL" &&
	enrolled_wait 30 &&
	asked "node/enroll: 200" "node/answer: 200" &&
	python3 -c "import base64, json, sys
sys.stdout.buffer.write(base64.b64decode(json.load(open(sys.argv[1]))[\"public_key\"]))" \
		"$LOG/1-request" | openssl dgst -sha256 -r | cut -d " " -f 1 >"$W/id" &&
	test "$(on edge "sed -n 1p $MARKER")" = "$(cat "$W/id")" &&
	on edge "$RUNTIME status" >"$W/status" &&
	grep -q "enrolled as t9132-node, as reported by $URL" "$W/status" &&
	grep -Eq "^Node key: +$(cat "$W/id")$" "$W/status"
'

test_expect_success 'the sync unit gets the tree for the token and loads xfs-fix' '
	unit_ok edge "$SYNC" &&
	asked "tree: 200" &&
	test "$(cat "$LOG/$(last)-request")" = "{\"schema\":\"shirudo.tree.query/1\"}" &&
	test "$(state tree_id) $(state last_seq)" = "$TREE_ID 1" &&
	test "$(pinned)" = "xfs-fix "
'

test_expect_success 'the keepalive unit sends the quoted keepalive with the same token' '
	cp "$LOG/$(last)-bearer" "$W/bearer" &&
	unit_ok edge "$KEEPALIVE" &&
	asked "logs: 200" &&
	cmp "$W/bearer" "$LOG/$(last)-bearer" &&
	grep -q "keepalive" "$LOG/$(last)-request" &&
	! grep -Fq "$(cat "$W/tenant-token")" "$LOG/$(last)-request"
'

test_expect_success 'a token the backend refuses is renewed within the sync, which applies seq 2' '
	"$S" bpm tree append "$W/pkg/1.0.0/net-guard-1.0.0.bee" "$TREE" \
		--keys-dir "$KEYS" --tree-id "$TREE_ID" >&2 &&
	echo 60 >"$LOG/control/life" &&
	: >"$LOG/control/revoke" &&
	unit_ok edge "$SYNC" &&
	issued &&
	asked "tree: 401" "node/renew: 200" "node/answer: 200" "tree: 200" &&
	test "$(state last_seq)" = 2 &&
	test "$(pinned)" = "net-guard xfs-fix "
'

test_expect_success 'past half of its life the keepalive unit renews the token first' '
	wait_age 32 &&
	unit_ok edge "$KEEPALIVE" &&
	issued &&
	asked "node/renew: 200" "node/answer: 200" "logs: 200" &&
	unit_ok edge "$SYNC" &&
	asked "tree: 200"
'

test_expect_success 'an enrollment service that is down stops the units once the token expired' '
	: >"$LOG/control/unavailable" &&
	wait_age 32 &&
	unit_ok edge "$KEEPALIVE" &&
	asked "node/renew: 503" "logs: 200" &&
	wait_age 62 &&
	unit_fails "$SYNC" "assignment_identity" &&
	asked "node/renew: 503" &&
	test "$(pinned)" = "net-guard xfs-fix " &&
	rm "$LOG/control/unavailable" "$LOG/control/life" &&
	unit_ok edge "$SYNC" &&
	asked "node/renew: 200" "node/answer: 200" "tree: 200"
'

test_expect_success 'a blocked node keeps its upatches, reaches nothing and does not enroll again' '
	: >"$LOG/control/blocked" &&
	: >"$LOG/control/revoke" &&
	unit_fails "$SYNC" "the service refused: blocked" &&
	asked "tree: 401" "node/renew: 403" &&
	unit_fails "$KEEPALIVE" "the service refused: blocked" &&
	asked "logs: 401" "node/renew: 403" &&
	test "$(pinned)" = "net-guard xfs-fix " &&
	test "$(state tree_id) $(state last_seq)" = "$TREE_ID 2"
'

test_expect_success 'unblocked, the node applies what the operator appended meanwhile' '
	"$S" bpm tree append "$W/pkg/1.0.0/net-guard-1.0.0.bee" "$TREE" \
		--keys-dir "$KEYS" --tree-id "$TREE_ID" --op delete >&2 &&
	rm "$LOG/control/blocked" &&
	unit_ok edge "$SYNC" &&
	asked "tree: 401" "node/renew: 200" "node/answer: 200" "tree: 200" &&
	test "$(state last_seq)" = 3 &&
	test "$(pinned)" = "xfs-fix "
'

test_expect_success 'a backend that lost the node gets the same key enrolled again' '
	: >"$LOG/control/forget" &&
	: >"$LOG/control/revoke" &&
	unit_ok edge "$KEEPALIVE" &&
	asked "logs: 401" "node/renew: 403" "node/enroll: 200" \
		"node/answer: 200" "logs: 200" &&
	test "$(on edge "sed -n 1p $MARKER")" = "$(cat "$W/id")"
'

test_done
