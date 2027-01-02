#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t4106 -- the node token of enroll.provider = token, from the enrollment
# that gets the first one to every way a command gets the next. The
# services are node-mock.py, which the test starts on 127.0.0.1: it
# enrolls the node key, verifies its signatures with openssl and answers
# the tree query and the keepalive only with a token it issued. Most
# cases send a keepalive with status --otel and read which requests that
# took from the log of the mock.
#
# The shortest life a token may have is a minute, so the two cases that
# wait for a token to pass half of its life and to expire take that long
# together.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
M=$(pwd)/helper
command -v openssl >/dev/null 2>&1 || test_skip_all "no openssl"
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
FIXTURES=$SHIRUDO_TEST_KEY_FIXTURES
"$SHIRUDO_BIN" image update "$FIXTURES/config-node-token" >/dev/null 2>&1 ||
	test_skip_all "cannot activate the config-node-token image"
URL=https://127.0.0.1:15447
MARKER=/var/lib/shirudo/enrolled
KEY=/var/lib/shirudo/node.key
TOKEN=/run/shirudo/node-token
CONFIG=/run/shirudo/config/etc/shirudo
export OTEL_EXPORTER_OTLP_CERTIFICATE=$CONFIG/enroll-ca.pem
W=$(mktemp -d) || exit 1
LOG=$W/mock

# Under the library's errexit a failing step would end the cleanup.
cleanup() {
	[ ! -s "$W/mock.pid" ] || kill "$(cat "$W/mock.pid")" 2>/dev/null || true
	rm -rf "$W"
}
trap cleanup EXIT

mkdir "$LOG"
python3 "$M/node-mock.py" 15447 "$W/port" "$LOG" "$CONFIG/tenant-token" \
	t4106-node t4106-tree oci://127.0.0.1:9/shirudo/none stable \
	"$FIXTURES/enroll-server.pem" "$FIXTURES/enroll-server.key" \
	>"$W/mock.out" 2>&1 &
echo $! >"$W/mock.pid"
i=0
while [ ! -s "$W/port" ] && [ "$i" -lt 100 ]; do
	sleep 0.1
	i=$((i + 1))
done
[ -s "$W/port" ] || {
	cat "$W/mock.out" >&2
	test_skip_all "node-mock.py does not start"
}

# asked <request>...: the requests since the last call were these, each
# "<path>: <status>" without the /v1/.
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

# The number of the last request the mock kept.
last() {
	find "$LOG" -name "*-request" | sed "s|.*/||; s|-request||" |
		sort -n | tail -n 1
}

# keepalive: send one, with what it printed in $W/err.
keepalive() {
	"$SHIRUDO_BIN" status --otel >"$W/out" 2>"$W/err" || {
		cat "$W/err" >&2
		return 1
	}
}

# keepalive_fails <text>: one is not sent, and the command says why.
keepalive_fails() {
	! "$SHIRUDO_BIN" status --otel >"$W/out" 2>"$W/err" &&
	grep -Fq "$1" "$W/err" || {
		cat "$W/err" >&2
		return 1
	}
}

test_expect_success 'before the node enrolls, a keepalive and a sync ask nobody and name the command' '
	test ! -e "$KEY" &&
	keepalive_fails "this node has no node key yet; shirudo attest enroll makes it" &&
	! "$SHIRUDO_BIN" bpm tree sync 2>"$W/err" &&
	grep -Fq "this node has no node key yet" "$W/err" &&
	test ! -e "$KEY" &&
	asked
'

test_expect_success 'attest enroll makes a node key and enrolls it with the tenant token' '
	"$SHIRUDO_BIN" attest enroll 2>"$W/err" &&
	grep -q "attest enroll: enrolled as t4106-node$" "$W/err" &&
	asked "node/enroll: 200" "node/answer: 200" &&
	python3 - "$LOG/1-request" "$CONFIG/tenant-token" "$W/key.der" <<-\PY &&
	import base64, json, sys
	request = json.load(open(sys.argv[1]))
	assert sorted(request) == ["public_key", "schema", "tenant_token"], request
	assert request["tenant_token"] == open(sys.argv[2]).read().strip()
	open(sys.argv[3], "wb").write(base64.b64decode(request["public_key"]))
	PY
	openssl pkey -pubin -inform DER -in "$W/key.der" -noout -text |
		grep -q "ML-DSA-87"
'

test_expect_success 'the marker names the key by the digest openssl gives, and only root reads the secrets' '
	openssl dgst -sha256 -r "$W/key.der" | cut -d " " -f 1 >"$W/id" &&
	test "$(sed -n 1p "$MARKER")" = "$(cat "$W/id")" &&
	test "$(sed -n 2p "$MARKER")" = t4106-node &&
	test "$(sed -n 3p "$MARKER")" = "$URL" &&
	test "$(stat -c "%a %u" "$KEY")" = "600 0" &&
	test "$(stat -c "%a %u" "$TOKEN")" = "600 0"
'

test_expect_success 'status shows the node key as enrolled' '
	"$SHIRUDO_BIN" status >"$W/status" 2>&1 &&
	grep -q "enrolled as t4106-node, as reported by $URL" "$W/status" &&
	grep -Eq "^Node key: +$(cat "$W/id")$" "$W/status" &&
	"$SHIRUDO_BIN" status --json >"$W/status.json" &&
	python3 - "$W/status.json" "$(cat "$W/id")" <<-\PY
	import json, sys
	enrollment = json.load(open(sys.argv[1]))["enrollment"]
	assert enrollment["node_key"] == sys.argv[2], enrollment
	assert "ak_name" not in enrollment, enrollment
	PY
'

test_expect_success 'an enrolled key asks the service nothing' '
	"$SHIRUDO_BIN" attest enroll 2>"$W/err" &&
	asked
'

test_expect_success 'a keepalive goes out with the token of the enrollment' '
	keepalive &&
	asked "logs: 200" &&
	test "$(cat "$LOG/$(last)-bearer")" = "$(sed -n 5p "$TOKEN")" &&
	! grep -Fq "$(cat "$CONFIG/tenant-token")" "$LOG/$(last)-request"
'

# The tree it is assigned is at a registry nobody runs, so the sync ends
# after the answer.
test_expect_success 'a tree query names the node by the token alone' '
	! "$SHIRUDO_BIN" bpm tree sync 2>"$W/err" &&
	! grep -q "assignment_" "$W/err" &&
	asked "tree: 200" &&
	test "$(cat "$LOG/$(last)-bearer")" = "$(sed -n 5p "$TOKEN")" &&
	test "$(cat "$LOG/$(last)-request")" = "{\"schema\":\"shirudo.tree.query/1\"}"
'

test_expect_success 'a refused token is renewed by the node key and the keepalive sent again' '
	sed -n 5p "$TOKEN" >"$W/before" &&
	: >"$LOG/control/revoke" &&
	keepalive &&
	asked "logs: 401" "node/renew: 200" "node/answer: 200" "logs: 200" &&
	test "$(sed -n 5p "$TOKEN")" != "$(cat "$W/before")" &&
	renewal=$(($(last) - 2)) &&
	test "$(cat "$LOG/$renewal-request")" = \
		"{\"schema\":\"shirudo.node.renew/1\",\"node_key\":\"$(cat "$W/id")\"}"
'

test_expect_success 'a refused token is renewed by a tree query as well' '
	: >"$LOG/control/revoke" &&
	! "$SHIRUDO_BIN" bpm tree sync 2>"$W/err" &&
	! grep -q "assignment_" "$W/err" &&
	asked "tree: 401" "node/renew: 200" "node/answer: 200" "tree: 200"
'

# A tree query takes 4 KiB of a reply and an export 64 KiB.
test_expect_success 'a refusal with a page past the limit of a reply renews the token as well' '
	echo 6000 >"$LOG/control/page" &&
	: >"$LOG/control/revoke" &&
	! "$SHIRUDO_BIN" bpm tree sync 2>"$W/err" &&
	! grep -q "assignment_" "$W/err" &&
	asked "tree: 401" "node/renew: 200" "node/answer: 200" "tree: 200" &&
	echo 200000 >"$LOG/control/page" &&
	: >"$LOG/control/revoke" &&
	keepalive &&
	asked "logs: 401" "node/renew: 200" "node/answer: 200" "logs: 200" &&
	rm "$LOG/control/page"
'

# The config operation lock keeps the commands apart, so the second finds
# the token of the first.
test_expect_success 'two commands at once renew a refused token once' '
	: >"$LOG/control/revoke" &&
	{ "$SHIRUDO_BIN" status --otel >"$W/out1" 2>"$W/err1" & } &&
	first=$! &&
	keepalive &&
	wait "$first" &&
	asked "logs: 401" "node/renew: 200" "node/answer: 200" "logs: 200" \
		"logs: 200" &&
	test "$(cat "$LOG/$(last)-bearer")" = "$(sed -n 5p "$TOKEN")"
'

test_expect_success 'a refused token and an enrollment service that is down end the command' '
	: >"$LOG/control/unavailable" &&
	: >"$LOG/control/revoke" &&
	! "$SHIRUDO_BIN" status --otel >"$W/out" 2>"$W/err" &&
	rm "$LOG/control/unavailable" &&
	asked "logs: 401" "node/renew: 503" &&
	keepalive &&
	asked "logs: 401" "node/renew: 200" "node/answer: 200" "logs: 200"
'

test_expect_success 'a key the service forgot is enrolled again, the same key' '
	: >"$LOG/control/forget" &&
	: >"$LOG/control/revoke" &&
	keepalive &&
	grep -q "the service does not know this node.s key; enrolling it again" \
		"$W/err" &&
	asked "logs: 401" "node/renew: 403" "node/enroll: 200" \
		"node/answer: 200" "logs: 200" &&
	test "$(sed -n 1p "$MARKER")" = "$(cat "$W/id")"
'

test_expect_success 'a blocked key gets no token and is not enrolled again' '
	: >"$LOG/control/blocked" &&
	: >"$LOG/control/revoke" &&
	keepalive_fails "the service refused: blocked" &&
	asked "logs: 401" "node/renew: 403" &&
	status=0 &&
	{ "$SHIRUDO_BIN" attest enroll --force 2>"$W/err" || status=$?; } &&
	test "$status" = 3 &&
	grep -q "the service refused: blocked (enroll_refused)$" "$W/err" &&
	asked "node/enroll: 403"
'

test_expect_success 'an unblocked key gets a token again' '
	rm "$LOG/control/blocked" &&
	echo 60 >"$LOG/control/life" &&
	keepalive &&
	asked "logs: 401" "node/renew: 200" "node/answer: 200" "logs: 200" &&
	date +%s >"$W/issued"
'

# Seconds of a token of 60 that is $1 seconds old.
wait_age() {
	left=$(($(cat "$W/issued") + $1 - $(date +%s)))
	[ "$left" -le 0 ] || sleep "$left"
}

test_expect_success 'a token is used without a renewal in the first half of its life' '
	keepalive &&
	asked "logs: 200"
'

test_expect_success 'past half of it a service that is down leaves the token in use' '
	wait_age 32 &&
	sed -n 5p "$TOKEN" >"$W/before" &&
	: >"$LOG/control/unavailable" &&
	keepalive &&
	asked "node/renew: 503" "logs: 200" &&
	test "$(sed -n 5p "$TOKEN")" = "$(cat "$W/before")"
'

test_expect_success 'past half of it an answer that is no message leaves the token in use' '
	rm "$LOG/control/unavailable" &&
	for status in 200 400 403; do
		echo "$status" >"$LOG/control/broken" &&
		keepalive &&
		grep -q "(enroll_protocol)$" "$W/err" &&
		asked "node/renew: $status" "logs: 200" || exit 1
	done &&
	rm "$LOG/control/broken" &&
	test "$(sed -n 5p "$TOKEN")" = "$(cat "$W/before")"
'

test_expect_success 'past half of it a blocked key gets its token used no more' '
	: >"$LOG/control/blocked" &&
	keepalive_fails "the service refused: blocked" &&
	asked "node/renew: 403" &&
	rm "$LOG/control/blocked" &&
	: >"$LOG/control/unavailable"
'

test_expect_success 'an expired token is not sent' '
	wait_age 62 &&
	! "$SHIRUDO_BIN" status --otel >"$W/out" 2>"$W/err" &&
	asked "node/renew: 503"
'

test_expect_success 'the service answers again and the keepalive goes out with a new token' '
	rm "$LOG/control/unavailable" &&
	keepalive &&
	asked "node/renew: 200" "node/answer: 200" "logs: 200" &&
	test "$(sed -n 5p "$TOKEN")" != "$(cat "$W/before")" &&
	date +%s >"$W/issued"
'

test_expect_success 'past half of its life a token is renewed before it is used' '
	wait_age 32 &&
	keepalive &&
	asked "node/renew: 200" "node/answer: 200" "logs: 200"
'

test_done
