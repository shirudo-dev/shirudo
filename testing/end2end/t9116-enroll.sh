#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t9116 -- a node enrolls itself, as "Enroll through an enrollment
# service" of the attest page does it. The enrollment service of
# tools/backend/enroll-server runs on the host with the tpm provider,
# the CA of the node's vTPM as its issuer bundle and the name the vTPM's
# builder recorded for its endorsement key as its inventory, a key the
# tenant acme owns. The node activates config-enroll, which names the
# service, its authority and acme's token. While the service is down the
# node's unit retries without holding up its start; the service refuses
# a key outside its inventory, a key of a tenant whose token the node
# lacks and a certificate from another authority; then the unit enrolls
# the node into acme, the backend trusts its key, and the record the
# service kept verifies again offline. An enrolled node asks the
# service no more, and --force enrolls it again without a second record.
#
# end2end/host.sh runs it on the host last, against a fresh edge node of
# its own, whose key no earlier test enrolled.

cd "$(dirname "$0")/.."
. ./test-lib.sh

REPO=$(cd .. && pwd)
E2E=${E2E:-$REPO/build/test-vm/end2end}
S=$REPO/shirudo
STACK_NAME=${STACK_NAME:-shirudo-end2end}
RUNTIME=/usr/local/bin/shirudo-runtime
SERVER=${END2END_ENROLL_SERVER-}
FIXTURES=${TEST_VM_HOST_BUNDLE-}/verity
PORT=15446
URL=https://10.0.2.2:$PORT
CLICKHOUSE_URL=http://${BACKEND_CLICKHOUSE:-127.0.0.1:18125}
NODE_ID=enroll-node
MARKER=/var/lib/shirudo/enrolled
UNIT=shirudo-enroll.service
CLICKHOUSE_CLIENT="docker exec -i $STACK_NAME-backend-clickhouse clickhouse-client"
export CLICKHOUSE_CLIENT

[ -n "${END2END_BACKEND-}" ] ||
	test_skip_all "end2end/host.sh runs it last, with a keepalive backend"
[ -n "$SERVER" ] && [ -x "$SERVER" ] ||
	test_skip_all "no enrollment service: END2END_ENROLL_SERVER names none"
[ -s "$FIXTURES/enroll-server.pem" ] && [ -s "$FIXTURES/enroll-server.key" ] ||
	test_skip_all "the bundle holds no TLS identity for the enrollment service"
command -v docker >/dev/null 2>&1 || test_skip_all "no docker"
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
. ./vm/stack-lib.sh
. ./end2end/node-lib.sh
. ./end2end/pipeline-lib.sh
node_wait edge 0 || test_skip_all "the fresh edge node is not up"
EK_CA=$NODES_DIR/node-edge/ek-ca.pem
[ -s "$EK_CA" ] || test_skip_all "the node's vTPM carries no endorsement certificate"
# The names come from the builder of the node's vTPM, never from the node.
AK=$(node_builder_name edge ak)
EK=$(node_builder_name edge ek)
OTHER_EK=000b$(printf "%064d" 7)
TOKEN_SHA256=$(cat "$FIXTURES/tenant-token.sha256" 2>/dev/null) &&
	[ -n "$TOKEN_SHA256" ] ||
	test_skip_all "the bundle holds no tenant token"
W=$(mktemp -d)

cleanup() {
	server_stop
	rm -rf "$W"
}
trap cleanup EXIT

# Write the service's policy: the inventory names the endorsement key $1
# and certificates chain to the bundle $2. The key is the tenant $3's,
# acme unless given, and the token the node holds is the tenant $4's,
# acme unless given. Every guest reaches the host from one address, so
# the limit for one address is out of the way.
policy() {
	cat >"$W/policy.json" <<EOF
{"expect": {"allow_runtime_events": true, "require_initrd": true},
 "limits": {"per_ip_burst": 100, "per_ip_per_minute": 600, "commands": 4},
 "tpm": {"source": "inventory:end2end", "ek_ca": "$2",
         "inventory": {"$1": "$NODE_ID", "$OTHER_EK": "other-node"}},
 "tenants": {"acme": {"tokens": ["$(tenant_digest acme "${4:-acme}")"],
                      "eks": ["$(tenant_key acme "${3:-acme}" "$1")"]},
             "other": {"tokens": ["$(tenant_digest other "${4:-acme}")"],
                       "eks": ["$(tenant_key other "${3:-acme}" "$1")"]}}}
EOF
}

# What the marker holds of the node's token: the digest the node
# compares at its next start, so that another token enrolls it again.
token_tag() {
	python3 -c '
import hashlib, sys
token = open(sys.argv[1], "rb").read().strip()
print(hashlib.sha256(b"shirudo-enroll-tenant\0" + token).hexdigest())' \
		"$FIXTURES/tenant-token"
}

# The digest of the tenant $1's token: the node's when $1 is $2, which
# holds the node's token, and one of no token otherwise.
tenant_digest() {
	if [ "$1" = "$2" ]; then
		printf %s "$TOKEN_SHA256"
	else
		printf "%064d" "$(printf %s "$1" | wc -c)"
	fi
}

# The endorsement key of the tenant $1: the node's, $3, when $1 is $2,
# which owns it, and the other node's otherwise.
tenant_key() {
	if [ "$1" = "$2" ]; then printf %s "$3"; else printf %s "$OTHER_EK"; fi
}

server_start() {
	SHIRUDO=$S "$SERVER" --listen="127.0.0.1:$PORT" \
		--cert="$FIXTURES/enroll-server.pem" \
		--key="$FIXTURES/enroll-server.key" --policy="$W/policy.json" \
		--clickhouse="$CLICKHOUSE_URL" >>"$W/server.log" 2>&1 &
	service_started "$W/server.pid" "$PORT"
}

server_stop() {
	service_stop "$W/server.pid"
}

# How many challenges the service has issued.
challenges() {
	grep -c "challenge issued" "$W/server.log" || :
}

# Wait up to $1 seconds for the command line $2 to succeed in the node.
node_until() {
	i=0
	until on edge "$2" >/dev/null 2>&1; do
		i=$((i + 1))
		[ "$i" -lt "$1" ] || return 1
		sleep 1
	done
}

test_expect_success 'the node activates the config that names the service' '
	on edge "$RUNTIME image update /var/lib/shirudo/images/config-enroll" &&
	on edge "$RUNTIME config" >"$W/config" &&
	grep -qx "enroll.url = $URL" "$W/config" &&
	grep -qx "enroll.provider = tpm" "$W/config" &&
	grep -qx "enroll.ca_file = /etc/shirudo/enroll-ca.pem" \
		"$W/config" &&
	grep -qx "tenant.token_file = /etc/shirudo/tenant-token" "$W/config" &&
	on edge "$RUNTIME status" >"$W/status" &&
	printf "%-22s %s\n" Enrollment: "not enrolled" >"$W/line" &&
	grep -qxFf "$W/line" "$W/status" &&
	on edge "test ! -e $MARKER" &&
	test "$(ch "SELECT count() FROM shirudo.enrollments
		WHERE ak_name = '\''$AK'\''")" = 0
'

test_expect_success 'with the service down the unit retries and holds nothing up' '
	on edge "timeout 20 systemctl start $UNIT" &&
	node_until 60 "test \$(systemctl show -p NRestarts --value $UNIT) -ge 1" &&
	on edge "journalctl -u $UNIT --no-pager" >"$W/journal-down" &&
	grep -q "(enroll_unreachable)" "$W/journal-down" &&
	on edge "test ! -e $MARKER" &&
	on edge "systemctl stop $UNIT"
'

test_expect_success 'an endorsement key outside the inventory is refused' '
	policy "000b$(printf "%064d" 0)" "$EK_CA" &&
	server_start &&
	! on edge "$RUNTIME attest enroll" 2>"$W/outside.err" &&
	grep -q "attest enroll: the service refused: policy (enroll_refused)" \
		"$W/outside.err" &&
	grep -q "the endorsement key is not in the inventory" "$W/server.log" &&
	on edge "test ! -e $MARKER" &&
	server_stop
'

test_expect_success 'a key of a tenant whose token the node lacks is refused' '
	policy "$EK" "$EK_CA" other acme &&
	server_start &&
	! on edge "$RUNTIME attest enroll" 2>"$W/tenant.err" &&
	grep -q "attest enroll: the service refused: policy (enroll_refused)" \
		"$W/tenant.err" &&
	grep -q "the endorsement key is not the token.s tenant.s" "$W/server.log" &&
	! grep -qF "$(cat "$FIXTURES/tenant-token")" "$W/server.log" &&
	on edge "test ! -e $MARKER" &&
	server_stop
'

test_expect_success 'a certificate from another authority is refused' '
	policy "$EK" "$FIXTURES/enroll-ca.pem" &&
	server_start &&
	! on edge "$RUNTIME attest enroll" 2>"$W/foreign.err" &&
	grep -q "attest enroll: the service refused: policy (enroll_refused)" \
		"$W/foreign.err" &&
	grep -q "attest challenge refused the endorsement key" "$W/server.log" &&
	test "$(challenges)" = 0 &&
	on edge "test ! -e $MARKER" &&
	server_stop
'

test_expect_success 'the unit enrolls the node once the service knows it' '
	policy "$EK" "$EK_CA" &&
	server_start &&
	on edge "timeout 20 systemctl start $UNIT" &&
	node_until 120 "test -s $MARKER" &&
	on edge "cat $MARKER" >"$W/marker" &&
	printf "%s\n%s\n%s\n%s\n" "$AK" "$NODE_ID" "$URL" "$(token_tag)" |
		diff -u - "$W/marker" &&
	node_until 30 "test \$(systemctl show -p SubState --value $UNIT) = exited" &&
	test "$(on edge "systemctl is-active $UNIT")" = active &&
	on edge "$RUNTIME status" >"$W/status" &&
	printf "%-22s %s\n" Enrollment: \
		"enrolled as $NODE_ID, as reported by $URL" >"$W/line" &&
	grep -qxFf "$W/line" "$W/status" &&
	on edge "$RUNTIME status --json" >"$W/status.json" &&
	python3 - "$W/status.json" "$AK" "$NODE_ID" "$URL" <<-\PY
	import json, sys
	enrollment = json.load(open(sys.argv[1]))["enrollment"]
	assert enrollment == {"state": "enrolled", "node_id": sys.argv[3],
	                      "ak_name": sys.argv[2], "service": sys.argv[4]}, enrollment
	PY
'

test_expect_success 'the backend trusts the key under the name of the inventory' '
	test "$(challenges)" = 1 &&
	test "$(ch "SELECT max(trust), argMinMerge(node_id) FROM shirudo.nodes
		WHERE ak_name = '\''$AK'\'' GROUP BY ak_name")" = "enrolled	$NODE_ID" &&
	test "$(ch "SELECT ek_name, node_id, source, tenant FROM shirudo.enrollments FINAL
		WHERE ak_name = '\''$AK'\''")" = "$EK	$NODE_ID	inventory:end2end	acme" &&
	test "$(ch "SELECT verdict, provider, ek_name, node_id, subject, tenant, count()
		FROM shirudo.enrollment_records WHERE ak_name = '\''$AK'\''
		GROUP BY ALL")" = "enrolled	tpm	$EK	$NODE_ID	$EK	acme	1"
'

test_expect_success 'the record the service kept verifies again offline' '
	ch "SELECT answer FROM shirudo.enrollment_records
		WHERE ak_name = '\''$AK'\'' FORMAT RawBLOB" >"$W/answer.json" &&
	ch "SELECT nonce FROM shirudo.enrollment_records
		WHERE ak_name = '\''$AK'\''" >"$W/nonce" &&
	ch "SELECT credential FROM shirudo.enrollment_records
		WHERE ak_name = '\''$AK'\''" >"$W/credential" &&
	test "$(wc -c <"$W/credential")" = 65 &&
	"$S" attest verify --evidence="$W/answer.json" --nonce="$(cat "$W/nonce")" \
		--ak-name="$AK" --ek-name="$EK" \
		--expect-credential="$(cat "$W/credential")" \
		--allow-runtime-events --require-initrd >"$W/verify.out" &&
	grep -qx "  OK    attestation key: activated the credential made for it under the endorsement key" \
		"$W/verify.out" &&
	grep -qx "verdict: ok" "$W/verify.out" &&
	! "$S" attest verify --evidence="$W/answer.json" --nonce="$(cat "$W/nonce")" \
		--ak-name="$AK" --ek-name="$EK" \
		--expect-credential="$(printf "%064d" 0)" \
		--allow-runtime-events --require-initrd >"$W/verify-wrong.out"
'

test_expect_success 'an enrolled node asks the service no more' '
	on edge "$RUNTIME attest enroll" &&
	on edge "systemctl restart $UNIT" &&
	node_until 30 "test \$(systemctl show -p SubState --value $UNIT) = exited" &&
	test "$(challenges)" = 1
'

test_expect_success 'attest enroll --force enrolls again and adds no record' '
	on edge "$RUNTIME attest enroll --force" &&
	test "$(challenges)" = 2 &&
	grep -q "already enrolled" "$W/server.log" &&
	test "$(ch "SELECT count() FROM shirudo.enrollment_records
		WHERE ak_name = '\''$AK'\''")" = 1 &&
	on edge "cat $MARKER" | diff -u "$W/marker" -
'

test_expect_success 'the service logged neither a credential nor a refusal it did not give' '
	! grep -qF "$(cat "$W/credential")" "$W/server.log" &&
	test "$(grep -c "refused by policy" "$W/server.log")" = 3
'

test_done
