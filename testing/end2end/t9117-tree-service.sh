#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t9117 -- a tree service assigns a node its upatch tree, as "Run the tree
# service" of the backend pages has it. The tree service of
# tools/backend/enroll-server runs on the host, with the keys of a
# stand-in issuer, and the node activates config-assign, whose tree
# subscription names the service and its authority. The operator API
# takes no call without a token of that issuer; a node the service knows
# nothing of syncs nothing; no tenant binds a key that has not enrolled,
# and once enroll-put has enrolled it into acme from its builder's
# records, bound to a group there and asking with acme's token, which
# tenants-put loaded, it joins the group's tree; another tenant can
# neither read nor take its binding. Told to follow a
# second tree, the node stays while that tree's publication does not
# accept the first, and once the operator has signed that it does, the
# node leaves the first tree, measured, and joins the second. The backend
# then holds the assignment beside the tree the node reports, and each
# change with who made it. The group the node left is deleted; the one it
# is in is not, until the node is taken out of it, and a node that no
# group holds is assigned nothing and keeps what its tree loaded. With the
# service down the node keeps what it has loaded.
#
# end2end/host.sh runs it on the host after t9116, against a fresh edge
# node of its own and an empty registry.

cd "$(dirname "$0")/.."
. ./test-lib.sh

REPO=$(cd .. && pwd)
E2E=${E2E:-$REPO/build/test-vm/end2end}
FIX=$PWD/fixtures/pipeline
S=$REPO/shirudo
STACK_NAME=${STACK_NAME:-shirudo-end2end}
REGISTRY=${REGISTRY:-127.0.0.1:15443}
RUNTIME=/usr/local/bin/shirudo-runtime
SERVER=${END2END_TREE_SERVER-}
TOKEN=${SERVER%/*}/tree-server-token
FIXTURES=${TEST_VM_HOST_BUNDLE-}/verity
PORT=15447
ADMIN=15448
CLICKHOUSE_URL=http://${BACKEND_CLICKHOUSE:-127.0.0.1:18125}
STATE=/var/lib/shirudo/bpm/upatch-tree
UNIT=shirudo-bpm-tree-sync.service
PIN=/run/shirudo/bpffs/upatches/xfs-fix
TREE_A=oci://$REGISTRY/shirudo/fleet-a
TREE_B=oci://$REGISTRY/shirudo/fleet-b
CLICKHOUSE_CLIENT="docker exec -i $STACK_NAME-backend-clickhouse clickhouse-client"
export CLICKHOUSE_CLIENT

[ -n "${END2END_BACKEND-}" ] && [ -n "${END2END_KEYS-}" ] ||
	test_skip_all "end2end/host.sh runs it after t9116, with a keepalive backend"
BACKEND=$END2END_BACKEND
KEYS=$END2END_KEYS
[ -n "$SERVER" ] && [ -x "$SERVER" ] && [ -x "$TOKEN" ] ||
	test_skip_all "no tree service: END2END_TREE_SERVER names none"
[ -s "$FIXTURES/enroll-server.pem" ] && [ -s "$FIXTURES/enroll-server.key" ] ||
	test_skip_all "the bundle holds no TLS identity for the tree service"
command -v docker >/dev/null 2>&1 || test_skip_all "no docker"
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
command -v curl >/dev/null 2>&1 || test_skip_all "no curl"
[ -s "$E2E/ca.pem" ] || test_skip_all "no registry and collector CA in $E2E"
. ./vm/stack-lib.sh
. ./end2end/node-lib.sh
. ./end2end/pipeline-lib.sh
node_wait edge 0 || test_skip_all "the fresh edge node is not up"
# The name comes from the builder of the node's vTPM, never from the node.
AK=$(node_builder_name edge ak)
W=$(mktemp -d)

cleanup() {
	server_stop
	rm -rf "$W"
}
trap cleanup EXIT

server_start() {
	"$SERVER" --listen="127.0.0.1:$PORT" --admin-listen="127.0.0.1:$ADMIN" \
		--cert="$FIXTURES/enroll-server.pem" \
		--key="$FIXTURES/enroll-server.key" --policy="$W/policy.json" \
		--clickhouse="$CLICKHOUSE_URL" >>"$W/server.log" 2>&1 &
	service_started "$W/server.pid" "$PORT" "$ADMIN"
}

server_stop() {
	service_stop "$W/server.pid"
}

# Mint the token $W/$1.token of the stand-in issuer for the tenant $2,
# signed with the key $3 or the issuer's and naming the issuer $4 or the
# one the policy has. A later case reads it from the file.
token() {
	"$TOKEN" mint --key="${3:-$W/issuer.pem}" --kid=end2end \
		--issuer="${4:-end2end-issuer}" --audience=tree-server \
		--tenant="$2" --operator=ci --ttl=900 >"$W/$1.token"
}

# One call of the operator API: with the token $1, or none, the method
# $2, the path $3 and the body $4, or none. Prints the status; the reply
# is in $W/reply.
api() {
	curl -s -o "$W/reply" -w "%{http_code}" \
		--cacert "$FIXTURES/enroll-ca.pem" --tlsv1.3 \
		--curves X25519MLKEM768 -X "$2" \
		${1:+-H "Authorization: Bearer $(cat "$W/$1.token")"} \
		${4:+-d "$4"} "https://127.0.0.1:$ADMIN$3"
}

tree_record() {
	printf '{"schema":"shirudo.tree.record/1","endpoint":"%s","reference":"stable"}' "$1"
}

# Sync the node as its timer does, with what the run logged in
# $W/sync.log. The start limit of the unit is for a timer, not for a
# test that starts it every second.
sync_run() {
	on edge "systemctl reset-failed $UNIT 2>/dev/null
		systemctl start $UNIT; status=\$?
		journalctl --sync
		journalctl -b -u $UNIT --cursor-file=/run/t9117.cursor \
			-o cat --no-pager
		exit \$status" >"$W/sync.log" 2>&1
}

# A sync that has to pass says why it did not.
sync_ok() {
	sync_run || {
		cat "$W/sync.log" >&2
		return 1
	}
}

state_field() {
	on edge "cat $STATE/state.json" | python3 -c '
import json, sys
print(json.load(sys.stdin)[sys.argv[1]])' "$1"
}

loaded_payload() {
	on edge "$RUNTIME status --json" | python3 -c '
import json, sys
print(" ".join(u["payload_sha256"] for u in json.load(sys.stdin)["upatches_loaded"]
               if u["name"] == "xfs-fix"))'
}

# The payload_sha256 of the upatch in the package of release $1.
payload() {
	tar -xzf "$W/pkg/$1/xfs-fix-$1.bee" -C "$W/pkg/$1" &&
	"$S" upatch info --json "$W/pkg/$1/xfs-fix-$1/upatches/xfs-fix.upatch" |
		python3 -c 'import json, sys; print(json.load(sys.stdin)["payload_sha256"])'
}

test_expect_success 'the backend starts empty and the registry holds no tree' '
	ch "DROP DATABASE IF EXISTS shirudo SYNC" &&
	ch "DROP DATABASE IF EXISTS otel SYNC" &&
	stack_backend_schema "$BACKEND" &&
	test "$(ch "SELECT count() FROM shirudo.node_groups")" = 0 &&
	test "$(manifest_status shirudo/fleet-a/manifests/stable)" = 404
'

test_expect_success 'the operator publishes two trees, the second not accepting the first' '
	for v in 1.0.0 1.1.0; do
		mkdir -p "$W/pkg/$v" &&
		cp -R "$FIX/xfs-fix" "$W/pkg/$v/xfs-fix" &&
		ln -s "$REPO/vendor" "$W/pkg/$v/xfs-fix/vendor" &&
		ln -s "$REPO/bpf" "$W/pkg/$v/xfs-fix/bpf" || exit 1
	done &&
	sed -i "s/BPF_PROG(xfs_fix)/BPF_PROG(xfs_fix_1_1)/" \
		"$W/pkg/1.1.0/xfs-fix/xfs-fix.bpf.c" &&
	for v in 1.0.0 1.1.0; do
		(cd "$W/pkg/$v" && "$S" bpm build xfs-fix --version "$v" \
			--keys-dir "$KEYS") >&2 &&
		payload "$v" >"$W/payload-$v" || exit 1
	done &&
	! cmp -s "$W/payload-1.0.0" "$W/payload-1.1.0" &&
	"$S" bpm tree append "$W/pkg/1.0.0/xfs-fix-1.0.0.bee" "$TREE_A" \
		--keys-dir "$KEYS" --tree-id fleet-a >&2 &&
	"$S" bpm tree append "$W/pkg/1.1.0/xfs-fix-1.1.0.bee" "$TREE_B" \
		--keys-dir "$KEYS" --tree-id fleet-b >&2
'

test_expect_success 'the node activates the config that names the tree service' '
	on edge "$RUNTIME image update /var/lib/shirudo/images/config-assign" &&
	on edge "cat /run/shirudo/config/etc/shirudo/bpm/upatch-tree.conf" \
		>"$W/subscription" &&
	grep -qx "endpoint = shirudo://10.0.2.2:$PORT" "$W/subscription" &&
	node_reach edge &&
	on edge "test ! -e $STATE/state.json"
'

test_expect_success 'with the service down the sync fails and names the step' '
	! sync_run &&
	grep -q "phase=assignment_fetch rc=-" "$W/sync.log" &&
	on edge "test ! -e $STATE/state.json"
'

test_expect_success 'the service takes no operator call without a token of its issuer' '
	openssl genpkey -algorithm ed25519 -out "$W/issuer.pem" 2>/dev/null &&
	openssl genpkey -algorithm ed25519 -out "$W/other.pem" 2>/dev/null &&
	"$TOKEN" jwks --key="$W/issuer.pem" --kid=end2end >"$W/keys.json" &&
	cat >"$W/policy.json" <<-EOF &&
	{"limits": {"per_ip_burst": 1000, "per_ip_per_minute": 1000},
	 "assignment_ttl_s": 30,
	 "tokens": {"issuer": "end2end-issuer", "audience": "tree-server",
	            "keys_file": "$W/keys.json", "max_lifetime_s": 3600,
	            "leeway_s": 60}}
	EOF
	server_start &&
	token acme acme && token other other &&
	token forged acme "$W/other.pem" &&
	token foreign acme "" another-issuer &&
	test "$(api "" GET /v1/trees)" = 401 &&
	test "$(api forged GET /v1/trees)" = 401 &&
	test "$(api foreign GET /v1/trees)" = 401 &&
	test "$(api acme GET /v1/trees)" = 200 &&
	grep -q "\"trees\":\[\]" "$W/reply"
'

test_expect_success 'a node the service knows nothing of syncs nothing' '
	sync_ok &&
	grep -q "the tree service assigns this node no tree" "$W/sync.log" &&
	on edge "test ! -e $STATE/state.json && test ! -e $PIN"
'

test_expect_success 'a key that has not enrolled is no tenant'"'"'s to bind' '
	test "$(api acme PUT /v1/trees/fleet-a "$(tree_record "$TREE_A")")" = 200 &&
	test "$(api acme PUT /v1/groups/prod \
		"{\"schema\":\"shirudo.tree.group/1\",\"tree_id\":\"fleet-a\"}")" = 200 &&
	test "$(api acme PUT "/v1/nodes/$AK" \
		"{\"schema\":\"shirudo.tree.node/1\",\"group\":\"prod\"}")" = 404 &&
	grep -q "refused: the key did not enroll into the tenant" "$W/server.log"
'

test_expect_success 'enrolled into acme and bound to a group, the node joins the group'"'"'s tree' '
	printf '\''{"tenants": {"acme": {"tokens": ["%s"]}}}\n'\'' \
		"$(cat "$FIXTURES/tenant-token.sha256")" |
		"$BACKEND/jobs/tenants-put" - >&2 &&
	"$BACKEND/jobs/enroll-put" "$NODES_DIR/node-edge/enroll.json" >&2 &&
	test "$(ch "SELECT tenant FROM shirudo.enrollments FINAL
		WHERE ak_name = '"'"'$AK'"'"'")" = acme &&
	test "$(api acme PUT "/v1/nodes/$AK" \
		"{\"schema\":\"shirudo.tree.node/1\",\"group\":\"prod\"}")" = 200 &&
	sync_ok &&
	test "$(state_field tree_id)" = fleet-a &&
	test "$(state_field last_seq)" = 1 &&
	test "$(loaded_payload)" = "$(cat "$W/payload-1.0.0")"
'

test_expect_success 'another tenant neither reads nor takes the node' '
	test "$(api other GET "/v1/nodes/$AK")" = 404 &&
	test "$(api other GET /v1/trees/fleet-a)" = 404 &&
	test "$(api other PUT /v1/trees/fleet-x "$(tree_record "$TREE_B")")" = 200 &&
	test "$(api other PUT /v1/groups/theirs \
		"{\"schema\":\"shirudo.tree.group/1\",\"tree_id\":\"fleet-x\"}")" = 200 &&
	test "$(api other PUT "/v1/nodes/$AK" \
		"{\"schema\":\"shirudo.tree.node/1\",\"group\":\"theirs\"}")" = 404 &&
	sync_ok &&
	test "$(state_field tree_id)" = fleet-a
'

test_expect_success 'told to follow a tree that does not accept its own, the node stays' '
	test "$(api acme PUT /v1/trees/fleet-b "$(tree_record "$TREE_B")")" = 200 &&
	test "$(api acme PUT /v1/groups/canary \
		"{\"schema\":\"shirudo.tree.group/1\",\"tree_id\":\"fleet-b\"}")" = 200 &&
	test "$(api acme PUT "/v1/nodes/$AK" \
		"{\"schema\":\"shirudo.tree.node/1\",\"group\":\"canary\"}")" = 200 &&
	! sync_run &&
	grep -q "tree fleet-b does not accept nodes from tree fleet-a" \
		"$W/sync.log" &&
	grep -q "phase=leave_check rc=-1 " "$W/sync.log" &&
	test "$(state_field tree_id)" = fleet-a &&
	test "$(loaded_payload)" = "$(cat "$W/payload-1.0.0")" &&
	on edge "test ! -e /var/lib/shirudo/bpm/tree-leaving.json"
'

test_expect_success 'once the operator signs that it accepts it, the node leaves and joins' '
	"$S" bpm tree append "$W/pkg/1.1.0/xfs-fix-1.1.0.bee" "$TREE_B" \
		--keys-dir "$KEYS" --tree-id fleet-b --op delete \
		--accept-from fleet-a >&2 &&
	"$S" bpm tree append "$W/pkg/1.1.0/xfs-fix-1.1.0.bee" "$TREE_B" \
		--keys-dir "$KEYS" --tree-id fleet-b >&2 &&
	on edge "wc -l </var/lib/shirudo/eventlog" >"$W/before" &&
	sync_ok &&
	test "$(state_field tree_id)" = fleet-b &&
	test "$(state_field last_seq)" = 3 &&
	test "$(loaded_payload)" = "$(cat "$W/payload-1.1.0")" &&
	on edge "tail -n +$(($(cat "$W/before") + 1)) /var/lib/shirudo/eventlog" |
		python3 -c "
import json, sys
kinds = []
for line in sys.stdin:
    r = json.loads(line)
    kinds.append(r[\"type\"] + \":\" + r.get(\"reason\", r.get(\"leave\", {}).get(\"tree_id\", \"\")))
print(\" \".join(kinds))" >"$W/kinds" &&
	grep -q "^upatch_unload:tree_leave tree_leave:fleet-a upatch_load: tree_op: " \
		"$W/kinds" &&
	on edge "test ! -e /var/lib/shirudo/bpm/tree-leaving.json"
'

test_expect_success 'the evidence after the move verifies offline' '
	nonce=$(openssl rand -hex 16) &&
	on edge "$RUNTIME attest --nonce=$nonce" >"$W/evidence.json" &&
	"$S" attest verify --evidence="$W/evidence.json" --nonce="$nonce" \
		--ak-name="$AK" --allow-runtime-events >"$W/verify.out" &&
	grep -qx "verdict: ok" "$W/verify.out" &&
	grep -q "tree fleet-a at seq 1" "$W/verify.out"
'

test_expect_success 'the backend holds the assignment beside what the node reports' '
	unit_ok edge shirudo-keepalive.service &&
	ch_wait "SELECT count() FROM shirudo.keepalive_latest FINAL
		WHERE ak_name = '\''$AK'\''" 1 &&
	test "$(ch "SELECT tenant, deploy_group, tree_id, reported_tree_id
		FROM shirudo.tree_assignments WHERE ak_name = '\''$AK'\''")" = \
		"$(printf "acme\tcanary\tfleet-b\tfleet-b")" &&
	test "$(ch "SELECT count() FROM shirudo.tree_changes
		WHERE tenant = '\''acme'\'' AND operator = '\''ci'\''")" = 6 &&
	test "$(ch "SELECT count() FROM shirudo.tree_changes
		WHERE tenant = '\''other'\''")" = 2
'

test_expect_success 'the group the node left is deleted, the one it is in is not' '
	test "$(api acme DELETE /v1/groups/prod)" = 200 &&
	test "$(api acme GET /v1/groups/prod)" = 404 &&
	test "$(api acme DELETE /v1/groups/canary)" = 409 &&
	test "$(api acme GET /v1/groups/canary)" = 200
'

test_expect_success 'taken out of its group, the node is assigned nothing and keeps its tree' '
	test "$(api acme DELETE "/v1/nodes/$AK")" = 200 &&
	test "$(api acme GET "/v1/nodes/$AK")" = 404 &&
	sync_ok &&
	grep -q "the tree service assigns this node no tree" "$W/sync.log" &&
	test "$(state_field tree_id)" = fleet-b &&
	test "$(state_field last_seq)" = 3 &&
	test "$(loaded_payload)" = "$(cat "$W/payload-1.1.0")"
'

test_expect_success 'the group goes once no node is in it, and the backend has each delete' '
	test "$(api acme DELETE /v1/groups/canary)" = 200 &&
	test "$(api acme GET /v1/groups)" = 200 &&
	grep -q "\"groups\":\[\]" "$W/reply" &&
	test "$(ch "SELECT count() FROM shirudo.tree_changes
		WHERE tenant = '\''acme'\'' AND operator = '\''ci'\''")" = 9 &&
	test "$(ch "SELECT count() FROM shirudo.tree_assignments
		WHERE ak_name = '\''$AK'\''")" = 0
'

test_expect_success 'with the service down the node keeps what it has loaded' '
	server_stop &&
	! sync_run &&
	grep -q "phase=assignment_fetch rc=-" "$W/sync.log" &&
	test "$(state_field tree_id)" = fleet-b &&
	test "$(loaded_payload)" = "$(cat "$W/payload-1.1.0")"
'

test_expect_success 'the service logged no token' '
	for t in acme other forged foreign; do
		! grep -qF "$(cat "$W/$t.token")" "$W/server.log" || exit 1
	done
'

test_done
