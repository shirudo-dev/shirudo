#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t9119 -- a node follows a merged tree and gets what two other trees
# publish, as "Give a group the upatches of several trees" of the
# backend pages has it. The upatch service and the tree service of
# tools/backend/enroll-server run on the host as in t9118, and the
# backend holds a record only against the tenant its key enrolled into
# (tenant_check strict). The service publishes fleet-base, fleet-net
# and fleet-all, which merges the two; the node, enrolled into acme and
# bound to a group on fleet-all, joins it and loads nothing. A upatch
# added to fleet-base, then one added to fleet-net, each reach
# fleet-all as a copy that names its source, and the node loads both.
# The merged tree takes no upatch from an operator. A upatch of a name
# fleet-base holds, added to fleet-net, is published there and fails
# the merge, which publishes nothing; once fleet-base deletes it, the
# merge copies the delete and then the add, and the node unloads the
# upatch and loads it again. The node's evidence then verifies offline,
# the backend loads the three trees for acme and finds the merged tree
# to hold what its sources published, with check 8 passing for the
# node, and it has each merge with who ran it. Last, a source is not
# forgotten before the tree that merges it.
#
# end2end/host.sh runs it on the host last, against a fresh edge node of
# its own and an empty registry.

cd "$(dirname "$0")/.."
. ./test-lib.sh

REPO=$(cd .. && pwd)
E2E=${E2E:-$REPO/build/test-vm/end2end}
FIX=$PWD/fixtures/pipeline
S=$REPO/shirudo
STACK_NAME=${STACK_NAME:-shirudo-end2end}
REGISTRY=${REGISTRY:-127.0.0.1:15443}
RUNTIME=/usr/local/bin/shirudo-runtime
TREES=${END2END_TREE_SERVER-}
UPATCH_SERVER=${END2END_UPATCH_SERVER-}
TOKEN=${TREES%/*}/tree-server-token
FIXTURES=${TEST_VM_HOST_BUNDLE-}/verity
PORT=15447
ADMIN=15448
UPATCH_PORT=15449
CLICKHOUSE_URL=http://${BACKEND_CLICKHOUSE:-127.0.0.1:18125}
STATE=/var/lib/shirudo/bpm/upatch-tree
UNIT=shirudo-bpm-tree-sync.service
NAMESPACE=oci://$REGISTRY/upatches
BASE=$NAMESPACE/trees/fleet-base
NET=$NAMESPACE/trees/fleet-net
ALL=$NAMESPACE/trees/fleet-all
CLICKHOUSE_CLIENT="docker exec -i $STACK_NAME-backend-clickhouse clickhouse-client"
export CLICKHOUSE_CLIENT

[ -n "${END2END_BACKEND-}" ] && [ -n "${END2END_KEYS-}" ] ||
	test_skip_all "end2end/host.sh runs it last, with a keepalive backend"
BACKEND=$END2END_BACKEND
KEYS=$END2END_KEYS
[ -n "$TREES" ] && [ -x "$TREES" ] && [ -x "$TOKEN" ] ||
	test_skip_all "no tree service: END2END_TREE_SERVER names none"
[ -n "$UPATCH_SERVER" ] && [ -x "$UPATCH_SERVER" ] ||
	test_skip_all "no upatch service: END2END_UPATCH_SERVER names none"
[ -s "$FIXTURES/enroll-server.pem" ] && [ -s "$FIXTURES/enroll-server.key" ] ||
	test_skip_all "the bundle holds no TLS identity for the services"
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
	service_stop "$W/upatch.pid"
	service_stop "$W/trees.pid"
	rm -rf "$W"
}
trap cleanup EXIT

trees_start() {
	"$TREES" --listen="127.0.0.1:$PORT" --admin-listen="127.0.0.1:$ADMIN" \
		--cert="$FIXTURES/enroll-server.pem" \
		--key="$FIXTURES/enroll-server.key" --policy="$W/trees-policy.json" \
		--clickhouse="$CLICKHOUSE_URL" >>"$W/trees.log" 2>&1 &
	service_started "$W/trees.pid" "$PORT" "$ADMIN"
}

# The upatch service signs with the operator key, by running the
# checkout's shirudo, which reaches the registry under the run's CA.
upatch_start() {
	SHIRUDO="$S" SHIRUDO_BUILD="$REPO/tools/shirudo-build/shirudo-build" \
		"$UPATCH_SERVER" --listen="127.0.0.1:$UPATCH_PORT" \
		--cert="$FIXTURES/enroll-server.pem" \
		--key="$FIXTURES/enroll-server.key" --policy="$W/upatch-policy.json" \
		--clickhouse="$CLICKHOUSE_URL" --registry-ca="$E2E/ca.pem" \
		>>"$W/upatch.log" 2>&1 &
	service_started "$W/upatch.pid" "$UPATCH_PORT"
}

# Mint the token $W/$1.token of the stand-in issuer for the tenant acme
# and the audience $2. A later case reads it from the file.
token() {
	"$TOKEN" mint --key="$W/issuer.pem" --kid=end2end \
		--issuer=end2end-issuer --audience="$2" \
		--tenant=acme --operator=ci --ttl=900 >"$W/$1.token"
}

# One call of an operator API: on the port $1, with the token $2, or
# none, the method $3, the path $4 and the body $5, or none. Prints the
# status; the reply is in $W/reply.
call() {
	curl -s -o "$W/reply" -w "%{http_code}" \
		--cacert "$FIXTURES/enroll-ca.pem" --tlsv1.3 \
		--curves X25519MLKEM768 -X "$3" \
		${2:+-H "Authorization: Bearer $(cat "$W/$2.token")"} \
		${5:+-d "$5"} "https://127.0.0.1:$1$4"
}

# A call of the upatch service, and one of the tree service, each
# under its own token.
upatch() {
	call "$UPATCH_PORT" upatch "$@"
}

trees() {
	call "$ADMIN" trees "$@"
}

# The member $1 of the JSON document in $W/reply.
reply() {
	python3 -c '
import json, sys
value = json.load(open(sys.argv[1]))[sys.argv[2]]
print(value if isinstance(value, (str, int)) else json.dumps(value, separators=(",", ":")))' \
		"$W/reply" "$1"
}

# Sync the node as its timer does, with what the run logged in
# $W/sync.log. The start limit of the unit is for a timer, not for a
# test that starts it every second.
sync_run() {
	on edge "systemctl reset-failed $UNIT 2>/dev/null
		systemctl start $UNIT; status=\$?
		journalctl --sync
		journalctl -b -u $UNIT --cursor-file=/run/t9119.cursor \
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

# The upatches the node has loaded, in the order of their names.
loaded() {
	on edge "$RUNTIME status --json" | python3 -c '
import json, sys
print(" ".join(sorted(u["name"] for u in json.load(sys.stdin)["upatches_loaded"])))'
}

# Where the service says the merged tree stands: its generation, its
# head and whether its last merge failed.
merged_at() {
	test "$(upatch GET /v1/publications/fleet-all)" = 200 &&
	python3 -c '
import json, sys
tree = json.load(open(sys.argv[1]))
print(tree["generation"], tree["head_seq"], tree.get("merge_failed", False))' \
		"$W/reply"
}

# The copies the merged tree holds, each as <seq>:<op>:<id><<source>:<seq>,
# and then its cursors, each as <source>=<seq>.
copies() {
	"$S" bpm tree show "$ALL" --cert "$KEYS/cert.der" | python3 -c '
import json, sys
doc = json.load(sys.stdin)["document"]
out = ["%d:%s:%s<%s:%d" % (op["seq"], op["op"], op["id"],
                           op["from"]["tree_id"], op["from"]["seq"])
       for op in doc["operations"]]
out += ["%s=%d" % (s["tree_id"], s["seq"]) for s in doc["merge"]["sources"]]
print(" ".join(out))'
}

# The manifest digest the registry holds for the tree at $1.
held() {
	"$S" bpm tree show "$1" --cert "$KEYS/cert.der" | python3 -c '
import json, sys
print(json.load(sys.stdin)["manifest_digest"])'
}

# Add the upatch $2 of the catalog to the tree $1, or delete it there.
entry_add() {
	upatch PUT "/v1/publications/$1/upatches/$2" \
		"{\"schema\":\"shirudo.upatch.append/1\"}"
}

entry_delete() {
	upatch DELETE "/v1/publications/$1/upatches/$2"
}

test_expect_success 'the backend starts empty, takes no record without its tenant, and the registry holds no tree' '
	ch "DROP DATABASE IF EXISTS shirudo SYNC" &&
	ch "DROP DATABASE IF EXISTS otel SYNC" &&
	stack_backend_schema "$BACKEND" &&
	ch "INSERT INTO shirudo.settings SELECT * REPLACE ('\''strict'\'' AS tenant_check,
		now64(3) AS updated) FROM shirudo.settings FINAL" &&
	test "$(ch "SELECT tenant_check FROM shirudo.settings FINAL")" = strict &&
	test "$(manifest_status upatches/trees/fleet-all/manifests/stable)" = 404
'

test_expect_success 'the node activates the config that names the tree service' '
	on edge "$RUNTIME image update /var/lib/shirudo/images/config-assign" &&
	on edge "cat /run/shirudo/config/etc/shirudo/bpm/upatch-tree.conf" \
		>"$W/subscription" &&
	grep -qx "endpoint = shirudo://10.0.2.2:$PORT" "$W/subscription" &&
	node_reach edge &&
	on edge "test ! -e $STATE/state.json"
'

test_expect_success 'the services start, each with the tokens made for it' '
	openssl genpkey -algorithm ed25519 -out "$W/issuer.pem" 2>/dev/null &&
	"$TOKEN" jwks --key="$W/issuer.pem" --kid=end2end >"$W/keys.json" &&
	cat >"$W/trees-policy.json" <<-EOF &&
	{"tokens": {"issuer": "end2end-issuer", "audience": "tree-server",
	            "keys_file": "$W/keys.json"}}
	EOF
	cat >"$W/upatch-policy.json" <<-EOF &&
	{"tokens": {"issuer": "end2end-issuer", "audience": "upatch-server",
	            "keys_file": "$W/keys.json"},
	 "registry": "$REGISTRY",
	 "tenants": {"acme": {"namespace": "upatches", "keys_dir": "$KEYS"}}}
	EOF
	trees_start && upatch_start &&
	token trees tree-server && token upatch upatch-server &&
	test "$(upatch GET /v1/publications)" = 200 &&
	test "$(reply publications)" = "[]"
'

test_expect_success 'two upatches are pushed and put into the catalog' '
	mkdir -p "$W/pkg" &&
	for package in xfs-fix net-guard; do
		cp -R "$FIX/$package" "$W/pkg/$package" || exit 1
	done &&
	SHIRUDO="$S" UPATCH_TOKEN_FILE="$W/upatch.token" \
		UPATCH_CA_FILE="$FIXTURES/enroll-ca.pem" \
		"$REPO/tools/put-shields" --version 1.0.0 --keys-dir "$KEYS" \
		--new-index --service "https://127.0.0.1:$UPATCH_PORT" "$NAMESPACE" \
		"$W/pkg/xfs-fix/Beefile" "$W/pkg/net-guard/Beefile" \
		>"$W/put.out" 2>"$W/put.err" ||
		{ cat "$W/put.err" >&2; false; } &&
	test "$(upatch GET /v1/upatches)" = 200 &&
	python3 -c "
import json, sys
upatches = [(u[\"id\"], u[\"version\"]) for u in json.load(open(sys.argv[1]))[\"upatches\"]]
assert upatches == [(\"net-guard\", \"1.0.0\"), (\"xfs-fix\", \"1.0.0\")], upatches" "$W/reply"
'

test_expect_success 'a merged tree takes only trees the service publishes for the tenant' '
	merged="{\"schema\":\"shirudo.upatch.publication/1\",\"merge_from\":[\"fleet-base\",\"fleet-net\"]}" &&
	test "$(upatch PUT /v1/publications/fleet-all "$merged")" = 404 &&
	test "$(manifest_status upatches/trees/fleet-all/manifests/stable)" = 404 &&
	for tree in fleet-base fleet-net; do
		test "$(upatch PUT "/v1/publications/$tree" \
			"{\"schema\":\"shirudo.upatch.publication/1\"}")" = 200 ||
			exit 1
	done &&
	test "$(upatch PUT /v1/publications/fleet-all "$merged")" = 200 &&
	test "$(reply endpoint)" = "$ALL" &&
	test "$(reply merge_from)" = "[\"fleet-base\",\"fleet-net\"]" &&
	test "$(reply generation) $(reply head_seq)" = "1 0" &&
	held "$ALL" >"$W/all-1" &&
	test "$(reply manifest_digest)" = "$(cat "$W/all-1")" &&
	test "$(copies)" = "fleet-base=0 fleet-net=0" &&
	test "$(trees GET /v1/trees/fleet-all)" = 200 &&
	test "$(reply endpoint) $(reply reference)" = "$ALL stable"
'

test_expect_success 'bound to a group on the merged tree, the node joins it and loads nothing' '
	printf '\''{"tenants": {"acme": {"tokens": ["%s"]}}}\n'\'' \
		"$(cat "$FIXTURES/tenant-token.sha256")" |
		"$BACKEND/jobs/tenants-put" - >&2 &&
	"$BACKEND/jobs/enroll-put" "$NODES_DIR/node-edge/enroll.json" >&2 &&
	test "$(trees PUT /v1/groups/fleet \
		"{\"schema\":\"shirudo.tree.group/1\",\"tree_id\":\"fleet-all\"}")" = 200 &&
	test "$(trees PUT "/v1/nodes/$AK" \
		"{\"schema\":\"shirudo.tree.node/1\",\"group\":\"fleet\"}")" = 200 &&
	sync_ok &&
	test "$(state_field tree_id)" = fleet-all &&
	test "$(state_field generation) $(state_field last_seq)" = "1 0" &&
	test -z "$(loaded)"
'

test_expect_success 'a upatch added to one source reaches the merged tree and the node' '
	test "$(entry_add fleet-base xfs-fix)" = 200 &&
	test "$(reply tree_id) $(reply op) $(reply seq)" = "fleet-base add 1" &&
	test "$(merged_at)" = "2 1 False" &&
	test "$(copies)" = "1:add:xfs-fix<fleet-base:1 fleet-base=1 fleet-net=0" &&
	sync_ok &&
	test "$(state_field last_seq)" = 1 &&
	test "$(loaded)" = xfs-fix
'

test_expect_success 'a upatch added to the other source follows it' '
	test "$(entry_add fleet-net net-guard)" = 200 &&
	test "$(reply tree_id) $(reply op) $(reply seq)" = "fleet-net add 1" &&
	test "$(merged_at)" = "3 2 False" &&
	test "$(copies)" = "1:add:xfs-fix<fleet-base:1 2:add:net-guard<fleet-net:1 fleet-base=1 fleet-net=1" &&
	sync_ok &&
	test "$(state_field last_seq)" = 2 &&
	test "$(loaded)" = "net-guard xfs-fix"
'

test_expect_success 'the merged tree takes no upatch from an operator' '
	held "$ALL" >"$W/all-3" &&
	test "$(entry_add fleet-all net-guard)" = 409 &&
	grep -qx "a merged tree takes its upatches from the trees it merges" "$W/reply" &&
	test "$(entry_delete fleet-all xfs-fix)" = 409 &&
	test "$(held "$ALL")" = "$(cat "$W/all-3")"
'

test_expect_success 'a name both sources add is published in its tree and fails the merge' '
	test "$(entry_add fleet-net xfs-fix)" = 200 &&
	test "$(reply tree_id) $(reply op) $(reply seq)" = "fleet-net add 2" &&
	test "$(merged_at)" = "3 2 True" &&
	test "$(held "$ALL")" = "$(cat "$W/all-3")" &&
	grep -q "holds xfs-fix live" "$W/upatch.log" &&
	sync_ok &&
	test "$(state_field last_seq)" = 2 &&
	test "$(loaded)" = "net-guard xfs-fix"
'

test_expect_success 'once the tree that holds the name deletes it, the merge copies the delete and the add' '
	test "$(entry_delete fleet-base xfs-fix)" = 200 &&
	test "$(reply tree_id) $(reply op) $(reply seq)" = "fleet-base delete 2" &&
	test "$(merged_at)" = "4 4 False" &&
	test "$(copies)" = "1:add:xfs-fix<fleet-base:1 2:add:net-guard<fleet-net:1 3:delete:xfs-fix<fleet-base:2 4:add:xfs-fix<fleet-net:2 fleet-base=2 fleet-net=2" &&
	on edge "wc -l </var/lib/shirudo/eventlog" >"$W/before" &&
	sync_ok &&
	test "$(state_field last_seq)" = 4 &&
	test "$(loaded)" = "net-guard xfs-fix" &&
	on edge "tail -n +$(($(cat "$W/before") + 1)) /var/lib/shirudo/eventlog" |
		python3 -c "
import json, sys
print(\" \".join(json.loads(line)[\"type\"] for line in sys.stdin))" >"$W/kinds" &&
	grep -qx "upatch_unload tree_op upatch_load tree_op" "$W/kinds" ||
		{ cat "$W/kinds" >&2; false; }
'

test_expect_success 'the merged tree put again merges nothing new' '
	held "$ALL" >"$W/all-4" &&
	test "$(upatch PUT /v1/publications/fleet-all \
		"{\"schema\":\"shirudo.upatch.publication/1\",\"merge_from\":[\"fleet-net\",\"fleet-base\"]}")" = 200 &&
	test "$(reply generation) $(reply head_seq)" = "4 4" &&
	test "$(held "$ALL")" = "$(cat "$W/all-4")" &&
	test "$(upatch PUT /v1/publications/fleet-all \
		"{\"schema\":\"shirudo.upatch.publication/1\",\"merge_from\":[\"fleet-base\"]}")" = 409 &&
	grep -qx "the publication merges other trees" "$W/reply"
'

test_expect_success 'the evidence after the merges verifies offline' '
	nonce=$(openssl rand -hex 16) &&
	on edge "$RUNTIME attest --nonce=$nonce" >"$W/evidence.json" &&
	"$S" attest verify --evidence="$W/evidence.json" --nonce="$nonce" \
		--ak-name="$AK" --allow-runtime-events >"$W/verify.out" ||
		{ cat "$W/verify.out" >&2; false; } &&
	grep -qx "verdict: ok" "$W/verify.out"
'

test_expect_success 'the backend finds the merged tree to hold what its sources published' '
	TREE_TENANT=acme &&
	for TREE in "$BASE" "$NET" "$ALL"; do
		tree_ingest || exit 1
	done &&
	test "$(ch "SELECT src_tree_id, cursor, src_head, copies, unknown, differs_at, conforms,
			behind_since IS NULL
		FROM shirudo.merge_conformance
		WHERE tenant = '\''acme'\'' AND tree_id = '\''fleet-all'\''
		ORDER BY src_tree_id FORMAT TSV" | tr "\t\n" " ;")" = \
		"fleet-base 2 2 2 0 0 1 1;fleet-net 2 2 2 0 0 1 1;" &&
	unit_ok edge shirudo-keepalive.service &&
	ch_wait "SELECT tenant, tree_id, last_seq FROM shirudo.keepalive_latest FINAL
		WHERE ak_name = '\''$AK'\'' FORMAT TSV" "$(printf "acme\tfleet-all\t4")" &&
	test "$(ch "SELECT count() FROM shirudo.rejected")" = 0 &&
	refresh node_status_mv &&
	ch "SELECT line FROM shirudo.node_status ARRAY JOIN log AS line
		WHERE ak_name = '\''$AK'\''" >"$W/log" &&
	grep -qx "5 head: pass, seq 4 of 4, generation 4" "$W/log" &&
	grep -qx "6 set: pass, 2 loaded" "$W/log" &&
	grep -qx "8 merge: pass, 2 sources" "$W/log" ||
		{ cat "$W/log" >&2; false; }
'

test_expect_success 'the backend holds each merge with who ran it' '
	test "$(ch "SELECT action FROM shirudo.upatch_changes
		WHERE tenant = '\''acme'\'' AND operator = '\''ci'\''
			AND tree_id = '\''fleet-all'\''
		ORDER BY at FORMAT TSV" | tr "\n" " ")" = \
"tree.create tree.create.done tree.merge tree.merge.done tree.merge tree.merge.done tree.merge tree.merge.done tree.merge tree.merge.failed tree.merge tree.merge.done tree.merge tree.merge.done " &&
	test "$(ch "SELECT JSONExtractUInt(value, '\''published'\'', '\''head_seq'\'')
		FROM shirudo.upatch_changes
		WHERE tenant = '\''acme'\'' AND tree_id = '\''fleet-all'\''
			AND action = '\''tree.merge.done'\''
		ORDER BY at FORMAT TSV" | tr "\n" " ")" = "0 1 2 4 4 "
'

test_expect_success 'a source is forgotten only after the tree that merges it' '
	test "$(upatch DELETE /v1/publications/fleet-base)" = 409 &&
	grep -qx "a merged tree takes its operations from it" "$W/reply" &&
	test "$(upatch DELETE /v1/publications/fleet-all)" = 409 &&
	grep -qx "in use" "$W/reply" &&
	test "$(trees DELETE "/v1/nodes/$AK")" = 200 &&
	test "$(trees DELETE /v1/groups/fleet)" = 200 &&
	for tree in fleet-all fleet-base fleet-net; do
		test "$(upatch DELETE "/v1/publications/$tree")" = 200 || exit 1
	done &&
	test "$(upatch GET /v1/publications)" = 200 &&
	test "$(reply publications)" = "[]" &&
	test "$(held "$ALL")" = "$(cat "$W/all-4")"
'

test_expect_success 'neither service logged a token, and only the merge of the one name failed' '
	for t in trees upatch; do
		! grep -qF "$(cat "$W/$t.token")" "$W/trees.log" "$W/upatch.log" ||
			exit 1
	done &&
	test "$(grep -c "the command failed" "$W/upatch.log")" = 1
'

test_done
