#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t9118 -- a upatch goes from the catalog of the upatch service through
# two trees the service publishes, as "Run the upatch service" of the
# backend pages has it. The upatch service and the tree service of
# tools/backend/servers run on the host, with the keys of a stand-in
# issuer, the upatch service with the operator key for its tenant, and the
# node activates config-assign, whose tree subscription names the tree
# service. The operator calls both services with `shirudo backend`, and
# curl makes only the calls the command refuses to send. Neither service
# takes a token made for the other. The operator builds a upatch, pushes
# it and puts it into the catalog with a call of the service's API, from
# the reference and the digest the push printed; put-shields puts a second
# one. The service creates a tree without operations and tells the tree
# service where it is; the node, enrolled into acme from its builder's
# records, asking with acme's token and bound to a group on that tree,
# joins it and loads nothing. The upatch added through the service is
# loaded at the node's next sync, and added again it publishes nothing. A
# second tree that accepts the first gets the upatch too; moved to it with
# the tree service, the node leaves the first tree, measured, and loads
# the upatch from the second, and unloads it once the service deletes it
# there. The node's evidence then verifies offline, the backend holds each
# change of the service with who made it and, with jobs/tree-ingest-all,
# loads both trees the service told the tree service of, a
# version a tree holds stays in the catalog, a tree appended to by hand
# takes no further change, and a tree forgotten and created again is the
# tree it was. Last the setup is taken apart in the order the services
# allow: the node out of its group, which is then assigned nothing, the
# group, and the records of both trees, which the registry keeps.
#
# end2end/host.sh runs it on the host before t9119, against a fresh edge node of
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
PIN=/run/shirudo/bpffs/upatches/xfs-fix
NAMESPACE=oci://$REGISTRY/upatches
OBSERVE=$NAMESPACE/trees/qa-observe
ENFORCE=$NAMESPACE/trees/qa-enforce
CLICKHOUSE_CLIENT="docker exec -i $STACK_NAME-backend-clickhouse clickhouse-client"
export CLICKHOUSE_CLIENT

[ -n "${END2END_BACKEND-}" ] && [ -n "${END2END_KEYS-}" ] ||
	test_skip_all "end2end/host.sh runs it before t9119, with a keepalive backend"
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
[ -x "${SHIRUDO_BACKEND-}" ] ||
	test_skip_all "no shirudo-backend: SHIRUDO_BACKEND names none"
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

# `shirudo backend` at the upatch service, and at the tree service, each
# under its own token, with the words that follow.
upatches() {
	backend_call "$UPATCH_PORT" upatch "$@"
}

trees() {
	backend_call "$ADMIN" trees "$@"
}

# The same at the upatch service as an operator of the tenant globex.
globex() {
	backend_call "$UPATCH_PORT" globex "$@"
}

test_expect_success 'the backend starts empty and the registry holds no tree' '
	ch "DROP DATABASE IF EXISTS shirudo SYNC" &&
	ch "DROP DATABASE IF EXISTS otel SYNC" &&
	stack_backend_schema "$BACKEND" &&
	test "$(ch "SELECT count() FROM shirudo.shield_catalog")" = 0 &&
	test "$(manifest_status upatches/trees/qa-observe/manifests/stable)" = 404
'

test_expect_success 'the node activates the config that names the tree service' '
	on edge "$RUNTIME image update /var/lib/shirudo/images/config-assign" &&
	on edge "cat /run/shirudo/config/etc/shirudo/bpm/upatch-tree.conf" \
		>"$W/subscription" &&
	grep -qx "endpoint = shirudo://10.0.2.2:$PORT" "$W/subscription" &&
	node_reach edge &&
	on edge "test ! -e $STATE/state.json"
'

test_expect_success 'each service takes the tokens made for it and no other' '
	service_issuer &&
	cat >"$W/trees-policy.json" <<-EOF &&
	{"limits": {"list_entries": 8},
	 "tokens": {"issuer": "end2end-issuer", "audience": "tree-server",
	            "keys_file": "$W/keys.json"}}
	EOF
	cat >"$W/upatch-policy.json" <<-EOF &&
	{"limits": {"list_upatches": 8, "list_publications": 8},
	 "tokens": {"issuer": "end2end-issuer", "audience": "upatch-server",
	            "keys_file": "$W/keys.json"},
	 "registry": "$REGISTRY",
	 "tenants": {"acme": {"namespace": "upatches", "keys_dir": "$KEYS"},
	             "globex": {"namespace": "globex", "keys_dir": "$KEYS"}}}
	EOF
	trees_start && upatch_start &&
	service_token trees tree-server && service_token upatch upatch-server &&
	test "$(service_call "$UPATCH_PORT" "" GET /v1/upatches)" = 401 &&
	test "$(backend_call "$UPATCH_PORT" trees upatch list)" = 401 &&
	test "$(backend_call "$ADMIN" upatch tree list)" = 401 &&
	test "$(upatches upatch list)" = 200 &&
	test "$(reply upatches)" = "[]" &&
	test "$(backend_call "$UPATCH_PORT" trees session)" = 401 &&
	test "$(upatches session)" = 200 &&
	test "$(reply tenant) $(reply audience)" = "acme upatch-server" &&
	test "$(backend_call "$UPATCH_PORT" "" health)" = 200 &&
	grep -qx ok "$W/reply" &&
	test "$(upatches publication list)" = 200 &&
	test "$(reply publications)" = "[]"
'

test_expect_success 'the operator builds a upatch and pushes it to the registry' '
	mkdir -p "$W/pkg" &&
	cp -R "$FIX/xfs-fix" "$W/pkg/xfs-fix" &&
	ln -s "$REPO/vendor" "$W/pkg/xfs-fix/vendor" &&
	ln -s "$REPO/bpf" "$W/pkg/xfs-fix/bpf" &&
	(cd "$W/pkg" && "$S" bpm build xfs-fix --version 1.0.0 \
		--keys-dir "$KEYS") >&2 &&
	"$S" bpm push "$W/pkg/xfs-fix-1.0.0.bee" "$NAMESPACE/xfs-fix" \
		--keys-dir "$KEYS" --new-index >"$W/pushed" &&
	read -r reference digest <"$W/pushed" &&
	test "$reference" = "$NAMESPACE/xfs-fix:1.0.0" &&
	test "$(manifest_status upatches/xfs-fix/manifests/1.0.0)" = 200
'

# What an operator sends for a upatch: where the push put the package,
# the digest the push printed, and what the catalog is to say of it.
test_expect_success 'the upatch goes into the catalog with a call of the API' '
	read -r reference digest <"$W/pushed" &&
	set -- --reference "$reference" --manifest-digest "$digest" \
		--fixes EXAMPLE-0101 --description "Bounds the extent count" \
		--selector "{\"labels\": {\"role\": [\"edge\"]}}" &&
	test "$(upatches upatch put xfs-fix "$@")" = 200 &&
	test "$(reply id) $(reply package) $(reply version)" = "xfs-fix xfs-fix 1.0.0" &&
	test "$(upatches upatch get xfs-fix)" = 200 &&
	test "$(reply reference)" = "$reference" &&
	test "$(reply manifest_digest)" = "$digest" &&
	test "$(reply fixes)" = "[\"EXAMPLE-0101\"]" &&
	test "$(reply selector)" = "{\"labels\":{\"role\":[\"edge\"]}}" &&
	test "$(reply description)" = "Bounds the extent count" &&
	test "$(upatches upatch get xfs-fix --version 1.0.0)" = 200 &&
	test "$(upatches upatch get xfs-fix --version 1.0.1)" = 404 &&
	test "$(upatches upatch put xfs-fix "$@")" = 200 &&
	test "$(upatches upatch put xfs-fix --manifest-digest "$digest" \
		--reference "oci://$REGISTRY/other/xfs-fix:1.0.0")" = 403 &&
	grep -qx "outside the tenant'"'"'s namespace" "$W/reply" &&
	test "$(service_call "$UPATCH_PORT" upatch PUT /v1/upatches/xfs-fix \
		"{\"schema\":\"shirudo.upatch.record/1\",\"reference\":\"$reference\"}")" = 400
'

test_expect_success 'put-shields puts a second upatch into the catalog' '
	cp -R "$FIX/net-guard" "$W/pkg/net-guard" &&
	ln -s "$REPO/vendor" "$W/pkg/net-guard/vendor" &&
	SHIRUDO="$S" UPATCH_TOKEN_FILE="$W/upatch.token" \
		UPATCH_CA_FILE="$FIXTURES/enroll-ca.pem" \
		"$REPO/tools/put-shields" --version 1.0.0 --keys-dir "$KEYS" \
		--service "https://127.0.0.1:$UPATCH_PORT" \
		"$NAMESPACE" "$W/pkg/net-guard/Beefile" >"$W/put.out" 2>"$W/put.err" ||
		{ cat "$W/put.err" >&2; false; } &&
	grep -qx "put-shields: put net-guard in the catalog of https://127.0.0.1:$UPATCH_PORT" \
		"$W/put.err" &&
	test "$(upatches upatch get net-guard)" = 200 &&
	test "$(reply reference)" = "$NAMESPACE/net-guard:1.0.0" &&
	test "$(upatches upatch list)" = 200 &&
	python3 -c "
import json, sys
upatches = [(u[\"id\"], u[\"version\"]) for u in json.load(open(sys.argv[1]))[\"upatches\"]]
assert upatches == [(\"net-guard\", \"1.0.0\"), (\"xfs-fix\", \"1.0.0\")], upatches" "$W/reply"
'

test_expect_success 'the service creates a tree without operations and records where it is' '
	test "$(upatches publication put qa-observe)" = 200 &&
	test "$(reply endpoint)" = "$OBSERVE" &&
	test "$(reply generation) $(reply head_seq) $(reply upatches)" = "1 0 []" &&
	held "$OBSERVE" >"$W/observe-1" &&
	test "$(reply manifest_digest)" = "$(cat "$W/observe-1")" &&
	test "$(trees tree get qa-observe)" = 200 &&
	test "$(reply endpoint) $(reply reference)" = "$OBSERVE stable"
'

test_expect_success 'bound to a group on the empty tree, the node joins it and loads nothing' '
	node_tenant_token trees &&
	"$BACKEND/jobs/enroll-put" "$NODES_DIR/node-edge/enroll.json" >&2 &&
	test "$(trees group put qa --tree qa-observe)" = 200 &&
	test "$(trees node put "$AK" --group qa)" = 200 &&
	sync_ok &&
	test "$(state_field tree_id)" = qa-observe &&
	test "$(state_field generation) $(state_field last_seq)" = "1 0" &&
	test -z "$(loaded)" &&
	on edge "test ! -e $PIN"
'

test_expect_success 'the upatch the service adds is loaded at the next sync' '
	test "$(upatches publication add qa-observe xfs-fix)" = 200 &&
	test "$(reply op) $(reply seq) $(reply generation) $(reply version)" = \
		"add 1 2 1.0.0" &&
	held "$OBSERVE" >"$W/observe-2" &&
	test "$(reply manifest_digest)" = "$(cat "$W/observe-2")" &&
	! cmp -s "$W/observe-1" "$W/observe-2" &&
	sync_ok &&
	test "$(state_field last_seq)" = 1 &&
	test "$(loaded)" = xfs-fix &&
	on edge "test -d $PIN"
'

test_expect_success 'the upatch added again, and the tree created again, publish nothing' '
	test "$(upatches publication add qa-observe xfs-fix --version 1.0.0)" = 200 &&
	test "$(reply op) $(reply seq) $(reply generation)" = "add 1 2" &&
	test "$(upatches publication put qa-observe)" = 200 &&
	test "$(reply generation) $(reply head_seq)" = "2 1" &&
	test "$(held "$OBSERVE")" = "$(cat "$W/observe-2")" &&
	test "$(upatches publication put qa-observe --accept-from qa-enforce)" = 409
'

test_expect_success 'another tenant reads and changes nothing of the catalog and the tree' '
	service_token globex upatch-server globex &&
	service_token globex-trees tree-server globex &&
	read -r reference digest <"$W/pushed" &&
	test "$(globex session)" = 200 &&
	test "$(reply tenant)" = globex &&
	test "$(globex upatch list)" = 200 &&
	test "$(reply upatches)" = "[]" &&
	test "$(globex upatch get xfs-fix)" = 404 &&
	test "$(globex upatch delete xfs-fix --version 1.0.0)" = 404 &&
	test "$(globex upatch put xfs-fix --reference "$reference" \
		--manifest-digest "$digest")" = 403 &&
	grep -qx "outside the tenant'"'"'s namespace" "$W/reply" &&
	test "$(globex publication list)" = 200 &&
	test "$(reply publications)" = "[]" &&
	test "$(globex publication get qa-observe)" = 404 &&
	test "$(globex publication add qa-observe xfs-fix)" = 404 &&
	test "$(globex publication remove qa-observe xfs-fix)" = 404 &&
	test "$(globex publication delete qa-observe)" = 404 &&
	test "$(backend_call "$ADMIN" globex-trees tree get qa-observe)" = 404 &&
	test "$(upatches upatch list)" = 200 &&
	python3 -c "
import json, sys
upatches = [(u[\"id\"], u[\"version\"]) for u in json.load(open(sys.argv[1]))[\"upatches\"]]
assert upatches == [(\"net-guard\", \"1.0.0\"), (\"xfs-fix\", \"1.0.0\")], upatches" "$W/reply" &&
	test "$(upatches publication get qa-observe)" = 200 &&
	test "$(reply generation) $(reply head_seq)" = "2 1" &&
	test "$(held "$OBSERVE")" = "$(cat "$W/observe-2")" &&
	sync_ok &&
	test "$(state_field tree_id) $(state_field last_seq)" = "qa-observe 1" &&
	test "$(loaded)" = xfs-fix
'

test_expect_success 'a tree of the same name is another tenant'"'"'s own, in its namespace' '
	test "$(globex publication put qa-observe)" = 200 &&
	test "$(reply endpoint)" = "oci://$REGISTRY/globex/trees/qa-observe" &&
	test "$(reply generation) $(reply head_seq) $(reply upatches)" = "1 0 []" &&
	test "$(globex publication add qa-observe xfs-fix)" = 404 &&
	test "$(backend_call "$ADMIN" globex-trees tree get qa-observe)" = 200 &&
	test "$(reply endpoint)" = "oci://$REGISTRY/globex/trees/qa-observe" &&
	test "$(trees tree get qa-observe)" = 200 &&
	test "$(reply endpoint)" = "$OBSERVE" &&
	test "$(held "$OBSERVE")" = "$(cat "$W/observe-2")" &&
	test "$(globex publication delete qa-observe)" = 200 &&
	test "$(globex publication list)" = 200 &&
	test "$(reply publications)" = "[]" &&
	test "$(upatches publication get qa-observe)" = 200 &&
	test "$(reply generation) $(reply head_seq)" = "2 1"
'

test_expect_success 'a tenant the policy does not name has a session and nothing else' '
	service_token initech upatch-server initech &&
	test "$(backend_call "$UPATCH_PORT" initech session)" = 200 &&
	test "$(reply tenant)" = initech &&
	test "$(backend_call "$UPATCH_PORT" initech upatch list)" = 404 &&
	test "$(backend_call "$UPATCH_PORT" initech upatch get xfs-fix)" = 404 &&
	test "$(backend_call "$UPATCH_PORT" initech publication list)" = 404 &&
	test "$(backend_call "$UPATCH_PORT" initech publication put qa-observe)" = 404 &&
	grep -q "refused: the policy does not name the tenant" "$W/upatch.log"
'

test_expect_success 'a second tree accepts the first and carries the upatch' '
	test "$(upatches publication put qa-enforce --accept-from qa-observe)" = 200 &&
	test "$(reply endpoint) $(reply accepts)" = "$ENFORCE [\"qa-observe\"]" &&
	test "$(upatches publication add qa-enforce xfs-fix)" = 200 &&
	test "$(reply seq) $(reply generation)" = "1 2" &&
	test "$(upatches publication list)" = 200 &&
	python3 -c "
import json, sys
trees = [t[\"tree_id\"] for t in json.load(open(sys.argv[1]))[\"publications\"]]
assert trees == [\"qa-enforce\", \"qa-observe\"], trees" "$W/reply"
'

test_expect_success 'moved to the second tree, the node leaves the first and loads from the second' '
	test "$(trees group put qa --tree qa-enforce)" = 200 &&
	on edge "wc -l </var/lib/shirudo/eventlog" >"$W/before" &&
	sync_ok &&
	test "$(state_field tree_id)" = qa-enforce &&
	test "$(state_field last_seq)" = 1 &&
	test "$(loaded)" = xfs-fix &&
	on edge "tail -n +$(($(cat "$W/before") + 1)) /var/lib/shirudo/eventlog" |
		python3 -c "
import json, sys
kinds = []
for line in sys.stdin:
    r = json.loads(line)
    kinds.append(r[\"type\"] + \":\" + r.get(\"reason\", r.get(\"leave\", {}).get(\"tree_id\", \"\")))
print(\" \".join(kinds))" >"$W/kinds" &&
	grep -qx "upatch_unload:tree_leave tree_leave:qa-observe upatch_load: tree_op:" \
		"$W/kinds" ||
		{ cat "$W/kinds" >&2; false; }
'

test_expect_success 'the upatch the service deletes is unloaded at the next sync' '
	test "$(upatches publication remove qa-enforce xfs-fix)" = 200 &&
	test "$(reply op) $(reply seq) $(reply generation) $(reply version)" = \
		"delete 2 3 1.0.0" &&
	test "$(upatches publication remove qa-enforce xfs-fix)" = 404 &&
	sync_ok &&
	test "$(state_field last_seq)" = 2 &&
	test -z "$(loaded)" &&
	on edge "test ! -e $PIN" &&
	test "$(upatches publication get qa-enforce)" = 200 &&
	test "$(reply generation) $(reply head_seq) $(reply upatches)" = "3 2 []"
'

test_expect_success 'the evidence after the rollout verifies offline' '
	nonce=$(openssl rand -hex 16) &&
	on edge "$RUNTIME attest --nonce=$nonce" >"$W/evidence.json" &&
	"$S" attest verify --evidence="$W/evidence.json" --nonce="$nonce" \
		--ak-name="$AK" --allow-runtime-events >"$W/verify.out" ||
		{ cat "$W/verify.out" >&2; false; } &&
	grep -qx "verdict: ok" "$W/verify.out" &&
	grep -q "tree qa-observe at seq 1" "$W/verify.out"
'

test_expect_success 'the backend holds each change with who made it, and loads the trees the tree service knows' '
	test "$(ch "SELECT action, tree_id, upatch FROM shirudo.upatch_changes
		WHERE tenant = '\''acme'\'' AND operator = '\''ci'\''
		ORDER BY tree_id, at FORMAT TSV" | tr "\t\n" " ;")" = \
"catalog.put  xfs-fix;catalog.put  net-guard;tree.create qa-enforce ;tree.create.done qa-enforce ;upatch.add qa-enforce xfs-fix;upatch.add.done qa-enforce xfs-fix;upatch.delete qa-enforce xfs-fix;upatch.delete.done qa-enforce xfs-fix;tree.create qa-observe ;tree.create.done qa-observe ;upatch.add qa-observe xfs-fix;upatch.add.done qa-observe xfs-fix;" &&
	test "$(ch "SELECT tree_id, endpoint, put_by FROM shirudo.trees FINAL
		WHERE tenant = '\''acme'\'' AND removed = 0 ORDER BY tree_id FORMAT TSV" |
		tr "\t\n" " ;")" = "qa-enforce $ENFORCE ci;qa-observe $OBSERVE ci;" &&
	mkdir -p "$W/certs/acme" &&
	cp "$KEYS/cert.der" "$W/certs/acme/cert.der" &&
	"$BACKEND/jobs/tree-ingest-all" --shirudo "$S" --certs "$W/certs" \
		>"$W/ingest-all.out" &&
	test "$(tail -n 1 "$W/ingest-all.out")" = "tree-ingest-all: trees: 2, failed: 0" &&
	test "$(ch "SELECT tree_id, seq, op, id FROM shirudo.tree_ops FINAL
		WHERE tenant = '\''acme'\'' ORDER BY tree_id, seq FORMAT TSV" |
		tr "\t\n" " ;")" = \
"qa-enforce 1 add xfs-fix;qa-enforce 2 delete xfs-fix;qa-observe 1 add xfs-fix;"
'

test_expect_success 'a version a tree holds stays in the catalog' '
	test "$(upatches upatch delete xfs-fix --version 1.0.0)" = 409 &&
	grep -qx "in a tree" "$W/reply" &&
	test "$(upatches upatch get xfs-fix)" = 200
'

test_expect_success 'a tree appended to by hand takes no further change' '
	held "$ENFORCE" >"$W/enforce-3" &&
	read -r reference digest <"$W/pushed" &&
	"$S" bpm tree append "$reference" --package-digest "$digest" \
		"$ENFORCE" --keys-dir "$KEYS" --tree-id qa-enforce >&2 &&
	held "$ENFORCE" >"$W/enforce-4" &&
	! cmp -s "$W/enforce-3" "$W/enforce-4" &&
	test "$(upatches publication add qa-enforce xfs-fix)" = 409 &&
	grep -qx "the tree was changed outside the service" "$W/reply" &&
	test "$(held "$ENFORCE")" = "$(cat "$W/enforce-4")" &&
	test "$(upatches publication get qa-enforce)" = 200 &&
	test "$(reply manifest_digest)" = "$(cat "$W/enforce-3")"
'

test_expect_success 'a tree forgotten and created again is the tree it was' '
	test "$(upatches publication delete qa-enforce)" = 409 &&
	grep -qx "in use" "$W/reply" &&
	test "$(upatches publication delete qa-observe)" = 200 &&
	test "$(trees tree get qa-observe)" = 404 &&
	test "$(upatches publication get qa-observe)" = 404 &&
	test "$(upatches publication put qa-observe)" = 200 &&
	test "$(reply generation) $(reply head_seq)" = "2 1" &&
	test "$(held "$OBSERVE")" = "$(cat "$W/observe-2")" &&
	test "$(trees tree get qa-observe)" = 200
'

test_expect_success 'a group with a node in it stays, and the node taken out of it is assigned nothing' '
	test "$(trees group delete qa)" = 409 &&
	test "$(trees node delete "$AK")" = 200 &&
	test "$(trees node get "$AK")" = 200 &&
	test "$(reply group)" = null &&
	sync_ok &&
	grep -q "the tree service assigns this node no tree" "$W/sync.log" &&
	test "$(state_field tree_id)" = qa-enforce &&
	test "$(state_field last_seq)" = 2 &&
	test -z "$(loaded)"
'

test_expect_success 'the group goes once no node is in it' '
	test "$(trees group delete qa)" = 200 &&
	test "$(trees group get qa)" = 404 &&
	test "$(trees group list)" = 200 &&
	test "$(reply groups)" = "[]"
'

test_expect_success 'with no group on them, the trees are forgotten and the registry keeps them' '
	test "$(upatches publication delete qa-enforce)" = 200 &&
	test "$(reply tree_id) $(reply endpoint)" = "qa-enforce $ENFORCE" &&
	test "$(upatches publication delete qa-observe)" = 200 &&
	test "$(upatches publication delete qa-observe)" = 404 &&
	test "$(upatches publication list)" = 200 &&
	test "$(reply publications)" = "[]" &&
	test "$(trees tree list)" = 200 &&
	test "$(reply trees)" = "[]" &&
	test "$(held "$ENFORCE")" = "$(cat "$W/enforce-4")" &&
	test "$(held "$OBSERVE")" = "$(cat "$W/observe-2")" &&
	test "$(ch "SELECT action FROM shirudo.tree_changes
		WHERE tenant = '\''acme'\'' AND operator = '\''ci'\''
		ORDER BY at FORMAT TSV" | tr "\n" " ")" = \
"tree.put tenant-token.put group.put node.put tree.put group.put tree.delete tree.put node.delete group.delete tree.delete tree.delete " &&
	test "$(ch "SELECT count() FROM shirudo.trees FINAL
		WHERE tenant = '\''acme'\'' AND removed = 0")" = 0
'

# The policies cut a list at 8 entries. 15 names for the one package come
# beside what the catalog holds.
test_expect_success 'a catalog longer than one answer comes in several, and each upatch is read and deleted' '
	backend_pages upatches "" upatches upatch >/dev/null &&
	cp "$W/list" "$W/catalog" &&
	had=$(wc -l <"$W/catalog") &&
	test "$had" -ge 2 && test "$had" -le 8 &&
	read -r reference digest <"$W/pushed" &&
	seq -f "list-%02g" 0 14 >"$W/names" &&
	while read -r name; do
		test "$(upatches upatch put "$name" --reference "$reference" \
			--manifest-digest "$digest")" = 200 ||
			exit 1
	done <"$W/names" &&
	test "$(backend_pages upatches "" upatches upatch)" = "8 8 $((had - 1)) " &&
	test "$(upatches upatch list --limit 3)" = 200 &&
	test "$(reply_keys upatches id)" = "$(sed -n 1,3p "$W/list" |
		python3 -c "
import json, sys
print(*(json.loads(line)[\"id\"] for line in sys.stdin))")" &&
	next=$(reply next) &&
	test "$(upatches upatch list --after "$next" --limit 500)" = 200 &&
	test "$(reply_keys upatches id | wc -w)" = 8 &&
	test "$(service_call "$UPATCH_PORT" upatch GET "/v1/upatches?limit=0")" = 400 &&
	{ cat "$W/names"; list_keys "$W/catalog" id; } | sort >"$W/expect" &&
	list_keys "$W/list" id >"$W/got" &&
	cmp "$W/expect" "$W/got" &&
	i=0 &&
	while read -r name; do
		test "$(upatches upatch get "$name")" = 200 &&
		grep -qF "\"id\":\"$name\"" "$W/reply" &&
		grep -qF "\"manifest_digest\":\"$digest\"" "$W/reply" &&
		test "$(upatches upatch get "$name" --version 1.0.0)" = 200 &&
		test "$(upatches upatch get "$name" --version 1.0.1)" = 404 &&
		if [ $((i % 2)) = 0 ]; then
			test "$(upatches upatch delete "$name")" = 200
		else
			test "$(upatches upatch delete "$name" --version 1.0.0)" = 200
		fi &&
		grep -qF "\"id\":\"$name\"" "$W/reply" &&
		test "$(upatches upatch get "$name")" = 404 &&
		test "$(upatches upatch delete "$name")" = 404 || exit 1
		i=$((i + 1))
	done <"$W/names" &&
	test "$(backend_pages upatches "" upatches upatch)" = "$had " &&
	cmp "$W/catalog" "$W/list"
'

# Each create signs and publishes a first generation.
test_expect_success 'a list of 17 trees comes in three answers from both services, and each is read and forgotten' '
	seq -f "list-%02g" 0 16 >"$W/names" &&
	while read -r name; do
		test "$(upatches publication put "$name")" = 200 ||
			exit 1
	done <"$W/names" &&
	test "$(backend_pages publications "" upatches publication)" = "8 8 1 " &&
	list_keys "$W/list" tree_id >"$W/got" &&
	cmp "$W/names" "$W/got" &&
	test "$(list_keys "$W/list" endpoint | sed -n 9p)" = \
		"oci://$REGISTRY/upatches/trees/list-08" &&
	test "$(upatches publication list --limit 3)" = 200 &&
	test "$(reply_keys publications tree_id) $(reply next)" = \
		"list-00 list-01 list-02 list-02" &&
	test "$(upatches publication list --after list-02 --limit 500)" = 200 &&
	test "$(reply_keys publications tree_id | wc -w) $(reply next)" = \
		"8 list-10" &&
	test "$(service_call "$UPATCH_PORT" upatch GET "/v1/publications?limit=0")" = 400 &&
	test "$(backend_pages trees "" trees tree)" = "8 8 1 " &&
	list_keys "$W/list" tree_id >"$W/got" &&
	cmp "$W/names" "$W/got" &&
	test "$(manifest_status upatches/trees/list-16/manifests/stable)" = 200 &&
	while read -r name; do
		test "$(upatches publication get "$name")" = 200 &&
		grep -qF "\"tree_id\":\"$name\"" "$W/reply" &&
		test "$(upatches publication delete "$name")" = 200 &&
		test "$(upatches publication get "$name")" = 404 || exit 1
	done <"$W/names" &&
	test "$(backend_pages publications "" upatches publication)" = "0 " &&
	test "$(backend_pages trees "" trees tree)" = "0 "
'

test_expect_success 'neither service logged a token, and no command of the service failed' '
	for t in trees upatch globex globex-trees initech; do
		! grep -qF "$(cat "$W/$t.token")" "$W/trees.log" "$W/upatch.log" ||
			exit 1
	done &&
	grep -q "changed" "$W/upatch.log" &&
	! grep -q "the command failed" "$W/upatch.log"
'

test_done
