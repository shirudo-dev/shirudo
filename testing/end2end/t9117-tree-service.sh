#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t9117 -- a tree service assigns a node its upatch tree, as "Run the tree
# service" of the backend pages has it. The tree service of
# tools/backend/enroll-server runs on the host, with the keys of a
# stand-in issuer, and the node activates config-assign, whose tree
# subscription names the service and its authority. The operator calls
# the service with `shirudo backend`, and curl makes only the calls the
# command refuses to send. The operator API
# takes no call without a token of that issuer; a node the service knows
# nothing of syncs nothing; no tenant binds a key that has not enrolled,
# and once enroll-put has enrolled it into acme from its builder's
# records, bound to a group there and asking with a token of acme, which
# `shirudo backend tenant token` had the service make and the test put
# into the node's config, it joins the group's tree; another tenant can
# neither read nor take its binding. Told to follow a
# second tree, the node stays while that tree's publication does not
# accept the first, and once the operator has signed that it does, the
# node leaves the first tree, measured, and joins the second. The backend
# then holds the assignment beside the tree the node reports, and each
# change with who made it. The group the node left is deleted; the one it
# is in is not, until the node is taken out of it, and a node that no
# group holds is assigned nothing and keeps what its tree loaded. A tree
# is deleted once no group is on it, and a list longer than one answer is
# cut and goes on. Last the operator merges the two trees into a third:
# the merge is refused while both hold the upatch, copies both in order
# once the first has deleted it, and the node, bound to a group on the
# merged tree, leaves its tree for it. With the service down the node
# keeps what it has loaded. A second tenant token the service makes for
# acme gets the node its assignment as one the policy names, which
# tenants-put loads, another tenant neither reads nor retires it, and
# once retired it gets none.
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
TREES=${END2END_TREE_SERVER-}
TOKEN=${TREES%/*}/tree-server-token
FIXTURES=${TEST_VM_HOST_BUNDLE-}/verity
PORT=15447
ADMIN=15448
CLICKHOUSE_URL=http://${BACKEND_CLICKHOUSE:-127.0.0.1:18125}
STATE=/var/lib/shirudo/bpm/upatch-tree
CHECKS=$PWD/end2end/pipeline_checks.py
UNIT=shirudo-bpm-tree-sync.service
PIN=/run/shirudo/bpffs/upatches/xfs-fix
TREE_A=oci://$REGISTRY/shirudo/fleet-a
TREE_B=oci://$REGISTRY/shirudo/fleet-b
TREE_ALL=oci://$REGISTRY/shirudo/fleet-all
CLICKHOUSE_CLIENT="docker exec -i $STACK_NAME-backend-clickhouse clickhouse-client"
export CLICKHOUSE_CLIENT

[ -n "${END2END_BACKEND-}" ] && [ -n "${END2END_KEYS-}" ] ||
	test_skip_all "end2end/host.sh runs it after t9116, with a keepalive backend"
BACKEND=$END2END_BACKEND
KEYS=$END2END_KEYS
[ -n "$TREES" ] && [ -x "$TREES" ] && [ -x "$TOKEN" ] ||
	test_skip_all "no tree service: END2END_TREE_SERVER names none"
[ -s "$FIXTURES/enroll-server.pem" ] && [ -s "$FIXTURES/enroll-server.key" ] ||
	test_skip_all "the bundle holds no TLS identity for the tree service"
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
	service_stop "$W/trees.pid"
	rm -rf "$W"
}
trap cleanup EXIT

# A token of the tree service for the tenant $2, as service_token
# makes it, and a call of the operator API under the token $1.
token() {
	service_token "$1" tree-server "$2" "${3-}" "${4-}"
}

# `shirudo backend` at the operator API under the token $1, with the
# words that follow, and a call the command does not make, as
# service_call takes it.
api() {
	backend_token=$1 &&
	shift &&
	backend_call "$ADMIN" "$backend_token" "$@"
}

raw() {
	service_call "$ADMIN" "$@"
}

# `shirudo backend` with the session file $W/$1-session.json and the
# words that follow.
with_session() {
	session_name=$1 &&
	shift &&
	SHIRUDO_BACKEND_SESSION="$W/$session_name-session.json" \
		"$S" backend "$@"
}

# Log in to the tree service into the session file of $1, with the key
# $2, as the operator eve of the tenant $3 and with the options that
# follow, which name the issuer and the audience.
login_as() {
	login_name=$1 login_key=$2 login_tenant=$3 &&
	shift 3 &&
	with_session "$login_name" login --key "$login_key" \
		--tenant "$login_tenant" --operator eve \
		--tree "https://127.0.0.1:$ADMIN" \
		--ca "$FIXTURES/enroll-ca.pem" "$@"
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

# Write the walk of tree $1, published at $2, to $W/walk-$1, and print the
# number of its operations once each carries the digest of its canonical
# form.
tree_walk() {
	"$S" bpm tree show "$2" --cert "$KEYS/cert.der" --walk >"$W/walk-$1" &&
	python3 "$CHECKS" published "$W/walk-$1"
}

# Check that the node holds tree $1, published at $2, up to seq $3: the
# manifest it read is the registry's, it applied every operation, and its
# roots are the folds of the published digests.
node_holds() {
	test "$(tree_walk "$1" "$2")" -ge "$3" &&
	node_view edge &&
	test "$(view edge last_seq) $(view edge head_seq)" = "$3 $3" &&
	python3 "$CHECKS" expect "$W/view-edge" "$W/walk-$1" role=edge \
		>/dev/null &&
	test "$(state_field manifest_digest)" = "$(held "$2")"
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
	service_issuer &&
	openssl genpkey -algorithm ed25519 -out "$W/other.pem" 2>/dev/null &&
	cat >"$W/trees-policy.json" <<-EOF &&
	{"limits": {"per_ip_burst": 1000, "per_ip_per_minute": 1000,
	            "list_entries": 8},
	 "assignment_ttl_s": 30,
	 "tokens": {"issuer": "end2end-issuer", "audience": "tree-server",
	            "keys_file": "$W/keys.json", "max_lifetime_s": 3600,
	            "leeway_s": 60}}
	EOF
	trees_start &&
	token acme acme && token other other &&
	token forged acme "$W/other.pem" &&
	token foreign acme "" another-issuer &&
	test "$(raw "" GET /v1/trees)" = 401 &&
	test "$(api forged tree list)" = 401 &&
	test "$(api foreign tree list)" = 401 &&
	test "$(api acme tree list)" = 200 &&
	grep -q "\"trees\":\[\]" "$W/reply" &&
	test "$(api forged session)" = 401 &&
	test "$(api other session)" = 200 &&
	test "$(reply tenant) $(reply operator) $(reply audience)" = \
		"other ci tree-server" &&
	for port in "$PORT" "$ADMIN"; do
		test "$(backend_call "$port" "" health)" = 200 &&
		grep -qx ok "$W/reply" || exit 1
	done
'

test_expect_success 'an operator logs in and works from the session' '
	backend_login tree &&
	grep -q "^Tenant:  *acme$" "$W/login.out" &&
	test "$(api session tree list)" = 200 &&
	grep -q "\"trees\":\[\]" "$W/reply" &&
	test "$(api session session --service tree)" = 200 &&
	test "$(reply tenant) $(reply operator) $(reply audience)" = \
		"acme ci tree-server" &&
	test "$(api session upatch list)" = exit-1 &&
	grep -q "the session has no upatch service" "$W/refusal" &&
	backend_session status | grep -q "^  tree  .*https://127.0.0.1:$ADMIN$" &&
	session_token tree >"$W/session.token" &&
	backend_session logout &&
	test ! -e "$W/backend-session.json" &&
	test "$(api session tree list)" = exit-2
'

test_expect_success 'a node the service knows nothing of syncs nothing' '
	sync_ok &&
	grep -q "the tree service assigns this node no tree" "$W/sync.log" &&
	on edge "test ! -e $STATE/state.json && test ! -e $PIN"
'

test_expect_success 'a key that has not enrolled is no tenant'"'"'s to bind' '
	test "$(api acme tree put fleet-a --endpoint "$TREE_A" --reference stable)" = 200 &&
	test "$(api acme group put prod --tree fleet-a)" = 200 &&
	test "$(api acme node put "$AK" --group prod)" = 404 &&
	grep -q "refused: the key did not enroll into the tenant" "$W/trees.log"
'

test_expect_success 'enrolled into acme and bound to a group, the node joins the group'"'"'s tree' '
	node_tenant_token acme &&
	test "$(api acme node get "$AK")" = 404 &&
	"$BACKEND/jobs/enroll-put" "$NODES_DIR/node-edge/enroll.json" >&2 &&
	test "$(ch "SELECT tenant FROM shirudo.enrollments FINAL
		WHERE ak_name = '"'"'$AK'"'"'")" = acme &&
	test "$(api acme node get "$AK")" = 200 &&
	test "$(reply group)" = null &&
	ENROLLED=$(ch "SELECT node_id, source FROM shirudo.enrollments FINAL
		WHERE ak_name = '"'"'$AK'"'"' FORMAT TSV") &&
	grep -qF "\"enrollment\":{\"node_id\":\"${ENROLLED%%	*}\",\"source\":\"${ENROLLED#*	}\"}" \
		"$W/reply" &&
	test "$(api acme node put "$AK" --group prod)" = 200 &&
	sync_ok &&
	test "$(state_field tree_id)" = fleet-a &&
	test "$(state_field last_seq)" = 1 &&
	test "$(loaded_payload)" = "$(cat "$W/payload-1.0.0")" &&
	node_holds fleet-a "$TREE_A" 1
'

test_expect_success 'another tenant neither reads nor takes the node' '
	test "$(api other node get "$AK")" = 404 &&
	test "$(api other tree get fleet-a)" = 404 &&
	test "$(api other tree put fleet-x --endpoint "$TREE_B" --reference stable)" = 200 &&
	test "$(api other group put theirs --tree fleet-x)" = 200 &&
	test "$(api other node put "$AK" --group theirs)" = 404 &&
	sync_ok &&
	test "$(state_field tree_id)" = fleet-a
'

test_expect_success 'the node list names the node for its tenant alone' '
	test "$(api acme node list)" = 200 &&
	test "$(reply schema)" = shirudo.tree.nodes/1 &&
	test "$(reply nodes)" = "[{\"ak_name\":\"$AK\",\"group\":\"prod\"}]" &&
	test "$(api other node list)" = 200 &&
	test "$(reply nodes)" = "[]" &&
	test "$(api acme group list)" = 200 &&
	test "$(reply groups)" = "[{\"group\":\"prod\",\"tree_id\":\"fleet-a\"}]"
'

# What the tree service answers a node with the key $AK and the tenant
# token of the file $1: the tree_id it is assigned, or nothing.
assigned() {
	curl -s --cacert "$FIXTURES/enroll-ca.pem" --tlsv1.3 \
		--curves X25519MLKEM768 -X POST \
		-d "{\"schema\": \"shirudo.tree.query/1\", \"ak_name\": \"$AK\",
			\"tenant_token\": \"$(cat "$1")\"}" \
		"https://127.0.0.1:$PORT/v1/tree" >"$W/assignment" &&
		python3 -c '
import json, sys
print(json.load(open(sys.argv[1])).get("tree_id") or "")' "$W/assignment"
}

# The SHA-256 of the tenant token in the file $1.
token_digest() {
	tr -d "\n" <"$1" | sha256sum | cut -d" " -f1
}

test_expect_success 'a second token the service makes, and one the policy names, speak for acme'"'"'s node' '
	NODE=$(token_digest "$W/tenant-token") &&
	printf '\''{"tenants": {"acme": {"tokens": ["%s"]}}}\n'\'' \
		"$(cat "$FIXTURES/tenant-token.sha256")" |
		"$BACKEND/jobs/tenants-put" - >&2 &&
	test "$(assigned "$FIXTURES/tenant-token")" = fleet-a &&
	test "$(api acme tenant token --output "$W/minted")" = 200 &&
	test "$(stat -c %a "$W/minted")" = 600 &&
	MINTED=$(token_digest "$W/minted") &&
	grep -q "^Token digest:  *$MINTED$" "$W/reply" &&
	! grep -qF "$(cat "$W/minted")" "$W/reply" &&
	test "$(ch "SELECT tenant, source, removed FROM shirudo.tenant_tokens FINAL
		WHERE token_sha256 = '"'"'$MINTED'"'"' FORMAT TSV")" = "acme	operator	0" &&
	test "$(assigned "$W/minted")" = fleet-a &&
	test "$(api acme tenant list)" = 200 &&
	test "$(reply schema)" = shirudo.tree.tenant-tokens/1 &&
	python3 -c '"'"'
import json, sys
tokens = {t["token_sha256"]: t["source"] for t in json.load(open(sys.argv[1]))["tokens"]}
assert tokens == {sys.argv[2]: "operator", sys.argv[3]: "policy",
                  sys.argv[4]: "operator"}, tokens'"'"' \
		"$W/reply" "$MINTED" "$(cat "$FIXTURES/tenant-token.sha256")" \
		"$NODE" &&
	test "$(api acme tenant token --output "$W/minted")" = exit-1 &&
	grep -q "is there already" "$W/refusal"
'

test_expect_success 'another tenant neither reads nor retires it, and makes its own' '
	MINTED=$(token_digest "$W/minted") &&
	test "$(api other tenant get "$MINTED")" = 404 &&
	test "$(api other tenant retire "$MINTED")" = 404 &&
	test "$(api other tenant list)" = 200 &&
	test "$(reply tokens)" = "[]" &&
	test "$(api other tenant token --output "$W/theirs")" = 200 &&
	test "$(assigned "$W/theirs")" = "" &&
	test "$(assigned "$W/minted")" = fleet-a
'

test_expect_success 'a retired token speaks for no node, and a policy token is not retired here' '
	MINTED=$(token_digest "$W/minted") &&
	test "$(api acme tenant retire "$MINTED")" = 200 &&
	test "$(reply token_sha256) $(reply source)" = "$MINTED operator" &&
	test "$(assigned "$W/minted")" = "" &&
	test "$(api acme tenant get "$MINTED")" = 404 &&
	test "$(api acme tenant retire "$(cat "$FIXTURES/tenant-token.sha256")")" = 409 &&
	grep -q "in the policy" "$W/reply" &&
	test "$(assigned "$FIXTURES/tenant-token")" = fleet-a &&
	test "$(ch "SELECT action, subject FROM shirudo.tree_changes
		WHERE tenant = '"'"'acme'"'"' AND startsWith(action, '"'"'tenant-token.'"'"')
		ORDER BY at FORMAT TSV")" = "tenant-token.put	$(token_digest "$W/tenant-token")
tenant-token.put	$MINTED
tenant-token.delete	$MINTED" &&
	sync_ok &&
	test "$(state_field tree_id)" = fleet-a
'

test_expect_success 'a session of one tenant reaches nothing of another'"'"'s' '
	set -- --issuer end2end-issuer --tree-audience tree-server &&
	login_as other "$W/issuer.pem" other "$@" >"$W/other-login.out" &&
	grep -q "^Tenant:  *other$" "$W/other-login.out" &&
	python3 -c "
import json, sys
print(json.load(open(sys.argv[1]))[\"tree\"][\"token\"])" \
		"$W/other-session.json" >"$W/other-session.token" &&
	with_session other session --service tree >"$W/reply" &&
	test "$(reply tenant) $(reply operator)" = "other eve" &&
	with_session other tree list >"$W/reply" &&
	grep -q "\"tree_id\":\"fleet-x\"" "$W/reply" &&
	! grep -q fleet-a "$W/reply" &&
	with_session other node list >"$W/reply" &&
	test "$(reply nodes)" = "[]" &&
	! with_session other tree get fleet-a 2>"$W/refusal" &&
	grep -q "refused the call with status 404" "$W/refusal" &&
	! with_session other node get "$AK" 2>"$W/refusal" &&
	grep -q "refused the call with status 404" "$W/refusal" &&
	! with_session other node put "$AK" --group theirs 2>"$W/refusal" &&
	grep -q "refused the call with status 404" "$W/refusal" &&
	{ with_session other node delete "$AK" 2>/dev/null || :; } &&
	{ with_session other group delete prod 2>/dev/null || :; } &&
	{ with_session other tree delete fleet-a 2>/dev/null || :; } &&
	backend_login tree &&
	test "$(api session node list)" = 200 &&
	test "$(reply nodes)" = "[{\"ak_name\":\"$AK\",\"group\":\"prod\"}]" &&
	test "$(api session group list)" = 200 &&
	test "$(reply groups)" = "[{\"group\":\"prod\",\"tree_id\":\"fleet-a\"}]" &&
	test "$(api session tree get fleet-a)" = 200 &&
	session_token tree >"$W/session-again.token" &&
	backend_session logout &&
	with_session other logout &&
	sync_ok &&
	test "$(state_field tree_id)" = fleet-a
'

test_expect_success 'login keeps no session for a key, an issuer or an audience the service does not take' '
	"$S" backend issuer init --key "$W/rogue.pem" &&
	set -- --issuer end2end-issuer --tree-audience tree-server &&
	! login_as rogue "$W/rogue.pem" acme "$@" >"$W/reply" 2>"$W/refusal" &&
	grep -q "backend login: the service at https://127.0.0.1:$ADMIN does not take the token" \
		"$W/refusal" &&
	test ! -s "$W/reply" && test ! -e "$W/rogue-session.json" &&
	! login_as rogue "$W/issuer.pem" acme --issuer another-issuer \
		--tree-audience tree-server 2>"$W/refusal" &&
	grep -q "does not take the token" "$W/refusal" &&
	! login_as rogue "$W/issuer.pem" acme --issuer end2end-issuer \
		2>"$W/refusal" &&
	grep -q "does not take the token" "$W/refusal" &&
	test ! -e "$W/rogue-session.json" &&
	! with_session rogue tree list 2>/dev/null &&
	test "$(grep -c "refused" "$W/trees.log")" -ge 3
'

test_expect_success 'told to follow a tree that does not accept its own, the node stays' '
	test "$(api acme tree put fleet-b --endpoint "$TREE_B" --reference stable)" = 200 &&
	test "$(api acme group put canary --tree fleet-b)" = 200 &&
	test "$(api acme node put "$AK" --group canary)" = 200 &&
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
	on edge "test ! -e /var/lib/shirudo/bpm/tree-leaving.json" &&
	node_holds fleet-b "$TREE_B" 3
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
		WHERE tenant = '\''acme'\'' AND operator = '\''ci'\''")" = 9 &&
	test "$(ch "SELECT count() FROM shirudo.tree_changes
		WHERE tenant = '\''other'\''")" = 3
'

test_expect_success 'the group the node left is deleted, the one it is in is not' '
	test "$(api acme group delete prod)" = 200 &&
	test "$(api acme group get prod)" = 404 &&
	test "$(api acme group delete canary)" = 409 &&
	test "$(api acme group get canary)" = 200
'

test_expect_success 'taken out of its group, the node is assigned nothing and keeps its tree' '
	test "$(api acme node delete "$AK")" = 200 &&
	test "$(api acme node get "$AK")" = 200 &&
	test "$(reply group)" = null &&
	test "$(api acme node delete "$AK")" = 404 &&
	sync_ok &&
	grep -q "the tree service assigns this node no tree" "$W/sync.log" &&
	test "$(state_field tree_id)" = fleet-b &&
	test "$(state_field last_seq)" = 3 &&
	test "$(loaded_payload)" = "$(cat "$W/payload-1.1.0")"
'

test_expect_success 'the group goes once no node is in it, and the backend has each delete' '
	test "$(api acme group delete canary)" = 200 &&
	test "$(api acme group list)" = 200 &&
	grep -q "\"groups\":\[\]" "$W/reply" &&
	test "$(ch "SELECT count() FROM shirudo.tree_changes
		WHERE tenant = '\''acme'\'' AND operator = '\''ci'\''")" = 12 &&
	test "$(ch "SELECT count() FROM shirudo.tree_assignments
		WHERE ak_name = '\''$AK'\''")" = 0
'

test_expect_success 'a tree is deleted once no group is on it, and the registry keeps it' '
	test "$(api acme group put spare --tree fleet-a)" = 200 &&
	test "$(api acme tree delete fleet-a)" = 409 &&
	test "$(api acme tree get fleet-a)" = 200 &&
	test "$(api other tree delete fleet-a)" = 404 &&
	test "$(api acme group delete spare)" = 200 &&
	test "$(api acme tree delete fleet-a)" = 200 &&
	test "$(reply tree_id) $(reply endpoint)" = "fleet-a $TREE_A" &&
	test "$(api acme tree get fleet-a)" = 404 &&
	test "$(api acme tree delete fleet-a)" = 404 &&
	test "$(api acme tree list)" = 200 &&
	test "$(reply trees)" = \
		"[{\"tree_id\":\"fleet-b\",\"endpoint\":\"$TREE_B\",\"reference\":\"stable\"}]" &&
	test "$(manifest_status shirudo/fleet-a/manifests/stable)" = 200 &&
	test "$(ch "SELECT action FROM shirudo.tree_changes
		WHERE tenant = '\''acme'\'' AND subject = '\''fleet-a'\''
		ORDER BY at FORMAT TSV" | tr "\n" " ")" = "tree.put tree.delete "
'

# The policy cuts a list at 8 entries: 17 groups come in three answers.
test_expect_success 'a list is cut at the entries the policy sets and goes on after the last' '
	seq -f "page-%02g" 0 16 >"$W/names" &&
	while read -r name; do
		test "$(api acme group put "$name" --tree fleet-b)" = 200 ||
			exit 1
	done <"$W/names" &&
	test "$(api acme group list)" = 200 &&
	test "$(reply next)" = page-07 &&
	test "$(backend_pages groups "" api acme group)" = "8 8 1 " &&
	list_keys "$W/list" group >"$W/got" &&
	cmp "$W/names" "$W/got" &&
	test "$(list_keys "$W/list" tree_id | sort -u)" = fleet-b &&
	test "$(backend_pages groups page-08 api acme group)" = "8 " &&
	test "$(list_keys "$W/list" group | head -n 1)" = page-09 &&
	test "$(backend_pages groups page-16 api acme group)" = "0 " &&
	test "$(raw acme GET "/v1/groups?after=")" = 400 &&
	test "$(api acme group list --limit 3)" = 200 &&
	test "$(reply_keys groups group) $(reply next)" = \
		"page-00 page-01 page-02 page-02" &&
	test "$(api acme group list --after page-02 --limit 3)" = 200 &&
	test "$(reply_keys groups group) $(reply next)" = \
		"page-03 page-04 page-05 page-05" &&
	test "$(raw acme GET "/v1/groups?limit=2&after=page-14")" = 200 &&
	test "$(reply_keys groups group)" = "page-15 page-16" &&
	! grep -q "\"next\"" "$W/reply" &&
	test "$(api acme group list --limit 500)" = 200 &&
	test "$(reply_keys groups group | wc -w) $(reply next)" = "8 page-07" &&
	test "$(raw acme GET "/v1/groups?limit=0")" = 400 &&
	test "$(raw acme GET "/v1/groups?limit=3&limit=3")" = 400 &&
	test "$(raw acme GET "/v1/groups?first=3")" = 400 &&
	test "$(raw acme GET "/v1/groups?after=no%20name")" = 400 &&
	test "$(backend_pages groups "" api other group)" = "1 " &&
	test "$(list_keys "$W/list" group)" = theirs &&
	while read -r name; do
		test "$(api acme group delete "$name")" = 200 || exit 1
	done <"$W/names" &&
	test "$(backend_pages groups "" api acme group)" = "0 "
'

# 17 records beside fleet-b, which sorts before them.
test_expect_success 'a list of 18 trees comes in three answers, and each tree is read and deleted' '
	seq -f "list-%02g" 0 16 >"$W/names" &&
	while read -r name; do
		test "$(api acme tree put "$name" \
			--endpoint "oci://$REGISTRY/shirudo/$name" --reference stable)" = 200 ||
			exit 1
	done <"$W/names" &&
	test "$(backend_pages trees "" api acme tree)" = "8 8 2 " &&
	{ echo fleet-b; cat "$W/names"; } >"$W/expect" &&
	list_keys "$W/list" tree_id >"$W/got" &&
	cmp "$W/expect" "$W/got" &&
	test "$(list_keys "$W/list" endpoint | sed -n 10p)" = \
		"oci://$REGISTRY/shirudo/list-08" &&
	test "$(api acme tree list --limit 2)" = 200 &&
	test "$(reply_keys trees tree_id) $(reply next)" = \
		"fleet-b list-00 list-00" &&
	test "$(api acme tree list --after list-00 --limit 500)" = 200 &&
	test "$(reply_keys trees tree_id | wc -w) $(reply next)" = "8 list-08" &&
	test "$(backend_pages trees "" api other tree)" = "1 " &&
	test "$(list_keys "$W/list" tree_id)" = fleet-x &&
	while read -r name; do
		test "$(api acme tree get "$name")" = 200 &&
		grep -qF "\"endpoint\":\"oci://$REGISTRY/shirudo/$name\"" "$W/reply" &&
		test "$(api other tree get "$name")" = 404 &&
		test "$(api acme tree delete "$name")" = 200 &&
		test "$(api acme tree get "$name")" = 404 || exit 1
	done <"$W/names" &&
	test "$(backend_pages trees "" api acme tree)" = "1 " &&
	test "$(list_keys "$W/list" tree_id)" = fleet-b
'

# 17 keys enrolled into acme by their rows alone, which no node holds.
test_expect_success 'a list of 17 nodes comes in three answers, and each node is read and deleted' '
	ch "INSERT INTO shirudo.enrollments (ak_name, node_id, source, tenant)
		SELECT concat('\''000b'\'', leftPad(lower(hex(number)), 64, '\''0'\'')),
			concat('\''list-'\'', toString(number)),
			'\''end2end-list'\'', '\''acme'\'' FROM numbers(17)" &&
	python3 -c "
for i in range(17):
    print(\"000b%064x\" % i)" >"$W/names" &&
	test "$(api acme group put listed --tree fleet-b)" = 200 &&
	while read -r name; do
		test "$(api acme node put "$name" --group listed)" = 200 ||
			exit 1
	done <"$W/names" &&
	test "$(backend_pages nodes "" api acme node)" = "8 8 1 " &&
	list_keys "$W/list" ak_name >"$W/got" &&
	cmp "$W/names" "$W/got" &&
	test "$(list_keys "$W/list" group | sort -u)" = listed &&
	test "$(api acme node list --limit 2)" = 200 &&
	test "$(reply_keys nodes ak_name | tr " " "\n")" = \
		"$(head -n 2 "$W/names")" &&
	test "$(reply next)" = "$(sed -n 2p "$W/names")" &&
	test "$(backend_pages nodes "" api other node)" = "0 " &&
	test "$(api acme group delete listed)" = 409 &&
	while read -r name; do
		test "$(api acme node get "$name")" = 200 &&
		grep -qF "\"ak_name\":\"$name\",\"group\":\"listed\"" "$W/reply" &&
		test "$(api other node get "$name")" = 404 &&
		test "$(api acme node delete "$name")" = 200 &&
		test "$(api acme node get "$name")" = 200 &&
		grep -qF "\"ak_name\":\"$name\",\"group\":null" "$W/reply" ||
			exit 1
	done <"$W/names" &&
	test "$(backend_pages nodes "" api acme node)" = "0 " &&
	test "$(api acme group delete listed)" = 200 &&
	ch "ALTER TABLE shirudo.enrollments DELETE
		WHERE source = '\''end2end-list'\'' SETTINGS mutations_sync = 1" &&
	test "$(ch "SELECT count() FROM shirudo.enrollments FINAL
		WHERE tenant = '\''acme'\''")" = 1
'

# Both trees hold xfs-fix, and a merged tree takes a name from one source
# at a time.
test_expect_success 'a tree merged from the two is refused while both hold the upatch' '
	"$S" bpm tree create "$TREE_ALL" --tree-id fleet-all \
		--merge-from "$TREE_A#fleet-a" --merge-from "$TREE_B#fleet-b" \
		--accept-from fleet-b --keys-dir "$KEYS" >&2 &&
	held "$TREE_ALL" >"$W/all-1" &&
	! "$S" bpm tree merge "$TREE_ALL" --tree-id fleet-all \
		--keys-dir "$KEYS" >"$W/merge.out" 2>"$W/merge.err" &&
	grep -q "tree fleet-b publishes an add of xfs-fix at seq 1, and tree fleet-a holds xfs-fix live" \
		"$W/merge.err" &&
	test ! -s "$W/merge.out" &&
	test "$(held "$TREE_ALL")" = "$(cat "$W/all-1")"
'

test_expect_success 'once the first tree deletes it, the merge copies both trees in order' '
	"$S" bpm tree append "$W/pkg/1.0.0/xfs-fix-1.0.0.bee" "$TREE_A" \
		--keys-dir "$KEYS" --tree-id fleet-a --op delete >&2 &&
	"$S" bpm tree merge "$TREE_ALL" --tree-id fleet-all \
		--keys-dir "$KEYS" >"$W/merge.out" 2>"$W/merge.err" ||
		{ cat "$W/merge.err" >&2; false; } &&
	read -r reference digest <"$W/merge.out" &&
	test "$reference" = "$TREE_ALL:stable" &&
	test "$digest" = "$(held "$TREE_ALL")" &&
	"$S" bpm tree show "$TREE_ALL" --cert "$KEYS/cert.der" | python3 -c "
import json, sys
doc = json.load(sys.stdin)[\"document\"]
copies = [(op[\"seq\"], op[\"op\"], op[\"from\"][\"tree_id\"], op[\"from\"][\"seq\"])
          for op in doc[\"operations\"]]
assert copies == [(1, \"add\", \"fleet-a\", 1), (2, \"delete\", \"fleet-a\", 2),
                  (3, \"add\", \"fleet-b\", 1), (4, \"delete\", \"fleet-b\", 2),
                  (5, \"add\", \"fleet-b\", 3)], copies
assert [(s[\"tree_id\"], s[\"seq\"]) for s in doc[\"merge\"][\"sources\"]] == \
    [(\"fleet-a\", 2), (\"fleet-b\", 3)], doc[\"merge\"]
assert doc[\"accepts\"] == [\"fleet-b\"] and doc[\"generation\"] == 2, doc" &&
	test "$(tree_walk fleet-a "$TREE_A")" = 2 &&
	test "$(tree_walk fleet-b "$TREE_B")" = 3 &&
	test "$(tree_walk fleet-all "$TREE_ALL")" = 5 &&
	test "$(python3 "$CHECKS" merged "$W/walk-fleet-all" \
		fleet-a="$W/walk-fleet-a" fleet-b="$W/walk-fleet-b" |
		tr "\n" " ")" = "fleet-a 2 fleet-b 3 " &&
	"$S" bpm tree merge "$TREE_ALL" --tree-id fleet-all \
		--keys-dir "$KEYS" >"$W/merge.out" &&
	test ! -s "$W/merge.out" &&
	test "$(held "$TREE_ALL")" = "$digest"
'

test_expect_success 'bound to a group on the merged tree, the node leaves its tree and follows the copies' '
	test "$(api acme tree put fleet-all --endpoint "$TREE_ALL" --reference stable)" = 200 &&
	test "$(api acme group put merged --tree fleet-all)" = 200 &&
	test "$(api acme node put "$AK" --group merged)" = 200 &&
	on edge "wc -l </var/lib/shirudo/eventlog" >"$W/before" &&
	sync_ok &&
	test "$(state_field tree_id)" = fleet-all &&
	test "$(state_field last_seq)" = 5 &&
	test "$(loaded_payload)" = "$(cat "$W/payload-1.1.0")" &&
	node_holds fleet-all "$TREE_ALL" 5 &&
	on edge "tail -n +$(($(cat "$W/before") + 1)) /var/lib/shirudo/eventlog" |
		python3 -c "
import json, sys
kinds = []
for line in sys.stdin:
    r = json.loads(line)
    kinds.append(r[\"type\"] + \":\" + r.get(\"reason\", r.get(\"leave\", {}).get(\"tree_id\", \"\")))
print(\" \".join(kinds))" >"$W/kinds" &&
	grep -q "^upatch_unload:tree_leave tree_leave:fleet-b " "$W/kinds" ||
		{ cat "$W/kinds" >&2; false; } &&
	nonce=$(openssl rand -hex 16) &&
	on edge "$RUNTIME attest --nonce=$nonce" >"$W/evidence.json" &&
	"$S" attest verify --evidence="$W/evidence.json" --nonce="$nonce" \
		--ak-name="$AK" --allow-runtime-events >"$W/verify.out" ||
		{ cat "$W/verify.out" >&2; false; } &&
	grep -qx "verdict: ok" "$W/verify.out" &&
	grep -q "tree fleet-b at seq 3" "$W/verify.out" &&
	test "$(api acme node delete "$AK")" = 200 &&
	test "$(api acme group delete merged)" = 200
'

test_expect_success 'with the service down the node keeps what it has loaded' '
	service_stop "$W/trees.pid" &&
	! sync_run &&
	grep -q "phase=assignment_fetch rc=-" "$W/sync.log" &&
	test "$(state_field tree_id)" = fleet-all &&
	test "$(loaded_payload)" = "$(cat "$W/payload-1.1.0")"
'

test_expect_success 'the service logged no token' '
	for t in acme other forged foreign session other-session session-again; do
		! grep -qF "$(cat "$W/$t.token")" "$W/trees.log" || exit 1
	done &&
	! grep -qF "$(cat "$W/minted")" "$W/trees.log" &&
	! grep -qF "$(cat "$W/theirs")" "$W/trees.log"
'

test_done
