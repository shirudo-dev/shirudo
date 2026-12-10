#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# testing/end2end/pipeline-lib.sh -- what the host tests of the keepalive
# pipeline, t9109 to t9112, do to the nodes, the registry and the
# backend's ClickHouse. A test sets W, CHECKS, STATE, RUNTIME, E2E and
# STACK_NAME, and TREE_ID and WINDOW where it uses them, and sources
# node-lib.sh and stack-lib.sh first. t9113 to t9115, which roll one
# package out to the edge node and take it back, also set S, KEYS,
# BACKEND, REGISTRY and TREE for the functions after them. t9116 to
# t9119, which start services of tools/backend on the host, use
# service_started and service_stop, and t9117 to t9119 the functions at
# the end, for which they set what that part names.

# Run the query $1 on the backend's ClickHouse and print its result.
ch() {
	stack_backend_client --query "$1" </dev/null
}

# Wait up to 60 seconds for the query $1 to print $2.
ch_wait() {
	i=0
	until [ "$(ch "$1")" = "$2" ]; do
		i=$((i + 1))
		[ "$i" -lt 120 ] || return 1
		sleep 0.5
	done
}

# Compare the query $1's result with file $2.
ch_cmp() {
	ch "$1" >"$2.out" && diff -u "$2" "$2.out" >&2
}

# Refresh the views $@ of shirudo, one after the other.
refresh() {
	for view in "$@"; do
		ch "SYSTEM REFRESH VIEW shirudo.$view" &&
		ch "SYSTEM WAIT VIEW shirudo.$view" || return 1
	done
}

# Run the command line ${2...} as root in node $1, edge or b, with no
# standard input.
on() {
	node_sh "$@" </dev/null
}

# Start the unit $2 in node $1 and wait for it; its journal is what a
# failure needs.
unit_ok() {
	on "$1" "systemctl start $2 ||
		{ journalctl -u $2 --no-pager | tail -n 30 >&2; exit 1; }"
}

# Make node $1 trust the registry's and collectors' CA and reach the
# registry at 127.0.0.1:15443, where the tree names its packages.
node_reach() {
	node_sh "$1" "cat >/etc/shirudo/end2end-ca.pem" <"$E2E/ca.pem" &&
	on "$1" "install -d /etc/shirudo/bpm &&
		echo BPM_OCI_CA_FILE=/etc/shirudo/end2end-ca.pem \
			>/etc/shirudo/bpm/environment &&
		echo OTEL_EXPORTER_OTLP_CERTIFICATE=/etc/shirudo/end2end-ca.pem \
			>/etc/shirudo/map-export.env &&
		cd /workspace/shirudo/testing && rm -f /tmp/forward-ready &&
		setsid -f python3 end2end/tcp_forward.py 127.0.0.1:15443 \
			10.0.2.2:15443 /tmp/forward-ready \
			</dev/null >/dev/null 2>&1 &&
		i=0 && until [ -e /tmp/forward-ready ]; do
			i=\$((i + 1)); [ \$i -lt 50 ] || exit 1; sleep 0.1
		done"
}

# Copy node $1's tree records to $W/<name>-$1 and write its view of them,
# with the keepalive window WINDOW when it is set, to $W/view-$1. A node
# that applied nothing has no tree-eventlog.
node_view() {
	on "$1" cat "$STATE/state.json" >"$W/state.json-$1" &&
	on "$1" cat "$STATE/outcomes" >"$W/outcomes-$1" &&
	on "$1" "[ ! -e $STATE/tree-eventlog ] || cat $STATE/tree-eventlog" \
		>"$W/tree-eventlog-$1" &&
	python3 "$CHECKS" node "$W/state.json-$1" "$W/outcomes-$1" \
		"$W/tree-eventlog-$1" ${WINDOW:+"$WINDOW"} >"$W/view-$1"
}

# Print the key $2 of node $1's view.
view() {
	python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' \
		"$W/view-$1" "$2"
}

# Record in $W/ak-$1 the attestation key that node $1's records name.
ak_record() {
	boot=$(on "$1" cat /proc/sys/kernel/random/boot_id) &&
	ch "SELECT DISTINCT ak_name FROM shirudo.keepalive
		WHERE boot_id = '$boot'" >"$W/ak-$1" &&
	test "$(wc -l <"$W/ak-$1")" = 1
}

# The attestation key name of node $1.
ak() {
	cat "$W/ak-$1"
}

# The newest record of node $1: base_seq, base_root, mask and
# projection_root, as its view gives them.
latest_cmp() {
	printf '%s\t%s\t%s\t%s\n' "$(view "$1" base_seq)" "$(view "$1" base_root)" \
		"$(view "$1" mask)" "$(view "$1" projection_root)" >"$W/latest-$1" &&
	ch_cmp "SELECT base_seq, base_root, mask, projection_root
		FROM shirudo.keepalive_latest FINAL
		WHERE ak_name = '$(ak "$1")'" "$W/latest-$1"
}

# node_ops of node $1 in tree TREE_ID against its outcomes, from seq 1 or
# from a gap row at seq $2.
history_cmp() {
	python3 "$CHECKS" history "$W/outcomes-$1" "$2" >"$W/history-$1" &&
	ch_cmp "SELECT seq, code, lower(hex(root)) FROM shirudo.node_ops FINAL
		WHERE ak_name = '$(ak "$1")' AND tree_id = '$TREE_ID'
		ORDER BY seq" "$W/history-$1"
}

# The lines of node $1's log in node_status.
status_log() {
	ch "SELECT line FROM shirudo.node_status ARRAY JOIN log AS line
		WHERE ak_name = '$(ak "$1")'"
}

# Compare ak_name, status and failed_check of node_status with file $1.
# On a difference, print what the backend is torn down with: each node's
# log, the last_seq and tamper array of each of its records, and the
# tamper counters each node reads now.
status_cmp() {
	ch_cmp "SELECT ak_name, status, failed_check
		FROM shirudo.node_status ORDER BY ak_name" "$1" && return 0
	for n in edge b; do
		status_log "$n" | sed "s/^/$n: /" >&2
		ch "SELECT last_seq, tamper FROM shirudo.keepalive FINAL
			WHERE ak_name = '$(ak "$n")' ORDER BY clock" |
			sed "s/^/$n records: /" >&2
		on "$n" "$RUNTIME status" | sed -n "/Tamper attempts/,/^\$/p" |
			sed "s/^/$n status: /" >&2
	done
	return 1
}

# Write the mark $1 to the registry's access log, a GET of a manifest that
# does not exist, and wait up to 10 seconds for it to appear there.
registry_mark() {
	curl -s -o /dev/null --cacert "$E2E/ca.pem" \
		"https://$REGISTRY/v2/end2end-mark/manifests/$1" &&
	i=0 &&
	until stack_oci_log | grep -Fq "/v2/end2end-mark/manifests/$1 "; do
		i=$((i + 1))
		[ "$i" -lt 100 ] || return 1
		sleep 0.1
	done
}

# Print the requests for repository $3 that the registry logged between
# the marks $1 and $2, one "<method> <path>" per line, the path after the
# repository's.
requests() {
	stack_oci_log | python3 "$CHECKS" requests "$1" "$2" "$3"
}

# Append the package put-shields pushed to the tree, by the reference and
# digest of the command it printed to $W/append, as an add or with $1 as
# --op.
tree_append_pushed() {
	read -r _shirudo _bpm _tree _append reference _option digest _rest \
		<"$W/append" &&
	"$S" bpm tree append "$reference" --package-digest "$digest" "$TREE" \
		--keys-dir "$KEYS" --tree-id "$TREE_ID" ${1:+--op "$1"} >&2
}

# Load the tree $TREE into the backend, for the tenant $TREE_TENANT or
# for none.
tree_ingest() {
	"$BACKEND/jobs/tree-ingest" --shirudo "$S" --cert "$KEYS/cert.der" \
		--tenant "${TREE_TENANT:-}" "$TREE" >&2
}

# The status the registry answers a GET of the manifest $1 with.
manifest_status() {
	curl -s -o /dev/null -w "%{http_code}" --cacert "$E2E/ca.pem" \
		-H "Accept: application/vnd.oci.image.manifest.v1+json" \
		"https://$REGISTRY/v2/$1"
}

# Sync the edge node and check that it is at seq $1 of $1 with tree_op
# events $2 in its eventlog.
sync_to() {
	unit_ok edge shirudo-bpm-tree-sync.service &&
	on edge cat "$STATE/state.json" >"$W/state.json" &&
	test "$(python3 -c "import json, sys
state = json.load(open(sys.argv[1]))
print(state[\"last_seq\"], state[\"head_seq\"])" "$W/state.json")" = "$1 $1" &&
	on edge "$RUNTIME attest --nonce=$(openssl rand -hex 16)" >"$W/evidence" &&
	test "$(python3 "$CHECKS" tree-events "$W/evidence")" = "$2"
}

# Send a keepalive from the edge node, refresh the backend's status and
# check the node's lines 5 and 6 of it: seq $1 of $1 at generation $1, $2
# upatches loaded. Not its health: a user manager tries bpf() as it
# starts, which shirudo refuses and counts, and check 3 fails a node whose
# tamper counters rose.
head_report() {
	unit_ok edge shirudo-keepalive.service &&
	ch_wait "SELECT last_seq FROM shirudo.keepalive_latest FINAL" "$1" &&
	test "$(ch "SELECT count() FROM shirudo.rejected")" = 0 &&
	refresh node_status_mv &&
	ch "SELECT line FROM shirudo.node_status ARRAY JOIN log AS line" >"$W/log" &&
	grep -qx "5 head: pass, seq $1 of $1, generation $1" "$W/log" &&
	grep -qx "6 set: pass, $2 loaded" "$W/log"
}

# A case runs in a shell of its own, so the service that one case starts
# and a later one stops is known by the file that holds its PID, never by
# a variable.

# Record the service the caller just started in the background in the
# file $1, and wait up to ten seconds for it to listen on each port after
# it.
service_started() {
	service_pid=$!
	printf '%s\n' "$service_pid" >"$1" || return 1
	shift
	python3 - "$@" <<'PY' || return 1
import socket, sys, time

for port in sys.argv[1:]:
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", int(port)), 1).close()
            break
        except OSError:
            time.sleep(0.1)
    else:
        sys.exit(1)
PY
	# A listener that an earlier run left behind answers for a service
	# that could not bind.
	kill -0 "$service_pid" 2>/dev/null
}

# Stop the service the file $1 records and wait until it is gone, so
# that its ports are free. A child of this shell is reaped by wait;
# another shell's is gone once no signal reaches it.
service_stop() {
	[ -s "$1" ] || return 0
	service_pid=$(cat "$1") || return 0
	rm -f "$1"
	kill "$service_pid" 2>/dev/null || return 0
	wait "$service_pid" 2>/dev/null || :
	while kill -0 "$service_pid" 2>/dev/null; do
		sleep 0.1
	done
}

# What follows is for a test whose node follows the tree a tree service
# assigns it, t9117 to t9119, and for t9120, which calls the SBOM
# service. It sets TREES, TOKEN, PORT, ADMIN, FIXTURES, CLICKHOUSE_URL
# and UNIT, for the upatch service UPATCH_SERVER, UPATCH_PORT and REPO,
# and for the SBOM service SBOM_SERVER and SBOM_PORT.

# Give the edge node a tenant token of acme as an operator does: have
# the tree service make one with `shirudo backend tenant token`, under
# the token $1 as backend_call takes it, build config-assign again with
# that token in place of the bundle's, signed with the bundle's config
# key, and activate the image in the node. The token is
# $W/tenant-token; nothing loads its digest but the service.
node_tenant_token() {
	test "$(backend_call "$ADMIN" "$1" tenant token \
		--output "$W/tenant-token")" = 200 &&
	mkdir "$W/config" &&
	cp -R "$FIXTURES/config-assign.source" "$W/config/root" &&
	! cmp -s "$W/tenant-token" "$W/config/root/etc/shirudo/tenant-token" &&
	install -m 0600 "$W/tenant-token" \
		"$W/config/root/etc/shirudo/tenant-token" &&
	"$REPO/tools/gen-image/shirudo-gen-image" --source "$W/config/root" \
		--output "$W/config/config-tenant" \
		--keys-dir "$END2END_CONFIG_KEYS" \
		--builder "$REPO/tools/shirudo-build/shirudo-build" >&2 &&
	rm -rf "$W/config/root" &&
	tar -C "$W/config" -cf - . |
		node_sh edge "rm -rf /tmp/config-tenant &&
			mkdir -m 0700 /tmp/config-tenant &&
			tar -C /tmp/config-tenant -xf -" &&
	on edge "$RUNTIME image update /tmp/config-tenant/config-tenant" &&
	on edge "rm -rf /tmp/config-tenant" &&
	on edge "cat /run/shirudo/config/etc/shirudo/tenant-token" |
		cmp -s - "$W/tenant-token"
}

# Start the tree service with the policy $W/trees-policy.json. It logs
# to $W/trees.log, and service_stop "$W/trees.pid" stops it.
trees_start() {
	"$TREES" --listen="127.0.0.1:$PORT" --admin-listen="127.0.0.1:$ADMIN" \
		--cert="$FIXTURES/enroll-server.pem" \
		--key="$FIXTURES/enroll-server.key" --policy="$W/trees-policy.json" \
		--clickhouse="$CLICKHOUSE_URL" >>"$W/trees.log" 2>&1 &
	service_started "$W/trees.pid" "$PORT" "$ADMIN"
}

# Start the upatch service with the policy $W/upatch-policy.json. It
# signs with the operator key, by running the checkout's shirudo, which
# reaches the registry under the run's CA. It logs to $W/upatch.log, and
# service_stop "$W/upatch.pid" stops it.
upatch_start() {
	SHIRUDO="$S" SHIRUDO_BUILD="$REPO/tools/shirudo-build/shirudo-build" \
		"$UPATCH_SERVER" --listen="127.0.0.1:$UPATCH_PORT" \
		--cert="$FIXTURES/enroll-server.pem" \
		--key="$FIXTURES/enroll-server.key" --policy="$W/upatch-policy.json" \
		--clickhouse="$CLICKHOUSE_URL" --registry-ca="$E2E/ca.pem" \
		>>"$W/upatch.log" 2>&1 &
	service_started "$W/upatch.pid" "$UPATCH_PORT"
}

# Start the SBOM service with the policy $W/sbom-policy.json, which
# names the store and the backend's jobs. Those reach ClickHouse with
# CLICKHOUSE_CLIENT, which the test exports. It logs to $W/sbom.log,
# and service_stop "$W/sbom.pid" stops it.
sbom_start() {
	"$SBOM_SERVER" --listen="127.0.0.1:$SBOM_PORT" \
		--cert="$FIXTURES/enroll-server.pem" \
		--key="$FIXTURES/enroll-server.key" --policy="$W/sbom-policy.json" \
		--clickhouse="$CLICKHOUSE_URL" >>"$W/sbom.log" 2>&1 &
	service_started "$W/sbom.pid" "$SBOM_PORT"
}

# Make the key $W/issuer.pem of the issuer whose tokens the services
# take, with `shirudo backend issuer`, and their key file $W/keys.json.
service_issuer() {
	rm -f "$W/issuer.pem" &&
	"$S" backend issuer init --key "$W/issuer.pem" &&
	"$S" backend issuer jwks --key "$W/issuer.pem" >"$W/keys.json"
}

# The kid the key file gives the issuer's key.
issuer_kid() {
	sed -n 's/.*"kid":"\([0-9a-f]*\)".*/\1/p' "$W/keys.json"
}

# `shirudo backend` with the session file of the test, which each case
# names anew: a case runs in a shell of its own.
backend_session() {
	SHIRUDO_BACKEND_SESSION="$W/backend-session.json" "$S" backend "$@"
}

# Log in as the operator ci of acme with `shirudo backend login`, to the
# services named: tree, upatch, sbom or several. A backend_call under the token
# "session" then takes its service and its token from the session file,
# $W/backend-session.json.
backend_login() {
	set -- $(for login_service in "$@"; do
		case $login_service in
		tree) echo --tree "https://127.0.0.1:$ADMIN" \
			--tree-audience tree-server ;;
		upatch) echo --upatch "https://127.0.0.1:$UPATCH_PORT" \
			--upatch-audience upatch-server ;;
		sbom) echo --sbom "https://127.0.0.1:$SBOM_PORT" \
			--sbom-audience sbom-server ;;
		esac
	done) &&
	backend_session login --key "$W/issuer.pem" --issuer end2end-issuer \
		--tenant acme --operator ci --ttl 3600 \
		--ca "$FIXTURES/enroll-ca.pem" "$@" >"$W/login.out"
}

# The token the session holds for the service $1, tree, upatch or sbom, for a
# program that takes a token file and for the check that no log has it.
session_token() {
	python3 -c '
import json, sys
print(json.load(open(sys.argv[1]))[sys.argv[2]]["token"])' \
		"$W/backend-session.json" "$1"
}

# Mint the token $W/$1.token of the stand-in issuer for the audience $2
# and the tenant $3, or acme, signed with the key $4 or the issuer's and
# naming the issuer $5 or the one the policies have. A later case reads
# it from the file.
service_token() {
	"$TOKEN" mint --key="${4:-$W/issuer.pem}" --kid="$(issuer_kid)" \
		--issuer="${5:-end2end-issuer}" --audience="$2" \
		--tenant="${3:-acme}" --operator=ci --ttl=900 >"$W/$1.token"
}

# One call of an operator API with curl, for what `shirudo backend`
# does not send: a call without a token, a path, a query string or a
# body it refuses to make. On the port $1, with the token $2, or none,
# the method $3, the path $4 and the body $5, or none. Prints the
# status; the reply is in $W/reply.
service_call() {
	curl -s -o "$W/reply" -w "%{http_code}" \
		--cacert "$FIXTURES/enroll-ca.pem" --tlsv1.3 \
		--curves X25519MLKEM768 -X "$3" \
		${2:+-H "Authorization: Bearer $(cat "$W/$2.token")"} \
		${5:+-d "$5"} "https://127.0.0.1:$1$4"
}

# One call with `shirudo backend`: of the service on the port $1, under
# the token $2, or none, with the words that follow, tree put fleet-a
# --endpoint ... for one. The token "session" is the session's, for the
# service the session has for the command, whatever the port. Prints the status, 200 when the command
# succeeds and otherwise the one its message names, or exit-<status>
# when it names none. $W/reply has the answer, or the line of text the
# message says the service refused the call with.
backend_call() {
	backend_port=$1 backend_token=$2 &&
	shift 2 &&
	backend_status=0 &&
	if [ "$backend_token" = session ]; then
		backend_session "$@" >"$W/reply" 2>"$W/refusal" ||
			backend_status=$?
	else
		"$S" backend "$@" \
			--service "https://127.0.0.1:$backend_port" \
			--ca "$FIXTURES/enroll-ca.pem" \
			${backend_token:+--token-file "$W/$backend_token.token"} \
			>"$W/reply" 2>"$W/refusal" || backend_status=$?
	fi &&
	if [ "$backend_status" -eq 0 ]; then
		echo 200
		return
	fi &&
	backend_refusal=": the service refused the call with status" &&
	sed -n "s/.*$backend_refusal [0-9]*: //p" "$W/refusal" >"$W/reply" &&
	sed -n "s/.*$backend_refusal \\([0-9]*\\): .*/\\1/p" "$W/refusal" |
		grep . || echo "exit-$backend_status"
}

# The member $1 of the JSON document in $W/reply.
reply() {
	python3 -c '
import json, sys
value = json.load(open(sys.argv[1]))[sys.argv[2]]
print(value if isinstance(value, (str, int)) else json.dumps(value, separators=(",", ":")))' \
		"$W/reply" "$1"
}

# Read a list answer after answer with `shirudo backend`, each from the
# "next" of the one before and the first from after $2, or from the
# start: the further arguments and "list" make the call, api acme group
# for "api acme group list". Writes the entries of the member $1 to
# $W/list, one a line with its keys in byte order, and prints the size of
# each answer.
backend_pages() {
	list_member=$1 list_after=$2 &&
	shift 2 &&
	: >"$W/list" &&
	while :; do
		test "$("$@" list ${list_after:+--after "$list_after"})" = 200 ||
			return 1
		list_page=$(python3 -c '
import json, sys
page = json.load(open(sys.argv[1]))
with open(sys.argv[3], "a", encoding="utf-8") as out:
    for entry in page[sys.argv[2]]:
        out.write(json.dumps(entry, sort_keys=True, separators=(",", ":")) + "\n")
print(len(page[sys.argv[2]]), page.get("next", ""))' \
			"$W/reply" "$list_member" "$W/list") || return 1
		printf "%s " "${list_page%% *}"
		list_after=${list_page#* }
		[ -n "$list_after" ] || break
	done
}

# Print the member $2 of each entry of the member $1 of the reply, on one
# line.
reply_keys() {
	python3 -c '
import json, sys
print(*(entry[sys.argv[3]] for entry in json.load(open(sys.argv[1]))[sys.argv[2]]))' \
		"$W/reply" "$1" "$2"
}

# Print the member $2 of each line of the list file $1.
list_keys() {
	python3 -c '
import json, sys
for line in open(sys.argv[1], encoding="utf-8"):
    print(json.loads(line)[sys.argv[2]])' "$1" "$2"
}

# Sync the edge node as its timer does, with what the run logged in
# $W/sync.log. The start limit of the unit is for a timer, not for a
# test that starts it every second.
sync_run() {
	on edge "systemctl reset-failed $UNIT 2>/dev/null
		systemctl start $UNIT; status=\$?
		journalctl --sync
		journalctl -b -u $UNIT --cursor-file=/run/end2end-sync.cursor \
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

# The member $1 of the tree state the edge node keeps.
state_field() {
	on edge "cat $STATE/state.json" | python3 -c '
import json, sys
print(json.load(sys.stdin)[sys.argv[1]])' "$1"
}

# The upatches the edge node has loaded, in the order of their names.
loaded() {
	on edge "$RUNTIME status --json" | python3 -c '
import json, sys
print(" ".join(sorted(u["name"] for u in json.load(sys.stdin)["upatches_loaded"])))'
}

# The manifest digest the registry holds for the tree at $1.
held() {
	"$S" bpm tree show "$1" --cert "$KEYS/cert.der" | python3 -c '
import json, sys
print(json.load(sys.stdin)["manifest_digest"])'
}
