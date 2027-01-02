#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t9134 -- a node without a TPM whose settings say so, tpm.mode = none. It
# boots the runtime image and the initrd settings of that mode, and init
# brings enforcement up in the initrd with this boot's register in a BPF
# map. The node enrolls with a node key at helper/node-mock.py on the host,
# syncs its upatch tree with the node token and measures the load. It gives
# no evidence, and its keepalive carries the node key's signature where the
# one of a node with a TPM carries a quote. The backend of tools/backend
# refuses those keepalives until it holds the node key, then files them
# under the key's ID and finds the node healthy at the head of its tree.
#
# A reboot restores the upatch over a register of another epoch. Then the
# eventlog gets the init record of a boot with a TPM, as a node that had one
# holds, and the next boot is a rollback: enforcement and the upatch stay,
# status reports tampered and no other command runs.
#
# end2end/host.sh runs it on the host against a fresh edge node it boots
# with TEST_VM_TPM=none, a registry that holds no tree and the keepalive
# backend.

cd "$(dirname "$0")/.."
. ./test-lib.sh

REPO=$(cd .. && pwd)
E2E=${E2E:-$REPO/build/test-vm/end2end}
FIX=$PWD/fixtures/pipeline
S=$REPO/shirudo
REGISTRY=${REGISTRY:-127.0.0.1:15443}
TREE=oci://$REGISTRY/shirudo/no-tpm-tree
TREE_ID=no-tpm
FIXTURES=${TEST_VM_HOST_BUNDLE-}/verity
PORT=15447
COLLECTOR=${BACKEND_COLLECTOR:-127.0.0.1:14320}
STACK_NAME=${STACK_NAME:-shirudo-end2end}
TREE_TENANT=no-tpm-tenant
RUNTIME=/usr/local/bin/shirudo-runtime
REGISTER=/run/shirudo/bpffs/register
SYNC=shirudo-bpm-tree-sync.service
KEEPALIVE=shirudo-keepalive.service
ENROLL=shirudo-enroll.service

[ -n "${END2END_BACKEND-}" ] && [ -n "${END2END_KEYS-}" ] ||
	test_skip_all "end2end/host.sh runs it on a node without a TPM, with a keepalive backend"
BACKEND=$END2END_BACKEND
KEYS=$END2END_KEYS
CLICKHOUSE_CLIENT="docker exec -i $STACK_NAME-backend-clickhouse clickhouse-client"
export CLICKHOUSE_CLIENT
command -v docker >/dev/null 2>&1 || test_skip_all "no docker"
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
[ -s "$E2E/ca.pem" ] || test_skip_all "no registry CA in $E2E"
[ -s "$FIXTURES/enroll-server.pem" ] && [ -s "$FIXTURES/enroll-server.key" ] ||
	test_skip_all "the bundle holds no TLS identity for the services"
. ./vm/stack-lib.sh
. ./end2end/node-lib.sh
. ./end2end/pipeline-lib.sh
node_wait edge 0 || test_skip_all "the node without a TPM is not up"
W=$(mktemp -d)
LOG=$W/mock

# Under the library's errexit a failing step would end the cleanup.
cleanup() {
	mock_stop || true
	rm -rf "$W"
}
trap cleanup EXIT

services_start() {
	python3 helper/node-mock.py "$PORT" "$W/mock.port" "$LOG" \
		"$W/tenant-token" t9134-node "$TREE_ID" "$TREE" stable \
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

# keepalives <file>: the boot count and the number of each keepalive the
# collector took since the log was emptied, every one of them verified.
keepalives() {
	grep "^keepalive:" "$LOG/log" >"$W/$1.lines" &&
	! grep -v " verified$" "$W/$1.lines" >&2 &&
	sed "s/^keepalive: boot=\([0-9]*\) seq=\([0-9]*\) verified$/\1 \2/" \
		"$W/$1.lines" >"$W/$1" &&
	cat "$W/$1" >&2
}

# Send the backend's collector every keepalive the mock took, as the node
# sent it, and print how many there are. A keepalive the node sent again
# with a renewed token goes once.
forward() {
	python3 - "$LOG" "https://$COLLECTOR/v1/logs" "$E2E/ca.pem" <<-\PY
	import pathlib, ssl, sys, urllib.request
	log, url, ca = sys.argv[1:]
	context = ssl.create_default_context(cafile=ca)
	taken = sorted(pathlib.Path(log).glob("*-request"),
	               key=lambda p: int(p.name.split("-")[0]))
	sent = []
	for raw in (p.read_bytes() for p in taken):
	    if b"shirudo.signature" in raw and raw not in sent:
	        sent.append(raw)
	for raw in sent:
	    urllib.request.urlopen(urllib.request.Request(
	        url, raw, {"Content-Type": "application/json"}),
	        context=context)
	print(len(sent))
	PY
}

# refused <file> <command> <status>: the edge node's shirudo exits with it.
refused() {
	rc=0
	on edge "$RUNTIME $2" >"$W/$1" 2>&1 || rc=$?
	cat "$W/$1" >&2
	test "$rc" = "$3"
}

# The unit of the enrollment, started again, ends failed after one run.
enroll_unit_gives_up() {
	on edge "systemctl restart $ENROLL" &&
	i=0 &&
	until on edge "systemctl show -p SubState --value $ENROLL" \
			>"$W/unit" && grep -Eq "^(failed|auto-restart)" "$W/unit"; do
		i=$((i + 1))
		[ "$i" -lt 30 ] || break
		sleep 1
	done &&
	on edge "systemctl show -p SubState,ExecMainStatus,NRestarts $ENROLL" \
		>"$W/unit" &&
	cat "$W/unit" >&2 &&
	grep -qx "SubState=failed" "$W/unit" &&
	grep -qx "ExecMainStatus=3" "$W/unit" &&
	grep -qx "NRestarts=0" "$W/unit"
}

test_expect_success 'the node has no TPM and init brought enforcement up in the initrd' '
	on edge "test ! -e /dev/tpm0 && test ! -e /dev/tpmrm0" &&
	status_is boot.json "s[\"status\"] == \"ok\"" \
		"s[\"lsm_attached\"] is True" \
		"t[\"mode\"] == \"none\"" "t[\"rollback\"] is False" \
		"t[\"reachable\"] is False" "t[\"bound_in\"] == \"initrd\"" \
		"t[\"register_anchored\"] is True" \
		"t[\"chain_matches_eventlog\"] is True" \
		"len(t[\"register_epoch\"]) == 64" "t[\"nv_name\"] is None" \
		"t[\"pcr_before\"] is None" &&
	on edge "$RUNTIME status" >"$W/status" &&
	grep -Eq "^  TPM: +none [(]tpm.mode = none[)]$" "$W/status" &&
	grep -Eq "TpmMeasured +WARN +tpm.mode is none" "$W/status"
'

# bpf(BPF_OBJ_GET), without and with BPF_F_RDONLY.
test_expect_success 'root gets no descriptor for the register' '
	on edge "test -e $REGISTER" &&
	node_sh edge "python3 - $REGISTER" <<-\PY
	import ctypes, errno, platform, sys
	nr = {"x86_64": 321}.get(platform.machine(), 280)
	libc = ctypes.CDLL(None, use_errno=True)
	path = ctypes.create_string_buffer(sys.argv[1].encode())
	for flags in 0, 8:
	    attr = (ctypes.c_uint64 * 2)(ctypes.addressof(path), flags << 32)
	    fd = libc.syscall(nr, 7, ctypes.byref(attr), ctypes.sizeof(attr))
	    assert fd < 0 and ctypes.get_errno() == errno.EACCES, (flags, fd)
	PY
'

test_expect_success 'the operator publishes a tree with xfs-fix' '
	packages_build 1.0.0/xfs-fix 1.0.0/net-guard &&
	"$S" bpm tree create "$TREE" --tree-id "$TREE_ID" --keys-dir "$KEYS" >&2 &&
	"$S" bpm tree append "$W/pkg/1.0.0/xfs-fix-1.0.0.bee" "$TREE" \
		--keys-dir "$KEYS" --tree-id "$TREE_ID" >&2 &&
	node_reach edge
'

# config-assign names a tree service and no enroll.provider.
test_expect_success 'a sync without a node token names the setting and asks no TPM' '
	on edge "systemctl stop shirudo-bpm-tree-sync.timer shirudo-keepalive.timer" &&
	on edge "$RUNTIME image update /var/lib/shirudo/images/config-assign" &&
	refused provider "bpm tree sync" 1 &&
	grep -Fq "by its node token alone; set enroll.provider = token" \
		"$W/provider" &&
	grep -q "assignment_identity" "$W/provider" &&
	! grep -q "^tpm:" "$W/provider"
'

test_expect_success 'without the token provider no keepalive is sent and status succeeds' '
	on edge "OTEL_EXPORTER_OTLP_ENDPOINT=https://10.0.2.2:$PORT \
		$RUNTIME status --otel" >"$W/unvouched" 2>&1 &&
	grep -Fq "status: no keepalive without a TPM to quote it or a node key to sign it" \
		"$W/unvouched"
'

test_expect_success 'the keepalive unit fails before the node has a key' '
	mkdir "$LOG" &&
	on edge "$RUNTIME image update /var/lib/shirudo/images/config-assign-token" &&
	on edge cat /run/shirudo/config/etc/shirudo/tenant-token >"$W/tenant-token" &&
	on edge "test ! -e /var/lib/shirudo/node.key" &&
	! on edge "systemctl start $KEEPALIVE" &&
	on edge "journalctl -b -u $KEEPALIVE --no-pager" >"$W/journal" &&
	grep -q "status: this node has no node key yet" "$W/journal" &&
	on edge "systemctl reset-failed $KEEPALIVE"
'

test_expect_success 'the node enrolls with its node key' '
	services_start &&
	on edge "$RUNTIME attest enroll" >&2 &&
	on edge "test -e /run/shirudo/node-token" &&
	on edge "$RUNTIME status" >"$W/status" &&
	grep -q "enrolled as t9134-node" "$W/status"
'

test_expect_success 'the sync unit loads xfs-fix and the register follows' '
	unit_ok edge "$SYNC" &&
	status_is loaded.json "s[\"status\"] == \"ok\"" \
		"[u[\"name\"] for u in s[\"upatches_loaded\"]] == [\"xfs-fix\"]" \
		"t[\"chain_matches_eventlog\"] is True" &&
	python3 - "$W/boot.json" "$W/loaded.json" <<-\PY
	import json, sys
	a, b = (json.load(open(f))["tpm"] for f in sys.argv[1:])
	assert a["register_epoch"] == b["register_epoch"]
	assert a["chain"] != b["chain"]
	PY
'

# Another boot's ID bound over /proc hides this boot's record from init.
test_expect_success 'init without a record of this boot leaves the register alone' '
	node_sh edge "cat >/tmp/hidden-record.sh" <<-EOF &&
	echo 00000000-0000-0000-0000-000000000000 >/tmp/boot_id &&
	mount --bind /tmp/boot_id /proc/sys/kernel/random/boot_id &&
	exec $RUNTIME init
	EOF
	rc=0 &&
	on edge "unshare -m sh /tmp/hidden-record.sh" >"$W/hidden" 2>&1 || rc=$? &&
	cat "$W/hidden" >&2 &&
	[ "$rc" != 0 ] &&
	grep -q "^register: written this boot without a record; not binding another before the next boot" \
		"$W/hidden" &&
	status_is hidden.json "s[\"status\"] == \"ok\"" \
		"t[\"init_records\"] == 1" \
		"t[\"chain_matches_eventlog\"] is True" &&
	python3 - "$W/loaded.json" "$W/hidden.json" <<-\PY
	import json, sys
	a, b = (json.load(open(f))["tpm"] for f in sys.argv[1:])
	assert a["register_epoch"] == b["register_epoch"]
	assert a["chain"] == b["chain"]
	PY
'

test_expect_success 'the node gives no evidence' '
	refused attest "attest --nonce=00112233445566778899aabbccddeeff" 1 &&
	grep -Fqx "attest: this target has no TPM to sign evidence with (tpm.mode = none)" \
		"$W/attest"
'

test_expect_success 'each keepalive carries a signature of the node key and the next number' '
	: >"$LOG/log" &&
	unit_ok edge "$KEEPALIVE" &&
	unit_ok edge "$KEEPALIVE" &&
	keepalives first &&
	python3 - "$W/first" <<-\PY
	import sys
	(boot, one), (again, two) = [line.split() for line in open(sys.argv[1])]
	assert boot == again and int(boot) > 2 ** 31, (boot, again)
	assert int(two) == int(one) + 1, (one, two)
	PY
'

# The collector gets the last keepalive again, with another verdict in the
# body the signature was made for.
test_expect_success 'a keepalive whose body was changed does not verify' '
	python3 - "$LOG" "$(cat "$W/mock.port")" <<-\PY &&
	import json, pathlib, ssl, sys, urllib.request
	log = pathlib.Path(sys.argv[1])
	sent = max((p for p in log.glob("*-request")
	            if b"shirudo.signature" in p.read_bytes()),
	           key=lambda p: int(p.name.split("-")[0]))
	doc = json.loads(sent.read_bytes())
	record = doc["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0]
	body = record["body"]["stringValue"]
	assert "\"verdict\":\"ok\"" in body, body
	record["body"]["stringValue"] = body.replace(
	    "\"verdict\":\"ok\"", "\"verdict\":\"degraded\"")
	bearer = sent.with_name(sent.name.replace("request", "bearer")).read_text()
	context = ssl.create_default_context()
	context.check_hostname = False
	context.verify_mode = ssl.CERT_NONE
	urllib.request.urlopen(urllib.request.Request(
	    f"https://127.0.0.1:{sys.argv[2]}/v1/logs", json.dumps(doc).encode(),
	    {"Authorization": f"Bearer {bearer}"}), context=context)
	PY
	tail -n 2 "$LOG/log" | grep -q "^keepalive: boot=[0-9]* seq=[0-9]* refused$"
'

# The three requests the mock took: two keepalives and the changed one.
test_expect_success 'the backend refuses the keepalives of a node key it does not hold' '
	ch "DROP DATABASE IF EXISTS shirudo SYNC" &&
	ch "DROP DATABASE IF EXISTS otel SYNC" &&
	stack_backend_schema "$BACKEND" &&
	ch "INSERT INTO shirudo.settings (stale_seconds, stuck_seconds, window)
		VALUES (600, 3600, 7)" &&
	version=$(on edge "$RUNTIME version --version-id") &&
	ch "INSERT INTO shirudo.expected_builds (version_id, note)
		VALUES ('\''$version'\'', '\''t9134'\'')" &&
	ch "INSERT INTO shirudo.tenants (tenant) VALUES ('\''$TREE_TENANT'\'')" &&
	tree_ingest &&
	test "$(forward)" = 3 &&
	ch_wait "SELECT count() FROM shirudo.rejected" 3 &&
	test "$(ch "SELECT DISTINCT reason, ak_name FROM shirudo.rejected")" = \
		"$(printf "unknown_key\t")" &&
	test "$(ch "SELECT count() FROM shirudo.keepalive")" = 0 &&
	test "$(ch "SELECT count() FROM shirudo.nodes")" = 0
'

# The key is what the node's enrollment request carried.
test_expect_success 'the backend files them under the node key once it holds it' '
	python3 - "$LOG" >"$W/node-key" <<-\PY &&
	import json, pathlib, sys
	for p in pathlib.Path(sys.argv[1]).glob("*-request"):
	    try:
	        doc = json.loads(p.read_bytes())
	    except ValueError:
	        continue
	    if doc.get("schema") == "shirudo.node.enroll/1":
	        print(doc["public_key"])
	        break
	PY
	grep -q . "$W/node-key" &&
	ch "INSERT INTO shirudo.node_keys (node_key, public_key, tenant)
		SELECT lower(hex(SHA256(base64Decode(key)))), key, '\''$TREE_TENANT'\''
		FROM (SELECT '\''$(cat "$W/node-key")'\'' AS key)" &&
	ch "SELECT node_key FROM shirudo.node_keys FINAL" >"$W/node-id" &&
	id=$(cat "$W/node-id") &&
	grep -q "key=$id;" "$LOG"/*-request &&
	ch "TRUNCATE TABLE shirudo.rejected" &&
	test "$(forward)" = 3 &&
	ch_wait "SELECT count() FROM shirudo.keepalive FINAL" 2 &&
	ch_wait "SELECT count() FROM shirudo.rejected" 1 &&
	test "$(ch "SELECT reason, ak_name FROM shirudo.rejected")" = \
		"$(printf "bad_signature\t")" &&
	ch "SELECT reset_count, clock FROM shirudo.keepalive FINAL
		WHERE ak_name = '\''$id'\'' AND signed_by = '\''node_key'\''
		AND tenant = '\''$TREE_TENANT'\'' ORDER BY clock
		FORMAT TSV" | tr "\t" " " >"$W/filed" &&
	diff -u "$W/first" "$W/filed" >&2 &&
	test "$(ch "SELECT ak_name, max(ak_public), max(trust) FROM shirudo.nodes
		GROUP BY ak_name")" = \
		"$(printf "%s\t%s\tuntrusted" "$id" "$(cat "$W/node-key")")"
'

# TpmMeasured warns on this node, which check 3 expects of a node key.
test_expect_success 'the backend finds the node healthy at the head of its tree' '
	id=$(cat "$W/node-id") &&
	refresh node_ops_mv node_status_mv &&
	ch "SELECT line FROM shirudo.node_status ARRAY JOIN log AS line
		WHERE ak_name = '\''$id'\'' AND tenant = '\''$TREE_TENANT'\''" >"$W/log" &&
	cat "$W/log" >&2 &&
	grep -q "^1 signed: pass, by a node key, untrusted, " "$W/log" &&
	grep -q "^3 reported: pass, verdict ok, cond 0x5655, flags 0, " "$W/log" &&
	grep -q "^4 chain: pass, " "$W/log" &&
	grep -q "^5 head: pass, seq 1 of 1, " "$W/log" &&
	grep -qx "6 set: pass, 1 loaded" "$W/log" &&
	test "$(ch "SELECT status FROM shirudo.node_status
		WHERE ak_name = '\''$id'\''")" = healthy
'

test_expect_success 'a reboot restores xfs-fix over a register of another epoch' '
	reboot_node &&
	status_is reboot.json "s[\"status\"] == \"ok\"" \
		"t[\"bound_in\"] == \"initrd\"" "t[\"init_records\"] == 1" \
		"t[\"chain_matches_eventlog\"] is True" \
		"[u[\"name\"] for u in s[\"upatches_loaded\"]] == [\"xfs-fix\"]" &&
	python3 - "$W/boot.json" "$W/reboot.json" <<-\PY
	import json, sys
	a, b = (json.load(open(f))["tpm"] for f in sys.argv[1:])
	assert a["register_epoch"] != b["register_epoch"]
	PY
'

# The timer of the new boot may have sent some before the unit is started.
test_expect_success 'the keepalives of the next boot count on from 1 under a higher boot count' '
	on edge "systemctl stop shirudo-keepalive.timer" &&
	: >"$LOG/log" &&
	unit_ok edge "$KEEPALIVE" &&
	keepalives second &&
	python3 - "$W/first" "$W/second" <<-\PY
	import sys
	first, second = ([tuple(map(int, line.split())) for line in open(f)]
	                 for f in sys.argv[1:])
	assert second[-1][0] == first[-1][0] + 1, (first, second)
	assert second[-1][1] < 20, second
	PY
'

# The first boot's keepalives go to the backend again with the next boot's.
test_expect_success 'the newest record at the backend is the one of the later boot' '
	id=$(cat "$W/node-id") &&
	tail -n 1 "$W/second" >"$W/newest" &&
	forward >&2 &&
	ch_wait "SELECT reset_count, clock FROM shirudo.keepalive_latest FINAL
		WHERE ak_name = '\''$id'\'' FORMAT TSV" \
		"$(tr " " "\t" <"$W/newest")" &&
	ch "SELECT reset_count, clock FROM shirudo.keepalive FINAL
		WHERE ak_name = '\''$id'\'' ORDER BY reset_count, clock
		LIMIT 2 FORMAT TSV" | tr "\t" " " >"$W/kept" &&
	diff -u "$W/first" "$W/kept" >&2
'

test_expect_success 'a node whose eventlog records a TPM keeps running locked and tampered' '
	on edge "grep \"\\\"type\\\":\\\"init\\\"\" /var/lib/shirudo/eventlog" \
		>"$W/inits" &&
	tail -n 1 "$W/inits" |
		sed "s/\"register_epoch\":\"[0-9a-f]*\"/\"nv_name\":\"000b\"/" \
			>"$W/tpm-init" &&
	grep -q "\"nv_name\":\"000b\"" "$W/tpm-init" &&
	grep -q "\"name\":\"xfs-fix\"" "$W/tpm-init" &&
	node_sh edge "cat >/var/tmp/shirudo-test-eventlog" <"$W/tpm-init" &&
	reboot_node &&
	status_is rollback.json "s[\"status\"] == \"tampered\"" \
		"s[\"lsm_attached\"] is True" "t[\"rollback\"] is True" \
		"\"TPM\" in s[\"reason\"]" \
		"[u[\"name\"] for u in s[\"upatches_loaded\"]] == [\"xfs-fix\"]" &&
	on edge "$RUNTIME image status" >&2 &&
	refused sync "bpm tree sync" 1 &&
	grep -q "^bpm tree: refused: tpm.mode is none on a target that booted with a TPM" \
		"$W/sync" &&
	enroll_unit_gives_up &&
	refused enroll "attest enroll" 3 &&
	refused update "image update /var/lib/shirudo/images/config-edge" 1
'

test_expect_success 'the locked node sends no keepalive under its node key' '
	on edge "systemctl stop shirudo-keepalive.timer" &&
	: >"$LOG/log" &&
	refused locked "status --otel" 0 &&
	grep -Fq "status: no keepalive from a target that booted with a TPM before and runs without one" \
		"$W/locked" &&
	! grep -q . "$LOG/log"
'

test_done
