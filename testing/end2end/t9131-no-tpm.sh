#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t9131 -- a node without a TPM. It boots the bundle, the kernel and the
# initrd of every other node, and its init fails the pre-flight in the
# initrd on the TPM check alone, before it enrolls a certificate, mounts
# an image or attaches a hook. The node comes up without enforcement and
# status says so. The operator publishes a package signed with the key the
# node trusts, in a tree the node is configured to follow, and the node
# loads it neither through the tree, nor as a package, nor as a upatch.
# It gives no evidence, and sends no keepalive to a collector it reaches.
# Root then writes tpm.mode = none into the settings an init from the root
# file system reads, and init refuses a runtime image that says another
# mode.
#
# end2end/host.sh runs it on the host against a fresh edge node it boots
# with TEST_VM_TPM=0, a registry that holds no tree and the keepalive
# backend. The node activates no config image, so the test writes the
# settings of config-edge to the files a host without one reads.

cd "$(dirname "$0")/.."
. ./test-lib.sh

REPO=$(cd .. && pwd)
E2E=${E2E:-$REPO/build/test-vm/end2end}
FIX=$PWD/fixtures/pipeline
S=$REPO/shirudo
REGISTRY=${REGISTRY:-127.0.0.1:15443}
STACK_NAME=${STACK_NAME:-shirudo-end2end}
TREE=oci://$REGISTRY/shirudo/pipeline-tree
COLLECTOR=https://10.0.2.2:14320
# The binary the initrd runs. The runtime image is not mounted.
SHIRUDO=/usr/local/bin/shirudo
REASON='device:/dev/tpmrm0: No such file or directory (shirudo requires a TPM 2.0 at tpm.tcti)'
CLICKHOUSE_CLIENT="docker exec -i $STACK_NAME-backend-clickhouse clickhouse-client"
export CLICKHOUSE_CLIENT

[ -n "${END2END_BACKEND-}" ] && [ -n "${END2END_KEYS-}" ] ||
	test_skip_all "end2end/host.sh runs it on a node without a TPM"
KEYS=$END2END_KEYS
command -v docker >/dev/null 2>&1 || test_skip_all "no docker"
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
[ -s "$E2E/ca.pem" ] || test_skip_all "no registry and collector CA in $E2E"
. ./vm/stack-lib.sh
. ./end2end/node-lib.sh
. ./end2end/pipeline-lib.sh
node_wait edge 0 || test_skip_all "the node without a TPM is not up"
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT

# Run shirudo with the arguments $2 in the node, its output in $W/$1, and
# check that it exits with status 1. The registry's CA is what the unit of
# a tree sync gets from /etc/shirudo/bpm/environment.
refused() {
	rc=0
	on edge "BPM_OCI_CA_FILE=/etc/shirudo/end2end-ca.pem $SHIRUDO $2" \
		>"$W/$1" 2>&1 || rc=$?
	cat "$W/$1" >&2
	test "$rc" = 1
}

# The node holds nothing init or a load leaves: no private bpffs, no
# mounted image, no certificate in the bpf keyring and no record.
untouched() {
	on edge "test ! -e /run/shirudo/bpffs &&
		! mountpoint -q /run/shirudo/runtime &&
		! mountpoint -q /run/shirudo/config &&
		grep -Eq \"keyring +[.]bpf: empty\" /proc/keys &&
		test ! -e /var/lib/shirudo/eventlog &&
		test ! -e /var/lib/shirudo/upatches"
}

test_expect_success 'the node has no TPM and the certificate of the operator' '
	on edge "test ! -e /dev/tpm0 && test ! -e /dev/tpmrm0" &&
	on edge "cat /var/lib/shirudo/keys/cert.der" >"$W/cert.der" &&
	cmp "$KEYS/cert.der" "$W/cert.der"
'

test_expect_success 'init in the initrd fails the TPM check and no other' '
	on edge "journalctl -b -u shirudo-initrd.service --no-pager -o cat" \
		>"$W/journal" &&
	grep -qx "init: pre-flight failed, 1 of [0-9]* checks" "$W/journal" &&
	grep "^  FAIL " "$W/journal" >"$W/failed" &&
	printf "  FAIL  a TPM 2.0 answers: %s\n" "$REASON" >"$W/expect" &&
	diff -u "$W/expect" "$W/failed" >&2 &&
	untouched
'

test_expect_success 'init in the root file system is refused the same way' '
	refused init init &&
	grep -Fqx "  FAIL  a TPM 2.0 answers: $REASON" "$W/init" &&
	untouched
'

test_expect_success 'status reports the node as lsm-off with no TPM' '
	on edge "$SHIRUDO status --json" >"$W/status.json" &&
	python3 - "$W/status.json" <<-\PY
	import json, sys
	status = json.load(open(sys.argv[1]))
	assert status["status"] == "lsm-off", status["status"]
	assert status["initialized"] is None, status["initialized"]
	assert status["lsm_attached"] is False, status["lsm_attached"]
	assert status["upatches_loaded"] == [], status["upatches_loaded"]
	tpm = status["tpm"]
	assert tpm["reachable"] is False, tpm
	assert tpm["register_bound"] is False, tpm
	PY
'

test_expect_success 'the operator publishes a signed package in the tree of the node' '
	packages_build 1.0.0/xfs-fix &&
	"$S" bpm tree create "$TREE" --tree-id pipeline --keys-dir "$KEYS" >&2 &&
	"$S" bpm tree append "$W/pkg/1.0.0/xfs-fix-1.0.0.bee" "$TREE" \
		--keys-dir "$KEYS" --tree-id pipeline >&2 &&
	node_reach edge &&
	printf "endpoint = %s\nreference = stable\n" "$TREE" |
		node_sh edge "cat >/etc/shirudo/bpm/upatch-tree.conf" &&
	on edge "echo role=edge >/etc/shirudo/node.labels"
'

# The unit has the mount of the runtime image as a condition, so systemd
# leaves it out. A sync by hand fetches the tree, whose signature the node
# accepts, and stops at the load of its one operation.
test_expect_success 'the tree sync unit does not run and a sync by hand loads nothing' '
	on edge "systemctl start shirudo-bpm-tree-sync.service &&
		systemctl show -p ConditionResult shirudo-bpm-tree-sync.service" \
		>"$W/unit" &&
	grep -qx ConditionResult=no "$W/unit" &&
	refused sync "bpm tree sync" &&
	grep -Eq "^upatch load: cannot take the register lock: .*[(]category: tpm_error[)]; nothing loaded$" \
		"$W/sync" &&
	grep -q "^bpm tree sync: upatch_install failed at seq 1, operation xfs-fix" \
		"$W/sync" &&
	on edge "$SHIRUDO status --json" >"$W/status.json" &&
	python3 - "$W/status.json" <<-\PY &&
	import json, sys
	status = json.load(open(sys.argv[1]))
	assert status["upatches_loaded"] == [], status["upatches_loaded"]
	assert status["upatch_tree"]["last_seq"] == 0, status["upatch_tree"]
	PY
	untouched
'

test_expect_success 'the node refuses the signed package and its upatch' '
	node_sh edge "cat >/root/xfs-fix.bee" <"$W/pkg/1.0.0/xfs-fix-1.0.0.bee" &&
	node_sh edge "cat >/root/xfs-fix.upatch" \
		<"$W/pkg/1.0.0/xfs-fix-1.0.0/upatches/xfs-fix.upatch" &&
	refused install "bpm install /root/xfs-fix.bee" &&
	grep -Fq "enforcement is not active; run \`shirudo init\` first" \
		"$W/install" &&
	refused load "upatch load /root/xfs-fix.upatch" &&
	grep -Fq "no trust anchor frozen this boot" "$W/load" &&
	untouched
'

test_expect_success 'the node gives no evidence' '
	refused attest "attest --nonce=$(openssl rand -hex 16)" &&
	grep -Fqx "attest: no TPM answered (tpm_error)" "$W/attest" &&
	! grep -q "[{]" "$W/attest"
'

# The collector answers the node, so the missing quote is what keeps the
# keepalive back.
test_expect_success 'the node sends no keepalive to the collector it reaches' '
	on edge "echo map_export.otel_endpoint = $COLLECTOR \
		>>/etc/shirudo/shirudo.conf" &&
	on edge "curl -s -o /dev/null -w \"%{http_code}\" \
		--cacert /etc/shirudo/end2end-ca.pem \
		-H \"Content-Type: application/json\" -d \"{}\" \
		$COLLECTOR/v1/logs" >"$W/http" &&
	test "$(cat "$W/http")" = 200 &&
	refused otel "status --otel" &&
	grep -Eq "^status: quote the keepalive: .*; nothing is sent$" "$W/otel" &&
	boot=$(on edge cat /proc/sys/kernel/random/boot_id) &&
	test "$(ch "SELECT count() FROM shirudo.keepalive
		WHERE boot_id = '\''$boot'\''")" = 0
'

# It runs last: an init that gets past its pre-flight leaves the private
# bpffs mounted.
test_expect_success 'init refuses tpm.mode = none of root over the runtime image of this boot' '
	on edge "cp /etc/shirudo/shirudo.conf /root/shirudo.conf.booted &&
		grep -qx \"tpm.mode = required\" /etc/shirudo/shirudo.conf &&
		sed -i \"s/^tpm.mode = required\$/tpm.mode = none/\" \
			/etc/shirudo/shirudo.conf" &&
	refused mode init &&
	on edge "cp /root/shirudo.conf.booted /etc/shirudo/shirudo.conf" &&
	grep -Fqx "  NOTE  a TPM 2.0 answers: tpm.mode = none" "$W/mode" &&
	grep -Fqx "image: tpm.mode is required in /run/shirudo/runtime/etc/shirudo/shirudo.conf, but this boot uses none" \
		"$W/mode" &&
	on edge "! mountpoint -q /run/shirudo/runtime &&
		test ! -e /run/shirudo/bpffs/lsm_link &&
		test ! -e /run/shirudo/bpffs/register &&
		grep -Eq \"keyring +[.]bpf: empty\" /proc/keys &&
		test ! -e /var/lib/shirudo/eventlog" &&
	on edge "$SHIRUDO status --json" >"$W/status.json" &&
	python3 - "$W/status.json" <<-\PY
	import json, sys
	status = json.load(open(sys.argv[1]))
	assert status["status"] == "lsm-off", status["status"]
	assert status["lsm_attached"] is False, status["lsm_attached"]
	PY
'

test_done
