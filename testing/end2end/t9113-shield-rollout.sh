#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t9113 -- a shield rolled out and taken back, as an operator does it for
# an advisory against a platform. A new tree takes the java-agent upatch,
# which runs the Java shields, as its first operation. The java-base64
# shield is published to a namespace and listed by the backend as
# available, the tree takes it by its reference and digest, the node
# pulls it and a JVM a user manager starts refuses the crafted input by
# the guard. The operator then deletes it from the tree, as once the
# platform is fixed, and the node retires it: a JVM started after that
# runs without the guard.
#
# The java-pqc-tls shield then takes the same way on the same node, as
# the tree's fourth and fifth operations, checked against the peers t9115
# checks tls-pqc-kex with: OpenSSL servers and clients that offer hybrid
# and classical groups, X25519 alone, P-384 alone, or TLS 1.2 at most.
# Without the shield a JVM, as a client on the context any code gets and
# on one pinned to SunJSSE, and as a server, takes each of them. Once the
# node has it, a JVM a user manager starts does its TLS on BouncyCastle
# and completes a handshake only in TLS 1.3 with X25519MLKEM768, and so
# does a JVM that ran before the load, which the load has apply the index
# of shields again. Once the node retires it, a JVM started after that and
# the one that kept running are back on SunJSSE and take every peer
# again. The JDK of the node negotiates X25519MLKEM768 itself, so the
# class of the socket, not the group, says whether the shield ran.
#
# end2end/host.sh runs it on the host after t9121, as root, against a
# third fresh edge node and a registry that holds no tree, with the
# jars the operator VM built in $E2E/shield.

cd "$(dirname "$0")/.."
. ./test-lib.sh

REPO=$(cd .. && pwd)
E2E=${E2E:-$REPO/build/test-vm/end2end}
S=$REPO/shirudo
CHECKS=$PWD/end2end/pipeline_checks.py
REGISTRY=${REGISTRY:-127.0.0.1:15443}
STACK_NAME=${STACK_NAME:-shirudo-end2end}
NAMESPACE=oci://$REGISTRY/shields
REPOSITORY=shirudo/pipeline-tree
TREE=oci://$REGISTRY/$REPOSITORY
TREE_ID=pipeline-tree
SHIELD=java-base64
JAVA_AGENT=java-agent
VERSION=1.0.0
RUNTIME=/usr/local/bin/shirudo-runtime
STATE=/var/lib/shirudo/bpm/upatch-tree
AGENT=/run/shirudo-java/$SHIELD.jar
PQC=java-pqc-tls
PQC_AGENT=/run/shirudo-java/$PQC.jar
INDEX=/run/shirudo-java/index
# The option JAVA_TOOL_OPTIONS hands a JVM, as a pattern.
OPTION='-javaagent:/run/shirudo-java/java-agent\.jar=2:shirudo\.agent=[0-9a-f]\{64\}'
CLICKHOUSE_CLIENT="docker exec -i $STACK_NAME-backend-clickhouse clickhouse-client"
export CLICKHOUSE_CLIENT

[ -n "${END2END_BACKEND-}" ] && [ -n "${END2END_KEYS-}" ] ||
	test_skip_all "end2end/host.sh runs it after t9121, with a keepalive backend"
BACKEND=$END2END_BACKEND
KEYS=$END2END_KEYS
command -v docker >/dev/null 2>&1 || test_skip_all "no docker"
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
[ -s "$E2E/ca.pem" ] || test_skip_all "no registry and collector CA in $E2E"
[ -s "${TEST_VM_HOST_BUNDLE-}/fixtures/idle-shield.jar" ] ||
	test_skip_all "the bundle has no idle-shield.jar"
for jar in "$JAVA_AGENT.jar" "$SHIELD.jar" "$PQC.jar" badDecoder.jar pqcTlsProbe.jar pqcTlsServer.jar; do
	[ -s "$E2E/shield/$jar" ] ||
		test_skip_all "the operator VM built no $jar in $E2E/shield"
done
. ./vm/stack-lib.sh
. ./end2end/node-lib.sh
. ./end2end/pipeline-lib.sh
node_wait edge 0 || test_skip_all "the fresh edge node is not up"
W=$(mktemp -d)
PLAIN_JVM="sh /workspace/shirudo/testing/end2end/java_full_jvm.sh"
trap 'on edge "$PLAIN_JVM stop" >/dev/null 2>&1 || :; rm -rf "$W"' EXIT
# The node mounts the checkout, and E2E with it.
NODE_JAR=/mnt/shirudo-src/${E2E#"$REPO"/}/shield/badDecoder.jar
NODE_PROBE=/mnt/shirudo-src/${E2E#"$REPO"/}/shield/pqcTlsProbe.jar
NODE_SERVER=/mnt/shirudo-src/${E2E#"$REPO"/}/shield/pqcTlsServer.jar
# The idle JVM of the bundle, which sleeps.
NODE_IDLE=/mnt/shirudo-src/${TEST_VM_HOST_BUNDLE#"$REPO"/}/fixtures/idle-shield.jar

# The SHA-256 of the jar the node has installed for the shield $1, by
# default java-base64.
agent_sha256() {
	on edge "sha256sum ${1:-$AGENT}" | cut -d " " -f 1
}

# Run badDecoder in a JVM a user manager of the node starts now, and
# write what it printed to $W/jvm.
jvm() {
	on edge "sh /workspace/shirudo/testing/end2end/guarded-jvm.sh $NODE_JAR" \
		>"$W/jvm"
}

# Make the handshakes of pqc_tls_jvm.sh $1 on the node and write its
# lines to $W/tls: client runs pqcTlsProbe in a JVM a user manager starts
# now, server runs pqcTlsServer that way, and resident has the probe that
# resident-start started before the load make them again.
tls() {
	case $1 in
	client) set -- client "$NODE_PROBE" ;;
	server) set -- server "$NODE_SERVER" ;;
	resident-start) set -- resident-start "$NODE_PROBE" ;;
	esac
	on edge "sh /workspace/shirudo/testing/end2end/pqc_tls_jvm.sh $*" >"$W/tls"
}

# What a JVM on SunJSSE makes of every peer, as a client: each handshake
# goes through. A server of TLS 1.2 does not print the group.
sun_client() {
	cat <<-\EOT
	default any sun TLSv1.3 X25519MLKEM768
	default pinned sun TLSv1.3 X25519MLKEM768
	x25519 any sun TLSv1.3 X25519
	x25519 pinned sun TLSv1.3 X25519
	p384 any sun TLSv1.3 secp384r1
	p384 pinned sun TLSv1.3 secp384r1
	tls12 any sun TLSv1.2 -
	tls12 pinned sun TLSv1.2 -
	EOT
}

# And as a server.
sun_server() {
	cat <<-\EOT
	default server sun TLSv1.3 X25519MLKEM768
	x25519 server sun TLSv1.3 X25519
	p384 server sun TLSv1.3 secp384r1
	tls12 server sun TLSv1.2 X25519
	EOT
}

# What a JVM with java-pqc-tls makes of them, as a client: it completes a
# handshake only with the peer that offers a hybrid group.
pqc_client() {
	cat <<-\EOT
	default any bc TLSv1.3 X25519MLKEM768
	default pinned bc TLSv1.3 X25519MLKEM768
	x25519 any refused
	x25519 pinned refused
	p384 any refused
	p384 pinned refused
	tls12 any refused
	tls12 pinned refused
	EOT
}

# The first line of $W/tls says that the JVM started with java-agent,
# handed the digest of the index of shields.
picked_up() {
	sed -n 1p "$W/tls" | grep -qx "Picked up JAVA_TOOL_OPTIONS: $OPTION"
}

# Whether the node's index of shields names the shield $1.
indexed() {
	on edge "grep -q \"^shield $1 \" $INDEX"
}

test_expect_success 'the node has followed no tree, and the registry holds no tree and no shield' '
	on edge "[ ! -e $STATE/state.json ] && [ ! -e $STATE/outcomes ]" &&
	on edge "[ ! -e $AGENT ] && [ ! -e $PQC_AGENT ] && [ ! -e $INDEX ]" &&
	test "$(manifest_status "$REPOSITORY/manifests/stable")" = 404 &&
	test "$(manifest_status shields/bpm-index/manifests/stable)" = 404
'

test_expect_success 'the backend starts empty' '
	ch "DROP DATABASE IF EXISTS shirudo SYNC" &&
	ch "DROP DATABASE IF EXISTS otel SYNC" &&
	stack_backend_schema "$BACKEND" &&
	ch "INSERT INTO shirudo.settings (stale_seconds, stuck_seconds, window)
		VALUES (600, 3600, 7)" &&
	version=$(on edge "$RUNTIME version --version-id") &&
	ch "INSERT INTO shirudo.expected_builds (version_id, note)
		VALUES ('\''$version'\'', '\''t9113'\'')" &&
	test "$(ch "SELECT count() FROM shirudo.shield_catalog")" = 0
'

test_expect_success 'the node trusts the CA and reaches the registry' '
	node_reach edge
'

test_expect_success 'without the shield, the JDK refuses the crafted input itself' '
	jvm &&
	grep -q "^badDecoder: no guard, the JDK refused: " "$W/jvm" &&
	grep -qx "status 1" "$W/jvm"
'

test_expect_success 'without java-pqc-tls, a JVM client takes every peer, on SunJSSE' '
	tls client &&
	sun_client | diff -u - "$W/tls" >&2
'

test_expect_success 'without it, a JVM server takes every client, on SunJSSE' '
	tls server &&
	sun_server | diff -u - "$W/tls" >&2
'

test_expect_success 'a JVM that keeps running starts before java-pqc-tls, and takes every peer' '
	tls resident-start &&
	tls resident &&
	sun_client | diff -u - "$W/tls" >&2
'

# The packages are staged without their build.sh, so that put-shields
# signs the jars the operator VM built: the host needs no JDK. java-agent
# is no shield, and stays out of the backend's catalog.
test_expect_success 'the operator creates the tree with java-agent' '
	mkdir -p "$W/pkg/$JAVA_AGENT" &&
	cp "$REPO/upatches/$JAVA_AGENT/Beefile" "$E2E/shield/$JAVA_AGENT.jar" \
		"$W/pkg/$JAVA_AGENT/" &&
	SHIRUDO=$S "$REPO/tools/put-shields" --version "$VERSION" --keys-dir "$KEYS" \
		--catalog "$W/agent.json" --new-index "$NAMESPACE" "$W/pkg/$JAVA_AGENT" \
		>"$W/append" &&
	tree_append_pushed &&
	test "$(manifest_status "$REPOSITORY/manifests/stable")" = 200 &&
	tree_ingest &&
	printf "%s\t1\tadd\t%s\n" "$TREE_ID" "$JAVA_AGENT" >"$W/ops" &&
	ch_cmp "SELECT tree_id, seq, op, id FROM shirudo.tree_ops FINAL
		ORDER BY seq" "$W/ops"
'

test_expect_success 'the node pulls the tree and installs java-agent and an index of no shield' '
	sync_to 1 1 &&
	on edge "grep -qF -- -javaagent:/run/shirudo-java/$JAVA_AGENT.jar= /run/environment.d/shirudo.conf" &&
	! indexed "[^ ]*"
'

test_expect_success 'the operator publishes the shield, and the backend lists it as available' '
	mkdir -p "$W/pkg/$SHIELD" &&
	cp "$REPO/upatches/$SHIELD/Beefile" "$E2E/shield/$SHIELD.jar" "$W/pkg/$SHIELD/" &&
	SHIRUDO=$S "$REPO/tools/put-shields" --version "$VERSION" --keys-dir "$KEYS" \
		--catalog "$W/shields.json" "$NAMESPACE" "$W/pkg/$SHIELD" \
		>"$W/append" &&
	read -r _shirudo _bpm _tree _append reference _option digest _rest \
		<"$W/append" &&
	test "$reference" = "$NAMESPACE/$SHIELD:$VERSION" &&
	"$BACKEND/jobs/shields-put" "$W/shields.json" >&2 &&
	printf "%s\t%s\t%s\t%s\n" "$reference" "$SHIELD" "${digest#sha256:}" \
		"['\''CVE-2026-114938'\'']" >"$W/catalog" &&
	ch_cmp "SELECT reference, id, manifest_digest, fixes
		FROM shirudo.shield_catalog FINAL" "$W/catalog"
'

test_expect_success 'the operator adds the shield to the tree' '
	tree_append_pushed &&
	tree_ingest &&
	printf "%s\t2\tadd\t%s\n" "$TREE_ID" "$SHIELD" >>"$W/ops" &&
	ch_cmp "SELECT tree_id, seq, op, id FROM shirudo.tree_ops FINAL
		ORDER BY seq" "$W/ops"
'

test_expect_success 'the node pulls the tree and installs the shield' '
	sync_to 2 "1 2" &&
	sha256sum "$E2E/shield/$SHIELD.jar" | cut -d " " -f 1 >"$W/jar" &&
	test "$(agent_sha256)" = "$(cat "$W/jar")" &&
	indexed "$SHIELD"
'

test_expect_success 'a JVM a user manager starts refuses the crafted input by the guard' '
	jvm &&
	grep -qx "Picked up JAVA_TOOL_OPTIONS: $OPTION" "$W/jvm" &&
	grep -qx "badDecoder: refused by the guard" "$W/jvm" &&
	grep -qx "status 0" "$W/jvm"
'

test_expect_success 'the backend sees the node at the head of the tree, java-agent and the shield loaded' '
	head_report 2 2
'

# A delete loads nothing, so it has nothing to take out of a JVM that
# runs no agent, and does not hand it one.
test_expect_success 'a JVM starts on the node without the agent' '
	on edge "$PLAIN_JVM start plain $NODE_IDLE" &&
	on edge "$PLAIN_JVM ready plain" &&
	on edge "$PLAIN_JVM plain plain"
'

test_expect_success 'the operator deletes the shield from the tree' '
	tree_append_pushed delete &&
	tree_ingest &&
	printf "%s\t3\tdelete\t%s\n" "$TREE_ID" "$SHIELD" >>"$W/ops" &&
	ch_cmp "SELECT tree_id, seq, op, id FROM shirudo.tree_ops FINAL
		ORDER BY seq" "$W/ops"
'

# An unload leaves a placeholder jar in the place of the shield's.
test_expect_success 'the node pulls the delete and retires the shield' '
	sync_to 3 "1 2 3" &&
	sha256sum "$E2E/shield/$SHIELD.jar" | cut -d " " -f 1 >"$W/jar" &&
	retired=$(agent_sha256) &&
	test -n "$retired" && test "$retired" != "$(cat "$W/jar")" &&
	! indexed "$SHIELD"
'

test_expect_success 'the delete left the JVM without the agent alone' '
	on edge "$PLAIN_JVM plain plain" &&
	on edge "$PLAIN_JVM stop"
'

test_expect_success 'a JVM started after it runs without the guard' '
	jvm &&
	grep -qx "Picked up JAVA_TOOL_OPTIONS: $OPTION" "$W/jvm" &&
	grep -q "^badDecoder: no guard, the JDK refused: " "$W/jvm" &&
	grep -qx "status 1" "$W/jvm"
'

test_expect_success 'the backend sees the node at the delete, java-agent loaded' '
	head_report 3 1
'

# The second shield has no [upatches.tree] entry in the tree, whose
# put-shields would run its build.sh, which needs the network. The test
# gives it one.
test_expect_success 'the operator publishes java-pqc-tls, and the backend lists both shields' '
	mkdir -p "$W/pkg/$PQC" &&
	cp "$REPO/upatches/$PQC/Beefile" "$E2E/shield/$PQC.jar" "$W/pkg/$PQC/" &&
	printf "\n[upatches.tree]\nid = \"%s\"\n" "$PQC" >>"$W/pkg/$PQC/Beefile" &&
	SHIRUDO=$S "$REPO/tools/put-shields" --version "$VERSION" --keys-dir "$KEYS" \
		--catalog "$W/shields.json" "$NAMESPACE" "$W/pkg/$PQC" >"$W/append" &&
	read -r _shirudo _bpm _tree _append reference _option digest _rest \
		<"$W/append" &&
	test "$reference" = "$NAMESPACE/$PQC:$VERSION" &&
	"$BACKEND/jobs/shields-put" "$W/shields.json" >&2 &&
	printf "%s\t%s\t%s\t%s\n" "$reference" "$PQC" "${digest#sha256:}" "[]" \
		>>"$W/catalog" &&
	LC_ALL=C sort "$W/catalog" >"$W/catalog.sorted" &&
	ch_cmp "SELECT reference, id, manifest_digest, fixes
		FROM shirudo.shield_catalog FINAL ORDER BY reference" "$W/catalog.sorted"
'

test_expect_success 'the operator adds java-pqc-tls to the tree' '
	tree_append_pushed &&
	tree_ingest &&
	printf "%s\t4\tadd\t%s\n" "$TREE_ID" "$PQC" >>"$W/ops" &&
	ch_cmp "SELECT tree_id, seq, op, id FROM shirudo.tree_ops FINAL
		ORDER BY seq" "$W/ops"
'

test_expect_success 'the node pulls it and installs the shield' '
	sync_to 4 "1 2 3 4" &&
	sha256sum "$E2E/shield/$PQC.jar" | cut -d " " -f 1 >"$W/jar" &&
	test "$(agent_sha256 "$PQC_AGENT")" = "$(cat "$W/jar")" &&
	indexed "$PQC"
'

test_expect_success 'a JVM client a user manager starts completes a handshake only in TLS 1.3 with ML-KEM' '
	tls client &&
	picked_up &&
	pqc_client >"$W/expected" &&
	sed 1d "$W/tls" | diff -u "$W/expected" - >&2
'

test_expect_success 'and a JVM server too' '
	tls server &&
	picked_up &&
	cat >"$W/expected" <<-EOT &&
	default server bc TLSv1.3 X25519MLKEM768
	x25519 server refused
	p384 server refused
	tls12 server refused
	EOT
	sed 1d "$W/tls" | diff -u "$W/expected" - >&2
'

# It started before java-agent loaded, which had it load the agent, and
# the load of the shield had the agent apply the index again.
test_expect_success 'the JVM that ran at the load completes a handshake only with ML-KEM too' '
	tls resident &&
	pqc_client | diff -u - "$W/tls" >&2
'

test_expect_success 'the backend sees the node at the head of the tree, java-agent and java-pqc-tls loaded' '
	head_report 4 2
'

test_expect_success 'a JVM the shield runs in reports its pin rewrites, and ClickHouse has them' '
	on edge ". /etc/shirudo-test-vm.env &&
		$RUNTIME upatch load \"\$SHIRUDO_TEST_FIXTURES_DIR/metrics-bridge.upatch\" &&
		JAVA_TOOL_OPTIONS= && . /run/environment.d/shirudo.conf &&
		systemd-run --unit=shield-hit-probe -p Type=exec \
			--setenv=JAVA_TOOL_OPTIONS=\"\$JAVA_TOOL_OPTIONS\" \
			java -jar $NODE_PROBE hits 14441" &&
	hit_cgroup=$(on edge "stat -c %i \"/sys/fs/cgroup\$(systemctl show -p ControlGroup --value shield-hit-probe.service)\"") &&
	test "$hit_cgroup" -gt 0 &&
	on edge "i=0; until ss -ltn | grep -q \":14441 \"; do
		i=\$((i + 1)); test \$i -lt 100 || exit 1; sleep 0.1
	done" &&
	on edge "sh /workspace/shirudo/testing/end2end/pqc_tls_jvm.sh hits 7" &&
	on edge "set -a && . /etc/shirudo/map-export.env &&
		$RUNTIME upatch map metrics-bridge metrics --otel" &&
	quote=$(printf "\047") &&
	ch_wait "SELECT toUInt32(max(Value)) FROM otel.otel_metrics_sum
		WHERE MetricName = ${quote}shirudo.app.pqctls.pin_rewrites${quote}
		AND Attributes[${quote}cgroup_id${quote}] = ${quote}$hit_cgroup${quote}" 7 &&
	on edge ". /etc/shirudo-test-vm.env &&
		systemctl stop shield-hit-probe.service &&
		$RUNTIME upatch unload \"\$SHIRUDO_TEST_FIXTURES_DIR/metrics-bridge.unload.upatch\""
'

test_expect_success 'the operator deletes java-pqc-tls from the tree' '
	tree_append_pushed delete &&
	tree_ingest &&
	printf "%s\t5\tdelete\t%s\n" "$TREE_ID" "$PQC" >>"$W/ops" &&
	ch_cmp "SELECT tree_id, seq, op, id FROM shirudo.tree_ops FINAL
		ORDER BY seq" "$W/ops"
'

test_expect_success 'the node pulls the delete and retires the shield' '
	sync_to 5 "1 2 3 4 5" &&
	retired=$(agent_sha256 "$PQC_AGENT") &&
	test -n "$retired" && test "$retired" != "$(cat "$W/jar")" &&
	! indexed "$PQC"
'

# java-agent stays, so the JVM still starts with the agent, and the index
# it applies names no shield.
test_expect_success 'a JVM started after it takes every peer again, on SunJSSE' '
	tls client &&
	picked_up &&
	sun_client >"$W/expected" &&
	sed 1d "$W/tls" | diff -u "$W/expected" - >&2 &&
	tls server &&
	picked_up &&
	sun_server >"$W/expected" &&
	sed 1d "$W/tls" | diff -u "$W/expected" - >&2
'

# The delete had the JVM apply the index without the shield, which put
# the JDK's TLS back.
test_expect_success 'the JVM that ran through the load and the delete is back on SunJSSE' '
	tls resident &&
	sun_client | diff -u - "$W/tls" >&2 &&
	tls resident-stop
'

test_expect_success 'the backend sees the node at the second delete, java-agent loaded' '
	head_report 5 1
'

test_done
