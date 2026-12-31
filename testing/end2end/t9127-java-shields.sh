#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t9127 -- every Java shield at once, in one java-agent, on the node t9113
# left with java-agent loaded and no shield. The operator appends
# java-base64, java-pqc-tls and java-sql-inj to the tree and the node
# loads all three in one sync. A JVM a user manager starts then runs the
# three, and so does a JVM that ran before the sync, which the sync had
# load the agent again. The operator deletes java-sql-inj: both JVMs run
# the statement the shield blocked, and keep the two other shields. The
# operator then replaces java-agent with a release of another payload, a
# delete and an add in one sync: the JVM that keeps running swaps the
# agent for the new one, which installs the two shields again. The
# operator adds java-sql-inj again in a release whose manifest says
# Shirudo-Shield-Affects: ..8. Both JVMs run a later Java, so the agent
# skips the shield there: the statement runs, and each JVM still reports
# the digest of the index that names the shield. Last, java-base64 lands
# before java-agent: the operator deletes both, and a JVM that has never
# run the agent starts. One sync loads java-base64, which no JVM runs
# yet, and a later one java-agent, which brings the shields to that JVM
# and to one started after it.
#
# javaShields.jar reports each shield by what it does: the guard of
# java-base64 refuses its Base64 input, java-pqc-tls puts BCJSSE first,
# for a context pinned to SunJSSE too, and java-sql-inj blocks a JDBC
# statement with OR 1=1. Its last line is the digest of the index of
# shields the agent in the JVM applied.
#
# end2end/host.sh runs it on the host after t9113, as root, against the
# same edge node and tree, with the jars the operator VM built in
# $E2E/shield.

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
JAVA_AGENT=java-agent
SHIELDS="java-base64 java-pqc-tls java-sql-inj"
VERSION=1.1.0
RUNTIME=/usr/local/bin/shirudo-runtime
STATE=/var/lib/shirudo/bpm/upatch-tree
INDEX=/run/shirudo-java/index
JVM=/workspace/shirudo/testing/end2end
CLICKHOUSE_CLIENT="docker exec -i $STACK_NAME-backend-clickhouse clickhouse-client"
export CLICKHOUSE_CLIENT

[ -n "${END2END_BACKEND-}" ] && [ -n "${END2END_KEYS-}" ] ||
	test_skip_all "end2end/host.sh runs it after t9113, with a keepalive backend"
BACKEND=$END2END_BACKEND
KEYS=$END2END_KEYS
command -v docker >/dev/null 2>&1 || test_skip_all "no docker"
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
[ -s "$E2E/ca.pem" ] || test_skip_all "no registry and collector CA in $E2E"
for jar in "$JAVA_AGENT-next.jar" java-base64.jar java-pqc-tls.jar java-sql-inj.jar javaShields.jar; do
	[ -s "$E2E/shield/$jar" ] ||
		test_skip_all "the operator VM built no $jar in $E2E/shield"
done
. ./vm/stack-lib.sh
. ./end2end/node-lib.sh
. ./end2end/pipeline-lib.sh
node_wait edge 0 || test_skip_all "the edge node is not up"
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
# The node mounts the checkout, and E2E with it.
NODE_PROBE=/mnt/shirudo-src/${E2E#"$REPO"/}/shield/javaShields.jar

# What javaShields.jar reported, in $W/jvm: once in a JVM a user manager
# starts now, or by the JVM that keeps running. The lines of the agent
# and the shields as they install go to the journal or before the
# probe's, and are left out.
once() {
	on edge "sh $JVM/guarded-jvm.sh $NODE_PROBE" >"$W/jvm.all" &&
	grep -E '^(base64|tls|sql|agent) ' "$W/jvm.all" >"$W/jvm"
}

resident() {
	on edge "sh $JVM/java_shields_jvm.sh resident" >"$W/jvm"
}

# The lines of a JVM that runs the shields $1, a list of "base64",
# "pqc" and "sql", with the index whose digest is $2, or "none".
expect() {
	case " $1 " in
	*" base64 "*) echo "base64 guard" ;;
	*) echo "base64 jdk" ;;
	esac
	case " $1 " in
	*" pqc "*) echo "tls BCJSSE BCJSSE" ;;
	*) echo "tls SunJSSE SunJSSE" ;;
	esac
	case " $1 " in
	*" sql "*) echo "sql blocked" ;;
	*) echo "sql ran" ;;
	esac
	echo "agent $2"
}

# The digest of the node's index of shields.
index_digest() {
	on edge "sha256sum $INDEX" | cut -d " " -f 1
}

# Whether the node's index of shields names the shield $1.
indexed() {
	on edge "grep -q \"^shield $1 \" $INDEX"
}

# Append the add, or the operation $2, of the package put-shields
# published as its tree entry $1, and load the tree into the backend.
append() {
	cp "$W/append-$1" "$W/append" &&
	tree_append_pushed ${2:-} &&
	tree_ingest
}

# Stage the package of upatches/$1 with the jar $2 and a tree entry, and
# publish it with put-shields as version $3, or $VERSION. The packages are staged
# without their build.sh, so that put-shields signs the jars the
# operator VM built: the host needs no JDK. The [[files]] of a package,
# such as the application java-sql-inj ships, are left out: the operator
# VM builds the shields alone, and the tree entry has to follow the
# upatch it belongs to.
publish() {
	rm -rf "$W/pkg/$1" &&
	mkdir -p "$W/pkg/$1" &&
	sed "/^\[\[files\]\]/,\$d" "$REPO/upatches/$1/Beefile" >"$W/pkg/$1/Beefile" &&
	cp "$2" "$W/pkg/$1/$1.jar" &&
	{ grep -q '^\[upatches.tree\]' "$W/pkg/$1/Beefile" ||
		printf "\n[upatches.tree]\nid = \"%s\"\n" "$1" >>"$W/pkg/$1/Beefile"; } &&
	SHIRUDO=$S "$REPO/tools/put-shields" --version "${3:-$VERSION}" --keys-dir "$KEYS" \
		--catalog "$W/catalog-$1.json" "$NAMESPACE" "$W/pkg/$1" >"$W/append-$1"
}

# A copy of the jar $1 in $2 whose manifest says Shirudo-Shield-Affects: $3.
affects_jar() {
	python3 -I - "$@" <<-'PY'
	import sys, zipfile
	src, dst, value = sys.argv[1:]
	with zipfile.ZipFile(src) as zin, zipfile.ZipFile(dst, "w") as zout:
	    for info in zin.infolist():
	        data = zin.read(info)
	        if info.filename == "META-INF/MANIFEST.MF":
	            head = b"Shirudo-Shield-Affects: "
	            lines = data.splitlines(keepends=True)
	            at = [i for i, l in enumerate(lines) if l.startswith(head)][0]
	            eol = lines[at][len(lines[at].rstrip()):]
	            lines[at] = head + value.encode() + eol
	            data = b"".join(lines)
	        zout.writestr(info, data)
	PY
}

# Whether the journal of the user $1 has a line of the agent that skips
# java-sql-inj, within 10 s: journald takes the JVM's stderr as it comes.
skipped_in_journal() {
	tries=0
	until on edge "journalctl --no-pager -o cat _UID=\$(id -u $1)" |
		grep -q "^shirudo agent: skipped: java-sql-inj: Java .* is outside its Shirudo-Shield-Affects \.\.8\$"; do
		tries=$((tries + 1))
		[ "$tries" -lt 10 ] || return 1
		sleep 1
	done
}

test_expect_success 'the node is at the second delete of t9113, java-agent loaded, no shield indexed' '
	on edge cat "$STATE/state.json" >"$W/state.json" &&
	test "$(python3 -c "import json, sys
state = json.load(open(sys.argv[1]))
print(state[\"last_seq\"], state[\"head_seq\"])" "$W/state.json")" = "5 5" &&
	on edge "$RUNTIME upatch list" >"$W/list" &&
	grep -q "^  $JAVA_AGENT  *yes " "$W/list" &&
	! indexed "[^ ]*"
'

test_expect_success 'a JVM started now runs java-agent and no shield' '
	once &&
	expect "" "$(index_digest)" | diff -u - "$W/jvm" >&2
'

test_expect_success 'a JVM that keeps running starts, before the shields' '
	on edge "sh $JVM/java_shields_jvm.sh resident-start $NODE_PROBE" &&
	resident &&
	expect "" "$(index_digest)" | diff -u - "$W/jvm" >&2
'

test_expect_success 'the operator publishes the three shields' '
	for shield in $SHIELDS; do
		publish "$shield" "$E2E/shield/$shield.jar" || return 1
	done
'

test_expect_success 'the operator appends all three to the tree before the node syncs' '
	seq=6 &&
	: >"$W/ops" &&
	for shield in $SHIELDS; do
		append "$shield" &&
		printf "%s\t%s\tadd\t%s\n" "$TREE_ID" "$seq" "$shield" >>"$W/ops" &&
		seq=$((seq + 1)) || return 1
	done &&
	ch_cmp "SELECT tree_id, seq, op, id FROM shirudo.tree_ops FINAL
		WHERE seq >= 6 ORDER BY seq" "$W/ops"
'

test_expect_success 'one sync loads the three shields' '
	sync_to 8 "1 2 3 4 5 6 7 8" &&
	for shield in $SHIELDS; do
		sha256sum "$E2E/shield/$shield.jar" | cut -d " " -f 1 >"$W/jar" &&
		test "$(on edge "sha256sum /run/shirudo-java/$shield.jar" | cut -d " " -f 1)" = \
			"$(cat "$W/jar")" &&
		indexed "$shield" || return 1
	done
'

test_expect_success 'a JVM a user manager starts runs the three' '
	once &&
	expect "base64 pqc sql" "$(index_digest)" | diff -u - "$W/jvm" >&2
'

test_expect_success 'the JVM that ran at the sync runs the three too' '
	resident &&
	expect "base64 pqc sql" "$(index_digest)" | diff -u - "$W/jvm" >&2
'

test_expect_success 'the backend sees the node at the head of the tree, java-agent and three shields loaded' '
	head_report 8 4
'

test_expect_success 'the operator deletes java-sql-inj from the tree' '
	append java-sql-inj delete &&
	sync_to 9 "1 2 3 4 5 6 7 8 9" &&
	! indexed java-sql-inj &&
	indexed java-base64 && indexed java-pqc-tls
'

test_expect_success 'a JVM started after it runs the statement, and the two other shields' '
	once &&
	expect "base64 pqc" "$(index_digest)" | diff -u - "$W/jvm" >&2
'

test_expect_success 'the JVM that keeps running lost java-sql-inj alone' '
	resident &&
	expect "base64 pqc" "$(index_digest)" | diff -u - "$W/jvm" >&2
'

test_expect_success 'the backend sees the node at the delete, java-agent and two shields loaded' '
	head_report 9 3
'

# There is no replace in a tree: the old release goes by the reference
# and digest it was appended with, which the backend keeps.
# The package t9113 pushed as java-agent 1.0.0, by the digest of the
# manifest the registry serves for it.
test_expect_success 'the operator replaces java-agent, a delete and an add before the node syncs' '
	digest=$(curl -s --cacert "$E2E/ca.pem" \
		-H "Accept: application/vnd.oci.image.manifest.v1+json" \
		"https://$REGISTRY/v2/shields/$JAVA_AGENT/manifests/1.0.0" |
		sha256sum | cut -d " " -f 1) &&
	"$S" bpm tree append "$NAMESPACE/$JAVA_AGENT:1.0.0" --package-digest "sha256:$digest" "$TREE" \
		--keys-dir "$KEYS" --tree-id "$TREE_ID" --op delete >&2 &&
	tree_ingest &&
	publish "$JAVA_AGENT" "$E2E/shield/$JAVA_AGENT-next.jar" &&
	append "$JAVA_AGENT" &&
	printf "%s\t10\tdelete\t%s\n%s\t11\tadd\t%s\n" "$TREE_ID" "$JAVA_AGENT" \
		"$TREE_ID" "$JAVA_AGENT" >"$W/ops" &&
	ch_cmp "SELECT tree_id, seq, op, id FROM shirudo.tree_ops FINAL
		WHERE seq >= 10 ORDER BY seq" "$W/ops"
'

test_expect_success 'the node syncs both and installs the new agent, with the index of the two shields' '
	sync_to 11 "1 2 3 4 5 6 7 8 9 10 11" &&
	sha256sum "$E2E/shield/$JAVA_AGENT-next.jar" | cut -d " " -f 1 >"$W/jar" &&
	test "$(on edge "sha256sum /run/shirudo-java/$JAVA_AGENT.jar" | cut -d " " -f 1)" = \
		"$(cat "$W/jar")" &&
	indexed java-base64 && indexed java-pqc-tls
'

test_expect_success 'a JVM started after it runs the new agent and the two shields' '
	once &&
	expect "base64 pqc" "$(index_digest)" | diff -u - "$W/jvm" >&2
'

# The digest of the index names the agent's payload too: the JVM applied
# the new index, which only the new agent does.
test_expect_success 'the JVM that keeps running swapped the agent, and runs the two shields' '
	resident &&
	expect "base64 pqc" "$(index_digest)" | diff -u - "$W/jvm" >&2
'

test_expect_success 'the backend sees the node at the head of the tree, the new java-agent and two shields loaded' '
	head_report 11 3
'

test_expect_success 'the operator adds java-sql-inj again, for Java 8 and older alone' '
	affects_jar "$E2E/shield/java-sql-inj.jar" "$W/java-sql-inj-8.jar" "..8" &&
	publish java-sql-inj "$W/java-sql-inj-8.jar" 1.2.0 &&
	append java-sql-inj &&
	printf "%s\t12\tadd\tjava-sql-inj\n" "$TREE_ID" >"$W/ops" &&
	ch_cmp "SELECT tree_id, seq, op, id FROM shirudo.tree_ops FINAL
		WHERE seq >= 12 ORDER BY seq" "$W/ops"
'

test_expect_success 'the node syncs it and names it in the index' '
	sync_to 12 "1 2 3 4 5 6 7 8 9 10 11 12" &&
	sha256sum "$W/java-sql-inj-8.jar" | cut -d " " -f 1 >"$W/jar" &&
	test "$(on edge "sha256sum /run/shirudo-java/java-sql-inj.jar" | cut -d " " -f 1)" = \
		"$(cat "$W/jar")" &&
	indexed java-sql-inj && indexed java-base64 && indexed java-pqc-tls
'

# The digest of the index that names java-sql-inj: the agent skipped
# the shield and set it all the same. guarded-jvm.sh keeps what this
# JVM writes to stderr with its output, so the agent's line is there.
test_expect_success 'a JVM started after it skips java-sql-inj and has the index' '
	once &&
	expect "base64 pqc" "$(index_digest)" | diff -u - "$W/jvm" >&2 &&
	grep -q "^shirudo agent: skipped: java-sql-inj: Java .* is outside its Shirudo-Shield-Affects \.\.8\$" "$W/jvm.all" ||
	{ cat "$W/jvm.all" >&2; false; }
'

test_expect_success 'the JVM that keeps running skips it too, and has the index' '
	resident &&
	expect "base64 pqc" "$(index_digest)" | diff -u - "$W/jvm" >&2 &&
	skipped_in_journal shirudo-e2e-shields &&
	on edge "sh $JVM/java_shields_jvm.sh resident-stop"
'

test_expect_success 'the backend sees the node at the head of the tree, java-agent and three shields loaded' '
	head_report 12 4
'

test_expect_success 'the operator deletes java-base64 and java-agent, and the node has no index' '
	append java-base64 delete &&
	append "$JAVA_AGENT" delete &&
	sync_to 14 "1 2 3 4 5 6 7 8 9 10 11 12 13 14" &&
	on edge "! test -e $INDEX"
'

test_expect_success 'a JVM that keeps running starts without the agent' '
	on edge "sh $JVM/java_shields_jvm.sh resident-start $NODE_PROBE" &&
	resident &&
	expect "" none | diff -u - "$W/jvm" >&2
'

test_expect_success 'the operator adds java-base64, and the node loads it without java-agent' '
	append java-base64 &&
	sync_to 15 "1 2 3 4 5 6 7 8 9 10 11 12 13 14 15" &&
	on edge "$RUNTIME upatch list" >"$W/list" &&
	grep -q "^  java-base64  *yes " "$W/list" &&
	on edge "! test -e $INDEX"
'

test_expect_success 'status says that no JVM runs the shield yet' '
	on edge "$RUNTIME status" >"$W/status" &&
	grep -qx "  Agent loaded:  *no, JVMs run no Java shield until java-agent is loaded" "$W/status" &&
	grep -q "^  Shields: .* java-base64," "$W/status"
'

test_expect_success 'neither the running JVM nor one started now has the guard' '
	resident &&
	expect "" none | diff -u - "$W/jvm" >&2 &&
	once &&
	expect "" none | diff -u - "$W/jvm" >&2
'

test_expect_success 'the operator adds java-agent, and the node indexes the shield loaded before it' '
	append "$JAVA_AGENT" &&
	sync_to 16 "1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16" &&
	indexed java-base64 && indexed java-pqc-tls && indexed java-sql-inj
'

test_expect_success 'the JVM that ran before both takes the agent and the guard' '
	resident &&
	expect "base64 pqc" "$(index_digest)" | diff -u - "$W/jvm" >&2 &&
	on edge "sh $JVM/java_shields_jvm.sh resident-stop"
'

test_expect_success 'a JVM started after java-agent has the guard too' '
	once &&
	expect "base64 pqc" "$(index_digest)" | diff -u - "$W/jvm" >&2
'

test_expect_success 'the backend sees the node at seq 16, java-agent and three shields loaded' '
	head_report 16 4
'

test_done
