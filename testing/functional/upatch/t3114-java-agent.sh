#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3114 -- a Java shield upatch: its load installs the jar sealed and
# readable by any user and measures a java_load, and JVMs run it only once
# java-agent is loaded too: then the sealed index names the agent and the
# shield and JAVA_TOOL_OPTIONS names the agent with the index's digest.
# One signed by another key, or relabelled BPF, is refused, as a BPF
# unload directive naming it is; its unload measures a java_unload, takes
# it out of the index and leaves a jar that is an agent doing nothing,
# and the unload of java-agent takes the index and the options out.
# status says whether JVMs run the shields and which index they run.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
NAME=shirudo-test-java
LOAD="$FIXTURES/$NAME.upatch"
UNLOAD="$FIXTURES/$NAME.unload.upatch"
AGENT_LOAD="$FIXTURES/java-agent.upatch"
AGENT_UNLOAD="$FIXTURES/java-agent.unload.upatch"
INDEX=/run/shirudo-java/index
BPF_UNLOAD="$FIXTURES/$NAME.bpf-unload.upatch"
FOREIGN="$FIXTURES/$NAME-foreign.upatch"
JAR=/run/shirudo-java/$NAME.jar
ENV_FILE=/run/environment.d/shirudo.conf
EVENTLOG=/var/lib/shirudo/eventlog
WORK=$(mktemp -d)

for f in "$LOAD" "$UNLOAD" "$BPF_UNLOAD" "$FOREIGN" "$FIXTURES/$NAME.jar" \
	"$AGENT_LOAD" "$AGENT_UNLOAD"; do
	[ -s "$f" ] || test_skip_all "missing fixture $f"
done

restore() {
	"$SHIRUDO_BIN" upatch unload "$UNLOAD" >/dev/null 2>&1 || true
	"$SHIRUDO_BIN" upatch unload "$AGENT_UNLOAD" >/dev/null 2>&1 || true
	rm -rf "$WORK"
}
trap restore EXIT HUP INT TERM

last_event() {
	tail -n 1 "$EVENTLOG" | python3 -c '
import json, sys
r = json.loads(sys.stdin.read())
print(r["type"], r.get("upatch", {}).get("name", ""))'
}

payload_of() {
	"$SHIRUDO_BIN" upatch info "$1" --json | report_field payload_sha256
}

load_report() {
	"$SHIRUDO_BIN" upatch load "$1" --report=- 2>/dev/null |
		report_field category
}

test_expect_success 'load installs the jar sealed and measures a java_load' '
	( umask 077 &&
	  "$SHIRUDO_BIN" upatch load "$LOAD" >/dev/null 2>"$WORK/load.err" ) &&
	cmp "$JAR" "$FIXTURES/$NAME.jar" &&
	[ "$(stat -c %a "$JAR")" = 644 ] &&
	[ "$(last_event)" = "java_load $NAME" ] &&
	"$SHIRUDO_BIN" upatch list --json | python3 -c "
import json, sys
u = [x for x in json.load(sys.stdin)[\"upatches\"] if x[\"name\"] == \"$NAME\"]
assert u and u[0][\"loaded\"] and u[0][\"payload_type\"] == \"java\", u
"
'

java_status() {
	"$SHIRUDO_BIN" status --json 2>/dev/null | python3 -c "
import json, sys
j = json.load(sys.stdin)[\"java_shields\"]
print(j[\"agent_loaded\"], \" \".join(j[\"shields\"]), j[\"index_sha256\"])"
}

test_expect_success 'without java-agent no JVM is handed the shield' '
	grep -q "no java-agent upatch is loaded; JVMs run no Java shield until it is" "$WORK/load.err" &&
	[ ! -e "$ENV_FILE" ] &&
	[ ! -e "$INDEX" ]
'

test_expect_success 'status says the shield runs in no JVM without java-agent' '
	[ "$(java_status)" = "False $NAME None" ] &&
	"$SHIRUDO_BIN" status >"$WORK/status.txt" 2>/dev/null &&
	grep -qx "  Agent loaded:          no, JVMs run no Java shield until java-agent is loaded" "$WORK/status.txt" &&
	grep -qx "  Shields:               $NAME" "$WORK/status.txt" &&
	grep -qx "  Index sha256:          none" "$WORK/status.txt"
'

test_expect_success 'the load of java-agent names the agent with the digest of the index' '
	( umask 077 &&
	  "$SHIRUDO_BIN" upatch load "$AGENT_LOAD" >/dev/null 2>&1 ) &&
	printf "shirudo-java-index 1\nagent %s\nshield %s %s\n" \
		"$(payload_of "$AGENT_LOAD")" "$NAME" "$(payload_of "$LOAD")" >"$WORK/index" &&
	cmp "$INDEX" "$WORK/index" &&
	digest=$(sha256sum "$INDEX" | cut -c1-64) &&
	grep -qxF "JAVA_TOOL_OPTIONS=\"\${JAVA_TOOL_OPTIONS:+\$JAVA_TOOL_OPTIONS }-javaagent:/run/shirudo-java/java-agent.jar=2:shirudo.agent=$digest\"" "$ENV_FILE" &&
	[ "$(stat -c %a "$INDEX")" = 644 ] &&
	[ "$(stat -c %a "$ENV_FILE")" = 644 ] &&
	[ "$(stat -c %a /run/environment.d)" = 755 ]
'

test_expect_success 'root cannot change the sealed index' '
	! sh -c "printf x >>\"$INDEX\"" 2>/dev/null &&
	! rm -f "$INDEX" 2>/dev/null &&
	cmp "$INDEX" "$WORK/index"
'

test_expect_success 'a user without privileges reads the jar' '
	setpriv --reuid=65534 --regid=65534 --clear-groups \
		cat "$JAR" >"$WORK/read.jar" &&
	cmp "$WORK/read.jar" "$JAR"
'

test_expect_success 'root cannot change or remove the sealed jar' '
	! sh -c "printf x >>\"$JAR\"" 2>/dev/null &&
	! rm -f "$JAR" 2>/dev/null &&
	cmp "$JAR" "$FIXTURES/$NAME.jar"
'

test_expect_success 'root cannot move the jar directory; the state root stays closed' '
	[ "$(stat -c %a /run/shirudo-java)" = 755 ] &&
	! mv /run/shirudo-java /run/shirudo-java.moved 2>/dev/null &&
	[ -d /run/shirudo-java ] &&
	[ "$(stat -c %a /var/lib/shirudo)" = 700 ]
'

test_expect_success 'status counts the loaded agent as measured and in place' '
	"$SHIRUDO_BIN" status --json >"$WORK/status.json" 2>/dev/null
	python3 - "$WORK/status.json" <<-PY
	import json, sys
	d = json.load(open(sys.argv[1], encoding="utf-8"))
	c = [c for c in d["conditions"] if c["type"] == "UpatchesMeasured"]
	assert c and c[0]["status"] == "OK", c
	u = [u for u in d["upatches_loaded"] if u["name"] == "$NAME"]
	assert u and u[0]["location"] == "java" and u[0]["n_maps"] == 0, u
	PY
'

test_expect_success 'status names the index the JVMs run once java-agent is loaded' '
	[ "$(java_status)" = "True $NAME $(sha256sum "$INDEX" | cut -c1-64)" ] &&
	"$SHIRUDO_BIN" status >"$WORK/status.txt" 2>/dev/null &&
	grep -qx "  Agent loaded:          yes" "$WORK/status.txt"
'

test_expect_success 'a second load is refused as already_loaded' '
	[ "$(load_report "$LOAD")" = already_loaded ]
'

test_expect_success 'a Java upatch another key signed is refused' '
	[ "$(load_report "$FOREIGN")" = signature_rejected ] &&
	[ ! -e /run/shirudo-java/$NAME-foreign.jar ] &&
	[ ! -e /var/lib/shirudo/upatches/$NAME-foreign.upatch ]
'

# A loader of one instruction over the signature's first bytes passes the
# bounds of a BPF header, so that only the signed type refuses the file.
test_expect_success 'a Java upatch relabelled BPF does not open' '
	python3 -c "
import struct, sys
b = bytearray(open(sys.argv[1], \"rb\").read())
struct.pack_into(\"<II\", b, 304, 360, 8)
struct.pack_into(\"<I\", b, 352, 1)
open(sys.argv[2], \"wb\").write(b)
" "$LOAD" "$WORK/relabelled.upatch" &&
	[ "$(load_report "$WORK/relabelled.upatch")" = parser_rejected ]
'

test_expect_success 'a BPF unload directive that names the agent is refused' '
	[ "$("$SHIRUDO_BIN" upatch unload "$BPF_UNLOAD" \
		--report=- 2>/dev/null | report_field category)" = \
		payload_mismatch ] &&
	cmp "$JAR" "$FIXTURES/$NAME.jar" &&
	[ -e /var/lib/shirudo/upatches/$NAME.upatch ] &&
	[ "$(last_event)" = "java_load java-agent" ]
'

test_expect_success 'unload takes the shield out of the index and measures a java_unload' '
	"$SHIRUDO_BIN" upatch unload "$UNLOAD" >/dev/null 2>&1 &&
	printf "shirudo-java-index 1\nagent %s\n" "$(payload_of "$AGENT_LOAD")" >"$WORK/index" &&
	cmp "$INDEX" "$WORK/index" &&
	grep -qF "shirudo.agent=$(sha256sum "$INDEX" | cut -c1-64)\"" "$ENV_FILE" &&
	[ ! -e /var/lib/shirudo/upatches/$NAME.upatch ] &&
	[ "$(last_event)" = "java_unload $NAME" ]
'

# A user manager started before the unload still names the jar.
test_expect_success 'the jar left behind is an agent that does nothing' '
	[ "$(stat -c %a "$JAR")" = 644 ] &&
	python3 -c "
import sys, zipfile
z = zipfile.ZipFile(sys.argv[1])
assert z.namelist() == [\"META-INF/MANIFEST.MF\", \"shirudo/Unloaded.class\"]
assert b\"Premain-Class: shirudo.Unloaded\" in z.read(\"META-INF/MANIFEST.MF\")
" "$JAR" &&
	if command -v java >/dev/null 2>&1; then
		java "-javaagent:$JAR" -version >/dev/null 2>&1
	fi &&
	"$SHIRUDO_BIN" upatch list --json | python3 -c "
import json, sys
assert not [x for x in json.load(sys.stdin)[\"upatches\"] if x[\"name\"] == \"$NAME\"]
"
'

test_expect_success 'the unload of java-agent takes the index and the options out' '
	"$SHIRUDO_BIN" upatch unload "$AGENT_UNLOAD" >/dev/null 2>&1 &&
	[ ! -e "$ENV_FILE" ] &&
	[ ! -e "$INDEX" ] &&
	[ "$(last_event)" = "java_unload java-agent" ]
'

test_done
