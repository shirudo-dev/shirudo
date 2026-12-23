#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3014 -- Java upatches: shirudo build signs a .jar into a Java load and
# its unload directive, offline (no kernel, no root), refuses a shield
# that names no Shirudo-Shield-Class or a Shirudo-Shield-Affects that is no
# list of ranges, a Shirudo-Shield-Required that is neither true nor false,
# a manifest the agent would not find or that gives a Shirudo attribute
# twice or not set off by one space, and a java-agent that names no Premain-Class and
# Agent-Class, and the reader refuses a header whose
# type the signed sections do not carry. The jar is a zip that python3
# writes; no JDK is needed.

cd "$(dirname "$0")/../.."
. ./test-lib.sh

S=../shirudo
SHB=../tools/shirudo-build/shirudo-build

command -v openssl >/dev/null 2>&1 || test_skip_all "no openssl"
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
[ -x "$S" ] || test_skip_all "shirudo not built"
[ -x "$SHB" ] || test_skip_all "shirudo-build not built (make shirudo-build)"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

openssl req -x509 -newkey ML-DSA-87 -nodes -keyout "$WORK/k.pem" \
	-outform DER -out "$WORK/c.der" -days 1 -subj "/CN=t3014" \
	>/dev/null 2>&1 || test_skip_all "openssl ML-DSA keygen failed (needs OpenSSL >= 3.5)"
chmod 600 "$WORK/k.pem"

python3 -I - "$WORK/agent.jar" <<'PY'
import sys
import zipfile

with zipfile.ZipFile(sys.argv[1], "w") as z:
    z.writestr("META-INF/MANIFEST.MF",
               "Manifest-Version: 1.0\nShirudo-Shield-Class: t3014.Shield\n"
               "Shirudo-Agent-Version: 2\n\n")
    z.writestr("t3014/Shield.class", b"\xca\xfe\xba\xbe")
PY

info() {
	"$S" upatch info "$1" --json 2>/dev/null
}

field() {
	python3 -I -c 'import json, sys; print(json.load(sys.stdin)[sys.argv[1]])' "$1"
}

test_expect_success 'a jar becomes a signed Java load' '
	"$SHB" "$WORK/agent.jar" --key "$WORK/k.pem" --cert "$WORK/c.der" \
		>/dev/null 2>&1 &&
	test -f "$WORK/agent.upatch" &&
	info "$WORK/agent.upatch" >"$WORK/load.json" &&
	python3 -I - "$WORK/load.json" "$WORK/agent.jar" <<-PY
	import json, sys
	d = json.load(open(sys.argv[1]))
	jar = open(sys.argv[2], "rb").read()
	assert d["type"] == "load", d
	assert d["payload_type"] == "java", d
	assert d["name"] == "agent" and d["signed_name"] == "agent", d
	assert d["loader_insns_len"] == 0, d
	assert d["signature_len"] > 0, d
	assert d["jar_len"] == len(jar), d
	assert d["attach_metadata_len"] == 0 and not d["decoders"], d
	PY
'

test_expect_success 'the payload digest is SHA-256 of the signed data' '
	python3 -I - "$WORK/agent.upatch" "$(field payload_sha256 <"$WORK/load.json")" <<-PY
	import hashlib, struct, sys
	b = open(sys.argv[1], "rb").read()
	off, length = struct.unpack_from("<II", b, 328)
	assert hashlib.sha256(b[off:off + length]).hexdigest() == sys.argv[2]
	PY
'

test_expect_success 'the signature covers the data alone' '
	python3 -I - "$WORK/agent.upatch" "$WORK" <<-PY &&
	import struct, sys
	b = open(sys.argv[1], "rb").read()
	sig_off, sig_len = struct.unpack_from("<II", b, 312)
	data_off, data_len = struct.unpack_from("<II", b, 328)
	open(sys.argv[2] + "/sig.der", "wb").write(b[sig_off:sig_off + sig_len])
	open(sys.argv[2] + "/data.bin", "wb").write(b[data_off:data_off + data_len])
	PY
	openssl x509 -inform DER -in "$WORK/c.der" -out "$WORK/c.pem" &&
	openssl cms -verify -binary -inform DER -in "$WORK/sig.der" \
		-content "$WORK/data.bin" -certfile "$WORK/c.pem" -nointern \
		-noverify -out /dev/null 2>/dev/null
'

test_expect_success 'the unload directive of a Java upatch' '
	payload=$(field payload_sha256 <"$WORK/load.json") &&
	"$SHB" --unload agent --java --payload-sha256 "$payload" \
		--key "$WORK/k.pem" --cert "$WORK/c.der" \
		-o "$WORK/agent.unload.upatch" >/dev/null 2>&1 &&
	info "$WORK/agent.unload.upatch" >"$WORK/unload.json" &&
	python3 -I - "$WORK/unload.json" "$payload" <<-PY
	import json, sys
	d = json.load(open(sys.argv[1]))
	assert d["type"] == "unload" and d["payload_type"] == "java", d
	assert d["unload_payload_sha256"] == sys.argv[2], d
	assert d["jar_len"] == 0, d
	PY
'

test_expect_success '--java takes --unload and --payload-sha256' '
	{ "$SHB" "$WORK/agent.jar" --java --key "$WORK/k.pem" \
		--cert "$WORK/c.der" 2>/dev/null; test $? -eq 2; } &&
	{ "$SHB" --unload agent --java --key "$WORK/k.pem" \
		--cert "$WORK/c.der" 2>/dev/null; test $? -eq 2; }
'

test_expect_success 'a file that is no jar is refused' '
	printf "not a zip" >"$WORK/bad.jar" &&
	! "$SHB" "$WORK/bad.jar" --key "$WORK/k.pem" --cert "$WORK/c.der" \
		-o "$WORK/bad.upatch" 2>/dev/null &&
	test ! -e "$WORK/bad.upatch"
'

# manifest_jar <jar> <manifest line>...: a jar of the manifest alone
manifest_jar() {
	python3 -I -c "
import sys, zipfile
lines = [\"Manifest-Version: 1.0\"] + sys.argv[2:]
with zipfile.ZipFile(sys.argv[1], \"w\", zipfile.ZIP_DEFLATED) as z:
    z.writestr(\"META-INF/MANIFEST.MF\", \"\\n\".join(lines) + \"\\n\\n\")
" "$@"
}

# agent_jar <jar> <manifest line>...: a jar that names a Shirudo-Shield-Class
agent_jar() {
	jar=$1
	shift
	manifest_jar "$jar" "Shirudo-Shield-Class: a.S" "$@"
}

test_expect_success 'a jar without a Shirudo-Shield-Class is refused' '
	manifest_jar "$WORK/lib.jar" "Main-Class: A" "Premain-Class: a.A" \
		"Agent-Class: a.A" "Shirudo-Agent-Version: 2" &&
	! "$SHB" "$WORK/lib.jar" --key "$WORK/k.pem" --cert "$WORK/c.der" \
		-o "$WORK/lib.upatch" 2>"$WORK/lib.err" &&
	grep -q "names no Shirudo-Shield-Class" "$WORK/lib.err" &&
	test ! -e "$WORK/lib.upatch"
'

test_expect_success 'java-agent needs a Premain-Class and an Agent-Class' '
	agent_jar "$WORK/shield.jar" "Shirudo-Agent-Version: 2" &&
	manifest_jar "$WORK/premain.jar" "Premain-Class: a.A" "Shirudo-Agent-Version: 2" &&
	manifest_jar "$WORK/both.jar" "Premain-Class: a.A" "Agent-Class: a.A" \
		"Shirudo-Agent-Version: 2" &&
	for j in shield premain; do
		! "$SHB" "$WORK/$j.jar" --name java-agent --key "$WORK/k.pem" \
			--cert "$WORK/c.der" -o "$WORK/$j.upatch" 2>"$WORK/$j.err" &&
		grep -q "names no Premain-Class and Agent-Class" "$WORK/$j.err" &&
		test ! -e "$WORK/$j.upatch" || return 1
	done &&
	"$SHB" "$WORK/both.jar" --name java-agent --key "$WORK/k.pem" \
		--cert "$WORK/c.der" -o "$WORK/both.upatch" >/dev/null 2>&1 &&
	test "$(info "$WORK/both.upatch" | field name)" = java-agent
'

test_expect_success 'a jar without a version that is a number is refused' '
	agent_jar "$WORK/v0.jar" &&
	! "$SHB" "$WORK/v0.jar" --key "$WORK/k.pem" --cert "$WORK/c.der" \
		-o "$WORK/v0.upatch" 2>"$WORK/v0.err" &&
	grep -q "names no Shirudo-Agent-Version" "$WORK/v0.err" &&
	test ! -e "$WORK/v0.upatch" &&
	agent_jar "$WORK/vx.jar" "Shirudo-Agent-Version: one" &&
	! "$SHB" "$WORK/vx.jar" --key "$WORK/k.pem" --cert "$WORK/c.der" \
		-o "$WORK/vx.upatch" 2>"$WORK/vx.err" &&
	grep -q "names no Shirudo-Agent-Version" "$WORK/vx.err" &&
	test ! -e "$WORK/vx.upatch"
'

test_expect_success 'a jar of another version is refused' '
	agent_jar "$WORK/v1.jar" "Shirudo-Agent-Version: 1" &&
	! "$SHB" "$WORK/v1.jar" --key "$WORK/k.pem" --cert "$WORK/c.der" \
		-o "$WORK/v1.upatch" 2>"$WORK/v1.err" &&
	grep -q "is of Shirudo-Agent-Version 1, this build signs version 2" "$WORK/v1.err" &&
	test ! -e "$WORK/v1.upatch" &&
	agent_jar "$WORK/v3.jar" "Shirudo-Agent-Version: 3" &&
	! "$SHB" "$WORK/v3.jar" --key "$WORK/k.pem" --cert "$WORK/c.der" \
		-o "$WORK/v3.upatch" 2>"$WORK/v3.err" &&
	grep -q "is of Shirudo-Agent-Version 3, this build signs version 2" "$WORK/v3.err" &&
	test ! -e "$WORK/v3.upatch"
'

test_expect_success 'a Shirudo-Shield-Affects that is no list of ranges is refused' '
	agent_jar "$WORK/far.jar" "Shirudo-Agent-Version: 2" \
		"Shirudo-Shield-Affects: 21..17" &&
	! "$SHB" "$WORK/far.jar" --key "$WORK/k.pem" --cert "$WORK/c.der" \
		-o "$WORK/far.upatch" 2>"$WORK/far.err" &&
	grep -q "names a Shirudo-Shield-Affects that is no list of Java version ranges" \
		"$WORK/far.err" &&
	test ! -e "$WORK/far.upatch" &&
	agent_jar "$WORK/near.jar" "Shirudo-Agent-Version: 2" \
		"Shirudo-Shield-Affects: ..17.0.14 21..21.0.6" &&
	"$SHB" "$WORK/near.jar" --key "$WORK/k.pem" --cert "$WORK/c.der" \
		-o "$WORK/near.upatch" >/dev/null 2>&1 &&
	test -s "$WORK/near.upatch"
'

test_expect_success 'a Shirudo-Shield-Required that is neither true nor false is refused' '
	agent_jar "$WORK/yes.jar" "Shirudo-Agent-Version: 2" \
		"Shirudo-Shield-Required: yes" &&
	! "$SHB" "$WORK/yes.jar" --key "$WORK/k.pem" --cert "$WORK/c.der" \
		-o "$WORK/yes.upatch" 2>"$WORK/yes.err" &&
	grep -q "names a Shirudo-Shield-Required that is neither true nor false" \
		"$WORK/yes.err" &&
	test ! -e "$WORK/yes.upatch" &&
	agent_jar "$WORK/true.jar" "Shirudo-Agent-Version: 2" \
		"Shirudo-Shield-Required: true" &&
	"$SHB" "$WORK/true.jar" --key "$WORK/k.pem" --cert "$WORK/c.der" \
		-o "$WORK/true.upatch" >/dev/null 2>&1 &&
	test -s "$WORK/true.upatch"
'

test_expect_success 'a Shirudo attribute not set off by one space is refused' '
	agent_jar "$WORK/s1.jar" "Shirudo-Agent-Version: 2" "Shirudo-Shield-Required: true " &&
	agent_jar "$WORK/s2.jar" "Shirudo-Agent-Version:  2" &&
	agent_jar "$WORK/s3.jar" "Shirudo-Agent-Version:2" &&
	for j in s1 s2 s3; do
		! "$SHB" "$WORK/$j.jar" --key "$WORK/k.pem" --cert "$WORK/c.der" \
			-o "$WORK/$j.upatch" 2>"$WORK/$j.err" &&
		grep -q "does not set an attribute off with exactly one space" "$WORK/$j.err" &&
		test ! -e "$WORK/$j.upatch" || return 1
	done
'

test_expect_success 'a manifest the agent would not find is refused' '
	python3 -I - "$WORK/late.jar" <<-PY &&
	import sys, zipfile
	with zipfile.ZipFile(sys.argv[1], "w") as z:
	    z.writestr("a/S.class", b"x")
	    z.writestr("META-INF/MANIFEST.MF",
	               "Shirudo-Shield-Class: a.S\nShirudo-Agent-Version: 2\n\n")
	PY
	! "$SHB" "$WORK/late.jar" --key "$WORK/k.pem" --cert "$WORK/c.der" \
		-o "$WORK/late.upatch" 2>"$WORK/late.err" &&
	grep -q "MANIFEST.MF is not the first entry" "$WORK/late.err" &&
	test ! -e "$WORK/late.upatch"
'

test_expect_success 'a Shirudo attribute given twice is refused' '
	agent_jar "$WORK/twice.jar" "Shirudo-Agent-Version: 2" \
		"Shirudo-Shield-Affects: ..8" "Shirudo-Shield-Affects: ..21" &&
	! "$SHB" "$WORK/twice.jar" --key "$WORK/k.pem" --cert "$WORK/c.der" \
		-o "$WORK/twice.upatch" 2>"$WORK/twice.err" &&
	grep -q "gives a Shirudo attribute twice" "$WORK/twice.err" &&
	test ! -e "$WORK/twice.upatch"
'

test_expect_success 'a header relabelled BPF is refused' '
	python3 -I - "$WORK/agent.upatch" "$WORK/bpf.upatch" <<-PY &&
	import struct, sys
	b = bytearray(open(sys.argv[1], "rb").read())
	struct.pack_into("<I", b, 352, 1)
	open(sys.argv[2], "wb").write(b)
	PY
	! "$S" upatch info "$WORK/bpf.upatch" >/dev/null 2>&1
'

command -v tar >/dev/null 2>&1 || test_done
REPO=$(cd .. && pwd)
mkdir -p "$WORK/pkg" "$WORK/keys"
cp "$WORK/agent.jar" "$WORK/pkg/agent.jar"
cp "$WORK/k.pem" "$WORK/keys/signing_key.pem"
cp "$WORK/c.der" "$WORK/keys/cert.der"
cat >"$WORK/pkg/Beefile" <<-TOML
	[package]
	name = "java-agent"
	description = "t3014"
	license = "BSD-2-Clause"

	[[upatches]]
	type = "java"
	source = "agent.jar"
TOML

test_expect_success 'bpm build packages a Java upatch and its unload' '
	( cd "$WORK" && SHIRUDO_BUILD="$REPO/tools/shirudo-build/shirudo-build" \
		"$REPO/shirudo" bpm build pkg --version 1.0.0 \
		--keys-dir "$WORK/keys" ) >/dev/null 2>&1 &&
	tar -xOf "$WORK/java-agent-1.0.0.bee" \
		java-agent-1.0.0/upatches/agent.upatch >"$WORK/pkg.upatch" &&
	tar -xOf "$WORK/java-agent-1.0.0.bee" \
		java-agent-1.0.0/upatches/agent.unload.upatch \
		>"$WORK/pkg.unload.upatch" &&
	test "$(info "$WORK/pkg.upatch" | field payload_type)" = java &&
	test "$(info "$WORK/pkg.unload.upatch" | field payload_type)" = java &&
	test "$(info "$WORK/pkg.unload.upatch" | field unload_payload_sha256)" = \
	     "$(info "$WORK/pkg.upatch" | field payload_sha256)"
'

test_expect_success 'a Java upatch takes no rodata' '
	cat >>"$WORK/pkg/Beefile" <<-TOML &&

	[[upatches.rodata]]
	symbol = "x"
	input = "x"
	generator = ["true"]
	update = ["true"]
	TOML
	! ( cd "$WORK" && SHIRUDO_BUILD="$REPO/tools/shirudo-build/shirudo-build" \
		"$REPO/shirudo" bpm build pkg --version 1.0.1 \
		--keys-dir "$WORK/keys" ) >/dev/null 2>&1 &&
	test ! -e "$WORK/java-agent-1.0.1.bee"
'

test_done
