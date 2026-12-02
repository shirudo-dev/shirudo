#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t7014 -- tools/put-shields --service puts every shield it pushes into
# the catalog of a upatch service: one PUT of /v1/upatches/<id> for each
# [upatches.tree] entry of a package, with the reference and manifest
# digest bpm push printed, over TLS 1.3 with the hybrid group the
# service takes, under a token that reaches curl in a file and never on
# its command line. A status other than 200 and a service that cannot
# be reached stop the run after the push, with what the service said,
# and the wrong usage of the option is refused before anything is
# built. A stand-in for curl records what it is run with and answers
# the status a file names; the packages go to a local OCI registry.
# Needs clang, shirudo-build, python3 and an OpenSSL >= 3.5 (ML-DSA).

cd "$(dirname "$0")/../.."
. ./test-lib.sh

S=../shirudo
SHB=../tools/shirudo-build/shirudo-build

command -v clang >/dev/null 2>&1 || test_skip_all "no clang"
command -v openssl >/dev/null 2>&1 || test_skip_all "no openssl"
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
[ -x "$S" ] || test_skip_all "shirudo not built"
[ -x "$SHB" ] || test_skip_all "shirudo-build not built (make shirudo-build)"
[ -e ../vendor/linux/vmlinux.h ] || test_skip_all "no vendor/linux/vmlinux.h (build the tree)"
openssl list -public-key-algorithms 2>/dev/null | grep -qi 'ML-DSA' ||
	test_skip_all "openssl without ML-DSA (needs OpenSSL >= 3.5)"

REPO=$(cd .. && pwd)
case "$SHB" in
/*) B="$SHB" ;;
*)  B="$REPO/${SHB#../}" ;;
esac
P=$REPO/tools/put-shields
SERVICE=https://upatch.test:8446
TOKEN=eyJhbGciOiJFZERTQSJ9.t7014-claims.t7014-signature

WORK=$(mktemp -d)
SERVER_PID=
cleanup() {
	[ -z "$SERVER_PID" ] || kill "$SERVER_PID" 2>/dev/null || :
	rm -rf "$WORK"
}
trap cleanup EXIT HUP INT TERM

"$REPO/shirudo" genkey --keys-dir "$WORK/keys" >/dev/null 2>&1 ||
	test_skip_all "genkey failed"

# One package with a shield, and one with two.
source_of() {
	printf '// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause\n#include "vmlinux.h"\n#include <bpf/bpf_helpers.h>\n#include <bpf/bpf_tracing.h>\n\nchar _license[] SEC("license") = "Dual BSD/GPL";\n\nSEC("fentry/do_nanosleep")\nint BPF_PROG(t7014_fn)\n{\n\treturn 0;\n}\n' \
		>"$1"
}
mkdir -p "$WORK/one" "$WORK/pair" "$WORK/stub" "$WORK/bin"
source_of "$WORK/one/t7014.bpf.c"
cat >"$WORK/one/Beefile" <<'TOML'
[package]
name = "t7014"
description = "a shield for the catalog"

[[upatches]]
source = "t7014.bpf.c"

[upatches.tree]
id = "t7014"
fixes = ["EXAMPLE-0202", "EXAMPLE-0101"]

[upatches.tree.selector]
architecture = ["x86_64", "aarch64"]
TOML
printf '[package]\nname = "t7014-pair"\n' >"$WORK/pair/Beefile"
for name in pair-a pair-b; do
	source_of "$WORK/pair/$name.bpf.c"
	printf '\n[[upatches]]\nsource = "%s.bpf.c"\n\n[upatches.tree]\nid = "%s"\n' \
		"$name" "$name" >>"$WORK/pair/Beefile"
done

# The stand-in for curl: the arguments of run <n> go to args.<n>, one a
# line, the header file to auth.<n> and the body to body.<n>. It writes
# the file `reply` as the reply and prints the file `status`, 200
# without one; with `fail` there it fails as curl does without a peer.
cat >"$WORK/bin/curl" <<'STUB'
#!/bin/sh
n=$(($(cat "$STUB/runs" 2>/dev/null || echo 0) + 1))
echo "$n" >"$STUB/runs"
printf '%s\n' "$@" >"$STUB/args.$n"
out=
while [ $# -gt 0 ]; do
	case "$1" in
	-o) out=$2 ;;
	-H) case "$2" in @*) cp "${2#@}" "$STUB/auth.$n" ;; esac ;;
	--data-binary) cp "${2#@}" "$STUB/body.$n" ;;
	esac
	shift
done
status=$(cat "$STUB/status" 2>/dev/null || echo 200)
if [ "$status" = fail ]; then
	echo 'curl: (7) Failed to connect to upatch.test port 8446' >&2
	exit 7
fi
[ -z "$out" ] || cat "$STUB/reply" >"$out" 2>/dev/null || : >"$out"
printf '%s' "$status"
STUB
chmod +x "$WORK/bin/curl"
printf '%s\n' "$TOKEN" >"$WORK/token"

PORT=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
REG="$WORK/registry"
python3 ./helper/test-oci-registry.py --root "$REG" --port "$PORT" --writable \
	--log "$WORK/requests.log" --ready-file "$WORK/ready" &
SERVER_PID=$!
i=0
while [ ! -e "$WORK/ready" ]; do
	i=$((i + 1))
	[ "$i" -lt 100 ] || test_skip_all "registry fixture did not start"
	sleep .05
done
NAMESPACE="oci://127.0.0.1:$PORT/ns"

export SHIRUDO="$REPO/shirudo" SHIRUDO_BUILD="$B" BPM_OCI_SCHEME=http
export REGISTRY_AUTH_FILE="$WORK/absent-auth.json" NO_PROXY=127.0.0.1 no_proxy=127.0.0.1
export STUB="$WORK/stub" PATH="$WORK/bin:$PATH" UPATCH_TOKEN_FILE="$WORK/token"
unset BPM_OCI_CA_FILE BPM_OCI_USERNAME BPM_OCI_PASSWORD UPATCH_CA_FILE

# put <version> <argument>...: run put-shields on the namespace, with
# what it wrote in $WORK/out and $WORK/err.
put() {
	version=$1
	shift
	"$P" --version "$version" --keys-dir "$WORK/keys" "$@" \
		>"$WORK/out" 2>"$WORK/err"
}

runs() {
	cat "$STUB/runs" 2>/dev/null || echo 0
}

# record <n> <id> <package> <version>: the body of run <n> is the record
# of that shield at the reference and digest the run pushed.
record() {
	python3 - "$STUB/body.$1" "$WORK/err" "$2" "$3" "$4" "$NAMESPACE" <<'PY'
import json, sys
body, err, shield, package, version, namespace = sys.argv[1:]
record = json.load(open(body, encoding="utf-8"))
reference = f"{namespace}/{package}:{version}"
pushed = [line.split() for line in open(err, encoding="utf-8")
          if line.startswith("put-shields: pushed ")]
digests = {words[2]: words[3] for words in pushed}
assert record["schema"] == "shirudo.upatch.record/1", record
assert (record["id"], record["package"], record["version"]) == (shield, package, version), record
assert record["reference"] == reference, record
assert record["manifest_digest"] == digests[reference], (record, digests)
assert record["manifest_digest"].startswith("sha256:") and len(record["manifest_digest"]) == 71
assert set(record) == {"schema", "id", "package", "version", "reference",
                       "manifest_digest", "fixes", "selector", "description"}, record
PY
}

test_expect_success 'put-shields --service puts the shield it pushed' '
	put 1.0.0 --new-index --service "$SERVICE" "$NAMESPACE" "$WORK/one/Beefile" &&
	[ "$(runs)" = 1 ] &&
	record 1 t7014 t7014 1.0.0 &&
	python3 -c "
import json, sys
record = json.load(open(sys.argv[1]))
assert record[\"fixes\"] == [\"EXAMPLE-0101\", \"EXAMPLE-0202\"], record
assert record[\"selector\"] == {\"architecture\": [\"aarch64\", \"x86_64\"]}, record
assert record[\"description\"] == \"a shield for the catalog\", record" "$STUB/body.1" &&
	grep -qx "put-shields: put t7014 in the catalog of $SERVICE" "$WORK/err" &&
	grep -q "^shirudo bpm tree append $NAMESPACE/t7014:1.0.0 --package-digest sha256:" "$WORK/out"
'

test_expect_success 'the call is a PUT of the shield over TLS 1.3 with the hybrid group' '
	grep -qx "$SERVICE/v1/upatches/t7014" "$STUB/args.1" &&
	grep -qx -- "--tlsv1.3" "$STUB/args.1" &&
	[ "$(grep -x -A1 -- "--curves" "$STUB/args.1" | tail -n 1)" = X25519MLKEM768 ] &&
	[ "$(grep -x -A1 -- "-X" "$STUB/args.1" | tail -n 1)" = PUT ] &&
	! grep -qx -- "--cacert" "$STUB/args.1" &&
	! grep -qx -e "-k" -e "--insecure" "$STUB/args.1"
'

test_expect_success 'the token reaches curl in a file and not on its command line' '
	[ "$(cat "$STUB/auth.1")" = "Authorization: Bearer $TOKEN" ] &&
	! grep -q "t7014-claims" "$STUB/args.1" &&
	! grep -q "t7014-claims" "$WORK/out" "$WORK/err"
'

test_expect_success 'each tree entry of a package is a shield of its own' '
	put 1.0.0 --service "$SERVICE" "$NAMESPACE" "$WORK/pair" &&
	[ "$(runs)" = 3 ] &&
	grep -qx "$SERVICE/v1/upatches/pair-a" "$STUB/args.2" &&
	grep -qx "$SERVICE/v1/upatches/pair-b" "$STUB/args.3" &&
	record 2 pair-a t7014-pair 1.0.0 &&
	record 3 pair-b t7014-pair 1.0.0
'

test_expect_success 'UPATCH_CA_FILE names the authority of the service' '
	printf "a certificate\n" >"$WORK/ca.pem" &&
	UPATCH_CA_FILE="$WORK/ca.pem" put 1.0.1 --service "$SERVICE" "$NAMESPACE" \
		"$WORK/one/Beefile" &&
	[ "$(grep -x -A1 -- "--cacert" "$STUB/args.4" | tail -n 1)" = "$WORK/ca.pem" ] &&
	! UPATCH_CA_FILE="$WORK/none.pem" put 1.0.2 --service "$SERVICE" "$NAMESPACE" \
		"$WORK/one/Beefile" &&
	grep -qx "put-shields: cannot read $WORK/none.pem" "$WORK/err" &&
	[ "$(runs)" = 4 ] &&
	[ ! -e "$REG/ns/t7014/manifests/1.0.2" ]
'

test_expect_success 'a refusal of the service stops the run after the push' '
	echo 403 >"$STUB/status" &&
	printf "outside the tenant'"'"'s namespace\n" >"$STUB/reply" &&
	rc=0 &&
	{ put 1.0.2 --catalog "$WORK/catalog.json" --service "$SERVICE" "$NAMESPACE" \
		"$WORK/one/Beefile" "$WORK/pair" || rc=$?; } &&
	[ "$rc" -eq 1 ] &&
	grep -qx "put-shields: the upatch service answered 403 for t7014: outside the tenant'"'"'s namespace" \
		"$WORK/err" &&
	[ "$(runs)" = 5 ] &&
	[ -e "$REG/ns/t7014/manifests/1.0.2" ] &&
	[ ! -e "$REG/ns/t7014-pair/manifests/1.0.2" ] &&
	python3 -c "
import json, sys
shields = json.load(open(sys.argv[1]))[\"shields\"]
assert [(s[\"id\"], s[\"version\"]) for s in shields] == [(\"t7014\", \"1.0.2\")], shields" \
		"$WORK/catalog.json"
'

test_expect_success 'a service that cannot be reached stops it too' '
	echo fail >"$STUB/status" &&
	rc=0 &&
	{ put 1.0.3 --service "$SERVICE" "$NAMESPACE" "$WORK/one/Beefile" || rc=$?; } &&
	[ "$rc" -eq 1 ] &&
	grep -qx "put-shields: cannot reach the upatch service at $SERVICE for t7014" "$WORK/err" &&
	grep -q "Failed to connect" "$WORK/err" &&
	rm "$STUB/status"
'

test_expect_success 'wrong usage of --service is refused before anything is built' '
	before=$(runs) &&
	for service in http://upatch.test "$SERVICE/" "$SERVICE/v1" upatch.test https://; do
		rc=0 &&
		{ put 1.0.9 --service "$service" "$NAMESPACE" "$WORK/one/Beefile" || rc=$?; } &&
		[ "$rc" -eq 2 ] &&
		grep -q "^usage: put-shields " "$WORK/err" || exit 1
	done &&
	rc=0 &&
	{ put 1.0.9 --service || rc=$?; } &&
	[ "$rc" -eq 2 ] &&
	rc=0 &&
	{ UPATCH_TOKEN_FILE= put 1.0.9 --service "$SERVICE" "$NAMESPACE" \
		"$WORK/one/Beefile" || rc=$?; } &&
	[ "$rc" -eq 2 ] &&
	grep -qx "put-shields: --service needs UPATCH_TOKEN_FILE" "$WORK/err" &&
	: >"$WORK/empty" &&
	for token in "$WORK/empty" "$WORK/no-such-file"; do
		rc=0 &&
		{ UPATCH_TOKEN_FILE="$token" put 1.0.9 --service "$SERVICE" "$NAMESPACE" \
			"$WORK/one/Beefile" || rc=$?; } &&
		[ "$rc" -eq 1 ] &&
		grep -qx "put-shields: cannot read a token from $token" "$WORK/err" || exit 1
	done &&
	[ "$(runs)" = "$before" ] &&
	[ ! -e "$REG/ns/t7014/manifests/1.0.9" ]
'

test_expect_success 'without --service no call is made' '
	before=$(runs) &&
	put 1.0.4 "$NAMESPACE" "$WORK/one/Beefile" &&
	[ "$(runs)" = "$before" ] &&
	[ -e "$REG/ns/t7014/manifests/1.0.4" ] &&
	! grep -q "in the catalog of" "$WORK/err"
'

test_done
