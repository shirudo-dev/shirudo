#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t7014 -- tools/put-shields --service puts every shield it pushes into
# the catalog of a upatch service, by running `shirudo backend upatch
# put`: one PUT of /v1/upatches/<id> for each [upatches.tree] entry of
# a package, with the reference and manifest digest bpm push printed,
# under the token UPATCH_TOKEN_FILE holds for a service named by its
# URL and under the session's for `upatch`. A refusal and a service
# that cannot be reached stop the run after the push, with what
# `shirudo backend` said, and the wrong usage of the option is refused
# before anything is built. The service is the stand-in of
# helper/backend-mock.py, which logs each request; the packages go to a
# local OCI registry. Needs clang, shirudo-build, shirudo-backend,
# python3 and an OpenSSL >= 3.5 (ML-DSA).

cd "$(dirname "$0")/../.."
. ./test-lib.sh

S=../shirudo
SHB=../tools/shirudo-build/shirudo-build

command -v clang >/dev/null 2>&1 || test_skip_all "no clang"
command -v openssl >/dev/null 2>&1 || test_skip_all "no openssl"
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
[ -x "$S" ] || test_skip_all "shirudo not built"
[ -x "$SHB" ] || test_skip_all "shirudo-build not built (make shirudo-build)"
[ -x ../tools/shirudo-backend/shirudo-backend ] ||
	test_skip_all "shirudo-backend not built (make shirudo-backend)"
[ -e ../vendor/linux/vmlinux.h ] || test_skip_all "no vendor/linux/vmlinux.h (build the tree)"
openssl list -public-key-algorithms 2>/dev/null | grep -qi 'ML-DSA' ||
	test_skip_all "openssl without ML-DSA (needs OpenSSL >= 3.5)"

REPO=$(cd .. && pwd)
case "$SHB" in
/*) B="$SHB" ;;
*)  B="$REPO/${SHB#../}" ;;
esac
P=$REPO/tools/put-shields
TOKEN=eyJhbGciOiJFZERTQSJ9.t7014-claims.t7014-signature

WORK=$(mktemp -d)
SERVER_PID=
MOCK_PID=
cleanup() {
	[ -z "$SERVER_PID" ] || kill "$SERVER_PID" 2>/dev/null || :
	[ -z "$MOCK_PID" ] || kill "$MOCK_PID" 2>/dev/null || :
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
mkdir -p "$WORK/one" "$WORK/pair" "$WORK/refused"
# bpm build takes libbpf's headers from the package's directory.
for package in one pair refused; do
	ln -s "$REPO/vendor" "$WORK/$package/vendor"
done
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

# A shield the stand-in refuses: it answers status 409 for a path that
# ends in in-use.
source_of "$WORK/refused/refused.bpf.c"
printf '[package]\nname = "t7014-refused"\n\n[[upatches]]\nsource = "refused.bpf.c"\n\n[upatches.tree]\nid = "in-use"\n' \
	>"$WORK/refused/Beefile"

# The stand-in for the upatch service, under a certificate of its own
# authority, and a port nothing listens on.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
	-keyout "$WORK/ca.key" -out "$WORK/ca.pem" -days 1 -subj "/CN=ca" \
	2>/dev/null &&
	openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
		-keyout "$WORK/service.key" -out "$WORK/service.csr" \
		-subj "/CN=service" 2>/dev/null &&
	printf 'subjectAltName=IP:127.0.0.1\n' >"$WORK/service.ext" &&
	openssl x509 -req -in "$WORK/service.csr" -CA "$WORK/ca.pem" \
		-CAkey "$WORK/ca.key" -CAcreateserial -out "$WORK/service.pem" \
		-days 1 -extfile "$WORK/service.ext" 2>/dev/null ||
	test_skip_all "openssl could not make the test certificates"
LOG=$WORK/log
python3 ./helper/backend-mock.py "$WORK/port" "$LOG" "$WORK/service.pem" \
	"$WORK/service.key" 2>"$WORK/mock.err" &
MOCK_PID=$!
i=0
while [ ! -s "$WORK/port" ]; do
	i=$((i + 1))
	[ "$i" -lt 100 ] || test_skip_all "the service stand-in did not start"
	sleep .05
done
SERVICE=https://127.0.0.1:$(cat "$WORK/port")
DEAD=https://127.0.0.1:$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
(umask 077 && printf '%s\n' "$TOKEN" >"$WORK/token")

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
export SHIRUDO_BACKEND="$REPO/tools/shirudo-backend/shirudo-backend"
# No session of the user who runs the test reaches a call here.
export SHIRUDO_BACKEND_SESSION="$WORK/session.json"
export UPATCH_TOKEN_FILE="$WORK/token" UPATCH_CA_FILE="$WORK/ca.pem"
unset BPM_OCI_CA_FILE BPM_OCI_USERNAME BPM_OCI_PASSWORD

# put <version> <argument>...: run put-shields on the namespace, with
# what it wrote in $WORK/out and $WORK/err.
put() {
	version=$1
	shift
	"$P" --version "$version" --keys-dir "$WORK/keys" "$@" \
		>"$WORK/out" 2>"$WORK/err"
}

runs() {
	grep -c . "$LOG" 2>/dev/null || :
}

# request <n> <field>: a field of the <n>th request the stand-in logged.
request() {
	sed -n "$1p" "$LOG" | python3 -c '
import json, sys
print(json.load(sys.stdin)[sys.argv[1]])' "$2"
}

# record <n> <id> <package> <version>: request <n> puts that shield at
# the reference and digest the run pushed.
record() {
	sed -n "$1p" "$LOG" | python3 -c '
import json, sys
err, shield, package, version, namespace = sys.argv[1:]
request = json.load(sys.stdin)
assert (request["method"], request["path"]) == ("PUT", "/v1/upatches/" + shield), request
record = json.loads(request["body"])
reference = f"{namespace}/{package}:{version}"
pushed = [line.split() for line in open(err, encoding="utf-8")
          if line.startswith("put-shields: pushed ")]
digests = {words[2]: words[3] for words in pushed}
assert record["reference"] == reference, record
assert record["manifest_digest"] == digests[reference], (record, digests)
assert record["manifest_digest"].startswith("sha256:") and len(record["manifest_digest"]) == 71
' "$WORK/err" "$2" "$3" "$4" "$NAMESPACE"
}

test_expect_success 'put-shields --service puts the shield it pushed' '
	put 1.0.0 --new-index --service "$SERVICE" "$NAMESPACE" "$WORK/one/Beefile" &&
	[ "$(runs)" = 1 ] &&
	record 1 t7014 t7014 1.0.0 &&
	request 1 body | python3 -c "
import json, sys
record = json.load(sys.stdin)
assert record[\"fixes\"] == [\"EXAMPLE-0101\", \"EXAMPLE-0202\"], record
assert record[\"selector\"] == {\"architecture\": [\"aarch64\", \"x86_64\"]}, record
assert record[\"description\"] == \"a shield for the catalog\", record" &&
	grep -qx "put-shields: put t7014 in the catalog of $SERVICE" "$WORK/err" &&
	grep -q "^shirudo bpm tree append $NAMESPACE/t7014:1.0.0 --package-digest sha256:" "$WORK/out" &&
	! grep -q "shirudo.upatch" "$WORK/out"
'

test_expect_success 'the call carries the token of UPATCH_TOKEN_FILE, which no output shows' '
	[ "$(request 1 authorization)" = "Bearer $TOKEN" ] &&
	! grep -q "t7014-claims" "$WORK/out" "$WORK/err"
'

test_expect_success 'each tree entry of a package is a shield of its own' '
	put 1.0.0 --service "$SERVICE" "$NAMESPACE" "$WORK/pair" &&
	[ "$(runs)" = 3 ] &&
	record 2 pair-a t7014-pair 1.0.0 &&
	record 3 pair-b t7014-pair 1.0.0
'

test_expect_success 'UPATCH_CA_FILE names the authority of the service' '
	rc=0 &&
	{ UPATCH_CA_FILE= put 1.0.1 --service "$SERVICE" "$NAMESPACE" \
		"$WORK/one/Beefile" || rc=$?; } &&
	[ "$rc" -eq 1 ] &&
	grep -qx "put-shields: cannot put t7014 in the catalog of $SERVICE" "$WORK/err" &&
	[ "$(runs)" = 3 ] &&
	! UPATCH_CA_FILE="$WORK/none.pem" put 1.0.2 --service "$SERVICE" "$NAMESPACE" \
		"$WORK/one/Beefile" &&
	grep -qx "put-shields: cannot read $WORK/none.pem" "$WORK/err" &&
	[ "$(runs)" = 3 ] &&
	[ ! -e "$REG/ns/t7014/manifests/1.0.2" ]
'

test_expect_success 'a refusal of the service stops the run after the push' '
	rc=0 &&
	{ put 1.0.2 --catalog "$WORK/catalog.json" --service "$SERVICE" "$NAMESPACE" \
		"$WORK/refused/Beefile" "$WORK/pair" || rc=$?; } &&
	[ "$rc" -eq 1 ] &&
	grep -q "backend upatch put: the service refused the call with status 409: the record is in use" \
		"$WORK/err" &&
	grep -qx "put-shields: cannot put in-use in the catalog of $SERVICE" "$WORK/err" &&
	[ "$(runs)" = 4 ] &&
	[ -e "$REG/ns/t7014-refused/manifests/1.0.2" ] &&
	[ ! -e "$REG/ns/t7014-pair/manifests/1.0.2" ] &&
	python3 -c "
import json, sys
shields = json.load(open(sys.argv[1]))[\"shields\"]
assert [(s[\"id\"], s[\"version\"]) for s in shields] == [(\"in-use\", \"1.0.2\")], shields" \
		"$WORK/catalog.json"
'

test_expect_success 'a service that cannot be reached stops it too' '
	rc=0 &&
	{ put 1.0.3 --service "$DEAD" "$NAMESPACE" "$WORK/one/Beefile" || rc=$?; } &&
	[ "$rc" -eq 1 ] &&
	grep -q "backend upatch put: the service at $DEAD gave no reply" "$WORK/err" &&
	grep -qx "put-shields: cannot put t7014 in the catalog of $DEAD" "$WORK/err" &&
	[ "$(runs)" = 4 ]
'

test_expect_success '--service upatch puts under the token of the session' '
	"$SHIRUDO" backend issuer init --key "$WORK/issuer.pem" >/dev/null &&
	"$SHIRUDO" backend login --key "$WORK/issuer.pem" --issuer t7014 \
		--tenant acme --operator ci --upatch "$SERVICE" \
		--ca "$WORK/ca.pem" >/dev/null &&
	before=$(runs) &&
	UPATCH_TOKEN_FILE= UPATCH_CA_FILE= put 1.0.5 --service upatch \
		"$NAMESPACE" "$WORK/one/Beefile" &&
	[ "$(runs)" = $((before + 1)) ] &&
	record "$(runs)" t7014 t7014 1.0.5 &&
	case "$(request "$(runs)" authorization)" in
	"Bearer $TOKEN") false ;;
	"Bearer "*.*.*) ;;
	*) false ;;
	esac &&
	grep -qx "put-shields: put t7014 in the catalog of the session.s upatch service" "$WORK/err" &&
	rm "$SHIRUDO_BACKEND_SESSION" &&
	rc=0 &&
	{ UPATCH_TOKEN_FILE= put 1.0.6 --service upatch "$NAMESPACE" \
		"$WORK/one/Beefile" || rc=$?; } &&
	[ "$rc" -eq 1 ] &&
	grep -q "run .shirudo backend login." "$WORK/err"
'

test_expect_success 'wrong usage of --service is refused before anything is built' '
	before=$(runs) &&
	for service in http://127.0.0.1 "$SERVICE/" "$SERVICE/v1" upatch.test tree https://; do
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
	grep -qx "put-shields: --service <url> needs UPATCH_TOKEN_FILE" "$WORK/err" &&
	true >"$WORK/empty" &&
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
