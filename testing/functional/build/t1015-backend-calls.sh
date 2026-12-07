#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# `shirudo backend` against a stand-in for a service: the method, path,
# token and body of each call, what it prints for a status 200, and how
# it reports a refusal. Needs python3 and openssl.

cd "$(dirname "$0")/../.."
. ./test-lib.sh

S=$(realpath ../shirudo)
M=$(realpath helper)
SHIRUDO_BACKEND=$(realpath ../tools/shirudo-backend/shirudo-backend)
export SHIRUDO_BACKEND
[ -x "$SHIRUDO_BACKEND" ] || test_skip_all "shirudo-backend is not built"
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
command -v openssl >/dev/null 2>&1 || test_skip_all "no openssl"

W=$(mktemp -d)
cleanup() {
	[ ! -s "$W/pid" ] || kill "$(cat "$W/pid")" 2>/dev/null || true
	rm -rf "$W"
}
trap cleanup EXIT
cd "$W"

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
	-keyout ca.key -out ca.pem -days 1 -subj "/CN=ca" 2>/dev/null &&
	openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
		-keyout service.key -out service.csr -subj "/CN=service" \
		2>/dev/null &&
	printf 'subjectAltName=IP:127.0.0.1\n' >service.ext &&
	openssl x509 -req -in service.csr -CA ca.pem -CAkey ca.key \
		-CAcreateserial -out service.pem -days 1 \
		-extfile service.ext 2>/dev/null ||
	test_skip_all "openssl could not make the test certificates"

python3 "$M/backend-mock.py" port log service.pem service.key 2>mock.err &
echo $! >pid
i=0
while [ ! -s port ] && [ "$i" -lt 100 ]; do
	i=$((i + 1))
	sleep .05
done
[ -s port ] || test_skip_all "the service stand-in did not start"
URL=https://127.0.0.1:$(cat port)

TOKEN=eyJhbGciOiJFZERTQSJ9.t1015-claims.t1015-signature
(umask 077 && printf '%s\n' "$TOKEN" >token)

# Whether the command after the status exits with it.
exits()
{
	want=$1
	shift
	rc=0
	"$@" || rc=$?
	[ "$rc" -eq "$want" ]
}

# `shirudo backend` with the words given, at the stand-in with the token.
call()
{
	"$S" backend "$@" --service "$URL" --ca ca.pem --token-file token
}

# Whether the last request the stand-in logged has the method $1, the
# path $2 and the body $3, a JSON document or nothing, and the token.
sent()
{
	tail -n 1 log | python3 -c '
import json, sys
request = json.load(sys.stdin)
method, path, body = sys.argv[1:4]
assert request["method"] == method, request
assert request["path"] == path, request
assert request["authorization"] == "Bearer " + sys.argv[4], request
if body:
    assert json.loads(request["body"]) == json.loads(body), request
else:
    assert request["body"] == "", request' "$1" "$2" "$3" "$TOKEN"
}

test_expect_success 'health asks without a token and prints the answer' '
	"$S" backend health --service "$URL" --ca ca.pem >out &&
	test "$(cat out)" = ok &&
	tail -n 1 log | grep -q "\"authorization\": null" &&
	tail -n 1 log | grep -q "\"path\": \"/healthz\""
'

test_expect_success 'a service whose certificate nothing vouches for gets no call' '
	: >log &&
	exits 1 "$S" backend health --service "$URL" >out 2>err &&
	test ! -s out && test ! -s log &&
	grep -q "gave no reply: it did not answer, or its certificate is not trusted" err
'

test_expect_success 'tree put, get, delete and list make the calls of /v1/trees' '
	call tree put fleet-base --reference stable \
		--endpoint oci://registry.example.com/shirudo/fleet-base >out &&
	sent PUT /v1/trees/fleet-base "{\"schema\": \"shirudo.tree.record/1\",
		\"endpoint\": \"oci://registry.example.com/shirudo/fleet-base\",
		\"reference\": \"stable\"}" &&
	grep -q "^{\"body\":{\"endpoint\":.*\"path\":\"/v1/trees/fleet-base\"}$" out &&
	call tree get fleet-base >out &&
	sent GET /v1/trees/fleet-base "" &&
	call tree delete fleet-base >out &&
	sent DELETE /v1/trees/fleet-base "" &&
	call tree list >out &&
	sent GET /v1/trees "" &&
	call tree list --after fleet-base >out &&
	sent GET "/v1/trees?after=fleet-base" "" &&
	call tree list --limit 20 >out &&
	sent GET "/v1/trees?limit=20" "" &&
	call tree list --limit 9999 --after fleet-base >out &&
	sent GET "/v1/trees?after=fleet-base&limit=9999" ""
'

test_expect_success 'group and node commands make the calls of their paths' '
	ak=000b$(printf "%064d" 7) &&
	call group put prod --tree fleet-base >out &&
	sent PUT /v1/groups/prod "{\"schema\": \"shirudo.tree.group/1\",
		\"tree_id\": \"fleet-base\"}" &&
	call group get prod >out && sent GET /v1/groups/prod "" &&
	call group delete prod >out && sent DELETE /v1/groups/prod "" &&
	call group list --limit 2 >out && sent GET "/v1/groups?limit=2" "" &&
	call node put "$ak" --group prod >out &&
	sent PUT "/v1/nodes/$ak" "{\"schema\": \"shirudo.tree.node/1\",
		\"group\": \"prod\"}" &&
	call node get "$ak" >out && sent GET "/v1/nodes/$ak" "" &&
	call node delete "$ak" >out && sent DELETE "/v1/nodes/$ak" "" &&
	call node list --after "$ak" >out &&
	sent GET "/v1/nodes?after=$ak" ""
'

test_expect_success 'a refusal is reported with its status and exits with 1' '
	exits 1 call tree get missing >out 2>err &&
	test ! -s out &&
	test "$(cat err)" = "backend tree get: the service refused the call with status 404: the tenant has no such record" &&
	exits 1 call group delete in-use 2>err &&
	grep -q "backend group delete: the service refused the call with status 409: the record is in use" err &&
	(umask 077 && : >empty) &&
	exits 1 "$S" backend tree list --service "$URL" --ca ca.pem \
		--token-file empty 2>err &&
	grep -q "the token file empty does not hold one token" err
'

test_expect_success 'an answer a terminal cannot take is not printed' '
	exits 1 call tree get binary >out 2>err &&
	test ! -s out &&
	grep -q "the service.s reply is not text" err &&
	exits 1 call tree get large >out 2>err &&
	test ! -s out &&
	grep -q "its reply is larger than a reply may be" err
'

test_expect_success 'a name that cannot stand in a path is a usage error' '
	: >log &&
	exits 2 call tree get "a/b" 2>err &&
	grep -q "backend tree get: .a/b. is not a <tree-id>" err &&
	exits 2 call tree get "a?b=c" 2>/dev/null &&
	exits 2 call tree get 2>err &&
	grep -q "backend tree get: takes a <tree-id>" err &&
	exits 2 call tree get one two 2>err &&
	grep -q "takes one <tree-id>" err &&
	exits 2 call tree put fleet-base --reference stable 2>err &&
	grep -q "backend tree put: takes --endpoint <oci-url>" err &&
	exits 2 call group put prod 2>err &&
	grep -q "backend group put: takes --tree <tree-id>" err &&
	exits 2 call node put 000b --service "$URL" 2>/dev/null &&
	exits 2 call tree list --limit 0 2>err &&
	grep -q "backend tree list: --limit takes 1 to 9999, not .0." err &&
	exits 2 call tree list --limit 10000 2>/dev/null &&
	exits 2 call tree list --limit 05 2>/dev/null &&
	exits 2 call tree list --after "a&limit=1" 2>/dev/null &&
	exits 2 "$S" backend tree list --service "$URL" 2>err &&
	grep -q "backend tree list: takes --token-file <path>" err &&
	test ! -s log
'

test_expect_success 'each level lists its subcommands and options' '
	"$S" backend --list-cmds >out &&
	test "$(tr "\n" " " <out)" = "tree group node health " &&
	for kind in tree group node; do
		test "$("$S" backend $kind --list-cmds | tr "\n" " ")" = \
			"put get delete list " &&
		"$S" backend $kind --help 2>&1 |
			grep -q "^usage: shirudo backend $kind <put|get|delete|list>" &&
		"$S" backend $kind put --help 2>&1 |
			grep -q "^usage: shirudo backend $kind put <" &&
		"$S" backend $kind list --list-opts | grep -q "^--limit" ||
			return 1
	done &&
	exits 2 "$S" backend tree 2>/dev/null &&
	exits 2 "$S" backend tree remove 2>err &&
	grep -q "is not a known subcommand" err
'

test_done
