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
# No session of the user who runs the test reaches a call here.
SHIRUDO_BACKEND_SESSION=$W/session.json
export SHIRUDO_BACKEND_SESSION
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

test_expect_success 'session asks with the token and prints the answer' '
	call session >out &&
	sent GET /v1/session "" &&
	grep -q "\"path\":\"/v1/session\"" out &&
	: >log &&
	exits 2 "$S" backend session --service "$URL" --ca ca.pem 2>err &&
	grep -q "backend session: takes --token-file <path>" err &&
	exits 2 call session extra 2>err &&
	grep -q "unexpected argument" err &&
	test ! -s log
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

test_expect_success 'build commands make the calls of their paths, a note or none' '
	id=$(printf "%064d" 0 | tr 0 c) &&
	call build put "$id" --note "shirudo 2026.11" >out &&
	sent PUT "/v1/builds/$id" "{\"schema\": \"shirudo.tree.build/1\",
		\"note\": \"shirudo 2026.11\"}" &&
	call build put "$id" >out &&
	sent PUT "/v1/builds/$id" "{\"schema\": \"shirudo.tree.build/1\"}" &&
	call build get "$id" >out && sent GET "/v1/builds/$id" "" &&
	call build delete "$id" >out && sent DELETE "/v1/builds/$id" "" &&
	call build list --after "$id" --limit 2 >out &&
	sent GET "/v1/builds?after=$id&limit=2" "" &&
	exits 2 call build put --note x --service "$URL" 2>/dev/null
'

test_expect_success 'machine commands make the calls of /v1/machines' '
	ek=000c$(printf "%096d" 0 | tr 0 5) &&
	call machine put "$ek" --node-id "rack3 node07" >out &&
	sent PUT "/v1/machines/$ek" "{\"schema\": \"shirudo.tree.machine/1\",
		\"node_id\": \"rack3 node07\"}" &&
	call machine get "$ek" >out && sent GET "/v1/machines/$ek" "" &&
	call machine delete "$ek" >out && sent DELETE "/v1/machines/$ek" "" &&
	call machine list --after "$ek" --limit 2 >out &&
	sent GET "/v1/machines?after=$ek&limit=2" "" &&
	: >log &&
	exits 2 call machine put "$ek" 2>err &&
	grep -q "backend machine put: " err &&
	exits 2 call machine put --node-id x 2>/dev/null &&
	test ! -s log
'

test_expect_success 'aws-account commands make the calls of /v1/aws-accounts' '
	a=111122223333 &&
	call aws-account put $a --role shirudo-enroll --region us-east-1 >out &&
	sent PUT /v1/aws-accounts/$a "{\"schema\": \"shirudo.tree.aws-account/1\",
		\"role\": \"shirudo-enroll\", \"regions\": [\"us-east-1\"]}" &&
	call aws-account put $a --role shirudo-enroll --region us-east-1 \
		--region eu-west-1 --image-id ami-0123456789abcdef0 \
		--tag "env=prod" --tag "note=a \"b\" = c" --tag empty= >out &&
	sent PUT /v1/aws-accounts/$a "{\"schema\": \"shirudo.tree.aws-account/1\",
		\"role\": \"shirudo-enroll\",
		\"regions\": [\"us-east-1\", \"eu-west-1\"],
		\"image_ids\": [\"ami-0123456789abcdef0\"],
		\"require_tags\": {\"env\": \"prod\",
			\"note\": \"a \\\"b\\\" = c\", \"empty\": \"\"}}" &&
	call aws-account get $a >out && sent GET /v1/aws-accounts/$a "" &&
	call aws-account delete $a >out &&
	sent DELETE /v1/aws-accounts/$a "" &&
	call aws-account list --after $a --limit 2 >out &&
	sent GET "/v1/aws-accounts?after=$a&limit=2" "" &&
	: >log &&
	exits 2 call aws-account put $a --region us-east-1 2>err &&
	grep -q "backend aws-account put: takes --role <name> and at least one --region <region>" err &&
	exits 2 call aws-account put $a --role r 2>/dev/null &&
	exits 2 call aws-account put --role r --region us-east-1 2>err &&
	grep -q "backend aws-account put: takes an <account-id>" err &&
	exits 2 call aws-account put $a --role r --region us-east-1 --tag env 2>err &&
	grep -q "backend aws-account put: --tag takes <key>=<value> with a key of 1 to 128 bytes" err &&
	exits 2 call aws-account put $a --role r --region us-east-1 --tag =x 2>/dev/null &&
	exits 2 call aws-account put $a --role r --region us-east-1 \
		--tag "$(printf "%0129d" 0)=x" 2>/dev/null &&
	exits 2 call aws-account put $a --role r $(printf " --region r%s" \
		1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17) 2>err &&
	grep -q "backend aws-account put: --region is given more than 16 times" err &&
	test ! -s log
'

TENANT_TOKEN=dGVuYW50LXRva2VuLW9mLXQxMDE0LWZvci1hY21lLW5vZGVz
TENANT_DIGEST=$(printf '%s' "$TENANT_TOKEN" | sha256sum | cut -d' ' -f1)

test_expect_success 'tenant token writes the token the service made to a file of its own' '
	call tenant token --output tenant-token >out &&
	sent POST /v1/tenant-tokens "" &&
	test "$(cat tenant-token)" = "$TENANT_TOKEN" &&
	test "$(stat -c %a tenant-token)" = 600 &&
	test "$(wc -l <tenant-token)" -eq 1 &&
	! grep -q "$TENANT_TOKEN" out &&
	grep -q "^Token file:  *tenant-token$" out &&
	grep -q "^Token digest:  *$TENANT_DIGEST$" out &&
	test "$(call tenant token --output -)" = "$TENANT_TOKEN"
'

test_expect_success 'tenant token leaves a file that is there and makes no call for it' '
	: >log &&
	exits 1 call tenant token --output tenant-token 2>err &&
	grep -q "backend tenant token: tenant-token is there already" err &&
	test "$(cat tenant-token)" = "$TENANT_TOKEN" &&
	test ! -s log &&
	exits 2 call tenant token 2>err &&
	grep -q "backend tenant token: takes --output <path>" err &&
	exits 2 call tenant token --output other extra 2>/dev/null &&
	test ! -s log &&
	test ! -e other
'

test_expect_success 'tenant token keeps no file of a call that gave no token' '
	echo full >tenant-mode &&
	exits 1 call tenant token --output refused >out 2>err &&
	test ! -s out &&
	grep -q "backend tenant token: the service refused the call with status 409: too many tokens" err &&
	test ! -e refused &&
	echo empty >tenant-mode &&
	exits 1 call tenant token --output refused >out 2>err &&
	grep -q "the service.s reply holds no tenant token; the service made one: retire $TENANT_DIGEST" err &&
	test ! -e refused &&
	echo bare >tenant-mode &&
	exits 1 call tenant token --output refused >out 2>err &&
	grep -q "holds no tenant token and its digest; the service made one: find it with .shirudo backend tenant list." err &&
	test ! -e refused &&
	rm tenant-mode
'

test_expect_success 'tenant list, get and retire make the calls of /v1/tenant-tokens' '
	call tenant list >out &&
	sent GET /v1/tenant-tokens "" &&
	call tenant list --limit 5 --after "$TENANT_DIGEST" >out &&
	sent GET "/v1/tenant-tokens?after=$TENANT_DIGEST&limit=5" "" &&
	call tenant get "$TENANT_DIGEST" >out &&
	sent GET "/v1/tenant-tokens/$TENANT_DIGEST" "" &&
	call tenant retire "$TENANT_DIGEST" >out &&
	sent DELETE "/v1/tenant-tokens/$TENANT_DIGEST" "" &&
	exits 2 call tenant retire 2>err &&
	grep -q "backend tenant retire: takes a <digest>" err
'

test_expect_success 'upatch commands make the calls of /v1/upatches' '
	digest=sha256:$(printf "%064d" 1) &&
	ref=oci://registry.example.com/acme/xfs-fix:1.0.0 &&
	call upatch put xfs-fix --reference "$ref" --manifest-digest "$digest" \
		>out &&
	sent PUT /v1/upatches/xfs-fix "{\"schema\": \"shirudo.upatch.record/1\",
		\"reference\": \"$ref\", \"manifest_digest\": \"$digest\"}" &&
	call upatch put xfs-fix --reference "$ref" --manifest-digest "$digest" \
		--fixes CVE-2026-63984 --fixes EXAMPLE-0101 --description "" \
		--selector "{ \"labels\": {\"role\": [\"edge\", 1, true, null]} }" \
		>out &&
	sent PUT /v1/upatches/xfs-fix "{\"schema\": \"shirudo.upatch.record/1\",
		\"reference\": \"$ref\", \"manifest_digest\": \"$digest\",
		\"fixes\": [\"CVE-2026-63984\", \"EXAMPLE-0101\"],
		\"selector\": {\"labels\": {\"role\": [\"edge\", 1, true, null]}},
		\"description\": \"\"}" &&
	tail -n 1 log | grep -q "{.\"labels.\":{.\"role.\":\[.\"edge.\",1,true,null\]}}" &&
	call upatch get xfs-fix >out && sent GET /v1/upatches/xfs-fix "" &&
	call upatch get xfs-fix --version 1.0.0 >out &&
	sent GET "/v1/upatches/xfs-fix?version=1.0.0" "" &&
	call upatch delete xfs-fix >out && sent DELETE /v1/upatches/xfs-fix "" &&
	call upatch delete xfs-fix --version 1.0.0+b1 >out &&
	sent DELETE "/v1/upatches/xfs-fix?version=1.0.0+b1" "" &&
	call upatch list >out && sent GET /v1/upatches "" &&
	call upatch list --after xfs-fix/1.0.0 --limit 8 >out &&
	sent GET "/v1/upatches?after=xfs-fix/1.0.0&limit=8" ""
'

test_expect_success 'upatch certificate writes the certificate the service answers' '
	call upatch certificate --output cert.der >out &&
	sent GET /v1/certificate "" &&
	printf "\\060\\202\\001\\012 the certificate of acme \\000\\377" >want.der &&
	cmp cert.der want.der &&
	sum=$(sha256sum <want.der | cut -d" " -f1) &&
	grep -q "^Certificate file: *cert.der$" out &&
	grep -q "^Certificate sha256: *$sum$" out &&
	test "$(wc -l <out)" = 2 &&
	exits 1 call upatch certificate --output cert.der >out 2>err &&
	grep -q "backend upatch certificate: cert.der is there already: name a new file" err &&
	test ! -s out &&
	cmp cert.der want.der &&
	for mode in digest empty text; do
		echo $mode >tenant-mode &&
		exits 1 call upatch certificate -o other.der >out 2>err &&
		grep -q "backend upatch certificate: the service.s reply holds no certificate with its SHA-256" err &&
		test ! -s out &&
		test ! -e other.der || return 1
	done &&
	rm tenant-mode &&
	exits 1 call upatch certificate --output no-such-dir/cert.der 2>err &&
	grep -q "backend upatch certificate: cannot create no-such-dir/cert.der: " err &&
	exits 2 call upatch certificate 2>err &&
	grep -q "backend upatch certificate: takes --output <cert.der>" err &&
	exits 2 call upatch certificate --output a.der extra 2>err &&
	grep -q "unexpected argument .extra." err &&
	test ! -e a.der
'

test_expect_success 'publication commands make the calls of /v1/publications' '
	call publication put qa-enforce >out &&
	sent PUT /v1/publications/qa-enforce \
		"{\"schema\": \"shirudo.upatch.publication/1\"}" &&
	call publication put fleet-all --accept-from qa-observe \
		--merge-from fleet-a --merge-from fleet-b >out &&
	sent PUT /v1/publications/fleet-all "{
		\"schema\": \"shirudo.upatch.publication/1\",
		\"accepts\": [\"qa-observe\"],
		\"merge_from\": [\"fleet-a\", \"fleet-b\"]}" &&
	call publication get qa-enforce >out &&
	sent GET /v1/publications/qa-enforce "" &&
	call publication delete qa-enforce >out &&
	sent DELETE /v1/publications/qa-enforce "" &&
	call publication list --limit 8 --after qa-enforce >out &&
	sent GET "/v1/publications?after=qa-enforce&limit=8" "" &&
	call publication add qa-enforce xfs-fix >out &&
	sent PUT /v1/publications/qa-enforce/upatches/xfs-fix \
		"{\"schema\": \"shirudo.upatch.append/1\"}" &&
	call publication add qa-enforce xfs-fix --version 1.0.0 >out &&
	sent PUT /v1/publications/qa-enforce/upatches/xfs-fix \
		"{\"schema\": \"shirudo.upatch.append/1\", \"version\": \"1.0.0\"}" &&
	call publication remove qa-enforce xfs-fix >out &&
	sent DELETE /v1/publications/qa-enforce/upatches/xfs-fix ""
'

test_expect_success 'sbom commands make the calls of /v1/sboms' '
	root=$(printf "%064d" 7 | tr 0 a) &&
	printf "{\"bomFormat\": \"CycloneDX\", \"components\": []}\n" >sbom.json &&
	call sbom put edge-os 2026.11.2 --sbom sbom.json >out &&
	sent PUT /v1/sboms/edge-os/2026.11.2 "$(cat sbom.json)" &&
	tail -n 1 log | grep -qF "{\\\"bomFormat\\\": \\\"CycloneDX\\\", \\\"components\\\": []}\\n" &&
	call sbom put edge-os 2026.11.2 --sbom sbom.json --root "$root" \
		--built-at 2026-11-12T08:00:00Z >out &&
	sent PUT "/v1/sboms/edge-os/2026.11.2?root=$root&built_at=2026-11-12T08:00:00Z" \
		"$(cat sbom.json)" &&
	call sbom get edge-os 2026.11.2 >out &&
	sent GET /v1/sboms/edge-os/2026.11.2 "" &&
	call sbom get edge-os 2026.11.2 --root "$root" >out &&
	sent GET "/v1/sboms/edge-os/2026.11.2?root=$root" "" &&
	call sbom delete edge-os 2026.11.2 --root "$root" >out &&
	sent DELETE "/v1/sboms/edge-os/2026.11.2?root=$root" "" &&
	call sbom findings edge-os 2026.11.2 >out &&
	sent GET /v1/sboms/edge-os/2026.11.2/findings "" &&
	call sbom findings edge-os 2026.11.2 --root "$root" \
		--after CVE-2026-63984/libstdc%2B%2B6 --limit 8 >out &&
	sent GET "/v1/sboms/edge-os/2026.11.2/findings?root=$root&after=CVE-2026-63984/libstdc%2B%2B6&limit=8" "" &&
	call sbom list >out && sent GET /v1/sboms "" &&
	call sbom list --after edge-os/2026.11.2/- --limit 8 >out &&
	sent GET "/v1/sboms?after=edge-os/2026.11.2/-&limit=8" ""
'

test_expect_success 'an sbom command refuses what the service cannot take' '
	: >log &&
	exits 2 call sbom get edge-os 2>err &&
	grep -q "backend sbom get: takes an <image-id> and an <image-version>" err &&
	exits 2 call sbom get edge-os 1 2 2>err &&
	grep -q "takes one <image-id> and one <image-version>" err &&
	exits 2 call sbom get .edge-os 1 2>err &&
	grep -q "is not an <image-id>" err &&
	exits 2 call sbom get edge-os "1/2" 2>err &&
	grep -q "is not an <image-version>" err &&
	exits 2 call sbom delete edge-os 1 --root ABCDEF 2>err &&
	grep -q "backend sbom delete: --root takes 64 lowercase hex digits" err &&
	exits 2 call sbom put edge-os 1 2>err &&
	grep -q "backend sbom put: takes --sbom <path>" err &&
	exits 2 call sbom put edge-os 1 --sbom sbom.json --built-at "a b" 2>err &&
	grep -q "built-at takes YYYY-MM-DDThh:mm:ssZ" err &&
	exits 1 call sbom put edge-os 1 --sbom no-such-file 2>err &&
	grep -q "backend sbom put: cannot read the SBOM no-such-file" err &&
	exits 2 call sbom findings edge-os 1 --limit 0 2>err &&
	grep -q "limit takes 1 to 9999" err &&
	exits 2 call sbom list --after "a?b" 2>err &&
	grep -q "backend sbom list: --after takes" err &&
	exits 2 call sbom list extra 2>err &&
	grep -q "unexpected argument" err &&
	test ! -s log
'

test_expect_success 'a upatch or publication command refuses what the service cannot take' '
	: >log &&
	digest=sha256:$(printf "%064d" 1) &&
	ref=oci://registry.example.com/acme/xfs-fix:1.0.0 &&
	exits 2 call upatch put xfs-fix --manifest-digest "$digest" 2>err &&
	grep -q "backend upatch put: takes --reference <ref>" err &&
	exits 2 call upatch put xfs-fix --reference "$ref" 2>err &&
	grep -q "backend upatch put: takes --manifest-digest <digest>" err &&
	for selector in "[1]" "7" "\"labels\"" "{} {}" "{\"a\":}" "{}, \"x\": 1"; do
		exits 2 call upatch put xfs-fix --reference "$ref" \
			--manifest-digest "$digest" --selector "$selector" \
			2>err &&
		grep -q "backend upatch put: --selector takes one JSON object" err ||
			return 1
	done &&
	set -- && for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17; do
		set -- "$@" --fixes "EXAMPLE-$i"
	done &&
	exits 2 call upatch put xfs-fix --reference "$ref" \
		--manifest-digest "$digest" "$@" 2>err &&
	grep -q "backend upatch put: --fixes is given more than 16 times" err &&
	exits 2 call upatch get xfs-fix --version "1.0&x=y" 2>err &&
	grep -q "is not a <version>" err &&
	exits 2 call upatch list --after xfs-fix 2>err &&
	grep -q "backend upatch list: --after takes <id>/<version>" err &&
	exits 2 call upatch list --after "xfs-fix/1.0/2" 2>/dev/null &&
	exits 2 call publication add qa-enforce 2>err &&
	grep -q "backend publication add: takes a <tree-id> and an <id>" err &&
	exits 2 call publication add qa-enforce xfs-fix extra 2>/dev/null &&
	exits 2 call publication remove qa-enforce "a/b" 2>err &&
	grep -q "is not an <id>" err &&
	exits 2 call publication remove qa-enforce xfs-fix --version 1 \
		2>/dev/null &&
	exits 2 call publication put 2>/dev/null &&
	test ! -s log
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
	test "$(tr "\n" " " <out)" = \
		"tree group node build machine aws-account tenant upatch publication sbom issuer login status logout session health " &&
	test "$("$S" backend tenant --list-cmds | tr "\n" " ")" = \
		"token list get retire " &&
	"$S" backend tenant token --list-opts | grep -q "^--output" &&
	test "$("$S" backend sbom --list-cmds | tr "\n" " ")" = \
		"put get delete list findings " &&
	"$S" backend sbom findings --list-opts | grep -q "^--after" &&
	"$S" backend sbom put --help 2>&1 |
		grep -q "^usage: shirudo backend sbom put <image-id>" &&
	test "$("$S" backend upatch --list-cmds | tr "\n" " ")" = \
		"put get delete list certificate " &&
	"$S" backend upatch certificate --list-opts | grep -q "^--output" &&
	test "$("$S" backend publication --list-cmds | tr "\n" " ")" = \
		"put get delete list add remove " &&
	"$S" backend publication add --list-opts | grep -q "^--version" &&
	"$S" backend upatch put --help 2>&1 |
		grep -q "^usage: shirudo backend upatch put <id>" &&
	"$S" backend aws-account put --list-opts | grep -q "^--region" &&
	for kind in tree group node build machine aws-account; do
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
