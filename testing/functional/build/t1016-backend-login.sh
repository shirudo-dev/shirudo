#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# `shirudo backend issuer` and `login`: the key an operator signs their
# own tokens with, its JWK set, and the tokens login signs, checks with
# a stand-in for a service and keeps in the session file, from which
# the other commands then take their service and token, `status` shows
# it and `logout` removes it. Needs python3 and openssl.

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
SHIRUDO_BACKEND_SESSION=$W/session.json
export SHIRUDO_BACKEND_SESSION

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

# `shirudo backend login` as alice of acme, with the options given.
login()
{
	"$S" backend login --key issuer.pem --issuer backend.test \
		--tenant acme --operator alice --ca ca.pem "$@"
}

# The member $2 of the service $1 in the session file, or of the login.
kept()
{
	python3 -c '
import json, sys
print(json.load(open(sys.argv[1]))[sys.argv[2]][sys.argv[3]])' \
		session.json "$1" "$2"
}

# `shirudo backend login` at the stand-in provider as the client $1.
provider_login()
{
	client=$1
	shift
	"$S" backend login --client-id "$client" --issuer "$URL/idp" \
		--issuer-ca ca.pem --ca ca.pem "$@"
}

# Set the member $2 of the service $1 in the session file, or of the
# login, to the JSON value $3.
keep()
{
	python3 -c '
import json, os, sys
path, part, member, value = sys.argv[1:5]
session = json.load(open(path))
session[part][member] = json.loads(value)
with open(os.open(path, os.O_WRONLY | os.O_TRUNC), "w") as file:
    json.dump(session, file)' session.json "$1" "$2" "$3"
}

# Whether the token of the service $1 in the session is a JWT that
# issuer.pem signed, with the audience $2 and a life of $3 seconds.
signed()
{
	kept "$1" token >token &&
	cut -d. -f1,2 token | tr -d "\n" >signed &&
	python3 -c '
import base64, json, sys
head, claims, sig = open(sys.argv[1]).read().strip().split(".")
pad = lambda part: base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))
open("sig", "wb").write(pad(sig))
head, claims = json.loads(pad(head)), json.loads(pad(claims))
kid = json.load(open("jwks"))["keys"][0]["kid"]
assert head == {"alg": "EdDSA", "kid": kid, "typ": "JWT"}, head
assert claims["exp"] - claims["iat"] == int(sys.argv[3]), claims
del claims["exp"], claims["iat"]
assert claims == {"iss": "backend.test", "aud": sys.argv[2],
                  "sub": "alice", "tenant": "acme"}, claims' \
		token "$2" "$3" &&
	openssl pkeyutl -verify -inkey issuer.pem -rawin -in signed \
		-sigfile sig >/dev/null
}

# Whether the command after the status exits with it.
exits()
{
	want=$1
	shift
	rc=0
	"$@" || rc=$?
	[ "$rc" -eq "$want" ]
}

test_expect_success 'issuer init makes a key only its owner reads' '
	"$S" backend issuer init --key issuer.pem >out 2>err &&
	test ! -s out && test ! -s err &&
	test "$(stat -c %a issuer.pem)" = 600 &&
	openssl pkey -in issuer.pem -noout -text | grep -q "^ED25519 Private-Key" &&
	cp issuer.pem kept.pem &&
	exits 1 "$S" backend issuer init --key issuer.pem 2>err &&
	grep -q "backend issuer init: cannot create the key file issuer.pem: File exists" err &&
	cmp issuer.pem kept.pem &&
	exits 1 "$S" backend issuer init --key none/issuer.pem 2>err &&
	grep -q "cannot create the key file none/issuer.pem" err
'

test_expect_success 'issuer jwks prints the public key under a name of the key' '
	"$S" backend issuer jwks --key issuer.pem >jwks &&
	openssl pkey -in issuer.pem -pubout -outform DER >public.der &&
	python3 -c "
import base64, hashlib, json, sys
(key,) = json.load(open(sys.argv[1]))[\"keys\"]
public = open(sys.argv[2], \"rb\").read()[-32:]
x = base64.urlsafe_b64encode(public).rstrip(b\"=\").decode()
assert key == {\"kty\": \"OKP\", \"crv\": \"Ed25519\", \"x\": x,
               \"kid\": hashlib.sha256(public).hexdigest()[:16]}, key
" jwks public.der &&
	"$S" backend issuer jwks --key issuer.pem >again &&
	cmp jwks again
'

test_expect_success 'issuer jwks refuses a key others read and what is no such key' '
	cp issuer.pem open.pem && chmod 640 open.pem &&
	exits 1 "$S" backend issuer jwks --key open.pem >out 2>err &&
	test ! -s out &&
	grep -q "the key file open.pem is not a file its owner alone reads and writes" err &&
	(umask 077 && openssl genpkey -algorithm EC \
		-pkeyopt ec_paramgen_curve:P-256 -out ec.pem 2>/dev/null) &&
	exits 1 "$S" backend issuer jwks --key ec.pem 2>err &&
	grep -q "the key file ec.pem does not hold an Ed25519 private key in PEM" err &&
	(umask 077 && echo junk >junk.pem) &&
	exits 1 "$S" backend issuer jwks --key junk.pem 2>err &&
	grep -q "does not hold an Ed25519 private key" err &&
	exits 1 "$S" backend issuer jwks --key missing.pem 2>err &&
	grep -q "cannot open the key file missing.pem" err
'

test_expect_success 'issuer takes a key and nothing else' '
	"$S" backend issuer --list-cmds >out &&
	test "$(tr "\n" " " <out)" = "init jwks " &&
	"$S" backend issuer jwks --help 2>&1 |
		grep -q "^usage: shirudo backend issuer jwks --key <issuer.pem>" &&
	exits 2 "$S" backend issuer 2>/dev/null &&
	exits 2 "$S" backend issuer init 2>err &&
	grep -q "backend issuer init: takes --key <issuer.pem>" err &&
	exits 2 "$S" backend issuer jwks --key issuer.pem extra 2>err &&
	grep -q "unexpected argument" err
'

test_expect_success 'login signs a token for each service and keeps what they take' '
	login --tree "$URL" --upatch "$URL" --sbom "$URL" >out &&
	test "$(stat -c %a session.json)" = 600 &&
	signed tree shirudo-tree 3600 &&
	signed upatch shirudo-upatch 3600 &&
	signed sbom shirudo-sbom 3600 &&
	test "$(kept tree url) $(kept tree ca)" = "$URL $W/ca.pem" &&
	test "$(kept login key) $(kept login ttl)" = "$W/issuer.pem 3600" &&
	grep -q "^Session file:  *$W/session.json$" out &&
	grep -q "^Tenant:  *acme$" out &&
	grep -q "^Services (3):$" out &&
	grep -Eq "^  tree  *20[0-9-]{8}T[0-9:]{8}Z  $URL$" out &&
	grep -Eq "^  sbom  *20[0-9-]{8}T[0-9:]{8}Z  $URL$" out &&
	test "$(grep -c "\"path\": \"/v1/session\"" log)" = 3 &&
	! grep -q "$(kept tree token)" out
'

# Whether the last request the stand-in logged is a $1 of the path $2
# under the token in the file $3.
sent()
{
	tail -n 1 log | python3 -c '
import json, sys
request = json.load(sys.stdin)
assert request["method"] == sys.argv[1], request
assert request["path"] == sys.argv[2], request
token = open(sys.argv[3]).read().strip()
assert request["authorization"] == "Bearer " + token, request' "$1" "$2" "$3"
}

test_expect_success 'a command takes its service and its token from the session' '
	kept tree token >tree.token && kept upatch token >upatch.token &&
	kept sbom token >sbom.token &&
	"$S" backend tree list --limit 2 >out &&
	sent GET "/v1/trees?limit=2" tree.token &&
	"$S" backend node get 000b >out &&
	sent GET /v1/nodes/000b tree.token &&
	"$S" backend build list >out &&
	sent GET /v1/builds tree.token &&
	"$S" backend tenant token --output node.token >out &&
	sent POST /v1/tenant-tokens tree.token &&
	test "$(stat -c %a node.token)" = 600 &&
	"$S" backend tenant list >out &&
	sent GET /v1/tenant-tokens tree.token &&
	"$S" backend machine list >out &&
	sent GET /v1/machines tree.token &&
	"$S" backend aws-account list >out &&
	sent GET /v1/aws-accounts tree.token &&
	"$S" backend publication list >out &&
	sent GET /v1/publications upatch.token &&
	"$S" backend upatch certificate --output session-cert.der >out &&
	sent GET /v1/certificate upatch.token &&
	"$S" backend upatch put xfs-fix --reference oci://r.example.com/a/xfs-fix:1 \
		--manifest-digest "sha256:$(printf %064d 1)" >out &&
	sent PUT /v1/upatches/xfs-fix upatch.token &&
	"$S" backend session --service upatch >out &&
	sent GET /v1/session upatch.token &&
	grep -q "\"audience\": \"shirudo-upatch\"" out &&
	"$S" backend sbom list --limit 2 >out &&
	sent GET "/v1/sboms?limit=2" sbom.token &&
	"$S" backend sbom findings edge-os 2026.11.2 >out &&
	sent GET /v1/sboms/edge-os/2026.11.2/findings sbom.token &&
	"$S" backend session --service sbom >out &&
	sent GET /v1/session sbom.token &&
	grep -q "\"audience\": \"shirudo-sbom\"" out &&
	"$S" backend health --service tree >out &&
	test "$(cat out)" = ok &&
	tail -n 1 log | grep -q "\"authorization\": null"
'

test_expect_success 'the options of a call win over the session, whose token goes nowhere else' '
	(umask 077 && echo other.token.value >other.token) &&
	"$S" backend tree list --token-file other.token >out &&
	sent GET /v1/trees other.token &&
	: >log &&
	exits 2 "$S" backend tree list --service "$URL" --ca ca.pem 2>err &&
	grep -q "backend tree list: takes --token-file <path>" err &&
	exits 2 "$S" backend session 2>err &&
	grep -q "backend session: takes --service <url>" err &&
	test ! -s log
'

test_expect_success 'login takes the audiences and the life of the tokens' '
	login --sbom "$URL" --sbom-audience sbom-server --ttl 900 >out &&
	signed sbom sbom-server 900 &&
	grep -q "^Services (1):$" out &&
	login --upatch "$URL" --upatch-audience upatch-server --ttl 900 >out &&
	signed upatch upatch-server 900 &&
	grep -q "^Services (1):$" out &&
	exits 1 kept tree url 2>/dev/null &&
	exits 1 kept sbom url 2>/dev/null
'

test_expect_success 'login without options logs in again as the session says' '
	kept upatch token >before &&
	sleep 1 &&
	"$S" backend login >out &&
	signed upatch upatch-server 900 &&
	! cmp -s token before &&
	grep -q "^Operator:  *alice$" out &&
	mv session.json aside.json &&
	exits 1 "$S" backend login 2>err &&
	grep -q "backend login: no session to log in again from" err &&
	mv aside.json session.json
'

test_expect_success 'a service that refuses its token leaves the session as it was' '
	cp session.json before.json &&
	: >log &&
	exits 1 login --tree "$URL" --tree-audience refused \
		--upatch "$URL" >out 2>err &&
	test ! -s out &&
	grep -q "backend login: the service at $URL does not take the token: its policy names another issuer or audience, its key file lacks the key" err &&
	test "$(grep -c /v1/session log)" = 1 &&
	exits 1 login --tree "$URL" --tree-audience another 2>err &&
	grep -q "did not answer with the session of the token it was sent" err &&
	exits 1 login --tree https://127.0.0.1:1 2>err &&
	grep -q "the service at https://127.0.0.1:1 gave no reply" err &&
	cmp session.json before.json
'

test_expect_success 'login refuses a session file that is not the user'\''s alone' '
	chmod 640 session.json &&
	exits 1 "$S" backend login 2>err &&
	grep -q "the session file $W/session.json is not a file of yours that you alone read and write" err &&
	chmod 600 session.json &&
	cp session.json before.json &&
	echo "{\"schema\": 2}" >session.json &&
	exits 1 "$S" backend login 2>err &&
	grep -q "is not one .shirudo backend login. wrote" err &&
	mv before.json session.json
'

test_expect_success 'a session that cannot serve a call says how to get one that can' '
	: >log &&
	exits 1 "$S" backend tree list 2>err &&
	grep -q "backend tree list: the session has no tree service: log in to it with .shirudo backend login." err &&
	login --tree "$URL" --ttl 1 >out &&
	sleep 2 &&
	: >log &&
	exits 1 "$S" backend group list 2>err &&
	grep -q "backend group list: the session.s token for the tree service expired: run .shirudo backend login." err &&
	"$S" backend health --service tree >out &&
	: >log &&
	mv session.json aside.json &&
	exits 2 "$S" backend tree list 2>err &&
	grep -q "backend tree list: takes --service <url>" err &&
	exits 1 "$S" backend session --service tree 2>err &&
	grep -q "backend session: no session to take the tree service from: run .shirudo backend login." err &&
	mv aside.json session.json &&
	test ! -s log
'

test_expect_success 'status shows the session without its tokens and logout removes it' '
	login --tree "$URL" --upatch "$URL" >login.out &&
	: >log &&
	"$S" backend status >out &&
	cmp out login.out &&
	! grep -q "$(kept upatch token)" out &&
	test ! -s log &&
	exits 2 "$S" backend status extra 2>err &&
	grep -q "backend status: unexpected argument" err &&
	exits 2 "$S" backend logout --all 2>/dev/null &&
	test -f session.json &&
	"$S" backend logout >out 2>err &&
	test ! -s out && test ! -s err && test ! -e session.json &&
	"$S" backend logout &&
	exits 1 "$S" backend status >out 2>err &&
	test ! -s out &&
	grep -q "backend status: no session: run .shirudo backend login." err &&
	exits 2 "$S" backend upatch list 2>err &&
	grep -q "takes --service <url>" err
'

test_expect_success 'login asks an identity provider and keeps what the services read from its token' '
	: >log &&
	provider_login cli --scope "openid offline_access" --tree "$URL" \
		--upatch "$URL" >out 2>err &&
	grep -q "backend login: to log in, open $URL/idp/activate?user_code=WDJB-MJHT in a browser, or open $URL/idp/activate and enter the code WDJB-MJHT" err &&
	grep -q "\"path\": \"/idp/device\"" log &&
	grep -q "\"body\": \"client_id=cli&scope=openid%20offline_access\"" log &&
	grep -q "device_code=device-cli&client_id=cli" log &&
	test "$(grep -c "\"path\": \"/idp/token\"" log)" = 2 &&
	test "$(kept login method)" = device &&
	test "$(kept login issuer)" = "$URL/idp" &&
	test "$(kept login tenant)" = acme &&
	test "$(kept login operator)" = alice@example.com &&
	test "$(kept login refresh_token)" = refresh-cli &&
	test "$(kept tree audience)" = shirudo &&
	test "$(kept tree token)" = "$(kept upatch token)" &&
	test "$(stat -c %a session.json)" = 600 &&
	grep -q "^Operator: *alice@example.com$" out &&
	! grep -q "$(kept tree token)" out err &&
	: >log &&
	"$S" backend tree list >/dev/null &&
	grep -q "\"authorization\": \"Bearer $(kept tree token)\"" log &&
	! grep -q /idp/ log
'

test_expect_success 'a command signs in again by itself before a token of the provider expires' '
	provider_login short --tree "$URL" >/dev/null 2>&1 &&
	kept tree token >before &&
	test "$(kept tree expires)" -lt "$(($(date +%s) + 60))" &&
	: >log &&
	"$S" backend tree list >/dev/null 2>err &&
	test ! -s err &&
	grep -q "grant_type=refresh_token&refresh_token=refresh-short&client_id=short" log &&
	test "$(kept login refresh_token)" = refresh-short+ &&
	test "$(kept tree expires)" -gt "$(($(date +%s) + 3000))" &&
	! grep -q "Bearer $(cat before)\"" log &&
	grep -q "\"authorization\": \"Bearer $(kept tree token)\", \"body\": \"\", \"method\": \"GET\", \"path\": \"/v1/trees\"" log &&
	: >log &&
	"$S" backend tree list >/dev/null &&
	! grep -q /idp/ log
'

test_expect_success 'a new token a service refuses leaves the session the one it has' '
	provider_login short --tree "$URL" >/dev/null 2>&1 &&
	cp session.json before.json &&
	echo refused >idp-mode &&
	: >log &&
	"$S" backend tree list >/dev/null 2>err &&
	rm idp-mode &&
	grep -q "the service at $URL does not take the token" err &&
	grep -q "grant_type=refresh_token&refresh_token=refresh-short&client_id=short" log &&
	grep -q "\"authorization\": \"Bearer $(kept tree token)\", \"body\": \"\", \"method\": \"GET\", \"path\": \"/v1/trees\"" log &&
	cmp session.json before.json
'

test_expect_success 'once the provider takes the refresh token no longer, login asks the user again' '
	keep login refresh_token "\"gone\"" &&
	keep tree expires 1 &&
	test "$(stat -c %a session.json)" = 600 &&
	exits 1 "$S" backend tree list >out 2>err &&
	test ! -s out &&
	grep -q "the session.s token for the tree service expired: run .shirudo backend login." err &&
	test "$(kept login refresh_token)" = gone &&
	"$S" backend login >out 2>err &&
	grep -q "to log in, open $URL/idp/activate" err &&
	test "$(kept login refresh_token)" = refresh-short &&
	test "$(kept login client_id)" = short
'

test_expect_success 'a login signs the account up and acts in the tenant it is given' '
	: >log &&
	provider_login new --tree "$URL" --upatch "$URL" >out 2>err &&
	grep -q "backend login: the tree service made a tenant for the account" err &&
	test "$(grep -c "\"method\": \"POST\", \"path\": \"/v1/login\"" log)" = 1 &&
	grep -q "\"authorization\": \"Bearer $(kept tree token)\", \"body\": \"\", \"method\": \"POST\", \"path\": \"/v1/login\", \"tenant\": null" log &&
	test "$(grep -c "\"path\": \"/v1/session\", \"tenant\": null" log)" = 1 &&
	test "$(grep -c "\"path\": \"/v1/session\", \"tenant\": \"github-1001\"" log)" = 1 &&
	test "$(kept login tenant)" = github-1001 &&
	test "$(kept login operator)" = sub-new &&
	grep -q "^Tenant: *github-1001$" out &&
	: >log &&
	"$S" backend tree list >/dev/null &&
	"$S" backend upatch list >/dev/null &&
	test "$(grep -c "\"tenant\": \"github-1001\"" log)" = 2 &&
	! grep -q /v1/login log
'

test_expect_success 'an account with several tenants names the one it acts in' '
	cp session.json before.json &&
	exits 1 provider_login two --tree "$URL" >out 2>err &&
	grep -q "takes the token and gives the account no tenant to act in: give --tenant <tenant> where the account has several" err &&
	exits 1 provider_login two --tenant nobody --tree "$URL" >>out 2>err &&
	grep -q "the service refused the call with status 403: not a member of the tenant" err &&
	test ! -s out &&
	cmp session.json before.json &&
	provider_login two --tenant umbrella --tree "$URL" >out 2>/dev/null &&
	test "$(kept login tenant)" = umbrella &&
	grep -q "^Tenant: *umbrella$" out &&
	: >log &&
	"$S" backend tree list >/dev/null &&
	grep -q "\"path\": \"/v1/trees\", \"tenant\": \"umbrella\"" log &&
	keep tree expires "$(($(date +%s) + 10))" &&
	: >log &&
	"$S" backend tree list >/dev/null 2>err &&
	test ! -s err &&
	grep -q "\"path\": \"/v1/session\", \"tenant\": \"umbrella\"" log &&
	! grep -q /v1/login log &&
	test "$(kept login tenant)" = umbrella &&
	: >log &&
	"$S" backend login >/dev/null 2>&1 &&
	grep -q "\"path\": \"/v1/session\", \"tenant\": \"umbrella\"" log &&
	provider_login two --tenant acme --tree "$URL" >/dev/null 2>&1 &&
	test "$(kept login tenant)" = acme
'

test_expect_success 'a session of a key names no tenant in a header' '
	login --tree "$URL" >/dev/null &&
	: >log &&
	"$S" backend tree list >/dev/null &&
	grep -q "\"path\": \"/v1/trees\", \"tenant\": null" log &&
	! grep -q /v1/login log
'

test_expect_success 'a login the provider or the user refuses keeps nothing' '
	cp session.json before.json &&
	exits 1 provider_login denied --tree "$URL" >out 2>err &&
	grep -q "backend login: the provider refused the login" err &&
	exits 1 provider_login unknown --tree "$URL" 2>err &&
	grep -q "the provider refused the client unknown a device code with status 400" err &&
	exits 1 "$S" backend login --client-id cli --issuer "$URL/none" \
		--issuer-ca ca.pem --tree "$URL" 2>err &&
	grep -q "the provider has no configuration at $URL/none/.well-known/openid-configuration: status 401" err &&
	exits 1 "$S" backend login --client-id cli --issuer http://id.test \
		--tree "$URL" 2>err &&
	grep -q "the provider http://id.test is not an https URL" err &&
	exits 1 "$S" backend login --client-id cli --issuer "$URL/idp" \
		--tree "$URL" 2>err &&
	grep -q "its certificate is not trusted" err &&
	test ! -s out &&
	cmp session.json before.json
'

test_expect_success 'login says which options it lacks' '
	exits 2 login 2>err &&
	grep -q "backend login: takes --tree <url>, --upatch <url>, --sbom <url> or several of them" err &&
	exits 2 "$S" backend login --key issuer.pem --tree "$URL" 2>err &&
	grep -q "takes --issuer <name>, --tenant <tenant> and --operator <name> with --key" err &&
	exits 2 "$S" backend login --ttl 60 2>err &&
	grep -q "takes --client-id <id> or --key <issuer.pem> with its other options" err &&
	exits 2 login --tree "$URL" --client-id cli 2>err &&
	grep -q "takes --client-id <id> or --key <issuer.pem>" err &&
	exits 2 login --tree "$URL" --scope openid 2>err &&
	grep -q "backend login: --scope does not go with --key" err &&
	exits 2 login --tree "$URL" --ttl 86401 2>/dev/null &&
	exits 2 login --tree "$URL" extra 2>/dev/null &&
	exits 1 "$S" backend login --key issuer.pem --issuer backend.test \
		--tenant acme --operator alice --tree "$URL" \
		--ca none.pem 2>err &&
	grep -q "cannot find the file none.pem of --ca" err &&
	"$S" backend login --help 2>&1 | grep -q "^usage: shirudo backend login --client-id"
'

test_done
