#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# `shirudo backend issuer`: the key an operator signs their own tokens
# with and its JWK set. Needs python3 and openssl.

cd "$(dirname "$0")/../.."
. ./test-lib.sh

S=$(realpath ../shirudo)
SHIRUDO_BACKEND=$(realpath ../tools/shirudo-backend/shirudo-backend)
export SHIRUDO_BACKEND
[ -x "$SHIRUDO_BACKEND" ] || test_skip_all "shirudo-backend is not built"
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
command -v openssl >/dev/null 2>&1 || test_skip_all "no openssl"

W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
cd "$W"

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

test_done
