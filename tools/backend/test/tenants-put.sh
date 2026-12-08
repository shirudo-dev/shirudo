#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# jobs/tenants-put: the enrollment service's policy loads the digests of
# its tenants' tokens; the same file again changes nothing; a file that
# names a new token beside the old one and then drops the old one puts
# the new digest and removes the old; --check loads nothing; a digest
# moved to another tenant, even one removed, refuses the file whole. The
# rows of tokens made for operators stay as they are under a file that
# does not name them and under one that names a live one in its tenant;
# one of another tenant and one its operator retired refuse the file.
# Then what it refuses, each with a message and nothing loaded: a file
# that is not JSON or has no tenants, a tenant that is not a tenant's
# name or holds another key, tokens that are no list, a token that is
# not a digest, a digest named twice, a missing file and wrong usage.
# A tenant that names no token, with an empty list or without the key,
# loads nothing and removes what the file named for it before.

set -eu

test=$(cd "$(dirname "$0")" && pwd)
job=$test/../jobs/tenants-put

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

a=$(printf '%064d' 0 | tr 0 a)
b=$(printf '%064d' 0 | tr 0 b)
c=$(printf '%064d' 0 | tr 0 c)
d=$(printf '%064d' 0 | tr 0 d)
e=$(printf '%064d' 0 | tr 0 e)
f=$(printf '%064d' 0 | tr 0 f)
g=$(printf '%064d' 0 | tr 0 1)

# run <what> <command>...: run a command, then name its status.
run()
{
	what=$1
	shift
	status=0
	"$@" 2>&1 || status=$?
	printf '%s: status %d\n' "$what" "$status"
}

# policy <file> <tenants>: a policy of the enrollment service with those
# tenants.
policy()
{
	cat >"$1" <<POLICY
{"challenge_ttl_s": 600,
 "tpm": {"source": "inventory:dc1", "ek_ca": "/etc/enroll/ek-ca.pem", "inventory": {}},
 "tenants": $2}
POLICY
}

# refused <what> <file content>: the job on that file.
refused()
{
	printf '%s\n' "$2" >"$work/bad.json"
	run "$1" "$job" "$work/bad.json"
}

policy "$work/first.json" "{\"acme\": {\"tokens\": [\"$a\"], \"eks\": []},
 \"umbrella\": {\"tokens\": [\"$b\"], \"aws_accounts\": []}}"
run 'first put' "$job" "$work/first.json"
run 'again' "$job" - <"$work/first.json"

policy "$work/both.json" "{\"acme\": {\"tokens\": [\"$a\", \"$c\"]},
 \"umbrella\": {\"tokens\": [\"$b\"]}}"
run 'a second token' "$job" "$work/both.json"
policy "$work/new.json" "{\"acme\": {\"tokens\": [\"$c\"]},
 \"umbrella\": {\"tokens\": [\"$b\"]}}"
run 'the first dropped' "$job" "$work/new.json"
policy "$work/check.json" "{\"acme\": {\"tokens\": [\"$c\", \"$d\"]},
 \"umbrella\": {\"tokens\": [\"$b\"]}}"
run 'check' "$job" --check "$work/check.json"
policy "$work/moved.json" "{\"acme\": {\"tokens\": [\"$c\"]},
 \"umbrella\": {\"tokens\": [\"$b\", \"$a\"]}}"
run 'a removed digest in another tenant' "$job" "$work/moved.json"
policy "$work/moved.json" "{\"acme\": {\"tokens\": [\"$c\", \"$b\"]}}"
run 'a digest in another tenant' "$job" "$work/moved.json"

# Tokens made for operators: acme's e, acme's f, which its operator
# retired, and umbrella's g.
# shellcheck disable=SC2086 # a command with its options, to be split
$CLICKHOUSE_CLIENT --query "INSERT INTO shirudo.tenant_tokens
	(token_sha256, tenant, removed, source, put_by) VALUES
	('$e', 'acme', 0, 'operator', 'alice'), ('$f', 'acme', 1, 'operator', 'alice'),
	('$g', 'umbrella', 0, 'operator', 'bob')"
run 'beside the tokens of operators' "$job" "$work/new.json"
policy "$work/named.json" "{\"acme\": {\"tokens\": [\"$c\", \"$e\"]},
 \"umbrella\": {\"tokens\": [\"$b\"]}}"
run 'the token of an operator named' "$job" "$work/named.json"
run 'and no longer named' "$job" "$work/new.json"
policy "$work/named.json" "{\"acme\": {\"tokens\": [\"$c\", \"$g\"]},
 \"umbrella\": {\"tokens\": [\"$b\"]}}"
run 'the token of an operator of another tenant' "$job" "$work/named.json"
policy "$work/named.json" "{\"acme\": {\"tokens\": [\"$c\", \"$f\"]},
 \"umbrella\": {\"tokens\": [\"$b\"]}}"
run 'a token its operator retired' "$job" "$work/named.json"

refused 'not json' '{"tenants": {'
refused 'no tenants' '{"tpm": {}}'
refused 'none' '{"tenants": {}}'
refused 'tenant upper' "{\"tenants\": {\"Acme\": {\"tokens\": [\"$d\"]}}}"
refused 'another key' "{\"tenants\": {\"acme\": {\"tokens\": [\"$d\"], \"namespace\": \"x\"}}}"
refused 'tokens not a list' "{\"tenants\": {\"acme\": {\"tokens\": \"$d\"}}}"
refused 'not a digest' '{"tenants": {"acme": {"tokens": ["s3cret-token-of-acme-0123456789"]}}}'
refused 'twice' "{\"tenants\": {\"acme\": {\"tokens\": [\"$d\"]}, \"other\": {\"tokens\": [\"$d\"]}}}"
(cd "$work" && run 'no file' "$job" none.json)

policy "$work/notoken.json" "{\"acme\": {\"tokens\": [], \"eks\": []},
 \"umbrella\": {\"tokens\": [\"$b\"]}, \"initech\": {\"aws_accounts\": []}}"
run 'tenants without a token' "$job" "$work/notoken.json"
run 'no argument' "$job"
