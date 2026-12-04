#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# jobs/tenants-put: the enrollment service's policy loads the digests of
# its tenants' tokens; the same file again changes nothing; a file that
# names a new token beside the old one and then drops the old one puts
# the new digest and removes the old; --check loads nothing; a digest
# moved to another tenant, even one removed, refuses the file whole.
# Then what it refuses, each with a message and nothing loaded: a file
# that is not JSON or has no tenants, a tenant that is not a tenant's
# name or holds another key, no token, a token that is not a digest, a
# digest named twice, a missing file and wrong usage.

set -eu

test=$(cd "$(dirname "$0")" && pwd)
job=$test/../jobs/tenants-put

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

a=$(printf '%064d' 0 | tr 0 a)
b=$(printf '%064d' 0 | tr 0 b)
c=$(printf '%064d' 0 | tr 0 c)
d=$(printf '%064d' 0 | tr 0 d)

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

refused 'not json' '{"tenants": {'
refused 'no tenants' '{"tpm": {}}'
refused 'none' '{"tenants": {}}'
refused 'tenant upper' "{\"tenants\": {\"Acme\": {\"tokens\": [\"$d\"]}}}"
refused 'another key' "{\"tenants\": {\"acme\": {\"tokens\": [\"$d\"], \"namespace\": \"x\"}}}"
refused 'no token' '{"tenants": {"acme": {"tokens": []}}}'
refused 'not a digest' '{"tenants": {"acme": {"tokens": ["s3cret-token-of-acme-0123456789"]}}}'
refused 'twice' "{\"tenants\": {\"acme\": {\"tokens\": [\"$d\"]}, \"other\": {\"tokens\": [\"$d\"]}}}"
(cd "$work" && run 'no file' "$job" none.json)
run 'no argument' "$job"
