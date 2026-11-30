#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# test/stub-shirudo.sh -- stand in for `shirudo bpm tree show` in the
# tests of jobs/tree-ingest, and for `shirudo attest challenge` and
# `shirudo attest verify` in the tests of enroll-server.
#
# For bpm tree show it fetches and verifies nothing: it names its
# arguments on standard error, prints the file STUB_SHOW_OUTPUT names
# and exits with STUB_SHOW_STATUS, 0 by default.
#
# For attest it does no cryptography and reads its documents as text, so
# they have to be compact JSON, as the tests write them. It takes the
# options the service passes, in any order, and refuses another one with
# status 2, as shirudo does.
#
#   attest challenge --evidence <keys.json> --ak-name <hex>
#       [--ek-name <hex>] [--ek-ca <bundle>] --output <path>
#
# The challenge is refused, with `verdict: fail` and status 1, unless
# the key file names the attestation key of --ak-name, with --ek-name
# the endorsement key of that name, and with --ek-ca a certificate that
# is a line of the bundle: the stub's bundle lists the certificates it
# takes. A key file with no ek.public is no endorsement key: status 2.
# The challenge written to --output carries the credential in the open,
# as credential_blob, where a test's node reads what a TPM would
# recover. The last two lines printed are shirudo's: `challenge: <path>`
# and `credential: <hex>`.
#
#   attest verify --evidence <evidence.json> --nonce <hex>
#       --ak-name <hex> --ek-name <hex> --expect-credential <hex>
#       [<pin>...]
#
# The verdict is ok when the evidence carries that nonce, both names and
# that credential, and fail with status 1 otherwise. A file that is not
# a JSON object is no evidence: status 2. The pins are taken unchecked.
#
#   STUB_ATTEST_LOG     a file that gets one line per attest run: the
#                       subcommand and its options, without the value of
#                       --expect-credential.
#   STUB_ATTEST_STATUS  exit with this status after logging the run, and
#                       do nothing else.
#   STUB_ATTEST_SLEEP   sleep this many seconds first.

set -eu

# holds <file> <text>: the file contains the text.
holds()
{
	grep -qF -- "$2" "$1"
}

attest_log()
{
	[ -n "${STUB_ATTEST_LOG:-}" ] || return 0
	printf '%s\n' "$1" >>"$STUB_ATTEST_LOG"
}

attest_challenge()
{
	evidence=
	ak=
	ek=
	ca=
	output=
	said='attest challenge'
	while [ $# -gt 0 ]; do
		[ $# -ge 2 ] || exit 2
		case "$1" in
		--evidence) evidence=$2 ;;
		--ak-name) ak=$2 ;;
		--ek-name) ek=$2 ;;
		--ek-ca) ca=$2 ;;
		--output) output=$2 ;;
		*) exit 2 ;;
		esac
		said="$said $1 $2"
		shift 2
	done
	attest_log "$said"
	[ -z "${STUB_ATTEST_SLEEP:-}" ] || sleep "$STUB_ATTEST_SLEEP"
	[ -z "${STUB_ATTEST_STATUS:-}" ] || exit "$STUB_ATTEST_STATUS"
	[ -n "$evidence" ] && [ -n "$ak" ] && [ -n "$output" ] || exit 2
	holds "$evidence" '"public":"' || {
		echo "stub-shirudo: $evidence carries no endorsement key" >&2
		exit 2
	}

	fail=0
	holds "$evidence" "\"ak\":{\"name\":\"$ak\"}" || fail=1
	if [ -n "$ek" ]; then
		holds "$evidence" "\"name\":\"$ek\"}" || fail=1
	fi
	if [ -n "$ca" ]; then
		cert=$(sed -n 's/.*"ek_certificate":"\([^"]*\)".*/\1/p' "$evidence")
		[ -n "$cert" ] && grep -qxF -- "$cert" "$ca" || fail=1
	fi
	# Neither option leaves nothing that vouches for the key.
	[ -n "$ek$ca" ] || fail=1
	if [ "$fail" -ne 0 ]; then
		echo 'verdict: fail'
		exit 1
	fi

	credential=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')
	type=$(sed -n 's/.*"ek":{"type":"\([a-z]*\)".*/\1/p' "$evidence")
	printf '{"schema":1,"kind":"shirudo-credential","ek":{"type":"%s"},"ak_name":"%s","credential_blob":"%s","secret":"00"}\n' \
		"$type" "$ak" "$credential" >"$output"
	printf 'challenge: %s\ncredential: %s\n' "$output" "$credential"
}

attest_verify()
{
	evidence=
	nonce=
	ak=
	ek=
	credential=
	said='attest verify'
	while [ $# -gt 0 ]; do
		case "$1" in
		--require-initrd | --strict-anchor | --allow-runtime-events)
			said="$said $1"
			shift
			continue ;;
		esac
		[ $# -ge 2 ] || exit 2
		shown=$2
		case "$1" in
		--evidence) evidence=$2 ;;
		--nonce) nonce=$2 ;;
		--ak-name) ak=$2 ;;
		--ek-name) ek=$2 ;;
		--expect-credential)
			credential=$2
			shown='<credential>' ;;
		--expect-pcr | --expect-bind-pcr | --expect-config-root | \
		--expect-config-pcr | --expect-config-nvpcr) ;;
		*) exit 2 ;;
		esac
		said="$said $1 $shown"
		shift 2
	done
	attest_log "$said"
	[ -z "${STUB_ATTEST_SLEEP:-}" ] || sleep "$STUB_ATTEST_SLEEP"
	[ -z "${STUB_ATTEST_STATUS:-}" ] || exit "$STUB_ATTEST_STATUS"
	[ -n "$evidence" ] && [ -n "$nonce" ] && [ -n "$ak" ] && [ -n "$ek" ] &&
		[ -n "$credential" ] || exit 2
	[ "$(head -c 1 "$evidence")" = '{' ] || {
		echo "stub-shirudo: $evidence is not a shirudo evidence document" >&2
		exit 2
	}

	fail=0
	check()
	{
		if holds "$evidence" "$2"; then
			printf '  OK    %s\n' "$1"
		else
			printf '  FAIL  %s\n' "$1"
			fail=1
		fi
	}
	check 'nonce: the one requested' "\"nonce\":\"$nonce\""
	check 'attestation key: the pinned key' "\"name\":\"$ak\""
	check 'endorsement key: the pinned key' "\"name\":\"$ek\""
	check 'credential: the one the challenge carried' \
		"\"credential\":{\"value\":\"$credential\"}"
	if [ "$fail" -ne 0 ]; then
		echo 'verdict: fail'
		exit 1
	fi
	echo 'verdict: ok'
}

case "${1:-} ${2:-}" in
'attest challenge')
	shift 2
	attest_challenge "$@"
	exit 0 ;;
'attest verify')
	shift 2
	attest_verify "$@"
	exit 0 ;;
esac

printf 'stub-shirudo: %s\n' "$*" >&2
cat "$STUB_SHOW_OUTPUT"
exit "${STUB_SHOW_STATUS:-0}"
