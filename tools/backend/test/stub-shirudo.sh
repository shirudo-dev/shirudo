#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# test/stub-shirudo.sh -- stand in for `shirudo bpm tree show` in the
# tests of jobs/tree-ingest, for `shirudo attest challenge` and
# `shirudo attest verify` in the tests of the enrollment service, and
# for `shirudo bpm tree create`, `append`, `merge` and `show` and for
# `shirudo genkey` in those of the upatch service.
#
# For bpm tree show it fetches and verifies nothing: it names its
# arguments on standard error, prints the file STUB_SHOW_OUTPUT names
# and exits with STUB_SHOW_STATUS, 0 by default.
#
# With STUB_REGISTRY set, the four bpm tree commands publish to that
# directory and read from it, with the options the upatch service
# passes, each value after `=`. They sign and verify nothing. A
# publication is a directory of its endpoint's name that holds the
# tree's ID, generation, accepted trees, operations and, for a merged
# tree, its sources with their cursors, the digest of those for a
# manifest digest, and the certificate of the keys directory it was
# made with, which stands for its signature.
#
#   bpm tree create <endpoint> --tree-id=<id> --keys-dir=<dir>
#       [--accept-from=<id>]... [--merge-from=<endpoint>#<id>]...
#   bpm tree append <reference> --package-digest=<digest> <endpoint>
#       --tree-id=<id> --entry=<id> --parent-digest=<digest>
#       --keys-dir=<dir> [--op=delete]
#   bpm tree merge <endpoint> --tree-id=<id> --parent-digest=<digest>
#       --keys-dir=<dir>
#   bpm tree show <endpoint> --cert=<cert.der>
#
# create refuses an endpoint that holds a publication, and a source
# that holds none, another tree or a publication made with another
# certificate. merge refuses what append refuses of the endpoint, a
# tree without sources, a source made with another certificate, and an
# operation on an upatch another source added and has not deleted,
# with nothing published; with nothing to copy it prints nothing and
# exits with status 0. append refuses
# one that holds none, another tree, a publication made with another
# certificate or another manifest digest than --parent-digest names, a
# package that is not a line of <STUB_REGISTRY>/packages, each
# `<reference> <digest> <entry>...`, and an entry the line lacks. show
# refuses an endpoint without a publication and a certificate other
# than the publication's. A refusal says why on standard error, in
# shirudo's words where the service's log is tested for them, and exits
# with status 1; a command line that is not one of the three forms
# exits with status 2.
#
# With STUB_REGISTRY set, `genkey --keys-dir=<dir>` writes a
# certificate that names the directory and a key file into <dir>, and
# refuses a directory that holds either, as shirudo does without
# --force. STUB_TREE_FAIL=genkey has it write nothing and exit with
# status 1.
#
#   STUB_TREE_LOG    a file that gets one line per run: the subcommand
#                    and its arguments.
#   STUB_TREE_FAIL   `create`, `append`, `merge` or `show`: that
#                    subcommand does nothing and exits with status 1.
#   STUB_TREE_SPARE  how many runs of the subcommand STUB_TREE_FAIL
#                    names pass before it fails, counted in the file
#                    <STUB_REGISTRY>/spared. Default: 0.
#   STUB_TREE_AFTER  `create`, `append` or `merge`: that subcommand publishes,
#                    prints nothing and exits with status 1, as a
#                    command that is killed after its push.
#   STUB_TREE_SLEEP  sleep this many seconds first.
#   STUB_TREE_SLOW   the one subcommand that sleeps. Default: each.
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
	type=$(sed -n 's/.*"ek":{"type":"\([a-z0-9-]*\)".*/\1/p' "$evidence")
	name=$(sed -n 's/.*"ek":{[^}]*"name":"\([0-9a-f]*\)".*/\1/p' "$evidence")
	printf '{"schema":1,"kind":"shirudo-credential","ek":{"type":"%s","name":"%s"},"ak_name":"%s","credential_blob":"%s","secret":"00"}\n' \
		"$type" "$name" "$ak" "$credential" >"$output"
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

# The directory of the publication at an endpoint.
tree_dir()
{
	printf '%s/%s' "$STUB_REGISTRY" "$(printf '%s' "$1" | tr '/:' '__')"
}

# tree_digest <dir>: the manifest digest of what the directory holds.
tree_digest()
{
	printf 'sha256:%s' "$(cat "$1/tree_id" "$1/generation" "$1/parent" \
		"$1/accepts" "$1/ops" "$1/sources" | sha256sum | cut -d ' ' -f 1)"
}

# tree_refuse <text>: say why and exit as shirudo does.
tree_refuse()
{
	printf '%s\n' "$1" >&2
	exit 1
}

# tree_published <subcommand> <dir> <endpoint>: end a command that
# wrote the publication.
tree_published()
{
	tree_digest "$2" >"$2/digest"
	[ "${STUB_TREE_AFTER:-}" != "$1" ] || tree_refuse "stub-shirudo: killed after the push"
	printf '%s:stable %s\n' "$3" "$(cat "$2/digest")"
}

tree_run()
{
	sub=$1
	shift
	[ -z "${STUB_TREE_LOG:-}" ] || printf '%s %s\n' "$sub" "$*" >>"$STUB_TREE_LOG"
	[ -z "${STUB_TREE_SLEEP:-}" ] || [ "${STUB_TREE_SLOW:-$sub}" != "$sub" ] ||
		sleep "$STUB_TREE_SLEEP"
	if [ "${STUB_TREE_FAIL:-}" = "$sub" ]; then
		spared=$(cat "$STUB_REGISTRY/spared" 2>/dev/null || echo 0)
		[ "$spared" -lt "${STUB_TREE_SPARE:-0}" ] ||
			tree_refuse "stub-shirudo: told to fail"
		echo "$((spared + 1))" >"$STUB_REGISTRY/spared"
	fi

	reference=
	endpoint=
	tree_id=
	keys=
	cert=
	entry=
	parent=
	package=
	op=add
	accepts=
	sources=
	for arg; do
		case "$arg" in
		--tree-id=*) tree_id=${arg#*=} ;;
		--keys-dir=*) keys=${arg#*=} ;;
		--cert=*) cert=${arg#*=} ;;
		--entry=*) entry=${arg#*=} ;;
		--parent-digest=*) parent=${arg#*=} ;;
		--package-digest=*) package=${arg#*=} ;;
		--accept-from=*) accepts="$accepts ${arg#*=}" ;;
		--merge-from=*) sources="$sources ${arg#*=}" ;;
		--op=add | --op=delete) op=${arg#*=} ;;
		-*) exit 2 ;;
		*)
			# append names the package before the endpoint.
			[ -z "$endpoint" ] || reference=$endpoint
			endpoint=$arg ;;
		esac
	done
	[ -n "$endpoint" ] || exit 2
	dir=$(tree_dir "$endpoint")
	place=${endpoint#oci://*/}:stable

	case "$sub" in
	create)
		[ -n "$tree_id" ] && [ -n "$keys" ] && [ -z "$reference" ] || exit 2
		[ ! -d "$dir" ] ||
			tree_refuse "bpm tree create: $place already holds tree $(cat "$dir/tree_id")"
		[ -s "$keys/signing_key.pem" ] ||
			tree_refuse "bpm tree create: cannot read $keys/signing_key.pem"
		for source in $sources; do
			from=$(tree_dir "${source%#*}")
			at=${source%#*}
			at=${at#oci://*/}:stable
			[ -d "$from" ] && cmp -s "$keys/cert.der" "$from/signer" ||
				tree_refuse "bpm tree create: cannot read tree ${source##*#} at $at with the certificate of tree $tree_id"
			[ "$(cat "$from/tree_id")" = "${source##*#}" ] ||
				tree_refuse "bpm tree create: $at holds tree $(cat "$from/tree_id"), not ${source##*#}"
		done
		mkdir -p "$dir"
		: >"$dir/sources"
		: >"$dir/owners"
		for source in $sources; do
			printf '%s %s 0\n' "${source%#*}" "${source##*#}" >>"$dir/sources"
		done
		cp "$keys/cert.der" "$dir/signer"
		printf '%s\n' "$tree_id" >"$dir/tree_id"
		echo 1 >"$dir/generation"
		: >"$dir/parent"
		: >"$dir/ops"
		# shellcheck disable=SC2086 # a list of tree IDs, to be split
		printf '%s\n' $accepts | sed '/^$/d' >"$dir/accepts"
		tree_published create "$dir" "$endpoint" ;;
	append)
		[ -n "$tree_id" ] && [ -n "$keys" ] && [ -n "$reference" ] &&
			[ -n "$entry" ] && [ -n "$parent" ] && [ -n "$package" ] || exit 2
		[ -d "$dir" ] ||
			tree_refuse "bpm tree append: $place holds no publication, not $parent"
		cmp -s "$keys/cert.der" "$dir/signer" ||
			tree_refuse "bpm tree append: cannot read the publication at $place: Key was rejected by service"
		[ "$(cat "$dir/tree_id")" = "$tree_id" ] ||
			tree_refuse "bpm tree append: $place holds tree $(cat "$dir/tree_id"), not $tree_id"
		[ "$(cat "$dir/digest")" = "$parent" ] ||
			tree_refuse "bpm tree append: $place holds publication $(cat "$dir/digest"), not $parent; refusing to extend another generation"
		line=$(grep -F -- "$reference $package " "$STUB_REGISTRY/packages" 2>/dev/null | head -n 1)
		[ -n "$line" ] ||
			tree_refuse "bpm tree append: cannot fetch $reference: No such file or directory"
		case " ${line#"$reference $package "} " in
		*" $entry "*) ;;
		*) tree_refuse "bpm tree append: $reference has no [upatches.tree] entry $entry" ;;
		esac
		seq=$(($(wc -l <"$dir/ops") + 1))
		printf '%d %s %s\n' "$seq" "$op" "$entry" >>"$dir/ops"
		echo "$(($(cat "$dir/generation") + 1))" >"$dir/generation"
		cp "$dir/digest" "$dir/parent"
		tree_published append "$dir" "$endpoint" ;;
	merge)
		[ -n "$tree_id" ] && [ -n "$keys" ] && [ -n "$parent" ] &&
			[ -z "$reference" ] || exit 2
		[ -d "$dir" ] ||
			tree_refuse "bpm tree merge: $place holds no publication, not $parent"
		cmp -s "$keys/cert.der" "$dir/signer" ||
			tree_refuse "bpm tree merge: cannot read the publication at $place: Key was rejected by service"
		[ "$(cat "$dir/tree_id")" = "$tree_id" ] ||
			tree_refuse "bpm tree merge: $place holds tree $(cat "$dir/tree_id"), not $tree_id"
		[ -s "$dir/sources" ] ||
			tree_refuse "bpm tree merge: tree $tree_id merges no tree"
		[ "$(cat "$dir/digest")" = "$parent" ] ||
			tree_refuse "bpm tree merge: $place holds publication $(cat "$dir/digest"), not $parent; refusing to extend another generation"
		# Nothing of the publication changes before every copy passed.
		work=$dir/merge.$$
		rm -rf "$work"
		mkdir "$work"
		cp "$dir/ops" "$dir/owners" "$work"
		: >"$work/sources"
		copied=0
		while read -r from source cursor; do
			cmp -s "$keys/cert.der" "$(tree_dir "$from")/signer" || {
				rm -rf "$work"
				tree_refuse "bpm tree merge: cannot read tree $source with the certificate of tree $tree_id"
			}
			while read -r at kind name; do
				[ "$at" -gt "$cursor" ] || continue
				holder=$(awk -v n="$name" '$1 == n { print $2 }' "$work/owners")
				if [ -n "$holder" ] && [ "$holder" != "$source" ]; then
					rm -rf "$work"
					tree_refuse "bpm tree merge: tree $source publishes $kind of $name at seq $at, and tree $holder holds $name live; one source holds an upatch name at a time"
				fi
				awk -v n="$name" '$1 != n' "$work/owners" >"$work/owners.next"
				mv "$work/owners.next" "$work/owners"
				[ "$kind" = delete ] || printf '%s %s\n' "$name" "$source" >>"$work/owners"
				printf '%d %s %s\n' "$(($(wc -l <"$work/ops") + 1))" "$kind" "$name" >>"$work/ops"
				cursor=$at
				copied=1
			done <"$(tree_dir "$from")/ops"
			printf '%s %s %s\n' "$from" "$source" "$cursor" >>"$work/sources"
		done <"$dir/sources"
		if [ "$copied" -eq 0 ]; then
			rm -rf "$work"
			return 0
		fi
		mv "$work/ops" "$work/owners" "$work/sources" "$dir"
		rm -rf "$work"
		echo "$(($(cat "$dir/generation") + 1))" >"$dir/generation"
		cp "$dir/digest" "$dir/parent"
		tree_published merge "$dir" "$endpoint" ;;
	show)
		[ -n "$cert" ] && [ -z "$reference" ] || exit 2
		[ -d "$dir" ] || tree_refuse 'bpm tree show: No such file or directory'
		cmp -s "$cert" "$dir/signer" ||
			tree_refuse 'bpm tree show: Key was rejected by service'
		printf '{"manifest_digest":"%s","document":{"schema":1,"tree_id":"%s","generation":%d' \
			"$(cat "$dir/digest")" "$(cat "$dir/tree_id")" "$(cat "$dir/generation")"
		[ ! -s "$dir/parent" ] ||
			printf ',"parent_manifest_digest":"%s"' "$(cat "$dir/parent")"
		[ ! -s "$dir/accepts" ] ||
			printf ',"accepts":[%s]' "$(sed 's/.*/"&"/' "$dir/accepts" | paste -s -d , -)"
		[ ! -s "$dir/sources" ] ||
			printf ',"merge":{"sources":[%s]}' "$(awk '{
				printf "%s{\"tree_id\":\"%s\",\"endpoint\":\"%s\",\"seq\":%d}", sep, $2, $1, $3
				sep = "," }' "$dir/sources")"
		printf ',"base":{"seq":0},"operations":['
		sep=
		while read -r seq op id; do
			printf '%s{"seq":%d,"op":"%s","id":"%s","selector":{},"artifact":{"repository":"%s"},"operation_digest":"sha256:%064d"}' \
				"$sep" "$seq" "$op" "$id" "$endpoint" "$seq"
			sep=,
		done <"$dir/ops"
		printf '],"head":{"seq":%d}}}\n' "$(wc -l <"$dir/ops")" ;;
	*) exit 2 ;;
	esac
}

genkey_run()
{
	[ -z "${STUB_TREE_LOG:-}" ] || echo "genkey $*" >>"$STUB_TREE_LOG"
	[ "${STUB_TREE_FAIL:-}" != genkey ] ||
		tree_refuse "stub-shirudo: told to fail"
	case "${1:-}" in
	--keys-dir=?*) keys=${1#*=} ;;
	*) exit 2 ;;
	esac
	[ $# -eq 1 ] || exit 2
	if [ -e "$keys/cert.der" ] || [ -e "$keys/signing_key.pem" ]; then
		tree_refuse "genkey: $keys holds a key: give --force to replace it"
	fi
	echo "the certificate of ${keys##*/}" >"$keys/cert.der"
	echo "a key" >"$keys/signing_key.pem"
}

case "${1:-} ${2:-}" in
'bpm tree')
	if [ -n "${STUB_REGISTRY:-}" ]; then
		shift 2
		tree_run "$@"
		exit 0
	fi ;;
esac

if [ "${1:-}" = genkey ] && [ -n "${STUB_REGISTRY:-}" ]; then
	shift
	genkey_run "$@"
	exit 0
fi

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
