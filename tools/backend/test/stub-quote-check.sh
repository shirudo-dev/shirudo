#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# A stand-in for shirudo-quote-check that verifies nothing, so that the
# SQL tests need neither a TPM nor the shirudo tree. It reads the same
# rows and prints the same lines; a test steers the answer through the
# fields, which only have to look like base64:
#
#   attest  <reset_count>/<clock>/<body_sha256>
#   sig     "good", or anything else for bad_signature
#   ak      any text; ak_name is 000b and the SHA-256 of that text
#
# With --signature it stands in for shirudo-quote-check --signature:
#
#   public_key  any text, or none for unknown_key; node_key is the
#               SHA-256 of that text
#   sig         <boot>/<seq>/<body_sha256> as the key signed them, which
#               is a bad_signature unless the row gives the same three

set -u

tab=$(printf '\t')

signature_answer()
{
	public_key=${1%%"$tab"*}
	rest=${1#*"$tab"}
	boot=${rest%%"$tab"*}
	rest=${rest#*"$tab"}
	seq=${rest%%"$tab"*}
	rest=${rest#*"$tab"}
	sig=${rest%%"$tab"*}
	body_sha256=${rest#*"$tab"}

	case "$1" in
	*"$tab"*"$tab"*"$tab"*"$tab"*"$tab"*) boot= ;;
	*"$tab"*"$tab"*"$tab"*"$tab"*) ;;
	*) boot= ;;
	esac
	case "$boot$seq" in
	''|*[!0-9]*) boot= ;;
	esac
	if [ -z "$boot" ] || [ -z "$seq" ] || [ -z "$sig" ]; then
		printf '{"ok":0,"reason":"malformed"}\n'
	elif [ -z "$public_key" ]; then
		printf '{"ok":0,"reason":"unknown_key"}\n'
	elif [ "$sig" != "$boot/$seq/$body_sha256" ]; then
		printf '{"ok":0,"reason":"bad_signature"}\n'
	else
		digest=$(printf '%s' "$public_key" | sha256sum)
		printf '{"ok":1,"node_key":"%s","boot":%s,"seq":%s}\n' \
			"${digest%% *}" "$boot" "$seq"
	fi
}

answer()
{
	attest=${1%%"$tab"*}
	rest=${1#*"$tab"}
	sig=${rest%%"$tab"*}
	rest=${rest#*"$tab"}
	ak=${rest%%"$tab"*}
	body_sha256=${rest#*"$tab"}

	reset_count=${attest%%/*}
	rest=${attest#*/}
	clock=${rest%%/*}
	extra=${rest#*/}

	case "$1" in
	*"$tab"*"$tab"*"$tab"*"$tab"*) reset_count= ;;
	*"$tab"*"$tab"*"$tab"*) ;;
	*) reset_count= ;;
	esac
	case "$attest" in
	*/*/*/*) reset_count= ;;
	*/*/*) ;;
	*) reset_count= ;;
	esac
	case "$reset_count$clock" in
	''|*[!0-9]*) reset_count= ;;
	esac
	if [ -z "$reset_count" ] || [ -z "$clock" ] || [ -z "$sig" ] ||
	   [ -z "$ak" ]; then
		printf '{"ok":0,"reason":"malformed"}\n'
	elif [ "$sig" != good ]; then
		printf '{"ok":0,"reason":"bad_signature"}\n'
	elif [ "$extra" != "$body_sha256" ]; then
		printf '{"ok":0,"reason":"body_mismatch"}\n'
	else
		digest=$(printf '%s' "$ak" | sha256sum)
		printf '{"ok":1,"ak_name":"000b%s","ak_public":"%s","reset_count":%s,"clock":%s}\n' \
			"${digest%% *}" "$ak" "$reset_count" "$clock"
	fi
}

rows=answer
[ "${1:-}" != --signature ] || rows=signature_answer

while IFS= read -r row; do
	"$rows" "$row"
done
