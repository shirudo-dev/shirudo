#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# .github/scripts/package-backend-servers.sh -- package the enrollment,
# tree and upatch server binaries with their source commit for deployment.
#
#   .github/scripts/package-backend-servers.sh
#
#   PR_HEAD_SHA  pull request head commit, when building a pull request

set -eu

cd "$(git rev-parse --show-toplevel)"

servers=tools/backend/servers/target/release
output=build/backend-servers-artifact
archive=shirudo-backend-servers.tar.gz
work=

die() {
	printf 'package-backend-servers: %s\n' "$*" >&2
	exit 1
}

cleanup() {
	[ -z "$work" ] || rm -rf "$work" || true
}

trap cleanup EXIT
trap 'exit 1' HUP INT TERM
work=$(mktemp -d)

install -d "$work/bin" "$output"
for server in enroll-server tree-server upatch-server; do
	if [ ! -f "$servers/$server" ] || [ ! -x "$servers/$server" ]; then
		die "missing release binary: $servers/$server"
	fi
	install -m 0755 "$servers/$server" "$work/bin/$server"
done

source_sha=$(git rev-parse --verify 'HEAD^{commit}') ||
	die 'cannot read the source commit'
printf '%s\n' "$source_sha" >"$work/source.sha"

pr_head_sha=${PR_HEAD_SHA:-}
if [ -n "$pr_head_sha" ]; then
	case "$pr_head_sha" in
	*[!0123456789abcdef]*) die 'PR_HEAD_SHA is not a lowercase commit SHA' ;;
	esac
	[ "${#pr_head_sha}" -eq 40 ] || die 'PR_HEAD_SHA is not a 40-character commit SHA'
fi
printf '%s\n' "$pr_head_sha" >"$work/pr-head.sha"

rm -f "$output/$archive" "$output/$archive.sha256"
tar -C "$work" -czf "$output/$archive" bin source.sha pr-head.sha ||
	die 'cannot create the server archive'
(cd "$output" && sha256sum "$archive" >"$archive.sha256") ||
	die 'cannot checksum the server archive'

printf 'package-backend-servers: wrote %s\n' "$output/$archive"
