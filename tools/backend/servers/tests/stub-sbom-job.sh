#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# tests/stub-sbom-job.sh -- jobs/sbom-put and jobs/sbom-delete for the
# integration tests of the SBOM service, which link it under both names
# into a directory of their own. It keeps a store under store/ beside
# the link, written once as the real one, and ends with the statuses of
# the two jobs. Each run adds a line to jobs.log there: the job's name,
# its arguments with the SBOM's file as `<file>`, and for a put the mode
# of that file and of the directory it is in. The environment of the
# last run is in job.env.
#
#   <dir>/sbom-put --store <url> --tenant <tenant> --image-id <id>
#                  --image-version <version> [--image-root <root>]
#                  --built-at <time> <sbom.cdx.json>
#   <dir>/sbom-delete --store <url> --tenant <tenant> --image-id <id>
#                     --image-version <version> [--image-root <root>]
#
# stub.env beside the link, when a test wrote one, is read first:
#
#   STUB_JOB_FAIL     the job that fails, sbom-put or sbom-delete.
#   STUB_JOB_STATUS   the status it fails with. Default: 1.
#   STUB_JOB_SLEEP    seconds every job waits before it does its work.
#   STUB_JOB_UNKNOWN  a tenant shirudo.tenant_tokens does not name.
#
# An SBOM that does not start with `{` is refused with status 4.

set -eu

dir=$(dirname "$0")
name=${0##*/}
STUB_JOB_FAIL=
STUB_JOB_STATUS=1
STUB_JOB_SLEEP=0
STUB_JOB_UNKNOWN=
if [ -f "$dir/stub.env" ]; then
	# shellcheck source=/dev/null
	. "$dir/stub.env"
fi
env | LC_ALL=C sort >"$dir/job.env"

tenant=
image_id=
image_version=
image_root=-
sbom=
line=$name
while [ $# -gt 0 ]; do
	case "$1" in
	--store|--tenant|--image-id|--image-version|--image-root|--built-at)
		case "$1" in
		--tenant) tenant=$2 ;;
		--image-id) image_id=$2 ;;
		--image-version) image_version=$2 ;;
		--image-root) image_root=$2 ;;
		esac
		line="$line $1 $2"
		shift 2 ;;
	*)
		sbom=$1
		line="$line <file> $(stat -c %a "$sbom") $(stat -c %a "$(dirname "$sbom")")"
		shift ;;
	esac
done
printf '%s\n' "$line" >>"$dir/jobs.log"

[ "$STUB_JOB_SLEEP" = 0 ] || sleep "$STUB_JOB_SLEEP"
if [ "$STUB_JOB_FAIL" = "$name" ]; then
	printf '%s: the stub was told to fail\n' "$name" >&2
	exit "$STUB_JOB_STATUS"
fi
target=$dir/store/$tenant/$image_id/$image_version/$image_root

case "$name" in
sbom-put)
	case "$(head -c 1 "$sbom")" in
	'{') ;;
	*)
		printf 'sbom-put: the SBOM is not CycloneDX JSON\n' >&2
		exit 4 ;;
	esac
	if [ "$tenant" = "$STUB_JOB_UNKNOWN" ]; then
		printf 'sbom-put: the tenant %s has no token\n' "$tenant" >&2
		exit 5
	fi
	if [ -f "$target/sbom.cdx.json" ]; then
		cmp -s "$sbom" "$target/sbom.cdx.json" || {
			printf 'sbom-put: already in the store with another SBOM\n' >&2
			exit 3
		}
		exit 0
	fi
	mkdir -p "$target"
	cp "$sbom" "$target/sbom.cdx.json" ;;
sbom-delete)
	rm -rf "$target" ;;
*)
	printf 'stub-sbom-job.sh: started as %s\n' "$name" >&2
	exit 2 ;;
esac
