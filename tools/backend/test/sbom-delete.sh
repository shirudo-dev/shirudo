#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# jobs/sbom-delete on a file:// store and an s3:// one, with
# test/stub-aws.sh in place of the AWS command line. jobs/sbom-put
# stores two builds of one version for no tenant and one for the tenant
# acme; deleting one build leaves the other and acme's, a scan then
# loads the two that are left, and deleting the build again finds
# nothing. On S3 it removes image.json before the rest, and a client
# that fails leaves status 1. Then what it refuses before removing
# anything: a key that would name another directory, a tenant that is
# not a tenant's name, a store that is not one, and wrong usage.

set -eu

test=$(cd "$(dirname "$0")" && pwd)
job=$test/../jobs/sbom-delete
put=$test/../jobs/sbom-put
root=a3c3f1b0e4c2d7f09e3b6b2a8b1d5e7c4f6a9d0b2c8e1f3a5b7d9c0e2f4a6b8c
sbom=$test/sbom-store/-/fleet-os/2026.11.1/$root/sbom.cdx.json
unset SBOM_STORE TRIVY_CACHE_DIR S3_CLIENT
export TRIVY="$test/stub-trivy.sh"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/store"

# run <what> <command>...: run a command, then name its status.
run()
{
	what=$1
	shift
	status=0
	"$@" 2>&1 || status=$?
	printf '%s: status %d\n' "$what" "$status"
}

files()
{
	(cd "$1" && find . -type f | LC_ALL=C sort)
}

# shellcheck disable=SC2086 # a command with its options, to be split
$CLICKHOUSE_CLIENT --query "INSERT INTO shirudo.tenant_tokens (token_sha256, tenant)
	VALUES (repeat('a', 64), 'acme')" </dev/null
stored()
{
	"$put" --store "file://$work/store" --image-id fleet-os \
		--image-version 2026.11.1 --built-at 2026-11-02T08:00:00Z "$@" "$sbom" >/dev/null
}
stored --image-root "$root"
stored
stored --tenant acme --image-root "$root"
files "$work/store"

run 'delete the build with a root' "$job" --store "file://$work/store" \
	--image-id fleet-os --image-version 2026.11.1 --image-root "$root"
files "$work/store"
run 'scan what is left' "$test/../jobs/sbom-scan" --store "file://$work/store"
run 'delete it again' "$job" --store "file://$work/store" \
	--image-id fleet-os --image-version 2026.11.1 --image-root "$root"
SBOM_STORE=file://$work/store run 'delete the one of acme' "$job" \
	--tenant acme --image-id fleet-os --image-version 2026.11.1 --image-root "$root"
run 'delete the build without a root' "$job" --store "file://$work/store" \
	--image-id fleet-os --image-version 2026.11.1 --image-root ''
files "$work/store"

mkdir -p "$work/s3/fleet-images"
export STUB_S3_ROOT="$work/s3"
S3_CLIENT=$test/stub-aws.sh "$put" --store s3://fleet-images/sboms --image-id fleet-os \
	--image-version 2026.11.1 --image-root "$root" "$sbom" >/dev/null 2>&1
S3_CLIENT=$test/stub-aws.sh "$put" --store s3://fleet-images/sboms --image-id fleet-os \
	--image-version 2026.11.2 "$sbom" >/dev/null 2>&1
S3_CLIENT=$test/stub-aws.sh STUB_S3_STATUS=1 run 's3 fails' "$job" \
	--store s3://fleet-images/sboms --image-id fleet-os --image-version 2026.11.1 \
	--image-root "$root"
files "$work/s3"
S3_CLIENT=$test/stub-aws.sh run 's3 delete' "$job" --store s3://fleet-images/sboms/ \
	--image-id fleet-os --image-version 2026.11.1 --image-root "$root"
files "$work/s3"
S3_CLIENT=$test/stub-aws.sh run 's3 delete again' "$job" --store s3://fleet-images/sboms \
	--image-id fleet-os --image-version 2026.11.1 --image-root "$root"

mkdir -p "$work/store/-/fleet-os/keep" "$work/outside"
touch "$work/store/-/fleet-os/keep/file" "$work/outside/file"
delete()
{
	"$job" --store "file://$work/store" "$@"
}
run 'dot id' delete --image-id .. --image-version 1
run 'slash id' delete --image-id ../../outside --image-version 1
run 'slash version' delete --image-id fleet-os --image-version keep/..
run 'dot version' delete --image-id fleet-os --image-version .
run 'short root' delete --image-id fleet-os --image-version keep --image-root abc
run 'tenant not a name' delete --tenant ../outside --image-id fleet-os --image-version 1
run 'https store' "$job" --store https://example.com/sboms --image-id fleet-os \
	--image-version 1
run 'no store directory' "$job" --store file://no-such-store --image-id fleet-os \
	--image-version 1
run 'no image id' delete --image-version 1
run 'an argument' delete --image-id fleet-os --image-version 1 "$sbom"
run 'no value' delete --image-id fleet-os --image-version
files "$work/store"
files "$work/outside"
