#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# sbom-server: the SBOM service reads and writes shirudo.sbom_images and
# reads shirudo.sbom_vulns. An image it stored gets a pending row, and a
# put again keeps the row the image has; a scan's row replaces the
# pending one, whichever of the two a merge sees first; a tenant reads
# and removes its own images only; a list of images goes on after an
# image, one without a root included; the findings are those of the
# scan the image's row names, never an older scan's, another SBOM's or
# another tenant's; a list of findings ends with every row of its last
# pair of vuln_id and package and goes on after the pair, whatever
# characters the pair holds; an image a scan refused has no findings; a
# delete removes the row and leaves the findings; and a row put past
# the jobs that is not in its form is an error, never an answer. The
# crate's test program sbom-server-store does what the service does
# once it has checked a call and run its job, over ClickHouse's HTTP
# interface.
#
#   SBOM_SERVER_STORE  that program. Default: the one cargo built in
#                      enroll-server/target/debug.

set -eu

test=$(cd "$(dirname "$0")" && pwd)
store=${SBOM_SERVER_STORE:-$test/../enroll-server/target/debug/sbom-server-store}

[ -x "$store" ] || {
	echo 'sbom-server-store is not built; run cargo build in tools/backend/enroll-server'
	exit 77
}
[ -n "${CLICKHOUSE_URL:-}" ] || {
	echo 'CLICKHOUSE_URL does not name the HTTP interface'
	exit 77
}

root=a3c3f1b0e4c2d7f09e3b6b2a8b1d5e7c4f6a9d0b2c8e1f3a5b7d9c0e2f4a6b8c
sha1=$(printf '%064d' 1)
sha2=$(printf '%064d' 2)
sha3=$(printf '%064d' 3)

# run <what> <command>...: run a command, then name its status.
run()
{
	what=$1
	shift
	status=0
	"$@" 2>&1 || status=$?
	printf '%s: status %d\n' "$what" "$status"
}

acme()
{
	"$store" acme "$@"
}

umbrella()
{
	"$store" umbrella "$@"
}

# sql <statement>: run a statement as the jobs do.
sql()
{
	# shellcheck disable=SC2086 # a command with its options, to be split
	$CLICKHOUSE_CLIENT --query "$1" </dev/null
}

# scanned <tenant> <id> <version> <root> <sha256> <state> <scanned_at>:
# the row jobs/sbom-scan writes for an image.
scanned()
{
	sql "INSERT INTO shirudo.sbom_images
		(tenant, image_id, image_version, image_root, sbom_sha256, state, built_at,
		 db_version, scanned_at)
		VALUES ('$1', '$2', '$3', '$4', '$5', '$6', 1793606400, 'db-1', $7)"
}

# finding <tenant> <sha256> <vuln_id> <package> <installed> <scanned_at>
finding()
{
	sql "INSERT INTO shirudo.sbom_vulns
		(tenant, sbom_sha256, vuln_id, package, installed, fixed, severity, scanned_at)
		VALUES ('$1', '$2', '$3', '$4', '$5', '', 'HIGH', $6)"
}

run 'an image it knows nothing of' acme get fleet-os/1.0/-
run 'stored' acme put fleet-os/1.0/- "$sha1" 1793606400
run 'read back' acme get fleet-os/1.0/-
run 'stored again' acme put fleet-os/1.0/- "$sha2" 1793606401
run 'as it was' acme get fleet-os/1.0/-
run 'the image with a root' acme put "fleet-os/1.0/$root" "$sha2" 1793606400
run 'read back' acme get "fleet-os/1.0/$root"
run 'a second version' acme put fleet-os/1.1/- "$sha3" 1793606400
run 'the image of another tenant' umbrella get fleet-os/1.0/-
run 'the same image in another tenant' umbrella put fleet-os/1.0/- "$sha1" 1793606400
run 'the findings of a pending image' acme findings fleet-os/1.0/- 10

# A scan reads the first image. Its row is newer than the pending one
# whatever the order of the two in the table.
now=$(date +%s)
scanned acme fleet-os 1.0 '' "$sha1" ok "$now"
run 'after a scan' acme get fleet-os/1.0/- | sed "s/\"scanned_at\":$now/\"scanned_at\":NOW/"
sql 'OPTIMIZE TABLE shirudo.sbom_images FINAL'
run 'after a merge' acme get fleet-os/1.0/- | sed "s/\"scanned_at\":$now/\"scanned_at\":NOW/"
run 'stored once more' acme put fleet-os/1.0/- "$sha1" 1793606400
# A scan that ran before a put that follows it: the pending row loses.
scanned acme early 1 '' "$sha1" ok "$now"
sql "INSERT INTO shirudo.sbom_images
	(tenant, image_id, image_version, image_root, sbom_sha256, state, built_at, scanned_at)
	VALUES ('acme', 'early', '1', '', '$sha1', 'pending', 1793606400, 0)"
run 'a pending row after the scan' acme list 10

# The findings of the scan, with two rows of one pair, a package with a
# slash and a space, the rows of an older scan, of another SBOM and of
# another tenant.
finding acme "$sha1" CVE-2026-0001 openssl 3.5.1 "$now"
finding acme "$sha1" CVE-2026-0002 'github.com/x/y z' 1.0 "$now"
finding acme "$sha1" CVE-2026-0002 'github.com/x/y z' 2.0 "$now"
finding acme "$sha1" CVE-2026-0002 'github.com/x/y z' 0.5 "$now"
finding acme "$sha1" CVE-2026-0003 zlib 1.3 "$now"
finding acme "$sha1" CVE-2026-0004 "o''brien \\\\ é" 1 "$now"
finding acme "$sha1" CVE-2025-9999 old-scan 1 $((now - 3600))
finding acme "$sha2" CVE-2025-8888 other-sbom 1 "$now"
finding umbrella "$sha1" CVE-2025-7777 other-tenant 1 "$now"
run 'the findings' acme findings fleet-os/1.0/- 10
run 'two of them' acme findings fleet-os/1.0/- 2
run 'the rest' acme findings fleet-os/1.0/- 2 CVE-2026-0002/github.com%2Fx%2Fy%20z
run 'one more' acme findings fleet-os/1.0/- 1 CVE-2026-0002/github.com%2Fx%2Fy%20z
run 'after the last' acme findings fleet-os/1.0/- 5 "CVE-2026-0004/o'brien%20%5C%20%C3%A9"
run 'exactly as many as asked for' acme findings fleet-os/1.0/- 6
run 'those of another tenant' umbrella findings fleet-os/1.0/- 10
run 'those of an image it does not have' umbrella findings fleet-os/1.1/- 10

# An image a scan refused has a state and no findings.
scanned acme broken 1 '' '' parse_error "$now"
run 'an image a scan refused' acme findings broken/1/- 10

# Lists of images.
run 'the images of acme' acme list 10
run 'two of them' acme list 2
run 'the next two' acme list 2 early/1/-
run 'the last' acme list 2 "fleet-os/1.0/$root"
run 'the images of umbrella' umbrella list 10

run 'a delete' acme delete fleet-os/1.0/-
run 'the delete again' acme delete fleet-os/1.0/-
run 'gone' acme get fleet-os/1.0/-
run 'the image of the other tenant' umbrella get fleet-os/1.0/-
run 'a delete in another tenant' umbrella delete fleet-os/1.1/-
run 'still there' acme get fleet-os/1.1/-
run 'stored after a delete' acme put fleet-os/1.0/- "$sha3" 1793606402
run 'read back' acme get fleet-os/1.0/-

# A row put past the jobs, with a root that is none.
scanned umbrella by-hand 1 not-a-root "$sha1" ok "$now"
run 'a row the jobs did not write' umbrella list 10

run 'no argument' "$store"
run 'an image that is none' acme get fleet-os/1.0
run 'a hash that is none' acme put fleet-os/1.0/- abc 1
