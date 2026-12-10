#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# jobs/tree-ingest-all runs jobs/tree-ingest for the trees of
# shirudo.trees that test/tree-ingest-all.setup.sql put there, each at
# its endpoint and reference with the certificate of its tenant. With
# --tenant it loads that tenant's trees alone. Without, it loads every
# tree, leaves the deleted one out, reports the tree of initech, whose
# certificate is missing, loads the others all the same and exits with
# status 1. It refuses a run without --certs and a directory that is
# not there. The stub of `bpm tree show` prints the same walk for
# every tree.

set -eu

test=$(cd "$(dirname "$0")" && pwd)
job=$test/../jobs/tree-ingest-all
work=

cleanup()
{
	[ -z "$work" ] || rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
work=$(mktemp -d)

mkdir -p "$work/certs/acme" "$work/certs/globex"
touch "$work/certs/cert.der" "$work/certs/acme/cert.der" \
	"$work/certs/globex/cert.der"

# run <what> <job arguments>...: the job's output with the scratch
# directory's name taken out, and its exit status.
run()
{
	what=$1
	shift
	status=0
	STUB_SHOW_OUTPUT=$test/tree-show-walk.json "$job" \
		--shirudo "$test/stub-shirudo.sh" "$@" >"$work/out" 2>&1 ||
		status=$?
	sed "s|$work|<work>|g" "$work/out"
	printf '%s: status %d\n' "$what" "$status"
}

run 'one tenant' --certs "$work/certs" --tenant acme
run 'every tree' --certs "$work/certs"
run 'every tree again' --certs "$work/certs"
run 'a tenant without trees' --certs "$work/certs" --tenant umbrella
run 'no certificates named'
run 'a directory that is not there' --certs "$work/none"
