#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3132 -- the Go versions of upatches/ behave as the C ones: the tests
# of the C upatches pass with a fixture directory in which the signed Go
# upatches take the place of the C ones, and the register holds the
# loads of the Go payloads.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard

fixtures=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
[ -d "$fixtures/go" ] || test_skip_all "no Go fixtures in $fixtures"

work=$(mktemp -d)
trap 'rm -rf "$work" || true' EXIT
mkdir "$work/fixtures"
ln -s "$fixtures"/* "$work/fixtures/"
ln -sf "$fixtures"/go/*.upatch "$work/fixtures/"

# c_test <test>: the cases of a C upatch's test, with the Go upatch.
c_test() {
	SHIRUDO_TEST_FIXTURES_DIR="$work/fixtures" \
		sh "functional/upatch/$1.sh" >"$work/log" 2>&1 &&
	grep -q "^ok " "$work/log" &&
	! grep -q "# SKIP" "$work/log" && return 0
	cat "$work/log" >&2
	return 1
}

# A case runs in a subshell, which takes the trap with it.
exercise_userns() (
	name=userns-unshare-counter
	python3 helper/check_tracing.py "$name" --unloaded \
		--shirudo "$SHIRUDO_BIN" || exit 1
	"$SHIRUDO_BIN" upatch load "$work/fixtures/$name.upatch" || exit 1
	trap '"$SHIRUDO_BIN" upatch unload "$work/fixtures/$name.unload.upatch" || true' EXIT
	python3 helper/check_tracing.py "$name" --shirudo "$SHIRUDO_BIN" || exit 1
	"$SHIRUDO_BIN" upatch unload "$work/fixtures/$name.unload.upatch" || exit 1
	trap - EXIT
	python3 helper/check_tracing.py "$name" --unloaded --shirudo "$SHIRUDO_BIN"
)

for t in t3115-af-alg-block t3116-alg-splice-block t3117-copyfail-detector \
	t3121-java-watch; do
	test_expect_success "$t passes with the Go upatch" 'c_test "$t"'
done

test_expect_success 'userns-unshare-counter in Go counts and unloads' '
	exercise_userns
'

test_expect_success 'the register holds a load and an unload of every Go payload' '
	"$SHIRUDO_BIN" status --json --include-eventlog >"$work/status" &&
	python3 - "$work/status" "$SHIRUDO_BIN" "$fixtures"/go/*.upatch <<-"PYTHON"
	import json
	import subprocess
	import sys
	with open(sys.argv[1]) as f:
	    tpm = json.load(f)["tpm"]
	assert tpm["chain_matches_eventlog"] is True
	events = {(e["type"], e["upatch"]["payload_sha256"])
	          for e in tpm["eventlog"]["events"]
	          if e["type"] in ("upatch_load", "upatch_unload")}
	loads = [p for p in sys.argv[3:] if not p.endswith(".unload.upatch")]
	assert len(loads) == 5, loads
	for path in loads:
	    info = json.loads(subprocess.check_output(
	        [sys.argv[2], "upatch", "info", "--json", path]))
	    for op in ("upatch_load", "upatch_unload"):
	        assert (op, info["payload_sha256"]) in events, (op, path)
	PYTHON
'

test_done
