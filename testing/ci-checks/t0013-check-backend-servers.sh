#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t0013 -- .github/scripts/check-backend-servers.sh, with a stand-in for
# cargo that records what it is asked: the script formats, lints, tests
# and checks the dependencies in that order with the lock file held,
# stops at the first step that fails and says which, leaves the fuzz
# runs out for FUZZ_SECONDS=0, runs each of the eleven fuzz targets of the
# four services into a scratch corpus otherwise, exits 2 without cargo,
# and without cargo-deny goes on with a note outside CI and exits 2 in
# it.

cd "$(dirname "$0")/.."
. ./test-lib.sh
ROOT=$(cd .. && pwd)
S=$ROOT/.github/scripts/check-backend-servers.sh
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT

mkdir "$W/bin" "$W/nocargo"
ln -s "$(command -v dirname)" "$W/nocargo/dirname"
cat >"$W/bin/cargo" <<'STUB'
#!/bin/sh
printf '%s\n' "$*" >>"$STUB_LOG"
case " $* " in
*" $STUB_FAIL "*) exit 1 ;;
esac
exit 0
STUB
chmod +x "$W/bin/cargo"

# check <fail> <fuzz seconds> [<name>=<value>]: run the script with the
# stand-in failing every call that has the word <fail> among its words.
check() {
	fail=$1
	seconds=$2
	shift 2
	: >"$W/log"
	env -u GITHUB_ACTIONS "$@" STUB_LOG="$W/log" STUB_FAIL="$fail" \
		FUZZ_SECONDS="$seconds" PATH="$W/bin:$PATH" sh "$S" \
		>"$W/out" 2>"$W/err"
}

test_expect_success 'the steps run in order with the lock file held' '
	check none 0 &&
	grep -q "^backend-servers: checks passed$" "$W/out" &&
	sed -n 1p "$W/log" | grep -qx "fmt --check" &&
	sed -n 2p "$W/log" | grep -qx "clippy --all-targets --locked -- -D warnings" &&
	sed -n 3p "$W/log" | grep -qx "test --locked" &&
	grep -qx "deny --locked check" "$W/log" &&
	! grep -q "fuzz run" "$W/log"
'

test_expect_success 'a step that fails ends the check and is named' '
	! check clippy 0 &&
	grep -q "clippy reports warnings" "$W/err" &&
	! grep -q "^test " "$W/log" &&
	! check test 0 &&
	grep -q "the tests fail" "$W/err" &&
	! grep -q "^deny --locked" "$W/log" &&
	! check fmt 0 &&
	grep -q "unformatted code" "$W/err"
'

test_expect_success 'each fuzz target runs into a scratch corpus' '
	check none 3 &&
	for target in request answer policy tree_query operator_token tree_policy \
		upatch_record upatch_policy upatch_show sbom_policy sbom_query; do
		grep -q "^+nightly fuzz run $target /.* fuzz/seeds/$target -- -max_total_time=3 " "$W/log" || exit 1
	done &&
	test "$(grep -c "^+nightly fuzz run " "$W/log")" -eq 11 &&
	! grep -q "fuzz run [a-z_]* fuzz/corpus" "$W/log"
'

test_expect_success 'without cargo-deny the check goes on outside CI and stops in it' '
	check deny 0 &&
	grep -q "cargo-deny not found, dependencies not checked" "$W/err" &&
	! check deny 0 GITHUB_ACTIONS=true &&
	grep -q "cargo-deny not found; run" "$W/err"
'

test_expect_success 'without cargo the check exits 2' '
	status=0 &&
	{ PATH="$W/nocargo" /bin/sh "$S" >"$W/out" 2>"$W/err" || status=$?; } &&
	test "$status" -eq 2 &&
	grep -q "cargo not found" "$W/err"
'

test_done
