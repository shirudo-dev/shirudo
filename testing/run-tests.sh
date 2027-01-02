#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# testing/run-tests.sh [-t <regex>] [unit[/<suite>]|ci-checks|functional[/<family>]|end2end]...
# -- the tests of each tier named, all of them without an argument, that
# run on the build host: the unit tests and the operator tests (t?0??) in
# number order. The target tests run in the test VM through
# run-target-tests.sh. CI-friendly; the exit status counts the suites that
# failed. JOBS=<n> runs up to n tests at once, 1 by default, and above 1
# prints the output of each test when it ends, after a line that names it.

set -eu

cd "$(dirname "$0")"
. ./test-filter.sh

jobs=${JOBS:-1}
case "$jobs" in
*[!0-9]*|0*)
	printf 'run-tests.sh: JOBS must be a number from 1 up: %s\n' "$jobs" >&2
	exit 2
	;;
esac

[ $# -gt 0 ] || set -- unit ci-checks functional end2end
units=
dirs=
for what; do
	case "$what" in
	unit) units="$units ../build/unit/*" ;;
	unit/*) units="$units ../build/unit/${what#unit/}" ;;
	functional) dirs="$dirs functional/*" ;;
	*) dirs="$dirs $what" ;;
	esac
	[ "$what" = unit ] || [ -e "$what" ] || [ -e "../build/$what" ] || {
		printf 'no tests %s\n' "$what" >&2
		exit 2
	}
done

unit_tests()
{
	for t in $units; do
		[ -f "$t" ] && [ -x "$t" ] && printf '%s\n' "$t"
	done
}

operator_tests()
{
	for d in $dirs; do
		for t in "$d"/t*.sh; do
			case "${t##*/}" in
			t[0-9]0[0-9][0-9]-*.sh) printf '%s %s\n' "${t##*/}" "$t" ;;
			esac
		done
	done | sort | cut -d' ' -f2
}

fail=0
: "${SHIRUDO_TEST_SUITE_FAILURES_FILE:=}"
record_failure()
{
	fail=$((fail + 1))
	if [ -n "$SHIRUDO_TEST_SUITE_FAILURES_FILE" ]; then
		printf '%s\n' "$1" >>"$SHIRUDO_TEST_SUITE_FAILURES_FILE" 2>/dev/null || :
	fi
}

selected=$(for t in $(unit_tests) $(operator_tests); do
	! test_matches "$t" || printf '%s\n' "$t"
done)

if [ "$jobs" -eq 1 ]; then
	for t in $selected; do
		case "$t" in
		*.sh) sh "$t" ;;
		*) "$t" ;;
		esac || record_failure "$t"
	done
	exit "$fail"
fi

[ -n "$selected" ] || exit 0

work=
cleanup()
{
	[ -z "$work" ] || rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
work=$(mktemp -d)

# Each test writes to a separate log, and only the loop prints, so the
# output of two tests never mixes. A test without a result line counts as
# failed, because xargs can stop before it has started them all.
# shellcheck disable=SC2016 # the inner sh expands these
printf '%s\n' "$selected" | xargs -P "$jobs" -n 1 sh -c '
	log=$(mktemp "$0/XXXXXX") || exit 1
	case "$1" in
	*.sh) sh "$1" ;;
	*) "$1" ;;
	esac >"$log" 2>&1
	printf "%s %s %s\n" "$?" "$1" "$log"
' "$work" | {
	missing=$(printf '%s\n' "$selected" | wc -l)
	while IFS=' ' read -r rc t log; do
		missing=$((missing - 1))
		printf '# %s\n' "$t"
		cat "$log"
		[ "$rc" -eq 0 ] || record_failure "$t"
	done
	if [ "$missing" -gt 0 ]; then
		printf 'run-tests.sh: %s tests did not run\n' "$missing" >&2
		fail=$((fail + missing))
	fi
	exit "$fail"
}
