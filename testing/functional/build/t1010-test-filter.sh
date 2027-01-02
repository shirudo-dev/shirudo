#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo

cd "$(dirname "$0")/../.."
. ./test-lib.sh

# The serial cases need the default, whatever JOBS this test runs under.
unset JOBS
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
MOCK=$WORK/testing
mkdir -p "$MOCK/functional/build" "$MOCK/functional/sample"
cp run-tests.sh run-target-tests.sh test-filter.sh "$MOCK/"
printf 'echo alpha\n' >"$MOCK/functional/build/t1001-alpha.sh"
printf 'echo beta\n' >"$MOCK/functional/build/t1002-beta.sh"
printf 'echo other\n' >"$MOCK/functional/build/t1003-other.sh"
touch "$MOCK/functional/sample/t9101-alpha.sh"

test_expect_success '-t supports anchors and alternation over script basenames' '
	sh "$MOCK/run-tests.sh" -t "^t100(1|2)-(alpha|beta)\.sh$" functional/build \
		>"$WORK/operator.out" &&
	printf "alpha\nbeta\n" >"$WORK/expected" &&
	cmp "$WORK/expected" "$WORK/operator.out"
'

test_expect_success 'TEST_FILTER selects scripts for make-driven runs' '
	TEST_FILTER=alpha sh "$MOCK/run-tests.sh" functional/build \
		>"$WORK/operator.out" &&
	printf "alpha\n" >"$WORK/expected" &&
	cmp "$WORK/expected" "$WORK/operator.out"
'

test_expect_success '-t overrides the environment filter' '
	TEST_FILTER=other sh "$MOCK/run-tests.sh" -t alpha functional/build \
		>"$WORK/operator.out" &&
	printf "alpha\n" >"$WORK/expected" &&
	cmp "$WORK/expected" "$WORK/operator.out"
'

test_expect_success 'an empty pattern selects every script in order' '
	sh "$MOCK/run-tests.sh" -t "" functional/build >"$WORK/operator.out" &&
	printf "alpha\nbeta\nother\n" >"$WORK/expected" &&
	cmp "$WORK/expected" "$WORK/operator.out"
'

test_expect_success 'a pattern with no matches executes no scripts' '
	sh "$MOCK/run-tests.sh" -t "^missing$" functional/build \
		>"$WORK/operator.out" &&
	[ ! -s "$WORK/operator.out" ]
'

test_expect_success 'the target runner parses -t before checking target setup' '
	! SHIRUDO_BIN= sh "$MOCK/run-target-tests.sh" -t alpha sample \
		>"$WORK/target.out" 2>&1 &&
	grep -q "runtime command is required" "$WORK/target.out"
'

test_expect_success 'both runners reject invalid expressions and missing -t arguments' '
	for runner in run-tests.sh run-target-tests.sh; do
		for pattern in "[" "("; do
			ret=0
			sh "$MOCK/$runner" -t "$pattern" \
				>"$WORK/invalid.out" 2>&1 || ret=$?
			[ "$ret" -eq 2 ] || return 1
		done
		ret=0
		sh "$MOCK/$runner" -t >"$WORK/invalid.out" 2>&1 || ret=$?
		[ "$ret" -eq 2 ] || return 1
	done
'

test_expect_success 'a selected failing script still fails the runner' '
	printf "exit 7\n" >"$MOCK/functional/build/t1003-other.sh" &&
	ret=0 &&
	{ sh "$MOCK/run-tests.sh" -t other functional/build || ret=$?; } &&
	[ "$ret" -eq 1 ]
'

# Each script passes only if the other one runs beside it.
mkdir "$MOCK/functional/jobs"
for n in 1001 1002; do
	cat >"$MOCK/functional/jobs/t$n-meet.sh" <<EOF
echo "first $n"
touch "$WORK/met-$n"
i=0
until [ -e "$WORK/met-1001" ] && [ -e "$WORK/met-1002" ]; do
	i=\$((i + 1))
	[ "\$i" -lt 50 ] || exit 1
	sleep 0.1
done
echo "last $n"
EOF
done

test_expect_success 'JOBS runs scripts at once and prints each whole, by name' '
	JOBS=2 sh "$MOCK/run-tests.sh" functional/jobs >"$WORK/jobs.out" &&
	[ "$(wc -l <"$WORK/jobs.out")" -eq 6 ] &&
	for n in 1001 1002; do
		printf "%s\n" "# functional/jobs/t$n-meet.sh" "first $n" \
			"last $n" >"$WORK/expected" &&
		grep -A2 "^# functional/jobs/t$n-" "$WORK/jobs.out" |
			cmp "$WORK/expected" - || return 1
	done
'

test_expect_success 'JOBS keeps the filter, the failure count and the failure list' '
	printf "echo why >&2; exit 7\n" >"$MOCK/functional/jobs/t1003-bad.sh" &&
	printf "kill -KILL \$\$\n" >"$MOCK/functional/jobs/t1004-bad.sh" &&
	ret=0 &&
	{ JOBS=2 SHIRUDO_TEST_SUITE_FAILURES_FILE="$WORK/failures" \
		sh "$MOCK/run-tests.sh" -t bad functional/jobs \
		>"$WORK/jobs.out" || ret=$?; } &&
	[ "$ret" -eq 2 ] &&
	grep -qx why "$WORK/jobs.out" &&
	! grep -q meet "$WORK/jobs.out" &&
	[ "$(sort "$WORK/failures" | tr "\n" " ")" = \
		"functional/jobs/t1003-bad.sh functional/jobs/t1004-bad.sh " ] &&
	JOBS=2 sh "$MOCK/run-tests.sh" -t "^missing$" functional/jobs \
		>"$WORK/jobs.out" &&
	[ ! -s "$WORK/jobs.out" ]
'

test_expect_success 'a script that JOBS did not start fails the runner' '
	mkdir -p "$WORK/bin" &&
	printf "#!/bin/sh\nexit 1\n" >"$WORK/bin/xargs" &&
	chmod +x "$WORK/bin/xargs" &&
	ret=0 &&
	{ PATH="$WORK/bin:$PATH" JOBS=2 sh "$MOCK/run-tests.sh" -t meet \
		functional/jobs >"$WORK/jobs.out" 2>&1 || ret=$?; } &&
	[ "$ret" -eq 2 ] &&
	grep -q "2 tests did not run" "$WORK/jobs.out"
'

test_expect_success 'JOBS takes only a number from 1 up' '
	for jobs in 0 -1 08 two "2 3"; do
		ret=0
		JOBS=$jobs sh "$MOCK/run-tests.sh" functional/build \
			>"$WORK/invalid.out" 2>&1 || ret=$?
		[ "$ret" -eq 2 ] || return 1
		grep -q "JOBS must be" "$WORK/invalid.out" || return 1
	done
'

test_done
