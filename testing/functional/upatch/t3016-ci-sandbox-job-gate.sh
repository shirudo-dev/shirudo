#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3016 -- the job gate of the ci-sandbox package. github-job-gate.sh,
# the job-started hook of a GitHub Actions runner, lets a job run when a
# line of its list matches the job's workflow and ref, and its event where
# the line names events. It fails every other job, a job without a
# workflow ref, and every job on a runner whose list it cannot read. The
# runner starts the hook with bash -e; the test runs it with sh as well.

cd "$(dirname "$0")/../.."
. ./test-lib.sh

GATE=$(cd .. && pwd)/upatches/ci-sandbox/github-job-gate.sh
REPO=my-org/my-repo/.github/workflows

shells="sh"
! command -v bash >/dev/null 2>&1 || shells="sh bash"

WORK=
cleanup() {
	[ -z "$WORK" ] || rm -rf "$WORK"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
WORK=$(mktemp -d)

cat >"$WORK/workflows" <<EOF
# owner/repository/.github/workflows/file@ref  events
$REPO/release.yml@refs/heads/main  push workflow_dispatch
	$REPO/release.yml@refs/tags/v*	push

# $REPO/old.yml@refs/heads/main
$REPO/nightly.yml@refs/heads/main
EOF

# Run the gate under the shell $1 with the list $WORK/list, and with the
# environment that follows, as a runner of GitHub would for a job.
gate() {
	shell=$1
	shift
	if [ "$shell" = bash ]; then
		env "$@" bash -e "$GATE" "$WORK/list" >"$WORK/out" 2>"$WORK/err"
	else
		env "$@" sh "$GATE" "$WORK/list" >"$WORK/out" 2>"$WORK/err"
	fi
}

# Under each shell, the gate lets the job of workflow ref $1 and event $2
# run.
runs() {
	for shell in $shells; do
		gate "$shell" GITHUB_WORKFLOW_REF="$1" GITHUB_EVENT_NAME="$2" || {
			echo "$shell refused $1 on $2:" >&2
			cat "$WORK/err" >&2
			return 1
		}
		grep -qF "may run here" "$WORK/out" || return 1
	done
}

# Under each shell, the gate fails a job without a workflow ref.
no_ref() {
	for shell in $shells; do
		if gate "$shell" -u GITHUB_WORKFLOW_REF GITHUB_EVENT_NAME=push
		then
			echo "$shell ran a job without a workflow ref" >&2
			return 1
		fi
		grep -qF "no GITHUB_WORKFLOW_REF" "$WORK/err" || return 1
	done
}

# Under each shell, the gate fails the job of workflow ref $1 and event
# $2 with a message that holds $3.
refused() {
	for shell in $shells; do
		if gate "$shell" GITHUB_WORKFLOW_REF="$1" GITHUB_EVENT_NAME="$2"
		then
			echo "$shell ran $1 on $2" >&2
			return 1
		fi
		grep -qF "$3" "$WORK/err" || {
			echo "expected: $3" >&2
			cat "$WORK/err" >&2
			return 1
		}
	done
}

test_expect_success 'a listed workflow runs on a listed event, and on any where its line names none' '
	cp "$WORK/workflows" "$WORK/list" &&
	runs "$REPO/release.yml@refs/heads/main" push &&
	runs "$REPO/release.yml@refs/heads/main" workflow_dispatch &&
	runs "$REPO/release.yml@refs/tags/v1.2.0" push &&
	runs "$REPO/nightly.yml@refs/heads/main" schedule
'

test_expect_success 'a workflow of a branch, a pull request or another repository runs no step' '
	cp "$WORK/workflows" "$WORK/list" &&
	refused "$REPO/release.yml@refs/heads/attack" push "is not in" &&
	refused "$REPO/release.yml@refs/heads/main2" push "is not in" &&
	refused "$REPO/test.yml@refs/pull/12/merge" pull_request "is not in" &&
	refused "other-org/my-repo/.github/workflows/release.yml@refs/heads/main" \
		push "is not in" &&
	refused "$REPO/old.yml@refs/heads/main" push "is not in"
'

test_expect_success 'a listed workflow on an event its line does not name runs no step' '
	cp "$WORK/workflows" "$WORK/list" &&
	refused "$REPO/release.yml@refs/heads/main" pull_request_target \
		"on pull_request_target is not in" &&
	refused "$REPO/release.yml@refs/tags/v1.2.0" workflow_run "is not in" &&
	refused "$REPO/release.yml@refs/heads/main" "" "on no event is not in"
'

test_expect_success 'a pattern matches the whole ref, and a ref with a pattern in it is text' '
	printf "%s\n" "$REPO/*@refs/heads/main" >"$WORK/list" &&
	runs "$REPO/sub/dir.yml@refs/heads/main" push &&
	refused "$REPO/ci.yml@refs/heads/main/x" push "is not in" &&
	printf "%s\n" "$REPO/ci.yml@refs/heads/main" >"$WORK/list" &&
	refused "$REPO/*@refs/heads/main" push "is not in"
'

test_expect_success 'without a workflow ref, or with a list it cannot read or that lists nothing, no job runs' '
	cp "$WORK/workflows" "$WORK/list" &&
	no_ref &&
	rm "$WORK/list" &&
	refused "$REPO/release.yml@refs/heads/main" push "cannot read" &&
	mkdir "$WORK/list" &&
	refused "$REPO/release.yml@refs/heads/main" push "cannot read" &&
	rmdir "$WORK/list" &&
	printf "# nothing\n\n" >"$WORK/list" &&
	refused "$REPO/release.yml@refs/heads/main" push "is not in"
'

test_done
