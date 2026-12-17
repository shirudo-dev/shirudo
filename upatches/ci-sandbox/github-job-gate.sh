#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# github-job-gate.sh -- the job-started hook of a GitHub Actions runner
# for the ci-sandbox upatch. The runner runs the script that
# ACTIONS_RUNNER_HOOK_JOB_STARTED names before the first step of every
# job, and runs no step of a job when it fails. This one fails each job
# whose workflow is not in a list that root keeps, so that a workflow an
# attacker pushes to a branch, or brings in a pull request, runs nothing
# on this runner.
#
#   github-job-gate.sh [<list>]
#
# The runner passes no argument, and the list is
# /etc/ci-sandbox/workflows. The list never comes from the environment,
# which a job's workflow sets. Each line of it holds a pattern of the
# shell for GITHUB_WORKFLOW_REF, the path of the workflow with its owner
# and repository, "@" and the ref, then the events that may start it, or
# no event for all of them. A "*" matches "/" too. Blank lines and lines
# that start with "#" are skipped. A job runs when a line matches its
# GITHUB_WORKFLOW_REF and GITHUB_EVENT_NAME, which GitHub sets and a
# workflow cannot.

set -eu

die() {
	printf 'github-job-gate: %s\n' "$1" >&2
	exit 1
}

list=${1:-/etc/ci-sandbox/workflows}
ref=${GITHUB_WORKFLOW_REF:-}
event=${GITHUB_EVENT_NAME:-}

[ -n "$ref" ] || die "no GITHUB_WORKFLOW_REF, so no workflow to check"
if [ ! -f "$list" ] || [ ! -r "$list" ]; then
	die "cannot read $list"
fi

# The fields of a line are split on blanks, and a "*" among them stays a
# pattern rather than the names of files.
set -f
while IFS= read -r line || [ -n "$line" ]; do
	# shellcheck disable=SC2086 # the fields of the line, split on purpose
	set -- $line
	[ "$#" -gt 0 ] || continue
	case $1 in
	'#'*) continue ;;
	esac
	pattern=$1
	shift
	# shellcheck disable=SC2254 # the line's pattern, matched as a pattern
	case $ref in
	$pattern) ;;
	*) continue ;;
	esac
	if [ "$#" -eq 0 ]; then
		printf 'github-job-gate: %s may run here on any event\n' "$ref"
		exit 0
	fi
	for allowed in "$@"; do
		if [ "$allowed" = "$event" ]; then
			printf 'github-job-gate: %s may run here on %s\n' \
				"$ref" "$event"
			exit 0
		fi
	done
done <"$list"

die "$ref on ${event:-no event} is not in $list"
