#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# gitlab-run-exec.sh -- the run_exec of a GitLab Runner custom executor
# for the gitlab-job sandbox of the ci-sandbox upatch. GitLab runs a job
# as stages and calls run_exec once for each, with the stage's script.
# This runs the script as the job's user, without new privileges and with
# a clean environment, in the shell the Beefile labels for the sandbox:
# the stage starts in the sandbox, and so does every process it starts.
#
#   gitlab-run-exec.sh <user> <shell> <script> <stage>
#
# run_args in config.toml give <user> and <shell>, and GitLab appends
# <script> and <stage>. The shell reads the script on its standard input
# and starts as no login shell, so no profile that an earlier job wrote
# runs. A failed script fails the job with $BUILD_FAILURE_EXIT_CODE; a
# stage that cannot start fails it with $SYSTEM_FAILURE_EXIT_CODE.

set -eu

die() {
	printf 'gitlab-run-exec: %s\n' "$1" >&2
	exit "${SYSTEM_FAILURE_EXIT_CODE:-2}"
}

[ "$#" -eq 4 ] ||
	die "usage: gitlab-run-exec.sh <user> <shell> <script> <stage>"
user=$1
shell=$2
script=$3

[ "$(id -u)" -eq 0 ] || die "must run as root to change to user $user"
uid=$(id -u "$user") || die "no user $user"
gid=$(id -g "$user") || die "no group for user $user"
[ "$uid" -ne 0 ] || die "refusing to run a job as root"
[ -x "$shell" ] || die "$shell is not executable"
[ -r "$script" ] || die "cannot read $script"

status=0
setpriv --reuid="$uid" --regid="$gid" --clear-groups --no-new-privs \
	--reset-env "$shell" <"$script" || status=$?
[ "$status" -eq 0 ] || exit "${BUILD_FAILURE_EXIT_CODE:-1}"
