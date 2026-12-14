#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# gitlab-cleanup-exec.sh -- the cleanup_exec of a GitLab Runner custom
# executor for the gitlab-job sandbox of the ci-sandbox upatch. GitLab
# runs it after every job, a failed one included. It kills every process
# of the job's user: a process a job leaves running outlives the job, and
# would go on reading and writing what later jobs use.
#
#   gitlab-cleanup-exec.sh <user>
#
# cleanup_args in config.toml give <user>, who must run nothing but jobs,
# one at a time. The shell's kill runs as that user, with pid -1, which
# has the kernel signal every process of the user but the shell in one
# pass: a process that forks meanwhile does not escape it.

set -eu

die() {
	printf 'gitlab-cleanup-exec: %s\n' "$1" >&2
	exit 1
}

[ "$#" -eq 1 ] || die "usage: gitlab-cleanup-exec.sh <user>"
user=$1

[ "$(id -u)" -eq 0 ] || die "must run as root to change to user $user"
uid=$(id -u "$user") || die "no user $user"
gid=$(id -g "$user") || die "no group for user $user"
[ "$uid" -ne 0 ] || die "refusing to kill every process of root"

# procps-ng 4.0's kill refuses "-s KILL -- -1", the shell's takes it.
setpriv --reuid="$uid" --regid="$gid" --clear-groups --no-new-privs \
	--reset-env /bin/sh -c 'kill -s KILL -- -1'
