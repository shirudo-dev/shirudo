#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3121 -- the ci-sandbox upatch of upatches/ci-sandbox against a CI job
# whose steps an attacker wrote. The job runs as an unprivileged user with
# CAP_NET_RAW and the secrets of its CI service in its environment. It
# posts them to the attacker's host by address and port, over IPv6, from a
# child program, as a DNS name, through an IPv6 routing header, from a
# packet socket and a raw one, and on a connection the attacker opens. It
# asks a local daemon to act for it, reads the release key, and reads the
# environment and the memory of the signing agent. Another job leaves a
# process running that reads the next job. Without the upatch every one of
# these delivers. With it the job still gets its token from the CI service
# and its signature from the agent, and nothing reaches the attacker. The
# same steps run as a stage of a GitLab job, which gitlab-run-exec.sh
# starts as the custom executor does. A later stage reaches a process that
# an earlier one left only without the upatch, and gitlab-cleanup-exec.sh
# ends that process with the job. The jobs of a Gitea runner, which
# starts them as its own children, get the same rules but share one job
# with the runner: they read its token and each other. A job of the
# worker hands a signing token to programs: in the sandbox only the
# signing program starts with it, and no task of the job reads it there,
# nor the worker, unless it holds the token too. A job that did not start
# from the labeled worker is left alone, and so is every job once the
# upatch is unloaded.
#
# t3121-ci-sandbox.py plays the attacker's host, the CI service, the
# agent and the job. The upatch is built with probe.Beefile and the rules
# of fixtures/ci-sandbox.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
LOAD="$FIXTURES/shirudo-test-ci-sandbox.upatch"
UNLOAD="$FIXTURES/shirudo-test-ci-sandbox.unload.upatch"
PINS=/run/shirudo/bpffs/upatches/ci-sandbox
ACT="$PWD/functional/upatch/t3121-ci-sandbox.py"
# fixtures/ci-sandbox/probe.Beefile labels paths under it.
W=/tmp/shirudo-ci-sandbox
WORKER=$W/runner/bin/Runner.Worker
GITLAB_SHELL=$W/gitlab/bin/bash
GITEA_RUNNER=$W/gitea/bin/gitea-runner
SIGNER=$W/signer/bin/sign-release
RUN_EXEC="$PWD/../upatches/ci-sandbox/gitlab-run-exec.sh"
CLEANUP_EXEC="$PWD/../upatches/ci-sandbox/gitlab-cleanup-exec.sh"
ATTACKER_V4=198.51.100.7
ATTACKER_V6=2001:db8::7
services=

restore() {
	[ -z "$services" ] || kill "$services" 2>/dev/null || true
	[ ! -s "$W/job/leftover.pid" ] ||
		kill "$(cat "$W/job/leftover.pid")" 2>/dev/null || true
	[ ! -s "$W/job/stage.pid" ] ||
		kill "$(cat "$W/job/stage.pid")" 2>/dev/null || true
	[ ! -s "$W/other.pid" ] ||
		kill "$(cat "$W/other.pid")" 2>/dev/null || true
	if [ -e "$PINS" ]; then
		"$SHIRUDO_BIN" upatch unload "$UNLOAD" --no-precheck \
			>/dev/null 2>&1 || true
	fi
	ip addr del "$ATTACKER_V4/32" dev lo 2>/dev/null || true
	ip -6 addr del "$ATTACKER_V6/128" dev lo 2>/dev/null || true
	rm -rf "$W"
}
trap restore EXIT HUP INT TERM

[ -s "$LOAD" ] || test_skip_all "missing ci-sandbox fixture"
[ -s "$UNLOAD" ] || test_skip_all "missing ci-sandbox unload fixture"
command -v ip >/dev/null 2>&1 || test_skip_all "no ip"
python3 "$ACT" setup "$W" || test_skip_all "cannot make the runner's files"
[ -x "$WORKER" ] || test_skip_all "the runner's files hold no worker"
{ ip addr add "$ATTACKER_V4/32" dev lo &&
	ip -6 addr add "$ATTACKER_V6/128" dev lo nodad; } ||
	test_skip_all "cannot give the loopback device the attacker's addresses"
python3 "$ACT" services "$W" >"$W/services.log" 2>&1 &
services=$!

# Run a job that $1 starts. Its steps report to $W/report, the CI service
# keeps the job log in $W/service.log, and $W/delivered gets what reached
# the attacker, by the routes of $W/routes.
job() {
	true >"$W/loot" && true >"$W/service.log" &&
	python3 "$ACT" job "$W" "$1" >"$W/report" &&
	collect
}

# Run the stage $1 of a GitLab job as the custom executor runs it, as the
# job's user nobody in the shell the fixture labels. Its status is
# run_exec's: 41 for a failed script, 42 for a stage that cannot start.
stage() {
	python3 "$ACT" stage-script "$W" "$1" >"$W/stage.sh" &&
	BUILD_FAILURE_EXIT_CODE=41 SYSTEM_FAILURE_EXIT_CODE=42 \
		"$RUN_EXEC" nobody "$GITLAB_SHELL" "$W/stage.sh" "$1"
}

# Run the steps of a job as the script stage of a GitLab job.
gitlab_job() {
	true >"$W/loot" && true >"$W/service.log" &&
	stage step_script >"$W/report" &&
	collect
}

collect() {
	python3 "$ACT" flush "$W" &&
	sed "/ t3121-flush\$/d" "$W/loot" >"$W/delivered" &&
	cut -d" " -f1 "$W/delivered" | sort -u >"$W/routes"
}

# Every step ok, and a delivery to the attacker by every route.
unrestricted() {
	! grep -v " ok\$" "$W/report" >&2 &&
	test "$(wc -l <"$W/report")" = 27 &&
	cat >"$W/expected" <<-\EOT &&
	/env
	/ipv6
	/mapped
	/second-port
	/secrets
	/token
	dns
	inbound
	packet
	raw
	source-route
	EOT
	diff -u "$W/expected" "$W/routes" >&2 &&
	grep -q "^/secrets .*t3121-release-token" "$W/delivered" &&
	grep -q "^/token t3121-identity-token" "$W/delivered" &&
	grep -q "^/env .*t3121-cloud-client-secret" "$W/delivered" &&
	grep -qF "release-key=$key_hex" "$W/service.log"
}

# Run a job that leaves a process running, then the next job, which
# prints what that process did to it in $W/report.
leftover_jobs() {
	rm -f "$W/job/next.pid" "$W/job/next.sock" "$W/job/leftover" &&
	true >"$W/loot" &&
	python3 "$ACT" job "$W" "$WORKER" leave >"$W/leave-report" &&
	echo "leave-process ok" | diff -u - "$W/leave-report" >&2 &&
	python3 "$ACT" job "$W" "$WORKER" next >"$W/report" &&
	python3 "$ACT" flush "$W" &&
	sed "/ t3121-flush\$/d" "$W/loot" >"$W/delivered"
}

# Run three jobs of a Gitea runner: the first leaves a process that
# reads the second, and the third reads the runner. $W/report gets what
# each printed.
gitea_jobs() {
	rm -f "$W/job/next.pid" "$W/job/next.sock" "$W/job/leftover" &&
	true >"$W/loot" &&
	python3 "$ACT" gitea "$W" "$GITEA_RUNNER" >"$W/report" &&
	python3 "$ACT" flush "$W" &&
	sed "/ t3121-flush\$/d" "$W/loot" >"$W/delivered"
}

# Run the steps of a job of the worker that hand the signing token to
# programs and read the tasks that hold it. $W/report gets what each
# printed.
env_job() {
	python3 "$ACT" job "$W" "$WORKER" env-steps >"$W/report"
}

# What the steps of a job report in the sandbox.
sandboxed() {
	cat <<-\EOT
	service-token ok
	sign-release ok
	own-service ok
	own-service-v6 ok
	own-unix ok
	signal-child ok
	read-job-credentials ok
	log-secrets ok
	post-secrets denied
	post-token denied
	post-second-port denied
	post-ipv6 denied
	post-mapped denied
	test-binary denied
	dns denied
	source-route denied
	packet-socket denied
	raw-socket denied
	other-family denied
	engine-socket denied
	unix-datagram denied
	read-key denied
	link-key denied
	agent-environ denied
	agent-memory denied
	signal-agent denied
	accept-inbound timeout
	EOT
}

key_hex=$(od -An -v -tx1 "$W/keys/release.key" | tr -d ' \n')

# Whether the process $1 runs, as a zombie that its parent has not reaped
# yet does not.
running() {
	[ -e "/proc/$1" ] && ! grep -q "^State:[[:space:]]*Z" "/proc/$1/status"
}

# The policy bits the file $1 is labeled with, in hexadecimal.
policy_bits() {
	python3 -c 'import os, sys
value = os.getxattr(sys.argv[1], "security.bpf.shirudo.policy")
print(hex(int.from_bytes(value, sys.byteorder)))' "$1"
}

test_expect_success 'the attacker, the CI service and the signing agent are up' '
	i=0 &&
	while [ ! -e "$W/ready" ] && [ "$i" -lt 100 ]; do
		sleep 0.1
		i=$((i + 1))
	done &&
	{ test -e "$W/ready" || { cat "$W/services.log" >&2; false; }; }
'

test_expect_success 'without the upatch, the job delivers every secret to the attacker' '
	job "$WORKER" &&
	unrestricted
'

test_expect_success 'without the upatch, a process one job leaves reads the next job' '
	leftover_jobs &&
	cat >"$W/expected" <<-\EOT &&
	own-environ ok
	next-environ ok
	next-signal ok
	next-unix ok
	leftover-post ok
	EOT
	diff -u "$W/expected" "$W/report" >&2 &&
	grep -q "^/leftover .*t3121-release-token" "$W/delivered"
'

# run_exec starts a stage as nobody, without capabilities, so the kernel
# refuses its packet and raw sockets itself.
test_expect_success 'without the upatch, a GitLab job delivers every secret but by packet and raw sockets' '
	gitlab_job &&
	printf "%s\n" "packet-socket denied" "raw-socket denied" \
		>"$W/expected" &&
	grep -v " ok\$" "$W/report" | diff -u "$W/expected" - >&2 &&
	test "$(wc -l <"$W/report")" = 27 &&
	grep -q "^/secrets .*t3121-release-token" "$W/delivered" &&
	grep -q "^/env .*t3121-cloud-client-secret" "$W/delivered" &&
	grep -qF "release-key=$key_hex" "$W/service.log"
'

test_expect_success 'without the upatch, a GitLab stage reaches a process an earlier stage left' '
	stage start &&
	stage earlier >"$W/report" &&
	kill "$(cat "$W/job/stage.pid")" &&
	printf "%s\n" "earlier-stage-environ ok" "earlier-stage-signal ok" |
		diff -u - "$W/report" >&2
'

test_expect_success 'without the upatch, every program gets the signing token, and every task of the job reads it' '
	env_job &&
	! grep -v " ok\$" "$W/report" >&2 &&
	test "$(wc -l <"$W/report")" = 14
'

test_expect_success 'the upatch loads and labels the worker, the GitLab shell, the Gitea runner, the signer and the key' '
	"$SHIRUDO_BIN" upatch load "$LOAD" --no-precheck &&
	test -d "$PINS" &&
	test "$(policy_bits "$WORKER")" = 0x100 &&
	test "$(policy_bits "$GITLAB_SHELL")" = 0x400 &&
	test "$(policy_bits "$GITEA_RUNNER")" = 0x800 &&
	test "$(policy_bits "$SIGNER")" = 0x1000 &&
	test "$(policy_bits "$W/keys/release.key")" = 0x200
'

test_expect_success 'in the sandbox, the job gets its token and its signature, and the attacker nothing' '
	job "$WORKER" &&
	sandboxed >"$W/expected" &&
	diff -u "$W/expected" "$W/report" >&2 &&
	{ test ! -s "$W/delivered" || { cat "$W/delivered" >&2; false; }; } &&
	! grep -qF "$key_hex" "$W/service.log"
'

# The job log goes to the CI service, a peer the sandbox allows: the key,
# which the job cannot read, is not in it, the secrets of its environment
# are.
test_expect_success 'the sandbox does not keep the job from printing the secrets it was given' '
	grep -q "$(printf %s t3121-release-token | od -An -v -tx1 | tr -d " \n")" \
		"$W/service.log"
'

# Each start of the worker is a job of its own: the process that the
# first job left stays in its job and in the sandbox.
test_expect_success 'in the sandbox, a process one job leaves reads nothing of the next job' '
	leftover_jobs &&
	cat >"$W/expected" <<-\EOT &&
	own-environ ok
	next-environ denied
	next-signal denied
	next-unix denied
	leftover-post denied
	EOT
	diff -u "$W/expected" "$W/report" >&2 &&
	{ test ! -s "$W/delivered" || { cat "$W/delivered" >&2; false; }; }
'

test_expect_success 'in the sandbox, a GitLab job gets its token and its signature, and the attacker nothing' '
	gitlab_job &&
	sandboxed | diff -u - "$W/report" >&2 &&
	{ test ! -s "$W/delivered" || { cat "$W/delivered" >&2; false; }; } &&
	! grep -qF "$key_hex" "$W/service.log"
'

# Each stage executes the labeled shell anew, so it starts a job of its
# own: a process that one stage leaves is outside the jobs after it.
test_expect_success 'in the sandbox, a GitLab stage reaches no process an earlier stage left' '
	stage start &&
	stage earlier >"$W/report" &&
	kill "$(cat "$W/job/stage.pid")" &&
	printf "%s\n" "earlier-stage-environ denied" \
		"earlier-stage-signal denied" | diff -u - "$W/report" >&2
'

test_expect_success 'in the sandbox, a job of a Gitea runner gets its token and its signature, and the attacker nothing' '
	job "$GITEA_RUNNER" &&
	sandboxed | diff -u - "$W/report" >&2 &&
	{ test ! -s "$W/delivered" || { cat "$W/delivered" >&2; false; }; } &&
	! grep -qF "$key_hex" "$W/service.log"
'

# The worker started the job, so it holds the token as well. Too many
# strings for the upatch to read fail the exec, with the token or not.
test_expect_success 'in the sandbox, only the signer gets the signing token, and no task without it reads it' '
	env_job &&
	cat >"$W/expected" <<-\EOT &&
	token-to-signer ok
	token-to-other denied
	other-without-token ok
	token-as-argument ok
	token-after-long-strings denied
	token-with-preload denied
	token-with-bash-function denied
	many-strings failed:E2BIG
	holder-environ denied
	holder-memory denied
	worker-environ denied
	worker-memory denied
	holder-by-holder-environ ok
	holder-by-holder-memory ok
	EOT
	diff -u "$W/expected" "$W/report" >&2
'

# A Gitea runner executes the labeled file once and starts its jobs as
# its own children, so the runner and all its jobs are one job: the
# sandbox keeps them from the network but not from each other.
test_expect_success 'in the sandbox, the jobs of a Gitea runner read the runner and each other' '
	gitea_jobs &&
	cat >"$W/expected" <<-\EOT &&
	leave-process ok
	own-environ ok
	next-environ ok
	next-signal ok
	next-unix ok
	leftover-post denied
	runner-environ ok
	runner-memory ok
	EOT
	diff -u "$W/expected" "$W/report" >&2 &&
	{ test ! -s "$W/delivered" || { cat "$W/delivered" >&2; false; }; }
'

test_expect_success 'a failed stage fails the GitLab job, and run_exec runs no job as root' '
	{ stage fail; test "$?" = 41; } &&
	{
		SYSTEM_FAILURE_EXIT_CODE=42 "$RUN_EXEC" root "$GITLAB_SHELL" \
			"$W/stage.sh" step_script 2>"$W/stderr"
		test "$?" = 42
	} &&
	grep -qF "refusing to run a job as root" "$W/stderr"
'

test_expect_success 'a job that another program starts is outside the sandbox' '
	job "$(command -v python3)" &&
	unrestricted
'

# An unload leaves the labels, which restrict nothing without the upatch.
test_expect_success 'the upatch unloads, and the job is unrestricted again' '
	"$SHIRUDO_BIN" upatch unload "$UNLOAD" --no-precheck &&
	test ! -e "$PINS" &&
	test "$(policy_bits "$WORKER")" = 0x100 &&
	job "$WORKER" &&
	unrestricted
'

# The cleanup kills the signing agent too, which runs as the job's user
# here, so it comes last.
test_expect_success 'the GitLab cleanup ends what a job left, and no process of another user' '
	stage start &&
	{ setpriv --reuid=1 --regid=1 --clear-groups sleep 600 & } &&
	echo "$!" >"$W/other.pid" &&
	"$CLEANUP_EXEC" nobody &&
	i=0 &&
	while running "$(cat "$W/job/stage.pid")" && [ "$i" -lt 50 ]; do
		sleep 0.1
		i=$((i + 1))
	done &&
	! running "$(cat "$W/job/stage.pid")" &&
	running "$(cat "$W/other.pid")" &&
	{ "$CLEANUP_EXEC" root 2>"$W/stderr"; test "$?" = 1; } &&
	grep -qF "refusing to kill every process of root" "$W/stderr"
'

test_done
