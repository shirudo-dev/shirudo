#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# end2end/java_full_jvm.sh -- the idle JVMs t9113 and t9128 to t9130 run on the
# node, as root, each the class shirudo.test.Sleep of idle-shield.jar. A JVM's
# output, with what the agent and the idle shields print, goes to
# /run/java-full/<name>.log.
#
#   java_full_jvm.sh start <name> <idle-shield.jar> [<JVM option>...]
#   java_full_jvm.sh ready <name>
#   java_full_jvm.sh said <name> <first> <last> installed|uninstalled
#   java_full_jvm.sh none <name> <first> <last> installed|uninstalled
#   java_full_jvm.sh plain <name>
#   java_full_jvm.sh alive <name>...
#   java_full_jvm.sh kill-sync <upatch>
#   java_full_jvm.sh stop
#
# start starts a JVM without the options of /run/environment.d, so that
# it runs no agent until a sync asks it, and with the options given; it
# sleeps a day, longer than any run at full scale.
# ready waits up to 60 s for it to catch SIGQUIT, which it does once it
# has started. said waits up to 120 s for it to say "idle shield many-<n>
# installed", or uninstalled, for each <n> from <first> to <last>; none
# checks that it said that for none of them. plain checks that it runs
# and that no agent started in it or was handed to it. alive fails when a JVM named
# has exited, and prints for each such JVM the end of its log, with the
# kernel's lines about the OOM killer and the memory of the node.
# kill-sync starts the unit that syncs the tree and kills it, as a unit's
# timeout would, once the index of shields no longer names <upatch>, then
# waits for the unit to end. stop kills every JVM start started.

set -eu

DIR=/run/java-full

die() {
	printf 'java_full_jvm: %s\n' "$1" >&2
	exit 1
}

catches_quit() {
	[ -e "$DIR/$1.pid" ] || return 1
	mask=$(sed -n 's/^SigCgt:[[:space:]]*//p' "/proc/$(cat "$DIR/$1.pid")/status" 2>/dev/null) ||
		return 1
	[ -n "$mask" ] && [ $((0x$mask & 4)) -ne 0 ]
}

# The lines "idle shield many-<n> <word>" for <n> from $2 to $3 that the
# log of JVM $1 lacks, one each.
missing() {
	for n in $(seq -f %03g "$2" "$3"); do
		grep -qx "idle shield many-$n $4" "$DIR/$1.log" || echo "$n"
	done
}

case ${1:-} in
start)
	[ $# -ge 3 ] || die "usage: $0 start <name> <jar> [<option>...]"
	name=$2 jar=$3
	shift 3
	mkdir -p "$DIR"
	# setsid in the background, so that ssh returns at once.
	setsid sh -c 'echo $$ >"$0"; exec env -u JAVA_TOOL_OPTIONS -u JDK_JAVA_OPTIONS java "$@"' \
		"$DIR/$name.pid" "$@" -cp "$jar" shirudo.test.Sleep 86400 \
		</dev/null >"$DIR/$name.log" 2>&1 &
	;;
ready)
	i=0
	until catches_quit "$2"; do
		i=$((i + 1))
		[ $i -lt 600 ] || { cat "$DIR/$2.log" >&2; die "JVM $2 did not start"; }
		sleep 0.1
	done
	;;
said)
	i=0
	while [ -n "$(missing "$2" "$3" "$4" "$5")" ]; do
		i=$((i + 1))
		[ $i -lt 1200 ] || {
			printf 'JVM %s never said %s for: %s\n' "$2" "$5" \
				"$(missing "$2" "$3" "$4" "$5" | tr '\n' ' ')" >&2
			exit 1
		}
		sleep 0.1
	done
	;;
none)
	[ "$(missing "$2" "$3" "$4" "$5" | wc -l)" -eq $(($4 - $3 + 1)) ]
	;;
plain)
	kill -0 "$(cat "$DIR/$2.pid")" 2>/dev/null || die "JVM $2 exited"
	! grep -E 'shirudo agent|A Java agent has been loaded dynamically' \
		"$DIR/$2.log" >&2 || die "JVM $2 runs an agent"
	;;
alive)
	shift
	dead=
	for name; do
		kill -0 "$(cat "$DIR/$name.pid")" 2>/dev/null || dead="$dead $name"
	done
	[ -n "$dead" ] || exit 0
	for name in $dead; do
		printf 'JVM %s exited; the end of its log:\n' "$name"
		tail -n 20 "$DIR/$name.log"
		ls /tmp/hs_err_pid* /hs_err_pid* 2>/dev/null || :
	done
	journalctl -k --no-pager -o cat | grep -i -E 'oom|killed process' | tail -n 20 || :
	free -m
	exit 1
	;;
kill-sync)
	[ $# -eq 2 ] || die "usage: $0 kill-sync <upatch>"
	unit=shirudo-bpm-tree-sync.service
	index=/run/shirudo-java/index
	grep -q "^shield $2 " "$index" || die "the index does not name $2"
	systemctl start --no-block "$unit"
	i=0
	while grep -q "^shield $2 " "$index"; do
		i=$((i + 1))
		[ $i -lt 6000 ] || die "the sync did not unload $2"
		sleep 0.02
	done
	systemctl kill -s KILL "$unit" || die "the sync ended before the kill"
	i=0
	while systemctl is-active -q "$unit" || [ "$(systemctl is-active "$unit")" = activating ]; do
		i=$((i + 1))
		[ $i -lt 600 ] || die "the killed sync did not end"
		sleep 0.1
	done
	systemctl reset-failed "$unit" 2>/dev/null || :
	;;
stop)
	for pid in "$DIR"/*.pid; do
		[ -e "$pid" ] || continue
		kill -9 "$(cat "$pid")" 2>/dev/null || true
		rm -f "$pid"
	done
	;;
*)
	echo "usage: $0 start|ready|said|none|plain|alive|kill-sync|stop ..." >&2
	exit 2
	;;
esac
