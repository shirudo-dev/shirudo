#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# end2end/java_shields_jvm.sh -- run javaShields.jar on the node as a JVM
# that keeps running, which reports the Java shields it runs.
#
#   java_shields_jvm.sh resident-start <javaShields.jar>
#   java_shields_jvm.sh resident
#   java_shields_jvm.sh resident-stop
#
# resident-start starts the probe as a service of a user manager of its
# own, which gets the options of /run/environment.d/shirudo.conf as a
# JVM on a target does, resident prints the lines it reports now, and
# resident-stop stops it. guarded-jvm.sh runs the probe once in a JVM a
# user manager starts now.

set -eu

RESIDENT_PORT=14445
RESIDENT_USER=shirudo-e2e-shields

die() {
	printf 'java_shields_jvm: %s\n' "$1" >&2
	exit 1
}

# wait_port <port>: until something listens on it, for up to 30 s.
wait_port() {
	i=0
	until ss -ltn | grep -q ":$1 "; do
		i=$((i + 1))
		[ $i -lt 300 ] || die "nothing listens on $1"
		sleep 0.1
	done
}

resident_systemctl() {
	runuser -u "$RESIDENT_USER" -- env \
		XDG_RUNTIME_DIR="/run/user/$(id -u "$RESIDENT_USER")" systemctl --user "$@"
}

resident_start() {
	id -u "$RESIDENT_USER" >/dev/null 2>&1 ||
		useradd --create-home --user-group "$RESIDENT_USER"
	home=/home/$RESIDENT_USER
	unit=$home/.config/systemd/user
	install -o "$RESIDENT_USER" -m 0644 "$1" "$home/resident.jar"
	install -d -o "$RESIDENT_USER" -g "$RESIDENT_USER" "$home/.config" \
		"$home/.config/systemd" "$unit"
	cat >"$unit/java-shields-resident.service" <<-UNIT
	[Service]
	ExecStart=java -jar %h/resident.jar resident $RESIDENT_PORT
	UNIT
	chown "$RESIDENT_USER:" "$unit/java-shields-resident.service"
	# Its own user manager, which no other step restarts, as
	# guarded-jvm.sh restarts its user's. One an earlier resident-start
	# left has the options of that time.
	loginctl enable-linger "$RESIDENT_USER"
	systemctl restart "user@$(id -u "$RESIDENT_USER").service"
	resident_systemctl daemon-reload
	resident_systemctl start java-shields-resident.service
	wait_port "$RESIDENT_PORT"
}

resident() {
	python3 - "$RESIDENT_PORT" <<-'PY' || die "the resident JVM did not answer"
	import socket, sys
	with socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=60) as s:
	    sys.stdout.write(s.makefile(encoding="utf-8").read())
	PY
}

resident_stop() {
	resident_systemctl stop java-shields-resident.service || true
	loginctl disable-linger "$RESIDENT_USER" || true
}

case ${1:-} in
resident-start)
	[ $# -eq 2 ] || die "usage: $0 resident-start <jar>"
	resident_start "$2"
	;;
resident) resident ;;
resident-stop) resident_stop ;;
*) echo "usage: $0 resident-start <jar> | resident | resident-stop" >&2; exit 2 ;;
esac
