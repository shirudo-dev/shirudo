#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3020 -- the device reports of the socket that systemd passes for
# shirudo-xdp-reconcile.socket: helper/test-device-events makes and removes
# dummy devices in a network namespace of its own, with an rtnetlink
# socket in the group of device changes, and runs shirudo with that socket
# as descriptor 3. shirudo drops the reports before it runs its command,
# an overflow of the socket included, waits until none arrived for 100 ms
# and no longer than a second, and leaves a socket alone that systemd
# passed to another process. The unit is in the groups of device and
# address changes, has no limit that churn could fail it at, and the
# target install and packages carry it.
# Needs root and dummy devices for the cases that run shirudo.

cd "$(dirname "$0")/../.."
. ./test-lib.sh

S=$(cd .. && pwd)/shirudo
H=helper/test-device-events
U=../systemd/shirudo-xdp-reconcile.socket
[ -x "$S" ] || test_skip_all "shirudo not built"
[ -x "$H" ] || test_skip_all "test-device-events not built (make -C testing test-helpers)"

work=
cleanup() {
	[ -z "$work" ] || rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
work=$(mktemp -d)

test_expect_success 'the socket unit hears device and address changes and starts the pass of its name' '
	grep -q "^ListenNetlink=route 273$" "$U" &&
	[ "$((1 | 16 | 256))" = 273 ] &&
	! grep -q "^Service=" "$U" &&
	grep -q "^ExecStart=/run/shirudo/runtime/usr/bin/shirudo upatch reconcile$" \
		../systemd/shirudo-xdp-reconcile.service.in &&
	grep -q "^WantedBy=sockets.target$" "$U"
'

test_expect_success 'churn cannot fail the socket unit, and polling holds back a pass that cannot run' '
	grep -q "^TriggerLimitIntervalSec=0$" "$U" &&
	grep -q "^PollLimitIntervalSec=2s$" "$U" &&
	grep -q "^PollLimitBurst=15$" "$U" &&
	! grep -q "^FlushPending=" "$U"
'

test_expect_success 'the socket unit waits for shirudo and asks for a pass over the devices already there' '
	for condition in ConditionPathIsMountPoint=/run/shirudo/runtime \
			 ConditionPathExists=/run/shirudo/bpffs/lsm_link; do
		grep -qx "$condition" "$U" &&
		grep -qx "$condition" ../systemd/shirudo-xdp-reconcile.service.in ||
			return 1
	done &&
	grep -q "^After=shirudo.service$" "$U" &&
	grep -q "^Wants=shirudo-xdp-reconcile.service$" "$U"
'

test_expect_success 'the target install stages the socket unit and the operator install does not' '
	(
		cd .. &&
		make -n -f Makefile.shirudo DESTDIR="$work/target" \
			install-target >"$work/target.plan" &&
		make -n -f Makefile.shirudo DESTDIR="$work/operator" \
			install-operator >"$work/operator.plan"
	) &&
	grep -q "systemd/shirudo-xdp-reconcile.socket" "$work/target.plan" &&
	! grep -q "shirudo-xdp-reconcile" "$work/operator.plan"
'

test_expect_success 'the target packages enable the socket unit and disable it on removal' '
	for script in ../packaging/deb/builddeb.sh ../packaging/rpm/buildrpm.sh; do
		grep -q "systemctl enable shirudo-xdp-reconcile.socket" "$script" &&
		grep -q "systemctl --no-reload disable --now shirudo-xdp-reconcile.socket" \
			"$script" || return 1
	done
'

if ! "$H" probe 2>/dev/null; then
	printf '# SKIP the cases that run shirudo: no dummy device in a private network namespace\n'
	test_done
fi

test_expect_success 'a burst of reports is dropped, and shirudo waits for the socket to stay quiet' '
	"$H" burst "$S"
'

test_expect_success 'an overflow of the socket is dropped with the reports behind it, and a later one is no error' '
	"$H" overflow "$S"
'

test_expect_success 'a socket passed to another process is left unread' '
	"$H" foreign "$S"
'

test_expect_success 'a device that keeps changing holds shirudo for a second and no longer' '
	"$H" churn "$S"
'

test_done
