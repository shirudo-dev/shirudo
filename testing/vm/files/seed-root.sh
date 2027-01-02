#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo

set -eu
# A test asks for the state directory of a /var root chose for this boot.
if [ -e /sysroot/var/tmp/shirudo-test-fresh-state ]; then
	rm -rf /sysroot/var/lib/shirudo
	rm /sysroot/var/tmp/shirudo-test-fresh-state
fi
mkdir -p /sysroot/usr/local/bin /sysroot/var/lib/shirudo/keys/trusted
cp /usr/local/bin/shirudo /sysroot/usr/local/bin/shirudo
chmod 0755 /sysroot/usr/local/bin/shirudo
cp /etc/shirudo/keys/cert.der /sysroot/var/lib/shirudo/keys/cert.der
cp /etc/shirudo/keys/trusted/* /sysroot/var/lib/shirudo/keys/trusted/
chmod 0700 /sysroot/var/lib/shirudo /sysroot/var/lib/shirudo/keys \
	/sysroot/var/lib/shirudo/keys/trusted
# What a test left for the next boot, as someone with the disk could write
# it: nothing enforces the seal yet.
if [ -f /sysroot/var/tmp/shirudo-test-eventlog ]; then
	cat /sysroot/var/tmp/shirudo-test-eventlog \
		>>/sysroot/var/lib/shirudo/eventlog
	rm /sysroot/var/tmp/shirudo-test-eventlog
fi
