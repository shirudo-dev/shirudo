#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo

set -eu
# A test asks for a boot of the UKI with tpm.mode = none, whose initrd has
# other settings and whose runtime image goes with them.
if [ -e /sysroot/var/tmp/shirudo-test-no-tpm ]; then
	for suffix in img verity roothash p7s; do
		mv "/shirudo-test-images/runtime-no-tpm.$suffix" \
			"/shirudo-test-images/runtime.$suffix"
	done
	mv /shirudo-test-images/bootstrap-no-tpm.conf \
		/shirudo-test-images/bootstrap.conf
	cp /shirudo-test-images/bootstrap.conf /etc/shirudo/shirudo.conf
	rm /sysroot/var/tmp/shirudo-test-no-tpm
fi
mkdir -p /sysroot/var/lib/shirudo/images /sysroot/etc/shirudo
cp /shirudo-test-images/*.img /shirudo-test-images/*.verity \
	/shirudo-test-images/*.roothash /shirudo-test-images/*.p7s \
	/sysroot/var/lib/shirudo/images/
cp /shirudo-test-images/bootstrap.conf /sysroot/etc/shirudo/shirudo.conf
