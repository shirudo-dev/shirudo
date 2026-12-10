#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3018 -- the place of a tcx link in the chain of its device, against
# the kernel: helper/test-tcx attaches classifier programs to a dummy
# device in a network namespace of its own, each at the place util/tcx.c
# gives the program of a upatch, moves the links that rules put out of
# place, and reads the chain back.
# Needs root, a kernel with tcx and dummy devices (skips otherwise).

cd "$(dirname "$0")/../.."
. ./test-lib.sh

H=helper/test-tcx
[ -x "$H" ] || test_skip_all "test-tcx not built (make -C testing test-helpers)"
"$H" probe 2>/dev/null || test_skip_all "no tcx chain to attach to in a private network namespace"

test_expect_success 'links land in the order of upatch name, then program index' '
	"$H" order
'

test_expect_success 'a rule places a link before or after the links of the upatch it names' '
	"$H" rules
'

test_expect_success 'links out of place are created again where the rules put them' '
	"$H" reorder
'

test_expect_success 'a program that is no upatch'"'"'s keeps its place and is passed over' '
	"$H" foreign
'

test_expect_success 'a chain of 63 programs is full and refuses the next' '
	"$H" full
'

test_expect_success 'a link is here, away with its device or gone with it' '
	"$H" place
'

test_done
