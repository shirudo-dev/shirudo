#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# tests/stub-wrapper.sh -- what the integration tests name as SHIRUDO.
# A service runs its command with an environment it chooses, so a test
# cannot hand the stub its settings there. Each test links this file
# and tools/backend/test/stub-shirudo.sh into a directory of its own,
# and this script finds its settings beside the link it was started by:
# the attest runs are logged to attest.log there, and stub.env, when a
# test wrote one, is read first.
#
#   <dir>/shirudo attest challenge|verify <option>...
#   <dir>/shirudo bpm tree create|append|merge|show <argument>...

set -eu

dir=$(dirname "$0")
STUB_ATTEST_LOG=$dir/attest.log
export STUB_ATTEST_LOG
if [ -f "$dir/stub.env" ]; then
	# shellcheck source=/dev/null
	. "$dir/stub.env"
fi
exec sh "$dir/stub-shirudo.sh" "$@"
