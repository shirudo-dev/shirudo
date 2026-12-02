# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# The backend's jobs and SQL have nothing to build; this runs the checks
# of enroll-server, the Rust crate of the enrollment service, the tree
# service and the upatch service, and the SQL tests. Its documentation
# is Documentation/operate/backend/.

.DEFAULT_GOAL := help

# ENROLL_SERVER=0 leaves out the checks of enroll-server, which need
# cargo. Without cargo they are left out too, and the SQL tests that
# need a test program of the crate skip themselves.
ENROLL_SERVER ?= 1

.PHONY: help tests

help:
	@printf '%s\n' \
	  'make tests       check enroll-server, the crate of the enrollment, the tree' \
	  '                 and the upatch service (.github/scripts/check-enroll-server.sh),' \
	  '                 and run the SQL tests (test/run.sh)' \
	  '  ENROLL_SERVER=0 leaves out the checks of enroll-server, which need cargo.'

tests:
	@if [ '$(ENROLL_SERVER)' = 0 ]; then \
		echo 'skip enroll-server (ENROLL_SERVER=0)'; \
	elif command -v cargo >/dev/null 2>&1; then \
		../../.github/scripts/check-enroll-server.sh; \
	else \
		echo 'skip enroll-server (no cargo found)'; \
	fi
	test/run.sh
