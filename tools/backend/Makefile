# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# The backend's jobs and SQL have nothing to build; this runs the checks
# of backend-servers, the Rust crate of the enrollment service, the tree
# service and the upatch service, and the SQL tests. Its documentation
# is Documentation/operate/backend/.

.DEFAULT_GOAL := help

# BACKEND_SERVERS=0 leaves out the checks of backend-servers, which need
# cargo. Without cargo they are left out too, and the SQL tests that
# need a test program of the crate skip themselves.
BACKEND_SERVERS ?= 1

.PHONY: help tests

help:
	@printf '%s\n' \
	  'make tests       check backend-servers, the crate of the enrollment, the tree' \
	  '                 and the upatch service (.github/scripts/check-backend-servers.sh),' \
	  '                 and run the SQL tests (test/run.sh)' \
	  '  BACKEND_SERVERS=0 leaves out the checks of backend-servers, which need cargo.'

tests:
	@if [ '$(BACKEND_SERVERS)' = 0 ]; then \
		echo 'skip backend-servers (BACKEND_SERVERS=0)'; \
	elif command -v cargo >/dev/null 2>&1; then \
		../../.github/scripts/check-backend-servers.sh; \
	else \
		echo 'skip backend-servers (no cargo found)'; \
	fi
	test/run.sh
