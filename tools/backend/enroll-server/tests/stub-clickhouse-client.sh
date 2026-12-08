#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# tests/stub-clickhouse-client.sh -- the ClickHouse client of
# tools/backend/jobs/sbom-put where an integration test of the SBOM
# service runs the real jobs. The job asks one thing, how many tokens
# shirudo.tenant_tokens has for a tenant, and the answer is 1 for every
# tenant but `stranger`.
#
#   stub-clickhouse-client.sh --param_tenant=<tenant> --query <statement>

set -eu

known=1
for arg; do
	case "$arg" in
	--param_tenant=stranger) known=0 ;;
	esac
done
printf '%s\n' "$known"
