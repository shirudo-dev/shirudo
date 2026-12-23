#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# Copy the latest available snapshot from a Main status run on main
# into the rendered documentation.

set -eu

repo=repos/$GITHUB_REPOSITORY
runs=$(gh api --paginate "$repo/actions/artifacts?name=ci-status&per_page=100" \
	--jq '.artifacts[] | select(.expired == false and .workflow_run.head_branch == "main")
		| .workflow_run.id')
while IFS= read -r run; do
	[ -n "$run" ] || continue
	source=$(gh api "$repo/actions/runs/$run" \
		--jq 'select(.head_branch == "main" and .event == "workflow_run") | .path')
	[ "$source" = ".github/workflows/main-status.yml" ] || continue
	gh run download "$run" --name ci-status --dir "$1"
	exit 0
done <<EOF_RUNS
$runs
EOF_RUNS
