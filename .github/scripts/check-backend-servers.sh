#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# .github/scripts/check-backend-servers.sh -- check the Rust crate of
# tools/backend/servers, which builds the enrollment service, the
# tree service, the upatch service and the SBOM service: its formatting,
# clippy with
# every warning an error, its unit and integration tests, and the
# licences, sources and advisories of its dependencies with cargo deny.
# Then it runs each fuzz target of the four services for a short time,
# as the C fuzz targets get a short run, when cargo fuzz and a nightly
# toolchain are there. The build is --locked: a dependency moves only
# with Cargo.lock.
#
#   .github/scripts/check-backend-servers.sh
#
#   FUZZ_SECONDS  how long each fuzz target runs. Default: 10; 0 leaves
#                 the fuzz runs out, as CI does: their build needs more
#                 memory than a hosted runner has.
#
# Needs cargo with the toolchain rust-toolchain.toml pins, clippy and
# rustfmt, a C compiler and cmake for aws-lc, and cargo-deny; in CI,
# .github/scripts/install-rust.sh provides them. Outside CI a missing
# cargo-deny or cargo-fuzz leaves its step out with a note. The tests
# leave target/debug/enroll-server-binding, tree-server-store,
# upatch-server-store and sbom-server-store behind, which the SQL tests
# tools/backend/test/enroll-server.sh, tree-server.sh, upatch-server.sh
# and sbom-server.sh run.

set -eu

fuzz_seconds=${FUZZ_SECONDS:-10}
work=

die() {
	printf 'check-backend-servers: %s\n' "$*" >&2
	exit 1
}

cleanup() {
	[ -z "$work" ] || rm -rf "$work"
}

cd "$(dirname "$0")/../../tools/backend/servers"
command -v cargo >/dev/null 2>&1 || {
	printf 'check-backend-servers: cargo not found; run .github/scripts/install-rust.sh\n' >&2
	exit 2
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
work=$(mktemp -d)

cargo fmt --check || die 'cargo fmt --check found unformatted code; run cargo fmt'
cargo clippy --all-targets --locked -- -D warnings || die 'clippy reports warnings'
cargo test --locked || die 'the tests fail'

if cargo deny --version >/dev/null 2>&1; then
	cargo deny --locked check || die 'cargo deny refuses a dependency'
elif [ -n "${GITHUB_ACTIONS:-}" ]; then
	printf 'check-backend-servers: cargo-deny not found; run .github/scripts/install-rust.sh\n' >&2
	exit 2
else
	printf 'check-backend-servers: cargo-deny not found, dependencies not checked\n' >&2
fi

if [ "$fuzz_seconds" -eq 0 ]; then
	:
elif cargo +nightly fuzz --version >/dev/null 2>&1; then
	for target in request answer policy tree_query operator_token tree_policy \
		upatch_record upatch_policy upatch_show sbom_policy sbom_query; do
		# New inputs go to the scratch corpus, never into the tree.
		mkdir "$work/$target"
		cargo +nightly fuzz run "$target" "$work/$target" \
			"fuzz/seeds/$target" -- -max_total_time="$fuzz_seconds" \
			-max_len=65536 >"$work/$target.log" 2>&1 || {
			tail -n 40 "$work/$target.log" >&2
			die "the fuzz target $target failed; its input is under fuzz/artifacts/$target"
		}
	done
else
	printf 'check-backend-servers: cargo-fuzz or the nightly toolchain not found, fuzz targets not run\n' >&2
fi

printf 'backend-servers: checks passed\n'
