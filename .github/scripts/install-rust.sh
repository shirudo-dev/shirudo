#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# .github/scripts/install-rust.sh -- install what
# .github/scripts/check-enroll-server.sh needs: the Rust toolchain that
# tools/backend/enroll-server/rust-toolchain.toml pins, with clippy and
# rustfmt, and cargo-deny at the version below. With `fuzz` it adds a
# nightly toolchain and cargo-fuzz, which the fuzz targets need.
#
#   .github/scripts/install-rust.sh [fuzz]
#
# Runs as the user of a CI runner or container that is discarded
# afterwards: it installs rustup into that user's home when the runner
# has none, and adds cargo's directory to GITHUB_PATH. The C compiler
# and cmake that aws-lc builds with come with the runner image.

set -eu

CARGO_DENY=0.22.2
CARGO_FUZZ=0.13.2

work=

die() {
	printf 'install-rust: %s\n' "$*" >&2
	exit 1
}

cleanup() {
	[ -z "$work" ] || rm -rf "$work"
}

fuzz=0
case "${1:-}" in
'') ;;
fuzz) fuzz=1 ;;
*)
	printf 'usage: %s [fuzz]\n' "$0" >&2
	exit 2 ;;
esac

cd "$(dirname "$0")/../../tools/backend/enroll-server"
channel=$(sed -n 's/^channel = "\(.*\)"$/\1/p' rust-toolchain.toml)
[ -n "$channel" ] || die 'rust-toolchain.toml names no channel'

trap cleanup EXIT
trap 'exit 1' HUP INT TERM
work=$(mktemp -d)

if ! command -v rustup >/dev/null 2>&1; then
	command -v curl >/dev/null 2>&1 || {
		printf 'install-rust: curl not found; install curl\n' >&2
		exit 2
	}
	curl --proto '=https' --tlsv1.2 -fsSL --retry 3 -o "$work/rustup-init.sh" \
		https://sh.rustup.rs || die 'cannot fetch rustup'
	sh "$work/rustup-init.sh" -y --no-modify-path --profile minimal \
		--default-toolchain none || die 'cannot install rustup'
	PATH=${CARGO_HOME:-$HOME/.cargo}/bin:$PATH
	export PATH
fi
if [ -n "${GITHUB_PATH:-}" ]; then
	printf '%s\n' "${CARGO_HOME:-$HOME/.cargo}/bin" >>"$GITHUB_PATH"
fi

rustup toolchain install "$channel" --profile minimal \
	--component clippy --component rustfmt || die "cannot install Rust $channel"
cargo install --locked --version "$CARGO_DENY" cargo-deny ||
	die "cannot install cargo-deny $CARGO_DENY"
if [ "$fuzz" -eq 1 ]; then
	rustup toolchain install nightly --profile minimal ||
		die 'cannot install the nightly toolchain'
	cargo install --locked --version "$CARGO_FUZZ" cargo-fuzz ||
		die "cannot install cargo-fuzz $CARGO_FUZZ"
fi
printf 'install-rust: Rust %s\n' "$channel"
