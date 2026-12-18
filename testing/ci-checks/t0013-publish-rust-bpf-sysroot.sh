#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
# shellcheck disable=SC2016,SC2329 # test_expect_success evaluates the body.

cd "$(dirname "$0")/.." || exit 1
# shellcheck source=testing/test-lib.sh
. ./test-lib.sh
python3 -c 'import tomllib' || test_skip_all 'Python 3 with tomllib is required'

root=$(cd .. && pwd)
publisher=$root/.github/scripts/publish-rust-bpf-sysroot.sh
fixture=$(mktemp -d)
trap 'rm -rf "$fixture"' EXIT
export fixture
mkdir "$fixture/bin" "$fixture/assets"

cat >"$fixture/bin/curl" <<'SH'
#!/bin/sh
set -eu

for arg do url=$arg; done
printf '%s\n' "$url" >"$fixture/url"
cat <<'TOML'
date = "2026-11-27"

[pkg.cargo]
version = "0.101.0"

[pkg.rust]
version = "1.100.1 (20ddd0171 2026-11-25)"
git_commit_hash = "20ddd01716a87c0fcf06ae4752d85a4abc15bcdf"

[pkg.rust-std.target.x86_64-unknown-linux-gnu]
available = true
TOML
if [ "$MODE" = upstream ]; then
	printf '\n[pkg.rust-std.target.bpfel-unknown-none]\navailable = true\n'
fi
SH

cat >"$fixture/bin/gh" <<'SH'
#!/bin/sh
set -eu

case "$1/$2/$3" in
api/--silent/repos/shirudo-dev/shirudo/releases/tags/rust-bpf-sysroot-1.100.1-v4)
	case $MODE in
	released) exit 0 ;;
	api-error) printf 'gh: Forbidden (HTTP 403)\n' >&2 ;;
	*) printf 'gh: Not Found (HTTP 404)\n' >&2 ;;
	esac
	exit 1
	;;
api/repos/shirudo-dev/shirudo/git/matching-refs/tags/rust-bpf-sysroot-1.100.1-v4/--jq)
	if [ "$MODE" = tagged ]; then
		printf 'refs/tags/rust-bpf-sysroot-1.100.1-v4\n'
	fi
	;;
release/create/rust-bpf-sysroot-1.100.1-v4)
	printf '%s\n' "$@" >"$fixture/write"
	;;
*) exit 1 ;;
esac
SH
chmod +x "$fixture/bin/gh" "$fixture/bin/curl"

commit=20ddd01716a87c0fcf06ae4752d85a4abc15bcdf
git init -q "$fixture/source"
git -C "$fixture/source" -c user.name='CI Test' -c user.email=ci@example.org \
	-c commit.gpgSign=false commit -q --allow-empty -m 'Source checkout'
source_sha=$(git -C "$fixture/source" rev-parse HEAD)
(
	cd "$fixture/assets" || exit 1
	printf 'release: 1.100.1\ncommit-hash: %s\n' "$commit" >rustc-vV.txt
	printf 'RUSTFLAGS=-C target-cpu=v4 -C jump-tables=no -C embed-bitcode=yes\n' >build-info.txt
	printf 'LLVM version 23\n' >llc-version.txt
	mkdir -p lib/rustlib/bpfel-unknown-none/lib
	printf 'library\n' >lib/rustlib/bpfel-unknown-none/lib/libcore.rlib
	tar -cf rust-std-1.100.1-bpfel-unknown-none-v4.tar.zst lib rustc-vV.txt
	sha256sum rust-std-1.100.1-bpfel-unknown-none-v4.tar.zst \
		rustc-vV.txt build-info.txt llc-version.txt >SHA256SUMS
)

run_publisher() (
	mode=$1
	shift
	true >"$fixture/output"
	cd "$fixture/source" || exit 1
	env PATH="$fixture/bin:$PATH" MODE="$mode" GITHUB_OUTPUT="$fixture/output" \
		GITHUB_REPOSITORY=shirudo-dev/shirudo GITHUB_REF="${ref:-refs/heads/main}" \
		GITHUB_SHA="$source_sha" RUST_VERSION=1.100.1 RUST_COMMIT="$commit" \
		RUST_DATE=2026-11-27 bash "$publisher" "$@"
)

test_expect_success 'select the exact toolchain from the stable manifest' '
	run_publisher new select &&
	grep -Fx https://static.rust-lang.org/dist/channel-rust-stable.toml "$fixture/url" &&
	grep -Fx version=1.100.1 "$fixture/output" &&
	grep -Fx "commit=$commit" "$fixture/output" &&
	grep -Fx date=2026-11-27 "$fixture/output"
'

test_expect_success 'resolve a manual override through its versioned manifest' '
	run_publisher new select 1.100.1 &&
	grep -Fx https://static.rust-lang.org/dist/channel-rust-1.100.1.toml "$fixture/url" &&
	! run_publisher new select 1.100.0 &&
	test ! -s "$fixture/output"
'

test_expect_success 'skip an existing release before scheduling a build' '
	run_publisher released select &&
	test ! -s "$fixture/output"
'

test_expect_success 'skip Rust releases that ship their own BPF component' '
	run_publisher upstream select &&
	test ! -s "$fixture/output"
'

test_expect_success 'refuse a bare tag, an API failure and a non-main ref' '
	! run_publisher tagged select &&
	! run_publisher api-error select &&
	! ref=refs/heads/topic run_publisher new select &&
	test ! -s "$fixture/output"
'

test_expect_success 'publish verified assets as a non-latest pre-release for the build commit' '
	run_publisher new publish "$fixture/assets" &&
	grep -Fx "$source_sha" "$fixture/write" &&
	grep -Fx -- --prerelease "$fixture/write" &&
	grep -Fx -- --latest=false "$fixture/write" &&
	grep -A1 -Fx -- --notes "$fixture/write" |
		grep -Fx "Experimental: an unofficial stand-in for a rustup BPF component; not supported for production use." &&
	grep -Fx "Download rust-std-1.100.1-bpfel-unknown-none-v4.tar.zst. See build-info.txt for the build settings." "$fixture/write" &&
	grep -Fx rust-std-1.100.1-bpfel-unknown-none-v4.tar.zst "$fixture/write" &&
	grep -Fx rustc-vV.txt "$fixture/write" &&
	grep -Fx build-info.txt "$fixture/write" &&
	grep -Fx llc-version.txt "$fixture/write" &&
	grep -Fx SHA256SUMS "$fixture/write"
'

test_expect_success 'refuse an asset that changed after verification' '
	rm "$fixture/write" &&
	printf "modified\n" >>"$fixture/assets/build-info.txt" &&
	! run_publisher new publish "$fixture/assets" &&
	test ! -e "$fixture/write"
'

test_expect_success 'refuse archive metadata that differs from the release asset' '
	( cd "$fixture/assets" &&
	  printf "different\n" >rustc-vV.txt &&
	  tar -cf rust-std-1.100.1-bpfel-unknown-none-v4.tar.zst lib rustc-vV.txt &&
	  printf "release: 1.100.1\ncommit-hash: %s\n" "$commit" >rustc-vV.txt &&
	  sha256sum rust-std-1.100.1-bpfel-unknown-none-v4.tar.zst \
		  rustc-vV.txt build-info.txt llc-version.txt >SHA256SUMS ) &&
	! run_publisher new publish "$fixture/assets" &&
	test ! -e "$fixture/write"
'

test_expect_success 'ignore a nearer sysroot release tag in version discovery' '
	git -C "$fixture/source" tag v1.2.3 &&
	git -C "$fixture/source" -c user.name="CI Test" -c user.email=ci@example.org \
		-c commit.gpgSign=false commit -q --allow-empty -m second &&
	git -C "$fixture/source" tag rust-bpf-sysroot-1.100.1-v4 &&
	git -C "$fixture/source" -c user.name="CI Test" -c user.email=ci@example.org \
		-c commit.gpgSign=false commit -q --allow-empty -m third &&
	git -C "$fixture/source" tag test-kernel-42 &&
	git -C "$fixture/source" -c user.name="CI Test" -c user.email=ci@example.org \
		-c commit.gpgSign=false commit -q --allow-empty -m fourth &&
	( cd "$fixture/source" && make -s -f "$root/Makefile.version" \
		--eval="print:; @echo \$(shell \$(SHIRUDO_GIT_DESCRIBE))" print ) >"$fixture/describe" &&
	grep -E "^v1\.2\.3-3-g[0-9a-f]+$" "$fixture/describe"
'

test_done
