#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# .github/scripts/publish-rust-bpf-sysroot.sh -- select a Rust release and
# publish its verified sysroot from the GitHub Actions runner.
#
#   .github/scripts/publish-rust-bpf-sysroot.sh select [<version>]
#   .github/scripts/publish-rust-bpf-sysroot.sh publish <assets-dir>

set -euo pipefail
export LC_ALL=C

die() {
	printf 'publish-rust-bpf-sysroot: %s\n' "$*" >&2
	exit 1
}

repo=shirudo-dev/shirudo
cpu=v4
version_pattern='^[0-9]+\.[0-9]+\.[0-9]+$'
[[ "${GITHUB_REPOSITORY:-}" == "$repo" && "${GITHUB_REF:-}" == refs/heads/main ]] ||
	die "Run this workflow on $repo main"

release_exists() {
	local response
	if response=$(gh api --silent "repos/$repo/releases/tags/$tag" 2>&1); then
		return 0
	fi
	[[ "$response" == *' (HTTP 404)' ]] || die "$response"
	return 1
}

refuse_existing_tag() {
	local existing
	existing=$(gh api "repos/$repo/git/matching-refs/tags/$tag" \
		--jq ".[].ref | select(. == \"refs/tags/$tag\")")
	[[ -z "$existing" ]] || die "Tag $tag already exists"
}

case ${1:-} in
select)
	override=${2:-}
	[[ -z "$override" || "$override" =~ $version_pattern ]] ||
		die "Expected a Rust version such as 1.100.1"
	metadata=$(curl -fsSL --retry 3 \
		"https://static.rust-lang.org/dist/channel-rust-${override:-stable}.toml" |
		python3 -c '
import re
import sys
import tomllib

manifest = tomllib.loads(sys.stdin.read())
rust = manifest["pkg"]["rust"]
version = rust["version"].split()[0]
commit = rust["git_commit_hash"]
date = manifest["date"]
if (not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version)
    or (sys.argv[1] and version != sys.argv[1])
    or not re.fullmatch(r"[0-9a-f]{40}", commit)
    or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", date)):
    sys.exit("Invalid Rust release metadata")
target = manifest["pkg"]["rust-std"]["target"].get("bpfel-unknown-none", {})
if target.get("available") is True:
    print(f"Rust {version} ships rust-std for bpfel-unknown-none", file=sys.stderr)
    sys.exit(0)
print(version, commit, date)
' "$override")
	[[ -n "$metadata" ]] || exit 0
	read -r version commit date <<<"$metadata"
	tag=rust-bpf-sysroot-$version-$cpu
	if release_exists; then
		printf 'Release %s already exists\n' "$tag"
		exit 0
	fi
	refuse_existing_tag
	printf 'Selected Rust %s (%s, manifest date %s)\n' "$version" "$commit" "$date"
	printf 'version=%s\ncommit=%s\ndate=%s\n' "$version" "$commit" "$date" \
		>>"${GITHUB_OUTPUT:?}"
	;;
publish)
	version=${RUST_VERSION:?}
	[[ "$version" =~ $version_pattern ]] || die "Invalid Rust version $version"
	[[ "${RUST_COMMIT:-}" =~ ^[0-9a-f]{40}$ ]] || die "Invalid Rust commit"
	[[ "${RUST_DATE:-}" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || die "Invalid Rust manifest date"
	[[ "${GITHUB_SHA:-}" =~ ^[0-9a-f]{40}$ && "$(git rev-parse HEAD)" == "$GITHUB_SHA" ]] ||
		die "Expected the workflow's main checkout"
	tag=rust-bpf-sysroot-$version-$cpu
	if release_exists; then
		printf 'Release %s already exists\n' "$tag"
		exit 0
	fi
	refuse_existing_tag
	cd "${2:?Expected the assets directory}"
	archive="rust-std-$version-bpfel-unknown-none-$cpu.tar.zst"
	assets=("$archive" rustc-vV.txt build-info.txt llc-version.txt)
	sha256sum "${assets[@]}" | cmp - SHA256SUMS
	tar -xOf "$archive" rustc-vV.txt | cmp - rustc-vV.txt ||
		die "Archive rustc metadata mismatch"
	grep -Fx "release: $version" rustc-vV.txt >/dev/null || die "Rust version mismatch"
	grep -Fx "commit-hash: $RUST_COMMIT" rustc-vV.txt >/dev/null || die "Rust commit mismatch"
	notes=$(printf '%s\n\n%s\n\n%s' \
		'Experimental: an unofficial stand-in for a rustup BPF component; not supported for production use.' \
		"Prebuilt bpfel-unknown-none sysroot for Rust $version ($RUST_COMMIT, distribution manifest dated $RUST_DATE). Use it only with the exact rustc version and commit in rustc-vV.txt." \
		"Download $archive. See build-info.txt for the build settings.")
	gh release create "$tag" --repo "$repo" --target "$GITHUB_SHA" --prerelease --latest=false \
		--title "Rust $version BPF sysroot ($cpu)" --notes "$notes" \
		"${assets[@]}" SHA256SUMS
	;;
*)
	die "Expected 'select' or 'publish'"
	;;
esac
