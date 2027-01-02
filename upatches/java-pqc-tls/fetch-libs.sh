#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# upatches/java-pqc-tls/fetch-libs.sh -- fetch the libraries the agent
# carries from Maven Central, or from Google's mirror of it when Central
# refuses, and refuse any file whose SHA-256 is not the one libs.sha256
# pins.
#
#   upatches/java-pqc-tls/fetch-libs.sh [<dir>]
#
# The default directory is target/libs next to this script. build.sh reads
# the jars from there and checks the same digests again.

set -eu

pkg=$(cd "$(dirname "$0")" && pwd)
dir=${1:-$pkg/target/libs}

# Maven Central answers 429 for minutes to an address that asked for too
# much, and a CI runner shares its address with other jobs. The digest
# decides whether a file is taken, whichever source it came from.
fetch() {
	for base in https://repo1.maven.org/maven2 \
		https://maven-central.storage-download.googleapis.com/maven2; do
		curl -sSf --connect-timeout 30 --retry 2 --retry-max-time 30 \
			-o "$dir/$file" "$base/$1" && return 0
	done
	rm -f "$dir/$file"
	echo "fetch-libs: cannot fetch $file" >&2
	return 1
}

mkdir -p "$dir"
while read -r sum file; do
	case $file in
	asm-*.jar)
		ver=${file#asm-}; ver=${ver%.jar}
		path=org/ow2/asm/asm/$ver/$file ;;
	*-jdk18on-*.jar)
		name=${file%%-jdk18on-*}
		ver=${file#*-jdk18on-}; ver=${ver%.jar}
		path=org/bouncycastle/$name-jdk18on/$ver/$file ;;
	*) echo "fetch-libs: no source for $file" >&2; exit 1 ;;
	esac
	[ -f "$dir/$file" ] || fetch "$path" || exit 1
	got=$(shasum -a 256 "$dir/$file" | cut -d' ' -f1)
	if [ "$got" != "$sum" ]; then
		rm -f "$dir/$file"
		echo "fetch-libs: $file has SHA-256 $got, expected $sum" >&2
		exit 1
	fi
	echo "ok $file"
done < "$pkg/libs.sha256"
