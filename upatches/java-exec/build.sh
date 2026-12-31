#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# Build the exec guard shield jar, then the package into the current
# directory:
#   upatches/java-exec/build.sh [--jar-only] <version> [bpm build options...]
#
# Needs a JDK of release 9 or newer (javac and jar on PATH) and the ASM jar
# libs.sha256 pins, in LIBS (target/libs by default): run fetch-libs.sh
# first. The java-agent upatch runs the shield: the jar holds the shield's
# classes and ASM, compiled against the shield API of upatches/java-agent,
# which the agent provides at run time.

set -eu

jar_only=0
if [ "${1:-}" = --jar-only ]; then jar_only=1; shift; fi
if [ "$jar_only" -eq 0 ]; then
	[ $# -ge 1 ] || { echo "usage: $0 [--jar-only] <version> [bpm build options...]" >&2; exit 2; }
	version=$1
	shift
fi
pkg=$(cd "$(dirname "$0")" && pwd)
start=$PWD
libs=${LIBS:-$pkg/target/libs}

cd "$pkg"
while read -r sum file; do
	[ -f "$libs/$file" ] || { echo "build: $libs/$file is missing; run fetch-libs.sh" >&2; exit 1; }
	[ "$(shasum -a 256 "$libs/$file" | cut -d' ' -f1)" = "$sum" ] ||
		{ echo "build: $libs/$file does not match libs.sha256" >&2; exit 1; }
	asm=$libs/$file
done < libs.sha256

rm -rf target/api target/stage
mkdir -p target/api target/stage
javac --release 8 -Xlint:-options -d target/api ../java-agent/src/com/shirudo/agent/api/v1/*.java
# ASM rides in the jar as its own classes: the agent loads each shield in a
# class loader of its own, so it cannot clash with a copy in the application.
(cd target/stage && jar xf "$asm" && rm -r META-INF module-info.class)
javac --release 8 -Xlint:-options -cp "target/api:$asm" -d target/stage src/com/shirudo/execguard/*.java
cat > target/MANIFEST.MF <<'MF'
Manifest-Version: 1.0
Shirudo-Shield-Class: com.shirudo.execguard.ExecGuard
Shirudo-Agent-Version: 2
MF
jar cfm java-exec.jar target/MANIFEST.MF -C target/stage .

[ "$jar_only" -eq 0 ] || exit 0
cd "$start"
exec shirudo bpm build "$pkg" --version "$version" "$@"
