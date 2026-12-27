#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# upatches/java-xmldecoder/build.sh -- build the shield's jar, then the
# package into the current directory.
#
#   upatches/java-xmldecoder/build.sh [--jar-only] <version> [bpm build options...]
#
# Needs a JDK 24 or newer (javac and jar on PATH), the ASM jar libs.sha256
# pins, in LIBS (target/libs by default): run fetch-libs.sh first, and
# upatches/java-agent beside the package, whose shield API the shield
# compiles against and leaves out of its jar. The jar runs on a JVM of
# release 8 or newer: the rewrite with the Class-File API, under src24, is
# compiled for release 24, and an older JVM takes the one with ASM.
# --jar-only stops after the jar.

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
agent=$pkg/../java-agent

cd "$pkg"
while read -r sum file; do
	[ -f "$libs/$file" ] || { echo "build: $libs/$file is missing; run fetch-libs.sh" >&2; exit 1; }
	[ "$(shasum -a 256 "$libs/$file" | cut -d' ' -f1)" = "$sum" ] ||
		{ echo "build: $libs/$file does not match libs.sha256" >&2; exit 1; }
done < libs.sha256
asm=$libs/asm-9.11.1.jar

rm -rf target/api target/classes target/stage
mkdir -p target/api target/classes target/stage
javac --release 8 -Xlint:-options -d target/api "$agent"/src/com/shirudo/agent/api/v1/*.java
javac --release 8 -Xlint:-options -cp "target/api:$asm" -d target/classes src/com/shirudo/xmldecoderguard/*.java
javac --release 24 -cp target/classes -d target/classes src24/com/shirudo/xmldecoderguard/*.java

# ASM is in the jar as its own classes: the agent loads each shield in a
# separate class loader, so it cannot clash with a copy in the application.
(cd target/stage && jar xf "$asm" org)
cp -r target/classes/com target/stage/
cat > target/MANIFEST.MF <<MF
Manifest-Version: 1.0
Shirudo-Shield-Class: com.shirudo.xmldecoderguard.XmlDecoderGuard
Shirudo-Agent-Version: 2
MF
jar cfm java-xmldecoder.jar target/MANIFEST.MF -C target/stage .

[ "$jar_only" -eq 0 ] || exit 0
cd "$start"
exec shirudo bpm build "$pkg" --version "$version" "$@"
