#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# upatches/java-sql-inj/build.sh -- build the shield's jar, then the
# application with Maven and the package into the current directory.
#
#   upatches/java-sql-inj/build.sh [--jar-only] <version> [bpm build options...]
#
# Needs a JDK 11 or newer (javac and jar on PATH), the Byte Buddy jar
# libs.sha256 pins, in LIBS (target/libs by default): run fetch-libs.sh
# first, and upatches/java-agent beside the package, whose shield API and
# ShirudoHooks the shield compiles against and leaves out of its jar.
# --jar-only stops after the jar, and needs no Maven.

set -eu

# The oldest Java the shield runs on: the agent skips it on an older JVM.
release=11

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
bytebuddy=$libs/byte-buddy-1.18.12.jar

rm -rf target/api target/classes target/stage
mkdir -p target/api target/classes target/stage
javac --release 8 -Xlint:-options -d target/api \
	"$agent"/src/com/shirudo/agent/api/v1/*.java \
	"$agent"/hooks/com/shirudo/agent/hooks/v1/ShirudoHooks.java
javac --release "$release" -cp "target/api:$bytebuddy" -d target/classes \
	agent/src/main/java/com/security/rasp/*.java

# Byte Buddy rides in the jar as its own classes: the agent loads each
# shield in a class loader of its own, so it cannot clash with a copy in
# the application.
(cd target/stage && jar xf "$bytebuddy" && rm -r META-INF/MANIFEST.MF META-INF/maven)
cp -r target/classes/com target/stage/
cat > target/MANIFEST.MF <<MF
Manifest-Version: 1.0
Shirudo-Shield-Class: com.security.rasp.SqlInjectionShield
Shirudo-Shield-Affects: $release..
Shirudo-Agent-Version: 2
MF
jar cfm java-sql-inj.jar target/MANIFEST.MF -C target/stage .

[ "$jar_only" -eq 0 ] || exit 0
mvn -q -DskipTests package
cp app/target/shirudo-sqli-app-1.0-SNAPSHOT.jar vulnerable-app.jar
cd "$start"
exec shirudo bpm build "$pkg" --version "$version" "$@"
