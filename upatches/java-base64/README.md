# java-base64

The `java-base64` package installs the `java-base64` Java upatch: a
shield that guards `java.util.Base64$Decoder.decode0` against the x64
AVX-512 tail-underflow of CVE-2026-114938. A crafted input whose length
leaves a one-to-three byte tail with padding can drive the decoder's
native AVX-512 stub to write past the destination array. The shield
rejects that input shape before `decode0` writes, throwing
`IllegalArgumentException` and logging a diagnostic that omits the input
bytes, so a patched JVM is the durable fix and this is a mitigation in
front of it.

The guard is written with the JDK Class-File API alone, with no
third-party dependency. That API is in Java 24 and later, and the
manifest says so with `Shirudo-Shield-Affects: 24..`: on an older JVM the
agent skips the shield and prints that it did, so such a JVM is not
protected and needs a patched JDK.

The `java-agent` upatch of `upatches/java-agent` runs the shield, and a
target runs no Java shield without it. The instrumented `java.base` code
calls `GuardCheck` through a `ShirudoHooks` slot, which the agent puts on
the bootstrap class path once for every shield. When the target unloads
the shield, the slot holds a no-op and the agent restores `decode0` in
the running JVMs.

The agent reaches the JVMs that a systemd user manager starts after it
is loaded, through the `JAVA_TOOL_OPTIONS` that
`/run/environment.d/shirudo.conf` sets, and the JVMs already running,
which each load and unload has load the agent again (see
`Documentation/upatches/write/java-agents.rst`). Root can start a JVM
without it. It is a mitigation inside the application, not a boundary
against root.

## Build

The build needs a JDK of release 24 or newer (for the Class-File API),
with `javac` and `jar` on `PATH`:

```sh
upatches/java-base64/build.sh 0.1.0 --keys-dir <keys>
```

It writes `java-base64-0.1.0.bee` into the current directory, where a
relative `--keys-dir` is looked up too. A short version keeps the package's
member paths within the 99 bytes a `.bee` archive allows.

## Publish and view in xtop

`make shields` builds and pushes every shield of `upatches/`, including
this one, to the local stack's registry and loads the catalog, so the
Shields view of `tools/xtop` lists `java-base64` as available, its
`FIXES` CVE-2026-114938. Its `TARGET` is the package a scan names for
that advisory, and `—` until an SBOM scan or the kernel's advisories know
it. Appending it
to a tree with `shirudo bpm tree append` moves it to the "in trees" tab.
The tree needs `java-agent` too.

## Check that the guard is in a JVM

`upatches/test/build.sh` builds `upatches/test/badDecoder.jar`, which
decodes an input of the shape the guard refuses and says who refused it.
It exits with 0 when the guard did and with 1 in a JVM without it, where
the JDK's own decoder refuses the input:

```sh
upatches/test/build.sh
java -jar upatches/test/badDecoder.jar
```

A test VM sees the checkout at `/workspace/shirudo`, so the jar built on
the host runs there, in a JVM that a user manager starts after
`java-agent` and the shield are loaded:

```sh
java -jar /workspace/shirudo/upatches/test/badDecoder.jar
```
