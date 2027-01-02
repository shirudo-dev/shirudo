# java-agent

The `java-agent` package installs the `java-agent` Java upatch: the one
Java agent a target's JVMs run. It installs the Java shields the target
has loaded, each from its own jar, and takes out those it no longer
has. A JVM gets it at start through `-javaagent` and while it runs
through HotSpot's attach, and in both it reads the index of shields
that shirudo writes next to the jar, `/run/shirudo-java/index`.

## How it is built

The jar holds three parts:

- `com.shirudo.agent.Stub`, its `Premain-Class` and `Agent-Class`. A JVM
  keeps the first copy of a class on its system class path, so the stub
  never changes. It reads the agent jar from disk and runs the
  implementation from it in a class loader of its own, and runs a new
  one when an attach finds the jar replaced: a load of a new
  `java-agent` reaches the JVMs that run the old one. A thread of the
  stub reads the file `apply` next to the jar every second, and runs the
  agent with each new index digest it finds there as an attach with that
  digest would: a JVM takes a new index this way even where it refuses
  an attach, as one started with `-XX:-EnableDynamicAgentLoading` does.
- `hooks.jar`, holding `com.shirudo.agent.hooks.v1.ShirudoHooks` alone,
  which the stub appends to the bootstrap class path once per JVM. Code
  a shield rewrites, `java.base` code among it, calls the shield
  through a slot of `ShirudoHooks`. A slot holds the shield's
  `MethodHandle` while the shield is installed and a fallback after, so
  a shield can be taken out of a running JVM. Changing a slot takes a
  capability the stub claims once: application code can see the class
  but not replace a shield's handle.
- The implementation (`com.shirudo.agent.impl`) and the API shields
  compile against (`com.shirudo.agent.api.v1`). It registers one
  transformer, which hands a class only to the shields that named it,
  and loads each shield in a class loader whose parent is its own:
  a shield sees the API and `java.*`, never the application's classes
  nor another shield's.

The options shirudo hands the agent are `2:shirudo.agent=<digest>`, the
SHA-256 of the index. Each shield installed sets the system property
`shirudo.agent.<name>=<payload>`, and the agent sets
`shirudo.agent=<digest>` once every shield the index names runs or was
skipped for the JVM's Java version, which tells shirudo that the JVM
runs what the target has loaded. A shield
that fails to install leaves the others running and the digest unset,
so the next attach tries it again; at JVM start it stops the JVM only
when its manifest says `Shirudo-Shield-Required: true`. A shield whose
transformer throws later loses its property and the digest the same
way, and the next attach installs it again. The stub sets
`shirudo.watch` to the digest in `apply` it ran with last, whatever
came of it, or to `none` while there was no file.

## A shield

A shield jar's manifest names `Shirudo-Agent-Version: 2` and its
`Shirudo-Shield-Class`, which implements
`com.shirudo.agent.api.v1.Shield`:

```java
public interface Shield {
	void install(Context ctx) throws Exception;
	void uninstall() throws Exception;
}
```

A shield for a flaw that some Java versions have names them, and the
agent skips it on every other JVM:

```
Shirudo-Shield-Affects: ..17.0.14 18..21.0.6 22..25.0.1
```

Each range is `<low>..<high>`, `<low>..` or `..<high>`, both ends
included, and an end is compared with as many numbers of `java.version`
as it has, so `..21.0.6` takes in 21.0.6.1. A skipped shield gets no
property, is no failure, and leaves the digest set. Without the line, or
with a value or a `java.version` the agent cannot read, the shield runs.

`Context.hook()` puts a handle in a `ShirudoHooks` slot and returns the
slot, which the shield's rewritten bytecode loads before it calls:

```
ldc <slot>
invokestatic com/shirudo/agent/hooks/v1/ShirudoHooks.handle(I)Ljava/lang/invoke/MethodHandle;
<arguments>
invokevirtual java/lang/invoke/MethodHandle.invokeExact(<descriptor>)
```

`Context.transform()` has the agent hand the shield a class by its
internal name. On uninstall the agent puts the fallbacks back, drops
the shield's transformers and retransforms the classes it named, so
they run their original bytes again; `uninstall()` undoes what the
shield did outside the `Context`. An `install()` that throws is taken
down the same way, so `uninstall()` must work wherever `install()`
stopped. A retransform cannot add a field or a method, so a shield
changes method bodies only.

`Context.metrics()` reports a counter or a gauge to the `metrics-bridge`
upatch with a `stat()` of `/.shirudo-m/v2/<kind>/<nonce>/<name>/<n>`.
The stub draws the nonce once in each JVM and hands it to every
implementation it starts, so an update of the agent reports under the
same nonce. The agent reports `agent.enroll` as it starts, and that
first report binds the nonce at the bridge.

## Build and test

The build needs a JDK of release 9 or newer, with `javac` and `jar` on
`PATH`; the jar is compiled for release 8:

```sh
upatches/java-agent/build.sh 0.1.0 --keys-dir <keys>
```

`test/run-tests.sh` runs the agent in JVMs on the host, with a test
shield and the JDK's attach in place of shirudo's, and needs a JDK of
release 24 or newer for the Class-File API the test shield uses.
`test/unit/.../ReadersFuzz.java`, which it runs too, gives the agent's
readers of the index, the `Shirudo-Shield-Affects` ranges and the options
inputs drawn from a seed, valid and changed, and checks each against a
reading of its own; t3024 of the host tests runs it where a JDK is found.
