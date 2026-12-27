# java-xmldecoder

The `java-xmldecoder` package installs the `java-xmldecoder` Java
upatch: a shield that has `java.beans.XMLDecoder` refuse some of the
operations a document asks it to make. The method calls, constructions
and public-field access that the decoder makes on JDK classes are
refused unless the class is on a short list.
`XMLDecoder` calls the methods and constructors that a document names,
so a document can start a process:
`<void class="java.lang.ProcessBuilder">...<void method="start"/>`.
CVE-2017-3506 and CVE-2017-10271 used it this way; the shield was not
run against either of them on WebLogic.

The shield rewrites six classes of the decoder, in
`com.sun.beans.decoder`, and puts a check where the decoder makes a call
for a document:

| Class | Elements | Where the check is |
|---|---|---|
| `ObjectElementHandler` | `<object>`, `<void>` | before its call of `Expression.getValue` |
| `MethodElementHandler` | `<method>` | before its call of `MethodUtil.invoke` |
| `PropertyElementHandler` | `<property>` | before its four calls of `MethodUtil.invoke` |
| `NewElementHandler` | `<new>` | at the start of `getValueObject` |
| `FieldElementHandler` | `<field>`, a `field` attribute | at the start of `getFieldValue` and `setFieldValue` |
| `DocumentHandler` | all | at the start of `handleException`, which would hand a refusal to the `ExceptionListener` and go on |

`MethodUtil` and `Expression` themselves stay as they are: JMX, Swing,
`XMLEncoder` and applications call them as well. A refusal throws a
`SecurityException` whose message starts with `XMLDecoder guard refused`
out of `readObject` or of `close`, which parses when `readObject` has
not, and prints the class and the member, not the document, on the
standard error.

The `java-agent` upatch of `upatches/java-agent` runs the shield, and a
target runs no Java shield without it. The agent reaches the JVMs that
a systemd user manager starts after it is loaded, through the
`JAVA_TOOL_OPTIONS` of `/run/environment.d/shirudo.conf`, and the JVMs
already running, which each load and unload has load the agent again.
Root can start a JVM without it. It is a mitigation inside the
application, not a boundary against root; see
`Documentation/upatches/write/java-agents.rst`.

## What it refuses and what it does not

- A class is the JDK's when the bootstrap or the platform loader
  defined it (the extension loader on release 8), or its name starts
  with `jdk.`, `sun.`, `com.sun.tools.`, `com.sun.jdi.` or
  `com.sun.source.`. The shield allows these JDK classes and refuses
  every other one:
  - `Object`, `String`, `Boolean`, `Character`, `StringBuilder`,
    `StringBuffer`, a `Number`, an `Enum`;
  - a `Collection` or a `Map` of package `java.util` or
    `java.util.concurrent` that is no `BlockingQueue`;
  - a `Date`, a `Calendar`, a `TimeZone`, `Locale`, `UUID`, `Currency`,
    `BitSet`, `Optional`, `Collections`, `Arrays`, `Objects`;
  - a class of `java.math`, `java.time` or `java.awt.geom`, or
    `java.awt.Color`, `Point`, `Dimension`, `Rectangle`, `Insets`;
  - `File` and `URI`, to construct only, and `XMLDecoder`, to call
    `getOwner` only, as an archive that has an owner does.
- Of `Class` only `newInstance` and `getField` pass, and of `Field`
  only `set` on a field that is not static: that is how `XMLEncoder`
  writes a public field. A field that a `<field>` element or a `field`
  attribute names is the one the decoder resolves: its class and its
  declaring class must pass, and a static field is not written.
- A method that a refused JDK class declares is refused on an
  application class too, and a static field is not written in any class.
  Other than that, an application's own methods, constructors and
  instance fields are not restricted, and a document can still use a
  gadget class among them.
- An `<object>` or `<void>` element has the name of a method and
  arguments, and the decoder picks the method after the check. So every
  public method of that name that takes the arguments has to pass. When
  an application class extends a JDK class off the list and overloads
  one of its methods, an element whose arguments fit both is refused,
  also where the decoder would have picked the application's.
- What an application's method does while a document calls it is not
  checked. A setter can read a platform MBean, make a Swing component or
  evaluate an `Expression` during a decode.
- What an allowed method does with its arguments is not checked: a map
  calls `hashCode` and `equals` of what it is given. A document can
  still take time and memory, and resolving a class by name, which the
  decoder does without a check, can initialize it.
- The class of the object decides, not the type a method returns. A
  document can call `TimeZone.getTimeZone`, but no method of the zone it
  gets, a `sun.util.calendar.ZoneInfo`.
- An archive of AWT or Swing components, fonts, `URL` objects or event
  listeners is refused.
- A decode in progress when the shield is installed is checked from its
  next call on, and one in progress when the shield is taken out goes on
  without checks. A call refused at the moment the shield goes out does
  not run, but its exception can reach the decoder's `ExceptionListener`
  instead of ending the decode.

## Which JVMs it runs in

The shield is built for release 8, the oldest the agent runs in, so its
manifest names no `Shirudo-Shield-Affects`. A JVM of release 24 or newer
rewrites the decoder with its own Class-File API, which reads the class
files of its release whatever release came after the shield's build, and
an older JVM with ASM. When the decoder of a JVM lacks one of the places
in the table above or makes more of these calls, which a later JDK may
bring, the shield fails to install and `java-agent` prints what it found.

A JVM without `java.beans.XMLDecoder`, as one whose runtime leaves the
module `java.desktop` out, has no decoder to guard: the shield prints
`XMLDecoder guard not needed`, changes no class and counts as installed.

An empty program started about 45 to 65 ms later with the shield than
with `java-agent` alone on release 11, 17, 21 and 25, and about 80 ms
later on release 8. These are medians of 21 starts each, taken in turn on
a host with other work, where the middle half lay within 20 ms.

## Build

The build needs a JDK of release 24 or newer on `PATH`,
`upatches/java-agent` beside the package, whose shield API the shield
compiles against and leaves out of its jar, and the ASM jar that
`libs.sha256` pins. `fetch-libs.sh` takes it from Maven Central, or from
Google's mirror of it when Central refuses, and refuses a file whose
SHA-256 differs:

```sh
upatches/java-xmldecoder/fetch-libs.sh
upatches/java-xmldecoder/build.sh --jar-only
upatches/java-xmldecoder/build.sh 0.1.0 --keys-dir <keys>
```

The second command writes `java-xmldecoder.jar`, 148 KB with ASM inside
it. The third also writes the package, `java-xmldecoder-0.1.0.bee`, into
the current directory. The jar holds Java 8 bytecode, and release 24
bytecode for the rewrite with the Class-File API, which only a JVM of
release 24 or newer loads. Another version of ASM takes its digest and
file name in `libs.sha256` and its file name in `build.sh`.

## Test

`test/run-tests.sh` runs the shield, through `java-agent`, in JVMs on the
host, on each JDK that `JDKS` names:

```sh
upatches/java-agent/build.sh --jar-only
JDKS="/usr/lib/jvm/java-8 /usr/lib/jvm/java-25" upatches/java-xmldecoder/test/run-tests.sh
```

Twelve documents attack, one or more for each place where the shield
puts a check and one through a SAX parser of the application. They make
a file, read or write a value of the test's own classes, or read
`System.out`. They take effect without the shield and are refused with
it, and what `XMLEncoder` writes for a list, two kinds of map, an array
and a bean, with an owner and without, decodes in both. An application's
setter reads a platform MBean and evaluates an `Expression` during a
decode, and a class is constructed although one of its methods names a
class that is missing.
The shield installs at the start of a JVM, which verifies the rewritten
classes, and by an attach. It goes out and comes back, also in the
middle of a decode and while eight threads decode, and stays when
another agent retransforms the same classes. A shield that looks for one
call too many fails to install, and the decoder works as before.
