# java-xxe

The `java-xxe` package installs the `java-xxe` Java upatch: a shield that
has the XML parsers of the JDK refuse to fetch an external DTD or an
external entity. That fetch is the step of an XML external entity
injection (XXE) where a document names a local file or a URL, as in
`<!ENTITY e SYSTEM "file:///etc/passwd">`, and the parser reads it into
the document. The parser fails with the JDK's own error instead:

```
External Entity: Failed to read external document 'passwd', because
'file' access is not allowed due to restriction set by the
accessExternalDTD property.
```

The shield rewrites no class and has no dependency. It sets the system
property `javax.xml.accessExternalDTD`, from which the JDK's parsers take
the protocols they may fetch over, to the empty list. It is compiled for
release 8, so it runs in every JVM that `java-agent` runs in.

The `java-agent` upatch of `upatches/java-agent` runs the shield, and a
target runs no Java shield without it.
`Documentation/upatches/write/java-agents.rst` says which JVMs the agent
reaches. Root can start a JVM without it. The shield is a mitigation
inside the application, not a boundary against root, and an application
that hardens its parsers does not need it.

## When the property is set already

- To the empty list: the shield leaves it, and counts as installed.
- To another value, on the command line or by the application: the shield
  leaves it and fails to install, because the JVM may still fetch what
  that value allows. The agent prints the line below, and the JVM and its
  other shields run on. Each load of a Java shield, this one or another,
  tries again and counts the JVM as not reached, unless it runs with
  `--no-java-attach`:

  ```
  shirudo agent: not installed: java-xxe: java.lang.IllegalStateException: javax.xml.accessExternalDTD is already set to "file"; the JVM is not guarded
  ```

- In a JAXP configuration file, such as `jaxp.properties`: the shield does
  not read the file, and the JDK prefers the system property to it, so
  the empty list applies.

An application that sets the property after the shield did changes what
its parsers may fetch, and the shield still counts as installed. When the
target unloads the shield, the agent removes the property only while it
holds the shield's value. A value the application set meanwhile stays, an
empty one too, unless it is the very `String` object that the application
read from the property.

## What it refuses and what it does not

- The DOM, SAX and StAX parsers of the JDK refuse an external general
  entity, an external parameter entity and an external DTD subset, over
  every protocol. An entity that the document defines itself parses as
  before.
- A document whose `DOCTYPE` names a DTD that the parser fetches itself,
  by path or by URL, no longer parses. Do not load the shield on a host
  whose applications need that.
- The JDK does not apply the property to what an `EntityResolver` or an
  `XMLResolver` returns. A framework that resolves its DTDs from the
  class path keeps working, and a library whose resolver answers every
  system identifier is not covered. `SAXReader` of dom4j 2.1.1 is one, so
  the shield does not stop CVE-2020-10683.
- Code that sets the property on its factory or parser decides for that
  one.
- A parser that is not the JDK's, such as one from a Xerces jar on the
  class path, is covered only if it reads the property.
- Schemas and stylesheets have other properties, which the shield does
  not set.

The JDK reads the property when it makes a parser, and for some parsers
when it makes the factory. After an attach, a parser made before it still
fetches, and so do the parsers of a StAX factory made before it, and on
Java 25 those of a DOM or SAX factory. Restart a JVM that keeps such
objects. After an unload, objects made under the shield keep refusing in
the same way.

## Build

The build needs a JDK of release 9 or newer, with `javac` and `jar` on
`PATH`, and `upatches/java-agent` beside the package, whose shield API it
compiles against:

```sh
upatches/java-xxe/build.sh 0.1.0 --keys-dir <keys>
```

It writes `java-xxe-0.1.0.bee` into the current directory.

## Test

`test/run-tests.sh` runs the shield, through `java-agent`, in JVMs on the
host, on each JDK that `JDKS` names:

```sh
upatches/java-agent/build.sh --jar-only
upatches/java-xxe/build.sh --jar-only
JDKS="<jdk 8 home> <jdk 25 home>" upatches/java-xxe/test/run-tests.sh
```

It installs the shield at the start of a JVM and by an attach, takes it
out and installs it again, and has DOM, SAX and StAX parsers read files
it wrote through each kind of external entity. It also checks the values
that the command line or the application gave the property. It passes on
Temurin 8, 11, 17, 21 and 25. The package was not run on the test VM.
