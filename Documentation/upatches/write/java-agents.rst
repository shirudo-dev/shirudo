..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Explanation
:audience: upatch authors, operators, security reviewers

Java agent upatches
===================

A Java agent upatch ships a ``java.lang.instrument`` agent, a ``.jar``
with a ``Premain-Class`` in its manifest, the way a BPF upatch ships a
program: signed by the operator, loaded and unloaded by signed
artifacts, measured into the register and restored at boot. What it
patches is the JVMs that load the agent, not the kernel.

Write the agent
---------------

A JVM on a target reads ``-javaagent:/run/shirudo-java/<name>.jar`` from
``JAVA_TOOL_OPTIONS`` as it starts. It loads the class that the jar's
``Premain-Class`` names and calls its ``premain(String,
Instrumentation)`` before the application runs. shirudo passes no
options, so the ``String`` is ``null``.

The JVM does not start when ``premain`` throws, when the jar is missing,
or when the agent's class does not load, for instance because it was
compiled for a newer Java release than the JVM's. OpenJDK 21.0.13 exits
with status 134 on the exception and on a class of release 24, and with
status 1 on a missing jar. The options reach every JVM that a user
manager starts, so compile the agent for the oldest release among them.
``java-pqc-tls`` compiles its agent for release 8 and loads its code for
release 24 only on a JVM that has that release. An agent that cannot
apply its fix can throw to keep the JVM from running without it, as
``java-pqc-tls`` does when its mode is unknown or the rewrite of
``SSLContext`` fails.

The packages' manifests use these attributes:

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Attribute
     - Use
   * - ``Premain-Class``
     - The class with ``premain``. ``shirudo build`` and ``bpm build``
       refuse a jar whose main manifest section has none.
   * - ``Can-Retransform-Classes: true``
     - Lets the agent call ``retransformClasses()``. Without it,
       ``isRetransformClassesSupported()`` returns ``false`` and
       ``retransformClasses()`` throws ``UnsupportedOperationException``.
   * - ``Agent-Class``
     - The class with ``agentmain(String, Instrumentation)``, which a JVM
       calls when the agent is attached to it while it runs. shirudo
       never attaches an agent. ``java-base64`` and ``java-pqc-tls`` name
       one so that the same jar can be attached by hand to a JVM that the
       options do not reach.
   * - ``Main-Class``
     - In ``java-base64`` only, for ``java -jar java-base64.jar <pid>``,
       which attaches the agent to the JVM of that process.

shirudo reads no other attribute.

A transformer that ``addTransformer(transformer, true)`` registers sees
each class the JVM loads afterwards, and a class already loaded when
``retransformClasses()`` names it. Both agents rewrite a class of
``java.base`` that way. ``java-base64`` adds a transformer for
``java.util.Base64$Decoder``, retransforms the class, checks that the
transformer ran and removes it. ``java-pqc-tls`` leaves its transformer
for ``SSLContext`` registered, because another agent that retransforms
the class starts from its original bytes and would undo the rewrite.

The JVM puts the agent's jar on the system class path. Rewritten
``java.base`` code that calls a class of the agent finds it only through
the bootstrap class loader, which does not search that path. Both agents
carry such classes in a jar nested in the agent's jar, copy it to a
temporary file when ``premain`` runs and pass it to
``appendToBootstrapClassLoaderSearch()``. The nested jar holds those
classes alone, so the rest of the agent stays off the bootstrap class
path.

The target installs the agent's jar and no other file, so the jar
carries every class the agent runs apart from the JDK's.
``java-pqc-tls`` nests BouncyCastle and ASM as jars and reads them
through a private ``URLClassLoader`` whose parent is the platform class
loader, so that they do not clash with a copy of either in the
application. Only the classes of ``PqcTlsAgent.java`` are on the system
class path. :src:`upatches/java-base64/build.sh` and
:src:`upatches/java-pqc-tls/build.sh` build the jars and write their
manifests.

Build and ship
--------------

``shirudo build agent.jar`` signs the jar into ``agent.upatch``, and
``shirudo build --unload agent`` signs its directive (see
:doc:`/reference/cli/build`). In a package, a Beefile upatch with
``type = "java"`` and a ``.jar`` source does the same (see
:doc:`/reference/formats/beefile`), and its ``[upatches.tree]`` entry
publishes it through a tree as it does a BPF upatch. The container
carries no loader: its signed data holds the name, the payload type and
the jar (:doc:`/reference/formats/upatch-format`).

The jar must name a ``Premain-Class`` in its manifest, and with its
signature fit the 16 MiB a ``.upatch`` may have; ``build`` refuses one
that does not.

On the target
-------------

``shirudo upatch load agent.upatch``, a ``bpm install`` of the
package, or a ``bpm tree sync`` that takes its ``add``:

#. checks the signature over the signed data against the certificates
   of the authenticated runtime that the ``.bpf`` keyring holds, as the
   kernel does for a BPF loader, and the signed name, payload type and
   payload digest;
#. writes the jar, sealed, to ``/run/shirudo-java/agent.jar``, mode
   ``0644``, archives the upatch and measures a ``java_load`` event;
#. writes ``/run/environment.d/shirudo.conf`` with one
   ``-javaagent:/run/shirudo-java/<name>.jar`` for each loaded Java
   upatch, in name order, appended to the ``JAVA_TOOL_OPTIONS`` that
   ``environment.d`` files sorting before it set.

``shirudo upatch unload agent.unload.upatch``, or a tree ``delete``,
measures a ``java_unload`` event, replaces the jar with a placeholder
jar whose ``premain`` is empty, removes the archive, and rewrites the
options without the agent. At boot ``init`` verifies each archived Java
upatch the eventlog records as loaded and writes its jar and the
options, which ``/run`` carries to the root file system. A later run of
``init`` in the same boot leaves a jar that is the archived one in
place, and refuses one that is missing or another as tampered, as it
refuses a BPF upatch without its pins. ``upatch list`` and ``status``
show a Java upatch loaded while its installed jar is the archived one;
``status`` reports one whose jar is missing or another under
``UpatchesMeasured``, and a jar no archive backs, which a load stopped
before its archive leaves until the next upatch command replaces it.

A BPF and a Java upatch share one name space: a load is refused as
``already_loaded`` when a upatch of either kind is loaded under its name.

What reaches a JVM
------------------

The seal keeps the jar as signed: no task without runtime authority can
write, rename or remove it. The options file is not sealed, and what
reads it is outside shirudo:

- systemd's user managers read ``environment.d`` and pass the options
  to the JVMs they start. A system service, a container or a login that
  no user manager starts does not see them; such a JVM needs the same
  ``-javaagent`` in its own unit or command line.
- A JVM reads ``JAVA_TOOL_OPTIONS`` when it starts. One already running
  keeps the agents it started with until it restarts.
- A user manager reads ``environment.d`` when it starts. One started
  before a load does not name the agent in the JVMs it starts, and one
  started before an unload still names it. A JVM does not start when a
  ``-javaagent`` jar is missing, so an unload leaves a placeholder jar
  with an empty ``premain`` in place until the next boot.
- An ``environment.d`` file that sorts after ``shirudo.conf`` and sets
  ``JAVA_TOOL_OPTIONS`` without ``${JAVA_TOOL_OPTIONS}`` in its value
  drops the agents.
- Root, or the user who starts the JVM, can set ``JAVA_TOOL_OPTIONS`` or
  edit the file, and so start a JVM without the agent.
- A Java 8 JVM reads at most 1024 bytes and 64 options from
  ``JAVA_TOOL_OPTIONS`` and drops options past that without an error
  (JDK-8288483). Each agent adds ``-javaagent:/run/shirudo-java/<name>.jar``
  to what other ``environment.d`` files set, so keep the agents few and
  their names short where Java 8 runs.

The ``java-watch`` package of :src:`upatches/java-watch` lists the
JVMs that run on a node and, for each, the jars of ``/run/shirudo-java``
it opened, so that the JVMs these options did not reach show up in the
map export (see :doc:`/upatches/learn/examples`).

An agent does what Java code in the JVM can do: it is a mitigation
inside the application, not a boundary the kernel enforces. A BPF upatch
is the tool for a policy that root must not be able to step around.

Java shield metrics
-------------------

The ``java-pqc-tls`` agent reports through the ``metrics-bridge`` upatch
after enrollment. The target gives each eligible JVM a random nonce and
registers it against that process. The local attach tool passes the
nonce to ``agentmain`` through the JDK Attach API, including when
``premain`` already installed the shield.

Enable ``shirudo-java-shield-enroll.timer`` on targets with Python and a
JDK to reconcile the JVMs in ``java-watch``. A container must see the
installed sealed agent JAR and permit attach. The JVM can run before
the next enrollment pass. If a shield must apply before application
startup, arrange for it to load with ``-javaagent``.

On a path lookup of ``/.shirudo-m/v2/<kind>/<nonce>/<name>/<n>``, the
bridge checks the process registration, then reads the caller's
cgroup for map export. The nonce identifies the registered process.
Its code can report events of its own, so the resulting metrics are
application telemetry.

Related
-------

- :doc:`/start/guides/post-quantum-java` to hold the JVMs of a target to
  post-quantum TLS with ``java-pqc-tls``
- :doc:`/upatches/learn/examples` for the ``java-pqc-tls`` and
  ``java-watch`` packages
- :doc:`/reference/cli/upatch-load` for the phases and failure
  categories of a Java upatch's load
- :doc:`/upatches/test/debugging` for a JVM that starts without the
  agent
- :ref:`T15 <tm-t15>` and :ref:`R24 <tm-r24>` in
  :doc:`/security/threat-model` for what checks a Java upatch and the
  JVMs it does not reach
