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

The jar must name a ``Premain-Class`` in its manifest and say
``Shirudo-Agent-Version: 1`` there, and with its signature fit the
16 MiB a ``.upatch`` may have; ``build`` refuses one that does not. A
jar that also names an ``Agent-Class`` in the main section of its
manifest is loaded into the JVMs that already run when the upatch loads
(see :ref:`java-agents-running`); one without it reaches only the JVMs
that start later.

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
   ``-javaagent:/run/shirudo-java/<name>.jar=1:shirudo.agent.<name>=<payload>``
   for each loaded Java upatch, in name order, appended to the
   ``JAVA_TOOL_OPTIONS`` that ``environment.d`` files sorting before it
   set. ``<payload>`` is the upatch's payload digest in hex;
#. asks each JVM that already runs to load the agent, when the jar
   names an ``Agent-Class`` (see :ref:`java-agents-running`), unless
   ``upatch load`` was given ``--no-java-attach``.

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

.. _java-agents-property:

The agent's property
--------------------

shirudo hands the agent one string as its options, the argument of its
``premain``:

.. code-block:: text

   1:shirudo.agent.<name>=<payload>

``1`` is the agent version, the version of what shirudo and an agent
expect of each other, and the rest the system property the agent sets
once it is installed, with the upatch's payload digest as its value. The
property says, in the JVM itself, that the agent runs there and from
which upatch: ``jcmd <pid> VM.system_properties`` shows it.

The class ``com.shirudo.agent.v1.Runner`` of
:src:`upatches/java-agent` checks the version, runs what the agent
installs and sets the property. Compile its source into the agent's jar
with the agent, as :src:`upatches/java-base64/build.sh` does, and call
it from the agent's entry points:

.. code-block:: java

   public static void premain(String options, Instrumentation inst) throws Exception {
       Runner.premain("my-agent", options, rest -> install(inst));
   }

   public static void agentmain(String options, Instrumentation inst) throws Exception {
       Runner.agentmain(options, rest -> install(inst));
   }

- Options of another version install nothing. ``Runner.premain()``
  prints why under the agent's name and returns, so that the JVM starts:
  an exception from ``premain`` ends the JVM. ``Runner.agentmain()``
  throws, and the JVM answers that the agent failed.
- The property is set after the install returned, not before. An
  install that throws sets none. ``Runner.premain()`` prints
  ``<name>: not installed: <exception>`` and returns, so that the JVM
  starts without the agent; ``Runner.agentmain()`` passes the exception
  on to the JVM's answer. Let the exception leave the install: an
  install that catches it and returns has the property set in a JVM
  without the agent.
- With no options, as from a ``-javaagent`` written by hand, the agent
  installs and no property is set.

The jars of a JVM's agents share one class path, and the JVM takes the
class from the first of them it loads, for every agent. Its package
carries the version for that reason. Compile it for release 8 in a
``javac`` step of its own, whatever release the agent needs:

.. code-block:: sh

   javac --release 8 -Xlint:-options -d classes ../java-agent/src/com/shirudo/agent/v1/*.java
   javac --release 24 -cp classes -d classes src/com/example/*.java

A copy compiled for a later release, in the first jar, ends every older
JVM that starts with another agent after it, with an
``UnsupportedClassVersionError``.

The property's value ends at the first ``,``. ``Runner`` hands the
install what follows it, as it is, and ``null`` where there is no ``,``
or no text after it:

.. code-block:: text

   1:shirudo.agent.<name>=<payload>[,<rest>]

shirudo writes nothing after the payload, so ``rest`` is ``null`` in
every JVM, and a upatch has no options of its own. The place is kept for
them: a JVM takes ``Runner`` from the first jar that has it, so the
class cannot get another method once agents ship it.

The jar's manifest names the agent version too, in its main section:

.. code-block:: text

   Shirudo-Agent-Version: 1

Version 1 is what this page describes: the agent's class is the jar's
``Premain-Class``, it takes these options and sets the property. The
number is decimal, from 1 up, on one line. ``shirudo build`` signs only
version 1 and refuses a jar that names another or none, so that a later
form of an agent's jar can be told from this one. A target refuses to
load, verify or restore a Java upatch whose jar names another version
than the one it takes, as ``parser_rejected``, and takes a jar signed
before there was a version, which names none, as version 1.

.. _java-agents-running:

JVMs already running
--------------------

A ``-javaagent`` option is read when a JVM starts. For the JVMs that run
when a Java upatch loads, ``load`` uses the attach mechanism of the
HotSpot JVM, the one ``jcmd`` and ``jstack`` use: the JVM opens a
socket, its attach listener, and loads the agent a client names there.
It then runs the ``agentmain`` method of the jar's ``Agent-Class``
instead of the ``premain`` of its ``Premain-Class``. ``load`` does this
in its own process, after the upatch is archived and measured, and
runs no other program for it. A package install or a tree add that
finds the payload already loaded, as one retried after a stop, asks the
JVMs again: those that have the agent are left alone, and one the first
attempt did not get to takes it.

A JVM is a process that maps a file named ``libjvm.so`` executable, as
it is for ``java-watch``. For each one ``load``:

#. checks that ``/run/shirudo-java/<name>.jar`` names the installed jar
   where the JVM runs. A JVM in a container that does not mount that
   directory cannot open the jar and is left alone;
#. creates ``.attach_pid<pid>`` in the JVM's ``/tmp``, owned by the
   JVM's user, and sends the JVM ``SIGQUIT``, on which HotSpot looks for
   that file and opens ``.java_pid<pid>``, its listener. A JVM whose
   listener is open already gets no signal. ``<pid>`` is the process ID
   in the JVM's own PID namespace;
#. waits up to five seconds for the listener and connects to it with the
   effective user and group of the JVM, the only client a Java 8 JVM
   takes;
#. asks it for the JVM's system properties and looks for the agent's,
   ``shirudo.agent.<name>`` (:ref:`java-agents-property`). A JVM that
   has it with this upatch's payload runs the agent and is left alone.
   One that has it with another payload runs the agent of an earlier
   load under the name and is left alone as well, with a warning;
#. connects again and asks every other JVM to load the jar, with the
   property as the agent's options;
#. reads the JVM's answer, which comes once ``agentmain`` returned, for
   up to 30 seconds, and removes the file it created.

``load`` sends ``SIGQUIT`` only to a process that has a handler for it:
the signal ends any other process, a JVM started with ``-Xrs`` among
them. A current JVM started with ``-Xrs`` opens its listener when it
starts and is asked there; an older one is not reached. It names the
process by a descriptor, not by its ID, so the signal cannot reach a
process that took the ID over.

``load`` prints one line for each JVM it loaded the agent into and one
for each it did not reach, and the three counts. The report has them as
``java_attach`` (:ref:`upatch-report`). A JVM that is not reached does
not fail the load: the upatch is loaded and measured, and that JVM runs
without the agent until it restarts with the options. These JVMs are not
reached:

- one that does not see the jar, as in most containers;
- one started with ``-XX:+DisableAttachMechanism``, which prints its
  threads on ``SIGQUIT`` and opens no listener, and one started with
  ``-Xrs`` that opened no listener at its start, which gets no signal;
- one that refuses the load. Java 21 and later print a warning when an
  agent is loaded this way, and a JVM started with
  ``-XX:-EnableDynamicAgentLoading`` refuses it;
- one whose ``agentmain`` throws or is missing;
- one that has the property with another payload: ``JVM <pid> runs an
  earlier agent of this name until it restarts``.

A JVM that has the agent and opens no listener, as one started with it
and with ``-XX:+DisableAttachMechanism``, cannot be asked for its
properties and is counted as not reached.

An agent stays in a JVM that took it until that JVM exits, past an
unload. To bring an agent to one service after another instead of to
every running JVM at once, load the upatch with ``--no-java-attach``:

.. code-block:: console

   target# shirudo upatch load --no-java-attach agent.upatch

``load`` then asks no JVM, prints that the running ones keep running
without the agent, and its report has no ``java_attach``. Each service
takes the agent when it restarts. The option is the operator's, where
leaving out the ``Agent-Class`` is the author's, and only ``upatch
load`` has it: a ``bpm install``, a ``bpm upgrade`` and a tree sync ask
the running JVMs.

Nothing of this is measured: what a JVM answers is no state of the
target's, and the JVM's user writes it. ``load`` treats the answer as
untrusted input, reads at most 4096 bytes of it, 256 KiB of the
properties, and prints its text only cut and sanitized. The JVM's user
can set the property without the agent, which keeps the agent out of
that user's own JVM, as its options do. Boot restore attaches to
nothing, as it runs before any JVM starts.

An agent stays in a JVM until the JVM restarts, also past an unload: a
JVM never gives up a class it loaded, and nothing asks an agent to undo
what it installed. A load of the same payload therefore counts a JVM
that still has the agent as having it. A load of another payload under
the name, as a new release of the agent is, does not ask such a JVM:
its ``agentmain`` would be the one of the class the JVM already loaded,
whatever the new jar holds. That JVM runs the earlier agent until it
restarts, and ``load`` says so.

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
  takes the agent only through its attach listener, when the jar names
  an ``Agent-Class`` and the JVM is one ``load`` reaches
  (:ref:`java-agents-running`); any other keeps the agents it started
  with until it restarts.
- A user manager reads ``environment.d`` when it starts. One started
  before a load does not name the agent in the JVMs it starts, and one
  started before an unload still names it. A JVM does not start when a
  ``-javaagent`` jar is missing, so an unload leaves a placeholder jar
  with an empty ``premain`` in place until the next boot.
- An ``environment.d`` file that sorts after ``shirudo.conf`` and sets
  ``JAVA_TOOL_OPTIONS`` without ``${JAVA_TOOL_OPTIONS}`` in its value
  drops the agents.
- Root, or the user who starts the JVM, can set ``JAVA_TOOL_OPTIONS`` or
  edit the file, and so start a JVM without the agent, and can start it
  with ``-XX:+DisableAttachMechanism`` so that a later load does not
  reach it either.
- A Java 8 JVM reads at most 1024 bytes and 64 options from
  ``JAVA_TOOL_OPTIONS`` and drops options past that without an error
  (JDK-8288483). Each agent adds its ``-javaagent`` option, 116 bytes
  and twice its name, to what other ``environment.d`` files set: seven
  agents with names of ten bytes fill the 1024. Keep the agents few and
  their names short where Java 8 runs.

The ``java-watch`` package of :src:`upatches/java-watch` lists the
JVMs that run on a node and, for each, the jars of ``/run/shirudo-java``
it opened, so that the JVMs these options did not reach show up in the
map export (see :doc:`/upatches/learn/examples`).
:doc:`/upatches/learn/java-upatches` follows an agent from its jar into
the JVMs and says how the two fit together.

An agent does what Java code in the JVM can do: it is a mitigation
inside the application, not a boundary the kernel enforces. A BPF upatch
is the tool for a policy that root must not be able to step around.

A Java agent cannot report to a BPF upatch: the BPF LSM refuses
``BPF_OBJ_GET`` and ``BPF_PROG_TEST_RUN`` to every task but shirudo, so
an agent's telemetry goes through the JVM's own logging.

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
