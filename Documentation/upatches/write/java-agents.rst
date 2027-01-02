..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Explanation
:audience: upatch authors, operators, security reviewers

Java upatches
=============

A Java upatch ships a ``.jar`` the way a BPF upatch ships a program:
signed by the operator, loaded and unloaded by signed artifacts,
measured into the register and restored at boot. What it patches is the
JVMs of the target, not the kernel. One Java upatch, ``java-agent`` of
:src:`upatches/java-agent`, is the ``java.lang.instrument`` agent each
JVM runs. Every other Java upatch is a shield: a module that the agent
installs in the JVM, and takes out again when the upatch unloads.

Write a shield
--------------

A shield's jar names its class in the main section of its manifest:

.. code-block:: text

   Shirudo-Agent-Version: 2
   Shirudo-Shield-Class: com.example.MyShield

The class implements ``com.shirudo.agent.api.v1.Shield`` and has a
public constructor that takes no arguments. Compile it against the API
of :src:`upatches/java-agent`, ``src/com/shirudo/agent/api/v1``, and
leave the API out of the jar: the agent supplies it.

.. code-block:: java

   public interface Shield {
       void install(Context ctx) throws Exception;
       void uninstall() throws Exception;
   }

The agent loads the jar into memory, makes one instance in a class
loader of the shield's own and calls ``install()`` once. That loader's
parent is the agent's, so the shield sees the API and ``java.*``, never
the application's classes nor another shield's. It carries every other
class it needs in its jar.

``Context`` gives the shield what it installs with:

.. list-table::
   :header-rows: 1
   :widths: 34 66

   * - Method
     - What it does
   * - ``name()``
     - The shield's upatch name.
   * - ``attached()``
     - Whether the JVM ran before the agent got to it, through an
       attach, rather than from its start.
   * - ``hook(key, impl, fallback)``
     - Puts ``impl`` in a slot of ``ShirudoHooks`` until the shield is
       taken out, and ``fallback`` after, and returns the slot. Both
       handles have the type rewritten code calls ``invokeExact()``
       with. The agent prefixes ``key`` with the shield's name, and a key
       keeps its slot across installs, so code rewritten by an earlier
       install calls the new one.
   * - ``transform(className, transformer)``
     - Hands ``transformer`` the class of that internal name, as
       ``java/util/Base64$Decoder``, when it loads or is retransformed,
       and no other class.
   * - ``retransform(classes...)``
     - Retransforms classes already loaded, through every shield that
       names them. Throws once a transformer of the shield has thrown,
       on these classes or before.
   * - ``instrumentation()``
     - The JVM's ``Instrumentation``, for what the other methods do not
       cover, such as a module to open.
   * - ``metrics()``
     - The reporter of the shield's counters and gauges, which sends them
       to the ``metrics-bridge`` upatch under the agent's nonce for the
       JVM, see `What reaches a JVM`_.

Code a shield rewrites, ``java.base`` code among it, calls the shield
through its slot, because the bootstrap class loader that defines
``java.base`` sees no class of the shield:

.. code-block:: text

   ldc <slot>
   invokestatic com/shirudo/agent/hooks/v1/ShirudoHooks.handle(I)Ljava/lang/invoke/MethodHandle;
   <arguments>
   invokevirtual java/lang/invoke/MethodHandle.invokeExact(<descriptor>)

``ShirudoHooks`` is on the bootstrap class path in every JVM the agent
runs in. Only the agent can change a slot: it holds a capability the
class hands out once, so application code that sees the class cannot
replace a shield's handle.

When the shield is taken out, the agent puts the fallbacks back in its
slots, calls ``uninstall()``, drops its transformers and retransforms
the classes they named, which then run their original bytes again.
``uninstall()`` undoes what the shield did outside the ``Context``: a
provider it registered, a thread it started, a transformer it added to
the ``Instrumentation`` itself. A retransform cannot add a field or a
method, so a shield changes method bodies only.

A shield that throws from ``install()`` is taken down the same way, and
the others stay installed. Its ``uninstall()`` runs then too, so it must
undo what ``install()`` did before it threw, wherever that was. At the
start of a JVM the agent prints ``shirudo agent: not installed: <name>:
<exception>`` and the JVM starts without the shield, unless its manifest
also says:

.. code-block:: text

   Shirudo-Shield-Required: true

Then the JVM does not start, for a shield without which the application
must not run. The value is ``true`` or ``false``, in lowercase, and
``shirudo build`` refuses any other. On an attach the failure is the
JVM's answer, and the load counts the JVM as not reached.

A transformer that throws leaves its class as the shields before it made
it, and the agent prints ``shirudo agent: <name> failed to transform
<class>: <exception>``. The shield then counts as failed. An
``install()`` during which its transformer threw fails even when it
returns, and every later ``retransform()`` of the shield throws. For a
shield installed already, as when its class loads later or another
shield retransforms it, the agent clears ``shirudo.agent`` and
``shirudo.agent.<name>``, and the next attach takes the shield out and
installs it again.

The agent and ``ShirudoHooks`` are compiled for release 8, so they run
in every JVM. A shield runs in every JVM the agent runs in too, unless
its manifest names the Java versions it guards (see
:ref:`java-agents-affects`): compile it for the oldest release among
those.

:src:`upatches/java-agent/test` has a shield that rewrites a method
through a hook, and a test that installs and takes it out in running
JVMs, by an attach and through ``apply``. The test also checks that the
shield's change stays when another agent retransforms the class.

.. _java-agents-affects:

Java versions a shield guards
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

A shield for a flaw that some Java versions have names those versions
in its manifest, so that the agent leaves every other JVM alone:

.. code-block:: text

   Shirudo-Shield-Affects: ..17.0.14 18..21.0.6 22..25.0.1

The value is one or more ranges separated by spaces. A range is
``<low>..<high>``, ``<low>..`` or ``..<high>``, with both ends included.
An end is one to four decimal numbers joined by dots, each of at most
nine digits and without a leading zero, the first 8 or more. A JVM is
in a range when its version, compared number by number on as many
numbers as an end has, is neither below the low end nor above the high
end, so ``..21.0.6`` takes in 21.0.6 and 21.0.6.1, and ``18..21`` every
version of 18 through 21. The agent reads the version from the
``java.version`` property, and that of Java 8, ``1.8.0_441``, as
``8.0.441``.

The agent reads the line before it loads the shield's class. On a JVM
outside every range it skips the shield and prints ``shirudo agent:
skipped: <name>: Java <version> is outside its Shirudo-Shield-Affects
<value>``. A skipped shield is no failure, ``Shirudo-Shield-Required``
included. The agent sets no ``shirudo.agent.<name>`` for it and sets
``shirudo.agent`` all the same, so the JVM counts as having the index.
It reads the line again each time it applies an index, and a JVM keeps
its version for its life.

The line says which versions have the flaw, not which ones the shield
can run on. A shield that cannot run on a version it names fails there,
as it would without the line, and that JVM does not set
``shirudo.agent``. Without the line the shield runs on every JVM, and the
agent also installs it when it cannot read the value or the JVM's
version. ``shirudo build`` refuses a value of another form.

The ranges are of upstream version numbers. A vendor build that carries
the fix before the version an upstream release gave it is still in the
range and gets the shield. A condition other than the version, such as
a CPU feature or a JVM option the flaw needs, the shield checks in
``install()``; a JVM where it returns without a change still counts the
shield as installed.

Build and ship
--------------

``shirudo build shield.jar`` signs the jar into ``shield.upatch``, and
``shirudo build --unload shield`` signs its directive (see
:doc:`/reference/cli/build`). In a package, a Beefile upatch with
``type = "java"`` and a ``.jar`` source does the same (see
:doc:`/reference/formats/beefile`), and its ``[upatches.tree]`` entry
publishes it through a tree as it does a BPF upatch. The container
carries no loader: its signed data holds the name, the payload type and
the jar (:doc:`/reference/formats/upatch-format`).

The jar must say ``Shirudo-Agent-Version: 2`` in its manifest, name a
``Shirudo-Shield-Class`` there, give a ``Shirudo-Shield-Affects`` of the
form above if it names one, give none of these twice, set each value off
with exactly one space after the colon and none after it, and with its
signature fit the 16 MiB a ``.upatch`` may have; ``build`` refuses one
that does not. The manifest must be the first entry of the jar, or the
second after ``META-INF/``. The ``jar`` tool writes it there; a tool
that repacks a jar may not. Only the upatch named ``java-agent`` is the
agent, and its jar names a ``Premain-Class`` and an ``Agent-Class`` in
place of a ``Shirudo-Shield-Class``. :src:`upatches/java-agent/build.sh`
builds it.

On the target
-------------

``shirudo upatch load shield.upatch``, a ``bpm install`` of the
package, or a ``bpm tree sync`` that takes its ``add``:

#. checks the signature over the signed data against the certificates
   of the authenticated runtime that the ``.bpf`` keyring holds, as the
   kernel does for a BPF loader, the signed name, payload type and
   payload digest, and the version and kind of the jar;
#. writes the jar, sealed, to ``/run/shirudo-java/shield.jar``, mode
   ``0644``, archives the upatch and measures a ``java_load`` event;
#. while ``java-agent`` is loaded, writes the sealed index of shields
   ``/run/shirudo-java/index`` and ``/run/environment.d/shirudo.conf``
   with one option (:ref:`java-agents-property`), appended to the
   ``JAVA_TOOL_OPTIONS`` that ``environment.d`` files sorting before it
   set;
#. while ``java-agent`` is loaded, unless ``upatch load`` was given
   ``--no-java-attach``, writes the index's digest to the sealed
   ``/run/shirudo-java/apply``, which the agent in each JVM that already
   runs it reads, and asks each other JVM to load the agent again (see
   :ref:`java-agents-running`).

Without ``java-agent`` loaded the shield is loaded and measured all the
same, no JVM runs it, and the load says so. The load of ``java-agent``
writes the index with every shield loaded before it.

``shirudo upatch unload shield.unload.upatch``, or a tree ``delete``,
measures a ``java_unload`` event, replaces the jar with a placeholder
jar whose ``premain`` is empty, removes the archive, rewrites the index
and the options without the shield and asks the running JVMs again, so
that the agent takes the shield out of them. The unload of
``java-agent`` removes the index, ``apply`` and the options and asks no
JVM.

At boot ``init`` verifies each archived Java upatch the eventlog
records as loaded and writes its jar, the index and the options, which
``/run`` carries to the root file system. A later run of ``init`` in the
same boot leaves a jar that is the archived one in place, and refuses
one that is missing or another as tampered, as it refuses a BPF upatch
without its pins. ``upatch list`` and ``status`` show a Java upatch
loaded while its installed jar is the archived one; ``status`` reports
one whose jar is missing or another under ``UpatchesMeasured``, and a
jar no archive backs, which a load stopped before its archive leaves
until the next upatch command replaces it.

A BPF and a Java upatch share one name space: a load is refused as
``already_loaded`` when a upatch of either kind is loaded under its name.

.. _java-agents-property:

The index and the agent's property
----------------------------------

The index names the agent and every loaded shield, the shields in name
order, each with the upatch's payload digest in hex:

.. code-block:: text

   shirudo-java-index 1
   agent <payload of java-agent>
   shield <name> <payload> [<tick>]

A shield loaded with ``--no-java-attach`` has the clock tick since boot
of its load at the end of its line. An agent handed the index in a JVM
that started before that tick leaves the shield out.

shirudo hands the agent one string as its options, the argument of its
``premain`` and its ``agentmain``:

.. code-block:: text

   -javaagent:/run/shirudo-java/java-agent.jar=2:shirudo.agent=<digest>

``2`` is the agent version, the version of what shirudo, the agent and
the shields expect of each other, and the rest the system property the
agent sets once every shield of the index runs or was skipped for the
JVM's Java version, with the SHA-256 of the index as its value. The agent also sets ``shirudo.agent.<name>`` to the
payload of each shield it installed, and clears it when it takes the
shield out or a transformer of the shield throws. The stub reads the
file ``apply`` next to the jar every second and runs the agent with
each new digest it finds there, as an attach with
``2:shirudo.agent=<digest>`` would. It sets ``shirudo.watch`` to the
digest it ran with last, whatever came of it, or to ``none`` while
there was no file. ``jcmd <pid> VM.system_properties`` shows them.

The agent's options must be of version 2: at the start of a JVM the
agent prints ``shirudo agent: not started: ...`` for others and the JVM
starts without it, and from an attach it throws. With no options, as
from a ``-javaagent`` written by hand, it applies the index and sets the
property.

The manifest of every Java upatch's jar names the version too, in its
main section, as ``Shirudo-Agent-Version: 2``. The number is decimal,
from 1 up, on one line. ``shirudo build`` signs only version 2 and
refuses a jar that names another or none. A target refuses to load,
verify or restore a Java upatch whose jar names another version, or
that is of the wrong kind for its name, as ``parser_rejected``.

.. _java-agents-running:

JVMs already running
--------------------

A ``-javaagent`` option is read when a JVM starts. For the JVMs that run
when a Java upatch loads or unloads, shirudo writes the digest of the
index to ``/run/shirudo-java/apply``, sealed like the index, after the
upatch is archived and measured. The agent's stub reads the file every
second in each JVM that runs the agent, from a thread it starts the
first time it runs there, and applies the index when the digest
changes. To a JVM that runs no agent, shirudo brings it with the attach
mechanism of the HotSpot JVM, the one ``jcmd`` and ``jstack`` use: the
JVM opens a socket, its attach listener, and loads the agent a client
names there, then runs the ``agentmain`` of the jar's ``Agent-Class``.
shirudo does this in its own process and runs no other program for it.
Java 21 and later print a warning on the JVM's standard error at every
such load, so a JVM whose agent applies the index from ``apply`` is not
asked. A package install or a tree add that
finds the payload already loaded, as one retried after a stop, asks the
JVMs again: those that run the index are left alone, and one the first
attempt did not get to takes it.

A JVM is a process that maps a file named ``libjvm.so`` executable, as
it is for ``java-watch``. For each one shirudo:

#. checks that ``/run/shirudo-java/java-agent.jar`` names the installed
   jar where the JVM runs. A JVM in a container that does not mount that
   directory cannot open the jar and is left alone;
#. creates ``.attach_pid<pid>`` in the JVM's ``/tmp``, owned by the
   JVM's user, and sends the JVM ``SIGQUIT``, on which HotSpot looks for
   that file and opens ``.java_pid<pid>``, its listener. A JVM whose
   listener is open already gets no signal. ``<pid>`` is the process ID
   in the JVM's own PID namespace;
#. waits up to five seconds for the listener and connects to it with the
   effective user and group of the JVM, the only client a Java 8 JVM
   takes;
#. asks it for the JVM's system properties. A JVM whose
   ``shirudo.agent`` is the digest of the index runs what the index
   names and is left alone. One whose ``shirudo.watch`` holds another
   digest runs the agent's thread, which has yet to read ``apply``: the
   JVMs of a batch get ten seconds to set ``shirudo.agent`` to the
   digest, and shirudo asks for their properties every 200 milliseconds
   meanwhile;
#. connects again and asks every other JVM to load the agent's jar,
   with ``2:shirudo.agent=<digest>`` as its options: one without the
   agent, one whose thread did not apply the index in ten seconds, and
   one whose thread took the digest without setting ``shirudo.agent``
   to it, so that the answer says why. The agent runs again in a JVM
   that has it, reads the index, installs the shields it names that do
   not run, takes out those it no longer names, and runs the
   implementation of a replaced agent jar in place of the old one;
#. reads the JVM's answer, which comes once ``agentmain`` returned, for
   up to 30 seconds, and removes the file it created.

shirudo sends ``SIGQUIT`` only to a process that has a handler for it:
the signal ends any other process, a JVM started with ``-Xrs`` among
them. A current JVM started with ``-Xrs`` opens its listener when it
starts and is asked there; an older one is not reached. It names the
process by a descriptor, not by its ID, so the signal cannot reach a
process that took the ID over.

shirudo prints ``running JVM <pid> applied the Java shields loaded`` for
each JVM whose agent applied the index from ``apply`` while it waited,
``running JVM <pid> runs the Java shields loaded`` for each that applied
it on an attach, a warning for each it did not reach, and the five
counts. An unload, a purge and a ``bpm`` command or a tree sync that
only unloads ask no JVM that runs no agent: it runs no shield, and they
count it ``no_agent``. The report has them as ``java_attach``
(:ref:`upatch-report`). A JVM that is not reached does not fail the load
or the unload: the upatch is loaded or unloaded and measured, and that
JVM keeps the shields it ran until it restarts. These JVMs are not
reached:

- one that does not see the agent's jar, as in most containers;
- one started with ``-XX:+DisableAttachMechanism``, which prints its
  threads on ``SIGQUIT`` and opens no listener, and one started with
  ``-Xrs`` that opened no listener at its start, which gets no signal;
- one that refuses the load, as a JVM started without the agent and
  with ``-XX:-EnableDynamicAgentLoading`` does;
- one where the agent failed, as when a shield did not install.

A JVM that runs the agent and opens no listener, as one started with it
and with ``-XX:+DisableAttachMechanism``, applies the index from
``apply`` all the same, but cannot be asked for its properties and is
counted as not reached.

To bring a shield to one service after another instead of to every
running JVM at once, load the upatch with ``--no-java-attach``:

.. code-block:: console

   target# shirudo upatch load --no-java-attach shield.upatch

``load`` then neither writes ``apply`` nor asks a JVM, prints that the
running ones do not take the shield until they restart, and its report
has no ``java_attach``. Later Java loads, unloads and tree syncs leave
the shield out of those JVMs too. A service that reads the agent's
options takes the shield when it restarts, any other when the first Java
load, unload or tree sync after its restart asks it. ``shirudo status``
lists the shield under ``Held back`` until it is unloaded or the target
boots. Only ``upatch load`` has the option:
``upatch unload``, ``bpm install``, ``bpm upgrade`` and a tree sync ask
the running JVMs.

Nothing of this is measured: what a JVM answers is no state of the
target's, and the JVM's user writes it. shirudo treats the answer as
untrusted input, reads at most 4096 bytes of it, 256 KiB of the
properties, and prints its text only cut and sanitized. The JVM's user
can set the property without the agent, which keeps the shields out of
that user's own JVM, as its options do, and set ``shirudo.watch`` to
hold the load ten seconds longer for each batch with that JVM. Boot
restore writes no ``apply`` and attaches to nothing, as it runs before
any JVM starts.

The agent stays in a JVM until the JVM restarts, past the unload of
``java-agent``: a JVM never gives up a class it loaded. The shields it
installed stay with it, and so does the stub's thread, which waits for
the next digest in ``apply``. A later load of ``java-agent`` reaches
such a JVM again, and the stub there runs the new release.

What reaches a JVM
------------------

The seal keeps the jars, the index and ``apply`` as written: no task
without runtime authority can write, rename or remove them. The options file is
not sealed, and what reads it is outside shirudo:

- systemd's user managers read ``environment.d`` and pass the options
  to the JVMs they start. A system service, a container or a login that
  no user manager starts does not see them; such a JVM needs the same
  ``-javaagent`` in its own unit or command line.
- A JVM reads ``JAVA_TOOL_OPTIONS`` when it starts. One already running
  takes a change only from ``apply``, when it runs the agent, or through
  its attach listener (:ref:`java-agents-running`); any other keeps the
  shields it started with until it restarts.
- A user manager reads ``environment.d`` when it starts. One started
  before the load of ``java-agent`` does not name the agent in the JVMs
  it starts, and one started before its unload still names it. A JVM
  does not start when a ``-javaagent`` jar is missing, so an unload
  leaves a placeholder jar with an empty ``premain`` in place until the
  next boot. A JVM started with an older digest applies the index as it
  is when the JVM starts.
- An ``environment.d`` file that sorts after ``shirudo.conf`` and sets
  ``JAVA_TOOL_OPTIONS`` without ``${JAVA_TOOL_OPTIONS}`` in its value
  drops the agent.
- Root, or the user who starts the JVM, can set ``JAVA_TOOL_OPTIONS`` or
  edit the file, and so start a JVM without the agent, and can start it
  with ``-XX:+DisableAttachMechanism`` so that a later load does not
  reach it either.
- A Java 8 JVM reads at most 1024 bytes and 64 options from
  ``JAVA_TOOL_OPTIONS`` and drops options past that without an error
  (JDK-8288483). The agent's option takes 124 bytes of them, whatever
  the number of shields.

The ``java-watch`` package of :src:`upatches/java-watch` lists the
JVMs that run on a node and, for each, the jars of ``/run/shirudo-java``
it opened, so that the JVMs these options did not reach show up in the
map export (see :doc:`/upatches/learn/examples`).
:doc:`/upatches/learn/java-upatches` follows a shield from its jar into
the JVMs and says how the parts fit together.

A shield does what Java code in the JVM can do: it is a mitigation
inside the application, not a boundary the kernel enforces. A BPF upatch
is the tool for a policy that root must not be able to step around.

A shield cannot open the map of a BPF upatch: the BPF LSM refuses
``BPF_OBJ_GET`` and ``BPF_PROG_TEST_RUN`` to every task but shirudo. A
shield reports metrics with the reporter ``ctx.metrics()`` returns,
which counts or sets a name at the ``metrics-bridge`` package of
:src:`upatches/metrics-bridge`:

.. code-block:: java

   ctx.metrics().count("pqctls.pin_rewrites", 1);

The reporter makes a ``stat()`` of
``/.shirudo-m/v2/<kind>/<nonce>/<name>/<n>``, a path that never exists,
with the nonce ``java-agent`` drew once for the JVM and keeps across an
update of the agent. The agent's first report binds the nonce at the
bridge, which counts only the names it allows. ``java-pqc-tls`` reports
through it, and the package's ``README.md`` gives the path rules, how a
nonce binds and the metrics the map export sends. Anything else a shield
has to say goes through the JVM's own logging.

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
