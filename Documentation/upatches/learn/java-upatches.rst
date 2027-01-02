..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Explanation
:audience: upatch authors, security reviewers

How Java upatches and java-watch work
=====================================

Java upatches change the JVMs of a node from userspace, and the
``java-watch`` upatch lists the JVMs that run there with the jars each
one opened, from the kernel. Neither depends on the other. One Java
upatch, ``java-agent``, is the ``java.lang.instrument`` agent every JVM
runs; every other Java upatch is a shield, a module the agent installs
in the JVM and takes out again. This page gives the design: the
lifecycle of a shield from its jar to the JVMs it runs in and out of
them again, each stage in detail, then what ``java-watch`` does and how
the two views of a JVM differ. :doc:`/upatches/write/java-agents` is the
page to write a shield from, and :doc:`examples` describes the
``java-watch`` package.

Lifecycle of a Java upatch
--------------------------

.. code-block:: text

   operator                  target                       JVMs

   1 write the shield
   2 shirudo build
       signed .upatch
   3 publish
       package or tree  -->  4 load
                               verify, install the jar,
                               measure java_load
                             5 index and options  ----->  6 a JVM that starts
                                                            the agent's premain
                             7 attach  ---------------->  8 a JVM that runs
                                                            the agent's agentmain
                                                          9 the agent applies
                                                            the index, sets
                                                            its property
                             10 unload
                               measure java_unload,
                               jar replaced, index
                               without the shield,
                               attach again  ---------->  11 the agent takes
                                                             the shield out
                             12 boot
                               init restores the jars,
                               the index and the options

.. list-table::
   :header-rows: 1
   :widths: 5 20 75

   * -
     - Stage
     - What happens
   * - 1
     - Write
     - A shield is a jar whose manifest names a ``Shirudo-Shield-Class``
       and ``Shirudo-Agent-Version: 2``. Its class implements
       ``com.shirudo.agent.api.v1.Shield`` (`What a shield is`_,
       `Agent version`_).
   * - 2
     - Build
     - ``shirudo build shield.jar`` checks the manifest and signs the jar
       as it is into ``shield.upatch``; ``shirudo build --unload shield
       --java --payload-sha256 <digest>`` signs the directive that
       unloads it. In a package a Beefile upatch with ``type = "java"``
       does both (`From a jar to a signed upatch`_).
   * - 3
     - Publish
     - As for a BPF upatch: the file itself, a package pushed to an OCI
       registry, or an entry of the upatch tree. The target pulls it.
   * - 4
     - Load
     - ``upatch load``, ``bpm install`` or ``bpm tree sync`` checks the
       signature, the version and the kind of the jar, writes the jar
       sealed to ``/run/shirudo-java/<name>.jar``, archives the upatch
       and measures a ``java_load`` event. From here the upatch is
       loaded: ``upatch list`` and ``status`` show it (`A load`_).
   * - 5
     - Index and options
     - While ``java-agent`` is loaded, the load rewrites the sealed
       index ``/run/shirudo-java/index``, which names the agent and every
       loaded shield, and ``/run/environment.d/shirudo.conf`` with one
       ``-javaagent`` option for the agent and the index's digest
       (`At the start of the JVM`_).
   * - 6
     - Start
     - A JVM that a systemd user manager starts from then on reads the
       options and calls the agent's ``premain`` before ``main``.
   * - 7
     - Attach
     - While ``java-agent`` is loaded, the load asks each JVM that
       already runs to load the agent again, through its attach
       listener, unless ``upatch load`` was given ``--no-java-attach``
       (`While the JVM runs`_). ``bpm tree sync`` asks them once, after
       its last operation.
   * - 8
     - Take
     - Such a JVM calls the agent's ``agentmain``.
   * - 9
     - Apply
     - The agent reads the index, installs the shields it names that do
       not run yet and takes out those it no longer names. Once every
       shield runs it sets the system property ``shirudo.agent`` to the
       index's digest, by which a later load tells that the JVM runs
       what the target has loaded (`Property the agent sets`_).
   * - 10
     - Unload
     - ``upatch unload``, ``bpm uninstall`` or a tree ``delete``
       measures a ``java_unload`` event, replaces the jar with one whose
       agent does nothing, removes the archive, rewrites the index and
       the options without the shield and asks the running JVMs again.
   * - 11
     - Take out
     - The agent in each JVM it reaches uninstalls the shield and
       restores the classes the shield changed (`How long a shield stays`_).
   * - 12
     - Boot
     - ``/run`` is empty after a reboot. ``init`` verifies each archived
       Java upatch the eventlog records as loaded, and writes its jar,
       the index and the options before any JVM starts. No JVM runs
       yet, so it attaches to nothing.

The upatch and the shield in a JVM have separate states. The target
holds the first and measures every change of it. Each JVM holds the
second, and the target keeps no record of it.

.. list-table:: A Java upatch on a target
   :header-rows: 1
   :widths: 18 52 30

   * - State
     - What the target holds
     - Entered by
   * - Not loaded
     - Nothing under the name.
     - No load yet.
   * - Loaded
     - The sealed jar, the archived ``.upatch``, a ``java_load`` in the
       register and the eventlog. A shield's line in the index, and the
       agent's line and the option for ``java-agent``, while
       ``java-agent`` is loaded.
     - A load, or ``init`` at boot.
   * - Unloaded
     - A sealed jar whose agent does nothing, until the next boot, and a
       ``java_unload`` in the register and the eventlog. No archive, no
       line in the index. The unload of ``java-agent`` removes the
       index, ``apply`` and the options.
     - An unload.

.. list-table:: A shield in a JVM
   :header-rows: 1
   :widths: 18 52 30

   * - State
     - What the JVM holds
     - Entered by
   * - Absent
     - No class of the shield, no property for it.
     - The JVM runs no agent, or its agent applied an index without the
       shield.
   * - Installed
     - The shield's classes in a class loader of its own, its hooks and
       transformers, and the property ``shirudo.agent.<name>`` with the
       payload it came from.
     - The agent applying an index that names it, at the start or from
       an attach.
   * - Failed in a transform
     - What an installed shield holds, but a class its transformer threw
       on runs without the shield's change; no property for it, and no
       ``shirudo.agent``.
     - A transformer of the installed shield throwing, as its class
       loads or is retransformed. The next attach takes the shield out
       and installs it again.
   * - Taken out
     - The shield's hooks back to their fallbacks, its classes
       retransformed to their original bytes, no property for it.
     - The agent applying an index without it, or with another payload
       under the name, which it then installs.

A BPF and a Java upatch share one name space: a load is refused as
``already_loaded`` when a upatch of either kind is loaded under its
name.

Parts
-----

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Part
     - Role
   * - A shield's jar
     - The shield. Its manifest names a ``Shirudo-Shield-Class`` and
       ``Shirudo-Agent-Version: 2``.
   * - :src:`upatches/java-agent`
     - The ``java-agent`` package: the agent whose jar names
       ``Premain-Class`` and ``Agent-Class``, ``ShirudoHooks``, and the
       API ``com.shirudo.agent.api.v1`` shields compile against.
   * - ``shirudo build``, :src:`tools/shirudo-build/package.c`
     - Checks the manifest, its ``Shirudo-Shield-Affects`` included,
       and signs the jar into a ``.upatch``, on the operator.
   * - :src:`util/jar.c`
     - Reads the manifest from the jar's zip directory, for ``build``
       and for the target.
   * - ``upatch load`` and ``upatch unload``, :src:`builtin-upatch.c`
     - Verify, install, measure, and ask the running JVMs.
   * - :src:`util/java_agent.c`
     - The sealed jars in ``/run/shirudo-java``, the jar an unload
       leaves, the index and the options file.
   * - :src:`util/java_attach.c`, :src:`util/java_attach_wire.c`
     - The attach to the JVMs already running, and the text HotSpot's
       attach listener takes and answers.
   * - The agent's property
     - ``shirudo.agent=<index digest>``, which the agent sets in its JVM
       once every shield of the index runs or was skipped for the JVM's
       Java version.
   * - :src:`upatches/java-watch/java-watch.bpf.c`
     - The BPF programs that list JVMs and the sealed jars they opened.

Nothing of shirudo runs between commands. The target has no process
that watches JVMs: a load or an unload asks the JVMs that run at that
moment, the options file reaches those that start later, and
``java-watch`` is BPF programs on four kernel hooks. In each JVM that
runs the agent, a thread of the agent's stub reads ``apply`` next to
the jar every second.

From a jar to a signed upatch
-----------------------------

``shirudo build shield.jar`` signs the jar as it is, with no compiler
and no loader. Before it signs, it reads the manifest's main section and
refuses a jar that:

- is to be the upatch ``java-agent`` and names no ``Premain-Class`` and
  ``Agent-Class``, with which a JVM given the jar as ``-javaagent`` does
  not start;
- is to be any other upatch and names no ``Shirudo-Shield-Class``, from
  which the agent installs a shield;
- does not say ``Shirudo-Agent-Version: 2``;
- has its manifest anywhere but in the first entry, or right after a
  first entry ``META-INF/``: the agent reads the jar from its start and
  finds no other manifest;
- gives one of the Shirudo attributes twice: a JVM takes the last of
  them, the checks here the first;
- does not set the value of a Shirudo attribute, ``Premain-Class`` or
  ``Agent-Class`` off with exactly one space, or has a space after it: a
  JVM would read ``"true "``, which is not ``true``, and refuses a
  manifest with a line that lacks the space.

It also refuses a file that is no zip archive, a zip64 archive, and a
manifest that is neither stored nor deflated or larger than 1 MiB. The
target makes the same checks when it loads the upatch. ``shirudo build``
alone checks the values of ``Shirudo-Shield-Affects`` and
``Shirudo-Shield-Required``, which is ``true`` or ``false``. The jar of
``java-agent`` is the ``-javaagent`` of every JVM the options reach, and
one a JVM does not take as an agent would stop them all.

Agent version
-------------

One number says what shirudo, the agent and the shields expect of each
other: the options shirudo hands the agent, the index it writes, the
property the agent sets, and the manifest attribute that names a
shield's class. The number is ``JAR_AGENT_VERSION`` of
:src:`util/jar.h`, and it appears in three places:

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Place
     - Who checks it
   * - ``Shirudo-Agent-Version: 2`` in the manifest's main section
     - ``shirudo build`` refuses a jar that names none, another one, or
       one that is no number. The target refuses the same jars when it
       loads, verifies or restores the upatch, in the ``java_verify``
       phase as ``parser_rejected``. The agent refuses to install a
       shield whose jar names another one.
   * - ``2:`` at the start of the agent's options
     - The agent refuses options that start with anything else.
   * - ``v1`` in the package of ``ShirudoHooks`` and of the API
     - Nobody. A class on the bootstrap class path stays there for the
       life of the JVM, so an incompatible one takes another package.

In the manifest the number is decimal, from 1 to 2\ :sup:`32` - 1, on
one line, without a leading zero. A value continued on a second line is
refused: a JVM joins the lines and would read another number than the
one on the attribute's line.

A load
------

.. code-block:: text

   shirudo upatch load shield.upatch
    |- java_apply()
    |   |- java_verify()           the signature, against the .bpf keyring
    |   |- java_version_taken()    version 2
    |   |- java_kind_taken()       the agent, or a shield
    |   \- java_agent_install()    /run/shirudo-java/<name>.jar, sealed
    |- the archive, and java_load in the measurement register
    |- java_agents_sync()          /run/shirudo-java/index and
    |                              /run/environment.d/shirudo.conf
    \- java_shields_attach()       the JVMs that run, after the register
                                   lock is dropped

A BPF upatch has the signature check, the archive and the measurement as
well. Here the signature is checked in userspace, against the
certificates the ``.bpf`` keyring holds, because a jar has no loader for
the kernel to verify. The seal label on the jar and on the index keeps
them as written: no task without shirudo's runtime authority can write,
rename or remove them (:doc:`/internals/seal`).

The steps up to the measurement decide whether the load succeeds. A
failure to write the index or the options file is a warning: the upatch
is loaded and measured, and JVMs that start do not see the change. An
archive of a loaded Java upatch that cannot be read, as after an I/O
error or without a free file descriptor, is such a failure too: the
index and the options file stay as they are, because a JVM takes out
every shield the index stops naming. The next upatch command that can
read the archives brings both up to date. The attach fails no load
either. What a JVM answers is no state of the target's, so nothing of it
is measured, and a JVM that is not reached is a warning.

A shield loaded while ``java-agent`` is not is installed on the target
all the same, and the load says so: ``no java-agent upatch is loaded;
JVMs run no Java shield until it is``. The load of ``java-agent`` then
writes an index that names it.

``bpm install`` and ``bpm tree sync`` load through the same path and ask
the JVMs the same way, once for all the upatches they change (see
below). Such a load that finds its payload already loaded,
as an install retried after a stop finds it, takes the load for done and
still asks the JVMs, because the stop can have come after the
measurement and before the attach. ``upatch load`` refuses the same
payload as ``already_loaded``, like any other.

How the agent enters a JVM
--------------------------

At the start of the JVM
~~~~~~~~~~~~~~~~~~~~~~~

While ``java-agent`` is loaded, shirudo writes the index and then the
options file, which sets ``JAVA_TOOL_OPTIONS`` with one option:

.. code-block:: text

   -javaagent:/run/shirudo-java/java-agent.jar=2:shirudo.agent=<digest>

``<digest>`` is the SHA-256 of the index, in lowercase hex. The index
is text, its shields in name order:

.. code-block:: text

   shirudo-java-index 1
   agent <payload of java-agent>
   shield <name> <payload> [<tick>]

``<tick>`` is there only for a shield loaded with ``--no-java-attach``:
when it was loaded, in clock ticks since boot (`While the JVM runs`_).

shirudo writes the options file and reads it nowhere. systemd's user
managers read ``environment.d`` when they start and pass the variable to
what they start, and a JVM reads it when it starts and calls the agent's
``premain`` before ``main``. A JVM that a system service, a container or
a login without a user manager starts does not see the options. Each
file is rewritten only when its content changes, the index first, so
that a JVM that starts in between applies the index there.

While the JVM runs
~~~~~~~~~~~~~~~~~~

A JVM that runs when a Java upatch loads or unloads has read its options
already. While ``java-agent`` is loaded and the load was not given
``--no-java-attach``, the load or the unload writes the index's digest
to ``/run/shirudo-java/apply``, sealed like the index, and then goes to
each JVM through HotSpot's attach listener, as ``jcmd`` does:

.. code-block:: text

   upatch load or unload                    JVM
   java_index_announce()
    \- <digest> to /run/shirudo-java/apply
                                            the agent's thread reads
                                            apply, applies the index,
                                            sets the properties
   java_attach_running()
    |- /proc: every process that maps libjvm.so
    |- jvm_prepare()
    |   |- the jar's path names the same file
    |   |  in the JVM's root, or the JVM is
    |   |  left out
    |   |- /tmp/.attach_pid<pid> created
    |   \- SIGQUIT, by a pidfd, only to a
    |      process that handles it
    |                                       opens /tmp/.java_pid<pid>
    |- jvm_attach()
    |   |- agent_state()
    |   |   "properties"
    |   |                                   every system property
    |   |   shirudo.agent has this digest:  present
    |   |   shirudo.watch has another:      watched
    |   |   on an unload, neither property: no_agent
    |   \- jvm_load(), when none of these
    \- watches_wait()
        |- "properties" every 200 ms
        |   shirudo.agent has this digest:  applied
        \- jvm_load(), after ten seconds or once
           shirudo.watch has the digest and
           shirudo.agent another
            "load instrument false <jar>=2:shirudo.agent=<digest>"
                                            agentmain(), the index
                                            applied, the property
            "0"

``bpm tree sync`` leaves the JVMs alone during each Java load and unload
of a segment and goes to them once after the segment's last operation,
also when an operation fails, for the index as it then stands. The
snapshot a join starts from counts as one segment. A segment of a
hundred Java shields asks each JVM once, not a hundred times; a walk
over three segments asks it three times. It asks them even when the
segment's operations leave the index as it was before, as an ``add`` and
a ``delete`` of the same shield do: a JVM that started during the
segment read the index as it was then, and its agent applies only a
digest in ``apply`` that changes.

So an ``add`` and a ``delete`` of one shield cancel out in the running
JVMs only within one segment. With the ``add`` in one segment and the
``delete`` in a later one, the JVMs install the shield after the first
and take it out after the second, also within one sync. A sync that
leaves its tree goes to them once after the Java upatches the leave
unloads, in the same way. When the tree loaded ``java-agent``, the leave
unloads it last and goes to the JVMs just before, as a JVM is told
nothing once ``java-agent`` has gone; a leave that a stopped sync left
and the next sync finishes goes to them there too, though it has no
shield left to unload. A signed config that revokes keys takes every
one of them out of the keyring and purges what they signed, then goes
to the JVMs once: no key stays enrolled while a JVM answers for
another. It purges ``java-agent`` after everything else the keys
signed, whichever of them signed it, so the JVMs are told of every
shield that goes, and it purges ``java-agent`` also when a purge
before it failed: a JVM that starts does not load the agent of a
revoked key.

A command writes ``/run/shirudo-java/unasked`` before it changes the
index, and removes it once the JVMs were asked.
A command that is stopped in between, by a signal or a timeout, leaves
the file, and the JVMs then still run the shields of before. The next
command that goes to the JVMs asks them for the index as it stands,
every JVM, and so does the next ``bpm tree sync``, which a timer runs,
though it has nothing to apply. A command stopped after its measurement
and before that file leaves the index as it was. The next load or unload
brings the index in line before it changes anything, and then asks every
JVM too.

``bpm install``, ``bpm upgrade`` and ``bpm uninstall`` go to the JVMs
once, after every package they change. An upgrade unloads the old
version of each member and then loads the new one, and the JVMs swap
the shield in that one pass, never running without it in between. An
unload of ``java-agent`` among them goes to the JVMs first for what is
pending.

The agent in a JVM that runs it applies the index by itself, so the load
asks the JVM to load the agent again only when the agent does not, in
ten seconds or at all. Every dynamic load of an agent has the JVM print
a warning on its standard error, and a JVM that refuses dynamic loads,
as one started with ``-XX:-EnableDynamicAgentLoading``, takes a change
only from ``apply``. Under the watch's property the agent says which
digest it took last: one that took the load's and failed in it is asked
at once, so that the answer names the reason.

The load takes 64 of the processes ``/proc`` lists at a time and prepares
the JVMs among them, so that their listeners start while it waits, up to
five seconds for a batch with a JVM whose listener is not there yet. It
waits up to ten seconds for the agents of a batch to apply the index, up
to 30 seconds for the whole of an answer, and reads at most 4096 bytes
of an answer and 256 KiB of the properties. It removes the file it
created in the JVM's ``/tmp``.

Two commands that change the Java shields at the same time, such as an
``upatch load`` by hand during a tree sync, are allowed, but one of them
can wait the full ten seconds for each batch. It waits for the digest it
wrote, while the agents may already have applied the later index of the
other command. It then asks those JVMs to load the agent again, and
counts one that refuses dynamic loads as not reached although it runs
the shields. The JVMs still end up with the shields of the current
index, unless the other command is killed after it changed the index and
before it asked: the first command removes
``/run/shirudo-java/unasked`` for both, and the JVMs keep the earlier
shields until the next Java load or unload or their restart. On a target
that follows a tree, change the shields through the tree and neither
occurs.

The JVM and everything it answers belong to the JVM's user, who may be
the adversary, so the load takes the answer as untrusted input
(:ref:`T15 <tm-t15>` in :doc:`/security/threat-model`). It reads the JVM's ``/proc``
entries through a descriptor of the process, takes the listener only
for a socket of the JVM's user, and connects with the effective user
and group of the JVM while its real and saved IDs stay root's, so that
user can neither signal nor trace it meanwhile.

Each JVM ends in one of five counts, which the report has as
``java_attach``:

.. list-table::
   :header-rows: 1
   :widths: 16 84

   * - Count
     - The JVM
   * - ``attached``
     - Ran the agent's ``agentmain``, which applied the index and
       returned: ``running JVM <pid> runs the Java shields loaded``.
   * - ``applied``
     - Its agent applied the index from ``apply`` while the load waited:
       ``running JVM <pid> applied the Java shields loaded``.
   * - ``present``
     - Has the property with this digest when the load first asks, as
       one whose agent read ``apply`` sooner does. Nothing is printed.
   * - ``unreached``
     - ``JVM <pid> keeps the Java shields it ran until it restarts``,
       with the reason: it does not see the agent's jar under its path,
       as in a container; it starts no attach listener, as with
       ``-XX:+DisableAttachMechanism``, or handles no ``SIGQUIT``, as
       with ``-Xrs`` on a JVM that opens no listener at its start; it
       refused the load, as with ``-XX:-EnableDynamicAgentLoading``; the
       agent failed in it, as when a shield did not install; or a step
       failed.
   * - ``no_agent``
     - Answered an unload's request for its properties in whole, with
       neither ``shirudo.agent`` nor ``shirudo.watch``: no agent runs in
       it, so it runs no shield to take out, and the unload does not ask
       it to load the agent. Nothing is printed. A load never counts a
       JVM here.

The load then prints how many JVMs fell in each count.

With ``--no-java-attach``, ``upatch load`` neither writes ``apply`` nor
asks a running JVM, and its report has no ``java_attach``. The upatch is
loaded and measured all the same. The shield is then held back from the
JVMs that ran before the load, so that an operator can bring a shield
that may refuse legitimate use to one service after another, as each
restarts:

- ``load`` writes the clock tick of the load to
  ``/run/shirudo-java/<name>.held``, and the index carries it on the
  shield's line.
- When a later load, unload or tree sync has a running JVM apply the
  index, the agent compares the tick with the start of its process in
  ``/proc/self/stat``. A JVM that started before the load leaves the
  shield out, prints ``held back: <name>: this JVM started before its
  load`` and applies the rest of the index.
- A JVM that starts with the agent's options after the load installs the
  shield at once. One that starts without them, as a system service
  does, takes it when the next load, unload or tree sync asks it.

The hold ends when the shield is unloaded or the target boots. To bring
the shield to every running JVM, unload it and load it again without the
option. On ``java-agent`` the option holds back no shield: the load asks
no JVM, and the next Java load does. ``upatch unload``, ``bpm
install``, ``bpm upgrade`` and ``bpm tree sync`` have no such option.
Without ``java-agent`` loaded, no load or unload asks a JVM, and its
report has no ``java_attach`` either.

Property the agent sets
-----------------------

Both ways hand the agent the same options. ``2`` is the agent version,
the number the jars' manifests name, and the rest is the system property
the agent sets once every shield of the index runs, with the index's
digest as its value. A shield whose ``Shirudo-Shield-Affects`` leaves
the JVM's Java version out counts as run: the agent skips it, sets no
``shirudo.agent.<name>`` for it and sets the digest all the same (see
:ref:`java-agents-affects`). So does a shield held back from the JVM. The agent also sets ``shirudo.agent.<name>`` to the
payload of each shield it installed, and clears it when it takes the
shield out or a transformer of the shield throws.

The property is how a load knows a JVM without keeping state about it:

.. list-table::
   :header-rows: 1
   :widths: 34 66

   * - The JVM's ``shirudo.agent``
     - What the load does
   * - This digest
     - Nothing. The JVM runs what the index names for its Java version
       and does not hold back: ``present``.
   * - Absent, or another digest
     - Asks the JVM to load the agent again, which applies the index as
       it is now: ``attached``, or ``unreached`` with the reason.
   * - Absent, with ``shirudo.watch`` absent as well, on an unload
     - Nothing: no agent runs in the JVM, ``no_agent``. An unload that
       could not write ``apply`` has no ``shirudo.watch`` to look for
       and asks the JVM as a load does.

A shield that fails to install leaves the others installed and the
property unset, so the next load or unload asks the JVM again and the
agent tries the shield again. A shield whose transformer throws later,
on a class that loads after the install or that another shield
retransforms, leaves that class without its change. The agent then
clears the property, and the next attach takes the shield out and
installs it again. The JVM's user can set the property without the
agent. That keeps the shields out of that user's own JVM, which the user
can do with the JVM's options as well.

What a shield is
----------------

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Part of the agent
     - Role
   * - The stub, ``com.shirudo.agent.Stub``
     - The jar's ``Premain-Class`` and ``Agent-Class``. A JVM keeps the
       first copy of a class on its system class path, so the stub never
       changes. It checks the options, reads the agent's jar from disk
       and runs the implementation from it in a class loader of its own,
       and runs a new one, after the old one took its shields out, when
       an attach finds the jar replaced. A thread of the stub reads the
       file ``apply`` next to the jar every second and, when it holds
       another index digest, runs the agent with that digest as an
       attach would.
   * - ``com.shirudo.agent.hooks.v1.ShirudoHooks``
     - A class in a ``hooks.jar`` nested in the agent's jar, which the
       stub appends to the bootstrap class path once per JVM. Code a
       shield rewrites, ``java.base`` code among it, calls the shield
       through a slot of it. A slot holds the shield's ``MethodHandle``
       while the shield is installed and a fallback after. Changing a
       slot takes a capability the stub claims once, the first time it
       runs in the JVM.
   * - The implementation, ``com.shirudo.agent.impl``
     - Reads the index, loads each shield from its jar next to the index
       in a class loader whose parent is its own, installs and takes out
       shields, and sets the properties. One class file transformer
       hands each class only to the shields that named it.
   * - The API, ``com.shirudo.agent.api.v1``
     - ``Shield``, which a shield's class implements, and ``Context``,
       through which it hooks and transforms. A shield sees the API and
       ``java.*``, never the application's classes nor another shield's.

The bootstrap class loader takes a jar file, not bytes: the stub writes
``hooks.jar`` into a private temporary directory of the JVM's user,
appends it and removes it once the class is loaded.

At the start of a JVM, a shield that fails to install is printed as
``shirudo agent: not installed: <name>: <exception>`` and the JVM starts
without it, unless the shield's manifest says
``Shirudo-Shield-Required: true``: then the JVM does not start. An
attach that a shield fails in answers that the agent failed, and the
load counts the JVM ``unreached``. Options of another version print
``shirudo agent: not started: ...`` at the start, and the JVM starts
without the agent. :doc:`/upatches/write/java-agents` gives the API.

How long a shield stays
-----------------------

.. code-block:: text

   upatch unload shield.unload.upatch
    |- java_unload in the measurement register
    |- the jar replaced by one whose premain does nothing, sealed
    |- the archive removed
    |- the index and the options file without the shield
    \- java_shields_attach()       the JVMs that run

Each JVM the unload reaches applies the index without the shield: the
agent sets the shield's hook slots back to their fallbacks, calls its
``uninstall()``, drops its transformers and retransforms the classes it
named to their original bytes. A JVM the unload does not reach keeps the
shield until it restarts. The jar stays in place, until the next boot.
Its one class, ``shirudo.Unloaded``, has a ``premain`` that returns.

A load of another payload under the same name, as a new release of a
shield is, takes an unload first and then a load. Each asks the JVMs,
and each JVM it reaches takes the earlier shield out and installs the
later one.

The unload of ``java-agent`` removes the index, ``apply`` and the
options and asks no JVM. It prints ``the running JVMs take out the
Java shields they run``: the agent's thread in each JVM looks for the
index every second and, once it is gone, stops the implementation,
which takes every shield out as an unload of each would. Without
``java-agent`` loaded no JVM so runs a Java shield, whether it started
before the unload or after, and a shield unloaded then has nothing left
to take out. shirudo does not wait for the JVMs or count them. The
stub of the agent stays in a JVM until it restarts, as a JVM cannot
unload an agent, and a later load of ``java-agent``, of the same or
another release, reaches the JVM again: the stub, run by its thread
for the digest ``apply`` holds or by an attach, starts the
implementation of the jar there and applies the index with it. An
upgrade of ``java-agent`` unloads one release and loads the next, and a
JVM whose thread looks in between runs without shields until the load
writes ``apply``, which its thread reads within a second. A ``bpm
upgrade`` or a tree sync writes it with that load too, before its other
operations, and asks the JVMs once at its end.

At boot ``init`` writes the jars, the index and the options of the
archived Java upatches before any JVM starts, and attaches to nothing.

What java-watch does
--------------------

The options and the attach both miss JVMs, and neither leaves a list of
the ones they missed. ``java-watch`` is a BPF upatch that keeps that
list in the kernel. It:

- lists every JVM that runs on the node, with its process ID, user,
  cgroup, mount namespace and the ``libjvm.so`` it mapped;
- records, for each JVM, the sealed jars of Java upatches it opened, up
  to four: the agent's and those of the shields the agent installed;
- finds the JVMs that already run when it is loaded;
- drops a JVM from the list when its process exits or executes another
  program;
- counts the JVMs known to have opened no such jar, those whose jars it
  cannot know, and those it could not list;
- hands the whole list to ``shirudo upatch map java-watch jvms`` and to
  the map export, each time they read.

It enforces nothing and changes no JVM. Every program observes, and the
LSM programs return the result they were given.

What counts
~~~~~~~~~~~

A JVM is a process that maps a file named ``libjvm.so`` executable. A
jar that counts, which the list calls an agent, is a file
``<name>.jar`` in a directory named ``shirudo-java``
that carries shirudo's seal label, opened by a thread of that JVM. Only
a task with runtime authority can set the label, so a copy of the jar
elsewhere, or a jar root puts into a directory of that name, does not
count. The directory is matched by its name, so the jar seen through a
bind mount in a container counts.

A JVM with at least one such jar is ``patched``, which says that the
JVM opened the jar. A JVM opens the agent's jar to load the agent, at
its start or from an attach, and the agent reads each shield's jar to
install it. In three cases the open installs nothing:

- the shield fails to install, after which the JVM runs on without it;
- the stub finds options of another version and returns;
- code in the JVM opens the jar, which every user can read, without
  loading it.

The agent's properties are what tell an installed shield from an opened
jar.

Programs
~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 30 26 44

   * - Program
     - Section
     - Role
   * - ``shirudo_test__java_watch``
     - ``syscall``
     - Runs once after the attachment, allocates the table and lists the
       JVMs already running from the mappings of every process.
   * - ``jw_mmap_file``
     - ``lsm/mmap_file``
     - A process maps ``libjvm.so`` executable: it takes a slot.
   * - ``jw_file_open``
     - ``lsm.s/file_open``
     - A JVM opens a sealed jar: the slot records it.
   * - ``jw_exec``
     - ``lsm/bprm_committed_creds``
     - The process executes another program: its slot is freed.
   * - ``jw_exit``
     - ``tp_btf/sched_process_exit``
     - The last thread of the process exits: its slot is freed.
   * - ``shirudo_serialize__jvms``
     - ``syscall``
     - ``shirudo upatch map java-watch jvms`` and the map export read
       the table through it.

One JVM in the list
~~~~~~~~~~~~~~~~~~~

.. code-block:: text

   the JVM                              java-watch

   maps libjvm.so, executable    -->    jw_mmap_file: takes one of 512
                                        slots, fills pid, user, cgroup,
                                        mount namespace, libjvm.so
   opens /run/shirudo-java/x.jar -->    jw_file_open: the file is *.jar
                                        in a shirudo-java directory and
                                        carries the seal label: the slot
                                        records the jar, the JVM is
                                        patched
   executes another program      -->    jw_exec: the slot is freed
   exits                         -->    jw_exit: the slot is freed

The table lives in a BPF arena and is the set of JVMs that run now, not
an interval of events: a read takes nothing away, and the map export
sends the whole list every time it runs. Runs on several CPUs share the
slots without a lock. A JVM takes a slot by compare-and-swap, an exit
or an exec frees it into the next generation, and the serializer drops
a record that changed while it read.

A JVM that ``java-watch`` found running when it was itself loaded opened
its ``-javaagent`` jar and the shields' jars before any hook could see
them. Its jars are not known, and it is ``patched`` only once it opens
one. After a
reboot ``init`` restores ``java-watch`` before any JVM starts, so this
is a gap of the first load only.

What a read returns
~~~~~~~~~~~~~~~~~~~

.. code-block:: console

   $ sudo shirudo upatch map java-watch jvms --json

.. list-table::
   :header-rows: 1
   :widths: 34 66

   * - Field
     - Content
   * - ``jvms[].pid``
     - The process ID in the initial PID namespace.
   * - ``jvms[].euid``
     - The effective user ID of the thread that mapped ``libjvm.so``.
   * - ``jvms[].started_unix_nano``
     - When the process started.
   * - ``jvms[].seen_unix_nano``
     - When it mapped ``libjvm.so``, or the time of the load for a JVM
       the load found running.
   * - ``jvms[].cgroup_id``
     - Its cgroup, which names the service or the container.
   * - ``jvms[].mnt_ns``
     - The inode number of its mount namespace.
   * - ``jvms[].libjvm``
     - ``{dev, ino}`` of the ``libjvm.so`` it mapped, which names the
       JDK.
   * - ``jvms[].agents``
     - Up to four agents, each ``{name, name_truncated, ino}``, the
       jar's file name cut to 39 bytes.
   * - ``jvms[].agents_known``
     - False for a JVM the load found running.
   * - ``jvms[].patched``
     - Whether ``agents`` names one. Absent for a JVM with
       ``agents_known`` false and no agent.
   * - ``jvms[].more_agents``
     - Whether it opened agents past the fourth.
   * - ``unpatched``
     - The number of JVMs known to have no agent.
   * - ``unknown``
     - The number of JVMs the load found running that have no agent
       recorded.
   * - ``overflow``
     - JVMs that found no free slot and are not listed. A JVM looks at
       the 16 slots its process ID selects.
   * - ``scan_skipped``
     - Processes the load could not read, which may be JVMs it does not
       list.

The object also has ``schema``, which is 1, and the ``upatch`` and
``map`` it was read from.

Where the two meet
~~~~~~~~~~~~~~~~~~

``java-watch`` knows nothing of Java upatches, and a load knows nothing
of ``java-watch``. They meet at one point: a JVM opens the agent's jar
to load the agent, and the agent opens each shield's jar to install it,
whether the JVM starts with the option or takes the agent from an
attach, and those opens are what ``jw_file_open`` records. The ``unpatched``
JVMs are the ones a Java upatch did not reach: started before the load
and not reached by the attach, started by something that is no user
manager, running in a container that does not see the jar, or started
with a ``JAVA_TOOL_OPTIONS`` that another file replaced.

The package's Beefile has a tree entry for ``java-watch`` without a
selector, so a signed upatch tree takes it to every node that syncs the
tree, beside the Java upatches it watches.

Two views of one JVM
--------------------

.. list-table::
   :header-rows: 1
   :widths: 24 38 38

   * -
     - The agent's properties
     - ``java-watch``
   * - Who writes it
     - The agent, in its JVM
     - BPF programs, in the kernel
   * - What it says
     - Every shield of this index runs or was skipped for the JVM's Java
       version, and each shield of this payload was installed
     - The JVM opened a sealed jar of this name
   * - Who reads it
     - ``upatch load``, through the attach listener
     - ``upatch map`` and the map export
   * - Who can forge it
     - The JVM's user
     - The JVM's user, by opening the jar without loading it. Nobody
       without runtime authority makes another file count: the seal
       label is checked in the kernel
   * - What it misses
     - A JVM without an attach listener cannot be asked
     - A JVM started before ``java-watch`` loaded, a JVM whose
       ``libjvm.so`` has another name

The jar an unload leaves is sealed and has the upatch's name. A JVM
that opens it, as one that starts with the agent's option from a user
manager older than the unload of ``java-agent``, is listed with it
although its ``premain`` did nothing, and has no property.

Where it stops
--------------

- A shield does what Java code in the JVM can do, and the application
  can undo it. It is a mitigation inside the application, not a boundary
  the kernel enforces (:ref:`R24 <tm-r24>` in :doc:`/security/threat-model`).
- A shield stays in a JVM that an unload, a purge or a key revocation
  does not reach, until the JVM restarts or ``java-agent`` is unloaded.
  The stub of the agent stays in every JVM that runs it, past the unload
  of ``java-agent``, until the JVM restarts; it runs no shield then.
- The index holds at most 1 MiB: 3196 shields at the longest names,
  255 bytes. A target loads at most 4096 upatches, and the index holds
  4095 shields whose names average 183 bytes or less, so the index
  fills first only with longer names. A load that would pass it is
  measured and stands, but the index and the options of
  ``/run/environment.d`` keep what they named before and the load prints
  ``cannot update /run/environment.d/shirudo.conf``: no JVM, running or
  started after, takes the shield.
- A load or an unload reaches a running JVM only while ``java-agent`` is
  loaded, and a load not at all when ``upatch load`` is given
  ``--no-java-attach``. A JVM whose agent runs takes it from ``apply``;
  one without the agent takes it only where it sees the agent's jar
  under its path, has an attach listener and allows a dynamic agent
  load.
- A retransform cannot add a field or a method, so taking a shield out
  restores the classes it changed only because a shield changes method
  bodies alone. What a shield did outside its ``Context`` is undone by
  its own ``uninstall()``, and a shield that leaks a thread or a
  provider there keeps it in the JVM until the JVM restarts.
- ``java-watch`` lists a JVM by the file name of its ``libjvm.so`` and
  an agent by an opened sealed jar. An opened jar says neither that the
  agent was installed nor that it still guards what it patched.
