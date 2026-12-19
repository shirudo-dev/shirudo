..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Tutorial
:audience: Operators, upatch authors

Hold JVMs to post-quantum TLS
=============================

In this tutorial you make every JVM on a target refuse a TLS handshake
whose key exchange has no Module-Lattice-Based Key-Encapsulation
Mechanism (ML-KEM), as a client and as a server, without changing an
application or the JDK. A session whose key exchange rests on an
elliptic curve alone can be recorded today and decrypted once a quantum
computer breaks that curve; a group with ML-KEM closes that for the
session keys. The ``java-pqc-tls`` package of
:src:`upatches/java-pqc-tls/` is a Java shield, which the ``java-agent``
upatch of :src:`upatches/java-agent/` installs in each JVM. In a JVM
that runs it, BouncyCastle's TLS provider takes the place of the JDK's,
code that asks for the JDK's provider by name gets BouncyCastle's too,
and the shield allows TLS 1.3 with a hybrid ML-KEM group only.

The JDK 25 of the test VM offers ``X25519MLKEM768`` first, but takes
X25519 alone, P-384 alone or TLS 1.2 from a peer that shares no hybrid
ML-KEM group with it. The shield refuses those peers.

Before you begin
----------------

- A shell that may lock memory, which ``shirudo`` does as it starts:

  .. code-block:: console

     operator$ sudo prlimit --pid $$ --memlock=unlimited:unlimited

  ``ulimit -l`` then prints ``unlimited``. Under a lower limit
  ``shirudo`` stops with ``hardening: cannot lock process memory``. The
  limit belongs to the shell: set it in each terminal you run the
  commands of this guide in.
- The local stack and the test VM, started from the root of your
  checkout, the settings of the stack in your operator shell and the
  target enrolled in the backend:

  .. code-block:: console

     operator$ make stack-up && make vm VM_NAME=quickstart
     operator$ . build/test-vm/stack/env
     operator$ make vm-enroll VM_NAME=quickstart

  The :doc:`set up the backend <backend>` guide explains the lines
  above, including the local Docker registry at ``127.0.0.1:15444``. To
  load the stack settings in any new operator shell, run
  ``. build/test-vm/stack/env`` again.
- A JDK of release 24 or later on the operator host, for ``javac`` and
  ``jar``, and network access from it to Maven Central, or to its
  mirror at ``maven-central.storage-download.googleapis.com``, for
  BouncyCastle and ASM.
- A root shell on the target, in which ``shirudo`` runs the runtime
  binary:

  .. code-block:: console

     operator$ make vm-ssh VM_NAME=quickstart

Watch what a JVM accepts
------------------------

1. Build the programs that make the handshakes:

   .. code-block:: console

      operator$ upatches/test/build.sh

   It writes ``upatches/test/pqcTlsProbe.jar``, a TLS client, from
   :src:`upatches/test/PqcTlsProbe.java`, and
   ``upatches/test/pqcTlsServer.jar``, a TLS server, from
   :src:`upatches/test/PqcTlsServer.java`. The target sees your checkout
   at ``/workspace/shirudo``, and files you change there stay in the VM.

2. Run the client against four OpenSSL servers on the target:

   .. code-block:: console

      target# sh /workspace/shirudo/testing/end2end/pqc_tls_jvm.sh client /workspace/shirudo/upatches/test/pqcTlsProbe.jar
      default any sun TLSv1.3 X25519MLKEM768
      default pinned sun TLSv1.3 X25519MLKEM768
      x25519 any sun TLSv1.3 X25519
      x25519 pinned sun TLSv1.3 X25519
      p384 any sun TLSv1.3 secp384r1
      p384 pinned sun TLSv1.3 secp384r1
      tls12 any sun TLSv1.2 -
      tls12 pinned sun TLSv1.2 -

   :src:`testing/end2end/pqc_tls_jvm.sh` starts the JVM as a service of
   a user manager, the way a JVM on a target gets the Java agent. The first
   word of a line is the server: ``default`` offers ``X25519MLKEM768``
   and ``X25519``, ``x25519`` and ``p384`` offer that group alone, and
   ``tls12`` offers TLS 1.2 at most. ``any`` is a handshake on the
   context any code gets, ``pinned`` one on a context that asks for the
   JDK's provider, ``SunJSSE``, by name. ``sun`` says that the JDK's
   provider ran the handshake. The last two words are the protocol and
   the group the server saw; a server of TLS 1.2 does not print its
   group. The JVM completes all eight.

3. Run the server against four OpenSSL clients of the same kinds:

   .. code-block:: console

      target# sh /workspace/shirudo/testing/end2end/pqc_tls_jvm.sh server /workspace/shirudo/upatches/test/pqcTlsServer.jar
      default server sun TLSv1.3 X25519MLKEM768
      x25519 server sun TLSv1.3 X25519
      p384 server sun TLSv1.3 secp384r1
      tls12 server sun TLSv1.2 X25519

   The server's key is an EC P-256 key, in a key manager of the JDK's
   default algorithm, ``SunX509``.

4. Start a client that keeps running, as a service of a separate user
   manager:

   .. code-block:: console

      target# sh /workspace/shirudo/testing/end2end/pqc_tls_jvm.sh resident-start /workspace/shirudo/upatches/test/pqcTlsProbe.jar

   ``pqc_tls_jvm.sh resident`` has it make the eight handshakes again.
   It stands for a service that runs through the load.

Build the packages
------------------

1. Copy the package, and the Java agent's package beside it, and give
   the first a tree entry:

   .. code-block:: console

      operator$ mkdir -p build/tutorial
      operator$ cp -R upatches/java-pqc-tls upatches/java-agent build/tutorial/
      operator$ cat >>build/tutorial/java-pqc-tls/Beefile <<'EOF'

      [upatches.tree]
      id = "java-pqc-tls"
      EOF

   :src:`upatches/java-pqc-tls/Beefile` ships without a tree entry, so
   that no tool publishes it to a tree before its operator decides to.
   The entry has no selector, so every target that follows the tree
   gets the shield.

2. Fetch BouncyCastle and ASM, and build the shield's jar:

   .. code-block:: console

      operator$ build/tutorial/java-pqc-tls/fetch-libs.sh
      ok bcprov-jdk18on-1.87.jar
      ok bcutil-jdk18on-1.87.jar
      ok bctls-jdk18on-1.87.jar
      ok asm-9.11.1.jar
      operator$ build/tutorial/java-pqc-tls/build.sh --jar-only

   ``fetch-libs.sh`` checks each jar against the digest
   :src:`upatches/java-pqc-tls/libs.sha256` pins. ``build.sh`` compiles
   against the shield API of the ``java-agent`` copy beside it and
   writes ``java-pqc-tls.jar``, which carries the libraries inside it.

3. Build the package:

   .. code-block:: console

      operator$ shirudo bpm build build/tutorial/java-pqc-tls --version 1.0.0 --keys-dir "$KEYS"
      /home/user/shirudo/java-pqc-tls-1.0.0.bee

   A Java upatch is a signed jar. Its unload directive replaces the jar
   on the target with a placeholder jar.

4. Build the package of the Java agent, which runs the shield:

   .. code-block:: console

      operator$ build/tutorial/java-agent/build.sh 1.0.0 --keys-dir "$KEYS"
      /home/user/shirudo/java-agent-1.0.0.bee

   :src:`upatches/java-agent/Beefile` has a tree entry, ``java-agent``,
   with no selector. A target runs no Java shield while ``java-agent``
   is not loaded.

Publish and deliver the shield
------------------------------

1. Push the two packages to a namespace of the registry, and keep the
   digests they print:

   .. code-block:: console

      operator$ shirudo bpm push java-pqc-tls-1.0.0.bee oci://127.0.0.1:15444/pqc/java-pqc-tls --keys-dir "$KEYS" --new-index
      oci://127.0.0.1:15444/pqc/java-pqc-tls:1.0.0 sha256:<java-pqc-tls digest>
      operator$ PQC_DIGEST=sha256:<java-pqc-tls digest>
      operator$ shirudo bpm push java-agent-1.0.0.bee oci://127.0.0.1:15444/pqc/java-agent --keys-dir "$KEYS" --new-index
      oci://127.0.0.1:15444/pqc/java-agent:1.0.0 sha256:<java-agent digest>
      operator$ AGENT_DIGEST=sha256:<java-agent digest>

   Your digests differ.

2. Append the two packages to the tree, the agent first:

   .. code-block:: console

      operator$ shirudo bpm tree append oci://127.0.0.1:15444/pqc/java-agent:1.0.0 --package-digest "$AGENT_DIGEST" "$TREE" --tree-id local-tree --keys-dir "$KEYS"
      oci://127.0.0.1:15444/shirudo/local-tree:stable sha256:<tree digest>
      operator$ shirudo bpm tree append oci://127.0.0.1:15444/pqc/java-pqc-tls:1.0.0 --package-digest "$PQC_DIGEST" "$TREE" --tree-id local-tree --keys-dir "$KEYS"
      oci://127.0.0.1:15444/shirudo/local-tree:stable sha256:<tree digest>

3. Wait for the target's next sync, at most 10 seconds on the test VM,
   and list its upatches:

   .. code-block:: console

      target# shirudo upatch list
      upatches (2):
        NAME                      LOADED  ARCHIVED  TYPE    KIND  PAYLOAD
        java-agent                yes     yes       load    java  <payload>
        java-pqc-tls              yes     yes       load    java  <payload>
      target# cat /run/shirudo-java/index
      shirudo-java-index 1
      agent <java-agent payload>
      shield java-pqc-tls <java-pqc-tls payload>
      target# cat /run/environment.d/shirudo.conf
      JAVA_TOOL_OPTIONS="${JAVA_TOOL_OPTIONS:+$JAVA_TOOL_OPTIONS }-javaagent:/run/shirudo-java/java-agent.jar=2:shirudo.agent=<index digest>"

   The target verified each jar as it verifies a BPF upatch and sealed
   it in ``/run/shirudo-java/``. It wrote the index of the shields, which
   names ``java-pqc-tls``, named ``java-agent`` in ``JAVA_TOOL_OPTIONS``
   for the user managers that start from here on, and had the JVMs
   already running load the agent. The value after the jar is the
   agent's property, with the digest of the index
   (:ref:`java-agents-property`).

Run the JVMs under the policy
-----------------------------

1. Run the client and the server again:

   .. code-block:: console

      target# sh /workspace/shirudo/testing/end2end/pqc_tls_jvm.sh client /workspace/shirudo/upatches/test/pqcTlsProbe.jar
      Picked up JAVA_TOOL_OPTIONS: -javaagent:/run/shirudo-java/java-agent.jar=2:shirudo.agent=<index digest>
      default any bc TLSv1.3 X25519MLKEM768
      default pinned bc TLSv1.3 X25519MLKEM768
      x25519 any refused
      x25519 pinned refused
      p384 any refused
      p384 pinned refused
      tls12 any refused
      tls12 pinned refused
      target# sh /workspace/shirudo/testing/end2end/pqc_tls_jvm.sh server /workspace/shirudo/upatches/test/pqcTlsServer.jar
      Picked up JAVA_TOOL_OPTIONS: -javaagent:/run/shirudo-java/java-agent.jar=2:shirudo.agent=<index digest>
      default server bc TLSv1.3 X25519MLKEM768
      x25519 server refused
      p384 server refused
      tls12 server refused

   ``bc`` says that BouncyCastle's provider ran the handshake, the
   pinned one too. The JVM completes a handshake only in TLS 1.3 with
   ``X25519MLKEM768`` and refuses the three other peers, as client and
   as server. The provider shows whether the shield ran. The group does
   not, because the JDK negotiates ``X25519MLKEM768`` itself with a peer
   that offers it.

2. Read what the agent and the shield print as the JVM starts:

   .. code-block:: console

      target# sh /workspace/shirudo/testing/end2end/guarded-jvm.sh /workspace/shirudo/upatches/test/pqcTlsProbe.jar | head -4
      Picked up JAVA_TOOL_OPTIONS: -javaagent:/run/shirudo-java/java-agent.jar=2:shirudo.agent=<index digest>
      OpenJDK 64-Bit Server VM warning: Sharing is only supported for boot loader classes because bootstrap classpath has been appended
      shirudo agent: started from /run/shirudo-java
      java-pqc-tls: BCJSSE is the first TLS provider, to load at the first TLS use, mode strict, SSLContext rewritten with the Class-File API

   ``strict`` is the default mode: hybrid groups and TLS 1.3 only. The
   shield loads BouncyCastle at the JVM's first TLS use, so a JVM that
   never uses TLS does not pay for it.
   :src:`upatches/java-pqc-tls/README.md` describes the modes and what
   each costs.

3. Ask the client that ran through the load:

   .. code-block:: console

      target# sh /workspace/shirudo/testing/end2end/pqc_tls_jvm.sh resident
      default any bc TLSv1.3 X25519MLKEM768
      default pinned bc TLSv1.3 X25519MLKEM768
      x25519 any refused
      x25519 pinned refused
      p384 any refused
      p384 pinned refused
      tls12 any refused
      tls12 pinned refused

   Its user manager read ``environment.d`` before the load, so the JVM
   started without the agent. The load had it load the agent through
   its attach listener (:ref:`java-agents-running`), the agent installed
   the shield, and the JVM refuses the same three peers. An attach reaches the TLS contexts a JVM makes
   after it, and the probe makes one for each handshake. A service that
   keeps a context it made before the load takes the policy fully when
   it restarts, as :src:`upatches/java-pqc-tls/README.md` says.

4. Load the tree into the backend and read the target's checks:

   .. code-block:: console

      operator$ tools/backend/jobs/tree-ingest --shirudo "$PWD/shirudo" --cert "$KEYS/cert.der" "$TREE"
      tree-ingest: loaded local-tree generation 2 (operations: 2, fixes: 0)
      operator$ docker exec -i shirudo-dev-clickhouse clickhouse-client --query "SYSTEM REFRESH VIEW shirudo.node_status_mv; SYSTEM WAIT VIEW shirudo.node_status_mv"
      operator$ docker exec -i shirudo-dev-clickhouse clickhouse-client --query "SELECT arrayJoin(log) FROM shirudo.node_status"
      1 signed: pass, enrolled, 0 rejected in the last hour
      2 fresh: pass, last record 1 s ago
      3 reported: FAIL, verdict ok, cond 0x5555, flags 0, tamper +58, build 63e9e230
      4 chain: pass, root 18dabaaa
      5 head: pass, seq 2 of 2, generation 2
      6 set: pass, 2 loaded
      7 peers: no peers, 1 in group

   Checks 4 to 6 say that the target is at the head of the tree and runs
   the two upatches it leaves loaded. Check 3 fails here because the
   target's tamper counters rose after its first record: a user manager
   tries ``bpf()`` as it starts, which shirudo refuses and counts.
   :doc:`/operate/backend/read/status` says how each check reads a record.

Take the shield back
--------------------

1. Append a delete for the shield's package:

   .. code-block:: console

      operator$ shirudo bpm tree append oci://127.0.0.1:15444/pqc/java-pqc-tls:1.0.0 --package-digest "$PQC_DIGEST" "$TREE" --tree-id local-tree --keys-dir "$KEYS" --op delete
      oci://127.0.0.1:15444/shirudo/local-tree:stable sha256:<tree digest>

2. After the next sync, run the client again:

   .. code-block:: console

      target# shirudo upatch list
      upatches (1):
        NAME                      LOADED  ARCHIVED  TYPE    KIND  PAYLOAD
        java-agent                yes     yes       load    java  <payload>
      target# sh /workspace/shirudo/testing/end2end/pqc_tls_jvm.sh client /workspace/shirudo/upatches/test/pqcTlsProbe.jar
      default any sun TLSv1.3 X25519MLKEM768
      default pinned sun TLSv1.3 X25519MLKEM768
      x25519 any sun TLSv1.3 X25519
      x25519 pinned sun TLSv1.3 X25519
      p384 any sun TLSv1.3 secp384r1
      p384 pinned sun TLSv1.3 secp384r1
      tls12 any sun TLSv1.2 -
      tls12 pinned sun TLSv1.2 -

   The unload took the shield out of the index. A JVM started from here
   on runs ``java-agent`` without it, and the JDK's TLS.

3. Ask the client that kept running:

   .. code-block:: console

      target# sh /workspace/shirudo/testing/end2end/pqc_tls_jvm.sh resident
      default any sun TLSv1.3 X25519MLKEM768
      default pinned sun TLSv1.3 X25519MLKEM768
      x25519 any sun TLSv1.3 X25519
      x25519 pinned sun TLSv1.3 X25519
      p384 any sun TLSv1.3 secp384r1
      p384 pinned sun TLSv1.3 secp384r1
      tls12 any sun TLSv1.2 -
      tls12 pinned sun TLSv1.2 -

   The unload had the JVM load the agent again, and the agent took the
   shield out: ``SunJSSE`` is the first provider again and the pin
   rewrite is gone. The probe makes a context for each handshake. A
   context or a connection made while the shield ran stays on
   BouncyCastle until the JVM restarts.

4. Stop it:

   .. code-block:: console

      target# sh /workspace/shirudo/testing/end2end/pqc_tls_jvm.sh resident-stop

Tear down
---------

The guides share the stack, the VM and the tree: skip this section to
go on to another one.

1. Remove the VM, the stack and the files of this guide:

   .. code-block:: console

      operator$ make vm-stop VM_NAME=quickstart
      operator$ make vm-clean VM_NAME=quickstart
      operator$ make stack-down
      operator$ rm -r build/tutorial/java-pqc-tls build/tutorial/java-agent java-pqc-tls-1.0.0.bee java-agent-1.0.0.bee

   Stopping the VM ends the target shell. The VM's disk and TPM state,
   the registry with the tree in it, the backend's tables and the CA are
   gone. The first lines of this guide start again from nothing.

Next steps
----------

- :src:`upatches/java-pqc-tls/README.md` describes how the shield takes
  the place of the JDK's provider, its modes, what it costs a JVM, the
  tests and its limits.
- :doc:`/upatches/write/java-agents` describes how a target delivers a
  Java upatch to its JVMs.
- :doc:`post-quantum-tls` holds an OpenSSL server to the same key
  exchanges with a BPF upatch.
- :doc:`/upatches/publish/publishing` describes the tree, its selectors
  and its segments.
