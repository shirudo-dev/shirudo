..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Tutorial
:audience: Operators, upatch authors

Live patch a kernel and a JVM
=============================

In this tutorial you close two vulnerabilities on a running target with
upatches, without a reboot and without replacing the kernel or the JDK.
Both vulnerabilities are well documented, and their fixes have been
published for some time.

The first is Copy Fail (CVE-2026-31431), a vulnerability in the
kernel's ``AF_ALG`` sockets. A BPF upatch refuses the zero-copy splice
into such a socket that the exploit builds on, and every other use of
the socket goes on as before. The second is java2shell
(CVE-2026-114938), an exploit of the JDK's Base64 decoder. A Java shield
checks the decoder's input and refuses only input with the structure
that the JDK's fix describes. The ``java-agent`` upatch runs it in the
target's JVMs.

You publish both upatches as packages, append them to the upatch tree
the target follows and watch the target pull them. At the end you
delete both from the tree, as you would once kernel and JDK updates
with the fixes are rolled out. This guide calls such a upatch a shield.
Both shields ship in :src:`upatches/`, and the end-to-end CI tests them.

Before you begin
----------------

- A shell that may lock memory, which ``shirudo`` does as it starts:

  .. code-block:: console

     operator$ sudo prlimit --pid $$ --memlock=unlimited:unlimited

  ``ulimit -l`` then prints ``unlimited``. Under a lower limit
  ``shirudo`` stops with ``hardening: cannot lock process memory``, and
  ``make vm`` with ``the bundle's shirudo does not run here``. The limit
  belongs to the shell: set it in each terminal you run the commands of
  this guide in.
- The local stack and the test VM, started from the root of your
  checkout, the settings of the stack in your operator shell and the
  target enrolled in the backend:

  .. code-block:: console

     operator$ make stack-up && make vm VM_NAME=quickstart
     operator$ . build/test-vm/stack/env
     operator$ make vm-enroll VM_NAME=quickstart

  The :doc:`set up the backend <backend>` guide explains the lines above, including the local Docker registry
  at ``127.0.0.1:15444``. The :doc:`publish and install a package <publish-package>` guide
  describes pushing packages to a standalone registry. To load the stack
  settings in any new operator shell, run ``. build/test-vm/stack/env`` again.

- ``jq`` on the operator host
- A root shell on the target, in which ``shirudo`` runs the runtime
  binary:

  .. code-block:: console

     operator$ make vm-ssh VM_NAME=quickstart

- An x86-64 host, for the second part: the Base64 flaw is in the
  decoder's AVX-512 code, and the package selects that architecture
- A JDK of release 24 or later on the operator host, for ``javac`` and
  ``jar``

Reproduce both flaws
--------------------

1. Run the probe for CVE-2026-31431 on the target:

   .. code-block:: console

      target# python3 /workspace/shirudo/upatches/kernel-cve/sources/cve-2026-31431-crypto-algif-aead-copy-fail/reproducer/cve-2026-31431-splice-probe.py
      SPLICE_OK

   The probe sends to an ``AF_ALG`` socket once with a copy, then
   splices data from a pipe into it without a copy, the step the exploit
   of the CVE builds on. ``SPLICE_OK`` says the kernel took both. The
   target sees your checkout at ``/workspace/shirudo``, and files you
   change there stay in the VM.

2. Build a program that feeds the Base64 decoder the crafted input:

   .. code-block:: console

      operator$ upatches/test/build.sh

   It writes ``upatches/test/badDecoder.jar`` from
   :src:`upatches/test/BadDecoder.java`.

3. Run it on the target in a JVM that a user manager starts:

   .. code-block:: console

      target# sh /workspace/shirudo/testing/end2end/guarded-jvm.sh /workspace/shirudo/upatches/test/badDecoder.jar
      badDecoder: no guard, the JDK refused: Last unit does not have enough valid bits
      status 1

   The input reaches the decoder of the JDK. This JDK is not vulnerable
   and refuses the input itself; a vulnerable one writes past the
   destination array. :src:`testing/end2end/guarded-jvm.sh` creates a
   user, starts a user manager for it and runs the jar in a service of
   that manager, which is how a JVM comes to load the Java agent of a
   target: :doc:`/upatches/write/java-agents` explains why.

Publish the shields
-------------------

1. Build both packages and push them to one namespace of the registry:

   .. code-block:: console

      operator$ mkdir -p build/tutorial
      operator$ tools/put-shields --version 1.0.0 --keys-dir "$KEYS" --catalog build/tutorial/shields.json --new-index oci://127.0.0.1:15444/live-patching upatches/kernel-cve/cve-2026-31431-alg-splice-block.bee upatches/java-agent upatches/java-base64
      put-shields: pushed oci://127.0.0.1:15444/live-patching/cve-2026-31431-alg-splice-block:1.0.0 sha256:907fd7f79f14e3d2d869ba5d7bb140cd16dee131ec3b3b1d68aca686a049994f
      shirudo bpm tree append oci://127.0.0.1:15444/live-patching/cve-2026-31431-alg-splice-block:1.0.0 --package-digest sha256:907fd7f79f14e3d2d869ba5d7bb140cd16dee131ec3b3b1d68aca686a049994f oci://<registry>/<tree> --tree-id <tree-id>
      put-shields: pushed oci://127.0.0.1:15444/live-patching/java-agent:1.0.0 sha256:<java-agent digest>
      shirudo bpm tree append oci://127.0.0.1:15444/live-patching/java-agent:1.0.0 --package-digest sha256:<java-agent digest> oci://<registry>/<tree> --tree-id <tree-id>
      put-shields: pushed oci://127.0.0.1:15444/live-patching/java-base64:1.0.0 sha256:<java-base64 digest>
      shirudo bpm tree append oci://127.0.0.1:15444/live-patching/java-base64:1.0.0 --package-digest sha256:<java-base64 digest> oci://<registry>/<tree> --tree-id <tree-id>

   :src:`tools/put-shields` runs ``shirudo bpm build`` and ``shirudo bpm
   push`` for each package, which sign the upatches and the namespace's
   index with the key in ``KEYS``. For each package it prints the
   ``shirudo bpm tree append`` command that takes it into a tree, by its
   reference and the digest of its manifest. Your digests differ.
   ``java-agent`` is the Java agent that runs every Java shield a target
   loads; without it in the tree, a target loads ``java-base64`` and no
   JVM runs it.

2. Keep the three digests for the commands below:

   .. code-block:: console

      operator$ CVE_DIGEST=$(jq -r 'first(.shields[] | select(.package == "cve-2026-31431-alg-splice-block")).manifest_digest' build/tutorial/shields.json)
      operator$ AGENT_DIGEST=$(jq -r 'first(.shields[] | select(.package == "java-agent")).manifest_digest' build/tutorial/shields.json)
      operator$ JAVA_DIGEST=$(jq -r 'first(.shields[] | select(.package == "java-base64")).manifest_digest' build/tutorial/shields.json)

   The catalog ``put-shields`` wrote holds, for each package, the
   ``sha256:`` value its command printed after ``--package-digest``.

3. Tell the backend that the shields are available:

   .. code-block:: console

      operator$ tools/backend/jobs/shields-put build/tutorial/shields.json
      shields-put: oci://127.0.0.1:15444/live-patching/cve-2026-31431-alg-splice-block:1.0.0 cve-2026-31431-alg-splice-block (CVE-2026-31431)
      shields-put: oci://127.0.0.1:15444/live-patching/java-agent:1.0.0 java-agent (no advisory)
      shields-put: oci://127.0.0.1:15444/live-patching/java-base64:1.0.0 java-base64 (CVE-2026-114938)
      shields-put: loaded shields: 3

   ``--catalog`` had ``put-shields`` write what it pushed, with the
   advisories each shield mitigates, and
   :doc:`/operate/backend/run/jobs/shields-put` loads that file. xtop
   lists the three in its shields view. Nothing runs on the target yet: a
   published package reaches a target only through the tree.

Block the kernel flaw
---------------------

1. Append the kernel shield to the tree:

   .. code-block:: console

      operator$ shirudo bpm tree append oci://127.0.0.1:15444/live-patching/cve-2026-31431-alg-splice-block:1.0.0 --package-digest "$CVE_DIGEST" "$TREE" --tree-id local-tree --keys-dir "$KEYS"
      oci://127.0.0.1:15444/shirudo/local-tree:stable sha256:b13473fa4bdff594dd39f948e5d19fc4276fd3363ace67ab80b5ba0849efbebe

   The tree is a signed list of operations. This one says ``add`` with
   the upatch's payload digest and its selector, which reads the kernel
   configuration: only a target built with
   ``CONFIG_CRYPTO_USER_API_AEAD`` loads it.

2. Wait for the target's next sync, at most 10 seconds on the test VM,
   and list its upatches:

   .. code-block:: console

      target# shirudo upatch list
      upatches (1):
        NAME                             LOADED  ARCHIVED  TYPE    KIND  PAYLOAD
        cve-2026-31431-alg-splice-block  yes     yes       load    bpf   42dc3be289a0f3d7..

   ``shirudo-bpm-tree-sync.timer`` ran ``shirudo bpm tree sync``, which
   fetched the tree, verified its signature against the sealed keyring,
   pulled the package and loaded the upatch through the signed loader,
   with the load extended into the TPM register. You ran no command on
   the target.

3. Run the probe again:

   .. code-block:: console

      target# python3 /workspace/shirudo/upatches/kernel-cve/sources/cve-2026-31431-crypto-algif-aead-copy-fail/reproducer/cve-2026-31431-splice-probe.py
      SPLICE_BLOCKED

   The upatch refuses the splice in an LSM hook, and every other use of
   the socket goes on as before. The kernel is the one that booted.

4. Load the tree into the backend and read the target's checks:

   .. code-block:: console

      operator$ tools/backend/jobs/tree-ingest --shirudo "$PWD/shirudo" --cert "$KEYS/cert.der" "$TREE"
      tree-ingest: loaded local-tree generation 1 (operations: 1, fixes: 1)
      operator$ docker exec -i shirudo-dev-clickhouse clickhouse-client --query "SYSTEM REFRESH VIEW shirudo.node_status_mv; SYSTEM WAIT VIEW shirudo.node_status_mv"
      operator$ docker exec -i shirudo-dev-clickhouse clickhouse-client --query "SELECT arrayJoin(log) FROM shirudo.node_status"
      1 signed: pass, enrolled, 0 rejected in the last hour
      2 fresh: pass, last record 7 s ago
      3 reported: FAIL, verdict ok, cond 0x5555, flags 0, tamper +22, build 63e9e230
      4 chain: pass, root 4bceeb7c
      5 head: pass, seq 1 of 1, generation 1
      6 set: pass, 1 loaded
      7 peers: no peers, 1 in group

   :doc:`/operate/backend/run/jobs/tree-ingest` reads the tree as a
   target does. Checks 4 to 6 then hold the target's keepalive against
   it: the target is at operation 1 of 1 and runs the one upatch that
   operation leaves loaded. Check 3 fails here because the target's
   tamper counters rose after its first record;
   :doc:`/operate/backend/read/status` says how each check reads a
   record.

Guard the JVM
-------------

1. Append the Java agent, then the Java shield:

   .. code-block:: console

      operator$ shirudo bpm tree append oci://127.0.0.1:15444/live-patching/java-agent:1.0.0 --package-digest "$AGENT_DIGEST" "$TREE" --tree-id local-tree --keys-dir "$KEYS"
      operator$ shirudo bpm tree append oci://127.0.0.1:15444/live-patching/java-base64:1.0.0 --package-digest "$JAVA_DIGEST" "$TREE" --tree-id local-tree --keys-dir "$KEYS"

   Each command prints the tree's new head, as the append of the kernel
   shield did.

2. After the next sync, list the target's upatches:

   .. code-block:: console

      target# shirudo upatch list
      upatches (3):
        NAME                             LOADED  ARCHIVED  TYPE    KIND  PAYLOAD
        cve-2026-31431-alg-splice-block  yes     yes       load    bpf   42dc3be289a0f3d7..
        java-agent                       yes     yes       load    java  <payload>
        java-base64                      yes     yes       load    java  <payload>

   A Java upatch is a signed jar. The target verified each as it
   verifies a BPF upatch and sealed the jar. It wrote the sealed index
   of shields, which names ``java-base64``, named ``java-agent`` in
   ``JAVA_TOOL_OPTIONS`` for the JVMs that start from here on, and had
   the JVMs already running load the agent, which installs every shield
   the index names.

3. Run the crafted input again:

   .. code-block:: console

      target# sh /workspace/shirudo/testing/end2end/guarded-jvm.sh /workspace/shirudo/upatches/test/badDecoder.jar
      Picked up JAVA_TOOL_OPTIONS: -javaagent:/run/shirudo-java/java-agent.jar=2:shirudo.agent=<index digest>
      OpenJDK 64-Bit Server VM warning: Sharing is only supported for boot loader classes because bootstrap classpath has been appended
      shirudo agent: started from /run/shirudo-java
      Base64 guard installed on java.util.Base64$Decoder.decode0
      Base64 guard rejected candidate: length=66, padding=1, remainder=2, alphabet=standard
      badDecoder: refused by the guard
      status 0

   The shield refuses the input before the decoder of the JDK sees it.
   The JDK and the application's jar are unchanged.

Take the shields back
---------------------

1. Append a delete for each shield and for the Java agent:

   .. code-block:: console

      operator$ shirudo bpm tree append oci://127.0.0.1:15444/live-patching/java-base64:1.0.0 --package-digest "$JAVA_DIGEST" "$TREE" --tree-id local-tree --keys-dir "$KEYS" --op delete
      operator$ shirudo bpm tree append oci://127.0.0.1:15444/live-patching/java-agent:1.0.0 --package-digest "$AGENT_DIGEST" "$TREE" --tree-id local-tree --keys-dir "$KEYS" --op delete
      operator$ shirudo bpm tree append oci://127.0.0.1:15444/live-patching/cve-2026-31431-alg-splice-block:1.0.0 --package-digest "$CVE_DIGEST" "$TREE" --tree-id local-tree --keys-dir "$KEYS" --op delete

   The tree only grows: a delete is one more signed operation, and the
   adds stay on record before it.

2. After the next sync, check that the target unloaded all three:

   .. code-block:: console

      target# shirudo upatch list
      upatches (0):
        none
      target# sh /workspace/shirudo/testing/end2end/guarded-jvm.sh /workspace/shirudo/upatches/test/badDecoder.jar
      badDecoder: no guard, the JDK refused: Last unit does not have enough valid bits
      status 1
      target# python3 /workspace/shirudo/upatches/kernel-cve/sources/cve-2026-31431-crypto-algif-aead-copy-fail/reproducer/cve-2026-31431-splice-probe.py
      SPLICE_OK

   Each unload ran the signed unload directive of its package and is in
   the TPM register like the load.

3. Load the tree into the backend again and read the checks:

   .. code-block:: console

      operator$ tools/backend/jobs/tree-ingest --shirudo "$PWD/shirudo" --cert "$KEYS/cert.der" "$TREE"
      tree-ingest: loaded local-tree generation 6 (operations: 6, fixes: 2)
      operator$ docker exec -i shirudo-dev-clickhouse clickhouse-client --query "SYSTEM REFRESH VIEW shirudo.node_status_mv; SYSTEM WAIT VIEW shirudo.node_status_mv"
      operator$ docker exec -i shirudo-dev-clickhouse clickhouse-client --query "SELECT arrayJoin(log) FROM shirudo.node_status"
      1 signed: pass, enrolled, 0 rejected in the last hour
      2 fresh: pass, last record 7 s ago
      3 reported: FAIL, verdict ok, cond 0x5555, flags 0, tamper +50, build 63e9e230
      4 chain: pass, root bf2aa1ff
      5 head: pass, seq 6 of 6, generation 6
      6 set: pass, 0 loaded
      7 peers: no peers, 1 in group

   The target is at operation 6 of 6 with nothing loaded, which is what
   three adds and three deletes leave.

Tear down
---------

The guides share the stack, the VM and the tree: skip this section to
go on to another one.

1. Remove the VM, the stack and the files of this guide:

   .. code-block:: console

      operator$ make vm-stop VM_NAME=quickstart
      operator$ make vm-clean VM_NAME=quickstart
      operator$ make stack-down
      operator$ rm build/tutorial/shields.json

   Stopping the VM ends the target shell. The VM's disk and TPM state,
   the registry with the tree in it, the backend's tables and the CA
   are gone. The first lines of this guide start again from nothing.

Next steps
----------

- :doc:`/upatches/learn/kernel-fix-tutorial` writes a upatch for a
  kernel CVE, from the fix to the published package.
- :doc:`/upatches/learn/block-tutorial` writes a upatch like the Copy
  Fail shield, from the fix to a refused splice.
- :doc:`/upatches/write/java-agents` explains Java upatches and which
  JVMs load them.
- :doc:`/upatches/publish/publishing` describes the tree, its selectors
  and its segments.
- :doc:`/operate/backend/read/exposure` shows which nodes run a vulnerable
  package or kernel and which shield covers them.
- :doc:`system-hardening` and :doc:`runtime-observability` use the same
  tree for a sandbox and for observability.
