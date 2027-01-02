..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Tutorial
:audience: Operators, upatch authors

Sandbox a vulnerable Apache server
==================================

In this tutorial you put Apache in an application sandbox. If PHP2Shell
or another vulnerability gives an attacker control of the server
process, the sandbox limits what the attacker can do with it, on the
host and in the network. Its rules decide which programs the server
executes, which networks it connects to and which files it may create
or write. You then request a script on the site that does what an
attacker would do next: plant a PHP script, run a command and connect
to a server on the internet, 1.1.1.1 port 80.

The sandbox is two packages of :src:`upatches/app-sandbox/`, delivered
through the upatch tree: ``app-sandbox`` holds the programs and labels
the application's files, and ``app-sandbox-policy`` holds the rules you
write, which you can change without touching the programs. The
application is not changed, restarted with other options or wrapped: the
rules apply to every task that executes its file.

The rules package ships example rules for Apache httpd, PHP-FPM and
nginx. This workflow uses those for Apache httpd. The policy can be
further scoped or relaxed as needed in individual environments.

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

  The :doc:`set up the backend <backend>` guide explains the lines above, including the local Docker
  registry at ``127.0.0.1:15444``. The :doc:`publish and install a package <publish-package>` guide
  describes pushing packages to a standalone registry. To load the stack
  settings in any new operator shell, run ``. build/test-vm/stack/env`` again.

- ``jq`` on the operator host
- A root shell on the target, in which ``shirudo`` runs the runtime
  binary:

  .. code-block:: console

     operator$ make vm-ssh VM_NAME=quickstart
- Docker on the operator host, also for the image of the web server

Install the web server
----------------------

1. Build the image of the web server and write its file system to an
   archive:

   .. code-block:: console

      operator$ mkdir -p build/tutorial
      operator$ upatches/app-sandbox/demo/build.sh build/tutorial/apache-php.tar
      shirudo-app-sandbox-demo -> build/tutorial/apache-php.tar

   :src:`upatches/app-sandbox/demo/` holds the image: Apache httpd with
   PHP, as the official ``php:8.4-apache`` image builds it, a TLS site on
   port 8443 and two scripts. The first build pulls that image. PHP runs
   inside the Apache processes here, so the ``apache`` sandbox of the
   package is the one that applies; where PHP-FPM runs the scripts, its
   processes are in the ``php-fpm`` sandbox.

2. Unpack the archive on the target:

   .. code-block:: console

      target# sh /workspace/shirudo/upatches/app-sandbox/demo/apache.sh install /workspace/shirudo/build/tutorial/apache-php.tar

   :src:`upatches/app-sandbox/demo/apache.sh` unpacks the image under
   ``/var/lib/app-sandbox-demo``, to run Apache from there in a chroot,
   since the target has no Docker. It also makes ``/usr/sbin/apache2`` a
   hard link to the server's binary: that is the path the package names,
   and a hard link is the same file. The target sees your checkout at
   ``/workspace/shirudo``, and files you change there stay in the VM.
   Apache does not run yet.

Publish and deliver the sandbox
-------------------------------

1. Build the two packages as they ship and push them to a namespace of
   the registry:

   .. code-block:: console

      operator$ tools/put-shields --version 1.0.0 --keys-dir "$KEYS" --catalog build/tutorial/sandbox.json --new-index oci://127.0.0.1:15444/hardening upatches/app-sandbox
      put-shields: pushed oci://127.0.0.1:15444/hardening/app-sandbox:1.0.0 sha256:ced427927a5e07af2fe49cb04bd95c34ba150c65d2fe4dfb4e1c130d97f997ef
      shirudo bpm tree append oci://127.0.0.1:15444/hardening/app-sandbox:1.0.0 --package-digest sha256:ced427927a5e07af2fe49cb04bd95c34ba150c65d2fe4dfb4e1c130d97f997ef oci://<registry>/<tree> --tree-id <tree-id>
      put-shields: pushed oci://127.0.0.1:15444/hardening/app-sandbox-policy:1.0.0 sha256:60c1eaadd78c7f2305607c020fedf044bcff9b17e1c171e855bc9c6de47c92d7
      shirudo bpm tree append oci://127.0.0.1:15444/hardening/app-sandbox-policy:1.0.0 --package-digest sha256:60c1eaadd78c7f2305607c020fedf044bcff9b17e1c171e855bc9c6de47c92d7 oci://<registry>/<tree> --tree-id <tree-id>

   :src:`upatches/app-sandbox/Beefile` builds the programs and names the
   files of each sandbox by path, ``/usr/sbin/apache2`` among those of
   ``apache``. :src:`upatches/app-sandbox/policy/sandbox.toml` gives each
   sandbox its rules. The tasks of ``apache`` execute no file but their
   own, connect and send only to loopback and private networks, and
   create, rename and open for writing no file whose name ends in
   ``.php``. The ``app-sandbox-policy`` package of
   :src:`upatches/app-sandbox/policy/` compiles the rules into a config
   upatch: a upatch without programs whose
   ``.rodata`` the target puts into a slot of the ``app-sandbox`` upatch
   (:doc:`/upatches/write/config-upatches`). Both are signed with your
   key, so nobody on the target can change the rules.
   :src:`tools/put-shields` prints the command that appends each package
   to a tree. Your digests differ.

2. Keep the digests and tell the backend that the packages are
   available:

   .. code-block:: console

      operator$ SANDBOX_DIGEST=$(jq -r '.shields[0].manifest_digest' build/tutorial/sandbox.json)
      operator$ POLICY_DIGEST=$(jq -r '.shields[1].manifest_digest' build/tutorial/sandbox.json)
      operator$ tools/backend/jobs/shields-put build/tutorial/sandbox.json
      shields-put: oci://127.0.0.1:15444/hardening/app-sandbox:1.0.0 app-sandbox (no advisory)
      shields-put: oci://127.0.0.1:15444/hardening/app-sandbox-policy:1.0.0 app-sandbox-policy (CVE-2026-109618, CVE-2026-109619, CVE-2026-115560, CVE-2026-123007, CVE-2026-123633)
      shields-put: loaded shields: 2

   The catalog ``put-shields`` wrote holds the ``sha256:`` values its
   commands printed after ``--package-digest``. The backend lists the
   rules package with the advisories its ``Beefile`` names as the
   ones it mitigates, because the programs alone restrict nothing.

3. Append the programs to the tree:

   .. code-block:: console

      operator$ shirudo bpm tree append oci://127.0.0.1:15444/hardening/app-sandbox:1.0.0 --package-digest "$SANDBOX_DIGEST" "$TREE" --tree-id local-tree --keys-dir "$KEYS"
      oci://127.0.0.1:15444/shirudo/local-tree:stable sha256:3caedfb1e9b9fff76f0c32c0e32ab1b3a986ef6fb86b3737eddf618bf976e119

   The tree is a signed list of operations, and this one says ``add``
   with the upatch's payload digest. The package has no selector, so
   every target that follows the tree loads it. A target refuses the
   rules while the programs are not loaded, so the programs go first.

4. Wait for the target's next sync, at most 10 seconds on the test VM,
   and list its upatches:

   .. code-block:: console

      target# shirudo upatch list
      upatches (1):
        NAME                      LOADED  ARCHIVED  TYPE    KIND  PAYLOAD
        app-sandbox               yes     yes       load    bpf   c000e3c13cc34503..

5. Read the label the load put on the server's binary:

   .. code-block:: console

      target# python3 -c 'import os; print(os.getxattr("/usr/sbin/apache2", "security.bpf.shirudo.policy").hex())'
      0100000000000000

   When the target loads the upatch, shirudo labels the files the
   ``Beefile`` names with the bit of their policy, ``0x1`` for
   ``apache``. A task that executes a labeled file carries the bit from
   then on, as do the tasks it starts. Only shirudo sets or removes the
   label; :doc:`/internals/seal` describes it. The slot of the rules is
   still empty, and the programs restrict nothing without rules.

6. Append the rules to the tree:

   .. code-block:: console

      operator$ shirudo bpm tree append oci://127.0.0.1:15444/hardening/app-sandbox-policy:1.0.0 --package-digest "$POLICY_DIGEST" "$TREE" --tree-id local-tree --keys-dir "$KEYS"
      oci://127.0.0.1:15444/shirudo/local-tree:stable sha256:e50c6ff9377bb644a0c596d360d1c2a3679a164b1b7647a87361fc1b891b3850

7. After the next sync, list the upatches again:

   .. code-block:: console

      target# shirudo upatch list
      upatches (2):
        NAME                      LOADED  ARCHIVED  TYPE    KIND  PAYLOAD
        app-sandbox-policy        yes     yes       load    bpf   ff2fb49ef398f71f..
        app-sandbox               yes     yes       load    bpf   c000e3c13cc34503..

   ``app-sandbox`` keeps the payload it loaded with, because the rules
   load into its slot and leave its programs as they are.

Run the server in its sandbox
-----------------------------

1. Start Apache:

   .. code-block:: console

      target# sh /workspace/shirudo/upatches/app-sandbox/demo/apache.sh start

   Apache executes the labeled binary and is in the ``apache`` sandbox
   from its first instruction, with every worker it starts.

2. Request a page of the site:

   .. code-block:: console

      target# curl --silent --insecure https://127.0.0.1:8443/index.php
      GET get=0 post=0

   The site answers as it does without a sandbox.

3. Request the script that does what an attacker does next:

   .. code-block:: console

      target# curl --silent --insecure https://127.0.0.1:8443/attack.php
      write note.txt: ok
      write shell.php: refused
      rename note.txt note.php: refused
      mkdir d.php: refused
      run a command: did not run
      connect 127.0.0.1 port 8443: ok
      connect 1.1.1.1 port 80: errno 13
      target# ls /var/lib/app-sandbox-demo/var/www/html/uploads
      data.txt
      note.txt

   :src:`upatches/app-sandbox/demo/htdocs/attack.php` stands for a
   vulnerability that lets a request run PHP of the attacker's choice. In
   the site's upload directory it writes a text file, as the site does,
   and then a script the server would run on the next request, renames
   the text file to a script, runs a command and connects to a host on
   the internet. The site's own write and its connection to the target
   go through. The script cannot be planted, the command does not run
   and the connection to the internet ends in ``EACCES``, errno 13,
   although Apache started as root. Neither Apache nor PHP was changed
   or configured for it.

4. Load the tree into the backend and read the target's checks:

   .. code-block:: console

      operator$ tools/backend/jobs/tree-ingest --tenant acme --shirudo "$PWD/shirudo" --cert "$KEYS/cert.der" "$TREE"
      tree-ingest: loaded local-tree of tenant acme generation 2 (operations: 2, fixes: 2)
      operator$ docker exec -i shirudo-dev-clickhouse clickhouse-client --query "SYSTEM REFRESH VIEW shirudo.node_status_mv; SYSTEM WAIT VIEW shirudo.node_status_mv"
      operator$ docker exec -i shirudo-dev-clickhouse clickhouse-client --query "SELECT arrayJoin(log) FROM shirudo.node_status"
      1 signed: pass, enrolled, 0 rejected in the last hour
      2 fresh: pass, last record 4 s ago
      3 reported: pass, verdict ok, cond 0x5555, flags 0, tamper +0, build 5e36f945
      4 chain: pass, root 0df8a7f4
      5 head: pass, seq 2 of 2, generation 2
      6 set: pass, 2 loaded
      7 peers: no peers, 1 in group

   The target enrolled under the tenant ``acme``, and ``--tenant`` loads
   the tree for that tenant's nodes. Checks 4 to 6 say that the target is
   at the head of the tree and runs the two upatches it leaves loaded;
   :doc:`/operate/backend/read/status` says how each check reads a record.

Change the rules
----------------

Say the site has to reach one host on the internet, ``1.1.1.1``. You
change the rules alone; the programs, the labels and Apache stay as they
are.

1. Copy the rules and add the host to the network of ``apache``:

   .. code-block:: console

      operator$ sed '/^\[sandbox.apache\]$/,/^network/s|"@localnet"\]|"@localnet", "1.1.1.1/32"]|' upatches/app-sandbox/policy/sandbox.toml >build/tutorial/sandbox.toml
      operator$ diff upatches/app-sandbox/policy/sandbox.toml build/tutorial/sandbox.toml
      26c26
      < network = ["@localnet"]
      ---
      > network = ["@localnet", "1.1.1.1/32"]

   The ``network`` of ``[sandbox.apache]`` gains the host; that of
   ``php-fpm`` stays as it was.

2. Build version 1.0.1 of the rules package from 1.0.0 with these rules,
   and push it:

   .. code-block:: console

      operator$ shirudo bpm config update --base-package oci://127.0.0.1:15444/hardening/app-sandbox-policy:1.0.0 --base-digest "$POLICY_DIGEST" --version 1.0.1 --rodata-input sandbox=build/tutorial/sandbox.toml --keys-dir "$KEYS"
      /home/user/shirudo/app-sandbox-policy-1.0.1.bee
      operator$ shirudo bpm push app-sandbox-policy-1.0.1.bee oci://127.0.0.1:15444/hardening/app-sandbox-policy --keys-dir "$KEYS"
      oci://127.0.0.1:15444/hardening/app-sandbox-policy:1.0.1 sha256:8ce96ac86b4bbd3c025b70bf129ae33f7d7e0105297bc8007d218b4f360631b3

   ``bpm config update`` checks that your key signed 1.0.0, compiles
   nothing, runs the ``update`` command of its ``Beefile`` on the new
   rules and signs the result again. ``--base-digest`` is the digest
   ``put-shields`` pushed 1.0.0 with.

3. Append a delete of the rules in force and an add of the new ones:

   .. code-block:: console

      operator$ shirudo bpm tree append oci://127.0.0.1:15444/hardening/app-sandbox-policy:1.0.0 --package-digest "$POLICY_DIGEST" "$TREE" --tree-id local-tree --keys-dir "$KEYS" --op delete
      oci://127.0.0.1:15444/shirudo/local-tree:stable sha256:70392da0dfde4560ae9e55e9e0a3edd5dbc12410f8c1fa26dd5706e8909fa2aa
      operator$ shirudo bpm tree append app-sandbox-policy-1.0.1.bee "$TREE" --tree-id local-tree --keys-dir "$KEYS"
      oci://127.0.0.1:15444/shirudo/local-tree:stable sha256:3f9a056cfb002a593fad0f71aab82428f84e589641475d45c50faceb13a192d4

   A slot holds one config upatch, so the old rules leave it before the
   new ones load. Between the two, the slot is empty and the programs
   restrict nothing.

4. After the next sync, request the attacker's script again:

   .. code-block:: console

      target# shirudo upatch list
      upatches (2):
        NAME                      LOADED  ARCHIVED  TYPE    KIND  PAYLOAD
        app-sandbox-policy        yes     yes       load    bpf   e044d5c4e86fcbae..
        app-sandbox               yes     yes       load    bpf   c000e3c13cc34503..
      target# curl --silent --insecure https://127.0.0.1:8443/attack.php
      write note.txt: ok
      write shell.php: refused
      rename note.txt note.php: refused
      mkdir d.php: refused
      run a command: did not run
      connect 127.0.0.1 port 8443: ok
      connect 1.1.1.1 port 80: ok

   The rules have another payload, ``app-sandbox`` the one it loaded
   with. Apache was not restarted: its tasks read the new rules on their
   next operation, and the connection to ``1.1.1.1`` goes through.

Release the server
------------------

1. Append a delete for each package, the rules first, with the digest
   ``bpm push`` printed for 1.0.1:

   .. code-block:: console

      operator$ POLICY_DIGEST=sha256:8ce96ac86b4bbd3c025b70bf129ae33f7d7e0105297bc8007d218b4f360631b3
      operator$ shirudo bpm tree append oci://127.0.0.1:15444/hardening/app-sandbox-policy:1.0.1 --package-digest "$POLICY_DIGEST" "$TREE" --tree-id local-tree --keys-dir "$KEYS" --op delete
      oci://127.0.0.1:15444/shirudo/local-tree:stable sha256:34340152a602eb145aa0658ca4bdf61bc6fec3501d0f883797c657ab647d9613
      operator$ shirudo bpm tree append oci://127.0.0.1:15444/hardening/app-sandbox:1.0.0 --package-digest "$SANDBOX_DIGEST" "$TREE" --tree-id local-tree --keys-dir "$KEYS" --op delete
      oci://127.0.0.1:15444/shirudo/local-tree:stable sha256:62a8823cbae2b0e41723c0e8301fd57c01159385221d71405ef8b84d0f90bcf9

   A target refuses to unload the programs while their rules are loaded.

2. After the next sync, request the attacker's script again:

   .. code-block:: console

      target# shirudo upatch list
      upatches (0):
        none
      target# curl --silent --insecure https://127.0.0.1:8443/attack.php
      write note.txt: ok
      write shell.php: ok
      rename note.txt note.php: ok
      mkdir d.php: ok
      run a command: ran
      connect 127.0.0.1 port 8443: ok
      connect 1.1.1.1 port 80: ok

   The rules went with the upatches. Without the sandbox, the same server
   plants the script, runs the command and reaches the internet, the
   three steps the sandbox held back.

3. Stop Apache and remove it from the target:

   .. code-block:: console

      target# sh /workspace/shirudo/upatches/app-sandbox/demo/apache.sh remove

Tear down
---------

The guides share the stack, the VM and the tree: skip this section to
go on to another one.

1. Remove the VM, the stack and the files of this guide:

   .. code-block:: console

      operator$ make vm-stop VM_NAME=quickstart
      operator$ make vm-clean VM_NAME=quickstart
      operator$ make stack-down
      operator$ rm build/tutorial/sandbox.json build/tutorial/sandbox.toml build/tutorial/apache-php.tar app-sandbox-policy-1.0.1.bee

   Stopping the VM ends the target shell. The VM's disk and TPM state,
   the registry with the tree in it, the backend's tables and the CA
   are gone. The first lines of this guide start again from nothing.

Next steps
----------

- :doc:`/upatches/learn/examples` describes the ``app-sandbox`` package,
  every key of its rules and how to write a sandbox for another
  application.
- :doc:`/reference/formats/beefile` describes ``[[upatches.policy]]``
  and every other key of a ``Beefile``.
- :doc:`/internals/seal` explains the labels and the marks a task
  carries.
- :doc:`/operate/plan/hardening` hardens the target itself: kernel
  configuration, boot chain and TPM.
- :doc:`live-patching` and :doc:`runtime-observability` use the same
  tree for shields and for observability.
