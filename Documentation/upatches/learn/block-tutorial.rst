..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Tutorial
:audience: upatch authors

From a kernel bug to a refused operation
========================================

This tutorial takes one kernel bug to a upatch that refuses the
operation the bug needs, on a running kernel. The example is Copy Fail
(CVE-2026-31431), a bug in the kernel's ``AF_ALG`` sockets, whose
:src:`reproducers
<upatches/kernel-cve/sources/cve-2026-31431-crypto-algif-aead-copy-fail/reproducer/>`
ship in the tree. You read the fix, find the operation to refuse and the
hook that sees it, write the program, build, sign and inspect it, and
run the reproducers on a test target before the load, after the load
and after the unload.

Before you begin
----------------

- A shirudo checkout built with ``make`` and ``make shirudo-build``, and
  clang 23 installed as ``/usr/bin/clang``, the path the build helper
  runs.
- A test VM running from that checkout, as :doc:`/upatches/test/testing`
  describes. The steps below use the default ``bpf-next`` VM and the
  signing key its bundle enrolled.
- A Linux kernel git tree, to read the fix.

Run the operator commands as the user who built the test VM and owns the
key it enrolled, from the checkout's root at first, with the binary and
the helper on your path:

.. code-block:: console

   operator$ export PATH="$PWD:$PWD/tools/shirudo-build:$PATH"

Read the fix
------------

Start from the commit that fixes the bug. The CVE record names it and
the commit that brought the bug in. For CVE-2026-31431, the record lists
``a664bf3d603d``, first in 7.0-rc7, as the fix and ``72548b093ee3``
(``crypto: algif_aead - copy AAD from src to dst``), in 4.14, as the
cause. In a kernel tree:

.. code-block:: console

   $ git show a664bf3d603d

The commit is ``crypto: algif_aead - Revert to operating out-of-place``.
Before it, ``_aead_recvmsg()`` decrypted in place. It copied the
associated data and the ciphertext from the socket's transmit list into
the receive buffer, and chained the transmit entries that hold the
authentication tag behind them, so the destination of the decrypt took
in pages the sender had passed. On decrypt, the ``authencesn`` template
moves four bytes of the associated data, the high-order bits of the
sequence number, to ``assoclen + cryptlen`` in the destination, where
the tag starts. That write lands in a page of the sender. The fix makes
the transmit list the source and the receive buffer the destination, so
the decrypt only reads the sender's pages.

Which pages are the sender's depends on the send. ``af_alg_sendmsg()``
copies the data of an ordinary ``sendmsg()`` into pages the socket
allocates. A send with ``MSG_SPLICE_PAGES`` instead puts the pages that
hold the data in the transmit list. ``splice()`` and ``sendfile()``
into a socket send that way, through ``splice_to_socket()``, and for a
file those pages are its page cache. The reproducer splices a file it
opened read-only into the socket and checks whether four bytes it chose
show up in the file.

Two facts from the source shape the upatch. The only send that puts
pages the socket does not own on its transmit list carries
``MSG_SPLICE_PAGES``. And only the kernel sets that flag, because the
send calls userspace makes, ``sendmsg()`` among them, clear it with
``MSG_INTERNAL_SENDMSG_FLAGS``. Refusing a send to an ``AF_ALG`` socket
that carries the flag closes the bug and leaves every copying use of the
socket working.

A later commit, ``ffdd2bc37895`` (``crypto: af_alg - Remove zero-copy
support from skcipher and aead``), in 7.2-rc1, makes
``af_alg_sendmsg()`` copy spliced data as well. The CVE record does not
list it. The test VM's kernel carries both commits, as does every
bpf-next kernel shirudo runs on
(:doc:`/operate/plan/system-requirements`). On a shirudo target the
reproducer therefore prints ``SAFE``, and the upatch refuses a splice
the kernel already handles safely. On a kernel without the fix, the
reproducer prints ``BROKEN``.

Choose the attach point
-----------------------

The upatch has to refuse the send, so it needs a hook that can change
the outcome:

- ``lsm/socket_sendmsg``. ``__sock_sendmsg()`` calls
  ``security_socket_sendmsg()`` with the socket and the message before
  the protocol's ``sendmsg``, for every send through ``sock_sendmsg()``,
  ``splice_to_socket()`` included. The socket gives the family and the
  message gives the flags. The kernel runs an ``lsm`` program every time
  its hook is reached. It misses a send that an LSM earlier in the order
  refused, which never reaches ``af_alg_sendmsg()`` either
  (:doc:`/upatches/write/pitfalls`). The hook runs for every send on the
  host, so the program tests the family first.
- ``fmod_ret`` on ``af_alg_sendmsg()``. The test VM's kernel has no BTF
  tag for the function, and a load fails with ``af_alg_sendmsg() is not
  modifiable``. On a kernel that admits it, a run the kernel skips lets
  the call through, and another task can make the kernel skip a run on
  purpose (:doc:`/upatches/write/pitfalls`).
- ``lsm/socket_create``. The shipped
  ``cve-2026-31431-af-alg-block.bpf.c`` refuses every ``AF_ALG`` socket.
  That closes the bug too, but it takes ``AF_ALG`` from every program,
  including those that only copy.

So this upatch attaches to ``lsm/socket_sendmsg``. The shipped precise
mitigation, ``cve-2026-31431-alg-splice-block.bpf.c``, attaches there
with the same test. :doc:`/upatches/write/attach-kinds` compares the
kinds.

Write the program
-----------------

Work in a directory under ``build/``, which git ignores and the test VM
sees. Create it and change into it:

.. code-block:: console

   operator$ mkdir -p build/copy-fail-block && cd build/copy-fail-block

Generate a ``vmlinux.h`` from the BTF of the kernel the upatch is for,
here the test VM's:

.. code-block:: console

   operator$ ../../tools/gen-vmlinux-h/gen-vmlinux-h \
       ../../artifacts/bpf-next-kernel-debs/vmlinux.btf > vmlinux.h

The compiler looks for libbpf's headers under ``./vendor/libbpf``, so link
the checkout's vendored copy into the directory:

.. code-block:: console

   operator$ ln -s ../../vendor vendor

Write ``cve-2026-31431-splice.bpf.c``:

.. code-block:: c

   // SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
   /*
    * CVE-2026-31431: refuse a zero-copy splice into an AF_ALG socket, the
    * one way pages the socket does not own reach algif_aead.
    */

   #include "vmlinux.h"
   #include <bpf/bpf_helpers.h>
   #include <bpf/bpf_tracing.h>

   #define AF_ALG                  38
   #define EACCES                  13
   /* include/linux/socket.h, a flag only the kernel sets */
   #define MSG_SPLICE_PAGES        0x8000000

   char _license[] SEC("license") = "Dual BSD/GPL";

   SEC("lsm/socket_sendmsg")
   int BPF_PROG(cve_2026_31431_splice, struct socket *sock, struct msghdr *msg,
                int size)
   {
           struct sock *sk = sock->sk;

           if (!sk || sk->__sk_common.skc_family != AF_ALG)
                   return 0;
           if (msg->msg_flags & MSG_SPLICE_PAGES)
                   return -EACCES;
           return 0;
   }

The program returns 0 for a send it lets through and ``-EACCES`` for
the send it refuses, which the caller of ``splice()`` or ``sendfile()``
gets as its error. ``MSG_SPLICE_PAGES`` is not in ``vmlinux.h``, because
BTF carries no macros, so the program defines it with the value of
``include/linux/socket.h``. The program reads the fields directly.
``vmlinux.h`` marks every struct for CO-RE, so each read is relocated
against the target kernel's BTF
(:doc:`/concepts/background/co-re-btf`).

Build and sign it
-----------------

The test VM enrolled the certificate of the key in
``/tmp/shirudo-test-vm-private-<uid>/operator-keys/keys``, where
``<uid>`` is your user ID. Sign with that key:

.. code-block:: console

   operator$ shirudo build cve-2026-31431-splice.bpf.c --vmlinux vmlinux.h \
       --keys-dir <keys-dir> -o cve-2026-31431-splice.upatch
   build: wrote cve-2026-31431-splice.upatch, upatch cve-2026-31431-splice, 1 program, 0 maps, 0 decoders, 124 loader instructions

``<keys-dir>`` is that directory. ``shirudo build`` compiled the source,
generated the signed loader around the object, signed it with ML-DSA-87
and named the upatch after the file, ``cve-2026-31431-splice``. The
sizes and digests on this page depend on your headers and paths.

Inspect it
----------

Read the artifact back before it leaves the operator host:

.. code-block:: console

   operator$ shirudo upatch info cve-2026-31431-splice.upatch
   Path:                  cve-2026-31431-splice.upatch
   Name:                  cve-2026-31431-splice
   Type:                  load
   Payload type:          bpf
   Format version:        1
   Payload sha256:        ad6ac7074400e95aa57d1ad081164f804b5ef181337ceb2993a134e757b725c3
   File size:             83205 bytes

   Loader:
     Instructions offset:   360
     Instructions length:   992 bytes
     Log buffer size:       1048576 bytes
     Data offset:           6205
     Data length:           77000 bytes

   Signature:
     Offset:                1352
     Length:                4853 bytes

   Signed sections:
     Name:                  cve-2026-31431-splice
     Attach metadata:       176 bytes
     Java agent jar:        none
     Unload payload:        none

   Decoders (0):
     none

The signed sections hold the name and the attach metadata, one program
entry for the ``lsm`` program. The upatch has no maps, because the
program keeps no state, and so no decoders.

Build the unload directive next, bound to the payload digest:

.. code-block:: console

   operator$ shirudo build --unload cve-2026-31431-splice \
       --payload-sha256 "$(shirudo upatch info --json cve-2026-31431-splice.upatch | jq -r .payload_sha256)" \
       --keys-dir <keys-dir> -o cve-2026-31431-splice.unload.upatch
   build: wrote cve-2026-31431-splice.unload.upatch, unload directive of cve-2026-31431-splice, 1 program, 1 map, 0 decoders, 165 loader instructions

Test it on the target
---------------------

In a second terminal, at the checkout's root, open a shell on the test
VM:

.. code-block:: console

   operator$ make -C testing vm-ssh

The VM sees the checkout at ``/workspace/shirudo``. In this shell,
``shirudo`` runs the binary of the verified runtime image, as
:doc:`/upatches/test/testing` explains. Run both reproducers first:

.. code-block:: console

   target# R=/workspace/shirudo/upatches/kernel-cve/sources/cve-2026-31431-crypto-algif-aead-copy-fail/reproducer
   target# python3 $R/cve-2026-31431-repro.py
   SAFE
   target# python3 $R/cve-2026-31431-splice-probe.py
   SPLICE_OK

``cve-2026-31431-repro.py`` splices a file into an ``AF_ALG`` socket
and runs the failing decrypt. ``SAFE`` says the decrypt failed and the
file kept its contents, which is what a kernel with the fix does.
``cve-2026-31431-splice-probe.py`` makes a copying send and then a
splice on one socket. ``SPLICE_OK`` says the kernel took both.

Load the upatch and print the report:

.. code-block:: console

   target# shirudo upatch load --report=- \
       /workspace/shirudo/build/copy-fail-block/cve-2026-31431-splice.upatch
   upatch load: signed loader accepted, keyring 613867975, 124 instructions
   upatch load: loader ran, 0 maps and 1 program
   upatch load: program 0 (lsm) pinned at /run/shirudo/bpffs/upatches/cve-2026-31431-splice/link
   upatch load: cve-2026-31431-splice loaded, 1 program, keyring 613867975
   upatch load: cve-2026-31431-splice measured, register a23cd6a9b5c02a1bf28890e93f7b3a8500ee02545803793f222562240b6d3ad5
   {"schema":1,"result":"ok","op":"upatch_load","phase":"done","errno":null,"errno_name":null,"category":"ok","message":null,"verifier_log":null,"loader_return":0,"upatch":{"path":"/workspace/shirudo/build/copy-fail-block/cve-2026-31431-splice.upatch","name":"cve-2026-31431-splice","payload_sha256":"ad6ac7074400e95aa57d1ad081164f804b5ef181337ceb2993a134e757b725c3"},"kernel":{"release":"7.4-shirudo-ci-20261123"},"tpm":{"nv_index":"0x01818E00","chain_after":"a23cd6a9b5c02a1bf28890e93f7b3a8500ee02545803793f222562240b6d3ad5"}}

``program 0 (lsm) pinned at ...`` means that shirudo attached the
program to the ``socket_sendmsg`` hook and pinned the link. The report
has category ``ok``, and its ``tpm.chain_after`` is the measurement
register after the load. Check where the kernel attached it:

.. code-block:: console

   target# shirudo upatch get cve-2026-31431-splice
   Name:                  cve-2026-31431-splice
   Location:              lsm/socket_sendmsg
   Program ID:            78
   Loaded at:             2026-12-17T16:15:06Z
   Age:                   1s
   Payload sha256:        ad6ac7074400e95aa57d1ad081164f804b5ef181337ceb2993a134e757b725c3
   Missed runs:           none

   Programs (1):
     LOCATION                  PROGRAM ID  MISSED
     lsm/socket_sendmsg        78          none

   Maps (0):
     none

``Missed runs`` is ``none`` because the kernel runs an ``lsm`` program
without a recursion check and never skips a run of it. Run the
reproducers again:

.. code-block:: console

   target# python3 $R/cve-2026-31431-repro.py
   BLOCKED
   target# python3 $R/cve-2026-31431-splice-probe.py
   SPLICE_BLOCKED

The splice now fails with ``EACCES``, and ``BLOCKED`` says the
reproducer got a permission error. ``SPLICE_BLOCKED`` says the copying
send still went through and only the splice was refused. The program
refuses the splice whether the kernel has the fix or not. It sees the
splice because ``splice_to_socket()`` sends with ``MSG_SPLICE_PAGES``
through ``sock_sendmsg()``, which kernels do from 6.5 on. Before 6.5, a
splice into a socket went to the protocol's ``sendpage`` without the
``socket_sendmsg`` hook, so on the affected kernels from 4.14 to 6.4 the
program would not see the splice. shirudo runs on none of those kernels.

Unload it
---------

Apply the unload directive:

.. code-block:: console

   target# shirudo upatch unload --report=- \
       /workspace/shirudo/build/copy-fail-block/cve-2026-31431-splice.unload.upatch
   upatch unload: signed loader accepted, keyring 613867975, 165 instructions
   upatch unload: cve-2026-31431-splice carries the directive's payload
   upatch unload: cve-2026-31431-splice measured, register 8433016d73facfa99b16acb01aac91cc9ba9487a5d4b2f2676e695a5b6addf0a
   upatch unload: cve-2026-31431-splice detached and unpinned
   {"schema":1,"result":"ok","op":"upatch_unload","phase":"done","errno":null,"errno_name":null,"category":"ok","message":null,"verifier_log":null,"loader_return":0,"upatch":{"path":"/workspace/shirudo/build/copy-fail-block/cve-2026-31431-splice.unload.upatch","name":"cve-2026-31431-splice","payload_sha256":"ad6ac7074400e95aa57d1ad081164f804b5ef181337ceb2993a134e757b725c3"},"kernel":{"release":"7.4-shirudo-ci-20261123"},"tpm":{"nv_index":"0x01818E00","chain_after":"8433016d73facfa99b16acb01aac91cc9ba9487a5d4b2f2676e695a5b6addf0a"}}

The kernel verified the directive's signature, shirudo matched its
digest against the loaded upatch, measured the unload, and removed the
pins and the archive copy. The splice goes through again:

.. code-block:: console

   target# python3 $R/cve-2026-31431-splice-probe.py
   SPLICE_OK
   target# python3 $R/cve-2026-31431-repro.py
   SAFE
   target# shirudo upatch list
   upatches (0):
     none

Leave the VM shell.

Next steps
----------

- :src:`upatches/kernel-cve/cve-2026-31431-alg-splice-block.bee`, the
  package of the shipped mitigation, and the package and publish steps
  of :doc:`kernel-fix-tutorial`
- :doc:`/start/guides/live-patching` to deliver that package through a
  upatch tree
- :ref:`upatches-shield-count` to count the sends the program refuses,
  as the shipped mitigation does
- :doc:`/upatches/write/pitfalls` for what an attach point misses
- :doc:`/upatches/test/debugging` for a load that fails
