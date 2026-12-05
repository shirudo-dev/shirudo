..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Explanation
:audience: upatch authors, operators, security reviewers

Kernel livepatch upatches
=========================

A klp upatch ships a kernel livepatch, the module ``klp-build`` writes
from a source patch, the way a BPF upatch ships a program: signed by the
operator, loaded and unloaded by signed artifacts, measured into the
register and restored at boot. It changes the kernel's code where the
fix is, which a BPF upatch can only stop from being reached.

Build and ship
--------------

A livepatch module is built for one kernel. ``klp-build`` in the kernel
tree, run against the tree and the ``vmlinux`` of each kernel the fix
applies to, writes one module each. ``shirudo build`` signs them into one
upatch, one build per kernel:

.. code-block:: console

   operator$ shirudo build fix-7.3.ko=vmlinux-7.3 fix-7.4.ko=vmlinux-7.4 \
                 --name cve-fix --klp-key klp/signing_key.pem \
                 --klp-cert klp/cert.der
   operator$ shirudo build --unload cve-fix --klp \
                 --payload-sha256 <digest from upatch info>

Each module is signed twice. The klp key signs it for the kernel's module
loader, as ``scripts/sign-file`` would; the signing key then signs the
upatch around it. Keep the klp key apart from the signing key: one makes
a target take a upatch, the other makes its kernel take a module, so
neither alone loads a livepatch. :doc:`/reference/cli/build` lists the
checks the builder makes of each module.

``klp-build`` replaces the livepatches loaded before its module unless
it is told ``--no-replace``. A target takes only one that replaces, so
that one klp upatch is current at a time: build each fix, or each set of
fixes, as one livepatch over the ones before it, with a module name of
its own.

Turn klp upatches on
--------------------

A target takes no klp upatch until its runtime image pins the klp
certificate: ``shirudo-gen-runtime --klp-cert`` installs it and names it
in ``klp.module_signer`` (see :doc:`/reference/configuration`). A config
image cannot turn them on. The target kernel must trust the same
certificate for modules, in its builtin trusted keys
(``CONFIG_SYSTEM_TRUSTED_KEYS``) or its secondary keyring, and needs
``CONFIG_LIVEPATCH`` and ``CONFIG_PKCS7_WAIVE_AUTHATTRS_REJECTION_FOR_MLDSA``
(see :doc:`/internals/kernel-interfaces`). The production kernel that
``kernel/build-kernel.sh --profile full`` builds has both and trusts its
own module key, whose certificate the build writes beside the packages
as ``module-signing-cert-<release>.der``. Use that key, passed with
``--module-key``, as the klp key and pin its certificate, or build
another certificate into the kernel.

On the target
-------------

``shirudo upatch load cve-fix.upatch``:

#. checks the signature over the signed data against the certificates of
   the authenticated runtime that the ``.bpf`` keyring holds, and the
   signed name, payload type and payload digest, as for a Java upatch;
#. takes the build whose build ID is the running kernel's, from
   ``/sys/kernel/notes``, and refuses with ``kernel_mismatch`` when there
   is none;
#. checks the module's signature against the pinned ``klp.module_signer``
   certificates;
#. hands the module to ``init_module()``, where the kernel checks the
   signature again against its own keys and the livepatch starts its
   transition, refuses a livepatch that does not replace the ones before
   it, and waits up to 30 seconds for the transition;
#. archives the upatch and measures a ``klp_load`` event;
#. unloads every other klp upatch, whose livepatch the new one replaced:
   a ``klp_unload`` event with the reason ``klp_replace`` each, the
   removal of its module, then of its archive.

``shirudo upatch unload cve-fix.unload.upatch`` measures a ``klp_unload``
event, disables the livepatch, waits for the kernel's transition back
and removes the module and the archive.

At boot ``init`` loads each archived klp upatch the eventlog records as
loaded. One without a build for the kernel that boots is dormant: it
stays archived and in the ``init`` event's set, and is loaded again on a
kernel it has a build for, so that a kernel update does not fail the
boot. A later run of ``init`` in the same boot leaves a livepatch that is
in the kernel in place. ``upatch list`` and ``status`` show a klp upatch
loaded while its livepatch is in the kernel; a dormant one is not, and
the fix it carries is not in effect.

A BPF, a Java and a klp upatch share one name space: a load is refused as
``already_loaded`` when a upatch of any kind is loaded under its name.

See that a livepatch runs
-------------------------

A BPF upatch can watch the code a livepatch carries, to count the calls
the fix takes and what it decides. Put the fix's check in a ``noinline``
function the patch adds, with a name vmlinux does not have, since
``klp-build`` keeps the names of the functions it replaces and the
signed loader finds a function by its name, in vmlinux first. Attach
``fentry`` and ``fexit`` programs to it and build them in the
livepatch's module:

.. code-block:: console

   operator$ shirudo build cve-fix-observer.bpf.c \
                 --attach-module livepatch_cve_fix

The module name is the one ``/sys/module`` gives the livepatch, with
``_`` for a ``-`` of its file name. Ship the two as one package: a
Beefile with a ``type = "klp"`` upatch and the observer, whose
``attach_module`` names the livepatch module
(:doc:`/reference/formats/beefile`). ``bpm install`` loads the klp
upatch first and ``bpm uninstall`` unloads it last, whatever their
names. :src:`upatches/cve-2026-63984-livepatch/` is such a package: the
fix of CVE-2026-63984 as a ``klp-build`` patch whose check sits in
``ipv6_rpl_srh_segments_fit()``, and an ``fexit`` program that counts
the headers it refuses. The target kernel needs
``CONFIG_DEBUG_INFO_BTF_MODULES``, and loads the observer only after the
klp upatch, while the livepatch's module is loaded
(:doc:`attach-kinds`). Unload the observer first: while it is loaded the
kernel holds the module, and an unload of the klp upatch, or a klp load
that would replace it, is refused as ``module_in_use``. At boot
``init`` restores the klp upatches before the BPF upatches, so the
observer finds the module; on a kernel the klp upatch has no build for,
the observer stays dormant with it, archived and in the ``init`` event's
set but not loaded, until a boot that has the module.

The livepatch module needs BTF that names the function, and a module
``klp-build`` writes has none: ``klp-build`` removes the module's
``.BTF``, and the objects it diffs carry no debug information that one
could be built from. The target refuses an observer of such a module as
``attach_target_missing``. A module built with ``CONFIG_DEBUG_INFO_BTF_MODULES``
by kbuild, as the test kernel's livepatches are, has it.

What the kernel holds
---------------------

The kernel, not shirudo, decides what a livepatch module may do once
loaded: it runs with the kernel's full privilege, which is why both the
operator's signature and the kernel's own module signature check stand
before it. A task without runtime authority cannot load a livepatch
module, whoever signed it (see :doc:`/internals/enforcement`).

A livepatch the kernel has not finished its transition to patches each
task as it leaves the functions the patch replaces. A load that waits
the full 30 seconds reports the livepatch as loaded with its transition
still going on, and the replaced modules stay loaded, without a patch,
until an unload. An unload whose transition back does not end in time
is ``detach_failed``: repeat it.
