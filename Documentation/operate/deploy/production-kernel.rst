..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: How-to
:audience: Operators

Build the production kernel
===========================

A target runs a bpf-next kernel with the changes that
:doc:`/internals/kernel-patches` lists, which no upstream tree has.
:src:`kernel/build-kernel.sh` builds it from the bpf-next commit in
:src:`kernel/bpf-next.commit` with every patch of
:src:`kernel/patches/`. With ``--profile full`` it gives the kernel the
hardened configuration of :src:`kernel/kernel.conf`, the architecture's
``kernel.<arch>.conf`` and :src:`kernel/blacklist.conf`, and writes
Debian packages for x86-64, arm64 or riscv64. This page builds those
packages with a module signing key you keep, or takes the ones CI
builds, installs them on a target, and says where the kernel's fixes
come from.

Comments in the configuration files give the reason for each option.
The configuration does not meet every item of
:doc:`/operate/plan/hardening`. The files leave
``CONFIG_BLK_DEV_WRITE_MOUNTED`` at its default, ``y``. The arm64 build
has ``CONFIG_I2C_CHARDEV`` and ``CONFIG_SPI_SPIDEV`` and the riscv64
build ``CONFIG_I2C_CHARDEV`` from the architecture's ``defconfig``.
Check the configuration against the checklist before you deploy it.

Before you begin
----------------

- A shirudo checkout at the commit whose kernel you want to build.
- A Debian or Ubuntu build host with the packages that
  :src:`.github/scripts/build-test-kernel.sh` installs, and clang, LLVM
  and lld 23 with the LLVM headers (``lld-23`` and ``llvm-23-dev`` from
  apt.llvm.org or Debian unstable). The script refuses an LLVM install
  without ``llvm-config`` and the headers.
- OpenSSL 3.5 or newer on the build host, the ``openssl`` command on
  ``PATH`` and ``libcrypto`` through ``pkg-config``. The kernel signs
  its modules with ML-DSA-87, which older versions lack.
  ``--openssl <prefix>`` puts another OpenSSL installation first.
- More than 15 GB of free disk and network access to git.kernel.org.
  The first run fetches the bpf-next history from 6 September 2026 on.
  CI takes one to two hours per architecture for a build.
- Targets that install Debian packages. The script builds no other
  package format.

Create a module signing key
---------------------------

The kernel loads only modules signed with a key it trusts
(``CONFIG_MODULE_SIG_FORCE``), and the build signs the modules it
makes when it packages them. Without ``--module-key``, the build
generates an ML-DSA-87 key in
``build/test-kernel/obj-<arch>-full/certs/``, and once that directory is
gone no module can be signed for the kernel. With a key you create and
keep, you can sign a module for the kernel later, as
`Keep the module signing key`_ describes.

1. Create the key and its certificate in one PEM file, with the
   extensions the kernel build gives its own key:

   .. code-block:: console

      $ openssl req -new -x509 -nodes -utf8 -days 36500 -batch \
          -newkey ml-dsa-87 -subj '/CN=<key-name>/' \
          -addext 'basicConstraints=critical,CA:FALSE' \
          -addext 'keyUsage=digitalSignature' \
          -keyout module-key.pem -out module-key.pem

   ``<key-name>`` is a name that tells your keys apart.
   ``build-kernel.sh`` refuses a file without both the private key and
   the certificate, and a key or certificate that is not ML-DSA-87.

Build the packages
------------------

Run the commands from the root of the checkout. The examples build for
x86-64; ``--arch`` takes ``x86-64``, ``arm64`` or ``riscv64``.

1. Check the configuration:

   .. code-block:: console

      $ kernel/build-kernel.sh --profile full --arch x86-64 --llvm 23 \
          --config-only

   The script applies every carried patch to the pinned commit, merges
   the configuration files and checks that each option they set reached
   the final configuration. It stops at the first patch that does not
   apply, and after a line ``error: CONFIG_<option> wanted <value> by
   <file>, final .config has <value>`` for each option that did not. The
   arm64 configuration goes without ``CONFIG_ARM64_BTI_KERNEL``, and the
   riscv64 one without ``CONFIG_LIVEPATCH`` and
   ``CONFIG_RISCV_USER_CFI``, which clang 23 and the pinned tree cannot
   give there. The script warns about them and goes on.

2. Build the packages with your key:

   .. code-block:: console

      $ kernel/build-kernel.sh --profile full --arch x86-64 --llvm 23 \
          --module-key <path>/module-key.pem

   Add ``--openssl <prefix>`` when the ``openssl`` on ``PATH`` lacks
   ML-DSA, and ``--out <dir>`` to work in another directory than
   ``build/test-kernel/``. A build for an architecture other than the
   host's makes no headers package.

3. Find the packages in
   ``build/test-kernel/pkgs/x86-64-full/<release>-<stamp>/``:

   .. list-table::
      :header-rows: 1
      :widths: 40 60

      * - File
        - Content
      * - ``linux-image-<release>_<package-version>_<debian-arch>.deb``
        - The kernel image, its configuration and its signed modules.
          It installs ``/boot/vmlinuz-<release>`` and
          ``/boot/config-<release>``.
      * - ``linux-headers-<release>_<package-version>_<debian-arch>.deb``
        - The headers to build modules against. Only a build on a host
          of the target's architecture makes it.
      * - ``linux-libc-dev_<package-version>_<debian-arch>.deb``
        - The kernel's userspace headers. A target does not need it.
      * - ``config-<release>``
        - The verified configuration.
      * - ``System.map-<release>``, ``*.buildinfo``, ``*.changes``
        - The kernel's symbol map and the records of the Debian build.
      * - ``module-signing-cert-<release>.der``
        - The certificate of the module signing key. The private key is
          in no file of the directory.
      * - ``vmlinux-<release>.btf``
        - The kernel's BTF, from which ``bpftool btf dump file
          vmlinux-<release>.btf format c`` writes the ``vmlinux.h`` that
          ``shirudo build --vmlinux`` compiles upatches against.
      * - ``BUILD-INFO``
        - The bpf-next commit, the patches, a digest of the
          configuration files, the shirudo commit and whether the module
          key was ``generated`` or ``supplied``.
      * - ``SHA256SUMS``
        - The SHA-256 of every other file.

   ``<release>`` is ``<major>.<minor>-shirudo-<yyyymmdd>``. The carried
   kbuild patch drops the ``.0`` sublevel and the ``-rc`` suffix of
   bpf-next's release, and the build adds the day it ran.
   ``<package-version>`` ends in ``.g`` and the first 12 hex digits of
   the bpf-next commit.
   The build also writes ``build/test-kernel/kernel-ci-source.tar.zst``,
   the patched kernel source together with :src:`kernel/`.

Take a build from CI instead
----------------------------

The ``Build production kernel packages`` workflow,
:src:`.github/workflows/build-production-kernel.yml`, builds the
packages from ``main`` every night and in a run started by hand, for
x86-64, arm64 and riscv64, on an Ubuntu 26.04 runner. GitHub keeps each
run's artifacts for 14 days: ``kernel-packages-<arch>-full`` for each
architecture and ``kernel-full-source``, the source archive. The arm64
and riscv64 builds have no headers package.

Each CI build generates its module signing key on the runner and uploads
only the certificate, and ``BUILD-INFO`` says ``module_key=generated``.
The private key is gone with the runner. Beyond the modules of its
package, a kernel from CI loads only a module that another key it trusts
signed, as `Keep the module signing key`_ describes.

1. Find a successful run on ``main``:

   .. code-block:: console

      $ gh run list --repo shirudo-dev/shirudo \
          --workflow build-production-kernel.yml --branch main \
          --status success

2. Download the packages of one architecture:

   .. code-block:: console

      $ gh run download <run-id> --repo shirudo-dev/shirudo \
          --name kernel-packages-x86-64-full --dir kernel-x86-64

   ``<run-id>`` is the ID column of the run. The packages are in
   ``kernel-x86-64/<release>-<stamp>/``.

Check the build
---------------

1. In the directory of the packages, check the files against
   ``SHA256SUMS``:

   .. code-block:: console

      $ sha256sum -c SHA256SUMS

   The sums come with the files, so they find a damaged file, not one
   that was replaced together with its sum.

2. Read where the build came from:

   .. code-block:: console

      $ grep -E '^(commit|patches|profile|fragments_sha256|module_key|producer_commit)=' BUILD-INFO

   ``producer_commit=`` is the shirudo commit that built it, ``commit=``
   the bpf-next commit and ``profile=`` is ``full``.

3. In a shirudo checkout, compare them with that commit's inputs:

   .. code-block:: console

      $ git show <producer-commit>:kernel/bpf-next.commit
      $ for f in kernel.conf kernel.x86-64.conf blacklist.conf; do
            git show <producer-commit>:kernel/$f
        done | sha256sum

   The first command prints the value ``commit=`` must have, the second
   the value of ``fragments_sha256=``. For another architecture, read
   its ``kernel.<arch>.conf`` in place of ``kernel.x86-64.conf``.
   ``patches=`` lists the files of ``kernel/patches/`` at that commit.

Install the kernel on a target
------------------------------

1. Copy the image package and ``config-<release>`` to the target, and
   install the package:

   .. code-block:: console

      target# apt install ./linux-image-<release>_<package-version>_<debian-arch>.deb

   The package's hooks may build an initrd with your distribution's
   configuration. shirudo does not use it. The UKI carries the initrd
   that ``shirudo-gen-initrd`` builds.

2. Check that the installed configuration is the one the build
   verified:

   .. code-block:: console

      target# cmp config-<release> /boot/config-<release>

   ``cmp`` prints no output when the files are the same.

3. Build the initrd and the UKI for ``<release>`` as
   :doc:`/operate/deploy/boot-integration` describes, or as
   :doc:`/operate/maintain/upgrade` describes for a target that runs
   shirudo already.

After the target boots the UKI, ``uname -r`` prints ``<release>``, and
``/proc/config.gz`` holds the configuration of the running kernel.

.. _module-signing-key:

Keep the module signing key
---------------------------

The build puts the certificate of the module signing key into the
kernel image. The kernel accepts a module signed by that certificate or
by a key of its secondary trusted keyring, which takes only keys that a
key already trusted has signed. The Machine Owner Keys of shim's MOK
list reach that keyring through the machine keyring when shim exports
``MokListTrustedRT``, which ``mokutil --trust-mok`` requests. Otherwise
they go to the platform keyring, which the kernel does not use for
modules. shirudo does not check which keys the kernel trusts.

A module runs as kernel code, outside every check shirudo makes, so
root on a target can change the running kernel with any module that
this key signed. Keep ``module-key.pem`` off the targets,
with the custody you give the BPF signing key
(:doc:`/operate/maintain/keys`). You need it again to load a module
that the build did not make:

- a live patch module, which ``CONFIG_LIVEPATCH`` accepts on x86-64 and
  arm64;
- a driver or any other module built outside the kernel tree.

Sign such a module with ``sign-file`` from the build's object tree, the
SHA-512 digest the configuration selects and the certificate of the
packages:

.. code-block:: console

   $ build/test-kernel/obj-x86-64-full/scripts/sign-file sha512 \
       <path>/module-key.pem module-signing-cert-<release>.der <module>.ko

Without the key, a module for that kernel takes a new kernel build.

Where fixes come from
---------------------

``build-kernel.sh`` fetches bpf-next at the commit in
:src:`kernel/bpf-next.commit` and applies :src:`kernel/patches/`. It
applies no other patch, no fix from a stable kernel series either. A
kernel fix reaches the production kernel when that file moves to a
bpf-next commit that contains it, and
``git log -- kernel/bpf-next.commit`` lists the moves. The nightly CI
build rebuilds the commit that ``main`` names and does not follow
bpf-next.

To build a later bpf-next commit before the tree moves to it, write its
40-digit hash to ``kernel/bpf-next.commit`` in your checkout and run
the two steps of `Build the packages`_ again. The script stops when a
carried patch does not apply to that commit. The CI suite has not run
on such a build.

Until a fixed kernel runs on a target, two things act on a kernel bug:

- a upatch that refuses or records the calls that reach the bug, as
  :doc:`/start/guides/live-patching` and
  :doc:`/upatches/learn/kernel-fix-tutorial` show;
- a live patch module signed with the module signing key, on x86-64 and
  arm64, which replaces the function.

:doc:`/concepts/comparisons` compares the two.

Next steps
----------

- :doc:`/operate/deploy/boot-integration` to build the initrd and the UKI
  for the kernel
- :doc:`/operate/maintain/upgrade` to move a running target to a new
  kernel build
- :doc:`/internals/kernel-patches` for what each carried patch changes
