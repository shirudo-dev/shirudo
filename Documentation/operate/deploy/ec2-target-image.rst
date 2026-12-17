..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: How-to
:audience: Operators

Build an Amazon EC2 target image
================================

The Packer build in :src:`infra/aws/packer` makes an Amazon Machine
Image (AMI) for EC2 instances with a NitroTPM. It installs the
production kernel and the target package on Ubuntu, places a runtime
image and a config image in ``/var/lib/shirudo/images``, and makes a UKI
with shirudo in its initrd the default boot entry, as
:doc:`boot-integration` does by hand. Its inputs are artifacts of the
project's GitHub Actions workflows. This page builds the image, gives it
a config certificate of yours, and checks the first instance.

What the build makes
--------------------

A wrapper script creates a temporary IAM role and instance profile,
runs Packer, and deletes both when it exits. Packer starts a builder
instance from Canonical's latest Ubuntu server AMI for x86-64, reaches
it through Session Manager, and takes these inputs:

.. list-table::
   :header-rows: 1
   :widths: 20 45 35

   * - Input
     - Source
     - Run used
   * - Kernel
     - The artifact ``kernel-packages-x86-64-full`` of the ``Build
       production kernel packages`` workflow, which GitHub keeps for 14
       days.
     - The latest successful run on ``main`` that a pull request did
       not start, or the run that ``kernel_github_run_id`` names.
   * - Target package
     - ``shirudo-target_<version>_amd64.deb`` from the artifact
       ``shirudo-deb`` of the ``Build packages`` workflow.
     - The latest successful push run on ``main``, or the run that
       ``shirudo_github_run_id`` names.
   * - Image assets
     - The artifact ``shirudo-image-assets-<run>-<attempt>`` of the
       ``Build packages`` workflow, which GitHub keeps for 14 days. The
       wrapper checks its SHA-256 checksum file.
     - The latest successful push run on ``main``, or the run that
       ``--shirudo-image-assets-run-id`` names.

The workflow builds the image assets with
:src:`.github/scripts/build-image-assets.sh`. They hold these files,
most of which :doc:`boot-integration` has you build on the operator
host:

- The static target binary of the run's target package, for the
  initrd.
- A runtime image with the runtime binary and the BPF certificate
  :src:`infra/certs/shirudo.der` as its primary certificate. Its
  bootstrap settings, from
  :src:`infra/image-inputs/runtime-root/etc/shirudo/shirudo.conf`, are
  ``config.pcr = 13``, ``tpm.tcti = device:/dev/tpmrm0`` and
  ``tls.classical_hosts = ghcr.io``. The last setting lets ``ghcr.io`` use
  classical key exchange (:ref:`registry-requirements`).
- The initial config image from
  :src:`infra/image-inputs/config-root`. Its only setting is
  ``eventlog.max_bytes = 0``, which sets no limit on the eventlog.
- The UKI bootstrap file with the runtime image's root hash, and the
  drop-in for ``shirudo.service``.

The workflow signs the config image with a key that it creates for the
run and deletes when the job ends. The runtime image lists that key's
certificate as a config certificate, and your certificate as well when
you give the run one (`Give the image your config certificate`_).

On the builder, Packer then:

#. Installs the kernel packages, checks that the installed kernel
   configuration equals the artifact's and has the options shirudo and
   the instance need, among them ``CONFIG_BPF_LSM``,
   ``CONFIG_DEBUG_INFO_BTF``, ``CONFIG_TCG_CRB`` for the NitroTPM and
   ``CONFIG_DM_VERITY``, and reboots into the kernel.
#. Installs the target package and the images, and the drop-ins that
   make ``shirudo.service``, ``shirudo-keepalive.service``,
   ``shirudo-map-export.service``, ``shirudo-bpm-repo-update.service``
   and ``shirudo-bpm-tree-sync.service`` run the runtime image's
   binary.
#. Builds the initrd with ``shirudo-gen-initrd`` and checks it with
   ``shirudo-gen-initrd --check``, builds the UKI with ``ukify`` as
   ``/boot/efi/EFI/Linux/shirudo-<kernel-release>.efi``, and makes a
   GRUB entry that starts it, ``shirudo UKI (<kernel-release>)``, the
   default.
#. Creates the AMI ``shirudo-target-ubuntu-<ubuntu-version>-<timestamp>``
   from the builder's disk.

A last script registers a second AMI from the same snapshot, named like
the first with ``-nitrotpm-v2`` appended, with ``--boot-mode uefi`` and
``--tpm-support v2.0``, and checks that EC2 reports ``TpmSupport`` as
``v2.0`` for it. Launch your instances from that AMI.

The kernel command line, in GRUB and in the UKI, carries
``lsm=landlock,lockdown,yama,integrity,apparmor,bpf``,
``bpf.keyring_unsealed=1`` and ``dm_verity.keyring_unsealed=1``. The
image also has the AWS CLI, ``tpm2-tools``, the Amazon SSM agent and
the OpenTelemetry Collector Contrib package, whose service the build
disables.

What the image leaves out
-------------------------

- The build does not set up Secure Boot. It does not sign the UKI, and
  it registers the AMI without a UEFI variable store, which is where
  EC2 takes Secure Boot keys (:ref:`tpm-cloud-providers`). An instance
  therefore does not meet assumption :ref:`A6 <tm-a6>` of the threat model
  (:ref:`tm-assumptions`).
- The build has no input for a BPF certificate of yours. The ``.bpf``
  keyring starts from :src:`infra/certs/shirudo.der`, and a config adds
  a signer only with a vouch from a key already in the set
  (:doc:`/operate/maintain/keys`). An instance loads only upatches
  signed by the holder of that key or by a signer vouched for under it.
  To sign upatches with your own key, build the runtime image as
  :doc:`boot-integration` describes.
- Without your config certificate in the build, nobody can sign a
  config for the instance, because the run's temporary key is gone
  when the job ends. The instance then keeps the initial config, with
  no repository, upatch tree, node labels, export or enrollment
  settings.
- The build is for x86-64 only.

The production kernel does not meet every item of
:doc:`/operate/plan/hardening`, as :doc:`production-kernel` says.

Before you begin
----------------

- Packer, the AWS CLI and its Session Manager plugin.
- AWS credentials that may create an IAM role and instance profile,
  launch and configure EC2 instances, and register and tag AMIs. The
  wrapper and Packer use the credentials of your environment, so set
  ``AWS_PROFILE`` to choose a profile.
- The GitHub CLI, ``gh``, logged in to ``github.com`` with read access
  to the Actions of ``shirudo-dev/shirudo``. The wrapper downloads the
  image assets with it and passes its token to the builder, which
  downloads the kernel and the target package.
- A checkout of shirudo.
- To give the image your config certificate, the operator host, and
  write access to ``shirudo-dev/shirudo``, which GitHub requires to
  start a workflow run.

Give the image your config certificate
--------------------------------------

The runtime image accepts a config signed by any key whose certificate
it lists. With your certificate in it, you sign the configs of your
instances.

1. Create the config signing key on the operator host, once:

   .. code-block:: console

      operator$ shirudo genkey --keys-dir <config-keys-dir>

   Keep ``<config-keys-dir>/signing_key.pem`` on the operator host. The
   workflow takes the certificate only.

2. Start a run of the ``Build packages`` workflow on ``main`` with the
   certificate, base64-encoded, as its ``additional_config_cert``
   input:

   .. code-block:: console

      operator$ cert=$(base64 -w 0 <config-keys-dir>/cert.der)
      operator$ gh workflow run packages.yml --repo shirudo-dev/shirudo \
          --ref main -f additional_config_cert="$cert"

   The workflow treats the input as public data. It refuses an input
   that is not a DER certificate, and ``shirudo-gen-runtime`` refuses
   one whose key is not ML-DSA-87.

3. When the run has succeeded, note its ID:

   .. code-block:: console

      operator$ gh run list --repo shirudo-dev/shirudo \
          --workflow packages.yml --event workflow_dispatch --limit 1

   The wrapper chooses only push runs by itself, so pass this ID to the
   build below.

The runtime image of that run lists the run's temporary certificate as
``etc/shirudo/config-cert.der`` and yours as
``etc/shirudo/config-cert-2.der``.

Build the image
---------------

1. Check the AWS account your credentials select:

   .. code-block:: console

      $ aws sts get-caller-identity

2. From the checkout, run the wrapper with the run ID for both the
   target package and the image assets:

   .. code-block:: console

      $ cd infra/aws/packer
      $ ./scripts/build-with-temporary-instance-profile.sh \
          -var 'shirudo_github_run_id=<run-id>' \
          --shirudo-image-assets-run-id <run-id> .

   Without the two options each input is the latest push run when the
   build downloads it, and a run that finishes between the two downloads
   puts a different build into the package than into the images. Add
   ``-var 'kernel_github_run_id=<kernel-run-id>'`` to choose the kernel.

   Packer takes other ``-var`` arguments: ``region`` (default
   ``us-west-2``), ``instance_type`` for the builder (``t3.large``),
   ``root_volume_size`` in GiB (``30``), ``ubuntu_version``
   (``26.04``), and ``additional_build_tags`` for tags on the builder
   instance and its volume. With ``SSM_AUDIT_BUCKET`` set to an
   existing S3 bucket, the wrapper allows the builder's role to write
   Session Manager logs to it.

   The wrapper refuses to start while
   ``infra/aws/packer/.shirudo-image-assets.lock`` exists. It creates
   that directory for a target build and removes it when it exits. A
   wrapper that did not reach its cleanup leaves it behind, so remove it
   when no build runs.

3. Find the AMI to launch in this line of the output:

   .. code-block:: none

      Deployable target AMI for Terraform: <ami-id>

   It is the ``-nitrotpm-v2`` AMI.

``-var 'image_role=dev'`` builds an image named
``shirudo-dev-ubuntu-<ubuntu-version>-<timestamp>`` instead, with the
kernel and without shirudo.

Launch and check an instance
----------------------------

The build booted the new kernel through GRUB's ordinary entry before it
set up shirudo, so the first instance you launch is the first boot of
the UKI and the first run of ``init``.

1. Launch an instance of the AMI on an x86-64 instance type with a
   NitroTPM, as :ref:`tpm-cloud-providers` describes, and open a root
   shell on it. The image links ``/usr/local/bin/shirudo`` to the
   runtime image's binary, so a shell that searches ``/usr/local/bin``
   before ``/usr/bin`` runs that binary as ``shirudo``
   (:ref:`runtime-invocation`).

2. Read the status report:

   .. code-block:: console

      target# shirudo status

   Check for ``Status: ok`` and every condition ``OK``. ``TreeApplied``
   reports ``no upatch tree configured`` until a config names a tree.
   ``shirudo status --show-full`` prints the TPM measurement section,
   whose ``Bound in:`` line must read ``initrd``.

3. Check the config activation:

   .. code-block:: console

      target# shirudo image status

   ``Root hash`` is the content of ``initial.roothash`` in the image
   assets, ``PCR`` is ``13``, ``Activation pending`` is ``no`` and
   ``Consistent`` is ``yes``.

4. Record the kernel the instance runs:

   .. code-block:: console

      target# cat /etc/bpf-next-kernel-build

   The file is the artifact's ``BUILD-INFO``, with the bpf-next commit,
   the carried patches and the workflow run that built the kernel.

If a check fails, :doc:`initialize` says what each failure means.

Next steps
----------

- :ref:`deliver-packages-change-config` to activate a config signed by
  your key, with repositories, a upatch tree and node labels
- :doc:`/operate/run/attest` to enroll the instance's attestation key,
  with ``enroll.provider = aws`` for an enrollment service
- :ref:`tpm-cloud-providers` for the NitroTPM's endorsement key
