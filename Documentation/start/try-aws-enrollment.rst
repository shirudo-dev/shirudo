..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: How-to
:audience: Operators

Try self-enrollment on AWS
==========================

An EC2 instance with a NitroTPM has no endorsement certificate, so
nothing on the instance can show that its TPM is one of yours. The EC2
API can: it returns the endorsement key of an instance in your account.
This page takes one instance through
:doc:`self-enrollment </operate/run/attest>` with the ``aws`` provider of
the example backend's enrollment service
(:doc:`/operate/backend/enroll-server`), by hand.

No test of the tree runs these steps. The tests cover the ``aws``
provider against a stand-in for the EC2 API, and the end-to-end tier
enrolls a node with the ``tpm`` provider. Read each step's check before
you go on, and treat a difference from what it says as a finding.

Before you begin
----------------

- An AWS account in which you may launch instances, create an IAM role
  and read ``ec2:DescribeInstances`` and ``ec2:GetInstanceTpmEkPub``.
- The example backend with its ClickHouse reachable from the instance
  that will run the service (:doc:`/operate/backend/index`).
- The operator package, a config signing key of your own, and the
  target AMI built with that key's certificate embedded
  (:src:`infra/aws/packer/README.md`, "Embed an additional config
  verification certificate"). Without it you cannot sign the config
  image that names the service.
- The enrollment service built (:doc:`/operate/backend/enroll-server`,
  "Build it").
- The backend's tree service running on that ClickHouse, and a session
  with it as an operator of the tenant ``trial``
  (:doc:`/operate/backend/tree-server`, :doc:`/reference/cli/backend`).
  It makes the tenant's token in step 4. Without it, draw the token by
  hand and name its digest in the policy
  (:doc:`/operate/backend/enroll-server`, "Make a tenant token").

Steps
-----

1. Make a certificate authority for the service and a server
   certificate for the name or address the targets will reach it at.
   The service speaks TLS 1.3 with hybrid ML-KEM key exchange only; any
   key and certificate that OpenSSL writes as PEM serve.

2. Launch an instance for the service in the VPC of the targets, with
   an instance role that allows only:

   .. code-block:: json

      {"Version": "2012-10-17",
       "Statement": [{"Effect": "Allow",
                      "Action": ["ec2:DescribeInstances",
                                 "ec2:GetInstanceTpmEkPub"],
                      "Resource": "*"}]}

   Allow inbound connections to the service's port from the targets'
   security group only.

3. Write the policy on that instance, with your account, region and a
   tag that only instances you mean to enroll carry:

   .. code-block:: json

      {"aws": {"source": "aws:123456789012",
               "accounts": ["123456789012"],
               "regions": ["eu-central-1"],
               "image_ids": ["ami-0123456789abcdef0"],
               "require_tags": {"shirudo:enroll": "yes"},
               "node_id": "instance-id"},
       "tenants": {"trial": {"aws_accounts": ["123456789012"]}}}

   ``image_ids`` holds the AMI you built. The tenant ``trial`` names no
   token: the service takes the ones the tree service made for the
   tenant, which it finds in ``shirudo.tenant_tokens``. Start the
   service (:doc:`/operate/backend/enroll-server`, "Run it").

4. Make the tenant's token, into the directory you build the config
   image from:

   .. code-block:: console

      $ shirudo backend tenant token --output config/etc/shirudo/tenant-token
      Token file:            config/etc/shirudo/tenant-token
      Token digest:          4e5d0d1c...

   The tree service draws the token for the tenant of your session,
   stores its digest and answers with the token once; the command
   writes it to the file with mode ``0600``. The enrollment service
   takes it from the next request on, without a restart. Keep the
   digest: ``shirudo backend tenant retire <digest>`` ends the token.

5. Build the config image. Its ``etc/shirudo/shirudo.conf`` names the
   service, with the authority's certificate beside it as
   ``etc/shirudo/enroll-ca.pem`` and the token of step 4 as
   ``etc/shirudo/tenant-token``:

   .. code-block:: none

      enroll.url = https://<service>:8443
      enroll.provider = aws
      enroll.ca_file = /etc/shirudo/enroll-ca.pem
      tenant.token_file = /etc/shirudo/tenant-token

   Sign it with your config key (:doc:`/operate/run/deliver-packages`,
   "Change the signed config").

6. Launch a target from the AMI with the tag of step 3, on an instance
   type built on the Nitro system, and activate the config image on it
   with ``shirudo image update``.

7. Check what the target will claim and what EC2 says of it. On the
   target:

   .. code-block:: console

      target# cat /sys/devices/virtual/dmi/id/board_asset_tag

   prints the instance ID. On a host with the service's permissions:

   .. code-block:: console

      $ aws ec2 get-instance-tpm-ek-pub --instance-id <instance-id> \
          --key-type rsa-2048 --key-format tpmt

   prints the endorsement key the service will make its challenge for.

8. Enroll, or wait for ``shirudo-enroll.service`` to do it:

   .. code-block:: console

      target# shirudo attest enroll
      target# shirudo status

   The second command's ``Enrollment:`` line names the instance ID. The
   service logs ``challenge issued`` and ``enrolled`` for it.

9. Check the binding from the backend, not from the target. The row of
   the instance in ``shirudo.enrollment_records`` has the ``ek_name``
   the service computed from what EC2 returned, and verifies again
   offline as :doc:`/operate/backend/enroll-server` shows under "What
   it keeps and what it does not". The node reads ``enrolled`` in
   ``shirudo.nodes``.

When it does not enroll
-----------------------

The target's message names the kind of failure
(:doc:`/reference/cli/attest-enroll`) and the service's log the reason.

.. list-table::
   :header-rows: 1
   :widths: 40 60

   * - What you see
     - Where to look
   * - ``enroll_refused`` with ``policy`` right after launch
     - The instance was not ``running`` or not tagged yet. The service
       keeps a refusal for 5 seconds, and the unit tries again 10
       seconds after it failed.
   * - ``enroll_refused``, ``no DMI board asset tag``
     - The instance type is not built on the Nitro system.
   * - ``enroll_refused``, ``the TPM refused the challenge``
     - The key EC2 returned is not the endorsement key of the TPM the
       target reads. Compare ``ek.name`` of ``shirudo attest`` on the
       target with the name the service logged.
   * - ``enroll_refused`` with ``policy`` on every try
     - The token in the image is not one of the tenant ``trial``, or was
       retired: ``shirudo backend tenant list`` shows the digests the
       tenant has, and ``sha256sum`` of the token file the one the
       image carries.
   * - ``enroll_unreachable``
     - The security group, the service's address in ``enroll.url``, or a
       TLS client that the service refuses: it accepts hybrid ML-KEM
       groups only.
   * - Status 503 in the service's log, ``GetInstanceTpmEkPub failed``
     - The instance role lacks the permission, or the AMI was not
       registered with NitroTPM support.
