..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators

shirudo bpm key
===============

Print the fingerprint of a package certificate, and add or list the
package certificates a host trusts.

Runs on: ``key add`` on a host without a config image, refused on
targets with one; ``key fingerprint`` and ``key list`` on any host.
Requires: write access to ``/var/lib/shirudo/keys`` for ``key add``.
Changes measured state: no.

Usage
-----

.. code-block:: none

   shirudo bpm key (add | fingerprint) <cert.der|package>
   shirudo bpm key list [--json]

``<package>`` is a local ``.bee`` file or an ``oci://`` reference.

Description
-----------

- ``key fingerprint`` prints the SHA-256 fingerprint of a certificate's
  public key (SPKI). The argument is a DER certificate, a ``.bee`` package
  (its ``cert.der``) or an ``oci://`` package reference. ``fingerprint``
  also reads a PEM certificate, which ``add`` refuses. The certificate
  is read once, so ``key add`` installs the bytes it fingerprints.
- ``key add`` prints the same fingerprint and installs the certificate in
  ``/var/lib/shirudo/keys/<fingerprint>.der``. When
  ``/var/lib/shirudo/keys/cert.der`` does not exist, it links ``cert.der``
  to the new file, which makes it the host's primary BPF signing
  certificate. When ``cert.der`` exists with another public key, ``add``
  refuses with ``EPERM``. It refuses a file that is not a DER
  certificate, a PEM certificate included, and a certificate whose key
  is not ML-DSA-87: a trusted set reads DER alone and takes no other
  key. Each refusal has the message of ``config register add`` and
  comes before ``add`` writes a file. On a target with a config image
  ``add`` is refused.
- ``key list`` prints the fingerprints of the certificates in
  ``/var/lib/shirudo/keys``, sorted, under the heading ``Package
  certificates (<n>):``, or ``none``. With ``--json`` it prints one
  object with ``schema`` and ``certificates``, a list of objects with
  ``fingerprint``.

``key add`` with an ``oci://`` reference installs the certificate the
registry serves. Run ``key fingerprint`` on the same reference first and
compare the result with a fingerprint you obtained out of band.

``key add`` logs ``bpm key add: package certificate <fingerprint>
trusted, from <certificate>``.

Exit status
-----------

.. list-table::
   :header-rows: 1
   :widths: 15 85

   * - Status
     - Meaning
   * - 0
     - Success.
   * - 1
     - Failure, printed as ``bpm <action>: <error>``. Also ``key add`` on
       a target with a config image.
   * - 2
     - A usage error, printed as ``bpm <subcommand>: <what is wrong>``:
       an unknown subcommand, action or option, an option given twice, a
       value missing, empty or out of range, or an argument missing or
       one too many.

Files and environment
---------------------

- ``/var/lib/shirudo/keys/``: ``<fingerprint>.der`` and ``cert.der``
- Registry access: ``BPM_OCI_USERNAME`` and ``BPM_OCI_PASSWORD``,
  ``BPM_OCI_BEARER_TOKEN``, ``REGISTRY_AUTH_FILE``, ``DOCKER_CONFIG`` and
  ``~/.docker/config.json``, ``BPM_OCI_SCHEME`` (``https`` or ``http``),
  ``BPM_OCI_CA_FILE``. See :doc:`/reference/environment`.

Examples
--------

Print the fingerprint of the certificate a package carries:

.. code-block:: console

   operator$ shirudo bpm key fingerprint ./example-shield-1.0.0.bee

Related
-------

- :doc:`bpm`
- :doc:`bpm-install`
- :doc:`keys`
- :doc:`/operate/run/deliver-packages`
- :doc:`/reference/formats/bpm-formats`
