..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators, upatch authors

shirudo bpm tree show
=====================

Fetch a tree publication, verify it as a target does, and print it as
JSON.

Runs on: operator host, through the ``shirudo-build`` helper. Requires:
the certificate that signed the tree. Changes measured state: no.

Usage
-----

.. code-block:: none

   shirudo bpm tree show oci://<registry>/<repository> --cert <cert.der>
                         [--reference <ref>] [--walk]

Description
-----------

``tree show`` fetches the tree publication at
``<repository>:<reference>`` (``reference`` defaults to ``stable``) and
verifies it as ``tree sync`` does, against the certificate ``--cert``
names instead of a config image: each layer against its descriptor, the
signature, then the tree ID, the sequence numbers and each operation's
digest. It reads no node state, writes no file and leaves the registry
as it was. It prints one JSON object and a newline:

.. code-block:: none

   {"schema":1,"manifest_digest":"sha256:<hex>","document":<document>}

``schema`` is ``1``, the version of this object's format, and the
document starts with the ``schema`` of the publication format.
``manifest_digest`` is the digest of the publication's manifest, and
``document`` the signed document's bytes as published, not emitted
again, so keys a node ignores, such as ``fixes``, appear as signed. The
document may hold newlines; read the output as a JSON value, not as a
line.

With ``--walk``, it prints every segment of the tree that way, one
object and a newline per segment, oldest first: the segment at
``base.seq`` 0 first and the publication ``<reference>`` names last. It
walks back from that publication through the sealed segments by the
``base.segment_manifest_digest`` each names, and checks each one as a
target walking back does: fetched by its digest, verified, of the same
tree, ending at its successor's ``base.seq`` and of a lower generation.
It keeps only their digests and fetches each again, by digest, to print
it, so it fetches every sealed segment twice. A tree never sealed prints
the one object ``tree show`` prints without it. Like a joining target,
it refuses a tree whose current segment starts more than 1,048,576
operations in before it fetches a sealed segment, with ``bpm tree show:
the current segment starts after seq <n>, more than the 1048576
operations a joining node walks`` and ``Argument list too long``. A
sealed segment it cannot fetch or that does not check is refused with
``bpm tree show: the sealed segment <digest>, which ends at seq <n>,
cannot be fetched or does not verify``, then the errno: ``No such file
or directory`` for one the registry no longer holds, and ``Numerical
result out of range`` for one that is not the segment before its
successor. Nothing is printed before the whole walk back checks; a
segment that the registry no longer serves, or serves with other bytes,
when it is fetched again stops the output after the segments before it,
with ``bpm tree show: the sealed segment <digest> cannot be fetched
again or changed`` and the errno.

A refusal prints ``bpm tree show: <error>`` with the errno ``tree sync``
reports for the same publication: ``Key was rejected by service`` for a
signature that does not verify under the certificate, a layer that does
not match its digest or an operation digest that does not match its
operation, ``No such file or directory`` for a reference that does not
exist, and ``Invalid argument`` for a document that is not a tree
publication.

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
     - Failure, printed as ``bpm <action>: <error>``.
   * - 2
     - A usage error, printed as ``bpm <subcommand>: <what is wrong>``:
       an unknown subcommand, action or option, an option given twice, a
       value missing, empty or out of range, or an argument missing or
       one too many.
   * - 127
     - A helper subcommand cannot execute ``shirudo-build``.

Files and environment
---------------------

- The certificate ``--cert`` names
- Registry access: ``BPM_OCI_USERNAME`` and ``BPM_OCI_PASSWORD``,
  ``BPM_OCI_BEARER_TOKEN``, ``REGISTRY_AUTH_FILE``, ``DOCKER_CONFIG`` and
  ``~/.docker/config.json``, ``BPM_OCI_SCHEME`` (``https`` or ``http``),
  ``BPM_OCI_CA_FILE``. See :doc:`/reference/environment`.

Examples
--------

Print the tree publication a target would sync, verified with the
operator certificate:

.. code-block:: console

   operator$ shirudo bpm tree show oci://quay.io/example/tree --cert ~/shirudo-keys/cert.der

Print every segment of that tree, oldest first:

.. code-block:: console

   operator$ shirudo bpm tree show oci://quay.io/example/tree --cert ~/shirudo-keys/cert.der --walk

A tree of one ``add``, published to a test registry on the operator
host that serves plain HTTP, prints this, with each digest cut to its
first 8 hex digits:

.. code-block:: console

   operator$ export BPM_OCI_SCHEME=http
   operator$ shirudo bpm tree show oci://127.0.0.1:5000/shirudo/tree --cert ~/shirudo-keys/cert.der
   {"schema":1,"manifest_digest":"sha256:3731d4e9...","document":{"schema":1,"tree_id":"local-tree","generation":1,"base":{"seq":0},"operations":[{"seq":1,"op":"add","id":"cve-2026-31431-alg-splice-block","selector":{"kconfig":{"CONFIG_CRYPTO_USER_API_AEAD":["m","y"]}},"artifact":{"repository":"oci://127.0.0.1:5000/shirudo/tree","manifest_digest":"sha256:87a8dde3...","layer_digest":"sha256:631150c0...","payload_sha256":"sha256:50ad4e82..."},"fixes":["CVE-2026-31431"],"operation_digest":"sha256:dcb9e8da..."}],"head":{"seq":1}}}

The document is the tree's first generation, from ``base.seq`` 0 to
``head.seq`` 1, and its one operation carries the ``fixes`` of the
package's Beefile. :doc:`/reference/formats/upatch-tree` describes each
key.

A tree of an ``add`` and its ``delete``, each appended with
``--segment-ops 1``, holds two segments:

.. code-block:: console

   operator$ shirudo bpm tree show oci://127.0.0.1:5000/shirudo/segs --cert ~/shirudo-keys/cert.der --walk
   {"schema":1,"manifest_digest":"sha256:41350005...","document":{"schema":1,"tree_id":"local-segs","generation":1,"base":{"seq":0},"operations":[{"seq":1,"op":"add","id":"cve-2026-31431-alg-splice-block","selector":{"kconfig":{"CONFIG_CRYPTO_USER_API_AEAD":["m","y"]}},"artifact":{"repository":"oci://127.0.0.1:5000/shirudo/segs","manifest_digest":"sha256:87a8dde3...","layer_digest":"sha256:631150c0...","payload_sha256":"sha256:50ad4e82..."},"fixes":["CVE-2026-31431"],"operation_digest":"sha256:ca46b424..."}],"head":{"seq":1}}}
   {"schema":1,"manifest_digest":"sha256:7d917ac0...","document":{"schema":1,"tree_id":"local-segs","generation":2,"parent_manifest_digest":"sha256:41350005...","base":{"seq":1,"segment_manifest_digest":"sha256:41350005...","history_root":"14fd42fe...","snapshot":{"manifest_digest":"sha256:4e9bdbd6...","operations":1}},"operations":[{"seq":2,"op":"delete","id":"cve-2026-31431-alg-splice-block","selector":{"kconfig":{"CONFIG_CRYPTO_USER_API_AEAD":["m","y"]}},"artifact":{"repository":"oci://127.0.0.1:5000/shirudo/segs","manifest_digest":"sha256:e2f6791e...","layer_digest":"sha256:d6beec0e...","payload_sha256":"sha256:b0dd1b78..."},"operation_digest":"sha256:2fe5b38d..."}],"head":{"seq":2}}}

The second object is the publication ``stable`` names. Its
``base.segment_manifest_digest`` is the ``manifest_digest`` of the first
object, the sealed segment, which ends at ``base.seq`` 1.

Related
-------

- :doc:`bpm`
- :doc:`bpm-tree-sync`
- :doc:`bpm-tree-append`
- :doc:`/reference/formats/upatch-tree`
- :doc:`/upatches/publish/publishing`
