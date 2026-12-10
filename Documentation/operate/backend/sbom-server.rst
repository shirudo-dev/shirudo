..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: How-to
:audience: Operators

Run the SBOM service
====================

The SBOM service of :src:`tools/backend/servers` puts the SBOM
store behind an API that takes a token for every call. An operator, or
an image pipeline that holds an operator's token, does four things
through it:

- Store the CycloneDX SBOM of an image for its tenant.
- Read what the backend knows of an image: whether a scan has read it,
  when, and with which vulnerability database.
- Read the findings of the image's newest scan.
- Remove an image.

The service writes the store by running :doc:`sbom-put` and
:doc:`sbom-delete`, so a pipeline that calls the service and one that
runs the jobs get the same store. It reads the tables :doc:`sbom-scan`
loads and scans nothing itself: the findings of an image arrive with
the next run of that job. :doc:`/reference/formats/sbom-service` gives
its messages.

The service is an example, like the rest of the backend. Only operators
call it: keep its listener off the network the nodes are on. It holds
no signing key, and nothing a target loads depends on it.

Images and tenants
------------------

An image has an id, a version and, when it was built with verity, the
root hash of its verity tree: what a node reports in its keepalive as
``image.id``, ``image.version`` and ``image.root``
(:doc:`exposure`). The same id and version with another root is another
image.

Every image belongs to a tenant, which the caller's token names. A call
reads and changes the images of its tenant only. Two tenants that boot
the same image each store it, and each reads its own findings. The
service takes the tokens of any tenant your issuer names, and stores
an image only for a tenant ``shirudo.tenant_tokens`` names
(:doc:`tenants-put`).

The store is written once. Storing an image again with the same SBOM
changes nothing, and with another SBOM is refused until you delete the
image.

Build it
--------

The crate needs the Rust release ``rust-toolchain.toml`` names, CMake
and a C compiler, which its TLS library builds with.

.. code-block:: console

   $ cd tools/backend/servers
   $ cargo build --release --locked

The binary is ``target/release/sbom-server``. The same build makes
``enroll-server`` (:doc:`enroll-server`), ``tree-server``
(:doc:`tree-server`) and ``upatch-server`` (:doc:`upatch-server`).

The service's host needs the jobs directory of the backend,
:src:`tools/backend/jobs`, with ``sbom-put``, ``sbom-delete``,
``job.sh``, ``common.py`` and ``sbom-rows.py`` in it, and what those
two jobs need: ``python3``, ``clickhouse-client``, and the AWS command
line ``aws`` for a store in S3.

Write the policy
----------------

.. code-block:: json

   {"limits": {"per_ip_burst": 600, "per_ip_per_minute": 600,
               "command_timeout_s": 120, "jobs": 4,
               "sbom_bytes": 16777216,
               "list_images": 256, "list_findings": 1024},
    "tokens": {"issuer": "https://issuer.example.com",
               "audience": "shirudo-sbom",
               "keys_file": "/etc/sbom/keys.json",
               "max_lifetime_s": 3600,
               "leeway_s": 60},
    "store": "s3://fleet-sboms",
    "jobs_dir": "/usr/lib/shirudo/backend/jobs"}

The service refuses a policy file with a key it does not know or a key
given twice.

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Key
     - Value
   * - ``limits.per_ip_burst``, ``limits.per_ip_per_minute``
     - Requests one source address may make at once, and how many it
       regains each minute. Default 600 and 600. An IPv6 address counts
       by its /64.
   * - ``limits.command_timeout_s``
     - How long one run of a job may take, 1 to 900 seconds. Default
       120. A put reads the SBOM and writes it to the store within it.
       A run that takes longer is killed with every process it started.
   * - ``limits.jobs``
     - How many jobs run at once, 1 to 32. Default 4. A put or a delete
       beyond them gets status 429.
   * - ``limits.sbom_bytes``
     - The largest SBOM a put may carry, in bytes, 1 to 67108864,
       64 MiB. Default 16777216, 16 MiB.
   * - ``limits.list_images``, ``limits.list_findings``
     - How many images, 1 to 256, and how many findings, 1 to 1024,
       one answer to a list holds. Default 256 and 1024. A caller reads
       a longer list answer after answer, each from the ``next`` of the
       one before.
   * - ``tokens``
     - Whose tokens the service takes, with the keys of the tree
       service's policy (:doc:`tree-server`). Give this service an
       ``audience`` of its own, so that a token for the tree service or
       the upatch service is not good here.
   * - ``store``
     - The SBOM store :doc:`sbom-scan` reads: ``file://`` and an
       absolute directory, or ``s3://<bucket>[/<prefix>]``. The jobs
       get it as ``--store``.
   * - ``jobs_dir``
     - Absolute path of the directory that holds ``sbom-put`` and
       ``sbom-delete``.

Tokens and the certificate are those of the tree service: an issuer of
yours signs a JWT that names the operator in ``sub`` and the tenant in
``tenant``, and the service speaks TLS 1.3 with a hybrid ML-KEM key
exchange only (:doc:`tree-server`, "Issue tokens" and "Give it a
certificate"). Whoever your issuer gives a tenant's name can store and
remove that tenant's images. A token for a pipeline is an operator's
token: give it a ``sub`` that names the pipeline, which the log then
shows.

Run it
------

.. code-block:: console

   $ CLICKHOUSE_USER=sbom \
       CLICKHOUSE_KEY_FILE=/run/credentials/clickhouse.key \
       sbom-server --listen=127.0.0.1:8447 \
       --cert=/etc/sbom/server.pem --key=/etc/sbom/server.key \
       --policy=/etc/sbom/policy.json --clickhouse=http://127.0.0.1:8123

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Option
     - Purpose
   * - ``--listen``
     - Where operators call. Bind it to an address only operators
       reach.
   * - ``--cert``, ``--key``
     - The PEM certificate chain and private key of the listener.
   * - ``--policy``
     - The policy file.
   * - ``--clickhouse``
     - The URL of ClickHouse's HTTP interface, ``http`` or ``https``,
       without credentials.

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Variable
     - Purpose
   * - ``CLICKHOUSE_USER``
     - The ClickHouse user, when the server wants one. The service
       reads it, and ``sbom-put`` gets it too.
   * - ``CLICKHOUSE_KEY_FILE``
     - A file that holds that user's key, for the service itself.
   * - ``CLICKHOUSE_CA_FILE``
     - PEM roots for an ``https`` ClickHouse URL. Default: the system's.
   * - ``CLICKHOUSE_CLIENT``, ``CLICKHOUSE_HOST``, ``CLICKHOUSE_PASSWORD``
     - What ``sbom-put`` reads to look the tenant up (:doc:`sbom-put`).
   * - ``S3_CLIENT`` and every variable whose name starts with ``AWS_``
     - What the jobs read to reach a store in S3.
   * - ``HOME``
     - Where ``aws`` and ``clickhouse-client`` look for their
       configuration.

The service reaches ClickHouse over its HTTP interface, and
``sbom-put`` with ``clickhouse-client``, so the two take their
credentials apart. A job gets ``PATH``, ``CLICKHOUSE_USER`` and the
variables of the last three rows, each only when it is set and not
empty, and nothing else of the service's: not ``CLICKHOUSE_KEY_FILE``,
and no token. The service passes a job its
values as arguments and runs no shell on them.

The service exits with status 0 on ``SIGTERM``, 1 when a file cannot be
read or parsed or it cannot start, and 2 for wrong usage. It reads the
policy and the key file once, at start, and checks then that the two
jobs are in ``jobs_dir``: restart it after a change.

Least privilege
~~~~~~~~~~~~~~~

- ClickHouse, for the service: ``SELECT``, ``INSERT`` and ``ALTER
  DELETE`` on ``shirudo.sbom_images``, and ``SELECT`` on
  ``shirudo.sbom_vulns``, and with ``tokens.tenant_from`` ``members``,
  ``SELECT`` on ``shirudo.tenant_members``. For ``sbom-put``: ``SELECT`` on
  ``shirudo.tenant_tokens``. :src:`tools/backend/sql/60-access.sql`
  creates no user for a service: create this one as you create those of
  the tree service and the upatch service.
- Store: read, write and delete on the store's directory or bucket.
- Files: the service's user reads the jobs and cannot write them.
  Whoever can write ``jobs_dir`` runs code as the service.
- Network: only operators reach ``--listen``. The service connects to
  ClickHouse, and the jobs to ClickHouse and to the store.

Store an SBOM
-------------

Build the image and its CycloneDX JSON SBOM, get a token from your
issuer into a file, and put the SBOM under the image's id and version.
``shirudo backend sbom`` makes every call of the service
(:doc:`/reference/cli/backend`), from a session of ``shirudo backend
login --sbom`` or with a token file:

.. code-block:: console

   operator$ shirudo backend sbom put fleet-os 2026.11.1 --sbom sbom.cdx.json \
       --root a3c3f1b0e4c2d7f09e3b6b2a8b1d5e7c4f6a9d0b2c8e1f3a5b7d9c0e2f4a6b8c \
       --built-at 2026-11-02T08:00:00Z

Any other HTTPS client that offers a hybrid ML-KEM key exchange will do
as well, here curl built with OpenSSL 3.5:

.. code-block:: console

   operator$ curl --cacert ca.pem --curves X25519MLKEM768 \
       -H "Authorization: Bearer $(cat operator.token)" \
       -X PUT --data-binary @sbom.cdx.json \
       'https://127.0.0.1:8447/v1/sboms/fleet-os/2026.11.1?root=a3c3f1b0e4c2d7f09e3b6b2a8b1d5e7c4f6a9d0b2c8e1f3a5b7d9c0e2f4a6b8c&built_at=2026-11-02T08:00:00Z'
   {"schema":"shirudo.sbom.image/1","image_id":"fleet-os","image_version":"2026.11.1","image_root":"a3c3f1b0e4c2d7f09e3b6b2a8b1d5e7c4f6a9d0b2c8e1f3a5b7d9c0e2f4a6b8c","sbom_format":"cyclonedx-json","sbom_sha256":"fd2407ebf451915ddb23cd4cabd3cee23db62e7f1d7a81c8c3cfb3b1c48596e4","built_at":1793606400,"state":"pending","scanned_at":0,"db_version":""}

Leave ``root`` out for an image built without verity, and ``built_at``
out to have the image built at the time of the call. The image is
``pending`` until :doc:`sbom-scan` reads it. The service does not run
that job: schedule it as its page says, or run it after a put.

.. list-table::
   :header-rows: 1
   :widths: 24 76

   * - Status
     - What happened
   * - 200
     - The store holds the image with this SBOM, stored now or before.
   * - 400
     - The id, the version, the root or the time is not in its form, or
       the SBOM is not one the scan could read. The log has what the
       job said.
   * - 404
     - ``shirudo.tenant_tokens`` does not name the token's tenant. Load
       it with :doc:`tenants-put`.
   * - 409
     - The store holds the image with another SBOM. An image whose
       content changed has another version or another root. To replace
       the SBOM of this one, delete the image first.
   * - 413
     - The SBOM is larger than ``limits.sbom_bytes``.
   * - 429
     - Another call is changing the image, or ``limits.jobs`` jobs are
       running. Make the call again.
   * - 503
     - The job failed or ClickHouse did not answer. Read the log, and
       make the call again: a put of what the store holds changes
       nothing.

Read an image and its findings
------------------------------

.. code-block:: console

   operator$ curl --cacert ca.pem --curves X25519MLKEM768 \
       -H "Authorization: Bearer $(cat operator.token)" \
       'https://127.0.0.1:8447/v1/sboms/fleet-os/2026.11.1/findings?root=a3c3f1b0e4c2d7f09e3b6b2a8b1d5e7c4f6a9d0b2c8e1f3a5b7d9c0e2f4a6b8c'
   {"schema":"shirudo.sbom.findings/1","image_id":"fleet-os","image_version":"2026.11.1","image_root":"a3c3f1b0e4c2d7f09e3b6b2a8b1d5e7c4f6a9d0b2c8e1f3a5b7d9c0e2f4a6b8c","state":"ok","scanned_at":1793610000,"findings":[{"vuln_id":"CVE-2026-0001","package":"openssl","installed":"3.5.1-1","fixed":"3.5.2-1","severity":"HIGH"}]}

The same path without ``/findings`` answers with the image alone, and
``GET /v1/sboms`` with the tenant's images. ``state`` says what the
findings are worth:

.. list-table::
   :header-rows: 1
   :widths: 24 76

   * - ``state``
     - Meaning
   * - ``pending``
     - No scan has read the image. It has no findings yet.
   * - ``ok``
     - The findings are those of the scan at ``scanned_at``. An empty
       list says that the scan found nothing.
   * - ``missing``, ``hash_mismatch``, ``parse_error``,
       ``unsupported_format``
     - The scan could not read the image from the store
       (:doc:`sbom-scan`). It has no findings, and its nodes show as
       not covered by an SBOM.

A list that is cut has a ``next``: pass it as ``after`` to read on. The
findings are what the image's SBOM holds. Which nodes boot the image,
and which findings a upatch shields, is in ``shirudo.node_vulns``
(:doc:`exposure`) and :doc:`xtop`, not in this service.

Remove an image
---------------

.. code-block:: console

   operator$ curl --cacert ca.pem --curves X25519MLKEM768 \
       -H "Authorization: Bearer $(cat operator.token)" -X DELETE \
       'https://127.0.0.1:8447/v1/sboms/fleet-os/2026.11.1?root=a3c3f1b0e4c2d7f09e3b6b2a8b1d5e7c4f6a9d0b2c8e1f3a5b7d9c0e2f4a6b8c'

The service removes the image from the store with :doc:`sbom-delete`,
then its row from ``shirudo.sbom_images``, and answers with the image
as it was. The findings of its scans stay in ``shirudo.sbom_vulns``
until that table's retention removes them. Nodes that still boot the
image then show as not covered by an SBOM.

A delete that fails after the store and before the row answers status
503 and leaves the row. Make the call again: the job finds nothing to
remove, and the row goes. A scan that read the image before the delete
removed it loads the image's row once more, and the same call removes
that row too.

What it keeps and what it does not
----------------------------------

Everything the service knows is in the store and in the two tables. It
holds no record in memory and has no table of its own.

- A restart loses nothing. A put that was running either stored the
  image or did not, and the put made again says which.
- It keeps no table of changes. A change it made is a line of its log
  and nowhere else: keep the log if you need to know who stored or
  removed an image.
- While ClickHouse is away, a read gets status 503. A put still stores
  the image and then gets status 503, and the next scan loads the
  image's row whether or not the put is made again.
- One instance only. The service turns a second change to an image away
  while one runs, under a lock of its own process, which a second
  instance does not share: a put beside a delete could leave a row
  whose image the store no longer holds, which no scan refreshes.
- It keeps no token and no list of tokens it has seen. A token works
  for every call until it expires.

The row of a ``pending`` image is the only row the service writes. It
carries a scan time of zero, so a scan's row for the image replaces it
whichever of the two was written first. The service writes it after
the job stored the image, and only for an image that has no row. For
an image the store already held, the build time in that row is the one
the call named, which the store does not take: the scan's row has the
store's.

A job that someone runs by hand while the service runs is not held
back by the service's lock. Remove an image through the service or by
hand, not both at once.

Read its log
------------

The service logs to standard error: one line for each change it made,
each call it refused, each job that failed and each failure of
ClickHouse. It never logs a token, and never an SBOM.

.. list-table::
   :header-rows: 1
   :widths: 34 66

   * - Line
     - What to do
   * - ``changed``
     - Nothing. The line has the ``tenant``, the ``operator``, the
       ``action``, ``sbom.put`` or ``sbom.delete``, and its
       ``subject``, the image as ``<id>/<version>/<root>`` with ``-``
       for no root. A put of what the store already holds logs it too.
   * - ``operator call refused``
     - Read ``why`` and ``peer``, as for the tree service
       (:doc:`tree-server`, "Read its log").
   * - ``refused: the store holds another sbom for the image``
     - A put of an image that is stored with another SBOM. Give the
       image the version or the root it has now, or delete it first.
   * - ``refused: the job refuses the image``
     - ``said`` has what ``sbom-put`` wrote: the SBOM is not CycloneDX
       JSON, or a value is not in the form the job takes.
   * - ``refused: shirudo.tenant_tokens does not name the tenant``
     - A token of your issuer names a tenant the backend does not
       know. Load the tenant with :doc:`tenants-put`, or stop issuing
       its tokens for this audience.
   * - ``refused: a change to the image is running``, ``refused: as
       many jobs as may run are running``
     - The caller got status 429 and makes the call again. Raise
       ``limits.jobs`` when the second line is frequent.
   * - ``the job failed``
     - ``job`` names it and ``why`` has its status and the start of
       what it wrote to standard error, or says that it ran longer
       than ``limits.command_timeout_s`` and was ended. The caller got
       status 503. See :doc:`sbom-put` and :doc:`sbom-delete` for what
       the job needs.
   * - ``malformed call``
     - Read ``why``: a name, the query string or the body is not what
       the call takes (:doc:`/reference/formats/sbom-service`).
   * - ``ClickHouse failed``
     - ClickHouse did not answer, and the caller got status 503. When
       the error says that a table holds a row the jobs did not write,
       or two rows for one image, someone inserted a row past the
       jobs: remove that row.

Limits
------

- Whoever can call the API for a tenant decides which SBOM the backend
  reads for the tenant's images, and can remove any of them. An SBOM
  that leaves a package out hides its findings from
  ``shirudo.node_vulns``. It changes nothing a target loads.
- The service does not check that an SBOM describes the image it is
  stored for. No one can: the binding of a node to an image is the
  root the node reports (:doc:`exposure`), and the SBOM is the
  pipeline's account of that image.
- An image stored through the service is not scanned until
  :doc:`sbom-scan` runs.
- A put holds the whole SBOM in memory, up to ``limits.sbom_bytes``,
  and the service reads at most 32 of them at once.
- The limit counts by source address, so pipelines behind one address
  share a budget.
