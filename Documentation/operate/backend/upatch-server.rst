..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: How-to
:audience: Operators

Run the upatch service
======================

The upatch service of :src:`tools/backend/enroll-server` keeps the
catalog of the upatches you have published for a tree to carry, each a
``[upatches.tree]`` entry of a package in the registry: for each
version of a upatch, its description, the advisories it fixes and where
its package is published. You put, read and delete the entries through
an API that takes a token for every call.
:doc:`/reference/formats/upatch-service` gives its messages. The
catalog's table, :doc:`shields-put` and :doc:`xtop` call such a upatch
a shield.

The catalog is what you say you published. The service checks the form
of a record and that it names a package of your tenant on its registry.
It reads no package and asks no registry.

The service is an example, like the rest of the backend. Only operators
call it: keep its listener off the network the nodes are on.

upatches, versions and tenants
------------------------------

A upatch has an ``id``, the ``id`` of the entry in its package's
Beefile (:doc:`/reference/formats/beefile`). The catalog holds one
record for each version of it you put:

.. list-table::
   :header-rows: 1
   :widths: 22 78

   * - Member
     - What it says
   * - ``reference``
     - Where the package is: ``oci://<registry>/<repository>:<version>``,
       as ``shirudo bpm push`` prints it. Its last path component is
       the package and its tag the version.
   * - ``manifest_digest``
     - The digest of the package's manifest, which ``bpm push`` prints
       after the reference. ``shirudo bpm tree append`` takes a
       published package by the two.
   * - ``fixes``
     - The advisories the upatch fixes, as the entry's ``fixes`` has
       them.
   * - ``selector``
     - The entry's selector. The catalog copies it and never evaluates
       it: the nodes a tree operation applies to are the ones the
       package's own selector matches.
   * - ``description``
     - A line of text for whoever chooses a upatch.

Every record belongs to a tenant, which the caller's token names. A
call reads and changes the records of its tenant only, and the upatches
of two tenants may have the same ``id``. The policy gives each tenant a
namespace, a path under the service's registry, and the service takes a
record only when its package is under that path.

A version of a upatch has one reference. Putting the version again
with the same reference replaces its record, which is how you correct a
description or record a package you pushed again. Putting it with
another reference is refused with status 409 until you delete the
record.

Build it
--------

The crate needs the Rust release ``rust-toolchain.toml`` names, CMake
and a C compiler, which its TLS library builds with.

.. code-block:: console

   $ cd tools/backend/enroll-server
   $ cargo build --release --locked

The binary is ``target/release/upatch-server``. The same build makes
``enroll-server`` (:doc:`enroll-server`) and ``tree-server``
(:doc:`tree-server`).

Write the policy
----------------

.. code-block:: json

   {"limits": {"per_ip_burst": 600, "per_ip_per_minute": 600},
    "tokens": {"issuer": "https://issuer.example.com",
               "audience": "shirudo-upatch",
               "keys_file": "/etc/upatch/keys.json",
               "max_lifetime_s": 3600,
               "leeway_s": 60},
    "registry": "registry.example.com",
    "tenants": {"acme": {"namespace": "acme"},
                "globex": {"namespace": "customers/globex"}}}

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
   * - ``tokens``
     - Whose tokens the service takes, with the keys of the tree
       service's policy (:doc:`tree-server`). Give this service an
       ``audience`` of its own, so that a token for the tree service is
       not good here.
   * - ``registry``
     - The registry every upatch is published on, ``<host>`` or
       ``<host>:<port>``, where the host is a name or an IPv4 address.
       A record that names another registry is refused.
   * - ``tenants``
     - The tenants the service serves, 1 to 1024, each under the name
       its tokens carry in ``tenant``. A call under a token of any
       other tenant gets status 404.
   * - ``tenants.<name>.namespace``
     - The path under the registry that holds the tenant's packages:
       one or more components of letters, digits, ``.``, ``_`` and
       ``-``, joined by ``/``, at most 255 bytes. No tenant's namespace
       is another's or under another's, so a package belongs to one
       tenant.

Tokens and the certificate are those of the tree service: an issuer of
yours signs a JWT that names the operator in ``sub`` and the tenant in
``tenant``, and the service speaks TLS 1.3 with a hybrid ML-KEM key
exchange only (:doc:`tree-server`, "Issue tokens" and "Give it a
certificate"). Whoever your issuer gives a tenant's name can change
that tenant's catalog.

Run it
------

.. code-block:: console

   $ CLICKHOUSE_USER=upatch \
       CLICKHOUSE_KEY_FILE=/run/credentials/clickhouse.key \
       upatch-server --listen=127.0.0.1:8446 \
       --cert=/etc/upatch/server.pem --key=/etc/upatch/server.key \
       --policy=/etc/upatch/policy.json --clickhouse=http://127.0.0.1:8123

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
     - The ClickHouse user, when the server wants one.
   * - ``CLICKHOUSE_KEY_FILE``
     - A file that holds that user's key.
   * - ``CLICKHOUSE_CA_FILE``
     - PEM roots for an ``https`` ClickHouse URL. Default: the system's.

The service exits with status 0 on ``SIGTERM``, 1 when a file cannot be
read or parsed or it cannot start, and 2 for wrong usage. It reads the
policy and the key file once, at start: restart it after a change.

Least privilege
~~~~~~~~~~~~~~~

- ClickHouse: ``SELECT`` and ``INSERT`` on ``shirudo.shield_catalog``
  and ``shirudo.upatch_changes``.
- Network: only operators reach ``--listen``. The service connects to
  ClickHouse and to nothing else.

Put a upatch
------------

Push the package and keep the reference and the digest ``bpm push``
prints (:doc:`/upatches/publish/publishing`):

.. code-block:: console

   operator$ shirudo bpm push xfs-fix-1.0.0.bee oci://registry.example.com/acme/xfs-fix \
       --keys-dir <keys-dir>
   oci://registry.example.com/acme/xfs-fix:1.0.0 sha256:65fc...

Get a token from your issuer and put the record under the upatch's
``id``:

.. code-block:: console

   $ curl --cacert ca.pem --tlsv1.3 --curves X25519MLKEM768 \
       -H "Authorization: Bearer $TOKEN" -X PUT \
       -d '{"schema":"shirudo.upatch.record/1","reference":"oci://registry.example.com/acme/xfs-fix:1.0.0","manifest_digest":"sha256:65fc...","fixes":["CVE-2026-63984"],"description":"Bounds the extent count"}' \
       https://127.0.0.1:8446/v1/upatches/xfs-fix
   {"schema":"shirudo.upatch.record/1","id":"xfs-fix","package":"xfs-fix","version":"1.0.0","reference":"oci://registry.example.com/acme/xfs-fix:1.0.0","manifest_digest":"sha256:65fc...","fixes":["CVE-2026-63984"],"selector":{},"description":"Bounds the extent count"}

``fixes``, ``selector`` and ``description`` may be left out. An entry
of the catalog :src:`tools/put-shields` writes with ``--catalog`` has
every member of a record but ``schema``.

Read the catalog back:

.. code-block:: console

   $ curl --cacert ca.pem --tlsv1.3 --curves X25519MLKEM768 \
       -H "Authorization: Bearer $TOKEN" \
       https://127.0.0.1:8446/v1/upatches

The list has every version of every upatch, 64 to a reply. ``GET
/v1/upatches/xfs-fix`` answers the version of the upatch put last, which
need not be the highest, and ``GET /v1/upatches/xfs-fix?version=1.0.0``
that version.

``DELETE /v1/upatches/xfs-fix?version=1.0.0`` deletes a version. Without
``version`` the call deletes the one version a upatch has, and is
refused with status 409 when it has several.

What it keeps and what it does not
----------------------------------

Everything the service knows is in ClickHouse, in
``shirudo.shield_catalog`` (:doc:`tables/reference`). It holds no
record in memory.

- A restart loses nothing.
- While ClickHouse is away, every call gets status 503.
- One instance only. The service checks that a version has one
  reference under a lock of its own process, which a second instance
  does not share.
- It keeps no token and no list of tokens it has seen. A token works
  for every call until it expires.

Each change leaves a row in ``shirudo.upatch_changes``: the tenant, the
operator, ``catalog.put`` or ``catalog.delete``, the upatch and the
version, with what a put set. The service writes that row before the
change. When ClickHouse fails between the two, the caller gets status
503, the row stays, and making the change again logs it again. A put
that changes nothing writes nothing.

The rows :doc:`shields-put` loads are in the same table under the empty
tenant. No token names that tenant, so the service shows them to no one
and changes none of them. :doc:`xtop` lists the upatches of every tenant
with those.

Write a tenant's rows only through the service. It refuses to answer
from a row whose values it would not have stored, with status 503.

Read its log
------------

The service logs to standard error: one line for each change it made,
each call it refused and each failure of ClickHouse. It never logs a
token.

.. list-table::
   :header-rows: 1
   :widths: 34 66

   * - Line
     - What to do
   * - ``changed``
     - Nothing: a version of a upatch was put or deleted. The line has
       the ``tenant``, the ``operator``, the ``action``, the ``upatch``
       and its ``version``.
   * - ``operator call refused``
     - Read ``why`` and ``peer``, as for the tree service
       (:doc:`tree-server`, "Read its log").
   * - ``refused: the policy does not name the tenant``
     - A token of your issuer names a tenant that ``tenants`` lacks.
       Add the tenant to the policy, or stop issuing its tokens for
       this audience.
   * - ``refused: the reference is outside the tenant's namespace``
     - The record names another registry than ``registry``, or a
       package that is not under ``tenants.<name>.namespace``.
   * - ``refused: the version has another reference``
     - The catalog has this version of the upatch at another reference.
       Delete that record, then put the other.
   * - ``refused: the upatch has several versions``
     - A ``DELETE`` without ``version``. Name the version.
   * - ``malformed call``
     - Read ``why``: the body is not a record, or an ``id``, a version
       or a value is not in its form
       (:doc:`/reference/formats/upatch-service`).
   * - ``ClickHouse failed``
     - ClickHouse did not answer, and the caller got status 503. When
       the error says that the table holds a row the service did not
       write, or two rows for one name, someone inserted a tenant's
       upatch past the service: remove that row.

Limits
------

- A record is not checked against the registry. A reference that does
  not resolve, or a digest that is not the package's, is found by the
  command that fetches the package.
- Whoever can call the API for a tenant decides what that tenant's
  catalog says. The catalog signs nothing and loads nothing on a node.
- The limit counts by source address, so operators behind one address
  share a budget.
