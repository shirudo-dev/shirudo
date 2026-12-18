..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: How-to
:audience: Operators

Load a tree's publications
==========================

The checks compare what a node reports with the tree it follows, so the
backend needs every operation of that tree. A tree is a chain of signed
segments, each of which holds only the operations after its ``base.seq``
and names the segment before it by manifest digest. The publication its
tag names is the head, which holds no operations and names the open
segment the same way. A node that joins the tree through a snapshot
reports an outcome for each operation of the snapshot, so the backend
also needs to know which operations each snapshot holds.
:src:`tools/backend/jobs/tree-ingest` loads them
all. It is POSIX shell around ``clickhouse-client`` and ``shirudo bpm
tree show --walk --snapshots``, with :src:`tools/backend/jobs/tree-rows.py` to parse
the JSON, so the host that runs it needs ``python3``,
``clickhouse-client`` and, to fetch a publication, ``shirudo`` from the
operator package.

.. code-block:: console

   $ jobs/tree-ingest --tenant acme --cert /etc/shirudo/acme.pem oci://registry.example.com/acme/fleet-base
   $ shirudo bpm tree show oci://registry.example.com/acme/fleet-base --cert /etc/shirudo/acme.pem --walk --snapshots >show.json
   $ jobs/tree-ingest --tenant acme --input show.json

The first form runs ``shirudo bpm tree show oci://<repository>
[--reference <ref>] --cert <file> --walk --snapshots`` itself; the second reads a
stored output of that command, from standard input with ``--input -``.

A tree is loaded for one tenant, which ``--tenant`` names, and the
checks hold only that tenant's nodes against it: two tenants can each
have a tree of the same ``tree_id``, and they are two trees. Give the
certificate the tenant's trees are signed under. Without ``--tenant``
the tree is loaded for no tenant, which only nodes that have not
enrolled follow. A tenant that is not a lowercase letter or digit
followed by up to 62 of ``a-z``, ``0-9``, ``.``, ``_`` and ``-``, or
that ``shirudo.tenants`` does not hold (:doc:`tenants-put`), is refused
with exit status 1.

What it reads
-------------

One JSON object per publication of the walk, oldest first, from the
segment whose ``base.seq`` is 0 to the head the tag names, each
``{"schema":1,"manifest_digest":"sha256:<hex>","document":<publication document>,"snapshot":<snapshot document>}``
followed by a newline, as ``bpm tree show --walk --snapshots`` prints
them once it
has verified the signature of the publication the tag names against the
certificate and held every segment to the digest the publication after
it names, and every snapshot to the segment that names it. ``snapshot``
is ``null`` for a publication that names no snapshot and for a snapshot
the registry no longer holds, and the job reads an object without the
key the same way. A document may span lines, so the job reads a stream of JSON
values, not lines. ``bpm tree show`` without ``--walk`` prints the head
alone, which does not reach ``base.seq`` 0 and is refused, unless the
tree holds only the publication ``bpm tree create`` signed.

The job checks no signature and trusts its input. Feed it only what
``bpm tree show`` printed, which checks the signature at the tag and the
digests from there, and keep a stored output where nobody else can
write. It checks only that the segments join up: the first has
``base.seq`` 0 and neither ``base.segment_manifest_digest`` nor
``base.history_root``; every later one has both, the same ``tree_id``, a
``base.seq`` equal to the ``head.seq`` of the one before, a
``segment_manifest_digest`` naming the manifest of the one before and a
higher ``generation``; a document without operations has its
``head.seq`` at its ``base.seq`` and ends the walk, as a head does; and
every operation's ``seq`` is above its segment's ``base.seq`` and at
most its ``head.seq``. Of a snapshot it checks that the document names
one in ``base.snapshot``, that the snapshot has ``schema`` 1, the
document's ``tree_id``, its ``base.seq`` as ``seq`` and as many
operations as ``base.snapshot`` names, each with a ``seq`` above the
one before it and at most the snapshot's, and that two segments of the
walk that start at one ``seq`` come with the same snapshot. Input of
another shape, an object or a document
whose ``schema`` is not 1, or a walk that does not join up, is refused
with a message and exit status 1, and nothing is inserted.

What it writes
--------------

.. list-table::
   :header-rows: 1

   * - Table
     - Rows, each with the ``tenant``, empty for none
   * - ``shirudo.tree_pubs``
     - One per segment and one for the head: ``tree_id``, ``generation``, ``manifest_digest``, ``parent_manifest_digest`` (empty for a first publication), ``head_seq``, ``segment_base_seq`` (its ``base.seq``), ``segment_manifest_digest`` (empty for the first segment) ``history_root``, the tree's history root at ``segment_base_seq`` as the document carries it, 64 zeros for the first segment, and ``snapshot_manifest_digest``, the ``base.snapshot.manifest_digest`` of a publication that names a snapshot, set even when the input holds no snapshot for it, and empty for one that names none.
   * - ``shirudo.tree_ops``
     - One per operation: ``seq``, ``op``, ``id``, the ``selector``, and the artifact's ``repository``, ``manifest_digest``, ``layer_digest`` and ``payload_sha256`` with the ``operation_digest``.
   * - ``shirudo.upatch_fixes``
     - One per advisory ID in an operation's ``fixes``, with ``source`` ``fixes``.
   * - ``shirudo.tree_snapshots``
     - One per snapshot the input holds: ``tree_id``, ``seq`` (the ``base.seq`` of the segment that names it), ``manifest_digest`` (``base.snapshot.manifest_digest``) and ``ops``, the ``seq`` of each operation of the snapshot in rising order.

Digests are stored as 64 hex digits, without ``sha256:``. A selector is
stored as compact JSON text with its keys in the document's order, and
is not interpreted: read a key with ``JSONExtract``. ``published_at`` is
when the job loaded the publication, not when the operator published it,
because the document carries no time. Run the job soon after a
publication, because the time a node is given to catch up counts from
there.

``fixes`` is a convention between the operator and this backend, which
shirudo's nodes ignore. An operation whose ``fixes`` is not an array of
strings is loaded without fixes and named on standard error; the rest of
the publication loads.

Running it again
----------------

A segment is loaded once. The job first looks up the generations of the
tenant's tree in ``tree_pubs`` and skips every segment that is there with the
same manifest digest, so a sealed segment is loaded by the first run
that sees it, a later run adds only the segments that are new, and
``published_at`` of a loaded one stays. It inserts the operations and
fixes of the new segments before their own rows: a run that stops
halfway leaves those segments out of ``tree_pubs``, and the next run
inserts them again, which ReplacingMergeTree collapses into the same
rows. A segment whose generation is loaded under another manifest digest
is refused with status 1 and none of the walk is loaded, since two
publications of one tree cannot share a generation; look at the registry before
deleting the row. The job only adds: an advisory that a later
publication no longer names stays in ``upatch_fixes``.

A snapshot is loaded once as well, by the first run whose input holds
it, whether its segment is new or was loaded before: the job looks up
the tenant's tree in ``tree_snapshots`` and inserts the snapshots that
are not there, before the rows of ``tree_pubs``. A run that read
``null`` for a snapshot, because the registry did not serve it then,
loads the segment without it, and a later run that reads the snapshot
adds its row. A snapshot whose ``seq`` is loaded under another manifest
digest is refused like a generation under another manifest, and none of
the walk is loaded.

Connection
----------

The job runs ``clickhouse-client``, which takes the server from
``CLICKHOUSE_HOST``, ``CLICKHOUSE_USER`` and ``CLICKHOUSE_PASSWORD``.
For anything else, ``CLICKHOUSE_CLIENT`` names the command with its
options, split at spaces, for example ``clickhouse-client --secure
--port 9440`` or ``docker exec -i clickhouse clickhouse-client``. The
job's user needs ``SELECT`` on ``shirudo.tree_pubs``,
``shirudo.tree_snapshots`` and ``shirudo.tenants`` and ``INSERT`` on the
four tables. ``TREE_TENANT``, ``SHIRUDO``, ``TREE_REPOSITORY``,
``TREE_REFERENCE`` and ``TREE_CERT`` stand in for ``--tenant``,
``--shirudo``, the repository, ``--reference`` and ``--cert``.

When to run it
--------------

That is yours to choose; the job is one shot and keeps no state, so both
of these work, also together:

- *On a timer.* Run it every minute or so for each tree, from cron or a
  systemd timer. A run that finds no new generation costs one fetch and
  one query. For example, with the environment above in
  ``/etc/shirudo-backend/fleet-base.env``:

  .. code-block:: ini

     # tree-ingest@.service
     [Service]
     Type=oneshot
     EnvironmentFile=/etc/shirudo-backend/%i.env
     ExecStart=/opt/shirudo-backend/jobs/tree-ingest

     # tree-ingest@.timer
     [Timer]
     OnCalendar=minutely
     [Install]
     WantedBy=timers.target

- *On a registry webhook.* Have the registry's push notification for the
  tree's repository start the same command, through the service that
  receives your webhooks. The job reads no data from the notification. It
  fetches the publication and has it verified like any other run, so a
  forged notification can start a run but cannot make it load a segment
  that is not signed.

A timer reads the head and the segments behind it, so a head, or a
generation of the open segment, published and replaced between two runs
is never loaded. The backend loses no operation with it, because the
segments together carry every operation of the tree, and no check looks
a generation up. The time a node is given to catch up then counts from
the first publication beyond it that was loaded. Each run fetches every
segment back to ``base.seq`` 0 and every snapshot they name, one
registry request per segment and two per snapshot, and
parses all of them, also those loaded already; on a long tree, run it
from a webhook or a slower timer.

Load a tree before a tree service assigns it to a target
(:doc:`/operate/run/services`), or the checks read the target as
``publication unknown``.
