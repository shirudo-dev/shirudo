..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators

Reference
=========

What the checks compare a record against, and what the operator says of a
node. nodes fills itself from accepted records; tree-ingest loads the tree
tables; labels-put loads label_sets; enroll-put loads enrollments and
raises trust in nodes; tenants-put loads tenant_tokens from the
enrollment service's policy; enroll-server does the same for a node that
enrolls itself and records each answer it verified in
enrollment_records; tree-server writes trees, deploy_groups and
node_groups for the operators who call it, the expected_builds rows of
the builds they allow their tenant, and the tenant_tokens rows of the
tokens it makes for them, the tenant_machines rows of the machines
they claim and the tenant_aws_accounts rows of the AWS accounts they
register, and logs each change in tree_changes, and it
writes users, tenants and tenant_members at an account's first login;
the
operator writes the builds of every tenant, manual fixes and settings.

Schema: :src:`tools/backend/sql/20-reference.sql`

Views, functions and jobs
-------------------------

``shirudo.nodes_mv``
   materialized view, on insert.

   checked → nodes for accepted rows, grouped by ak_name.

``jobs/tree-ingest``
   external job.

   Runs shirudo bpm tree show --walk and loads every verified segment not
   yet loaded into tree_pubs, tree_ops and upatch_fixes (source fixes), and
   of a merged tree into tree_op_sources and tree_merge_cursors. All or
   nothing on a conflict.

``jobs/labels-put``
   external job.

   Checks a file of label sets and loads it into label_sets in one insert,
   all or nothing, each row with one put_at later than any before.

``jobs/enroll-put``
   external job.

   Checks a builder's file of key bindings against enrollments, raises
   each key's trust in nodes to enrolled and names its node there, then
   records the new bindings in enrollments. A key is bound once.

``jobs/tenants-put``
   external job.

   Puts the token digests of the enrollment service's policy into
   tenant_tokens under their tenants and removes those the policy no
   longer names. It leaves a row whose source is operator as it is. A
   digest is one tenant's for good.

``enroll-server``
   external service.

   Verifies a node's answer to a credential challenge, records it in
   enrollment_records, then raises the key's trust in nodes, names its
   node there and records the binding in enrollments, as enroll-put
   does for a builder's file. Reads tenant_tokens for the tenant of a
   token its policy does not name.

``tree-server``
   external service.

   Stores the trees, deployment groups and node bindings operators put
   through its API in trees, deploy_groups and node_groups, each change
   first in tree_changes, and answers a node's query for its tree from
   the three, reading enrollments for the tenant of a key. One change
   at a time: a key is bound only in the tenant it enrolled into, and a
   tree or group in use is not deleted. Puts the builds an operator
   allows the tenant's nodes into expected_builds. Puts the digest of each token
   it makes for an operator into tenant_tokens, and the row again
   removed when an operator retires the token. Puts the machines an
   operator claims for the tenant into tenant_machines, and the AWS
   accounts an operator registers for it into tenant_aws_accounts.
   Where its policy lets it,
   makes a tenant at an account's first login: a row in tenants, the
   account as its owner in tenant_members, and the account in users.

shirudo.nodes
-------------

.. clickhouse-table:: shirudo.nodes
   :kind: ref
   :written-by: the operator, to relabel a node
   :row-size: ~0.5 KB (estimate: ak_public dominates).
   :scale: Every key ever seen. No TTL: a reprovisioned TPM adds a row and the
      old one stays.
   :reference: 10,000 rows ≈ 5 MB
   :bytes: 5e+06

   One row per attestation key: its public area, a human label, when it was
   first seen and its trust level.

   - Read through aggregates: argMinMerge(node_id), max(ak_public),
     min(first_seen), max(trust), GROUP BY ak_name.
   - To relabel, insert argMinState('<name>', toDateTime64(0, 3)) for the
     ak_name. Epoch 0 wins argMin. Leave ak_public and first_seen out so
     they don't change.
   - trust only ever rises. The operator inserts (ak_name, 'enrolled') once
     credential activation or a builder's records show the key is a TPM's,
     before or after the node's first record; jobs/enroll-put does it from
     a builder's records, with the node_id it gave at
     toDateTime64(0.001, 3), which a rename at epoch 0 still beats. It is shown but never part
     of status.

   :ak_name: Node identity.
   :ak_public: Public area of the key.
   :node_id: Label: the host name the key claimed first, unless relabeled.
   :first_seen: First accepted record.
   :trust: untrusted by default, enrolled once the operator records the key.

shirudo.expected_builds
-----------------------

.. clickhouse-table:: shirudo.expected_builds
   :kind: ref
   :written-by: the operator, tools/put-shirudo-build, or tree-server
   :row-size: ~150 B (estimate).
   :scale: Builds you allow, and the builds each tenant allows.
   :reference: tens of rows, negligible
   :bytes: 1500

   The builds a node is allowed to run, by version_id. A node whose
   version_id is in no row without a tenant and no row of its own
   tenant fails check 3 with (not expected).

   - A row without a tenant allows the build to the nodes of every
     tenant. The operator of the backend writes it, by hand or with
     tools/put-shirudo-build.
   - A row with a tenant allows the build to that tenant's nodes.
     tree-server writes it for an operator of the tenant, and again
     with ``removed`` set when the operator deletes the build.
   - Read with FINAL and ``removed = 0``, as trees.

   :tenant: Whose nodes may run the build; empty for every tenant's.
   :version_id: Build identifier of the shirudo binary, as in the keepalive body.
   :note: Free text for the operator.
   :removed: 1 in the row a delete puts.
   :put_by: The operator who put the row through tree-server; empty otherwise.
   :put_at: When it was put; the version ReplacingMergeTree keeps the newest of.

shirudo.tree_pubs
-----------------

.. clickhouse-table:: shirudo.tree_pubs
   :kind: ref
   :written-by: :src:`tools/backend/jobs/tree-ingest`, from the verified output of ``shirudo bpm
      tree show --walk``: the newest publication and every sealed segment
      before it, back to seq 0
   :row-size: ~450 B (estimate: six 64-hex digests and roots).
   :scale: Publications (segments) per tree. Not per node.
   :reference: hundreds of rows, negligible
   :bytes: 100000

   One row per publication of a upatch tree. A publication is a segment of
   the tree holding the operations past segment_base_seq. Gives each tree's
   head for check 5 and the time a node's stuck clock starts.

   - published_at is when ingest loaded the row, not when the operator
     published. Ingest lag delays the stuck clock by the same amount.
   - Digests are 64 lowercase hex digits without a sha256: prefix.
   - The job holds every segment against what is loaded before inserting
     anything. One generation already loaded under a different manifest
     digest refuses the whole run, and nothing loads.
   - A tree is a tenant's: the same tree_id in two tenants is two trees,
     and a node is held only against the tree of its own tenant, here, in
     tree_ops and in upatch_fixes.

   :tenant: The tenant the job loaded the tree for, empty for none; the
      first key of the sort, here, in tree_ops and in upatch_fixes.
   :tree_id: Tree name.
   :generation: Publication number within the tree.
   :manifest_digest: OCI manifest of this publication.
   :parent_manifest_digest: Previous publication's manifest; empty for the first.
   :head_seq: Seq of the last operation in this publication.
   :segment_base_seq: The segment holds the operations after this seq. 0 for the first
      segment.
   :segment_manifest_digest: The sealed segment before this one; empty for the first.
   :history_root: The tree's history root at segment_base_seq; 64 zeros for the first
      segment.
   :published_at: Load time, default now64(3).

shirudo.tree_ops
----------------

.. clickhouse-table:: shirudo.tree_ops
   :kind: ref
   :written-by: :src:`tools/backend/jobs/tree-ingest`, from every segment of the tree
   :row-size: ~350 B (estimate: four 64-hex digests, selector JSON).
   :scale: Operations across all trees. Not per node.
   :reference: 65,000 rows ≈ 23 MB
   :bytes: 2.3e+07

   One row per operation of a tree. Operations never change once published,
   so reloading a publication replaces rows with identical ones.

   - selector is stored as JSON text and never evaluated. Whether it matched
     is read from the node's mask, where code 2 means it did not.

   :tenant: As in tree_pubs.
   :tree_id: Tree name.
   :seq: Position in the tree, from 1.
   :op: Load or remove a upatch.
   :id: Upatch id the operation acts on.
   :selector: Which nodes it targets, as JSON. Read with JSONExtract for display.
   :repository: OCI repository of the payload.
   :manifest_digest: Payload manifest.
   :layer_digest: Payload layer.
   :payload_sha256: Hash of the payload. Feeds the set hash in check 6.
   :operation_digest: Hash of the operation. Folded into the chain root in check 4.

shirudo.upatch_fixes
--------------------

.. clickhouse-table:: shirudo.upatch_fixes
   :kind: ref
   :written-by: :src:`tools/backend/jobs/tree-ingest` (source ``fixes``, from the operation's fixes
      key); the operator (source ``manual``)
   :row-size: ~60 B (estimate).
   :scale: Advisory links across all operations.
   :reference: negligible
   :bytes: 100000

   Which advisory an operation's upatch shields against. This is what turns
   a vulnerability into shielded, pending or withdrawn in node_vulns.

   - When both exist for the same operation, fixes (signed in the
     publication) ranks above manual.
   - An operator's manual row names the tenant of the tree, or it links
     nothing.

   :tenant: As in tree_pubs.
   :tree_id: Tree name.
   :seq: The add operation that carries the shield.
   :id: Upatch id.
   :advisory: Vulnerability id, matching sbom_vulns / kernel_vulns vuln_id.
   :source: Where the link came from.

shirudo.tree_op_sources
-----------------------

.. clickhouse-table:: shirudo.tree_op_sources
   :kind: ref
   :written-by: :src:`tools/backend/jobs/tree-ingest`, from the ``from`` key of an operation
   :row-size: ~120 B (estimate).
   :scale: One row per operation of a merged tree.
   :reference: negligible
   :bytes: 100000

   The operation of a source tree that an operation of a merged tree is a
   copy of. A tree that merges none has no rows here.

   - A merged tree and its sources belong to one tenant: src_tree_id is
     the tree of that ID in the row's tenant, never another tenant's tree
     of the same name.

   :tenant: As in tree_pubs.
   :tree_id: The merged tree.
   :seq: The operation of the merged tree.
   :src_tree_id: The source tree the operation was copied from.
   :src_seq: The operation's seq in the source.
   :src_operation_digest: Its operation digest in the source.

shirudo.tree_merge_cursors
--------------------------

.. clickhouse-table:: shirudo.tree_merge_cursors
   :kind: ref
   :written-by: :src:`tools/backend/jobs/tree-ingest`, from the ``merge`` key of a publication
   :row-size: ~120 B (estimate).
   :scale: One row per loaded segment of a merged tree and source.
   :reference: negligible
   :bytes: 100000

   How far a publication of a merged tree has copied each of its sources.
   The rows of the newest generation say where the tree stands.

   :tenant: As in tree_pubs.
   :tree_id: The merged tree.
   :generation: The publication the cursor was read from.
   :src_tree_id: A source of the merged tree, in the same tenant.
   :src_seq: The seq of the last operation of the source the tree holds a
      copy of, 0 before the first.
   :src_history_root: The source's history root at src_seq, 64 zeros at 0.

shirudo.settings
----------------

.. clickhouse-table:: shirudo.settings
   :kind: ref
   :written-by: the operator; seeded once by :src:`tools/backend/sql/20-reference.sql` if empty
   :queried-by: :src:`tools/backend/sql/apply-retention.sh`
   :row-size: ~50 B.
   :scale: Always one row (more until a merge).
   :reference: negligible
   :bytes: 50

   Thresholds and retention, in exactly one row. Read with FINAL. To change
   a value, insert the whole row again with id 1.

   - Retention values take effect when apply-retention.sh runs (it ALTERs
     the TTL of keepalive and boot_first). The rest apply at the next
     refresh.
   - Keep sbom_stale_seconds below 7 days, the sbom_vulns TTL, so an image
     reads stale before its findings expire and it reads clean.

   :id: Always 1.
   :stale_seconds: 600. A node with no record for this long is stale (check 2). Ten
      minutes because a tree sync holds the lock that keepalive needs.
   :stuck_seconds: 3600. How long a node may stay behind its tree's head (check 5).
   :window: 512. Operations a keepalive's mask covers.
   :keepalive_retention_seconds: 3600. TTL of shirudo.keepalive.
   :boot_first_retention_seconds: 2592000 (30 days). TTL of shirudo.boot_first.
   :tenant_check: strict. How ingest checks a keepalive's tenant token: strict refuses
      a record whose token is not that of the tenant its key enrolled into,
      loose refuses none for its token (shirudo.checked_mv).
   :sbom_stale_seconds: 172800 (2 days). Age after which a scan marks node_vulns rows
      sbom_stale.
   :updated: Version column: the newest row wins.

shirudo.label_sets
------------------

.. clickhouse-table:: shirudo.label_sets
   :kind: ref
   :written-by: jobs/labels-put
   :row-size: ~200 B (estimate: a few short labels).
   :scale: Every node and key ever labeled, each put once more until a merge.
   :reference: 10,000 rows ≈ 2 MB
   :bytes: 2e+06

   The labels the operator gives a node out of band, one set per tenant
   and node_id, ak_name or config_root. A set reaches only the nodes of
   its tenant, as node_tenants gives it. Not what the node's node.labels holds: tree
   sync matches selectors against that file, and nothing here reaches the
   node; a set by config_root is the one place they can agree.

   - Read with FINAL, or through node_labels: the newest put of a name
     replaces the set.
   - An empty map clears the set. A node's labels are the union of its
     sets in node_labels; label_conflicts lists the keys they disagree on.

   :tenant: The tenant the file named; the first key of the sort.
   :by: Whether node names a node_id, an ak_name, or the config_root of the nodes that booted that config image.
   :node: The node_id, ak_name or config_root.
   :labels: The whole set, key to value.
   :put_at: When labels-put loaded it; the version ReplacingMergeTree keeps the newest of.

shirudo.shield_catalog
----------------------

.. clickhouse-table:: shirudo.shield_catalog
   :kind: ref
   :written-by: the upatch service for a tenant; jobs/shields-put, from what tools/put-shields --catalog wrote, under the empty tenant
   :row-size: ~500 B (estimate: a reference, a 64-hex digest, selector JSON).
   :scale: Every version of every shield pushed, each put once more until
           a merge. Not per node.
   :reference: thousands of rows, negligible
   :bytes: 1000000

   The shields published to a registry, available to append to a tree:
   one row per [upatches.tree] entry of a pushed package. xtop's shields
   view lists the newest of each id as available.

   - Read with FINAL and removed = 0: a put of the same tenant, reference
     and id replaces the row, and a delete puts it again with removed set.
   - The empty tenant holds what jobs/shields-put loaded. No operator's
     token names it, so the upatch service neither lists nor changes
     those rows.
   - selector is copied as JSON text and never evaluated, as in tree_ops.

   :tenant: The tenant whose shield it is; empty for a row of shields-put.
   :reference: The package, oci://<registry>/<repository>:<version>.
   :id: The upatch, the id of its tree entry.
   :package: Package name.
   :version: Package version.
   :manifest_digest: The package's manifest, 64 lowercase hex digits without sha256:; bpm tree append takes the package by the reference and this digest.
   :fixes: The advisories of the entry's fixes, in byte order.
   :selector: The entry's selector as compact JSON.
   :description: The package's description.
   :removed: 1 when the row marks a deleted shield.
   :put_by: The operator who put the row; empty for a row of shields-put.
   :put_at: When it was put; the version ReplacingMergeTree keeps the newest of.

shirudo.upatch_changes
----------------------

.. clickhouse-table:: shirudo.upatch_changes
   :kind: ref
   :written-by: the upatch service
   :ttl: None: a row is never removed.
   :row-size: ~400 B (estimate: a reference and two manifest digests in the value).
   :scale: One row per change to a tenant's upatches in shield_catalog, two
           per change to a tree the service publishes.
   :reference: 20,000 rows ≈ 8 MB
   :bytes: 8e+06

   Every change the upatch service made, and the service's own account
   of the trees it publishes: the rows of a tree, in the order of at, say
   which publication it signed last and which upatches the tree holds, each
   at the version it was added.

   - Append-only: no row is replaced.
   - A change to the catalog is one row, logged before it is made, with
     an empty tree_id.
   - A change to a tree is two rows: one before the service signs, and
     one with ``.done`` or ``.failed`` after the action once it knows
     what the registry holds. A first row without a second is a change
     whose end the service did not see; it settles it from the registry
     before the tree's next change.
   - Removing rows makes the service refuse to change the trees they were
     about.

   :at: When the row was appended, later than the tree's row before.
   :tenant: The tenant the change was made in.
   :operator: Who made it.
   :action: ``catalog.put`` or ``catalog.delete``; ``tree.create``, ``tree.merge``, ``upatch.add`` or ``upatch.delete``, and each of those four again with ``.done`` or ``.failed``.
   :tree_id: The tree the change is to; empty for a change to the catalog.
   :upatch: The upatch's id; empty for ``tree.create`` and ``tree.merge``.
   :value: JSON text. For the catalog, the version and what a put set. For a tree, what was to be published and the manifest digest of the publication it extends; a ``.done`` row adds the manifest digest, generation and head sequence number of the result. A ``tree.create`` row of a merged tree names its sources in ``merge_from``, and a ``tree.merge`` row is under the merged tree's tree_id, by the operator whose change to a source ran the merge.

shirudo.enrollments
-------------------

.. clickhouse-table:: shirudo.enrollments
   :kind: ref
   :written-by: jobs/enroll-put; enroll-server
   :row-size: ~250 B (estimate: two TPM names, a node_id and a source).
   :scale: Every key a builder enrolled. No TTL.
   :reference: 10,000 rows ≈ 2.5 MB
   :bytes: 2.5e+06

   The attestation keys a builder created in a TPM, as it recorded them,
   and the keys the enrollment service enrolled: what enrolled each key
   and into which tenant, where nodes only keeps that it is.

   - Read with FINAL. A key's binding is written once; enroll-put and
     the enrollment service refuse another, in another tenant too.
   - tenant is where a node's tenant comes from: the tree service binds
     a key only in it.
   - The row may come before the node's first record.

   :ak_name: The attestation key's name.
   :ek_name: The endorsement key's name the builder saw beside it, empty when it gave none. Nothing checks against it; attest verify --ek-name does.
   :node_id: The name the builder gave the node, empty when it gave none.
   :source: The builder, as the file named it.
   :tenant: The tenant the node belongs to.
   :put_at: When enroll-put loaded it.

shirudo.tenant_tokens
---------------------

.. clickhouse-table:: shirudo.tenant_tokens
   :kind: ref
   :written-by: jobs/tenants-put; tree-server, for the tokens it makes
   :row-size: ~120 B (estimate: a digest and a tenant name).
   :scale: Every token a tenant has had: about two a tenant from the
      policy, and at most 16 at once made for its operators. No TTL.
   :reference: 2,000 rows ≈ 240 kB
   :bytes: 2.4e+05

   The digest of each tenant token and the tenant it names. A node
   sends its tenant's token; this table says which tenant that is,
   without the token being stored. The tree service answers a node's
   query only for the token of the tenant the node enrolled into. The
   enrollment service reads the ``operator`` rows for a token its
   policy does not name.

   - Read with FINAL and ``removed = 0``.
   - A digest is one tenant's for good: tenants-put refuses to put it
     under another, removed or not.
   - tenants-put removes and rewrites only the rows whose source is
     ``policy``, and tree-server only those whose source is
     ``operator``.

   :token_sha256: The SHA-256 of the token, 64 lowercase hex digits.
   :tenant: The tenant the token names.
   :removed: 1 once the policy no longer names the token, or once an operator retired it.
   :source: ``policy`` for a digest tenants-put loaded from the policy, ``operator`` for a token tree-server made for an operator.
   :put_by: The operator a token was made for or who retired it. Empty in a ``policy`` row.
   :put_at: When the row was put.

shirudo.enrollment_records
--------------------------

.. clickhouse-table:: shirudo.enrollment_records
   :kind: ref
   :written-by: enroll-server
   :ttl: A refused row leaves 30 days after ``at``. An enrolled row is
      never removed.
   :row-size: ~100 KB for an enrolled row (estimate: the answer, with its
      eventlog and firmware log, dominates); ~4 KB for a refused one.
   :scale: One enrolled row per key, and the refused answers of the last
      30 days.
   :reference: 10,000 enrolled rows ≈ 1 GB
   :bytes: 1e+09

   The outcome of each answer to a credential challenge that was
   verified, with what the verifier decided on. enrollments says that a
   key is bound; the enrolled row here lets you check again why.

   - Append-only: no row is replaced.
   - To repeat the check of an enrolled row, write ``answer`` to a file
     and run shirudo attest verify on it with ``--nonce``, ``--ak-name``,
     ``--ek-name`` and ``--expect-credential`` from the row.
   - ``credential`` is spent once the row exists: the challenge that held
     it was answered.

   :at: When the answer was verified.
   :verdict: ``enrolled`` when the answer passed and the key was bound, ``refused`` otherwise.
   :reason: Empty for an enrolled row; why a refused one was refused.
   :provider: Where the endorsement key and the authorization came from.
   :ak_name: The attestation key's name.
   :ek_name: The name of the endorsement key the challenge was made for.
   :ek_public: Its public area, in an enrolled row.
   :ek_certificate: Its certificate, in an enrolled row whose provider has one.
   :node_id: The name the node was authorized under.
   :source: What vouched for the endorsement key, as enrollments records it.
   :tenant: The tenant the node enrolled into, as enrollments records it.
   :subject: What the key was authorized as: an instance or an endorsement key.
   :account, region, image_id: The instance's, empty where the provider has none.
   :boot_id: The boot the answer came from.
   :nonce: The nonce of the answer, 64 hex digits, in an enrolled row.
   :credential: The credential the challenge held, 64 hex digits, in an enrolled row.
   :report: What attest verify printed.
   :answer: The whole answer, in an enrolled row.
   :answer_sha256: The SHA-256 of the answer, in a refused row.

shirudo.trees
-------------

.. clickhouse-table:: shirudo.trees
   :kind: ref
   :written-by: tree-server; the upatch service, for the trees it publishes
   :row-size: ~250 B (estimate: the endpoint dominates).
   :scale: Trees per tenant, each put once more until a merge. Not per
      node.
   :reference: tens of rows, negligible
   :bytes: 10000

   The upatch trees a tenant's nodes may be assigned: where each is
   published and the reference a node fetches. tree_pubs and tree_ops
   hold what a tree contains; this table only says where it is.

   - Read with FINAL and ``removed = 0``: a put of the same tenant and
     tree_id replaces the row, and a delete puts it again with removed
     set.
   - The writer checks tree_id, endpoint and reference before it stores
     them, so that a node is never handed a value ``bpm tree sync``
     refuses.
   - Two tenants may each have a tree of one name.

   :tenant: Who the tree belongs to.
   :tree_id: The tree's name, a package name of at most 127 bytes.
   :endpoint: Where it is published, oci://<host>[:<port>]/<repository>, under 512 bytes.
   :reference: The tag or sha256:<digest> a node fetches, at most 127 bytes.
   :removed: 1 in the row a delete puts.
   :put_by: The operator who put the row.
   :put_at: When it was put; the version ReplacingMergeTree keeps the newest of.

shirudo.deploy_groups
---------------------

.. clickhouse-table:: shirudo.deploy_groups
   :kind: ref
   :written-by: tree-server
   :row-size: ~100 B (estimate).
   :scale: Groups per tenant, each put once more until a merge. Not per
      node.
   :reference: hundreds of rows, negligible
   :bytes: 20000

   The deployment groups of a tenant, each bound to one tree of that
   tenant. Binding a group to another tree changes what every node in
   it is assigned.

   - Read with FINAL and ``removed = 0``, as trees.
   - A tree is not deleted while a group names it.

   :tenant: Who the group belongs to.
   :name: The group's name, unique in its tenant.
   :tree_id: The tree of the same tenant in trees that the group's nodes follow.
   :removed: 1 in the row a delete puts.
   :put_by: The operator who put the row.
   :put_at: When it was put; the version ReplacingMergeTree keeps the newest of.

shirudo.node_groups
-------------------

.. clickhouse-table:: shirudo.node_groups
   :kind: ref
   :written-by: tree-server
   :row-size: ~200 B (estimate: a TPM name, a tenant, a group and an
      operator).
   :scale: Every key ever bound, each put once more until a merge. No TTL.
   :reference: 10,000 rows ≈ 2 MB
   :bytes: 2e+06

   The deployment group of each node, by the name of its attestation
   key. tree_assignments joins it to the group's tree.

   - Read with FINAL and ``removed = 0``, as trees.
   - The key alone orders the table, so a key has one row across all
     tenants. The tree service puts it only in the tenant enrollments
     gives the key, and a row in another tenant assigns no tree.
   - A group is not deleted while a node is in it.
   - The row may come before the node's first record.

   :ak_name: The attestation key's name.
   :tenant: The tenant the key is bound in.
   :deploy_group: The group of that tenant in deploy_groups.
   :removed: 1 in the row an unbind puts.
   :put_by: The operator who put the row.
   :put_at: When it was put; the version ReplacingMergeTree keeps the newest of.

shirudo.tree_changes
--------------------

.. clickhouse-table:: shirudo.tree_changes
   :kind: ref
   :written-by: tree-server; the upatch service, for the trees it publishes
   :ttl: None: a row is never removed.
   :row-size: ~250 B (estimate: a subject and the value a put set).
   :scale: One row per change to trees, deploy_groups and node_groups, per build a tenant allows or deletes, per machine claimed or given up, per AWS account registered or taken away, per token made or retired, and per tenant made.
   :reference: 20,000 rows ≈ 5 MB
   :bytes: 5e+06

   Who changed which tree, group or node binding, and to what, and who
   made or retired which tenant token. The tables keep the newest row
   of a name; this one keeps every change.

   - Append-only: no row is replaced.
   - A change is logged before it is made. A row whose change then failed
     stays, and the change made again logs a second row.

   :at: When the change was logged.
   :tenant: The tenant the change was made in.
   :operator: Who made it.
   :action: ``tree.put``, ``tree.delete``, ``group.put``, ``group.delete``, ``node.put``, ``node.delete``, ``build.put``, ``build.delete``, ``machine.put``, ``machine.delete``, ``aws-account.put``, ``aws-account.delete``, ``tenant-token.put``, ``tenant-token.delete`` or ``tenant.put``.
   :subject: The tree_id, the group's name, the ak_name, the build's version_id, the machine's ek_name, the AWS account, the token's SHA-256 or, for a tenant, the sub of the account it was made for.
   :value: What a put set, as JSON text: endpoint and reference of a tree, tree_id of a group, group of a node, note of a build, node_id of a machine, role, regions, image_ids and require_tags of an AWS account, source of a tenant token, never the token, role of the account a tenant was made for. Empty for a delete.

shirudo.tenant_machines
-----------------------

.. clickhouse-table:: shirudo.tenant_machines
   :kind: ref
   :written-by: tree-server, for the operators who call it
   :row-size: ~200 B (estimate: a key's name, a tenant and a node ID).
   :scale: One row per machine a tenant claims, at most ``limits.tenant_machines`` of the tree service's policy for each tenant. No TTL.
   :reference: 10,000 rows ≈ 2 MB
   :bytes: 2e+06

   The machines each tenant claims, by the endorsement key of the
   machine's TPM.

   - Read with FINAL and ``removed = 0``, as trees.
   - The key and the tenant order the table: a tenant has one row for
     a key, and several tenants may each have one for the same key.
   - A claim says a tenant takes a machine for its own. It proves
     nothing about the machine: anyone who knows a key's name can
     claim it, which is why a claim keeps no other tenant from
     claiming the key.
   - The enrollment service's ``tpm`` provider enrolls a machine into
     the tenant of its token when that tenant has a row for its key,
     with the row's node ID and the source ``machines:<tenant>``. A key
     enrolls into one tenant: ``shirudo.enrollments`` binds it there.

   :ek_name: The name of the endorsement key: ``000c`` and 96 lowercase hex digits for the P-384 key, ``000b`` and 64 for the RSA key.
   :tenant: The tenant that claims the machine.
   :node_id: What the tenant calls the machine.
   :removed: 1 in a row that gives a claim up.
   :put_by: The operator who put the row.
   :put_at: When it was put; the version ReplacingMergeTree keeps the newest of.

shirudo.tenant_aws_accounts
---------------------------

.. clickhouse-table:: shirudo.tenant_aws_accounts
   :kind: ref
   :written-by: tree-server, for the operators who call it
   :row-size: ~300 B (estimate: an account, a tenant, a role, a few regions, AMIs and tags).
   :scale: One row per AWS account a tenant registers, at most ``limits.tenant_aws_accounts`` of the tree service's policy for each tenant. No TTL.
   :reference: 1,000 rows ≈ 300 kB
   :bytes: 3e+05

   The AWS accounts each tenant registers, with the role the enrollment
   service assumes in the account to ask EC2 for an instance and the
   endorsement key of its NitroTPM.

   - Read with FINAL and ``removed = 0``, as trees.
   - The account and the tenant order the table: a tenant has one row
     for an account, and several tenants may each have one for the
     same account.
   - A row is what its tenant says, and proves nothing about whose the
     account is. Only who controls an account can make a role there
     that trusts the backend under the tenant's external ID,
     ``shirudo:<tenant>``, so a row for an account of somebody else
     enrolls nothing.
   - An enrollment service whose policy has ``aws_roles`` reads a
     tenant's rows when it looks for an instance under that tenant's
     token, and enrolls one it finds through a row's role with the
     instance ID as node ID and the source
     ``aws-role:<tenant>:<account>``.

   :account: The ID of the AWS account, 12 digits.
   :tenant: The tenant that registers the account.
   :role: The name of the IAM role in the account, without a path.
   :regions: The regions an instance is looked for in, in order.
   :image_ids: The AMIs an instance may run; empty accepts any.
   :require_tags: The tags an instance must carry.
   :removed: 1 in a row that takes an account away.
   :put_by: The operator who put the row.
   :put_at: When it was put; the version ReplacingMergeTree keeps the newest of.

shirudo.users
-------------

.. clickhouse-table:: shirudo.users
   :kind: ref
   :written-by: tree-server, at an account's first login
   :row-size: ~150 B (estimate: a subject, a connector, an ID and a name).
   :scale: One row per account that has logged in. No TTL.
   :reference: 1,000 rows ≈ 150 kB
   :bytes: 1.5e+05

   The accounts an identity provider's tokens name. The tree service
   looks an account up here to tell a first login from a later one.

   - A sub has one row, written once.
   - The row is written after the account's tenant and membership: an
     account without a row is one whose first login has not finished.

   :sub: The token's ``sub``, which the provider keeps for an account whatever its name becomes.
   :connector_id: The provider's connector the account is from.
   :user_id: The account's ID at that connector.
   :operator: The name the change logs showed for the account at its first login.
   :put_at: When the account first logged in.

shirudo.tenants
---------------

.. clickhouse-table:: shirudo.tenants
   :kind: ref
   :written-by: tree-server, at an account's first login
   :row-size: ~100 B (estimate: a tenant and a subject).
   :scale: One row per tenant the service made, at most the policy's ``provision.max_tenants``. No TTL.
   :reference: 1,000 rows ≈ 100 kB
   :bytes: 1e+05

   The tenants the tree service made, and for whom. The service counts
   the rows against ``provision.max_tenants``.

   - A tenant an operator named in the services' policies has no row.
   - A tenant is made for one account: a first login that would make a
     tenant with a row under another ``created_by`` is refused.

   :tenant: The tenant's name, ``<connector_id>-<user_id>`` of the account it was made for.
   :created_by: The ``sub`` of that account.
   :put_at: When it was made.

shirudo.tenant_members
----------------------

.. clickhouse-table:: shirudo.tenant_members
   :kind: ref
   :written-by: tree-server, at an account's first login
   :row-size: ~120 B (estimate: a subject, a tenant and a role).
   :scale: One row per account and tenant. No TTL.
   :reference: 1,000 rows ≈ 120 kB
   :bytes: 1.2e+05

   Which account acts in which tenant, and as what. A login answers
   with an account's rows, and the tree service, the upatch service
   and the SBOM service whose policy has ``tokens.tenant_from``
   ``members`` take the tenant of every call from them.

   - Read with FINAL and ``removed = 0``, as trees.
   - The service writes the owner of a tenant it makes and no other
     row. A second member of a tenant is a row you put.

   :sub: The account, by its ``sub`` in users.
   :tenant: The tenant it acts in.
   :role: ``owner`` for the account the tenant was made for.
   :removed: 1 in a row that ends a membership.
   :put_by: The operator's name of whoever put the row.
   :put_at: When it was put; the version ReplacingMergeTree keeps the newest of.
