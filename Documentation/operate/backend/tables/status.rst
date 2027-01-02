..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators

Status
======

Once a minute: extend each node's operation history, mark nodes whose
records contradict it, then run checks 1 to 7 for every node and replace
node_status in one step. No view of this file reads shirudo.keepalive.

Schema: :src:`tools/backend/sql/40-status.sql`

Views, functions and jobs
-------------------------

``mask_code(mask, i)``
   SQL function (global).

   Outcome pair of the i-th operation of a mask's window: 1, 2, 3, or 0 for
   not reached. Bad base64 or a short mask reads as 0, so one forged record
   can't break the refresh.

``window_has(seq, dense, upto, snap)``, ``window_index(seq, dense, snap)``, ``window_seq(i, dense, snap)``, ``window_size(dense, upto, snap)``
   SQL functions (global).

   The operations a mask has pairs for: those of snap, the seqs of the
   snapshot operations a window starts with, empty unless base_seq is
   below join_seq, then every seq above dense, the higher of base_seq and
   such a join_seq. window_has says whether the window holds seq up to
   upto, window_index gives the place of its pair for mask_code,
   window_seq the seq of the i-th operation from 1, and window_size the
   number of operations up to upto.

``shirudo.latest``
   view.

   keepalive_latest FINAL joined to nodes: the newest record of every node
   with its tenant, node_id and trust.

``shirudo.node_tenants``
   view.

   nodes joined to enrollments, node_keys and keepalive_latest: every
   node with its node_id, its tenant and the config_root of its newest
   record. The tenant is the one its key enrolled into, empty for a key
   that has not enrolled, and for a node key the one node_keys gives it.

``shirudo.node_label_items``
   view.

   label_sets FINAL joined to node_tenants: one row per node, set and
   label, from the sets the node's tenant put under its ak_name, its
   node_id and the config_root of its newest record, with rank 3, 2 and 1.

``shirudo.node_labels``
   view.

   node_label_items per node, with its tenant: labels, the union of its
   sets, where a key
   in several takes the value of the highest rank; sources, per key, the
   name that value was put under; conflicts, how many keys the sets gave
   different values.

``shirudo.label_conflicts``
   view.

   node_label_items per node and key whose sets give different values,
   with the node's tenant: the value of the highest rank, by, its name, and given, every
   (rank, by, value), highest first.

``shirudo.history_conflicts``
   view.

   Nodes whose newest record contradicts their stored history: base_root
   against the root at base_seq, and every code and folded root of the
   window against the stored rows it overlaps. Gives the first differing seq
   and reason base or window. Reads tree_snapshots for a window that
   starts within a snapshot and leaves out a record whose snapshot is not
   there.

``shirudo.node_ops_mv``
   refreshable MV, every minute, APPEND.

   Appends to node_ops what each node's newest record adds past its stored
   history, folding roots once per distinct path. Skips nodes in
   history_conflicts or history_contradictions, and a record whose window
   starts within a snapshot tree_snapshots does not hold.

``shirudo.history_contradictions_mv``
   refreshable MV, every minute, APPEND.

   Adds a mark to history_contradictions for each node and tree in
   history_conflicts that has none yet.

``shirudo.node_sets_mv``
   materialized view, on insert.

   Writes node_ops (code 1) joined to tree_ops to node_sets.

``shirudo.node_status_mv``
   refreshable MV, every minute.

   Runs checks 1 to 7 for all nodes and replaces node_status.

shirudo.node_ops
----------------

.. clickhouse-table:: shirudo.node_ops
   :kind: derived
   :ttl: None: rows are never removed (README.md, History, explains the cost)
   :row-size: About 34 B (README), mostly the 32-byte root, which does not
      compress.
   :scale: The operations each node reaches, every outcome counted,
      including selector misses. No TTL. Grows with publishing, not with
      keepalive rate.
   :reference: 650 million rows, about 22 GB (README)
   :bytes: 2.2e+10

   Each node's history: what it did at every tree operation the backend has
   seen it reach. Lets checks 4 and 6 and node_vulns look below the
   512-operation window a keepalive covers.

   - code 0 is a gap: the node's record started past the stored history, so
     nothing below that seq is known. The gap row holds the unverified
     base_root of that record.
   - Rows are appended only when every operation is in tree_ops, none up to
     last_seq is unreached, and the fold ends at the record's
     projection_root. An inconsistent record adds no row.
   - A record that contradicts the stored rows (history_conflicts) adds
     no row, and neither does any record of a node marked in
     history_contradictions, gap rows included.
   - Projection reach keeps max(seq), argMax(root, seq) and the first gap
     per (ak_name, tree_id), so a refresh reads one row per node.
     deduplicate_merge_projection_mode = 'rebuild' is required for a
     ReplacingMergeTree to keep it.

   :tenant: The node's tenant, as in keepalive_latest; the tree is that
      tenant's.
   :ak_name: Node.
   :tree_id: Tree.
   :seq: Operation.
   :code: 1 applied, 2 selector did not match, 3 attach module not loaded, 0
      gap.
   :root: The node's projection root after this seq (raw SHA-256 bytes).

shirudo.node_sets
-----------------

.. clickhouse-table:: shirudo.node_sets
   :kind: derived
   :ttl: None
   :row-size: About 70 B (README).
   :scale: The upatches each node ever applied. No TTL.
   :reference: 1000 upatches each: 10 million rows, about 700 MB
   :bytes: 7e+08

   Per node, the newest operation of every upatch it applied, from node_ops
   rows with code 1, which is what the node's history leaves loaded. Check
   6 reads it when a window starts past seq 0.

   :tenant: The node's tenant, as in keepalive_latest; the tree is that
      tenant's.
   :ak_name: Node.
   :tree_id: Tree.
   :id: upatch.
   :last_seq: Newest applied operation for that upatch.
   :last_op: Whether it was loaded or removed.
   :last_payload: payload_sha256 of that operation.

shirudo.history_contradictions
------------------------------

.. clickhouse-table:: shirudo.history_contradictions
   :kind: derived
   :ttl: None: cleared only by an operator's ``DELETE``
   :row-size: About 80 B (estimate).
   :scale: Each marked node and tree. Grows only when nodes lie; cleared by
      the operator.
   :reference: negligible
   :bytes: 1000

   Marks on nodes whose record once contradicted their stored history, one
   row per node and tree. A mark fails check 4 and stops the node's history
   from growing until an operator deletes it.

   - The mark is stricter than the record that set it. It holds whatever
     tree of its tenant the node's newest record follows and whatever boot
     it comes from, and it fails check 4 even when check 4 would otherwise
     skip the node (no tree, no mask, publication unknown). A mark set
     under another tenant does not count.
   - Neither a reboot nor a gap clears it, so a node that lied once cannot
     lose its mark by staying silent until its window moves past the
     history.
   - Clear it after looking at the node, for example with shirudo attest:
     DELETE FROM shirudo.history_contradictions WHERE ak_name = '<ak_name>'.

   :tenant: The node's tenant, as in keepalive_latest. The mark holds
      only for the node's records under this tenant.
   :ak_name: Node.
   :tree_id: Tree whose history it contradicted.
   :seq: First seq where it differed. Shown in check 4 as 'marked: contradicted
      history at seq <seq>'.
   :reason: base: base_root differs from the stored root at base_seq. window: a
      code or folded root inside the window differs from a stored row.
   :marked_at: When the mark was set; default now().

shirudo.node_status
-------------------

.. clickhouse-table:: shirudo.node_status
   :kind: ui
   :queried-by: the UI
   :row-size: About 0.7 KB (estimate: seven log lines dominate).
   :scale: Nodes. The whole table is rewritten every minute.
   :reference: 10,000 rows, about 7 MB, rewritten every minute
   :bytes: 7e+06

   One row per node with the outcome of all seven checks. A UI reads it as
   often as it likes.

   - Checks: 1 signed, 2 fresh, 3 reported, 4 chain, 5 head, 6 set, 7 peers.
     Each means something only if the ones before it passed.
   - Check 7 compares an enrolled node with enrolled nodes only,
     because a sender can make any number of untrusted keys. It compares
     a node with the nodes of its tenant only.
   - Checks 4 to 7 pass with a reason when the node cannot be held
     against a tree: no tree, no mask, publication unknown (ingest is
     behind) or snapshot unknown (the window starts within a snapshot
     a publication names and tree_snapshots does not hold). A window
     that starts within a snapshot no publication names fails check 4 as
     'no snapshot at join_seq N'.
   - A node behind the head is healthy until stuck_seconds after the
     earliest publication it has not finished was loaded; line 5 reads
     behind.
   - Check 4 also fails when the record contradicts the stored history
     ('base differs from history', 'window differs from history at seq N')
     or the node carries a mark ('marked: contradicted history at seq N'). A
     mark fails it even for a node check 4 would otherwise skip.

   :tenant: The tenant of the newest record, as in keepalive_latest; the
      first key of the sort.
   :node_id: Label from nodes.
   :ak_name: Identity.
   :host_name: Host name the newest record claimed.
   :status: stale wins over everything; unhealthy if any of checks 3 to 7
      fails.
   :trust: From nodes. Never part of status.
   :failed_check: First failing check: 2 for stale, 3 to 7 for unhealthy, 0
      for healthy.
   :log: Seven lines, one per check, for example
      ``5 head: pass, seq 3 of 3, generation 3``.
   :last_seen: received of the newest record.
   :generation: From the newest record. NULL with no tree.
   :last_seq: From the newest record.
   :head_seq: Head of the newest loaded publication of the node's tree.
      NULL with none, or when the node names a later generation.
   :loaded: count from the record.
   :set_sha256: From the record.
   :updated_at: When the row was computed.
