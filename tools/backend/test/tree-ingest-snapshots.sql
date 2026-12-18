-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- What jobs/tree-ingest loaded in test/tree-ingest-snapshots.sh: a row
-- in tree_snapshots for each snapshot a segment of the walk names, at
-- the segment's base, with the snapshot's manifest digest and the seqs
-- of the operations it holds, which leave out the operations no longer
-- in effect there. The first segment and the head name no snapshot.
-- Tenant acme has the same rows.

SELECT 'tree_snapshots';
SELECT * FROM shirudo.tree_snapshots FINAL ORDER BY tenant, tree_id, seq;

-- Every operation of a snapshot is an operation of the tree at or below
-- the snapshot's seq.
SELECT 'operations';
SELECT s.tenant, s.seq, arraySort(groupArray((o.seq, o.op, o.id)))
FROM (SELECT tenant, tree_id, seq, arrayJoin(ops) AS op
      FROM shirudo.tree_snapshots FINAL) AS s
INNER JOIN shirudo.tree_ops AS o FINAL
    ON o.tenant = s.tenant AND o.tree_id = s.tree_id AND o.seq = s.op
WHERE o.seq <= s.seq
GROUP BY s.tenant, s.seq ORDER BY s.tenant, s.seq;

-- Each segment past the first names its snapshot, whether or not the
-- walk that loaded it had the snapshot, and finds it at its base.
SELECT 'segments';
SELECT p.generation, p.segment_base_seq, p.head_seq,
       substring(p.snapshot_manifest_digest, 1, 8), s.ops
FROM shirudo.tree_pubs AS p FINAL
LEFT JOIN shirudo.tree_snapshots AS s FINAL
    ON s.tenant = p.tenant AND s.tree_id = p.tree_id AND s.seq = p.segment_base_seq
WHERE p.tenant = ''
ORDER BY p.generation;
