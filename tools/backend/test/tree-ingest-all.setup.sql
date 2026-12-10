-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- The trees test/tree-ingest-all.sh loads: one of no tenant, one each
-- of acme and globex, one of initech, which has no certificate, and
-- one acme deleted.

INSERT INTO shirudo.trees (tenant, tree_id, endpoint, reference, put_by, put_at) VALUES
('', 'fleet-segments', 'oci://registry.example.com/shirudo/fleet-segments', 'stable', 'alice', '2026-11-01 10:00:00.000'),
('acme', 'fleet-segments', 'oci://registry.example.com/acme/trees/fleet-segments', 'stable', 'alice', '2026-11-01 10:00:00.000'),
('acme', 'fleet-old', 'oci://registry.example.com/acme/trees/fleet-old', 'stable', 'alice', '2026-11-01 10:00:00.000'),
('globex', 'fleet-segments', 'oci://registry.example.com/globex/trees/fleet-segments',
 'sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08', 'bob', '2026-11-01 10:00:00.000'),
('initech', 'fleet-segments', 'oci://registry.example.com/initech/trees/fleet-segments', 'stable', 'carol', '2026-11-01 10:00:00.000');
INSERT INTO shirudo.trees (tenant, tree_id, endpoint, reference, removed, put_by, put_at) VALUES
('acme', 'fleet-old', 'oci://registry.example.com/acme/trees/fleet-old', 'stable', 1, 'alice', '2026-11-02 10:00:00.000');
