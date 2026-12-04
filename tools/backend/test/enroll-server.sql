-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- The keys after test/enroll-server.sh. The key the backend had seen as
-- host-a is enrolled and named edge-01, the name the service gave it;
-- the one it had not seen is enrolled and named core-01, the operator's
-- rename. Each key is bound once, under the source that enrolled it
-- first. Each new binding left an enrolled record that holds the whole
-- answer, unharmed by its way through JSON, with its nonce and
-- credential; each rebinding left a refused record with the answer's
-- digest only; a repeat left none.

SELECT right(ak_name, 4), argMinMerge(node_id), max(trust), min(first_seen) FROM shirudo.nodes
GROUP BY ak_name ORDER BY ak_name;
SELECT right(ak_name, 4), right(ek_name, 4), node_id, source, tenant FROM shirudo.enrollments FINAL ORDER BY ak_name;
SELECT right(ak_name, 4), verdict, reason, provider, right(ek_name, 4), node_id, source, tenant, right(subject, 4),
       ek_public, ek_certificate, boot_id, right(nonce, 4), right(credential, 4),
       JSONExtractString(answer, 'note'), right(answer_sha256, 4), report, at > now() - INTERVAL 1 HOUR
FROM shirudo.enrollment_records ORDER BY ak_name, verdict, node_id, ek_name, tenant;
