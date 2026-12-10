-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- shirudo.enrollment_records keeps an enrolled row for good and a
-- refused row for 30 days. Of two rows 40 days old, the enrolled one
-- stays with its answer, nonce and credential, and the refused one
-- leaves; a refused row of today stays. A verdict the table does not
-- know is refused by the insert.

SELECT extract(engine_full, 'TTL .*refused.') FROM system.tables
WHERE database = 'shirudo' AND name = 'enrollment_records';

INSERT INTO shirudo.enrollment_records
    (at, verdict, reason, provider, ak_name, ek_name, node_id, source, subject,
     nonce, credential, report, answer, answer_sha256)
SELECT now64(3) - INTERVAL record.1 DAY, record.2, record.3, 'tpm',
       concat('000b', repeat(record.4, 64)), concat('000b', repeat('e', 64)),
       record.5, 'inventory:dc1', concat('000b', repeat('e', 64)),
       record.6, record.7, record.8, record.9, record.10
FROM
(
    SELECT arrayJoin([
        (40, 'enrolled', '', 'a', 'rack3-node07', repeat('1', 64), repeat('2', 64),
         'verdict: ok', '{"schema":"shirudo.evidence"}', ''),
        (40, 'refused', 'verify', 'b', 'rack3-node08', '', '',
         'verdict: fail', '', repeat('3', 64)),
        (0, 'refused', 'verify', 'c', 'rack3-node09', '', '',
         'verdict: fail', '', repeat('4', 64))
    ]) AS record
);
OPTIMIZE TABLE shirudo.enrollment_records FINAL;

SELECT right(ak_name, 4), verdict, reason, node_id, right(nonce, 4), right(credential, 4),
       report, answer, right(answer_sha256, 4)
FROM shirudo.enrollment_records ORDER BY ak_name;

INSERT INTO shirudo.enrollment_records (verdict, ak_name) VALUES ('pending', '000b'); -- { serverError UNKNOWN_ELEMENT_OF_ENUM }
SELECT count() FROM shirudo.enrollment_records;
