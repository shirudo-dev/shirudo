-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- mask_code reads the outcome pair of one operation from a mask: the masks
-- of the example, the 16-operation mask of the record page, and what must
-- not stop a refresh: an index past the mask, a mask that is not base64
-- and no mask. The window functions say which operation each pair is
-- of: for a window that starts after operation 3 of a snapshot of 3, 5
-- and 6 at seq 6 and reaches seq 8, and for one of every seq past 2.

SELECT mask, arrayMap(i -> mask_code(mask, i), range(count)) AS codes
FROM
(
    SELECT arrayJoin([('QA==', 1), ('gA==', 1), ('VA==', 4), ('qA==', 4), ('WdlZAA==', 16), ('', 1),
                      ('VA==', 6), ('not base64', 4)]) AS vector,
           vector.1 AS mask, vector.2 AS count
);
SELECT mask_code(CAST(NULL AS Nullable(String)), 0);

SELECT arrayMap(i -> window_seq(i, dense, snap), range(1, window_size(dense, upto, snap) + 1)) AS seqs,
       arrayMap(seq -> window_index(seq, dense, snap), seqs) AS places,
       arrayFilter(seq -> window_has(seq, dense, upto, snap), range(0, 12)) AS held
FROM
(
    SELECT arrayJoin([(6, 8, [5, 6]), (6, 8, emptyArrayUInt8()), (2, 5, emptyArrayUInt8()),
                      (2, 2, emptyArrayUInt8())]) AS vector,
           toUInt64(vector.1) AS dense, toUInt64(vector.2) AS upto,
           CAST(vector.3 AS Array(UInt64)) AS snap
);
