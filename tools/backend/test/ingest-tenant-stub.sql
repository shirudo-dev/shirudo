-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- A keepalive is filed under the tenant its key enrolled into. With
-- tenant_check strict, the default, a record whose token is missing,
-- unknown or removed, whose key has not enrolled, or whose token names
-- another tenant than the enrollment is refused. With loose none is
-- refused for its token: the enrollment's tenant still wins, and a key
-- that has not enrolled goes under its token's tenant, or none.

CREATE TEMPORARY TABLE sent (host String, ak String, token String, clock UInt64);

INSERT INTO sent VALUES
('acme', 'E1', 'Bearer token-of-acme-0123456789abcdef', 1),
('lowercase', 'E2', 'bearer token-of-acme-0123456789abcdef', 2),
('other-tenant', 'E3', 'Bearer token-of-umbrella-0123456789abcdef', 3),
('no-token', 'E4', '', 4),
('made-up', 'E5', 'Bearer made-up-token-0123456789abcdef', 5),
('removed', 'E6', 'Bearer old-token-of-acme-0123456789abcdef', 6),
('not-enrolled', 'N1', 'Bearer token-of-acme-0123456789abcdef', 7);

INSERT INTO otel.otel_logs (Timestamp, ServiceName, Body, ResourceAttributes, ScopeName, LogAttributes, EventName)
WITH '{"schema":"shirudo.keepalive/1","boot_id":"168d20a1-5011-4e1b-9924-d8b73c85aa4e","verdict":"ok","count":1}' AS body
SELECT '2026-11-11 10:00:00', 'shirudo', body, map('host.name', concat('strict-', host)), 'shirudo.keepalive',
       if(token = '', map('shirudo.quote', concat('attest=7/', toString(clock), '/', lower(hex(SHA256(body))), ';sig=good;ak=', ak)),
          map('shirudo.quote', concat('attest=7/', toString(clock), '/', lower(hex(SHA256(body))), ';sig=good;ak=', ak),
              'shirudo.tenant_token', token)),
       'shirudo.keepalive'
FROM sent;

INSERT INTO shirudo.settings SELECT * REPLACE ('loose' AS tenant_check, now64(3) AS updated)
FROM shirudo.settings FINAL;

TRUNCATE TABLE sent;
INSERT INTO sent VALUES
('other-tenant', 'E7', 'Bearer token-of-umbrella-0123456789abcdef', 11),
('made-up', 'E8', 'Bearer made-up-token-0123456789abcdef', 12),
('not-enrolled', 'N2', 'Bearer token-of-umbrella-0123456789abcdef', 13),
('not-enrolled-made-up', 'N3', 'Bearer made-up-token-0123456789abcdef', 14);

INSERT INTO otel.otel_logs (Timestamp, ServiceName, Body, ResourceAttributes, ScopeName, LogAttributes, EventName)
WITH '{"schema":"shirudo.keepalive/1","boot_id":"168d20a1-5011-4e1b-9924-d8b73c85aa4e","verdict":"ok","count":1}' AS body
SELECT '2026-11-11 10:00:00', 'shirudo', body, map('host.name', concat('loose-', host)), 'shirudo.keepalive',
       map('shirudo.quote', concat('attest=7/', toString(clock), '/', lower(hex(SHA256(body))), ';sig=good;ak=', ak),
           'shirudo.tenant_token', token),
       'shirudo.keepalive'
FROM sent;

SELECT 'keepalive';
SELECT host_name, tenant, clock FROM shirudo.keepalive FINAL ORDER BY clock;

SELECT 'rejected';
SELECT host_name, reason, tenant, clock FROM shirudo.rejected ORDER BY clock;
