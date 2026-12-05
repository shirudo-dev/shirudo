-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- The rows test/row-policies.sh reads as a tenant: a node of acme, two
-- of globex and one of no tenant, each with the record of
-- testing/fixtures/keepalive/node-a-1.1.0, a key of globex enrolled that
-- has sent nothing, and a tree fleet-base and an image fleet-os
-- 2026.11.1 stored for each of the three. Temporary tables do not
-- outlive the session, so the fixture is copied in here.

CREATE TABLE shirudo.test_fixture (name String, body String) ENGINE = Memory;
INSERT INTO shirudo.test_fixture VALUES
('node-a-1.1.0', '{"schema":"shirudo.keepalive/1","boot_id":"168d20a1-5011-4e1b-9924-d8b73c85aa4e","version_id":"d6d918ad22ff597579e6678bef75adca84d30f9661e0b7bbdbf534eebc138c1f","config_root":"1d8465c5b17838303fee92b3905420d294d2c22c576a0bdef0f69f190ed22807","kernel_release":"7.4.2","image_id":"fleet-os","image_version":"2026.11.1","image_root":"a3c3f1b0e4c2d7f09e3b6b2a8b1d5e7c4f6a9d0b2c8e1f3a5b7d9c0e2f4a6b8c","verdict":"ok","cond":5461,"flags":0,"tamper":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"tree_id":"fleet-base","generation":3,"base_seq":0,"last_seq":3,"base_root":"0000000000000000000000000000000000000000000000000000000000000000","projection_root":"154522480ff8884daa95589e80f26f20248bbf9c192dfbb3cee04e03b4f136a1","mask":"VA==","set_sha256":"74e5bd2c665109f6d8f926af5476c266ad70ab07293ff13b1a13d0b89aa5c1bf","count":1,"not_ok":0}');

INSERT INTO shirudo.checked (host_name, body, ok, ak_name, ak_public, reset_count, clock, tenant)
SELECT node.1, f.body, 1, concat('000b', node.1), 'QUtB', 1, 1000, node.2
FROM
(
    SELECT arrayJoin([('acme-01', 'acme'), ('globex-01', 'globex'), ('globex-02', 'globex'), ('none-01', '')]) AS node
) AS n, shirudo.test_fixture AS f;

INSERT INTO shirudo.enrollments (ak_name, tenant) VALUES ('000bglobex-03', 'globex');

INSERT INTO shirudo.tree_pubs (tenant, tree_id, generation, manifest_digest, parent_manifest_digest, head_seq, published_at)
SELECT t, 'fleet-base', 3, '1f327364233e3f2dcebcd13c0af8d84f886201531b135294bd7356a2f7ed680b',
       '4ee49208ad87695d862c8cc976d1c910170a3de611cfcee2ce181efd8e0a2942', 3, now64(3) - INTERVAL 10 MINUTE
FROM (SELECT arrayJoin(['acme', 'globex', '']) AS t);

INSERT INTO shirudo.tree_ops (tenant, tree_id, seq, op, id, selector, repository, manifest_digest, layer_digest, payload_sha256, operation_digest)
SELECT t, 'fleet-base', 1, 'add', 'xfs-fix', '{"labels":{"role":["edge"]}}', 'oci://registry.example.com/shirudo/fleet-base',
       repeat('1', 64), repeat('2', 64), repeat('3', 64), repeat('4', 64)
FROM (SELECT arrayJoin(['acme', 'globex', '']) AS t);

INSERT INTO shirudo.sbom_images (tenant, image_id, image_version, image_root, sbom_format, sbom_sha256, state, built_at, db_version, scanned_at)
SELECT t, 'fleet-os', '2026.11.1', 'a3c3f1b0e4c2d7f09e3b6b2a8b1d5e7c4f6a9d0b2c8e1f3a5b7d9c0e2f4a6b8c', 'cyclonedx-json',
       repeat('5', 64), 'ok', '2026-11-02 08:00:00', '2', now() - INTERVAL 1 HOUR
FROM (SELECT arrayJoin(['acme', 'globex', '']) AS t);
INSERT INTO shirudo.sbom_vulns (tenant, sbom_sha256, vuln_id, package, installed, fixed, severity, scanned_at)
SELECT tenant, sbom_sha256, concat('EXAMPLE-', if(tenant = '', 'none', tenant)), 'openssl', '3.5.1-1', '3.5.1-2', 'HIGH', scanned_at
FROM shirudo.sbom_images;
