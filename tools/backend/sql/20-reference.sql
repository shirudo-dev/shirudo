-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- Reference: what the checks compare a keepalive with. nodes fills
-- itself from the accepted records; the operator and the ingest job
-- write the others.

-- One row per attestation key. node_id is the host name the key first
-- claimed; to relabel a node, insert argMinState('<name>',
-- toDateTime64(0, 3)) for its ak_name, which is why a row that leaves
-- ak_public and first_seen out must not change them. trust only ever
-- rises: a keepalive never sets it, so a node stays untrusted until the
-- operator inserts enrolled for its ak_name, once credential activation
-- or a builder's records have shown that the key lives in a TPM. The
-- row may come before the node's first record.
CREATE TABLE IF NOT EXISTS shirudo.nodes
(
    ak_name String,
    ak_public SimpleAggregateFunction(max, String),
    node_id AggregateFunction(argMin, String, DateTime64(3)),
    first_seen SimpleAggregateFunction(min, Nullable(DateTime64(3))),
    trust SimpleAggregateFunction(max, Enum8('untrusted' = 0, 'enrolled' = 1)) DEFAULT 'untrusted'
)
ENGINE = AggregatingMergeTree
ORDER BY ak_name;

CREATE MATERIALIZED VIEW IF NOT EXISTS shirudo.nodes_mv TO shirudo.nodes AS
SELECT
    ak_name,
    max(ak_public) AS ak_public,
    argMinState(host_name, received) AS node_id,
    min(received) AS first_seen
FROM shirudo.checked
WHERE reject = ''
GROUP BY ak_name;

-- The builds a node may run, by the version_id of its keepalive. A row
-- without a tenant allows the build to the nodes of every tenant and is
-- loaded by tools/put-shirudo-build; a row with one allows it to that
-- tenant's nodes alone and is put by an operator of the tenant through
-- the tree service, which names the operator in put_by. Replaced and
-- deleted as shirudo.trees is: read it with FINAL and removed = 0.
CREATE TABLE IF NOT EXISTS shirudo.expected_builds
(
    tenant String DEFAULT '',
    version_id String,
    note String,
    removed UInt8 DEFAULT 0,
    put_by String DEFAULT '',
    put_at DateTime64(3) DEFAULT now64(3)
)
ENGINE = ReplacingMergeTree(put_at)
ORDER BY (tenant, version_id);

-- One row per publication of a tree. Digests are 64 lowercase hex digits
-- without "sha256:", as in the keepalive body. published_at is when the
-- ingest job first loaded the publication, which is all the backend
-- knows: the publication document carries no time. A publication is a
-- segment of its tree, holding the operations past segment_base_seq;
-- segment_manifest_digest names the sealed segment before it, empty for
-- the first, and history_root is the tree's history root at
-- segment_base_seq, 64 zeros for the first. tenant is the tenant the
-- ingest job loaded the tree for: two tenants can each have a tree of the
-- same tree_id, and a node's record is held only against the tree of its
-- own tenant. The same holds for tree_ops and upatch_fixes.
CREATE TABLE IF NOT EXISTS shirudo.tree_pubs
(
    tenant String,
    tree_id String,
    generation UInt64,
    manifest_digest String,
    parent_manifest_digest String,
    head_seq UInt64,
    segment_base_seq UInt64 DEFAULT 0,
    segment_manifest_digest String DEFAULT '',
    history_root String DEFAULT repeat('0', 64),
    published_at DateTime64(3) DEFAULT now64(3)
)
ENGINE = ReplacingMergeTree
ORDER BY (tenant, tree_id, generation);

-- One row per operation of a tree. An operation never changes once
-- published, so loading a publication again replaces rows with equal ones.
-- selector is the operation's selector as JSON text, copied and never
-- evaluated: what an operation did on a node is read from the node's mask.
CREATE TABLE IF NOT EXISTS shirudo.tree_ops
(
    tenant String,
    tree_id String,
    seq UInt64,
    op Enum8('add' = 1, 'delete' = 2),
    id String,
    selector String,
    repository String,
    manifest_digest String,
    layer_digest String,
    payload_sha256 String,
    operation_digest String
)
ENGINE = ReplacingMergeTree
ORDER BY (tenant, tree_id, seq);

-- Which advisory an operation's upatch shields against. source is fixes
-- for a row the ingest job took from the operation's fixes key and
-- manual for one an operator added.
CREATE TABLE IF NOT EXISTS shirudo.upatch_fixes
(
    tenant String,
    tree_id String,
    seq UInt64,
    id String,
    advisory String,
    source Enum8('fixes' = 1, 'manual' = 2)
)
ENGINE = ReplacingMergeTree
ORDER BY (tenant, tree_id, seq, advisory, source);

-- The operation of a source tree that an operation of a merged tree is a
-- copy of, from the operation's from key: one row per operation of a
-- merged tree, none for any other tree. src_tree_id names the tree of
-- that tree_id in the same tenant: a merged tree and its sources belong
-- to one tenant, and the rows carry no second one.
CREATE TABLE IF NOT EXISTS shirudo.tree_op_sources
(
    tenant String,
    tree_id String,
    seq UInt64,
    src_tree_id String,
    src_seq UInt64,
    src_operation_digest String
)
ENGINE = ReplacingMergeTree
ORDER BY (tenant, tree_id, seq);

-- How far a publication of a merged tree has copied each of its sources,
-- from its merge key: the seq of the last operation of the source it
-- holds a copy of, 0 before the first, and the source's history root
-- there, 64 zeros at 0. One row per segment loaded and source; the
-- newest generation holds where the tree stands.
CREATE TABLE IF NOT EXISTS shirudo.tree_merge_cursors
(
    tenant String,
    tree_id String,
    generation UInt64,
    src_tree_id String,
    src_seq UInt64,
    src_history_root String
)
ENGINE = ReplacingMergeTree
ORDER BY (tenant, tree_id, generation, src_tree_id);

-- The labels the operator gives a node, out of band: what jobs/labels-put
-- loads, not what the node's own node.labels holds, which only its tree
-- sync reads. One row per tenant and set, by node_id, by ak_name, or by
-- config_root for every node whose newest record names that config
-- image; a set reaches only the nodes of its tenant, so two tenants can
-- label the same name apart. A newer put of the same tenant and name
-- replaces it, and an empty map clears it. Read it with FINAL, or
-- through shirudo.node_labels.
CREATE TABLE IF NOT EXISTS shirudo.label_sets
(
    tenant String,
    by Enum8('node_id' = 1, 'ak_name' = 2, 'config_root' = 3),
    node String,
    labels Map(String, String),
    put_at DateTime64(3) DEFAULT now64(3)
)
ENGINE = ReplacingMergeTree(put_at)
ORDER BY (tenant, by, node);

-- The shields published to a registry and available to append to a tree:
-- one row per [upatches.tree] entry of a pushed package. The upatch
-- service writes the rows of a tenant, with the operator who put each
-- in put_by; jobs/shields-put loads what tools/put-shields wrote with
-- an empty tenant, which no operator's token names, and an empty
-- put_by. reference is the package's
-- oci://<registry>/<repository>:<version> and manifest_digest its manifest,
-- 64 lowercase hex digits without "sha256:", as tree_ops has them: bpm
-- tree append takes the package by the two. selector is the entry's
-- selector as JSON text, copied and never evaluated. A put of the same
-- tenant, reference and id replaces the row, and a delete puts it again
-- with removed set: read it with FINAL and removed = 0.
CREATE TABLE IF NOT EXISTS shirudo.shield_catalog
(
    tenant String DEFAULT '',
    reference String,
    id String,
    package String,
    version String,
    manifest_digest String,
    fixes Array(String),
    selector String,
    description String,
    removed UInt8 DEFAULT 0,
    put_by String DEFAULT '',
    put_at DateTime64(3) DEFAULT now64(3)
)
ENGINE = ReplacingMergeTree(put_at)
ORDER BY (tenant, reference, id);

-- One row per step of a change the upatch service makes, appended and
-- never replaced or removed. tenant and operator are the caller's.
--
-- A change to shirudo.shield_catalog is one row, appended before the
-- change itself as in shirudo.tree_changes: action is catalog.put or
-- catalog.delete, tree_id is empty, upatch is the upatch's id and value
-- names the version and what a put set, as JSON text.
--
-- A change to a tree the service publishes is two rows under the
-- tree's tree_id. The first is appended before the service signs:
-- action is tree.create, tree.merge, upatch.add or upatch.delete,
-- upatch the id of the upatch, empty for tree.create and tree.merge,
-- and value what is to be published as JSON text, with the manifest
-- digest of the publication it extends. A tree.create of a merged tree
-- names its sources in merge_from, and a tree.merge is under the
-- merged tree's tree_id, by the operator whose change to a source ran
-- the merge.
-- The second follows the publish with the same action and .done, and
-- its value adds the manifest digest, generation and head sequence
-- number of the publication the registry then holds; or with .failed,
-- when the registry holds what it held before. A first row without a
-- second is a change the service did not see the end of, which it
-- settles from the registry before the tree's next change.
--
-- The rows of a tree, in the order of at, are what the service knows
-- of it: the publication it signed last and the upatches it added and
-- did not delete, each at the version it was added. at is later than
-- the tree's row before, whatever the clock did in between.
CREATE TABLE IF NOT EXISTS shirudo.upatch_changes
(
    at DateTime64(3) DEFAULT now64(3),
    tenant String,
    operator String,
    action LowCardinality(String),
    tree_id String,
    upatch String,
    value String
)
ENGINE = MergeTree
ORDER BY (tenant, tree_id, at);

-- The thresholds of the checks, the retention of shirudo.keepalive and
-- shirudo.boot_first and the age at which an SBOM's scan is stale, in one
-- row. Read it with FINAL; to change a value, insert the whole row again
-- with id 1. The two retention values take effect when
-- sql/apply-retention.sh runs, the others at the next refresh. A scan
-- older than sbom_stale_seconds marks the rows of its image's nodes in
-- node_vulns; keep it below the 7 days after which shirudo.sbom_vulns
-- drops the findings, so that an image reads stale before it reads clean.
-- stale_seconds is 10 minutes: a keepalive cannot run while a tree sync
-- holds the target's config operation lock, so a node that syncs sends
-- nothing for as long as the sync runs. The node status page of the
-- backend documentation says why.
CREATE TABLE IF NOT EXISTS shirudo.settings
(
    id UInt8 DEFAULT 1,
    stale_seconds UInt32,
    stuck_seconds UInt32,
    window UInt32,
    keepalive_retention_seconds UInt32 DEFAULT 3600,
    boot_first_retention_seconds UInt32 DEFAULT 2592000,
    sbom_stale_seconds UInt32 DEFAULT 172800,
    -- strict: ingest takes a keepalive only with a token of
    -- shirudo.tenant_tokens, from a key enrolled into the token's tenant.
    -- loose: no keepalive is refused for its token, which lets a test
    -- backend take made-up tokens; see shirudo.checked_mv.
    tenant_check LowCardinality(String) DEFAULT 'strict',
    updated DateTime64(3) DEFAULT now64(3),
    CONSTRAINT one_row CHECK id = 1,
    CONSTRAINT tenant_check_value CHECK tenant_check IN ('strict', 'loose')
)
ENGINE = ReplacingMergeTree(updated)
ORDER BY id;

INSERT INTO shirudo.settings (stale_seconds, stuck_seconds, window, keepalive_retention_seconds,
                              boot_first_retention_seconds, sbom_stale_seconds)
SELECT 600, 3600, 512, 3600, 2592000, 172800
WHERE (SELECT count() FROM shirudo.settings) = 0;

-- The attestation keys a builder created in a TPM, as jobs/enroll-put
-- loads its records, and the keys the enrollment service enrolled: the
-- key's name, the endorsement key's name beside it, the node_id it was
-- given, empty when it was given none, and the tenant the node belongs
-- to. A key's binding is written once; the job raises the key's trust in
-- shirudo.nodes to enrolled and names its node there. The tenant is the
-- one place a node's tenant comes from: the tree service binds a key
-- only for it, and ingest files a node's records under it.
CREATE TABLE IF NOT EXISTS shirudo.enrollments
(
    ak_name String,
    ek_name String,
    node_id String,
    source String,
    tenant String,
    put_at DateTime64(3) DEFAULT now64(3)
)
ENGINE = ReplacingMergeTree(put_at)
ORDER BY ak_name;

-- The SHA-256 of each tenant token, in lowercase hex, beside its tenant.
-- A node sends its tenant's token when it enrolls, to the tree service
-- and with its telemetry; the digest says which tenant the token names,
-- and the token itself is stored nowhere. A digest is one tenant's for
-- good. source says whose the row is: policy for a digest
-- jobs/tenants-put loaded from the enrollment service's policy, which
-- puts one the policy no longer names again removed, and operator for
-- a token made for the operator put_by names, which the job leaves as
-- it is.
CREATE TABLE IF NOT EXISTS shirudo.tenant_tokens
(
    token_sha256 String,
    tenant String,
    removed UInt8 DEFAULT 0,
    source LowCardinality(String) DEFAULT 'policy',
    put_by String DEFAULT '',
    put_at DateTime64(3) DEFAULT now64(3)
)
ENGINE = ReplacingMergeTree(put_at)
ORDER BY token_sha256;

-- One row per answer to a credential challenge that was verified: what
-- the verifier decided and what it decided on. An enrolled row keeps
-- the whole answer with the nonce and the credential the challenge
-- held, so that shirudo attest verify --ek-name --expect-credential
-- repeats the check offline. A refused row keeps the report and the
-- digest of the answer, and leaves after 30 days. subject is what the
-- key was authorized as, an instance or an endorsement key; account,
-- region and image_id are empty where the provider has none.
CREATE TABLE IF NOT EXISTS shirudo.enrollment_records
(
    at DateTime64(3) DEFAULT now64(3),
    verdict Enum8('refused' = 0, 'enrolled' = 1),
    reason LowCardinality(String),
    provider LowCardinality(String),
    ak_name String,
    ek_name String,
    ek_public String,
    ek_certificate String,
    node_id String,
    source String,
    tenant String,
    subject String,
    account String,
    region String,
    image_id String,
    boot_id String,
    nonce String,
    credential String,
    report String,
    answer String,
    answer_sha256 String
)
ENGINE = MergeTree
ORDER BY (ak_name, at)
TTL toDateTime(at) + INTERVAL 30 DAY DELETE WHERE verdict = 'refused';

-- The upatch trees a tenant's nodes may be assigned: where a tree is
-- published and the reference a node fetches. tree_id is the tree's
-- package name, at most 127 bytes, endpoint its
-- oci://<host>[:<port>]/<repository> and reference a tag or a
-- sha256:<digest>. Whoever writes a row has checked all three, so that
-- a node is never handed a value bpm tree sync refuses. A put of the
-- same tenant and tree_id replaces the row, and a delete puts it again
-- with removed set: read it with FINAL and removed = 0. put_by is the
-- operator who wrote the row.
CREATE TABLE IF NOT EXISTS shirudo.trees
(
    tenant String,
    tree_id String,
    endpoint String,
    reference String,
    removed UInt8 DEFAULT 0,
    put_by String,
    put_at DateTime64(3) DEFAULT now64(3)
)
ENGINE = ReplacingMergeTree(put_at)
ORDER BY (tenant, tree_id);

-- The deployment groups of a tenant, each bound to one tree of that
-- tenant in shirudo.trees. A tree is not deleted while a group names
-- it. Replaced and deleted as shirudo.trees is; read it with FINAL and
-- removed = 0.
CREATE TABLE IF NOT EXISTS shirudo.deploy_groups
(
    tenant String,
    name String,
    tree_id String,
    removed UInt8 DEFAULT 0,
    put_by String,
    put_at DateTime64(3) DEFAULT now64(3)
)
ENGINE = ReplacingMergeTree(put_at)
ORDER BY (tenant, name);

-- The deployment group of each node, by the name of its attestation
-- key. The key alone orders the table, so a key has one row across all
-- tenants and is bound in one tenant at a time; a group is not deleted
-- while a node is in it. Replaced and deleted as shirudo.trees is; read
-- it with FINAL and removed = 0. The row may come before the node's
-- first record.
CREATE TABLE IF NOT EXISTS shirudo.node_groups
(
    ak_name String,
    tenant String,
    deploy_group String,
    removed UInt8 DEFAULT 0,
    put_by String,
    put_at DateTime64(3) DEFAULT now64(3)
)
ENGINE = ReplacingMergeTree(put_at)
ORDER BY ak_name;

-- One row per change to shirudo.trees, shirudo.deploy_groups,
-- shirudo.node_groups, shirudo.tenant_machines,
-- shirudo.tenant_aws_accounts and a tenant's rows of
-- shirudo.expected_builds, and per tenant made in shirudo.tenants,
-- appended before the change itself: who made it and what it set.
-- action is tree, group, node, build, machine, aws-account or tenant
-- and put or delete, joined by a dot; subject is the tree_id, the
-- group's name, the ak_name, the version_id, the ek_name, the AWS
-- account or the sub of the account a tenant was made for; value is
-- what a put set, as JSON text, and empty for a delete. Rows are never
-- replaced or removed.
CREATE TABLE IF NOT EXISTS shirudo.tree_changes
(
    at DateTime64(3) DEFAULT now64(3),
    tenant String,
    operator String,
    action LowCardinality(String),
    subject String,
    value String
)
ENGINE = MergeTree
ORDER BY (tenant, at);

-- The people an identity provider's tokens name, by the token's sub,
-- which the provider keeps for an account whatever its name becomes.
-- The tree service puts a row at an account's first login.
-- connector_id and user_id are the provider's own names for where the
-- account is from and which it is there, and operator the name the
-- change logs showed for it at that login. A sub has one row.
CREATE TABLE IF NOT EXISTS shirudo.users
(
    sub String,
    connector_id String,
    user_id String,
    operator String,
    put_at DateTime64(3) DEFAULT now64(3)
)
ENGINE = ReplacingMergeTree(put_at)
ORDER BY sub;

-- The tenants the tree service made, each at the first login of the
-- account created_by names by its sub. A tenant an operator named in
-- the services' policies has no row.
CREATE TABLE IF NOT EXISTS shirudo.tenants
(
    tenant String,
    created_by String,
    put_at DateTime64(3) DEFAULT now64(3)
)
ENGINE = ReplacingMergeTree(put_at)
ORDER BY tenant;

-- Who acts in which tenant: one row per account and tenant, with the
-- account's role there, owner for the account a tenant was made for.
-- Replaced and deleted as shirudo.trees is; read it with FINAL and
-- removed = 0.
CREATE TABLE IF NOT EXISTS shirudo.tenant_members
(
    sub String,
    tenant String,
    role LowCardinality(String),
    removed UInt8 DEFAULT 0,
    put_by String,
    put_at DateTime64(3) DEFAULT now64(3)
)
ENGINE = ReplacingMergeTree(put_at)
ORDER BY (sub, tenant);

-- The machines a tenant claims, by the name of the endorsement key of
-- each machine's TPM, with the node ID an enrollment of the machine
-- records. The key and the tenant order the table: a tenant has one
-- row for a key, and what one tenant claims is nothing to another, so
-- that claiming a key keeps nobody else from claiming it. The tree
-- service writes it for a tenant's operators, and the enrollment
-- service reads the row of the tenant whose token a node sends.
-- Replaced and deleted as
-- shirudo.trees is; read it with FINAL and removed = 0.
CREATE TABLE IF NOT EXISTS shirudo.tenant_machines
(
    ek_name String,
    tenant String,
    node_id String,
    removed UInt8 DEFAULT 0,
    put_by String,
    put_at DateTime64(3) DEFAULT now64(3)
)
ENGINE = ReplacingMergeTree(put_at)
ORDER BY (ek_name, tenant);

-- The AWS accounts each tenant registers, with the role the enrollment
-- service assumes in the account to ask EC2 for an instance and the
-- endorsement key of its NitroTPM. A row is what its tenant says, and
-- says nothing about whose the account is: only who controls an
-- account can make a role there that trusts the backend under the
-- tenant's external ID, shirudo:<tenant>, so a tenant that registers
-- an account of another enrolls nothing by it, and two tenants may
-- register the same account. regions are tried in order; an instance
-- enrolls when its AMI is one of image_ids, any when that is empty, and
-- it carries every tag of require_tags. The tree service writes the
-- table for an operator of the tenant. Replaced and deleted as
-- shirudo.trees is; read it with FINAL and removed = 0.
CREATE TABLE IF NOT EXISTS shirudo.tenant_aws_accounts
(
    account String,
    tenant String,
    role String,
    regions Array(String),
    image_ids Array(String),
    require_tags Map(String, String),
    removed UInt8 DEFAULT 0,
    put_by String,
    put_at DateTime64(3) DEFAULT now64(3)
)
ENGINE = ReplacingMergeTree(put_at)
ORDER BY (account, tenant);
