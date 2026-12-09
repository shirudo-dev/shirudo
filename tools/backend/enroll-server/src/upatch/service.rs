// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The upatch service behind its listener. Operators put, read, list
//! and delete the upatches of their tenant's catalog, have the service
//! publish trees and add upatches of the catalog to a tree or delete
//! them from one, each call under a token that names the tenant.
//!
//! A record of the catalog is the operator's word: the service checks
//! its form and that it names a package under the tenant's namespace on
//! the service's registry. The registry is asked when a upatch goes
//! into a tree, by the command that signs the tree.
//!
//! The service holds the keys its tenants' trees are signed with, and
//! signs what an operator of the tenant asks for: a tree at the
//! tenant's place in the registry, and operations made from packages
//! the tenant's catalog names.
//!
//! A merged tree takes its operations from other trees the service
//! publishes for the same tenant. The service copies into it what a
//! source published right after it changed the source, and takes no
//! upatch for it from an operator.

use std::net::IpAddr;
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use hyper::Method;
use hyper::body::Bytes;
use hyper::http::request::Parts;
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;
use tracing::{info, warn};

use super::names::{self, Reference, TREE_REFERENCE};
use super::policy::{Policy, Tenant};
use super::proto::{
    self, After, Asked, CERTIFICATE_SCHEMA, CHANGE_SCHEMA, CertificateDoc, ChangeDoc, HeldDoc,
    PUBLICATION_SCHEMA, PUBLICATIONS_SCHEMA, PublicationDoc, PublicationsDoc, RECORD_MAX,
    REQUEST_MAX, TREE_UPATCHES_MAX, UPATCH_SCHEMA, UPATCHES_SCHEMA, Upatch, UpatchesDoc,
};
use super::publisher::{self, Merged, Publisher, Ran, Shown};
use super::store::{
    Creation, Entry, Failure, MERGED_MAX, Merge, Open, Published, Store, TreeState,
};
use crate::clickhouse::{ChError, ClickHouse};
use crate::clock::Clock;
use crate::command::{Shirudo, Slot};
use crate::hex;
use crate::operator::{
    self, Credentials, Gate, OperatorCall, Verb, after_name, listing, malformed_call, not_found,
    unavailable,
};
use crate::operator::{Caller, KeyRing, Keys};
use crate::server::{Reply, Route, Routes};
use crate::tree;
use crate::tree::Tree;
use crate::tree::is_tree_id;

/// What an operator's call is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A upatch of the catalog.
    Upatch,
    /// A tree the service publishes.
    Publication,
    /// A upatch in such a tree.
    Entry,
    /// The certificate the tenant's trees are signed under.
    Certificate,
}

impl Kind {
    /// What a call does, as the log names it. A change to a tree has
    /// the name its rows in shirudo.upatch_changes have.
    fn action(self, verb: Verb) -> &'static str {
        match (self, verb) {
            (Kind::Upatch, Verb::Put) => "catalog.put",
            (Kind::Upatch, Verb::Get) => "catalog.get",
            (Kind::Upatch, Verb::Delete) => "catalog.delete",
            (Kind::Upatch, Verb::List) => "catalog.list",
            (Kind::Publication, Verb::Put) => "tree.create",
            (Kind::Publication, Verb::Get) => "tree.get",
            (Kind::Publication, Verb::Delete) => "tree.forget",
            (Kind::Publication, Verb::List) => "tree.list",
            (Kind::Entry, Verb::Delete) => "upatch.delete",
            (Kind::Entry, _) => "upatch.add",
            (Kind::Certificate, _) => "certificate.get",
        }
    }
}

/// An operator's call as its head gives it. Only the shape of the path
/// has been checked.
pub struct Operation {
    kind: Kind,
    verb: Verb,
    /// The name in the path: a upatch's id, or a tree's. Empty for a
    /// list.
    name: String,
    /// The upatch's id, when the call is about one in a tree.
    upatch: String,
    query: Option<String>,
}

pub struct Service {
    policy: Policy,
    gate: Gate,
    store: Store,
    /// The tree service's records of where each tree is.
    trees: tree::Store,
    publisher: Publisher,
    /// One change to a tree at a time, in the whole service: what a
    /// change reads of a tree is then what it extends. A call that
    /// finds it taken is refused, never queued.
    publishing: Mutex<()>,
    /// One key is made at a time, so that two first calls of a tenant
    /// make one.
    making: Mutex<()>,
    clock: Clock,
}

/// A certificate of an ML-DSA-87 key is under 8 KiB.
const CERT_MAX: usize = 16 * 1024;
/// What `shirudo genkey` may print.
const GENKEY_OUTPUT_MAX: u64 = 4096;

fn busy() -> Reply {
    Reply::plain(429, "a publish is running")
}

/// Where a list of upatches goes on, at the start or after the `after`
/// of the query string, and the `limit` of the query string.
fn after_of(query: Option<&str>) -> Option<(After, Option<usize>)> {
    let asked = listing(query)?;
    let after = match asked.after {
        None => After::default(),
        Some(place) => After::parse(place)?,
    };
    Some((after, asked.limit))
}

/// The version a get or a delete names: none, or the `version` of the
/// query string. The outer None is a query string that is not one.
fn version_of(query: Option<&str>) -> Option<Option<&str>> {
    match query {
        None => Some(None),
        Some(query) => query
            .strip_prefix("version=")
            .filter(|version| names::is_version(version))
            .map(Some),
    }
}

/// An operator's call once its token is checked and its tenant found.
struct Call<'a> {
    caller: &'a Caller,
    tenant: &'a Tenant,
    action: &'static str,
    /// The upatch's id, or the tree's.
    name: &'a str,
    /// The upatch's id in a call about a upatch in a tree.
    upatch: &'a str,
}

/// A change to a tree that may publish: the lock that makes it the only
/// one, the right to run a command, and what the commands are told.
struct Change<'a> {
    _only: tokio::sync::MutexGuard<'a, ()>,
    slot: Slot,
    endpoint: String,
}

/// How a change to a tree ended.
enum Settled {
    /// The registry holds the publication the change made.
    Done(Published),
    /// The registry holds what it held before.
    Failed,
    /// The registry holds something else.
    Moved,
    /// The registry could not be asked.
    Unknown,
}

fn held_docs(upatches: &[(String, Entry)]) -> Vec<HeldDoc<'_>> {
    upatches
        .iter()
        .map(|(id, entry)| HeldDoc {
            id,
            version: &entry.version,
            reference: &entry.reference,
            seq: entry.published.as_ref().map_or(0, |p| p.head_seq),
        })
        .collect()
}

/// A tree as a reply to a call about it names it: where it is, and what
/// the service published of it when it did.
fn publication(tree: &Tree, state: &TreeState) -> Reply {
    let published = state.created.as_ref().zip(state.head.as_ref());
    let doc = PublicationDoc {
        schema: Some(PUBLICATION_SCHEMA),
        tree_id: &tree.tree_id,
        endpoint: &tree.endpoint,
        reference: &tree.reference,
        accepts: published.map(|(created, _)| created.accepts.as_slice()),
        merge_from: published
            .map(|(created, _)| created.merge_from.as_slice())
            .filter(|sources| !sources.is_empty()),
        merge_failed: state.merge_failed,
        generation: published.map(|(_, head)| head.generation),
        head_seq: published.map(|(_, head)| head.head_seq),
        manifest_digest: published.map(|(_, head)| head.manifest_digest.as_str()),
        upatches: published
            .filter(|(created, _)| created.merge_from.is_empty())
            .map(|_| held_docs(&state.upatches)),
    };
    Reply::document(200, &doc)
}

impl Service {
    /// The keys the service checks tokens with, for whoever keeps
    /// them at what the issuer publishes.
    pub fn key_ring(&self) -> KeyRing {
        self.gate.verifier().key_ring()
    }

    pub fn new(
        policy: Policy,
        keys: Keys,
        clickhouse: ClickHouse,
        shirudo: Shirudo,
        clock: Clock,
    ) -> Service {
        Service {
            gate: Gate::new(&policy.tokens, keys, &clickhouse),
            store: Store::new(clickhouse.clone(), policy.limits.list_upatches),
            trees: tree::Store::new(clickhouse, policy.limits.list_publications),
            policy,
            publisher: Publisher::new(shirudo),
            publishing: Mutex::new(()),
            making: Mutex::new(()),
            clock,
        }
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// How many commands the service started.
    pub fn commands(&self) -> u64 {
        self.publisher.shirudo().runs()
    }

    /// Refuses a change that the state of the catalog, of a tree or of
    /// the registry does not allow.
    fn conflict(&self, call: &Call, why: &'static str) -> Reply {
        info!(
            tenant = call.caller.tenant,
            operator = call.caller.operator,
            action = call.action,
            subject = call.name,
            upatch = call.upatch,
            "refused: {why}"
        );
        Reply::plain(409, why)
    }

    fn down(&self, call: &Call, e: ChError) -> Reply {
        warn!(
            tenant = call.caller.tenant,
            operator = call.caller.operator,
            action = call.action,
            subject = call.name,
            error = %e,
            "ClickHouse failed"
        );
        unavailable()
    }

    /// Turns a change a store did not make into its reply.
    fn refused(&self, call: &Call, failure: Failure) -> Reply {
        match failure {
            Failure::Missing => not_found(),
            Failure::Elsewhere => self.conflict(call, "the version has another reference"),
            Failure::Several => self.conflict(call, "several versions"),
            Failure::InTree => self.conflict(call, "in a tree"),
            Failure::Unavailable(e) => self.down(call, e),
        }
    }

    fn changed(&self, call: &Call, version: &str) {
        info!(
            tenant = call.caller.tenant,
            operator = call.caller.operator,
            action = call.action,
            subject = call.name,
            upatch = call.upatch,
            version,
            "changed"
        );
    }

    async fn put(&self, call: &Call<'_>, body: &[u8]) -> Result<Reply, Failure> {
        let upatch = match proto::parse_upatch(call.name, body) {
            Ok(upatch) => upatch,
            Err(why) => return Ok(malformed_call(call.caller, call.action, call.name, &why)),
        };
        // parse_upatch() read the reference once already.
        let inside = Reference::parse(&upatch.reference)
            .is_some_and(|r| r.is_under(&self.policy.registry, &call.tenant.namespace));
        if !inside {
            info!(
                tenant = call.caller.tenant,
                operator = call.caller.operator,
                action = call.action,
                subject = call.name,
                "refused: the reference is outside the tenant's namespace"
            );
            return Ok(Reply::plain(403, "outside the tenant's namespace"));
        }
        if self.store.put_upatch(call.caller, &upatch).await? {
            self.changed(call, &upatch.version);
        }
        Ok(Reply::document(200, &upatch.doc(Some(UPATCH_SCHEMA))))
    }

    async fn list(
        &self,
        call: &Call<'_>,
        after: &After,
        limit: Option<usize>,
    ) -> Result<Reply, Failure> {
        let page = self
            .store
            .upatches(&call.caller.tenant, after, limit)
            .await?;
        let next = page.items.last().filter(|_| page.more);
        Ok(Reply::document(
            200,
            &UpatchesDoc {
                schema: UPATCHES_SCHEMA,
                upatches: page.items.iter().map(|upatch| upatch.doc(None)).collect(),
                next: next.map(Upatch::after),
            },
        ))
    }

    /// Deletes a version from the catalog, unless a tree holds it. No
    /// upatch goes into a tree meanwhile.
    async fn delete(&self, call: &Call<'_>, version: Option<&str>) -> Result<Reply, Failure> {
        let Ok(_publishing) = self.publishing.try_lock() else {
            return Ok(busy());
        };
        let upatch = self
            .store
            .delete_upatch(call.caller, call.name, version)
            .await?;
        self.changed(call, &upatch.version);
        Ok(Reply::document(200, &upatch.doc(Some(UPATCH_SCHEMA))))
    }

    /// Where the tenant's tree of that name is published.
    fn endpoint(&self, call: &Call) -> String {
        names::tree_endpoint(&self.policy.registry, &call.tenant.namespace, call.name)
    }

    /// The tenant's record of a tree, when it names the place the
    /// service publishes that tree at. A record of that name elsewhere
    /// is a tree the tenant publishes by hand.
    async fn record(&self, call: &Call<'_>) -> Result<Option<Tree>, Failure> {
        let tree = self.trees.tree(&call.caller.tenant, call.name).await?;
        Ok(tree.filter(|tree| self.is_published_here(call, tree)))
    }

    /// Whether a tree record is one the service publishes for the
    /// caller's tenant: at the tenant's place for a tree of its name,
    /// under the service's reference. This decides which trees the
    /// service signs for.
    fn is_published_here(&self, call: &Call, tree: &Tree) -> bool {
        let (registry, namespace) = (&self.policy.registry, &call.tenant.namespace);
        tree.reference == TREE_REFERENCE
            && tree.endpoint == names::tree_endpoint(registry, namespace, &tree.tree_id)
    }

    /// What the service knows of the tenant's tree of that name. Every
    /// row about it names the place the service publishes the tree at
    /// and packages of the tenant's namespace: the service wrote no
    /// other, and signs nothing on the word of one.
    async fn state(&self, call: &Call<'_>) -> Result<TreeState, Failure> {
        let state = self
            .store
            .tree_state(&call.caller.tenant, call.name)
            .await?;
        let (registry, namespace) = (&self.policy.registry, &call.tenant.namespace);
        let placed = state
            .created
            .as_ref()
            .is_none_or(|created| created.endpoint == self.endpoint(call));
        let open = match &state.open {
            Some(Open::Add(_, entry) | Open::Delete(_, entry)) => Some(entry),
            _ => None,
        };
        let held = state.upatches.iter().map(|(_, entry)| entry);
        let inside = held.chain(open).all(|entry| {
            Reference::parse(&entry.reference).is_some_and(|r| r.is_under(registry, namespace))
        });
        if placed && inside {
            Ok(state)
        } else {
            let why = "shirudo.upatch_changes holds a row the service did not write";
            Err(Failure::Unavailable(ChError(why.into())))
        }
    }

    /// Takes what a change to a tree needs, or says why it cannot.
    fn change(&self, call: &Call) -> Result<Change<'_>, Reply> {
        let only = self.publishing.try_lock().map_err(|_| busy())?;
        let slot = self.publisher.shirudo().try_slot().ok_or_else(busy)?;
        Ok(Change {
            _only: only,
            slot,
            endpoint: self.endpoint(call),
        })
    }

    fn target<'a>(&'a self, call: &'a Call, change: &'a Change) -> publisher::Target<'a> {
        publisher::Target {
            tenant: &call.caller.tenant,
            tree_id: call.name,
            endpoint: &change.endpoint,
            keys_dir: &call.tenant.keys_dir,
        }
    }

    /// Publishes the first generation of a tree, or finds the one that
    /// is there to be the one asked for.
    async fn create(
        &self,
        call: &Call<'_>,
        change: &Change<'_>,
        asked: Asked,
    ) -> Result<Result<TreeState, Reply>, Failure> {
        let target = self.target(call, change);
        let (registry, namespace) = (&self.policy.registry, &call.tenant.namespace);
        // Each source at the tenant's own place for a tree of that
        // name: no name reaches another tenant's tree.
        let sources: Vec<(String, String)> = asked
            .merge_from
            .iter()
            .map(|tree| {
                (
                    names::tree_endpoint(registry, namespace, tree),
                    tree.clone(),
                )
            })
            .collect();
        let mut creation = Creation {
            endpoint: change.endpoint.clone(),
            accepts: asked.accepts,
            merge_from: asked.merge_from,
            published: None,
        };
        let (store, caller) = (&self.store, call.caller);
        store
            .log_creation(caller, "tree.create", call.name, &creation)
            .await?;
        let ran = self
            .publisher
            .create(&change.slot, &target, &creation.accepts, &sources)
            .await;
        let first = |manifest_digest: String| Published {
            manifest_digest,
            generation: 1,
            head_seq: 0,
        };
        let published = match ran {
            Ran::Published(digest) => first(digest),
            // bpm tree create writes nothing where a publication is:
            // the one there may be the one asked for, from a create
            // whose end the service did not see.
            Ran::Unsure => match self.publisher.show(&change.slot, &target).await {
                None => return Ok(Err(unavailable())),
                Some(shown) => {
                    let ours = shown.tree_id == call.name
                        && shown.generation == 1
                        && shown.parent.is_none()
                        && shown.base_seq == 0
                        && shown.head_seq == 0
                        && shown.accepts == creation.accepts
                        && shown.merge_from == creation.merge_from;
                    if !ours {
                        store
                            .log_creation(caller, "tree.create.failed", call.name, &creation)
                            .await?;
                        let why = "the repository holds another publication";
                        return Ok(Err(self.conflict(call, why)));
                    }
                    first(shown.manifest_digest)
                }
            },
        };
        creation.published = Some(published.clone());
        store
            .log_creation(caller, "tree.create.done", call.name, &creation)
            .await?;
        self.changed(call, "");
        Ok(Ok(TreeState {
            created: Some(creation),
            head: Some(published),
            open: None,
            merge_failed: false,
            upatches: Vec::new(),
        }))
    }

    /// PUT /v1/publications/<tree-id>.
    async fn publication_put(&self, call: &Call<'_>, body: &[u8]) -> Result<Reply, Failure> {
        let asked = match proto::parse_publication(call.name, body) {
            Ok(asked) => asked,
            Err(why) => return Ok(malformed_call(call.caller, call.action, call.name, &why)),
        };
        let change = match self.change(call) {
            Ok(change) => change,
            Err(reply) => return Ok(reply),
        };
        let tree = Tree {
            tree_id: call.name.to_string(),
            endpoint: change.endpoint.clone(),
            reference: TREE_REFERENCE.to_string(),
        };
        // Before anything is signed: a record the tenant made for a
        // tree of that name elsewhere stays, and its nodes with it.
        let held = self.trees.tree(&call.caller.tenant, call.name).await?;
        if held.is_some_and(|held| held != tree) {
            return Ok(self.conflict(call, "a tree record of that name is elsewhere"));
        }
        let state = self.state(call).await?;
        let merged = !asked.merge_from.is_empty();
        let mut state = match &state.created {
            Some(created) if created.accepts != asked.accepts => {
                return Ok(self.conflict(call, "the publication accepts other trees"));
            }
            Some(created) if created.merge_from != asked.merge_from => {
                return Ok(self.conflict(call, "the publication merges other trees"));
            }
            Some(_) => state,
            None => {
                for source in &asked.merge_from {
                    if !self.publishes(call, source).await? {
                        info!(
                            tenant = call.caller.tenant,
                            operator = call.caller.operator,
                            action = call.action,
                            subject = call.name,
                            source,
                            "refused: the tenant has no such tree to merge"
                        );
                        return Ok(not_found());
                    }
                }
                match self.create(call, &change, asked).await? {
                    Ok(state) => state,
                    Err(reply) => return Ok(reply),
                }
            }
        };
        match self.trees.add_tree(call.caller, &tree).await {
            Ok(_) => {}
            Err(tree::Failure::Unavailable(e)) => return Err(e.into()),
            // Put by another caller since this one looked.
            Err(_) => return Ok(self.conflict(call, "a tree record of that name is elsewhere")),
        }
        if merged {
            // What its sources hold by now, and again on every put: a
            // merge that failed is run again by putting the tree again.
            if self.merge(call, &change, call.name).await? {
                self.propagate(call, &change, call.name).await;
            }
            state = self.state(call).await?;
        }
        Ok(publication(&tree, &state))
    }

    /// Whether the service publishes a tree of that name for the
    /// caller's tenant: the tenant's record of it is at the tenant's
    /// place for it, and the service made its first generation.
    async fn publishes(&self, call: &Call<'_>, tree_id: &str) -> Result<bool, Failure> {
        let (registry, namespace) = (&self.policy.registry, &call.tenant.namespace);
        let endpoint = names::tree_endpoint(registry, namespace, tree_id);
        let tenant = &call.caller.tenant;
        let recorded = self
            .trees
            .tree(tenant, tree_id)
            .await?
            .is_some_and(|tree| self.is_published_here(call, &tree));
        if !recorded {
            return Ok(false);
        }
        let state = self.store.tree_state(tenant, tree_id).await?;
        let ours = state
            .created
            .is_some_and(|created| created.endpoint == endpoint);
        Ok(ours && state.head.is_some())
    }

    /// Writes how a merge ended.
    async fn merge_settled(
        &self,
        call: &Call<'_>,
        tree_id: &str,
        mut merge: Merge,
        outcome: Settled,
        head: &Published,
    ) -> Result<Option<Published>, Failure> {
        let (tenant, operator) = (&call.caller.tenant, &call.caller.operator);
        match outcome {
            Settled::Done(published) => {
                merge.published = Some(published.clone());
                self.store
                    .log_merge(call.caller, "tree.merge.done", tree_id, &merge)
                    .await?;
                if published != *head {
                    info!(
                        tenant,
                        operator,
                        action = "tree.merge",
                        subject = tree_id,
                        seq = published.head_seq,
                        "changed"
                    );
                }
                Ok(Some(published))
            }
            Settled::Failed => {
                self.store
                    .log_merge(call.caller, "tree.merge.failed", tree_id, &merge)
                    .await?;
                warn!(
                    tenant,
                    operator,
                    action = "tree.merge",
                    subject = tree_id,
                    "the merge published nothing"
                );
                Ok(None)
            }
            Settled::Moved => {
                let why = "the merged tree was changed outside the service";
                warn!(
                    tenant,
                    operator,
                    action = "tree.merge",
                    subject = tree_id,
                    "{why}"
                );
                Ok(None)
            }
            Settled::Unknown => {
                let why = "the registry could not be asked how the merge ended";
                warn!(
                    tenant,
                    operator,
                    action = "tree.merge",
                    subject = tree_id,
                    "{why}"
                );
                Ok(None)
            }
        }
    }

    /// Copies into the caller's tenant's merged tree of that name what
    /// its sources published since its last generation, and says
    /// whether the tree has a new publication. A tree the service does
    /// not publish, or one that merges none, is left alone. The rows
    /// are the caller's, who changed a source or put the tree.
    async fn merge(
        &self,
        call: &Call<'_>,
        change: &Change<'_>,
        tree_id: &str,
    ) -> Result<bool, Failure> {
        if !self.publishes(call, tree_id).await? {
            return Ok(false);
        }
        let tenant = &call.caller.tenant;
        let mut state = self.store.tree_state(tenant, tree_id).await?;
        let (Some(created), Some(mut head)) = (state.created.take(), state.head.take()) else {
            return Ok(false);
        };
        if created.merge_from.is_empty() {
            return Ok(false);
        }
        let target = publisher::Target {
            tenant,
            tree_id,
            endpoint: &created.endpoint,
            keys_dir: &call.tenant.keys_dir,
        };
        let before = head.clone();
        match state.open.take() {
            // A merge whose end the service did not see.
            Some(Open::Merge(open)) => {
                let outcome = match self.publisher.show(&change.slot, &target).await {
                    Some(shown) => judge_merge(&shown, tree_id, &open, &head, None),
                    None => Settled::Unknown,
                };
                let ended = matches!(outcome, Settled::Done(_) | Settled::Failed);
                let settled = self.merge_settled(call, tree_id, open, outcome, &head);
                if let Some(published) = settled.await? {
                    head = published;
                }
                if !ended {
                    return Ok(false);
                }
            }
            // A create a put of the tree has yet to settle.
            Some(_) => return Ok(false),
            None => {}
        }
        let merge = Merge {
            parent: head.manifest_digest.clone(),
            published: None,
        };
        self.store
            .log_merge(call.caller, "tree.merge", tree_id, &merge)
            .await?;
        let ran = self
            .publisher
            .merge(&change.slot, &target, &merge.parent)
            .await;
        let outcome = match &ran {
            Merged::Nothing => Settled::Done(head.clone()),
            Merged::Published(_) | Merged::Unsure => {
                let printed = match &ran {
                    Merged::Published(digest) => Some(digest.as_str()),
                    _ => None,
                };
                match self.publisher.show(&change.slot, &target).await {
                    Some(shown) => judge_merge(&shown, tree_id, &merge, &head, printed),
                    None => Settled::Unknown,
                }
            }
        };
        let settled = self.merge_settled(call, tree_id, merge, outcome, &head);
        if let Some(published) = settled.await? {
            head = published;
        }
        Ok(head != before)
    }

    /// Runs the merge of every tree of the caller's tenant that takes
    /// its operations from `source`, and of the trees that merge those,
    /// after `source` got a new publication. A tree may be reached
    /// again through another of its sources, so the runs are counted,
    /// not the trees. A merge that fails changes nothing about the
    /// change to `source`, which the registry holds: its rows say so,
    /// and the next change to a source, or a put of the merged tree,
    /// runs it again.
    async fn propagate(&self, call: &Call<'_>, change: &Change<'_>, source: &str) {
        let tenant = &call.caller.tenant;
        let mut queue = std::collections::VecDeque::from([source.to_string()]);
        let mut runs = 0;
        while let Some(source) = queue.pop_front() {
            let merged = match self.store.merged_from(tenant, &source).await {
                Ok(merged) => merged,
                Err(e) => {
                    warn!(tenant, source, error = %e, "cannot read the trees that merge a tree");
                    return;
                }
            };
            for tree_id in merged {
                if runs == MERGED_MAX {
                    warn!(
                        tenant,
                        source, "more merges than a change runs; the rest wait"
                    );
                    return;
                }
                runs += 1;
                match self.merge(call, change, &tree_id).await {
                    Ok(true) => queue.push_back(tree_id),
                    Ok(false) => {}
                    Err(failure) => {
                        warn!(
                            tenant,
                            tree_id,
                            ?failure,
                            "the merge was not run to its end"
                        );
                        return;
                    }
                }
            }
        }
    }

    /// GET /v1/publications/<tree-id>.
    async fn publication_get(&self, call: &Call<'_>) -> Result<Reply, Failure> {
        let Some(tree) = self.record(call).await? else {
            return Ok(not_found());
        };
        let state = self.state(call).await?;
        Ok(publication(&tree, &state))
    }

    /// DELETE /v1/publications/<tree-id>: forgets where the tree is.
    /// What the registry holds stays, and so does what the service
    /// knows of it.
    async fn publication_delete(&self, call: &Call<'_>) -> Result<Reply, Failure> {
        let Ok(_publishing) = self.publishing.try_lock() else {
            return Ok(busy());
        };
        let Some(tree) = self.record(call).await? else {
            return Ok(not_found());
        };
        // A merged tree the service publishes would no longer get what
        // an operator publishes to this one by hand.
        let tenant = &call.caller.tenant;
        for merged in self.store.merged_from(tenant, call.name).await? {
            if self.publishes(call, &merged).await? {
                return Ok(self.conflict(call, "a merged tree takes its operations from it"));
            }
        }
        match self.trees.delete_tree(call.caller, call.name).await {
            Ok(_) => {
                self.changed(call, "");
                Ok(Reply::document(200, &tree_doc(&tree, true)))
            }
            Err(tree::Failure::InUse) => Ok(self.conflict(call, "in use")),
            Err(tree::Failure::Unavailable(e)) => Err(e.into()),
            Err(_) => Ok(not_found()),
        }
    }

    /// GET /v1/publications.
    async fn publication_list(
        &self,
        call: &Call<'_>,
        after: &str,
        limit: Option<usize>,
    ) -> Result<Reply, Failure> {
        let (registry, namespace) = (&self.policy.registry, &call.tenant.namespace);
        let under = names::trees_under(registry, namespace);
        let page = self
            .trees
            .trees_under(&call.caller.tenant, &under, after, limit)
            .await?;
        let next = page.items.last().filter(|_| page.more);
        // A record under the tenant's trees that is not at the place
        // of its own name is none the service publishes.
        let ours = |tree: &&Tree| self.is_published_here(call, tree);
        let doc = PublicationsDoc {
            schema: PUBLICATIONS_SCHEMA,
            publications: page
                .items
                .iter()
                .filter(ours)
                .map(|tree| tree_doc(tree, false))
                .collect(),
            next: next.map(|tree| tree.tree_id.as_str()),
        };
        Ok(Reply::document(200, &doc))
    }

    /// Writes how a change to a tree ended and answers it. A change
    /// the registry holds is then copied into the trees that merge the
    /// tree, whatever becomes of those merges.
    async fn settled(
        &self,
        call: &Call<'_>,
        change: &Change<'_>,
        add: bool,
        upatch: &str,
        mut entry: Entry,
        outcome: Settled,
    ) -> Result<Reply, Failure> {
        let (action, op) = if add {
            ("upatch.add", "add")
        } else {
            ("upatch.delete", "delete")
        };
        let (store, caller) = (&self.store, call.caller);
        match outcome {
            Settled::Done(published) => {
                entry.published = Some(published.clone());
                let done = format!("{action}.done");
                store
                    .log_entry(caller, &done, call.name, upatch, &entry)
                    .await?;
                info!(
                    tenant = caller.tenant,
                    operator = caller.operator,
                    action,
                    subject = call.name,
                    upatch,
                    version = entry.version,
                    seq = published.head_seq,
                    "changed"
                );
                self.propagate(call, change, call.name).await;
                Ok(Reply::document(
                    200,
                    &ChangeDoc {
                        schema: CHANGE_SCHEMA,
                        tree_id: call.name,
                        upatch,
                        version: &entry.version,
                        op,
                        seq: published.head_seq,
                        generation: published.generation,
                        manifest_digest: &published.manifest_digest,
                    },
                ))
            }
            Settled::Failed => {
                let failed = format!("{action}.failed");
                store
                    .log_entry(caller, &failed, call.name, upatch, &entry)
                    .await?;
                Ok(self.conflict(call, "not published"))
            }
            Settled::Moved => Ok(self.conflict(call, "the tree was changed outside the service")),
            Settled::Unknown => Ok(unavailable()),
        }
    }

    /// What the service knows of a tree it can extend, once the registry
    /// bears it out. The service reads the tree's reference before every
    /// change: a change whose end it did not see is settled from what the
    /// reference holds, and a reference that holds another publication
    /// than the one the service made last is a tree changed outside it,
    /// which it signs nothing on.
    async fn extendable(
        &self,
        call: &Call<'_>,
        change: &Change<'_>,
    ) -> Result<Result<(TreeState, Published), Reply>, Failure> {
        if self.record(call).await?.is_none() {
            return Ok(Err(not_found()));
        }
        let mut state = self.state(call).await?;
        let unpublished = "the service did not publish the tree";
        let (Some(created), Some(mut head)) = (&state.created, state.head.clone()) else {
            return Ok(Err(self.conflict(call, unpublished)));
        };
        if !created.merge_from.is_empty() {
            let why = "a merged tree takes its upatches from the trees it merges";
            return Ok(Err(self.conflict(call, why)));
        }
        let target = self.target(call, change);
        let Some(shown) = self.publisher.show(&change.slot, &target).await else {
            return Ok(Err(unavailable()));
        };
        let open = match state.open.take() {
            Some(Open::Add(upatch, entry)) => Some((true, upatch, entry)),
            Some(Open::Delete(upatch, entry)) => Some((false, upatch, entry)),
            _ => None,
        };
        if let Some((add, upatch, entry)) = open {
            let outcome = judge(&shown, call.name, add, &upatch, &entry, &head);
            let ended = matches!(outcome, Settled::Done(_) | Settled::Failed);
            let settled = self.settled(call, change, add, &upatch, entry, outcome);
            let reply = settled.await?;
            if !ended {
                return Ok(Err(reply));
            }
            state = self.state(call).await?;
            match state.head.clone() {
                Some(now) => head = now,
                None => return Ok(Err(self.conflict(call, unpublished))),
            }
        }
        if shown.tree_id != call.name || shown.manifest_digest != head.manifest_digest {
            let why = "the tree was changed outside the service";
            return Ok(Err(self.conflict(call, why)));
        }
        Ok(Ok((state, head)))
    }

    /// Publishes one operation on `head` and answers how it ended.
    async fn extend(
        &self,
        call: &Call<'_>,
        change: &Change<'_>,
        add: bool,
        entry: Entry,
        head: &Published,
    ) -> Result<Reply, Failure> {
        let action = if add { "upatch.add" } else { "upatch.delete" };
        self.store
            .log_entry(call.caller, action, call.name, call.upatch, &entry)
            .await?;
        let target = self.target(call, change);
        let op = publisher::Operation {
            add,
            upatch: call.upatch,
            reference: &entry.reference,
            package_digest: &entry.package_digest,
            parent: &entry.parent,
        };
        let outcome = match self.publisher.append(&change.slot, &target, &op).await {
            Ran::Published(manifest_digest) => {
                match (head.generation.checked_add(1), head.head_seq.checked_add(1)) {
                    (Some(generation), Some(head_seq)) => Settled::Done(Published {
                        manifest_digest,
                        generation,
                        head_seq,
                    }),
                    _ => Settled::Moved,
                }
            }
            Ran::Unsure => match self.publisher.show(&change.slot, &target).await {
                Some(shown) => judge(&shown, call.name, add, call.upatch, &entry, head),
                None => Settled::Unknown,
            },
        };
        self.settled(call, change, add, call.upatch, entry, outcome)
            .await
    }

    /// PUT /v1/publications/<tree-id>/upatches/<id>.
    async fn entry_put(&self, call: &Call<'_>, body: &[u8]) -> Result<Reply, Failure> {
        let version = match proto::parse_append(body) {
            Ok(version) => version,
            Err(why) => return Ok(malformed_call(call.caller, call.action, call.name, &why)),
        };
        let change = match self.change(call) {
            Ok(change) => change,
            Err(reply) => return Ok(reply),
        };
        let (state, head) = match self.extendable(call, &change).await? {
            Ok(found) => found,
            Err(reply) => return Ok(reply),
        };
        let tenant = &call.caller.tenant;
        let found = self.store.upatch(tenant, call.upatch, version.as_deref());
        let Some(upatch) = found.await? else {
            return Ok(not_found());
        };
        if let Some((_, held)) = state.upatches.iter().find(|(id, _)| id == call.upatch) {
            let same = held.version == upatch.version
                && held.reference == upatch.reference
                && held.package_digest == upatch.manifest_digest;
            let Some(published) = held.published.as_ref().filter(|_| same) else {
                return Ok(self.conflict(call, "in the tree at another version"));
            };
            // The operation that added it, which this call repeats.
            return Ok(Reply::document(
                200,
                &ChangeDoc {
                    schema: CHANGE_SCHEMA,
                    tree_id: call.name,
                    upatch: call.upatch,
                    version: &held.version,
                    op: "add",
                    seq: published.head_seq,
                    generation: published.generation,
                    manifest_digest: &published.manifest_digest,
                },
            ));
        }
        if state.upatches.len() >= TREE_UPATCHES_MAX {
            return Ok(self.conflict(call, "the tree holds as many upatches as it may"));
        }
        let entry = Entry {
            version: upatch.version,
            reference: upatch.reference,
            package_digest: upatch.manifest_digest,
            parent: head.manifest_digest.clone(),
            published: None,
        };
        self.extend(call, &change, true, entry, &head).await
    }

    /// DELETE /v1/publications/<tree-id>/upatches/<id>. The operation is
    /// made from the package the upatch was added from, whatever the
    /// catalog says of the upatch by now: a node unloads with the
    /// directive of what it loaded.
    async fn entry_delete(&self, call: &Call<'_>) -> Result<Reply, Failure> {
        let change = match self.change(call) {
            Ok(change) => change,
            Err(reply) => return Ok(reply),
        };
        let (state, head) = match self.extendable(call, &change).await? {
            Ok(found) => found,
            Err(reply) => return Ok(reply),
        };
        let Some((_, held)) = state.upatches.into_iter().find(|(id, _)| id == call.upatch) else {
            return Ok(not_found());
        };
        let entry = Entry {
            parent: head.manifest_digest.clone(),
            published: None,
            ..held
        };
        self.extend(call, &change, false, entry, &head).await
    }

    /// Makes the signing key of a tenant the policy does not name, in
    /// its keys directory, once: `shirudo genkey` writes the key and a
    /// certificate for it and replaces neither. The key never leaves
    /// that directory, and the tenant reads the certificate.
    async fn keys(&self, caller: &Caller, tenant: &Tenant) -> Result<(), Reply> {
        let dir = Path::new(&tenant.keys_dir);
        let held = |file: &str| dir.join(file).is_file();
        let complete = || held("cert.der") && held("signing_key.pem");
        if complete() {
            return Ok(());
        }
        let (name, operator) = (caller.tenant.as_str(), caller.operator.as_str());
        let failed = |why: &str| {
            warn!(tenant = name, operator, why, "cannot make the tenant's key");
            unavailable()
        };
        let slot = self.publisher.shirudo().try_slot().ok_or_else(busy)?;
        let _one_at_a_time = self.making.lock().await;
        if complete() {
            return Ok(());
        }
        if held("cert.der") || held("signing_key.pem") {
            return Err(failed("the keys directory holds one of the two files"));
        }
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| failed(&e.to_string()))?;
        let args = [
            "genkey".to_string(),
            format!("--keys-dir={}", tenant.keys_dir),
        ];
        let scratch = self
            .publisher
            .shirudo()
            .scratch()
            .map_err(|e| failed(&e.to_string()))?;
        match self
            .publisher
            .shirudo()
            .run(&slot, scratch.path(), &args, GENKEY_OUTPUT_MAX)
            .await
        {
            Ok(output) if output.status == Some(0) && complete() => {
                info!(tenant = name, operator, action = "key.make", "changed");
                Ok(())
            }
            Ok(output) => Err(failed(&output.stderr)),
            Err(_) => Err(failed("shirudo genkey did not run to its end")),
        }
    }

    /// GET /v1/certificate: the certificate the tenant's trees are
    /// signed under, which its targets take into their signed config.
    fn certificate(&self, call: &Call) -> Reply {
        let path = Path::new(&call.tenant.keys_dir).join("cert.der");
        match std::fs::read(&path) {
            Ok(der) if !der.is_empty() && der.len() <= CERT_MAX => Reply::document(
                200,
                &CertificateDoc {
                    schema: CERTIFICATE_SCHEMA,
                    cert_der: STANDARD.encode(&der),
                    cert_sha256: hex::encode(&Sha256::digest(&der)),
                },
            ),
            Ok(_) => {
                warn!(tenant = call.caller.tenant, path = %path.display(), "the certificate is not one");
                unavailable()
            }
            Err(e) => {
                warn!(tenant = call.caller.tenant, path = %path.display(), error = %e, "cannot read the certificate");
                unavailable()
            }
        }
    }

    /// An operator's call: the token first, then the tenant, then the
    /// names, then the stores.
    pub async fn operate(
        &self,
        peer: IpAddr,
        credentials: &Credentials,
        op: Operation,
        body: &[u8],
    ) -> Reply {
        let caller = match self
            .gate
            .authenticate((self.clock)(), peer, credentials)
            .await
        {
            Ok(caller) => caller,
            Err(reply) => return reply,
        };
        let action = op.kind.action(op.verb);
        let Some((tenant, made)) = self.policy.tenant(&caller.tenant) else {
            info!(
                tenant = caller.tenant,
                operator = caller.operator,
                action,
                "refused: the policy does not name the tenant"
            );
            return not_found();
        };
        if made && let Err(reply) = self.keys(&caller, &tenant).await {
            return reply;
        }
        let call = Call {
            caller: &caller,
            tenant: &tenant,
            action,
            name: &op.name,
            upatch: &op.upatch,
        };
        let query = op.query.as_deref();
        let named = match op.kind {
            Kind::Upatch => names::is_upatch_id(&op.name),
            Kind::Publication => names::is_publication_id(&op.name),
            Kind::Entry => names::is_publication_id(&op.name) && names::is_upatch_id(&op.upatch),
            Kind::Certificate => true,
        };
        let one = |upatch: &Upatch| Reply::document(200, &upatch.doc(Some(UPATCH_SCHEMA)));
        let reply = match (op.kind, op.verb, query) {
            (Kind::Certificate, _, None) => Ok(self.certificate(&call)),
            (Kind::Certificate, ..) => return self.malformed_call(&call),
            (Kind::Upatch, Verb::List, _) => match after_of(query) {
                Some((after, limit)) => self.list(&call, &after, limit).await,
                None => return self.malformed_call(&call),
            },
            (Kind::Publication, Verb::List, _) => match after_name(query, is_tree_id) {
                Some((after, limit)) => self.publication_list(&call, after, limit).await,
                None => return self.malformed_call(&call),
            },
            _ if !named => return self.malformed_call(&call),
            (Kind::Upatch, Verb::Put, None) => self.put(&call, body).await,
            (Kind::Upatch, Verb::Get, _) => match version_of(query) {
                Some(version) => self
                    .store
                    .upatch(&caller.tenant, &op.name, version)
                    .await
                    .map(|found| found.as_ref().map_or_else(not_found, one))
                    .map_err(Failure::from),
                None => return self.malformed_call(&call),
            },
            (Kind::Upatch, Verb::Delete, _) => match version_of(query) {
                Some(version) => self.delete(&call, version).await,
                None => return self.malformed_call(&call),
            },
            (Kind::Publication, Verb::Put, None) => self.publication_put(&call, body).await,
            (Kind::Publication, Verb::Get, None) => self.publication_get(&call).await,
            (Kind::Publication, Verb::Delete, None) => self.publication_delete(&call).await,
            (Kind::Entry, Verb::Put, None) => self.entry_put(&call, body).await,
            (Kind::Entry, Verb::Delete, None) => self.entry_delete(&call).await,
            _ => return self.malformed_call(&call),
        };
        reply.unwrap_or_else(|failure| self.refused(&call, failure))
    }

    fn malformed_call(&self, call: &Call) -> Reply {
        let why = "a name or the query string is not in its form";
        malformed_call(call.caller, call.action, call.name, why)
    }
}

/// What became of a change that extends `head` with one operation, as
/// the publication the tree's reference holds says. A publication that
/// extends `head` by an operation of that kind on that upatch is taken
/// for the change: the registry says no more of an operation than that,
/// and the service asked it for `head` right before the change began.
fn judge(
    shown: &Shown,
    tree_id: &str,
    add: bool,
    upatch: &str,
    entry: &Entry,
    head: &Published,
) -> Settled {
    let op = if add { "add" } else { "delete" };
    judged(shown, tree_id, &entry.parent, || {
        shown.parent.as_deref() == Some(entry.parent.as_str())
            && Some(shown.generation) == head.generation.checked_add(1)
            && Some(shown.head_seq) == head.head_seq.checked_add(1)
            && shown
                .last
                .as_ref()
                .is_some_and(|(seq, kind, id)| *seq == shown.head_seq && kind == op && id == upatch)
    })
}

/// What the reference holds after a command that extends the
/// publication `parent` of the tree: another tree or a publication
/// that is not `ours` is one made outside the service, `parent` itself
/// a command that published nothing.
fn judged(shown: &Shown, tree_id: &str, parent: &str, ours: impl FnOnce() -> bool) -> Settled {
    if shown.tree_id != tree_id {
        return Settled::Moved;
    }
    if shown.manifest_digest == parent {
        return Settled::Failed;
    }
    if !ours() {
        return Settled::Moved;
    }
    Settled::Done(Published {
        manifest_digest: shown.manifest_digest.clone(),
        generation: shown.generation,
        head_seq: shown.head_seq,
    })
}

/// What became of a merge that extends `head`, as the publication the
/// merged tree's reference holds says. A merge copies as many
/// operations as its sources published, so the publication is taken
/// for the merge when it is a later generation of the merged tree with
/// a higher head, and either the one the command printed or the one
/// right after `head`.
fn judge_merge(
    shown: &Shown,
    tree_id: &str,
    merge: &Merge,
    head: &Published,
    printed: Option<&str>,
) -> Settled {
    judged(shown, tree_id, &merge.parent, || {
        let next = shown.parent.as_deref() == Some(merge.parent.as_str())
            && Some(shown.generation) == head.generation.checked_add(1);
        (next || printed == Some(shown.manifest_digest.as_str()))
            && !shown.merge_from.is_empty()
            && shown.generation > head.generation
            && shown.head_seq > head.head_seq
    })
}

/// A tree as a list names it, and as the reply to a delete does: where
/// it is.
fn tree_doc(tree: &Tree, schema: bool) -> PublicationDoc<'_> {
    PublicationDoc {
        schema: schema.then_some(PUBLICATION_SCHEMA),
        tree_id: &tree.tree_id,
        endpoint: &tree.endpoint,
        reference: &tree.reference,
        accepts: None,
        merge_from: None,
        merge_failed: false,
        generation: None,
        head_seq: None,
        manifest_digest: None,
        upatches: None,
    }
}

/// Reads an operator's call from a request's head.
fn operation(head: &Parts) -> Route<Operation> {
    let Some(rest) = head.uri.path().strip_prefix("/v1/") else {
        return Route::Unknown;
    };
    let mut parts = rest.split('/');
    let path = (parts.next(), parts.next(), parts.next(), parts.next());
    if parts.next().is_some() {
        return Route::Unknown;
    }
    let (kind, name, upatch) = match path {
        (Some("certificate"), None, None, None) => (Kind::Certificate, "", ""),
        (Some("upatches"), None, None, None) => (Kind::Upatch, "", ""),
        (Some("upatches"), Some(id), None, None) if !id.is_empty() => (Kind::Upatch, id, ""),
        (Some("publications"), None, None, None) => (Kind::Publication, "", ""),
        (Some("publications"), Some(tree), None, None) if !tree.is_empty() => {
            (Kind::Publication, tree, "")
        }
        (Some("publications"), Some(tree), Some("upatches"), Some(id))
            if !tree.is_empty() && !id.is_empty() =>
        {
            (Kind::Entry, tree, id)
        }
        _ => return Route::Unknown,
    };
    let (verb, cap) = match (kind, name.is_empty(), &head.method) {
        (Kind::Certificate, _, &Method::GET) => (Verb::Get, 0),
        (Kind::Certificate, ..) => return Route::WrongMethod,
        (Kind::Entry, _, &Method::PUT) => (Verb::Put, REQUEST_MAX),
        (Kind::Entry, _, &Method::DELETE) => (Verb::Delete, 0),
        (Kind::Entry, ..) => return Route::WrongMethod,
        (_, true, &Method::GET) => (Verb::List, 0),
        (Kind::Upatch, false, &Method::PUT) => (Verb::Put, RECORD_MAX),
        (Kind::Publication, false, &Method::PUT) => (Verb::Put, REQUEST_MAX),
        (_, false, &Method::GET) => (Verb::Get, 0),
        (_, false, &Method::DELETE) => (Verb::Delete, 0),
        _ => return Route::WrongMethod,
    };
    let operation = Operation {
        kind,
        verb,
        name: name.to_string(),
        upatch: upatch.to_string(),
        query: head.uri.query().map(str::to_string),
    };
    Route::Call(operation, cap)
}

/// What operators reach, on the listener of `--listen`.
pub struct OperatorApi(pub Arc<Service>);

impl Routes for OperatorApi {
    type Call = OperatorCall<Operation>;

    fn budget(&self) -> (u32, u32) {
        let limits = &self.0.policy.limits;
        (limits.per_ip_burst, limits.per_ip_per_minute)
    }

    fn route(&self, head: &Parts) -> Route<Self::Call> {
        operator::route(head, operation)
    }

    async fn call(&self, peer: IpAddr, call: Self::Call, body: Bytes) -> Reply {
        match call {
            OperatorCall::Session(call) => {
                operator::session(&self.0.gate, (self.0.clock)(), peer, &call).await
            }
            OperatorCall::Record(credentials, op) => {
                self.0.operate(peer, &credentials, op, &body).await
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::operator::Refusal;
    use hyper::Request;

    fn head(method: &str, uri: &str) -> Parts {
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header("Authorization", "Bearer a.b.c")
            .body(())
            .unwrap();
        request.into_parts().0
    }

    type Routed = (Kind, Verb, String, String, Option<String>, usize);

    fn routed(method: &str, uri: &str) -> Option<Routed> {
        match operator::route(&head(method, uri), operation) {
            Route::Call(OperatorCall::Record(credentials, op), cap) => {
                assert_eq!(credentials.token.as_deref(), Ok("a.b.c"));
                Some((op.kind, op.verb, op.name, op.upatch, op.query, cap))
            }
            _ => None,
        }
    }

    fn call(kind: Kind, verb: Verb, name: &str, upatch: &str, cap: usize) -> Option<Routed> {
        Some((kind, verb, name.into(), upatch.into(), None, cap))
    }

    #[test]
    fn an_operator_call_is_read_from_its_path() {
        assert_eq!(
            routed("PUT", "/v1/upatches/xfs-fix"),
            call(Kind::Upatch, Verb::Put, "xfs-fix", "", RECORD_MAX)
        );
        assert_eq!(
            routed("GET", "/v1/upatches/xfs-fix?version=1.0.0"),
            Some((
                Kind::Upatch,
                Verb::Get,
                "xfs-fix".into(),
                String::new(),
                Some("version=1.0.0".into()),
                0
            ))
        );
        assert_eq!(
            routed("DELETE", "/v1/upatches/xfs-fix"),
            call(Kind::Upatch, Verb::Delete, "xfs-fix", "", 0)
        );
        assert_eq!(
            routed("GET", "/v1/upatches?after=xfs-fix/1.0.0"),
            Some((
                Kind::Upatch,
                Verb::List,
                String::new(),
                String::new(),
                Some("after=xfs-fix/1.0.0".into()),
                0
            ))
        );
        assert_eq!(
            routed("PUT", "/v1/publications/qa-observe"),
            call(Kind::Publication, Verb::Put, "qa-observe", "", REQUEST_MAX)
        );
        assert_eq!(
            routed("GET", "/v1/publications/qa-observe"),
            call(Kind::Publication, Verb::Get, "qa-observe", "", 0)
        );
        assert_eq!(
            routed("DELETE", "/v1/publications/qa-observe"),
            call(Kind::Publication, Verb::Delete, "qa-observe", "", 0)
        );
        assert_eq!(
            routed("GET", "/v1/publications"),
            call(Kind::Publication, Verb::List, "", "", 0)
        );
        assert_eq!(
            routed("PUT", "/v1/publications/qa-observe/upatches/xfs-fix"),
            call(Kind::Entry, Verb::Put, "qa-observe", "xfs-fix", REQUEST_MAX)
        );
        assert_eq!(
            routed("DELETE", "/v1/publications/qa-observe/upatches/xfs-fix"),
            call(Kind::Entry, Verb::Delete, "qa-observe", "xfs-fix", 0)
        );
        // A name is checked once the caller is known, not here.
        assert_eq!(
            routed("GET", "/v1/upatches/a%20b").map(|call| call.2),
            Some("a%20b".into())
        );
    }

    #[test]
    fn what_is_not_an_operator_path() {
        for (method, uri) in [
            ("GET", "/"),
            ("GET", "/v1"),
            ("GET", "/v1/"),
            ("GET", "/v1/upatch"),
            ("GET", "/v1/upatches/"),
            ("GET", "/v1/upatches/a/b"),
            ("GET", "/v1/upatches/a/"),
            ("GET", "/v2/upatches"),
            ("GET", "/v1/upatchesx"),
            ("GET", "/v1/trees"),
            ("POST", "/v1/tree"),
            ("GET", "/v1/publications/"),
            ("GET", "/v1/publications/qa/"),
            ("GET", "/v1/publications/qa/upatches"),
            ("GET", "/v1/publications/qa/upatches/"),
            ("PUT", "/v1/publications/qa/trees/xfs-fix"),
            ("PUT", "/v1/publications//upatches/xfs-fix"),
            ("PUT", "/v1/publications/qa/upatches/xfs-fix/1.0.0"),
            ("PUT", "/v1/upatches/xfs-fix/upatches/a"),
        ] {
            assert!(
                matches!(operation(&head(method, uri)), Route::Unknown),
                "{method} {uri}"
            );
        }
        for (method, uri) in [
            ("POST", "/v1/upatches"),
            ("PUT", "/v1/upatches"),
            ("DELETE", "/v1/upatches"),
            ("POST", "/v1/upatches/xfs-fix"),
            ("PATCH", "/v1/upatches/xfs-fix"),
            ("HEAD", "/v1/upatches/xfs-fix"),
            ("PUT", "/v1/publications"),
            ("DELETE", "/v1/publications"),
            ("POST", "/v1/publications/qa"),
            ("GET", "/v1/publications/qa/upatches/xfs-fix"),
            ("POST", "/v1/publications/qa/upatches/xfs-fix"),
        ] {
            assert!(
                matches!(operation(&head(method, uri)), Route::WrongMethod),
                "{method} {uri}"
            );
        }
    }

    #[test]
    fn a_call_without_a_token_is_still_routed() {
        let request = Request::builder()
            .uri("/v1/upatches")
            .body(())
            .unwrap()
            .into_parts()
            .0;
        let Route::Call(OperatorCall::Record(credentials, _), _) =
            operator::route(&request, operation)
        else {
            panic!("not routed");
        };
        assert_eq!(credentials.token, Err(Refusal::Missing));
    }

    #[test]
    fn what_a_query_string_may_hold() {
        assert_eq!(after_of(None), Some((After::default(), None)));
        assert_eq!(
            after_of(Some("after=xfs-fix/1.0.0")),
            After::parse("xfs-fix/1.0.0").map(|after| (after, None))
        );
        assert_eq!(after_of(Some("limit=5")), Some((After::default(), Some(5))));
        assert_eq!(
            after_of(Some("limit=5&after=xfs-fix/1.0.0")),
            After::parse("xfs-fix/1.0.0").map(|after| (after, Some(5)))
        );
        for bad in [
            "",
            "after=",
            "after=xfs-fix",
            "after=xfs-fix/1.0.0&limit=0",
            "limit=5&limit=5",
            "limit=five",
            "AFTER=xfs-fix/1.0.0",
            "version=1.0.0",
        ] {
            assert_eq!(after_of(Some(bad)), None, "{bad}");
        }
        assert_eq!(version_of(None), Some(None));
        assert_eq!(version_of(Some("version=1.0.0+b")), Some(Some("1.0.0+b")));
        for bad in [
            "",
            "version=",
            "version=1.0 0",
            "version=1.0.0&version=2",
            "VERSION=1.0.0",
            "after=xfs-fix/1.0.0",
        ] {
            assert_eq!(version_of(Some(bad)), None, "{bad}");
        }
        assert_eq!(after_name(None, is_tree_id), Some(("", None)));
        assert_eq!(
            after_name(Some("after=qa-observe"), is_tree_id),
            Some(("qa-observe", None))
        );
        assert_eq!(
            after_name(Some("after=Fleet_1&limit=5"), is_tree_id),
            Some(("Fleet_1", Some(5)))
        );
        for bad in [
            "",
            "after=",
            "after=qa/observe",
            "after=qa&limit=0",
            "limit=",
        ] {
            assert_eq!(after_name(Some(bad), is_tree_id), None, "{bad}");
        }
    }

    fn digest(seed: u8) -> String {
        format!("sha256:{}", format!("{seed:02x}").repeat(32))
    }

    /// The publication a tree's reference holds after one operation on
    /// the publication of digest 1, at generation 3 and seq 2.
    fn shown(op: &str, id: &str) -> Shown {
        Shown {
            manifest_digest: digest(2),
            tree_id: "qa-observe".into(),
            generation: 4,
            parent: Some(digest(1)),
            accepts: Vec::new(),
            merge_from: Vec::new(),
            base_seq: 0,
            head_seq: 3,
            last: Some((3, op.into(), id.into())),
        }
    }

    #[test]
    fn what_became_of_a_merge() {
        let head = Published {
            manifest_digest: digest(1),
            generation: 3,
            head_seq: 2,
        };
        let merge = Merge {
            parent: digest(1),
            published: None,
        };
        let judged = |shown: &Shown, printed: Option<&str>| {
            judge_merge(shown, "qa-observe", &merge, &head, printed)
        };
        // The merged tree two copies on, in the next generation.
        let merged = Shown {
            merge_from: vec!["qa-base".into()],
            head_seq: 4,
            last: Some((4, "add".into(), "xfs-fix".into())),
            ..shown("add", "xfs-fix")
        };
        match judged(&merged, None) {
            Settled::Done(published) => assert_eq!(
                published,
                Published {
                    manifest_digest: digest(2),
                    generation: 4,
                    head_seq: 4
                }
            ),
            _ => panic!("not taken for the merge"),
        }
        // What the merge extends: nothing was published.
        let before = Shown {
            manifest_digest: digest(1),
            generation: 3,
            parent: Some(digest(0)),
            head_seq: 2,
            ..merged.clone()
        };
        assert!(matches!(judged(&before, None), Settled::Failed));
        // A run past a full segment ends generations further on, with
        // a parent the service never saw: the digest it printed says
        // the publication is its own.
        let far = Shown {
            generation: 6,
            parent: Some(digest(7)),
            head_seq: 600,
            ..merged.clone()
        };
        assert!(matches!(judged(&far, None), Settled::Moved));
        assert!(matches!(judged(&far, Some(&digest(2))), Settled::Done(_)));
        assert!(matches!(judged(&far, Some(&digest(3))), Settled::Moved));
        // Another tree, a tree that merges none, a head that did not
        // move, a generation that did not.
        let others = [
            Shown {
                tree_id: "qa-enforce".into(),
                ..merged.clone()
            },
            Shown {
                merge_from: Vec::new(),
                ..merged.clone()
            },
            Shown {
                head_seq: 2,
                ..merged.clone()
            },
            Shown {
                generation: 3,
                ..merged.clone()
            },
        ];
        for other in &others {
            let printed = other.manifest_digest.clone();
            assert!(
                matches!(judged(other, Some(&printed)), Settled::Moved),
                "{other:?}"
            );
        }
    }

    #[test]
    fn what_became_of_a_change() {
        let head = Published {
            manifest_digest: digest(1),
            generation: 3,
            head_seq: 2,
        };
        let entry = Entry {
            version: "1.0.0".into(),
            reference: "oci://r/acme/xfs-fix:1.0.0".into(),
            package_digest: digest(9),
            parent: digest(1),
            published: None,
        };
        let judged =
            |shown: &Shown, add: bool| judge(shown, "qa-observe", add, "xfs-fix", &entry, &head);
        // The publication the change extends: nothing was published.
        let before = Shown {
            manifest_digest: digest(1),
            generation: 3,
            parent: Some(digest(0)),
            head_seq: 2,
            last: Some((2, "add".into(), "ssl-fix".into())),
            ..shown("add", "xfs-fix")
        };
        assert!(matches!(judged(&before, true), Settled::Failed));
        // That publication extended by the change.
        match judged(&shown("add", "xfs-fix"), true) {
            Settled::Done(published) => assert_eq!(
                published,
                Published {
                    manifest_digest: digest(2),
                    generation: 4,
                    head_seq: 3
                }
            ),
            _ => panic!("not taken for the change"),
        }
        assert!(matches!(
            judged(&shown("delete", "xfs-fix"), false),
            Settled::Done(_)
        ));
        // Anything else is a tree changed outside the service: another
        // operation, another upatch, a second operation, a generation
        // further on, another parent, another tree.
        let others = [
            (shown("delete", "xfs-fix"), true),
            (shown("add", "xfs-fix"), false),
            (shown("add", "ssl-fix"), true),
            (
                Shown {
                    head_seq: 4,
                    last: Some((4, "add".into(), "xfs-fix".into())),
                    ..shown("add", "xfs-fix")
                },
                true,
            ),
            (
                Shown {
                    generation: 5,
                    ..shown("add", "xfs-fix")
                },
                true,
            ),
            (
                Shown {
                    parent: Some(digest(7)),
                    ..shown("add", "xfs-fix")
                },
                true,
            ),
            (
                Shown {
                    parent: None,
                    ..shown("add", "xfs-fix")
                },
                true,
            ),
            (
                Shown {
                    last: None,
                    ..shown("add", "xfs-fix")
                },
                true,
            ),
            (
                Shown {
                    tree_id: "qa-enforce".into(),
                    ..shown("add", "xfs-fix")
                },
                true,
            ),
            (
                Shown {
                    tree_id: "qa-enforce".into(),
                    ..before.clone()
                },
                true,
            ),
        ];
        for (shown, add) in &others {
            assert!(
                matches!(judged(shown, *add), Settled::Moved),
                "{shown:?} {add}"
            );
        }
    }
}
