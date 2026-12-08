// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The tree service behind its two listeners. A node asks which tree
//! it follows, and the service answers from what operators stored.
//! Operators store trees, bind deployment groups to trees and nodes to
//! groups, each call under a token that names their tenant.
//!
//! A node's query is an unauthenticated claim: anyone who knows the
//! name of an attestation key learns where that node's tree is
//! published. The answer gives no access to the tree and lends it no
//! trust. The node fetches the tree from the registry and verifies its
//! signature as it does a tree named in its config image.

use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hyper::Method;
use hyper::body::Bytes;
use hyper::http::request::Parts;
use tracing::{info, warn};

use super::jwt::{self, Caller, Keys, Refusal, Verifier};
use super::names;
use super::policy::Policy;
use super::proto::{
    self, Assignment, GROUP_SCHEMA, GROUPS_SCHEMA, Group, GroupsDoc, NODE_SCHEMA, NODES_SCHEMA,
    Node, NodesDoc, QUERY_MAX, RECORD_MAX, TREE_SCHEMA, TREES_SCHEMA, Tree, TreesDoc,
};
use super::store::{Failure, Store};
use crate::cache::Cache;
use crate::clickhouse::ClickHouse;
use crate::clock::Clock;
use crate::operator::{
    self, OperatorCall, Verb, after_name, authenticate, malformed, malformed_call, not_found,
    unavailable,
};
use crate::server::{Reply, Route, Routes};
use crate::tpm;

/// Answers remembered at once. Anyone can name a key, so the number is
/// capped: a flood of names costs lookups, never memory.
const ANSWERS_MAX: usize = 262144;

/// What an operator's call is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Tree,
    Group,
    Node,
}

impl Kind {
    /// What a call does, as the log and shirudo.tree_changes name it.
    fn action(self, verb: Verb) -> &'static str {
        match (self, verb) {
            (Kind::Tree, Verb::Put) => "tree.put",
            (Kind::Tree, Verb::Get) => "tree.get",
            (Kind::Tree, Verb::Delete) => "tree.delete",
            (Kind::Tree, Verb::List) => "tree.list",
            (Kind::Group, Verb::Put) => "group.put",
            (Kind::Group, Verb::Get) => "group.get",
            (Kind::Group, Verb::Delete) => "group.delete",
            (Kind::Group, Verb::List) => "group.list",
            (Kind::Node, Verb::Put) => "node.put",
            (Kind::Node, Verb::Get) => "node.get",
            (Kind::Node, Verb::Delete) => "node.delete",
            (Kind::Node, Verb::List) => "node.list",
        }
    }
}

/// An operator's call as its head gives it. Only the shape of the path
/// has been checked.
pub struct Operation {
    kind: Kind,
    verb: Verb,
    /// The name in the path, empty for a list.
    name: String,
    query: Option<String>,
    /// The token of the Authorization header, or why there is none.
    token: Result<String, Refusal>,
}

pub struct Service {
    policy: Policy,
    verifier: Verifier,
    store: Store,
    clock: Clock,
    /// The answer each key last got: its tree, or None when unbound.
    answers: Cache<Option<Tree>>,
    /// Counts the changes operators made. An answer looked up before a
    /// change is not remembered after it.
    changes: Mutex<u64>,
}

impl Service {
    pub fn new(policy: Policy, keys: Keys, clickhouse: ClickHouse, clock: Clock) -> Service {
        Service {
            verifier: Verifier::new(&policy.tokens, keys),
            answers: Cache::new(
                Some(Duration::from_secs(policy.assignment_ttl_s)),
                ANSWERS_MAX,
            ),
            store: Store::new(clickhouse, policy.limits.list_entries),
            policy,
            clock,
            changes: Mutex::new(0),
        }
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    fn changes(&self) -> u64 {
        *self.changes.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Forgets every answer. One call may have changed the tree of any
    /// number of nodes.
    fn changed(&self) {
        let mut changes = self.changes.lock().unwrap_or_else(|e| e.into_inner());
        *changes += 1;
        self.answers.clear();
    }

    /// POST /v1/tree. A token that is not of the tenant the key
    /// enrolled into gets the answer of a key bound nowhere, and the
    /// answers are kept per key and token, so one token never reads what
    /// another was told.
    pub async fn query(&self, body: &[u8]) -> Reply {
        let query = match proto::parse_query(body) {
            Ok(query) => query,
            Err(why) => {
                info!(why, "malformed query");
                return malformed();
            }
        };
        let ak_name = query.ak_name.as_str();
        let key = format!("{ak_name} {}", query.token_sha256);
        let now = Instant::now();
        if let Some(tree) = self.answers.get(&key, now) {
            return Reply::document(200, &Assignment::of(tree.as_ref()));
        }
        let before = self.changes();
        match self.store.assignment(&query).await {
            Ok(tree) => {
                // Under the lock a change takes to forget the answers,
                // so that one looked up before it is not kept after.
                let changes = self.changes.lock().unwrap_or_else(|e| e.into_inner());
                if *changes == before {
                    self.answers.insert(&key, tree.clone(), now);
                }
                drop(changes);
                Reply::document(200, &Assignment::of(tree.as_ref()))
            }
            Err(e) => {
                warn!(ak_name, error = %e, "cannot look up an assignment");
                // What the key was last told still stands for a node
                // that asks while ClickHouse is away.
                match self.answers.peek(&key) {
                    Some(tree) => Reply::document(200, &Assignment::of(tree.as_ref())),
                    None => unavailable(),
                }
            }
        }
    }

    /// Turns a change the store did not make into its reply.
    fn refused(&self, caller: &Caller, action: &str, subject: &str, failure: Failure) -> Reply {
        let (tenant, operator) = (caller.tenant.as_str(), caller.operator.as_str());
        match failure {
            Failure::Missing => not_found(),
            Failure::InUse => {
                info!(tenant, operator, action, subject, "refused: in use");
                Reply::plain(409, "in use")
            }
            Failure::NotEnrolled => {
                // Whether the key enrolled, and where, is not the
                // caller's to know: it is told what an unknown name is.
                info!(
                    tenant,
                    operator, action, subject, "refused: the key did not enroll into the tenant"
                );
                not_found()
            }
            // A put of the tree service replaces a tree.
            Failure::Elsewhere => {
                info!(
                    tenant,
                    operator, action, subject, "refused: at another place"
                );
                Reply::plain(409, "at another place")
            }
            Failure::TooMany => {
                info!(
                    tenant,
                    operator, action, subject, "refused: too many tokens"
                );
                Reply::plain(409, "too many tokens")
            }
            Failure::InPolicy => {
                info!(tenant, operator, action, subject, "refused: in the policy");
                Reply::plain(409, "in the policy")
            }
            Failure::Unavailable(e) => {
                warn!(tenant, operator, action, subject, error = %e, "ClickHouse failed");
                unavailable()
            }
        }
    }

    /// Notes a change that was made and forgets the answers it may
    /// have changed. A put that changed nothing is not one.
    fn done(&self, call: &Call, changed: bool) {
        if changed {
            self.changed();
            info!(
                tenant = call.caller.tenant,
                operator = call.caller.operator,
                action = call.action,
                subject = call.name,
                "changed"
            );
        }
    }

    async fn trees(&self, call: &Call<'_>, body: &[u8]) -> Result<Reply, Failure> {
        let (caller, name) = (call.caller, call.name);
        let one = |tree: &Tree| Reply::document(200, &tree.doc(Some(TREE_SCHEMA)));
        Ok(match call.verb {
            Verb::Put => {
                let tree = match proto::parse_tree(name, body) {
                    Ok(tree) => tree,
                    Err(why) => return Ok(malformed_call(caller, call.action, name, &why)),
                };
                let changed = self.store.put_tree(caller, &tree).await?;
                self.done(call, changed);
                one(&tree)
            }
            Verb::Get => match self.store.tree(&caller.tenant, name).await? {
                Some(tree) => one(&tree),
                None => not_found(),
            },
            Verb::Delete => {
                let tree = self.store.delete_tree(caller, name).await?;
                self.done(call, true);
                one(&tree)
            }
            Verb::List => {
                let page = self.store.trees(&caller.tenant, name, call.limit).await?;
                let next = page.items.last().filter(|_| page.more);
                Reply::document(
                    200,
                    &TreesDoc {
                        schema: TREES_SCHEMA,
                        trees: page.items.iter().map(|tree| tree.doc(None)).collect(),
                        next: next.map(|tree| tree.tree_id.as_str()),
                    },
                )
            }
        })
    }

    async fn groups(&self, call: &Call<'_>, body: &[u8]) -> Result<Reply, Failure> {
        let (caller, name) = (call.caller, call.name);
        let one = |group: &Group| Reply::document(200, &group.doc(Some(GROUP_SCHEMA)));
        Ok(match call.verb {
            Verb::Put => {
                let group = match proto::parse_group(name, body) {
                    Ok(group) => group,
                    Err(why) => return Ok(malformed_call(caller, call.action, name, &why)),
                };
                let changed = self.store.put_group(caller, &group).await?;
                self.done(call, changed);
                one(&group)
            }
            Verb::Get => match self.store.group(&caller.tenant, name).await? {
                Some(group) => one(&group),
                None => not_found(),
            },
            Verb::Delete => {
                let group = self.store.delete_group(caller, name).await?;
                self.done(call, true);
                one(&group)
            }
            Verb::List => {
                let page = self.store.groups(&caller.tenant, name, call.limit).await?;
                let next = page.items.last().filter(|_| page.more);
                Reply::document(
                    200,
                    &GroupsDoc {
                        schema: GROUPS_SCHEMA,
                        groups: page.items.iter().map(|group| group.doc(None)).collect(),
                        next: next.map(|group| group.name.as_str()),
                    },
                )
            }
        })
    }

    async fn nodes(&self, call: &Call<'_>, body: &[u8]) -> Result<Reply, Failure> {
        let (caller, name) = (call.caller, call.name);
        let one = |node: &Node| Reply::document(200, &node.doc(Some(NODE_SCHEMA)));
        Ok(match call.verb {
            Verb::Put => {
                let node = match proto::parse_node(name, body) {
                    Ok(node) => node,
                    Err(why) => return Ok(malformed_call(caller, call.action, name, &why)),
                };
                let changed = self.store.put_node(caller, &node).await?;
                self.done(call, changed);
                one(&node)
            }
            Verb::Get => match self.store.node(&caller.tenant, name).await? {
                Some(node) => one(&node),
                None => not_found(),
            },
            Verb::Delete => {
                let node = self.store.delete_node(caller, name).await?;
                self.done(call, true);
                one(&node)
            }
            Verb::List => {
                let page = self.store.nodes(&caller.tenant, name, call.limit).await?;
                let next = page.items.last().filter(|_| page.more);
                Reply::document(
                    200,
                    &NodesDoc {
                        schema: NODES_SCHEMA,
                        nodes: page.items.iter().map(|node| node.doc(None)).collect(),
                        next: next.map(|node| node.ak_name.as_str()),
                    },
                )
            }
        })
    }

    /// An operator's call: the token first, then the names, then the
    /// store.
    pub async fn operate(&self, peer: IpAddr, op: Operation, body: &[u8]) -> Reply {
        let caller = match authenticate(&self.verifier, (self.clock)(), peer, &op.token) {
            Ok(caller) => caller,
            Err(reply) => return reply,
        };
        let action = op.kind.action(op.verb);
        let is_name: fn(&str) -> bool = match op.kind {
            Kind::Tree => names::is_tree_id,
            Kind::Group => names::is_name,
            Kind::Node => tpm::is_name,
        };
        // A list goes on after the name its query gives. Any other
        // call names one record and has no query.
        let name = match op.verb {
            Verb::List => after_name(op.query.as_deref(), is_name),
            _ => Some((op.name.as_str(), None))
                .filter(|(name, _)| op.query.is_none() && is_name(name)),
        };
        let Some((name, limit)) = name else {
            let why = "the name or the query string is not in its form";
            return malformed_call(&caller, action, &op.name, why);
        };
        let call = Call {
            caller: &caller,
            verb: op.verb,
            action,
            name,
            limit,
        };
        let reply = match op.kind {
            Kind::Tree => self.trees(&call, body).await,
            Kind::Group => self.groups(&call, body).await,
            Kind::Node => self.nodes(&call, body).await,
        };
        reply.unwrap_or_else(|failure| self.refused(&caller, action, name, failure))
    }
}

/// An operator's call once its token and its name are checked.
struct Call<'a> {
    caller: &'a Caller,
    verb: Verb,
    action: &'static str,
    /// The record's name. For a list, the name it goes on after.
    name: &'a str,
    /// For a list, how many entries the caller asks for.
    limit: Option<usize>,
}

/// Reads an operator's call from a request's head.
fn operation(head: &Parts) -> Route<Operation> {
    let Some(rest) = head.uri.path().strip_prefix("/v1/") else {
        return Route::Unknown;
    };
    let (collection, name) = match rest.split_once('/') {
        Some((collection, name)) => (collection, Some(name)),
        None => (rest, None),
    };
    let kind = match collection {
        "trees" => Kind::Tree,
        "groups" => Kind::Group,
        "nodes" => Kind::Node,
        _ => return Route::Unknown,
    };
    let (verb, cap) = match (name, &head.method) {
        (Some(name), _) if name.is_empty() || name.contains('/') => return Route::Unknown,
        (None, &Method::GET) => (Verb::List, 0),
        (Some(_), &Method::PUT) => (Verb::Put, RECORD_MAX),
        (Some(_), &Method::GET) => (Verb::Get, 0),
        (Some(_), &Method::DELETE) => (Verb::Delete, 0),
        _ => return Route::WrongMethod,
    };
    let operation = Operation {
        kind,
        verb,
        name: name.unwrap_or_default().to_string(),
        query: head.uri.query().map(str::to_string),
        token: jwt::bearer(&head.headers).map(str::to_string),
    };
    Route::Call(operation, cap)
}

/// What nodes reach, on the listener of `--listen`.
pub struct NodeApi(pub Arc<Service>);

impl Routes for NodeApi {
    type Call = ();

    fn budget(&self) -> (u32, u32) {
        let limits = &self.0.policy.limits;
        (limits.per_ip_burst, limits.per_ip_per_minute)
    }

    fn route(&self, head: &Parts) -> Route<()> {
        match (&head.method, head.uri.path()) {
            (&Method::POST, "/v1/tree") => Route::Call((), QUERY_MAX),
            (_, "/v1/tree") => Route::WrongMethod,
            _ => Route::Unknown,
        }
    }

    async fn call(&self, _peer: IpAddr, _call: (), body: Bytes) -> Reply {
        self.0.query(&body).await
    }
}

/// What operators reach, on the listener of `--admin-listen`.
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
                operator::session(&self.0.verifier, (self.0.clock)(), peer, &call)
            }
            OperatorCall::Record(op) => self.0.operate(peer, op, &body).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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

    fn routed(method: &str, uri: &str) -> Option<(Kind, Verb, String, Option<String>, usize)> {
        match operation(&head(method, uri)) {
            Route::Call(op, cap) => {
                assert_eq!(op.token.as_deref(), Ok("a.b.c"));
                Some((op.kind, op.verb, op.name, op.query, cap))
            }
            _ => None,
        }
    }

    #[test]
    fn an_operator_call_is_read_from_its_path() {
        assert_eq!(
            routed("PUT", "/v1/trees/fleet-base"),
            Some((Kind::Tree, Verb::Put, "fleet-base".into(), None, RECORD_MAX))
        );
        assert_eq!(
            routed("GET", "/v1/groups/prod"),
            Some((Kind::Group, Verb::Get, "prod".into(), None, 0))
        );
        assert_eq!(
            routed("DELETE", "/v1/nodes/000b"),
            Some((Kind::Node, Verb::Delete, "000b".into(), None, 0))
        );
        assert_eq!(
            routed("GET", "/v1/nodes?after=000b"),
            Some((
                Kind::Node,
                Verb::List,
                String::new(),
                Some("after=000b".into()),
                0
            ))
        );
        // A name is checked once the caller is known, not here.
        assert_eq!(
            routed("GET", "/v1/trees/a%20b").map(|call| call.2),
            Some("a%20b".into())
        );
    }

    #[test]
    fn what_is_not_an_operator_path() {
        for (method, uri) in [
            ("GET", "/"),
            ("GET", "/v1"),
            ("GET", "/v1/"),
            ("GET", "/v1/tree"),
            ("POST", "/v1/tree"),
            ("GET", "/v1/trees/"),
            ("GET", "/v1/trees/a/b"),
            ("GET", "/v1/trees/a/"),
            ("GET", "/v2/trees"),
            ("GET", "/v1/tenants"),
            ("GET", "/v1/treesx"),
        ] {
            assert!(
                matches!(operation(&head(method, uri)), Route::Unknown),
                "{method} {uri}"
            );
        }
        for (method, uri) in [
            ("POST", "/v1/trees"),
            ("PUT", "/v1/trees"),
            ("DELETE", "/v1/groups"),
            ("POST", "/v1/trees/fleet-base"),
            ("PATCH", "/v1/nodes/000b"),
            ("HEAD", "/v1/trees/fleet-base"),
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
            .uri("/v1/trees")
            .body(())
            .unwrap()
            .into_parts()
            .0;
        let Route::Call(op, _) = operation(&request) else {
            panic!("not routed");
        };
        assert_eq!(op.token, Err(Refusal::Missing));
    }

    #[test]
    fn where_a_list_goes_on() {
        let asked = |query| after_name(Some(query), names::is_name);
        assert_eq!(after_name(None, names::is_name), Some(("", None)));
        assert_eq!(asked("after=prod"), Some(("prod", None)));
        assert_eq!(asked("limit=5"), Some(("", Some(5))));
        assert_eq!(asked("after=prod&limit=5"), Some(("prod", Some(5))));
        assert_eq!(asked("limit=9999&after=prod"), Some(("prod", Some(9999))));
        for bad in [
            "",
            "after=",
            "after=Prod",
            "after=prod&",
            "after=prod&limit=",
            "limit=0",
            "limit=05",
            "limit=10000",
            "limit=-1",
            "limit=5x",
            "limit=5&limit=5",
            "after=prod&after=x",
            "after=prod&first=5",
            "AFTER=prod",
            "LIMIT=5",
        ] {
            assert_eq!(after_name(Some(bad), names::is_name), None, "{bad}");
        }
    }
}
