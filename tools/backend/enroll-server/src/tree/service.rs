// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The tree service behind its two listeners. A node asks which tree
//! it follows, and the service answers from what operators stored.
//! Operators store trees, bind deployment groups to trees and nodes to
//! groups, and have the service make the tokens their tenant's nodes
//! send, each call under a token that names their tenant.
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

use super::names;
use super::policy::Policy;
use super::proto::{
    self, AWS_ACCOUNTS_SCHEMA, Assignment, AwsAccountsDoc, AwsTrust, BUILD_SCHEMA, BUILDS_SCHEMA,
    Build, BuildsDoc, GROUP_SCHEMA, GROUPS_SCHEMA, Group, GroupsDoc, LOGIN_SCHEMA, LoginDoc,
    MACHINE_SCHEMA, MACHINES_SCHEMA, MachinesDoc, NODE_SCHEMA, NODES_SCHEMA, Node, NodesDoc,
    QUERY_MAX, RECORD_MAX, TENANT_TOKEN_SCHEMA, TENANT_TOKENS_SCHEMA, TREE_SCHEMA, TREES_SCHEMA,
    TenantTokensDoc, Tree, TreesDoc,
};
use super::store::{self, Store};
use crate::cache::Cache;
use crate::clickhouse::ClickHouse;
use crate::clock::Clock;
use crate::names::is_name;
use crate::operator::jwt::{self, Caller, KeyRing, Keys, Refusal};
use crate::operator::names::tenant_of;
use crate::operator::{
    self, Credentials, Gate, OperatorCall, Verb, after_name, malformed, malformed_call, not_found,
    unavailable,
};
use crate::server::{Reply, Route, Routes};
use crate::tenant;
use crate::tenant::names::is_account;
use crate::tenant::proto::{AwsAccount, Machine, TenantToken, external_id};
use crate::{hex, tpm};

/// Answers remembered at once. Anyone can name a key, so the number is
/// capped: a flood of names costs lookups, never memory.
const ANSWERS_MAX: usize = 262144;

/// What an operator's call is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Tree,
    Group,
    Node,
    /// A build the tenant's nodes may run, by its version_id.
    Build,
    /// A tenant token, by its SHA-256.
    Token,
    /// A machine the tenant claims, by the name of its endorsement key.
    Machine,
    /// An AWS account the tenant registers, by its account ID.
    AwsAccount,
}

/// The name of a tenant token in a path: its SHA-256 in lowercase hex.
fn is_token_sha256(s: &str) -> bool {
    hex::is_hex_of(s, 32)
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
            (Kind::Build, Verb::Put) => "build.put",
            (Kind::Build, Verb::Get) => "build.get",
            (Kind::Build, Verb::Delete) => "build.delete",
            (Kind::Build, Verb::List) => "build.list",
            (Kind::Machine, Verb::Put) => "machine.put",
            (Kind::Machine, Verb::Get) => "machine.get",
            (Kind::Machine, Verb::Delete) => "machine.delete",
            (Kind::Machine, Verb::List) => "machine.list",
            (Kind::AwsAccount, Verb::Put) => "aws-account.put",
            (Kind::AwsAccount, Verb::Get) => "aws-account.get",
            (Kind::AwsAccount, Verb::Delete) => "aws-account.delete",
            (Kind::AwsAccount, Verb::List) => "aws-account.list",
            (Kind::Token, Verb::Put) => "tenant-token.put",
            (Kind::Token, Verb::Get) => "tenant-token.get",
            (Kind::Token, Verb::Delete) => "tenant-token.delete",
            (Kind::Token, Verb::List) => "tenant-token.list",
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
}

pub struct Service {
    policy: Policy,
    gate: Gate,
    store: Store,
    /// The tenant's own records, which an operator changes here too.
    /// A change to them forgets the answers as one to a tree does.
    tenants: tenant::store::Store,
    clock: Clock,
    /// The answer each key last got: its tree, or None when unbound.
    answers: Cache<Option<Tree>>,
    /// Counts the changes operators made. An answer looked up before a
    /// change is not remembered after it.
    changes: Mutex<u64>,
}

impl Service {
    /// The keys the service checks tokens with, for whoever keeps
    /// them at what the issuer publishes.
    pub fn key_ring(&self) -> KeyRing {
        self.gate.verifier().key_ring()
    }

    pub fn new(policy: Policy, keys: Keys, clickhouse: ClickHouse, clock: Clock) -> Service {
        Service {
            gate: Gate::new(&policy.tokens, keys, &clickhouse),
            answers: Cache::new(
                Some(Duration::from_secs(policy.assignment_ttl_s)),
                ANSWERS_MAX,
            ),
            store: Store::new(clickhouse.clone(), policy.limits.list_entries),
            tenants: tenant::store::Store::new(clickhouse, policy.limits.list_entries),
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

    /// Turns a change a store did not make into its reply.
    fn refused(&self, caller: &Caller, action: &str, subject: &str, refused: Refused) -> Reply {
        let (tenant, operator) = (caller.tenant.as_str(), caller.operator.as_str());
        let why = match refused {
            Refused::Tree(store::Failure::Missing)
            | Refused::Tenant(tenant::store::Failure::Missing) => return not_found(),
            Refused::Tree(store::Failure::NotEnrolled) => {
                // Whether the key enrolled, and where, is not the
                // caller's to know: it is told what an unknown name is.
                info!(
                    tenant,
                    operator, action, subject, "refused: the key did not enroll into the tenant"
                );
                return not_found();
            }
            Refused::Tenant(tenant::store::Failure::Taken) => {
                warn!(
                    tenant,
                    operator, action, subject, "refused: the tenant was made for another account"
                );
                return Reply::plain(409, "in use");
            }
            Refused::Tree(store::Failure::Unavailable(e))
            | Refused::Tenant(tenant::store::Failure::Unavailable(e)) => {
                warn!(tenant, operator, action, subject, error = %e, "ClickHouse failed");
                return unavailable();
            }
            Refused::Tree(store::Failure::InUse) => "in use",
            // A put of the tree service replaces a tree.
            Refused::Tree(store::Failure::Elsewhere) => "at another place",
            Refused::Tenant(tenant::store::Failure::TooMany) => "too many tokens",
            Refused::Tenant(tenant::store::Failure::TooManyMachines) => "too many machines",
            Refused::Tenant(tenant::store::Failure::TooManyAwsAccounts) => "too many aws accounts",
            Refused::Tenant(tenant::store::Failure::InPolicy) => "in the policy",
            Refused::Tenant(tenant::store::Failure::Full) => "too many tenants",
        };
        info!(tenant, operator, action, subject, "refused: {why}");
        Reply::plain(409, why)
    }

    /// Notes a change that was made and forgets the answers it may
    /// have changed. A put that changed nothing is not one.
    fn done(&self, call: &Call, changed: bool) {
        if changed {
            self.noted(call, call.name);
        }
    }

    /// Notes a change to the record `subject` names.
    fn noted(&self, call: &Call, subject: &str) {
        self.changed();
        info!(
            tenant = call.caller.tenant,
            operator = call.caller.operator,
            action = call.action,
            subject,
            "changed"
        );
    }

    async fn trees(&self, call: &Call<'_>, body: &[u8]) -> Result<Reply, store::Failure> {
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

    async fn builds(&self, call: &Call<'_>, body: &[u8]) -> Result<Reply, store::Failure> {
        let (caller, name) = (call.caller, call.name);
        let one = |build: &Build| Reply::document(200, &build.doc(Some(BUILD_SCHEMA)));
        Ok(match call.verb {
            Verb::Put => {
                let build = match proto::parse_build(name, body) {
                    Ok(build) => build,
                    Err(why) => return Ok(malformed_call(caller, call.action, name, &why)),
                };
                let changed = self.store.put_build(caller, &build).await?;
                self.done(call, changed);
                one(&build)
            }
            Verb::Get => match self.store.build(&caller.tenant, name).await? {
                Some(build) => one(&build),
                None => not_found(),
            },
            Verb::Delete => {
                let build = self.store.delete_build(caller, name).await?;
                self.done(call, true);
                one(&build)
            }
            Verb::List => {
                let page = self.store.builds(&caller.tenant, name, call.limit).await?;
                let next = page.items.last().filter(|_| page.more);
                Reply::document(
                    200,
                    &BuildsDoc {
                        schema: BUILDS_SCHEMA,
                        builds: page.items.iter().map(|build| build.doc(None)).collect(),
                        next: next.map(|build| build.version_id.as_str()),
                    },
                )
            }
        })
    }

    async fn aws_accounts(
        &self,
        call: &Call<'_>,
        body: &[u8],
    ) -> Result<Reply, tenant::store::Failure> {
        let (caller, name) = (call.caller, call.name);
        let external_id = external_id(&caller.tenant);
        let trust = AwsTrust {
            external_id: &external_id,
            principal: self.policy.aws_principal.as_deref(),
        };
        let one = |record: &AwsAccount| Reply::document(200, &record.doc(Some(trust)));
        Ok(match call.verb {
            Verb::Put => {
                let record = match proto::parse_aws_account(name, body) {
                    Ok(record) => record,
                    Err(why) => return Ok(malformed_call(caller, call.action, name, &why)),
                };
                let max = self.policy.limits.tenant_aws_accounts;
                let changed = self.tenants.put_aws_account(caller, &record, max).await?;
                self.done(call, changed);
                one(&record)
            }
            Verb::Get => match self.tenants.aws_account(&caller.tenant, name).await? {
                Some(record) => one(&record),
                None => not_found(),
            },
            Verb::Delete => {
                let record = self.tenants.delete_aws_account(caller, name).await?;
                self.done(call, true);
                one(&record)
            }
            Verb::List => {
                let page = self
                    .tenants
                    .aws_accounts(&caller.tenant, name, call.limit)
                    .await?;
                let next = page.more.then(|| page.items.last()).flatten();
                Reply::document(
                    200,
                    &AwsAccountsDoc {
                        schema: AWS_ACCOUNTS_SCHEMA,
                        accounts: page.items.iter().map(|record| record.doc(None)).collect(),
                        next: next.map(|record| record.account.as_str()),
                    },
                )
            }
        })
    }

    async fn machines(
        &self,
        call: &Call<'_>,
        body: &[u8],
    ) -> Result<Reply, tenant::store::Failure> {
        let (caller, name) = (call.caller, call.name);
        let one = |machine: &Machine| Reply::document(200, &machine.doc(Some(MACHINE_SCHEMA)));
        Ok(match call.verb {
            Verb::Put => {
                let machine = match proto::parse_machine(name, body) {
                    Ok(machine) => machine,
                    Err(why) => return Ok(malformed_call(caller, call.action, name, &why)),
                };
                let max = self.policy.limits.tenant_machines;
                let changed = self.tenants.put_machine(caller, &machine, max).await?;
                self.done(call, changed);
                one(&machine)
            }
            Verb::Get => match self.tenants.machine(&caller.tenant, name).await? {
                Some(machine) => one(&machine),
                None => not_found(),
            },
            Verb::Delete => {
                let machine = self.tenants.delete_machine(caller, name).await?;
                self.done(call, true);
                one(&machine)
            }
            Verb::List => {
                let page = self
                    .tenants
                    .machines(&caller.tenant, name, call.limit)
                    .await?;
                let next = page.more.then(|| page.items.last()).flatten();
                Reply::document(
                    200,
                    &MachinesDoc {
                        schema: MACHINES_SCHEMA,
                        machines: page.items.iter().map(|machine| machine.doc(None)).collect(),
                        next: next.map(|machine| machine.ek_name.as_str()),
                    },
                )
            }
        })
    }

    async fn groups(&self, call: &Call<'_>, body: &[u8]) -> Result<Reply, store::Failure> {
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

    async fn nodes(&self, call: &Call<'_>, body: &[u8]) -> Result<Reply, store::Failure> {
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
            Verb::Get => match self.store.node_state(&caller.tenant, name).await? {
                Some(state) => Reply::document(200, &state.doc(NODE_SCHEMA)),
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

    /// The tenant's tokens. One is made by the service, under no name
    /// of the caller's, and the reply to that call is the one place the
    /// token is ever written: the log line, the change log and every
    /// later reply name it by its digest. Making or retiring one
    /// forgets the answers, which are kept per token.
    async fn tokens(&self, call: &Call<'_>) -> Result<Reply, tenant::store::Failure> {
        let (caller, name) = (call.caller, call.name);
        let one =
            |token: &TenantToken| Reply::document(200, &token.doc(Some(TENANT_TOKEN_SCHEMA), None));
        Ok(match call.verb {
            Verb::Put => {
                let minted = self.tenants.mint_token(caller).await?;
                self.noted(call, &minted.entry.token_sha256);
                let token = Some(minted.token.as_str());
                Reply::document(201, &minted.entry.doc(Some(TENANT_TOKEN_SCHEMA), token))
            }
            Verb::Get => match self.tenants.token(&caller.tenant, name).await? {
                Some(token) => one(&token),
                None => not_found(),
            },
            Verb::Delete => {
                let token = self.tenants.retire_token(caller, name).await?;
                self.done(call, true);
                one(&token)
            }
            Verb::List => {
                let page = self
                    .tenants
                    .tokens(&caller.tenant, name, call.limit)
                    .await?;
                let next = page.items.last().filter(|_| page.more);
                Reply::document(
                    200,
                    &TenantTokensDoc {
                        schema: TENANT_TOKENS_SCHEMA,
                        tokens: page
                            .items
                            .iter()
                            .map(|token| token.doc(None, None))
                            .collect(),
                        next: next.map(|token| token.token_sha256.as_str()),
                    },
                )
            }
        })
    }

    /// POST /v1/login: the tenants the account of a token acts in. The
    /// token names an account and need name no tenant. Where the
    /// policy lets the service make tenants, an account that logs in
    /// for the first time gets one, named after the account at the
    /// provider's connector, and is its owner.
    pub async fn login(&self, peer: IpAddr, call: &LoginCall) -> Reply {
        let token = call.token.as_deref().map_err(|why| *why);
        let who = match token.and_then(|token| self.gate.verifier().identify(token, (self.clock)()))
        {
            Ok(who) => who,
            Err(why) => {
                info!(%peer, why = why.as_str(), "operator call refused");
                return Reply::unauthorized();
            }
        };
        let tenant = who
            .federated
            .as_ref()
            .and_then(|account| tenant_of(&account.connector_id, &account.user_id));
        let caller = Caller {
            tenant: tenant.clone().unwrap_or_default(),
            operator: who.operator.clone(),
            expires: who.expires,
        };
        if call.query {
            return malformed_call(&caller, "login", "", "the call takes no query string");
        }
        let provision = &self.policy.provision;
        let signup = match (&who.federated, &tenant) {
            (Some(account), Some(tenant)) if provision.enabled => Some(tenant::store::Signup {
                account,
                tenant,
                max_tenants: provision.max_tenants,
            }),
            _ => None,
        };
        let (tenants, made) = match self.tenants.login(&who, signup.as_ref()).await {
            Ok(answer) => answer,
            Err(failure) => {
                return self.refused(&caller, "tenant.put", &who.sub, Refused::Tenant(failure));
            }
        };
        if made {
            info!(
                tenant = caller.tenant,
                operator = caller.operator,
                action = "tenant.put",
                subject = who.sub,
                "changed"
            );
        }
        let doc = LoginDoc {
            schema: LOGIN_SCHEMA,
            operator: &who.operator,
            tenants: &tenants,
        };
        Reply::document(if made { 201 } else { 200 }, &doc)
    }

    /// An operator's call: the token first, then the names, then the
    /// store.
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
        let is_name: fn(&str) -> bool = match op.kind {
            Kind::Tree => names::is_tree_id,
            Kind::Group => is_name,
            Kind::Node => tpm::is_name,
            Kind::Build => proto::is_version_id,
            Kind::Token => is_token_sha256,
            Kind::Machine => tpm::is_ek_name,
            Kind::AwsAccount => is_account,
        };
        // A list goes on after the name its query gives. Any other
        // call names one record and has no query, but the one that
        // makes a token, which names none.
        let name = match (op.kind, op.verb) {
            (_, Verb::List) => after_name(op.query.as_deref(), is_name),
            (Kind::Token, Verb::Put) => op.query.is_none().then_some(("", None)),
            _ => Some((op.name.as_str(), None))
                .filter(|(name, _)| op.query.is_none() && is_name(name)),
        };
        let Some((name, limit)) = name else {
            let why = "the name or the query string is not in its form";
            // A name that is no digest may be the token an operator
            // meant to name by it, and no token is logged.
            let subject = match op.kind {
                Kind::Token => "",
                _ => op.name.as_str(),
            };
            return malformed_call(&caller, action, subject, why);
        };
        let call = Call {
            caller: &caller,
            verb: op.verb,
            action,
            name,
            limit,
        };
        let reply = match op.kind {
            Kind::Tree => self.trees(&call, body).await.map_err(Refused::Tree),
            Kind::Group => self.groups(&call, body).await.map_err(Refused::Tree),
            Kind::Node => self.nodes(&call, body).await.map_err(Refused::Tree),
            Kind::Build => self.builds(&call, body).await.map_err(Refused::Tree),
            Kind::Token => self.tokens(&call).await.map_err(Refused::Tenant),
            Kind::Machine => self.machines(&call, body).await.map_err(Refused::Tenant),
            Kind::AwsAccount => self
                .aws_accounts(&call, body)
                .await
                .map_err(Refused::Tenant),
        };
        reply.unwrap_or_else(|failure| self.refused(&caller, action, name, failure))
    }
}

/// A change a store did not make, by the store: the tree records' or
/// the tenant's.
enum Refused {
    Tree(store::Failure),
    Tenant(tenant::store::Failure),
}

/// `POST /v1/login` as its head gives it.
pub struct LoginCall {
    query: bool,
    token: Result<String, Refusal>,
}

/// What an operator calls at the tree service.
pub enum TreeCall {
    Login(LoginCall),
    Other(OperatorCall<Operation>),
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
        "builds" => Kind::Build,
        "tenant-tokens" => Kind::Token,
        "machines" => Kind::Machine,
        "aws-accounts" => Kind::AwsAccount,
        _ => return Route::Unknown,
    };
    let (verb, cap) = match (name, &head.method) {
        (Some(name), _) if name.is_empty() || name.contains('/') => return Route::Unknown,
        (None, &Method::GET) => (Verb::List, 0),
        // The service makes a token: the caller sends no name and no
        // body, and never puts a digest of its own.
        (None, &Method::POST) if kind == Kind::Token => (Verb::Put, 0),
        (Some(_), &Method::PUT) if kind == Kind::Token => return Route::WrongMethod,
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
    type Call = TreeCall;

    fn budget(&self) -> (u32, u32) {
        let limits = &self.0.policy.limits;
        (limits.per_ip_burst, limits.per_ip_per_minute)
    }

    fn route(&self, head: &Parts) -> Route<Self::Call> {
        if head.uri.path() == "/v1/login" {
            if head.method != Method::POST {
                return Route::WrongMethod;
            }
            let call = LoginCall {
                query: head.uri.query().is_some(),
                token: jwt::bearer(&head.headers).map(str::to_string),
            };
            return Route::Call(TreeCall::Login(call), 0);
        }
        match operator::route(head, operation) {
            Route::Call(call, cap) => Route::Call(TreeCall::Other(call), cap),
            Route::WrongMethod => Route::WrongMethod,
            Route::Unknown => Route::Unknown,
        }
    }

    async fn call(&self, peer: IpAddr, call: Self::Call, body: Bytes) -> Reply {
        match call {
            TreeCall::Login(call) => self.0.login(peer, &call).await,
            TreeCall::Other(OperatorCall::Session(call)) => {
                operator::session(&self.0.gate, (self.0.clock)(), peer, &call).await
            }
            TreeCall::Other(OperatorCall::Record(credentials, op)) => {
                self.0.operate(peer, &credentials, op, &body).await
            }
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
        match operator::route(&head(method, uri), operation) {
            Route::Call(OperatorCall::Record(credentials, op), cap) => {
                assert_eq!(credentials.token.as_deref(), Ok("a.b.c"));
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
        let digest = "4e".repeat(32);
        assert_eq!(
            routed("POST", "/v1/tenant-tokens"),
            Some((Kind::Token, Verb::Put, String::new(), None, 0))
        );
        assert_eq!(
            routed("GET", "/v1/tenant-tokens?limit=5"),
            Some((
                Kind::Token,
                Verb::List,
                String::new(),
                Some("limit=5".into()),
                0
            ))
        );
        assert_eq!(
            routed("GET", &format!("/v1/tenant-tokens/{digest}")),
            Some((Kind::Token, Verb::Get, digest.clone(), None, 0))
        );
        assert_eq!(
            routed("DELETE", &format!("/v1/tenant-tokens/{digest}")),
            Some((Kind::Token, Verb::Delete, digest, None, 0))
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
            ("POST", "/v1/tenant-token"),
            ("POST", "/v1/tenant-tokens/"),
            ("GET", "/v1/tenant-tokens/a/b"),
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
            // A token is made by a POST of the collection and no other
            // collection takes one; no digest is put.
            ("POST", "/v1/groups"),
            ("POST", "/v1/nodes"),
            ("PUT", "/v1/tenant-tokens"),
            ("DELETE", "/v1/tenant-tokens"),
            ("PUT", "/v1/tenant-tokens/4e4e"),
            ("POST", "/v1/tenant-tokens/4e4e"),
        ] {
            assert!(
                matches!(operation(&head(method, uri)), Route::WrongMethod),
                "{method} {uri}"
            );
        }
    }

    #[test]
    fn a_token_is_named_by_its_digest() {
        assert!(is_token_sha256(&"4e".repeat(32)));
        for bad in [
            "",
            &"4e".repeat(31),
            &"4e".repeat(33),
            &"4E".repeat(32),
            &format!("{}g", "4".repeat(63)),
            // A token is never a name: 43 characters of base64url.
            "YWNtZS10ZW5hbnQtdG9rZW4tMDEyMzQ1Njc4OWFiY2RlZg",
        ] {
            assert!(!is_token_sha256(bad), "{bad}");
        }
        assert_eq!(Kind::Token.action(Verb::Put), "tenant-token.put");
        assert_eq!(Kind::Token.action(Verb::Delete), "tenant-token.delete");
    }

    #[test]
    fn a_call_without_a_token_is_still_routed() {
        let request = Request::builder()
            .uri("/v1/trees")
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
    fn where_a_list_goes_on() {
        let asked = |query| after_name(Some(query), is_name);
        assert_eq!(after_name(None, is_name), Some(("", None)));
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
            assert_eq!(after_name(Some(bad), is_name), None, "{bad}");
        }
    }
}
