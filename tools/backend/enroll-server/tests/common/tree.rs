// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The tree service in-process behind its two listeners, a fake of
//! ClickHouse that keeps the service's tables in memory, and a stand-in
//! for the token issuer.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use enroll_server::clickhouse::ClickHouse;
use enroll_server::operator;
use enroll_server::operator::issuer::{self, SigningKey};
use enroll_server::operator::jwt::Keys;
use enroll_server::server;
use enroll_server::tenant;
use enroll_server::tree::policy::Policy;
use enroll_server::tree::service::{NodeApi, OperatorApi, Service};
use enroll_server::tree::store;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::watch;

use super::{Answers, Client, Query, Replied, capture_log, serve_clickhouse};

pub use super::ISSUER;
pub const AUDIENCE: &str = "shirudo-tree";
pub use super::START;

/// A row of one of the three tables, without its name: the values, in
/// the order of the table's columns, and who put it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub values: Vec<String>,
    pub removed: bool,
    pub by: String,
}

/// ClickHouse's HTTP interface from memory: the newest row of every
/// name, as FINAL reads the tables, and the change log. It takes the
/// service's statements and no other text.
#[derive(Default)]
pub struct FakeStore {
    /// By tenant and tree_id: endpoint, reference.
    pub trees: Mutex<BTreeMap<(String, String), Row>>,
    /// By tenant and name: tree_id.
    pub groups: Mutex<BTreeMap<(String, String), Row>>,
    /// shirudo.expected_builds, by tenant and version_id: note.
    pub builds: Mutex<BTreeMap<(String, String), Row>>,
    /// By ak_name: tenant, deploy_group.
    pub nodes: Mutex<BTreeMap<String, Row>>,
    /// shirudo.tenant_machines, by ek_name and tenant: tenant, node_id.
    pub machines: Mutex<BTreeMap<(String, String), Row>>,
    /// shirudo.tenant_aws_accounts, by account and tenant: tenant,
    /// role, and regions, image_ids and require_tags as the parameters
    /// they came in.
    pub aws_accounts: Mutex<BTreeMap<(String, String), Row>>,
    /// shirudo.enrollments, by ak_name: the tenant the key enrolled
    /// into.
    pub enrolled: Mutex<BTreeMap<String, String>>,
    /// shirudo.tenant_tokens, by digest: tenant, source.
    pub tokens: Mutex<BTreeMap<String, Row>>,
    /// shirudo.users, by sub: the row.
    pub users: Mutex<BTreeMap<String, Value>>,
    /// shirudo.tenants, by tenant: created_by.
    pub tenants: Mutex<BTreeMap<String, String>>,
    /// shirudo.tenant_members, by sub and tenant: role.
    pub members: Mutex<BTreeMap<(String, String), String>>,
    /// The rows of shirudo.tree_changes, in order.
    pub changes: Mutex<Vec<Value>>,
    pub queries: Mutex<Vec<Query>>,
    /// Answer every query with an error.
    pub down: AtomicBool,
    /// Answer this statement with an error.
    pub fail: Mutex<Option<&'static str>>,
}

/// A row as ClickHouse writes one in JSONEachRow, where a slash has a
/// backslash before it.
pub fn line(row: Value) -> String {
    format!("{}\n", row.to_string().replace('/', "\\/"))
}

fn live(row: &&Row) -> bool {
    !row.removed
}

impl FakeStore {
    /// How many statements of this text arrived.
    pub fn count(&self, statement: &str) -> usize {
        let queries = self.queries.lock().unwrap();
        queries.iter().filter(|q| q.query == statement).count()
    }

    /// The lookups made for nodes' queries.
    pub fn lookups(&self) -> usize {
        self.count(store::ASSIGNMENT)
    }

    /// The change log as (tenant, operator, action, subject, value).
    pub fn log(&self) -> Vec<(String, String, String, String, String)> {
        let field = |row: &Value, name: &str| row[name].as_str().unwrap().to_string();
        self.changes
            .lock()
            .unwrap()
            .iter()
            .map(|row| {
                (
                    field(row, "tenant"),
                    field(row, "operator"),
                    field(row, "action"),
                    field(row, "subject"),
                    field(row, "value"),
                )
            })
            .collect()
    }

    fn put(table: &Mutex<BTreeMap<(String, String), Row>>, q: &Query, values: &[&str]) {
        let key = (q.params["tenant"].clone(), q.params["name"].clone());
        let row = Row {
            values: values.iter().map(|name| q.params[*name].clone()).collect(),
            removed: q.params["removed"] == "1",
            by: q.params["by"].clone(),
        };
        table.lock().unwrap().insert(key, row);
    }

    /// The rows of a tenant after a name, as a list statement asks.
    fn list(
        table: &Mutex<BTreeMap<(String, String), Row>>,
        q: &Query,
        row: impl Fn(&str, &Row) -> Value,
    ) -> String {
        let limit: usize = q.params["limit"].parse().unwrap();
        let table = table.lock().unwrap();
        table
            .iter()
            .filter(|((tenant, name), found)| {
                *tenant == q.params["tenant"] && *name > q.params["after"] && !found.removed
            })
            .take(limit)
            .map(|((_, name), found)| line(row(name, found)))
            .collect()
    }

    fn tree(name: &str, row: &Row) -> Value {
        json!({"tree_id": name, "endpoint": row.values[0], "reference": row.values[1]})
    }

    fn group(name: &str, row: &Row) -> Value {
        json!({"name": name, "tree_id": row.values[0]})
    }

    fn build(version_id: &str, row: &Row) -> Value {
        json!({"version_id": version_id, "note": row.values[0]})
    }

    fn token(digest: &str, row: &Row) -> Value {
        json!({"token_sha256": digest, "source": row.values[1], "put_by": row.by})
    }

    /// Puts the row of a token into shirudo.tenant_tokens.
    pub fn put_token(&self, digest: &str, tenant: &str, source: &str, by: &str, removed: bool) {
        let row = Row {
            values: vec![tenant.into(), source.into()],
            removed,
            by: by.into(),
        };
        self.tokens.lock().unwrap().insert(digest.into(), row);
    }

    /// The tenant's tokens that are not removed, as a list reads them.
    fn tokens_of<'a>(
        tokens: &'a BTreeMap<String, Row>,
        tenant: &'a str,
    ) -> impl Iterator<Item = (&'a String, &'a Row)> {
        tokens
            .iter()
            .filter(move |(_, row)| row.values[0] == tenant && !row.removed)
    }

    fn machine(ek_name: &str, row: &Row) -> Value {
        json!({"ek_name": ek_name, "tenant": row.values[0], "node_id": row.values[1]})
    }

    /// What the statements about shirudo.tenant_machines read.
    fn select_machines(&self, q: &Query) -> Option<String> {
        let machines = self.machines.lock().unwrap();
        let of_tenant = |row: &&Row| row.values[0] == q.params["tenant"] && live(row);
        Some(match q.query.as_str() {
            tenant::store::GET_MACHINE => machines
                .get(&(q.params["name"].clone(), q.params["tenant"].clone()))
                .filter(live)
                .map(|row| line(Self::machine(&q.params["name"], row)))
                .unwrap_or_default(),
            tenant::store::COUNT_MACHINES => {
                line(json!({ "machines": machines.values().filter(of_tenant).count() }))
            }
            tenant::store::LIST_MACHINES => {
                let limit: usize = q.params["limit"].parse().unwrap();
                machines
                    .iter()
                    .filter(|((ek_name, _), row)| *ek_name > q.params["after"] && of_tenant(row))
                    .take(limit)
                    .map(|((ek_name, _), row)| line(Self::machine(ek_name, row)))
                    .collect()
            }
            _ => return None,
        })
    }

    /// The strings of an Array or a Map parameter, in their order.
    fn quoted(param: &str) -> Vec<String> {
        let mut chars = param.chars();
        let mut items = Vec::new();
        while chars.any(|c| c == '\'') {
            let mut item = String::new();
            loop {
                match chars.next().unwrap() {
                    '\\' => item.push(chars.next().unwrap()),
                    '\'' => break,
                    c => item.push(c),
                }
            }
            items.push(item);
        }
        items
    }

    fn aws_account(account: &str, row: &Row) -> Value {
        let tags: serde_json::Map<String, Value> = Self::quoted(&row.values[4])
            .chunks(2)
            .map(|pair| (pair[0].clone(), json!(pair[1])))
            .collect();
        json!({"account": account, "tenant": row.values[0], "role": row.values[1],
               "regions": Self::quoted(&row.values[2]),
               "image_ids": Self::quoted(&row.values[3]), "require_tags": tags})
    }

    /// What the statements about shirudo.tenant_aws_accounts read.
    fn select_aws_accounts(&self, q: &Query) -> Option<String> {
        let accounts = self.aws_accounts.lock().unwrap();
        let of_tenant = |row: &&Row| row.values[0] == q.params["tenant"] && live(row);
        Some(match q.query.as_str() {
            tenant::store::GET_AWS_ACCOUNT => accounts
                .get(&(q.params["name"].clone(), q.params["tenant"].clone()))
                .filter(live)
                .map(|row| line(Self::aws_account(&q.params["name"], row)))
                .unwrap_or_default(),
            tenant::store::COUNT_AWS_ACCOUNTS => {
                line(json!({ "accounts": accounts.values().filter(of_tenant).count() }))
            }
            tenant::store::LIST_AWS_ACCOUNTS => {
                let limit: usize = q.params["limit"].parse().unwrap();
                accounts
                    .iter()
                    .filter(|((account, _), row)| *account > q.params["after"] && of_tenant(row))
                    .take(limit)
                    .map(|((account, _), row)| line(Self::aws_account(account, row)))
                    .collect()
            }
            _ => return None,
        })
    }

    fn node(ak_name: &str, row: &Row) -> Value {
        json!({"ak_name": ak_name, "tenant": row.values[0], "deploy_group": row.values[1]})
    }

    fn select(&self, q: &Query) -> Option<String> {
        if let Some(text) = self.select_machines(q) {
            return Some(text);
        }
        if let Some(text) = self.select_aws_accounts(q) {
            return Some(text);
        }
        let (trees, groups, nodes, enrolled, tokens) = (
            self.trees.lock().unwrap(),
            self.groups.lock().unwrap(),
            self.nodes.lock().unwrap(),
            self.enrolled.lock().unwrap(),
            self.tokens.lock().unwrap(),
        );
        let named = || (q.params["tenant"].clone(), q.params["name"].clone());
        let text = match q.query.as_str() {
            store::ASSIGNMENT => nodes
                .get(&q.params["name"])
                .filter(live)
                .and_then(|node| {
                    let tenant = &node.values[0];
                    let token = tokens.get(&q.params["token"]).filter(live);
                    if enrolled.get(&q.params["name"]) != Some(tenant)
                        || token.map(|row| &row.values[0]) != Some(tenant)
                    {
                        return None;
                    }
                    let group = groups
                        .get(&(tenant.clone(), node.values[1].clone()))
                        .filter(live)?;
                    let tree_id = &group.values[0];
                    let tree = trees.get(&(tenant.clone(), tree_id.clone())).filter(live)?;
                    Some(line(Self::tree(tree_id, tree)))
                })
                .unwrap_or_default(),
            store::GET_TREE => trees
                .get(&named())
                .filter(live)
                .map(|row| line(Self::tree(&q.params["name"], row)))
                .unwrap_or_default(),
            store::GET_GROUP => groups
                .get(&named())
                .filter(live)
                .map(|row| line(Self::group(&q.params["name"], row)))
                .unwrap_or_default(),
            store::ENROLLED_IN => enrolled
                .get(&q.params["name"])
                .map(|tenant| {
                    line(json!({
                        "tenant": tenant,
                        "node_id": format!("node-{}", &q.params["name"][64..]),
                        "source": "inventory:test",
                    }))
                })
                .unwrap_or_default(),
            store::GET_NODE => nodes
                .get(&q.params["name"])
                .filter(live)
                .map(|row| line(Self::node(&q.params["name"], row)))
                .unwrap_or_default(),
            store::TREE_USED => groups
                .iter()
                .find(|((tenant, _), row)| {
                    *tenant == q.params["tenant"] && row.values[0] == q.params["name"] && live(row)
                })
                .map(|((_, name), _)| line(json!({ "name": name })))
                .unwrap_or_default(),
            store::GROUP_USED => nodes
                .iter()
                .find(|(_, row)| {
                    row.values[0] == q.params["tenant"]
                        && row.values[1] == q.params["name"]
                        && live(row)
                })
                .map(|(ak_name, _)| line(json!({ "ak_name": ak_name })))
                .unwrap_or_default(),
            tenant::store::GET_TOKEN => Self::tokens_of(&tokens, &q.params["tenant"])
                .find(|(digest, _)| **digest == q.params["name"])
                .map(|(digest, row)| line(Self::token(digest, row)))
                .unwrap_or_default(),
            tenant::store::LIST_TOKENS => {
                let limit: usize = q.params["limit"].parse().unwrap();
                Self::tokens_of(&tokens, &q.params["tenant"])
                    .filter(|(digest, _)| **digest > q.params["after"])
                    .take(limit)
                    .map(|(digest, row)| line(Self::token(digest, row)))
                    .collect()
            }
            tenant::store::COUNT_TOKENS => {
                let count = Self::tokens_of(&tokens, &q.params["tenant"])
                    .filter(|(_, row)| row.values[1] == q.params["source"])
                    .count();
                line(json!({ "tokens": count }))
            }
            store::LIST_NODES => {
                let limit: usize = q.params["limit"].parse().unwrap();
                nodes
                    .iter()
                    .filter(|(ak_name, row)| {
                        row.values[0] == q.params["tenant"]
                            && **ak_name > q.params["after"]
                            && live(row)
                    })
                    .take(limit)
                    .map(|(ak_name, row)| line(Self::node(ak_name, row)))
                    .collect()
            }
            _ => return None,
        };
        Some(text)
    }
}

impl Answers for FakeStore {
    fn answer(&self, q: Query) -> (u16, String) {
        if self.down.load(Ordering::SeqCst) {
            return (503, "Code: 210. DB::NetException: down".into());
        }
        self.queries.lock().unwrap().push(q.clone());
        if *self.fail.lock().unwrap() == Some(q.query.as_str()) {
            return (
                500,
                "Code: 241. DB::Exception: Memory limit exceeded".into(),
            );
        }
        if let Some(text) = self.select(&q) {
            return (200, text);
        }
        match q.query.as_str() {
            store::LIST_TREES => return (200, Self::list(&self.trees, &q, Self::tree)),
            store::LIST_TREES_UNDER => {
                let under = Self::tree;
                let starts = |name: &str, row: &Row| {
                    let found = under(name, row);
                    let endpoint = found["endpoint"].as_str().unwrap_or_default();
                    if endpoint.starts_with(q.params["under"].as_str()) {
                        found
                    } else {
                        Value::Null
                    }
                };
                // The limit counts the rows that match.
                let limit: usize = q.params["limit"].parse().unwrap();
                let trees = self.trees.lock().unwrap();
                let text: String = trees
                    .iter()
                    .filter(|((tenant, name), found)| {
                        *tenant == q.params["tenant"] && *name > q.params["after"] && !found.removed
                    })
                    .map(|((_, name), found)| starts(name, found))
                    .filter(|row| !row.is_null())
                    .take(limit)
                    .map(line)
                    .collect();
                return (200, text);
            }
            store::LIST_GROUPS => return (200, Self::list(&self.groups, &q, Self::group)),
            store::LIST_BUILDS => return (200, Self::list(&self.builds, &q, Self::build)),
            store::GET_BUILD => {
                let builds = self.builds.lock().unwrap();
                let key = (q.params["tenant"].clone(), q.params["name"].clone());
                let text = builds
                    .get(&key)
                    .filter(live)
                    .map(|row| line(Self::build(&q.params["name"], row)))
                    .unwrap_or_default();
                return (200, text);
            }
            store::PUT_BUILD => Self::put(&self.builds, &q, &["note"]),
            store::PUT_TREE => Self::put(&self.trees, &q, &["endpoint", "reference"]),
            store::PUT_GROUP => Self::put(&self.groups, &q, &["tree_id"]),
            store::PUT_NODE => {
                let row = Row {
                    values: vec![q.params["tenant"].clone(), q.params["group"].clone()],
                    removed: q.params["removed"] == "1",
                    by: q.params["by"].clone(),
                };
                self.nodes
                    .lock()
                    .unwrap()
                    .insert(q.params["name"].clone(), row);
            }
            tenant::store::PUT_MACHINE => {
                let row = Row {
                    values: vec![q.params["tenant"].clone(), q.params["node"].clone()],
                    removed: q.params["removed"] == "1",
                    by: q.params["by"].clone(),
                };
                self.machines
                    .lock()
                    .unwrap()
                    .insert((q.params["name"].clone(), q.params["tenant"].clone()), row);
            }
            tenant::store::PUT_AWS_ACCOUNT => {
                let row = Row {
                    values: ["tenant", "role", "regions", "images", "tags"]
                        .iter()
                        .map(|name| q.params[*name].clone())
                        .collect(),
                    removed: q.params["removed"] == "1",
                    by: q.params["by"].clone(),
                };
                self.aws_accounts
                    .lock()
                    .unwrap()
                    .insert((q.params["name"].clone(), q.params["tenant"].clone()), row);
            }
            tenant::store::PUT_TOKEN => self.put_token(
                &q.params["name"],
                &q.params["tenant"],
                &q.params["source"],
                &q.params["by"],
                q.params["removed"] == "1",
            ),
            tenant::store::LOG_CHANGE => {
                let row = serde_json::from_str(q.body.trim()).unwrap();
                self.changes.lock().unwrap().push(row);
            }
            tenant::store::GET_USER => {
                let users = self.users.lock().unwrap();
                let found = users.get(&q.params["name"]);
                return (
                    200,
                    found
                        .map(|_| line(json!({"sub": q.params["name"]})))
                        .unwrap_or_default(),
                );
            }
            tenant::store::GET_TENANT => {
                let tenants = self.tenants.lock().unwrap();
                let found = tenants.get(&q.params["name"]);
                return (
                    200,
                    found
                        .map(|by| line(json!({"created_by": by})))
                        .unwrap_or_default(),
                );
            }
            tenant::store::COUNT_TENANTS => {
                return (
                    200,
                    line(json!({"tenants": self.tenants.lock().unwrap().len()})),
                );
            }
            operator::LIST_MEMBERSHIPS => {
                let limit: usize = q.params["limit"].parse().unwrap();
                let members = self.members.lock().unwrap();
                let text = members
                    .iter()
                    .filter(|((sub, _), _)| *sub == q.params["name"])
                    .take(limit)
                    .map(|((_, tenant), role)| line(json!({"tenant": tenant, "role": role})))
                    .collect();
                return (200, text);
            }
            tenant::store::PUT_USER => {
                let row: Value = serde_json::from_str(q.body.trim()).unwrap();
                let sub = row["sub"].as_str().unwrap().to_string();
                self.users.lock().unwrap().insert(sub, row);
            }
            tenant::store::PUT_TENANT => {
                let row: Value = serde_json::from_str(q.body.trim()).unwrap();
                let field = |name: &str| row[name].as_str().unwrap().to_string();
                self.tenants
                    .lock()
                    .unwrap()
                    .insert(field("tenant"), field("created_by"));
            }
            tenant::store::PUT_MEMBER => {
                let row: Value = serde_json::from_str(q.body.trim()).unwrap();
                let field = |name: &str| row[name].as_str().unwrap().to_string();
                let key = (field("sub"), field("tenant"));
                self.members.lock().unwrap().insert(key, field("role"));
            }
            // A value in the text, or a statement the service lacks.
            _ => return (400, "Code: 62. DB::Exception: Syntax error".into()),
        }
        (200, String::new())
    }
}

pub struct TreeOptions {
    pub burst: u32,
    pub ttl: u64,
    /// The entries an answer to a list holds.
    pub list: usize,
    pub timeouts: server::Timeouts,
    /// The tenants the service makes at most, where it makes any.
    pub provision: Option<u32>,
    /// Take a caller's tenant from shirudo.tenant_members.
    pub members: bool,
    /// The machines a tenant claims at most.
    pub machines: u32,
    /// The AWS accounts a tenant registers at most.
    pub aws_accounts: u32,
    /// The AWS principal the policy names.
    pub aws_principal: Option<&'static str>,
}

impl Default for TreeOptions {
    fn default() -> TreeOptions {
        TreeOptions {
            burst: 1000,
            ttl: 30,
            list: 256,
            timeouts: server::Timeouts::default(),
            provision: None,
            members: false,
            machines: 1024,
            aws_accounts: 8,
            aws_principal: None,
        }
    }
}

pub struct TreeHarness {
    /// A client of the listener nodes reach.
    pub nodes: Client,
    /// A client of the listener operators reach.
    pub operators: Client,
    pub store: Arc<FakeStore>,
    pub service: Arc<Service>,
    /// The service's clock, seconds since the epoch.
    pub clock: Arc<AtomicU64>,
    /// The issuer's keys: `ed` and `ec` in the service's key file.
    pub ed: SigningKey,
    pub ec: SigningKey,
    stop: watch::Sender<bool>,
    served: Vec<tokio::task::JoinHandle<()>>,
}

/// An attestation key's name from a seed.
pub fn ak(seed: u8) -> String {
    enroll_server::tpm::name(&[b't', seed])
}

/// The token of a tenant, which the harness loads into tenant_tokens
/// for acme and umbrella.
pub fn tenant_token(tenant: &str) -> String {
    format!("token-of-{tenant}-0123456789abcdef")
}

pub fn query_body(ak_name: &str, token: &str) -> String {
    json!({"schema": "shirudo.tree.query/1", "ak_name": ak_name, "tenant_token": token}).to_string()
}

pub fn tree_body(endpoint: &str, reference: &str) -> String {
    json!({"schema": "shirudo.tree.record/1", "endpoint": endpoint, "reference": reference})
        .to_string()
}

pub fn group_body(tree_id: &str) -> String {
    json!({"schema": "shirudo.tree.group/1", "tree_id": tree_id}).to_string()
}

pub fn machine_body(node_id: &str) -> String {
    json!({"schema": "shirudo.tree.machine/1", "node_id": node_id}).to_string()
}

/// The body that registers an AWS account, with what `more` adds to
/// or puts in place of the role and the one region.
pub fn aws_account_body(more: Value) -> String {
    let mut body = json!({"schema": "shirudo.tree.aws-account/1", "role": "shirudo-enroll",
                          "regions": ["us-east-1"]});
    for (key, value) in more.as_object().unwrap() {
        body[key] = value.clone();
    }
    body.to_string()
}

pub fn node_body(group: &str) -> String {
    json!({"schema": "shirudo.tree.node/1", "group": group}).to_string()
}

impl TreeHarness {
    pub async fn start() -> TreeHarness {
        TreeHarness::start_with(TreeOptions::default()).await
    }

    pub async fn start_with(options: TreeOptions) -> TreeHarness {
        capture_log();
        let ed = SigningKey::generate_ed25519().unwrap();
        let ec = SigningKey::generate_p256().unwrap();
        let keys = Keys::parse(issuer::jwks(&[("ed", &ed), ("ec", &ec)]).as_bytes()).unwrap();
        let mut policy = json!({
            "provision": {"enabled": options.provision.is_some(),
                          "max_tenants": options.provision.unwrap_or(1)},
            "limits": {"per_ip_burst": options.burst, "per_ip_per_minute": 1,
                       "list_entries": options.list,
                       "tenant_machines": options.machines,
                       "tenant_aws_accounts": options.aws_accounts},
            "assignment_ttl_s": options.ttl,
            "tokens": {"issuer": ISSUER, "audience": AUDIENCE, "keys_file": "/unused",
                       "max_lifetime_s": 3600, "leeway_s": 60,
                       "tenant_from": if options.members { "members" } else { "claim" }},
        });
        if let Some(principal) = options.aws_principal {
            policy["aws_principal"] = json!(principal);
        }
        let policy = Policy::parse(policy.to_string().as_bytes()).unwrap();

        let store = Arc::new(FakeStore::default());
        for tenant in ["acme", "umbrella"] {
            let digest = enroll_server::tenant::token::token_sha256(&tenant_token(tenant));
            store.put_token(&digest, tenant, "policy", "", false);
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        tokio::spawn(serve_clickhouse(store.clone(), listener));
        let clickhouse = ClickHouse::new(
            &url,
            Some("tree".into()),
            Some("s3cret-key".to_string().into()),
            None,
        )
        .unwrap();

        let clock = Arc::new(AtomicU64::new(START));
        let now = clock.clone();
        let service = Arc::new(Service::new(
            policy,
            keys,
            clickhouse,
            Arc::new(move || now.load(Ordering::SeqCst)),
        ));

        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["tree.test".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let tls =
            server::tls_config(cert.pem().as_bytes(), key.serialize_pem().as_bytes()).unwrap();
        let (stop, _) = watch::channel(false);
        let stopped = |mut stopping: watch::Receiver<bool>| async move {
            let _ = stopping.changed().await;
        };
        let node_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let operator_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = |listener: &TcpListener| Client {
            addr: listener.local_addr().unwrap(),
            name: "tree.test",
            cert: cert.der().clone(),
        };
        let (nodes, operators) = (client(&node_listener), client(&operator_listener));
        let served = vec![
            tokio::spawn(server::serve(
                node_listener,
                tls.clone(),
                Arc::new(NodeApi(service.clone())),
                options.timeouts,
                stopped(stop.subscribe()),
            )),
            tokio::spawn(server::serve(
                operator_listener,
                tls,
                Arc::new(OperatorApi(service.clone())),
                options.timeouts,
                stopped(stop.subscribe()),
            )),
        ];
        TreeHarness {
            nodes,
            operators,
            store,
            service,
            clock,
            ed,
            ec,
            stop,
            served,
        }
    }

    /// Stops both listeners as SIGTERM would and waits for them.
    pub async fn stop(&mut self) {
        let _ = self.stop.send(true);
        for served in self.served.drain(..) {
            served.await.unwrap();
        }
    }

    /// The claims the issuer gives an operator of a tenant at the
    /// service's time, for ten minutes.
    pub fn claims(&self, tenant: &str, operator: &str) -> Value {
        let now = self.clock.load(Ordering::SeqCst);
        issuer::claims(ISSUER, AUDIENCE, tenant, operator, now, 600)
    }

    /// A token the service accepts.
    pub fn token(&self, tenant: &str, operator: &str) -> String {
        self.ed.token("ed", &self.claims(tenant, operator))
    }

    /// A token as an identity provider signs one for an account at a
    /// connector: no tenant, and the provider's own identifier in sub.
    pub fn provider_token(&self, user_id: &str, email: &str) -> String {
        let mut claims = self.claims("unused", email);
        claims.as_object_mut().unwrap().remove("tenant");
        claims["sub"] = json!(format!("sub-of-{user_id}"));
        claims["email"] = json!(email);
        claims["federated_claims"] = json!({"connector_id": "github", "user_id": user_id});
        self.ed.token("ed", &claims)
    }

    /// The token a node holds: that of the tenant its key enrolled
    /// into, acme's for a key that did not enroll.
    pub fn token_of(&self, ak_name: &str) -> String {
        let enrolled = self.store.enrolled.lock().unwrap();
        tenant_token(enrolled.get(ak_name).map_or("acme", String::as_str))
    }

    /// A node's query with the token it holds. Returns the status and
    /// the reply's bytes.
    pub async fn query(&self, ak_name: &str) -> (u16, Vec<u8>) {
        self.query_with(ak_name, &self.token_of(ak_name)).await
    }

    /// A node's query with a token of the caller's choosing.
    pub async fn query_with(&self, ak_name: &str, token: &str) -> (u16, Vec<u8>) {
        self.nodes
            .send("POST", "/v1/tree", query_body(ak_name, token))
            .await
    }

    /// The tree a node is told to follow, which it must be told.
    pub async fn assigned(&self, ak_name: &str) -> Option<(String, String, String)> {
        let (status, body) = self.query(ak_name).await;
        assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
        assert!(body.len() <= 4096);
        let reply: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(reply["schema"], "shirudo.tree.assignment/1");
        let field = |name: &str| reply[name].as_str().unwrap().to_string();
        match reply["status"].as_str().unwrap() {
            "assigned" => {
                assert_eq!(reply.as_object().unwrap().len(), 5);
                Some((field("tree_id"), field("endpoint"), field("reference")))
            }
            "unassigned" => {
                assert_eq!(reply.as_object().unwrap().len(), 2);
                None
            }
            other => panic!("status {other}"),
        }
    }

    /// An operator's call under a token, or under none.
    pub async fn call(
        &self,
        token: Option<&str>,
        method: &str,
        path: &str,
        body: impl Into<Vec<u8>>,
    ) -> Replied {
        self.operators.call(token, method, path, body).await
    }

    /// An operator's call under a token, naming the tenant it acts in
    /// where `tenant` is given. Returns the status and the reply as
    /// JSON, or as a string when it is text.
    pub async fn call_in(
        &self,
        token: &str,
        tenant: Option<&str>,
        method: &str,
        path: &str,
        body: impl Into<Vec<u8>>,
    ) -> (u16, Value) {
        let bearer = format!("Bearer {token}");
        let mut headers = vec![("Authorization", bearer.as_str())];
        if let Some(tenant) = tenant {
            headers.push(("Shirudo-Tenant", tenant));
        }
        self.operators
            .request(method, path, &headers, body)
            .await
            .json_or_text()
    }

    /// An operator's call under a good token of a tenant. Returns the
    /// status and the reply as JSON, or as a string when it is text.
    pub async fn as_tenant(
        &self,
        tenant: &str,
        method: &str,
        path: &str,
        body: impl Into<Vec<u8>>,
    ) -> (u16, Value) {
        let token = self.token(tenant, &format!("{tenant}-operator"));
        self.call(Some(&token), method, path, body)
            .await
            .json_or_text()
    }

    /// Enrolls the key of `seed` into a tenant and returns it.
    pub fn enroll(&self, tenant: &str, seed: u8) -> String {
        let key = ak(seed);
        let mut enrolled = self.store.enrolled.lock().unwrap();
        enrolled.insert(key.clone(), tenant.into());
        key
    }

    /// Stores a tree, a group on it and a node in the group, for a
    /// tenant the node enrolled into, and returns the node's key.
    pub async fn bind(&self, tenant: &str, tree_id: &str, group: &str, seed: u8) -> String {
        self.enroll(tenant, seed);
        let endpoint = format!("oci://registry.test/{tenant}/{tree_id}");
        let put = |path: String, body: String| async move {
            let (status, reply) = self.as_tenant(tenant, "PUT", &path, body).await;
            assert_eq!(status, 200, "{path}: {reply}");
        };
        put(
            format!("/v1/trees/{tree_id}"),
            tree_body(&endpoint, "stable"),
        )
        .await;
        put(format!("/v1/groups/{group}"), group_body(tree_id)).await;
        put(format!("/v1/nodes/{}", ak(seed)), node_body(group)).await;
        ak(seed)
    }
}
