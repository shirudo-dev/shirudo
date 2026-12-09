// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The upatch service in-process behind its listener, a fake of
//! ClickHouse that keeps the service's tables in memory, a stand-in for
//! the token issuer, and the stub shirudo with a directory for a
//! registry.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use backend_servers::clickhouse::ClickHouse;
use backend_servers::command::{Setup, Shirudo};
use backend_servers::operator;
use backend_servers::operator::Keys;
use backend_servers::operator::SigningKey;
use backend_servers::server;
use backend_servers::upatch;
use backend_servers::upatch::Policy;
use backend_servers::upatch::{OperatorApi, Service};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::watch;

use super::tree::{FakeStore, line};
use super::{Answers, Client, Query, Replied, capture_log, manifest_dir, serve_clickhouse};

pub use super::ISSUER;
pub const AUDIENCE: &str = "shirudo-upatch";
pub use super::START;
pub const REGISTRY: &str = "registry.test";

/// A row of shirudo.shield_catalog without the three names it is kept
/// under.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub package: String,
    pub version: String,
    /// 64 hex digits, as the table has it.
    pub digest: String,
    pub fixes: Vec<String>,
    pub selector: String,
    pub description: String,
    pub removed: bool,
    pub by: String,
    /// The order the rows were put in, for put_at.
    pub put: u64,
}

/// ClickHouse's HTTP interface from memory: the newest row of every
/// tenant, reference and id, as FINAL reads the catalog, the change
/// log, and the tree service's tables. It takes the statements of the
/// two stores and no other text.
#[derive(Default)]
pub struct FakeCatalog {
    pub rows: Mutex<BTreeMap<(String, String, String), Row>>,
    /// The rows of shirudo.upatch_changes, in order.
    pub changes: Mutex<Vec<Value>>,
    /// shirudo.trees, shirudo.deploy_groups and shirudo.tree_changes.
    pub trees: FakeStore,
    pub queries: Mutex<Vec<Query>>,
    /// Answer every query with an error.
    pub down: AtomicBool,
    /// Answer this statement with an error.
    pub fail: Mutex<Option<&'static str>>,
    puts: AtomicU64,
}

/// A parameter as the service meant it: ClickHouse reads `\\`, `\t`
/// and `\n` in a parameter's value.
pub fn unescaped(value: &str) -> String {
    let mut out = String::new();
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('t') => out.push('\t'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('0') => out.push('\0'),
            Some(other) => out.push(other),
            None => {}
        }
    }
    out
}

/// The strings of an Array(String) parameter, `['a','b']`.
fn array(text: &str) -> Vec<String> {
    let inner = text
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .expect("not an array parameter");
    inner
        .split(',')
        .filter(|item| !item.is_empty())
        .map(|item| {
            let item = item.strip_prefix('\'').and_then(|s| s.strip_suffix('\''));
            item.expect("not a quoted string").to_string()
        })
        .collect()
}

impl FakeCatalog {
    /// How many statements of this text arrived.
    pub fn count(&self, statement: &str) -> usize {
        let queries = self.queries.lock().unwrap();
        queries.iter().filter(|q| q.query == statement).count()
    }

    /// The change log as (tenant, operator, action, tree_id, upatch,
    /// value).
    pub fn log(&self) -> Vec<(String, String, String, String, String, Value)> {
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
                    field(row, "tree_id"),
                    field(row, "upatch"),
                    serde_json::from_str(row["value"].as_str().unwrap()).unwrap(),
                )
            })
            .collect()
    }

    /// The live rows of a tenant, by id and version.
    fn live(&self, tenant: &str) -> Vec<(String, String, Row)> {
        let rows = self.rows.lock().unwrap();
        let mut live: Vec<(String, String, Row)> = rows
            .iter()
            .filter(|((of, _, _), row)| of == tenant && !row.removed)
            .map(|((_, reference, id), row)| (id.clone(), reference.clone(), row.clone()))
            .collect();
        live.sort_by(|a, b| (&a.0, &a.2.version).cmp(&(&b.0, &b.2.version)));
        live
    }

    fn row((id, reference, row): &(String, String, Row)) -> String {
        line(json!({
            "reference": reference, "id": id, "package": row.package,
            "version": row.version, "manifest_digest": row.digest, "fixes": row.fixes,
            "selector": row.selector, "description": row.description,
        }))
    }

    fn select(&self, q: &Query) -> Option<String> {
        let param = |name: &str| unescaped(&q.params[name]);
        let of_id = || {
            let mut live = self.live(&param("tenant"));
            live.retain(|(id, _, _)| *id == param("id"));
            live
        };
        let text = match q.query.as_str() {
            upatch::GET_NEWEST => of_id()
                .iter()
                .max_by_key(|(_, reference, row)| (row.put, reference.clone()))
                .map(Self::row)
                .unwrap_or_default(),
            upatch::GET_VERSION => of_id()
                .iter()
                .filter(|(_, _, row)| row.version == param("version"))
                .take(2)
                .map(Self::row)
                .collect(),
            upatch::TWO_VERSIONS => of_id().iter().take(2).map(Self::row).collect(),
            upatch::LIST_UPATCHES => {
                let limit: usize = param("limit").parse().unwrap();
                let after = (param("id"), param("version"));
                self.live(&param("tenant"))
                    .iter()
                    .filter(|(id, _, row)| (id, &row.version) > (&after.0, &after.1))
                    .take(limit)
                    .map(Self::row)
                    .collect()
            }
            _ => return None,
        };
        Some(text)
    }

    /// The rows of shirudo.upatch_changes a statement about a tree
    /// reads, oldest first.
    fn steps(&self, q: &Query) -> Vec<Value> {
        let changes = self.changes.lock().unwrap();
        changes
            .iter()
            .filter(|row| {
                row["tenant"] == q.params["tenant"].as_str()
                    && row["tree_id"] == q.params["tree_id"].as_str()
            })
            .cloned()
            .collect()
    }

    /// The newest of some rows, as a statement about a tree answers it.
    fn step(rows: &[Value], wanted: impl Fn(&str) -> bool) -> String {
        rows.iter()
            .rev()
            .find(|row| wanted(row["action"].as_str().unwrap()))
            .map(|row| {
                line(json!({"action": row["action"], "upatch": row["upatch"],
                            "value": row["value"]}))
            })
            .unwrap_or_default()
    }

    /// The newest published operation of each key among the rows, where
    /// that operation is an add.
    fn added(rows: &[Value], key: &str) -> BTreeMap<String, Value> {
        let mut newest = BTreeMap::new();
        for row in rows {
            let action = row["action"].as_str().unwrap();
            if matches!(action, "upatch.add.done" | "upatch.delete.done") {
                newest.insert(row[key].as_str().unwrap().to_string(), row.clone());
            }
        }
        newest.retain(|_, row| row["action"] == "upatch.add.done");
        newest
    }

    fn select_tree(&self, q: &Query) -> Option<String> {
        let text = match q.query.as_str() {
            upatch::TREE_NEWEST => Self::step(&self.steps(q), |_| true),
            upatch::TREE_PUBLISHED => {
                Self::step(&self.steps(q), |action| action.ends_with(".done"))
            }
            upatch::TREE_CREATED => {
                Self::step(&self.steps(q), |action| action == "tree.create.done")
            }
            upatch::TREE_UPATCHES => {
                let limit: usize = q.params["limit"].parse().unwrap();
                Self::added(&self.steps(q), "upatch")
                    .iter()
                    .take(limit)
                    .map(|(upatch, row)| {
                        line(json!({"upatch": upatch, "last_action": row["action"],
                                    "last_value": row["value"]}))
                    })
                    .collect()
            }
            upatch::MERGED_FROM => {
                let changes = self.changes.lock().unwrap();
                let mut created = BTreeMap::new();
                for row in changes.iter() {
                    if row["tenant"] == q.params["tenant"].as_str()
                        && row["action"] == "tree.create.done"
                    {
                        let value: Value =
                            serde_json::from_str(row["value"].as_str().unwrap()).unwrap();
                        created.insert(row["tree_id"].as_str().unwrap().to_string(), value);
                    }
                }
                let limit: usize = q.params["limit"].parse().unwrap();
                let source = q.params["source"].as_str();
                created
                    .iter()
                    .filter(|(_, value)| {
                        let sources = value["merge_from"].as_array();
                        sources.is_some_and(|sources| sources.iter().any(|s| s == source))
                    })
                    .take(limit)
                    .map(|(tree_id, _)| line(json!({ "tree_id": tree_id })))
                    .collect()
            }
            upatch::IN_A_TREE => {
                let changes = self.changes.lock().unwrap();
                let of_upatch: Vec<Value> = changes
                    .iter()
                    .filter(|row| {
                        row["tenant"] == q.params["tenant"].as_str()
                            && row["upatch"] == q.params["id"].as_str()
                    })
                    .cloned()
                    .collect();
                Self::added(&of_upatch, "tree_id")
                    .iter()
                    .find(|(_, row)| {
                        let value: Value =
                            serde_json::from_str(row["value"].as_str().unwrap()).unwrap();
                        value["version"] == q.params["version"].as_str()
                    })
                    .map(|(tree_id, _)| line(json!({ "tree_id": tree_id })))
                    .unwrap_or_default()
            }
            _ => return None,
        };
        Some(text)
    }

    fn put(&self, q: &Query) {
        let param = |name: &str| unescaped(&q.params[name]);
        let key = (param("tenant"), param("reference"), param("id"));
        let row = Row {
            package: param("package"),
            version: param("version"),
            digest: param("digest"),
            fixes: array(&param("fixes")),
            selector: param("selector"),
            description: param("description"),
            removed: param("removed") == "1",
            by: param("by"),
            put: self.puts.fetch_add(1, Ordering::SeqCst),
        };
        self.rows.lock().unwrap().insert(key, row);
    }
}

impl Answers for FakeCatalog {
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
        if let Some(text) = self.select(&q).or_else(|| self.select_tree(&q)) {
            return (200, text);
        }
        match q.query.as_str() {
            upatch::PUT_UPATCH => self.put(&q),
            upatch::LOG_CHANGE => {
                let param = |name: &str| unescaped(&q.params[name]);
                self.changes.lock().unwrap().push(json!({
                    "tenant": param("tenant"), "operator": param("by"),
                    "action": param("action"), "tree_id": param("tree_id"),
                    "upatch": param("upatch"), "value": param("value"),
                }));
            }
            // The tree service's tables, or a value in the text, or a
            // statement no store has.
            _ => return self.trees.answer(q),
        }
        (200, String::new())
    }
}

pub struct UpatchOptions {
    pub burst: u32,
    pub command_timeout: Duration,
    /// The upatches and the publications an answer to a list holds.
    pub lists: (usize, usize),
    pub timeouts: server::Timeouts,
    /// Whether a tenant the policy does not name gets a key under
    /// `made/` and the namespace `tenants/<tenant>`.
    pub provision: bool,
}

impl Default for UpatchOptions {
    fn default() -> UpatchOptions {
        UpatchOptions {
            burst: 1000,
            command_timeout: Duration::from_secs(20),
            lists: (64, 256),
            timeouts: server::Timeouts::default(),
            provision: false,
        }
    }
}

pub struct UpatchHarness {
    /// A client of the service's listener.
    pub operators: Client,
    pub store: Arc<FakeCatalog>,
    pub service: Arc<Service>,
    /// The service's clock, seconds since the epoch.
    pub clock: Arc<AtomicU64>,
    /// The issuer's keys: `ed` and `ec` in the service's key file.
    pub ed: SigningKey,
    pub ec: SigningKey,
    /// The stub shirudo, its settings, the keys directory of each
    /// tenant under `keys/` and the registry under `registry/`.
    pub dir: tempfile::TempDir,
    stop: watch::Sender<bool>,
    served: Option<tokio::task::JoinHandle<()>>,
}

/// Where the service publishes a tree of the tenant acme.
pub fn endpoint(tree_id: &str) -> String {
    format!("oci://{REGISTRY}/acme/trees/{tree_id}")
}

pub fn publication_body(accepts: &[&str]) -> String {
    json!({"schema": "shirudo.upatch.publication/1", "accepts": accepts}).to_string()
}

/// The body that asks for a merged tree of these sources.
pub fn merged_body(sources: &[&str]) -> String {
    json!({"schema": "shirudo.upatch.publication/1", "merge_from": sources}).to_string()
}

pub fn append_body(version: Option<&str>) -> String {
    match version {
        Some(version) => json!({"schema": "shirudo.upatch.append/1", "version": version}),
        None => json!({"schema": "shirudo.upatch.append/1"}),
    }
    .to_string()
}

/// A manifest digest from a seed.
pub fn digest(seed: u8) -> String {
    format!("sha256:{}", format!("{seed:02x}").repeat(32))
}

/// Where the tenant acme has a package: under its namespace.
pub fn reference(package: &str, version: &str) -> String {
    format!("oci://{REGISTRY}/acme/{package}:{version}")
}

/// The least body of a put: where a version is and its manifest.
pub fn upatch_body(reference: &str, seed: u8) -> Value {
    json!({"schema": "shirudo.upatch.record/1", "reference": reference,
           "manifest_digest": digest(seed)})
}

impl UpatchHarness {
    pub async fn start() -> UpatchHarness {
        UpatchHarness::start_with(UpatchOptions::default()).await
    }

    /// The tenants acme and globex have a namespace. A token may name
    /// any tenant.
    pub async fn start_with(options: UpatchOptions) -> UpatchHarness {
        capture_log();
        let ed = SigningKey::generate_ed25519().unwrap();
        let ec = SigningKey::generate_p256().unwrap();
        let keys = Keys::parse(operator::jwks(&[("ed", &ed), ("ec", &ec)]).as_bytes()).unwrap();
        let dir = tempfile::tempdir().unwrap();
        // Links, not copies: a file written and at once executed can
        // fail with ETXTBSY while another test forks.
        std::os::unix::fs::symlink(
            manifest_dir().join("tests/stub-wrapper.sh"),
            dir.path().join("shirudo"),
        )
        .unwrap();
        std::os::unix::fs::symlink(
            manifest_dir().join("../test/stub-shirudo.sh"),
            dir.path().join("stub-shirudo.sh"),
        )
        .unwrap();
        std::fs::create_dir(dir.path().join("registry")).unwrap();
        // The stub takes a keys directory's certificate for the
        // signature of what the directory signed.
        let keys_dir = |tenant: &str| {
            let keys = dir.path().join("keys").join(tenant);
            std::fs::create_dir_all(&keys).unwrap();
            std::fs::write(
                keys.join("cert.der"),
                format!("the certificate of {tenant}\n"),
            )
            .unwrap();
            std::fs::write(keys.join("signing_key.pem"), "a key\n").unwrap();
            keys
        };
        let mut policy = json!({
            "limits": {"per_ip_burst": options.burst, "per_ip_per_minute": 1,
                       "list_upatches": options.lists.0,
                       "list_publications": options.lists.1},
            "tokens": {"issuer": ISSUER, "audience": AUDIENCE, "keys_file": "/unused",
                       "max_lifetime_s": 3600, "leeway_s": 60},
            "registry": REGISTRY,
            "tenants": {"acme": {"namespace": "acme", "keys_dir": keys_dir("acme")},
                        "globex": {"namespace": "customers/globex",
                                   "keys_dir": keys_dir("globex")}},
        });
        if options.provision {
            policy["provision"] = json!({"keys_root": dir.path().join("made"),
                                         "namespace_root": "tenants"});
        }
        let policy = Policy::parse(policy.to_string().as_bytes()).unwrap();
        let shirudo = Shirudo::new(Setup {
            program: dir.path().join("shirudo"),
            slots: 1,
            timeout: options.command_timeout,
            env: Vec::new(),
            stderr_max: 2048,
            scratch: "upatch-server-",
        });

        let store = Arc::new(FakeCatalog::default());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        tokio::spawn(serve_clickhouse(store.clone(), listener));
        let clickhouse = ClickHouse::new(
            &url,
            Some("upatches".into()),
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
            shirudo,
            Arc::new(move || now.load(Ordering::SeqCst)),
        ));

        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["upatch.test".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let tls =
            server::tls_config(cert.pem().as_bytes(), key.serialize_pem().as_bytes()).unwrap();
        let (stop, _) = watch::channel(false);
        let mut stopping = stop.subscribe();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let operators = Client {
            addr: listener.local_addr().unwrap(),
            name: "upatch.test",
            cert: cert.der().clone(),
        };
        let served = tokio::spawn(server::serve(
            listener,
            tls,
            Arc::new(OperatorApi(service.clone())),
            options.timeouts,
            async move {
                let _ = stopping.changed().await;
            },
        ));
        let harness = UpatchHarness {
            operators,
            store,
            service,
            clock,
            ed,
            ec,
            dir,
            stop,
            served: Some(served),
        };
        harness.stub("");
        harness
    }

    /// Writes the stub's settings: where its registry and its log are,
    /// and the lines of `more`, as `STUB_TREE_FAIL=append`. The count of
    /// the runs STUB_TREE_SPARE let pass starts again.
    pub fn stub(&self, more: &str) {
        let dir = self.dir.path().display();
        let _ = std::fs::remove_file(self.dir.path().join("registry/spared"));
        let env = format!(
            "STUB_REGISTRY={dir}/registry\nSTUB_TREE_LOG={dir}/tree.log\n{more}\n\
             export STUB_REGISTRY STUB_TREE_LOG STUB_TREE_FAIL STUB_TREE_SPARE STUB_TREE_AFTER \\\n\
             \tSTUB_TREE_SLEEP STUB_TREE_SLOW\n"
        );
        // Whole at once: a command may be reading it.
        let next = self.dir.path().join("stub.env.next");
        std::fs::write(&next, env).unwrap();
        std::fs::rename(next, self.dir.path().join("stub.env")).unwrap();
    }

    /// The keys directory the policy names for a tenant.
    pub fn keys_dir(&self, tenant: &str) -> PathBuf {
        self.dir.path().join("keys").join(tenant)
    }

    /// Has the registry hold a package with these tree entries.
    pub fn push(&self, reference: &str, seed: u8, entries: &[&str]) {
        use std::io::Write;
        let path = self.dir.path().join("registry/packages");
        let mut packages = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .unwrap();
        writeln!(
            packages,
            "{reference} {} {}",
            digest(seed),
            entries.join(" ")
        )
        .unwrap();
    }

    /// The commands the stub ran, each as `<subcommand> <arguments>`.
    pub fn commands(&self) -> Vec<String> {
        let log = std::fs::read_to_string(self.dir.path().join("tree.log"));
        log.unwrap_or_default()
            .lines()
            .map(str::to_string)
            .collect()
    }

    /// The commands that publish, `create`, `append` and `merge`,
    /// among those the stub ran: the service also reads a tree with
    /// `show`.
    pub fn publishes(&self) -> Vec<String> {
        let mut commands = self.commands();
        commands.retain(|command| !command.starts_with("show "));
        commands
    }

    /// Runs the stub as an operator would run shirudo by hand, with the
    /// registry the service uses. Returns what it printed, when it
    /// succeeded.
    pub fn by_hand(&self, args: &[&str]) -> Option<String> {
        let output = std::process::Command::new("sh")
            .arg(self.dir.path().join("stub-shirudo.sh"))
            .args(args)
            .env("STUB_REGISTRY", self.dir.path().join("registry"))
            .output()
            .unwrap();
        output
            .status
            .success()
            .then(|| String::from_utf8(output.stdout).unwrap())
    }

    /// The manifest digest the registry holds for a tree of acme.
    pub fn held(&self, tree_id: &str) -> String {
        let cert = self.keys_dir("acme").join("cert.der");
        let shown = self
            .by_hand(&[
                "bpm",
                "tree",
                "show",
                &endpoint(tree_id),
                &format!("--cert={}", cert.display()),
            ])
            .expect("the registry holds no such tree");
        let shown: Value = serde_json::from_str(&shown).unwrap();
        shown["manifest_digest"].as_str().unwrap().to_string()
    }

    /// The rows of shirudo.upatch_changes about a tree, as (operator,
    /// action, upatch, value).
    pub fn steps(&self, tree_id: &str) -> Vec<(String, String, String, Value)> {
        let log = self.store.log();
        log.into_iter()
            .filter(|row| row.3 == tree_id)
            .map(|row| (row.1, row.2, row.4, row.5))
            .collect()
    }

    /// Stops the listener as SIGTERM would and waits for it.
    pub async fn stop(&mut self) {
        let _ = self.stop.send(true);
        if let Some(served) = self.served.take() {
            served.await.unwrap();
        }
    }

    /// The claims the issuer gives an operator of a tenant at the
    /// service's time, for ten minutes.
    pub fn claims(&self, tenant: &str, operator: &str) -> Value {
        let now = self.clock.load(Ordering::SeqCst);
        operator::claims(ISSUER, AUDIENCE, tenant, operator, now, 600)
    }

    /// A token the service accepts.
    pub fn token(&self, tenant: &str, operator: &str) -> String {
        self.ed.token("ed", &self.claims(tenant, operator))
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

    /// Puts a version of a upatch for the tenant acme and has the
    /// registry hold its package, with the upatch for its one entry.
    pub async fn publish(&self, id: &str, version: &str, seed: u8) -> Value {
        self.push(&reference(id, version), seed, &[id]);
        self.put(id, version, seed).await
    }

    /// Has the service publish a tree of acme, which must pass.
    pub async fn create(&self, tree_id: &str, accepts: &[&str]) -> Value {
        let path = format!("/v1/publications/{tree_id}");
        let (status, reply) = self
            .as_tenant("acme", "PUT", &path, publication_body(accepts))
            .await;
        assert_eq!(status, 200, "{tree_id}: {reply}");
        reply
    }

    /// Has the service publish a merged tree of acme, which must pass.
    pub async fn create_merged(&self, tree_id: &str, sources: &[&str]) -> Value {
        let path = format!("/v1/publications/{tree_id}");
        let (status, reply) = self
            .as_tenant("acme", "PUT", &path, merged_body(sources))
            .await;
        assert_eq!(status, 200, "{tree_id}: {reply}");
        reply
    }

    /// Adds a upatch to a tree of acme, at the version put last.
    pub async fn add(&self, tree_id: &str, id: &str) -> (u16, Value) {
        let path = format!("/v1/publications/{tree_id}/upatches/{id}");
        self.as_tenant("acme", "PUT", &path, append_body(None))
            .await
    }

    /// Deletes a upatch from a tree of acme.
    pub async fn remove(&self, tree_id: &str, id: &str) -> (u16, Value) {
        let path = format!("/v1/publications/{tree_id}/upatches/{id}");
        self.as_tenant("acme", "DELETE", &path, "").await
    }

    /// Puts a version of a upatch for the tenant acme, which must pass.
    pub async fn put(&self, id: &str, version: &str, seed: u8) -> Value {
        let body = upatch_body(&reference(id, version), seed).to_string();
        let (status, reply) = self
            .as_tenant("acme", "PUT", &format!("/v1/upatches/{id}"), body)
            .await;
        assert_eq!(status, 200, "{id} {version}: {reply}");
        reply
    }
}
