// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! What the integration tests share: the enrollment service in-process
//! behind its real TLS front, a fake EC2, a fake of ClickHouse's HTTP
//! interface that records what it is sent, the stub shirudo, a node
//! without a TPM, and TLS clients with and without the hybrid groups.
//! `tree` has the tree service and its fake of ClickHouse, `upatch`
//! the upatch service and its, and `sbom` the SBOM service and its.

#![allow(dead_code)]

pub mod sbom;
pub mod tree;
pub mod upatch;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use backend_servers::clickhouse::ClickHouse;
use backend_servers::command::{Setup, Shirudo};
use backend_servers::enroll::Policy;
use backend_servers::enroll::Service;
use backend_servers::enroll::TokenKey;
use backend_servers::enroll::{Ec2, Ec2Error, Ec2Future, Instance, Scope};
use backend_servers::tenant::token_sha256;
use backend_servers::{server, tpm};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use rustls::pki_types::{CertificateDer, ServerName};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

pub const INSTANCE: &str = "i-0123456789abcdef0";
pub const ACCOUNT: &str = "123456789012";
pub const IMAGE: &str = "ami-0123456789abcdef0";
pub const START: u64 = 1_800_000_000;
/// The token of the tenant the harness's node enrolls into.
pub const TOKEN: &str = "YWNtZS10ZW5hbnQtdG9rZW4tMDE";
pub const TENANT: &str = "acme";
/// A second tenant, whose own account and key the harness's node is not.
pub const OTHER_TOKEN: &str = "b3RoZXItdGVuYW50LXRva2VuLTAy";
pub const OTHER_ACCOUNT: &str = "210987654321";
/// A token the tree service made for an operator: no policy names it,
/// and a test puts its digest into the fake shirudo.tenant_tokens.
pub const MINTED_TOKEN: &str = "bWludGVkLWZvci1hbi1vcGVyYXRvci0wMTIzNDU2Nzg5";

/// Everything the service logs in this test binary, at every level.
static LOG: OnceLock<Arc<Mutex<Vec<u8>>>> = OnceLock::new();

#[derive(Clone)]
struct LogWriter(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn capture_log() -> Arc<Mutex<Vec<u8>>> {
    LOG.get_or_init(|| {
        let buffer = Arc::new(Mutex::new(Vec::new()));
        let writer = LogWriter(buffer.clone());
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .init();
        buffer
    })
    .clone()
}

/// The log so far, of every test that ran in this process.
pub fn log_text() -> String {
    String::from_utf8_lossy(&capture_log().lock().unwrap()).into_owned()
}

/// The credentials, the region and the instance of a DescribeInstances.
type Described = (Scope, String, String);

/// EC2 from memory. An instance lives in one region, and is seen with
/// the credentials it was put under.
#[derive(Default)]
pub struct FakeEc2 {
    instances: Mutex<HashMap<Described, Result<Instance, Ec2Error>>>,
    eks: Mutex<HashMap<(Scope, String), Result<String, Ec2Error>>>,
    /// The region of every DescribeInstances call, in order.
    pub described: Mutex<Vec<String>>,
    /// The region of every GetInstanceTpmEkPub call, in order.
    pub ek_fetched: Mutex<Vec<String>>,
}

impl FakeEc2 {
    pub fn put(&self, region: &str, id: &str, instance: Result<Instance, Ec2Error>) {
        self.put_in(&Scope::Own, region, id, instance);
    }

    pub fn put_in(
        &self,
        scope: &Scope,
        region: &str,
        id: &str,
        instance: Result<Instance, Ec2Error>,
    ) {
        self.instances
            .lock()
            .unwrap()
            .insert((scope.clone(), region.into(), id.into()), instance);
    }

    pub fn put_ek(&self, id: &str, value: Result<String, Ec2Error>) {
        self.put_ek_in(&Scope::Own, id, value);
    }

    pub fn put_ek_in(&self, scope: &Scope, id: &str, value: Result<String, Ec2Error>) {
        self.eks
            .lock()
            .unwrap()
            .insert((scope.clone(), id.into()), value);
    }

    pub fn describes(&self) -> usize {
        self.described.lock().unwrap().len()
    }

    pub fn ek_fetches(&self) -> usize {
        self.ek_fetched.lock().unwrap().len()
    }
}

impl Ec2 for FakeEc2 {
    fn describe_instances<'a>(
        &'a self,
        scope: &'a Scope,
        region: &'a str,
        instance_id: &'a str,
    ) -> Ec2Future<'a, Option<Instance>> {
        Box::pin(async move {
            self.described.lock().unwrap().push(region.to_string());
            let key = (scope.clone(), region.to_string(), instance_id.to_string());
            self.instances
                .lock()
                .unwrap()
                .get(&key)
                .cloned()
                .transpose()
        })
    }

    fn get_instance_tpm_ek_pub<'a>(
        &'a self,
        scope: &'a Scope,
        region: &'a str,
        instance_id: &'a str,
    ) -> Ec2Future<'a, String> {
        Box::pin(async move {
            self.ek_fetched.lock().unwrap().push(region.to_string());
            let key = (scope.clone(), instance_id.to_string());
            match self.eks.lock().unwrap().get(&key) {
                Some(value) => value.clone(),
                None => Err(Ec2Error::Refused("no key".into())),
            }
        })
    }
}

/// One query the fake ClickHouse received.
#[derive(Clone, Debug)]
pub struct Query {
    pub query: String,
    pub params: HashMap<String, String>,
    pub body: String,
    pub user: String,
    pub key: String,
}

impl Query {
    /// The table an INSERT writes, `token` for the lookup of a token's
    /// tenant, `claim` for that of a machine's, `accounts` for that of
    /// a tenant's AWS accounts, or `select`.
    pub fn kind(&self) -> &'static str {
        if self.query.starts_with("SELECT") && self.query.contains("shirudo.tenant_tokens") {
            "token"
        } else if self.query.starts_with("SELECT") && self.query.contains("shirudo.tenant_machines")
        {
            "claim"
        } else if self.query.starts_with("SELECT")
            && self.query.contains("shirudo.tenant_aws_accounts")
        {
            "accounts"
        } else if self.query.starts_with("SELECT") {
            "select"
        } else if self.query.contains("shirudo.enrollment_records") {
            "record"
        } else if self.query.contains("shirudo.nodes") {
            "node"
        } else if self.query.contains("shirudo.enrollments") {
            "binding"
        } else {
            "other"
        }
    }

    pub fn row(&self) -> Value {
        serde_json::from_str(self.body.trim()).unwrap()
    }
}

/// A row of shirudo.tenant_tokens as FINAL reads it.
#[derive(Clone, Debug)]
pub struct TokenRow {
    pub tenant: String,
    pub source: &'static str,
    pub removed: bool,
}

/// ClickHouse's HTTP interface from memory: it serves the lookup in
/// shirudo.enrollments from the bindings inserted and the one in
/// shirudo.tenant_tokens from the rows a test put, and keeps every
/// query.
#[derive(Default)]
pub struct FakeClickHouse {
    pub queries: Mutex<Vec<Query>>,
    pub bindings: Mutex<HashMap<String, Value>>,
    /// shirudo.tenant_tokens, by digest.
    pub tokens: Mutex<HashMap<String, TokenRow>>,
    /// shirudo.tenant_machines, by ek_name and tenant: the row FINAL
    /// reads.
    pub machines: Mutex<HashMap<(String, String), Value>>,
    /// shirudo.tenant_aws_accounts, by tenant: the rows FINAL reads, in
    /// the order they were put.
    pub aws_accounts: Mutex<HashMap<String, Vec<Value>>>,
    /// Answer every query with an error.
    pub down: AtomicBool,
    /// Answer an insert of this kind with an error.
    pub fail_kind: Mutex<Option<&'static str>>,
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b'%' {
            let hex = std::str::from_utf8(&bytes[at + 1..at + 3]).unwrap();
            out.push(u8::from_str_radix(hex, 16).unwrap());
            at += 3;
        } else {
            out.push(bytes[at]);
            at += 1;
        }
    }
    String::from_utf8(out).unwrap()
}

impl FakeClickHouse {
    pub fn kinds(&self) -> Vec<&'static str> {
        self.queries
            .lock()
            .unwrap()
            .iter()
            .map(Query::kind)
            .collect()
    }

    pub fn of_kind(&self, kind: &str) -> Vec<Query> {
        let queries = self.queries.lock().unwrap();
        queries
            .iter()
            .filter(|q| q.kind() == kind)
            .cloned()
            .collect()
    }

    pub fn records(&self) -> Vec<Value> {
        self.of_kind("record").iter().map(Query::row).collect()
    }

    /// Puts the row of a token into shirudo.tenant_tokens, in place of
    /// the one its digest has.
    pub fn put_token(&self, token: &str, tenant: &str, source: &'static str, removed: bool) {
        let row = TokenRow {
            tenant: tenant.to_string(),
            source,
            removed,
        };
        self.tokens.lock().unwrap().insert(token_sha256(token), row);
    }

    /// A token the tree service made for an operator of the tenant.
    pub fn mint(&self, token: &str, tenant: &str) {
        self.put_token(token, tenant, "operator", false);
    }

    /// The same token once its operator retired it.
    pub fn retire(&self, token: &str, tenant: &str) {
        self.put_token(token, tenant, "operator", true);
    }

    /// A machine a tenant claims through the tree service.
    pub fn claim(&self, ek_name: &str, tenant: &str, node_id: &str) {
        let row = json!({"tenant": tenant, "node_id": node_id});
        let key = (ek_name.to_string(), tenant.to_string());
        self.machines.lock().unwrap().insert(key, row);
    }

    /// The same machine once the tenant gave it up.
    pub fn give_up(&self, ek_name: &str, tenant: &str) {
        let key = (ek_name.to_string(), tenant.to_string());
        self.machines.lock().unwrap().remove(&key);
    }

    /// Registers an AWS account for a tenant, as the tree service
    /// stores one. `more` sets members over the defaults: the role
    /// `shirudo-enroll`, the region us-east-1 and no filter.
    pub fn register(&self, tenant: &str, account: &str, more: Value) {
        let mut row = json!({"account": account, "role": "shirudo-enroll",
            "regions": ["us-east-1"], "image_ids": [], "require_tags": {}});
        for (key, value) in more.as_object().unwrap() {
            row[key] = value.clone();
        }
        let mut accounts = self.aws_accounts.lock().unwrap();
        accounts.entry(tenant.to_string()).or_default().push(row);
    }

    pub fn bind(&self, ak_name: &str, ek_name: &str, node_id: &str, tenant: &str) {
        self.bindings.lock().unwrap().insert(
            ak_name.to_string(),
            json!({"ak_name": ak_name, "ek_name": ek_name, "node_id": node_id, "tenant": tenant}),
        );
    }
}

/// What a fake of ClickHouse does with one query: a status and a body.
pub trait Answers: Send + Sync + 'static {
    fn answer(&self, query: Query) -> (u16, String);
}

impl Answers for FakeClickHouse {
    fn answer(&self, query: Query) -> (u16, String) {
        if self.down.load(Ordering::SeqCst) {
            return (503, "Code: 210. DB::NetException: down".into());
        }
        let kind = query.kind();
        self.queries.lock().unwrap().push(query.clone());
        if *self.fail_kind.lock().unwrap() == Some(kind) {
            return (
                500,
                "Code: 241. DB::Exception: Memory limit exceeded".into(),
            );
        }
        match kind {
            "token" => {
                // The values arrive as parameters, never in the text.
                for parameter in ["{digest:String}", "{source:String}"] {
                    assert!(query.query.contains(parameter), "{}", query.query);
                }
                assert!(query.query.contains("removed = 0"), "{}", query.query);
                let tokens = self.tokens.lock().unwrap();
                match tokens.get(&query.params["digest"]) {
                    Some(row) if !row.removed && row.source == query.params["source"] => {
                        (200, format!("{}\n", json!({"tenant": row.tenant})))
                    }
                    _ => (200, String::new()),
                }
            }
            "claim" => {
                for parameter in ["{ek:String}", "{tenant:String}", "removed = 0"] {
                    assert!(query.query.contains(parameter), "{}", query.query);
                }
                let key = (query.params["ek"].clone(), query.params["tenant"].clone());
                match self.machines.lock().unwrap().get(&key) {
                    Some(row) => (200, format!("{row}\n")),
                    None => (200, String::new()),
                }
            }
            "accounts" => {
                for part in [
                    "{tenant:String}",
                    "removed = 0",
                    "FINAL",
                    "ORDER BY account",
                ] {
                    assert!(query.query.contains(part), "{}", query.query);
                }
                let accounts = self.aws_accounts.lock().unwrap();
                let rows = accounts.get(&query.params["tenant"]);
                let text = rows
                    .into_iter()
                    .flatten()
                    .map(|row| format!("{row}\n"))
                    .collect();
                (200, text)
            }
            "select" => {
                // The value arrives as a parameter, never in the text.
                assert!(query.query.contains("{ak:String}"), "{}", query.query);
                let ak = &query.params["ak"];
                match self.bindings.lock().unwrap().get(ak) {
                    Some(row) => (200, format!("{row}\n")),
                    None => (200, String::new()),
                }
            }
            "binding" => {
                let row = query.row();
                let ak = row["ak_name"].as_str().unwrap().to_string();
                self.bindings.lock().unwrap().insert(ak, row);
                (200, String::new())
            }
            "record" | "node" => (200, String::new()),
            _ => (400, "Code: 62. DB::Exception: Syntax error".into()),
        }
    }
}

async fn handle<A: Answers>(
    fake: Arc<A>,
    request: Request<Incoming>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let header = |name: &str| {
        request
            .headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string()
    };
    let (user, key) = (header("X-ClickHouse-User"), header("X-ClickHouse-Key"));
    // As ClickHouse does, for the lookup's empty body too.
    if header("Content-Length").is_empty() {
        let mut response = Response::new(Full::new(Bytes::from(
            "Code: 381. DB::Exception: no Content-Length",
        )));
        *response.status_mut() = hyper::StatusCode::LENGTH_REQUIRED;
        return Ok(response);
    }
    let mut query = String::new();
    let mut params = HashMap::new();
    for pair in request.uri().query().unwrap_or_default().split('&') {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        let value = percent_decode(value);
        if name == "query" {
            query = value;
        } else if let Some(name) = name.strip_prefix("param_") {
            params.insert(name.to_string(), value);
        }
    }
    let body = request.into_body().collect().await?.to_bytes();
    let (status, text) = fake.answer(Query {
        query,
        params,
        body: String::from_utf8(body.to_vec()).unwrap(),
        user,
        key,
    });
    let mut response = Response::new(Full::new(Bytes::from(text)));
    *response.status_mut() = hyper::StatusCode::from_u16(status).unwrap();
    Ok(response)
}

/// Serves a fake of ClickHouse's HTTP interface on a listener.
pub async fn serve_clickhouse<A: Answers>(fake: Arc<A>, listener: TcpListener) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            return;
        };
        let fake = fake.clone();
        tokio::spawn(async move {
            let service = service_fn(move |request| handle(fake.clone(), request));
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
    }
}

/// A node as the service sees one: its keys' names and what it sends.
/// It has no TPM. The stub's challenge carries the credential in the
/// open, where this node reads what a TPM would recover.
#[derive(Clone)]
pub struct Node {
    pub ak_name: String,
    pub ek_kind: &'static str,
    pub ek_public: String,
    pub ek_name: String,
    pub ek_certificate: String,
}

impl Node {
    /// A node whose keys derive from `seed`. An RSA key, as NitroTPM
    /// has, starts 0001 000b.
    pub fn new(seed: u8) -> Node {
        let mut public = vec![0x00, 0x01, 0x00, 0x0b];
        public.extend_from_slice(&[seed; 60]);
        Node {
            ak_name: tpm::name(&[b'a', seed]),
            ek_kind: "rsa",
            ek_name: tpm::name(&public),
            ek_public: backend_servers::hex::encode(&public),
            ek_certificate: STANDARD.encode([b'c', seed, 0, 1, 2, 3]),
        }
    }

    /// A node with the P-384 endorsement key, which starts 0023 000c
    /// and has a SHA-384 name.
    pub fn p384(seed: u8) -> Node {
        let mut public = vec![0x00, 0x23, 0x00, 0x0c];
        public.extend_from_slice(&[seed; 60]);
        Node {
            ek_kind: "ecc-p384",
            ek_name: tpm::ek_name(&public).unwrap(),
            ek_public: backend_servers::hex::encode(&public),
            ..Node::new(seed)
        }
    }

    /// The `tpmt` value EC2 returns for this node's instance.
    pub fn aws_ek(&self) -> String {
        STANDARD.encode(backend_servers::hex::decode(&self.ek_public).unwrap())
    }

    pub fn aws_request(&self, instance_id: &str) -> String {
        json!({"schema": "shirudo.enroll.request/1", "provider": "aws", "ak_name": self.ak_name,
               "tenant_token": TOKEN, "instance": {"id": instance_id}})
        .to_string()
    }

    pub fn tpm_request(&self) -> String {
        json!({"schema": "shirudo.enroll.request/1", "provider": "tpm", "ak_name": self.ak_name,
               "tenant_token": TOKEN, "ek": {"type": self.ek_kind, "public": self.ek_public, "name": self.ek_name},
               "ek_certificate": self.ek_certificate})
        .to_string()
    }

    /// An evidence document in the layout attest_evidence_config()
    /// writes, compact, with the fields the service and the stub read.
    pub fn evidence(&self, nonce: &str, credential: &str) -> String {
        format!(
            concat!(
                r#"{{"schema":1,"kind":"shirudo-attestation","boot_id":"0f0e0d0c-0b0a-0908-0706-050403020100","#,
                r#""nonce":"{}","ak":{{"public":"00","name":"{}"}},"#,
                r#""ek":{{"type":"{}","public":"{}","name":"{}"}},"#,
                r#""eventlog":[],"credential":{{"value":"{}"}},"ek_certificate":"{}","logs":{{"firmware":null}}}}"#
            ),
            nonce,
            self.ak_name,
            self.ek_kind,
            self.ek_public,
            self.ek_name,
            credential,
            self.ek_certificate
        )
    }
}

pub fn answer_body(session: &str, evidence: &str) -> String {
    format!(r#"{{"schema":"shirudo.enroll.answer/1","session":"{session}","evidence":{evidence}}}"#)
}

/// A challenge reply, taken apart.
pub struct Challenged {
    pub nonce: String,
    pub session: String,
    /// What the node's TPM would recover from the challenge.
    pub credential: String,
    pub document: Value,
}

pub fn challenged(body: &[u8]) -> Challenged {
    let reply: Value = serde_json::from_slice(body).unwrap();
    assert_eq!(reply["schema"], "shirudo.enroll.challenge/1");
    assert_eq!(reply.as_object().unwrap().len(), 4);
    Challenged {
        nonce: reply["nonce"].as_str().unwrap().to_string(),
        session: reply["session"].as_str().unwrap().to_string(),
        credential: reply["challenge"]["credential_blob"]
            .as_str()
            .unwrap()
            .to_string(),
        document: reply["challenge"].clone(),
    }
}

pub struct Options {
    pub burst: u32,
    pub commands: u32,
    pub ttl: u64,
    pub aws: bool,
    /// Whether the policy has `aws_roles`.
    pub aws_roles: bool,
    pub tpm: bool,
    pub image_ids: Value,
    /// Whether the policy names a token for its tenants. Without one a
    /// node enrolls only with a token of shirudo.tenant_tokens.
    pub policy_tokens: bool,
    pub expect: Value,
    pub command_timeout: Duration,
    pub timeouts: server::Timeouts,
}

impl Default for Options {
    fn default() -> Options {
        Options {
            burst: 1000,
            commands: 8,
            ttl: 600,
            aws: true,
            aws_roles: false,
            tpm: true,
            image_ids: json!([IMAGE]),
            policy_tokens: true,
            expect: Value::Null,
            command_timeout: Duration::from_secs(20),
            timeouts: server::Timeouts::default(),
        }
    }
}

/// What a reply held.
pub struct Replied {
    pub status: u16,
    pub headers: hyper::HeaderMap,
    pub body: Vec<u8>,
}

/// A reply's body as text.
pub fn text(body: &[u8]) -> String {
    String::from_utf8_lossy(body).into_owned()
}

/// A call's status, its WWW-Authenticate header and its body.
pub fn refusal(answer: &Replied) -> (u16, String, String) {
    let scheme = answer
        .headers
        .get("www-authenticate")
        .map(|value| value.to_str().unwrap().to_string())
        .unwrap_or_default();
    (answer.status, scheme, text(&answer.body))
}

impl Replied {
    /// The status and the reply as JSON, or as a string when it is
    /// text.
    pub fn json_or_text(self) -> (u16, Value) {
        let text = String::from_utf8(self.body).unwrap();
        let value = serde_json::from_str(&text).unwrap_or(Value::String(text));
        (self.status, value)
    }
}

/// The issuer of the operators' tokens, for the tree service and the
/// upatch service alike.
pub const ISSUER: &str = "https://issuer.test";

impl Client {
    /// An operator's call under a token, or under none.
    pub async fn call(
        &self,
        token: Option<&str>,
        method: &str,
        path: &str,
        body: impl Into<Vec<u8>>,
    ) -> Replied {
        let bearer = token.map(|token| format!("Bearer {token}"));
        let headers: Vec<(&str, &str)> = bearer
            .iter()
            .map(|value| ("Authorization", value.as_str()))
            .collect();
        self.request(method, path, &headers, body).await
    }

    /// An operator's call that declares a body of `length` bytes and
    /// sends none of it. A service refuses a declared length over the
    /// cap before it reads the body, so the reply comes all the same.
    /// Sending the body instead races the service's close: the client
    /// may see the connection reset before it reads the reply.
    pub async fn declared(&self, token: &str, method: &str, path: &str, length: usize) -> String {
        let head = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {token}\r\n\
             Content-Length: {length}\r\n\r\n",
            self.name
        );
        self.raw(head.as_bytes()).await
    }
}

/// A TLS client of one listener, which trusts the listener's
/// certificate under its name.
#[derive(Clone)]
pub struct Client {
    pub addr: SocketAddr,
    pub name: &'static str,
    pub cert: CertificateDer<'static>,
}

impl Client {
    fn client_config(
        &self,
        provider: rustls::crypto::CryptoProvider,
        versions: &[&'static rustls::SupportedProtocolVersion],
    ) -> Arc<rustls::ClientConfig> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(self.cert.clone()).unwrap();
        Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(versions)
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    }

    /// A client as the target is: TLS 1.3 with the hybrid groups only.
    pub fn hybrid(&self) -> Arc<rustls::ClientConfig> {
        self.client_config(server::tls_provider(), &[&rustls::version::TLS13])
    }

    /// A client that offers only the given key exchange groups.
    pub fn with_groups(
        &self,
        groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
        versions: &[&'static rustls::SupportedProtocolVersion],
    ) -> Arc<rustls::ClientConfig> {
        let provider = rustls::crypto::CryptoProvider {
            kx_groups: groups,
            ..rustls::crypto::aws_lc_rs::default_provider()
        };
        self.client_config(provider, versions)
    }

    pub async fn connect(
        &self,
        config: Arc<rustls::ClientConfig>,
    ) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
        let tcp = TcpStream::connect(self.addr).await?;
        let name = ServerName::try_from(self.name).unwrap();
        tokio_rustls::TlsConnector::from(config)
            .connect(name, tcp)
            .await
    }

    /// One request on a connection of its own, with these headers
    /// beside Host.
    pub async fn request(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: impl Into<Vec<u8>>,
    ) -> Replied {
        let stream = self.connect(self.hybrid()).await.unwrap();
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .unwrap();
        let driver = tokio::spawn(connection);
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("Host", self.name);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let request = request.body(Full::new(Bytes::from(body.into()))).unwrap();
        let response = sender.send_request(request).await.unwrap();
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        let body = response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec();
        driver.abort();
        Replied {
            status,
            headers,
            body,
        }
    }

    /// One request on a connection of its own. Returns the status and
    /// the body.
    pub async fn send(&self, method: &str, path: &str, body: impl Into<Vec<u8>>) -> (u16, Vec<u8>) {
        let answer = self.request(method, path, &[], body).await;
        (answer.status, answer.body)
    }

    pub async fn post(&self, path: &str, body: impl Into<Vec<u8>>) -> (u16, Vec<u8>) {
        self.send("POST", path, body).await
    }

    /// Writes bytes as they are and returns everything the service
    /// sends until it closes the connection.
    pub async fn raw(&self, bytes: &[u8]) -> String {
        let mut stream = self.connect(self.hybrid()).await.unwrap();
        stream.write_all(bytes).await.unwrap();
        let mut reply = Vec::new();
        let read =
            tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut reply)).await;
        // A close without close_notify still leaves what was read.
        assert!(read.is_ok(), "the service kept the connection open");
        String::from_utf8_lossy(&reply).into_owned()
    }
}

pub struct Harness {
    pub addr: SocketAddr,
    pub ec2: Arc<FakeEc2>,
    pub clickhouse: Arc<FakeClickHouse>,
    pub service: Arc<Service>,
    /// The service's clock, seconds since the epoch.
    pub clock: Arc<AtomicU64>,
    /// The node the default policy and fakes know, under both
    /// providers.
    pub node: Node,
    dir: tempfile::TempDir,
    client: Client,
    stop: Option<oneshot::Sender<()>>,
    served: Option<tokio::task::JoinHandle<()>>,
}

pub fn good_instance() -> Instance {
    Instance {
        owner_id: ACCOUNT.into(),
        state: "running".into(),
        image_id: IMAGE.into(),
        tags: vec![
            ("shirudo:group".into(), "prod-eu".into()),
            ("Name".into(), "edge".into()),
        ],
    }
}

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

impl Harness {
    pub async fn start() -> Harness {
        Harness::start_with(Options::default()).await
    }

    pub async fn start_with(options: Options) -> Harness {
        capture_log();
        let node = Node::new(1);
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
        // The stub's bundle lists the certificates it takes.
        let bundle = dir.path().join("ek-ca.txt");
        std::fs::write(&bundle, format!("{}\n", node.ek_certificate)).unwrap();

        let mut policy = json!({
            "challenge_ttl_s": options.ttl,
            "expect": options.expect,
            "limits": {"per_ip_burst": options.burst, "per_ip_per_minute": 1, "commands": options.commands},
        });
        if options.aws {
            policy["aws"] = json!({
                "source": format!("aws:{ACCOUNT}"), "accounts": [ACCOUNT, OTHER_ACCOUNT],
                "regions": ["eu-central-1", "eu-west-1"], "image_ids": options.image_ids,
                "require_tags": {"shirudo:group": "prod-eu"}, "node_id": "instance-id"});
        }
        if options.aws_roles {
            policy["aws_roles"] = json!({});
        }
        if options.tpm {
            policy["tpm"] = json!({"ek_ca": bundle});
        }
        let mut acme = json!({});
        let mut other = json!({"tokens": []});
        if options.policy_tokens {
            acme["tokens"] = json!([token_sha256(TOKEN)]);
            other["tokens"] = json!([token_sha256(OTHER_TOKEN)]);
        }
        if options.aws {
            acme["aws_accounts"] = json!([ACCOUNT]);
            other["aws_accounts"] = json!([OTHER_ACCOUNT]);
        }
        policy["tenants"] = json!({TENANT: acme, "other": other});
        let policy = Policy::parse(policy.to_string().as_bytes()).unwrap();

        let ec2 = Arc::new(FakeEc2::default());
        ec2.put("eu-central-1", INSTANCE, Ok(good_instance()));
        ec2.put_ek(INSTANCE, Ok(node.aws_ek()));

        let clickhouse = Arc::new(FakeClickHouse::default());
        // Each tenant claimed a machine through the tree service.
        clickhouse.claim(&node.ek_name, TENANT, "rack3-node07");
        clickhouse.claim(&Node::new(9).ek_name, "other", "rack9-node01");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        tokio::spawn(serve_clickhouse(clickhouse.clone(), listener));
        let client = ClickHouse::new(
            &url,
            Some("enroll".into()),
            Some("s3cret-key".to_string().into()),
            None,
        )
        .unwrap();

        let clock = Arc::new(AtomicU64::new(START));
        let now = clock.clone();
        let shirudo = Shirudo::new(Setup {
            program: dir.path().join("shirudo"),
            slots: options.commands,
            timeout: options.command_timeout,
            env: Vec::new(),
            stderr_max: 0,
            scratch: "enroll-server-",
        });
        let service = Arc::new(Service::new(
            policy,
            TokenKey::generate().unwrap(),
            shirudo,
            (options.aws || options.aws_roles).then(|| ec2.clone() as Arc<dyn Ec2>),
            client,
            Arc::new(move || now.load(Ordering::SeqCst)),
        ));

        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["enroll.test".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let tls =
            server::tls_config(cert.pem().as_bytes(), key.serialize_pem().as_bytes()).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, stopped) = oneshot::channel::<()>();
        let served = tokio::spawn(server::serve(
            listener,
            tls,
            service.clone(),
            options.timeouts,
            async move {
                let _ = stopped.await;
            },
        ));
        Harness {
            addr,
            ec2,
            clickhouse,
            service,
            clock,
            node,
            dir,
            client: Client {
                addr,
                name: "enroll.test",
                cert: cert.der().clone(),
            },
            stop: Some(stop),
            served: Some(served),
        }
    }

    /// Stops the service as SIGTERM would and waits for it.
    pub async fn stop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(served) = self.served.take() {
            served.await.unwrap();
        }
    }

    /// The runs of the stub so far: one line each.
    pub fn attest_log(&self) -> Vec<String> {
        match std::fs::read_to_string(self.dir.path().join("attest.log")) {
            Ok(text) => text.lines().map(str::to_string).collect(),
            Err(_) => Vec::new(),
        }
    }

    /// Settings for the stub's next runs, as shell assignments.
    pub fn stub_env(&self, settings: &str) {
        let path = self.dir.path().join("stub.env");
        if settings.is_empty() {
            let _ = std::fs::remove_file(path);
        } else {
            std::fs::write(path, format!("{settings}\n")).unwrap();
        }
    }

    pub fn bundle_path(&self) -> String {
        self.dir.path().join("ek-ca.txt").display().to_string()
    }

    /// A client as the target is: TLS 1.3 with the hybrid groups only.
    pub fn hybrid(&self) -> Arc<rustls::ClientConfig> {
        self.client.hybrid()
    }

    /// A client that offers only the given key exchange groups.
    pub fn with_groups(
        &self,
        groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
        versions: &[&'static rustls::SupportedProtocolVersion],
    ) -> Arc<rustls::ClientConfig> {
        self.client.with_groups(groups, versions)
    }

    pub async fn connect(
        &self,
        config: Arc<rustls::ClientConfig>,
    ) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
        self.client.connect(config).await
    }

    /// One request on a connection of its own. Returns the status and
    /// the body.
    pub async fn send(&self, method: &str, path: &str, body: impl Into<Vec<u8>>) -> (u16, Vec<u8>) {
        self.client.send(method, path, body).await
    }

    pub async fn post(&self, path: &str, body: impl Into<Vec<u8>>) -> (u16, Vec<u8>) {
        self.client.send("POST", path, body).await
    }

    /// Writes bytes as they are and returns everything the service
    /// sends until it closes the connection.
    pub async fn raw(&self, bytes: &[u8]) -> String {
        self.client.raw(bytes).await
    }
}

/// A result document's fields: status, reason, ak_name and node_id.
pub fn result_of(body: &[u8]) -> (String, String, String, String) {
    let result: Value = serde_json::from_slice(body).unwrap();
    assert_eq!(result["schema"], "shirudo.enroll.result/1");
    let field = |name: &str| result[name].as_str().unwrap_or_default().to_string();
    (
        field("status"),
        field("reason"),
        field("ak_name"),
        field("node_id"),
    )
}
