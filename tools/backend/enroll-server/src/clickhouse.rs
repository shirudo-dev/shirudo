// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! ClickHouse over its HTTP interface, as tools/xtop reads it. A query
//! is fixed text: a value goes in as a query parameter (`param_<name>`)
//! or as a JSONEachRow row in the body, never into the query string.
//!
//! The service reads shirudo.enrollments for one key at a time and
//! inserts into shirudo.enrollment_records, shirudo.nodes and
//! shirudo.enrollments. It needs no other grant.

use std::fmt::Write as _;
use std::sync::Arc;
use std::time::Duration;

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper::{Request, Uri};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use zeroize::Zeroizing;

/// The lookup returns one short row, an insert nothing. An error text
/// is cut to this.
const RESPONSE_MAX: usize = 64 * 1024;

const LOOKUP: &str = "SELECT ak_name, ek_name, node_id FROM shirudo.enrollments FINAL \
     WHERE ak_name = {ak:String} FORMAT JSONEachRow";

/// As jobs/enroll-put raises a key's trust. The node ID sorts after
/// epoch 0, where an operator's rename goes, so the rename still wins.
/// Run again, the insert changes nothing.
const INSERT_NODE: &str = "INSERT INTO shirudo.nodes (ak_name, node_id, trust) \
     SELECT ak_name, argMinStateIf(node_id, toDateTime64(0.001, 3), node_id != ''), 'enrolled' \
     FROM input('ak_name String, node_id String') GROUP BY ak_name FORMAT JSONEachRow";

const INSERT_BINDING: &str =
    "INSERT INTO shirudo.enrollments (ak_name, ek_name, node_id, source) FORMAT JSONEachRow";

const INSERT_RECORD: &str = "INSERT INTO shirudo.enrollment_records \
     (verdict, reason, provider, ak_name, ek_name, ek_public, ek_certificate, node_id, source, \
     subject, account, region, image_id, boot_id, nonce, credential, report, answer, answer_sha256) \
     FORMAT JSONEachRow";

#[derive(Debug)]
pub struct ChError(pub String);

impl std::fmt::Display for ChError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// A key's binding, the row of shirudo.enrollments.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Binding {
    pub ak_name: String,
    pub ek_name: String,
    pub node_id: String,
    pub source: String,
}

#[derive(Deserialize)]
struct BoundRow {
    ak_name: String,
    ek_name: String,
    node_id: String,
}

#[derive(Serialize)]
struct NodeRow<'a> {
    ak_name: &'a str,
    node_id: &'a str,
}

/// A row of shirudo.enrollment_records, without `at`, which the table
/// sets. The credential is wiped when the record is dropped.
#[derive(Clone, Default, Serialize)]
pub struct Record {
    /// `enrolled` or `refused`.
    pub verdict: &'static str,
    pub reason: &'static str,
    pub provider: &'static str,
    pub ak_name: String,
    pub ek_name: String,
    pub ek_public: String,
    pub ek_certificate: String,
    pub node_id: String,
    pub source: String,
    pub subject: String,
    pub account: String,
    pub region: String,
    pub image_id: String,
    pub boot_id: String,
    pub nonce: String,
    pub credential: Zeroizing<String>,
    pub report: String,
    pub answer: String,
    pub answer_sha256: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The key was not bound. It is now, and its record is written.
    New,
    /// The key is bound just so already. Nothing was written.
    Repeat,
    /// The key is bound otherwise.
    Rebound,
}

/// An object that is both halves of a connection, plain or TLS.
trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}

pub struct ClickHouse {
    host: String,
    port: u16,
    /// The Host header.
    authority: String,
    /// The URL's path, to which the query string is added.
    path: String,
    tls: Option<Arc<rustls::ClientConfig>>,
    user: Option<String>,
    key: Option<Zeroizing<String>>,
    timeout: Duration,
    /// One enrollment decides and writes at a time, so that two answers
    /// for one key cannot both read "not bound" and bind it twice. This
    /// holds for one instance of the service, which is what v1 runs.
    binding: Mutex<()>,
}

/// Percent-encodes a query string value, keeping only unreserved
/// characters.
fn encode_into(out: &mut String, value: &str) {
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
}

/// A String parameter in the escaped form ClickHouse reads a
/// `param_<name>` value in.
fn escape_param(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\0' => out.push_str("\\0"),
            _ => out.push(c),
        }
    }
    out
}

/// The TLS configuration for an `https` ClickHouse: TLS 1.3 against the
/// PEM roots in `ca_pem`, or the system's roots when None.
pub fn tls_config(ca_pem: Option<&[u8]>) -> Result<Arc<rustls::ClientConfig>, String> {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;

    let mut roots = rustls::RootCertStore::empty();
    match ca_pem {
        Some(pem) => {
            for cert in CertificateDer::pem_slice_iter(pem) {
                let cert = cert.map_err(|e| format!("CLICKHOUSE_CA_FILE: {e}"))?;
                roots
                    .add(cert)
                    .map_err(|e| format!("CLICKHOUSE_CA_FILE: {e}"))?;
            }
        }
        None => {
            for cert in rustls_native_certs::load_native_certs().certs {
                // A system store may hold a certificate rustls cannot
                // use. The others still stand.
                let _ = roots.add(cert);
            }
        }
    }
    if roots.is_empty() {
        return Err("no root certificate to check ClickHouse against".into());
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

impl ClickHouse {
    /// A client for the HTTP interface at `url`, `http` or `https`. The
    /// URL carries no credentials: they would show in the process list.
    pub fn new(
        url: &str,
        user: Option<String>,
        key: Option<Zeroizing<String>>,
        tls: Option<Arc<rustls::ClientConfig>>,
    ) -> Result<ClickHouse, String> {
        let uri: Uri = url.parse().map_err(|_| format!("{url} is not a URL"))?;
        let https = match uri.scheme_str() {
            Some("http") => false,
            Some("https") => true,
            _ => return Err(format!("{url} is neither http nor https")),
        };
        let authority = uri
            .authority()
            .ok_or_else(|| format!("{url} names no host"))?;
        if authority.as_str().contains('@') {
            return Err(
                "the ClickHouse URL must not carry credentials; set CLICKHOUSE_USER and CLICKHOUSE_KEY_FILE".into(),
            );
        }
        if uri.query().is_some() {
            return Err("the ClickHouse URL must not carry a query string".into());
        }
        if https && tls.is_none() {
            return Err("an https ClickHouse URL needs a TLS configuration".into());
        }
        let host = authority
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        Ok(ClickHouse {
            host,
            port: authority
                .port_u16()
                .unwrap_or(if https { 8443 } else { 8123 }),
            authority: authority.to_string(),
            path: uri.path().to_string(),
            tls: if https { tls } else { None },
            user,
            key,
            timeout: Duration::from_secs(10),
            binding: Mutex::new(()),
        })
    }

    async fn connect(&self) -> Result<Box<dyn Stream>, ChError> {
        let tcp = TcpStream::connect((self.host.as_str(), self.port))
            .await
            .map_err(|e| ChError(format!("cannot connect to ClickHouse: {e}")))?;
        let _ = tcp.set_nodelay(true);
        let Some(tls) = &self.tls else {
            return Ok(Box::new(tcp));
        };
        let name = ServerName::try_from(self.host.clone())
            .map_err(|_| ChError("the ClickHouse host is not a TLS server name".into()))?;
        let stream = tokio_rustls::TlsConnector::from(tls.clone())
            .connect(name, tcp)
            .await
            .map_err(|e| ChError(format!("TLS with ClickHouse failed: {e}")))?;
        Ok(Box::new(stream))
    }

    /// Posts one query and returns the response body of a 200.
    async fn post(
        &self,
        query: &str,
        params: &[(&str, &str)],
        body: Vec<u8>,
    ) -> Result<String, ChError> {
        let mut target = self.path.clone();
        // A SELECT's status is only final once the query has run.
        target.push_str("?wait_end_of_query=1&query=");
        encode_into(&mut target, query);
        for (name, value) in params {
            target.push_str("&param_");
            encode_into(&mut target, name);
            target.push('=');
            encode_into(&mut target, &escape_param(value));
        }
        let mut request = Request::post(target)
            .header(hyper::header::HOST, &self.authority)
            .header(hyper::header::CONTENT_TYPE, "text/plain")
            // ClickHouse answers 411 to a POST without a length, and
            // hyper leaves the header out for an empty body.
            .header(hyper::header::CONTENT_LENGTH, body.len())
            .header(hyper::header::CONNECTION, "close");
        if let Some(user) = &self.user {
            request = request.header("X-ClickHouse-User", user);
        }
        if let Some(key) = &self.key {
            let mut value = hyper::header::HeaderValue::from_str(key)
                .map_err(|_| ChError("the ClickHouse key is not a header value".into()))?;
            // Keeps the key out of any debug print of the request.
            value.set_sensitive(true);
            request = request.header("X-ClickHouse-Key", value);
        }
        let request = request
            .body(Full::new(Bytes::from(body)))
            .map_err(|e| ChError(format!("cannot build the request: {e}")))?;

        let exchange = async {
            let stream = self.connect().await?;
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(TokioIo::new(stream))
                    .await
                    .map_err(|e| ChError(format!("ClickHouse: {e}")))?;
            let driver = tokio::spawn(connection);
            let result = async {
                let response = sender
                    .send_request(request)
                    .await
                    .map_err(|e| ChError(format!("ClickHouse: {e}")))?;
                let status = response.status();
                let failed = response
                    .headers()
                    .contains_key("X-ClickHouse-Exception-Code");
                let body = Limited::new(response.into_body(), RESPONSE_MAX)
                    .collect()
                    .await
                    .map_err(|e| ChError(format!("ClickHouse response: {e}")))?
                    .to_bytes();
                let text = String::from_utf8_lossy(&body).into_owned();
                if !status.is_success() || failed {
                    let line: String = text
                        .lines()
                        .next()
                        .unwrap_or("")
                        .chars()
                        .take(300)
                        .collect();
                    return Err(ChError(format!("ClickHouse answered {status}: {line}")));
                }
                Ok(text)
            }
            .await;
            driver.abort();
            result
        };
        match tokio::time::timeout(self.timeout, exchange).await {
            Ok(result) => result,
            Err(_) => Err(ChError("ClickHouse did not answer in time".into())),
        }
    }

    async fn insert<T: Serialize>(&self, query: &str, row: &T) -> Result<(), ChError> {
        let mut body =
            serde_json::to_vec(row).map_err(|e| ChError(format!("cannot write a row: {e}")))?;
        body.push(b'\n');
        self.post(query, &[], body).await.map(|_| ())
    }

    /// The binding shirudo.enrollments holds for a key, if any.
    async fn lookup(&self, ak_name: &str) -> Result<Option<BoundRow>, ChError> {
        let text = self.post(LOOKUP, &[("ak", ak_name)], Vec::new()).await?;
        let mut rows = text.lines().filter(|line| !line.is_empty());
        let Some(line) = rows.next() else {
            return Ok(None);
        };
        // The table is ordered by ak_name, so FINAL leaves one row.
        if rows.next().is_some() {
            return Err(ChError(
                "shirudo.enrollments holds two rows for one key".into(),
            ));
        }
        let row: BoundRow = serde_json::from_str(line)
            .map_err(|e| ChError(format!("unreadable row of shirudo.enrollments: {e}")))?;
        if row.ak_name != ak_name {
            return Err(ChError(
                "shirudo.enrollments answered for another key".into(),
            ));
        }
        Ok(Some(row))
    }

    /// Appends a row to shirudo.enrollment_records.
    pub async fn record(&self, record: &Record) -> Result<(), ChError> {
        self.insert(INSERT_RECORD, record).await
    }

    /// Enrolls a binding the way jobs/enroll-put does for a builder's
    /// file. `enrolled` is the record of a new binding, `rebound` the
    /// one of a key that is bound otherwise.
    ///
    /// A new binding is written as record, node, binding. The binding
    /// goes last because it is what a later run reads: until it is in,
    /// the next answer for the key is a new binding again and writes
    /// all three. So a failed insert is retried and never leaves a
    /// binding without its record. The price is that an attempt which
    /// wrote its record and then failed leaves that row behind, and
    /// the retry adds a second enrolled row for the key. Both rows
    /// verify offline, and the table is append-only, so that is
    /// accepted.
    pub async fn enroll(
        &self,
        binding: &Binding,
        enrolled: &Record,
        rebound: &Record,
    ) -> Result<Outcome, ChError> {
        let _one_at_a_time = self.binding.lock().await;
        match self.lookup(&binding.ak_name).await? {
            Some(row) if row.ek_name == binding.ek_name && row.node_id == binding.node_id => {
                Ok(Outcome::Repeat)
            }
            Some(_) => {
                // The refusal stands whether or not its record is kept.
                if let Err(e) = self.record(rebound).await {
                    tracing::warn!(ak_name = %binding.ak_name, error = %e, "cannot record a rebound refusal");
                }
                Ok(Outcome::Rebound)
            }
            None => {
                self.record(enrolled).await?;
                let node = NodeRow {
                    ak_name: &binding.ak_name,
                    node_id: &binding.node_id,
                };
                self.insert(INSERT_NODE, &node).await?;
                self.insert(INSERT_BINDING, binding).await?;
                Ok(Outcome::New)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_values_are_percent_encoded() {
        let mut out = String::new();
        encode_into(&mut out, "a b&c=d/{ak:String}\u{00e9}~-_.");
        assert_eq!(out, "a%20b%26c%3Dd%2F%7Bak%3AString%7D%C3%A9~-_.");
    }

    #[test]
    fn parameters_are_escaped_as_clickhouse_reads_them() {
        assert_eq!(escape_param("000bab"), "000bab");
        assert_eq!(escape_param("a\\b\tc\nd\re\0f"), "a\\\\b\\tc\\nd\\re\\0f");
        assert_eq!(escape_param("it's"), "it's");
    }

    #[test]
    fn urls() {
        let plain = ClickHouse::new("http://10.0.2.2:18125", None, None, None).unwrap();
        assert_eq!(
            (plain.host.as_str(), plain.port, plain.path.as_str()),
            ("10.0.2.2", 18125, "/")
        );
        let default = ClickHouse::new("http://clickhouse.test/", None, None, None).unwrap();
        assert_eq!(default.port, 8123);
        let v6 = ClickHouse::new("http://[::1]:8123/", None, None, None).unwrap();
        assert_eq!(v6.host, "::1");
        for bad in [
            "clickhouse.test:8123",
            "ftp://clickhouse.test/",
            "http://user:secret@clickhouse.test/",
            "http://clickhouse.test/?user=x",
            "https://clickhouse.test/",
            "",
        ] {
            assert!(ClickHouse::new(bad, None, None, None).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_record_is_one_row_of_the_table() {
        let record = Record {
            verdict: "refused",
            reason: "verify",
            provider: "tpm",
            report: "verdict: fail\n".into(),
            ..Record::default()
        };
        let row: serde_json::Value = serde_json::to_value(&record).unwrap();
        let columns: Vec<&str> = INSERT_RECORD
            .split(['(', ')'])
            .nth(1)
            .unwrap()
            .split(',')
            .map(str::trim)
            .collect();
        // Every column the insert names is a key of the row, and no
        // other key is there for ClickHouse to skip in silence.
        let keys: Vec<&str> = row
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        let mut sorted = columns.clone();
        sorted.sort_unstable();
        assert_eq!(keys, sorted);
        assert_eq!(row["verdict"], "refused");
    }
}
