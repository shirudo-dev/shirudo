// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! ClickHouse over its HTTP interface, as tools/xtop reads it. A query
//! is fixed text: a value goes in as a query parameter (`param_<name>`)
//! or as a JSONEachRow row in the body, never into the query string.
//! Each service keeps its statements with the rows they read and write:
//! the enrollment service in enroll/store.rs, the tree service in
//! tree/store.rs and tenant/store.rs, the upatch service in
//! upatch/store.rs and the SBOM service in sbom/store.rs.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Arc;
use std::time::Duration;

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper::{Request, Uri};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use zeroize::Zeroizing;

/// A lookup returns one short row and an insert nothing. The largest
/// answer is a list of the upatch service: 65 upatches of under 10 KiB
/// each, as ClickHouse writes them. A list of the tree service is 257
/// trees of under 1.5 KiB each, and a list of the SBOM service 257
/// images of under 1 KiB or 1024 findings and their ties, which Trivy
/// keeps far under 1 KiB each. An error text is cut to this.
const RESPONSE_MAX: usize = 1024 * 1024;

#[derive(Debug)]
pub struct ChError(pub String);

impl std::fmt::Display for ChError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// An object that is both halves of a connection, plain or TLS.
trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}

#[derive(Clone)]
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

/// A string as ClickHouse reads one inside an Array or a Map
/// parameter: in single quotes, with a backslash before a quote and a
/// backslash.
fn quote_into(out: &mut String, value: &str) {
    out.push('\'');
    for c in value.chars() {
        if matches!(c, '\'' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('\'');
}

/// The value of an `Array(String)` parameter.
pub fn array_param(items: &[String]) -> String {
    let mut out = String::from("[");
    for (n, item) in items.iter().enumerate() {
        if n > 0 {
            out.push(',');
        }
        quote_into(&mut out, item);
    }
    out.push(']');
    out
}

/// The value of a `Map(String, String)` parameter.
pub fn map_param(map: &BTreeMap<String, String>) -> String {
    let mut out = String::from("{");
    for (n, (key, value)) in map.iter().enumerate() {
        if n > 0 {
            out.push(',');
        }
        quote_into(&mut out, key);
        out.push(':');
        quote_into(&mut out, value);
    }
    out.push('}');
    out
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
    client_tls("CLICKHOUSE_CA_FILE", "ClickHouse", ca_pem)
}

/// The TLS configuration of a client: TLS 1.3 against the PEM roots in
/// `ca_pem`, which `setting` names, or the system's roots when None.
/// `peer` is who the client calls, for the message.
pub fn client_tls(
    setting: &str,
    peer: &str,
    ca_pem: Option<&[u8]>,
) -> Result<Arc<rustls::ClientConfig>, String> {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;

    let mut roots = rustls::RootCertStore::empty();
    match ca_pem {
        Some(pem) => {
            for cert in CertificateDer::pem_slice_iter(pem) {
                let cert = cert.map_err(|e| format!("{setting}: {e}"))?;
                roots.add(cert).map_err(|e| format!("{setting}: {e}"))?;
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
        return Err(format!("no root certificate to check {peer} against"));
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
    pub async fn post(
        &self,
        query: &str,
        params: &[(&str, &str)],
        body: Vec<u8>,
    ) -> Result<String, ChError> {
        self.post_typed(query, params, &[], body).await
    }

    /// As `post`, with parameters of a type other than String beside
    /// the String ones. ClickHouse reads an Array or a Map parameter as
    /// the text of that type and unescapes nothing in it first, so
    /// `typed` values go out as `array_param` and `map_param` wrote
    /// them.
    pub async fn post_typed(
        &self,
        query: &str,
        params: &[(&str, &str)],
        typed: &[(&str, &str)],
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
        for (name, value) in typed {
            target.push_str("&param_");
            encode_into(&mut target, name);
            target.push('=');
            encode_into(&mut target, value);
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

    /// Inserts one row, written as JSONEachRow.
    pub async fn insert<T: Serialize>(&self, query: &str, row: &T) -> Result<(), ChError> {
        let mut body =
            serde_json::to_vec(row).map_err(|e| ChError(format!("cannot write a row: {e}")))?;
        body.push(b'\n');
        self.post(query, &[], body).await.map(|_| ())
    }

    /// The rows a statement returns, each held to its form again as a
    /// `T`.
    pub async fn select<R, T>(
        &self,
        table: &str,
        query: &str,
        params: &[(&str, &str)],
    ) -> Result<Vec<T>, ChError>
    where
        R: DeserializeOwned,
        T: TryFrom<R, Error = ChError>,
    {
        let text = self.post(query, params, Vec::new()).await?;
        parse_rows::<R>(table, &text)?
            .into_iter()
            .map(T::try_from)
            .collect()
    }

    /// The one row a statement returns for a name, if any, held to
    /// its form again as a `T`.
    pub async fn one<R, T>(
        &self,
        table: &str,
        query: &str,
        params: &[(&str, &str)],
    ) -> Result<Option<T>, ChError>
    where
        R: DeserializeOwned,
        T: TryFrom<R, Error = ChError>,
    {
        at_most_one(table, self.select::<R, T>(table, query, params).await?)
    }

    /// One page of a tenant's list: the rows after `after`, as many as
    /// `cut` lets an answer hold.
    pub async fn list<R, T>(
        &self,
        table: &str,
        query: &str,
        tenant: &str,
        after: &str,
        cut: usize,
    ) -> Result<Page<T>, ChError>
    where
        R: DeserializeOwned,
        T: TryFrom<R, Error = ChError>,
    {
        // One more than a reply holds, to know whether more follow.
        let limit = (cut + 1).to_string();
        let params = [("tenant", tenant), ("after", after), ("limit", &limit)];
        Ok(page(self.select::<R, T>(table, query, &params).await?, cut))
    }
}

/// The entries an answer holds: what the caller asks for, and at most
/// `max`, what the policy lets an answer hold.
pub fn cut(limit: Option<usize>, max: usize) -> usize {
    limit.map_or(max, |limit| limit.min(max))
}

/// One reply's worth of a list. `more` says that the tenant has rows
/// after the last of `items`.
#[derive(Debug, PartialEq, Eq)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub more: bool,
}

pub fn parse_rows<T: DeserializeOwned>(table: &str, text: &str) -> Result<Vec<T>, ChError> {
    text.lines()
        .filter(|line| !line.is_empty())
        .map(|line| {
            serde_json::from_str(line)
                .map_err(|e| ChError(format!("unreadable row of shirudo.{table}: {e}")))
        })
        .collect()
}

/// A stored value is held to its form again when it is read. A row
/// someone wrote past the service is an error, never an answer.
pub fn not_ours(table: &str) -> ChError {
    ChError(format!(
        "shirudo.{table} holds a row the service did not write"
    ))
}

/// The one row a name has, if any. The tables are ordered by the names
/// the statements ask for, so FINAL leaves at most one.
pub fn at_most_one<T>(table: &str, mut rows: Vec<T>) -> Result<Option<T>, ChError> {
    if rows.len() > 1 {
        return Err(ChError(format!(
            "shirudo.{table} holds two rows for one name"
        )));
    }
    Ok(rows.pop())
}

/// The first `max` of the rows a list statement returned, which asks
/// for one more than that to learn whether the list goes on.
pub fn page<T>(mut items: Vec<T>, max: usize) -> Page<T> {
    let more = items.len() > max;
    items.truncate(max);
    Page { items, more }
}

pub fn json_of<T: Serialize>(value: &T) -> Result<String, ChError> {
    serde_json::to_string(value).map_err(|e| ChError(format!("cannot write a value: {e}")))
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
    fn lists_and_maps_are_quoted_as_clickhouse_reads_them() {
        let list = |items: &[&str]| items.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(array_param(&[]), "[]");
        assert_eq!(
            array_param(&list(&["us-east-1", "eu-west-1"])),
            "['us-east-1','eu-west-1']"
        );
        assert_eq!(array_param(&list(&["it's", "a\\b"])), "['it\\'s','a\\\\b']");
        assert_eq!(map_param(&BTreeMap::new()), "{}");
        let map = BTreeMap::from([
            ("env".to_string(), "prod".to_string()),
            ("o'neil".to_string(), "a\\b, 'c': d".to_string()),
        ]);
        assert_eq!(
            map_param(&map),
            "{'env':'prod','o\\'neil':'a\\\\b, \\'c\\': d'}"
        );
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
}
