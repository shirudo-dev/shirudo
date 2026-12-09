// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! Where a service gets its issuer's public keys: a file read once at
//! start, or a URL it fetches at start and again later, for an issuer
//! that changes its keys on its own, as an identity provider does.
//!
//! A fetched set is trusted for what the TLS certificate of its server
//! says: the service checks the server against `tokens.keys_ca_file`,
//! or the system's roots, and takes no key from anywhere else. A fetch
//! that fails leaves the keys the service has.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use http_body_util::{BodyExt, Empty, Limited};
use hyper::body::Bytes;
use hyper::{Request, Uri};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::time::Instant;
use tracing::{info, warn};

use super::jwt::{KEYS_FILE_MAX, KeyRing, Keys};
use super::tokens::Tokens;
use crate::runtime::clickhouse::client_tls;

/// The least time between two fetches, so that tokens under a `kid`
/// nobody has cost the issuer one request a minute.
const FETCH_APART: Duration = Duration::from_secs(60);
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);

trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}

/// A URL of the issuer's JWK set, and how to fetch it.
pub struct KeySource {
    url: String,
    host: String,
    port: u16,
    authority: String,
    target: String,
    tls: Option<Arc<rustls::ClientConfig>>,
    refresh: Duration,
    apart: Duration,
}

impl KeySource {
    /// Checks a policy's `tokens.keys_url`: `https`, a host, no
    /// credentials. The source it gives fetches nothing until it has a
    /// TLS configuration.
    pub fn parse(url: &str) -> Result<KeySource, String> {
        let source = KeySource::at(url)?;
        if !url.starts_with("https://") {
            return Err("tokens.keys_url is not an https URL".into());
        }
        Ok(source)
    }

    /// A source at an `http` or `https` URL. A policy names only the
    /// second.
    pub fn at(url: &str) -> Result<KeySource, String> {
        let bad = || "tokens.keys_url is not an https URL".to_string();
        let uri: Uri = url.parse().map_err(|_| bad())?;
        let https = match uri.scheme_str() {
            Some("http") => false,
            Some("https") => true,
            _ => return Err(bad()),
        };
        let authority = uri.authority().ok_or_else(bad)?;
        if authority.as_str().contains('@') {
            return Err("tokens.keys_url must not carry credentials".into());
        }
        let host = authority
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        Ok(KeySource {
            url: url.to_string(),
            host,
            port: authority.port_u16().unwrap_or(if https { 443 } else { 80 }),
            authority: authority.to_string(),
            target: uri
                .path_and_query()
                .map_or_else(|| "/".to_string(), |target| target.to_string()),
            tls: None,
            refresh: Duration::from_secs(300),
            apart: FETCH_APART,
        })
    }

    /// The same source, checking its server with `tls`.
    pub fn with_tls(mut self, tls: Arc<rustls::ClientConfig>) -> KeySource {
        self.tls = Some(tls);
        self
    }

    /// The same source, fetched every `refresh` and, when a token
    /// names a key the service lacks, no sooner than `apart` after the
    /// fetch before.
    pub fn every(mut self, refresh: Duration, apart: Duration) -> KeySource {
        self.refresh = refresh;
        self.apart = apart;
        self
    }

    async fn connect(&self) -> Result<Box<dyn Stream>, String> {
        let tcp = TcpStream::connect((self.host.as_str(), self.port))
            .await
            .map_err(|e| format!("cannot connect: {e}"))?;
        let Some(tls) = &self.tls else {
            return Ok(Box::new(tcp));
        };
        let name = ServerName::try_from(self.host.clone())
            .map_err(|_| "the host is not a TLS server name".to_string())?;
        let stream = tokio_rustls::TlsConnector::from(tls.clone())
            .connect(name, tcp)
            .await
            .map_err(|e| format!("TLS failed: {e}"))?;
        Ok(Box::new(stream))
    }

    async fn get(&self) -> Result<Bytes, String> {
        let request = Request::get(&self.target)
            .header(hyper::header::HOST, &self.authority)
            .header(hyper::header::ACCEPT, "application/json")
            .header(hyper::header::CONNECTION, "close")
            .body(Empty::<Bytes>::new())
            .map_err(|e| format!("cannot build the request: {e}"))?;
        let stream = self.connect().await?;
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|e| e.to_string())?;
        let driver = tokio::spawn(connection);
        let result = async {
            let response = sender
                .send_request(request)
                .await
                .map_err(|e| e.to_string())?;
            let status = response.status();
            if !status.is_success() {
                return Err(format!("answered {status}"));
            }
            Limited::new(response.into_body(), KEYS_FILE_MAX)
                .collect()
                .await
                .map(|body| body.to_bytes())
                .map_err(|e| format!("its answer: {e}"))
        }
        .await;
        driver.abort();
        result
    }

    /// Fetches the set and reads the keys of it the service takes.
    pub async fn fetch(&self) -> Result<Keys, String> {
        let body = match tokio::time::timeout(FETCH_TIMEOUT, self.get()).await {
            Ok(body) => body.map_err(|e| format!("keys {}: {e}", self.url))?,
            Err(_) => return Err(format!("keys {}: no answer in time", self.url)),
        };
        Keys::parse_fetched(&body).map_err(|e| format!("keys {}: {e}", self.url))
    }

    /// Keeps `ring` at what the URL holds: fetches every `refresh`, and
    /// sooner when a token names a key the ring lacks. Never returns.
    pub async fn keep(self, ring: KeyRing) {
        let mut fetched = Instant::now();
        loop {
            tokio::select! {
                () = tokio::time::sleep_until(fetched + self.refresh) => {}
                () = ring.wanted() => tokio::time::sleep_until(fetched + self.apart).await,
            }
            match self.fetch().await {
                Ok(keys) => {
                    info!(keys = keys.len(), "fetched the issuer's keys");
                    ring.replace(keys);
                }
                Err(why) => warn!(why, "kept the issuer's keys: the fetch failed"),
            }
            fetched = Instant::now();
        }
    }
}

fn read(path: &str, max: usize) -> Result<Vec<u8>, String> {
    let bytes = std::fs::read(Path::new(path)).map_err(|e| format!("cannot read {path}: {e}"))?;
    if bytes.len() > max {
        return Err(format!("{path} is larger than {max} bytes"));
    }
    Ok(bytes)
}

/// The keys a service starts with, and for a policy with `keys_url`
/// the source to keep them from. A service that cannot get its keys
/// does not start.
pub async fn load(tokens: &Tokens) -> Result<(Keys, Option<KeySource>), String> {
    if let Some(file) = &tokens.keys_file {
        let keys =
            Keys::parse(&read(file, KEYS_FILE_MAX)?).map_err(|e| format!("keys {file}: {e}"))?;
        return Ok((keys, None));
    }
    let url = tokens.keys_url.as_deref().unwrap_or_default();
    let ca = match &tokens.keys_ca_file {
        Some(file) => Some(read(file, 16 << 20)?),
        None => None,
    };
    let tls = client_tls("tokens.keys_ca_file", "the issuer", ca.as_deref())?;
    let source = KeySource::parse(url)?
        .with_tls(tls)
        .every(Duration::from_secs(tokens.keys_refresh_s), FETCH_APART);
    let keys = source.fetch().await?;
    Ok((keys, Some(source)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::operator::issuer::{SigningKey, jwks};
    use crate::operator::jwt::{Refusal, Verifier};
    use serde_json::json;
    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    const NOW: u64 = 1_800_000_000;

    /// An issuer's key URL: answers every request with the status and
    /// body it holds, and counts them.
    struct Published {
        answer: Mutex<(u16, String)>,
        requests: Mutex<u32>,
    }

    impl Published {
        async fn serve(body: String) -> (Arc<Published>, String) {
            let published = Arc::new(Published {
                answer: Mutex::new((200, body)),
                requests: Mutex::new(0),
            });
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}/dex/keys", listener.local_addr().unwrap());
            let serving = published.clone();
            tokio::spawn(async move {
                loop {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    let mut head = [0u8; 2048];
                    let read = stream.read(&mut head).await.unwrap();
                    assert!(head[..read].starts_with(b"GET /dex/keys HTTP/1.1\r\n"));
                    *serving.requests.lock().unwrap() += 1;
                    let (status, body) = serving.answer.lock().unwrap().clone();
                    let reply = format!(
                        "HTTP/1.1 {status} X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    stream.write_all(reply.as_bytes()).await.unwrap();
                }
            });
            (published, url)
        }

        fn set(&self, status: u16, body: String) {
            *self.answer.lock().unwrap() = (status, body);
        }

        fn requests(&self) -> u32 {
            *self.requests.lock().unwrap()
        }
    }

    fn tokens() -> Tokens {
        Tokens {
            issuer: "https://issuer.example".into(),
            audience: "shirudo-tree".into(),
            keys_file: None,
            keys_url: Some("https://issuer.example/keys".into()),
            keys_ca_file: None,
            keys_refresh_s: 300,
            max_lifetime_s: 3600,
            leeway_s: 60,
            operator_claim: "sub".into(),
            tenant_from: Default::default(),
        }
    }

    fn token(key: &SigningKey, kid: &str) -> String {
        let claims = json!({"iss": "https://issuer.example", "aud": "shirudo-tree", "iat": NOW,
                            "exp": NOW + 600, "sub": "alice", "tenant": "acme"});
        key.token(kid, &claims)
    }

    async fn until(what: &str, done: impl Fn() -> bool) {
        for _ in 0..500 {
            if done() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("{what}");
    }

    #[test]
    fn a_key_url_is_https_with_a_host_and_no_credentials() {
        for good in [
            "https://dex.example.com/keys",
            "https://dex.example.com:5556/dex/keys",
            "https://[::1]:5556/keys",
        ] {
            assert!(KeySource::parse(good).is_ok(), "{good}");
        }
        for bad in [
            "http://dex.example.com/keys",
            "https://user:secret@dex.example.com/keys",
            "dex.example.com/keys",
            "file:///etc/keys.json",
            "/etc/keys.json",
            "",
        ] {
            assert!(KeySource::parse(bad).is_err(), "{bad:?}");
        }
        assert!(KeySource::at("http://127.0.0.1:1/keys").is_ok());
    }

    #[tokio::test]
    async fn a_fetch_reads_the_keys_the_service_takes() {
        let ed = SigningKey::generate_ed25519().unwrap();
        // As a provider publishes them: a key of another kind and
        // members a key file would be refused for.
        let mut set: serde_json::Value = serde_json::from_str(&jwks(&[("ed", &ed)])).unwrap();
        set["keys"][0]["x5t"] = json!("unknown-member");
        set["keys"]
            .as_array_mut()
            .unwrap()
            .push(json!({"kty": "RSA", "kid": "rsa", "n": "AQAB", "e": "AQAB"}));
        let (published, url) = Published::serve(set.to_string()).await;
        let source = KeySource::at(&url).unwrap();
        assert_eq!(source.fetch().await.unwrap().len(), 1);

        for (status, body) in [
            (500, set.to_string()),
            (200, "not json".to_string()),
            (200, r#"{"keys": []}"#.to_string()),
            (200, {
                let mut private = set.clone();
                private["keys"][0]["d"] = json!("AQAB");
                private.to_string()
            }),
            (
                200,
                r#"{"keys": [{"kty": "RSA", "kid": "rsa", "n": "AQAB", "e": "AQAB"}]}"#.to_string(),
            ),
            (
                200,
                format!(r#"{{"keys": [], "pad": "{}"}}"#, "x".repeat(KEYS_FILE_MAX)),
            ),
        ] {
            published.set(status, body);
            assert!(source.fetch().await.is_err(), "{status}");
        }
        let nobody = KeySource::at("http://127.0.0.1:1/keys").unwrap();
        let why = nobody.fetch().await.err().unwrap();
        assert!(why.contains("cannot connect"), "{why}");
    }

    #[tokio::test]
    async fn a_token_under_a_new_key_has_the_keys_fetched_again() {
        let (old, new) = (
            SigningKey::generate_ed25519().unwrap(),
            SigningKey::generate_p256().unwrap(),
        );
        let (published, url) = Published::serve(jwks(&[("old", &old)])).await;
        let source = KeySource::at(&url)
            .unwrap()
            .every(Duration::from_secs(3600), Duration::from_millis(20));
        let verifier = Verifier::new(&tokens(), source.fetch().await.unwrap());
        tokio::spawn(source.keep(verifier.key_ring()));
        assert!(verifier.verify(&token(&old, "old"), NOW).is_ok());
        assert_eq!(published.requests(), 1);

        // The issuer signs with a new key and still publishes the old.
        published.set(200, jwks(&[("new", &new), ("old", &old)]));
        let rotated = token(&new, "new");
        assert_eq!(verifier.verify(&rotated, NOW), Err(Refusal::UnknownKey));
        until("the new key is fetched", || {
            verifier.verify(&rotated, NOW).is_ok()
        })
        .await;
        assert!(verifier.verify(&token(&old, "old"), NOW).is_ok());
        assert_eq!(published.requests(), 2);

        // A fetch that fails keeps the keys, and one that works drops
        // the key the issuer no longer publishes.
        published.set(503, String::new());
        assert_eq!(
            verifier.verify(&token(&old, "gone"), NOW),
            Err(Refusal::UnknownKey)
        );
        until("the failed fetch", || published.requests() == 3).await;
        assert!(verifier.verify(&rotated, NOW).is_ok());
        published.set(200, jwks(&[("new", &new)]));
        assert_eq!(
            verifier.verify(&token(&old, "gone"), NOW),
            Err(Refusal::UnknownKey)
        );
        until("the old key is dropped", || {
            verifier.verify(&token(&old, "old"), NOW) == Err(Refusal::UnknownKey)
        })
        .await;
        assert!(verifier.verify(&rotated, NOW).is_ok());
    }

    #[tokio::test]
    async fn fetches_are_kept_apart_however_many_tokens_ask() {
        let key = SigningKey::generate_ed25519().unwrap();
        let (published, url) = Published::serve(jwks(&[("known", &key)])).await;
        let source = KeySource::at(&url)
            .unwrap()
            .every(Duration::from_secs(3600), Duration::from_millis(300));
        let verifier = Verifier::new(&tokens(), source.fetch().await.unwrap());
        tokio::spawn(source.keep(verifier.key_ring()));
        for _ in 0..50 {
            assert_eq!(
                verifier.verify(&token(&key, "unknown"), NOW),
                Err(Refusal::UnknownKey)
            );
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        // The one at start, and none yet for the fifty.
        assert_eq!(published.requests(), 1);
        until("the one fetch they asked for", || published.requests() == 2).await;
    }
}
