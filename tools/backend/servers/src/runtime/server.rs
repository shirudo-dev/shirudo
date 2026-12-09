// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The HTTPS front: TLS 1.3 with hybrid ML-KEM key exchange only, as
//! tls_curl_policy() has the target ask for, then HTTP/1.1 with every
//! read bounded in size and time before a handler sees it. A service
//! gives the front its routes and serves the calls the front hands it.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::header::{CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, HeaderValue, WWW_AUTHENTICATE};
use hyper::http::request::Parts;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde::Serialize;
use tokio::net::TcpListener;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{Semaphore, watch};
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};

use crate::runtime::limit::RateLimiter;

/// Connections served at once. Beyond it a new one waits in the
/// kernel's backlog.
const CONNECTIONS_MAX: usize = 1024;
/// What a connection buffers of a request. A body a route allows to be
/// larger than this is a large one.
const BUFFER_MAX: usize = 64 * 1024;
/// Large bodies read at once. An enrollment answer may be 8 MiB, so
/// this bounds the memory that bodies hold.
const LARGE_BODIES_MAX: usize = 32;
/// How long open connections get to finish after SIGTERM.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// How long a peer gets for each step of a request. A peer that sends
/// nothing, or a byte at a time, holds a connection for no longer.
#[derive(Clone, Copy, Debug)]
pub struct Timeouts {
    /// The TLS handshake.
    pub handshake: Duration,
    /// A request's head, from its first byte.
    pub header: Duration,
    /// A request's body. An answer of 8 MiB fits at 300 KiB a second.
    pub body: Duration,
}

impl Default for Timeouts {
    fn default() -> Timeouts {
        Timeouts {
            handshake: Duration::from_secs(10),
            header: Duration::from_secs(10),
            body: Duration::from_secs(30),
        }
    }
}

/// The TLS policy: version 1.3, and the two hybrid groups, nothing a
/// quantum computer could later read.
pub fn tls_provider() -> rustls::crypto::CryptoProvider {
    use rustls::crypto::aws_lc_rs::kx_group::{SECP256R1MLKEM768, X25519MLKEM768};

    rustls::crypto::CryptoProvider {
        kx_groups: vec![X25519MLKEM768, SECP256R1MLKEM768],
        ..rustls::crypto::aws_lc_rs::default_provider()
    }
}

/// The server's TLS configuration from a PEM certificate chain and key.
pub fn tls_config(cert_pem: &[u8], key_pem: &[u8]) -> Result<Arc<rustls::ServerConfig>, String> {
    let certs = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("certificate: {e}"))?;
    if certs.is_empty() {
        return Err("certificate: no certificate in the file".into());
    }
    let key = PrivateKeyDer::from_pem_slice(key_pem).map_err(|e| format!("key: {e}"))?;
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(tls_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| e.to_string())?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    // A resumed session would skip the key exchange this policy is
    // about. Tickets would save little: a node makes two requests to
    // enroll, and asks for its tree from a new process each time.
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    Ok(Arc::new(config))
}

/// An HTTP status and a body.
#[derive(Debug, PartialEq, Eq)]
pub struct Reply {
    pub status: u16,
    pub json: bool,
    pub body: Vec<u8>,
    /// The scheme a 401 asks the caller for.
    pub authenticate: Option<&'static str>,
}

impl Reply {
    /// A reply without a document: 400, 429, 5xx. The peer acts on the
    /// status alone.
    pub fn plain(status: u16, text: &str) -> Reply {
        Reply {
            status,
            json: false,
            body: format!("{text}\n").into_bytes(),
            authenticate: None,
        }
    }

    /// The reply to a call without a token the service accepts. It
    /// says which kind of token to send and never what was wrong with
    /// the one that came.
    pub fn unauthorized() -> Reply {
        Reply {
            authenticate: Some("Bearer"),
            ..Reply::plain(401, "unauthorized")
        }
    }

    /// A reply that carries a JSON document.
    pub fn document<T: Serialize>(status: u16, document: &T) -> Reply {
        match serde_json::to_vec(document) {
            Ok(body) => Reply {
                status,
                json: true,
                body,
                authenticate: None,
            },
            Err(_) => Reply::plain(500, "internal error"),
        }
    }
}

/// What a service does with a request, decided from its head alone.
pub enum Route<C> {
    /// A call the service takes, and the most bytes its body may hold.
    Call(C, usize),
    /// A path the service has, asked for with another method.
    WrongMethod,
    /// No path of the service.
    Unknown,
}

impl<C> Route<C> {
    /// The same route, with the call `f` makes of it.
    pub fn map<D>(self, f: impl FnOnce(C) -> D) -> Route<D> {
        match self {
            Route::Call(call, cap) => Route::Call(f(call), cap),
            Route::WrongMethod => Route::WrongMethod,
            Route::Unknown => Route::Unknown,
        }
    }
}

/// The requests a service takes behind the front. The front answers
/// `GET /healthz` itself.
pub trait Routes: Send + Sync + 'static {
    /// A request the service takes, as `route` read it from the head.
    type Call: Send;

    /// What one source address may send: requests at once, and how
    /// many it regains each minute.
    fn budget(&self) -> (u32, u32);

    /// Finds the call a request's head asks for. Nothing has been
    /// counted against the peer's budget yet.
    fn route(&self, head: &Parts) -> Route<Self::Call>;

    /// Serves a call once the front has read its body.
    fn call(
        &self,
        peer: IpAddr,
        call: Self::Call,
        body: Bytes,
    ) -> impl Future<Output = Reply> + Send;
}

struct Front<R> {
    routes: Arc<R>,
    limiter: RateLimiter,
    large_bodies: Semaphore,
    timeouts: Timeouts,
}

fn respond(reply: Reply, close: bool) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from(reply.body)));
    *response.status_mut() =
        StatusCode::from_u16(reply.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let kind = if reply.json {
        "application/json"
    } else {
        "text/plain; charset=utf-8"
    };
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(kind));
    if let Some(scheme) = reply.authenticate {
        response
            .headers_mut()
            .insert(WWW_AUTHENTICATE, HeaderValue::from_static(scheme));
    }
    if close {
        response
            .headers_mut()
            .insert(CONNECTION, HeaderValue::from_static("close"));
    }
    response
}

enum BodyError {
    TooLarge,
    Timeout,
    Broken,
}

/// Reads a body of at most `cap` bytes. A declared length over the cap
/// is refused before a byte of the body is read, and one that was not
/// declared is cut off at the cap.
async fn read_body(
    head: &Parts,
    body: Incoming,
    cap: usize,
    limit: Duration,
) -> Result<Bytes, BodyError> {
    if let Some(length) = head.headers.get(CONTENT_LENGTH) {
        let length = length.to_str().ok().and_then(|s| s.parse::<u64>().ok());
        match length {
            Some(length) if length <= cap as u64 => {}
            Some(_) => return Err(BodyError::TooLarge),
            None => return Err(BodyError::Broken),
        }
    }
    let limited = Limited::new(body, cap);
    match tokio::time::timeout(limit, limited.collect()).await {
        Err(_) => Err(BodyError::Timeout),
        Ok(Ok(body)) => Ok(body.to_bytes()),
        Ok(Err(e)) if e.is::<http_body_util::LengthLimitError>() => Err(BodyError::TooLarge),
        Ok(Err(_)) => Err(BodyError::Broken),
    }
}

async fn route<R: Routes>(
    front: Arc<Front<R>>,
    peer: IpAddr,
    request: Request<Incoming>,
) -> Response<Full<Bytes>> {
    let (head, body) = request.into_parts();
    let path = head.uri.path().to_string();
    let (call, cap) = match (&head.method, path.as_str()) {
        (&Method::GET, "/healthz") => return respond(Reply::plain(200, "ok"), false),
        (_, "/healthz") => return respond(Reply::plain(405, "method not allowed"), true),
        _ => match front.routes.route(&head) {
            Route::Call(call, cap) => (call, cap),
            Route::WrongMethod => return respond(Reply::plain(405, "method not allowed"), true),
            Route::Unknown => return respond(Reply::plain(404, "not found"), true),
        },
    };
    // By who sends, before anything the request says is read.
    if !front.limiter.allow(peer, Instant::now()) {
        debug!(%peer, "over the per-address limit");
        return respond(Reply::plain(429, "too many requests"), true);
    }
    let _reading = if cap > BUFFER_MAX {
        match front.large_bodies.try_acquire() {
            Ok(permit) => Some(permit),
            Err(_) => return respond(Reply::plain(429, "too many requests"), true),
        }
    } else {
        None
    };
    let body = match read_body(&head, body, cap, front.timeouts.body).await {
        Ok(body) => body,
        // The rest of the body is not read, so the connection ends.
        Err(BodyError::TooLarge) => return respond(Reply::plain(413, "body too large"), true),
        Err(BodyError::Timeout) => return respond(Reply::plain(408, "body too slow"), true),
        Err(BodyError::Broken) => return respond(Reply::plain(400, "malformed request"), true),
    };
    let reply = front.routes.call(peer, call, body).await;
    if !matches!(reply.status, 200 | 201) {
        debug!(%peer, path, status = reply.status, "refused");
    }
    respond(reply, false)
}

/// Resolves at SIGTERM or SIGINT, which is when a service stops
/// serving.
pub fn terminated() -> Result<impl Future<Output = ()>, String> {
    let mut term =
        signal(SignalKind::terminate()).map_err(|e| format!("cannot wait for SIGTERM: {e}"))?;
    let mut int =
        signal(SignalKind::interrupt()).map_err(|e| format!("cannot wait for SIGINT: {e}"))?;
    Ok(async move {
        tokio::select! {
            _ = term.recv() => {}
            _ = int.recv() => {}
        }
    })
}

/// Serves until `shutdown` resolves, then lets open connections finish
/// for a moment.
pub async fn serve<R, F>(
    listener: TcpListener,
    tls: Arc<rustls::ServerConfig>,
    routes: Arc<R>,
    timeouts: Timeouts,
    shutdown: F,
) where
    R: Routes,
    F: Future<Output = ()>,
{
    let (burst, per_minute) = routes.budget();
    let front = Arc::new(Front {
        limiter: RateLimiter::new(burst, per_minute),
        large_bodies: Semaphore::new(LARGE_BODIES_MAX),
        timeouts,
        routes,
    });
    let acceptor = TlsAcceptor::from(tls);
    let connections = Arc::new(Semaphore::new(CONNECTIONS_MAX));
    let (stop, stopping) = watch::channel(false);
    tokio::pin!(shutdown);

    loop {
        let permit = tokio::select! {
            permit = connections.clone().acquire_owned() => permit,
            _ = &mut shutdown => break,
        };
        let Ok(permit) = permit else { break };
        let (tcp, peer): (_, SocketAddr) = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok(accepted) => accepted,
                Err(e) => {
                    // Out of descriptors, most likely. Do not spin.
                    warn!(error = %e, "accept failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
            _ = &mut shutdown => break,
        };
        let front = front.clone();
        let acceptor = acceptor.clone();
        let mut stopping = stopping.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _ = tcp.set_nodelay(true);
            let stream = match tokio::time::timeout(timeouts.handshake, acceptor.accept(tcp)).await
            {
                Ok(Ok(stream)) => stream,
                Ok(Err(e)) => {
                    debug!(%peer, error = %e, "TLS handshake failed");
                    return;
                }
                Err(_) => {
                    debug!(%peer, "TLS handshake timed out");
                    return;
                }
            };
            let ip = peer.ip();
            let service = service_fn(move |request| {
                let front = front.clone();
                async move { Ok::<_, std::convert::Infallible>(route(front, ip, request).await) }
            });
            let connection = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(timeouts.header)
                .max_buf_size(BUFFER_MAX)
                .serve_connection(TokioIo::new(stream), service);
            tokio::pin!(connection);
            tokio::select! {
                result = connection.as_mut() => {
                    if let Err(e) = result {
                        debug!(%peer, error = %e, "connection ended");
                    }
                }
                _ = stopping.changed() => {
                    connection.as_mut().graceful_shutdown();
                    let _ = connection.await;
                }
            }
        });
    }

    info!("shutting down");
    let _ = stop.send(true);
    // Every connection holds a permit until it is done.
    let all = connections.acquire_many(CONNECTIONS_MAX as u32);
    if tokio::time::timeout(DRAIN_TIMEOUT, all).await.is_err() {
        warn!("open connections did not finish in time");
    }
}
