// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The HTTPS front: TLS 1.3 with hybrid ML-KEM key exchange only, as
//! tls_curl_policy() has the target ask for, then HTTP/1.1 with every
//! read bounded in size and time before a handler sees it.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::header::{CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, HeaderValue};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};

use crate::enroll::{Reply, Service};
use crate::limit::RateLimiter;
use crate::proto::{ANSWER_MAX, REQUEST_MAX};

/// Connections served at once. Beyond it a new one waits in the
/// kernel's backlog.
const CONNECTIONS_MAX: usize = 1024;
/// Answers read at once. An answer may be 8 MiB, so this bounds the
/// memory that bodies hold.
const ANSWERS_MAX: usize = 32;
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
    // about, and a node makes two requests in its life.
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    Ok(Arc::new(config))
}

struct Front {
    service: Arc<Service>,
    limiter: RateLimiter,
    answers: Semaphore,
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
    request: Request<Incoming>,
    cap: usize,
    limit: Duration,
) -> Result<Bytes, BodyError> {
    if let Some(length) = request.headers().get(CONTENT_LENGTH) {
        let length = length.to_str().ok().and_then(|s| s.parse::<u64>().ok());
        match length {
            Some(length) if length <= cap as u64 => {}
            Some(_) => return Err(BodyError::TooLarge),
            None => return Err(BodyError::Broken),
        }
    }
    let limited = Limited::new(request.into_body(), cap);
    match tokio::time::timeout(limit, limited.collect()).await {
        Err(_) => Err(BodyError::Timeout),
        Ok(Ok(body)) => Ok(body.to_bytes()),
        Ok(Err(e)) if e.is::<http_body_util::LengthLimitError>() => Err(BodyError::TooLarge),
        Ok(Err(_)) => Err(BodyError::Broken),
    }
}

async fn route(
    front: Arc<Front>,
    peer: IpAddr,
    request: Request<Incoming>,
) -> Response<Full<Bytes>> {
    let path = request.uri().path().to_string();
    let method = request.method().clone();
    let cap = match (&method, path.as_str()) {
        (&Method::GET, "/healthz") => return respond(Reply::plain(200, "ok"), false),
        (&Method::POST, "/v1/enroll") => REQUEST_MAX,
        (&Method::POST, "/v1/enroll/answer") => ANSWER_MAX,
        (_, "/healthz" | "/v1/enroll" | "/v1/enroll/answer") => {
            return respond(Reply::plain(405, "method not allowed"), true);
        }
        _ => return respond(Reply::plain(404, "not found"), true),
    };
    // By who sends, before anything the request says is read.
    if !front.limiter.allow(peer, Instant::now()) {
        debug!(%peer, "over the per-address limit");
        return respond(Reply::plain(429, "too many requests"), true);
    }
    let answer = cap == ANSWER_MAX;
    let _reading = if answer {
        match front.answers.try_acquire() {
            Ok(permit) => Some(permit),
            Err(_) => return respond(Reply::plain(429, "too many requests"), true),
        }
    } else {
        None
    };
    let body = match read_body(request, cap, front.timeouts.body).await {
        Ok(body) => body,
        // The rest of the body is not read, so the connection ends.
        Err(BodyError::TooLarge) => return respond(Reply::plain(413, "body too large"), true),
        Err(BodyError::Timeout) => return respond(Reply::plain(408, "body too slow"), true),
        Err(BodyError::Broken) => return respond(Reply::plain(400, "malformed request"), true),
    };
    let reply = if answer {
        front.service.answer(&body).await
    } else {
        front.service.enroll(&body).await
    };
    if reply.status != 200 {
        debug!(%peer, path, status = reply.status, "refused");
    }
    respond(reply, false)
}

/// Serves until `shutdown` resolves, then lets open connections finish
/// for a moment.
pub async fn serve<F>(
    listener: TcpListener,
    tls: Arc<rustls::ServerConfig>,
    service: Arc<Service>,
    timeouts: Timeouts,
    shutdown: F,
) where
    F: Future<Output = ()>,
{
    let limits = &service.policy().limits;
    let front = Arc::new(Front {
        limiter: RateLimiter::new(limits.per_ip_burst, limits.per_ip_per_minute),
        answers: Semaphore::new(ANSWERS_MAX),
        timeouts,
        service: service.clone(),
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
                .max_buf_size(64 * 1024)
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
