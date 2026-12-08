// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! What the tree service, the upatch service and the SBOM service share
//! of an operator's call: its verbs, the check of its token, the call that says who a
//! token speaks for, and the replies that say no more than a status.

use std::net::IpAddr;

use hyper::Method;
use hyper::http::request::Parts;
use serde::Serialize;
use tracing::info;

use crate::server::{Reply, Route};
use crate::tree::jwt::{self, Caller, Refusal, Verifier};

pub const SESSION_SCHEMA: &str = "shirudo.session/1";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verb {
    Put,
    Get,
    Delete,
    List,
}

pub fn unavailable() -> Reply {
    Reply::plain(503, "try again later")
}

pub fn malformed() -> Reply {
    Reply::plain(400, "malformed request")
}

pub fn not_found() -> Reply {
    Reply::plain(404, "not found")
}

/// Who a call speaks for, from the token of its Authorization header
/// at `now`, or the reply to a call without a token the service takes.
pub fn authenticate(
    verifier: &Verifier,
    now: u64,
    peer: IpAddr,
    token: &Result<String, Refusal>,
) -> Result<Caller, Reply> {
    let token = token.as_deref().map_err(|why| *why);
    token
        .and_then(|token| verifier.verify(token, now))
        .map_err(|why| {
            // Never the token.
            info!(%peer, why = why.as_str(), "operator call refused");
            Reply::unauthorized()
        })
}

/// Refuses a call whose name, query string or body is not what the
/// call takes. The reason is for the log, never for the reply.
pub fn malformed_call(caller: &Caller, action: &str, subject: &str, why: &str) -> Reply {
    info!(
        tenant = caller.tenant,
        operator = caller.operator,
        action,
        subject,
        why,
        "malformed call"
    );
    malformed()
}

/// An operator's call as a service's listener routes it: the one both
/// services answer alike, or one about the records of the service.
pub enum OperatorCall<T> {
    Session(SessionCall),
    Record(T),
}

/// `GET /v1/session` as its head gives it.
pub struct SessionCall {
    query: bool,
    token: Result<String, Refusal>,
}

/// Who a token speaks for at this service, and until when.
#[derive(Serialize)]
struct SessionDoc<'a> {
    schema: &'static str,
    tenant: &'a str,
    operator: &'a str,
    audience: &'a str,
    expires: u64,
}

/// Routes an operator's call: `/v1/session` here, any other path as
/// `record` reads it.
pub fn route<T>(head: &Parts, record: fn(&Parts) -> Route<T>) -> Route<OperatorCall<T>> {
    if head.uri.path() != "/v1/session" {
        return match record(head) {
            Route::Call(call, cap) => Route::Call(OperatorCall::Record(call), cap),
            Route::WrongMethod => Route::WrongMethod,
            Route::Unknown => Route::Unknown,
        };
    }
    if head.method != Method::GET {
        return Route::WrongMethod;
    }
    let call = SessionCall {
        query: head.uri.query().is_some(),
        token: jwt::bearer(&head.headers).map(str::to_string),
    };
    Route::Call(OperatorCall::Session(call), 0)
}

/// Answers `GET /v1/session`: the token first, as for every call, then
/// what it says. The answer is about the token alone, so no store is
/// asked and a tenant the service has no records of gets one too.
pub fn session(verifier: &Verifier, now: u64, peer: IpAddr, call: &SessionCall) -> Reply {
    let caller = match authenticate(verifier, now, peer, &call.token) {
        Ok(caller) => caller,
        Err(reply) => return reply,
    };
    if call.query {
        return malformed_call(&caller, "session", "", "the call takes no query string");
    }
    let doc = SessionDoc {
        schema: SESSION_SCHEMA,
        tenant: &caller.tenant,
        operator: &caller.operator,
        audience: verifier.audience(),
        expires: caller.expires,
    };
    Reply::document(200, &doc)
}

/// What the query string of a list asks for: the place to go on after
/// and how many entries the answer may hold, each if it is given.
#[derive(Debug, Default, PartialEq)]
pub struct Listing<'a> {
    pub after: Option<&'a str>,
    pub limit: Option<usize>,
}

/// Reads the query string of a list: `after=<place>`, `limit=<n>`, or
/// both joined by `&`, each once. The place is the caller's to check.
pub fn listing(query: Option<&str>) -> Option<Listing<'_>> {
    let mut asked = Listing::default();
    for pair in query.into_iter().flat_map(|query| query.split('&')) {
        match pair.split_once('=')? {
            ("after", place) if asked.after.is_none() => asked.after = Some(place),
            ("limit", count) if asked.limit.is_none() => asked.limit = Some(limit_of(count)?),
            _ => return None,
        }
    }
    Some(asked)
}

/// A `limit`: 1 to 9999 in decimal digits, without a leading zero. The
/// store caps it at what the policy lets an answer hold.
pub fn limit_of(count: &str) -> Option<usize> {
    let plain = (1..=4).contains(&count.len())
        && count.bytes().all(|b| b.is_ascii_digit())
        && !count.starts_with('0');
    plain.then(|| count.parse().ok()).flatten()
}

/// The name a list goes on after, none or the `after` of the query
/// string, which is a name of the kind listed, and the `limit` of the
/// query string.
pub fn after_name(query: Option<&str>, is_name: fn(&str) -> bool) -> Option<(&str, Option<usize>)> {
    let asked = listing(query)?;
    match asked.after {
        None => Some(("", asked.limit)),
        Some(name) if is_name(name) => Some((name, asked.limit)),
        Some(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::Request;

    fn head(method: &str, uri: &str) -> Parts {
        let request = Request::builder().method(method).uri(uri).body(());
        request.unwrap().into_parts().0
    }

    fn record(head: &Parts) -> Route<&'static str> {
        match head.uri.path() {
            "/v1/records" => Route::Call("records", 7),
            "/v1/session/x" => Route::WrongMethod,
            _ => Route::Unknown,
        }
    }

    #[test]
    fn the_session_is_routed_before_the_records() {
        // It is routed without a token, which is checked with the call.
        for uri in ["/v1/session", "/v1/session?x=1"] {
            let route = route(&head("GET", uri), record);
            assert!(
                matches!(route, Route::Call(OperatorCall::Session(_), 0)),
                "{uri}"
            );
        }
        for method in ["PUT", "POST", "DELETE", "HEAD"] {
            let route = route(&head(method, "/v1/session"), record);
            assert!(matches!(route, Route::WrongMethod), "{method}");
        }
        // Any other path is the service's to read.
        assert!(matches!(
            route(&head("GET", "/v1/records"), record),
            Route::Call(OperatorCall::Record("records"), 7)
        ));
        assert!(matches!(
            route(&head("GET", "/v1/session/x"), record),
            Route::WrongMethod
        ));
        assert!(matches!(
            route(&head("GET", "/v1/sessions"), record),
            Route::Unknown
        ));
    }
}
