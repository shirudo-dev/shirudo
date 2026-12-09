// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! What the tree service, the upatch service and the SBOM service share
//! of an operator's call: its verbs, the check of its token and of the
//! tenant it acts in, the call that says who a token speaks for, and
//! the replies that say no more than a status.

pub mod issuer;
pub mod jwt;
pub mod keyset;
pub mod names;
pub mod tokens;

use std::net::IpAddr;
use std::time::{Duration, Instant};

use hyper::Method;
use hyper::http::request::Parts;
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::cache::Cache;
use crate::clickhouse::{ChError, ClickHouse, not_ours, parse_rows};
use crate::names::is_name;
use crate::server::{Reply, Route};
use jwt::{Caller, Chosen, Keys, Refusal, Verifier};
use tokens::{TenantFrom, Tokens};

pub const SESSION_SCHEMA: &str = "shirudo.session/1";

/// The tenants one reply to a login names.
pub const MEMBERSHIPS_MAX: usize = 64;

/// The tenants an account acts in.
pub const LIST_MEMBERSHIPS: &str = "SELECT tenant, role FROM shirudo.tenant_members FINAL \
     WHERE sub = {name:String} AND removed = 0 \
     ORDER BY tenant LIMIT {limit:UInt32} FORMAT JSONEachRow";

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

/// How long a service takes an account's tenants from what it read
/// last. A membership that ends is gone from a service by then.
const MEMBERS_TTL: Duration = Duration::from_secs(30);
const MEMBERS_MAX: usize = 65536;

/// The reply to a caller whose token is good and who has no leave to
/// act in a tenant. The line says what to do about it.
fn forbidden(peer: IpAddr, operator: &str, why: &'static str) -> Reply {
    info!(%peer, operator, why, "operator call refused");
    Reply::plain(403, why)
}

/// The tenants of each account, as shirudo.tenant_members has them.
struct Members {
    clickhouse: ClickHouse,
    read: Cache<Vec<String>>,
}

impl Members {
    async fn of(&self, sub: &str) -> Result<Vec<String>, ChError> {
        let now = Instant::now();
        if let Some(tenants) = self.read.get(sub, now) {
            return Ok(tenants);
        }
        let limit = (MEMBERSHIPS_MAX + 1).to_string();
        let params = [("name", sub), ("limit", limit.as_str())];
        let text = self
            .clickhouse
            .post(LIST_MEMBERSHIPS, &params, Vec::new())
            .await?;
        let tenants = parse_rows::<MemberOf>("tenant_members", &text)?
            .into_iter()
            .map(|row| row.tenant)
            .collect::<Vec<_>>();
        if tenants.iter().any(|tenant| !is_name(tenant)) {
            return Err(not_ours("tenant_members"));
        }
        // An account without a tenant may get one at any moment, at
        // its login.
        if !tenants.is_empty() {
            self.read.insert(sub, tenants.clone(), now);
        }
        Ok(tenants)
    }
}

#[derive(Deserialize)]
struct MemberOf {
    tenant: String,
}

/// Decides who a call speaks for: the token, and the tenant the caller
/// acts in, which the token names or the service's own table gives.
pub struct Gate {
    verifier: Verifier,
    members: Option<Members>,
}

impl Gate {
    pub fn new(tokens: &Tokens, keys: Keys, clickhouse: &ClickHouse) -> Gate {
        let members = (tokens.tenant_from == TenantFrom::Members).then(|| Members {
            clickhouse: clickhouse.clone(),
            read: Cache::new(Some(MEMBERS_TTL), MEMBERS_MAX),
        });
        Gate {
            verifier: Verifier::new(tokens, keys),
            members,
        }
    }

    pub fn verifier(&self) -> &Verifier {
        &self.verifier
    }

    /// Who a call speaks for, from the token of its Authorization
    /// header at `now` and the tenant it names, or the reply to a call
    /// the service does not take.
    pub async fn authenticate(
        &self,
        now: u64,
        peer: IpAddr,
        token: &Result<String, Refusal>,
        chosen: &Chosen,
    ) -> Result<Caller, Reply> {
        let refuse = |why: &str| {
            // Never the token.
            info!(%peer, why, "operator call refused");
            Reply::unauthorized()
        };
        let token = token.as_deref().map_err(|why| refuse(why.as_str()))?;
        if *chosen == Chosen::Malformed {
            info!(%peer, why = "Shirudo-Tenant is not one tenant name", "operator call refused");
            return Err(malformed());
        }
        let Some(members) = &self.members else {
            let caller = self
                .verifier
                .verify(token, now)
                .map_err(|why| refuse(why.as_str()))?;
            return match chosen {
                Chosen::Tenant(tenant) if *tenant != caller.tenant => Err(forbidden(
                    peer,
                    &caller.operator,
                    "not a member of the tenant",
                )),
                _ => Ok(caller),
            };
        };
        let who = self
            .verifier
            .identify(token, now)
            .map_err(|why| refuse(why.as_str()))?;
        if who.tenant.is_some() {
            return Err(refuse(
                "a tenant claim, where the policy takes the tenant from tenant_members",
            ));
        }
        let tenants = members.of(&who.sub).await.map_err(|e| {
            warn!(operator = who.operator, error = %e, "ClickHouse failed");
            unavailable()
        })?;
        let tenant = match (chosen, tenants.as_slice()) {
            (_, []) => return Err(forbidden(peer, &who.operator, "no tenant: log in first")),
            (Chosen::Tenant(tenant), _) if tenants.contains(tenant) => tenant.clone(),
            (Chosen::Tenant(_), _) => {
                return Err(forbidden(peer, &who.operator, "not a member of the tenant"));
            }
            (_, [only]) => only.clone(),
            _ => return Err(forbidden(peer, &who.operator, "several tenants: name one")),
        };
        Ok(Caller {
            tenant,
            operator: who.operator,
            expires: who.expires,
        })
    }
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
    tenant: Chosen,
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
        tenant: jwt::chosen_tenant(&head.headers),
    };
    Route::Call(OperatorCall::Session(call), 0)
}

/// Answers `GET /v1/session`: the token first, as for every call, then
/// what it says. The answer is about the token alone, so no store is
/// asked and a tenant the service has no records of gets one too.
pub async fn session(gate: &Gate, now: u64, peer: IpAddr, call: &SessionCall) -> Reply {
    let caller = match gate
        .authenticate(now, peer, &call.token, &call.tenant)
        .await
    {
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
        audience: gate.verifier().audience(),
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
