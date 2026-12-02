// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The upatch service behind its listener. Operators put, read, list
//! and delete the upatches of their tenant's catalog, each call under a
//! token that names the tenant.
//!
//! A record is the operator's word: the service checks its form and
//! that it names a package under the tenant's namespace on the
//! service's registry, and does not ask the registry.

use std::net::IpAddr;
use std::sync::Arc;

use hyper::Method;
use hyper::body::Bytes;
use hyper::http::request::Parts;
use tracing::{info, warn};

use super::names::{self, Reference};
use super::policy::{Policy, Tenant};
use super::proto::{self, After, RECORD_MAX, UPATCH_SCHEMA, UPATCHES_SCHEMA, Upatch, UpatchesDoc};
use super::store::{Failure, Store};
use crate::clickhouse::ClickHouse;
use crate::clock::Clock;
use crate::server::{Reply, Route, Routes};
use crate::tree::jwt::{self, Caller, Keys, Refusal, Verifier};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verb {
    Put,
    Get,
    Delete,
    List,
}

impl Verb {
    /// What a call does, as the log names it.
    fn action(self) -> &'static str {
        match self {
            Verb::Put => "catalog.put",
            Verb::Get => "catalog.get",
            Verb::Delete => "catalog.delete",
            Verb::List => "catalog.list",
        }
    }
}

/// An operator's call as its head gives it. Only the shape of the path
/// has been checked.
pub struct Operation {
    verb: Verb,
    /// The upatch's id in the path, empty for a list.
    id: String,
    query: Option<String>,
    /// The token of the Authorization header, or why there is none.
    token: Result<String, Refusal>,
}

pub struct Service {
    policy: Policy,
    verifier: Verifier,
    store: Store,
    clock: Clock,
}

fn unavailable() -> Reply {
    Reply::plain(503, "try again later")
}

fn malformed() -> Reply {
    Reply::plain(400, "malformed request")
}

fn not_found() -> Reply {
    Reply::plain(404, "not found")
}

/// Where a list goes on: at the start, or after the `after` of the
/// query string.
fn after_of(query: Option<&str>) -> Option<After> {
    match query {
        None => Some(After::default()),
        Some(query) => query.strip_prefix("after=").and_then(After::parse),
    }
}

/// The version a get or a delete names: none, or the `version` of the
/// query string. The outer None is a query string that is not one.
fn version_of(query: Option<&str>) -> Option<Option<&str>> {
    match query {
        None => Some(None),
        Some(query) => query
            .strip_prefix("version=")
            .filter(|version| names::is_version(version))
            .map(Some),
    }
}

/// An operator's call once its token is checked and its tenant found.
struct Call<'a> {
    caller: &'a Caller,
    tenant: &'a Tenant,
    action: &'static str,
    id: &'a str,
}

impl Service {
    pub fn new(policy: Policy, keys: Keys, clickhouse: ClickHouse, clock: Clock) -> Service {
        Service {
            verifier: Verifier::new(&policy.tokens, keys),
            policy,
            store: Store::new(clickhouse),
            clock,
        }
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// Turns a change the store did not make into its reply.
    fn refused(&self, call: &Call, failure: Failure) -> Reply {
        let (tenant, operator) = (call.caller.tenant.as_str(), call.caller.operator.as_str());
        let (action, upatch) = (call.action, call.id);
        match failure {
            Failure::Missing => not_found(),
            Failure::Elsewhere => {
                info!(
                    tenant,
                    operator, action, upatch, "refused: the version has another reference"
                );
                Reply::plain(409, "the version has another reference")
            }
            Failure::Several => {
                info!(
                    tenant,
                    operator, action, upatch, "refused: the upatch has several versions"
                );
                Reply::plain(409, "several versions")
            }
            Failure::Unavailable(e) => {
                warn!(tenant, operator, action, upatch, error = %e, "ClickHouse failed");
                unavailable()
            }
        }
    }

    /// Refuses a call whose id, query string or body is not what the
    /// call takes. The reason is for the log, never for the reply.
    fn malformed(&self, caller: &Caller, action: &str, upatch: &str, why: &str) -> Reply {
        info!(
            tenant = caller.tenant,
            operator = caller.operator,
            action,
            upatch,
            why,
            "malformed call"
        );
        malformed()
    }

    fn changed(&self, call: &Call, version: &str) {
        info!(
            tenant = call.caller.tenant,
            operator = call.caller.operator,
            action = call.action,
            upatch = call.id,
            version,
            "changed"
        );
    }

    async fn put(&self, call: &Call<'_>, body: &[u8]) -> Result<Reply, Failure> {
        let upatch = match proto::parse_upatch(call.id, body) {
            Ok(upatch) => upatch,
            Err(why) => return Ok(self.malformed(call.caller, call.action, call.id, &why)),
        };
        // parse_upatch() read the reference once already.
        let inside = Reference::parse(&upatch.reference)
            .is_some_and(|r| r.is_under(&self.policy.registry, &call.tenant.namespace));
        if !inside {
            info!(
                tenant = call.caller.tenant,
                operator = call.caller.operator,
                action = call.action,
                upatch = call.id,
                "refused: the reference is outside the tenant's namespace"
            );
            return Ok(Reply::plain(403, "outside the tenant's namespace"));
        }
        if self.store.put_upatch(call.caller, &upatch).await? {
            self.changed(call, &upatch.version);
        }
        Ok(Reply::document(200, &upatch.doc(Some(UPATCH_SCHEMA))))
    }

    async fn list(&self, call: &Call<'_>, after: &After) -> Result<Reply, Failure> {
        let page = self.store.upatches(&call.caller.tenant, after).await?;
        let next = page.items.last().filter(|_| page.more);
        Ok(Reply::document(
            200,
            &UpatchesDoc {
                schema: UPATCHES_SCHEMA,
                upatches: page.items.iter().map(|upatch| upatch.doc(None)).collect(),
                next: next.map(Upatch::after),
            },
        ))
    }

    /// An operator's call: the token first, then the tenant, then the
    /// names, then the store.
    pub async fn operate(&self, peer: IpAddr, op: Operation, body: &[u8]) -> Reply {
        let token = op.token.as_deref().map_err(|why| *why);
        let caller = match token.and_then(|token| self.verifier.verify(token, (self.clock)())) {
            Ok(caller) => caller,
            Err(why) => {
                // Never the token.
                info!(%peer, why = why.as_str(), "operator call refused");
                return Reply::unauthorized();
            }
        };
        let action = op.verb.action();
        let Some(tenant) = self.policy.tenants.get(&caller.tenant) else {
            info!(
                tenant = caller.tenant,
                operator = caller.operator,
                action,
                "refused: the policy does not name the tenant"
            );
            return not_found();
        };
        let call = Call {
            caller: &caller,
            tenant,
            action,
            id: &op.id,
        };
        let query = op.query.as_deref();
        let wrong = "the id or the query string is not in its form";
        let named = names::is_upatch_id(&op.id);
        let one = |upatch: &Upatch| Reply::document(200, &upatch.doc(Some(UPATCH_SCHEMA)));
        let reply = match op.verb {
            Verb::List => match after_of(query) {
                Some(after) => self.list(&call, &after).await,
                None => return self.malformed(&caller, action, "", wrong),
            },
            Verb::Put if named && query.is_none() => self.put(&call, body).await,
            Verb::Get | Verb::Delete if named => match (op.verb, version_of(query)) {
                (_, None) => return self.malformed(&caller, action, &op.id, wrong),
                (Verb::Get, Some(version)) => self
                    .store
                    .upatch(&caller.tenant, &op.id, version)
                    .await
                    .map(|found| found.as_ref().map_or_else(not_found, one))
                    .map_err(Failure::from),
                (_, Some(version)) => self
                    .store
                    .delete_upatch(&caller, &op.id, version)
                    .await
                    .map(|upatch| {
                        self.changed(&call, &upatch.version);
                        one(&upatch)
                    }),
            },
            _ => return self.malformed(&caller, action, &op.id, wrong),
        };
        reply.unwrap_or_else(|failure| self.refused(&call, failure))
    }
}

/// Reads an operator's call from a request's head.
fn operation(head: &Parts) -> Route<Operation> {
    let id = match head.uri.path().strip_prefix("/v1/upatches") {
        Some("") => None,
        Some(rest) => match rest.strip_prefix('/') {
            Some(id) if !id.is_empty() && !id.contains('/') => Some(id),
            _ => return Route::Unknown,
        },
        None => return Route::Unknown,
    };
    let (verb, cap) = match (id, &head.method) {
        (None, &Method::GET) => (Verb::List, 0),
        (Some(_), &Method::PUT) => (Verb::Put, RECORD_MAX),
        (Some(_), &Method::GET) => (Verb::Get, 0),
        (Some(_), &Method::DELETE) => (Verb::Delete, 0),
        _ => return Route::WrongMethod,
    };
    let operation = Operation {
        verb,
        id: id.unwrap_or_default().to_string(),
        query: head.uri.query().map(str::to_string),
        token: jwt::bearer(&head.headers).map(str::to_string),
    };
    Route::Call(operation, cap)
}

/// What operators reach, on the listener of `--listen`.
pub struct OperatorApi(pub Arc<Service>);

impl Routes for OperatorApi {
    type Call = Operation;

    fn budget(&self) -> (u32, u32) {
        let limits = &self.0.policy.limits;
        (limits.per_ip_burst, limits.per_ip_per_minute)
    }

    fn route(&self, head: &Parts) -> Route<Operation> {
        operation(head)
    }

    async fn call(&self, peer: IpAddr, call: Operation, body: Bytes) -> Reply {
        self.0.operate(peer, call, &body).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::Request;

    fn head(method: &str, uri: &str) -> Parts {
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header("Authorization", "Bearer a.b.c")
            .body(())
            .unwrap();
        request.into_parts().0
    }

    fn routed(method: &str, uri: &str) -> Option<(Verb, String, Option<String>, usize)> {
        match operation(&head(method, uri)) {
            Route::Call(op, cap) => {
                assert_eq!(op.token.as_deref(), Ok("a.b.c"));
                Some((op.verb, op.id, op.query, cap))
            }
            _ => None,
        }
    }

    #[test]
    fn an_operator_call_is_read_from_its_path() {
        assert_eq!(
            routed("PUT", "/v1/upatches/xfs-fix"),
            Some((Verb::Put, "xfs-fix".into(), None, RECORD_MAX))
        );
        assert_eq!(
            routed("GET", "/v1/upatches/xfs-fix?version=1.0.0"),
            Some((Verb::Get, "xfs-fix".into(), Some("version=1.0.0".into()), 0))
        );
        assert_eq!(
            routed("DELETE", "/v1/upatches/xfs-fix"),
            Some((Verb::Delete, "xfs-fix".into(), None, 0))
        );
        assert_eq!(
            routed("GET", "/v1/upatches?after=xfs-fix/1.0.0"),
            Some((
                Verb::List,
                String::new(),
                Some("after=xfs-fix/1.0.0".into()),
                0
            ))
        );
        // An id is checked once the caller is known, not here.
        assert_eq!(
            routed("GET", "/v1/upatches/a%20b").map(|call| call.1),
            Some("a%20b".into())
        );
    }

    #[test]
    fn what_is_not_an_operator_path() {
        for (method, uri) in [
            ("GET", "/"),
            ("GET", "/v1"),
            ("GET", "/v1/"),
            ("GET", "/v1/upatch"),
            ("GET", "/v1/upatches/"),
            ("GET", "/v1/upatches/a/b"),
            ("GET", "/v1/upatches/a/"),
            ("GET", "/v2/upatches"),
            ("GET", "/v1/upatchesx"),
            ("GET", "/v1/trees"),
            ("POST", "/v1/tree"),
        ] {
            assert!(
                matches!(operation(&head(method, uri)), Route::Unknown),
                "{method} {uri}"
            );
        }
        for (method, uri) in [
            ("POST", "/v1/upatches"),
            ("PUT", "/v1/upatches"),
            ("DELETE", "/v1/upatches"),
            ("POST", "/v1/upatches/xfs-fix"),
            ("PATCH", "/v1/upatches/xfs-fix"),
            ("HEAD", "/v1/upatches/xfs-fix"),
        ] {
            assert!(
                matches!(operation(&head(method, uri)), Route::WrongMethod),
                "{method} {uri}"
            );
        }
    }

    #[test]
    fn a_call_without_a_token_is_still_routed() {
        let request = Request::builder()
            .uri("/v1/upatches")
            .body(())
            .unwrap()
            .into_parts()
            .0;
        let Route::Call(op, _) = operation(&request) else {
            panic!("not routed");
        };
        assert_eq!(op.token, Err(Refusal::Missing));
    }

    #[test]
    fn what_a_query_string_may_hold() {
        assert_eq!(after_of(None), Some(After::default()));
        assert_eq!(
            after_of(Some("after=xfs-fix/1.0.0")),
            After::parse("xfs-fix/1.0.0")
        );
        for bad in [
            "",
            "after=",
            "after=xfs-fix",
            "after=xfs-fix/1.0.0&limit=5",
            "limit=5",
            "AFTER=xfs-fix/1.0.0",
            "version=1.0.0",
        ] {
            assert_eq!(after_of(Some(bad)), None, "{bad}");
        }
        assert_eq!(version_of(None), Some(None));
        assert_eq!(version_of(Some("version=1.0.0+b")), Some(Some("1.0.0+b")));
        for bad in [
            "",
            "version=",
            "version=1.0 0",
            "version=1.0.0&version=2",
            "VERSION=1.0.0",
            "after=xfs-fix/1.0.0",
        ] {
            assert_eq!(version_of(Some(bad)), None, "{bad}");
        }
    }
}
