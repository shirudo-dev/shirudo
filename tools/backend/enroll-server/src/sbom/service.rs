// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The SBOM service behind its one listener. An operator, or an image
//! pipeline with an operator's token, reads an image and the findings
//! of its newest scan and lists the tenant's images. Every call is
//! under a token that names its tenant, and reads the images of that
//! tenant alone: the image of another tenant is answered as one nobody
//! has.

use std::net::IpAddr;
use std::sync::Arc;

use hyper::Method;
use hyper::body::Bytes;
use hyper::http::request::Parts;
use tracing::warn;

use super::names::{FindingPlace, Key};
use super::policy::Policy;
use super::proto::{
    self, FINDINGS_SCHEMA, FindingsDoc, IMAGE_SCHEMA, IMAGES_SCHEMA, ImagesDoc, State, Takes,
};
use super::store::Store;
use crate::clickhouse::{ChError, ClickHouse, Page};
use crate::clock::Clock;
use crate::operator::{self, OperatorCall, authenticate, malformed_call, not_found, unavailable};
use crate::server::{Reply, Route, Routes};
use crate::tree::jwt::{self, Keys, Refusal, Verifier};

/// What a call does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Get,
    List,
    Findings,
}

impl Action {
    /// The call as the log names it.
    fn name(self) -> &'static str {
        match self {
            Action::Get => "sbom.get",
            Action::List => "sbom.list",
            Action::Findings => "sbom.findings",
        }
    }

    /// The keys its query string may hold.
    fn takes(self) -> Takes {
        let (root, built_at, list) = match self {
            Action::Get => (true, false, false),
            Action::List => (false, false, true),
            Action::Findings => (true, false, true),
        };
        Takes {
            root,
            built_at,
            list,
        }
    }
}

/// A call as its head gives it. Only the shape of the path has been
/// checked.
pub struct Operation {
    action: Action,
    /// The image id and version of the path, empty for a list of
    /// images.
    image_id: String,
    image_version: String,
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

impl Service {
    pub fn new(policy: Policy, keys: Keys, clickhouse: ClickHouse, clock: Clock) -> Service {
        Service {
            verifier: Verifier::new(&policy.tokens, keys),
            store: Store::new(
                clickhouse,
                policy.limits.list_images,
                policy.limits.list_findings,
            ),
            policy,
            clock,
        }
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// GET /v1/sboms/<image_id>/<image_version>/findings: the findings
    /// of the scan the image's row names. An image no scan has read, or
    /// one a scan refused, has none.
    async fn findings(
        &self,
        tenant: &str,
        key: &Key,
        after: &FindingPlace,
        limit: Option<usize>,
    ) -> Result<Reply, ChError> {
        let Some(image) = self.store.image(tenant, key).await? else {
            return Ok(not_found());
        };
        let page = if image.state == State::Ok {
            self.store.findings(tenant, &image, after, limit).await?
        } else {
            Page {
                items: Vec::new(),
                more: false,
            }
        };
        let next = page.items.last().filter(|_| page.more);
        let doc = FindingsDoc {
            schema: FINDINGS_SCHEMA,
            image_id: &image.key.image_id,
            image_version: &image.key.image_version,
            image_root: &image.key.image_root,
            state: image.state,
            scanned_at: image.scanned_at,
            findings: &page.items,
            next: next.map(|last| FindingPlace::place(&last.vuln_id, &last.package)),
        };
        Ok(Reply::document(200, &doc))
    }

    /// GET /v1/sboms: the tenant's images.
    async fn list(
        &self,
        tenant: &str,
        after: &Key,
        limit: Option<usize>,
    ) -> Result<Reply, ChError> {
        let page = self.store.images(tenant, after, limit).await?;
        let next = page.items.last().filter(|_| page.more);
        let doc = ImagesDoc {
            schema: IMAGES_SCHEMA,
            images: page.items.iter().map(|image| image.doc(None)).collect(),
            next: next.map(|last| last.key.place()),
        };
        Ok(Reply::document(200, &doc))
    }

    /// A call: the token first, then the image and the query string,
    /// then the store.
    pub async fn operate(&self, peer: IpAddr, op: Operation) -> Reply {
        let caller = match authenticate(&self.verifier, (self.clock)(), peer, &op.token) {
            Ok(caller) => caller,
            Err(reply) => return reply,
        };
        let action = op.action.name();
        let named = format!("{}/{}", op.image_id, op.image_version);
        let refuse = |why: &str| malformed_call(&caller, action, &named, why);
        let Some(asked) = proto::asked(op.query.as_deref(), op.action.takes()) else {
            return refuse("the query string is not in its form");
        };
        let tenant = caller.tenant.as_str();
        if op.action == Action::List {
            let Some(after) = proto::after_image(asked.after) else {
                return refuse("after does not name an image");
            };
            let listed = self.list(tenant, &after, asked.limit).await;
            return listed.unwrap_or_else(|e| {
                warn!(tenant, operator = caller.operator, action, error = %e, "ClickHouse failed");
                unavailable()
            });
        }
        let root = asked.root.unwrap_or_default();
        let Some(key) = Key::new(&op.image_id, &op.image_version, root) else {
            return refuse("the image's id or version is not in its form");
        };
        let subject = key.place();
        let reply = match op.action {
            Action::Findings => match proto::after_finding(asked.after) {
                Some(after) => self.findings(tenant, &key, &after, asked.limit).await,
                None => return refuse("after does not name a finding"),
            },
            Action::Get | Action::List => self.store.image(tenant, &key).await.map(|found| {
                found.map_or_else(not_found, |image| {
                    Reply::document(200, &image.doc(Some(IMAGE_SCHEMA)))
                })
            }),
        };
        reply.unwrap_or_else(|e| {
            let (operator, subject) = (caller.operator.as_str(), subject.as_str());
            warn!(tenant, operator, action, subject, error = %e, "ClickHouse failed");
            unavailable()
        })
    }
}

/// Reads a call from a request's head. No call carries a body.
fn operation(head: &Parts) -> Route<Operation> {
    let Some(rest) = head.uri.path().strip_prefix("/v1/sboms") else {
        return Route::Unknown;
    };
    let parts: Vec<&str> = match rest.strip_prefix('/') {
        Some(names) => names.split('/').collect(),
        None if rest.is_empty() => Vec::new(),
        None => return Route::Unknown,
    };
    if parts.iter().any(|part| part.is_empty()) {
        return Route::Unknown;
    }
    let action = match (parts.as_slice(), &head.method) {
        ([], &Method::GET) => Action::List,
        ([_, _], &Method::GET) => Action::Get,
        ([_, _, "findings"], &Method::GET) => Action::Findings,
        ([] | [_, _] | [_, _, "findings"], _) => return Route::WrongMethod,
        _ => return Route::Unknown,
    };
    let part = |n: usize| parts.get(n).copied().unwrap_or_default().to_string();
    let operation = Operation {
        action,
        image_id: part(0),
        image_version: part(1),
        query: head.uri.query().map(str::to_string),
        token: jwt::bearer(&head.headers).map(str::to_string),
    };
    Route::Call(operation, 0)
}

/// What operators reach, on the listener of `--listen`.
pub struct OperatorApi(pub Arc<Service>);

impl Routes for OperatorApi {
    type Call = OperatorCall<Operation>;

    fn budget(&self) -> (u32, u32) {
        let limits = &self.0.policy.limits;
        (limits.per_ip_burst, limits.per_ip_per_minute)
    }

    fn route(&self, head: &Parts) -> Route<Self::Call> {
        operator::route(head, operation)
    }

    async fn call(&self, peer: IpAddr, call: Self::Call, _body: Bytes) -> Reply {
        match call {
            OperatorCall::Session(call) => {
                operator::session(&self.0.verifier, (self.0.clock)(), peer, &call)
            }
            OperatorCall::Record(op) => self.0.operate(peer, op).await,
        }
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

    fn routed(method: &str, uri: &str) -> Option<(Action, String, String, Option<String>)> {
        match operation(&head(method, uri)) {
            Route::Call(op, cap) => {
                assert_eq!(op.token.as_deref(), Ok("a.b.c"));
                assert_eq!(cap, 0);
                Some((op.action, op.image_id, op.image_version, op.query))
            }
            _ => None,
        }
    }

    #[test]
    fn a_call_is_read_from_its_path() {
        let image = |action| Some((action, "fleet-os".into(), "2026.11.1".into(), None));
        assert_eq!(
            routed("GET", "/v1/sboms/fleet-os/2026.11.1"),
            image(Action::Get)
        );
        assert_eq!(
            routed("GET", "/v1/sboms/fleet-os/2026.11.1/findings"),
            image(Action::Findings)
        );
        assert_eq!(
            routed("GET", "/v1/sboms?limit=5"),
            Some((
                Action::List,
                String::new(),
                String::new(),
                Some("limit=5".into())
            ))
        );
        // A version may be called findings: it is the second name.
        assert_eq!(
            routed("GET", "/v1/sboms/fleet-os/findings").map(|call| call.2),
            Some("findings".into())
        );
        // A name is checked once the caller is known, not here.
        assert_eq!(
            routed("GET", "/v1/sboms/a%20b/.x").map(|call| (call.1, call.2)),
            Some(("a%20b".into(), ".x".into()))
        );
    }

    #[test]
    fn what_is_not_a_path_of_the_service() {
        for (method, uri) in [
            ("GET", "/"),
            ("GET", "/v1"),
            ("GET", "/v1/"),
            ("GET", "/v1/sbom"),
            ("GET", "/v1/sbomsx"),
            ("GET", "/v1/sboms/"),
            ("GET", "/v1/sboms/fleet-os"),
            ("PUT", "/v1/sboms/fleet-os"),
            ("GET", "/v1/sboms/fleet-os/"),
            ("GET", "/v1/sboms//1"),
            ("GET", "/v1/sboms/fleet-os/1/"),
            ("GET", "/v1/sboms/fleet-os/1/scan"),
            ("GET", "/v1/sboms/fleet-os/1/findings/"),
            ("GET", "/v1/sboms/fleet-os/1/findings/x"),
            ("GET", "/v2/sboms"),
            ("GET", "/v1/trees"),
        ] {
            assert!(
                matches!(operation(&head(method, uri)), Route::Unknown),
                "{method} {uri}"
            );
        }
        for (method, uri) in [
            ("POST", "/v1/sboms"),
            ("PUT", "/v1/sboms"),
            ("DELETE", "/v1/sboms"),
            ("PUT", "/v1/sboms/fleet-os/1"),
            ("DELETE", "/v1/sboms/fleet-os/1"),
            ("POST", "/v1/sboms/fleet-os/1"),
            ("PATCH", "/v1/sboms/fleet-os/1"),
            ("HEAD", "/v1/sboms/fleet-os/1"),
            ("PUT", "/v1/sboms/fleet-os/1/findings"),
            ("DELETE", "/v1/sboms/fleet-os/1/findings"),
            ("POST", "/v1/sboms/fleet-os/1/findings"),
        ] {
            assert!(
                matches!(operation(&head(method, uri)), Route::WrongMethod),
                "{method} {uri}"
            );
        }
    }

    #[test]
    fn a_call_without_a_token_is_still_routed() {
        let request = Request::builder().uri("/v1/sboms").body(()).unwrap();
        let Route::Call(op, _) = operation(&request.into_parts().0) else {
            panic!("not routed");
        };
        assert_eq!(op.token, Err(Refusal::Missing));
    }

    #[test]
    fn each_call_takes_its_own_query_keys() {
        let takes = |action: Action| {
            let takes = action.takes();
            (takes.root, takes.built_at, takes.list)
        };
        assert_eq!(takes(Action::Get), (true, false, false));
        assert_eq!(takes(Action::List), (false, false, true));
        assert_eq!(takes(Action::Findings), (true, false, true));
    }
}
