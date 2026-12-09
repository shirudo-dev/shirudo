// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The SBOM service behind its one listener. An operator, or an image
//! pipeline with an operator's token, stores the SBOM of an image,
//! reads back the image and the findings of its newest scan, lists the
//! tenant's images and removes one. Every call is under a token that
//! names its tenant, and reads and changes the images of that tenant
//! alone: the image of another tenant is answered as one nobody has.
//!
//! The service changes the store through the jobs and keeps no table of
//! changes. A change it made is a line of its log.

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use hyper::Method;
use hyper::body::Bytes;
use hyper::http::request::Parts;
use sha2::{Digest, Sha256};
use tracing::{info, warn};

use super::jobs::{Jobs, Outcome};
use super::names::{self, FindingPlace, Key};
use super::policy::Policy;
use super::proto::{
    self, FINDINGS_SCHEMA, FindingsDoc, IMAGE_SCHEMA, IMAGES_SCHEMA, Image, ImagesDoc, State, Takes,
};
use super::store::{SBOM_FORMAT, Store};
use crate::operator::{
    self, Credentials, Gate, OperatorCall, malformed, malformed_call, not_found, unavailable,
};
use crate::operator::{Caller, KeyRing, Keys};
use crate::runtime::clickhouse::{ChError, ClickHouse, Page};
use crate::runtime::clock::Clock;
use crate::runtime::hex;
use crate::runtime::server::{Reply, Route, Routes};

/// What a call does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Put,
    Get,
    Delete,
    List,
    Findings,
}

impl Action {
    /// The call as the log names it.
    fn name(self) -> &'static str {
        match self {
            Action::Put => "sbom.put",
            Action::Get => "sbom.get",
            Action::Delete => "sbom.delete",
            Action::List => "sbom.list",
            Action::Findings => "sbom.findings",
        }
    }

    /// The keys its query string may hold.
    fn takes(self) -> Takes {
        let (root, built_at, list) = match self {
            Action::Put => (true, true, false),
            Action::Get | Action::Delete => (true, false, false),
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
}

pub struct Service {
    policy: Policy,
    gate: Gate,
    store: Store,
    jobs: Jobs,
    clock: Clock,
    /// The images a put or a delete is at work on, each as its tenant
    /// and its place. A second change to one of them is turned away:
    /// a put that ran beside a delete could leave a row without an
    /// image in the store. This holds for one instance of the service.
    changing: Mutex<HashSet<String>>,
}

/// An image while one call changes it.
struct Changing<'a> {
    images: &'a Mutex<HashSet<String>>,
    image: String,
}

impl Drop for Changing<'_> {
    fn drop(&mut self) {
        let mut images = self.images.lock().unwrap_or_else(|e| e.into_inner());
        images.remove(&self.image);
    }
}

/// A call once its token, its image and its query string are checked.
struct Call<'a> {
    caller: &'a Caller,
    action: &'static str,
    /// The image as the log names it.
    subject: String,
}

impl Call<'_> {
    /// Notes a change the service made.
    fn changed(&self) {
        info!(
            tenant = self.caller.tenant,
            operator = self.caller.operator,
            action = self.action,
            subject = self.subject,
            "changed"
        );
    }

    /// Notes a call the service refuses for what it asks, and why.
    fn refused(&self, why: &str, said: &str) {
        info!(
            tenant = self.caller.tenant,
            operator = self.caller.operator,
            action = self.action,
            subject = self.subject,
            said,
            "refused: {why}"
        );
    }

    /// Turns away a change while another is running: on the same image,
    /// or as many jobs as the policy allows.
    fn busy(&self, why: &str) -> Reply {
        self.refused(why, "");
        Reply::plain(429, "a change is running")
    }

    /// A job that did not do its work is the service's failure, not the
    /// caller's.
    fn failed(&self, job: &str, why: &str) -> Reply {
        warn!(
            tenant = self.caller.tenant,
            operator = self.caller.operator,
            action = self.action,
            subject = self.subject,
            job,
            why,
            "the job failed"
        );
        unavailable()
    }
}

impl Service {
    /// The keys the service checks tokens with, for whoever keeps
    /// them at what the issuer publishes.
    pub fn key_ring(&self) -> KeyRing {
        self.gate.verifier().key_ring()
    }

    pub fn new(
        policy: Policy,
        keys: Keys,
        clickhouse: ClickHouse,
        jobs: Jobs,
        clock: Clock,
    ) -> Service {
        Service {
            gate: Gate::new(&policy.tokens, keys, &clickhouse),
            store: Store::new(
                clickhouse,
                policy.limits.list_images,
                policy.limits.list_findings,
            ),
            policy,
            jobs,
            clock,
            changing: Mutex::new(HashSet::new()),
        }
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// How many jobs the service started.
    pub fn job_runs(&self) -> u64 {
        self.jobs.runs()
    }

    /// Marks a tenant's image as being changed, unless it is.
    fn change(&self, tenant: &str, key: &Key) -> Option<Changing<'_>> {
        let image = format!("{tenant}/{}", key.place());
        let mut images = self.changing.lock().unwrap_or_else(|e| e.into_inner());
        // A Changing is made only for the call that marked the image:
        // one that is dropped unmarks it.
        if !images.insert(image.clone()) {
            return None;
        }
        Some(Changing {
            images: &self.changing,
            image,
        })
    }

    /// PUT /v1/sboms/<image_id>/<image_version>: the SBOM goes to the
    /// store through jobs/sbom-put, and an image that has no row yet
    /// gets a pending one, so that it can be read back before a scan.
    async fn put(
        &self,
        call: &Call<'_>,
        key: &Key,
        built_at: Option<u64>,
        sbom: &[u8],
    ) -> Result<Reply, ChError> {
        let tenant = call.caller.tenant.as_str();
        if sbom.is_empty() {
            let (caller, why) = (call.caller, "the call carries no SBOM");
            return Ok(malformed_call(caller, call.action, &call.subject, why));
        }
        let Some(_changing) = self.change(tenant, key) else {
            return Ok(call.busy("a change to the image is running"));
        };
        let Some(mut slot) = self.jobs.try_slot() else {
            return Ok(call.busy("as many jobs as may run are running"));
        };
        // A build time the caller leaves out is the time of the call,
        // within what the table's DateTime holds.
        let built_at = built_at.unwrap_or_else(|| (self.clock)().min(u64::from(u32::MAX)));
        let time = names::built_at_text(built_at);
        match self.jobs.put(&mut slot, tenant, key, &time, sbom).await {
            Outcome::Done => {}
            Outcome::Another => {
                call.refused("the store holds another sbom for the image", "");
                return Ok(Reply::plain(409, "another sbom"));
            }
            Outcome::Refused(said) => {
                call.refused("the job refuses the image", &said);
                return Ok(malformed());
            }
            Outcome::UnknownTenant => {
                // A tenant the backend does not know has no image, and
                // is told what any caller is told of one.
                call.refused("shirudo.tenant_tokens does not name the tenant", "");
                return Ok(not_found());
            }
            Outcome::Failed(why) => return Ok(call.failed("sbom-put", &why)),
        }
        drop(slot);
        call.changed();
        let image = match self.store.image(tenant, key).await? {
            Some(image) => image,
            None => {
                let image = Image {
                    key: key.clone(),
                    sbom_format: SBOM_FORMAT.to_string(),
                    sbom_sha256: hex::encode(&Sha256::digest(sbom)),
                    built_at,
                    state: State::Pending,
                    scanned_at: 0,
                    db_version: String::new(),
                };
                self.store.put_pending(tenant, &image).await?;
                image
            }
        };
        Ok(Reply::document(200, &image.doc(Some(IMAGE_SCHEMA))))
    }

    /// DELETE /v1/sboms/<image_id>/<image_version>: the image leaves
    /// the store through jobs/sbom-delete, then its row leaves the
    /// table. A call that fails between the two finds the row again
    /// and finishes.
    async fn delete(&self, call: &Call<'_>, key: &Key) -> Result<Reply, ChError> {
        let tenant = call.caller.tenant.as_str();
        let Some(_changing) = self.change(tenant, key) else {
            return Ok(call.busy("a change to the image is running"));
        };
        let Some(image) = self.store.image(tenant, key).await? else {
            return Ok(not_found());
        };
        let Some(mut slot) = self.jobs.try_slot() else {
            return Ok(call.busy("as many jobs as may run are running"));
        };
        match self.jobs.delete(&mut slot, tenant, key).await {
            Outcome::Done => {}
            Outcome::Refused(why) | Outcome::Failed(why) => {
                return Ok(call.failed("sbom-delete", &why));
            }
            Outcome::Another | Outcome::UnknownTenant => {
                return Ok(call.failed("sbom-delete", "a status of sbom-put"));
            }
        }
        drop(slot);
        self.store.delete_image(tenant, key).await?;
        call.changed();
        Ok(Reply::document(200, &image.doc(Some(IMAGE_SCHEMA))))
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
    pub async fn operate(
        &self,
        peer: IpAddr,
        credentials: &Credentials,
        op: Operation,
        body: &[u8],
    ) -> Reply {
        let caller = match self
            .gate
            .authenticate((self.clock)(), peer, credentials)
            .await
        {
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
        let call = Call {
            caller: &caller,
            action,
            subject: key.place(),
        };
        let reply = match op.action {
            Action::Put => self.put(&call, &key, asked.built_at, body).await,
            Action::Delete => self.delete(&call, &key).await,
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
            let (operator, subject) = (caller.operator.as_str(), call.subject.as_str());
            warn!(tenant, operator, action, subject, error = %e, "ClickHouse failed");
            unavailable()
        })
    }
}

/// Reads a call from a request's head. The body of a put is capped by
/// the policy, which `OperatorApi::route` knows.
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
        ([_, _], &Method::PUT) => Action::Put,
        ([_, _], &Method::GET) => Action::Get,
        ([_, _], &Method::DELETE) => Action::Delete,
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
        match operator::route(head, operation) {
            // Only a put carries a body, an SBOM.
            Route::Call(OperatorCall::Record(credentials, op), _) if op.action == Action::Put => {
                let cap = self.0.policy.limits.sbom_bytes;
                Route::Call(OperatorCall::Record(credentials, op), cap)
            }
            route => route,
        }
    }

    async fn call(&self, peer: IpAddr, call: Self::Call, body: Bytes) -> Reply {
        match call {
            OperatorCall::Session(call) => {
                operator::session(&self.0.gate, (self.0.clock)(), peer, &call).await
            }
            OperatorCall::Record(credentials, op) => {
                self.0.operate(peer, &credentials, op, &body).await
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::operator::Refusal;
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
        match operator::route(&head(method, uri), operation) {
            Route::Call(OperatorCall::Record(credentials, op), cap) => {
                assert_eq!(credentials.token.as_deref(), Ok("a.b.c"));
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
            routed("PUT", "/v1/sboms/fleet-os/2026.11.1"),
            image(Action::Put)
        );
        assert_eq!(
            routed("GET", "/v1/sboms/fleet-os/2026.11.1"),
            image(Action::Get)
        );
        assert_eq!(
            routed("DELETE", "/v1/sboms/fleet-os/2026.11.1"),
            image(Action::Delete)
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
        assert_eq!(
            routed("PUT", "/v1/sboms/a/b?root=x").and_then(|call| call.3),
            Some("root=x".into())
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
        let head = request.into_parts().0;
        let Route::Call(OperatorCall::Record(credentials, _), _) =
            operator::route(&head, operation)
        else {
            panic!("not routed");
        };
        assert_eq!(credentials.token, Err(Refusal::Missing));
    }

    #[test]
    fn each_call_takes_its_own_query_keys() {
        let takes = |action: Action| {
            let takes = action.takes();
            (takes.root, takes.built_at, takes.list)
        };
        assert_eq!(takes(Action::Put), (true, true, false));
        assert_eq!(takes(Action::Get), (true, false, false));
        assert_eq!(takes(Action::Delete), (true, false, false));
        assert_eq!(takes(Action::List), (false, false, true));
        assert_eq!(takes(Action::Findings), (true, false, true));
    }
}
