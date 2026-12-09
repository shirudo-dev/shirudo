// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The two exchanges of an enrollment: a request answered with a
//! credential challenge, and the answer to that challenge, verified and
//! recorded.
//!
//! Everything a node sends is an unauthenticated claim. What authorizes
//! an enrollment is an endorsement key an authority vouches for, the
//! EC2 API or a CA with the inventory, and a credential only that TPM
//! can recover. A false claim gets a challenge nobody can answer.
//!
//! The node's tenant token names the tenant it enrolls into. The token
//! is a secret every node of the tenant holds, so it only chooses: the
//! instance's account or the endorsement key must be one the policy
//! gives that tenant as well. The policy names a token by its digest,
//! and so does shirudo.tenant_tokens for one the tree service made for
//! an operator.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use hyper::Method;
use hyper::body::Bytes;
use hyper::http::request::Parts;
use serde::Serialize;
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tracing::{error, info, warn};
use zeroize::Zeroizing;

use super::ec2::{Ec2, Ec2Error, Instance, Scope};
use super::policy::Policy;
use super::proto::{
    self, ANSWER_MAX, CHALLENGE_MAX, CHALLENGE_SCHEMA, Challenge, Claim, EkClaim, EnrollResult,
    Provider, REQUEST_MAX, RESULT_SCHEMA, Reason,
};
use super::session::{Session, TokenError, TokenKey};
use super::store::{Binding, Bindings, Outcome, Record};
use crate::runtime::cache::Cache;
use crate::runtime::clickhouse::{ChError, ClickHouse};
use crate::runtime::clock::Clock;
use crate::runtime::command::{RunError, Shirudo, Slot};
use crate::runtime::server::{Reply, Route, Routes};
use crate::runtime::{hex, tpm};
use crate::tenant::external_id;
use crate::tenant::token_sha256;

/// The most an attest command prints: ATTEST_REPORT_MAX of
/// util/attest.h is 8 KiB, and attest challenge adds two lines to its
/// report.
const ATTEST_STDOUT_MAX: u64 = 16 * 1024;

/// The longest report a record keeps.
const REPORT_MAX: usize = 8 * 1024;

/// How long an instance stays allowed without EC2 asked again.
const INSTANCE_TTL: Duration = Duration::from_secs(300);
/// How long a refusal is reused. Shorter than the pause before a node
/// tries again, so that an instance refused while it started, or before
/// it had its tag, is looked for again then: the refusal only spares
/// EC2 a burst of requests that name the same instance.
pub const REFUSAL_TTL: Duration = Duration::from_secs(5);
/// Instances remembered at once. Anyone can name an instance.
const INSTANCES_MAX: usize = 65536;
/// Endorsement keys remembered. Only authorized instances get here.
const EKS_MAX: usize = 262144;

/// What an instance is remembered under: what EC2 says of it is said
/// to one tenant, since a tenant may have EC2 asked through a role of
/// its own. Neither part holds a slash.
fn instance_key(tenant: &str, instance_id: &str) -> String {
    format!("{tenant}/{instance_id}")
}

/// Somewhere the instances of one tenant are looked for, and what one
/// found there must be.
struct Place {
    scope: Scope,
    /// Tried in order until one knows the instance.
    regions: Vec<String>,
    /// The accounts the instance may be of.
    accounts: Vec<String>,
    /// Empty accepts any AMI.
    image_ids: Vec<String>,
    require_tags: BTreeMap<String, String>,
    /// What an enrollment from here records as its source.
    source: String,
}

impl Place {
    /// Holds an instance a region of the place knows to what the place
    /// wants. A role answers for its own account alone, and the account
    /// is checked all the same: the row says which one the tenant
    /// meant.
    fn judge(&self, region: &str, instance: &Instance) -> AwsVerdict {
        if instance.state != "running" {
            return AwsVerdict::Refused("the instance is not running");
        }
        if !self.accounts.contains(&instance.owner_id) {
            return AwsVerdict::Refused("the instance is of another account");
        }
        if !self.image_ids.is_empty() && !self.image_ids.contains(&instance.image_id) {
            return AwsVerdict::Refused("the instance runs another image");
        }
        for (key, value) in &self.require_tags {
            if !instance.tags.iter().any(|(k, v)| k == key && v == value) {
                return AwsVerdict::Refused("the instance lacks a required tag");
            }
        }
        AwsVerdict::Allowed {
            scope: self.scope.clone(),
            region: region.to_string(),
            account: instance.owner_id.clone(),
            image_id: instance.image_id.clone(),
            source: self.source.clone(),
        }
    }
}

/// What the service decided about an instance for a tenant.
#[derive(Clone, Debug, PartialEq, Eq)]
enum AwsVerdict {
    Allowed {
        /// The credentials that saw the instance, for its key.
        scope: Scope,
        source: String,
        region: String,
        account: String,
        image_id: String,
    },
    /// Why, for the log. The node only learns `policy`.
    Refused(&'static str),
}

/// The replies only an enrollment makes.
impl Reply {
    fn refused(reason: Reason, ak_name: &str, node_id: &str) -> Reply {
        let status = match reason {
            Reason::Policy | Reason::Verify => 403,
            Reason::Rebound => 409,
            Reason::Expired => 410,
        };
        Reply::document(
            status,
            &EnrollResult {
                schema: RESULT_SCHEMA,
                status: "refused",
                ak_name,
                node_id,
                reason: Some(reason),
            },
        )
    }

    fn busy() -> Reply {
        Reply::plain(429, "too many requests")
    }

    fn unavailable() -> Reply {
        Reply::plain(503, "try again later")
    }
}

/// An endorsement key that passed its provider's authorization, and
/// what the node is enrolled as.
struct Grant {
    provider: Provider,
    subject: String,
    region: String,
    ek_kind: String,
    ek_public: String,
    ek_name: String,
    /// The certificate to chain to the policy's bundle, on `tpm`.
    ek_certificate: Option<String>,
    node_id: String,
    source: String,
    tenant: String,
}

#[derive(Serialize)]
struct KeyName<'a> {
    name: &'a str,
}

#[derive(Serialize)]
struct KeyPublic<'a> {
    #[serde(rename = "type")]
    kind: &'a str,
    public: &'a str,
    name: &'a str,
}

/// The fields attest_challenge_make() reads from its --evidence file.
#[derive(Serialize)]
struct ChallengeInput<'a> {
    ak: KeyName<'a>,
    ek: KeyPublic<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ek_certificate: Option<&'a str>,
}

pub struct Service {
    policy: Policy,
    key: TokenKey,
    shirudo: Shirudo,
    ec2: Option<Arc<dyn Ec2>>,
    bindings: Bindings,
    clock: Clock,
    instances: Cache<AwsVerdict>,
    refusals: Cache<&'static str>,
    eks: Cache<tpm::Ek>,
}

impl Service {
    /// `ec2` is None when the policy has neither `aws` nor `aws_roles`.
    pub fn new(
        policy: Policy,
        key: TokenKey,
        shirudo: Shirudo,
        ec2: Option<Arc<dyn Ec2>>,
        clickhouse: ClickHouse,
        clock: Clock,
    ) -> Service {
        Service {
            policy,
            key,
            shirudo,
            ec2,
            bindings: Bindings::new(clickhouse),
            clock,
            instances: Cache::new(Some(INSTANCE_TTL), INSTANCES_MAX),
            refusals: Cache::new(Some(REFUSAL_TTL), INSTANCES_MAX),
            eks: Cache::new(None, EKS_MAX),
        }
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// Commands started so far.
    pub fn commands_run(&self) -> u64 {
        self.shirudo.runs()
    }

    /// POST /v1/enroll.
    pub async fn enroll(&self, body: &[u8]) -> Reply {
        let request = match proto::parse_request(body) {
            Ok(request) => request,
            Err(why) => {
                info!(why, "malformed request");
                return Reply::plain(400, "malformed request");
            }
        };
        let ak_name = request.ak_name;
        // An unknown token is refused as a node of another tenant is,
        // so the reply tells neither apart.
        let token = request.tenant_token.0.as_str();
        let grant = match request.claim {
            Claim::Aws { instance_id } => match &self.ec2 {
                Some(ec2) => {
                    self.authorize_aws(ec2.as_ref(), &instance_id, &ak_name, token)
                        .await
                }
                None => Err(self.refuse_policy(
                    &ak_name,
                    &instance_id,
                    "the aws provider is not configured",
                )),
            },
            Claim::Tpm { ek, ek_certificate } => match &self.policy.tpm {
                Some(_) => {
                    self.authorize_tpm(ek, ek_certificate, &ak_name, token)
                        .await
                }
                None => Err(self.refuse_policy(
                    &ak_name,
                    &ek.name,
                    "the tpm provider is not configured",
                )),
            },
        };
        match grant {
            Ok(grant) => self.challenge(&ak_name, grant).await,
            Err(reply) => reply,
        }
    }

    fn refuse_policy(&self, ak_name: &str, subject: &str, why: &str) -> Reply {
        info!(subject, ak_name, why, "refused by policy");
        Reply::refused(Reason::Policy, ak_name, "")
    }

    /// The reply when ClickHouse did not say whose a token is.
    fn tenant_unknown(&self, ak_name: &str, subject: &str, e: ChError) -> Reply {
        warn!(subject, ak_name, error = %e, "cannot look up the tenant of a token");
        Reply::unavailable()
    }

    /// Where the instances of the tenant are looked for: with the
    /// service's own credentials where the policy gives the tenant
    /// accounts, or else through the role of each account the tenant
    /// registered. None is a tenant with neither.
    async fn places(&self, tenant: &str) -> Result<Option<Vec<Place>>, ChError> {
        let own = self.policy.tenants.get(tenant).map(|t| &t.aws_accounts);
        if let (Some(aws), Some(accounts)) = (&self.policy.aws, own)
            && !accounts.is_empty()
        {
            return Ok(Some(vec![Place {
                scope: Scope::Own,
                regions: aws.regions.clone(),
                // Of the policy's accounts, and among them one of the
                // tenant's.
                accounts: aws
                    .accounts
                    .iter()
                    .filter(|account| accounts.contains(account))
                    .cloned()
                    .collect(),
                image_ids: aws.image_ids.clone().unwrap_or_default(),
                require_tags: aws.require_tags.clone(),
                source: aws.source.clone(),
            }]));
        }
        if self.policy.aws_roles.is_none() {
            return Ok(None);
        }
        let registered = self.bindings.aws_accounts(tenant).await?;
        if registered.is_empty() {
            return Ok(None);
        }
        Ok(Some(
            registered
                .into_iter()
                .map(|a| Place {
                    scope: Scope::Role {
                        account: a.account.clone(),
                        role: a.role,
                        external_id: external_id(tenant),
                    },
                    regions: a.regions,
                    source: format!("aws-role:{tenant}:{}", a.account),
                    accounts: vec![a.account],
                    image_ids: a.image_ids,
                    require_tags: a.require_tags,
                })
                .collect(),
        ))
    }

    /// Asks EC2 for the instance in each place until one knows it, and
    /// holds it to what that place wants. None when a call failed and
    /// no place knew the instance: that is no decision.
    async fn find_instance(
        &self,
        ec2: &dyn Ec2,
        places: &[Place],
        instance_id: &str,
    ) -> Option<AwsVerdict> {
        let mut failed = false;
        for place in places {
            for region in &place.regions {
                match ec2
                    .describe_instances(&place.scope, region, instance_id)
                    .await
                {
                    Ok(Some(instance)) => return Some(place.judge(region, &instance)),
                    Ok(None) => {}
                    // The place's other regions would fail the same
                    // way; another place has credentials of its own.
                    Err(Ec2Error::Unavailable(why)) | Err(Ec2Error::Refused(why)) => {
                        warn!(
                            instance_id,
                            region,
                            source = place.source,
                            why,
                            "DescribeInstances failed"
                        );
                        failed = true;
                        break;
                    }
                }
            }
        }
        (!failed).then_some(AwsVerdict::Refused(
            "no region of the tenant's accounts knows the instance",
        ))
    }

    async fn authorize_aws(
        &self,
        ec2: &dyn Ec2,
        instance_id: &str,
        ak_name: &str,
        token: &str,
    ) -> Result<Grant, Reply> {
        let now = Instant::now();
        let tenant = self
            .tenant_named(token)
            .await
            .map_err(|e| self.tenant_unknown(ak_name, instance_id, e))?;
        let Some(tenant) = tenant else {
            return Err(self.refuse_policy(ak_name, instance_id, "no tenant has the token"));
        };
        let key = instance_key(&tenant, instance_id);
        let remembered = self
            .instances
            .get(&key, now)
            .or_else(|| self.refusals.get(&key, now).map(AwsVerdict::Refused));
        let verdict = match remembered {
            Some(verdict) => verdict,
            None => {
                let places = self
                    .places(&tenant)
                    .await
                    .map_err(|e| self.tenant_unknown(ak_name, instance_id, e))?;
                // Not remembered: a tenant that registers its account
                // next enrolls at once.
                let Some(places) = places else {
                    let why = "the token's tenant has no AWS account";
                    return Err(self.refuse_policy(ak_name, instance_id, why));
                };
                // A failed call is not a decision, so it is not
                // remembered: the node tries again and so does the
                // service.
                let Some(verdict) = self.find_instance(ec2, &places, instance_id).await else {
                    return Err(Reply::unavailable());
                };
                match &verdict {
                    AwsVerdict::Allowed { .. } => self.instances.insert(&key, verdict.clone(), now),
                    AwsVerdict::Refused(why) => self.refusals.insert(&key, why, now),
                }
                verdict
            }
        };
        let (scope, region, source) = match verdict {
            AwsVerdict::Allowed {
                scope,
                region,
                source,
                ..
            } => (scope, region, source),
            AwsVerdict::Refused(why) => return Err(self.refuse_policy(ak_name, instance_id, why)),
        };

        let ek = match self.eks.get(&key, now) {
            Some(ek) => ek,
            None => {
                let value = match ec2
                    .get_instance_tpm_ek_pub(&scope, &region, instance_id)
                    .await
                {
                    Ok(value) => value,
                    Err(Ec2Error::Unavailable(why)) => {
                        warn!(
                            instance_id,
                            region, source, why, "GetInstanceTpmEkPub failed"
                        );
                        return Err(Reply::unavailable());
                    }
                    Err(Ec2Error::Refused(why)) => {
                        warn!(
                            instance_id,
                            region, why, "EC2 has no endorsement key for the instance"
                        );
                        return Err(Reply::refused(Reason::Policy, ak_name, ""));
                    }
                };
                // A key the service cannot challenge is not cached, so
                // a later answer from EC2 is read afresh.
                let ek = match tpm::aws_ek(&value) {
                    Ok(ek) => ek,
                    Err(why) => {
                        warn!(
                            instance_id,
                            region,
                            ?why,
                            "EC2 returned an endorsement key the service does not accept"
                        );
                        return Err(Reply::refused(Reason::Policy, ak_name, ""));
                    }
                };
                self.eks.insert(&key, ek.clone(), now);
                ek
            }
        };
        Ok(Grant {
            provider: Provider::Aws,
            subject: instance_id.to_string(),
            region,
            ek_kind: "rsa".into(),
            ek_public: ek.public_hex,
            ek_name: ek.name,
            ek_certificate: None,
            // The only name the policy's node_id takes.
            node_id: instance_id.to_string(),
            source,
            tenant,
        })
    }

    /// The tenant a token names, whether or not the policy names that
    /// tenant: a tenant made at a login is in no policy file.
    async fn tenant_named(&self, token: &str) -> Result<Option<String>, ChError> {
        if let Some((name, _)) = self.policy.tenant_of(token) {
            return Ok(Some(name.to_string()));
        }
        self.bindings.token_tenant(&token_sha256(token)).await
    }

    /// An endorsement key is enrolled into the tenant of the node's
    /// token, when that tenant claims the key in
    /// shirudo.tenant_machines. The claim says the machine is the
    /// tenant's and what it is called; what other tenants claim is not
    /// read, so a claim on a key keeps nobody else from enrolling it.
    /// That the key is in a TPM is the certificate's to show, against
    /// the policy's issuers, when the challenge is made.
    async fn authorize_tpm(
        &self,
        ek: EkClaim,
        ek_certificate: String,
        ak_name: &str,
        token: &str,
    ) -> Result<Grant, Reply> {
        if !tpm::name_matches(&ek.public, &ek.name) {
            return Err(self.refuse_policy(
                ak_name,
                &ek.name,
                "ek.name is not the name of ek.public",
            ));
        }
        let tenant = self
            .tenant_named(token)
            .await
            .map_err(|e| self.tenant_unknown(ak_name, &ek.name, e))?;
        let Some(tenant) = tenant else {
            return Err(self.refuse_policy(ak_name, &ek.name, "no tenant has the token"));
        };
        let claim = self
            .bindings
            .claim(&ek.name, &tenant)
            .await
            .map_err(|e| self.tenant_unknown(ak_name, &ek.name, e))?;
        let Some(claim) = claim else {
            let why = "the token's tenant does not claim the endorsement key";
            return Err(self.refuse_policy(ak_name, &ek.name, why));
        };
        Ok(Grant {
            provider: Provider::Tpm,
            subject: ek.name.clone(),
            region: String::new(),
            ek_kind: ek.kind,
            ek_public: ek.public,
            ek_name: ek.name,
            ek_certificate: Some(ek_certificate),
            node_id: claim.node_id,
            source: format!("machines:{}", claim.tenant),
            tenant: claim.tenant,
        })
    }

    /// Takes a command slot, then a scratch directory with `file`
    /// written into it, for a command to read. The reply is busy when
    /// no slot is free, and unavailable when the directory or the file
    /// cannot be made; `what` is the log line for the file.
    async fn prepare(
        &self,
        file: &str,
        bytes: &[u8],
        what: &'static str,
    ) -> Result<(Slot, TempDir), Reply> {
        let Some(slot) = self.shirudo.try_slot() else {
            return Err(Reply::busy());
        };
        let dir = match self.shirudo.scratch().await {
            Ok(dir) => dir,
            Err(e) => {
                error!(error = %e, "cannot make a scratch directory");
                return Err(Reply::unavailable());
            }
        };
        if let Err(e) = tokio::fs::write(dir.path().join(file), bytes).await {
            error!(error = %e, "{what}");
            return Err(Reply::unavailable());
        }
        Ok((slot, dir))
    }

    /// Makes the credential challenge for a granted key and seals the
    /// session.
    async fn challenge(&self, ak_name: &str, grant: Grant) -> Reply {
        let input = ChallengeInput {
            ak: KeyName { name: ak_name },
            ek: KeyPublic {
                kind: &grant.ek_kind,
                public: &grant.ek_public,
                name: &grant.ek_name,
            },
            ek_certificate: grant.ek_certificate.as_deref(),
        };
        let bytes = match serde_json::to_vec(&input) {
            Ok(bytes) => bytes,
            Err(e) => {
                error!(error = %e, "cannot write the challenge input");
                return Reply::unavailable();
            }
        };
        let (slot, dir) = match self
            .prepare("keys.json", &bytes, "cannot write the challenge input")
            .await
        {
            Ok(prepared) => prepared,
            Err(reply) => return reply,
        };
        // Relative paths: the command runs in the scratch directory.
        let mut args = vec![
            "attest",
            "challenge",
            "--evidence",
            "keys.json",
            "--ak-name",
            ak_name,
        ];
        match grant.provider {
            // EC2 vouched for this name. The challenge is for no other.
            Provider::Aws => args.extend(["--ek-name", &grant.ek_name]),
            // The bundle vouches. No --ek-name here: with it, attest
            // challenge would accept a key without a certificate.
            Provider::Tpm => match &self.policy.tpm {
                Some(tpm) => args.extend(["--ek-ca", &tpm.ek_ca]),
                None => return Reply::unavailable(),
            },
        }
        args.extend(["--output", "challenge.json"]);
        let run = self
            .shirudo
            .run(&slot, dir.path(), &args, ATTEST_STDOUT_MAX);
        let output = match run.await {
            Ok(output) => output,
            Err(e) => return self.command_failed("challenge", e),
        };
        match output.status {
            Some(0) => {}
            // attest challenge said no: the key is not an endorsement
            // key, or its certificate does not chain to the bundle.
            Some(1) | Some(2) => {
                return self.refuse_policy(
                    ak_name,
                    &grant.subject,
                    "attest challenge refused the endorsement key",
                );
            }
            status => {
                error!(?status, "attest challenge ended unexpectedly");
                return Reply::unavailable();
            }
        }
        let Some(credential) = credential_line(&output.stdout) else {
            error!("attest challenge printed no credential");
            return Reply::unavailable();
        };
        drop(output);
        let document = match tokio::fs::read(dir.path().join("challenge.json")).await {
            Ok(bytes) if bytes.len() <= CHALLENGE_MAX => String::from_utf8(bytes).ok(),
            _ => None,
        };
        let Some(document) = document
            .filter(|text| text.trim_start().starts_with('{'))
            .and_then(|text| RawValue::from_string(text.trim().to_string()).ok())
        else {
            error!("attest challenge wrote no challenge document");
            return Reply::unavailable();
        };
        drop(slot);

        let mut nonce = [0u8; 32];
        if aws_lc_rs::rand::fill(&mut nonce).is_err() {
            error!("no random bytes for a nonce");
            return Reply::unavailable();
        }
        let nonce = hex::encode(&nonce);
        let session = Session {
            provider: grant.provider,
            subject: grant.subject,
            region: grant.region,
            ak_name: ak_name.to_string(),
            ek_name: grant.ek_name,
            node_id: grant.node_id,
            source: grant.source,
            tenant: grant.tenant,
            nonce: nonce.clone(),
            credential,
            expires: (self.clock)().saturating_add(self.policy.challenge_ttl_s),
        };
        let token = match self.key.seal(&session) {
            Ok(token) => token,
            Err(e) => {
                error!(error = ?e, "cannot seal a session token");
                return Reply::unavailable();
            }
        };
        // Never the credential, never the token.
        info!(
            nonce,
            subject = session.subject,
            ak_name,
            "challenge issued"
        );
        Reply::document(
            200,
            &Challenge {
                schema: CHALLENGE_SCHEMA,
                nonce: &nonce,
                session: &token,
                challenge: &document,
            },
        )
    }

    fn command_failed(&self, what: &str, e: RunError) -> Reply {
        match e {
            RunError::Timeout => error!(what, "the shirudo command timed out"),
            RunError::Io(e) => error!(what, error = %e, "cannot run the shirudo command"),
        }
        Reply::unavailable()
    }

    /// POST /v1/enroll/answer.
    pub async fn answer(&self, body: &[u8]) -> Reply {
        let answer = match proto::parse_answer(body) {
            Ok(answer) => answer,
            Err(why) => {
                info!(why, "malformed answer");
                return Reply::plain(400, "malformed answer");
            }
        };
        let session = match self.key.open(&answer.session, (self.clock)()) {
            Ok(session) => session,
            Err(e) => {
                // Changed, sealed before a restart, or too old. The
                // node starts over either way.
                let why = if e == TokenError::Expired {
                    "expired"
                } else {
                    "unreadable"
                };
                info!(why, "session token refused");
                return Reply::refused(Reason::Expired, "", "");
            }
        };
        let (ak_name, node_id) = (session.ak_name.as_str(), session.node_id.as_str());

        // Junk never reaches the command.
        let seen = proto::peek_evidence(answer.evidence);
        if seen.nonce != session.nonce || seen.ak_name != session.ak_name {
            info!(
                nonce = session.nonce,
                ak_name, "the evidence is not for this session"
            );
            return Reply::refused(Reason::Verify, ak_name, node_id);
        }

        let (slot, dir) = match self
            .prepare(
                "evidence.json",
                answer.evidence.as_bytes(),
                "cannot write the evidence",
            )
            .await
        {
            Ok(prepared) => prepared,
            Err(reply) => return reply,
        };
        let mut args: Vec<&str> = vec![
            "attest",
            "verify",
            "--evidence",
            "evidence.json",
            "--nonce",
            &session.nonce,
            "--ak-name",
            ak_name,
            "--ek-name",
            &session.ek_name,
            "--expect-credential",
            session.credential.as_str(),
        ];
        let pins = self
            .policy
            .expect
            .as_ref()
            .map(|e| e.verify_args())
            .unwrap_or_default();
        args.extend(pins.iter().map(String::as_str));
        let run = self
            .shirudo
            .run(&slot, dir.path(), &args, ATTEST_STDOUT_MAX);
        let output = match run.await {
            Ok(output) => output,
            Err(e) => return self.command_failed("verify", e),
        };
        drop(slot);
        drop(dir);
        let report = report_of(&output.stdout);

        let key = instance_key(&session.tenant, &session.subject);
        let (account, image_id) = match self.instances.peek(&key) {
            Some(AwsVerdict::Allowed {
                account, image_id, ..
            }) if session.provider == Provider::Aws => (account, image_id),
            _ => Default::default(),
        };
        // What every record of this answer says, whatever the verdict.
        let base = Record {
            provider: session.provider.as_str(),
            ak_name: session.ak_name.clone(),
            ek_name: session.ek_name.clone(),
            node_id: session.node_id.clone(),
            source: session.source.clone(),
            tenant: session.tenant.clone(),
            subject: session.subject.clone(),
            account,
            region: session.region.clone(),
            image_id,
            boot_id: seen.boot_id,
            report,
            ..Record::default()
        };
        let refusal = |reason: Reason| Record {
            verdict: "refused",
            reason: reason.as_str(),
            answer_sha256: hex::encode(&Sha256::digest(answer.evidence.as_bytes())),
            ..base.clone()
        };

        match output.status {
            Some(0) => {}
            // 1 is verdict: fail. 2 is a document attest verify cannot
            // read as evidence, which only the node can have caused:
            // the service builds every argument from checked values.
            Some(1) | Some(2) => {
                info!(
                    nonce = session.nonce,
                    ak_name, "the evidence did not verify"
                );
                // Nothing is used up: the node may answer again.
                if let Err(e) = self.bindings.record(&refusal(Reason::Verify)).await {
                    warn!(ak_name, error = %e, "cannot record a verify refusal");
                }
                return Reply::refused(Reason::Verify, ak_name, node_id);
            }
            status => {
                error!(?status, "attest verify ended unexpectedly");
                return Reply::unavailable();
            }
        }

        let binding = Binding {
            ak_name: session.ak_name.clone(),
            ek_name: session.ek_name.clone(),
            node_id: session.node_id.clone(),
            source: session.source.clone(),
            tenant: session.tenant.clone(),
        };
        // --ek-name pinned the evidence's endorsement key to the one
        // that was vouched for, so its public area and certificate are
        // that key's.
        let enrolled = Record {
            verdict: "enrolled",
            ek_public: seen.ek_public,
            ek_certificate: seen.ek_certificate,
            nonce: session.nonce.clone(),
            credential: Zeroizing::new(session.credential.to_string()),
            answer: answer.evidence.to_string(),
            ..base.clone()
        };
        match self
            .bindings
            .enroll(&binding, &enrolled, &refusal(Reason::Rebound))
            .await
        {
            Ok(Outcome::New) => {
                info!(
                    nonce = session.nonce,
                    subject = session.subject,
                    ak_name,
                    node_id,
                    tenant = session.tenant,
                    "enrolled"
                );
            }
            Ok(Outcome::Repeat) => {
                info!(
                    nonce = session.nonce,
                    subject = session.subject,
                    ak_name,
                    node_id,
                    "already enrolled"
                );
            }
            Ok(Outcome::Rebound) => {
                warn!(
                    subject = session.subject,
                    ak_name, node_id, "the key is bound otherwise"
                );
                return Reply::refused(Reason::Rebound, ak_name, node_id);
            }
            Err(e) => {
                warn!(ak_name, error = %e, "cannot enroll the binding");
                return Reply::unavailable();
            }
        }
        Reply::document(
            200,
            &EnrollResult {
                schema: RESULT_SCHEMA,
                status: "enrolled",
                ak_name,
                node_id,
                reason: None,
            },
        )
    }
}

/// The two requests of an enrollment.
pub enum Call {
    Enroll,
    Answer,
}

impl Routes for Service {
    type Call = Call;

    fn budget(&self) -> (u32, u32) {
        let limits = &self.policy.limits;
        (limits.per_ip_burst, limits.per_ip_per_minute)
    }

    fn route(&self, head: &Parts) -> Route<Call> {
        match (&head.method, head.uri.path()) {
            (&Method::POST, "/v1/enroll") => Route::Call(Call::Enroll, REQUEST_MAX),
            (&Method::POST, "/v1/enroll/answer") => Route::Call(Call::Answer, ANSWER_MAX),
            (_, "/v1/enroll" | "/v1/enroll/answer") => Route::WrongMethod,
            _ => Route::Unknown,
        }
    }

    async fn call(&self, _peer: IpAddr, call: Call, body: Bytes) -> Reply {
        match call {
            Call::Enroll => self.enroll(&body).await,
            Call::Answer => self.answer(&body).await,
        }
    }
}

/// The credential in what attest challenge printed: the one line
/// `credential: ` and 64 lowercase hex digits. None when there is no
/// such line or more than one.
fn credential_line(stdout: &[u8]) -> Option<Zeroizing<String>> {
    let mut found = None;
    for line in stdout.split(|b| *b == b'\n') {
        let Some(value) = line.strip_prefix(b"credential: ") else {
            continue;
        };
        if found.is_some() {
            return None;
        }
        let value = std::str::from_utf8(value).ok()?;
        if !hex::is_hex_of(value, 32) {
            return None;
        }
        found = Some(Zeroizing::new(value.to_string()));
    }
    found
}

/// A command's report as a record keeps it: text, at most REPORT_MAX
/// bytes.
fn report_of(stdout: &[u8]) -> String {
    let mut report = String::from_utf8_lossy(stdout).into_owned();
    if report.len() > REPORT_MAX {
        let mut end = REPORT_MAX;
        while !report.is_char_boundary(end) {
            end -= 1;
        }
        report.truncate(end);
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_credential_line_of_attest_challenge() {
        let credential = "0f".repeat(32);
        let out = format!(
            "  OK    endorsement key: name matches its public area\nchallenge: challenge.json\ncredential: {credential}\n"
        );
        assert_eq!(
            credential_line(out.as_bytes()).unwrap().as_str(),
            credential
        );
        // Without the final newline too.
        assert_eq!(
            credential_line(out.trim_end().as_bytes()).unwrap().as_str(),
            credential
        );
    }

    #[test]
    fn output_without_one_well_formed_credential() {
        let credential = "0f".repeat(32);
        for bad in [
            String::new(),
            "verdict: fail\n".to_string(),
            format!("credential:{credential}\n"),
            format!(" credential: {credential}\n"),
            format!("credential: {}\n", &credential[..62]),
            format!("credential: {credential}00\n"),
            format!("credential: {}\n", credential.to_uppercase()),
            format!("credential: {credential} \n"),
            format!("credential: {credential}\r\n"),
            format!("credential: {credential}\ncredential: {credential}\n"),
            format!("credential: {credential}\ncredential: junk\n"),
        ] {
            assert!(credential_line(bad.as_bytes()).is_none(), "{bad:?}");
        }
        assert!(credential_line(b"credential: \xff\xfe\n").is_none());
    }

    #[test]
    fn a_report_is_bounded_text() {
        assert_eq!(report_of(b"verdict: fail\n"), "verdict: fail\n");
        let long = "\u{00e9}".repeat(REPORT_MAX);
        let report = report_of(long.as_bytes());
        assert!(report.len() <= REPORT_MAX);
        assert!(report.chars().all(|c| c == '\u{00e9}'));
        assert_eq!(report_of(b"a\xffb"), "a\u{fffd}b");
    }

    fn place() -> Place {
        Place {
            scope: Scope::Own,
            regions: vec!["eu-central-1".into()],
            accounts: vec!["123456789012".into()],
            image_ids: vec!["ami-0123456789abcdef0".into()],
            require_tags: BTreeMap::from([("shirudo:group".to_string(), "prod-eu".to_string())]),
            source: "aws:123456789012".into(),
        }
    }

    fn instance() -> Instance {
        Instance {
            owner_id: "123456789012".into(),
            state: "running".into(),
            image_id: "ami-0123456789abcdef0".into(),
            tags: vec![
                ("Name".into(), "edge".into()),
                ("shirudo:group".into(), "prod-eu".into()),
            ],
        }
    }

    #[test]
    fn an_instance_is_held_against_every_rule() {
        let allowed = place().judge("eu-central-1", &instance());
        assert_eq!(
            allowed,
            AwsVerdict::Allowed {
                scope: Scope::Own,
                source: "aws:123456789012".into(),
                region: "eu-central-1".into(),
                account: "123456789012".into(),
                image_id: "ami-0123456789abcdef0".into(),
            }
        );
        let refused = |change: fn(&mut Instance)| {
            let mut other = instance();
            change(&mut other);
            matches!(
                place().judge("eu-central-1", &other),
                AwsVerdict::Refused(_)
            )
        };
        assert!(refused(|i| i.state = "stopped".into()));
        assert!(refused(|i| i.state = String::new()));
        assert!(refused(|i| i.owner_id = "999999999999".into()));
        assert!(refused(|i| i.image_id = "ami-00000000".into()));
        assert!(refused(|i| i.tags.pop().map(|_| ()).unwrap_or(())));
        assert!(refused(|i| i.tags[1].1 = "prod-us".into()));
        // A tag's key is matched whole, and so is its value.
        assert!(refused(|i| i.tags[1].0 = "shirudo:group2".into()));
    }

    #[test]
    fn rules_left_open_accept_anything() {
        let open = Place {
            image_ids: Vec::new(),
            require_tags: BTreeMap::new(),
            ..place()
        };
        let other = Instance {
            image_id: "ami-ffffffff".into(),
            tags: Vec::new(),
            ..instance()
        };
        assert!(matches!(
            open.judge("r", &other),
            AwsVerdict::Allowed { .. }
        ));
    }

    #[test]
    fn refusals_map_to_their_status() {
        assert_eq!(Reply::refused(Reason::Policy, "a", "").status, 403);
        assert_eq!(Reply::refused(Reason::Verify, "a", "n").status, 403);
        assert_eq!(Reply::refused(Reason::Rebound, "a", "n").status, 409);
        let expired = Reply::refused(Reason::Expired, "", "");
        assert_eq!(expired.status, 410);
        assert_eq!(
            String::from_utf8(expired.body).unwrap(),
            r#"{"schema":"shirudo.enroll.result/1","status":"refused","ak_name":"","node_id":"","reason":"expired"}"#
        );
    }
}
