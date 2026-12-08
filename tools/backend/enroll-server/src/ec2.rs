// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The two EC2 calls the `aws` provider rests on, behind a trait so that
//! the tests run against an in-memory fake.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;

use aws_sdk_ec2::error::{ProvideErrorMetadata, SdkError};
use aws_sdk_ec2::types::{EkPubKeyFormat, EkPubKeyType};

/// The external ID the service gives when it assumes a role a tenant
/// made for it. A tenant's name is the backend's to give and comes from
/// the token of the node that enrolls, never from a request, so one
/// tenant cannot have the service act under another's.
pub fn external_id(tenant: &str) -> String {
    format!("shirudo:{tenant}")
}

/// What DescribeInstances says about one instance.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Instance {
    /// The account of the reservation the instance is in.
    pub owner_id: String,
    /// `running`, `stopped` and so on.
    pub state: String,
    pub image_id: String,
    pub tags: Vec<(String, String)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ec2Error {
    /// Throttling, an outage, a transport error or access denied: the
    /// node tries again later. The text is for the log.
    Unavailable(String),
    /// EC2 answered that the instance has no such key.
    Refused(String),
}

pub type Ec2Future<'a, T> = Pin<Box<dyn Future<Output = Result<T, Ec2Error>> + Send + 'a>>;

pub trait Ec2: Send + Sync {
    /// The instance, or None when the region does not know it.
    fn describe_instances<'a>(
        &'a self,
        region: &'a str,
        instance_id: &'a str,
    ) -> Ec2Future<'a, Option<Instance>>;

    /// The instance's RSA-2048 endorsement key as a `tpmt` value, the
    /// text EC2 returns.
    fn get_instance_tpm_ek_pub<'a>(
        &'a self,
        region: &'a str,
        instance_id: &'a str,
    ) -> Ec2Future<'a, String>;
}

/// EC2 through the AWS SDK, one client per region of the policy.
pub struct SdkEc2 {
    clients: HashMap<String, aws_sdk_ec2::Client>,
}

impl SdkEc2 {
    /// Loads credentials through the standard chain: the instance role,
    /// the environment, a profile.
    pub async fn new(regions: &[String]) -> SdkEc2 {
        let base = aws_config::load_defaults(aws_config::BehaviorVersion::latest()).await;
        let clients = regions
            .iter()
            .map(|region| {
                let config = aws_sdk_ec2::config::Builder::from(&base)
                    .region(aws_sdk_ec2::config::Region::new(region.clone()))
                    .build();
                (region.clone(), aws_sdk_ec2::Client::from_conf(config))
            })
            .collect();
        SdkEc2 { clients }
    }

    fn client(&self, region: &str) -> Result<&aws_sdk_ec2::Client, Ec2Error> {
        self.clients
            .get(region)
            .ok_or_else(|| Ec2Error::Unavailable(format!("no client for region {region}")))
    }
}

/// Error codes that say the request was understood and the instance is
/// not there, as opposed to the service failing or refusing the caller.
fn unknown_instance(code: Option<&str>) -> bool {
    matches!(
        code,
        Some("InvalidInstanceID.NotFound") | Some("InvalidInstanceID.Malformed")
    )
}

/// Codes after which the same call may succeed later, or which say the
/// service's own role is wrong. Neither is the node's fault.
fn unavailable(code: Option<&str>) -> bool {
    match code {
        None => true,
        Some(code) => {
            code.contains("Throttl")
                || matches!(
                    code,
                    "RequestLimitExceeded"
                        | "UnauthorizedOperation"
                        | "AuthFailure"
                        | "AccessDenied"
                        | "OptInRequired"
                        | "Blocked"
                        | "InternalError"
                        | "InternalFailure"
                        | "ServiceUnavailable"
                        | "Unavailable"
                        | "RequestExpired"
                        | "ExpiredToken"
                        | "InvalidClientTokenId"
                        | "SignatureDoesNotMatch"
                )
        }
    }
}

fn describe<E: ProvideErrorMetadata, R>(error: &SdkError<E, R>) -> String {
    match error {
        SdkError::ServiceError(e) => format!(
            "{}: {}",
            e.err().code().unwrap_or("no code"),
            e.err().message().unwrap_or("no message")
        ),
        SdkError::TimeoutError(_) => "timed out".into(),
        SdkError::DispatchFailure(_) => "cannot reach EC2".into(),
        SdkError::ResponseError(_) => "unreadable response".into(),
        SdkError::ConstructionFailure(_) => "cannot build the request".into(),
        _ => "failed".into(),
    }
}

fn code_of<E: ProvideErrorMetadata, R>(error: &SdkError<E, R>) -> Option<&str> {
    error.as_service_error().and_then(|e| e.code())
}

impl Ec2 for SdkEc2 {
    fn describe_instances<'a>(
        &'a self,
        region: &'a str,
        instance_id: &'a str,
    ) -> Ec2Future<'a, Option<Instance>> {
        Box::pin(async move {
            let result = self
                .client(region)?
                .describe_instances()
                .instance_ids(instance_id)
                .send()
                .await;
            let output = match result {
                Ok(output) => output,
                Err(e) if unknown_instance(code_of(&e)) => return Ok(None),
                Err(e) => return Err(Ec2Error::Unavailable(describe(&e))),
            };
            for reservation in output.reservations() {
                for instance in reservation.instances() {
                    if instance.instance_id() != Some(instance_id) {
                        continue;
                    }
                    return Ok(Some(Instance {
                        owner_id: reservation.owner_id().unwrap_or_default().to_string(),
                        state: instance
                            .state()
                            .and_then(|state| state.name())
                            .map(|name| name.as_str().to_string())
                            .unwrap_or_default(),
                        image_id: instance.image_id().unwrap_or_default().to_string(),
                        tags: instance
                            .tags()
                            .iter()
                            .filter_map(|tag| {
                                Some((tag.key()?.to_string(), tag.value()?.to_string()))
                            })
                            .collect(),
                    }));
                }
            }
            Ok(None)
        })
    }

    fn get_instance_tpm_ek_pub<'a>(
        &'a self,
        region: &'a str,
        instance_id: &'a str,
    ) -> Ec2Future<'a, String> {
        Box::pin(async move {
            let result = self
                .client(region)?
                .get_instance_tpm_ek_pub()
                .instance_id(instance_id)
                .key_type(EkPubKeyType::Rsa2048)
                .key_format(EkPubKeyFormat::Tpmt)
                .send()
                .await;
            match result {
                Ok(output) => match output.key_value() {
                    Some(value) => Ok(value.to_string()),
                    None => Err(Ec2Error::Refused("no key in the reply".into())),
                },
                Err(e) if unavailable(code_of(&e)) => Err(Ec2Error::Unavailable(describe(&e))),
                // What is left is EC2 saying no for this instance: it
                // has no NitroTPM, or it is gone since it was described.
                Err(e) => Err(Ec2Error::Refused(describe(&e))),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_codes_sort_into_outcomes() {
        assert!(unknown_instance(Some("InvalidInstanceID.NotFound")));
        assert!(unknown_instance(Some("InvalidInstanceID.Malformed")));
        assert!(!unknown_instance(Some("UnauthorizedOperation")));
        assert!(!unknown_instance(None));
        for code in [
            "RequestLimitExceeded",
            "Client.ThrottlingException",
            "UnauthorizedOperation",
            "AuthFailure",
            "InternalError",
        ] {
            assert!(unavailable(Some(code)), "{code}");
        }
        // No code at all is a transport failure.
        assert!(unavailable(None));
        assert!(!unavailable(Some("InvalidInstanceID.NotFound")));
        assert!(!unavailable(Some("UnsupportedOperation")));
    }
}
