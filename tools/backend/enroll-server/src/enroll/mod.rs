// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The enrollment service: a node proves that its attestation key sits
//! in a TPM whose endorsement key an authority vouches for, and the
//! service records the binding in ClickHouse.

mod ec2;
mod policy;
mod proto;
mod service;
mod session;
mod store;

pub use ec2::{Ec2, Ec2Error, Ec2Future, Instance, Roles, Scope, SdkEc2};
pub use policy::{POLICY_MAX, Policy, SOURCE_MAX, is_instance_id};
pub use proto::{
    ANSWER_MAX, Claim, REQUEST_MAX, SESSION_MAX, parse_answer, parse_request, peek_evidence,
};
pub use service::{REFUSAL_TTL, Service};
pub use session::TokenKey;
pub use store::{Binding, Bindings, OPERATOR_SOURCE, Outcome, Record};
