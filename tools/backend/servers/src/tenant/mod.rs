// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! What a tenant keeps beside its trees: the machines it claims, the
//! AWS accounts it registers, the tokens its nodes send, and the
//! tenants and memberships a login makes. The tree service writes
//! these records for the tenant's operators, and the enrollment
//! service reads them to enroll the tenant's nodes.

mod names;
mod proto;
mod store;
mod token;

pub use names::{NODE_ID_MAX, is_account, is_image_id, is_node_id, is_region, is_tag, is_word};
pub use proto::{AwsAccount, Machine, Membership, Source, TenantToken, external_id};
pub use store::{
    COUNT_AWS_ACCOUNTS, COUNT_MACHINES, COUNT_TENANTS, COUNT_TOKENS, Failure, GET_AWS_ACCOUNT,
    GET_MACHINE, GET_TENANT, GET_TOKEN, GET_USER, LIST_AWS_ACCOUNTS, LIST_MACHINES, LIST_TOKENS,
    LOG_CHANGE, PUT_AWS_ACCOUNT, PUT_MACHINE, PUT_MEMBER, PUT_TENANT, PUT_TOKEN, PUT_USER, Signup,
    Store, log_change,
};
pub use token::{is_tenant_token, token_sha256};
