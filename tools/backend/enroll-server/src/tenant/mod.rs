// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! What a tenant keeps beside its trees: the machines it claims, the
//! AWS accounts it registers, the tokens its nodes send, and the
//! tenants and memberships a login makes. The tree service writes
//! these records for the tenant's operators, and the enrollment
//! service reads them to enroll the tenant's nodes.

pub mod names;
pub mod proto;
pub mod store;
pub mod token;
