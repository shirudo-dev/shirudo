// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The shirudo enrollment service: a target proves that its attestation
//! key sits in a TPM whose endorsement key an authority vouches for, and
//! the service records the binding in ClickHouse.

pub mod bindings;
pub mod cache;
pub mod clickhouse;
pub mod clock;
pub mod ec2;
pub mod enroll;
pub mod hex;
pub mod limit;
pub mod options;
pub mod policy;
pub mod proto;
pub mod server;
pub mod shirudo;
pub mod token;
pub mod tpm;
