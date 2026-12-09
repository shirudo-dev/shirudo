// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The enrollment service: a node proves that its attestation key sits
//! in a TPM whose endorsement key an authority vouches for, and the
//! service records the binding in ClickHouse.

pub mod ec2;
pub mod policy;
pub mod proto;
pub mod service;
pub mod session;
pub mod store;
