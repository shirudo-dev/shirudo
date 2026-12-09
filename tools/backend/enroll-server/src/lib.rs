// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The services of the shirudo backend that nodes talk to. In the
//! enrollment service a target proves that its attestation key sits in
//! a TPM whose endorsement key an authority vouches for, and the
//! service records the binding in ClickHouse. The tree service, under
//! `tree`, answers a target which upatch tree it follows. Operators
//! alone talk to the other two: the upatch service under `upatch`,
//! which keeps the catalog of the upatches a tenant has published, and
//! the SBOM service under `sbom`, which stores the SBOMs of a tenant's
//! images and answers what their scans found.

pub mod bindings;
pub mod cache;
pub mod clickhouse;
pub mod clock;
pub mod ec2;
pub mod enroll;
pub mod hex;
pub mod limit;
pub mod names;
pub mod operator;
pub mod options;
pub mod policy;
pub mod proto;
pub mod sbom;
pub mod server;
pub mod shirudo;
pub mod strict;
pub mod tenant;
pub mod token;
pub mod tpm;
pub mod tree;
pub mod upatch;
