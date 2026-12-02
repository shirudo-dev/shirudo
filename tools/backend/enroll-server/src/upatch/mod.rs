// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The shirudo upatch service: operators keep the catalog of the
//! upatches their tenant has published, by name, with a description and
//! where each version is in the registry. The service stores the
//! catalog in ClickHouse. It reads no package and takes a record's word
//! for what the registry holds.

pub mod names;
pub mod policy;
pub mod proto;
pub mod publisher;
pub mod service;
pub mod store;
