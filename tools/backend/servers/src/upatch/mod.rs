// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The shirudo upatch service: operators keep the catalog of the
//! upatches their tenant has published, by name, with a description and
//! where each version is in the registry. The service stores the
//! catalog in ClickHouse. It reads no package and takes a record's word
//! for what the registry holds.

mod names;
mod policy;
mod proto;
mod publisher;
mod service;
mod store;

pub use names::Reference;
pub use policy::{POLICY_MAX, Policy};
pub use proto::{After, LIST_MAX, RECORD_MAX, Selector, UPATCH_SCHEMA, parse_upatch};
pub use publisher::{Merged, parse_merged, parse_published, parse_show};
pub use service::{OperatorApi, Service};
pub use store::{
    Creation, Entry, Failure, GET_NEWEST, GET_VERSION, IN_A_TREE, LIST_UPATCHES, LOG_CHANGE,
    MERGED_FROM, Merge, Open, PUT_UPATCH, Published, Store, TREE_CREATED, TREE_NEWEST,
    TREE_PUBLISHED, TREE_UPATCHES, TWO_VERSIONS,
};
