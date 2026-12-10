// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The shirudo tree service: a target asks which upatch tree it
//! follows, and operators say which, by binding deployment groups to
//! trees and nodes to groups. The service stores assignments in
//! ClickHouse and answers them. It serves no tree and holds no signing
//! key: a target fetches its tree from the registry and verifies it.

mod names;
mod policy;
mod proto;
mod service;
mod store;

pub use names::{ENDPOINT_MAX, is_endpoint, is_tree_id};
pub use policy::{POLICY_MAX, Policy};
pub use proto::{
    ASSIGNMENT_MAX, Assignment, Group, LIST_MAX, Node, QUERY_MAX, Query, RECORD_MAX, Tree,
    parse_group, parse_machine, parse_node, parse_query, parse_tree,
};
pub use service::{NodeApi, OperatorApi, Service};
pub use store::{
    ASSIGNMENT, ENROLLED_IN, Failure, GET_BUILD, GET_GROUP, GET_NODE, GET_TREE, GROUP_USED,
    LIST_BUILDS, LIST_GROUPS, LIST_NODES, LIST_TREES, LIST_TREES_UNDER, PUT_BUILD, PUT_GROUP,
    PUT_NODE, PUT_TREE, Store, TREE_USED,
};
