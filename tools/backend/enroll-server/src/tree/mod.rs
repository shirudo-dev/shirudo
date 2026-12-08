// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The shirudo tree service: a target asks which upatch tree it
//! follows, and operators say which, by binding deployment groups to
//! trees and nodes to groups. The service stores assignments in
//! ClickHouse and answers them. It serves no tree and holds no signing
//! key: a target fetches its tree from the registry and verifies it.

pub mod issuer;
pub mod jwt;
pub mod keyset;
pub mod names;
pub mod policy;
pub mod proto;
pub mod service;
pub mod store;
pub mod strict;
