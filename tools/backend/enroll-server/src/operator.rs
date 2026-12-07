// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! What the tree service and the upatch service share of an operator's
//! call: its verbs, the check of its token, and the replies that say no
//! more than a status.

use std::net::IpAddr;

use tracing::info;

use crate::server::Reply;
use crate::tree::jwt::{Caller, Refusal, Verifier};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verb {
    Put,
    Get,
    Delete,
    List,
}

pub fn unavailable() -> Reply {
    Reply::plain(503, "try again later")
}

pub fn malformed() -> Reply {
    Reply::plain(400, "malformed request")
}

pub fn not_found() -> Reply {
    Reply::plain(404, "not found")
}

/// Who a call speaks for, from the token of its Authorization header
/// at `now`, or the reply to a call without a token the service takes.
pub fn authenticate(
    verifier: &Verifier,
    now: u64,
    peer: IpAddr,
    token: &Result<String, Refusal>,
) -> Result<Caller, Reply> {
    let token = token.as_deref().map_err(|why| *why);
    token
        .and_then(|token| verifier.verify(token, now))
        .map_err(|why| {
            // Never the token.
            info!(%peer, why = why.as_str(), "operator call refused");
            Reply::unauthorized()
        })
}

/// Refuses a call whose name, query string or body is not what the
/// call takes. The reason is for the log, never for the reply.
pub fn malformed_call(caller: &Caller, action: &str, subject: &str, why: &str) -> Reply {
    info!(
        tenant = caller.tenant,
        operator = caller.operator,
        action,
        subject,
        why,
        "malformed call"
    );
    malformed()
}

/// The name a list goes on after: none, or the `after` of the query
/// string, which is a name of the kind listed.
pub fn after_name(query: Option<&str>, is_name: fn(&str) -> bool) -> Option<&str> {
    match query {
        None => Some(""),
        Some(query) => query.strip_prefix("after=").filter(|name| is_name(name)),
    }
}
