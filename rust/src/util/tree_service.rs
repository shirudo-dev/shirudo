// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! What a node says to a tree service and reads back from it: the URL its
//! tree subscription names, the query and the assignment. The service is
//! not trusted with more than the choice of a tree: what it names is
//! checked here and fetched and verified as a tree from the config is.

use core::ffi::c_int;

use crate::errno::{EINVAL, ENAMETOOLONG};
use crate::text::cstr;
use crate::util::bpm_oci::{MAX_DIGEST, MAX_ENDPOINT, MAX_NAME, package_name_ok};
use crate::util::hex;
use crate::util::json::{JsonEmit, JsonField, parse_schema};
use crate::util::tenant;
use crate::util::tpm_wire::NAME_LEN;

pub(crate) const SCHEME: &[u8] = b"shirudo://";
pub(crate) const URL_MAX: usize = 1024;
pub(crate) const QUERY_MAX: usize = 512;
/// The largest assignment a node reads; a service writes far less.
pub(crate) const ASSIGNMENT_MAX: usize = 4096;

const SCHEMA_QUERY: &[u8] = b"shirudo.tree.query/1";
const SCHEMA_ASSIGNMENT: &[u8] = b"shirudo.tree.assignment/1";
const SCHEMA_MAX: usize = 32;
const OCI_SCHEME: &[u8] = b"oci://";

/// The tree a service says a node follows, or that it follows none.
pub(crate) struct TreeAssignment {
    pub(crate) assigned: bool,
    pub(crate) tree_id: [u8; MAX_NAME],
    pub(crate) endpoint: [u8; MAX_ENDPOINT],
    pub(crate) reference: [u8; MAX_DIGEST],
}

impl Default for TreeAssignment {
    fn default() -> Self {
        TreeAssignment {
            assigned: false,
            tree_id: [0; MAX_NAME],
            endpoint: [0; MAX_ENDPOINT],
            reference: [0; MAX_DIGEST],
        }
    }
}

/// Whether a subscription's endpoint names a tree service, by its scheme.
pub(crate) fn named(endpoint: &[u8]) -> bool {
    endpoint.starts_with(SCHEME)
}

/// Whether `s` is bytes that a URL holds as they are, printable ASCII
/// without a blank, with none of `refused` among them and no "..".
fn url_bytes(s: &[u8], refused: &[u8]) -> bool {
    s.iter()
        .all(|&c| c > b' ' && c <= b'~' && !refused.contains(&c))
        && !s.windows(2).any(|w| w == b"..")
}

/// The URL a node asks at, https://<host>[:<port>][/<prefix>]/v1/tree, for
/// the endpoint shirudo://<host>[:<port>][/<prefix>], with or without a
/// slash at its end, in at most `max` bytes with the NUL a C caller
/// would need. -EINVAL for another scheme, no host, user information, a
/// query, a fragment, a ".." or a byte a URL does not hold as it is,
/// -ENAMETOOLONG for one that does not fit.
pub(crate) fn url(endpoint: &[u8], max: usize) -> Result<Vec<u8>, c_int> {
    let rest = endpoint.strip_prefix(SCHEME).ok_or(-EINVAL)?;
    let len = rest.iter().rposition(|&c| c != b'/').map_or(0, |i| i + 1);
    let rest = &rest[..len];
    let host_len = rest.iter().position(|&c| c == b'/').unwrap_or(len);
    let (host, path) = rest.split_at(host_len);

    if host.is_empty() || !url_bytes(host, b"@?#\\") || !url_bytes(path, b"?#\\") {
        return Err(-EINVAL);
    }
    let url = [&b"https://"[..], rest, b"/v1/tree"].concat();
    if url.len() >= max {
        return Err(-ENAMETOOLONG);
    }
    Ok(url)
}

/// The query of the node whose attestation key has the name `ak_name`,
/// with the token of its tenant. -EINVAL for a token that is not one.
pub(crate) fn query_emit(
    ak_name: &[u8; NAME_LEN],
    tenant_token: &[u8],
    cap: usize,
) -> Result<Vec<u8>, c_int> {
    let mut e = JsonEmit::growing(cap);

    if !tenant::token_valid(tenant_token) {
        return Err(-EINVAL);
    }
    e.obj_open();
    e.kv_string(b"schema", SCHEMA_QUERY);
    e.kv_string(b"ak_name", &hex::encode(ak_name));
    e.kv_string(b"tenant_token", tenant_token);
    e.obj_close();
    e.finish()
}

/// A repository a registry client may be pointed at: oci:// and a host.
fn endpoint_valid(endpoint: &[u8]) -> bool {
    endpoint
        .strip_prefix(OCI_SCHEME)
        .is_some_and(|rest| !rest.is_empty() && rest[0] != b'/' && url_bytes(rest, b"@?#\\"))
}

fn reference_valid(reference: &[u8]) -> bool {
    !reference.is_empty() && url_bytes(reference, b"/?#\\")
}

struct Reply {
    schema: [u8; SCHEMA_MAX],
    status: [u8; 16],
    parsed: TreeAssignment,
}

/// The assignment in a service's answer. -EINVAL for what is no whole
/// assignment: another schema or status, an assigned one without a tree
/// ID that is a package name, an oci:// endpoint and a reference, each of
/// bytes a URL holds as they are, or an unassigned one that names any of
/// them, and for an answer past [`ASSIGNMENT_MAX`] bytes.
pub(crate) fn assignment_parse(doc: &[u8]) -> Result<TreeAssignment, c_int> {
    let mut r = Reply {
        schema: [0; SCHEMA_MAX],
        status: [0; 16],
        parsed: TreeAssignment::default(),
    };
    let top = [
        JsonField::string(c"schema", |r: &mut Reply| &mut r.schema),
        JsonField::string(c"status", |r| &mut r.status),
        JsonField::string(c"tree_id", |r| &mut r.parsed.tree_id),
        JsonField::string(c"endpoint", |r| &mut r.parsed.endpoint),
        JsonField::string(c"reference", |r| &mut r.parsed.reference),
    ];

    if doc.len() > ASSIGNMENT_MAX
        || parse_schema(doc, &top, &mut r).is_err()
        || !top[0].seen()
        || !top[1].seen()
        || cstr(&r.schema) != SCHEMA_ASSIGNMENT
    {
        return Err(-EINVAL);
    }
    let named = top[2].seen() || top[3].seen() || top[4].seen();
    if cstr(&r.status) == b"unassigned" {
        return if named {
            Err(-EINVAL)
        } else {
            Ok(TreeAssignment::default())
        };
    }
    let mut parsed = r.parsed;
    if cstr(&r.status) != b"assigned"
        || !top[2].seen()
        || !top[3].seen()
        || !top[4].seen()
        || !package_name_ok(cstr(&parsed.tree_id))
        || !endpoint_valid(cstr(&parsed.endpoint))
        || !reference_valid(cstr(&parsed.reference))
    {
        return Err(-EINVAL);
    }
    parsed.assigned = true;
    Ok(parsed)
}

#[cfg(shirudo_fuzz)]
mod fuzz;

#[cfg(test)]
mod tests;
