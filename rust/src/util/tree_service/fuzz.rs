// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! fuzz-tree-service: the answer of a tree service and the endpoint that
//! names one, as a target reads them. An assignment the parser takes
//! names a tree by a package name, an oci:// repository and a reference,
//! none with a byte a URL does not hold as it is. A URL made from an
//! endpoint is https and ends in the query's path.

use std::process::abort;

use super::{URL_MAX, assignment_parse, named, url};
use crate::fuzzing::fuzz_target;
use crate::text::cstr;
use crate::util::bpm_oci::package_name_ok;

fn plain(s: &[u8]) {
    if s.iter().any(|&c| c <= b' ' || c > b'~' || c == b'\\') || s.windows(2).any(|w| w == b"..") {
        abort();
    }
}

fn check_assignment(data: &[u8]) {
    let Ok(a) = assignment_parse(data) else {
        return;
    };
    if !a.assigned {
        if cstr(&a.tree_id) != b"" || cstr(&a.endpoint) != b"" || cstr(&a.reference) != b"" {
            abort();
        }
        return;
    }
    let (endpoint, reference) = (cstr(&a.endpoint), cstr(&a.reference));
    if !package_name_ok(cstr(&a.tree_id))
        || !endpoint.starts_with(b"oci://")
        || reference.is_empty()
        || reference.contains(&b'/')
    {
        abort();
    }
    plain(endpoint);
    plain(reference);
}

fn check_url(data: &[u8]) {
    let endpoint = cstr(data);

    if let Ok(u) = url(endpoint, URL_MAX) {
        if !named(endpoint)
            || !u.starts_with(b"https://")
            || u.len() < b"https://x/v1/tree".len()
            || !u.ends_with(b"/v1/tree")
        {
            abort();
        }
        plain(&u);
    }
}

fuzz_target!(
    shirudo_fuzz_tree_service,
    shirudo_fuzz_tree_service_init,
    |data| {
        check_assignment(data);
        check_url(data);
    }
);
