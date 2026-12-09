// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The messages the tree service reads: a node's query, on bytes anyone
//! can send, and the records an operator puts. Whatever a parser
//! accepts has the form the store and a node's reply rely on.

#![no_main]

use enroll_server::names::is_name;
use enroll_server::server::Reply;
use enroll_server::tpm;
use enroll_server::tree::names;
use enroll_server::tree::proto::{
    ASSIGNMENT_MAX, Assignment, QUERY_MAX, RECORD_MAX, parse_group, parse_machine, parse_node,
    parse_query, parse_tree,
};
use libfuzzer_sys::fuzz_target;

const AK_NAME: &str = "000baaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

/// What bpm_oci_parse_tree_repo() and bpm_oci_parse_endpoint() check
/// of an endpoint, said again without the service's own rule.
fn the_target_takes(endpoint: &str) -> bool {
    let Some(rest) = endpoint.strip_prefix("oci://") else {
        return false;
    };
    let Some(slash) = rest.find('/') else {
        return false;
    };
    let (host, repository) = (&rest[..slash], &rest[slash + 1..]);
    endpoint.len() < 512
        && !host.is_empty()
        && !repository.is_empty()
        && !rest.bytes().any(|b| matches!(b, b'?' | b'#' | b'@'))
        && !repository.contains("..")
        && !repository.contains("//")
        && !repository.contains(':')
}

fuzz_target!(|data: &[u8]| {
    if let Ok(query) = parse_query(data) {
        assert!(data.len() <= QUERY_MAX);
        assert!(tpm::is_name(&query.ak_name));
        // The digest goes into a statement as a parameter and into the
        // key of the kept answers after a space: hex alone.
        assert_eq!(query.token_sha256.len(), 64);
        assert!(
            query
                .token_sha256
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        );
    }
    if let Ok(tree) = parse_tree("fleet-base", data) {
        assert!(data.len() <= RECORD_MAX);
        assert!(the_target_takes(&tree.endpoint));
        let reference = &tree.reference;
        assert!((1..128).contains(&reference.len()));
        assert!(!reference.contains(['/', '?', '#']) && !reference.contains(".."));
        // What a node is answered with fits its reply, in characters
        // that are the same in JSON, in a log line and in a URL.
        let reply = Reply::document(200, &Assignment::of(Some(&tree)));
        assert!(reply.status == 200 && reply.json);
        assert!(reply.body.len() <= ASSIGNMENT_MAX);
        assert!(reply.body.iter().all(u8::is_ascii_graphic));
    }
    if let Ok(group) = parse_group("prod", data) {
        assert!(names::is_tree_id(&group.tree_id));
        assert!((1..128).contains(&group.tree_id.len()));
    }
    // An endorsement key's name has the form of an attestation key's.
    if let Ok(machine) = parse_machine(AK_NAME, data) {
        assert!((1..256).contains(&machine.node_id.len()));
        assert!(!machine.node_id.chars().any(char::is_control));
    }
    if let Ok(node) = parse_node(AK_NAME, data) {
        assert!(is_name(&node.group));
        assert!((1..64).contains(&node.group.len()));
    }
});
