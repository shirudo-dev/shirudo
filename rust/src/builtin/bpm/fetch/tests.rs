// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

use super::*;
use crate::testutil::TempDir;

/// A cached artifact is taken only while its bytes are the ones its name
/// addresses: a file that was changed, or cannot be read, is fetched
/// again.
#[test]
fn damaged_artifact_is_fetched_again() {
    let dir = TempDir::new();
    let path = dir.cpath("artifact.upatch");
    let blob = b"an artifact as the registry served it";
    let hex = sha256_of(blob).unwrap();

    assert!(!artifact_cached(&path, &hex));
    std::fs::write(dir.join("artifact.upatch"), blob).unwrap();
    assert!(artifact_cached(&path, &hex));
    std::fs::write(
        dir.join("artifact.upatch"),
        b"an artifact that media damage changed",
    )
    .unwrap();
    assert!(!artifact_cached(&path, &hex));
    std::fs::remove_file(dir.join("artifact.upatch")).unwrap();
    std::fs::create_dir(dir.join("artifact.upatch")).unwrap();
    assert!(!artifact_cached(&path, &hex));
}
