// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

use super::*;

const REPLY_MAX: usize = 4096;

#[test]
#[cfg_attr(miri, ignore = "libcurl is foreign code")]
fn only_https_is_requested() {
    for url in [
        c"http://127.0.0.1:1/v1/enroll",
        c"file:///etc/hostname",
        c"ftp://127.0.0.1:1/",
    ] {
        assert_eq!(
            post_json(url, None, b"{}", REPLY_MAX).err(),
            Some(-EPROTONOSUPPORT),
            "{url:?}"
        );
    }
}

#[test]
#[cfg_attr(miri, ignore = "libcurl is foreign code")]
fn closed_port_is_unreachable() {
    assert_eq!(
        post_json(c"https://127.0.0.1:1/v1/enroll", None, b"{}", REPLY_MAX).err(),
        Some(-EHOSTUNREACH)
    );
}

#[test]
fn reply_needs_room() {
    assert_eq!(
        post_json(c"https://127.0.0.1:1/", None, b"{}", 0).err(),
        Some(-EINVAL)
    );
}
