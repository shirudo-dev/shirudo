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

#[test]
#[cfg_attr(miri, ignore = "libcurl is foreign code")]
fn a_request_names_a_method_it_takes() {
    let mut r = HttpRequest {
        method: c"PATCH",
        url: c"https://127.0.0.1:1/v1/groups",
        ca: None,
        bearer: None,
        body: None,
    };

    assert_eq!(request(&r, REPLY_MAX).err(), Some(-EINVAL));
    r.method = c"GET";
    r.url = c"http://127.0.0.1:1/v1/groups";
    assert_eq!(request(&r, REPLY_MAX).err(), Some(-EPROTONOSUPPORT));
}

#[test]
#[cfg_attr(miri, ignore = "libcurl is foreign code")]
fn each_method_reaches_for_the_service() {
    for (i, method) in [c"GET", c"POST", c"PUT", c"DELETE"].into_iter().enumerate() {
        let r = HttpRequest {
            method,
            url: c"https://127.0.0.1:1/v1/groups/prod",
            ca: None,
            bearer: Some(b"a.token.of-the-operator"),
            body: (i % 2 == 1).then_some(&b"{}"[..]),
        };

        assert_eq!(request(&r, REPLY_MAX).err(), Some(-EHOSTUNREACH));
    }
}
