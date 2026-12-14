// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

use super::*;
use crate::errno::ENOENT;
use crate::testutil::TempDir;
use std::os::unix::fs::PermissionsExt;

const TOKEN: &[u8] = b"YWNtZS10ZW5hbnQtdG9rZW4tMDE";

#[test]
fn token_is_22_to_256_token68_characters() {
    assert!(token_valid(TOKEN));
    assert!(token_valid(b"aZ09-._~+/=aZ09-._~+/="));
    assert!(!token_valid(&TOKEN[..21]));
    let long = [b'A'; TOKEN_MAX + 1];
    assert!(token_valid(&long[..TOKEN_MAX]));
    assert!(!token_valid(&long));
    for bad in [
        &b"YWNtZS10ZW5hbnQ tdG9rZW4"[..],
        b"YWNtZS10ZW5hbnQ\"dG9rZW4",
        b"YWNtZS10ZW5hbnQ\\dG9rZW4",
        b"YWNtZS10ZW5hbnQ\0dG9rZW4",
        b"YWNtZS10ZW5hbnQ\rdG9rZW4",
    ] {
        assert!(!token_valid(bad), "{bad:?}");
    }
}

#[test]
fn parse_takes_one_newline() {
    assert_eq!(token_parse(&[TOKEN, b"\n"].concat()).unwrap(), TOKEN);
    assert_eq!(token_parse(TOKEN).unwrap(), TOKEN);
    for bad in [
        [TOKEN, b"\n\n"].concat(),
        [TOKEN, b" \n"].concat(),
        [b"\n", TOKEN].concat(),
        Vec::new(),
        b"\n".to_vec(),
    ] {
        assert_eq!(token_parse(&bad).err(), Some(-EINVAL), "{bad:?}");
    }
}

#[test]
#[cfg_attr(miri, ignore = "opens files")]
fn read_takes_the_token_of_a_file() {
    let dir = TempDir::new();
    let path = dir.cpath("token");
    let write = |text: &[u8]| {
        std::fs::write(dir.join("token"), text).unwrap();
        std::fs::set_permissions(dir.join("token"), std::fs::Permissions::from_mode(0o600))
            .unwrap();
    };

    write(&[TOKEN, b"\n"].concat());
    assert_eq!(token_read(&path).unwrap(), TOKEN);
    write(&[b'A'; TOKEN_MAX + 2]);
    assert_eq!(token_read(&path).err(), Some(-EINVAL));
    write(b"short\n");
    assert_eq!(token_read(&path).err(), Some(-EINVAL));
    std::fs::remove_file(dir.join("token")).unwrap();
    assert_eq!(token_read(&path).err(), Some(-ENOENT));
}
