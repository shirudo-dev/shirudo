// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The lines of a registry source and of an upatch tree config:
//! `key = value`, cut apart in place as the
//! C cut them.

use core::ffi::c_int;

use crate::errno::{E2BIG, EINVAL};
use crate::text::{cstr, strscpy};

/// isspace() in the C locale.
fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// A source line's `endpoint`, `index_repository` or `key_file` into
/// its field; other keys and lines without `=` leave the fields as they
/// were.
pub(crate) fn parse_source_line(
    line: &mut [u8],
    endpoint: &mut [u8],
    index_repository: &mut [u8],
    key_file: &mut [u8],
) -> c_int {
    let n = cstr(line).len();
    let mut key = 0;

    while key < n && is_space(line[key]) {
        key += 1;
    }
    let Some(eq) = line[key..n]
        .iter()
        .position(|&c| c == b'=')
        .map(|i| key + i)
    else {
        return 0;
    };
    line[eq] = 0;
    let mut key_end = eq;
    while key_end > key && is_space(line[key_end - 1]) {
        key_end -= 1;
        line[key_end] = 0;
    }
    let mut val = eq + 1;
    while val < n && is_space(line[val]) {
        val += 1;
    }
    let val_end = line[val..n]
        .iter()
        .position(|&c| c == b'\r' || c == b'\n')
        .map_or(n, |i| val + i);
    line[val_end] = 0;
    let (k, v) = (&line[key..key_end], &line[val..val_end]);
    if k == b"endpoint" && strscpy(endpoint, v).is_err() {
        return -E2BIG;
    }
    if k == b"index_repository" && strscpy(index_repository, v).is_err() {
        return -E2BIG;
    }
    if k == b"key_file" && strscpy(key_file, v).is_err() {
        return -E2BIG;
    }
    0
}

/// The text from `start` to `end` of `line` without the blanks around
/// it, terminated in place: where it starts and ends.
fn trim(line: &mut [u8], start: usize, end: usize) -> (usize, usize) {
    let mut s = start;
    let mut e = end;

    while s < e && is_space(line[s]) {
        s += 1;
    }
    while e > s && is_space(line[e - 1]) {
        e -= 1;
    }
    line[e] = 0;
    (s, e)
}

/// A key of a configuration file and the buffer its value goes to.
pub(crate) struct ConfKey<'a> {
    pub(crate) name: &'static [u8],
    pub(crate) value: &'a mut [u8],
}

/// A tree line: the value, quoted or not, goes to the buffer of the
/// key the line names, and a key outside `keys` is passed over. -EINVAL
/// for an open quote, -E2BIG for a value that does not fit.
pub(crate) fn parse_tree_line(line: &mut [u8], keys: &mut [ConfKey]) -> c_int {
    let n = cstr(line).len();
    let Some(eq) = line[..n].iter().position(|&c| c == b'=') else {
        return 0;
    };
    line[eq] = 0;
    let (ks, ke) = trim(line, 0, eq);
    let (mut vs, mut ve) = trim(line, eq + 1, n);
    if ve > vs && line[vs] == b'"' {
        if ve - vs < 2 || line[ve - 1] != b'"' {
            return -EINVAL;
        }
        ve -= 1;
        line[ve] = 0;
        vs += 1;
    }
    let (k, v) = (&line[ks..ke], &line[vs..ve]);
    for key in keys.iter_mut() {
        if k == key.name && strscpy(key.value, v).is_err() {
            return -E2BIG;
        }
    }
    0
}
