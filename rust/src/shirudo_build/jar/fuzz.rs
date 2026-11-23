// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! fuzz-jar: a jar as shirudo-build checks it before it signs a Java
//! agent: the input as the archive, and the input as the manifest of a
//! jar written around it, stored and deflated, which must give the
//! manifest's answer.

use core::ffi::c_int;

use miniz_oxide::deflate::compress_to_vec;

use super::{
    JAR_MANIFEST_MAX, MANIFEST_NAME, ZIP_DEFLATED, ZIP_END_LEN, ZIP_END_SIG, ZIP_ENTRY_LEN,
    ZIP_ENTRY_SIG, ZIP_LOCAL_LEN, ZIP_LOCAL_SIG, ZIP_STORED, entry_data, find,
    manifest_has_premain, premain_class,
};
use crate::errno::{EFBIG, EINVAL, ENOENT, ENOMEM, EOPNOTSUPP};
use crate::fuzzing::fuzz_target;

fn put16(buf: &mut [u8], off: usize, value: u16) {
    buf[off..off + 2].copy_from_slice(&value.to_le_bytes());
}

fn put32(buf: &mut [u8], off: usize, value: u32) {
    buf[off..off + 4].copy_from_slice(&value.to_le_bytes());
}

/// A jar of one entry, the manifest of `len` bytes, whose packed bytes
/// are given.
fn jar_around(method: u16, packed: &[u8], len: u32) -> Vec<u8> {
    let name_len = MANIFEST_NAME.len();
    let dir = ZIP_LOCAL_LEN + name_len + packed.len();
    let end = dir + ZIP_ENTRY_LEN + name_len;
    let packed_len = u32::try_from(packed.len()).unwrap();
    let mut jar = vec![0; end + ZIP_END_LEN];

    put32(&mut jar, 0, ZIP_LOCAL_SIG);
    put16(&mut jar, 8, method);
    put32(&mut jar, 18, packed_len);
    put32(&mut jar, 22, len);
    put16(&mut jar, 26, u16::try_from(name_len).unwrap());
    jar[ZIP_LOCAL_LEN..ZIP_LOCAL_LEN + name_len].copy_from_slice(MANIFEST_NAME);
    jar[ZIP_LOCAL_LEN + name_len..dir].copy_from_slice(packed);

    put32(&mut jar, dir, ZIP_ENTRY_SIG);
    put16(&mut jar, dir + 10, method);
    put32(&mut jar, dir + 20, packed_len);
    put32(&mut jar, dir + 24, len);
    put16(&mut jar, dir + 28, u16::try_from(name_len).unwrap());
    jar[dir + ZIP_ENTRY_LEN..end].copy_from_slice(MANIFEST_NAME);

    put32(&mut jar, end, ZIP_END_SIG);
    put16(&mut jar, end + 8, 1);
    put16(&mut jar, end + 10, 1);
    put32(
        &mut jar,
        end + 12,
        u32::try_from(ZIP_ENTRY_LEN + name_len).unwrap(),
    );
    put32(&mut jar, end + 16, u32::try_from(dir).unwrap());
    jar
}

/// The entry's bytes lie within the archive it was found in.
fn check_entry_bounds(jar: &[u8]) {
    let Ok(entry) = find(jar, MANIFEST_NAME) else {
        return;
    };
    let Ok(packed) = entry_data(jar, &entry) else {
        return;
    };
    let archive = jar.as_ptr_range();
    let bytes = packed.as_ptr_range();
    assert!(archive.start <= bytes.start && bytes.end <= archive.end);
    assert_eq!(packed.len(), entry.packed_len);
}

fn documented(verdict: Result<(), c_int>) -> bool {
    match verdict {
        Ok(()) => true,
        Err(err) => [-ENOENT, -EOPNOTSUPP, -EFBIG, -EINVAL, -ENOMEM].contains(&err),
    }
}

fuzz_target!(shirudo_fuzz_jar, shirudo_fuzz_jar_init, |bytes| {
    let verdict = premain_class(bytes);
    assert!(documented(verdict), "{verdict:?}");
    check_entry_bounds(bytes);

    if bytes.len() > JAR_MANIFEST_MAX {
        return;
    }
    let want = if manifest_has_premain(bytes) {
        Ok(())
    } else {
        Err(-ENOENT)
    };
    let len = u32::try_from(bytes.len()).unwrap();
    let stored = premain_class(&jar_around(ZIP_STORED, bytes, len));
    let deflated = premain_class(&jar_around(ZIP_DEFLATED, &compress_to_vec(bytes, 1), len));
    assert_eq!(stored, want);
    assert_eq!(deflated, want);
});
