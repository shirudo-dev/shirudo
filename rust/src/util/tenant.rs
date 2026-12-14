// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The tenant token: the secret a target shows its backend's services,
//! read from the file the settings name.

use core::ffi::{CStr, c_int};
use std::ffi::CString;
use std::os::fd::{AsFd, FromRawFd, OwnedFd};

use crate::errno::{EFBIG, EINVAL};
use crate::sys::libc::O_RDONLY;
use crate::util::image_config;
use crate::util::io::{check_secret, open_trusted, read_fd};

pub(crate) const TOKEN_MIN: usize = 22;
pub(crate) const TOKEN_MAX: usize = 256;

fn token_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_' | b'~' | b'+' | b'/' | b'=')
}

/// TOKEN_MIN to TOKEN_MAX characters of the token68 alphabet of RFC
/// 9110, which a JSON string and an Authorization header both carry as
/// they are. The services refuse anything else.
pub(crate) fn token_valid(token: &[u8]) -> bool {
    (TOKEN_MIN..=TOKEN_MAX).contains(&token.len()) && token.iter().all(|&c| token_char(c))
}

/// The token `text` holds, as token_read() takes it from a file's bytes,
/// one newline allowed at its end: -EINVAL for anything else.
pub(crate) fn token_parse(text: &[u8]) -> Result<Vec<u8>, c_int> {
    let token = text.strip_suffix(b"\n").unwrap_or(text);
    if !token_valid(token) {
        return Err(-EINVAL);
    }
    Ok(token.to_vec())
}

fn token_open(path: &CStr) -> Result<OwnedFd, c_int> {
    if image_config::active() {
        let rel = path
            .to_bytes()
            .strip_prefix(b"/")
            .unwrap_or(path.to_bytes());
        let rel = CString::new(rel).map_err(|_| -EINVAL)?;
        let fd = image_config::open_relative(&rel, O_RDONLY);
        if fd < 0 {
            return Err(fd);
        }
        // SAFETY: open_relative() returned a new descriptor, owned here.
        return Ok(unsafe { OwnedFd::from_raw_fd(fd) });
    }
    let fd = open_trusted(path, O_RDONLY)?;
    match check_secret(fd.as_fd(), path) {
        0 => Ok(fd),
        err => Err(err),
    }
}

/// The token in the file tenant.token_file names. With a config image
/// active the file is read from the image, as keys::read_authority()
/// reads a certificate; otherwise it is opened as open_trusted() does and
/// must be a secret file. -EINVAL for a file that holds no valid token,
/// or the open's or read's -errno.
pub(crate) fn token_read(path: &CStr) -> Result<Vec<u8>, c_int> {
    let fd = token_open(path)?;
    // One byte past the limit, for the newline.
    let text = match read_fd(fd.as_fd(), c"tenant token", TOKEN_MAX + 1) {
        Ok(text) => text,
        Err(err) if err == -EFBIG => return Err(-EINVAL),
        Err(err) => return Err(err),
    };
    token_parse(&text)
}

#[cfg(test)]
mod tests;
