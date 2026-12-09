// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! Lowercase hex, the only form the service reads or writes. Names are
//! compared as strings in ClickHouse, so one spelling per value.

/// True for an even, nonzero number of lowercase hex digits.
pub fn is_hex(s: &str) -> bool {
    !s.is_empty()
        && s.len().is_multiple_of(2)
        && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// True for exactly `bytes` bytes of lowercase hex.
pub fn is_hex_of(s: &str, bytes: usize) -> bool {
    s.len() == 2 * bytes && is_hex(s)
}

/// True for a SHA-256 in lowercase hex: 64 digits.
pub fn is_sha256(s: &str) -> bool {
    is_hex_of(s, 32)
}

pub fn encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(2 * bytes.len());
    for b in bytes {
        out.push(DIGITS[usize::from(b >> 4)] as char);
        out.push(DIGITS[usize::from(b & 15)] as char);
    }
    out
}

fn nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

/// Decodes lowercase hex, or returns None for anything else.
pub fn decode(s: &str) -> Option<Vec<u8>> {
    if !is_hex(s) {
        return None;
    }
    let (pairs, _) = s.as_bytes().as_chunks::<2>();
    pairs
        .iter()
        .map(|pair| Some(nibble(pair[0])? << 4 | nibble(pair[1])?))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        assert_eq!(encode(&[0, 0x0b, 0xff]), "000bff");
        assert_eq!(decode("000bff"), Some(vec![0, 0x0b, 0xff]));
    }

    #[test]
    fn refuses_other_spellings() {
        for bad in ["", "0", "000B", "0g", " 00", "00 "] {
            assert!(!is_hex(bad), "{bad:?}");
            assert_eq!(decode(bad), None, "{bad:?}");
        }
        assert!(is_hex_of("00ff", 2));
        assert!(!is_hex_of("00ff", 3));
    }
}
