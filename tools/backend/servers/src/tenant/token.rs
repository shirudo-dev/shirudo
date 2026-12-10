// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The tokens a tenant's nodes send: their form, how one is made, and
//! the digest every table and policy keeps in place of the token.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::runtime::hex;

/// A tenant token as a node sends it: 22 to 256 characters of the
/// token68 alphabet of RFC 9110, which an Authorization header carries
/// as it is. 22 base64 characters hold 128 bits.
pub fn is_tenant_token(s: &str) -> bool {
    (22..=256).contains(&s.len())
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'+' | b'/' | b'=')
        })
}

/// A new tenant token: 32 bytes from the system's generator in
/// base64url without padding, 43 characters. None when the generator
/// gives no bytes. The token is wiped when it is dropped.
pub fn new_tenant_token() -> Option<Zeroizing<String>> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    aws_lc_rs::rand::fill(bytes.as_mut_slice()).ok()?;
    Some(Zeroizing::new(URL_SAFE_NO_PAD.encode(bytes.as_slice())))
}

/// The SHA-256 of a tenant token, in lowercase hex, as the policy and
/// shirudo.tenant_tokens hold it.
pub fn token_sha256(token: &str) -> String {
    hex::encode(&Sha256::digest(token.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_token_is_one_a_node_may_send() {
        let token = new_tenant_token().unwrap();
        assert_eq!(token.len(), 43);
        assert!(is_tenant_token(&token));
        assert!(
            token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        );
        // 32 bytes, and not the same ones twice.
        assert_eq!(URL_SAFE_NO_PAD.decode(token.as_bytes()).unwrap().len(), 32);
        assert_ne!(*token, *new_tenant_token().unwrap());
    }
}
