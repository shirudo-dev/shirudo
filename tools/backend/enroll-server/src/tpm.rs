// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! TPM names and the checks on an endorsement key's public area. The
//! service never parses a public area further than this: shirudo attest
//! challenge does.

use base64::Engine;
use base64::engine::general_purpose::STANDARD_PAD_INDIFFERENT;
use sha2::{Digest, Sha256};

use crate::hex;

/// TPM_PUBLIC_MAX of util/tpm.h.
pub const PUBLIC_MAX: usize = 512;

/// The longest base64 text that decodes to PUBLIC_MAX bytes.
const PUBLIC_B64_MAX: usize = PUBLIC_MAX.div_ceil(3) * 4;

/// TPM_ALG_RSA then TPM_ALG_SHA256, the start of an RSA key's
/// TPMT_PUBLIC with a SHA-256 name.
const RSA_SHA256: [u8; 4] = [0x00, 0x01, 0x00, 0x0b];

/// True for `000b` and 64 lowercase hex digits, a SHA-256 TPM name.
pub fn is_name(s: &str) -> bool {
    s.len() == 68 && s.starts_with("000b") && hex::is_hex(s)
}

/// The TPM name of a public area: `000b`, TPM_ALG_SHA256, then the
/// SHA-256 of the TPMT_PUBLIC bytes.
pub fn name(public: &[u8]) -> String {
    format!("000b{}", hex::encode(&Sha256::digest(public)))
}

#[derive(Debug, PartialEq, Eq)]
pub enum EkError {
    Encoding,
    Oversized,
    NotRsaSha256,
}

/// An endorsement key the service will challenge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ek {
    /// The TPMT_PUBLIC bytes in hex, the wire form of `ek.public`.
    pub public_hex: String,
    pub name: String,
}

/// Checks the `tpmt` key GetInstanceTpmEkPub returned and names it. The
/// value is base64 of a bare TPMT_PUBLIC.
pub fn aws_ek(key_value: &str) -> Result<Ek, EkError> {
    let text = key_value.trim_ascii();
    // Cap the text before decoding it.
    if text.len() > PUBLIC_B64_MAX {
        return Err(EkError::Oversized);
    }
    let public = STANDARD_PAD_INDIFFERENT
        .decode(text)
        .map_err(|_| EkError::Encoding)?;
    if public.len() > PUBLIC_MAX {
        return Err(EkError::Oversized);
    }
    if !public.starts_with(&RSA_SHA256) {
        return Err(EkError::NotRsaSha256);
    }
    Ok(Ek {
        public_hex: hex::encode(&public),
        name: name(&public),
    })
}

/// True when `claimed` is the name of the public area `public_hex`.
pub fn name_matches(public_hex: &str, claimed: &str) -> bool {
    match hex::decode(public_hex) {
        Some(public) => public.len() <= PUBLIC_MAX && name(&public) == claimed,
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;

    #[test]
    fn name_is_000b_and_sha256() {
        // SHA-256 of the three bytes "abc".
        assert_eq!(
            name(b"abc"),
            "000bba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(is_name(&name(b"abc")));
    }

    #[test]
    fn names_have_one_spelling() {
        let good = name(b"x");
        assert!(!is_name(&good.to_uppercase()));
        assert!(!is_name(&good[..66]));
        assert!(!is_name(&format!("000c{}", &good[4..])));
        assert!(!is_name(&format!("{good}00")));
    }

    #[test]
    fn aws_ek_is_decoded_and_named() {
        let mut public = RSA_SHA256.to_vec();
        public.extend_from_slice(&[7; 300]);
        let ek = aws_ek(&STANDARD.encode(&public)).unwrap();
        assert_eq!(ek.public_hex, hex::encode(&public));
        assert_eq!(ek.name, name(&public));
        // AWS may or may not pad, and the CLI adds a newline.
        let unpadded = STANDARD.encode(&public).trim_end_matches('=').to_string() + "\n";
        assert_eq!(aws_ek(&unpadded).unwrap(), ek);
    }

    #[test]
    fn aws_ek_at_the_size_bound() {
        let mut public = RSA_SHA256.to_vec();
        public.resize(PUBLIC_MAX, 1);
        assert!(aws_ek(&STANDARD.encode(&public)).is_ok());
        public.push(1);
        assert_eq!(aws_ek(&STANDARD.encode(&public)), Err(EkError::Oversized));
        assert_eq!(aws_ek(&"A".repeat(1 << 20)), Err(EkError::Oversized));
    }

    #[test]
    fn aws_ek_must_be_rsa_with_sha256() {
        // TPM_ALG_ECC.
        let ecc = [0x00, 0x23, 0x00, 0x0b, 1, 2, 3];
        assert_eq!(aws_ek(&STANDARD.encode(ecc)), Err(EkError::NotRsaSha256));
        assert_eq!(
            aws_ek(&STANDARD.encode([0, 1, 0])),
            Err(EkError::NotRsaSha256)
        );
        assert_eq!(aws_ek(""), Err(EkError::NotRsaSha256));
    }

    #[test]
    fn aws_ek_must_be_base64() {
        assert_eq!(aws_ek("not base64!"), Err(EkError::Encoding));
        assert_eq!(aws_ek("-----BEGIN PUBLIC KEY-----"), Err(EkError::Encoding));
    }

    #[test]
    fn tpm_ek_name_against_its_public_area() {
        let public = hex::encode(b"some public area");
        let good = name(b"some public area");
        assert!(name_matches(&public, &good));
        assert!(!name_matches(&public, &name(b"another")));
        assert!(!name_matches("zz", &good));
        assert!(!name_matches(
            &"00".repeat(PUBLIC_MAX + 1),
            &name(&[0; PUBLIC_MAX + 1])
        ));
    }
}
