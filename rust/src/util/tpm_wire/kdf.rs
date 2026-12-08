// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The key derivations of TPM 2.0 Part 1, KDFa with SHA-256 or SHA-384
//! and KDFe with SHA-384, and the credential protection of Part 1, 24.4,
//! built on them: with the hash an endorsement key names itself with and
//! AES-CFB at the key size of its symmetric cipher. A label comes
//! without its terminating NUL, which a derivation adds.

use core::ffi::c_int;

use super::{
    ALG_SHA256, ALG_SHA384, CREDENTIAL_LEN, DIGEST_LEN, ID_OBJECT_SHA384_LEN, NAME_LEN, P384_BYTES,
    SHA384_LEN, hash_len,
};
use crate::errno::{EINVAL, EIO};
use crate::sys::libc::scrub;
use crate::util::crypto_openssl::{aes128_cfb, aes256_cfb, hmac, hmac_sha384, sha384};

/// The most bytes one KDFa derivation gives.
const KDFA_MAX: usize = 4096;

/// SP800-108 in counter mode, `out.len()` bytes of the blocks `prf`
/// gives of each block's input: the counter, the label and its NUL, `u`,
/// `v` and the bits wanted. A block `prf` fails takes -EIO, the blocks
/// before it written.
fn counter_mode<const N: usize>(
    label: &[u8],
    u: &[u8],
    v: &[u8],
    out: &mut [u8],
    prf: impl Fn(&[u8]) -> Option<[u8; N]>,
) -> c_int {
    let mut buf = [0u8; 4 + 64 + 1 + 2 * NAME_LEN + 4];

    if label.len() > 64 || u.len() > NAME_LEN || v.len() > NAME_LEN || out.len() > KDFA_MAX {
        return -EINVAL;
    }
    let bits = (out.len() * 8) as u32;
    for (i, chunk) in (1u32..).zip(out.chunks_mut(N)) {
        let mut off = 0;

        for part in [&i.to_be_bytes()[..], label, &[0], u, v, &bits.to_be_bytes()] {
            buf[off..off + part.len()].copy_from_slice(part);
            off += part.len();
        }
        let Some(mut block) = prf(&buf[..off]) else {
            return -EIO;
        };
        chunk.copy_from_slice(&block[..chunk.len()]);
        scrub(&mut block);
    }
    0
}

/// KDFa with the HMAC of `hash`, ALG_SHA256 or ALG_SHA384, `out.len()`
/// bytes of it under `key`: -EINVAL for another hash.
pub(crate) fn kdfa(
    hash: u16,
    key: &[u8],
    label: &[u8],
    u: &[u8],
    v: &[u8],
    out: &mut [u8],
) -> c_int {
    match hash {
        ALG_SHA256 => counter_mode(label, u, v, out, |input| hmac(key, input).ok()),
        ALG_SHA384 => counter_mode(label, u, v, out, |input| hmac_sha384(key, input).ok()),
        _ => -EINVAL,
    }
}

/// The HMAC of `hash`, which the caller has checked with hash_len(),
/// of `data` under `key`, into the front of `out`.
fn hmac_into(hash: u16, key: &[u8], data: &[u8], out: &mut [u8; SHA384_LEN]) -> Result<(), c_int> {
    if hash == ALG_SHA256 {
        let mac = hmac(key, data).map_err(|_| -EIO)?;
        out[..DIGEST_LEN].copy_from_slice(&mac);
    } else {
        *out = hmac_sha384(key, data).map_err(|_| -EIO)?;
    }
    Ok(())
}

/// KDFe: SP800-56A one-step with SHA-384, one block, from the x
/// coordinate `z` of a P-384 ECDH; parties of at most a coordinate each.
/// Where hashing fails, `out` is zeros.
pub(crate) fn kdfe(
    z: &[u8; P384_BYTES],
    label: &[u8],
    u: &[u8],
    v: &[u8],
    out: &mut [u8; SHA384_LEN],
) -> c_int {
    let mut buf = [0u8; 4 + P384_BYTES + 64 + 1 + 2 * P384_BYTES];
    let mut off = 0;

    if label.len() > 64 || u.len() > P384_BYTES || v.len() > P384_BYTES {
        return -EINVAL;
    }
    for part in [&1u32.to_be_bytes()[..], z, label, &[0], u, v] {
        buf[off..off + part.len()].copy_from_slice(part);
        off += part.len();
    }
    let ret = match sha384(&buf[..off]) {
        Ok(digest) => {
            *out = digest;
            0
        }
        Err(err) => {
            *out = [0; SHA384_LEN];
            err
        }
    };
    scrub(&mut buf);
    ret
}

/// From a seed shared with the endorsement key, the TPM2B_ID_OBJECT
/// contents TPM2_ActivateCredential takes for the object named `name`,
/// into the front of `out`, and their length: the integrity HMAC, then
/// the credential encrypted, under keys both derived from the seed and
/// the name. `hash` is the endorsement key's name algorithm, whose
/// digest length `seed` has, and `aes_bits` the key size of its
/// symmetric cipher, 128 or 256: -EINVAL for any other.
pub(crate) fn credential_protect(
    hash: u16,
    aes_bits: u16,
    seed: &[u8],
    name: &[u8; NAME_LEN],
    credential: &[u8; CREDENTIAL_LEN],
    out: &mut [u8; ID_OBJECT_SHA384_LEN],
) -> Result<usize, c_int> {
    let Some(mac_len) = hash_len(hash) else {
        return Err(-EINVAL);
    };
    if seed.len() != mac_len || !matches!(aes_bits, 128 | 256) {
        return Err(-EINVAL);
    }
    let mut plain = [0u8; 2 + CREDENTIAL_LEN];
    let mut sym_key = [0u8; 32];
    let mut hmac_key = [0u8; SHA384_LEN];
    let ret = protect(
        hash,
        &mut sym_key[..usize::from(aes_bits / 8)],
        &mut hmac_key[..mac_len],
        seed,
        name,
        credential,
        &mut plain,
        out,
    );

    scrub(&mut plain);
    scrub(&mut sym_key);
    scrub(&mut hmac_key);
    ret
}

#[allow(clippy::too_many_arguments)]
fn protect(
    hash: u16,
    sym_key: &mut [u8],
    hmac_key: &mut [u8],
    seed: &[u8],
    name: &[u8; NAME_LEN],
    credential: &[u8; CREDENTIAL_LEN],
    plain: &mut [u8; 2 + CREDENTIAL_LEN],
    out: &mut [u8; ID_OBJECT_SHA384_LEN],
) -> Result<usize, c_int> {
    let mac_len = hmac_key.len();
    let mut mac = [0u8; SHA384_LEN];

    if kdfa(hash, seed, b"STORAGE", name, &[], sym_key) != 0 {
        return Err(-EIO);
    }
    plain[..2].copy_from_slice(&(CREDENTIAL_LEN as u16).to_be_bytes());
    plain[2..].copy_from_slice(credential);
    let mut enc = *plain;
    let encrypted = match <&[u8; 16]>::try_from(&*sym_key) {
        Ok(key) => aes128_cfb(key, &mut enc),
        Err(_) => aes256_cfb(
            <&[u8; 32]>::try_from(&*sym_key).map_err(|_| -EIO)?,
            &mut enc,
        ),
    };
    if encrypted.is_err() {
        scrub(&mut enc);
        return Err(-EIO);
    }
    if kdfa(hash, seed, b"INTEGRITY", &[], &[], hmac_key) != 0 {
        return Err(-EIO);
    }
    hmac_into(hash, hmac_key, &[&enc[..], name].concat(), &mut mac)?;
    out[..2].copy_from_slice(&(mac_len as u16).to_be_bytes());
    out[2..2 + mac_len].copy_from_slice(&mac[..mac_len]);
    out[2 + mac_len..2 + mac_len + enc.len()].copy_from_slice(&enc);
    Ok(2 + mac_len + enc.len())
}
