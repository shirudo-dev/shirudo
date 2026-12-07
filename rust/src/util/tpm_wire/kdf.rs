// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The key derivations of TPM 2.0 Part 1, KDFa with SHA-256 or SHA-384
//! and KDFe with SHA-384, and the credential protection of Part 1, 24.4,
//! built on them: with SHA-256 and AES-128-CFB, or with SHA-384 and
//! AES-256-CFB. A label comes without its terminating NUL, which a
//! derivation adds.

use core::ffi::c_int;

use super::{
    CREDENTIAL_LEN, DIGEST_LEN, ID_OBJECT_LEN, ID_OBJECT_SHA384_LEN, NAME_LEN, P384_BYTES,
    SHA384_LEN,
};
use crate::errno::{EINVAL, EIO};
use crate::sys::libc::scrub;
use crate::util::crypto_openssl::{
    aes128_cfb_encrypt, aes256_cfb, hmac_sha256, hmac_sha384, sha384,
};

/// The most bytes one KDFa derivation gives.
const KDFA_MAX: usize = 4096;

/// The HMAC key of a KDFa, as the caller holds it: NULL is not an empty
/// key to OpenSSL.
pub(crate) struct HmacKey {
    pub ptr: *const u8,
    pub len: usize,
}

/// KDFa: SP800-108 in counter mode, `out.len()` bytes of the blocks
/// `prf` gives of each block's input: the counter, the label and its
/// NUL, `u`, `v` and the bits wanted. A block `prf` fails takes -EIO,
/// the blocks before it written.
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

/// KDFa with HMAC-SHA-256, `out.len()` bytes of it.
pub(crate) fn kdfa(key: &HmacKey, label: &[u8], u: &[u8], v: &[u8], out: &mut [u8]) -> c_int {
    counter_mode(label, u, v, out, |input| {
        let mut block = [0u8; DIGEST_LEN];
        // SAFETY: the caller's key of key.len bytes as hmac_sha256() takes
        // it, the input's bytes, and room for a block.
        let ret = unsafe {
            hmac_sha256(
                key.ptr,
                key.len,
                input.as_ptr().cast(),
                input.len(),
                block.as_mut_ptr(),
            )
        };
        (ret == 0).then_some(block)
    })
}

/// KDFa with HMAC-SHA-384, `out.len()` bytes of it, as a TCG high-range
/// endorsement key derives.
pub(crate) fn kdfa_sha384(key: &[u8], label: &[u8], u: &[u8], v: &[u8], out: &mut [u8]) -> c_int {
    counter_mode(label, u, v, out, |input| hmac_sha384(key, input).ok())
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
/// contents TPM2_ActivateCredential takes for the object named `name`:
/// the integrity HMAC, then the credential encrypted, under keys both
/// derived from the seed and the name.
pub(crate) fn credential_protect(
    seed: &[u8; DIGEST_LEN],
    name: &[u8; NAME_LEN],
    credential: &[u8; CREDENTIAL_LEN],
    out: &mut [u8; ID_OBJECT_LEN],
) -> c_int {
    let mut plain = [0u8; 2 + CREDENTIAL_LEN];
    let mut sym_key = [0u8; 16];
    let mut hmac_key = [0u8; DIGEST_LEN];
    let ret = protect(
        seed,
        name,
        credential,
        &mut plain,
        &mut sym_key,
        &mut hmac_key,
        out,
    );

    scrub(&mut plain);
    scrub(&mut sym_key);
    scrub(&mut hmac_key);
    ret
}

fn protect(
    seed: &[u8; DIGEST_LEN],
    name: &[u8; NAME_LEN],
    credential: &[u8; CREDENTIAL_LEN],
    plain: &mut [u8; 2 + CREDENTIAL_LEN],
    sym_key: &mut [u8; 16],
    hmac_key: &mut [u8; DIGEST_LEN],
    out: &mut [u8; ID_OBJECT_LEN],
) -> c_int {
    let seed_key = HmacKey {
        ptr: seed.as_ptr(),
        len: seed.len(),
    };
    let mut enc = [0u8; 2 + CREDENTIAL_LEN];
    let mut mac_in = [0u8; 2 + CREDENTIAL_LEN + NAME_LEN];
    let mut mac = [0u8; DIGEST_LEN];

    if kdfa(&seed_key, b"STORAGE", name, &[], sym_key) != 0 {
        return -EIO;
    }
    plain[..2].copy_from_slice(&(CREDENTIAL_LEN as u16).to_be_bytes());
    plain[2..].copy_from_slice(credential);
    // SAFETY: a 16-byte key, the plain bytes, and room for as many.
    if unsafe {
        aes128_cfb_encrypt(
            sym_key.as_ptr(),
            plain.as_ptr(),
            plain.len(),
            enc.as_mut_ptr(),
        )
    } != 0
        || kdfa(&seed_key, b"INTEGRITY", &[], &[], hmac_key) != 0
    {
        return -EIO;
    }
    mac_in[..enc.len()].copy_from_slice(&enc);
    mac_in[enc.len()..].copy_from_slice(name);
    // SAFETY: a 32-byte key, the bytes of mac_in, and room for the HMAC.
    if unsafe {
        hmac_sha256(
            hmac_key.as_ptr(),
            hmac_key.len(),
            mac_in.as_ptr().cast(),
            mac_in.len(),
            mac.as_mut_ptr(),
        )
    } != 0
    {
        return -EIO;
    }
    out[..2].copy_from_slice(&(DIGEST_LEN as u16).to_be_bytes());
    out[2..34].copy_from_slice(&mac);
    out[34..].copy_from_slice(&enc);
    0
}

/// The TPM2B_ID_OBJECT contents TPM2_ActivateCredential takes for the
/// object named `name` from a seed shared with a TCG high-range
/// endorsement key: the HMAC-SHA-384 for integrity, then the credential
/// encrypted with AES-256-CFB, under keys both derived with KDFa over
/// SHA-384 from the seed and the name.
pub(crate) fn credential_protect_sha384(
    seed: &[u8; SHA384_LEN],
    name: &[u8; NAME_LEN],
    credential: &[u8; CREDENTIAL_LEN],
    out: &mut [u8; ID_OBJECT_SHA384_LEN],
) -> c_int {
    let mut plain = [0u8; 2 + CREDENTIAL_LEN];
    let mut sym_key = [0u8; 32];
    let mut hmac_key = [0u8; SHA384_LEN];
    let ret = protect_sha384(
        seed,
        name,
        credential,
        &mut plain,
        &mut sym_key,
        &mut hmac_key,
        out,
    );

    scrub(&mut plain);
    scrub(&mut sym_key);
    scrub(&mut hmac_key);
    ret.err().unwrap_or(0)
}

fn protect_sha384(
    seed: &[u8; SHA384_LEN],
    name: &[u8; NAME_LEN],
    credential: &[u8; CREDENTIAL_LEN],
    plain: &mut [u8; 2 + CREDENTIAL_LEN],
    sym_key: &mut [u8; 32],
    hmac_key: &mut [u8; SHA384_LEN],
    out: &mut [u8; ID_OBJECT_SHA384_LEN],
) -> Result<(), c_int> {
    if kdfa_sha384(seed, b"STORAGE", name, &[], sym_key) != 0 {
        return Err(-EIO);
    }
    plain[..2].copy_from_slice(&(CREDENTIAL_LEN as u16).to_be_bytes());
    plain[2..].copy_from_slice(credential);
    let mut enc = *plain;
    if aes256_cfb(sym_key, &mut enc).is_err() {
        scrub(&mut enc);
        return Err(-EIO);
    }
    if kdfa_sha384(seed, b"INTEGRITY", &[], &[], hmac_key) != 0 {
        return Err(-EIO);
    }
    let mac = hmac_sha384(hmac_key, &[&enc[..], name].concat()).map_err(|_| -EIO)?;
    out[..2].copy_from_slice(&(SHA384_LEN as u16).to_be_bytes());
    out[2..2 + SHA384_LEN].copy_from_slice(&mac);
    out[2 + SHA384_LEN..].copy_from_slice(&enc);
    Ok(())
}
