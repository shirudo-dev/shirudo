// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! fuzz-tpm-wire: TPM structures parsed: a public area, which is one
//! of the keys of evidence, has a name and marshals back to its bytes,
//! an ECC public key, which takes a subset of it, an ECDSA signature of
//! the one fixed size, and an attestation, whose parts stay within the
//! input.

use super::parse::{ecc_public_parse, ecdsa_signature_parse};
use super::{
    ALG_AES, ALG_ECC, ALG_ECDSA, ALG_NULL, ALG_SHA256, ALG_SHA384, ECDSA_SIGNATURE_LEN,
    EK_NAME_LEN, NAME_LEN, P384_BYTES, ST_ATTEST_NV, TpmAttest, TpmEccPublic, TpmPublic,
    attest_parse, ek_name, object_name, public_marshal, public_parse,
};
use crate::fuzzing::fuzz_target;

/// Whether `data` has the name of an endorsement key, which it has
/// exactly when its name algorithm is SHA-256 or SHA-384: of that hash's
/// size, and with SHA-256 the name object_name() gives.
fn has_ek_name(data: &[u8]) -> bool {
    let mut name = [0u8; NAME_LEN];
    let alg = match data {
        [_, _, hi, lo, ..] => u16::from_be_bytes([*hi, *lo]),
        _ => 0,
    };
    let (sha256, sha384) = (alg == ALG_SHA256, alg == ALG_SHA384);

    if (object_name(data, &mut name) == 0) != sha256 {
        std::process::abort();
    }
    let ek = ek_name(data);
    if ek.is_ok() != (sha256 || sha384) {
        std::process::abort();
    }
    match ek {
        Ok(ek) if sha256 && ek != name => std::process::abort(),
        Ok(ek) if sha384 && ek.len() != EK_NAME_LEN => std::process::abort(),
        Ok(_) => true,
        Err(_) => false,
    }
}

/// The three keys of evidence, and none between them.
fn key_of_evidence(public: &TpmPublic) -> bool {
    if public.name_alg == ALG_SHA384 {
        return public.ty == ALG_ECC
            && public.sym_alg == ALG_AES
            && public.sym_bits == 256
            && public.scheme == ALG_NULL;
    }
    if public.ty == ALG_ECC {
        return public.sym_alg == ALG_NULL && public.scheme == ALG_ECDSA;
    }
    public.sym_alg == ALG_AES && public.sym_bits == 128 && public.scheme == ALG_NULL
}

fuzz_target!(shirudo_fuzz_tpm_wire, shirudo_fuzz_tpm_wire_init, |data| {
    let mut public = TpmPublic::zeroed();
    let parsed = public_parse(data, &mut public) == 0;
    let named = has_ek_name(data);
    if parsed {
        let mut again = [0u8; 1024];
        let mut len = 0;
        if !named
            || !key_of_evidence(&public)
            || public_marshal(&public, &mut again, &mut len) != 0
            || again.get(..len) != Some(data)
        {
            std::process::abort();
        }
    }
    let mut ecc = TpmEccPublic::zeroed();
    if ecc_public_parse(data, &mut ecc) == 0 && (!parsed || public.ty != ALG_ECC) {
        std::process::abort();
    }
    let (mut r, mut s) = ([0u8; P384_BYTES], [0u8; P384_BYTES]);
    if ecdsa_signature_parse(data, &mut r, &mut s) == 0 && data.len() != ECDSA_SIGNATURE_LEN {
        std::process::abort();
    }
    let mut at = TpmAttest::zeroed();
    if attest_parse(data, &mut at) == 0
        && (at.signer_len > NAME_LEN
            || at.extra_in(data).is_none()
            || (at.ty == ST_ATTEST_NV
                && (at.index_name_len > NAME_LEN || at.nv_data_in(data).is_none())))
    {
        std::process::abort();
    }
});
