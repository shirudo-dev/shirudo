// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! fuzz-tpm-wire: TPM structures parsed: a public area, which marshals
//! back to its bytes and has a SHA-256 or a SHA-384 name exactly when
//! its name algorithm is that hash, an ECC public key, which takes a
//! subset of it, an ECDSA signature of the one fixed size, and an
//! attestation, whose parts stay within the input.

use super::parse::{ecc_public_parse, ecdsa_signature_parse};
use super::policy::object_name_sha384;
use super::{
    ALG_ECC, ALG_SHA256, ALG_SHA384, ECDSA_SIGNATURE_LEN, EK_NAME_LEN, NAME_LEN, P384_BYTES,
    ST_ATTEST_NV, TpmAttest, TpmEccPublic, TpmPublic, attest_parse, object_name, public_marshal,
    public_parse,
};
use crate::fuzzing::fuzz_target;

fuzz_target!(shirudo_fuzz_tpm_wire, shirudo_fuzz_tpm_wire_init, |data| {
    let mut public = TpmPublic::zeroed();
    let mut name = [0u8; NAME_LEN];
    let mut name384 = [0u8; EK_NAME_LEN];
    let alg = match data {
        [_, _, hi, lo, ..] => u16::from_be_bytes([*hi, *lo]),
        _ => 0,
    };
    let parsed = public_parse(data, &mut public) == 0;
    let named = object_name(data, &mut name) == 0;
    let named384 = object_name_sha384(data, &mut name384) == 0;
    if named != (alg == ALG_SHA256) || named384 != (alg == ALG_SHA384) {
        std::process::abort();
    }
    if parsed {
        let mut again = [0u8; 1024];
        let mut len = 0;
        if !(named || named384)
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
