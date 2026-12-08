// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

use super::ecdsa_signature_parse;
use crate::errno::EINVAL;
use crate::util::tpm_wire::P384_BYTES;

const SIGNATURE_LEN: usize = 2 + 2 + 2 + P384_BYTES + 2 + P384_BYTES;
const R_END: usize = 6 + P384_BYTES;
const P384_LEN: [u8; 2] = (P384_BYTES as u16).to_be_bytes();

// tpm_ecdsa_signature_parse() in main 36d6243ed, at all input lengths.
#[kani::proof]
fn tpm_ecdsa_signature_parse() {
    let input = kani::arbitrary::any_slice_ref_unbounded::<u8>();
    let r_before: [u8; P384_BYTES] = kani::any();
    let s_before: [u8; P384_BYTES] = kani::any();
    let (mut r, mut s) = (r_before, s_before);
    let ret = ecdsa_signature_parse(input, &mut r, &mut s);

    let has_r = input.len() >= R_END && input[..4] == [0, 0x18, 0, 0x0c] && input[4..6] == P384_LEN;
    let has_s = has_r && input.len() >= SIGNATURE_LEN && input[R_END..R_END + 2] == P384_LEN;
    let valid = input.len() == SIGNATURE_LEN && has_s;
    assert_eq!(ret, if valid { 0 } else { -EINVAL });
    if has_r {
        assert_eq!(r, input[6..R_END]);
    } else {
        assert_eq!(r, r_before);
    }
    if has_s {
        assert_eq!(s, input[R_END + 2..SIGNATURE_LEN]);
    } else {
        assert_eq!(s, s_before);
    }

    kani::cover!(valid && ret == 0);
    kani::cover!(input.len() == SIGNATURE_LEN && !has_r && ret == -EINVAL);
    kani::cover!(input.len() == SIGNATURE_LEN - 1 && has_r && ret == -EINVAL);
    kani::cover!(input.len() == SIGNATURE_LEN + 1 && has_s && ret == -EINVAL);
    kani::cover!(input.len() == isize::MAX as usize && has_s && ret == -EINVAL);
}
