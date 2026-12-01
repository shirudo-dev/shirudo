// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

use core::ffi::c_int;

use super::{
    ALG_SHA256, DIGEST_LEN, DigestList, NvInfo, PCR_COUNT, PCR_SELECT_LEN, PcrSelectionList,
    PcrValues, RC_SUCCESS, Rc, nvpcr_policy_valid, pcr_read_chunks, pcr_read_one, pcr_reply,
    pcr_selection,
};
use crate::errno::{EINVAL, EIO, ENOENT, EPROTO};
use crate::sys::tss2::Zeroed;
use crate::util::chain;

#[test]
fn nvpcr_requires_initialized_extend_index_and_exact_policy() {
    let policy = [0x5a; 32];
    let mut info = NvInfo {
        defined: true,
        written: true,
        attrs: 0x48,
        data_size: 32,
        policy,
        ..NvInfo::UNDEFINED
    };
    assert!(nvpcr_policy_valid(&info, &policy));
    info.defined = false;
    assert!(!nvpcr_policy_valid(&info, &policy));
    info.defined = true;
    info.written = false;
    assert!(!nvpcr_policy_valid(&info, &policy));
    info.written = true;
    info.data_size = 64;
    assert!(!nvpcr_policy_valid(&info, &policy));
    info.data_size = 32;
    for attrs in [0x40, 0x49, 0x4a, 0x4c, 0x08] {
        info.attrs = attrs;
        assert!(!nvpcr_policy_valid(&info, &policy));
    }
    info.attrs = 0x48;
    assert!(!nvpcr_policy_valid(&info, &[0; 32]));
}

const ALL_PCRS: u32 = (1 << PCR_COUNT) - 1;
const UNTOUCHED: u8 = 0xaa;
const ALG_SHA1: u16 = 0x0004;
const TPM2_RC_VALUE: Rc = 0x084;
const TPM2_RC_FAILURE: Rc = 0x101;

/// The TPM behind PCR_Read. Its SHA-256 bank holds the PCRs of `bank`,
/// and it answers as PCRRead() of ms-tpm-20-ref does: in ascending order,
/// with at most `limit` digests a reply, and when it implements more than
/// 24 PCRs, with the whole selection cleared in a reply it cuts short. It
/// refuses a request other than one SHA-256 selection of PCR_SELECT_LEN
/// bytes, so every case checks the request too. Each of the fields from
/// `unasked` to `size` changes a reply in one way.
struct Fake {
    bank: u32,
    limit: u32,
    more_pcrs: bool,
    unasked: u32,
    hash: u16,
    selections: u32,
    select_len: u8,
    digest_skew: i32,
    size: u16,
    rc: Rc,
    asked: Vec<u32>,
}

fn pcr_value(pcr: u32) -> u8 {
    0x40 + u8::try_from(pcr).unwrap()
}

impl Fake {
    fn new(bank: u32) -> Self {
        Fake {
            bank,
            limit: 8,
            more_pcrs: false,
            unasked: 0,
            hash: ALG_SHA256,
            selections: 1,
            select_len: PCR_SELECT_LEN,
            digest_skew: 0,
            size: u16::try_from(DIGEST_LEN).unwrap(),
            rc: RC_SUCCESS,
            asked: Vec::new(),
        }
    }

    fn reply(&self, asked: u32) -> (PcrSelectionList, DigestList) {
        let mut sel = PcrSelectionList::zeroed();
        let mut values = DigestList::zeroed();
        let mut returned = 0u32;

        // Entries past the reply look like digests: none may be read.
        for digest in &mut values.digests {
            digest.size = u16::try_from(DIGEST_LEN).unwrap();
            digest.buffer[..DIGEST_LEN].fill(0xee);
        }
        for pcr in 0..PCR_COUNT {
            if values.count == self.limit {
                break;
            }
            if asked & self.bank & (1 << pcr) == 0 {
                continue;
            }
            returned |= 1 << pcr;
            let digest = &mut values.digests[values.count as usize];
            digest.size = self.size;
            digest.buffer[..DIGEST_LEN].fill(pcr_value(pcr));
            values.count += 1;
        }
        if self.more_pcrs && asked & self.bank & !returned != 0 {
            returned = 0;
        }
        values.count = values.count.wrapping_add_signed(self.digest_skew);
        returned |= self.unasked;
        sel.count = self.selections;
        sel.pcrSelections[0].hash = self.hash;
        sel.pcrSelections[0].sizeofSelect = self.select_len;
        for (i, byte) in (0..self.select_len).zip(&mut sel.pcrSelections[0].pcrSelect) {
            *byte = (returned >> (8 * i)) as u8;
        }
        sel.pcrSelections[1] = sel.pcrSelections[0];
        (sel, values)
    }

    /// One PCR_Read of `chunk`, sent as Tpm::pcr_read_mask() sends it and
    /// its reply taken as that takes it.
    fn command(&mut self, chunk: u32, out: &mut PcrValues) -> Result<u32, c_int> {
        let request = pcr_selection(chunk);
        let ask = &request.pcrSelections[0];

        if self.rc != RC_SUCCESS {
            return pcr_reply(chunk, self.rc, None, None, out);
        }
        if request.count != 1 || ask.hash != ALG_SHA256 || ask.sizeofSelect != PCR_SELECT_LEN {
            return pcr_reply(chunk, TPM2_RC_VALUE, None, None, out);
        }
        let asked = u32::from(ask.pcrSelect[0])
            | u32::from(ask.pcrSelect[1]) << 8
            | u32::from(ask.pcrSelect[2]) << 16;
        self.asked.push(asked);
        let (got, values) = self.reply(asked);
        pcr_reply(chunk, RC_SUCCESS, Some(&got), Some(&values), out)
    }

    fn read_mask(&mut self, mask: u32, out: &mut PcrValues) -> Result<(), c_int> {
        pcr_read_chunks(mask, |chunk| self.command(chunk, out))
    }
}

/// Each PCR of `mask` holds its value, every other entry what it held.
fn expect_values(out: &PcrValues, mask: u32) {
    for (pcr, value) in (0..PCR_COUNT).zip(out) {
        let want = if mask & (1 << pcr) != 0 {
            pcr_value(pcr)
        } else {
            UNTOUCHED
        };
        assert_eq!(value, &[want; DIGEST_LEN], "PCR {pcr}");
    }
}

fn untouched() -> PcrValues {
    [[UNTOUCHED; DIGEST_LEN]; PCR_COUNT as usize]
}

fn chain_read(fake: &mut Fake) -> Result<(), c_int> {
    fake.read_mask(chain::PCR_MASK, &mut untouched())
}

#[test]
fn the_chain_pcrs_take_one_command() {
    let mut fake = Fake::new(ALL_PCRS);
    let mut out = untouched();

    assert_eq!(fake.read_mask(chain::PCR_MASK, &mut out), Ok(()));
    assert_eq!(fake.asked, [chain::PCR_MASK]);
    expect_values(&out, chain::PCR_MASK);
}

#[test]
fn a_wide_mask_takes_a_command_per_eight_pcrs() {
    let mut fake = Fake::new(ALL_PCRS);
    let mut out = untouched();

    assert_eq!(fake.read_mask(ALL_PCRS, &mut out), Ok(()));
    assert_eq!(fake.asked, [0x00_00ff, 0x00_ff00, 0xff_0000]);
    expect_values(&out, ALL_PCRS);
}

#[test]
fn the_pcrs_a_reply_leaves_out_are_asked_for_again() {
    let mask = 0x00_f0f0;
    let mut fake = Fake::new(ALL_PCRS);
    let mut out = untouched();

    fake.limit = 3;
    assert_eq!(fake.read_mask(mask, &mut out), Ok(()));
    assert_eq!(fake.asked, [mask, 0x00_f080, 0x00_c000]);
    expect_values(&out, mask);
}

#[test]
fn a_pcr_the_bank_lacks_fails_the_read() {
    let mut fake = Fake::new(ALL_PCRS & !(1 << chain::PCR));

    assert_eq!(chain_read(&mut fake), Err(-ENOENT));
    assert_eq!(fake.asked.len(), 2);
    assert_eq!(fake.asked[1], 1 << chain::PCR);
}

#[test]
fn a_tpm_without_a_sha256_bank_reads_nothing() {
    let mut fake = Fake::new(0);
    assert_eq!(chain_read(&mut fake), Err(-ENOENT));
    assert_eq!(fake.asked.len(), 1);

    let mut fake = Fake::new(0);
    fake.selections = 0;
    assert_eq!(chain_read(&mut fake), Err(-ENOENT));

    let mut fake = Fake::new(0);
    fake.hash = ALG_SHA1;
    assert_eq!(chain_read(&mut fake), Err(-ENOENT));
}

#[test]
fn a_selection_of_four_bytes_reads_the_same() {
    let mut fake = Fake::new(ALL_PCRS);
    let mut out = untouched();

    fake.select_len = 4;
    assert_eq!(fake.read_mask(chain::PCR_MASK, &mut out), Ok(()));
    expect_values(&out, chain::PCR_MASK);
}

#[test]
fn a_tpm_with_more_pcrs_reads_a_wide_mask() {
    let mut fake = Fake::new(ALL_PCRS);
    let mut out = untouched();

    fake.more_pcrs = true;
    assert_eq!(fake.read_mask(ALL_PCRS, &mut out), Ok(()));
    assert_eq!(fake.asked.len(), 3);
    expect_values(&out, ALL_PCRS);
}

#[test]
fn a_pcr_missing_from_a_wide_mask_fails_the_read() {
    let mut fake = Fake::new(ALL_PCRS & !(1 << 17));

    assert_eq!(fake.read_mask(ALL_PCRS, &mut untouched()), Err(-ENOENT));
    assert_eq!(fake.asked[3], 1 << 17);
}

#[test]
fn a_malformed_reply_is_refused() {
    let cases: [fn(&mut Fake); 8] = [
        |fake| fake.unasked = 1,
        // A PCR not asked for, with a digest for it: only the selection
        // gives it away.
        |fake| {
            fake.unasked = 1;
            fake.digest_skew = 1;
        },
        |fake| fake.hash = ALG_SHA1,
        |fake| fake.selections = 2,
        |fake| fake.select_len = 1,
        |fake| fake.digest_skew = 1,
        |fake| fake.digest_skew = -1,
        |fake| fake.size = 20,
    ];
    for (i, change) in cases.iter().enumerate() {
        let mut fake = Fake::new(ALL_PCRS);
        change(&mut fake);
        assert_eq!(chain_read(&mut fake), Err(-EPROTO), "case {i}");
    }
}

#[test]
fn a_reply_esys_did_not_give_is_refused() {
    let mut out = untouched();
    let values = DigestList::zeroed();

    assert_eq!(
        pcr_reply(1, RC_SUCCESS, None, Some(&values), &mut out),
        Err(-EPROTO)
    );
}

#[test]
fn a_tpm_failure_is_an_io_error() {
    let mut fake = Fake::new(ALL_PCRS);

    fake.rc = TPM2_RC_FAILURE;
    assert_eq!(chain_read(&mut fake), Err(-EIO));
}

#[test]
fn a_bad_mask_sends_no_command() {
    let mut fake = Fake::new(ALL_PCRS);

    assert_eq!(fake.read_mask(0, &mut untouched()), Err(-EINVAL));
    assert_eq!(
        fake.read_mask(1 << PCR_COUNT, &mut untouched()),
        Err(-EINVAL)
    );
    assert!(fake.asked.is_empty());
}

#[test]
fn pcr_read_returns_one_pcr() {
    let mut fake = Fake::new(ALL_PCRS);

    assert_eq!(
        pcr_read_one(23, |mask, out| fake.read_mask(mask, out)),
        Ok([pcr_value(23); DIGEST_LEN])
    );
    assert_eq!(fake.asked, [1 << 23]);
    assert_eq!(
        pcr_read_one(PCR_COUNT, |mask, out| fake.read_mask(mask, out)),
        Err(-EINVAL)
    );
}
