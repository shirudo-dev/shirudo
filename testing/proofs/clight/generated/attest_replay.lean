-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import Clightdefs
open CC

namespace Attest_replay

namespace Info
  def version : String := "3.17"
  def build_number : String := ""
  def build_tag : String := ""
  def build_branch : String := ""
  def arch : String := "x86"
  def model : String := "64"
  def abi : String := "standard"
  def bitsize : Nat := 64
  def big_endian : Bool := false
  def source_file : String := "/proofs/attest_replay.c"
  def normalized : Bool := true
end Info

def ___builtin_ais_annot : Ident := identOfString "__builtin_ais_annot"
def ___builtin_annot : Ident := identOfString "__builtin_annot"
def ___builtin_annot_intval : Ident := identOfString "__builtin_annot_intval"
def ___builtin_bswap : Ident := identOfString "__builtin_bswap"
def ___builtin_bswap16 : Ident := identOfString "__builtin_bswap16"
def ___builtin_bswap32 : Ident := identOfString "__builtin_bswap32"
def ___builtin_bswap64 : Ident := identOfString "__builtin_bswap64"
def ___builtin_clz : Ident := identOfString "__builtin_clz"
def ___builtin_clzl : Ident := identOfString "__builtin_clzl"
def ___builtin_clzll : Ident := identOfString "__builtin_clzll"
def ___builtin_ctz : Ident := identOfString "__builtin_ctz"
def ___builtin_ctzl : Ident := identOfString "__builtin_ctzl"
def ___builtin_ctzll : Ident := identOfString "__builtin_ctzll"
def ___builtin_debug : Ident := identOfString "__builtin_debug"
def ___builtin_expect : Ident := identOfString "__builtin_expect"
def ___builtin_fabs : Ident := identOfString "__builtin_fabs"
def ___builtin_fabsf : Ident := identOfString "__builtin_fabsf"
def ___builtin_fmadd : Ident := identOfString "__builtin_fmadd"
def ___builtin_fmax : Ident := identOfString "__builtin_fmax"
def ___builtin_fmin : Ident := identOfString "__builtin_fmin"
def ___builtin_fmsub : Ident := identOfString "__builtin_fmsub"
def ___builtin_fnmadd : Ident := identOfString "__builtin_fnmadd"
def ___builtin_fnmsub : Ident := identOfString "__builtin_fnmsub"
def ___builtin_fsqrt : Ident := identOfString "__builtin_fsqrt"
def ___builtin_membar : Ident := identOfString "__builtin_membar"
def ___builtin_memcpy_aligned : Ident := identOfString "__builtin_memcpy_aligned"
def ___builtin_read16_reversed : Ident := identOfString "__builtin_read16_reversed"
def ___builtin_read32_reversed : Ident := identOfString "__builtin_read32_reversed"
def ___builtin_sel : Ident := identOfString "__builtin_sel"
def ___builtin_sqrt : Ident := identOfString "__builtin_sqrt"
def ___builtin_unreachable : Ident := identOfString "__builtin_unreachable"
def ___builtin_va_arg : Ident := identOfString "__builtin_va_arg"
def ___builtin_va_copy : Ident := identOfString "__builtin_va_copy"
def ___builtin_va_end : Ident := identOfString "__builtin_va_end"
def ___builtin_va_start : Ident := identOfString "__builtin_va_start"
def ___builtin_write16_reversed : Ident := identOfString "__builtin_write16_reversed"
def ___builtin_write32_reversed : Ident := identOfString "__builtin_write32_reversed"
def ___compcert_i64_dtos : Ident := identOfString "__compcert_i64_dtos"
def ___compcert_i64_dtou : Ident := identOfString "__compcert_i64_dtou"
def ___compcert_i64_sar : Ident := identOfString "__compcert_i64_sar"
def ___compcert_i64_sdiv : Ident := identOfString "__compcert_i64_sdiv"
def ___compcert_i64_shl : Ident := identOfString "__compcert_i64_shl"
def ___compcert_i64_shr : Ident := identOfString "__compcert_i64_shr"
def ___compcert_i64_smod : Ident := identOfString "__compcert_i64_smod"
def ___compcert_i64_smulh : Ident := identOfString "__compcert_i64_smulh"
def ___compcert_i64_stod : Ident := identOfString "__compcert_i64_stod"
def ___compcert_i64_stof : Ident := identOfString "__compcert_i64_stof"
def ___compcert_i64_udiv : Ident := identOfString "__compcert_i64_udiv"
def ___compcert_i64_umod : Ident := identOfString "__compcert_i64_umod"
def ___compcert_i64_umulh : Ident := identOfString "__compcert_i64_umulh"
def ___compcert_i64_utod : Ident := identOfString "__compcert_i64_utod"
def ___compcert_i64_utof : Ident := identOfString "__compcert_i64_utof"
def ___compcert_va_composite : Ident := identOfString "__compcert_va_composite"
def ___compcert_va_float64 : Ident := identOfString "__compcert_va_float64"
def ___compcert_va_int32 : Ident := identOfString "__compcert_va_int32"
def ___compcert_va_int64 : Ident := identOfString "__compcert_va_int64"
def ___stringlit_1 : Ident := identOfString "__stringlit_1"
def ___stringlit_2 : Ident := identOfString "__stringlit_2"
def ___stringlit_3 : Ident := identOfString "__stringlit_3"
def ___stringlit_4 : Ident := identOfString "__stringlit_4"
def ___stringlit_5 : Ident := identOfString "__stringlit_5"
def ___stringlit_6 : Ident := identOfString "__stringlit_6"
def ___stringlit_7 : Ident := identOfString "__stringlit_7"
def ___stringlit_8 : Ident := identOfString "__stringlit_8"
def ___stringlit_9 : Ident := identOfString "__stringlit_9"
def _after_nonce : Ident := identOfString "after_nonce"
def _ak_name : Ident := identOfString "ak_name"
def _ak_name_hex : Ident := identOfString "ak_name_hex"
def _ak_pub : Ident := identOfString "ak_pub"
def _ak_public_hex : Ident := identOfString "ak_public_hex"
def _allow_runtime_events : Ident := identOfString "allow_runtime_events"
def _anchor : Ident := identOfString "anchor"
def _anchor_digest : Ident := identOfString "anchor_digest"
def _anchor_digest_hex : Ident := identOfString "anchor_digest_hex"
def _attest : Ident := identOfString "attest"
def _attest_expect : Ident := identOfString "attest_expect"
def _attest_hex : Ident := identOfString "attest_hex"
def _attest_len : Ident := identOfString "attest_len"
def _attrs : Ident := identOfString "attrs"
def _bind_expect_mask : Ident := identOfString "bind_expect_mask"
def _bind_values : Ident := identOfString "bind_values"
def _bound_in : Ident := identOfString "bound_in"
def _buf : Ident := identOfString "buf"
def _cap : Ident := identOfString "cap"
def _capacity : Ident := identOfString "capacity"
def _cat : Ident := identOfString "cat"
def _certify : Ident := identOfString "certify"
def _chain : Ident := identOfString "chain"
def _chain_fold : Ident := identOfString "chain_fold"
def _chain_hex : Ident := identOfString "chain_hex"
def _clock : Ident := identOfString "clock"
def _config : Ident := identOfString "config"
def _config_evidence : Ident := identOfString "config_evidence"
def _config_evidence_event : Ident := identOfString "config_evidence_event"
def _config_nvpcr_name : Ident := identOfString "config_nvpcr_name"
def _config_pcr : Ident := identOfString "config_pcr"
def _config_root : Ident := identOfString "config_root"
def _crc : Ident := identOfString "crc"
def _cred_hex : Ident := identOfString "cred_hex"
def _credential : Ident := identOfString "credential"
def _curve : Ident := identOfString "curve"
def _derived : Ident := identOfString "derived"
def _digest : Ident := identOfString "digest"
def _digest_hex : Ident := identOfString "digest_hex"
def _ek_name : Ident := identOfString "ek_name"
def _ek_name_hex : Ident := identOfString "ek_name_hex"
def _ek_name_len : Ident := identOfString "ek_name_len"
def _ek_public_hex : Ident := identOfString "ek_public_hex"
def _ek_type : Ident := identOfString "ek_type"
def _event : Ident := identOfString "event"
def _events : Ident := identOfString "events"
def _expect : Ident := identOfString "expect"
def _extra : Ident := identOfString "extra"
def _extra_len : Ident := identOfString "extra_len"
def _failed : Ident := identOfString "failed"
def _firmware_version : Ident := identOfString "firmware_version"
def _folded : Ident := identOfString "folded"
def _hash : Ident := identOfString "hash"
def _have_ak_name : Ident := identOfString "have_ak_name"
def _have_chain : Ident := identOfString "have_chain"
def _have_config_nvpcr_name : Ident := identOfString "have_config_nvpcr_name"
def _have_config_pcr : Ident := identOfString "have_config_pcr"
def _have_config_root : Ident := identOfString "have_config_root"
def _have_cred : Ident := identOfString "have_cred"
def _have_credential : Ident := identOfString "have_credential"
def _have_ek : Ident := identOfString "have_ek"
def _have_ek_name : Ident := identOfString "have_ek_name"
def _have_init : Ident := identOfString "have_init"
def _have_nvpcr : Ident := identOfString "have_nvpcr"
def _have_nvpcr_value : Ident := identOfString "have_nvpcr_value"
def _have_reset_count : Ident := identOfString "have_reset_count"
def _i : Ident := identOfString "i"
def _index_name : Ident := identOfString "index_name"
def _index_name_len : Ident := identOfString "index_name_len"
def _init : Ident := identOfString "init"
def _init_event : Ident := identOfString "init_event"
def _init_record : Ident := identOfString "init_record"
def _initial_pcr : Ident := identOfString "initial_pcr"
def _initrd : Ident := identOfString "initrd"
def _inits : Ident := identOfString "inits"
def _inits_epoch : Ident := identOfString "inits_epoch"
def _key_fingerprint : Ident := identOfString "key_fingerprint"
def _key_sha_hex : Ident := identOfString "key_sha_hex"
def _label : Ident := identOfString "label"
def _len : Ident := identOfString "len"
def _main : Ident := identOfString "main"
def _memcpy : Ident := identOfString "memcpy"
def _memneq_explicit : Ident := identOfString "memneq_explicit"
def _n_events : Ident := identOfString "n_events"
def _n_recs : Ident := identOfString "n_recs"
def _name : Ident := identOfString "name"
def _nonce : Ident := identOfString "nonce"
def _nonce_hex : Ident := identOfString "nonce_hex"
def _nonce_len : Ident := identOfString "nonce_len"
def _note_one : Ident := identOfString "note_one"
def _note_two : Ident := identOfString "note_two"
def _nv_data : Ident := identOfString "nv_data"
def _nv_len : Ident := identOfString "nv_len"
def _nv_name_hex : Ident := identOfString "nv_name_hex"
def _nvpcr : Ident := identOfString "nvpcr"
def _nvpcr_after : Ident := identOfString "nvpcr_after"
def _nvpcr_name_hex : Ident := identOfString "nvpcr_name_hex"
def _nvpcr_value : Ident := identOfString "nvpcr_value"
def _offset : Ident := identOfString "offset"
def _p : Ident := identOfString "p"
def _parse : Ident := identOfString "parse"
def _pcr : Ident := identOfString "pcr"
def _pcr_before : Ident := identOfString "pcr_before"
def _pcr_before_hex : Ident := identOfString "pcr_before_hex"
def _pcr_digest : Ident := identOfString "pcr_digest"
def _pcr_expect_mask : Ident := identOfString "pcr_expect_mask"
def _pcr_have : Ident := identOfString "pcr_have"
def _pcr_index : Ident := identOfString "pcr_index"
def _pcr_mask : Ident := identOfString "pcr_mask"
def _pcr_value_hex : Ident := identOfString "pcr_value_hex"
def _pcrs : Ident := identOfString "pcrs"
def _phase_before : Ident := identOfString "phase_before"
def _phase_before_hex : Ident := identOfString "phase_before_hex"
def _phase_pcr : Ident := identOfString "phase_pcr"
def _predicted : Ident := identOfString "predicted"
def _present : Ident := identOfString "present"
def _qrc : Ident := identOfString "qrc"
def _quote : Ident := identOfString "quote"
def _quote_nonce : Ident := identOfString "quote_nonce"
def _rec_pcr : Ident := identOfString "rec_pcr"
def _rec_phase_pcr : Ident := identOfString "rec_phase_pcr"
def _rec_reset : Ident := identOfString "rec_reset"
def _record : Ident := identOfString "record"
def _recs : Ident := identOfString "recs"
def _reg : Ident := identOfString "reg"
def _reg_after : Ident := identOfString "reg_after"
def _reg_index : Ident := identOfString "reg_index"
def _reg_name : Ident := identOfString "reg_name"
def _reg_name_hex : Ident := identOfString "reg_name_hex"
def _reg_pcr : Ident := identOfString "reg_pcr"
def _reg_value : Ident := identOfString "reg_value"
def _reg_value_hex : Ident := identOfString "reg_value_hex"
def _rep : Ident := identOfString "rep"
def _replayed : Ident := identOfString "replayed"
def _report_count : Ident := identOfString "report_count"
def _report_status : Ident := identOfString "report_status"
def _reporter : Ident := identOfString "reporter"
def _require_initrd : Ident := identOfString "require_initrd"
def _require_p384_ek : Ident := identOfString "require_p384_ek"
def _reset_count : Ident := identOfString "reset_count"
def _restart_count : Ident := identOfString "restart_count"
def _retain_replay : Ident := identOfString "retain_replay"
def _retain_state : Ident := identOfString "retain_state"
def _runtime : Ident := identOfString "runtime"
def _safe : Ident := identOfString "safe"
def _scheme : Ident := identOfString "scheme"
def _sha256_buffer : Ident := identOfString "sha256_buffer"
def _sig_hex : Ident := identOfString "sig_hex"
def _signature : Ident := identOfString "signature"
def _signature_len : Ident := identOfString "signature_len"
def _signed_fields : Ident := identOfString "signed_fields"
def _signer : Ident := identOfString "signer"
def _signer_len : Ident := identOfString "signer_len"
def _strict_anchor : Ident := identOfString "strict_anchor"
def _tpm_attest : Ident := identOfString "tpm_attest"
def _tpm_attestation : Ident := identOfString "tpm_attestation"
def _tpm_ecc_public : Ident := identOfString "tpm_ecc_public"
def _tree_digest_hex : Ident := identOfString "tree_digest_hex"
def _tree_id : Ident := identOfString "tree_id"
def _tree_op : Ident := identOfString "tree_op"
def _tree_seq : Ident := identOfString "tree_seq"
def _type : Ident := identOfString "type"
def _upatch_name : Ident := identOfString "upatch_name"
def _upatch_payload_hex : Ident := identOfString "upatch_payload_hex"
def _v : Ident := identOfString "v"
def _value : Ident := identOfString "value"
def _verify : Ident := identOfString "verify"
def _verify_replay : Ident := identOfString "verify_replay"
def _verify_state : Ident := identOfString "verify_state"
def _wire : Ident := identOfString "wire"
def _writer_public : Ident := identOfString "writer_public"
def _writer_public_hex : Ident := identOfString "writer_public_hex"
def _x : Ident := identOfString "x"
def _y : Ident := identOfString "y"
def _t'1 : Ident := (Positive.ofNat 128)
def _t'10 : Ident := (Positive.ofNat 137)
def _t'11 : Ident := (Positive.ofNat 138)
def _t'12 : Ident := (Positive.ofNat 139)
def _t'13 : Ident := (Positive.ofNat 140)
def _t'14 : Ident := (Positive.ofNat 141)
def _t'15 : Ident := (Positive.ofNat 142)
def _t'16 : Ident := (Positive.ofNat 143)
def _t'2 : Ident := (Positive.ofNat 129)
def _t'3 : Ident := (Positive.ofNat 130)
def _t'4 : Ident := (Positive.ofNat 131)
def _t'5 : Ident := (Positive.ofNat 132)
def _t'6 : Ident := (Positive.ofNat 133)
def _t'7 : Ident := (Positive.ofNat 134)
def _t'8 : Ident := (Positive.ofNat 135)
def _t'9 : Ident := (Positive.ofNat 136)

def v___stringlit_6 : GlobVar Ty := {
  gvar_info := (tarray tuchar 50),
  gvar_init := [(InitData.Init_int8 (Integers.Int.repr 115)),
                (InitData.Init_int8 (Integers.Int.repr 116)),
                (InitData.Init_int8 (Integers.Int.repr 97)),
                (InitData.Init_int8 (Integers.Int.repr 116)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 58)),
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 37)),
                (InitData.Init_int8 (Integers.Int.repr 122)),
                (InitData.Init_int8 (Integers.Int.repr 117)),
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 118)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 110)),
                (InitData.Init_int8 (Integers.Int.repr 116)),
                (InitData.Init_int8 (Integers.Int.repr 37)),
                (InitData.Init_int8 (Integers.Int.repr 115)),
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 97)),
                (InitData.Init_int8 (Integers.Int.repr 102)),
                (InitData.Init_int8 (Integers.Int.repr 116)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 114)),
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 98)),
                (InitData.Init_int8 (Integers.Int.repr 111)),
                (InitData.Init_int8 (Integers.Int.repr 111)),
                (InitData.Init_int8 (Integers.Int.repr 116)),
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 99)),
                (InitData.Init_int8 (Integers.Int.repr 104)),
                (InitData.Init_int8 (Integers.Int.repr 97)),
                (InitData.Init_int8 (Integers.Int.repr 110)),
                (InitData.Init_int8 (Integers.Int.repr 103)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 116)),
                (InitData.Init_int8 (Integers.Int.repr 104)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 114)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 103)),
                (InitData.Init_int8 (Integers.Int.repr 105)),
                (InitData.Init_int8 (Integers.Int.repr 115)),
                (InitData.Init_int8 (Integers.Int.repr 116)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 114)),
                (InitData.Init_int8 (Integers.Int.repr 0))],
  gvar_readonly := true,
  gvar_volatile := false
}

def v___stringlit_3 : GlobVar Ty := {
  gvar_info := (tarray tuchar 53),
  gvar_init := [(InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 118)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 110)),
                (InitData.Init_int8 (Integers.Int.repr 116)),
                (InitData.Init_int8 (Integers.Int.repr 108)),
                (InitData.Init_int8 (Integers.Int.repr 111)),
                (InitData.Init_int8 (Integers.Int.repr 103)),
                (InitData.Init_int8 (Integers.Int.repr 58)),
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 37)),
                (InitData.Init_int8 (Integers.Int.repr 122)),
                (InitData.Init_int8 (Integers.Int.repr 117)),
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 114)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 99)),
                (InitData.Init_int8 (Integers.Int.repr 111)),
                (InitData.Init_int8 (Integers.Int.repr 114)),
                (InitData.Init_int8 (Integers.Int.repr 100)),
                (InitData.Init_int8 (Integers.Int.repr 37)),
                (InitData.Init_int8 (Integers.Int.repr 115)),
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 114)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 112)),
                (InitData.Init_int8 (Integers.Int.repr 108)),
                (InitData.Init_int8 (Integers.Int.repr 97)),
                (InitData.Init_int8 (Integers.Int.repr 121)),
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 116)),
                (InitData.Init_int8 (Integers.Int.repr 111)),
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 116)),
                (InitData.Init_int8 (Integers.Int.repr 104)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 99)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 114)),
                (InitData.Init_int8 (Integers.Int.repr 116)),
                (InitData.Init_int8 (Integers.Int.repr 105)),
                (InitData.Init_int8 (Integers.Int.repr 102)),
                (InitData.Init_int8 (Integers.Int.repr 105)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 100)),
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 118)),
                (InitData.Init_int8 (Integers.Int.repr 97)),
                (InitData.Init_int8 (Integers.Int.repr 108)),
                (InitData.Init_int8 (Integers.Int.repr 117)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 0))],
  gvar_readonly := true,
  gvar_volatile := false
}

def v___stringlit_9 : GlobVar Ty := {
  gvar_info := (tarray tuchar 24),
  gvar_init := [(InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 118)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 110)),
                (InitData.Init_int8 (Integers.Int.repr 116)),
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 97)),
                (InitData.Init_int8 (Integers.Int.repr 102)),
                (InitData.Init_int8 (Integers.Int.repr 116)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 114)),
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 98)),
                (InitData.Init_int8 (Integers.Int.repr 111)),
                (InitData.Init_int8 (Integers.Int.repr 111)),
                (InitData.Init_int8 (Integers.Int.repr 116)),
                (InitData.Init_int8 (Integers.Int.repr 58)),
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 37)),
                (InitData.Init_int8 (Integers.Int.repr 115)),
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 37)),
                (InitData.Init_int8 (Integers.Int.repr 115)),
                (InitData.Init_int8 (Integers.Int.repr 0))],
  gvar_readonly := true,
  gvar_volatile := false
}

def v___stringlit_7 : GlobVar Ty := {
  gvar_info := (tarray tuchar 63),
  gvar_init := [(InitData.Init_int8 (Integers.Int.repr 115)),
                (InitData.Init_int8 (Integers.Int.repr 116)),
                (InitData.Init_int8 (Integers.Int.repr 97)),
                (InitData.Init_int8 (Integers.Int.repr 116)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 58)),
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 114)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 103)),
                (InitData.Init_int8 (Integers.Int.repr 105)),
                (InitData.Init_int8 (Integers.Int.repr 115)),
                (InitData.Init_int8 (Integers.Int.repr 116)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 114)),
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 113)),
                (InitData.Init_int8 (Integers.Int.repr 117)),
                (InitData.Init_int8 (Integers.Int.repr 97)),
                (InitData.Init_int8 (Integers.Int.repr 108)),
                (InitData.Init_int8 (Integers.Int.repr 115)),
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 116)),
                (InitData.Init_int8 (Integers.Int.repr 104)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 118)),
                (InitData.Init_int8 (Integers.Int.repr 97)),
                (InitData.Init_int8 (Integers.Int.repr 108)),
                (InitData.Init_int8 (Integers.Int.repr 117)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 112)),
                (InitData.Init_int8 (Integers.Int.repr 114)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 100)),
                (InitData.Init_int8 (Integers.Int.repr 105)),
                (InitData.Init_int8 (Integers.Int.repr 99)),
                (InitData.Init_int8 (Integers.Int.repr 116)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 100)),
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 102)),
                (InitData.Init_int8 (Integers.Int.repr 111)),
                (InitData.Init_int8 (Integers.Int.repr 114)),
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 116)),
                (InitData.Init_int8 (Integers.Int.repr 104)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 115)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 116)),
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 97)),
                (InitData.Init_int8 (Integers.Int.repr 116)),
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 98)),
                (InitData.Init_int8 (Integers.Int.repr 111)),
                (InitData.Init_int8 (Integers.Int.repr 111)),
                (InitData.Init_int8 (Integers.Int.repr 116)),
                (InitData.Init_int8 (Integers.Int.repr 0))],
  gvar_readonly := true,
  gvar_volatile := false
}

def v___stringlit_5 : GlobVar Ty := {
  gvar_info := (tarray tuchar 50),
  gvar_init := [(InitData.Init_int8 (Integers.Int.repr 110)),
                (InitData.Init_int8 (Integers.Int.repr 111)),
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 120)),
                (InitData.Init_int8 (Integers.Int.repr 112)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 99)),
                (InitData.Init_int8 (Integers.Int.repr 116)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 100)),
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 115)),
                (InitData.Init_int8 (Integers.Int.repr 116)),
                (InitData.Init_int8 (Integers.Int.repr 97)),
                (InitData.Init_int8 (Integers.Int.repr 116)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 103)),
                (InitData.Init_int8 (Integers.Int.repr 105)),
                (InitData.Init_int8 (Integers.Int.repr 118)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 110)),
                (InitData.Init_int8 (Integers.Int.repr 59)),
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 116)),
                (InitData.Init_int8 (Integers.Int.repr 104)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 114)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 103)),
                (InitData.Init_int8 (Integers.Int.repr 105)),
                (InitData.Init_int8 (Integers.Int.repr 115)),
                (InitData.Init_int8 (Integers.Int.repr 116)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 114)),
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 118)),
                (InitData.Init_int8 (Integers.Int.repr 97)),
                (InitData.Init_int8 (Integers.Int.repr 108)),
                (InitData.Init_int8 (Integers.Int.repr 117)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 105)),
                (InitData.Init_int8 (Integers.Int.repr 115)),
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 37)),
                (InitData.Init_int8 (Integers.Int.repr 115)),
                (InitData.Init_int8 (Integers.Int.repr 0))],
  gvar_readonly := true,
  gvar_volatile := false
}

def v___stringlit_1 : GlobVar Ty := {
  gvar_info := (tarray tuchar 2),
  gvar_init := [(InitData.Init_int8 (Integers.Int.repr 115)),
                (InitData.Init_int8 (Integers.Int.repr 0))],
  gvar_readonly := true,
  gvar_volatile := false
}

def v___stringlit_8 : GlobVar Ty := {
  gvar_info := (tarray tuchar 42),
  gvar_init := [(InitData.Init_int8 (Integers.Int.repr 115)),
                (InitData.Init_int8 (Integers.Int.repr 116)),
                (InitData.Init_int8 (Integers.Int.repr 97)),
                (InitData.Init_int8 (Integers.Int.repr 116)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 58)),
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 114)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 103)),
                (InitData.Init_int8 (Integers.Int.repr 105)),
                (InitData.Init_int8 (Integers.Int.repr 115)),
                (InitData.Init_int8 (Integers.Int.repr 116)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 114)),
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 113)),
                (InitData.Init_int8 (Integers.Int.repr 117)),
                (InitData.Init_int8 (Integers.Int.repr 97)),
                (InitData.Init_int8 (Integers.Int.repr 108)),
                (InitData.Init_int8 (Integers.Int.repr 115)),
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 116)),
                (InitData.Init_int8 (Integers.Int.repr 104)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 120)),
                (InitData.Init_int8 (Integers.Int.repr 112)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 99)),
                (InitData.Init_int8 (Integers.Int.repr 116)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 100)),
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 118)),
                (InitData.Init_int8 (Integers.Int.repr 97)),
                (InitData.Init_int8 (Integers.Int.repr 108)),
                (InitData.Init_int8 (Integers.Int.repr 117)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 0))],
  gvar_readonly := true,
  gvar_volatile := false
}

def v___stringlit_4 : GlobVar Ty := {
  gvar_info := (tarray tuchar 69),
  gvar_init := [(InitData.Init_int8 (Integers.Int.repr 115)),
                (InitData.Init_int8 (Integers.Int.repr 116)),
                (InitData.Init_int8 (Integers.Int.repr 97)),
                (InitData.Init_int8 (Integers.Int.repr 116)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 58)),
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 105)),
                (InitData.Init_int8 (Integers.Int.repr 110)),
                (InitData.Init_int8 (Integers.Int.repr 105)),
                (InitData.Init_int8 (Integers.Int.repr 116)),
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 118)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 110)),
                (InitData.Init_int8 (Integers.Int.repr 116)),
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 99)),
                (InitData.Init_int8 (Integers.Int.repr 111)),
                (InitData.Init_int8 (Integers.Int.repr 118)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 114)),
                (InitData.Init_int8 (Integers.Int.repr 115)),
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 116)),
                (InitData.Init_int8 (Integers.Int.repr 104)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 120)),
                (InitData.Init_int8 (Integers.Int.repr 112)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 99)),
                (InitData.Init_int8 (Integers.Int.repr 116)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 100)),
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 99)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 114)),
                (InitData.Init_int8 (Integers.Int.repr 116)),
                (InitData.Init_int8 (Integers.Int.repr 105)),
                (InitData.Init_int8 (Integers.Int.repr 102)),
                (InitData.Init_int8 (Integers.Int.repr 105)),
                (InitData.Init_int8 (Integers.Int.repr 99)),
                (InitData.Init_int8 (Integers.Int.repr 97)),
                (InitData.Init_int8 (Integers.Int.repr 116)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 44)),
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 115)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 116)),
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 97)),
                (InitData.Init_int8 (Integers.Int.repr 110)),
                (InitData.Init_int8 (Integers.Int.repr 100)),
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 116)),
                (InitData.Init_int8 (Integers.Int.repr 114)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 114)),
                (InitData.Init_int8 (Integers.Int.repr 111)),
                (InitData.Init_int8 (Integers.Int.repr 111)),
                (InitData.Init_int8 (Integers.Int.repr 116)),
                (InitData.Init_int8 (Integers.Int.repr 0))],
  gvar_readonly := true,
  gvar_volatile := false
}

def v___stringlit_2 : GlobVar Ty := {
  gvar_info := (tarray tuchar 1),
  gvar_init := [(InitData.Init_int8 (Integers.Int.repr 0))],
  gvar_readonly := true,
  gvar_volatile := false
}

def f_chain_fold : Function := {
  fn_return := tint,
  fn_callconv := cc_default,
  fn_params := [(_chain, (tptr tuchar)), (_event, (tptr tuchar))],
  fn_vars := [(_cat, (tarray tuchar 64))],
  fn_temps := [(_t'1, tint)],
  fn_body :=
(Stmt.Ssequence
  (Stmt.Scall none
    (Expr.Evar _memcpy (Ty.Tfunction [(tptr tvoid), (tptr tvoid), tulong]
                         (tptr tvoid) cc_default))
    [(Expr.Evar _cat (tarray tuchar 64)),
     (Expr.Etempvar _chain (tptr tuchar)),
     (Expr.Econst_int (Integers.Int.repr 32) tint)])
  (Stmt.Ssequence
    (Stmt.Scall none
      (Expr.Evar _memcpy (Ty.Tfunction [(tptr tvoid), (tptr tvoid), tulong]
                           (tptr tvoid) cc_default))
      [(Expr.Ebinop Binop.Oadd (Expr.Evar _cat (tarray tuchar 64))
         (Expr.Econst_int (Integers.Int.repr 32) tint) (tptr tuchar)),
       (Expr.Etempvar _event (tptr tuchar)),
       (Expr.Econst_int (Integers.Int.repr 32) tint)])
    (Stmt.Ssequence
      (Stmt.Scall (some _t'1)
        (Expr.Evar _sha256_buffer (Ty.Tfunction
                                    [(tptr tvoid), tulong, (tptr tuchar)]
                                    tint cc_default))
        [(Expr.Evar _cat (tarray tuchar 64)),
         (Expr.Esizeof (tarray tuchar 64) tulong),
         (Expr.Etempvar _chain (tptr tuchar))])
      (Stmt.Sreturn (some (Expr.Etempvar _t'1 tint))))))
}

def f_verify_replay : Function := {
  fn_return := tvoid,
  fn_callconv := cc_default,
  fn_params := [(_v, (tptr (Ty.Tstruct _verify noattr)))],
  fn_vars := [(_chain, (tarray tuchar 32))],
  fn_temps := [(_p, (tptr (Ty.Tstruct _parse noattr))), (_replayed, tbool),
               (_i, tulong), (_t'4, (tptr tuchar)), (_t'3, tint),
               (_t'2, tint), (_t'1, tint), (_t'9, tulong),
               (_t'8, (tptr (Ty.Tstruct _record noattr))), (_t'7, tulong),
               (_t'6, tulong), (_t'5, tulong)],
  fn_body :=
(Stmt.Ssequence
  (Stmt.Sset _p
    (Expr.Efield
      (Expr.Ederef (Expr.Etempvar _v (tptr (Ty.Tstruct _verify noattr)))
        (Ty.Tstruct _verify noattr)) _p (tptr (Ty.Tstruct _parse noattr))))
  (Stmt.Ssequence
    (Stmt.Sset _replayed
      (Expr.Ecast (Expr.Econst_int (Integers.Int.repr 1) tint) tbool))
    (Stmt.Ssequence
      (Stmt.Sassign
        (Expr.Ederef
          (Expr.Ebinop Binop.Oadd (Expr.Evar _chain (tarray tuchar 32))
            (Expr.Econst_int (Integers.Int.repr 0) tint) (tptr tuchar))
          tuchar) (Expr.Econst_int (Integers.Int.repr 0) tint))
      (Stmt.Ssequence
        (Stmt.Sassign
          (Expr.Ederef
            (Expr.Ebinop Binop.Oadd (Expr.Evar _chain (tarray tuchar 32))
              (Expr.Econst_int (Integers.Int.repr 1) tint) (tptr tuchar))
            tuchar) (Expr.Econst_int (Integers.Int.repr 0) tint))
        (Stmt.Ssequence
          (Stmt.Sassign
            (Expr.Ederef
              (Expr.Ebinop Binop.Oadd (Expr.Evar _chain (tarray tuchar 32))
                (Expr.Econst_int (Integers.Int.repr 2) tint) (tptr tuchar))
              tuchar) (Expr.Econst_int (Integers.Int.repr 0) tint))
          (Stmt.Ssequence
            (Stmt.Sassign
              (Expr.Ederef
                (Expr.Ebinop Binop.Oadd (Expr.Evar _chain (tarray tuchar 32))
                  (Expr.Econst_int (Integers.Int.repr 3) tint) (tptr tuchar))
                tuchar) (Expr.Econst_int (Integers.Int.repr 0) tint))
            (Stmt.Ssequence
              (Stmt.Sassign
                (Expr.Ederef
                  (Expr.Ebinop Binop.Oadd
                    (Expr.Evar _chain (tarray tuchar 32))
                    (Expr.Econst_int (Integers.Int.repr 4) tint)
                    (tptr tuchar)) tuchar)
                (Expr.Econst_int (Integers.Int.repr 0) tint))
              (Stmt.Ssequence
                (Stmt.Sassign
                  (Expr.Ederef
                    (Expr.Ebinop Binop.Oadd
                      (Expr.Evar _chain (tarray tuchar 32))
                      (Expr.Econst_int (Integers.Int.repr 5) tint)
                      (tptr tuchar)) tuchar)
                  (Expr.Econst_int (Integers.Int.repr 0) tint))
                (Stmt.Ssequence
                  (Stmt.Sassign
                    (Expr.Ederef
                      (Expr.Ebinop Binop.Oadd
                        (Expr.Evar _chain (tarray tuchar 32))
                        (Expr.Econst_int (Integers.Int.repr 6) tint)
                        (tptr tuchar)) tuchar)
                    (Expr.Econst_int (Integers.Int.repr 0) tint))
                  (Stmt.Ssequence
                    (Stmt.Sassign
                      (Expr.Ederef
                        (Expr.Ebinop Binop.Oadd
                          (Expr.Evar _chain (tarray tuchar 32))
                          (Expr.Econst_int (Integers.Int.repr 7) tint)
                          (tptr tuchar)) tuchar)
                      (Expr.Econst_int (Integers.Int.repr 0) tint))
                    (Stmt.Ssequence
                      (Stmt.Sassign
                        (Expr.Ederef
                          (Expr.Ebinop Binop.Oadd
                            (Expr.Evar _chain (tarray tuchar 32))
                            (Expr.Econst_int (Integers.Int.repr 8) tint)
                            (tptr tuchar)) tuchar)
                        (Expr.Econst_int (Integers.Int.repr 0) tint))
                      (Stmt.Ssequence
                        (Stmt.Sassign
                          (Expr.Ederef
                            (Expr.Ebinop Binop.Oadd
                              (Expr.Evar _chain (tarray tuchar 32))
                              (Expr.Econst_int (Integers.Int.repr 9) tint)
                              (tptr tuchar)) tuchar)
                          (Expr.Econst_int (Integers.Int.repr 0) tint))
                        (Stmt.Ssequence
                          (Stmt.Sassign
                            (Expr.Ederef
                              (Expr.Ebinop Binop.Oadd
                                (Expr.Evar _chain (tarray tuchar 32))
                                (Expr.Econst_int (Integers.Int.repr 10) tint)
                                (tptr tuchar)) tuchar)
                            (Expr.Econst_int (Integers.Int.repr 0) tint))
                          (Stmt.Ssequence
                            (Stmt.Sassign
                              (Expr.Ederef
                                (Expr.Ebinop Binop.Oadd
                                  (Expr.Evar _chain (tarray tuchar 32))
                                  (Expr.Econst_int (Integers.Int.repr 11) tint)
                                  (tptr tuchar)) tuchar)
                              (Expr.Econst_int (Integers.Int.repr 0) tint))
                            (Stmt.Ssequence
                              (Stmt.Sassign
                                (Expr.Ederef
                                  (Expr.Ebinop Binop.Oadd
                                    (Expr.Evar _chain (tarray tuchar 32))
                                    (Expr.Econst_int (Integers.Int.repr 12) tint)
                                    (tptr tuchar)) tuchar)
                                (Expr.Econst_int (Integers.Int.repr 0) tint))
                              (Stmt.Ssequence
                                (Stmt.Sassign
                                  (Expr.Ederef
                                    (Expr.Ebinop Binop.Oadd
                                      (Expr.Evar _chain (tarray tuchar 32))
                                      (Expr.Econst_int (Integers.Int.repr 13) tint)
                                      (tptr tuchar)) tuchar)
                                  (Expr.Econst_int (Integers.Int.repr 0) tint))
                                (Stmt.Ssequence
                                  (Stmt.Sassign
                                    (Expr.Ederef
                                      (Expr.Ebinop Binop.Oadd
                                        (Expr.Evar _chain (tarray tuchar 32))
                                        (Expr.Econst_int (Integers.Int.repr 14) tint)
                                        (tptr tuchar)) tuchar)
                                    (Expr.Econst_int (Integers.Int.repr 0) tint))
                                  (Stmt.Ssequence
                                    (Stmt.Sassign
                                      (Expr.Ederef
                                        (Expr.Ebinop Binop.Oadd
                                          (Expr.Evar _chain (tarray tuchar 32))
                                          (Expr.Econst_int (Integers.Int.repr 15) tint)
                                          (tptr tuchar)) tuchar)
                                      (Expr.Econst_int (Integers.Int.repr 0) tint))
                                    (Stmt.Ssequence
                                      (Stmt.Sassign
                                        (Expr.Ederef
                                          (Expr.Ebinop Binop.Oadd
                                            (Expr.Evar _chain (tarray tuchar 32))
                                            (Expr.Econst_int (Integers.Int.repr 16) tint)
                                            (tptr tuchar)) tuchar)
                                        (Expr.Econst_int (Integers.Int.repr 0) tint))
                                      (Stmt.Ssequence
                                        (Stmt.Sassign
                                          (Expr.Ederef
                                            (Expr.Ebinop Binop.Oadd
                                              (Expr.Evar _chain (tarray tuchar 32))
                                              (Expr.Econst_int (Integers.Int.repr 17) tint)
                                              (tptr tuchar)) tuchar)
                                          (Expr.Econst_int (Integers.Int.repr 0) tint))
                                        (Stmt.Ssequence
                                          (Stmt.Sassign
                                            (Expr.Ederef
                                              (Expr.Ebinop Binop.Oadd
                                                (Expr.Evar _chain (tarray tuchar 32))
                                                (Expr.Econst_int (Integers.Int.repr 18) tint)
                                                (tptr tuchar)) tuchar)
                                            (Expr.Econst_int (Integers.Int.repr 0) tint))
                                          (Stmt.Ssequence
                                            (Stmt.Sassign
                                              (Expr.Ederef
                                                (Expr.Ebinop Binop.Oadd
                                                  (Expr.Evar _chain (tarray tuchar 32))
                                                  (Expr.Econst_int (Integers.Int.repr 19) tint)
                                                  (tptr tuchar)) tuchar)
                                              (Expr.Econst_int (Integers.Int.repr 0) tint))
                                            (Stmt.Ssequence
                                              (Stmt.Sassign
                                                (Expr.Ederef
                                                  (Expr.Ebinop Binop.Oadd
                                                    (Expr.Evar _chain (tarray tuchar 32))
                                                    (Expr.Econst_int (Integers.Int.repr 20) tint)
                                                    (tptr tuchar)) tuchar)
                                                (Expr.Econst_int (Integers.Int.repr 0) tint))
                                              (Stmt.Ssequence
                                                (Stmt.Sassign
                                                  (Expr.Ederef
                                                    (Expr.Ebinop Binop.Oadd
                                                      (Expr.Evar _chain (tarray tuchar 32))
                                                      (Expr.Econst_int (Integers.Int.repr 21) tint)
                                                      (tptr tuchar)) tuchar)
                                                  (Expr.Econst_int (Integers.Int.repr 0) tint))
                                                (Stmt.Ssequence
                                                  (Stmt.Sassign
                                                    (Expr.Ederef
                                                      (Expr.Ebinop Binop.Oadd
                                                        (Expr.Evar _chain (tarray tuchar 32))
                                                        (Expr.Econst_int (Integers.Int.repr 22) tint)
                                                        (tptr tuchar))
                                                      tuchar)
                                                    (Expr.Econst_int (Integers.Int.repr 0) tint))
                                                  (Stmt.Ssequence
                                                    (Stmt.Sassign
                                                      (Expr.Ederef
                                                        (Expr.Ebinop Binop.Oadd
                                                          (Expr.Evar _chain (tarray tuchar 32))
                                                          (Expr.Econst_int (Integers.Int.repr 23) tint)
                                                          (tptr tuchar))
                                                        tuchar)
                                                      (Expr.Econst_int (Integers.Int.repr 0) tint))
                                                    (Stmt.Ssequence
                                                      (Stmt.Sassign
                                                        (Expr.Ederef
                                                          (Expr.Ebinop Binop.Oadd
                                                            (Expr.Evar _chain (tarray tuchar 32))
                                                            (Expr.Econst_int (Integers.Int.repr 24) tint)
                                                            (tptr tuchar))
                                                          tuchar)
                                                        (Expr.Econst_int (Integers.Int.repr 0) tint))
                                                      (Stmt.Ssequence
                                                        (Stmt.Sassign
                                                          (Expr.Ederef
                                                            (Expr.Ebinop Binop.Oadd
                                                              (Expr.Evar _chain (tarray tuchar 32))
                                                              (Expr.Econst_int (Integers.Int.repr 25) tint)
                                                              (tptr tuchar))
                                                            tuchar)
                                                          (Expr.Econst_int (Integers.Int.repr 0) tint))
                                                        (Stmt.Ssequence
                                                          (Stmt.Sassign
                                                            (Expr.Ederef
                                                              (Expr.Ebinop Binop.Oadd
                                                                (Expr.Evar _chain (tarray tuchar 32))
                                                                (Expr.Econst_int (Integers.Int.repr 26) tint)
                                                                (tptr tuchar))
                                                              tuchar)
                                                            (Expr.Econst_int (Integers.Int.repr 0) tint))
                                                          (Stmt.Ssequence
                                                            (Stmt.Sassign
                                                              (Expr.Ederef
                                                                (Expr.Ebinop Binop.Oadd
                                                                  (Expr.Evar _chain (tarray tuchar 32))
                                                                  (Expr.Econst_int (Integers.Int.repr 27) tint)
                                                                  (tptr tuchar))
                                                                tuchar)
                                                              (Expr.Econst_int (Integers.Int.repr 0) tint))
                                                            (Stmt.Ssequence
                                                              (Stmt.Sassign
                                                                (Expr.Ederef
                                                                  (Expr.Ebinop Binop.Oadd
                                                                    (Expr.Evar _chain (tarray tuchar 32))
                                                                    (Expr.Econst_int (Integers.Int.repr 28) tint)
                                                                    (tptr tuchar))
                                                                  tuchar)
                                                                (Expr.Econst_int (Integers.Int.repr 0) tint))
                                                              (Stmt.Ssequence
                                                                (Stmt.Sassign
                                                                  (Expr.Ederef
                                                                    (Expr.Ebinop Binop.Oadd
                                                                    (Expr.Evar _chain (tarray tuchar 32))
                                                                    (Expr.Econst_int (Integers.Int.repr 29) tint)
                                                                    (tptr tuchar))
                                                                    tuchar)
                                                                  (Expr.Econst_int (Integers.Int.repr 0) tint))
                                                                (Stmt.Ssequence
                                                                  (Stmt.Sassign
                                                                    (Expr.Ederef
                                                                    (Expr.Ebinop Binop.Oadd
                                                                    (Expr.Evar _chain (tarray tuchar 32))
                                                                    (Expr.Econst_int (Integers.Int.repr 30) tint)
                                                                    (tptr tuchar))
                                                                    tuchar)
                                                                    (Expr.Econst_int (Integers.Int.repr 0) tint))
                                                                  (Stmt.Ssequence
                                                                    (Stmt.Sassign
                                                                    (Expr.Ederef
                                                                    (Expr.Ebinop Binop.Oadd
                                                                    (Expr.Evar _chain (tarray tuchar 32))
                                                                    (Expr.Econst_int (Integers.Int.repr 31) tint)
                                                                    (tptr tuchar))
                                                                    tuchar)
                                                                    (Expr.Econst_int (Integers.Int.repr 0) tint))
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Sset _i
                                                                    (Expr.Ecast
                                                                    (Expr.Econst_int (Integers.Int.repr 0) tint)
                                                                    tulong))
                                                                    (Stmt.Sloop
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Sset _t'9
                                                                    (Expr.Efield
                                                                    (Expr.Ederef
                                                                    (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                                                    (Ty.Tstruct _parse noattr))
                                                                    _n_recs
                                                                    tulong))
                                                                    (Stmt.Sifthenelse
                                                                    (Expr.Ebinop Binop.Olt
                                                                    (Expr.Etempvar _i tulong)
                                                                    (Expr.Etempvar _t'9 tulong)
                                                                    tint)
                                                                    Stmt.Sskip
                                                                    Stmt.Sbreak))
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Sset _t'8
                                                                    (Expr.Efield
                                                                    (Expr.Ederef
                                                                    (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                                                    (Ty.Tstruct _parse noattr))
                                                                    _recs
                                                                    (tptr (Ty.Tstruct _record noattr))))
                                                                    (Stmt.Scall (some _t'1)
                                                                    (Expr.Evar _chain_fold
                                                                    (Ty.Tfunction
                                                                    [(tptr tuchar),
                                                                    (tptr tuchar)]
                                                                    tint
                                                                    cc_default))
                                                                    [(Expr.Evar _chain (tarray tuchar 32)),
                                                                    (Expr.Efield
                                                                    (Expr.Ederef
                                                                    (Expr.Ebinop Binop.Oadd
                                                                    (Expr.Etempvar _t'8 (tptr (Ty.Tstruct _record noattr)))
                                                                    (Expr.Etempvar _i tulong)
                                                                    (tptr (Ty.Tstruct _record noattr)))
                                                                    (Ty.Tstruct _record noattr))
                                                                    _digest
                                                                    (tarray tuchar 32))]))
                                                                    (Stmt.Sifthenelse (Expr.Etempvar _t'1 tint)
                                                                    (Stmt.Sset _replayed
                                                                    (Expr.Ecast
                                                                    (Expr.Econst_int (Integers.Int.repr 0) tint)
                                                                    tbool))
                                                                    Stmt.Sskip))
                                                                    (Stmt.Sifthenelse (Expr.Etempvar _i tulong)
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Sset _t'7
                                                                    (Expr.Efield
                                                                    (Expr.Ederef
                                                                    (Expr.Etempvar _v (tptr (Ty.Tstruct _verify noattr)))
                                                                    (Ty.Tstruct _verify noattr))
                                                                    _runtime
                                                                    tulong))
                                                                    (Stmt.Sassign
                                                                    (Expr.Efield
                                                                    (Expr.Ederef
                                                                    (Expr.Etempvar _v (tptr (Ty.Tstruct _verify noattr)))
                                                                    (Ty.Tstruct _verify noattr))
                                                                    _runtime
                                                                    tulong)
                                                                    (Expr.Ebinop Binop.Oadd
                                                                    (Expr.Etempvar _t'7 tulong)
                                                                    (Expr.Econst_int (Integers.Int.repr 1) tint)
                                                                    tulong)))
                                                                    Stmt.Sskip)))
                                                                    (Stmt.Sset _i
                                                                    (Expr.Ebinop Binop.Oadd
                                                                    (Expr.Etempvar _i tulong)
                                                                    (Expr.Econst_int (Integers.Int.repr 1) tint)
                                                                    tulong))))
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Sifthenelse (Expr.Etempvar _replayed tbool)
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Scall (some _t'3)
                                                                    (Expr.Evar _memneq_explicit
                                                                    (Ty.Tfunction
                                                                    [(tptr tvoid),
                                                                    (tptr tvoid),
                                                                    tulong]
                                                                    tint
                                                                    cc_default))
                                                                    [(Expr.Evar _chain (tarray tuchar 32)),
                                                                    (Expr.Efield
                                                                    (Expr.Ederef
                                                                    (Expr.Etempvar _v (tptr (Ty.Tstruct _verify noattr)))
                                                                    (Ty.Tstruct _verify noattr))
                                                                    _reg_value
                                                                    (tarray tuchar 32)),
                                                                    (Expr.Econst_int (Integers.Int.repr 32) tint)])
                                                                    (Stmt.Sset _t'2
                                                                    (Expr.Ecast
                                                                    (Expr.Eunop Unop.Onotbool
                                                                    (Expr.Etempvar _t'3 tint)
                                                                    tint)
                                                                    tbool)))
                                                                    (Stmt.Sset _t'2
                                                                    (Expr.Econst_int (Integers.Int.repr 0) tint)))
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Sset _t'6
                                                                    (Expr.Efield
                                                                    (Expr.Ederef
                                                                    (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                                                    (Ty.Tstruct _parse noattr))
                                                                    _n_recs
                                                                    tulong))
                                                                    (Stmt.Sifthenelse
                                                                    (Expr.Ebinop Binop.Oeq
                                                                    (Expr.Etempvar _t'6 tulong)
                                                                    (Expr.Econst_int (Integers.Int.repr 1) tint)
                                                                    tint)
                                                                    (Stmt.Sset _t'4
                                                                    (Expr.Ecast
                                                                    (Expr.Evar ___stringlit_2 (tarray tuchar 1))
                                                                    (tptr tuchar)))
                                                                    (Stmt.Sset _t'4
                                                                    (Expr.Ecast
                                                                    (Expr.Evar ___stringlit_1 (tarray tuchar 2))
                                                                    (tptr tuchar))))))
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Sset _t'5
                                                                    (Expr.Efield
                                                                    (Expr.Ederef
                                                                    (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                                                    (Ty.Tstruct _parse noattr))
                                                                    _n_recs
                                                                    tulong))
                                                                    (Stmt.Scall none
                                                                    (Expr.Evar _report_count
                                                                    (Ty.Tfunction
                                                                    [(tptr (Ty.Tstruct _reporter noattr)),
                                                                    tbool,
                                                                    (tptr tuchar),
                                                                    tulong,
                                                                    (tptr tuchar)]
                                                                    tvoid
                                                                    cc_default))
                                                                    [(Expr.Eaddrof
                                                                    (Expr.Efield
                                                                    (Expr.Ederef
                                                                    (Expr.Etempvar _v (tptr (Ty.Tstruct _verify noattr)))
                                                                    (Ty.Tstruct _verify noattr))
                                                                    _rep
                                                                    (Ty.Tstruct _reporter noattr))
                                                                    (tptr (Ty.Tstruct _reporter noattr))),
                                                                    (Expr.Etempvar _t'2 tint),
                                                                    (Expr.Evar ___stringlit_3 (tarray tuchar 53)),
                                                                    (Expr.Etempvar _t'5 tulong),
                                                                    (Expr.Etempvar _t'4 (tptr tuchar))]))))))))))))))))))))))))))))))))))))))
}

def f_verify_state : Function := {
  fn_return := tvoid,
  fn_callconv := cc_default,
  fn_params := [(_v, (tptr (Ty.Tstruct _verify noattr)))],
  fn_vars := [(_predicted, (tarray tuchar 32))],
  fn_temps := [(_expect, (tptr (Ty.Tstruct _attest_expect noattr))),
               (_rep, (tptr (Ty.Tstruct _reporter noattr))),
               (_p, (tptr (Ty.Tstruct _parse noattr))), (_i, tulong),
               (_folded, tbool), (_t'6, (tptr tuchar)), (_t'5, tint),
               (_t'4, tint), (_t'3, tint), (_t'2, tint), (_t'1, tint),
               (_t'16, tbool), (_t'15, tulong), (_t'14, tulong),
               (_t'13, tbool), (_t'12, tulong), (_t'11, tbool),
               (_t'10, tbool), (_t'9, tulong),
               (_t'8, (tptr (Ty.Tstruct _record noattr))),
               (_t'7, (tptr (Ty.Tstruct _record noattr)))],
  fn_body :=
(Stmt.Ssequence
  (Stmt.Sset _expect
    (Expr.Efield
      (Expr.Ederef (Expr.Etempvar _v (tptr (Ty.Tstruct _verify noattr)))
        (Ty.Tstruct _verify noattr)) _expect
      (tptr (Ty.Tstruct _attest_expect noattr))))
  (Stmt.Ssequence
    (Stmt.Sset _rep
      (Expr.Eaddrof
        (Expr.Efield
          (Expr.Ederef (Expr.Etempvar _v (tptr (Ty.Tstruct _verify noattr)))
            (Ty.Tstruct _verify noattr)) _rep (Ty.Tstruct _reporter noattr))
        (tptr (Ty.Tstruct _reporter noattr))))
    (Stmt.Ssequence
      (Stmt.Sset _p
        (Expr.Efield
          (Expr.Ederef (Expr.Etempvar _v (tptr (Ty.Tstruct _verify noattr)))
            (Ty.Tstruct _verify noattr)) _p
          (tptr (Ty.Tstruct _parse noattr))))
      (Stmt.Ssequence
        (Stmt.Ssequence
          (Stmt.Sset _t'16
            (Expr.Efield
              (Expr.Ederef
                (Expr.Etempvar _expect (tptr (Ty.Tstruct _attest_expect noattr)))
                (Ty.Tstruct _attest_expect noattr)) _have_init tbool))
          (Stmt.Sifthenelse (Expr.Etempvar _t'16 tbool)
            (Stmt.Ssequence
              (Stmt.Scall (some _t'1)
                (Expr.Evar _memneq_explicit (Ty.Tfunction
                                              [(tptr tvoid), (tptr tvoid),
                                               tulong] tint cc_default))
                [(Expr.Efield
                   (Expr.Efield
                     (Expr.Ederef
                       (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                       (Ty.Tstruct _parse noattr)) _init
                     (Ty.Tstruct _init_record noattr)) _digest
                   (tarray tuchar 32)),
                 (Expr.Efield
                   (Expr.Ederef
                     (Expr.Etempvar _expect (tptr (Ty.Tstruct _attest_expect noattr)))
                     (Ty.Tstruct _attest_expect noattr)) _init_event
                   (tarray tuchar 32)),
                 (Expr.Econst_int (Integers.Int.repr 32) tint)])
              (Stmt.Scall none
                (Expr.Evar _report_status (Ty.Tfunction
                                            [(tptr (Ty.Tstruct _reporter noattr)),
                                             tbool, (tptr tuchar)] tvoid
                                            cc_default))
                [(Expr.Etempvar _rep (tptr (Ty.Tstruct _reporter noattr))),
                 (Expr.Eunop Unop.Onotbool (Expr.Etempvar _t'1 tint) tint),
                 (Expr.Evar ___stringlit_4 (tarray tuchar 69))]))
            Stmt.Sskip))
        (Stmt.Ssequence
          (Stmt.Ssequence
            (Stmt.Sset _t'10
              (Expr.Efield
                (Expr.Ederef
                  (Expr.Etempvar _expect (tptr (Ty.Tstruct _attest_expect noattr)))
                  (Ty.Tstruct _attest_expect noattr)) _have_chain tbool))
            (Stmt.Sifthenelse (Expr.Etempvar _t'10 tbool)
              (Stmt.Ssequence
                (Stmt.Scall (some _t'2)
                  (Expr.Evar _memneq_explicit (Ty.Tfunction
                                                [(tptr tvoid), (tptr tvoid),
                                                 tulong] tint cc_default))
                  [(Expr.Efield
                     (Expr.Ederef
                       (Expr.Etempvar _v (tptr (Ty.Tstruct _verify noattr)))
                       (Ty.Tstruct _verify noattr)) _reg_value
                     (tarray tuchar 32)),
                   (Expr.Efield
                     (Expr.Ederef
                       (Expr.Etempvar _expect (tptr (Ty.Tstruct _attest_expect noattr)))
                       (Ty.Tstruct _attest_expect noattr)) _chain
                     (tarray tuchar 32)),
                   (Expr.Econst_int (Integers.Int.repr 32) tint)])
                (Stmt.Scall none
                  (Expr.Evar _report_status (Ty.Tfunction
                                              [(tptr (Ty.Tstruct _reporter noattr)),
                                               tbool, (tptr tuchar)] tvoid
                                              cc_default))
                  [(Expr.Etempvar _rep (tptr (Ty.Tstruct _reporter noattr))),
                   (Expr.Eunop Unop.Onotbool (Expr.Etempvar _t'2 tint) tint),
                   (Expr.Evar ___stringlit_8 (tarray tuchar 42))]))
              (Stmt.Ssequence
                (Stmt.Sset _t'11
                  (Expr.Efield
                    (Expr.Ederef
                      (Expr.Etempvar _expect (tptr (Ty.Tstruct _attest_expect noattr)))
                      (Ty.Tstruct _attest_expect noattr)) _have_init tbool))
                (Stmt.Sifthenelse (Expr.Etempvar _t'11 tbool)
                  (Stmt.Ssequence
                    (Stmt.Sassign
                      (Expr.Ederef
                        (Expr.Ebinop Binop.Oadd
                          (Expr.Evar _predicted (tarray tuchar 32))
                          (Expr.Econst_int (Integers.Int.repr 0) tint)
                          (tptr tuchar)) tuchar)
                      (Expr.Econst_int (Integers.Int.repr 0) tint))
                    (Stmt.Ssequence
                      (Stmt.Sassign
                        (Expr.Ederef
                          (Expr.Ebinop Binop.Oadd
                            (Expr.Evar _predicted (tarray tuchar 32))
                            (Expr.Econst_int (Integers.Int.repr 1) tint)
                            (tptr tuchar)) tuchar)
                        (Expr.Econst_int (Integers.Int.repr 0) tint))
                      (Stmt.Ssequence
                        (Stmt.Sassign
                          (Expr.Ederef
                            (Expr.Ebinop Binop.Oadd
                              (Expr.Evar _predicted (tarray tuchar 32))
                              (Expr.Econst_int (Integers.Int.repr 2) tint)
                              (tptr tuchar)) tuchar)
                          (Expr.Econst_int (Integers.Int.repr 0) tint))
                        (Stmt.Ssequence
                          (Stmt.Sassign
                            (Expr.Ederef
                              (Expr.Ebinop Binop.Oadd
                                (Expr.Evar _predicted (tarray tuchar 32))
                                (Expr.Econst_int (Integers.Int.repr 3) tint)
                                (tptr tuchar)) tuchar)
                            (Expr.Econst_int (Integers.Int.repr 0) tint))
                          (Stmt.Ssequence
                            (Stmt.Sassign
                              (Expr.Ederef
                                (Expr.Ebinop Binop.Oadd
                                  (Expr.Evar _predicted (tarray tuchar 32))
                                  (Expr.Econst_int (Integers.Int.repr 4) tint)
                                  (tptr tuchar)) tuchar)
                              (Expr.Econst_int (Integers.Int.repr 0) tint))
                            (Stmt.Ssequence
                              (Stmt.Sassign
                                (Expr.Ederef
                                  (Expr.Ebinop Binop.Oadd
                                    (Expr.Evar _predicted (tarray tuchar 32))
                                    (Expr.Econst_int (Integers.Int.repr 5) tint)
                                    (tptr tuchar)) tuchar)
                                (Expr.Econst_int (Integers.Int.repr 0) tint))
                              (Stmt.Ssequence
                                (Stmt.Sassign
                                  (Expr.Ederef
                                    (Expr.Ebinop Binop.Oadd
                                      (Expr.Evar _predicted (tarray tuchar 32))
                                      (Expr.Econst_int (Integers.Int.repr 6) tint)
                                      (tptr tuchar)) tuchar)
                                  (Expr.Econst_int (Integers.Int.repr 0) tint))
                                (Stmt.Ssequence
                                  (Stmt.Sassign
                                    (Expr.Ederef
                                      (Expr.Ebinop Binop.Oadd
                                        (Expr.Evar _predicted (tarray tuchar 32))
                                        (Expr.Econst_int (Integers.Int.repr 7) tint)
                                        (tptr tuchar)) tuchar)
                                    (Expr.Econst_int (Integers.Int.repr 0) tint))
                                  (Stmt.Ssequence
                                    (Stmt.Sassign
                                      (Expr.Ederef
                                        (Expr.Ebinop Binop.Oadd
                                          (Expr.Evar _predicted (tarray tuchar 32))
                                          (Expr.Econst_int (Integers.Int.repr 8) tint)
                                          (tptr tuchar)) tuchar)
                                      (Expr.Econst_int (Integers.Int.repr 0) tint))
                                    (Stmt.Ssequence
                                      (Stmt.Sassign
                                        (Expr.Ederef
                                          (Expr.Ebinop Binop.Oadd
                                            (Expr.Evar _predicted (tarray tuchar 32))
                                            (Expr.Econst_int (Integers.Int.repr 9) tint)
                                            (tptr tuchar)) tuchar)
                                        (Expr.Econst_int (Integers.Int.repr 0) tint))
                                      (Stmt.Ssequence
                                        (Stmt.Sassign
                                          (Expr.Ederef
                                            (Expr.Ebinop Binop.Oadd
                                              (Expr.Evar _predicted (tarray tuchar 32))
                                              (Expr.Econst_int (Integers.Int.repr 10) tint)
                                              (tptr tuchar)) tuchar)
                                          (Expr.Econst_int (Integers.Int.repr 0) tint))
                                        (Stmt.Ssequence
                                          (Stmt.Sassign
                                            (Expr.Ederef
                                              (Expr.Ebinop Binop.Oadd
                                                (Expr.Evar _predicted (tarray tuchar 32))
                                                (Expr.Econst_int (Integers.Int.repr 11) tint)
                                                (tptr tuchar)) tuchar)
                                            (Expr.Econst_int (Integers.Int.repr 0) tint))
                                          (Stmt.Ssequence
                                            (Stmt.Sassign
                                              (Expr.Ederef
                                                (Expr.Ebinop Binop.Oadd
                                                  (Expr.Evar _predicted (tarray tuchar 32))
                                                  (Expr.Econst_int (Integers.Int.repr 12) tint)
                                                  (tptr tuchar)) tuchar)
                                              (Expr.Econst_int (Integers.Int.repr 0) tint))
                                            (Stmt.Ssequence
                                              (Stmt.Sassign
                                                (Expr.Ederef
                                                  (Expr.Ebinop Binop.Oadd
                                                    (Expr.Evar _predicted (tarray tuchar 32))
                                                    (Expr.Econst_int (Integers.Int.repr 13) tint)
                                                    (tptr tuchar)) tuchar)
                                                (Expr.Econst_int (Integers.Int.repr 0) tint))
                                              (Stmt.Ssequence
                                                (Stmt.Sassign
                                                  (Expr.Ederef
                                                    (Expr.Ebinop Binop.Oadd
                                                      (Expr.Evar _predicted (tarray tuchar 32))
                                                      (Expr.Econst_int (Integers.Int.repr 14) tint)
                                                      (tptr tuchar)) tuchar)
                                                  (Expr.Econst_int (Integers.Int.repr 0) tint))
                                                (Stmt.Ssequence
                                                  (Stmt.Sassign
                                                    (Expr.Ederef
                                                      (Expr.Ebinop Binop.Oadd
                                                        (Expr.Evar _predicted (tarray tuchar 32))
                                                        (Expr.Econst_int (Integers.Int.repr 15) tint)
                                                        (tptr tuchar))
                                                      tuchar)
                                                    (Expr.Econst_int (Integers.Int.repr 0) tint))
                                                  (Stmt.Ssequence
                                                    (Stmt.Sassign
                                                      (Expr.Ederef
                                                        (Expr.Ebinop Binop.Oadd
                                                          (Expr.Evar _predicted (tarray tuchar 32))
                                                          (Expr.Econst_int (Integers.Int.repr 16) tint)
                                                          (tptr tuchar))
                                                        tuchar)
                                                      (Expr.Econst_int (Integers.Int.repr 0) tint))
                                                    (Stmt.Ssequence
                                                      (Stmt.Sassign
                                                        (Expr.Ederef
                                                          (Expr.Ebinop Binop.Oadd
                                                            (Expr.Evar _predicted (tarray tuchar 32))
                                                            (Expr.Econst_int (Integers.Int.repr 17) tint)
                                                            (tptr tuchar))
                                                          tuchar)
                                                        (Expr.Econst_int (Integers.Int.repr 0) tint))
                                                      (Stmt.Ssequence
                                                        (Stmt.Sassign
                                                          (Expr.Ederef
                                                            (Expr.Ebinop Binop.Oadd
                                                              (Expr.Evar _predicted (tarray tuchar 32))
                                                              (Expr.Econst_int (Integers.Int.repr 18) tint)
                                                              (tptr tuchar))
                                                            tuchar)
                                                          (Expr.Econst_int (Integers.Int.repr 0) tint))
                                                        (Stmt.Ssequence
                                                          (Stmt.Sassign
                                                            (Expr.Ederef
                                                              (Expr.Ebinop Binop.Oadd
                                                                (Expr.Evar _predicted (tarray tuchar 32))
                                                                (Expr.Econst_int (Integers.Int.repr 19) tint)
                                                                (tptr tuchar))
                                                              tuchar)
                                                            (Expr.Econst_int (Integers.Int.repr 0) tint))
                                                          (Stmt.Ssequence
                                                            (Stmt.Sassign
                                                              (Expr.Ederef
                                                                (Expr.Ebinop Binop.Oadd
                                                                  (Expr.Evar _predicted (tarray tuchar 32))
                                                                  (Expr.Econst_int (Integers.Int.repr 20) tint)
                                                                  (tptr tuchar))
                                                                tuchar)
                                                              (Expr.Econst_int (Integers.Int.repr 0) tint))
                                                            (Stmt.Ssequence
                                                              (Stmt.Sassign
                                                                (Expr.Ederef
                                                                  (Expr.Ebinop Binop.Oadd
                                                                    (Expr.Evar _predicted (tarray tuchar 32))
                                                                    (Expr.Econst_int (Integers.Int.repr 21) tint)
                                                                    (tptr tuchar))
                                                                  tuchar)
                                                                (Expr.Econst_int (Integers.Int.repr 0) tint))
                                                              (Stmt.Ssequence
                                                                (Stmt.Sassign
                                                                  (Expr.Ederef
                                                                    (Expr.Ebinop Binop.Oadd
                                                                    (Expr.Evar _predicted (tarray tuchar 32))
                                                                    (Expr.Econst_int (Integers.Int.repr 22) tint)
                                                                    (tptr tuchar))
                                                                    tuchar)
                                                                  (Expr.Econst_int (Integers.Int.repr 0) tint))
                                                                (Stmt.Ssequence
                                                                  (Stmt.Sassign
                                                                    (Expr.Ederef
                                                                    (Expr.Ebinop Binop.Oadd
                                                                    (Expr.Evar _predicted (tarray tuchar 32))
                                                                    (Expr.Econst_int (Integers.Int.repr 23) tint)
                                                                    (tptr tuchar))
                                                                    tuchar)
                                                                    (Expr.Econst_int (Integers.Int.repr 0) tint))
                                                                  (Stmt.Ssequence
                                                                    (Stmt.Sassign
                                                                    (Expr.Ederef
                                                                    (Expr.Ebinop Binop.Oadd
                                                                    (Expr.Evar _predicted (tarray tuchar 32))
                                                                    (Expr.Econst_int (Integers.Int.repr 24) tint)
                                                                    (tptr tuchar))
                                                                    tuchar)
                                                                    (Expr.Econst_int (Integers.Int.repr 0) tint))
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Sassign
                                                                    (Expr.Ederef
                                                                    (Expr.Ebinop Binop.Oadd
                                                                    (Expr.Evar _predicted (tarray tuchar 32))
                                                                    (Expr.Econst_int (Integers.Int.repr 25) tint)
                                                                    (tptr tuchar))
                                                                    tuchar)
                                                                    (Expr.Econst_int (Integers.Int.repr 0) tint))
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Sassign
                                                                    (Expr.Ederef
                                                                    (Expr.Ebinop Binop.Oadd
                                                                    (Expr.Evar _predicted (tarray tuchar 32))
                                                                    (Expr.Econst_int (Integers.Int.repr 26) tint)
                                                                    (tptr tuchar))
                                                                    tuchar)
                                                                    (Expr.Econst_int (Integers.Int.repr 0) tint))
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Sassign
                                                                    (Expr.Ederef
                                                                    (Expr.Ebinop Binop.Oadd
                                                                    (Expr.Evar _predicted (tarray tuchar 32))
                                                                    (Expr.Econst_int (Integers.Int.repr 27) tint)
                                                                    (tptr tuchar))
                                                                    tuchar)
                                                                    (Expr.Econst_int (Integers.Int.repr 0) tint))
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Sassign
                                                                    (Expr.Ederef
                                                                    (Expr.Ebinop Binop.Oadd
                                                                    (Expr.Evar _predicted (tarray tuchar 32))
                                                                    (Expr.Econst_int (Integers.Int.repr 28) tint)
                                                                    (tptr tuchar))
                                                                    tuchar)
                                                                    (Expr.Econst_int (Integers.Int.repr 0) tint))
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Sassign
                                                                    (Expr.Ederef
                                                                    (Expr.Ebinop Binop.Oadd
                                                                    (Expr.Evar _predicted (tarray tuchar 32))
                                                                    (Expr.Econst_int (Integers.Int.repr 29) tint)
                                                                    (tptr tuchar))
                                                                    tuchar)
                                                                    (Expr.Econst_int (Integers.Int.repr 0) tint))
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Sassign
                                                                    (Expr.Ederef
                                                                    (Expr.Ebinop Binop.Oadd
                                                                    (Expr.Evar _predicted (tarray tuchar 32))
                                                                    (Expr.Econst_int (Integers.Int.repr 30) tint)
                                                                    (tptr tuchar))
                                                                    tuchar)
                                                                    (Expr.Econst_int (Integers.Int.repr 0) tint))
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Sassign
                                                                    (Expr.Ederef
                                                                    (Expr.Ebinop Binop.Oadd
                                                                    (Expr.Evar _predicted (tarray tuchar 32))
                                                                    (Expr.Econst_int (Integers.Int.repr 31) tint)
                                                                    (tptr tuchar))
                                                                    tuchar)
                                                                    (Expr.Econst_int (Integers.Int.repr 0) tint))
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Scall (some _t'3)
                                                                    (Expr.Evar _chain_fold
                                                                    (Ty.Tfunction
                                                                    [(tptr tuchar),
                                                                    (tptr tuchar)]
                                                                    tint
                                                                    cc_default))
                                                                    [(Expr.Evar _predicted (tarray tuchar 32)),
                                                                    (Expr.Efield
                                                                    (Expr.Ederef
                                                                    (Expr.Etempvar _expect (tptr (Ty.Tstruct _attest_expect noattr)))
                                                                    (Ty.Tstruct _attest_expect noattr))
                                                                    _init_event
                                                                    (tarray tuchar 32))])
                                                                    (Stmt.Sset _folded
                                                                    (Expr.Ecast
                                                                    (Expr.Eunop Unop.Onotbool
                                                                    (Expr.Etempvar _t'3 tint)
                                                                    tint)
                                                                    tbool)))
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Sset _t'12
                                                                    (Expr.Efield
                                                                    (Expr.Ederef
                                                                    (Expr.Etempvar _v (tptr (Ty.Tstruct _verify noattr)))
                                                                    (Ty.Tstruct _verify noattr))
                                                                    _runtime
                                                                    tulong))
                                                                    (Stmt.Sifthenelse
                                                                    (Expr.Ebinop Binop.Oeq
                                                                    (Expr.Etempvar _t'12 tulong)
                                                                    (Expr.Econst_int (Integers.Int.repr 0) tint)
                                                                    tint)
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Sifthenelse (Expr.Etempvar _folded tbool)
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Scall (some _t'5)
                                                                    (Expr.Evar _memneq_explicit
                                                                    (Ty.Tfunction
                                                                    [(tptr tvoid),
                                                                    (tptr tvoid),
                                                                    tulong]
                                                                    tint
                                                                    cc_default))
                                                                    [(Expr.Efield
                                                                    (Expr.Ederef
                                                                    (Expr.Etempvar _v (tptr (Ty.Tstruct _verify noattr)))
                                                                    (Ty.Tstruct _verify noattr))
                                                                    _reg_value
                                                                    (tarray tuchar 32)),
                                                                    (Expr.Evar _predicted (tarray tuchar 32)),
                                                                    (Expr.Econst_int (Integers.Int.repr 32) tint)])
                                                                    (Stmt.Sset _t'4
                                                                    (Expr.Ecast
                                                                    (Expr.Eunop Unop.Onotbool
                                                                    (Expr.Etempvar _t'5 tint)
                                                                    tint)
                                                                    tbool)))
                                                                    (Stmt.Sset _t'4
                                                                    (Expr.Econst_int (Integers.Int.repr 0) tint)))
                                                                    (Stmt.Scall none
                                                                    (Expr.Evar _report_status
                                                                    (Ty.Tfunction
                                                                    [(tptr (Ty.Tstruct _reporter noattr)),
                                                                    tbool,
                                                                    (tptr tuchar)]
                                                                    tvoid
                                                                    cc_default))
                                                                    [(Expr.Etempvar _rep (tptr (Ty.Tstruct _reporter noattr))),
                                                                    (Expr.Etempvar _t'4 tint),
                                                                    (Expr.Evar ___stringlit_7 (tarray tuchar 63))]))
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Sset _t'15
                                                                    (Expr.Efield
                                                                    (Expr.Ederef
                                                                    (Expr.Etempvar _v (tptr (Ty.Tstruct _verify noattr)))
                                                                    (Ty.Tstruct _verify noattr))
                                                                    _runtime
                                                                    tulong))
                                                                    (Stmt.Sifthenelse
                                                                    (Expr.Ebinop Binop.Oeq
                                                                    (Expr.Etempvar _t'15 tulong)
                                                                    (Expr.Econst_int (Integers.Int.repr 1) tint)
                                                                    tint)
                                                                    (Stmt.Sset _t'6
                                                                    (Expr.Ecast
                                                                    (Expr.Evar ___stringlit_2 (tarray tuchar 1))
                                                                    (tptr tuchar)))
                                                                    (Stmt.Sset _t'6
                                                                    (Expr.Ecast
                                                                    (Expr.Evar ___stringlit_1 (tarray tuchar 2))
                                                                    (tptr tuchar)))))
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Sset _t'13
                                                                    (Expr.Efield
                                                                    (Expr.Ederef
                                                                    (Expr.Etempvar _expect (tptr (Ty.Tstruct _attest_expect noattr)))
                                                                    (Ty.Tstruct _attest_expect noattr))
                                                                    _allow_runtime_events
                                                                    tbool))
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Sset _t'14
                                                                    (Expr.Efield
                                                                    (Expr.Ederef
                                                                    (Expr.Etempvar _v (tptr (Ty.Tstruct _verify noattr)))
                                                                    (Ty.Tstruct _verify noattr))
                                                                    _runtime
                                                                    tulong))
                                                                    (Stmt.Scall none
                                                                    (Expr.Evar _report_count
                                                                    (Ty.Tfunction
                                                                    [(tptr (Ty.Tstruct _reporter noattr)),
                                                                    tbool,
                                                                    (tptr tuchar),
                                                                    tulong,
                                                                    (tptr tuchar)]
                                                                    tvoid
                                                                    cc_default))
                                                                    [(Expr.Etempvar _rep (tptr (Ty.Tstruct _reporter noattr))),
                                                                    (Expr.Etempvar _t'13 tbool),
                                                                    (Expr.Evar ___stringlit_6 (tarray tuchar 50)),
                                                                    (Expr.Etempvar _t'14 tulong),
                                                                    (Expr.Etempvar _t'6 (tptr tuchar))])))))))))))))))))))))))))))))))))))))))
                  (Stmt.Scall none
                    (Expr.Evar _note_one (Ty.Tfunction
                                           [(tptr (Ty.Tstruct _reporter noattr)),
                                            (tptr tuchar), (tptr tuchar)]
                                           tvoid cc_default))
                    [(Expr.Etempvar _rep (tptr (Ty.Tstruct _reporter noattr))),
                     (Expr.Evar ___stringlit_5 (tarray tuchar 50)),
                     (Expr.Efield
                       (Expr.Ederef
                         (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                         (Ty.Tstruct _parse noattr)) _reg_value_hex
                       (tarray tuchar 65))])))))
          (Stmt.Ssequence
            (Stmt.Sset _i
              (Expr.Ecast (Expr.Econst_int (Integers.Int.repr 1) tint)
                tulong))
            (Stmt.Sloop
              (Stmt.Ssequence
                (Stmt.Ssequence
                  (Stmt.Sset _t'9
                    (Expr.Efield
                      (Expr.Ederef
                        (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                        (Ty.Tstruct _parse noattr)) _n_recs tulong))
                  (Stmt.Sifthenelse (Expr.Ebinop Binop.Olt
                                      (Expr.Etempvar _i tulong)
                                      (Expr.Etempvar _t'9 tulong) tint)
                    Stmt.Sskip
                    Stmt.Sbreak))
                (Stmt.Ssequence
                  (Stmt.Sset _t'7
                    (Expr.Efield
                      (Expr.Ederef
                        (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                        (Ty.Tstruct _parse noattr)) _recs
                      (tptr (Ty.Tstruct _record noattr))))
                  (Stmt.Ssequence
                    (Stmt.Sset _t'8
                      (Expr.Efield
                        (Expr.Ederef
                          (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                          (Ty.Tstruct _parse noattr)) _recs
                        (tptr (Ty.Tstruct _record noattr))))
                    (Stmt.Scall none
                      (Expr.Evar _note_two (Ty.Tfunction
                                             [(tptr (Ty.Tstruct _reporter noattr)),
                                              (tptr tuchar), (tptr tuchar),
                                              (tptr tuchar)] tvoid
                                             cc_default))
                      [(Expr.Etempvar _rep (tptr (Ty.Tstruct _reporter noattr))),
                       (Expr.Evar ___stringlit_9 (tarray tuchar 24)),
                       (Expr.Efield
                         (Expr.Ederef
                           (Expr.Ebinop Binop.Oadd
                             (Expr.Etempvar _t'7 (tptr (Ty.Tstruct _record noattr)))
                             (Expr.Etempvar _i tulong)
                             (tptr (Ty.Tstruct _record noattr)))
                           (Ty.Tstruct _record noattr)) _type
                         (tarray tuchar 16)),
                       (Expr.Efield
                         (Expr.Ederef
                           (Expr.Ebinop Binop.Oadd
                             (Expr.Etempvar _t'8 (tptr (Ty.Tstruct _record noattr)))
                             (Expr.Etempvar _i tulong)
                             (tptr (Ty.Tstruct _record noattr)))
                           (Ty.Tstruct _record noattr)) _label
                         (tarray tuchar 320))]))))
              (Stmt.Sset _i
                (Expr.Ebinop Binop.Oadd (Expr.Etempvar _i tulong)
                  (Expr.Econst_int (Integers.Int.repr 1) tint) tulong)))))))))
}

def v_retain_replay : GlobVar Ty := {
  gvar_info := (tptr (Ty.Tfunction [(tptr (Ty.Tstruct _verify noattr))] tvoid
                       cc_default)),
  gvar_init := [(InitData.Init_addrof _verify_replay (Integers.Ptrofs.repr 0))],
  gvar_readonly := false,
  gvar_volatile := false
}

def v_retain_state : GlobVar Ty := {
  gvar_info := (tptr (Ty.Tfunction [(tptr (Ty.Tstruct _verify noattr))] tvoid
                       cc_default)),
  gvar_init := [(InitData.Init_addrof _verify_state (Integers.Ptrofs.repr 0))],
  gvar_readonly := false,
  gvar_volatile := false
}

def composites : List CompositeDef :=
[(CompositeDef.Composite _tpm_attestation SU.Struct
   [(Member.Member_plain _attest (tarray tuchar 1024)),
    (Member.Member_plain _attest_len tulong),
    (Member.Member_plain _signature (tarray tuchar 160)),
    (Member.Member_plain _signature_len tulong)]
   noattr),
 (CompositeDef.Composite _signed_fields SU.Struct
   [(Member.Member_plain _attest_hex (tarray tuchar 2049)),
    (Member.Member_plain _sig_hex (tarray tuchar 321)),
    (Member.Member_plain _wire (Ty.Tstruct _tpm_attestation noattr))]
   noattr),
 (CompositeDef.Composite _record SU.Struct
   [(Member.Member_plain _type (tarray tuchar 16)),
    (Member.Member_plain _label (tarray tuchar 320)),
    (Member.Member_plain _digest (tarray tuchar 32)),
    (Member.Member_plain _derived tbool)]
   noattr),
 (CompositeDef.Composite _init_record SU.Struct
   [(Member.Member_plain _writer_public (tarray tuchar 384)),
    (Member.Member_plain _present tbool),
    (Member.Member_plain _have_reset_count tbool),
    (Member.Member_plain _initrd tbool),
    (Member.Member_plain _reset_count tuint),
    (Member.Member_plain _pcr tuint), (Member.Member_plain _phase_pcr tuint),
    (Member.Member_plain _digest (tarray tuchar 32)),
    (Member.Member_plain _pcr_before (tarray tuchar 32)),
    (Member.Member_plain _phase_before (tarray tuchar 32)),
    (Member.Member_plain _name (tarray tuchar 34)),
    (Member.Member_plain _anchor_digest (tarray tuchar 32)),
    (Member.Member_plain _chain (tarray tuchar 32)),
    (Member.Member_plain _anchor (tarray tuchar 128))]
   noattr),
 (CompositeDef.Composite _parse SU.Struct
   [(Member.Member_plain _quote (Ty.Tstruct _signed_fields noattr)),
    (Member.Member_plain _reg (Ty.Tstruct _signed_fields noattr)),
    (Member.Member_plain _reg_after (Ty.Tstruct _signed_fields noattr)),
    (Member.Member_plain _nvpcr (Ty.Tstruct _signed_fields noattr)),
    (Member.Member_plain _nvpcr_after (Ty.Tstruct _signed_fields noattr)),
    (Member.Member_plain _writer_public_hex (tarray tuchar 769)),
    (Member.Member_plain _nvpcr_name_hex (tarray tuchar 69)),
    (Member.Member_plain _nonce_hex (tarray tuchar 129)),
    (Member.Member_plain _pcr_mask tlong),
    (Member.Member_plain _ak_public_hex (tarray tuchar 1025)),
    (Member.Member_plain _ak_name_hex (tarray tuchar 69)),
    (Member.Member_plain _ek_type (tarray tuchar 16)),
    (Member.Member_plain _ek_public_hex (tarray tuchar 1025)),
    (Member.Member_plain _ek_name_hex (tarray tuchar 101)),
    (Member.Member_plain _cred_hex (tarray tuchar 65)),
    (Member.Member_plain _reg_index (tarray tuchar 16)),
    (Member.Member_plain _reg_pcr tlong),
    (Member.Member_plain _reg_name_hex (tarray tuchar 69)),
    (Member.Member_plain _reg_value_hex (tarray tuchar 65)),
    (Member.Member_plain _pcr_index tlong),
    (Member.Member_plain _pcr_value_hex (tarray tuchar 65)),
    (Member.Member_plain _pcr_have tuint),
    (Member.Member_plain _pcrs (tarray (tarray tuchar 32) 24)),
    (Member.Member_plain _type (tarray tuchar 16)),
    (Member.Member_plain _digest_hex (tarray tuchar 65)),
    (Member.Member_plain _pcr_before_hex (tarray tuchar 65)),
    (Member.Member_plain _phase_before_hex (tarray tuchar 65)),
    (Member.Member_plain _bound_in (tarray tuchar 8)),
    (Member.Member_plain _nv_name_hex (tarray tuchar 69)),
    (Member.Member_plain _anchor (tarray tuchar 128)),
    (Member.Member_plain _anchor_digest_hex (tarray tuchar 65)),
    (Member.Member_plain _chain_hex (tarray tuchar 65)),
    (Member.Member_plain _rec_pcr tlong),
    (Member.Member_plain _rec_phase_pcr tlong),
    (Member.Member_plain _rec_reset tlong),
    (Member.Member_plain _upatch_name (tarray tuchar 257)),
    (Member.Member_plain _upatch_payload_hex (tarray tuchar 65)),
    (Member.Member_plain _tree_id (tarray tuchar 257)),
    (Member.Member_plain _tree_op (tarray tuchar 16)),
    (Member.Member_plain _tree_digest_hex (tarray tuchar 72)),
    (Member.Member_plain _tree_seq tlong),
    (Member.Member_plain _key_fingerprint (tarray tuchar 65)),
    (Member.Member_plain _key_sha_hex (tarray tuchar 65)),
    (Member.Member_plain _recs (tptr (Ty.Tstruct _record noattr))),
    (Member.Member_plain _n_recs tulong), (Member.Member_plain _inits tuint),
    (Member.Member_plain _inits_epoch tuint),
    (Member.Member_plain _init (Ty.Tstruct _init_record noattr))]
   noattr),
 (CompositeDef.Composite _reporter SU.Struct
   [(Member.Member_plain _buf (tptr tuchar)),
    (Member.Member_plain _cap tulong), (Member.Member_plain _len tulong),
    (Member.Member_plain _failed tint)]
   noattr),
 (CompositeDef.Composite _config_evidence SU.Struct
   [(Member.Member_plain _events
      (tptr (Ty.Tstruct _config_evidence_event noattr))),
    (Member.Member_plain _initial_pcr (tarray tuchar 32)),
    (Member.Member_plain _value (tarray tuchar 32)),
    (Member.Member_plain _n_events tulong),
    (Member.Member_plain _capacity tulong),
    (Member.Member_plain _reset_count tuint),
    (Member.Member_plain _restart_count tuint),
    (Member.Member_plain _pcr tuint), (Member.Member_plain _present tbool)]
   noattr),
 (CompositeDef.Composite _tpm_ecc_public SU.Struct
   [(Member.Member_plain _attrs tuint),
    (Member.Member_plain _scheme tushort),
    (Member.Member_plain _hash tushort),
    (Member.Member_plain _curve tushort),
    (Member.Member_plain _x (tarray tuchar 48)),
    (Member.Member_plain _y (tarray tuchar 48))]
   noattr),
 (CompositeDef.Composite _tpm_attest SU.Struct
   [(Member.Member_plain _type tushort),
    (Member.Member_plain _signer (tarray tuchar 34)),
    (Member.Member_plain _signer_len tulong),
    (Member.Member_plain _extra (tptr tuchar)),
    (Member.Member_plain _extra_len tulong),
    (Member.Member_plain _clock tulong),
    (Member.Member_plain _reset_count tuint),
    (Member.Member_plain _restart_count tuint),
    (Member.Member_plain _safe tbool),
    (Member.Member_plain _firmware_version tulong),
    (Member.Member_plain _pcr_mask tuint),
    (Member.Member_plain _pcr_digest (tarray tuchar 48)),
    (Member.Member_plain _index_name (tarray tuchar 34)),
    (Member.Member_plain _index_name_len tulong),
    (Member.Member_plain _offset tushort),
    (Member.Member_plain _nv_data (tptr tuchar)),
    (Member.Member_plain _nv_len tulong)]
   noattr),
 (CompositeDef.Composite _verify SU.Struct
   [(Member.Member_plain _rep (Ty.Tstruct _reporter noattr)),
    (Member.Member_plain _expect (tptr (Ty.Tstruct _attest_expect noattr))),
    (Member.Member_plain _p (tptr (Ty.Tstruct _parse noattr))),
    (Member.Member_plain _config (Ty.Tstruct _config_evidence noattr)),
    (Member.Member_plain _have_ek tbool),
    (Member.Member_plain _have_cred tbool),
    (Member.Member_plain _have_nvpcr tbool),
    (Member.Member_plain _have_nvpcr_value tbool),
    (Member.Member_plain _nvpcr_value (tarray tuchar 32)),
    (Member.Member_plain _nonce (tarray tuchar 64)),
    (Member.Member_plain _nonce_len tulong),
    (Member.Member_plain _ak_pub (Ty.Tstruct _tpm_ecc_public noattr)),
    (Member.Member_plain _ak_name (tarray tuchar 34)),
    (Member.Member_plain _quote_nonce (tarray tuchar 32)),
    (Member.Member_plain _after_nonce (tarray tuchar 32)),
    (Member.Member_plain _quote (Ty.Tstruct _tpm_attest noattr)),
    (Member.Member_plain _certify (Ty.Tstruct _tpm_attest noattr)),
    (Member.Member_plain _qrc tint), (Member.Member_plain _crc tint),
    (Member.Member_plain _reg_name (tarray tuchar 34)),
    (Member.Member_plain _reg_value (tarray tuchar 32)),
    (Member.Member_plain _reg_index tulong),
    (Member.Member_plain _runtime tulong)]
   noattr),
 (CompositeDef.Composite _attest_expect SU.Struct
   [(Member.Member_plain _nonce (tptr tuchar)),
    (Member.Member_plain _nonce_len tulong),
    (Member.Member_plain _have_ak_name tbool),
    (Member.Member_plain _ak_name (tarray tuchar 34)),
    (Member.Member_plain _have_chain tbool),
    (Member.Member_plain _chain (tarray tuchar 32)),
    (Member.Member_plain _have_init tbool),
    (Member.Member_plain _init_event (tarray tuchar 32)),
    (Member.Member_plain _allow_runtime_events tbool),
    (Member.Member_plain _strict_anchor tbool),
    (Member.Member_plain _pcr_expect_mask tuint),
    (Member.Member_plain _pcrs (tarray (tarray tuchar 32) 24)),
    (Member.Member_plain _have_credential tbool),
    (Member.Member_plain _credential (tarray tuchar 32)),
    (Member.Member_plain _have_ek_name tbool),
    (Member.Member_plain _ek_name (tarray tuchar 50)),
    (Member.Member_plain _ek_name_len tulong),
    (Member.Member_plain _require_p384_ek tbool),
    (Member.Member_plain _require_initrd tbool),
    (Member.Member_plain _bind_expect_mask tuint),
    (Member.Member_plain _bind_values (tarray (tarray tuchar 32) 24)),
    (Member.Member_plain _have_config_root tbool),
    (Member.Member_plain _config_root (tarray tuchar 32)),
    (Member.Member_plain _have_config_pcr tbool),
    (Member.Member_plain _config_pcr tuint),
    (Member.Member_plain _have_config_nvpcr_name tbool),
    (Member.Member_plain _config_nvpcr_name (tarray tuchar 34))]
   noattr)]

def global_definitions : List (Ident × GlobDef FunDef Ty) :=
[(___compcert_va_int32,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_runtime "__compcert_va_int32"
                                   (mksignature [XType.Xptr] XType.Xint
                                     cc_default)) [(tptr tvoid)] tuint
     cc_default)),
 (___compcert_va_int64,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_runtime "__compcert_va_int64"
                                   (mksignature [XType.Xptr] XType.Xlong
                                     cc_default)) [(tptr tvoid)] tulong
     cc_default)),
 (___compcert_va_float64,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_runtime "__compcert_va_float64"
                                   (mksignature [XType.Xptr] XType.Xfloat
                                     cc_default)) [(tptr tvoid)] tdouble
     cc_default)),
 (___compcert_va_composite,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_runtime "__compcert_va_composite"
                                   (mksignature [XType.Xptr, XType.Xlong]
                                     XType.Xptr cc_default))
     [(tptr tvoid), tulong] (tptr tvoid) cc_default)),
 (___compcert_i64_dtos,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_runtime "__compcert_i64_dtos"
                                   (mksignature [XType.Xfloat] XType.Xlong
                                     cc_default)) [tdouble] tlong
     cc_default)),
 (___compcert_i64_dtou,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_runtime "__compcert_i64_dtou"
                                   (mksignature [XType.Xfloat] XType.Xlong
                                     cc_default)) [tdouble] tulong
     cc_default)),
 (___compcert_i64_stod,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_runtime "__compcert_i64_stod"
                                   (mksignature [XType.Xlong] XType.Xfloat
                                     cc_default)) [tlong] tdouble
     cc_default)),
 (___compcert_i64_utod,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_runtime "__compcert_i64_utod"
                                   (mksignature [XType.Xlong] XType.Xfloat
                                     cc_default)) [tulong] tdouble
     cc_default)),
 (___compcert_i64_stof,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_runtime "__compcert_i64_stof"
                                   (mksignature [XType.Xlong] XType.Xsingle
                                     cc_default)) [tlong] tfloat cc_default)),
 (___compcert_i64_utof,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_runtime "__compcert_i64_utof"
                                   (mksignature [XType.Xlong] XType.Xsingle
                                     cc_default)) [tulong] tfloat
     cc_default)),
 (___compcert_i64_sdiv,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_runtime "__compcert_i64_sdiv"
                                   (mksignature [XType.Xlong, XType.Xlong]
                                     XType.Xlong cc_default)) [tlong, tlong]
     tlong cc_default)),
 (___compcert_i64_udiv,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_runtime "__compcert_i64_udiv"
                                   (mksignature [XType.Xlong, XType.Xlong]
                                     XType.Xlong cc_default))
     [tulong, tulong] tulong cc_default)),
 (___compcert_i64_smod,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_runtime "__compcert_i64_smod"
                                   (mksignature [XType.Xlong, XType.Xlong]
                                     XType.Xlong cc_default)) [tlong, tlong]
     tlong cc_default)),
 (___compcert_i64_umod,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_runtime "__compcert_i64_umod"
                                   (mksignature [XType.Xlong, XType.Xlong]
                                     XType.Xlong cc_default))
     [tulong, tulong] tulong cc_default)),
 (___compcert_i64_shl,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_runtime "__compcert_i64_shl"
                                   (mksignature [XType.Xlong, XType.Xint]
                                     XType.Xlong cc_default)) [tlong, tint]
     tlong cc_default)),
 (___compcert_i64_shr,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_runtime "__compcert_i64_shr"
                                   (mksignature [XType.Xlong, XType.Xint]
                                     XType.Xlong cc_default)) [tulong, tint]
     tulong cc_default)),
 (___compcert_i64_sar,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_runtime "__compcert_i64_sar"
                                   (mksignature [XType.Xlong, XType.Xint]
                                     XType.Xlong cc_default)) [tlong, tint]
     tlong cc_default)),
 (___compcert_i64_smulh,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_runtime "__compcert_i64_smulh"
                                   (mksignature [XType.Xlong, XType.Xlong]
                                     XType.Xlong cc_default)) [tlong, tlong]
     tlong cc_default)),
 (___compcert_i64_umulh,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_runtime "__compcert_i64_umulh"
                                   (mksignature [XType.Xlong, XType.Xlong]
                                     XType.Xlong cc_default))
     [tulong, tulong] tulong cc_default)),
 (___stringlit_6, GlobDef.Gvar v___stringlit_6),
 (___stringlit_3, GlobDef.Gvar v___stringlit_3),
 (___stringlit_9, GlobDef.Gvar v___stringlit_9),
 (___stringlit_7, GlobDef.Gvar v___stringlit_7),
 (___stringlit_5, GlobDef.Gvar v___stringlit_5),
 (___stringlit_1, GlobDef.Gvar v___stringlit_1),
 (___stringlit_8, GlobDef.Gvar v___stringlit_8),
 (___stringlit_4, GlobDef.Gvar v___stringlit_4),
 (___stringlit_2, GlobDef.Gvar v___stringlit_2),
 (___builtin_ais_annot,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_builtin "__builtin_ais_annot"
                                   (mksignature [XType.Xptr] XType.Xvoid
                                     { cc_vararg := (some 1), cc_unproto := false, cc_structret := false }))
     [(tptr tuchar)] tvoid
     { cc_vararg := (some 1), cc_unproto := false, cc_structret := false })),
 (___builtin_bswap64,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_builtin "__builtin_bswap64"
                                   (mksignature [XType.Xlong] XType.Xlong
                                     cc_default)) [tulong] tulong
     cc_default)),
 (___builtin_bswap,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_builtin "__builtin_bswap"
                                   (mksignature [XType.Xint] XType.Xint
                                     cc_default)) [tuint] tuint cc_default)),
 (___builtin_bswap32,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_builtin "__builtin_bswap32"
                                   (mksignature [XType.Xint] XType.Xint
                                     cc_default)) [tuint] tuint cc_default)),
 (___builtin_bswap16,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_builtin "__builtin_bswap16"
                                   (mksignature [XType.Xint16unsigned]
                                     XType.Xint16unsigned cc_default))
     [tushort] tushort cc_default)),
 (___builtin_clz,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_builtin "__builtin_clz"
                                   (mksignature [XType.Xint] XType.Xint
                                     cc_default)) [tuint] tint cc_default)),
 (___builtin_clzl,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_builtin "__builtin_clzl"
                                   (mksignature [XType.Xlong] XType.Xint
                                     cc_default)) [tulong] tint cc_default)),
 (___builtin_clzll,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_builtin "__builtin_clzll"
                                   (mksignature [XType.Xlong] XType.Xint
                                     cc_default)) [tulong] tint cc_default)),
 (___builtin_ctz,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_builtin "__builtin_ctz"
                                   (mksignature [XType.Xint] XType.Xint
                                     cc_default)) [tuint] tint cc_default)),
 (___builtin_ctzl,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_builtin "__builtin_ctzl"
                                   (mksignature [XType.Xlong] XType.Xint
                                     cc_default)) [tulong] tint cc_default)),
 (___builtin_ctzll,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_builtin "__builtin_ctzll"
                                   (mksignature [XType.Xlong] XType.Xint
                                     cc_default)) [tulong] tint cc_default)),
 (___builtin_fabs,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_builtin "__builtin_fabs"
                                   (mksignature [XType.Xfloat] XType.Xfloat
                                     cc_default)) [tdouble] tdouble
     cc_default)),
 (___builtin_fabsf,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_builtin "__builtin_fabsf"
                                   (mksignature [XType.Xsingle] XType.Xsingle
                                     cc_default)) [tfloat] tfloat
     cc_default)),
 (___builtin_fsqrt,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_builtin "__builtin_fsqrt"
                                   (mksignature [XType.Xfloat] XType.Xfloat
                                     cc_default)) [tdouble] tdouble
     cc_default)),
 (___builtin_sqrt,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_builtin "__builtin_sqrt"
                                   (mksignature [XType.Xfloat] XType.Xfloat
                                     cc_default)) [tdouble] tdouble
     cc_default)),
 (___builtin_memcpy_aligned,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_builtin "__builtin_memcpy_aligned"
                                   (mksignature
                                     [XType.Xptr, XType.Xptr, XType.Xlong,
                                      XType.Xlong] XType.Xvoid cc_default))
     [(tptr tvoid), (tptr tvoid), tulong, tulong] tvoid cc_default)),
 (___builtin_sel,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_builtin "__builtin_sel"
                                   (mksignature [XType.Xbool] XType.Xvoid
                                     { cc_vararg := (some 1), cc_unproto := false, cc_structret := false }))
     [tbool] tvoid
     { cc_vararg := (some 1), cc_unproto := false, cc_structret := false })),
 (___builtin_annot,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_builtin "__builtin_annot"
                                   (mksignature [XType.Xptr] XType.Xvoid
                                     { cc_vararg := (some 1), cc_unproto := false, cc_structret := false }))
     [(tptr tuchar)] tvoid
     { cc_vararg := (some 1), cc_unproto := false, cc_structret := false })),
 (___builtin_annot_intval,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_builtin "__builtin_annot_intval"
                                   (mksignature [XType.Xptr, XType.Xint]
                                     XType.Xint cc_default))
     [(tptr tuchar), tint] tint cc_default)),
 (___builtin_membar,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_builtin "__builtin_membar"
                                   (mksignature [] XType.Xvoid cc_default))
     [] tvoid cc_default)),
 (___builtin_va_start,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_builtin "__builtin_va_start"
                                   (mksignature [XType.Xptr] XType.Xvoid
                                     cc_default)) [(tptr tvoid)] tvoid
     cc_default)),
 (___builtin_va_arg,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_builtin "__builtin_va_arg"
                                   (mksignature [XType.Xptr, XType.Xint]
                                     XType.Xvoid cc_default))
     [(tptr tvoid), tuint] tvoid cc_default)),
 (___builtin_va_copy,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_builtin "__builtin_va_copy"
                                   (mksignature [XType.Xptr, XType.Xptr]
                                     XType.Xvoid cc_default))
     [(tptr tvoid), (tptr tvoid)] tvoid cc_default)),
 (___builtin_va_end,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_builtin "__builtin_va_end"
                                   (mksignature [XType.Xptr] XType.Xvoid
                                     cc_default)) [(tptr tvoid)] tvoid
     cc_default)),
 (___builtin_unreachable,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_builtin "__builtin_unreachable"
                                   (mksignature [] XType.Xvoid cc_default))
     [] tvoid cc_default)),
 (___builtin_expect,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_builtin "__builtin_expect"
                                   (mksignature [XType.Xlong, XType.Xlong]
                                     XType.Xlong cc_default)) [tlong, tlong]
     tlong cc_default)),
 (___builtin_fmax,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_builtin "__builtin_fmax"
                                   (mksignature [XType.Xfloat, XType.Xfloat]
                                     XType.Xfloat cc_default))
     [tdouble, tdouble] tdouble cc_default)),
 (___builtin_fmin,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_builtin "__builtin_fmin"
                                   (mksignature [XType.Xfloat, XType.Xfloat]
                                     XType.Xfloat cc_default))
     [tdouble, tdouble] tdouble cc_default)),
 (___builtin_fmadd,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_builtin "__builtin_fmadd"
                                   (mksignature
                                     [XType.Xfloat, XType.Xfloat,
                                      XType.Xfloat] XType.Xfloat cc_default))
     [tdouble, tdouble, tdouble] tdouble cc_default)),
 (___builtin_fmsub,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_builtin "__builtin_fmsub"
                                   (mksignature
                                     [XType.Xfloat, XType.Xfloat,
                                      XType.Xfloat] XType.Xfloat cc_default))
     [tdouble, tdouble, tdouble] tdouble cc_default)),
 (___builtin_fnmadd,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_builtin "__builtin_fnmadd"
                                   (mksignature
                                     [XType.Xfloat, XType.Xfloat,
                                      XType.Xfloat] XType.Xfloat cc_default))
     [tdouble, tdouble, tdouble] tdouble cc_default)),
 (___builtin_fnmsub,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_builtin "__builtin_fnmsub"
                                   (mksignature
                                     [XType.Xfloat, XType.Xfloat,
                                      XType.Xfloat] XType.Xfloat cc_default))
     [tdouble, tdouble, tdouble] tdouble cc_default)),
 (___builtin_read16_reversed,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_builtin "__builtin_read16_reversed"
                                   (mksignature [XType.Xptr]
                                     XType.Xint16unsigned cc_default))
     [(tptr tushort)] tushort cc_default)),
 (___builtin_read32_reversed,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_builtin "__builtin_read32_reversed"
                                   (mksignature [XType.Xptr] XType.Xint
                                     cc_default)) [(tptr tuint)] tuint
     cc_default)),
 (___builtin_write16_reversed,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_builtin "__builtin_write16_reversed"
                                   (mksignature
                                     [XType.Xptr, XType.Xint16unsigned]
                                     XType.Xvoid cc_default))
     [(tptr tushort), tushort] tvoid cc_default)),
 (___builtin_write32_reversed,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_builtin "__builtin_write32_reversed"
                                   (mksignature [XType.Xptr, XType.Xint]
                                     XType.Xvoid cc_default))
     [(tptr tuint), tuint] tvoid cc_default)),
 (___builtin_debug,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_external "__builtin_debug"
                                   (mksignature [XType.Xint] XType.Xvoid
                                     { cc_vararg := (some 1), cc_unproto := false, cc_structret := false }))
     [tint] tvoid
     { cc_vararg := (some 1), cc_unproto := false, cc_structret := false })),
 (_memcpy,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_external "memcpy"
                                   (mksignature
                                     [XType.Xptr, XType.Xptr, XType.Xlong]
                                     XType.Xptr cc_default))
     [(tptr tvoid), (tptr tvoid), tulong] (tptr tvoid) cc_default)),
 (_sha256_buffer,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_external "sha256_buffer"
                                   (mksignature
                                     [XType.Xptr, XType.Xlong, XType.Xptr]
                                     XType.Xint cc_default))
     [(tptr tvoid), tulong, (tptr tuchar)] tint cc_default)),
 (_memneq_explicit,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_external "memneq_explicit"
                                   (mksignature
                                     [XType.Xptr, XType.Xptr, XType.Xlong]
                                     XType.Xint cc_default))
     [(tptr tvoid), (tptr tvoid), tulong] tint cc_default)),
 (_report_status,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_external "report_status"
                                   (mksignature
                                     [XType.Xptr, XType.Xbool, XType.Xptr]
                                     XType.Xvoid cc_default))
     [(tptr (Ty.Tstruct _reporter noattr)), tbool, (tptr tuchar)] tvoid
     cc_default)),
 (_report_count,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_external "report_count"
                                   (mksignature
                                     [XType.Xptr, XType.Xbool, XType.Xptr,
                                      XType.Xlong, XType.Xptr] XType.Xvoid
                                     cc_default))
     [(tptr (Ty.Tstruct _reporter noattr)), tbool, (tptr tuchar), tulong,
      (tptr tuchar)] tvoid cc_default)),
 (_note_one,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_external "note_one"
                                   (mksignature
                                     [XType.Xptr, XType.Xptr, XType.Xptr]
                                     XType.Xvoid cc_default))
     [(tptr (Ty.Tstruct _reporter noattr)), (tptr tuchar), (tptr tuchar)]
     tvoid cc_default)),
 (_note_two,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_external "note_two"
                                   (mksignature
                                     [XType.Xptr, XType.Xptr, XType.Xptr,
                                      XType.Xptr] XType.Xvoid cc_default))
     [(tptr (Ty.Tstruct _reporter noattr)), (tptr tuchar), (tptr tuchar),
      (tptr tuchar)] tvoid cc_default)),
 (_chain_fold, GlobDef.Gfun (FunDef.Internal f_chain_fold)),
 (_verify_replay, GlobDef.Gfun (FunDef.Internal f_verify_replay)),
 (_verify_state, GlobDef.Gfun (FunDef.Internal f_verify_state)),
 (_retain_replay, GlobDef.Gvar v_retain_replay),
 (_retain_state, GlobDef.Gvar v_retain_state)]

def public_idents : List Ident :=
[_retain_state, _retain_replay, _chain_fold, _note_two, _note_one,
 _report_count, _report_status, _memneq_explicit, _sha256_buffer, _memcpy,
 ___builtin_debug, ___builtin_write32_reversed, ___builtin_write16_reversed,
 ___builtin_read32_reversed, ___builtin_read16_reversed, ___builtin_fnmsub,
 ___builtin_fnmadd, ___builtin_fmsub, ___builtin_fmadd, ___builtin_fmin,
 ___builtin_fmax, ___builtin_expect, ___builtin_unreachable,
 ___builtin_va_end, ___builtin_va_copy, ___builtin_va_arg,
 ___builtin_va_start, ___builtin_membar, ___builtin_annot_intval,
 ___builtin_annot, ___builtin_sel, ___builtin_memcpy_aligned,
 ___builtin_sqrt, ___builtin_fsqrt, ___builtin_fabsf, ___builtin_fabs,
 ___builtin_ctzll, ___builtin_ctzl, ___builtin_ctz, ___builtin_clzll,
 ___builtin_clzl, ___builtin_clz, ___builtin_bswap16, ___builtin_bswap32,
 ___builtin_bswap, ___builtin_bswap64, ___builtin_ais_annot,
 ___compcert_i64_umulh, ___compcert_i64_smulh, ___compcert_i64_sar,
 ___compcert_i64_shr, ___compcert_i64_shl, ___compcert_i64_umod,
 ___compcert_i64_smod, ___compcert_i64_udiv, ___compcert_i64_sdiv,
 ___compcert_i64_utof, ___compcert_i64_stof, ___compcert_i64_utod,
 ___compcert_i64_stod, ___compcert_i64_dtou, ___compcert_i64_dtos,
 ___compcert_va_composite, ___compcert_va_float64, ___compcert_va_int64,
 ___compcert_va_int32]

def prog : Program :=
  mkprogram composites global_definitions public_idents _main

end Attest_replay

