-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import Clightdefs
open CC

namespace Attest_record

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
  def source_file : String := "/proofs/attest_record.c"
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
def _ak_name_hex : Ident := identOfString "ak_name_hex"
def _ak_public_hex : Ident := identOfString "ak_public_hex"
def _anchor : Ident := identOfString "anchor"
def _anchor_digest : Ident := identOfString "anchor_digest"
def _anchor_digest_hex : Ident := identOfString "anchor_digest_hex"
def _attest : Ident := identOfString "attest"
def _attest_hex : Ident := identOfString "attest_hex"
def _attest_len : Ident := identOfString "attest_len"
def _bound_in : Ident := identOfString "bound_in"
def _chain : Ident := identOfString "chain"
def _chain_hex : Ident := identOfString "chain_hex"
def _chain_key_event : Ident := identOfString "chain_key_event"
def _chain_tree_event : Ident := identOfString "chain_tree_event"
def _chain_upatch_event : Ident := identOfString "chain_upatch_event"
def _chain_upatch_tag : Ident := identOfString "chain_upatch_tag"
def _cred_hex : Ident := identOfString "cred_hex"
def _ctx : Ident := identOfString "ctx"
def _derived : Ident := identOfString "derived"
def _digest : Ident := identOfString "digest"
def _digest_hex : Ident := identOfString "digest_hex"
def _ek_name_hex : Ident := identOfString "ek_name_hex"
def _ek_public_hex : Ident := identOfString "ek_public_hex"
def _ek_type : Ident := identOfString "ek_type"
def _event : Ident := identOfString "event"
def _event__1 : Ident := identOfString "event__1"
def _event__2 : Ident := identOfString "event__2"
def _eventlog_upatch_record_parse : Ident := identOfString "eventlog_upatch_record_parse"
def _format_record_certificate : Ident := identOfString "format_record_certificate"
def _format_record_operation : Ident := identOfString "format_record_operation"
def _format_record_seq : Ident := identOfString "format_record_seq"
def _have_reset_count : Ident := identOfString "have_reset_count"
def _hex_decode : Ident := identOfString "hex_decode"
def _in : Ident := identOfString "in"
def _init : Ident := identOfString "init"
def _init_record : Ident := identOfString "init_record"
def _initrd : Ident := identOfString "initrd"
def _inits : Ident := identOfString "inits"
def _inits_epoch : Ident := identOfString "inits_epoch"
def _key_fingerprint : Ident := identOfString "key_fingerprint"
def _key_sha_hex : Ident := identOfString "key_sha_hex"
def _label : Ident := identOfString "label"
def _load : Ident := identOfString "load"
def _main : Ident := identOfString "main"
def _memcpy : Ident := identOfString "memcpy"
def _memneq_explicit : Ident := identOfString "memneq_explicit"
def _memset : Ident := identOfString "memset"
def _n_recs : Ident := identOfString "n_recs"
def _name : Ident := identOfString "name"
def _nonce_hex : Ident := identOfString "nonce_hex"
def _nv_name_hex : Ident := identOfString "nv_name_hex"
def _nvpcr : Ident := identOfString "nvpcr"
def _nvpcr_after : Ident := identOfString "nvpcr_after"
def _nvpcr_name_hex : Ident := identOfString "nvpcr_name_hex"
def _on_record : Ident := identOfString "on_record"
def _operation : Ident := identOfString "operation"
def _p : Ident := identOfString "p"
def _parse : Ident := identOfString "parse"
def _payload : Ident := identOfString "payload"
def _payload_type : Ident := identOfString "payload_type"
def _pcr : Ident := identOfString "pcr"
def _pcr_before : Ident := identOfString "pcr_before"
def _pcr_before_hex : Ident := identOfString "pcr_before_hex"
def _pcr_have : Ident := identOfString "pcr_have"
def _pcr_index : Ident := identOfString "pcr_index"
def _pcr_mask : Ident := identOfString "pcr_mask"
def _pcr_value_hex : Ident := identOfString "pcr_value_hex"
def _pcrs : Ident := identOfString "pcrs"
def _phase_before : Ident := identOfString "phase_before"
def _phase_before_hex : Ident := identOfString "phase_before_hex"
def _phase_pcr : Ident := identOfString "phase_pcr"
def _present : Ident := identOfString "present"
def _prev_have : Ident := identOfString "prev_have"
def _prev_reset : Ident := identOfString "prev_reset"
def _quote : Ident := identOfString "quote"
def _r : Ident := identOfString "r"
def _rec_pcr : Ident := identOfString "rec_pcr"
def _rec_phase_pcr : Ident := identOfString "rec_phase_pcr"
def _rec_reset : Ident := identOfString "rec_reset"
def _record : Ident := identOfString "record"
def _record_word : Ident := identOfString "record_word"
def _recs : Ident := identOfString "recs"
def _reg : Ident := identOfString "reg"
def _reg_after : Ident := identOfString "reg_after"
def _reg_index : Ident := identOfString "reg_index"
def _reg_name_hex : Ident := identOfString "reg_name_hex"
def _reg_pcr : Ident := identOfString "reg_pcr"
def _reg_value_hex : Ident := identOfString "reg_value_hex"
def _reset_count : Ident := identOfString "reset_count"
def _retain_record : Ident := identOfString "retain_record"
def _s : Ident := identOfString "s"
def _sha : Ident := identOfString "sha"
def _sha256_digest_decode : Ident := identOfString "sha256_digest_decode"
def _sig_hex : Ident := identOfString "sig_hex"
def _signature : Ident := identOfString "signature"
def _signature_len : Ident := identOfString "signature_len"
def _signed_fields : Ident := identOfString "signed_fields"
def _strcmp : Ident := identOfString "strcmp"
def _strlen : Ident := identOfString "strlen"
def _strscpy : Ident := identOfString "strscpy"
def _tpm_attestation : Ident := identOfString "tpm_attestation"
def _tree_digest_hex : Ident := identOfString "tree_digest_hex"
def _tree_id : Ident := identOfString "tree_id"
def _tree_op : Ident := identOfString "tree_op"
def _tree_seq : Ident := identOfString "tree_seq"
def _type : Ident := identOfString "type"
def _upatch_name : Ident := identOfString "upatch_name"
def _upatch_name_valid : Ident := identOfString "upatch_name_valid"
def _upatch_payload_hex : Ident := identOfString "upatch_payload_hex"
def _wire : Ident := identOfString "wire"
def _writer_public : Ident := identOfString "writer_public"
def _writer_public_hex : Ident := identOfString "writer_public_hex"
def _t'1 : Ident := (Positive.ofNat 128)
def _t'10 : Ident := (Positive.ofNat 137)
def _t'11 : Ident := (Positive.ofNat 138)
def _t'12 : Ident := (Positive.ofNat 139)
def _t'13 : Ident := (Positive.ofNat 140)
def _t'14 : Ident := (Positive.ofNat 141)
def _t'15 : Ident := (Positive.ofNat 142)
def _t'16 : Ident := (Positive.ofNat 143)
def _t'17 : Ident := (Positive.ofNat 144)
def _t'18 : Ident := (Positive.ofNat 145)
def _t'19 : Ident := (Positive.ofNat 146)
def _t'2 : Ident := (Positive.ofNat 129)
def _t'20 : Ident := (Positive.ofNat 147)
def _t'21 : Ident := (Positive.ofNat 148)
def _t'22 : Ident := (Positive.ofNat 149)
def _t'23 : Ident := (Positive.ofNat 150)
def _t'24 : Ident := (Positive.ofNat 151)
def _t'25 : Ident := (Positive.ofNat 152)
def _t'26 : Ident := (Positive.ofNat 153)
def _t'27 : Ident := (Positive.ofNat 154)
def _t'28 : Ident := (Positive.ofNat 155)
def _t'29 : Ident := (Positive.ofNat 156)
def _t'3 : Ident := (Positive.ofNat 130)
def _t'30 : Ident := (Positive.ofNat 157)
def _t'31 : Ident := (Positive.ofNat 158)
def _t'32 : Ident := (Positive.ofNat 159)
def _t'33 : Ident := (Positive.ofNat 160)
def _t'34 : Ident := (Positive.ofNat 161)
def _t'35 : Ident := (Positive.ofNat 162)
def _t'36 : Ident := (Positive.ofNat 163)
def _t'37 : Ident := (Positive.ofNat 164)
def _t'38 : Ident := (Positive.ofNat 165)
def _t'39 : Ident := (Positive.ofNat 166)
def _t'4 : Ident := (Positive.ofNat 131)
def _t'40 : Ident := (Positive.ofNat 167)
def _t'41 : Ident := (Positive.ofNat 168)
def _t'42 : Ident := (Positive.ofNat 169)
def _t'43 : Ident := (Positive.ofNat 170)
def _t'44 : Ident := (Positive.ofNat 171)
def _t'45 : Ident := (Positive.ofNat 172)
def _t'46 : Ident := (Positive.ofNat 173)
def _t'47 : Ident := (Positive.ofNat 174)
def _t'48 : Ident := (Positive.ofNat 175)
def _t'49 : Ident := (Positive.ofNat 176)
def _t'5 : Ident := (Positive.ofNat 132)
def _t'50 : Ident := (Positive.ofNat 177)
def _t'51 : Ident := (Positive.ofNat 178)
def _t'52 : Ident := (Positive.ofNat 179)
def _t'53 : Ident := (Positive.ofNat 180)
def _t'54 : Ident := (Positive.ofNat 181)
def _t'55 : Ident := (Positive.ofNat 182)
def _t'56 : Ident := (Positive.ofNat 183)
def _t'57 : Ident := (Positive.ofNat 184)
def _t'58 : Ident := (Positive.ofNat 185)
def _t'59 : Ident := (Positive.ofNat 186)
def _t'6 : Ident := (Positive.ofNat 133)
def _t'60 : Ident := (Positive.ofNat 187)
def _t'61 : Ident := (Positive.ofNat 188)
def _t'62 : Ident := (Positive.ofNat 189)
def _t'63 : Ident := (Positive.ofNat 190)
def _t'64 : Ident := (Positive.ofNat 191)
def _t'65 : Ident := (Positive.ofNat 192)
def _t'66 : Ident := (Positive.ofNat 193)
def _t'67 : Ident := (Positive.ofNat 194)
def _t'68 : Ident := (Positive.ofNat 195)
def _t'69 : Ident := (Positive.ofNat 196)
def _t'7 : Ident := (Positive.ofNat 134)
def _t'70 : Ident := (Positive.ofNat 197)
def _t'71 : Ident := (Positive.ofNat 198)
def _t'72 : Ident := (Positive.ofNat 199)
def _t'73 : Ident := (Positive.ofNat 200)
def _t'74 : Ident := (Positive.ofNat 201)
def _t'75 : Ident := (Positive.ofNat 202)
def _t'76 : Ident := (Positive.ofNat 203)
def _t'77 : Ident := (Positive.ofNat 204)
def _t'8 : Ident := (Positive.ofNat 135)
def _t'9 : Ident := (Positive.ofNat 136)

def v___stringlit_6 : GlobVar Ty := {
  gvar_info := (tarray tuchar 9),
  gvar_init := [(InitData.Init_int8 (Integers.Int.repr 115)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 113)),
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 37)),
                (InitData.Init_int8 (Integers.Int.repr 108)),
                (InitData.Init_int8 (Integers.Int.repr 108)),
                (InitData.Init_int8 (Integers.Int.repr 100)),
                (InitData.Init_int8 (Integers.Int.repr 0))],
  gvar_readonly := true,
  gvar_volatile := false
}

def v___stringlit_3 : GlobVar Ty := {
  gvar_info := (tarray tuchar 11),
  gvar_init := [(InitData.Init_int8 (Integers.Int.repr 107)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 121)),
                (InitData.Init_int8 (Integers.Int.repr 95)),
                (InitData.Init_int8 (Integers.Int.repr 114)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 118)),
                (InitData.Init_int8 (Integers.Int.repr 111)),
                (InitData.Init_int8 (Integers.Int.repr 107)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 0))],
  gvar_readonly := true,
  gvar_volatile := false
}

def v___stringlit_1 : GlobVar Ty := {
  gvar_info := (tarray tuchar 5),
  gvar_init := [(InitData.Init_int8 (Integers.Int.repr 105)),
                (InitData.Init_int8 (Integers.Int.repr 110)),
                (InitData.Init_int8 (Integers.Int.repr 105)),
                (InitData.Init_int8 (Integers.Int.repr 116)),
                (InitData.Init_int8 (Integers.Int.repr 0))],
  gvar_readonly := true,
  gvar_volatile := false
}

def v___stringlit_2 : GlobVar Ty := {
  gvar_info := (tarray tuchar 8),
  gvar_init := [(InitData.Init_int8 (Integers.Int.repr 116)),
                (InitData.Init_int8 (Integers.Int.repr 114)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 95)),
                (InitData.Init_int8 (Integers.Int.repr 111)),
                (InitData.Init_int8 (Integers.Int.repr 112)),
                (InitData.Init_int8 (Integers.Int.repr 0))],
  gvar_readonly := true,
  gvar_volatile := false
}

def v___stringlit_7 : GlobVar Ty := {
  gvar_info := (tarray tuchar 25),
  gvar_init := [(InitData.Init_int8 (Integers.Int.repr 115)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 113)),
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 37)),
                (InitData.Init_int8 (Integers.Int.repr 108)),
                (InitData.Init_int8 (Integers.Int.repr 108)),
                (InitData.Init_int8 (Integers.Int.repr 100)),
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 111)),
                (InitData.Init_int8 (Integers.Int.repr 112)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 114)),
                (InitData.Init_int8 (Integers.Int.repr 97)),
                (InitData.Init_int8 (Integers.Int.repr 116)),
                (InitData.Init_int8 (Integers.Int.repr 105)),
                (InitData.Init_int8 (Integers.Int.repr 111)),
                (InitData.Init_int8 (Integers.Int.repr 110)),
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 37)),
                (InitData.Init_int8 (Integers.Int.repr 46)),
                (InitData.Init_int8 (Integers.Int.repr 49)),
                (InitData.Init_int8 (Integers.Int.repr 50)),
                (InitData.Init_int8 (Integers.Int.repr 115)),
                (InitData.Init_int8 (Integers.Int.repr 0))],
  gvar_readonly := true,
  gvar_volatile := false
}

def v___stringlit_5 : GlobVar Ty := {
  gvar_info := (tarray tuchar 18),
  gvar_init := [(InitData.Init_int8 (Integers.Int.repr 99)),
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
                (InitData.Init_int8 (Integers.Int.repr 32)),
                (InitData.Init_int8 (Integers.Int.repr 37)),
                (InitData.Init_int8 (Integers.Int.repr 46)),
                (InitData.Init_int8 (Integers.Int.repr 49)),
                (InitData.Init_int8 (Integers.Int.repr 50)),
                (InitData.Init_int8 (Integers.Int.repr 115)),
                (InitData.Init_int8 (Integers.Int.repr 0))],
  gvar_readonly := true,
  gvar_volatile := false
}

def v___stringlit_4 : GlobVar Ty := {
  gvar_info := (tarray tuchar 19),
  gvar_init := [(InitData.Init_int8 (Integers.Int.repr 115)),
                (InitData.Init_int8 (Integers.Int.repr 104)),
                (InitData.Init_int8 (Integers.Int.repr 105)),
                (InitData.Init_int8 (Integers.Int.repr 114)),
                (InitData.Init_int8 (Integers.Int.repr 117)),
                (InitData.Init_int8 (Integers.Int.repr 100)),
                (InitData.Init_int8 (Integers.Int.repr 111)),
                (InitData.Init_int8 (Integers.Int.repr 45)),
                (InitData.Init_int8 (Integers.Int.repr 107)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 121)),
                (InitData.Init_int8 (Integers.Int.repr 45)),
                (InitData.Init_int8 (Integers.Int.repr 114)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 118)),
                (InitData.Init_int8 (Integers.Int.repr 111)),
                (InitData.Init_int8 (Integers.Int.repr 107)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 0))],
  gvar_readonly := true,
  gvar_volatile := false
}

def v___stringlit_8 : GlobVar Ty := {
  gvar_info := (tarray tuchar 7),
  gvar_init := [(InitData.Init_int8 (Integers.Int.repr 105)),
                (InitData.Init_int8 (Integers.Int.repr 110)),
                (InitData.Init_int8 (Integers.Int.repr 105)),
                (InitData.Init_int8 (Integers.Int.repr 116)),
                (InitData.Init_int8 (Integers.Int.repr 114)),
                (InitData.Init_int8 (Integers.Int.repr 100)),
                (InitData.Init_int8 (Integers.Int.repr 0))],
  gvar_readonly := true,
  gvar_volatile := false
}

def f_record_word : Function := {
  fn_return := tbool,
  fn_callconv := cc_default,
  fn_params := [(_s, (tptr tuchar))],
  fn_vars := [],
  fn_temps := [(_t'2, tint), (_t'1, tint), (_t'6, tuchar), (_t'5, tuchar),
               (_t'4, tuchar), (_t'3, tuchar)],
  fn_body :=
(Stmt.Ssequence
  (Stmt.Sloop
    (Stmt.Ssequence
      (Stmt.Ssequence
        (Stmt.Sset _t'6
          (Expr.Ederef (Expr.Etempvar _s (tptr tuchar)) tuchar))
        (Stmt.Sifthenelse (Expr.Etempvar _t'6 tuchar) Stmt.Sskip Stmt.Sbreak))
      (Stmt.Ssequence
        (Stmt.Ssequence
          (Stmt.Ssequence
            (Stmt.Sset _t'4
              (Expr.Ederef (Expr.Etempvar _s (tptr tuchar)) tuchar))
            (Stmt.Sifthenelse (Expr.Ebinop Binop.Olt
                                (Expr.Etempvar _t'4 tuchar)
                                (Expr.Econst_int (Integers.Int.repr 97) tint)
                                tint)
              (Stmt.Sset _t'1 (Expr.Econst_int (Integers.Int.repr 1) tint))
              (Stmt.Ssequence
                (Stmt.Sset _t'5
                  (Expr.Ederef (Expr.Etempvar _s (tptr tuchar)) tuchar))
                (Stmt.Sset _t'1
                  (Expr.Ecast
                    (Expr.Ebinop Binop.Ogt (Expr.Etempvar _t'5 tuchar)
                      (Expr.Econst_int (Integers.Int.repr 122) tint) tint)
                    tbool)))))
          (Stmt.Sifthenelse (Expr.Etempvar _t'1 tint)
            (Stmt.Ssequence
              (Stmt.Sset _t'3
                (Expr.Ederef (Expr.Etempvar _s (tptr tuchar)) tuchar))
              (Stmt.Sset _t'2
                (Expr.Ecast
                  (Expr.Ebinop Binop.One (Expr.Etempvar _t'3 tuchar)
                    (Expr.Econst_int (Integers.Int.repr 95) tint) tint)
                  tbool)))
            (Stmt.Sset _t'2 (Expr.Econst_int (Integers.Int.repr 0) tint))))
        (Stmt.Sifthenelse (Expr.Etempvar _t'2 tint)
          (Stmt.Sreturn (some (Expr.Econst_int (Integers.Int.repr 0) tint)))
          Stmt.Sskip)))
    (Stmt.Sset _s
      (Expr.Ebinop Binop.Oadd (Expr.Etempvar _s (tptr tuchar))
        (Expr.Econst_int (Integers.Int.repr 1) tint) (tptr tuchar))))
  (Stmt.Sreturn (some (Expr.Econst_int (Integers.Int.repr 1) tint))))
}

def f_on_record : Function := {
  fn_return := tint,
  fn_callconv := cc_default,
  fn_params := [(_ctx, (tptr tvoid))],
  fn_vars := [(_payload_type, tuint), (_load, tbool),
              (_payload, (tarray tuchar 32)), (_event, (tarray tuchar 32)),
              (_operation, (tarray tuchar 32)),
              (_event__1, (tarray tuchar 32)), (_sha, (tarray tuchar 32)),
              (_event__2, (tarray tuchar 32))],
  fn_temps := [(_p, (tptr (Ty.Tstruct _parse noattr))),
               (_r, (tptr (Ty.Tstruct _record noattr))),
               (_in, (tptr (Ty.Tstruct _init_record noattr))),
               (_prev_reset, tuint), (_prev_have, tbool), (_t'50, tint),
               (_t'49, tbool), (_t'48, tint), (_t'47, tint), (_t'46, tint),
               (_t'45, tint), (_t'44, tint), (_t'43, tint), (_t'42, tint),
               (_t'41, tint), (_t'40, tint), (_t'39, tint), (_t'38, tint),
               (_t'37, tint), (_t'36, tint), (_t'35, tint), (_t'34, tint),
               (_t'33, (tptr tuchar)), (_t'32, tint), (_t'31, tint),
               (_t'30, tint), (_t'29, tlong), (_t'28, tint), (_t'27, tbool),
               (_t'26, tint), (_t'25, tint), (_t'24, tlong), (_t'23, tint),
               (_t'22, tint), (_t'21, tint), (_t'20, tint), (_t'19, tint),
               (_t'18, tint), (_t'17, tint), (_t'16, tint), (_t'15, tint),
               (_t'14, tint), (_t'13, tint), (_t'12, tint), (_t'11, tint),
               (_t'10, tulong), (_t'9, tint), (_t'8, tint), (_t'7, tint),
               (_t'6, tint), (_t'5, tint), (_t'4, tint), (_t'3, tint),
               (_t'2, tlong), (_t'1, tbool), (_t'77, tulong),
               (_t'76, tulong), (_t'75, (tptr (Ty.Tstruct _record noattr))),
               (_t'74, tbool), (_t'73, tlong), (_t'72, tlong),
               (_t'71, tlong), (_t'70, tlong), (_t'69, tlong),
               (_t'68, tlong), (_t'67, tlong), (_t'66, tlong),
               (_t'65, tlong), (_t'64, tlong), (_t'63, tuint),
               (_t'62, tbool), (_t'61, tuint), (_t'60, tuint),
               (_t'59, tuint), (_t'58, (tptr (Ty.Tstruct _record noattr))),
               (_t'57, tbool), (_t'56, tuint), (_t'55, tlong),
               (_t'54, tlong), (_t'53, tlong), (_t'52, tlong),
               (_t'51, tulong)],
  fn_body :=
(Stmt.Ssequence
  (Stmt.Sset _p (Expr.Etempvar _ctx (tptr tvoid)))
  (Stmt.Ssequence
    (Stmt.Ssequence
      (Stmt.Sset _t'77
        (Expr.Efield
          (Expr.Ederef (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
            (Ty.Tstruct _parse noattr)) _n_recs tulong))
      (Stmt.Sifthenelse (Expr.Ebinop Binop.Oge (Expr.Etempvar _t'77 tulong)
                          (Expr.Econst_int (Integers.Int.repr 4096) tint)
                          tint)
        (Stmt.Sreturn (some (Expr.Eunop Unop.Oneg
                              (Expr.Econst_int (Integers.Int.repr 7) tint)
                              tint)))
        Stmt.Sskip))
    (Stmt.Ssequence
      (Stmt.Ssequence
        (Stmt.Scall (some _t'1)
          (Expr.Evar _record_word (Ty.Tfunction [(tptr tuchar)] tbool
                                    cc_default))
          [(Expr.Efield
             (Expr.Ederef
               (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
               (Ty.Tstruct _parse noattr)) _type (tarray tuchar 16))])
        (Stmt.Sifthenelse (Expr.Eunop Unop.Onotbool
                            (Expr.Etempvar _t'1 tbool) tint)
          (Stmt.Sreturn (some (Expr.Eunop Unop.Oneg
                                (Expr.Econst_int (Integers.Int.repr 22) tint)
                                tint)))
          Stmt.Sskip))
      (Stmt.Ssequence
        (Stmt.Ssequence
          (Stmt.Sset _t'75
            (Expr.Efield
              (Expr.Ederef
                (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                (Ty.Tstruct _parse noattr)) _recs
              (tptr (Ty.Tstruct _record noattr))))
          (Stmt.Ssequence
            (Stmt.Sset _t'76
              (Expr.Efield
                (Expr.Ederef
                  (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                  (Ty.Tstruct _parse noattr)) _n_recs tulong))
            (Stmt.Sset _r
              (Expr.Ebinop Binop.Oadd
                (Expr.Etempvar _t'75 (tptr (Ty.Tstruct _record noattr)))
                (Expr.Etempvar _t'76 tulong)
                (tptr (Ty.Tstruct _record noattr))))))
        (Stmt.Ssequence
          (Stmt.Scall none
            (Expr.Evar _memset (Ty.Tfunction [(tptr tvoid), tint, tulong]
                                 (tptr tvoid) cc_default))
            [(Expr.Etempvar _r (tptr (Ty.Tstruct _record noattr))),
             (Expr.Econst_int (Integers.Int.repr 0) tint),
             (Expr.Esizeof (Ty.Tstruct _record noattr) tulong)])
          (Stmt.Ssequence
            (Stmt.Ssequence
              (Stmt.Ssequence
                (Stmt.Scall (some _t'2)
                  (Expr.Evar _strscpy (Ty.Tfunction
                                        [(tptr tuchar), (tptr tuchar),
                                         tulong] tlong cc_default))
                  [(Expr.Efield
                     (Expr.Ederef
                       (Expr.Etempvar _r (tptr (Ty.Tstruct _record noattr)))
                       (Ty.Tstruct _record noattr)) _type (tarray tuchar 16)),
                   (Expr.Efield
                     (Expr.Ederef
                       (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                       (Ty.Tstruct _parse noattr)) _type (tarray tuchar 16)),
                   (Expr.Esizeof (tarray tuchar 16) tulong)])
                (Stmt.Sifthenelse (Expr.Ebinop Binop.Olt
                                    (Expr.Etempvar _t'2 tlong)
                                    (Expr.Econst_int (Integers.Int.repr 0) tint)
                                    tint)
                  (Stmt.Sset _t'3
                    (Expr.Econst_int (Integers.Int.repr 1) tint))
                  (Stmt.Ssequence
                    (Stmt.Scall (some _t'4)
                      (Expr.Evar _hex_decode (Ty.Tfunction
                                               [(tptr tuchar), (tptr tuchar),
                                                tulong] tint cc_default))
                      [(Expr.Efield
                         (Expr.Ederef
                           (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                           (Ty.Tstruct _parse noattr)) _digest_hex
                         (tarray tuchar 65)),
                       (Expr.Efield
                         (Expr.Ederef
                           (Expr.Etempvar _r (tptr (Ty.Tstruct _record noattr)))
                           (Ty.Tstruct _record noattr)) _digest
                         (tarray tuchar 32)),
                       (Expr.Econst_int (Integers.Int.repr 32) tint)])
                    (Stmt.Sset _t'3
                      (Expr.Ecast (Expr.Etempvar _t'4 tint) tbool)))))
              (Stmt.Sifthenelse (Expr.Etempvar _t'3 tint)
                (Stmt.Sreturn (some (Expr.Eunop Unop.Oneg
                                      (Expr.Econst_int (Integers.Int.repr 22) tint)
                                      tint)))
                Stmt.Sskip))
            (Stmt.Ssequence
              (Stmt.Ssequence
                (Stmt.Scall (some _t'50)
                  (Expr.Evar _strcmp (Ty.Tfunction
                                       [(tptr tuchar), (tptr tuchar)] tint
                                       cc_default))
                  [(Expr.Efield
                     (Expr.Ederef
                       (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                       (Ty.Tstruct _parse noattr)) _type (tarray tuchar 16)),
                   (Expr.Evar ___stringlit_1 (tarray tuchar 5))])
                (Stmt.Sifthenelse (Expr.Eunop Unop.Onotbool
                                    (Expr.Etempvar _t'50 tint) tint)
                  (Stmt.Ssequence
                    (Stmt.Sset _in
                      (Expr.Eaddrof
                        (Expr.Efield
                          (Expr.Ederef
                            (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                            (Ty.Tstruct _parse noattr)) _init
                          (Ty.Tstruct _init_record noattr))
                        (tptr (Ty.Tstruct _init_record noattr))))
                    (Stmt.Ssequence
                      (Stmt.Sset _prev_reset
                        (Expr.Efield
                          (Expr.Ederef
                            (Expr.Etempvar _in (tptr (Ty.Tstruct _init_record noattr)))
                            (Ty.Tstruct _init_record noattr)) _reset_count
                          tuint))
                      (Stmt.Ssequence
                        (Stmt.Ssequence
                          (Stmt.Sset _t'74
                            (Expr.Efield
                              (Expr.Ederef
                                (Expr.Etempvar _in (tptr (Ty.Tstruct _init_record noattr)))
                                (Ty.Tstruct _init_record noattr))
                              _have_reset_count tbool))
                          (Stmt.Sset _prev_have
                            (Expr.Ecast (Expr.Etempvar _t'74 tbool) tbool)))
                        (Stmt.Ssequence
                          (Stmt.Scall none
                            (Expr.Evar _memset (Ty.Tfunction
                                                 [(tptr tvoid), tint, tulong]
                                                 (tptr tvoid) cc_default))
                            [(Expr.Etempvar _in (tptr (Ty.Tstruct _init_record noattr))),
                             (Expr.Econst_int (Integers.Int.repr 0) tint),
                             (Expr.Esizeof (Ty.Tstruct _init_record noattr) tulong)])
                          (Stmt.Ssequence
                            (Stmt.Ssequence
                              (Stmt.Ssequence
                                (Stmt.Ssequence
                                  (Stmt.Ssequence
                                    (Stmt.Ssequence
                                      (Stmt.Ssequence
                                        (Stmt.Ssequence
                                          (Stmt.Ssequence
                                            (Stmt.Ssequence
                                              (Stmt.Ssequence
                                                (Stmt.Ssequence
                                                  (Stmt.Ssequence
                                                    (Stmt.Sset _t'72
                                                      (Expr.Efield
                                                        (Expr.Ederef
                                                          (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                                          (Ty.Tstruct _parse noattr))
                                                        _rec_pcr tlong))
                                                    (Stmt.Sifthenelse
                                                      (Expr.Ebinop Binop.Olt
                                                        (Expr.Etempvar _t'72 tlong)
                                                        (Expr.Econst_int (Integers.Int.repr 0) tint)
                                                        tint)
                                                      (Stmt.Sset _t'5
                                                        (Expr.Econst_int (Integers.Int.repr 1) tint))
                                                      (Stmt.Ssequence
                                                        (Stmt.Sset _t'73
                                                          (Expr.Efield
                                                            (Expr.Ederef
                                                              (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                                              (Ty.Tstruct _parse noattr))
                                                            _rec_pcr tlong))
                                                        (Stmt.Sset _t'5
                                                          (Expr.Ecast
                                                            (Expr.Ebinop Binop.Oge
                                                              (Expr.Etempvar _t'73 tlong)
                                                              (Expr.Econst_int (Integers.Int.repr 24) tint)
                                                              tint) tbool)))))
                                                  (Stmt.Sifthenelse (Expr.Etempvar _t'5 tint)
                                                    (Stmt.Sset _t'6
                                                      (Expr.Econst_int (Integers.Int.repr 1) tint))
                                                    (Stmt.Ssequence
                                                      (Stmt.Sset _t'70
                                                        (Expr.Efield
                                                          (Expr.Ederef
                                                            (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                                            (Ty.Tstruct _parse noattr))
                                                          _rec_phase_pcr
                                                          tlong))
                                                      (Stmt.Ssequence
                                                        (Stmt.Sset _t'71
                                                          (Expr.Efield
                                                            (Expr.Ederef
                                                              (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                                              (Ty.Tstruct _parse noattr))
                                                            _rec_pcr tlong))
                                                        (Stmt.Sset _t'6
                                                          (Expr.Ecast
                                                            (Expr.Ebinop Binop.Ole
                                                              (Expr.Etempvar _t'70 tlong)
                                                              (Expr.Etempvar _t'71 tlong)
                                                              tint) tbool))))))
                                                (Stmt.Sifthenelse (Expr.Etempvar _t'6 tint)
                                                  (Stmt.Sset _t'7
                                                    (Expr.Econst_int (Integers.Int.repr 1) tint))
                                                  (Stmt.Ssequence
                                                    (Stmt.Sset _t'69
                                                      (Expr.Efield
                                                        (Expr.Ederef
                                                          (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                                          (Ty.Tstruct _parse noattr))
                                                        _rec_phase_pcr tlong))
                                                    (Stmt.Sset _t'7
                                                      (Expr.Ecast
                                                        (Expr.Ebinop Binop.Oge
                                                          (Expr.Etempvar _t'69 tlong)
                                                          (Expr.Econst_int (Integers.Int.repr 24) tint)
                                                          tint) tbool)))))
                                              (Stmt.Sifthenelse (Expr.Etempvar _t'7 tint)
                                                (Stmt.Sset _t'8
                                                  (Expr.Econst_int (Integers.Int.repr 1) tint))
                                                (Stmt.Ssequence
                                                  (Stmt.Sset _t'68
                                                    (Expr.Efield
                                                      (Expr.Ederef
                                                        (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                                        (Ty.Tstruct _parse noattr))
                                                      _rec_reset tlong))
                                                  (Stmt.Sset _t'8
                                                    (Expr.Ecast
                                                      (Expr.Ebinop Binop.Ogt
                                                        (Expr.Etempvar _t'68 tlong)
                                                        (Expr.Econst_int (Integers.Int.repr (-1)) tuint)
                                                        tint) tbool)))))
                                            (Stmt.Sifthenelse (Expr.Etempvar _t'8 tint)
                                              (Stmt.Sset _t'9
                                                (Expr.Econst_int (Integers.Int.repr 1) tint))
                                              (Stmt.Ssequence
                                                (Stmt.Scall (some _t'10)
                                                  (Expr.Evar _strlen
                                                  (Ty.Tfunction
                                                    [(tptr tuchar)] tulong
                                                    cc_default))
                                                  [(Expr.Efield
                                                     (Expr.Ederef
                                                       (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                                       (Ty.Tstruct _parse noattr))
                                                     _nv_name_hex
                                                     (tarray tuchar 69))])
                                                (Stmt.Sset _t'9
                                                  (Expr.Ecast
                                                    (Expr.Ebinop Binop.One
                                                      (Expr.Etempvar _t'10 tulong)
                                                      (Expr.Ebinop Binop.Omul
                                                        (Expr.Econst_int (Integers.Int.repr 2) tint)
                                                        (Expr.Econst_int (Integers.Int.repr 34) tint)
                                                        tint) tint) tbool)))))
                                          (Stmt.Sifthenelse (Expr.Etempvar _t'9 tint)
                                            (Stmt.Sset _t'11
                                              (Expr.Econst_int (Integers.Int.repr 1) tint))
                                            (Stmt.Ssequence
                                              (Stmt.Scall (some _t'12)
                                                (Expr.Evar _hex_decode
                                                (Ty.Tfunction
                                                  [(tptr tuchar),
                                                   (tptr tuchar), tulong]
                                                  tint cc_default))
                                                [(Expr.Efield
                                                   (Expr.Ederef
                                                     (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                                     (Ty.Tstruct _parse noattr))
                                                   _pcr_before_hex
                                                   (tarray tuchar 65)),
                                                 (Expr.Efield
                                                   (Expr.Ederef
                                                     (Expr.Etempvar _in (tptr (Ty.Tstruct _init_record noattr)))
                                                     (Ty.Tstruct _init_record noattr))
                                                   _pcr_before
                                                   (tarray tuchar 32)),
                                                 (Expr.Econst_int (Integers.Int.repr 32) tint)])
                                              (Stmt.Sset _t'11
                                                (Expr.Ecast
                                                  (Expr.Etempvar _t'12 tint)
                                                  tbool)))))
                                        (Stmt.Sifthenelse (Expr.Etempvar _t'11 tint)
                                          (Stmt.Sset _t'13
                                            (Expr.Econst_int (Integers.Int.repr 1) tint))
                                          (Stmt.Ssequence
                                            (Stmt.Scall (some _t'14)
                                              (Expr.Evar _hex_decode
                                              (Ty.Tfunction
                                                [(tptr tuchar),
                                                 (tptr tuchar), tulong] tint
                                                cc_default))
                                              [(Expr.Efield
                                                 (Expr.Ederef
                                                   (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                                   (Ty.Tstruct _parse noattr))
                                                 _phase_before_hex
                                                 (tarray tuchar 65)),
                                               (Expr.Efield
                                                 (Expr.Ederef
                                                   (Expr.Etempvar _in (tptr (Ty.Tstruct _init_record noattr)))
                                                   (Ty.Tstruct _init_record noattr))
                                                 _phase_before
                                                 (tarray tuchar 32)),
                                               (Expr.Econst_int (Integers.Int.repr 32) tint)])
                                            (Stmt.Sset _t'13
                                              (Expr.Ecast
                                                (Expr.Etempvar _t'14 tint)
                                                tbool)))))
                                      (Stmt.Sifthenelse (Expr.Etempvar _t'13 tint)
                                        (Stmt.Sset _t'15
                                          (Expr.Econst_int (Integers.Int.repr 1) tint))
                                        (Stmt.Ssequence
                                          (Stmt.Scall (some _t'16)
                                            (Expr.Evar _hex_decode (Ty.Tfunction
                                                                    [(tptr tuchar),
                                                                    (tptr tuchar),
                                                                    tulong]
                                                                    tint
                                                                    cc_default))
                                            [(Expr.Efield
                                               (Expr.Ederef
                                                 (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                                 (Ty.Tstruct _parse noattr))
                                               _nv_name_hex
                                               (tarray tuchar 69)),
                                             (Expr.Efield
                                               (Expr.Ederef
                                                 (Expr.Etempvar _in (tptr (Ty.Tstruct _init_record noattr)))
                                                 (Ty.Tstruct _init_record noattr))
                                               _name (tarray tuchar 34)),
                                             (Expr.Econst_int (Integers.Int.repr 34) tint)])
                                          (Stmt.Sset _t'15
                                            (Expr.Ecast
                                              (Expr.Etempvar _t'16 tint)
                                              tbool)))))
                                    (Stmt.Sifthenelse (Expr.Etempvar _t'15 tint)
                                      (Stmt.Sset _t'17
                                        (Expr.Econst_int (Integers.Int.repr 1) tint))
                                      (Stmt.Ssequence
                                        (Stmt.Scall (some _t'18)
                                          (Expr.Evar _hex_decode (Ty.Tfunction
                                                                   [(tptr tuchar),
                                                                    (tptr tuchar),
                                                                    tulong]
                                                                   tint
                                                                   cc_default))
                                          [(Expr.Efield
                                             (Expr.Ederef
                                               (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                               (Ty.Tstruct _parse noattr))
                                             _anchor_digest_hex
                                             (tarray tuchar 65)),
                                           (Expr.Efield
                                             (Expr.Ederef
                                               (Expr.Etempvar _in (tptr (Ty.Tstruct _init_record noattr)))
                                               (Ty.Tstruct _init_record noattr))
                                             _anchor_digest
                                             (tarray tuchar 32)),
                                           (Expr.Econst_int (Integers.Int.repr 32) tint)])
                                        (Stmt.Sset _t'17
                                          (Expr.Ecast
                                            (Expr.Etempvar _t'18 tint) tbool)))))
                                  (Stmt.Sifthenelse (Expr.Etempvar _t'17 tint)
                                    (Stmt.Sset _t'19
                                      (Expr.Econst_int (Integers.Int.repr 1) tint))
                                    (Stmt.Ssequence
                                      (Stmt.Scall (some _t'20)
                                        (Expr.Evar _hex_decode (Ty.Tfunction
                                                                 [(tptr tuchar),
                                                                  (tptr tuchar),
                                                                  tulong]
                                                                 tint
                                                                 cc_default))
                                        [(Expr.Efield
                                           (Expr.Ederef
                                             (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                             (Ty.Tstruct _parse noattr))
                                           _chain_hex (tarray tuchar 65)),
                                         (Expr.Efield
                                           (Expr.Ederef
                                             (Expr.Etempvar _in (tptr (Ty.Tstruct _init_record noattr)))
                                             (Ty.Tstruct _init_record noattr))
                                           _chain (tarray tuchar 32)),
                                         (Expr.Econst_int (Integers.Int.repr 32) tint)])
                                      (Stmt.Sset _t'19
                                        (Expr.Ecast
                                          (Expr.Etempvar _t'20 tint) tbool)))))
                                (Stmt.Sifthenelse (Expr.Etempvar _t'19 tint)
                                  (Stmt.Sset _t'21
                                    (Expr.Econst_int (Integers.Int.repr 1) tint))
                                  (Stmt.Ssequence
                                    (Stmt.Scall (some _t'22)
                                      (Expr.Evar _hex_decode (Ty.Tfunction
                                                               [(tptr tuchar),
                                                                (tptr tuchar),
                                                                tulong] tint
                                                               cc_default))
                                      [(Expr.Efield
                                         (Expr.Ederef
                                           (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                           (Ty.Tstruct _parse noattr))
                                         _writer_public_hex
                                         (tarray tuchar 769)),
                                       (Expr.Efield
                                         (Expr.Ederef
                                           (Expr.Etempvar _in (tptr (Ty.Tstruct _init_record noattr)))
                                           (Ty.Tstruct _init_record noattr))
                                         _writer_public (tarray tuchar 384)),
                                       (Expr.Esizeof (tarray tuchar 384) tulong)])
                                    (Stmt.Sset _t'21
                                      (Expr.Ecast (Expr.Etempvar _t'22 tint)
                                        tbool)))))
                              (Stmt.Sifthenelse (Expr.Etempvar _t'21 tint)
                                (Stmt.Sreturn (some (Expr.Eunop Unop.Oneg
                                                      (Expr.Econst_int (Integers.Int.repr 22) tint)
                                                      tint)))
                                Stmt.Sskip))
                            (Stmt.Ssequence
                              (Stmt.Scall none
                                (Expr.Evar _memcpy (Ty.Tfunction
                                                     [(tptr tvoid),
                                                      (tptr tvoid), tulong]
                                                     (tptr tvoid) cc_default))
                                [(Expr.Efield
                                   (Expr.Ederef
                                     (Expr.Etempvar _in (tptr (Ty.Tstruct _init_record noattr)))
                                     (Ty.Tstruct _init_record noattr))
                                   _digest (tarray tuchar 32)),
                                 (Expr.Efield
                                   (Expr.Ederef
                                     (Expr.Etempvar _r (tptr (Ty.Tstruct _record noattr)))
                                     (Ty.Tstruct _record noattr)) _digest
                                   (tarray tuchar 32)),
                                 (Expr.Econst_int (Integers.Int.repr 32) tint)])
                              (Stmt.Ssequence
                                (Stmt.Ssequence
                                  (Stmt.Sset _t'67
                                    (Expr.Efield
                                      (Expr.Ederef
                                        (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                        (Ty.Tstruct _parse noattr)) _rec_pcr
                                      tlong))
                                  (Stmt.Sassign
                                    (Expr.Efield
                                      (Expr.Ederef
                                        (Expr.Etempvar _in (tptr (Ty.Tstruct _init_record noattr)))
                                        (Ty.Tstruct _init_record noattr))
                                      _pcr tuint)
                                    (Expr.Ecast (Expr.Etempvar _t'67 tlong)
                                      tuint)))
                                (Stmt.Ssequence
                                  (Stmt.Ssequence
                                    (Stmt.Sset _t'66
                                      (Expr.Efield
                                        (Expr.Ederef
                                          (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                          (Ty.Tstruct _parse noattr))
                                        _rec_phase_pcr tlong))
                                    (Stmt.Sassign
                                      (Expr.Efield
                                        (Expr.Ederef
                                          (Expr.Etempvar _in (tptr (Ty.Tstruct _init_record noattr)))
                                          (Ty.Tstruct _init_record noattr))
                                        _phase_pcr tuint)
                                      (Expr.Ecast (Expr.Etempvar _t'66 tlong)
                                        tuint)))
                                  (Stmt.Ssequence
                                    (Stmt.Ssequence
                                      (Stmt.Scall (some _t'23)
                                        (Expr.Evar _strcmp (Ty.Tfunction
                                                             [(tptr tuchar),
                                                              (tptr tuchar)]
                                                             tint cc_default))
                                        [(Expr.Efield
                                           (Expr.Ederef
                                             (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                             (Ty.Tstruct _parse noattr))
                                           _bound_in (tarray tuchar 8)),
                                         (Expr.Evar ___stringlit_8 (tarray tuchar 7))])
                                      (Stmt.Sassign
                                        (Expr.Efield
                                          (Expr.Ederef
                                            (Expr.Etempvar _in (tptr (Ty.Tstruct _init_record noattr)))
                                            (Ty.Tstruct _init_record noattr))
                                          _initrd tbool)
                                        (Expr.Eunop Unop.Onotbool
                                          (Expr.Etempvar _t'23 tint) tint)))
                                    (Stmt.Ssequence
                                      (Stmt.Ssequence
                                        (Stmt.Sset _t'65
                                          (Expr.Efield
                                            (Expr.Ederef
                                              (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                              (Ty.Tstruct _parse noattr))
                                            _rec_reset tlong))
                                        (Stmt.Sassign
                                          (Expr.Efield
                                            (Expr.Ederef
                                              (Expr.Etempvar _in (tptr (Ty.Tstruct _init_record noattr)))
                                              (Ty.Tstruct _init_record noattr))
                                            _have_reset_count tbool)
                                          (Expr.Ebinop Binop.Oge
                                            (Expr.Etempvar _t'65 tlong)
                                            (Expr.Econst_int (Integers.Int.repr 0) tint)
                                            tint)))
                                      (Stmt.Ssequence
                                        (Stmt.Ssequence
                                          (Stmt.Sset _t'64
                                            (Expr.Efield
                                              (Expr.Ederef
                                                (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                                (Ty.Tstruct _parse noattr))
                                              _rec_reset tlong))
                                          (Stmt.Sassign
                                            (Expr.Efield
                                              (Expr.Ederef
                                                (Expr.Etempvar _in (tptr (Ty.Tstruct _init_record noattr)))
                                                (Ty.Tstruct _init_record noattr))
                                              _reset_count tuint)
                                            (Expr.Ecast
                                              (Expr.Etempvar _t'64 tlong)
                                              tuint)))
                                        (Stmt.Ssequence
                                          (Stmt.Ssequence
                                            (Stmt.Scall (some _t'24)
                                              (Expr.Evar _strscpy (Ty.Tfunction
                                                                    [(tptr tuchar),
                                                                    (tptr tuchar),
                                                                    tulong]
                                                                    tlong
                                                                    cc_default))
                                              [(Expr.Efield
                                                 (Expr.Ederef
                                                   (Expr.Etempvar _in (tptr (Ty.Tstruct _init_record noattr)))
                                                   (Ty.Tstruct _init_record noattr))
                                                 _anchor (tarray tuchar 128)),
                                               (Expr.Efield
                                                 (Expr.Ederef
                                                   (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                                   (Ty.Tstruct _parse noattr))
                                                 _anchor (tarray tuchar 128)),
                                               (Expr.Esizeof (tarray tuchar 128) tulong)])
                                            (Stmt.Sifthenelse (Expr.Ebinop Binop.Olt
                                                                (Expr.Etempvar _t'24 tlong)
                                                                (Expr.Econst_int (Integers.Int.repr 0) tint)
                                                                tint)
                                              (Stmt.Sreturn (some (Expr.Eunop Unop.Oneg
                                                                    (Expr.Econst_int (Integers.Int.repr 22) tint)
                                                                    tint)))
                                              Stmt.Sskip))
                                          (Stmt.Ssequence
                                            (Stmt.Sassign
                                              (Expr.Efield
                                                (Expr.Ederef
                                                  (Expr.Etempvar _in (tptr (Ty.Tstruct _init_record noattr)))
                                                  (Ty.Tstruct _init_record noattr))
                                                _present tbool)
                                              (Expr.Econst_int (Integers.Int.repr 1) tint))
                                            (Stmt.Ssequence
                                              (Stmt.Ssequence
                                                (Stmt.Sset _t'63
                                                  (Expr.Efield
                                                    (Expr.Ederef
                                                      (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                                      (Ty.Tstruct _parse noattr))
                                                    _inits tuint))
                                                (Stmt.Sassign
                                                  (Expr.Efield
                                                    (Expr.Ederef
                                                      (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                                      (Ty.Tstruct _parse noattr))
                                                    _inits tuint)
                                                  (Expr.Ebinop Binop.Oadd
                                                    (Expr.Etempvar _t'63 tuint)
                                                    (Expr.Econst_int (Integers.Int.repr 1) tint)
                                                    tuint)))
                                              (Stmt.Ssequence
                                                (Stmt.Ssequence
                                                  (Stmt.Ssequence
                                                    (Stmt.Sset _t'60
                                                      (Expr.Efield
                                                        (Expr.Ederef
                                                          (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                                          (Ty.Tstruct _parse noattr))
                                                        _inits tuint))
                                                    (Stmt.Sifthenelse
                                                      (Expr.Ebinop Binop.Oeq
                                                        (Expr.Etempvar _t'60 tuint)
                                                        (Expr.Econst_int (Integers.Int.repr 1) tint)
                                                        tint)
                                                      (Stmt.Sset _t'25
                                                        (Expr.Econst_int (Integers.Int.repr 1) tint))
                                                      (Stmt.Ssequence
                                                        (Stmt.Ssequence
                                                          (Stmt.Sset _t'62
                                                            (Expr.Efield
                                                              (Expr.Ederef
                                                                (Expr.Etempvar _in (tptr (Ty.Tstruct _init_record noattr)))
                                                                (Ty.Tstruct _init_record noattr))
                                                              _have_reset_count
                                                              tbool))
                                                          (Stmt.Sifthenelse (Expr.Etempvar _t'62 tbool)
                                                            (Stmt.Sset _t'26
                                                              (Expr.Ecast
                                                                (Expr.Etempvar _prev_have tbool)
                                                                tbool))
                                                            (Stmt.Sset _t'26
                                                              (Expr.Econst_int (Integers.Int.repr 0) tint))))
                                                        (Stmt.Sifthenelse (Expr.Etempvar _t'26 tint)
                                                          (Stmt.Ssequence
                                                            (Stmt.Ssequence
                                                              (Stmt.Sset _t'61
                                                                (Expr.Efield
                                                                  (Expr.Ederef
                                                                    (Expr.Etempvar _in (tptr (Ty.Tstruct _init_record noattr)))
                                                                    (Ty.Tstruct _init_record noattr))
                                                                  _reset_count
                                                                  tuint))
                                                              (Stmt.Sset _t'25
                                                                (Expr.Ecast
                                                                  (Expr.Ebinop Binop.One
                                                                    (Expr.Etempvar _t'61 tuint)
                                                                    (Expr.Etempvar _prev_reset tuint)
                                                                    tint)
                                                                  tbool)))
                                                            (Stmt.Sset _t'25
                                                              (Expr.Ecast
                                                                (Expr.Etempvar _t'25 tint)
                                                                tbool)))
                                                          (Stmt.Sset _t'25
                                                            (Expr.Ecast
                                                              (Expr.Econst_int (Integers.Int.repr 0) tint)
                                                              tbool))))))
                                                  (Stmt.Sifthenelse (Expr.Etempvar _t'25 tint)
                                                    (Stmt.Sassign
                                                      (Expr.Efield
                                                        (Expr.Ederef
                                                          (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                                          (Ty.Tstruct _parse noattr))
                                                        _inits_epoch tuint)
                                                      (Expr.Econst_int (Integers.Int.repr 1) tint))
                                                    (Stmt.Ssequence
                                                      (Stmt.Sset _t'59
                                                        (Expr.Efield
                                                          (Expr.Ederef
                                                            (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                                            (Ty.Tstruct _parse noattr))
                                                          _inits_epoch tuint))
                                                      (Stmt.Sassign
                                                        (Expr.Efield
                                                          (Expr.Ederef
                                                            (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                                            (Ty.Tstruct _parse noattr))
                                                          _inits_epoch tuint)
                                                        (Expr.Ebinop Binop.Oadd
                                                          (Expr.Etempvar _t'59 tuint)
                                                          (Expr.Econst_int (Integers.Int.repr 1) tint)
                                                          tuint)))))
                                                (Stmt.Ssequence
                                                  (Stmt.Sassign
                                                    (Expr.Efield
                                                      (Expr.Ederef
                                                        (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                                        (Ty.Tstruct _parse noattr))
                                                      _n_recs tulong)
                                                    (Expr.Econst_int (Integers.Int.repr 0) tint))
                                                  (Stmt.Ssequence
                                                    (Stmt.Ssequence
                                                      (Stmt.Sset _t'58
                                                        (Expr.Efield
                                                          (Expr.Ederef
                                                            (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                                            (Ty.Tstruct _parse noattr))
                                                          _recs
                                                          (tptr (Ty.Tstruct _record noattr))))
                                                      (Stmt.Sset _r
                                                        (Expr.Ebinop Binop.Oadd
                                                          (Expr.Etempvar _t'58 (tptr (Ty.Tstruct _record noattr)))
                                                          (Expr.Econst_int (Integers.Int.repr 0) tint)
                                                          (tptr (Ty.Tstruct _record noattr)))))
                                                    (Stmt.Ssequence
                                                      (Stmt.Scall none
                                                        (Expr.Evar _memset
                                                        (Ty.Tfunction
                                                          [(tptr tvoid),
                                                           tint, tulong]
                                                          (tptr tvoid)
                                                          cc_default))
                                                        [(Expr.Etempvar _r (tptr (Ty.Tstruct _record noattr))),
                                                         (Expr.Econst_int (Integers.Int.repr 0) tint),
                                                         (Expr.Esizeof (Ty.Tstruct _record noattr) tulong)])
                                                      (Stmt.Ssequence
                                                        (Stmt.Sloop
                                                          (Stmt.Scall none
                                                            (Expr.Evar _memcpy
                                                            (Ty.Tfunction
                                                              [(tptr tvoid),
                                                               (tptr tvoid),
                                                               tulong]
                                                              (tptr tvoid)
                                                              cc_default))
                                                            [(Expr.Efield
                                                               (Expr.Ederef
                                                                 (Expr.Etempvar _r (tptr (Ty.Tstruct _record noattr)))
                                                                 (Ty.Tstruct _record noattr))
                                                               _type
                                                               (tarray tuchar 16)),
                                                             (Expr.Evar ___stringlit_1 (tarray tuchar 5)),
                                                             (Expr.Esizeof (tarray tuchar 5) tulong)])
                                                          Stmt.Sbreak)
                                                        (Stmt.Scall none
                                                          (Expr.Evar _memcpy
                                                          (Ty.Tfunction
                                                            [(tptr tvoid),
                                                             (tptr tvoid),
                                                             tulong]
                                                            (tptr tvoid)
                                                            cc_default))
                                                          [(Expr.Efield
                                                             (Expr.Ederef
                                                               (Expr.Etempvar _r (tptr (Ty.Tstruct _record noattr)))
                                                               (Ty.Tstruct _record noattr))
                                                             _digest
                                                             (tarray tuchar 32)),
                                                           (Expr.Efield
                                                             (Expr.Ederef
                                                               (Expr.Etempvar _in (tptr (Ty.Tstruct _init_record noattr)))
                                                               (Ty.Tstruct _init_record noattr))
                                                             _digest
                                                             (tarray tuchar 32)),
                                                           (Expr.Econst_int (Integers.Int.repr 32) tint)]))))))))))))))))))))
                  (Stmt.Ssequence
                    (Stmt.Scall (some _t'49)
                      (Expr.Evar _eventlog_upatch_record_parse (Ty.Tfunction
                                                                 [(tptr tuchar),
                                                                  (tptr tuint),
                                                                  (tptr tbool)]
                                                                 tbool
                                                                 cc_default))
                      [(Expr.Efield
                         (Expr.Ederef
                           (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                           (Ty.Tstruct _parse noattr)) _type
                         (tarray tuchar 16)),
                       (Expr.Eaddrof (Expr.Evar _payload_type tuint)
                         (tptr tuint)),
                       (Expr.Eaddrof (Expr.Evar _load tbool) (tptr tbool))])
                    (Stmt.Sifthenelse (Expr.Etempvar _t'49 tbool)
                      (Stmt.Ssequence
                        (Stmt.Ssequence
                          (Stmt.Ssequence
                            (Stmt.Scall (some _t'27)
                              (Expr.Evar _upatch_name_valid (Ty.Tfunction
                                                              [(tptr tuchar)]
                                                              tbool
                                                              cc_default))
                              [(Expr.Efield
                                 (Expr.Ederef
                                   (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                   (Ty.Tstruct _parse noattr)) _upatch_name
                                 (tarray tuchar 257))])
                            (Stmt.Sifthenelse (Expr.Eunop Unop.Onotbool
                                                (Expr.Etempvar _t'27 tbool)
                                                tint)
                              (Stmt.Sset _t'28
                                (Expr.Econst_int (Integers.Int.repr 1) tint))
                              (Stmt.Ssequence
                                (Stmt.Scall (some _t'29)
                                  (Expr.Evar _strscpy (Ty.Tfunction
                                                        [(tptr tuchar),
                                                         (tptr tuchar),
                                                         tulong] tlong
                                                        cc_default))
                                  [(Expr.Efield
                                     (Expr.Ederef
                                       (Expr.Etempvar _r (tptr (Ty.Tstruct _record noattr)))
                                       (Ty.Tstruct _record noattr)) _label
                                     (tarray tuchar 320)),
                                   (Expr.Efield
                                     (Expr.Ederef
                                       (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                       (Ty.Tstruct _parse noattr))
                                     _upatch_name (tarray tuchar 257)),
                                   (Expr.Esizeof (tarray tuchar 320) tulong)])
                                (Stmt.Sset _t'28
                                  (Expr.Ecast
                                    (Expr.Ebinop Binop.Olt
                                      (Expr.Etempvar _t'29 tlong)
                                      (Expr.Econst_int (Integers.Int.repr 0) tint)
                                      tint) tbool)))))
                          (Stmt.Sifthenelse (Expr.Etempvar _t'28 tint)
                            (Stmt.Sreturn (some (Expr.Eunop Unop.Oneg
                                                  (Expr.Econst_int (Integers.Int.repr 22) tint)
                                                  tint)))
                            Stmt.Sskip))
                        (Stmt.Ssequence
                          (Stmt.Ssequence
                            (Stmt.Scall (some _t'31)
                              (Expr.Evar _hex_decode (Ty.Tfunction
                                                       [(tptr tuchar),
                                                        (tptr tuchar),
                                                        tulong] tint
                                                       cc_default))
                              [(Expr.Efield
                                 (Expr.Ederef
                                   (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                   (Ty.Tstruct _parse noattr))
                                 _upatch_payload_hex (tarray tuchar 65)),
                               (Expr.Evar _payload (tarray tuchar 32)),
                               (Expr.Econst_int (Integers.Int.repr 32) tint)])
                            (Stmt.Sifthenelse (Expr.Eunop Unop.Onotbool
                                                (Expr.Etempvar _t'31 tint)
                                                tint)
                              (Stmt.Ssequence
                                (Stmt.Ssequence
                                  (Stmt.Ssequence
                                    (Stmt.Sset _t'56
                                      (Expr.Evar _payload_type tuint))
                                    (Stmt.Ssequence
                                      (Stmt.Sset _t'57
                                        (Expr.Evar _load tbool))
                                      (Stmt.Scall (some _t'33)
                                        (Expr.Evar _chain_upatch_tag
                                        (Ty.Tfunction [tuint, tbool]
                                          (tptr tuchar) cc_default))
                                        [(Expr.Etempvar _t'56 tuint),
                                         (Expr.Etempvar _t'57 tbool)])))
                                  (Stmt.Scall (some _t'34)
                                    (Expr.Evar _chain_upatch_event (Ty.Tfunction
                                                                    [(tptr tuchar),
                                                                    (tptr tuchar),
                                                                    (tptr tuchar),
                                                                    (tptr tuchar)]
                                                                    tint
                                                                    cc_default))
                                    [(Expr.Etempvar _t'33 (tptr tuchar)),
                                     (Expr.Efield
                                       (Expr.Ederef
                                         (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                         (Ty.Tstruct _parse noattr))
                                       _upatch_name (tarray tuchar 257)),
                                     (Expr.Evar _payload (tarray tuchar 32)),
                                     (Expr.Evar _event (tarray tuchar 32))]))
                                (Stmt.Sset _t'32
                                  (Expr.Ecast
                                    (Expr.Eunop Unop.Onotbool
                                      (Expr.Etempvar _t'34 tint) tint) tbool)))
                              (Stmt.Sset _t'32
                                (Expr.Econst_int (Integers.Int.repr 0) tint))))
                          (Stmt.Sifthenelse (Expr.Etempvar _t'32 tint)
                            (Stmt.Ssequence
                              (Stmt.Scall (some _t'30)
                                (Expr.Evar _memneq_explicit (Ty.Tfunction
                                                              [(tptr tvoid),
                                                               (tptr tvoid),
                                                               tulong] tint
                                                              cc_default))
                                [(Expr.Evar _event (tarray tuchar 32)),
                                 (Expr.Efield
                                   (Expr.Ederef
                                     (Expr.Etempvar _r (tptr (Ty.Tstruct _record noattr)))
                                     (Ty.Tstruct _record noattr)) _digest
                                   (tarray tuchar 32)),
                                 (Expr.Econst_int (Integers.Int.repr 32) tint)])
                              (Stmt.Sassign
                                (Expr.Efield
                                  (Expr.Ederef
                                    (Expr.Etempvar _r (tptr (Ty.Tstruct _record noattr)))
                                    (Ty.Tstruct _record noattr)) _derived
                                  tbool)
                                (Expr.Eunop Unop.Onotbool
                                  (Expr.Etempvar _t'30 tint) tint)))
                            Stmt.Sskip)))
                      (Stmt.Ssequence
                        (Stmt.Scall (some _t'48)
                          (Expr.Evar _strcmp (Ty.Tfunction
                                               [(tptr tuchar), (tptr tuchar)]
                                               tint cc_default))
                          [(Expr.Efield
                             (Expr.Ederef
                               (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                               (Ty.Tstruct _parse noattr)) _type
                             (tarray tuchar 16)),
                           (Expr.Evar ___stringlit_2 (tarray tuchar 8))])
                        (Stmt.Sifthenelse (Expr.Eunop Unop.Onotbool
                                            (Expr.Etempvar _t'48 tint) tint)
                          (Stmt.Ssequence
                            (Stmt.Ssequence
                              (Stmt.Ssequence
                                (Stmt.Sset _t'55
                                  (Expr.Efield
                                    (Expr.Ederef
                                      (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                      (Ty.Tstruct _parse noattr)) _tree_seq
                                    tlong))
                                (Stmt.Scall (some _t'35)
                                  (Expr.Evar _format_record_seq (Ty.Tfunction
                                                                  [(tptr tuchar),
                                                                   tulong,
                                                                   (tptr tuchar),
                                                                   tlong]
                                                                  tint
                                                                  cc_default))
                                  [(Expr.Efield
                                     (Expr.Ederef
                                       (Expr.Etempvar _r (tptr (Ty.Tstruct _record noattr)))
                                       (Ty.Tstruct _record noattr)) _label
                                     (tarray tuchar 320)),
                                   (Expr.Esizeof (tarray tuchar 320) tulong),
                                   (Expr.Evar ___stringlit_6 (tarray tuchar 9)),
                                   (Expr.Ecast (Expr.Etempvar _t'55 tlong)
                                     tlong)]))
                              (Stmt.Sifthenelse (Expr.Ebinop Binop.Olt
                                                  (Expr.Etempvar _t'35 tint)
                                                  (Expr.Econst_int (Integers.Int.repr 0) tint)
                                                  tint)
                                (Stmt.Sreturn (some (Expr.Eunop Unop.Oneg
                                                      (Expr.Econst_int (Integers.Int.repr 7) tint)
                                                      tint)))
                                Stmt.Sskip))
                            (Stmt.Ssequence
                              (Stmt.Ssequence
                                (Stmt.Ssequence
                                  (Stmt.Sset _t'54
                                    (Expr.Efield
                                      (Expr.Ederef
                                        (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                        (Ty.Tstruct _parse noattr)) _tree_seq
                                      tlong))
                                  (Stmt.Sifthenelse (Expr.Ebinop Binop.Ogt
                                                      (Expr.Etempvar _t'54 tlong)
                                                      (Expr.Econst_int (Integers.Int.repr 0) tint)
                                                      tint)
                                    (Stmt.Ssequence
                                      (Stmt.Scall (some _t'39)
                                        (Expr.Evar _sha256_digest_decode
                                        (Ty.Tfunction
                                          [(tptr tuchar), (tptr tuchar)] tint
                                          cc_default))
                                        [(Expr.Efield
                                           (Expr.Ederef
                                             (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                             (Ty.Tstruct _parse noattr))
                                           _tree_digest_hex
                                           (tarray tuchar 72)),
                                         (Expr.Evar _operation (tarray tuchar 32))])
                                      (Stmt.Sset _t'38
                                        (Expr.Ecast
                                          (Expr.Eunop Unop.Onotbool
                                            (Expr.Etempvar _t'39 tint) tint)
                                          tbool)))
                                    (Stmt.Sset _t'38
                                      (Expr.Econst_int (Integers.Int.repr 0) tint))))
                                (Stmt.Sifthenelse (Expr.Etempvar _t'38 tint)
                                  (Stmt.Ssequence
                                    (Stmt.Ssequence
                                      (Stmt.Sset _t'53
                                        (Expr.Efield
                                          (Expr.Ederef
                                            (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                            (Ty.Tstruct _parse noattr))
                                          _tree_seq tlong))
                                      (Stmt.Scall (some _t'41)
                                        (Expr.Evar _chain_tree_event
                                        (Ty.Tfunction
                                          [tlong, (tptr tuchar),
                                           (tptr tuchar)] tint cc_default))
                                        [(Expr.Etempvar _t'53 tlong),
                                         (Expr.Evar _operation (tarray tuchar 32)),
                                         (Expr.Evar _event__1 (tarray tuchar 32))]))
                                    (Stmt.Sset _t'40
                                      (Expr.Ecast
                                        (Expr.Eunop Unop.Onotbool
                                          (Expr.Etempvar _t'41 tint) tint)
                                        tbool)))
                                  (Stmt.Sset _t'40
                                    (Expr.Econst_int (Integers.Int.repr 0) tint))))
                              (Stmt.Sifthenelse (Expr.Etempvar _t'40 tint)
                                (Stmt.Ssequence
                                  (Stmt.Ssequence
                                    (Stmt.Scall (some _t'36)
                                      (Expr.Evar _memneq_explicit (Ty.Tfunction
                                                                    [(tptr tvoid),
                                                                    (tptr tvoid),
                                                                    tulong]
                                                                    tint
                                                                    cc_default))
                                      [(Expr.Evar _event__1 (tarray tuchar 32)),
                                       (Expr.Efield
                                         (Expr.Ederef
                                           (Expr.Etempvar _r (tptr (Ty.Tstruct _record noattr)))
                                           (Ty.Tstruct _record noattr))
                                         _digest (tarray tuchar 32)),
                                       (Expr.Econst_int (Integers.Int.repr 32) tint)])
                                    (Stmt.Sassign
                                      (Expr.Efield
                                        (Expr.Ederef
                                          (Expr.Etempvar _r (tptr (Ty.Tstruct _record noattr)))
                                          (Ty.Tstruct _record noattr))
                                        _derived tbool)
                                      (Expr.Eunop Unop.Onotbool
                                        (Expr.Etempvar _t'36 tint) tint)))
                                  (Stmt.Ssequence
                                    (Stmt.Ssequence
                                      (Stmt.Sset _t'52
                                        (Expr.Efield
                                          (Expr.Ederef
                                            (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                            (Ty.Tstruct _parse noattr))
                                          _tree_seq tlong))
                                      (Stmt.Scall (some _t'37)
                                        (Expr.Evar _format_record_operation
                                        (Ty.Tfunction
                                          [(tptr tuchar), tulong,
                                           (tptr tuchar), tlong,
                                           (tptr tuchar)] tint cc_default))
                                        [(Expr.Efield
                                           (Expr.Ederef
                                             (Expr.Etempvar _r (tptr (Ty.Tstruct _record noattr)))
                                             (Ty.Tstruct _record noattr))
                                           _label (tarray tuchar 320)),
                                         (Expr.Esizeof (tarray tuchar 320) tulong),
                                         (Expr.Evar ___stringlit_7 (tarray tuchar 25)),
                                         (Expr.Ecast
                                           (Expr.Etempvar _t'52 tlong) tlong),
                                         (Expr.Ebinop Binop.Oadd
                                           (Expr.Efield
                                             (Expr.Ederef
                                               (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                               (Ty.Tstruct _parse noattr))
                                             _tree_digest_hex
                                             (tarray tuchar 72))
                                           (Expr.Econst_int (Integers.Int.repr 7) tint)
                                           (tptr tuchar))]))
                                    (Stmt.Sifthenelse (Expr.Ebinop Binop.Olt
                                                        (Expr.Etempvar _t'37 tint)
                                                        (Expr.Econst_int (Integers.Int.repr 0) tint)
                                                        tint)
                                      (Stmt.Sreturn (some (Expr.Eunop Unop.Oneg
                                                            (Expr.Econst_int (Integers.Int.repr 7) tint)
                                                            tint)))
                                      Stmt.Sskip)))
                                Stmt.Sskip)))
                          (Stmt.Ssequence
                            (Stmt.Scall (some _t'47)
                              (Expr.Evar _strcmp (Ty.Tfunction
                                                   [(tptr tuchar),
                                                    (tptr tuchar)] tint
                                                   cc_default))
                              [(Expr.Efield
                                 (Expr.Ederef
                                   (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                   (Ty.Tstruct _parse noattr)) _type
                                 (tarray tuchar 16)),
                               (Expr.Evar ___stringlit_3 (tarray tuchar 11))])
                            (Stmt.Sifthenelse (Expr.Eunop Unop.Onotbool
                                                (Expr.Etempvar _t'47 tint)
                                                tint)
                              (Stmt.Ssequence
                                (Stmt.Ssequence
                                  (Stmt.Scall (some _t'44)
                                    (Expr.Evar _hex_decode (Ty.Tfunction
                                                             [(tptr tuchar),
                                                              (tptr tuchar),
                                                              tulong] tint
                                                             cc_default))
                                    [(Expr.Efield
                                       (Expr.Ederef
                                         (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                         (Ty.Tstruct _parse noattr))
                                       _key_sha_hex (tarray tuchar 65)),
                                     (Expr.Evar _sha (tarray tuchar 32)),
                                     (Expr.Econst_int (Integers.Int.repr 32) tint)])
                                  (Stmt.Sifthenelse (Expr.Eunop Unop.Onotbool
                                                      (Expr.Etempvar _t'44 tint)
                                                      tint)
                                    (Stmt.Ssequence
                                      (Stmt.Scall (some _t'46)
                                        (Expr.Evar _chain_key_event (Ty.Tfunction
                                                                    [(tptr tuchar),
                                                                    (tptr tuchar),
                                                                    (tptr tuchar)]
                                                                    tint
                                                                    cc_default))
                                        [(Expr.Evar ___stringlit_4 (tarray tuchar 19)),
                                         (Expr.Evar _sha (tarray tuchar 32)),
                                         (Expr.Evar _event__2 (tarray tuchar 32))])
                                      (Stmt.Sset _t'45
                                        (Expr.Ecast
                                          (Expr.Eunop Unop.Onotbool
                                            (Expr.Etempvar _t'46 tint) tint)
                                          tbool)))
                                    (Stmt.Sset _t'45
                                      (Expr.Econst_int (Integers.Int.repr 0) tint))))
                                (Stmt.Sifthenelse (Expr.Etempvar _t'45 tint)
                                  (Stmt.Ssequence
                                    (Stmt.Ssequence
                                      (Stmt.Scall (some _t'42)
                                        (Expr.Evar _memneq_explicit (Ty.Tfunction
                                                                    [(tptr tvoid),
                                                                    (tptr tvoid),
                                                                    tulong]
                                                                    tint
                                                                    cc_default))
                                        [(Expr.Evar _event__2 (tarray tuchar 32)),
                                         (Expr.Efield
                                           (Expr.Ederef
                                             (Expr.Etempvar _r (tptr (Ty.Tstruct _record noattr)))
                                             (Ty.Tstruct _record noattr))
                                           _digest (tarray tuchar 32)),
                                         (Expr.Econst_int (Integers.Int.repr 32) tint)])
                                      (Stmt.Sassign
                                        (Expr.Efield
                                          (Expr.Ederef
                                            (Expr.Etempvar _r (tptr (Ty.Tstruct _record noattr)))
                                            (Ty.Tstruct _record noattr))
                                          _derived tbool)
                                        (Expr.Eunop Unop.Onotbool
                                          (Expr.Etempvar _t'42 tint) tint)))
                                    (Stmt.Ssequence
                                      (Stmt.Scall (some _t'43)
                                        (Expr.Evar _format_record_certificate
                                        (Ty.Tfunction
                                          [(tptr tuchar), tulong,
                                           (tptr tuchar), (tptr tuchar)] tint
                                          cc_default))
                                        [(Expr.Efield
                                           (Expr.Ederef
                                             (Expr.Etempvar _r (tptr (Ty.Tstruct _record noattr)))
                                             (Ty.Tstruct _record noattr))
                                           _label (tarray tuchar 320)),
                                         (Expr.Esizeof (tarray tuchar 320) tulong),
                                         (Expr.Evar ___stringlit_5 (tarray tuchar 18)),
                                         (Expr.Efield
                                           (Expr.Ederef
                                             (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                             (Ty.Tstruct _parse noattr))
                                           _key_sha_hex (tarray tuchar 65))])
                                      (Stmt.Sifthenelse (Expr.Ebinop Binop.Olt
                                                          (Expr.Etempvar _t'43 tint)
                                                          (Expr.Econst_int (Integers.Int.repr 0) tint)
                                                          tint)
                                        (Stmt.Sreturn (some (Expr.Eunop Unop.Oneg
                                                              (Expr.Econst_int (Integers.Int.repr 7) tint)
                                                              tint)))
                                        Stmt.Sskip)))
                                  Stmt.Sskip))
                              Stmt.Sskip))))))))
              (Stmt.Ssequence
                (Stmt.Ssequence
                  (Stmt.Sset _t'51
                    (Expr.Efield
                      (Expr.Ederef
                        (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                        (Ty.Tstruct _parse noattr)) _n_recs tulong))
                  (Stmt.Sassign
                    (Expr.Efield
                      (Expr.Ederef
                        (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                        (Ty.Tstruct _parse noattr)) _n_recs tulong)
                    (Expr.Ebinop Binop.Oadd (Expr.Etempvar _t'51 tulong)
                      (Expr.Econst_int (Integers.Int.repr 1) tint) tulong)))
                (Stmt.Ssequence
                  (Stmt.Sassign
                    (Expr.Ederef
                      (Expr.Ebinop Binop.Oadd
                        (Expr.Efield
                          (Expr.Ederef
                            (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                            (Ty.Tstruct _parse noattr)) _type
                          (tarray tuchar 16))
                        (Expr.Econst_int (Integers.Int.repr 0) tint)
                        (tptr tuchar)) tuchar)
                    (Expr.Econst_int (Integers.Int.repr 0) tint))
                  (Stmt.Ssequence
                    (Stmt.Sassign
                      (Expr.Ederef
                        (Expr.Ebinop Binop.Oadd
                          (Expr.Efield
                            (Expr.Ederef
                              (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                              (Ty.Tstruct _parse noattr)) _digest_hex
                            (tarray tuchar 65))
                          (Expr.Econst_int (Integers.Int.repr 0) tint)
                          (tptr tuchar)) tuchar)
                      (Expr.Econst_int (Integers.Int.repr 0) tint))
                    (Stmt.Ssequence
                      (Stmt.Sassign
                        (Expr.Ederef
                          (Expr.Ebinop Binop.Oadd
                            (Expr.Efield
                              (Expr.Ederef
                                (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                (Ty.Tstruct _parse noattr)) _pcr_before_hex
                              (tarray tuchar 65))
                            (Expr.Econst_int (Integers.Int.repr 0) tint)
                            (tptr tuchar)) tuchar)
                        (Expr.Econst_int (Integers.Int.repr 0) tint))
                      (Stmt.Ssequence
                        (Stmt.Sassign
                          (Expr.Ederef
                            (Expr.Ebinop Binop.Oadd
                              (Expr.Efield
                                (Expr.Ederef
                                  (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                  (Ty.Tstruct _parse noattr))
                                _phase_before_hex (tarray tuchar 65))
                              (Expr.Econst_int (Integers.Int.repr 0) tint)
                              (tptr tuchar)) tuchar)
                          (Expr.Econst_int (Integers.Int.repr 0) tint))
                        (Stmt.Ssequence
                          (Stmt.Sassign
                            (Expr.Ederef
                              (Expr.Ebinop Binop.Oadd
                                (Expr.Efield
                                  (Expr.Ederef
                                    (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                    (Ty.Tstruct _parse noattr)) _nv_name_hex
                                  (tarray tuchar 69))
                                (Expr.Econst_int (Integers.Int.repr 0) tint)
                                (tptr tuchar)) tuchar)
                            (Expr.Econst_int (Integers.Int.repr 0) tint))
                          (Stmt.Ssequence
                            (Stmt.Sassign
                              (Expr.Ederef
                                (Expr.Ebinop Binop.Oadd
                                  (Expr.Efield
                                    (Expr.Ederef
                                      (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                      (Ty.Tstruct _parse noattr))
                                    _anchor_digest_hex (tarray tuchar 65))
                                  (Expr.Econst_int (Integers.Int.repr 0) tint)
                                  (tptr tuchar)) tuchar)
                              (Expr.Econst_int (Integers.Int.repr 0) tint))
                            (Stmt.Ssequence
                              (Stmt.Sassign
                                (Expr.Ederef
                                  (Expr.Ebinop Binop.Oadd
                                    (Expr.Efield
                                      (Expr.Ederef
                                        (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                        (Ty.Tstruct _parse noattr))
                                      _chain_hex (tarray tuchar 65))
                                    (Expr.Econst_int (Integers.Int.repr 0) tint)
                                    (tptr tuchar)) tuchar)
                                (Expr.Econst_int (Integers.Int.repr 0) tint))
                              (Stmt.Ssequence
                                (Stmt.Sassign
                                  (Expr.Ederef
                                    (Expr.Ebinop Binop.Oadd
                                      (Expr.Efield
                                        (Expr.Ederef
                                          (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                          (Ty.Tstruct _parse noattr))
                                        _upatch_name (tarray tuchar 257))
                                      (Expr.Econst_int (Integers.Int.repr 0) tint)
                                      (tptr tuchar)) tuchar)
                                  (Expr.Econst_int (Integers.Int.repr 0) tint))
                                (Stmt.Ssequence
                                  (Stmt.Sassign
                                    (Expr.Ederef
                                      (Expr.Ebinop Binop.Oadd
                                        (Expr.Efield
                                          (Expr.Ederef
                                            (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                            (Ty.Tstruct _parse noattr))
                                          _upatch_payload_hex
                                          (tarray tuchar 65))
                                        (Expr.Econst_int (Integers.Int.repr 0) tint)
                                        (tptr tuchar)) tuchar)
                                    (Expr.Econst_int (Integers.Int.repr 0) tint))
                                  (Stmt.Ssequence
                                    (Stmt.Sassign
                                      (Expr.Ederef
                                        (Expr.Ebinop Binop.Oadd
                                          (Expr.Efield
                                            (Expr.Ederef
                                              (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                              (Ty.Tstruct _parse noattr))
                                            _tree_id (tarray tuchar 257))
                                          (Expr.Econst_int (Integers.Int.repr 0) tint)
                                          (tptr tuchar)) tuchar)
                                      (Expr.Econst_int (Integers.Int.repr 0) tint))
                                    (Stmt.Ssequence
                                      (Stmt.Sassign
                                        (Expr.Ederef
                                          (Expr.Ebinop Binop.Oadd
                                            (Expr.Efield
                                              (Expr.Ederef
                                                (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                                (Ty.Tstruct _parse noattr))
                                              _tree_op (tarray tuchar 16))
                                            (Expr.Econst_int (Integers.Int.repr 0) tint)
                                            (tptr tuchar)) tuchar)
                                        (Expr.Econst_int (Integers.Int.repr 0) tint))
                                      (Stmt.Ssequence
                                        (Stmt.Sassign
                                          (Expr.Ederef
                                            (Expr.Ebinop Binop.Oadd
                                              (Expr.Efield
                                                (Expr.Ederef
                                                  (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                                  (Ty.Tstruct _parse noattr))
                                                _tree_digest_hex
                                                (tarray tuchar 72))
                                              (Expr.Econst_int (Integers.Int.repr 0) tint)
                                              (tptr tuchar)) tuchar)
                                          (Expr.Econst_int (Integers.Int.repr 0) tint))
                                        (Stmt.Ssequence
                                          (Stmt.Sassign
                                            (Expr.Ederef
                                              (Expr.Ebinop Binop.Oadd
                                                (Expr.Efield
                                                  (Expr.Ederef
                                                    (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                                    (Ty.Tstruct _parse noattr))
                                                  _key_fingerprint
                                                  (tarray tuchar 65))
                                                (Expr.Econst_int (Integers.Int.repr 0) tint)
                                                (tptr tuchar)) tuchar)
                                            (Expr.Econst_int (Integers.Int.repr 0) tint))
                                          (Stmt.Ssequence
                                            (Stmt.Sassign
                                              (Expr.Ederef
                                                (Expr.Ebinop Binop.Oadd
                                                  (Expr.Efield
                                                    (Expr.Ederef
                                                      (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                                      (Ty.Tstruct _parse noattr))
                                                    _key_sha_hex
                                                    (tarray tuchar 65))
                                                  (Expr.Econst_int (Integers.Int.repr 0) tint)
                                                  (tptr tuchar)) tuchar)
                                              (Expr.Econst_int (Integers.Int.repr 0) tint))
                                            (Stmt.Ssequence
                                              (Stmt.Sassign
                                                (Expr.Ederef
                                                  (Expr.Ebinop Binop.Oadd
                                                    (Expr.Efield
                                                      (Expr.Ederef
                                                        (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                                        (Ty.Tstruct _parse noattr))
                                                      _anchor
                                                      (tarray tuchar 128))
                                                    (Expr.Econst_int (Integers.Int.repr 0) tint)
                                                    (tptr tuchar)) tuchar)
                                                (Expr.Econst_int (Integers.Int.repr 0) tint))
                                              (Stmt.Ssequence
                                                (Stmt.Sassign
                                                  (Expr.Ederef
                                                    (Expr.Ebinop Binop.Oadd
                                                      (Expr.Efield
                                                        (Expr.Ederef
                                                          (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                                          (Ty.Tstruct _parse noattr))
                                                        _writer_public_hex
                                                        (tarray tuchar 769))
                                                      (Expr.Econst_int (Integers.Int.repr 0) tint)
                                                      (tptr tuchar)) tuchar)
                                                  (Expr.Econst_int (Integers.Int.repr 0) tint))
                                                (Stmt.Ssequence
                                                  (Stmt.Sassign
                                                    (Expr.Ederef
                                                      (Expr.Ebinop Binop.Oadd
                                                        (Expr.Efield
                                                          (Expr.Ederef
                                                            (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                                            (Ty.Tstruct _parse noattr))
                                                          _bound_in
                                                          (tarray tuchar 8))
                                                        (Expr.Econst_int (Integers.Int.repr 0) tint)
                                                        (tptr tuchar))
                                                      tuchar)
                                                    (Expr.Econst_int (Integers.Int.repr 0) tint))
                                                  (Stmt.Ssequence
                                                    (Stmt.Sassign
                                                      (Expr.Efield
                                                        (Expr.Ederef
                                                          (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                                          (Ty.Tstruct _parse noattr))
                                                        _tree_seq tlong)
                                                      (Expr.Econst_int (Integers.Int.repr 0) tint))
                                                    (Stmt.Ssequence
                                                      (Stmt.Sassign
                                                        (Expr.Efield
                                                          (Expr.Ederef
                                                            (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                                            (Ty.Tstruct _parse noattr))
                                                          _rec_pcr tlong)
                                                        (Expr.Eunop Unop.Oneg
                                                          (Expr.Econst_int (Integers.Int.repr 1) tint)
                                                          tint))
                                                      (Stmt.Ssequence
                                                        (Stmt.Sassign
                                                          (Expr.Efield
                                                            (Expr.Ederef
                                                              (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                                              (Ty.Tstruct _parse noattr))
                                                            _rec_phase_pcr
                                                            tlong)
                                                          (Expr.Eunop Unop.Oneg
                                                            (Expr.Econst_int (Integers.Int.repr 1) tint)
                                                            tint))
                                                        (Stmt.Ssequence
                                                          (Stmt.Sassign
                                                            (Expr.Efield
                                                              (Expr.Ederef
                                                                (Expr.Etempvar _p (tptr (Ty.Tstruct _parse noattr)))
                                                                (Ty.Tstruct _parse noattr))
                                                              _rec_reset
                                                              tlong)
                                                            (Expr.Eunop Unop.Oneg
                                                              (Expr.Econst_int (Integers.Int.repr 1) tint)
                                                              tint))
                                                          (Stmt.Sreturn (some (Expr.Econst_int (Integers.Int.repr 0) tint))))))))))))))))))))))))))))))))
}

def v_retain_record : GlobVar Ty := {
  gvar_info := (tptr (Ty.Tfunction [(tptr tvoid)] tint cc_default)),
  gvar_init := [(InitData.Init_addrof _on_record (Integers.Ptrofs.repr 0))],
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
 (___stringlit_1, GlobDef.Gvar v___stringlit_1),
 (___stringlit_2, GlobDef.Gvar v___stringlit_2),
 (___stringlit_7, GlobDef.Gvar v___stringlit_7),
 (___stringlit_5, GlobDef.Gvar v___stringlit_5),
 (___stringlit_4, GlobDef.Gvar v___stringlit_4),
 (___stringlit_8, GlobDef.Gvar v___stringlit_8),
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
 (_strlen,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_external "strlen"
                                   (mksignature [XType.Xptr] XType.Xlong
                                     cc_default)) [(tptr tuchar)] tulong
     cc_default)),
 (_strcmp,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_external "strcmp"
                                   (mksignature [XType.Xptr, XType.Xptr]
                                     XType.Xint cc_default))
     [(tptr tuchar), (tptr tuchar)] tint cc_default)),
 (_memcpy,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_external "memcpy"
                                   (mksignature
                                     [XType.Xptr, XType.Xptr, XType.Xlong]
                                     XType.Xptr cc_default))
     [(tptr tvoid), (tptr tvoid), tulong] (tptr tvoid) cc_default)),
 (_memset,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_external "memset"
                                   (mksignature
                                     [XType.Xptr, XType.Xint, XType.Xlong]
                                     XType.Xptr cc_default))
     [(tptr tvoid), tint, tulong] (tptr tvoid) cc_default)),
 (_strscpy,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_external "strscpy"
                                   (mksignature
                                     [XType.Xptr, XType.Xptr, XType.Xlong]
                                     XType.Xlong cc_default))
     [(tptr tuchar), (tptr tuchar), tulong] tlong cc_default)),
 (_hex_decode,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_external "hex_decode"
                                   (mksignature
                                     [XType.Xptr, XType.Xptr, XType.Xlong]
                                     XType.Xint cc_default))
     [(tptr tuchar), (tptr tuchar), tulong] tint cc_default)),
 (_sha256_digest_decode,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_external "sha256_digest_decode"
                                   (mksignature [XType.Xptr, XType.Xptr]
                                     XType.Xint cc_default))
     [(tptr tuchar), (tptr tuchar)] tint cc_default)),
 (_upatch_name_valid,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_external "upatch_name_valid"
                                   (mksignature [XType.Xptr] XType.Xbool
                                     cc_default)) [(tptr tuchar)] tbool
     cc_default)),
 (_eventlog_upatch_record_parse,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_external "eventlog_upatch_record_parse"
                                   (mksignature
                                     [XType.Xptr, XType.Xptr, XType.Xptr]
                                     XType.Xbool cc_default))
     [(tptr tuchar), (tptr tuint), (tptr tbool)] tbool cc_default)),
 (_chain_upatch_tag,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_external "chain_upatch_tag"
                                   (mksignature [XType.Xint, XType.Xbool]
                                     XType.Xptr cc_default)) [tuint, tbool]
     (tptr tuchar) cc_default)),
 (_chain_upatch_event,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_external "chain_upatch_event"
                                   (mksignature
                                     [XType.Xptr, XType.Xptr, XType.Xptr,
                                      XType.Xptr] XType.Xint cc_default))
     [(tptr tuchar), (tptr tuchar), (tptr tuchar), (tptr tuchar)] tint
     cc_default)),
 (_chain_tree_event,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_external "chain_tree_event"
                                   (mksignature
                                     [XType.Xlong, XType.Xptr, XType.Xptr]
                                     XType.Xint cc_default))
     [tlong, (tptr tuchar), (tptr tuchar)] tint cc_default)),
 (_chain_key_event,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_external "chain_key_event"
                                   (mksignature
                                     [XType.Xptr, XType.Xptr, XType.Xptr]
                                     XType.Xint cc_default))
     [(tptr tuchar), (tptr tuchar), (tptr tuchar)] tint cc_default)),
 (_memneq_explicit,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_external "memneq_explicit"
                                   (mksignature
                                     [XType.Xptr, XType.Xptr, XType.Xlong]
                                     XType.Xint cc_default))
     [(tptr tvoid), (tptr tvoid), tulong] tint cc_default)),
 (_format_record_seq,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_external "format_record_seq"
                                   (mksignature
                                     [XType.Xptr, XType.Xlong, XType.Xptr,
                                      XType.Xlong] XType.Xint cc_default))
     [(tptr tuchar), tulong, (tptr tuchar), tlong] tint cc_default)),
 (_format_record_operation,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_external "format_record_operation"
                                   (mksignature
                                     [XType.Xptr, XType.Xlong, XType.Xptr,
                                      XType.Xlong, XType.Xptr] XType.Xint
                                     cc_default))
     [(tptr tuchar), tulong, (tptr tuchar), tlong, (tptr tuchar)] tint
     cc_default)),
 (_format_record_certificate,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_external "format_record_certificate"
                                   (mksignature
                                     [XType.Xptr, XType.Xlong, XType.Xptr,
                                      XType.Xptr] XType.Xint cc_default))
     [(tptr tuchar), tulong, (tptr tuchar), (tptr tuchar)] tint cc_default)),
 (_record_word, GlobDef.Gfun (FunDef.Internal f_record_word)),
 (_on_record, GlobDef.Gfun (FunDef.Internal f_on_record)),
 (_retain_record, GlobDef.Gvar v_retain_record)]

def public_idents : List Ident :=
[_retain_record, _format_record_certificate, _format_record_operation,
 _format_record_seq, _memneq_explicit, _chain_key_event, _chain_tree_event,
 _chain_upatch_event, _chain_upatch_tag, _eventlog_upatch_record_parse,
 _upatch_name_valid, _sha256_digest_decode, _hex_decode, _strscpy, _memset,
 _memcpy, _strcmp, _strlen, ___builtin_debug, ___builtin_write32_reversed,
 ___builtin_write16_reversed, ___builtin_read32_reversed,
 ___builtin_read16_reversed, ___builtin_fnmsub, ___builtin_fnmadd,
 ___builtin_fmsub, ___builtin_fmadd, ___builtin_fmin, ___builtin_fmax,
 ___builtin_expect, ___builtin_unreachable, ___builtin_va_end,
 ___builtin_va_copy, ___builtin_va_arg, ___builtin_va_start,
 ___builtin_membar, ___builtin_annot_intval, ___builtin_annot,
 ___builtin_sel, ___builtin_memcpy_aligned, ___builtin_sqrt,
 ___builtin_fsqrt, ___builtin_fabsf, ___builtin_fabs, ___builtin_ctzll,
 ___builtin_ctzl, ___builtin_ctz, ___builtin_clzll, ___builtin_clzl,
 ___builtin_clz, ___builtin_bswap16, ___builtin_bswap32, ___builtin_bswap,
 ___builtin_bswap64, ___builtin_ais_annot, ___compcert_i64_umulh,
 ___compcert_i64_smulh, ___compcert_i64_sar, ___compcert_i64_shr,
 ___compcert_i64_shl, ___compcert_i64_umod, ___compcert_i64_smod,
 ___compcert_i64_udiv, ___compcert_i64_sdiv, ___compcert_i64_utof,
 ___compcert_i64_stof, ___compcert_i64_utod, ___compcert_i64_stod,
 ___compcert_i64_dtou, ___compcert_i64_dtos, ___compcert_va_composite,
 ___compcert_va_float64, ___compcert_va_int64, ___compcert_va_int32]

def prog : Program :=
  mkprogram composites global_definitions public_idents _main

end Attest_record

