-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import Clightdefs
open CC

namespace Eventlog_line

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
  def source_file : String := "eventlog_line.c"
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
def _arg : Ident := identOfString "arg"
def _cb : Ident := identOfString "cb"
def _ctx : Ident := identOfString "ctx"
def _dst : Ident := identOfString "dst"
def _dst_cap : Ident := identOfString "dst_cap"
def _entries : Ident := identOfString "entries"
def _entry : Ident := identOfString "entry"
def _eventlog_upatch_record_parse : Ident := identOfString "eventlog_upatch_record_parse"
def _f : Ident := identOfString "f"
def _is_init : Ident := identOfString "is_init"
def _json_array : Ident := identOfString "json_array"
def _json_field : Ident := identOfString "json_field"
def _json_parse : Ident := identOfString "json_parse"
def _key : Ident := identOfString "key"
def _len : Ident := identOfString "len"
def _line : Ident := identOfString "line"
def _load : Ident := identOfString "load"
def _main : Ident := identOfString "main"
def _n_sub : Ident := identOfString "n_sub"
def _name : Ident := identOfString "name"
def _on_elem : Ident := identOfString "on_elem"
def _payload_hex : Ident := identOfString "payload_hex"
def _payload_type : Ident := identOfString "payload_type"
def _ret : Ident := identOfString "ret"
def _retain_line : Ident := identOfString "retain_line"
def _s : Ident := identOfString "s"
def _seen : Ident := identOfString "seen"
def _set : Ident := identOfString "set"
def _sub : Ident := identOfString "sub"
def _type : Ident := identOfString "type"
def _u : Ident := identOfString "u"
def _upatch_member_valid : Ident := identOfString "upatch_member_valid"
def _upatches_ctx : Ident := identOfString "upatches_ctx"
def _upatches_line : Ident := identOfString "upatches_line"
def _upatches_set : Ident := identOfString "upatches_set"
def _upatches_set_entry : Ident := identOfString "upatches_set_entry"
def _t'1 : Ident := (Positive.ofNat 128)
def _t'10 : Ident := (Positive.ofNat 137)
def _t'11 : Ident := (Positive.ofNat 138)
def _t'12 : Ident := (Positive.ofNat 139)
def _t'13 : Ident := (Positive.ofNat 140)
def _t'14 : Ident := (Positive.ofNat 141)
def _t'15 : Ident := (Positive.ofNat 142)
def _t'16 : Ident := (Positive.ofNat 143)
def _t'17 : Ident := (Positive.ofNat 144)
def _t'2 : Ident := (Positive.ofNat 129)
def _t'3 : Ident := (Positive.ofNat 130)
def _t'4 : Ident := (Positive.ofNat 131)
def _t'5 : Ident := (Positive.ofNat 132)
def _t'6 : Ident := (Positive.ofNat 133)
def _t'7 : Ident := (Positive.ofNat 134)
def _t'8 : Ident := (Positive.ofNat 135)
def _t'9 : Ident := (Positive.ofNat 136)

def v___stringlit_1 : GlobVar Ty := {
  gvar_info := (tarray tuchar 5),
  gvar_init := [(InitData.Init_int8 (Integers.Int.repr 110)),
                (InitData.Init_int8 (Integers.Int.repr 97)),
                (InitData.Init_int8 (Integers.Int.repr 109)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 0))],
  gvar_readonly := true,
  gvar_volatile := false
}

def v___stringlit_2 : GlobVar Ty := {
  gvar_info := (tarray tuchar 15),
  gvar_init := [(InitData.Init_int8 (Integers.Int.repr 112)),
                (InitData.Init_int8 (Integers.Int.repr 97)),
                (InitData.Init_int8 (Integers.Int.repr 121)),
                (InitData.Init_int8 (Integers.Int.repr 108)),
                (InitData.Init_int8 (Integers.Int.repr 111)),
                (InitData.Init_int8 (Integers.Int.repr 97)),
                (InitData.Init_int8 (Integers.Int.repr 100)),
                (InitData.Init_int8 (Integers.Int.repr 95)),
                (InitData.Init_int8 (Integers.Int.repr 115)),
                (InitData.Init_int8 (Integers.Int.repr 104)),
                (InitData.Init_int8 (Integers.Int.repr 97)),
                (InitData.Init_int8 (Integers.Int.repr 50)),
                (InitData.Init_int8 (Integers.Int.repr 53)),
                (InitData.Init_int8 (Integers.Int.repr 54)),
                (InitData.Init_int8 (Integers.Int.repr 0))],
  gvar_readonly := true,
  gvar_volatile := false
}

def v___stringlit_5 : GlobVar Ty := {
  gvar_info := (tarray tuchar 7),
  gvar_init := [(InitData.Init_int8 (Integers.Int.repr 117)),
                (InitData.Init_int8 (Integers.Int.repr 112)),
                (InitData.Init_int8 (Integers.Int.repr 97)),
                (InitData.Init_int8 (Integers.Int.repr 116)),
                (InitData.Init_int8 (Integers.Int.repr 99)),
                (InitData.Init_int8 (Integers.Int.repr 104)),
                (InitData.Init_int8 (Integers.Int.repr 0))],
  gvar_readonly := true,
  gvar_volatile := false
}

def v___stringlit_3 : GlobVar Ty := {
  gvar_info := (tarray tuchar 5),
  gvar_init := [(InitData.Init_int8 (Integers.Int.repr 116)),
                (InitData.Init_int8 (Integers.Int.repr 121)),
                (InitData.Init_int8 (Integers.Int.repr 112)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 0))],
  gvar_readonly := true,
  gvar_volatile := false
}

def v___stringlit_4 : GlobVar Ty := {
  gvar_info := (tarray tuchar 4),
  gvar_init := [(InitData.Init_int8 (Integers.Int.repr 115)),
                (InitData.Init_int8 (Integers.Int.repr 101)),
                (InitData.Init_int8 (Integers.Int.repr 116)),
                (InitData.Init_int8 (Integers.Int.repr 0))],
  gvar_readonly := true,
  gvar_volatile := false
}

def f_upatches_set_entry : Function := {
  fn_return := tint,
  fn_callconv := cc_default,
  fn_params := [(_arg, (tptr tvoid))],
  fn_vars := [],
  fn_temps := [(_s, (tptr (Ty.Tstruct _upatches_set noattr))),
               (_u, (tptr (Ty.Tstruct _upatches_ctx noattr))), (_t'4, tint),
               (_t'3, tbool), (_t'2, tint), (_t'1, tint), (_t'11, tint),
               (_t'10, (tptr (Ty.Tstruct _json_field noattr))), (_t'9, tint),
               (_t'8, (tptr (Ty.Tstruct _json_field noattr))),
               (_t'7, (tptr tvoid)),
               (_t'6,
                (tptr (Ty.Tfunction
                        [tint, (tptr tuchar), (tptr tuchar), (tptr tvoid)]
                        tint cc_default))), (_t'5, tint)],
  fn_body :=
(Stmt.Ssequence
  (Stmt.Sset _s (Expr.Etempvar _arg (tptr tvoid)))
  (Stmt.Ssequence
    (Stmt.Sset _u
      (Expr.Efield
        (Expr.Ederef
          (Expr.Etempvar _s (tptr (Ty.Tstruct _upatches_set noattr)))
          (Ty.Tstruct _upatches_set noattr)) _u
        (tptr (Ty.Tstruct _upatches_ctx noattr))))
    (Stmt.Ssequence
      (Stmt.Ssequence
        (Stmt.Ssequence
          (Stmt.Ssequence
            (Stmt.Sset _t'8
              (Expr.Efield
                (Expr.Ederef
                  (Expr.Etempvar _s (tptr (Ty.Tstruct _upatches_set noattr)))
                  (Ty.Tstruct _upatches_set noattr)) _entry
                (tptr (Ty.Tstruct _json_field noattr))))
            (Stmt.Ssequence
              (Stmt.Sset _t'9
                (Expr.Efield
                  (Expr.Ederef
                    (Expr.Ebinop Binop.Oadd
                      (Expr.Etempvar _t'8 (tptr (Ty.Tstruct _json_field noattr)))
                      (Expr.Econst_int (Integers.Int.repr 0) tint)
                      (tptr (Ty.Tstruct _json_field noattr)))
                    (Ty.Tstruct _json_field noattr)) _seen tint))
              (Stmt.Sifthenelse (Expr.Eunop Unop.Onotbool
                                  (Expr.Etempvar _t'9 tint) tint)
                (Stmt.Sset _t'1 (Expr.Econst_int (Integers.Int.repr 1) tint))
                (Stmt.Ssequence
                  (Stmt.Sset _t'10
                    (Expr.Efield
                      (Expr.Ederef
                        (Expr.Etempvar _s (tptr (Ty.Tstruct _upatches_set noattr)))
                        (Ty.Tstruct _upatches_set noattr)) _entry
                      (tptr (Ty.Tstruct _json_field noattr))))
                  (Stmt.Ssequence
                    (Stmt.Sset _t'11
                      (Expr.Efield
                        (Expr.Ederef
                          (Expr.Ebinop Binop.Oadd
                            (Expr.Etempvar _t'10 (tptr (Ty.Tstruct _json_field noattr)))
                            (Expr.Econst_int (Integers.Int.repr 1) tint)
                            (tptr (Ty.Tstruct _json_field noattr)))
                          (Ty.Tstruct _json_field noattr)) _seen tint))
                    (Stmt.Sset _t'1
                      (Expr.Ecast
                        (Expr.Eunop Unop.Onotbool (Expr.Etempvar _t'11 tint)
                          tint) tbool)))))))
          (Stmt.Sifthenelse (Expr.Etempvar _t'1 tint)
            (Stmt.Sset _t'2 (Expr.Econst_int (Integers.Int.repr 1) tint))
            (Stmt.Ssequence
              (Stmt.Scall (some _t'3)
                (Expr.Evar _upatch_member_valid (Ty.Tfunction
                                                  [(tptr tuchar),
                                                   (tptr tuchar)] tbool
                                                  cc_default))
                [(Expr.Efield
                   (Expr.Ederef
                     (Expr.Etempvar _u (tptr (Ty.Tstruct _upatches_ctx noattr)))
                     (Ty.Tstruct _upatches_ctx noattr)) _name
                   (tarray tuchar 257)),
                 (Expr.Efield
                   (Expr.Ederef
                     (Expr.Etempvar _u (tptr (Ty.Tstruct _upatches_ctx noattr)))
                     (Ty.Tstruct _upatches_ctx noattr)) _payload_hex
                   (tarray tuchar 65))])
              (Stmt.Sset _t'2
                (Expr.Ecast
                  (Expr.Eunop Unop.Onotbool (Expr.Etempvar _t'3 tbool) tint)
                  tbool)))))
        (Stmt.Sifthenelse (Expr.Etempvar _t'2 tint)
          (Stmt.Sreturn (some (Expr.Eunop Unop.Oneg
                                (Expr.Econst_int (Integers.Int.repr 22) tint)
                                tint)))
          Stmt.Sskip))
      (Stmt.Ssequence
        (Stmt.Ssequence
          (Stmt.Ssequence
            (Stmt.Sset _t'6
              (Expr.Efield
                (Expr.Ederef
                  (Expr.Etempvar _u (tptr (Ty.Tstruct _upatches_ctx noattr)))
                  (Ty.Tstruct _upatches_ctx noattr)) _cb
                (tptr (Ty.Tfunction
                        [tint, (tptr tuchar), (tptr tuchar), (tptr tvoid)]
                        tint cc_default))))
            (Stmt.Ssequence
              (Stmt.Sset _t'7
                (Expr.Efield
                  (Expr.Ederef
                    (Expr.Etempvar _u (tptr (Ty.Tstruct _upatches_ctx noattr)))
                    (Ty.Tstruct _upatches_ctx noattr)) _ctx (tptr tvoid)))
              (Stmt.Scall (some _t'4)
                (Expr.Etempvar _t'6 (tptr (Ty.Tfunction
                                            [tint, (tptr tuchar),
                                             (tptr tuchar), (tptr tvoid)]
                                            tint cc_default)))
                [(Expr.Econst_int (Integers.Int.repr 1) tint),
                 (Expr.Efield
                   (Expr.Ederef
                     (Expr.Etempvar _u (tptr (Ty.Tstruct _upatches_ctx noattr)))
                     (Ty.Tstruct _upatches_ctx noattr)) _name
                   (tarray tuchar 257)),
                 (Expr.Efield
                   (Expr.Ederef
                     (Expr.Etempvar _u (tptr (Ty.Tstruct _upatches_ctx noattr)))
                     (Ty.Tstruct _upatches_ctx noattr)) _payload_hex
                   (tarray tuchar 65)), (Expr.Etempvar _t'7 (tptr tvoid))])))
          (Stmt.Sassign
            (Expr.Efield
              (Expr.Ederef
                (Expr.Etempvar _u (tptr (Ty.Tstruct _upatches_ctx noattr)))
                (Ty.Tstruct _upatches_ctx noattr)) _ret tint)
            (Expr.Etempvar _t'4 tint)))
        (Stmt.Ssequence
          (Stmt.Sassign
            (Expr.Ederef
              (Expr.Ebinop Binop.Oadd
                (Expr.Efield
                  (Expr.Ederef
                    (Expr.Etempvar _u (tptr (Ty.Tstruct _upatches_ctx noattr)))
                    (Ty.Tstruct _upatches_ctx noattr)) _name
                  (tarray tuchar 257))
                (Expr.Econst_int (Integers.Int.repr 0) tint) (tptr tuchar))
              tuchar) (Expr.Econst_int (Integers.Int.repr 0) tint))
          (Stmt.Ssequence
            (Stmt.Sassign
              (Expr.Ederef
                (Expr.Ebinop Binop.Oadd
                  (Expr.Efield
                    (Expr.Ederef
                      (Expr.Etempvar _u (tptr (Ty.Tstruct _upatches_ctx noattr)))
                      (Ty.Tstruct _upatches_ctx noattr)) _payload_hex
                    (tarray tuchar 65))
                  (Expr.Econst_int (Integers.Int.repr 0) tint) (tptr tuchar))
                tuchar) (Expr.Econst_int (Integers.Int.repr 0) tint))
            (Stmt.Ssequence
              (Stmt.Sset _t'5
                (Expr.Efield
                  (Expr.Ederef
                    (Expr.Etempvar _u (tptr (Ty.Tstruct _upatches_ctx noattr)))
                    (Ty.Tstruct _upatches_ctx noattr)) _ret tint))
              (Stmt.Sreturn (some (Expr.Etempvar _t'5 tint))))))))))
}

def f_upatches_line : Function := {
  fn_return := tint,
  fn_callconv := cc_default,
  fn_params := [(_line, (tptr tuchar)), (_len, tulong), (_is_init, tbool),
                (_ctx, (tptr tvoid))],
  fn_vars := [(_entry, (tarray (Ty.Tstruct _json_field noattr) 2)),
              (_entries, (Ty.Tstruct _upatches_set noattr)),
              (_set, (Ty.Tstruct _json_array noattr)),
              (_payload_type, tuint), (_type, (tarray tuchar 32)),
              (_load, tbool),
              (_f, (tarray (Ty.Tstruct _json_field noattr) 3))],
  fn_temps := [(_u, (tptr (Ty.Tstruct _upatches_ctx noattr))), (_ret, tint),
               (_t'9, tint), (_t'8, tint), (_t'7, tbool), (_t'6, tint),
               (_t'5, tbool), (_t'4, tint), (_t'3, tint), (_t'2, tint),
               (_t'1, (tptr tvoid)), (_t'17, (tptr tvoid)),
               (_t'16,
                (tptr (Ty.Tfunction
                        [tint, (tptr tuchar), (tptr tuchar), (tptr tvoid)]
                        tint cc_default))), (_t'15, tint), (_t'14, tint),
               (_t'13, tint), (_t'12, tbool), (_t'11, (tptr tvoid)),
               (_t'10,
                (tptr (Ty.Tfunction
                        [tint, (tptr tuchar), (tptr tuchar), (tptr tvoid)]
                        tint cc_default)))],
  fn_body :=
(Stmt.Ssequence
  (Stmt.Sset _u (Expr.Etempvar _ctx (tptr tvoid)))
  (Stmt.Ssequence
    (Stmt.Sassign
      (Expr.Efield
        (Expr.Ederef
          (Expr.Ebinop Binop.Oadd
            (Expr.Evar _entry (tarray (Ty.Tstruct _json_field noattr) 2))
            (Expr.Econst_int (Integers.Int.repr 0) tint)
            (tptr (Ty.Tstruct _json_field noattr)))
          (Ty.Tstruct _json_field noattr)) _key (tptr tuchar))
      (Expr.Evar ___stringlit_1 (tarray tuchar 5)))
    (Stmt.Ssequence
      (Stmt.Sassign
        (Expr.Efield
          (Expr.Ederef
            (Expr.Ebinop Binop.Oadd
              (Expr.Evar _entry (tarray (Ty.Tstruct _json_field noattr) 2))
              (Expr.Econst_int (Integers.Int.repr 0) tint)
              (tptr (Ty.Tstruct _json_field noattr)))
            (Ty.Tstruct _json_field noattr)) _type tint)
        (Expr.Econst_int (Integers.Int.repr 0) tint))
      (Stmt.Ssequence
        (Stmt.Sassign
          (Expr.Efield
            (Expr.Ederef
              (Expr.Ebinop Binop.Oadd
                (Expr.Evar _entry (tarray (Ty.Tstruct _json_field noattr) 2))
                (Expr.Econst_int (Integers.Int.repr 0) tint)
                (tptr (Ty.Tstruct _json_field noattr)))
              (Ty.Tstruct _json_field noattr)) _dst (tptr tvoid))
          (Expr.Efield
            (Expr.Ederef
              (Expr.Etempvar _u (tptr (Ty.Tstruct _upatches_ctx noattr)))
              (Ty.Tstruct _upatches_ctx noattr)) _name (tarray tuchar 257)))
        (Stmt.Ssequence
          (Stmt.Sassign
            (Expr.Efield
              (Expr.Ederef
                (Expr.Ebinop Binop.Oadd
                  (Expr.Evar _entry (tarray (Ty.Tstruct _json_field noattr) 2))
                  (Expr.Econst_int (Integers.Int.repr 0) tint)
                  (tptr (Ty.Tstruct _json_field noattr)))
                (Ty.Tstruct _json_field noattr)) _dst_cap tulong)
            (Expr.Esizeof (tarray tuchar 257) tulong))
          (Stmt.Ssequence
            (Stmt.Sassign
              (Expr.Efield
                (Expr.Ederef
                  (Expr.Ebinop Binop.Oadd
                    (Expr.Evar _entry (tarray (Ty.Tstruct _json_field noattr) 2))
                    (Expr.Econst_int (Integers.Int.repr 0) tint)
                    (tptr (Ty.Tstruct _json_field noattr)))
                  (Ty.Tstruct _json_field noattr)) _seen tint)
              (Expr.Econst_int (Integers.Int.repr 0) tint))
            (Stmt.Ssequence
              (Stmt.Sassign
                (Expr.Efield
                  (Expr.Ederef
                    (Expr.Ebinop Binop.Oadd
                      (Expr.Evar _entry (tarray (Ty.Tstruct _json_field noattr) 2))
                      (Expr.Econst_int (Integers.Int.repr 0) tint)
                      (tptr (Ty.Tstruct _json_field noattr)))
                    (Ty.Tstruct _json_field noattr)) _sub
                  (tptr (Ty.Tstruct _json_field noattr)))
                (Expr.Ecast (Expr.Econst_int (Integers.Int.repr 0) tint)
                  (tptr tvoid)))
              (Stmt.Ssequence
                (Stmt.Sassign
                  (Expr.Efield
                    (Expr.Ederef
                      (Expr.Ebinop Binop.Oadd
                        (Expr.Evar _entry (tarray (Ty.Tstruct _json_field noattr) 2))
                        (Expr.Econst_int (Integers.Int.repr 0) tint)
                        (tptr (Ty.Tstruct _json_field noattr)))
                      (Ty.Tstruct _json_field noattr)) _n_sub tulong)
                  (Expr.Econst_int (Integers.Int.repr 0) tint))
                (Stmt.Ssequence
                  (Stmt.Sassign
                    (Expr.Efield
                      (Expr.Ederef
                        (Expr.Ebinop Binop.Oadd
                          (Expr.Evar _entry (tarray (Ty.Tstruct _json_field noattr) 2))
                          (Expr.Econst_int (Integers.Int.repr 1) tint)
                          (tptr (Ty.Tstruct _json_field noattr)))
                        (Ty.Tstruct _json_field noattr)) _key (tptr tuchar))
                    (Expr.Evar ___stringlit_2 (tarray tuchar 15)))
                  (Stmt.Ssequence
                    (Stmt.Sassign
                      (Expr.Efield
                        (Expr.Ederef
                          (Expr.Ebinop Binop.Oadd
                            (Expr.Evar _entry (tarray (Ty.Tstruct _json_field noattr) 2))
                            (Expr.Econst_int (Integers.Int.repr 1) tint)
                            (tptr (Ty.Tstruct _json_field noattr)))
                          (Ty.Tstruct _json_field noattr)) _type tint)
                      (Expr.Econst_int (Integers.Int.repr 0) tint))
                    (Stmt.Ssequence
                      (Stmt.Sassign
                        (Expr.Efield
                          (Expr.Ederef
                            (Expr.Ebinop Binop.Oadd
                              (Expr.Evar _entry (tarray (Ty.Tstruct _json_field noattr) 2))
                              (Expr.Econst_int (Integers.Int.repr 1) tint)
                              (tptr (Ty.Tstruct _json_field noattr)))
                            (Ty.Tstruct _json_field noattr)) _dst
                          (tptr tvoid))
                        (Expr.Efield
                          (Expr.Ederef
                            (Expr.Etempvar _u (tptr (Ty.Tstruct _upatches_ctx noattr)))
                            (Ty.Tstruct _upatches_ctx noattr)) _payload_hex
                          (tarray tuchar 65)))
                      (Stmt.Ssequence
                        (Stmt.Sassign
                          (Expr.Efield
                            (Expr.Ederef
                              (Expr.Ebinop Binop.Oadd
                                (Expr.Evar _entry (tarray (Ty.Tstruct _json_field noattr) 2))
                                (Expr.Econst_int (Integers.Int.repr 1) tint)
                                (tptr (Ty.Tstruct _json_field noattr)))
                              (Ty.Tstruct _json_field noattr)) _dst_cap
                            tulong) (Expr.Esizeof (tarray tuchar 65) tulong))
                        (Stmt.Ssequence
                          (Stmt.Sassign
                            (Expr.Efield
                              (Expr.Ederef
                                (Expr.Ebinop Binop.Oadd
                                  (Expr.Evar _entry (tarray (Ty.Tstruct _json_field noattr) 2))
                                  (Expr.Econst_int (Integers.Int.repr 1) tint)
                                  (tptr (Ty.Tstruct _json_field noattr)))
                                (Ty.Tstruct _json_field noattr)) _seen tint)
                            (Expr.Econst_int (Integers.Int.repr 0) tint))
                          (Stmt.Ssequence
                            (Stmt.Sassign
                              (Expr.Efield
                                (Expr.Ederef
                                  (Expr.Ebinop Binop.Oadd
                                    (Expr.Evar _entry (tarray (Ty.Tstruct _json_field noattr) 2))
                                    (Expr.Econst_int (Integers.Int.repr 1) tint)
                                    (tptr (Ty.Tstruct _json_field noattr)))
                                  (Ty.Tstruct _json_field noattr)) _sub
                                (tptr (Ty.Tstruct _json_field noattr)))
                              (Expr.Ecast
                                (Expr.Econst_int (Integers.Int.repr 0) tint)
                                (tptr tvoid)))
                            (Stmt.Ssequence
                              (Stmt.Sassign
                                (Expr.Efield
                                  (Expr.Ederef
                                    (Expr.Ebinop Binop.Oadd
                                      (Expr.Evar _entry (tarray (Ty.Tstruct _json_field noattr) 2))
                                      (Expr.Econst_int (Integers.Int.repr 1) tint)
                                      (tptr (Ty.Tstruct _json_field noattr)))
                                    (Ty.Tstruct _json_field noattr)) _n_sub
                                  tulong)
                                (Expr.Econst_int (Integers.Int.repr 0) tint))
                              (Stmt.Ssequence
                                (Stmt.Sassign
                                  (Expr.Efield
                                    (Expr.Evar _entries (Ty.Tstruct _upatches_set noattr))
                                    _u
                                    (tptr (Ty.Tstruct _upatches_ctx noattr)))
                                  (Expr.Etempvar _u (tptr (Ty.Tstruct _upatches_ctx noattr))))
                                (Stmt.Ssequence
                                  (Stmt.Sassign
                                    (Expr.Efield
                                      (Expr.Evar _entries (Ty.Tstruct _upatches_set noattr))
                                      _entry
                                      (tptr (Ty.Tstruct _json_field noattr)))
                                    (Expr.Evar _entry (tarray (Ty.Tstruct _json_field noattr) 2)))
                                  (Stmt.Ssequence
                                    (Stmt.Sassign
                                      (Expr.Efield
                                        (Expr.Evar _set (Ty.Tstruct _json_array noattr))
                                        _on_elem
                                        (tptr (Ty.Tfunction [(tptr tvoid)]
                                                tint cc_default)))
                                      (Expr.Evar _upatches_set_entry 
                                      (Ty.Tfunction [(tptr tvoid)] tint
                                        cc_default)))
                                    (Stmt.Ssequence
                                      (Stmt.Sassign
                                        (Expr.Efield
                                          (Expr.Evar _set (Ty.Tstruct _json_array noattr))
                                          _ctx (tptr tvoid))
                                        (Expr.Eaddrof
                                          (Expr.Evar _entries (Ty.Tstruct _upatches_set noattr))
                                          (tptr (Ty.Tstruct _upatches_set noattr))))
                                      (Stmt.Ssequence
                                        (Stmt.Sassign
                                          (Expr.Efield
                                            (Expr.Ederef
                                              (Expr.Ebinop Binop.Oadd
                                                (Expr.Evar _f (tarray (Ty.Tstruct _json_field noattr) 3))
                                                (Expr.Econst_int (Integers.Int.repr 0) tint)
                                                (tptr (Ty.Tstruct _json_field noattr)))
                                              (Ty.Tstruct _json_field noattr))
                                            _key (tptr tuchar))
                                          (Expr.Evar ___stringlit_3 (tarray tuchar 5)))
                                        (Stmt.Ssequence
                                          (Stmt.Sassign
                                            (Expr.Efield
                                              (Expr.Ederef
                                                (Expr.Ebinop Binop.Oadd
                                                  (Expr.Evar _f (tarray (Ty.Tstruct _json_field noattr) 3))
                                                  (Expr.Econst_int (Integers.Int.repr 0) tint)
                                                  (tptr (Ty.Tstruct _json_field noattr)))
                                                (Ty.Tstruct _json_field noattr))
                                              _type tint)
                                            (Expr.Econst_int (Integers.Int.repr 0) tint))
                                          (Stmt.Ssequence
                                            (Stmt.Sassign
                                              (Expr.Efield
                                                (Expr.Ederef
                                                  (Expr.Ebinop Binop.Oadd
                                                    (Expr.Evar _f (tarray (Ty.Tstruct _json_field noattr) 3))
                                                    (Expr.Econst_int (Integers.Int.repr 0) tint)
                                                    (tptr (Ty.Tstruct _json_field noattr)))
                                                  (Ty.Tstruct _json_field noattr))
                                                _dst (tptr tvoid))
                                              (Expr.Evar _type (tarray tuchar 32)))
                                            (Stmt.Ssequence
                                              (Stmt.Sassign
                                                (Expr.Efield
                                                  (Expr.Ederef
                                                    (Expr.Ebinop Binop.Oadd
                                                      (Expr.Evar _f (tarray (Ty.Tstruct _json_field noattr) 3))
                                                      (Expr.Econst_int (Integers.Int.repr 0) tint)
                                                      (tptr (Ty.Tstruct _json_field noattr)))
                                                    (Ty.Tstruct _json_field noattr))
                                                  _dst_cap tulong)
                                                (Expr.Esizeof (tarray tuchar 32) tulong))
                                              (Stmt.Ssequence
                                                (Stmt.Sassign
                                                  (Expr.Efield
                                                    (Expr.Ederef
                                                      (Expr.Ebinop Binop.Oadd
                                                        (Expr.Evar _f (tarray (Ty.Tstruct _json_field noattr) 3))
                                                        (Expr.Econst_int (Integers.Int.repr 0) tint)
                                                        (tptr (Ty.Tstruct _json_field noattr)))
                                                      (Ty.Tstruct _json_field noattr))
                                                    _seen tint)
                                                  (Expr.Econst_int (Integers.Int.repr 0) tint))
                                                (Stmt.Ssequence
                                                  (Stmt.Sassign
                                                    (Expr.Efield
                                                      (Expr.Ederef
                                                        (Expr.Ebinop Binop.Oadd
                                                          (Expr.Evar _f (tarray (Ty.Tstruct _json_field noattr) 3))
                                                          (Expr.Econst_int (Integers.Int.repr 0) tint)
                                                          (tptr (Ty.Tstruct _json_field noattr)))
                                                        (Ty.Tstruct _json_field noattr))
                                                      _sub
                                                      (tptr (Ty.Tstruct _json_field noattr)))
                                                    (Expr.Ecast
                                                      (Expr.Econst_int (Integers.Int.repr 0) tint)
                                                      (tptr tvoid)))
                                                  (Stmt.Ssequence
                                                    (Stmt.Sassign
                                                      (Expr.Efield
                                                        (Expr.Ederef
                                                          (Expr.Ebinop Binop.Oadd
                                                            (Expr.Evar _f (tarray (Ty.Tstruct _json_field noattr) 3))
                                                            (Expr.Econst_int (Integers.Int.repr 0) tint)
                                                            (tptr (Ty.Tstruct _json_field noattr)))
                                                          (Ty.Tstruct _json_field noattr))
                                                        _n_sub tulong)
                                                      (Expr.Econst_int (Integers.Int.repr 0) tint))
                                                    (Stmt.Ssequence
                                                      (Stmt.Ssequence
                                                        (Stmt.Sifthenelse (Expr.Etempvar _is_init tbool)
                                                          (Stmt.Sset _t'1
                                                            (Expr.Ecast
                                                              (Expr.Evar ___stringlit_4 (tarray tuchar 4))
                                                              (tptr tvoid)))
                                                          (Stmt.Sset _t'1
                                                            (Expr.Ecast
                                                              (Expr.Ecast
                                                                (Expr.Econst_int (Integers.Int.repr 0) tint)
                                                                (tptr tvoid))
                                                              (tptr tvoid))))
                                                        (Stmt.Sassign
                                                          (Expr.Efield
                                                            (Expr.Ederef
                                                              (Expr.Ebinop Binop.Oadd
                                                                (Expr.Evar _f (tarray (Ty.Tstruct _json_field noattr) 3))
                                                                (Expr.Econst_int (Integers.Int.repr 1) tint)
                                                                (tptr (Ty.Tstruct _json_field noattr)))
                                                              (Ty.Tstruct _json_field noattr))
                                                            _key
                                                            (tptr tuchar))
                                                          (Expr.Etempvar _t'1 (tptr tvoid))))
                                                      (Stmt.Ssequence
                                                        (Stmt.Sassign
                                                          (Expr.Efield
                                                            (Expr.Ederef
                                                              (Expr.Ebinop Binop.Oadd
                                                                (Expr.Evar _f (tarray (Ty.Tstruct _json_field noattr) 3))
                                                                (Expr.Econst_int (Integers.Int.repr 1) tint)
                                                                (tptr (Ty.Tstruct _json_field noattr)))
                                                              (Ty.Tstruct _json_field noattr))
                                                            _type tint)
                                                          (Expr.Econst_int (Integers.Int.repr 4) tint))
                                                        (Stmt.Ssequence
                                                          (Stmt.Sassign
                                                            (Expr.Efield
                                                              (Expr.Ederef
                                                                (Expr.Ebinop Binop.Oadd
                                                                  (Expr.Evar _f (tarray (Ty.Tstruct _json_field noattr) 3))
                                                                  (Expr.Econst_int (Integers.Int.repr 1) tint)
                                                                  (tptr (Ty.Tstruct _json_field noattr)))
                                                                (Ty.Tstruct _json_field noattr))
                                                              _dst
                                                              (tptr tvoid))
                                                            (Expr.Eaddrof
                                                              (Expr.Evar _set (Ty.Tstruct _json_array noattr))
                                                              (tptr (Ty.Tstruct _json_array noattr))))
                                                          (Stmt.Ssequence
                                                            (Stmt.Sassign
                                                              (Expr.Efield
                                                                (Expr.Ederef
                                                                  (Expr.Ebinop Binop.Oadd
                                                                    (Expr.Evar _f (tarray (Ty.Tstruct _json_field noattr) 3))
                                                                    (Expr.Econst_int (Integers.Int.repr 1) tint)
                                                                    (tptr (Ty.Tstruct _json_field noattr)))
                                                                  (Ty.Tstruct _json_field noattr))
                                                                _dst_cap
                                                                tulong)
                                                              (Expr.Econst_int (Integers.Int.repr 0) tint))
                                                            (Stmt.Ssequence
                                                              (Stmt.Sassign
                                                                (Expr.Efield
                                                                  (Expr.Ederef
                                                                    (Expr.Ebinop Binop.Oadd
                                                                    (Expr.Evar _f (tarray (Ty.Tstruct _json_field noattr) 3))
                                                                    (Expr.Econst_int (Integers.Int.repr 1) tint)
                                                                    (tptr (Ty.Tstruct _json_field noattr)))
                                                                    (Ty.Tstruct _json_field noattr))
                                                                  _seen tint)
                                                                (Expr.Econst_int (Integers.Int.repr 0) tint))
                                                              (Stmt.Ssequence
                                                                (Stmt.Sassign
                                                                  (Expr.Efield
                                                                    (Expr.Ederef
                                                                    (Expr.Ebinop Binop.Oadd
                                                                    (Expr.Evar _f (tarray (Ty.Tstruct _json_field noattr) 3))
                                                                    (Expr.Econst_int (Integers.Int.repr 1) tint)
                                                                    (tptr (Ty.Tstruct _json_field noattr)))
                                                                    (Ty.Tstruct _json_field noattr))
                                                                    _sub
                                                                    (tptr (Ty.Tstruct _json_field noattr)))
                                                                  (Expr.Evar _entry (tarray (Ty.Tstruct _json_field noattr) 2)))
                                                                (Stmt.Ssequence
                                                                  (Stmt.Sassign
                                                                    (Expr.Efield
                                                                    (Expr.Ederef
                                                                    (Expr.Ebinop Binop.Oadd
                                                                    (Expr.Evar _f (tarray (Ty.Tstruct _json_field noattr) 3))
                                                                    (Expr.Econst_int (Integers.Int.repr 1) tint)
                                                                    (tptr (Ty.Tstruct _json_field noattr)))
                                                                    (Ty.Tstruct _json_field noattr))
                                                                    _n_sub
                                                                    tulong)
                                                                    (Expr.Ebinop Binop.Odiv
                                                                    (Expr.Esizeof (tarray (Ty.Tstruct _json_field noattr) 2) tulong)
                                                                    (Expr.Esizeof (Ty.Tstruct _json_field noattr) tulong)
                                                                    tulong))
                                                                  (Stmt.Ssequence
                                                                    (Stmt.Sassign
                                                                    (Expr.Efield
                                                                    (Expr.Ederef
                                                                    (Expr.Ebinop Binop.Oadd
                                                                    (Expr.Evar _f (tarray (Ty.Tstruct _json_field noattr) 3))
                                                                    (Expr.Econst_int (Integers.Int.repr 2) tint)
                                                                    (tptr (Ty.Tstruct _json_field noattr)))
                                                                    (Ty.Tstruct _json_field noattr))
                                                                    _key
                                                                    (tptr tuchar))
                                                                    (Expr.Evar ___stringlit_5 (tarray tuchar 7)))
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Sassign
                                                                    (Expr.Efield
                                                                    (Expr.Ederef
                                                                    (Expr.Ebinop Binop.Oadd
                                                                    (Expr.Evar _f (tarray (Ty.Tstruct _json_field noattr) 3))
                                                                    (Expr.Econst_int (Integers.Int.repr 2) tint)
                                                                    (tptr (Ty.Tstruct _json_field noattr)))
                                                                    (Ty.Tstruct _json_field noattr))
                                                                    _type
                                                                    tint)
                                                                    (Expr.Econst_int (Integers.Int.repr 3) tint))
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Sassign
                                                                    (Expr.Efield
                                                                    (Expr.Ederef
                                                                    (Expr.Ebinop Binop.Oadd
                                                                    (Expr.Evar _f (tarray (Ty.Tstruct _json_field noattr) 3))
                                                                    (Expr.Econst_int (Integers.Int.repr 2) tint)
                                                                    (tptr (Ty.Tstruct _json_field noattr)))
                                                                    (Ty.Tstruct _json_field noattr))
                                                                    _dst
                                                                    (tptr tvoid))
                                                                    (Expr.Ecast
                                                                    (Expr.Econst_int (Integers.Int.repr 0) tint)
                                                                    (tptr tvoid)))
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Sassign
                                                                    (Expr.Efield
                                                                    (Expr.Ederef
                                                                    (Expr.Ebinop Binop.Oadd
                                                                    (Expr.Evar _f (tarray (Ty.Tstruct _json_field noattr) 3))
                                                                    (Expr.Econst_int (Integers.Int.repr 2) tint)
                                                                    (tptr (Ty.Tstruct _json_field noattr)))
                                                                    (Ty.Tstruct _json_field noattr))
                                                                    _dst_cap
                                                                    tulong)
                                                                    (Expr.Econst_int (Integers.Int.repr 0) tint))
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Sassign
                                                                    (Expr.Efield
                                                                    (Expr.Ederef
                                                                    (Expr.Ebinop Binop.Oadd
                                                                    (Expr.Evar _f (tarray (Ty.Tstruct _json_field noattr) 3))
                                                                    (Expr.Econst_int (Integers.Int.repr 2) tint)
                                                                    (tptr (Ty.Tstruct _json_field noattr)))
                                                                    (Ty.Tstruct _json_field noattr))
                                                                    _seen
                                                                    tint)
                                                                    (Expr.Econst_int (Integers.Int.repr 0) tint))
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Sassign
                                                                    (Expr.Efield
                                                                    (Expr.Ederef
                                                                    (Expr.Ebinop Binop.Oadd
                                                                    (Expr.Evar _f (tarray (Ty.Tstruct _json_field noattr) 3))
                                                                    (Expr.Econst_int (Integers.Int.repr 2) tint)
                                                                    (tptr (Ty.Tstruct _json_field noattr)))
                                                                    (Ty.Tstruct _json_field noattr))
                                                                    _sub
                                                                    (tptr (Ty.Tstruct _json_field noattr)))
                                                                    (Expr.Evar _entry (tarray (Ty.Tstruct _json_field noattr) 2)))
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Sassign
                                                                    (Expr.Efield
                                                                    (Expr.Ederef
                                                                    (Expr.Ebinop Binop.Oadd
                                                                    (Expr.Evar _f (tarray (Ty.Tstruct _json_field noattr) 3))
                                                                    (Expr.Econst_int (Integers.Int.repr 2) tint)
                                                                    (tptr (Ty.Tstruct _json_field noattr)))
                                                                    (Ty.Tstruct _json_field noattr))
                                                                    _n_sub
                                                                    tulong)
                                                                    (Expr.Ebinop Binop.Odiv
                                                                    (Expr.Esizeof (tarray (Ty.Tstruct _json_field noattr) 2) tulong)
                                                                    (Expr.Esizeof (Ty.Tstruct _json_field noattr) tulong)
                                                                    tulong))
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Sassign
                                                                    (Expr.Ederef
                                                                    (Expr.Ebinop Binop.Oadd
                                                                    (Expr.Efield
                                                                    (Expr.Ederef
                                                                    (Expr.Etempvar _u (tptr (Ty.Tstruct _upatches_ctx noattr)))
                                                                    (Ty.Tstruct _upatches_ctx noattr))
                                                                    _name
                                                                    (tarray tuchar 257))
                                                                    (Expr.Econst_int (Integers.Int.repr 0) tint)
                                                                    (tptr tuchar))
                                                                    tuchar)
                                                                    (Expr.Econst_int (Integers.Int.repr 0) tint))
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Sassign
                                                                    (Expr.Ederef
                                                                    (Expr.Ebinop Binop.Oadd
                                                                    (Expr.Efield
                                                                    (Expr.Ederef
                                                                    (Expr.Etempvar _u (tptr (Ty.Tstruct _upatches_ctx noattr)))
                                                                    (Ty.Tstruct _upatches_ctx noattr))
                                                                    _payload_hex
                                                                    (tarray tuchar 65))
                                                                    (Expr.Econst_int (Integers.Int.repr 0) tint)
                                                                    (tptr tuchar))
                                                                    tuchar)
                                                                    (Expr.Econst_int (Integers.Int.repr 0) tint))
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Sassign
                                                                    (Expr.Ederef
                                                                    (Expr.Ebinop Binop.Oadd
                                                                    (Expr.Evar _type (tarray tuchar 32))
                                                                    (Expr.Econst_int (Integers.Int.repr 0) tint)
                                                                    (tptr tuchar))
                                                                    tuchar)
                                                                    (Expr.Econst_int (Integers.Int.repr 0) tint))
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Sifthenelse (Expr.Etempvar _is_init tbool)
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Sset _t'16
                                                                    (Expr.Efield
                                                                    (Expr.Ederef
                                                                    (Expr.Etempvar _u (tptr (Ty.Tstruct _upatches_ctx noattr)))
                                                                    (Ty.Tstruct _upatches_ctx noattr))
                                                                    _cb
                                                                    (tptr 
                                                                    (Ty.Tfunction
                                                                    [tint,
                                                                    (tptr tuchar),
                                                                    (tptr tuchar),
                                                                    (tptr tvoid)]
                                                                    tint
                                                                    cc_default))))
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Sset _t'17
                                                                    (Expr.Efield
                                                                    (Expr.Ederef
                                                                    (Expr.Etempvar _u (tptr (Ty.Tstruct _upatches_ctx noattr)))
                                                                    (Ty.Tstruct _upatches_ctx noattr))
                                                                    _ctx
                                                                    (tptr tvoid)))
                                                                    (Stmt.Scall (some _t'2)
                                                                    (Expr.Etempvar _t'16 (tptr 
                                                                    (Ty.Tfunction
                                                                    [tint,
                                                                    (tptr tuchar),
                                                                    (tptr tuchar),
                                                                    (tptr tvoid)]
                                                                    tint
                                                                    cc_default)))
                                                                    [(Expr.Econst_int (Integers.Int.repr 0) tint),
                                                                    (Expr.Ecast
                                                                    (Expr.Econst_int (Integers.Int.repr 0) tint)
                                                                    (tptr tvoid)),
                                                                    (Expr.Ecast
                                                                    (Expr.Econst_int (Integers.Int.repr 0) tint)
                                                                    (tptr tvoid)),
                                                                    (Expr.Etempvar _t'17 (tptr tvoid))])))
                                                                    (Stmt.Sset _ret
                                                                    (Expr.Etempvar _t'2 tint)))
                                                                    (Stmt.Sifthenelse (Expr.Etempvar _ret tint)
                                                                    (Stmt.Sreturn (some (Expr.Etempvar _ret tint)))
                                                                    Stmt.Sskip))
                                                                    Stmt.Sskip)
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Scall (some _t'4)
                                                                    (Expr.Evar _json_parse 
                                                                    (Ty.Tfunction
                                                                    [(tptr tuchar),
                                                                    tulong,
                                                                    (tptr (Ty.Tstruct _json_field noattr)),
                                                                    tulong]
                                                                    tint
                                                                    cc_default))
                                                                    [(Expr.Etempvar _line (tptr tuchar)),
                                                                    (Expr.Etempvar _len tulong),
                                                                    (Expr.Evar _f (tarray (Ty.Tstruct _json_field noattr) 3)),
                                                                    (Expr.Ebinop Binop.Odiv
                                                                    (Expr.Esizeof (tarray (Ty.Tstruct _json_field noattr) 3) tulong)
                                                                    (Expr.Esizeof (Ty.Tstruct _json_field noattr) tulong)
                                                                    tulong)])
                                                                    (Stmt.Sifthenelse (Expr.Etempvar _t'4 tint)
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Sset _t'14
                                                                    (Expr.Efield
                                                                    (Expr.Ederef
                                                                    (Expr.Etempvar _u (tptr (Ty.Tstruct _upatches_ctx noattr)))
                                                                    (Ty.Tstruct _upatches_ctx noattr))
                                                                    _ret
                                                                    tint))
                                                                    (Stmt.Sifthenelse (Expr.Etempvar _t'14 tint)
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Sset _t'15
                                                                    (Expr.Efield
                                                                    (Expr.Ederef
                                                                    (Expr.Etempvar _u (tptr (Ty.Tstruct _upatches_ctx noattr)))
                                                                    (Ty.Tstruct _upatches_ctx noattr))
                                                                    _ret
                                                                    tint))
                                                                    (Stmt.Sset _t'3
                                                                    (Expr.Ecast
                                                                    (Expr.Etempvar _t'15 tint)
                                                                    tint)))
                                                                    (Stmt.Sset _t'3
                                                                    (Expr.Ecast
                                                                    (Expr.Eunop Unop.Oneg
                                                                    (Expr.Econst_int (Integers.Int.repr 22) tint)
                                                                    tint)
                                                                    tint))))
                                                                    (Stmt.Sreturn (some (Expr.Etempvar _t'3 tint))))
                                                                    Stmt.Sskip))
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Sifthenelse (Expr.Etempvar _is_init tbool)
                                                                    (Stmt.Sreturn (some (Expr.Econst_int (Integers.Int.repr 0) tint)))
                                                                    Stmt.Sskip)
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Scall (some _t'5)
                                                                    (Expr.Evar _eventlog_upatch_record_parse 
                                                                    (Ty.Tfunction
                                                                    [(tptr tuchar),
                                                                    (tptr tuint),
                                                                    (tptr tbool)]
                                                                    tbool
                                                                    cc_default))
                                                                    [(Expr.Evar _type (tarray tuchar 32)),
                                                                    (Expr.Eaddrof
                                                                    (Expr.Evar _payload_type tuint)
                                                                    (tptr tuint)),
                                                                    (Expr.Eaddrof
                                                                    (Expr.Evar _load tbool)
                                                                    (tptr tbool))])
                                                                    (Stmt.Sifthenelse 
                                                                    (Expr.Eunop Unop.Onotbool
                                                                    (Expr.Etempvar _t'5 tbool)
                                                                    tint)
                                                                    (Stmt.Sreturn (some (Expr.Econst_int (Integers.Int.repr 0) tint)))
                                                                    Stmt.Sskip))
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Sset _t'13
                                                                    (Expr.Efield
                                                                    (Expr.Ederef
                                                                    (Expr.Ebinop Binop.Oadd
                                                                    (Expr.Evar _f (tarray (Ty.Tstruct _json_field noattr) 3))
                                                                    (Expr.Econst_int (Integers.Int.repr 2) tint)
                                                                    (tptr (Ty.Tstruct _json_field noattr)))
                                                                    (Ty.Tstruct _json_field noattr))
                                                                    _seen
                                                                    tint))
                                                                    (Stmt.Sifthenelse 
                                                                    (Expr.Eunop Unop.Onotbool
                                                                    (Expr.Etempvar _t'13 tint)
                                                                    tint)
                                                                    (Stmt.Sset _t'6
                                                                    (Expr.Econst_int (Integers.Int.repr 1) tint))
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Scall (some _t'7)
                                                                    (Expr.Evar _upatch_member_valid 
                                                                    (Ty.Tfunction
                                                                    [(tptr tuchar),
                                                                    (tptr tuchar)]
                                                                    tbool
                                                                    cc_default))
                                                                    [(Expr.Efield
                                                                    (Expr.Ederef
                                                                    (Expr.Etempvar _u (tptr (Ty.Tstruct _upatches_ctx noattr)))
                                                                    (Ty.Tstruct _upatches_ctx noattr))
                                                                    _name
                                                                    (tarray tuchar 257)),
                                                                    (Expr.Efield
                                                                    (Expr.Ederef
                                                                    (Expr.Etempvar _u (tptr (Ty.Tstruct _upatches_ctx noattr)))
                                                                    (Ty.Tstruct _upatches_ctx noattr))
                                                                    _payload_hex
                                                                    (tarray tuchar 65))])
                                                                    (Stmt.Sset _t'6
                                                                    (Expr.Ecast
                                                                    (Expr.Eunop Unop.Onotbool
                                                                    (Expr.Etempvar _t'7 tbool)
                                                                    tint)
                                                                    tbool)))))
                                                                    (Stmt.Sifthenelse (Expr.Etempvar _t'6 tint)
                                                                    (Stmt.Sreturn (some 
                                                                    (Expr.Eunop Unop.Oneg
                                                                    (Expr.Econst_int (Integers.Int.repr 22) tint)
                                                                    tint)))
                                                                    Stmt.Sskip))
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Sset _t'12
                                                                    (Expr.Evar _load tbool))
                                                                    (Stmt.Sifthenelse (Expr.Etempvar _t'12 tbool)
                                                                    (Stmt.Sset _t'8
                                                                    (Expr.Ecast
                                                                    (Expr.Econst_int (Integers.Int.repr 1) tint)
                                                                    tint))
                                                                    (Stmt.Sset _t'8
                                                                    (Expr.Ecast
                                                                    (Expr.Econst_int (Integers.Int.repr 2) tint)
                                                                    tint))))
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Sset _t'10
                                                                    (Expr.Efield
                                                                    (Expr.Ederef
                                                                    (Expr.Etempvar _u (tptr (Ty.Tstruct _upatches_ctx noattr)))
                                                                    (Ty.Tstruct _upatches_ctx noattr))
                                                                    _cb
                                                                    (tptr 
                                                                    (Ty.Tfunction
                                                                    [tint,
                                                                    (tptr tuchar),
                                                                    (tptr tuchar),
                                                                    (tptr tvoid)]
                                                                    tint
                                                                    cc_default))))
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Sset _t'11
                                                                    (Expr.Efield
                                                                    (Expr.Ederef
                                                                    (Expr.Etempvar _u (tptr (Ty.Tstruct _upatches_ctx noattr)))
                                                                    (Ty.Tstruct _upatches_ctx noattr))
                                                                    _ctx
                                                                    (tptr tvoid)))
                                                                    (Stmt.Scall (some _t'9)
                                                                    (Expr.Etempvar _t'10 (tptr 
                                                                    (Ty.Tfunction
                                                                    [tint,
                                                                    (tptr tuchar),
                                                                    (tptr tuchar),
                                                                    (tptr tvoid)]
                                                                    tint
                                                                    cc_default)))
                                                                    [(Expr.Etempvar _t'8 tint),
                                                                    (Expr.Efield
                                                                    (Expr.Ederef
                                                                    (Expr.Etempvar _u (tptr (Ty.Tstruct _upatches_ctx noattr)))
                                                                    (Ty.Tstruct _upatches_ctx noattr))
                                                                    _name
                                                                    (tarray tuchar 257)),
                                                                    (Expr.Efield
                                                                    (Expr.Ederef
                                                                    (Expr.Etempvar _u (tptr (Ty.Tstruct _upatches_ctx noattr)))
                                                                    (Ty.Tstruct _upatches_ctx noattr))
                                                                    _payload_hex
                                                                    (tarray tuchar 65)),
                                                                    (Expr.Etempvar _t'11 (tptr tvoid))]))))
                                                                    (Stmt.Sreturn (some (Expr.Etempvar _t'9 tint))))))))))))))))))))))))))))))))))))))))))))))))))))
}

def v_retain_line : GlobVar Ty := {
  gvar_info := (tptr (Ty.Tfunction
                       [(tptr tuchar), tulong, tbool, (tptr tvoid)] tint
                       cc_default)),
  gvar_init := [(InitData.Init_addrof _upatches_line (Integers.Ptrofs.repr 0))],
  gvar_readonly := false,
  gvar_volatile := false
}

def composites : List CompositeDef :=
[(CompositeDef.Composite _json_array SU.Struct
   [(Member.Member_plain _on_elem
      (tptr (Ty.Tfunction [(tptr tvoid)] tint cc_default))),
    (Member.Member_plain _ctx (tptr tvoid))]
   noattr),
 (CompositeDef.Composite _json_field SU.Struct
   [(Member.Member_plain _key (tptr tuchar)),
    (Member.Member_plain _type tint),
    (Member.Member_plain _dst (tptr tvoid)),
    (Member.Member_plain _dst_cap tulong), (Member.Member_plain _seen tint),
    (Member.Member_plain _sub (tptr (Ty.Tstruct _json_field noattr))),
    (Member.Member_plain _n_sub tulong)]
   noattr),
 (CompositeDef.Composite _upatches_ctx SU.Struct
   [(Member.Member_plain _cb
      (tptr (Ty.Tfunction [tint, (tptr tuchar), (tptr tuchar), (tptr tvoid)]
              tint cc_default))), (Member.Member_plain _ctx (tptr tvoid)),
    (Member.Member_plain _name (tarray tuchar 257)),
    (Member.Member_plain _payload_hex (tarray tuchar 65)),
    (Member.Member_plain _ret tint)]
   noattr),
 (CompositeDef.Composite _upatches_set SU.Struct
   [(Member.Member_plain _u (tptr (Ty.Tstruct _upatches_ctx noattr))),
    (Member.Member_plain _entry (tptr (Ty.Tstruct _json_field noattr)))]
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
 (___stringlit_1, GlobDef.Gvar v___stringlit_1),
 (___stringlit_2, GlobDef.Gvar v___stringlit_2),
 (___stringlit_5, GlobDef.Gvar v___stringlit_5),
 (___stringlit_3, GlobDef.Gvar v___stringlit_3),
 (___stringlit_4, GlobDef.Gvar v___stringlit_4),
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
 (_json_parse,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_external "json_parse"
                                   (mksignature
                                     [XType.Xptr, XType.Xlong, XType.Xptr,
                                      XType.Xlong] XType.Xint cc_default))
     [(tptr tuchar), tulong, (tptr (Ty.Tstruct _json_field noattr)), tulong]
     tint cc_default)),
 (_eventlog_upatch_record_parse,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_external "eventlog_upatch_record_parse"
                                   (mksignature
                                     [XType.Xptr, XType.Xptr, XType.Xptr]
                                     XType.Xbool cc_default))
     [(tptr tuchar), (tptr tuint), (tptr tbool)] tbool cc_default)),
 (_upatch_member_valid,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_external "upatch_member_valid"
                                   (mksignature [XType.Xptr, XType.Xptr]
                                     XType.Xbool cc_default))
     [(tptr tuchar), (tptr tuchar)] tbool cc_default)),
 (_upatches_set_entry, GlobDef.Gfun (FunDef.Internal f_upatches_set_entry)),
 (_upatches_line, GlobDef.Gfun (FunDef.Internal f_upatches_line)),
 (_retain_line, GlobDef.Gvar v_retain_line)]

def public_idents : List Ident :=
[_retain_line, _upatch_member_valid, _eventlog_upatch_record_parse,
 _json_parse, ___builtin_debug, ___builtin_write32_reversed,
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

end Eventlog_line

