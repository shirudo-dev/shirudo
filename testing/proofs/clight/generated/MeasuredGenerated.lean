-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import Clightdefs
open CC

namespace Measured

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
  def source_file : String := "/proofs/measured.c"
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
def _ctx : Ident := identOfString "ctx"
def _entries : Ident := identOfString "entries"
def _event : Ident := identOfString "event"
def _i : Ident := identOfString "i"
def _main : Ident := identOfString "main"
def _measured_entry : Ident := identOfString "measured_entry"
def _measured_event : Ident := identOfString "measured_event"
def _measured_holds : Ident := identOfString "measured_holds"
def _measured_set : Ident := identOfString "measured_set"
def _n : Ident := identOfString "n"
def _name : Ident := identOfString "name"
def _payload_hex : Ident := identOfString "payload_hex"
def _retain_event : Ident := identOfString "retain_event"
def _s : Ident := identOfString "s"
def _strcmp : Ident := identOfString "strcmp"
def _strscpy : Ident := identOfString "strscpy"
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

def f_measured_event : Function := {
  fn_return := tint,
  fn_callconv := cc_default,
  fn_params := [(_event, tint), (_name, (tptr tuchar)),
                (_payload_hex, (tptr tuchar)), (_ctx, (tptr tvoid))],
  fn_vars := [],
  fn_temps := [(_s, (tptr (Ty.Tstruct _measured_set noattr))), (_i, tulong),
               (_t'5, tlong), (_t'4, tint), (_t'3, tlong), (_t'2, tulong),
               (_t'1, tint), (_t'16, tulong),
               (_t'15, (tptr (Ty.Tstruct _measured_entry noattr))),
               (_t'14, tulong),
               (_t'13, (tptr (Ty.Tstruct _measured_entry noattr))),
               (_t'12, (tptr (Ty.Tstruct _measured_entry noattr))),
               (_t'11, tulong), (_t'10, tulong), (_t'9, tulong),
               (_t'8, tulong),
               (_t'7, (tptr (Ty.Tstruct _measured_entry noattr))),
               (_t'6, (tptr (Ty.Tstruct _measured_entry noattr)))],
  fn_body :=
(Stmt.Ssequence
  (Stmt.Sset _s (Expr.Etempvar _ctx (tptr tvoid)))
  (Stmt.Ssequence
    (Stmt.Sifthenelse (Expr.Ebinop Binop.Oeq (Expr.Etempvar _event tint)
                        (Expr.Econst_int (Integers.Int.repr 0) tint) tint)
      (Stmt.Ssequence
        (Stmt.Sassign
          (Expr.Efield
            (Expr.Ederef
              (Expr.Etempvar _s (tptr (Ty.Tstruct _measured_set noattr)))
              (Ty.Tstruct _measured_set noattr)) _n tulong)
          (Expr.Econst_int (Integers.Int.repr 0) tint))
        (Stmt.Sreturn (some (Expr.Econst_int (Integers.Int.repr 0) tint))))
      Stmt.Sskip)
    (Stmt.Ssequence
      (Stmt.Ssequence
        (Stmt.Sset _i
          (Expr.Ecast (Expr.Econst_int (Integers.Int.repr 0) tint) tulong))
        (Stmt.Sloop
          (Stmt.Ssequence
            (Stmt.Ssequence
              (Stmt.Sset _t'16
                (Expr.Efield
                  (Expr.Ederef
                    (Expr.Etempvar _s (tptr (Ty.Tstruct _measured_set noattr)))
                    (Ty.Tstruct _measured_set noattr)) _n tulong))
              (Stmt.Sifthenelse (Expr.Ebinop Binop.Olt
                                  (Expr.Etempvar _i tulong)
                                  (Expr.Etempvar _t'16 tulong) tint)
                Stmt.Sskip
                Stmt.Sbreak))
            (Stmt.Ssequence
              (Stmt.Ssequence
                (Stmt.Sset _t'15
                  (Expr.Efield
                    (Expr.Ederef
                      (Expr.Etempvar _s (tptr (Ty.Tstruct _measured_set noattr)))
                      (Ty.Tstruct _measured_set noattr)) _entries
                    (tptr (Ty.Tstruct _measured_entry noattr))))
                (Stmt.Scall (some _t'1)
                  (Expr.Evar _strcmp (Ty.Tfunction
                                       [(tptr tuchar), (tptr tuchar)] tint
                                       cc_default))
                  [(Expr.Efield
                     (Expr.Ederef
                       (Expr.Ebinop Binop.Oadd
                         (Expr.Etempvar _t'15 (tptr (Ty.Tstruct _measured_entry noattr)))
                         (Expr.Etempvar _i tulong)
                         (tptr (Ty.Tstruct _measured_entry noattr)))
                       (Ty.Tstruct _measured_entry noattr)) _name
                     (tarray tuchar 257)),
                   (Expr.Etempvar _name (tptr tuchar))]))
              (Stmt.Sifthenelse (Expr.Eunop Unop.Onotbool
                                  (Expr.Etempvar _t'1 tint) tint)
                Stmt.Sbreak
                Stmt.Sskip)))
          (Stmt.Sset _i
            (Expr.Ebinop Binop.Oadd (Expr.Etempvar _i tulong)
              (Expr.Econst_int (Integers.Int.repr 1) tint) tulong))))
      (Stmt.Ssequence
        (Stmt.Sifthenelse (Expr.Ebinop Binop.Oeq (Expr.Etempvar _event tint)
                            (Expr.Econst_int (Integers.Int.repr 2) tint)
                            tint)
          (Stmt.Ssequence
            (Stmt.Ssequence
              (Stmt.Sset _t'11
                (Expr.Efield
                  (Expr.Ederef
                    (Expr.Etempvar _s (tptr (Ty.Tstruct _measured_set noattr)))
                    (Ty.Tstruct _measured_set noattr)) _n tulong))
              (Stmt.Sifthenelse (Expr.Ebinop Binop.Olt
                                  (Expr.Etempvar _i tulong)
                                  (Expr.Etempvar _t'11 tulong) tint)
                (Stmt.Ssequence
                  (Stmt.Ssequence
                    (Stmt.Ssequence
                      (Stmt.Sset _t'14
                        (Expr.Efield
                          (Expr.Ederef
                            (Expr.Etempvar _s (tptr (Ty.Tstruct _measured_set noattr)))
                            (Ty.Tstruct _measured_set noattr)) _n tulong))
                      (Stmt.Sset _t'2
                        (Expr.Ecast
                          (Expr.Ebinop Binop.Osub
                            (Expr.Etempvar _t'14 tulong)
                            (Expr.Econst_int (Integers.Int.repr 1) tint)
                            tulong) tulong)))
                    (Stmt.Sassign
                      (Expr.Efield
                        (Expr.Ederef
                          (Expr.Etempvar _s (tptr (Ty.Tstruct _measured_set noattr)))
                          (Ty.Tstruct _measured_set noattr)) _n tulong)
                      (Expr.Etempvar _t'2 tulong)))
                  (Stmt.Ssequence
                    (Stmt.Sset _t'12
                      (Expr.Efield
                        (Expr.Ederef
                          (Expr.Etempvar _s (tptr (Ty.Tstruct _measured_set noattr)))
                          (Ty.Tstruct _measured_set noattr)) _entries
                        (tptr (Ty.Tstruct _measured_entry noattr))))
                    (Stmt.Ssequence
                      (Stmt.Sset _t'13
                        (Expr.Efield
                          (Expr.Ederef
                            (Expr.Etempvar _s (tptr (Ty.Tstruct _measured_set noattr)))
                            (Ty.Tstruct _measured_set noattr)) _entries
                          (tptr (Ty.Tstruct _measured_entry noattr))))
                      (Stmt.Sassign
                        (Expr.Ederef
                          (Expr.Ebinop Binop.Oadd
                            (Expr.Etempvar _t'12 (tptr (Ty.Tstruct _measured_entry noattr)))
                            (Expr.Etempvar _i tulong)
                            (tptr (Ty.Tstruct _measured_entry noattr)))
                          (Ty.Tstruct _measured_entry noattr))
                        (Expr.Ederef
                          (Expr.Ebinop Binop.Oadd
                            (Expr.Etempvar _t'13 (tptr (Ty.Tstruct _measured_entry noattr)))
                            (Expr.Etempvar _t'2 tulong)
                            (tptr (Ty.Tstruct _measured_entry noattr)))
                          (Ty.Tstruct _measured_entry noattr))))))
                Stmt.Sskip))
            (Stmt.Sreturn (some (Expr.Econst_int (Integers.Int.repr 0) tint))))
          Stmt.Sskip)
        (Stmt.Ssequence
          (Stmt.Ssequence
            (Stmt.Sset _t'8
              (Expr.Efield
                (Expr.Ederef
                  (Expr.Etempvar _s (tptr (Ty.Tstruct _measured_set noattr)))
                  (Ty.Tstruct _measured_set noattr)) _n tulong))
            (Stmt.Sifthenelse (Expr.Ebinop Binop.Oeq
                                (Expr.Etempvar _i tulong)
                                (Expr.Etempvar _t'8 tulong) tint)
              (Stmt.Ssequence
                (Stmt.Ssequence
                  (Stmt.Sset _t'10
                    (Expr.Efield
                      (Expr.Ederef
                        (Expr.Etempvar _s (tptr (Ty.Tstruct _measured_set noattr)))
                        (Ty.Tstruct _measured_set noattr)) _n tulong))
                  (Stmt.Sifthenelse (Expr.Ebinop Binop.Oeq
                                      (Expr.Etempvar _t'10 tulong)
                                      (Expr.Econst_int (Integers.Int.repr 4096) tint)
                                      tint)
                    (Stmt.Sreturn (some (Expr.Eunop Unop.Oneg
                                          (Expr.Econst_int (Integers.Int.repr 28) tint)
                                          tint)))
                    Stmt.Sskip))
                (Stmt.Ssequence
                  (Stmt.Sset _t'9
                    (Expr.Efield
                      (Expr.Ederef
                        (Expr.Etempvar _s (tptr (Ty.Tstruct _measured_set noattr)))
                        (Ty.Tstruct _measured_set noattr)) _n tulong))
                  (Stmt.Sassign
                    (Expr.Efield
                      (Expr.Ederef
                        (Expr.Etempvar _s (tptr (Ty.Tstruct _measured_set noattr)))
                        (Ty.Tstruct _measured_set noattr)) _n tulong)
                    (Expr.Ebinop Binop.Oadd (Expr.Etempvar _t'9 tulong)
                      (Expr.Econst_int (Integers.Int.repr 1) tint) tulong))))
              Stmt.Sskip))
          (Stmt.Ssequence
            (Stmt.Ssequence
              (Stmt.Ssequence
                (Stmt.Ssequence
                  (Stmt.Sset _t'7
                    (Expr.Efield
                      (Expr.Ederef
                        (Expr.Etempvar _s (tptr (Ty.Tstruct _measured_set noattr)))
                        (Ty.Tstruct _measured_set noattr)) _entries
                      (tptr (Ty.Tstruct _measured_entry noattr))))
                  (Stmt.Scall (some _t'3)
                    (Expr.Evar _strscpy (Ty.Tfunction
                                          [(tptr tuchar), (tptr tuchar),
                                           tulong] tlong cc_default))
                    [(Expr.Efield
                       (Expr.Ederef
                         (Expr.Ebinop Binop.Oadd
                           (Expr.Etempvar _t'7 (tptr (Ty.Tstruct _measured_entry noattr)))
                           (Expr.Etempvar _i tulong)
                           (tptr (Ty.Tstruct _measured_entry noattr)))
                         (Ty.Tstruct _measured_entry noattr)) _name
                       (tarray tuchar 257)),
                     (Expr.Etempvar _name (tptr tuchar)),
                     (Expr.Esizeof (tarray tuchar 257) tulong)]))
                (Stmt.Sifthenelse (Expr.Ebinop Binop.Olt
                                    (Expr.Etempvar _t'3 tlong)
                                    (Expr.Econst_int (Integers.Int.repr 0) tint)
                                    tint)
                  (Stmt.Sset _t'4
                    (Expr.Econst_int (Integers.Int.repr 1) tint))
                  (Stmt.Ssequence
                    (Stmt.Ssequence
                      (Stmt.Sset _t'6
                        (Expr.Efield
                          (Expr.Ederef
                            (Expr.Etempvar _s (tptr (Ty.Tstruct _measured_set noattr)))
                            (Ty.Tstruct _measured_set noattr)) _entries
                          (tptr (Ty.Tstruct _measured_entry noattr))))
                      (Stmt.Scall (some _t'5)
                        (Expr.Evar _strscpy (Ty.Tfunction
                                              [(tptr tuchar), (tptr tuchar),
                                               tulong] tlong cc_default))
                        [(Expr.Efield
                           (Expr.Ederef
                             (Expr.Ebinop Binop.Oadd
                               (Expr.Etempvar _t'6 (tptr (Ty.Tstruct _measured_entry noattr)))
                               (Expr.Etempvar _i tulong)
                               (tptr (Ty.Tstruct _measured_entry noattr)))
                             (Ty.Tstruct _measured_entry noattr))
                           _payload_hex (tarray tuchar 65)),
                         (Expr.Etempvar _payload_hex (tptr tuchar)),
                         (Expr.Esizeof (tarray tuchar 65) tulong)]))
                    (Stmt.Sset _t'4
                      (Expr.Ecast
                        (Expr.Ebinop Binop.Olt (Expr.Etempvar _t'5 tlong)
                          (Expr.Econst_int (Integers.Int.repr 0) tint) tint)
                        tbool)))))
              (Stmt.Sifthenelse (Expr.Etempvar _t'4 tint)
                (Stmt.Sreturn (some (Expr.Eunop Unop.Oneg
                                      (Expr.Econst_int (Integers.Int.repr 22) tint)
                                      tint)))
                Stmt.Sskip))
            (Stmt.Sreturn (some (Expr.Econst_int (Integers.Int.repr 0) tint)))))))))
}

def f_measured_holds : Function := {
  fn_return := tbool,
  fn_callconv := cc_default,
  fn_params := [(_s, (tptr (Ty.Tstruct _measured_set noattr))),
                (_name, (tptr tuchar)), (_payload_hex, (tptr tuchar))],
  fn_vars := [],
  fn_temps := [(_i, tulong), (_t'3, tint), (_t'2, tint), (_t'1, tint),
               (_t'6, tulong),
               (_t'5, (tptr (Ty.Tstruct _measured_entry noattr))),
               (_t'4, (tptr (Ty.Tstruct _measured_entry noattr)))],
  fn_body :=
(Stmt.Ssequence
  (Stmt.Ssequence
    (Stmt.Sset _i
      (Expr.Ecast (Expr.Econst_int (Integers.Int.repr 0) tint) tulong))
    (Stmt.Sloop
      (Stmt.Ssequence
        (Stmt.Ssequence
          (Stmt.Sset _t'6
            (Expr.Efield
              (Expr.Ederef
                (Expr.Etempvar _s (tptr (Ty.Tstruct _measured_set noattr)))
                (Ty.Tstruct _measured_set noattr)) _n tulong))
          (Stmt.Sifthenelse (Expr.Ebinop Binop.Olt (Expr.Etempvar _i tulong)
                              (Expr.Etempvar _t'6 tulong) tint)
            Stmt.Sskip
            Stmt.Sbreak))
        (Stmt.Ssequence
          (Stmt.Ssequence
            (Stmt.Ssequence
              (Stmt.Sset _t'5
                (Expr.Efield
                  (Expr.Ederef
                    (Expr.Etempvar _s (tptr (Ty.Tstruct _measured_set noattr)))
                    (Ty.Tstruct _measured_set noattr)) _entries
                  (tptr (Ty.Tstruct _measured_entry noattr))))
              (Stmt.Scall (some _t'1)
                (Expr.Evar _strcmp (Ty.Tfunction
                                     [(tptr tuchar), (tptr tuchar)] tint
                                     cc_default))
                [(Expr.Efield
                   (Expr.Ederef
                     (Expr.Ebinop Binop.Oadd
                       (Expr.Etempvar _t'5 (tptr (Ty.Tstruct _measured_entry noattr)))
                       (Expr.Etempvar _i tulong)
                       (tptr (Ty.Tstruct _measured_entry noattr)))
                     (Ty.Tstruct _measured_entry noattr)) _name
                   (tarray tuchar 257)), (Expr.Etempvar _name (tptr tuchar))]))
            (Stmt.Sifthenelse (Expr.Eunop Unop.Onotbool
                                (Expr.Etempvar _t'1 tint) tint)
              (Stmt.Ssequence
                (Stmt.Ssequence
                  (Stmt.Sset _t'4
                    (Expr.Efield
                      (Expr.Ederef
                        (Expr.Etempvar _s (tptr (Ty.Tstruct _measured_set noattr)))
                        (Ty.Tstruct _measured_set noattr)) _entries
                      (tptr (Ty.Tstruct _measured_entry noattr))))
                  (Stmt.Scall (some _t'3)
                    (Expr.Evar _strcmp (Ty.Tfunction
                                         [(tptr tuchar), (tptr tuchar)] tint
                                         cc_default))
                    [(Expr.Efield
                       (Expr.Ederef
                         (Expr.Ebinop Binop.Oadd
                           (Expr.Etempvar _t'4 (tptr (Ty.Tstruct _measured_entry noattr)))
                           (Expr.Etempvar _i tulong)
                           (tptr (Ty.Tstruct _measured_entry noattr)))
                         (Ty.Tstruct _measured_entry noattr)) _payload_hex
                       (tarray tuchar 65)),
                     (Expr.Etempvar _payload_hex (tptr tuchar))]))
                (Stmt.Sset _t'2
                  (Expr.Ecast
                    (Expr.Eunop Unop.Onotbool (Expr.Etempvar _t'3 tint) tint)
                    tbool)))
              (Stmt.Sset _t'2 (Expr.Econst_int (Integers.Int.repr 0) tint))))
          (Stmt.Sifthenelse (Expr.Etempvar _t'2 tint)
            (Stmt.Sreturn (some (Expr.Econst_int (Integers.Int.repr 1) tint)))
            Stmt.Sskip)))
      (Stmt.Sset _i
        (Expr.Ebinop Binop.Oadd (Expr.Etempvar _i tulong)
          (Expr.Econst_int (Integers.Int.repr 1) tint) tulong))))
  (Stmt.Sreturn (some (Expr.Econst_int (Integers.Int.repr 0) tint))))
}

def v_retain_event : GlobVar Ty := {
  gvar_info := (tptr (Ty.Tfunction
                       [tint, (tptr tuchar), (tptr tuchar), (tptr tvoid)]
                       tint cc_default)),
  gvar_init := [(InitData.Init_addrof _measured_event (Integers.Ptrofs.repr 0))],
  gvar_readonly := false,
  gvar_volatile := false
}

def composites : List CompositeDef :=
[(CompositeDef.Composite _measured_entry SU.Struct
   [(Member.Member_plain _name (tarray tuchar 257)),
    (Member.Member_plain _payload_hex (tarray tuchar 65))]
   noattr),
 (CompositeDef.Composite _measured_set SU.Struct
   [(Member.Member_plain _entries (tptr (Ty.Tstruct _measured_entry noattr))),
    (Member.Member_plain _n tulong)]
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
 (_strcmp,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_external "strcmp"
                                   (mksignature [XType.Xptr, XType.Xptr]
                                     XType.Xint cc_default))
     [(tptr tuchar), (tptr tuchar)] tint cc_default)),
 (_strscpy,
   GlobDef.Gfun (FunDef.External (ExtFun.EF_external "strscpy"
                                   (mksignature
                                     [XType.Xptr, XType.Xptr, XType.Xlong]
                                     XType.Xlong cc_default))
     [(tptr tuchar), (tptr tuchar), tulong] tlong cc_default)),
 (_measured_event, GlobDef.Gfun (FunDef.Internal f_measured_event)),
 (_measured_holds, GlobDef.Gfun (FunDef.Internal f_measured_holds)),
 (_retain_event, GlobDef.Gvar v_retain_event)]

def public_idents : List Ident :=
[_retain_event, _measured_holds, _strscpy, _strcmp, ___builtin_debug,
 ___builtin_write32_reversed, ___builtin_write16_reversed,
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

end Measured

