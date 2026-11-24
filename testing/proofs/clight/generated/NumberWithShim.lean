-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import Clightdefs
open CC

namespace Number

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
  def source_file : String := "/proofs/number.c"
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
def ___must_check_overflow : Ident := identOfString "__must_check_overflow"
def _a : Ident := identOfString "a"
def _b : Ident := identOfString "b"
def _base : Ident := identOfString "base"
def _c : Ident := identOfString "c"
def _clight_add_u64 : Ident := identOfString "clight_add_u64"
def _clight_mul_u64_u32 : Ident := identOfString "clight_mul_u64_u32"
def _d : Ident := identOfString "d"
def _d__1 : Ident := identOfString "d__1"
def _digit_value : Ident := identOfString "digit_value"
def _i : Ident := identOfString "i"
def _len : Ident := identOfString "len"
def _main : Ident := identOfString "main"
def _max : Ident := identOfString "max"
def _out : Ident := identOfString "out"
def _overflow : Ident := identOfString "overflow"
def _parse_base : Ident := identOfString "parse_base"
def _parse_u64 : Ident := identOfString "parse_u64"
def _parse_x64 : Ident := identOfString "parse_x64"
def _s : Ident := identOfString "s"
def _sum : Ident := identOfString "sum"
def _v : Ident := identOfString "v"
def _t'1 : Ident := (Positive.ofNat 128)
def _t'10 : Ident := (Positive.ofNat 137)
def _t'11 : Ident := (Positive.ofNat 138)
def _t'12 : Ident := (Positive.ofNat 139)
def _t'13 : Ident := (Positive.ofNat 140)
def _t'14 : Ident := (Positive.ofNat 141)
def _t'2 : Ident := (Positive.ofNat 129)
def _t'3 : Ident := (Positive.ofNat 130)
def _t'4 : Ident := (Positive.ofNat 131)
def _t'5 : Ident := (Positive.ofNat 132)
def _t'6 : Ident := (Positive.ofNat 133)
def _t'7 : Ident := (Positive.ofNat 134)
def _t'8 : Ident := (Positive.ofNat 135)
def _t'9 : Ident := (Positive.ofNat 136)

def f_clight_mul_u64_u32 : Function := {
  fn_return := tbool,
  fn_callconv := cc_default,
  fn_params := [(_a, tulong), (_b, tuint), (_out, (tptr tulong))],
  fn_vars := [],
  fn_temps := [(_t'1, tint)],
  fn_body :=
(Stmt.Ssequence
  (Stmt.Sassign (Expr.Ederef (Expr.Etempvar _out (tptr tulong)) tulong)
    (Expr.Ebinop Binop.Omul (Expr.Etempvar _a tulong)
      (Expr.Etempvar _b tuint) tulong))
  (Stmt.Ssequence
    (Stmt.Sifthenelse (Expr.Ebinop Binop.One (Expr.Etempvar _b tuint)
                        (Expr.Econst_int (Integers.Int.repr 0) tint) tint)
      (Stmt.Sset _t'1
        (Expr.Ecast
          (Expr.Ebinop Binop.Ogt (Expr.Etempvar _a tulong)
            (Expr.Ebinop Binop.Odiv
              (Expr.Eunop Unop.Onotint
                (Expr.Ecast (Expr.Econst_int (Integers.Int.repr 0) tint)
                  tulong) tulong) (Expr.Etempvar _b tuint) tulong) tint)
          tbool))
      (Stmt.Sset _t'1 (Expr.Econst_int (Integers.Int.repr 0) tint)))
    (Stmt.Sreturn (some (Expr.Etempvar _t'1 tint)))))
}

def f_clight_add_u64 : Function := {
  fn_return := tbool,
  fn_callconv := cc_default,
  fn_params := [(_a, tulong), (_b, tulong), (_out, (tptr tulong))],
  fn_vars := [],
  fn_temps := [(_sum, tulong)],
  fn_body :=
(Stmt.Ssequence
  (Stmt.Sset _sum
    (Expr.Ebinop Binop.Oadd (Expr.Etempvar _a tulong)
      (Expr.Etempvar _b tulong) tulong))
  (Stmt.Ssequence
    (Stmt.Sassign (Expr.Ederef (Expr.Etempvar _out (tptr tulong)) tulong)
      (Expr.Etempvar _sum tulong))
    (Stmt.Sreturn (some (Expr.Ebinop Binop.Olt (Expr.Etempvar _sum tulong)
                          (Expr.Etempvar _a tulong) tint)))))
}

def f___must_check_overflow : Function := {
  fn_return := tbool,
  fn_callconv := cc_default,
  fn_params := [(_overflow, tbool)],
  fn_vars := [],
  fn_temps := [],
  fn_body :=
(Stmt.Sreturn (some (Expr.Etempvar _overflow tbool)))
}

def f_digit_value : Function := {
  fn_return := tint,
  fn_callconv := cc_default,
  fn_params := [(_c, tuchar), (_base, tuint)],
  fn_vars := [],
  fn_temps := [(_t'5, tint), (_t'4, tint), (_t'3, tint), (_t'2, tint),
               (_t'1, tint)],
  fn_body :=
(Stmt.Ssequence
  (Stmt.Ssequence
    (Stmt.Sifthenelse (Expr.Ebinop Binop.Oge (Expr.Etempvar _c tuchar)
                        (Expr.Econst_int (Integers.Int.repr 48) tint) tint)
      (Stmt.Sset _t'1
        (Expr.Ecast
          (Expr.Ebinop Binop.Ole (Expr.Etempvar _c tuchar)
            (Expr.Econst_int (Integers.Int.repr 57) tint) tint) tbool))
      (Stmt.Sset _t'1 (Expr.Econst_int (Integers.Int.repr 0) tint)))
    (Stmt.Sifthenelse (Expr.Etempvar _t'1 tint)
      (Stmt.Sreturn (some (Expr.Ebinop Binop.Osub (Expr.Etempvar _c tuchar)
                            (Expr.Econst_int (Integers.Int.repr 48) tint)
                            tint)))
      Stmt.Sskip))
  (Stmt.Ssequence
    (Stmt.Ssequence
      (Stmt.Ssequence
        (Stmt.Sifthenelse (Expr.Ebinop Binop.Oeq (Expr.Etempvar _base tuint)
                            (Expr.Econst_int (Integers.Int.repr 16) tint)
                            tint)
          (Stmt.Sset _t'2
            (Expr.Ecast
              (Expr.Ebinop Binop.Oge (Expr.Etempvar _c tuchar)
                (Expr.Econst_int (Integers.Int.repr 97) tint) tint) tbool))
          (Stmt.Sset _t'2 (Expr.Econst_int (Integers.Int.repr 0) tint)))
        (Stmt.Sifthenelse (Expr.Etempvar _t'2 tint)
          (Stmt.Sset _t'3
            (Expr.Ecast
              (Expr.Ebinop Binop.Ole (Expr.Etempvar _c tuchar)
                (Expr.Econst_int (Integers.Int.repr 102) tint) tint) tbool))
          (Stmt.Sset _t'3 (Expr.Econst_int (Integers.Int.repr 0) tint))))
      (Stmt.Sifthenelse (Expr.Etempvar _t'3 tint)
        (Stmt.Sreturn (some (Expr.Ebinop Binop.Oadd
                              (Expr.Ebinop Binop.Osub
                                (Expr.Etempvar _c tuchar)
                                (Expr.Econst_int (Integers.Int.repr 97) tint)
                                tint)
                              (Expr.Econst_int (Integers.Int.repr 10) tint)
                              tint)))
        Stmt.Sskip))
    (Stmt.Ssequence
      (Stmt.Ssequence
        (Stmt.Ssequence
          (Stmt.Sifthenelse (Expr.Ebinop Binop.Oeq
                              (Expr.Etempvar _base tuint)
                              (Expr.Econst_int (Integers.Int.repr 16) tint)
                              tint)
            (Stmt.Sset _t'4
              (Expr.Ecast
                (Expr.Ebinop Binop.Oge (Expr.Etempvar _c tuchar)
                  (Expr.Econst_int (Integers.Int.repr 65) tint) tint) tbool))
            (Stmt.Sset _t'4 (Expr.Econst_int (Integers.Int.repr 0) tint)))
          (Stmt.Sifthenelse (Expr.Etempvar _t'4 tint)
            (Stmt.Sset _t'5
              (Expr.Ecast
                (Expr.Ebinop Binop.Ole (Expr.Etempvar _c tuchar)
                  (Expr.Econst_int (Integers.Int.repr 70) tint) tint) tbool))
            (Stmt.Sset _t'5 (Expr.Econst_int (Integers.Int.repr 0) tint))))
        (Stmt.Sifthenelse (Expr.Etempvar _t'5 tint)
          (Stmt.Sreturn (some (Expr.Ebinop Binop.Oadd
                                (Expr.Ebinop Binop.Osub
                                  (Expr.Etempvar _c tuchar)
                                  (Expr.Econst_int (Integers.Int.repr 65) tint)
                                  tint)
                                (Expr.Econst_int (Integers.Int.repr 10) tint)
                                tint)))
          Stmt.Sskip))
      (Stmt.Sreturn (some (Expr.Eunop Unop.Oneg
                            (Expr.Econst_int (Integers.Int.repr 1) tint)
                            tint))))))
}

def f_parse_base : Function := {
  fn_return := tint,
  fn_callconv := cc_default,
  fn_params := [(_s, (tptr tuchar)), (_len, tulong), (_base, tuint),
                (_max, tulong), (_out, (tptr tulong))],
  fn_vars := [(_v, tulong)],
  fn_temps := [(_i, tulong), (_d, tint), (_d__1, tulong), (_t'8, tint),
               (_t'7, tbool), (_t'6, tbool), (_t'5, tint), (_t'4, tbool),
               (_t'3, tbool), (_t'2, tint), (_t'1, tint), (_t'14, tuchar),
               (_t'13, tuchar), (_t'12, tulong), (_t'11, tulong),
               (_t'10, tulong), (_t'9, tulong)],
  fn_body :=
(Stmt.Ssequence
  (Stmt.Sassign (Expr.Evar _v tulong)
    (Expr.Econst_int (Integers.Int.repr 0) tint))
  (Stmt.Ssequence
    (Stmt.Sifthenelse (Expr.Eunop Unop.Onotbool (Expr.Etempvar _len tulong)
                        tint)
      (Stmt.Sreturn (some (Expr.Eunop Unop.Oneg
                            (Expr.Econst_int (Integers.Int.repr 22) tint)
                            tint)))
      Stmt.Sskip)
    (Stmt.Ssequence
      (Stmt.Ssequence
        (Stmt.Sset _i
          (Expr.Ecast (Expr.Econst_int (Integers.Int.repr 0) tint) tulong))
        (Stmt.Sloop
          (Stmt.Ssequence
            (Stmt.Sifthenelse (Expr.Ebinop Binop.Olt
                                (Expr.Etempvar _i tulong)
                                (Expr.Etempvar _len tulong) tint)
              Stmt.Sskip
              Stmt.Sbreak)
            (Stmt.Ssequence
              (Stmt.Ssequence
                (Stmt.Ssequence
                  (Stmt.Sset _t'14
                    (Expr.Ederef
                      (Expr.Ebinop Binop.Oadd
                        (Expr.Etempvar _s (tptr tuchar))
                        (Expr.Etempvar _i tulong) (tptr tuchar)) tuchar))
                  (Stmt.Scall (some _t'1)
                    (Expr.Evar _digit_value (Ty.Tfunction [tuchar, tuint]
                                              tint cc_default))
                    [(Expr.Etempvar _t'14 tuchar),
                     (Expr.Etempvar _base tuint)]))
                (Stmt.Sset _d (Expr.Etempvar _t'1 tint)))
              (Stmt.Sifthenelse (Expr.Ebinop Binop.Olt
                                  (Expr.Etempvar _d tint)
                                  (Expr.Econst_int (Integers.Int.repr 0) tint)
                                  tint)
                (Stmt.Sreturn (some (Expr.Eunop Unop.Oneg
                                      (Expr.Econst_int (Integers.Int.repr 22) tint)
                                      tint)))
                Stmt.Sskip)))
          (Stmt.Sset _i
            (Expr.Ebinop Binop.Oadd (Expr.Etempvar _i tulong)
              (Expr.Econst_int (Integers.Int.repr 1) tint) tulong))))
      (Stmt.Ssequence
        (Stmt.Ssequence
          (Stmt.Sset _i
            (Expr.Ecast (Expr.Econst_int (Integers.Int.repr 0) tint) tulong))
          (Stmt.Sloop
            (Stmt.Ssequence
              (Stmt.Sifthenelse (Expr.Ebinop Binop.Olt
                                  (Expr.Etempvar _i tulong)
                                  (Expr.Etempvar _len tulong) tint)
                Stmt.Sskip
                Stmt.Sbreak)
              (Stmt.Ssequence
                (Stmt.Ssequence
                  (Stmt.Ssequence
                    (Stmt.Sset _t'13
                      (Expr.Ederef
                        (Expr.Ebinop Binop.Oadd
                          (Expr.Etempvar _s (tptr tuchar))
                          (Expr.Etempvar _i tulong) (tptr tuchar)) tuchar))
                    (Stmt.Scall (some _t'2)
                      (Expr.Evar _digit_value (Ty.Tfunction [tuchar, tuint]
                                                tint cc_default))
                      [(Expr.Etempvar _t'13 tuchar),
                       (Expr.Etempvar _base tuint)]))
                  (Stmt.Sset _d__1
                    (Expr.Ecast (Expr.Etempvar _t'2 tint) tulong)))
                (Stmt.Ssequence
                  (Stmt.Ssequence
                    (Stmt.Ssequence
                      (Stmt.Ssequence
                        (Stmt.Ssequence
                          (Stmt.Sset _t'12 (Expr.Evar _v tulong))
                          (Stmt.Scall (some _t'3)
                            (Expr.Evar _clight_mul_u64_u32 (Ty.Tfunction
                                                             [tulong, tuint,
                                                              (tptr tulong)]
                                                             tbool
                                                             cc_default))
                            [(Expr.Etempvar _t'12 tulong),
                             (Expr.Etempvar _base tuint),
                             (Expr.Eaddrof (Expr.Evar _v tulong)
                               (tptr tulong))]))
                        (Stmt.Scall (some _t'4)
                          (Expr.Evar ___must_check_overflow (Ty.Tfunction
                                                              [tbool] tbool
                                                              cc_default))
                          [(Expr.Etempvar _t'3 tbool)]))
                      (Stmt.Sifthenelse (Expr.Etempvar _t'4 tbool)
                        (Stmt.Sset _t'5
                          (Expr.Econst_int (Integers.Int.repr 1) tint))
                        (Stmt.Ssequence
                          (Stmt.Ssequence
                            (Stmt.Ssequence
                              (Stmt.Sset _t'11 (Expr.Evar _v tulong))
                              (Stmt.Scall (some _t'6)
                                (Expr.Evar _clight_add_u64 (Ty.Tfunction
                                                             [tulong, tulong,
                                                              (tptr tulong)]
                                                             tbool
                                                             cc_default))
                                [(Expr.Etempvar _t'11 tulong),
                                 (Expr.Etempvar _d__1 tulong),
                                 (Expr.Eaddrof (Expr.Evar _v tulong)
                                   (tptr tulong))]))
                            (Stmt.Scall (some _t'7)
                              (Expr.Evar ___must_check_overflow (Ty.Tfunction
                                                                  [tbool]
                                                                  tbool
                                                                  cc_default))
                              [(Expr.Etempvar _t'6 tbool)]))
                          (Stmt.Sset _t'5
                            (Expr.Ecast (Expr.Etempvar _t'7 tbool) tbool)))))
                    (Stmt.Sifthenelse (Expr.Etempvar _t'5 tint)
                      (Stmt.Sset _t'8
                        (Expr.Econst_int (Integers.Int.repr 1) tint))
                      (Stmt.Ssequence
                        (Stmt.Sset _t'10 (Expr.Evar _v tulong))
                        (Stmt.Sset _t'8
                          (Expr.Ecast
                            (Expr.Ebinop Binop.Ogt
                              (Expr.Etempvar _t'10 tulong)
                              (Expr.Etempvar _max tulong) tint) tbool)))))
                  (Stmt.Sifthenelse (Expr.Etempvar _t'8 tint)
                    (Stmt.Sreturn (some (Expr.Eunop Unop.Oneg
                                          (Expr.Econst_int (Integers.Int.repr 34) tint)
                                          tint)))
                    Stmt.Sskip))))
            (Stmt.Sset _i
              (Expr.Ebinop Binop.Oadd (Expr.Etempvar _i tulong)
                (Expr.Econst_int (Integers.Int.repr 1) tint) tulong))))
        (Stmt.Ssequence
          (Stmt.Ssequence
            (Stmt.Sset _t'9 (Expr.Evar _v tulong))
            (Stmt.Sassign
              (Expr.Ederef (Expr.Etempvar _out (tptr tulong)) tulong)
              (Expr.Etempvar _t'9 tulong)))
          (Stmt.Sreturn (some (Expr.Econst_int (Integers.Int.repr 0) tint))))))))
}

def f_parse_u64 : Function := {
  fn_return := tint,
  fn_callconv := cc_default,
  fn_params := [(_s, (tptr tuchar)), (_len, tulong), (_max, tulong),
                (_out, (tptr tulong))],
  fn_vars := [],
  fn_temps := [(_t'1, tint)],
  fn_body :=
(Stmt.Ssequence
  (Stmt.Scall (some _t'1)
    (Expr.Evar _parse_base (Ty.Tfunction
                             [(tptr tuchar), tulong, tuint, tulong,
                              (tptr tulong)] tint cc_default))
    [(Expr.Etempvar _s (tptr tuchar)), (Expr.Etempvar _len tulong),
     (Expr.Econst_int (Integers.Int.repr 10) tint),
     (Expr.Etempvar _max tulong), (Expr.Etempvar _out (tptr tulong))])
  (Stmt.Sreturn (some (Expr.Etempvar _t'1 tint))))
}

def f_parse_x64 : Function := {
  fn_return := tint,
  fn_callconv := cc_default,
  fn_params := [(_s, (tptr tuchar)), (_len, tulong), (_max, tulong),
                (_out, (tptr tulong))],
  fn_vars := [],
  fn_temps := [(_t'1, tint)],
  fn_body :=
(Stmt.Ssequence
  (Stmt.Scall (some _t'1)
    (Expr.Evar _parse_base (Ty.Tfunction
                             [(tptr tuchar), tulong, tuint, tulong,
                              (tptr tulong)] tint cc_default))
    [(Expr.Etempvar _s (tptr tuchar)), (Expr.Etempvar _len tulong),
     (Expr.Econst_int (Integers.Int.repr 16) tint),
     (Expr.Etempvar _max tulong), (Expr.Etempvar _out (tptr tulong))])
  (Stmt.Sreturn (some (Expr.Etempvar _t'1 tint))))
}

def composites : List CompositeDef :=
[]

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
 (_clight_mul_u64_u32, GlobDef.Gfun (FunDef.Internal f_clight_mul_u64_u32)),
 (_clight_add_u64, GlobDef.Gfun (FunDef.Internal f_clight_add_u64)),
 (___must_check_overflow, GlobDef.Gfun (FunDef.Internal f___must_check_overflow)),
 (_digit_value, GlobDef.Gfun (FunDef.Internal f_digit_value)),
 (_parse_base, GlobDef.Gfun (FunDef.Internal f_parse_base)),
 (_parse_u64, GlobDef.Gfun (FunDef.Internal f_parse_u64)),
 (_parse_x64, GlobDef.Gfun (FunDef.Internal f_parse_x64))]

def public_idents : List Ident :=
[_parse_x64, _parse_u64, ___builtin_debug, ___builtin_write32_reversed,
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

end Number

