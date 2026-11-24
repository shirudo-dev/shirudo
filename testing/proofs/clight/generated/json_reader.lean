-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import Clightdefs
open CC

namespace Json_reader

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
  def source_file : String := "/proofs/json_reader.c"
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
def _b : Ident := identOfString "b"
def _c : Ident := identOfString "c"
def _cap : Ident := identOfString "cap"
def _ch : Ident := identOfString "ch"
def _cp : Ident := identOfString "cp"
def _depth : Ident := identOfString "depth"
def _dst : Ident := identOfString "dst"
def _e : Ident := identOfString "e"
def _emit_byte : Ident := identOfString "emit_byte"
def _end : Ident := identOfString "end"
def _fields : Ident := identOfString "fields"
def _hex4 : Ident := identOfString "hex4"
def _hex_nibble : Ident := identOfString "hex_nibble"
def _i : Ident := identOfString "i"
def _json_field : Ident := identOfString "json_field"
def _json_visitor : Ident := identOfString "json_visitor"
def _len : Ident := identOfString "len"
def _lo : Ident := identOfString "lo"
def _main : Ident := identOfString "main"
def _n : Ident := identOfString "n"
def _n_fields : Ident := identOfString "n_fields"
def _p : Ident := identOfString "p"
def _parse_string : Ident := identOfString "parse_string"
def _pctx : Ident := identOfString "pctx"
def _ret : Ident := identOfString "ret"
def _retain_reader : Ident := identOfString "retain_reader"
def _s : Ident := identOfString "s"
def _scratch : Ident := identOfString "scratch"
def _scratch_cap : Ident := identOfString "scratch_cap"
def _utf8_emit : Ident := identOfString "utf8_emit"
def _utf8_width : Ident := identOfString "utf8_width"
def _v : Ident := identOfString "v"
def _v_ctx : Ident := identOfString "v_ctx"
def _width : Ident := identOfString "width"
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
def _t'6 : Ident := (Positive.ofNat 133)
def _t'7 : Ident := (Positive.ofNat 134)
def _t'8 : Ident := (Positive.ofNat 135)
def _t'9 : Ident := (Positive.ofNat 136)

def f_hex_nibble : Function := {
  fn_return := tint,
  fn_callconv := cc_default,
  fn_params := [(_c, tint)],
  fn_vars := [],
  fn_temps := [(_t'3, tint), (_t'2, tint), (_t'1, tint)],
  fn_body :=
(Stmt.Ssequence
  (Stmt.Ssequence
    (Stmt.Sifthenelse (Expr.Ebinop Binop.Oge (Expr.Etempvar _c tint)
                        (Expr.Econst_int (Integers.Int.repr 48) tint) tint)
      (Stmt.Sset _t'1
        (Expr.Ecast
          (Expr.Ebinop Binop.Ole (Expr.Etempvar _c tint)
            (Expr.Econst_int (Integers.Int.repr 57) tint) tint) tbool))
      (Stmt.Sset _t'1 (Expr.Econst_int (Integers.Int.repr 0) tint)))
    (Stmt.Sifthenelse (Expr.Etempvar _t'1 tint)
      (Stmt.Sreturn (some (Expr.Ebinop Binop.Osub (Expr.Etempvar _c tint)
                            (Expr.Econst_int (Integers.Int.repr 48) tint)
                            tint)))
      Stmt.Sskip))
  (Stmt.Ssequence
    (Stmt.Ssequence
      (Stmt.Sifthenelse (Expr.Ebinop Binop.Oge (Expr.Etempvar _c tint)
                          (Expr.Econst_int (Integers.Int.repr 97) tint) tint)
        (Stmt.Sset _t'2
          (Expr.Ecast
            (Expr.Ebinop Binop.Ole (Expr.Etempvar _c tint)
              (Expr.Econst_int (Integers.Int.repr 102) tint) tint) tbool))
        (Stmt.Sset _t'2 (Expr.Econst_int (Integers.Int.repr 0) tint)))
      (Stmt.Sifthenelse (Expr.Etempvar _t'2 tint)
        (Stmt.Sreturn (some (Expr.Ebinop Binop.Oadd
                              (Expr.Ebinop Binop.Osub (Expr.Etempvar _c tint)
                                (Expr.Econst_int (Integers.Int.repr 97) tint)
                                tint)
                              (Expr.Econst_int (Integers.Int.repr 10) tint)
                              tint)))
        Stmt.Sskip))
    (Stmt.Ssequence
      (Stmt.Ssequence
        (Stmt.Sifthenelse (Expr.Ebinop Binop.Oge (Expr.Etempvar _c tint)
                            (Expr.Econst_int (Integers.Int.repr 65) tint)
                            tint)
          (Stmt.Sset _t'3
            (Expr.Ecast
              (Expr.Ebinop Binop.Ole (Expr.Etempvar _c tint)
                (Expr.Econst_int (Integers.Int.repr 70) tint) tint) tbool))
          (Stmt.Sset _t'3 (Expr.Econst_int (Integers.Int.repr 0) tint)))
        (Stmt.Sifthenelse (Expr.Etempvar _t'3 tint)
          (Stmt.Sreturn (some (Expr.Ebinop Binop.Oadd
                                (Expr.Ebinop Binop.Osub
                                  (Expr.Etempvar _c tint)
                                  (Expr.Econst_int (Integers.Int.repr 65) tint)
                                  tint)
                                (Expr.Econst_int (Integers.Int.repr 10) tint)
                                tint)))
          Stmt.Sskip))
      (Stmt.Sreturn (some (Expr.Eunop Unop.Oneg
                            (Expr.Econst_int (Integers.Int.repr 1) tint)
                            tint))))))
}

def f_utf8_width : Function := {
  fn_return := tulong,
  fn_callconv := cc_default,
  fn_params := [(_s, (tptr tuchar)), (_n, tulong)],
  fn_vars := [],
  fn_temps := [(_width, tulong), (_i, tulong), (_cp, tuint), (_c, tuchar),
               (_t'5, tint), (_t'4, tint), (_t'3, tint), (_t'2, tint),
               (_t'1, tint), (_t'8, tuchar), (_t'7, tuchar), (_t'6, tuchar)],
  fn_body :=
(Stmt.Ssequence
  (Stmt.Sifthenelse (Expr.Eunop Unop.Onotbool (Expr.Etempvar _n tulong) tint)
    (Stmt.Sreturn (some (Expr.Econst_int (Integers.Int.repr 0) tint)))
    Stmt.Sskip)
  (Stmt.Ssequence
    (Stmt.Ssequence
      (Stmt.Sset _t'8
        (Expr.Ederef
          (Expr.Ebinop Binop.Oadd (Expr.Etempvar _s (tptr tuchar))
            (Expr.Econst_int (Integers.Int.repr 0) tint) (tptr tuchar))
          tuchar))
      (Stmt.Sset _c
        (Expr.Ecast (Expr.Ecast (Expr.Etempvar _t'8 tuchar) tuchar) tuchar)))
    (Stmt.Ssequence
      (Stmt.Sifthenelse (Expr.Ebinop Binop.Olt (Expr.Etempvar _c tuchar)
                          (Expr.Econst_int (Integers.Int.repr 128) tint)
                          tint)
        (Stmt.Sreturn (some (Expr.Econst_int (Integers.Int.repr 1) tint)))
        Stmt.Sskip)
      (Stmt.Ssequence
        (Stmt.Sifthenelse (Expr.Ebinop Binop.Oeq
                            (Expr.Ebinop Binop.Oand (Expr.Etempvar _c tuchar)
                              (Expr.Econst_int (Integers.Int.repr 224) tint)
                              tint)
                            (Expr.Econst_int (Integers.Int.repr 192) tint)
                            tint)
          (Stmt.Ssequence
            (Stmt.Sset _width
              (Expr.Ecast (Expr.Econst_int (Integers.Int.repr 2) tint)
                tulong))
            (Stmt.Sset _cp
              (Expr.Ebinop Binop.Oand (Expr.Etempvar _c tuchar)
                (Expr.Econst_int (Integers.Int.repr 31) tint) tint)))
          (Stmt.Sifthenelse (Expr.Ebinop Binop.Oeq
                              (Expr.Ebinop Binop.Oand
                                (Expr.Etempvar _c tuchar)
                                (Expr.Econst_int (Integers.Int.repr 240) tint)
                                tint)
                              (Expr.Econst_int (Integers.Int.repr 224) tint)
                              tint)
            (Stmt.Ssequence
              (Stmt.Sset _width
                (Expr.Ecast (Expr.Econst_int (Integers.Int.repr 3) tint)
                  tulong))
              (Stmt.Sset _cp
                (Expr.Ebinop Binop.Oand (Expr.Etempvar _c tuchar)
                  (Expr.Econst_int (Integers.Int.repr 15) tint) tint)))
            (Stmt.Sifthenelse (Expr.Ebinop Binop.Oeq
                                (Expr.Ebinop Binop.Oand
                                  (Expr.Etempvar _c tuchar)
                                  (Expr.Econst_int (Integers.Int.repr 248) tint)
                                  tint)
                                (Expr.Econst_int (Integers.Int.repr 240) tint)
                                tint)
              (Stmt.Ssequence
                (Stmt.Sset _width
                  (Expr.Ecast (Expr.Econst_int (Integers.Int.repr 4) tint)
                    tulong))
                (Stmt.Sset _cp
                  (Expr.Ebinop Binop.Oand (Expr.Etempvar _c tuchar)
                    (Expr.Econst_int (Integers.Int.repr 7) tint) tint)))
              (Stmt.Sreturn (some (Expr.Econst_int (Integers.Int.repr 0) tint))))))
        (Stmt.Ssequence
          (Stmt.Sifthenelse (Expr.Ebinop Binop.Ogt
                              (Expr.Etempvar _width tulong)
                              (Expr.Etempvar _n tulong) tint)
            (Stmt.Sreturn (some (Expr.Econst_int (Integers.Int.repr 0) tint)))
            Stmt.Sskip)
          (Stmt.Ssequence
            (Stmt.Ssequence
              (Stmt.Sset _i
                (Expr.Ecast (Expr.Econst_int (Integers.Int.repr 1) tint)
                  tulong))
              (Stmt.Sloop
                (Stmt.Ssequence
                  (Stmt.Sifthenelse (Expr.Ebinop Binop.Olt
                                      (Expr.Etempvar _i tulong)
                                      (Expr.Etempvar _width tulong) tint)
                    Stmt.Sskip
                    Stmt.Sbreak)
                  (Stmt.Ssequence
                    (Stmt.Ssequence
                      (Stmt.Sset _t'7
                        (Expr.Ederef
                          (Expr.Ebinop Binop.Oadd
                            (Expr.Etempvar _s (tptr tuchar))
                            (Expr.Etempvar _i tulong) (tptr tuchar)) tuchar))
                      (Stmt.Sifthenelse (Expr.Ebinop Binop.One
                                          (Expr.Ebinop Binop.Oand
                                            (Expr.Ecast
                                              (Expr.Etempvar _t'7 tuchar)
                                              tuchar)
                                            (Expr.Econst_int (Integers.Int.repr 192) tint)
                                            tint)
                                          (Expr.Econst_int (Integers.Int.repr 128) tint)
                                          tint)
                        (Stmt.Sreturn (some (Expr.Econst_int (Integers.Int.repr 0) tint)))
                        Stmt.Sskip))
                    (Stmt.Ssequence
                      (Stmt.Sset _t'6
                        (Expr.Ederef
                          (Expr.Ebinop Binop.Oadd
                            (Expr.Etempvar _s (tptr tuchar))
                            (Expr.Etempvar _i tulong) (tptr tuchar)) tuchar))
                      (Stmt.Sset _cp
                        (Expr.Ebinop Binop.Oor
                          (Expr.Ebinop Binop.Oshl (Expr.Etempvar _cp tuint)
                            (Expr.Econst_int (Integers.Int.repr 6) tint)
                            tuint)
                          (Expr.Ebinop Binop.Oand
                            (Expr.Ecast (Expr.Etempvar _t'6 tuchar) tuchar)
                            (Expr.Econst_int (Integers.Int.repr 63) tint)
                            tint) tuint)))))
                (Stmt.Sset _i
                  (Expr.Ebinop Binop.Oadd (Expr.Etempvar _i tulong)
                    (Expr.Econst_int (Integers.Int.repr 1) tint) tulong))))
            (Stmt.Ssequence
              (Stmt.Ssequence
                (Stmt.Ssequence
                  (Stmt.Ssequence
                    (Stmt.Ssequence
                      (Stmt.Ssequence
                        (Stmt.Sifthenelse (Expr.Ebinop Binop.Oeq
                                            (Expr.Etempvar _width tulong)
                                            (Expr.Econst_int (Integers.Int.repr 2) tint)
                                            tint)
                          (Stmt.Sset _t'1
                            (Expr.Ecast
                              (Expr.Ebinop Binop.Olt
                                (Expr.Etempvar _cp tuint)
                                (Expr.Econst_int (Integers.Int.repr 128) tint)
                                tint) tbool))
                          (Stmt.Sset _t'1
                            (Expr.Econst_int (Integers.Int.repr 0) tint)))
                        (Stmt.Sifthenelse (Expr.Etempvar _t'1 tint)
                          (Stmt.Sset _t'2
                            (Expr.Econst_int (Integers.Int.repr 1) tint))
                          (Stmt.Sifthenelse (Expr.Ebinop Binop.Oeq
                                              (Expr.Etempvar _width tulong)
                                              (Expr.Econst_int (Integers.Int.repr 3) tint)
                                              tint)
                            (Stmt.Ssequence
                              (Stmt.Sset _t'2
                                (Expr.Ecast
                                  (Expr.Ebinop Binop.Olt
                                    (Expr.Etempvar _cp tuint)
                                    (Expr.Econst_int (Integers.Int.repr 2048) tint)
                                    tint) tbool))
                              (Stmt.Sset _t'2
                                (Expr.Ecast (Expr.Etempvar _t'2 tint) tbool)))
                            (Stmt.Sset _t'2
                              (Expr.Ecast
                                (Expr.Econst_int (Integers.Int.repr 0) tint)
                                tbool)))))
                      (Stmt.Sifthenelse (Expr.Etempvar _t'2 tint)
                        (Stmt.Sset _t'3
                          (Expr.Econst_int (Integers.Int.repr 1) tint))
                        (Stmt.Sifthenelse (Expr.Ebinop Binop.Oeq
                                            (Expr.Etempvar _width tulong)
                                            (Expr.Econst_int (Integers.Int.repr 4) tint)
                                            tint)
                          (Stmt.Ssequence
                            (Stmt.Sset _t'3
                              (Expr.Ecast
                                (Expr.Ebinop Binop.Olt
                                  (Expr.Etempvar _cp tuint)
                                  (Expr.Econst_int (Integers.Int.repr 65536) tint)
                                  tint) tbool))
                            (Stmt.Sset _t'3
                              (Expr.Ecast (Expr.Etempvar _t'3 tint) tbool)))
                          (Stmt.Sset _t'3
                            (Expr.Ecast
                              (Expr.Econst_int (Integers.Int.repr 0) tint)
                              tbool)))))
                    (Stmt.Sifthenelse (Expr.Etempvar _t'3 tint)
                      (Stmt.Sset _t'4
                        (Expr.Econst_int (Integers.Int.repr 1) tint))
                      (Stmt.Sset _t'4
                        (Expr.Ecast
                          (Expr.Ebinop Binop.Ogt (Expr.Etempvar _cp tuint)
                            (Expr.Econst_int (Integers.Int.repr 1114111) tint)
                            tint) tbool))))
                  (Stmt.Sifthenelse (Expr.Etempvar _t'4 tint)
                    (Stmt.Sset _t'5
                      (Expr.Econst_int (Integers.Int.repr 1) tint))
                    (Stmt.Sifthenelse (Expr.Ebinop Binop.Oge
                                        (Expr.Etempvar _cp tuint)
                                        (Expr.Econst_int (Integers.Int.repr 55296) tint)
                                        tint)
                      (Stmt.Ssequence
                        (Stmt.Sset _t'5
                          (Expr.Ecast
                            (Expr.Ebinop Binop.Ole (Expr.Etempvar _cp tuint)
                              (Expr.Econst_int (Integers.Int.repr 57343) tint)
                              tint) tbool))
                        (Stmt.Sset _t'5
                          (Expr.Ecast (Expr.Etempvar _t'5 tint) tbool)))
                      (Stmt.Sset _t'5
                        (Expr.Ecast
                          (Expr.Econst_int (Integers.Int.repr 0) tint) tbool)))))
                (Stmt.Sifthenelse (Expr.Etempvar _t'5 tint)
                  (Stmt.Sreturn (some (Expr.Econst_int (Integers.Int.repr 0) tint)))
                  Stmt.Sskip))
              (Stmt.Sreturn (some (Expr.Etempvar _width tulong))))))))))
}

def f_hex4 : Function := {
  fn_return := tint,
  fn_callconv := cc_default,
  fn_params := [(_s, (tptr tuchar))],
  fn_vars := [],
  fn_temps := [(_v, tint), (_i, tint), (_n, tint), (_t'1, tint),
               (_t'2, tuchar)],
  fn_body :=
(Stmt.Ssequence
  (Stmt.Sset _v (Expr.Econst_int (Integers.Int.repr 0) tint))
  (Stmt.Ssequence
    (Stmt.Ssequence
      (Stmt.Sset _i (Expr.Econst_int (Integers.Int.repr 0) tint))
      (Stmt.Sloop
        (Stmt.Ssequence
          (Stmt.Sifthenelse (Expr.Ebinop Binop.Olt (Expr.Etempvar _i tint)
                              (Expr.Econst_int (Integers.Int.repr 4) tint)
                              tint)
            Stmt.Sskip
            Stmt.Sbreak)
          (Stmt.Ssequence
            (Stmt.Ssequence
              (Stmt.Ssequence
                (Stmt.Sset _t'2
                  (Expr.Ederef
                    (Expr.Ebinop Binop.Oadd (Expr.Etempvar _s (tptr tuchar))
                      (Expr.Etempvar _i tint) (tptr tuchar)) tuchar))
                (Stmt.Scall (some _t'1)
                  (Expr.Evar _hex_nibble (Ty.Tfunction [tint] tint
                                           cc_default))
                  [(Expr.Etempvar _t'2 tuchar)]))
              (Stmt.Sset _n (Expr.Etempvar _t'1 tint)))
            (Stmt.Ssequence
              (Stmt.Sifthenelse (Expr.Ebinop Binop.Olt
                                  (Expr.Etempvar _n tint)
                                  (Expr.Econst_int (Integers.Int.repr 0) tint)
                                  tint)
                (Stmt.Sreturn (some (Expr.Eunop Unop.Oneg
                                      (Expr.Econst_int (Integers.Int.repr 1) tint)
                                      tint)))
                Stmt.Sskip)
              (Stmt.Sset _v
                (Expr.Ebinop Binop.Oor
                  (Expr.Ebinop Binop.Oshl (Expr.Etempvar _v tint)
                    (Expr.Econst_int (Integers.Int.repr 4) tint) tint)
                  (Expr.Etempvar _n tint) tint)))))
        (Stmt.Sset _i
          (Expr.Ebinop Binop.Oadd (Expr.Etempvar _i tint)
            (Expr.Econst_int (Integers.Int.repr 1) tint) tint))))
    (Stmt.Sreturn (some (Expr.Etempvar _v tint)))))
}

def f_emit_byte : Function := {
  fn_return := tint,
  fn_callconv := cc_default,
  fn_params := [(_dst, (tptr tuchar)), (_cap, tulong), (_len, (tptr tulong)),
                (_b, tuchar)],
  fn_vars := [],
  fn_temps := [(_n, tulong)],
  fn_body :=
(Stmt.Ssequence
  (Stmt.Sset _n (Expr.Ederef (Expr.Etempvar _len (tptr tulong)) tulong))
  (Stmt.Ssequence
    (Stmt.Sifthenelse (Expr.Ebinop Binop.Oge (Expr.Etempvar _n tulong)
                        (Expr.Ebinop Binop.Omul
                          (Expr.Ebinop Binop.Omul
                            (Expr.Econst_int (Integers.Int.repr 16) tuint)
                            (Expr.Econst_int (Integers.Int.repr 1024) tuint)
                            tuint)
                          (Expr.Econst_int (Integers.Int.repr 1024) tuint)
                          tuint) tint)
      (Stmt.Sreturn (some (Expr.Eunop Unop.Oneg
                            (Expr.Econst_int (Integers.Int.repr 7) tint)
                            tint)))
      Stmt.Sskip)
    (Stmt.Ssequence
      (Stmt.Sifthenelse (Expr.Etempvar _dst (tptr tuchar))
        (Stmt.Ssequence
          (Stmt.Sifthenelse (Expr.Ebinop Binop.Oge
                              (Expr.Ebinop Binop.Oadd
                                (Expr.Etempvar _n tulong)
                                (Expr.Econst_int (Integers.Int.repr 1) tint)
                                tulong) (Expr.Etempvar _cap tulong) tint)
            (Stmt.Sreturn (some (Expr.Eunop Unop.Oneg
                                  (Expr.Econst_int (Integers.Int.repr 28) tint)
                                  tint)))
            Stmt.Sskip)
          (Stmt.Sassign
            (Expr.Ederef
              (Expr.Ebinop Binop.Oadd (Expr.Etempvar _dst (tptr tuchar))
                (Expr.Etempvar _n tulong) (tptr tuchar)) tuchar)
            (Expr.Ecast (Expr.Etempvar _b tuchar) tuchar)))
        Stmt.Sskip)
      (Stmt.Ssequence
        (Stmt.Sassign (Expr.Ederef (Expr.Etempvar _len (tptr tulong)) tulong)
          (Expr.Ebinop Binop.Oadd (Expr.Etempvar _n tulong)
            (Expr.Econst_int (Integers.Int.repr 1) tint) tulong))
        (Stmt.Sreturn (some (Expr.Econst_int (Integers.Int.repr 0) tint)))))))
}

def f_utf8_emit : Function := {
  fn_return := tint,
  fn_callconv := cc_default,
  fn_params := [(_dst, (tptr tuchar)), (_cap, tulong), (_len, (tptr tulong)),
                (_cp, tuint)],
  fn_vars := [],
  fn_temps := [(_ret, tint), (_t'6, tint), (_t'5, tint), (_t'4, tint),
               (_t'3, tint), (_t'2, tint), (_t'1, tint)],
  fn_body :=
(Stmt.Ssequence
  (Stmt.Sifthenelse (Expr.Ebinop Binop.Olt (Expr.Etempvar _cp tuint)
                      (Expr.Econst_int (Integers.Int.repr 128) tint) tint)
    (Stmt.Ssequence
      (Stmt.Scall (some _t'1)
        (Expr.Evar _emit_byte (Ty.Tfunction
                                [(tptr tuchar), tulong, (tptr tulong),
                                 tuchar] tint cc_default))
        [(Expr.Etempvar _dst (tptr tuchar)), (Expr.Etempvar _cap tulong),
         (Expr.Etempvar _len (tptr tulong)), (Expr.Etempvar _cp tuint)])
      (Stmt.Sreturn (some (Expr.Etempvar _t'1 tint))))
    (Stmt.Sifthenelse (Expr.Ebinop Binop.Olt (Expr.Etempvar _cp tuint)
                        (Expr.Econst_int (Integers.Int.repr 2048) tint) tint)
      (Stmt.Ssequence
        (Stmt.Ssequence
          (Stmt.Scall (some _t'2)
            (Expr.Evar _emit_byte (Ty.Tfunction
                                    [(tptr tuchar), tulong, (tptr tulong),
                                     tuchar] tint cc_default))
            [(Expr.Etempvar _dst (tptr tuchar)), (Expr.Etempvar _cap tulong),
             (Expr.Etempvar _len (tptr tulong)),
             (Expr.Ebinop Binop.Oor
               (Expr.Econst_int (Integers.Int.repr 192) tint)
               (Expr.Ebinop Binop.Oshr (Expr.Etempvar _cp tuint)
                 (Expr.Econst_int (Integers.Int.repr 6) tint) tuint) tuint)])
          (Stmt.Sset _ret (Expr.Etempvar _t'2 tint)))
        (Stmt.Ssequence
          (Stmt.Sifthenelse (Expr.Eunop Unop.Onotbool
                              (Expr.Etempvar _ret tint) tint)
            (Stmt.Ssequence
              (Stmt.Scall (some _t'3)
                (Expr.Evar _emit_byte (Ty.Tfunction
                                        [(tptr tuchar), tulong,
                                         (tptr tulong), tuchar] tint
                                        cc_default))
                [(Expr.Etempvar _dst (tptr tuchar)),
                 (Expr.Etempvar _cap tulong),
                 (Expr.Etempvar _len (tptr tulong)),
                 (Expr.Ebinop Binop.Oor
                   (Expr.Econst_int (Integers.Int.repr 128) tint)
                   (Expr.Ebinop Binop.Oand (Expr.Etempvar _cp tuint)
                     (Expr.Econst_int (Integers.Int.repr 63) tint) tuint)
                   tuint)])
              (Stmt.Sset _ret (Expr.Etempvar _t'3 tint)))
            Stmt.Sskip)
          (Stmt.Sreturn (some (Expr.Etempvar _ret tint)))))
      Stmt.Sskip))
  (Stmt.Ssequence
    (Stmt.Ssequence
      (Stmt.Scall (some _t'4)
        (Expr.Evar _emit_byte (Ty.Tfunction
                                [(tptr tuchar), tulong, (tptr tulong),
                                 tuchar] tint cc_default))
        [(Expr.Etempvar _dst (tptr tuchar)), (Expr.Etempvar _cap tulong),
         (Expr.Etempvar _len (tptr tulong)),
         (Expr.Ebinop Binop.Oor
           (Expr.Econst_int (Integers.Int.repr 224) tint)
           (Expr.Ebinop Binop.Oshr (Expr.Etempvar _cp tuint)
             (Expr.Econst_int (Integers.Int.repr 12) tint) tuint) tuint)])
      (Stmt.Sset _ret (Expr.Etempvar _t'4 tint)))
    (Stmt.Ssequence
      (Stmt.Sifthenelse (Expr.Eunop Unop.Onotbool (Expr.Etempvar _ret tint)
                          tint)
        (Stmt.Ssequence
          (Stmt.Scall (some _t'5)
            (Expr.Evar _emit_byte (Ty.Tfunction
                                    [(tptr tuchar), tulong, (tptr tulong),
                                     tuchar] tint cc_default))
            [(Expr.Etempvar _dst (tptr tuchar)), (Expr.Etempvar _cap tulong),
             (Expr.Etempvar _len (tptr tulong)),
             (Expr.Ebinop Binop.Oor
               (Expr.Econst_int (Integers.Int.repr 128) tint)
               (Expr.Ebinop Binop.Oand
                 (Expr.Ebinop Binop.Oshr (Expr.Etempvar _cp tuint)
                   (Expr.Econst_int (Integers.Int.repr 6) tint) tuint)
                 (Expr.Econst_int (Integers.Int.repr 63) tint) tuint) tuint)])
          (Stmt.Sset _ret (Expr.Etempvar _t'5 tint)))
        Stmt.Sskip)
      (Stmt.Ssequence
        (Stmt.Sifthenelse (Expr.Eunop Unop.Onotbool (Expr.Etempvar _ret tint)
                            tint)
          (Stmt.Ssequence
            (Stmt.Scall (some _t'6)
              (Expr.Evar _emit_byte (Ty.Tfunction
                                      [(tptr tuchar), tulong, (tptr tulong),
                                       tuchar] tint cc_default))
              [(Expr.Etempvar _dst (tptr tuchar)),
               (Expr.Etempvar _cap tulong),
               (Expr.Etempvar _len (tptr tulong)),
               (Expr.Ebinop Binop.Oor
                 (Expr.Econst_int (Integers.Int.repr 128) tint)
                 (Expr.Ebinop Binop.Oand (Expr.Etempvar _cp tuint)
                   (Expr.Econst_int (Integers.Int.repr 63) tint) tuint)
                 tuint)])
            (Stmt.Sset _ret (Expr.Etempvar _t'6 tint)))
          Stmt.Sskip)
        (Stmt.Sreturn (some (Expr.Etempvar _ret tint)))))))
}

def f_parse_string : Function := {
  fn_return := tint,
  fn_callconv := cc_default,
  fn_params := [(_c, (tptr (Ty.Tstruct _pctx noattr))),
                (_dst, (tptr tuchar)), (_cap, tulong)],
  fn_vars := [(_len, tulong)],
  fn_temps := [(_ret, tint), (_ch, tuchar), (_e, tuchar), (_cp, tint),
               (_lo, tint), (_n, tulong), (_t'30, tint), (_t'29, tint),
               (_t'28, (tptr tuchar)), (_t'27, tulong), (_t'26, tint),
               (_t'25, tint), (_t'24, tulong), (_t'23, tint), (_t'22, tint),
               (_t'21, tint), (_t'20, tint), (_t'19, tint), (_t'18, tint),
               (_t'17, tint), (_t'16, tint), (_t'15, tint), (_t'14, tint),
               (_t'13, tint), (_t'12, tint), (_t'11, tint), (_t'10, tint),
               (_t'9, tint), (_t'8, tint), (_t'7, tint), (_t'6, tint),
               (_t'5, tint), (_t'4, tint), (_t'3, (tptr tuchar)),
               (_t'2, (tptr tuchar)), (_t'1, tint), (_t'58, tuchar),
               (_t'57, (tptr tuchar)), (_t'56, (tptr tuchar)),
               (_t'55, (tptr tuchar)), (_t'54, (tptr tuchar)),
               (_t'53, (tptr tuchar)), (_t'52, (tptr tuchar)),
               (_t'51, tuchar), (_t'50, (tptr tuchar)),
               (_t'49, (tptr tuchar)), (_t'48, tuchar),
               (_t'47, (tptr tuchar)), (_t'46, (tptr tuchar)),
               (_t'45, (tptr tuchar)), (_t'44, (tptr tuchar)),
               (_t'43, tuchar), (_t'42, (tptr tuchar)),
               (_t'41, (tptr tuchar)), (_t'40, (tptr tuchar)),
               (_t'39, tuchar), (_t'38, (tptr tuchar)),
               (_t'37, (tptr tuchar)), (_t'36, (tptr tuchar)),
               (_t'35, (tptr tuchar)), (_t'34, (tptr tuchar)),
               (_t'33, (tptr tuchar)), (_t'32, tuchar), (_t'31, tulong)],
  fn_body :=
(Stmt.Ssequence
  (Stmt.Sassign (Expr.Evar _len tulong)
    (Expr.Econst_int (Integers.Int.repr 0) tint))
  (Stmt.Ssequence
    (Stmt.Ssequence
      (Stmt.Ssequence
        (Stmt.Sset _t'55
          (Expr.Efield
            (Expr.Ederef (Expr.Etempvar _c (tptr (Ty.Tstruct _pctx noattr)))
              (Ty.Tstruct _pctx noattr)) _p (tptr tuchar)))
        (Stmt.Ssequence
          (Stmt.Sset _t'56
            (Expr.Efield
              (Expr.Ederef
                (Expr.Etempvar _c (tptr (Ty.Tstruct _pctx noattr)))
                (Ty.Tstruct _pctx noattr)) _end (tptr tuchar)))
          (Stmt.Sifthenelse (Expr.Ebinop Binop.Oge
                              (Expr.Etempvar _t'55 (tptr tuchar))
                              (Expr.Etempvar _t'56 (tptr tuchar)) tint)
            (Stmt.Sset _t'1 (Expr.Econst_int (Integers.Int.repr 1) tint))
            (Stmt.Ssequence
              (Stmt.Sset _t'57
                (Expr.Efield
                  (Expr.Ederef
                    (Expr.Etempvar _c (tptr (Ty.Tstruct _pctx noattr)))
                    (Ty.Tstruct _pctx noattr)) _p (tptr tuchar)))
              (Stmt.Ssequence
                (Stmt.Sset _t'58
                  (Expr.Ederef (Expr.Etempvar _t'57 (tptr tuchar)) tuchar))
                (Stmt.Sset _t'1
                  (Expr.Ecast
                    (Expr.Ebinop Binop.One (Expr.Etempvar _t'58 tuchar)
                      (Expr.Econst_int (Integers.Int.repr 34) tint) tint)
                    tbool)))))))
      (Stmt.Sifthenelse (Expr.Etempvar _t'1 tint)
        (Stmt.Sreturn (some (Expr.Eunop Unop.Oneg
                              (Expr.Econst_int (Integers.Int.repr 22) tint)
                              tint)))
        Stmt.Sskip))
    (Stmt.Ssequence
      (Stmt.Ssequence
        (Stmt.Sset _t'54
          (Expr.Efield
            (Expr.Ederef (Expr.Etempvar _c (tptr (Ty.Tstruct _pctx noattr)))
              (Ty.Tstruct _pctx noattr)) _p (tptr tuchar)))
        (Stmt.Sassign
          (Expr.Efield
            (Expr.Ederef (Expr.Etempvar _c (tptr (Ty.Tstruct _pctx noattr)))
              (Ty.Tstruct _pctx noattr)) _p (tptr tuchar))
          (Expr.Ebinop Binop.Oadd (Expr.Etempvar _t'54 (tptr tuchar))
            (Expr.Econst_int (Integers.Int.repr 1) tint) (tptr tuchar))))
      (Stmt.Ssequence
        (Stmt.Sloop
          (Stmt.Ssequence
            Stmt.Sskip
            (Stmt.Ssequence
              (Stmt.Ssequence
                (Stmt.Sset _t'52
                  (Expr.Efield
                    (Expr.Ederef
                      (Expr.Etempvar _c (tptr (Ty.Tstruct _pctx noattr)))
                      (Ty.Tstruct _pctx noattr)) _p (tptr tuchar)))
                (Stmt.Ssequence
                  (Stmt.Sset _t'53
                    (Expr.Efield
                      (Expr.Ederef
                        (Expr.Etempvar _c (tptr (Ty.Tstruct _pctx noattr)))
                        (Ty.Tstruct _pctx noattr)) _end (tptr tuchar)))
                  (Stmt.Sifthenelse (Expr.Ebinop Binop.Oge
                                      (Expr.Etempvar _t'52 (tptr tuchar))
                                      (Expr.Etempvar _t'53 (tptr tuchar))
                                      tint)
                    (Stmt.Sreturn (some (Expr.Eunop Unop.Oneg
                                          (Expr.Econst_int (Integers.Int.repr 22) tint)
                                          tint)))
                    Stmt.Sskip)))
              (Stmt.Ssequence
                (Stmt.Ssequence
                  (Stmt.Ssequence
                    (Stmt.Sset _t'2
                      (Expr.Efield
                        (Expr.Ederef
                          (Expr.Etempvar _c (tptr (Ty.Tstruct _pctx noattr)))
                          (Ty.Tstruct _pctx noattr)) _p (tptr tuchar)))
                    (Stmt.Sassign
                      (Expr.Efield
                        (Expr.Ederef
                          (Expr.Etempvar _c (tptr (Ty.Tstruct _pctx noattr)))
                          (Ty.Tstruct _pctx noattr)) _p (tptr tuchar))
                      (Expr.Ebinop Binop.Oadd
                        (Expr.Etempvar _t'2 (tptr tuchar))
                        (Expr.Econst_int (Integers.Int.repr 1) tint)
                        (tptr tuchar))))
                  (Stmt.Ssequence
                    (Stmt.Sset _t'51
                      (Expr.Ederef (Expr.Etempvar _t'2 (tptr tuchar)) tuchar))
                    (Stmt.Sset _ch
                      (Expr.Ecast
                        (Expr.Ecast (Expr.Etempvar _t'51 tuchar) tuchar)
                        tuchar))))
                (Stmt.Ssequence
                  (Stmt.Sifthenelse (Expr.Ebinop Binop.Oeq
                                      (Expr.Etempvar _ch tuchar)
                                      (Expr.Econst_int (Integers.Int.repr 34) tint)
                                      tint)
                    Stmt.Sbreak
                    Stmt.Sskip)
                  (Stmt.Sifthenelse (Expr.Ebinop Binop.Oeq
                                      (Expr.Etempvar _ch tuchar)
                                      (Expr.Econst_int (Integers.Int.repr 92) tint)
                                      tint)
                    (Stmt.Ssequence
                      (Stmt.Ssequence
                        (Stmt.Sset _t'49
                          (Expr.Efield
                            (Expr.Ederef
                              (Expr.Etempvar _c (tptr (Ty.Tstruct _pctx noattr)))
                              (Ty.Tstruct _pctx noattr)) _p (tptr tuchar)))
                        (Stmt.Ssequence
                          (Stmt.Sset _t'50
                            (Expr.Efield
                              (Expr.Ederef
                                (Expr.Etempvar _c (tptr (Ty.Tstruct _pctx noattr)))
                                (Ty.Tstruct _pctx noattr)) _end
                              (tptr tuchar)))
                          (Stmt.Sifthenelse (Expr.Ebinop Binop.Oge
                                              (Expr.Etempvar _t'49 (tptr tuchar))
                                              (Expr.Etempvar _t'50 (tptr tuchar))
                                              tint)
                            (Stmt.Sreturn (some (Expr.Eunop Unop.Oneg
                                                  (Expr.Econst_int (Integers.Int.repr 22) tint)
                                                  tint)))
                            Stmt.Sskip)))
                      (Stmt.Ssequence
                        (Stmt.Ssequence
                          (Stmt.Ssequence
                            (Stmt.Sset _t'3
                              (Expr.Efield
                                (Expr.Ederef
                                  (Expr.Etempvar _c (tptr (Ty.Tstruct _pctx noattr)))
                                  (Ty.Tstruct _pctx noattr)) _p
                                (tptr tuchar)))
                            (Stmt.Sassign
                              (Expr.Efield
                                (Expr.Ederef
                                  (Expr.Etempvar _c (tptr (Ty.Tstruct _pctx noattr)))
                                  (Ty.Tstruct _pctx noattr)) _p
                                (tptr tuchar))
                              (Expr.Ebinop Binop.Oadd
                                (Expr.Etempvar _t'3 (tptr tuchar))
                                (Expr.Econst_int (Integers.Int.repr 1) tint)
                                (tptr tuchar))))
                          (Stmt.Ssequence
                            (Stmt.Sset _t'48
                              (Expr.Ederef (Expr.Etempvar _t'3 (tptr tuchar))
                                tuchar))
                            (Stmt.Sset _e
                              (Expr.Ecast (Expr.Etempvar _t'48 tuchar)
                                tuchar))))
                        (Stmt.Ssequence
                          (Stmt.Sswitch (Expr.Etempvar _e tuchar)
                            (LStmts.LScons (some 34)
                              (Stmt.Ssequence
                                (Stmt.Ssequence
                                  (Stmt.Scall (some _t'4)
                                    (Expr.Evar _emit_byte (Ty.Tfunction
                                                            [(tptr tuchar),
                                                             tulong,
                                                             (tptr tulong),
                                                             tuchar] tint
                                                            cc_default))
                                    [(Expr.Etempvar _dst (tptr tuchar)),
                                     (Expr.Etempvar _cap tulong),
                                     (Expr.Eaddrof (Expr.Evar _len tulong)
                                       (tptr tulong)),
                                     (Expr.Econst_int (Integers.Int.repr 34) tint)])
                                  (Stmt.Sset _ret (Expr.Etempvar _t'4 tint)))
                                Stmt.Sbreak)
                              (LStmts.LScons (some 92)
                                (Stmt.Ssequence
                                  (Stmt.Ssequence
                                    (Stmt.Scall (some _t'5)
                                      (Expr.Evar _emit_byte (Ty.Tfunction
                                                              [(tptr tuchar),
                                                               tulong,
                                                               (tptr tulong),
                                                               tuchar] tint
                                                              cc_default))
                                      [(Expr.Etempvar _dst (tptr tuchar)),
                                       (Expr.Etempvar _cap tulong),
                                       (Expr.Eaddrof (Expr.Evar _len tulong)
                                         (tptr tulong)),
                                       (Expr.Econst_int (Integers.Int.repr 92) tint)])
                                    (Stmt.Sset _ret
                                      (Expr.Etempvar _t'5 tint)))
                                  Stmt.Sbreak)
                                (LStmts.LScons (some 47)
                                  (Stmt.Ssequence
                                    (Stmt.Ssequence
                                      (Stmt.Scall (some _t'6)
                                        (Expr.Evar _emit_byte (Ty.Tfunction
                                                                [(tptr tuchar),
                                                                 tulong,
                                                                 (tptr tulong),
                                                                 tuchar] tint
                                                                cc_default))
                                        [(Expr.Etempvar _dst (tptr tuchar)),
                                         (Expr.Etempvar _cap tulong),
                                         (Expr.Eaddrof
                                           (Expr.Evar _len tulong)
                                           (tptr tulong)),
                                         (Expr.Econst_int (Integers.Int.repr 47) tint)])
                                      (Stmt.Sset _ret
                                        (Expr.Etempvar _t'6 tint)))
                                    Stmt.Sbreak)
                                  (LStmts.LScons (some 98)
                                    (Stmt.Ssequence
                                      (Stmt.Ssequence
                                        (Stmt.Scall (some _t'7)
                                          (Expr.Evar _emit_byte (Ty.Tfunction
                                                                  [(tptr tuchar),
                                                                   tulong,
                                                                   (tptr tulong),
                                                                   tuchar]
                                                                  tint
                                                                  cc_default))
                                          [(Expr.Etempvar _dst (tptr tuchar)),
                                           (Expr.Etempvar _cap tulong),
                                           (Expr.Eaddrof
                                             (Expr.Evar _len tulong)
                                             (tptr tulong)),
                                           (Expr.Econst_int (Integers.Int.repr 8) tint)])
                                        (Stmt.Sset _ret
                                          (Expr.Etempvar _t'7 tint)))
                                      Stmt.Sbreak)
                                    (LStmts.LScons (some 102)
                                      (Stmt.Ssequence
                                        (Stmt.Ssequence
                                          (Stmt.Scall (some _t'8)
                                            (Expr.Evar _emit_byte (Ty.Tfunction
                                                                    [(tptr tuchar),
                                                                    tulong,
                                                                    (tptr tulong),
                                                                    tuchar]
                                                                    tint
                                                                    cc_default))
                                            [(Expr.Etempvar _dst (tptr tuchar)),
                                             (Expr.Etempvar _cap tulong),
                                             (Expr.Eaddrof
                                               (Expr.Evar _len tulong)
                                               (tptr tulong)),
                                             (Expr.Econst_int (Integers.Int.repr 12) tint)])
                                          (Stmt.Sset _ret
                                            (Expr.Etempvar _t'8 tint)))
                                        Stmt.Sbreak)
                                      (LStmts.LScons (some 110)
                                        (Stmt.Ssequence
                                          (Stmt.Ssequence
                                            (Stmt.Scall (some _t'9)
                                              (Expr.Evar _emit_byte (Ty.Tfunction
                                                                    [(tptr tuchar),
                                                                    tulong,
                                                                    (tptr tulong),
                                                                    tuchar]
                                                                    tint
                                                                    cc_default))
                                              [(Expr.Etempvar _dst (tptr tuchar)),
                                               (Expr.Etempvar _cap tulong),
                                               (Expr.Eaddrof
                                                 (Expr.Evar _len tulong)
                                                 (tptr tulong)),
                                               (Expr.Econst_int (Integers.Int.repr 10) tint)])
                                            (Stmt.Sset _ret
                                              (Expr.Etempvar _t'9 tint)))
                                          Stmt.Sbreak)
                                        (LStmts.LScons (some 114)
                                          (Stmt.Ssequence
                                            (Stmt.Ssequence
                                              (Stmt.Scall (some _t'10)
                                                (Expr.Evar _emit_byte 
                                                (Ty.Tfunction
                                                  [(tptr tuchar), tulong,
                                                   (tptr tulong), tuchar]
                                                  tint cc_default))
                                                [(Expr.Etempvar _dst (tptr tuchar)),
                                                 (Expr.Etempvar _cap tulong),
                                                 (Expr.Eaddrof
                                                   (Expr.Evar _len tulong)
                                                   (tptr tulong)),
                                                 (Expr.Econst_int (Integers.Int.repr 13) tint)])
                                              (Stmt.Sset _ret
                                                (Expr.Etempvar _t'10 tint)))
                                            Stmt.Sbreak)
                                          (LStmts.LScons (some 116)
                                            (Stmt.Ssequence
                                              (Stmt.Ssequence
                                                (Stmt.Scall (some _t'11)
                                                  (Expr.Evar _emit_byte 
                                                  (Ty.Tfunction
                                                    [(tptr tuchar), tulong,
                                                     (tptr tulong), tuchar]
                                                    tint cc_default))
                                                  [(Expr.Etempvar _dst (tptr tuchar)),
                                                   (Expr.Etempvar _cap tulong),
                                                   (Expr.Eaddrof
                                                     (Expr.Evar _len tulong)
                                                     (tptr tulong)),
                                                   (Expr.Econst_int (Integers.Int.repr 9) tint)])
                                                (Stmt.Sset _ret
                                                  (Expr.Etempvar _t'11 tint)))
                                              Stmt.Sbreak)
                                            (LStmts.LScons (some 117)
                                              (Stmt.Ssequence
                                                (Stmt.Ssequence
                                                  (Stmt.Sset _t'46
                                                    (Expr.Efield
                                                      (Expr.Ederef
                                                        (Expr.Etempvar _c (tptr (Ty.Tstruct _pctx noattr)))
                                                        (Ty.Tstruct _pctx noattr))
                                                      _end (tptr tuchar)))
                                                  (Stmt.Ssequence
                                                    (Stmt.Sset _t'47
                                                      (Expr.Efield
                                                        (Expr.Ederef
                                                          (Expr.Etempvar _c (tptr (Ty.Tstruct _pctx noattr)))
                                                          (Ty.Tstruct _pctx noattr))
                                                        _p (tptr tuchar)))
                                                    (Stmt.Sifthenelse 
                                                      (Expr.Ebinop Binop.Olt
                                                        (Expr.Ebinop Binop.Osub
                                                          (Expr.Etempvar _t'46 (tptr tuchar))
                                                          (Expr.Etempvar _t'47 (tptr tuchar))
                                                          tlong)
                                                        (Expr.Econst_int (Integers.Int.repr 4) tint)
                                                        tint)
                                                      (Stmt.Sreturn (some 
                                                        (Expr.Eunop Unop.Oneg
                                                          (Expr.Econst_int (Integers.Int.repr 22) tint)
                                                          tint)))
                                                      Stmt.Sskip)))
                                                (Stmt.Ssequence
                                                  (Stmt.Ssequence
                                                    (Stmt.Ssequence
                                                      (Stmt.Sset _t'45
                                                        (Expr.Efield
                                                          (Expr.Ederef
                                                            (Expr.Etempvar _c (tptr (Ty.Tstruct _pctx noattr)))
                                                            (Ty.Tstruct _pctx noattr))
                                                          _p (tptr tuchar)))
                                                      (Stmt.Scall (some _t'12)
                                                        (Expr.Evar _hex4 
                                                        (Ty.Tfunction
                                                          [(tptr tuchar)]
                                                          tint cc_default))
                                                        [(Expr.Etempvar _t'45 (tptr tuchar))]))
                                                    (Stmt.Sset _cp
                                                      (Expr.Etempvar _t'12 tint)))
                                                  (Stmt.Ssequence
                                                    (Stmt.Sifthenelse 
                                                      (Expr.Ebinop Binop.Ole
                                                        (Expr.Etempvar _cp tint)
                                                        (Expr.Econst_int (Integers.Int.repr 0) tint)
                                                        tint)
                                                      (Stmt.Sreturn (some 
                                                        (Expr.Eunop Unop.Oneg
                                                          (Expr.Econst_int (Integers.Int.repr 22) tint)
                                                          tint)))
                                                      Stmt.Sskip)
                                                    (Stmt.Ssequence
                                                      (Stmt.Ssequence
                                                        (Stmt.Sset _t'44
                                                          (Expr.Efield
                                                            (Expr.Ederef
                                                              (Expr.Etempvar _c (tptr (Ty.Tstruct _pctx noattr)))
                                                              (Ty.Tstruct _pctx noattr))
                                                            _p (tptr tuchar)))
                                                        (Stmt.Sassign
                                                          (Expr.Efield
                                                            (Expr.Ederef
                                                              (Expr.Etempvar _c (tptr (Ty.Tstruct _pctx noattr)))
                                                              (Ty.Tstruct _pctx noattr))
                                                            _p (tptr tuchar))
                                                          (Expr.Ebinop Binop.Oadd
                                                            (Expr.Etempvar _t'44 (tptr tuchar))
                                                            (Expr.Econst_int (Integers.Int.repr 4) tint)
                                                            (tptr tuchar))))
                                                      (Stmt.Ssequence
                                                        (Stmt.Ssequence
                                                          (Stmt.Sifthenelse 
                                                            (Expr.Ebinop Binop.Oge
                                                              (Expr.Etempvar _cp tint)
                                                              (Expr.Econst_int (Integers.Int.repr 55296) tint)
                                                              tint)
                                                            (Stmt.Sset _t'18
                                                              (Expr.Ecast
                                                                (Expr.Ebinop Binop.Ole
                                                                  (Expr.Etempvar _cp tint)
                                                                  (Expr.Econst_int (Integers.Int.repr 56319) tint)
                                                                  tint)
                                                                tbool))
                                                            (Stmt.Sset _t'18
                                                              (Expr.Econst_int (Integers.Int.repr 0) tint)))
                                                          (Stmt.Sifthenelse (Expr.Etempvar _t'18 tint)
                                                            (Stmt.Ssequence
                                                              (Stmt.Ssequence
                                                                (Stmt.Ssequence
                                                                  (Stmt.Ssequence
                                                                    (Stmt.Sset _t'40
                                                                    (Expr.Efield
                                                                    (Expr.Ederef
                                                                    (Expr.Etempvar _c (tptr (Ty.Tstruct _pctx noattr)))
                                                                    (Ty.Tstruct _pctx noattr))
                                                                    _end
                                                                    (tptr tuchar)))
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Sset _t'41
                                                                    (Expr.Efield
                                                                    (Expr.Ederef
                                                                    (Expr.Etempvar _c (tptr (Ty.Tstruct _pctx noattr)))
                                                                    (Ty.Tstruct _pctx noattr))
                                                                    _p
                                                                    (tptr tuchar)))
                                                                    (Stmt.Sifthenelse 
                                                                    (Expr.Ebinop Binop.Olt
                                                                    (Expr.Ebinop Binop.Osub
                                                                    (Expr.Etempvar _t'40 (tptr tuchar))
                                                                    (Expr.Etempvar _t'41 (tptr tuchar))
                                                                    tlong)
                                                                    (Expr.Econst_int (Integers.Int.repr 6) tint)
                                                                    tint)
                                                                    (Stmt.Sset _t'13
                                                                    (Expr.Econst_int (Integers.Int.repr 1) tint))
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Sset _t'42
                                                                    (Expr.Efield
                                                                    (Expr.Ederef
                                                                    (Expr.Etempvar _c (tptr (Ty.Tstruct _pctx noattr)))
                                                                    (Ty.Tstruct _pctx noattr))
                                                                    _p
                                                                    (tptr tuchar)))
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Sset _t'43
                                                                    (Expr.Ederef
                                                                    (Expr.Ebinop Binop.Oadd
                                                                    (Expr.Etempvar _t'42 (tptr tuchar))
                                                                    (Expr.Econst_int (Integers.Int.repr 0) tint)
                                                                    (tptr tuchar))
                                                                    tuchar))
                                                                    (Stmt.Sset _t'13
                                                                    (Expr.Ecast
                                                                    (Expr.Ebinop Binop.One
                                                                    (Expr.Etempvar _t'43 tuchar)
                                                                    (Expr.Econst_int (Integers.Int.repr 92) tint)
                                                                    tint)
                                                                    tbool)))))))
                                                                  (Stmt.Sifthenelse (Expr.Etempvar _t'13 tint)
                                                                    (Stmt.Sset _t'14
                                                                    (Expr.Econst_int (Integers.Int.repr 1) tint))
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Sset _t'38
                                                                    (Expr.Efield
                                                                    (Expr.Ederef
                                                                    (Expr.Etempvar _c (tptr (Ty.Tstruct _pctx noattr)))
                                                                    (Ty.Tstruct _pctx noattr))
                                                                    _p
                                                                    (tptr tuchar)))
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Sset _t'39
                                                                    (Expr.Ederef
                                                                    (Expr.Ebinop Binop.Oadd
                                                                    (Expr.Etempvar _t'38 (tptr tuchar))
                                                                    (Expr.Econst_int (Integers.Int.repr 1) tint)
                                                                    (tptr tuchar))
                                                                    tuchar))
                                                                    (Stmt.Sset _t'14
                                                                    (Expr.Ecast
                                                                    (Expr.Ebinop Binop.One
                                                                    (Expr.Etempvar _t'39 tuchar)
                                                                    (Expr.Econst_int (Integers.Int.repr 117) tint)
                                                                    tint)
                                                                    tbool))))))
                                                                (Stmt.Sifthenelse (Expr.Etempvar _t'14 tint)
                                                                  (Stmt.Sreturn (some 
                                                                    (Expr.Eunop Unop.Oneg
                                                                    (Expr.Econst_int (Integers.Int.repr 22) tint)
                                                                    tint)))
                                                                  Stmt.Sskip))
                                                              (Stmt.Ssequence
                                                                (Stmt.Ssequence
                                                                  (Stmt.Ssequence
                                                                    (Stmt.Sset _t'37
                                                                    (Expr.Efield
                                                                    (Expr.Ederef
                                                                    (Expr.Etempvar _c (tptr (Ty.Tstruct _pctx noattr)))
                                                                    (Ty.Tstruct _pctx noattr))
                                                                    _p
                                                                    (tptr tuchar)))
                                                                    (Stmt.Scall (some _t'15)
                                                                    (Expr.Evar _hex4 
                                                                    (Ty.Tfunction
                                                                    [(tptr tuchar)]
                                                                    tint
                                                                    cc_default))
                                                                    [(Expr.Ebinop Binop.Oadd
                                                                    (Expr.Etempvar _t'37 (tptr tuchar))
                                                                    (Expr.Econst_int (Integers.Int.repr 2) tint)
                                                                    (tptr tuchar))]))
                                                                  (Stmt.Sset _lo
                                                                    (Expr.Etempvar _t'15 tint)))
                                                                (Stmt.Ssequence
                                                                  (Stmt.Ssequence
                                                                    (Stmt.Sifthenelse 
                                                                    (Expr.Ebinop Binop.Olt
                                                                    (Expr.Etempvar _lo tint)
                                                                    (Expr.Econst_int (Integers.Int.repr 56320) tint)
                                                                    tint)
                                                                    (Stmt.Sset _t'16
                                                                    (Expr.Econst_int (Integers.Int.repr 1) tint))
                                                                    (Stmt.Sset _t'16
                                                                    (Expr.Ecast
                                                                    (Expr.Ebinop Binop.Ogt
                                                                    (Expr.Etempvar _lo tint)
                                                                    (Expr.Econst_int (Integers.Int.repr 57343) tint)
                                                                    tint)
                                                                    tbool)))
                                                                    (Stmt.Sifthenelse (Expr.Etempvar _t'16 tint)
                                                                    (Stmt.Sreturn (some 
                                                                    (Expr.Eunop Unop.Oneg
                                                                    (Expr.Econst_int (Integers.Int.repr 22) tint)
                                                                    tint)))
                                                                    Stmt.Sskip))
                                                                  (Stmt.Ssequence
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Sset _t'36
                                                                    (Expr.Efield
                                                                    (Expr.Ederef
                                                                    (Expr.Etempvar _c (tptr (Ty.Tstruct _pctx noattr)))
                                                                    (Ty.Tstruct _pctx noattr))
                                                                    _p
                                                                    (tptr tuchar)))
                                                                    (Stmt.Sassign
                                                                    (Expr.Efield
                                                                    (Expr.Ederef
                                                                    (Expr.Etempvar _c (tptr (Ty.Tstruct _pctx noattr)))
                                                                    (Ty.Tstruct _pctx noattr))
                                                                    _p
                                                                    (tptr tuchar))
                                                                    (Expr.Ebinop Binop.Oadd
                                                                    (Expr.Etempvar _t'36 (tptr tuchar))
                                                                    (Expr.Econst_int (Integers.Int.repr 6) tint)
                                                                    (tptr tuchar))))
                                                                    (Stmt.Sset _cp
                                                                    (Expr.Ebinop Binop.Oadd
                                                                    (Expr.Ebinop Binop.Oadd
                                                                    (Expr.Econst_int (Integers.Int.repr 65536) tint)
                                                                    (Expr.Ebinop Binop.Oshl
                                                                    (Expr.Ebinop Binop.Osub
                                                                    (Expr.Etempvar _cp tint)
                                                                    (Expr.Econst_int (Integers.Int.repr 55296) tint)
                                                                    tint)
                                                                    (Expr.Econst_int (Integers.Int.repr 10) tint)
                                                                    tint)
                                                                    tint)
                                                                    (Expr.Ebinop Binop.Osub
                                                                    (Expr.Etempvar _lo tint)
                                                                    (Expr.Econst_int (Integers.Int.repr 56320) tint)
                                                                    tint)
                                                                    tint))))))
                                                            (Stmt.Ssequence
                                                              (Stmt.Sifthenelse 
                                                                (Expr.Ebinop Binop.Oge
                                                                  (Expr.Etempvar _cp tint)
                                                                  (Expr.Econst_int (Integers.Int.repr 56320) tint)
                                                                  tint)
                                                                (Stmt.Sset _t'17
                                                                  (Expr.Ecast
                                                                    (Expr.Ebinop Binop.Ole
                                                                    (Expr.Etempvar _cp tint)
                                                                    (Expr.Econst_int (Integers.Int.repr 57343) tint)
                                                                    tint)
                                                                    tbool))
                                                                (Stmt.Sset _t'17
                                                                  (Expr.Econst_int (Integers.Int.repr 0) tint)))
                                                              (Stmt.Sifthenelse (Expr.Etempvar _t'17 tint)
                                                                (Stmt.Sreturn (some 
                                                                  (Expr.Eunop Unop.Oneg
                                                                    (Expr.Econst_int (Integers.Int.repr 22) tint)
                                                                    tint)))
                                                                Stmt.Sskip))))
                                                        (Stmt.Ssequence
                                                          (Stmt.Sifthenelse 
                                                            (Expr.Ebinop Binop.Olt
                                                              (Expr.Etempvar _cp tint)
                                                              (Expr.Econst_int (Integers.Int.repr 65536) tint)
                                                              tint)
                                                            (Stmt.Ssequence
                                                              (Stmt.Scall (some _t'19)
                                                                (Expr.Evar _utf8_emit 
                                                                (Ty.Tfunction
                                                                  [(tptr tuchar),
                                                                   tulong,
                                                                   (tptr tulong),
                                                                   tuint]
                                                                  tint
                                                                  cc_default))
                                                                [(Expr.Etempvar _dst (tptr tuchar)),
                                                                 (Expr.Etempvar _cap tulong),
                                                                 (Expr.Eaddrof
                                                                   (Expr.Evar _len tulong)
                                                                   (tptr tulong)),
                                                                 (Expr.Etempvar _cp tint)])
                                                              (Stmt.Sset _ret
                                                                (Expr.Etempvar _t'19 tint)))
                                                            (Stmt.Ssequence
                                                              (Stmt.Ssequence
                                                                (Stmt.Scall (some _t'20)
                                                                  (Expr.Evar _emit_byte 
                                                                  (Ty.Tfunction
                                                                    [(tptr tuchar),
                                                                    tulong,
                                                                    (tptr tulong),
                                                                    tuchar]
                                                                    tint
                                                                    cc_default))
                                                                  [(Expr.Etempvar _dst (tptr tuchar)),
                                                                   (Expr.Etempvar _cap tulong),
                                                                   (Expr.Eaddrof
                                                                    (Expr.Evar _len tulong)
                                                                    (tptr tulong)),
                                                                   (Expr.Ebinop Binop.Oor
                                                                    (Expr.Econst_int (Integers.Int.repr 240) tint)
                                                                    (Expr.Ebinop Binop.Oshr
                                                                    (Expr.Etempvar _cp tint)
                                                                    (Expr.Econst_int (Integers.Int.repr 18) tint)
                                                                    tint)
                                                                    tint)])
                                                                (Stmt.Sset _ret
                                                                  (Expr.Etempvar _t'20 tint)))
                                                              (Stmt.Ssequence
                                                                (Stmt.Sifthenelse 
                                                                  (Expr.Eunop Unop.Onotbool
                                                                    (Expr.Etempvar _ret tint)
                                                                    tint)
                                                                  (Stmt.Ssequence
                                                                    (Stmt.Scall (some _t'21)
                                                                    (Expr.Evar _emit_byte 
                                                                    (Ty.Tfunction
                                                                    [(tptr tuchar),
                                                                    tulong,
                                                                    (tptr tulong),
                                                                    tuchar]
                                                                    tint
                                                                    cc_default))
                                                                    [(Expr.Etempvar _dst (tptr tuchar)),
                                                                    (Expr.Etempvar _cap tulong),
                                                                    (Expr.Eaddrof
                                                                    (Expr.Evar _len tulong)
                                                                    (tptr tulong)),
                                                                    (Expr.Ebinop Binop.Oor
                                                                    (Expr.Econst_int (Integers.Int.repr 128) tint)
                                                                    (Expr.Ebinop Binop.Oand
                                                                    (Expr.Ebinop Binop.Oshr
                                                                    (Expr.Etempvar _cp tint)
                                                                    (Expr.Econst_int (Integers.Int.repr 12) tint)
                                                                    tint)
                                                                    (Expr.Econst_int (Integers.Int.repr 63) tint)
                                                                    tint)
                                                                    tint)])
                                                                    (Stmt.Sset _ret
                                                                    (Expr.Etempvar _t'21 tint)))
                                                                  Stmt.Sskip)
                                                                (Stmt.Ssequence
                                                                  (Stmt.Sifthenelse 
                                                                    (Expr.Eunop Unop.Onotbool
                                                                    (Expr.Etempvar _ret tint)
                                                                    tint)
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Scall (some _t'22)
                                                                    (Expr.Evar _emit_byte 
                                                                    (Ty.Tfunction
                                                                    [(tptr tuchar),
                                                                    tulong,
                                                                    (tptr tulong),
                                                                    tuchar]
                                                                    tint
                                                                    cc_default))
                                                                    [(Expr.Etempvar _dst (tptr tuchar)),
                                                                    (Expr.Etempvar _cap tulong),
                                                                    (Expr.Eaddrof
                                                                    (Expr.Evar _len tulong)
                                                                    (tptr tulong)),
                                                                    (Expr.Ebinop Binop.Oor
                                                                    (Expr.Econst_int (Integers.Int.repr 128) tint)
                                                                    (Expr.Ebinop Binop.Oand
                                                                    (Expr.Ebinop Binop.Oshr
                                                                    (Expr.Etempvar _cp tint)
                                                                    (Expr.Econst_int (Integers.Int.repr 6) tint)
                                                                    tint)
                                                                    (Expr.Econst_int (Integers.Int.repr 63) tint)
                                                                    tint)
                                                                    tint)])
                                                                    (Stmt.Sset _ret
                                                                    (Expr.Etempvar _t'22 tint)))
                                                                    Stmt.Sskip)
                                                                  (Stmt.Sifthenelse 
                                                                    (Expr.Eunop Unop.Onotbool
                                                                    (Expr.Etempvar _ret tint)
                                                                    tint)
                                                                    (Stmt.Ssequence
                                                                    (Stmt.Scall (some _t'23)
                                                                    (Expr.Evar _emit_byte 
                                                                    (Ty.Tfunction
                                                                    [(tptr tuchar),
                                                                    tulong,
                                                                    (tptr tulong),
                                                                    tuchar]
                                                                    tint
                                                                    cc_default))
                                                                    [(Expr.Etempvar _dst (tptr tuchar)),
                                                                    (Expr.Etempvar _cap tulong),
                                                                    (Expr.Eaddrof
                                                                    (Expr.Evar _len tulong)
                                                                    (tptr tulong)),
                                                                    (Expr.Ebinop Binop.Oor
                                                                    (Expr.Econst_int (Integers.Int.repr 128) tint)
                                                                    (Expr.Ebinop Binop.Oand
                                                                    (Expr.Etempvar _cp tint)
                                                                    (Expr.Econst_int (Integers.Int.repr 63) tint)
                                                                    tint)
                                                                    tint)])
                                                                    (Stmt.Sset _ret
                                                                    (Expr.Etempvar _t'23 tint)))
                                                                    Stmt.Sskip)))))
                                                          Stmt.Sbreak))))))
                                              (LStmts.LScons none
                                                (Stmt.Sreturn (some (Expr.Eunop Unop.Oneg
                                                                    (Expr.Econst_int (Integers.Int.repr 22) tint)
                                                                    tint)))
                                                LStmts.LSnil)))))))))))
                          (Stmt.Sifthenelse (Expr.Etempvar _ret tint)
                            (Stmt.Sreturn (some (Expr.Etempvar _ret tint)))
                            Stmt.Sskip))))
                    (Stmt.Sifthenelse (Expr.Ebinop Binop.Olt
                                        (Expr.Etempvar _ch tuchar)
                                        (Expr.Econst_int (Integers.Int.repr 32) tint)
                                        tint)
                      (Stmt.Sreturn (some (Expr.Eunop Unop.Oneg
                                            (Expr.Econst_int (Integers.Int.repr 22) tint)
                                            tint)))
                      (Stmt.Ssequence
                        (Stmt.Ssequence
                          (Stmt.Ssequence
                            (Stmt.Sset _t'33
                              (Expr.Efield
                                (Expr.Ederef
                                  (Expr.Etempvar _c (tptr (Ty.Tstruct _pctx noattr)))
                                  (Ty.Tstruct _pctx noattr)) _p
                                (tptr tuchar)))
                            (Stmt.Ssequence
                              (Stmt.Sset _t'34
                                (Expr.Efield
                                  (Expr.Ederef
                                    (Expr.Etempvar _c (tptr (Ty.Tstruct _pctx noattr)))
                                    (Ty.Tstruct _pctx noattr)) _end
                                  (tptr tuchar)))
                              (Stmt.Ssequence
                                (Stmt.Sset _t'35
                                  (Expr.Efield
                                    (Expr.Ederef
                                      (Expr.Etempvar _c (tptr (Ty.Tstruct _pctx noattr)))
                                      (Ty.Tstruct _pctx noattr)) _p
                                    (tptr tuchar)))
                                (Stmt.Scall (some _t'24)
                                  (Expr.Evar _utf8_width (Ty.Tfunction
                                                           [(tptr tuchar),
                                                            tulong] tulong
                                                           cc_default))
                                  [(Expr.Ebinop Binop.Osub
                                     (Expr.Etempvar _t'33 (tptr tuchar))
                                     (Expr.Econst_int (Integers.Int.repr 1) tint)
                                     (tptr tuchar)),
                                   (Expr.Ebinop Binop.Oadd
                                     (Expr.Ecast
                                       (Expr.Ebinop Binop.Osub
                                         (Expr.Etempvar _t'34 (tptr tuchar))
                                         (Expr.Etempvar _t'35 (tptr tuchar))
                                         tlong) tulong)
                                     (Expr.Econst_int (Integers.Int.repr 1) tint)
                                     tulong)]))))
                          (Stmt.Sset _n (Expr.Etempvar _t'24 tulong)))
                        (Stmt.Ssequence
                          (Stmt.Sifthenelse (Expr.Eunop Unop.Onotbool
                                              (Expr.Etempvar _n tulong) tint)
                            (Stmt.Sreturn (some (Expr.Eunop Unop.Oneg
                                                  (Expr.Econst_int (Integers.Int.repr 22) tint)
                                                  tint)))
                            Stmt.Sskip)
                          (Stmt.Ssequence
                            (Stmt.Ssequence
                              (Stmt.Scall (some _t'25)
                                (Expr.Evar _emit_byte (Ty.Tfunction
                                                        [(tptr tuchar),
                                                         tulong,
                                                         (tptr tulong),
                                                         tuchar] tint
                                                        cc_default))
                                [(Expr.Etempvar _dst (tptr tuchar)),
                                 (Expr.Etempvar _cap tulong),
                                 (Expr.Eaddrof (Expr.Evar _len tulong)
                                   (tptr tulong)),
                                 (Expr.Etempvar _ch tuchar)])
                              (Stmt.Sset _ret (Expr.Etempvar _t'25 tint)))
                            (Stmt.Ssequence
                              (Stmt.Sloop
                                (Stmt.Ssequence
                                  (Stmt.Ssequence
                                    (Stmt.Sifthenelse (Expr.Eunop Unop.Onotbool
                                                        (Expr.Etempvar _ret tint)
                                                        tint)
                                      (Stmt.Ssequence
                                        (Stmt.Ssequence
                                          (Stmt.Sset _t'27
                                            (Expr.Ecast
                                              (Expr.Ebinop Binop.Osub
                                                (Expr.Etempvar _n tulong)
                                                (Expr.Econst_int (Integers.Int.repr 1) tint)
                                                tulong) tulong))
                                          (Stmt.Sset _n
                                            (Expr.Etempvar _t'27 tulong)))
                                        (Stmt.Sset _t'26
                                          (Expr.Ecast
                                            (Expr.Etempvar _t'27 tulong)
                                            tbool)))
                                      (Stmt.Sset _t'26
                                        (Expr.Econst_int (Integers.Int.repr 0) tint)))
                                    (Stmt.Sifthenelse (Expr.Etempvar _t'26 tint)
                                      Stmt.Sskip
                                      Stmt.Sbreak))
                                  (Stmt.Ssequence
                                    (Stmt.Ssequence
                                      (Stmt.Ssequence
                                        (Stmt.Sset _t'28
                                          (Expr.Efield
                                            (Expr.Ederef
                                              (Expr.Etempvar _c (tptr (Ty.Tstruct _pctx noattr)))
                                              (Ty.Tstruct _pctx noattr)) _p
                                            (tptr tuchar)))
                                        (Stmt.Sassign
                                          (Expr.Efield
                                            (Expr.Ederef
                                              (Expr.Etempvar _c (tptr (Ty.Tstruct _pctx noattr)))
                                              (Ty.Tstruct _pctx noattr)) _p
                                            (tptr tuchar))
                                          (Expr.Ebinop Binop.Oadd
                                            (Expr.Etempvar _t'28 (tptr tuchar))
                                            (Expr.Econst_int (Integers.Int.repr 1) tint)
                                            (tptr tuchar))))
                                      (Stmt.Ssequence
                                        (Stmt.Sset _t'32
                                          (Expr.Ederef
                                            (Expr.Etempvar _t'28 (tptr tuchar))
                                            tuchar))
                                        (Stmt.Scall (some _t'29)
                                          (Expr.Evar _emit_byte (Ty.Tfunction
                                                                  [(tptr tuchar),
                                                                   tulong,
                                                                   (tptr tulong),
                                                                   tuchar]
                                                                  tint
                                                                  cc_default))
                                          [(Expr.Etempvar _dst (tptr tuchar)),
                                           (Expr.Etempvar _cap tulong),
                                           (Expr.Eaddrof
                                             (Expr.Evar _len tulong)
                                             (tptr tulong)),
                                           (Expr.Ecast
                                             (Expr.Etempvar _t'32 tuchar)
                                             tuchar)])))
                                    (Stmt.Sset _ret
                                      (Expr.Etempvar _t'29 tint))))
                                Stmt.Sskip)
                              (Stmt.Sifthenelse (Expr.Etempvar _ret tint)
                                (Stmt.Sreturn (some (Expr.Etempvar _ret tint)))
                                Stmt.Sskip)))))))))))
          Stmt.Sskip)
        (Stmt.Ssequence
          (Stmt.Ssequence
            (Stmt.Sifthenelse (Expr.Etempvar _dst (tptr tuchar))
              (Stmt.Sset _t'30
                (Expr.Ecast
                  (Expr.Eunop Unop.Onotbool (Expr.Etempvar _cap tulong) tint)
                  tbool))
              (Stmt.Sset _t'30 (Expr.Econst_int (Integers.Int.repr 0) tint)))
            (Stmt.Sifthenelse (Expr.Etempvar _t'30 tint)
              (Stmt.Sreturn (some (Expr.Eunop Unop.Oneg
                                    (Expr.Econst_int (Integers.Int.repr 28) tint)
                                    tint)))
              Stmt.Sskip))
          (Stmt.Ssequence
            (Stmt.Sifthenelse (Expr.Etempvar _dst (tptr tuchar))
              (Stmt.Ssequence
                (Stmt.Sset _t'31 (Expr.Evar _len tulong))
                (Stmt.Sassign
                  (Expr.Ederef
                    (Expr.Ebinop Binop.Oadd
                      (Expr.Etempvar _dst (tptr tuchar))
                      (Expr.Etempvar _t'31 tulong) (tptr tuchar)) tuchar)
                  (Expr.Econst_int (Integers.Int.repr 0) tint)))
              Stmt.Sskip)
            (Stmt.Sreturn (some (Expr.Econst_int (Integers.Int.repr 0) tint)))))))))
}

def v_retain_reader : GlobVar Ty := {
  gvar_info := (tptr (Ty.Tfunction
                       [(tptr (Ty.Tstruct _pctx noattr)), (tptr tuchar),
                        tulong] tint cc_default)),
  gvar_init := [(InitData.Init_addrof _parse_string (Integers.Ptrofs.repr 0))],
  gvar_readonly := false,
  gvar_volatile := false
}

def composites : List CompositeDef :=
[(CompositeDef.Composite _pctx SU.Struct
   [(Member.Member_plain _p (tptr tuchar)),
    (Member.Member_plain _end (tptr tuchar)),
    (Member.Member_plain _depth tuint),
    (Member.Member_plain _fields (tptr (Ty.Tstruct _json_field noattr))),
    (Member.Member_plain _n_fields tulong),
    (Member.Member_plain _v (tptr (Ty.Tstruct _json_visitor noattr))),
    (Member.Member_plain _v_ctx (tptr tvoid)),
    (Member.Member_plain _scratch (tptr tuchar)),
    (Member.Member_plain _scratch_cap tulong)]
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
 (_hex_nibble, GlobDef.Gfun (FunDef.Internal f_hex_nibble)),
 (_utf8_width, GlobDef.Gfun (FunDef.Internal f_utf8_width)),
 (_hex4, GlobDef.Gfun (FunDef.Internal f_hex4)),
 (_emit_byte, GlobDef.Gfun (FunDef.Internal f_emit_byte)),
 (_utf8_emit, GlobDef.Gfun (FunDef.Internal f_utf8_emit)),
 (_parse_string, GlobDef.Gfun (FunDef.Internal f_parse_string)),
 (_retain_reader, GlobDef.Gvar v_retain_reader)]

def public_idents : List Ident :=
[_retain_reader, _utf8_width, _hex_nibble, ___builtin_debug,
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

end Json_reader

