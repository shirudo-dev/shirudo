-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import NumberRefinement

open CC ShirudoClight Number

namespace NumberRefinement

set_option maxRecDepth 8192
set_option maxHeartbeats 150000

abbrev byteExpr := Expr.Ederef (.Ebinop .Oadd (.Etempvar _s (tptr tuchar))
  (.Etempvar _i tulong) (tptr tuchar)) tuchar
abbrev setByte (id : Ident) := Stmt.Sset id byteExpr
abbrev digitFnTy := Ty.Tfunction [tuchar, tuint] tint cc_default
abbrev callDigitStmt (arg ret : Ident) := Stmt.Scall (some ret)
  (.Evar _digit_value digitFnTy) [.Etempvar arg tuchar, .Etempvar _base tuint]

theorem castChar (m : Mem) (u : BitVec 8) :
    Cop.semCast (charVal u) tuchar tuchar m = some (charVal u) := by
  change some (Val.Vint (Integers.MI.zero_ext 8 (Integers.MI.zero_ext 8
      (Integers.Int.repr (decodeInt [u]))))) =
    some (Val.Vint (Integers.MI.zero_ext 8 (Integers.Int.repr (decodeInt [u]))))
  simp [Integers.MI.zero_ext, BitVec.and_assoc]

theorem callDigit (b : Block) (m : Mem) (t : TempEnv) (k : Cont) (arg ret : Ident)
    (u : BitVec 8) (base : Nat) (harg : t.get arg = some (charVal u))
    (hbase : t.get _base = some (v32 base))
    (hdigit : run (.Callstate (.Internal f_digit_value) [charVal u, v32 base] .Kstop m)
      (.Returnstate (digitRet (digitValue base u.toNat)) .Kstop m)) :
    run (S b (callDigitStmt arg ret) k t m)
      (S b .Sskip k (t.set ret (digitRet (digitValue base u.toNat))) m) := by
  let kc := Cont.Kcall (some ret) f (env b) t k
  have he : doEvalExprlist ge (env b) t m
      [.Etempvar arg tuchar, .Etempvar _base tuint] [tuchar, tuint] =
      some [charVal u, v32 base] := by
    have hc : Cop.semCast (v32 base) tuint tuint m = some (v32 base) := rfl
    simp only [doEvalExprlist, doEvalExpr, harg, hbase, typeof, castChar, hc]
  have first : run (S b (callDigitStmt arg ret) k t m)
      (.Callstate (.Internal f_digit_value) [charVal u, v32 base] kc m) := by
    apply one
    have hc : Cop.classifyFun digitFnTy = .f [tuchar, tuint] tint cc_default := rfl
    simp only [doStep, typeof, hc, he]
    rfl
  exact first.trans ((call_in_context kc rfl hdigit).trans (advance_sound (n := 1) rfl))

theorem doSet (b : Block) (m : Mem) (t : TempEnv) (k : Cont) (id : Ident) (e : Expr) (v : Val)
    (h : doEvalExpr ge (env b) t m e = some v) :
    run (S b (.Sset id e) k t m) (S b .Sskip k (t.set id v) m) := by
  apply one
  simp only [doStep, h]

theorem doChoose (b : Block) (m : Mem) (t : TempEnv) (k : Cont)
    (e : Expr) (yes no : Stmt) (bit : Bool)
    (he : doEvalExpr ge (env b) t m e = some (Val.ofBool bit))
    (ht : typeof e = tint ∨ typeof e = tbool) :
    run (S b (.Sifthenelse e yes no) k t m) (S b (if bit then yes else no) k t m) := by
  have hbool : Cop.boolVal (Val.ofBool bit) (typeof e) m = some bit := by
    rcases ht with h | h <;> rw [h] <;> cases bit <;> rfl
  apply one
  simp only [doStep, he, hbool]

theorem resultBound {base c d : Nat} (h : digitValue base c = some d) : d < 16 := by
  unfold digitValue at h
  cases hh : Shirudo.Hex.nibble c with
  | none => simp only [hh, Option.bind_none] at h
            contradiction
  | some v =>
    rw [hh] at h
    simp only [Option.bind_some] at h
    split at h
    · cases h
      exact Shirudo.Hex.nibble_lt c d hh
    · contradiction

theorem literal32 (n : Nat) : Integers.Int.repr (n : Int) = BitVec.ofNat 32 n := by
  apply BitVec.eq_of_toNat_eq
  rw [u32_toNat_repr, BitVec.toNat_ofNat]

theorem digitSigned (d : Nat) (hd : d < 16) :
    Integers.Int.signed (BitVec.ofNat 32 d) = (d : Int) := by
  have h := i32_signed_repr d (by omega)
  rwa [literal32] at h

abbrev retInvalid := Stmt.Sreturn (some (.Eunop .Oneg
  (.Econst_int (Integers.Int.repr 22) tint) tint))
abbrev digitBad := Expr.Ebinop .Olt (.Etempvar _d tint) (.Econst_int (Integers.Int.repr 0) tint) tint
abbrev testDigit := Stmt.Sifthenelse digitBad retInvalid .Sskip
abbrev valTail := seqR (loopL loop1)
abbrev valK := Cont.Kseq rest .Kstop
abbrev okK := kLoop loop1 valK

#print axioms castChar
end NumberRefinement
