-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import Refinement
import json_reader

open CC ShirudoClight

namespace JsonNibbleProof

private abbrev cId := Json_reader._c
private abbrev f := Json_reader.f_hex_nibble

private def machineResult (c : BitVec 32) : BitVec 32 :=
  if 48 ≤ c.toInt ∧ c.toInt ≤ 57 then c - 48
  else if 97 ≤ c.toInt ∧ c.toInt ≤ 102 then c - 97 + 10
  else if 65 ≤ c.toInt ∧ c.toInt ≤ 70 then c - 65 + 10
  else -1

private theorem model_refinement (c : BitVec 32) : .Vint (machineResult c) = nibbleResult c := by
  have hsub (a : Nat) (ha : (a : Int) ≤ c.toInt) :
      c - BitVec.ofNat 32 a = BitVec.ofNat 32 (c.toInt.toNat - a) := by
    have h : c.toInt - (a : Int) = ((c.toInt.toNat - a : Nat) : Int) := by omega
    rw [← BitVec.ofInt_toInt (x := c)]
    change BitVec.ofInt 32 c.toInt - BitVec.ofInt 32 (a : Int) = _
    rw [BitVec.sub_eq_add_neg, ← BitVec.ofInt_neg, ← BitVec.ofInt_add,
      ← Int.sub_eq_add_neg, h]
    simp [BitVec.ofInt_natCast]
  unfold machineResult nibbleResult Shirudo.Hex.nibble
  split
  · next h =>
    simp [show ¬c.toInt < 0 by omega, show 48 ≤ c.toInt.toNat by omega,
      show c.toInt.toNat ≤ 57 by omega, hsub 48 h.1]
  · next h1 =>
    split
    · next h =>
      simp [show ¬c.toInt < 0 by omega, show ¬c.toInt.toNat ≤ 57 by omega,
        show 97 ≤ c.toInt.toNat by omega, show c.toInt.toNat ≤ 102 by omega,
        hsub 97 h.1, BitVec.ofNat_add]
    · next h2 =>
      split
      · next h =>
        simp [show ¬c.toInt < 0 by omega, show ¬c.toInt.toNat ≤ 57 by omega,
          show ¬97 ≤ c.toInt.toNat by omega, show 65 ≤ c.toInt.toNat by omega,
          show c.toInt.toNat ≤ 70 by omega, hsub 65 h.1, BitVec.ofNat_add]
      · next h3 =>
        by_cases hs : c.toInt < 0
        · simp [hs]
        · have h1' : ¬(48 ≤ c.toInt.toNat ∧ c.toInt.toNat ≤ 57) := by omega
          have h2' : ¬(97 ≤ c.toInt.toNat ∧ c.toInt.toNat ≤ 102) := by omega
          have h3' : ¬(65 ≤ c.toInt.toNat ∧ c.toInt.toNat ≤ 70) := by omega
          simp only [hs, ite_false, h1', h2', h3']

private theorem read_c_after_set (le : TempEnv) (v : Val) (temp : Ident) (hne : temp ≠ cId) :
    (le.set temp v).get cId = le.get cId :=
  PTree.gso _ _ _ _ hne

private theorem temp1_ne : Json_reader._t'1 ≠ cId := by decide
private theorem temp2_ne : Json_reader._t'2 ≠ cId := by decide
private theorem temp3_ne : Json_reader._t'3 ≠ cId := by decide

set_option linter.unusedSimpArgs false in
set_option pp.maxSteps 140 in
set_option maxRecDepth 8192 in
set_option maxHeartbeats 2000000 in
theorem nibble_exec (ge : CGenv) (m : Mem) (c : BitVec 32) :
    ∃ fuel, advance ge fuel (.Callstate (.Internal f) [.Vint c] .Kstop m) =
      some (.Returnstate (nibbleResult c) .Kstop m) := by
  rw [← model_refinement]
  have entry : doStep ge (.Callstate (.Internal f) [.Vint c] .Kstop m) =
      some (E0, .State f f.fn_body .Kstop emptyEnv
        ((createUndefTemps f.fn_temps).set cId (.Vint c)) m) := rfl
  have hentry (fuel : Nat) : advance ge (fuel + 1)
      (.Callstate (.Internal f) [.Vint c] .Kstop m) =
      advance ge fuel (.State f f.fn_body .Kstop emptyEnv
        ((createUndefTemps f.fn_temps).set cId (.Vint c)) m) := by
    rw [advance, entry]
    rfl
  have ranges :
      (c.toInt < 48) ∨
      (48 ≤ c.toInt ∧ c.toInt ≤ 57) ∨
      (58 ≤ c.toInt ∧ c.toInt < 65) ∨
      (65 ≤ c.toInt ∧ c.toInt ≤ 70) ∨
      (71 ≤ c.toInt ∧ c.toInt < 97) ∨
      (97 ≤ c.toInt ∧ c.toInt ≤ 102) ∨ (102 < c.toInt) := by omega
  rcases ranges with h | h | h | h | h | h | h
  all_goals
    first | have h0 : c.toInt < 48 := by omega | have h0 : ¬(c.toInt < 48) := by omega
    first | have h1 : 57 < c.toInt := by omega | have h1 : ¬(57 < c.toInt) := by omega
    first | have h2 : c.toInt < 65 := by omega | have h2 : ¬(c.toInt < 65) := by omega
    first | have h3 : 70 < c.toInt := by omega | have h3 : ¬(70 < c.toInt) := by omega
    first | have h4 : c.toInt < 97 := by omega | have h4 : ¬(c.toInt < 97) := by omega
    first | have h5 : 102 < c.toInt := by omega | have h5 : ¬(102 < c.toInt) := by omega
    first | have h6 : 48 ≤ c.toInt ∧ c.toInt ≤ 57 := by omega | have h6 : ¬(48 ≤ c.toInt ∧ c.toInt ≤ 57) := by omega
    first | have h7 : 97 ≤ c.toInt ∧ c.toInt ≤ 102 := by omega | have h7 : ¬(97 ≤ c.toInt ∧ c.toInt ≤ 102) := by omega
    first | have h8 : 65 ≤ c.toInt ∧ c.toInt ≤ 70 := by omega | have h8 : ¬(65 ≤ c.toInt ∧ c.toInt ≤ 70) := by omega
    refine ⟨(if 48 ≤ c.toInt ∧ c.toInt ≤ 57 then 7
      else if 97 ≤ c.toInt ∧ c.toInt ≤ 102 then 14
      else if 65 ≤ c.toInt ∧ c.toInt ≤ 70 then 21 else 22) + 1, ?_⟩
    rw [hentry]
    simp [machineResult, Json_reader.f_hex_nibble, advance, doStep, E0, doEvalExpr, typeof,
      Cop.semBinaryOperation, Cop.semCmp, Cop.classifyCmp, Cop.semBinarith,
      Cop.semCast, Cop.classifyCast, Cop.castIntInt, Cop.classifyBinarith,
      Cop.binarithType, typeconv, removeAttributes, tattr, tint, tbool, Integers.Int.cmp, Integers.MI.cmp,
      Integers.Int.lt, Integers.MI.lt, BitVec.slt_eq_decide, BitVec.toInt_ofNat, *,
      Val.ofBool, Val.Vfalse, Val.Vtrue, Integers.Int.zero, Integers.Int.one,
      Integers.MI.zero, Integers.MI.one, Cop.boolVal, Cop.classifyBool, Integers.Int.eq, Integers.MI.eq,
      read_c_after_set _ _ _ temp1_ne, read_c_after_set _ _ _ temp2_ne,
      read_c_after_set _ _ _ temp3_ne, Mem.freeList, blocksOfEnv, emptyEnv, PTree.elements, callCont, Cop.semUnaryOperation, Cop.semNeg, Cop.classifyNeg, Cop.semSub, Cop.semAdd, Cop.classifyAdd, Cop.classifySub,
      Integers.Int.repr, Integers.MI.repr, BitVec.toInt_ofInt,
      Integers.Int.sub, Integers.MI.sub, Integers.Int.add, Integers.MI.add] <;> rfl

theorem nibble_refines (ge : CGenv) (m : Mem) (c : BitVec 32) :
    Steps (SStep ge (FunctionEntry2 ge)) (.Callstate (.Internal f) [.Vint c] .Kstop m)
      (.Returnstate (nibbleResult c) .Kstop m) := by
  obtain ⟨_, h⟩ := nibble_exec ge m c
  exact advance_sound h

#print axioms nibble_refines
end JsonNibbleProof
