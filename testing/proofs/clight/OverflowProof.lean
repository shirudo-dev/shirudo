-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import Refinement
import NumberWithShim
import Shirudo.Number

open CC ShirudoClight
namespace OverflowProof

abbrev limit := Shirudo.Number.u64Limit

/-- Operations store the mathematical result modulo 2^64 and flag overflow. -/
def gccUnsigned (n : Nat) : Val × Bool := (.Vlong (BitVec.ofNat 64 n), decide (limit ≤ n))

theorem sumFlag (a b : BitVec 64) : (a + b).ult a = decide (limit ≤ a.toNat + b.toNat) := by
  simp only [BitVec.ult, BitVec.toNat_add, decide_eq_decide, Shirudo.Number.u64Limit]
  have ha := a.isLt
  have hb := b.isLt
  change a.toNat < 18446744073709551616 at ha
  change b.toNat < 18446744073709551616 at hb
  omega

def factor64 (b : BitVec 32) : BitVec 64 := b.zeroExtend 64

def productFlag (a : BitVec 64) (b : BitVec 32) : Bool :=
  if b = 0 then false else ((18446744073709551615#64) / factor64 b).ult a

theorem mulFlag (a : BitVec 64) (b : BitVec 32) :
    productFlag a b = decide (limit ≤ a.toNat * b.toNat) := by
  unfold productFlag
  by_cases hz : b = 0
  · simp [hz, Shirudo.Number.u64Limit]
  · have hb : 0 < b.toNat := by
      have h : b.toNat ≠ 0 := fun h => hz (BitVec.eq_of_toNat_eq h)
      omega
    rw [ite_eq_right hz]
    simp only [BitVec.ult, BitVec.toNat_udiv, factor64, BitVec.toNat_setWidth,
      Nat.mod_eq_of_lt (show b.toNat < 2^64 from Nat.lt_trans b.isLt (by decide)),
      BitVec.toNat_ofNat, decide_eq_decide]
    change (18446744073709551615 / b.toNat < a.toNat) ↔ _
    rw [Nat.div_lt_iff_lt_mul hb]
    change 18446744073709551615 < a.toNat * b.toNat ↔
      18446744073709551616 ≤ a.toNat * b.toNat
    omega

theorem shim_add_math (a b : BitVec 64) :
    (.Vlong (a + b), (a + b).ult a) = gccUnsigned (a.toNat + b.toNat) := by
  rw [sumFlag]
  rfl

theorem shim_mul_math (a : BitVec 64) (b : BitVec 32) :
    (.Vlong (a * factor64 b), productFlag a b) = gccUnsigned (a.toNat * b.toNat) := by
  rw [mulFlag]
  exact Prod.ext (congrArg Val.Vlong (BitVec.eq_of_toNat_eq (by
    simp [factor64, Nat.mod_eq_of_lt (show b.toNat < 2^64 from Nat.lt_trans b.isLt (by decide))]))) rfl

private abbrev ge := Number.prog.globalenv

set_option pp.maxSteps 140 in
set_option maxRecDepth 8192 in
set_option linter.unusedSimpArgs false in
private theorem add_exec (a b : BitVec 64) (m m' : Mem) (out : Val)
    (hptr : ∃ block ofs, out = .Vptr block ofs)
    (hstore : Mem.storev .Mint64 m out (.Vlong (a + b)) = some m') :
    advance ge 8 (.Callstate (.Internal Number.f_clight_add_u64) [.Vlong a, .Vlong b, out] .Kstop m) =
      some (.Returnstate (Val.ofBool ((a + b).ult a)) .Kstop m') := by
  obtain ⟨block, ofs, rfl⟩ := hptr
  change Mem.store .Mint64 m block (Integers.Ptrofs.unsigned ofs)
    (.Vlong (a + b)) = some m' at hstore
  let temps := (((createUndefTemps Number.f_clight_add_u64.fn_temps).set Number._a
    (.Vlong a)).set Number._b (.Vlong b)).set Number._out (.Vptr block ofs)
  have entry : doStep ge (.Callstate (.Internal Number.f_clight_add_u64)
      [.Vlong a, .Vlong b, .Vptr block ofs] .Kstop m) =
    some (E0, .State Number.f_clight_add_u64 Number.f_clight_add_u64.fn_body
      .Kstop emptyEnv temps m) := rfl
  rw [advance, entry]
  cases hcmp : (a + b).ult a <;>
  simp [advance, doStep, E0, Number.f_clight_add_u64, doEvalExpr, doEvalLvalue,
    doAssignLoc, Mem.storev, typeof, setOpttemp, PTree.gss, temps,
    PTree.gso _ _ _ _ (by decide : Number._sum ≠ Number._a),
    PTree.gso _ _ _ _ (by decide : Number._sum ≠ Number._out),
    PTree.gso _ _ _ _ (by decide : Number._out ≠ Number._a),
    PTree.gso _ _ _ _ (by decide : Number._out ≠ Number._b),
    PTree.gso _ _ _ _ (by decide : Number._b ≠ Number._a),
    Cop.semBinaryOperation, Cop.semAdd, Cop.classifyAdd, Cop.semBinarith, Cop.classifyBinarith,
    Cop.binarithType, Cop.semCast, Cop.classifyCast, Cop.castIntInt, typeconv, removeAttributes, tattr, Cop.semCmp, Cop.classifyCmp,
    Integers.Int64.add, Integers.MI.add, Integers.Int64.cmpu, Integers.MI.cmpu,
    Integers.Int64.ltu, Integers.MI.ltu, tulong, tint, accessMode, emptyEnv, blocksOfEnv,
    PTree.elements, Mem.freeList, callCont, hstore, hcmp, Val.ofBool, tbool] <;> rfl

theorem clight_add_refines (a b : BitVec 64) (m m' : Mem) (out : Val)
    (hptr : ∃ block ofs, out = .Vptr block ofs)
    (hstore : Mem.storev .Mint64 m out (gccUnsigned (a.toNat + b.toNat)).1 = some m') :
    Steps (SStep ge (FunctionEntry2 ge))
      (.Callstate (.Internal Number.f_clight_add_u64) [.Vlong a, .Vlong b, out] .Kstop m)
      (.Returnstate (Val.ofBool (gccUnsigned (a.toNat + b.toNat)).2) .Kstop m') := by
  have he := add_exec a b m m' out hptr hstore
  rw [sumFlag] at he
  exact advance_sound he


set_option pp.maxSteps 140 in
set_option maxRecDepth 8192 in
set_option linter.unusedSimpArgs false in
private theorem mul_exec (a : BitVec 64) (b : BitVec 32) (m m' : Mem) (out : Val)
    (hptr : ∃ block ofs, out = .Vptr block ofs)
    (hstore : Mem.storev .Mint64 m out (.Vlong (a * factor64 b)) = some m') :
    advance ge 9 (.Callstate (.Internal Number.f_clight_mul_u64_u32)
      [.Vlong a, .Vint b, out] .Kstop m) =
      some (.Returnstate (Val.ofBool (productFlag a b)) .Kstop m') := by
  obtain ⟨block, ofs, rfl⟩ := hptr
  change Mem.store .Mint64 m block (Integers.Ptrofs.unsigned ofs)
    (.Vlong (a * factor64 b)) = some m' at hstore
  let temps := (((createUndefTemps Number.f_clight_mul_u64_u32.fn_temps).set Number._a
    (.Vlong a)).set Number._b (.Vint b)).set Number._out (.Vptr block ofs)
  have entry : doStep ge (.Callstate (.Internal Number.f_clight_mul_u64_u32)
      [.Vlong a, .Vint b, .Vptr block ofs] .Kstop m) =
    some (E0, .State Number.f_clight_mul_u64_u32 Number.f_clight_mul_u64_u32.fn_body
      .Kstop emptyEnv temps m) := rfl
  have castB : Cop.castIntLong .Unsigned b = factor64 b := by
    simp [Cop.castIntLong, Integers.Int.unsigned, Integers.MI.unsigned,
      Integers.Int64.repr, Integers.MI.repr, factor64, BitVec.ofInt_natCast]
  have notZero : Integers.Int64.not (Cop.castIntLong .Signed (Integers.Int.repr 0)) = 18446744073709551615#64 := rfl
  have extNonzero : b ≠ 0 → factor64 b ≠ 0 := by
    intro h hb
    apply h
    apply BitVec.eq_of_toNat_eq
    have he := congrArg BitVec.toNat hb
    simpa [factor64, Nat.mod_eq_of_lt (show b.toNat < 2^64 from Nat.lt_trans b.isLt (by decide))] using he
  rw [advance, entry]
  by_cases hb : b = 0
  · subst b
    have castZero : Cop.castIntLong .Unsigned (0#32) = 0#64 := rfl
    have storeZero : Mem.store .Mint64 m block (Integers.Ptrofs.unsigned ofs)
        (.Vlong (0#64)) = some m' := by simpa [factor64] using hstore
    simp [advance, doStep, E0, Number.f_clight_mul_u64_u32, doEvalExpr, doEvalLvalue,
      doAssignLoc, Mem.storev, typeof, temps, PTree.gss,
      PTree.gso _ _ _ _ (by decide : Number._out ≠ Number._a),
      PTree.gso _ _ _ _ (by decide : Number._out ≠ Number._b),
      PTree.gso _ _ _ _ (by decide : Number._b ≠ Number._a),
      Cop.semBinaryOperation, Cop.semMul, Cop.semBinarith, Cop.classifyBinarith,
      Cop.binarithType, Cop.semCast, Cop.classifyCast, Cop.castIntInt,
      Cop.semCmp, Cop.classifyCmp, Cop.boolVal, Cop.classifyBool, typeconv, removeAttributes,
      tattr, tulong, tuint, tint, tbool, accessMode, emptyEnv, blocksOfEnv, PTree.elements,
      Mem.freeList, callCont, storeZero, castZero, Integers.Int64.mul, Integers.MI.mul,
      Integers.Int.cmpu, Integers.MI.cmpu, Integers.Int.eq, Integers.MI.eq, productFlag,
      Integers.Int.zero, Integers.MI.zero, Val.ofBool, Val.Vfalse, Val.Vtrue] <;> rfl
  · have hb' : b ≠ Integers.Int.repr 0 := hb
    have hb64 : factor64 b ≠ 0#64 := extNonzero hb
    have hb32 : b ≠ 0#32 := hb
    cases hcmp : (18446744073709551615#64 / factor64 b).ult a <;>
    simp [advance, doStep, E0, Number.f_clight_mul_u64_u32, doEvalExpr, doEvalLvalue,
      doAssignLoc, Mem.storev, typeof, temps, PTree.gss,
      PTree.gso _ _ _ _ (by decide : Number._out ≠ Number._a),
      PTree.gso _ _ _ _ (by decide : Number._out ≠ Number._b),
      PTree.gso _ _ _ _ (by decide : Number._b ≠ Number._a),
      Cop.semBinaryOperation, Cop.semMul, Cop.semBinarith, Cop.classifyBinarith,
      Cop.binarithType, Cop.semCast, Cop.classifyCast, Cop.castIntInt,
      Cop.semCmp, Cop.classifyCmp, Cop.boolVal, Cop.classifyBool, typeconv, removeAttributes,
      tattr, tulong, tuint, tint, tbool, accessMode, emptyEnv, blocksOfEnv, PTree.elements,
      Mem.freeList, callCont, hstore, castB, Integers.Int64.mul, Integers.MI.mul,
      Integers.Int.cmpu, Integers.MI.cmpu, Integers.Int.eq, Integers.MI.eq, productFlag,
      Integers.Int.zero, Integers.MI.zero, Val.ofBool, Val.Vfalse, Val.Vtrue,
      Integers.Int64.zero, Cop.semDiv, Cop.semUnaryOperation, Cop.semNotint,
      Cop.classifyNotint, notZero, Integers.Int64.eq, Integers.Int64.divu,
      Integers.MI.divu, Integers.Int64.cmpu, Integers.Int64.ltu, Integers.MI.ltu,
      hb, hb', hb32, hb64, extNonzero hb, hcmp, Integers.Int.one, Integers.MI.one] <;> rfl

theorem clight_mul_refines (a : BitVec 64) (b : BitVec 32) (m m' : Mem) (out : Val)
    (hptr : ∃ block ofs, out = .Vptr block ofs)
    (hstore : Mem.storev .Mint64 m out (gccUnsigned (a.toNat * b.toNat)).1 = some m') :
    Steps (SStep ge (FunctionEntry2 ge))
      (.Callstate (.Internal Number.f_clight_mul_u64_u32) [.Vlong a, .Vint b, out] .Kstop m)
      (.Returnstate (Val.ofBool (gccUnsigned (a.toNat * b.toNat)).2) .Kstop m') := by
  have hv := shim_mul_math a b
  rw [← hv] at hstore ⊢
  exact advance_sound (mul_exec a b m m' out hptr hstore)

/-- The arithmetic body of the parser, expressed through the shim's
machine operations and the caller-supplied upper bound. -/
def shimStep (base : BitVec 32) (max : Nat) (v d : BitVec 64) : Option Nat :=
  if productFlag v base then none else
    let prod := v * factor64 base
    let sum := prod + d
    if sum.ult prod || decide (max < sum.toNat) then none else some sum.toNat

theorem shim_step_refines (base : BitVec 32) (max : Nat) (v d : BitVec 64) :
    shimStep base max v d = Shirudo.Number.step base.toNat max (some v.toNat) d.toNat := by
  have prodEq : (v * factor64 base).toNat = (v.toNat * base.toNat) % limit := by
    simp only [BitVec.toNat_mul, factor64, BitVec.toNat_setWidth, Shirudo.Number.u64Limit]
    rw [Nat.mod_eq_of_lt (show base.toNat < 2^64 from Nat.lt_trans base.isLt (by decide))]
  unfold shimStep
  simp only [mulFlag, sumFlag, Shirudo.Number.step]
  by_cases hprod : limit ≤ v.toNat * base.toNat
  · have hsum : ¬ v.toNat * base.toNat + d.toNat < limit := by omega
    simp [hprod, hsum]
  · have hp : (v * factor64 base).toNat = v.toNat * base.toNat := by
      rw [prodEq, Nat.mod_eq_of_lt (by omega)]
    simp only [hprod, decide_false, Bool.false_eq_true, ite_false, hp,
      BitVec.toNat_add]
    change (if decide (limit ≤ v.toNat * base.toNat + d.toNat) ||
        decide (max < (v.toNat * base.toNat + d.toNat) % limit) then none
      else some ((v.toNat * base.toNat + d.toNat) % limit)) = _
    by_cases hsum : limit ≤ v.toNat * base.toNat + d.toNat
    · have hh : ¬ v.toNat * base.toNat + d.toNat < limit := by omega
      simp [hsum, hh]
    · have hh : v.toNat * base.toNat + d.toNat < limit := by omega
      rw [Nat.mod_eq_of_lt hh]
      by_cases hmax : v.toNat * base.toNat + d.toNat ≤ max
      · have hm : ¬ max < v.toNat * base.toNat + d.toNat := by omega
        simp [hsum, hh, hmax, hm]
      · have hm : max < v.toNat * base.toNat + d.toNat := by omega
        simp [hsum, hh, hmax, hm]

#print axioms clight_add_refines
#print axioms clight_mul_refines
end OverflowProof
