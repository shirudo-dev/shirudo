-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import SemVerParseSupport
import NumberEntry

open CC ShirudoClight
open CC.Integers (Ptrofs)

namespace SemVerParse
open Shirudo.SemVer

abbrev u64Max : Nat := Shirudo.Number.u64Limit - 1
abbrev parseNumberExt := ExtFun.EF_external "parse_u64"
  (mksignature [.Xptr, .Xlong, .Xlong, .Xptr] .Xint cc_default)
abbrev parseNumberFd := FunDef.External parseNumberExt [cstr, tulong, tulong, tptr tulong]
  tint cc_default

private def octets (xs : List UInt8) := xs.map (fun x => BitVec.ofNat 8 x.toNat)

/-- Relate the caller's external symbol to the checked standalone Clight
export. The parsed value and status come from the execution of that body;
the frame records the preservation of the caller's other cells. -/
def ParseNumberContract : Prop :=
  ∀ m bin bout (o n : Nat) (out : Ptrofs) v mf,
    NumberRefinement.run
      (.Callstate (.Internal Number.f_parse_u64) [ptr bin o, word n, word u64Max, .Vptr bout out]
        .Kstop m)
      (.Returnstate v .Kstop mf) →
    ∃ after,
      externalCall parseNumberExt ge.genv_genv.toSenv
        [ptr bin o, word n, word u64Max, .Vptr bout out] m E0 v after ∧
      Mem.load .Mint64 after bout out.unsigned = Mem.load .Mint64 mf bout out.unsigned ∧
      (∀ c b a, b ≠ bout ∨ a + sizeChunk c ≤ out.unsigned ∨ out.unsigned + 8 ≤ a →
        Mem.load c after b a = Mem.load c m b a) ∧
      (∀ b a n, b ≠ bout → Mem.loadbytes after b a n = Mem.loadbytes m b a n) ∧
      (∀ c b a, Mem.validAccess after c b a .Writable = Mem.validAccess m c b a .Writable)

private theorem decimalDigit (x : UInt8) (h : isDigit x.toNat = true) :
    NumberRefinement.digitValue 10 ((BitVec.ofNat 8 x.toNat).toNat) =
      some (x.toNat - 48) := by
  have hBounds : 48 ≤ x.toNat ∧ x.toNat ≤ 57 := by
    simpa only [isDigit, Bool.and_eq_true, decide_eq_true_eq] using h
  have hv : x.toNat - 48 < 10 := by omega
  simp [NumberRefinement.digitValue, Shirudo.Hex.nibble,
    hBounds, hv]

private theorem decimalDigits (xs : List UInt8) (h : numeric (bytes xs) = true) :
    NumberRefinement.digits 10 (octets xs) = some ((bytes xs).map (· - 48)) := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    simp only [numeric, List.map_cons, List.all_cons, Bool.and_eq_true] at h
    change NumberRefinement.digits 10 (BitVec.ofNat 8 x.toNat :: octets xs) =
      some ((x.toNat - 48) :: (bytes xs).map (· - 48))
    rw [NumberRefinement.digits, decimalDigit x h.1, ih h.2]
    rfl

private theorem numeralModel (xs : List UInt8) (hne : xs ≠ [])
    (hnum : numeric (bytes xs) = true) (hzero : leadingZero (bytes xs) = false) :
    NumberRefinement.model 10 u64Max (octets xs) =
      match numeral (bytes xs) with
      | none => .overflow
      | some v => .value v := by
  have hnil : (octets xs).isEmpty = false := by cases xs <;> simp_all [octets]
  have hnil' : (bytes xs).isEmpty = false := by cases xs <;> simp_all
  simp only [NumberRefinement.model, hnil, Bool.false_eq_true, ite_false, decimalDigits xs hnum,
    numeral, hnil', Bool.not_false, Bool.true_and, hnum, hzero, ite_true, u64Max] <;> rfl

/-- Core numeral calls use the checked `parse_u64` result. A canonical decimal
span either overflows or supplies the modeled 64-bit value. -/
theorem numberCall (link : ParseNumberContract) (m : Mem)
    (bin bout : Block) (o : Nat) (out : Ptrofs) (xs : List UInt8)
    (hs : SpanAt m bin o xs) (hr : o + xs.length < 2^64)
    (hwrite : Mem.validAccess m .Mint64 bout out.unsigned .Writable = true)
    (hne : xs ≠ []) (hnum : numeric (bytes xs) = true)
    (hzero : leadingZero (bytes xs) = false) :
    ∃ after,
      let result := numeral (bytes xs)
      let code := if result.isSome then Val.Vint 0 else NumberRefinement.rangeError
      externalCall parseNumberExt ge.genv_genv.toSenv
        [ptr bin o, word xs.length, word u64Max, .Vptr bout out] m E0 code after ∧
      (∀ v, result = some v → Mem.load .Mint64 after bout out.unsigned = some (word v)) ∧
      (∀ c b a, b ≠ bout ∨ a + sizeChunk c ≤ out.unsigned ∨ out.unsigned + 8 ≤ a →
        Mem.load c after b a = Mem.load c m b a) ∧
      (∀ b a n, b ≠ bout → Mem.loadbytes after b a n = Mem.loadbytes m b a n) ∧
      (∀ c b a, Mem.validAccess after c b a .Writable = Mem.validAccess m c b a .Writable) := by
  have hlen : (octets xs).length = xs.length := by simp [octets]
  have hread : Mem.loadbytes m bin (o : Int) ((octets xs).length : Int) =
      some ((octets xs).map MemVal.Byte) := by
    simpa only [SpanAt, octets, List.length_map, List.map_map, memBytes, Function.comp_def] using hs
  obtain ⟨mf, hp, hm, _, _⟩ := NumberRefinement.parse_u64_refines_span m bin bout o
    u64Max out (octets xs) (by decide) (by change _ < _; rw [hlen]; omega)
    (by rw [hlen]; omega) hread hwrite
  simp only [hlen] at hp
  obtain ⟨after, hext, hresult, hframe, hbytes, hwrite'⟩ := link m bin bout o xs.length
    out _ mf hp
  rw [numeralModel xs hne hnum hzero] at hext hm
  cases hn : numeral (bytes xs) with
  | none =>
    rw [hn] at hext
    exact ⟨after, hext, by intro v hv; contradiction, hframe, hbytes, hwrite'⟩
  | some v =>
    rw [hn] at hext hm
    exact ⟨after, hext, fun w hw => by cases hw; exact hresult.trans hm, hframe, hbytes, hwrite'⟩

#print axioms numberCall

end SemVerParse
