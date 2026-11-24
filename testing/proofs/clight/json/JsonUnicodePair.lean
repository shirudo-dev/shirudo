-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import JsonUnicodeComposition
import JsonFourProof

open CC ShirudoClight Json_reader
open CC.Integers (Ptrofs)
open Shirudo.JsonString

namespace JsonRefinement

set_option maxRecDepth 32768
set_option maxHeartbeats 9000000
set_option pp.maxSteps 130

private theorem six_head {α : Type} (xs : List α) (h : 6 ≤ xs.length) :
    ∃ a b c d e f tail, xs = a :: b :: c :: d :: e :: f :: tail := by
  rcases xs with _ | ⟨a, xs⟩
  · simp at h
  rcases xs with _ | ⟨b, xs⟩
  · simp at h
  have h₄ : 4 ≤ xs.length := by simp only [List.length_cons] at h; omega
  obtain ⟨c,d,e,f,tail,rfl⟩ := four_head xs h₄
  exact ⟨a,b,c,d,e,f,tail,rfl⟩

private theorem high_short (hi : Nat) (xs : List Nat) (h : xs.length < 6) :
    highPoint hi xs = .error .inval := by
  rcases xs with _ | ⟨_, xs⟩
  · rfl
  rcases xs with _ | ⟨_, xs⟩
  · rfl
  rcases xs with _ | ⟨_, xs⟩
  · rfl
  rcases xs with _ | ⟨_, xs⟩
  · rfl
  rcases xs with _ | ⟨_, xs⟩
  · rfl
  rcases xs with _ | ⟨_, xs⟩
  · rfl
  simp only [List.length_cons] at h
  omega

private theorem prefix_args {a : ReaderCall} {t : TempEnv} (old : RawArgs a t)
    (pos last x y : Nat) : RawArgs a (secondPrefixTemps a pos last x y t) :=
  ⟨(secondPrefix_retains a pos last x y t _c (by decide)).trans old.ctx,
    (secondPrefix_retains a pos last x y t _dst (by decide)).trans old.dst,
    (secondPrefix_retains a pos last x y t _cap (by decide)).trans old.cap⟩

private theorem low_args {a : ReaderCall} {t : TempEnv} (old : RawArgs a t)
    (pos lo : Nat) : RawArgs a (afterLowTest (secondHexTemps a pos t) (i lo)) := by
  refine ⟨?_, ?_, ?_⟩ <;>
    simp (disch := decide) only [afterLowTest, beforeLowTest, secondHexTemps, PTree.gso,
      old.ctx, old.dst, old.cap]

private theorem joined_args {a : ReaderCall} {t : TempEnv} (old : RawArgs a t)
    (pos hi lo : Nat) : RawArgs a (joinedTemps a pos hi lo t) := by
  refine ⟨?_, ?_, ?_⟩ <;>
    simp (disch := decide) only [joinedTemps, PTree.gso, old.ctx, old.dst, old.cap]

private theorem emitted_args {a : ReaderCall} {t : TempEnv} (old : RawArgs a t) :
    RawArgs a (afterFour t) :=
  ⟨(afterFour_retains t _c (by decide)).trans old.ctx,
    (afterFour_retains t _dst (by decide)).trans old.dst,
    (afterFour_retains t _cap (by decide)).trans old.cap⟩

private theorem finish_pair (a : ReaderCall) (b : Block) (last : Nat)
    (loc : ReaderLocations a b) (hcap : a.cap < 2^64)
    (out : List Nat) (xs : List Byte) (m : Mem) (t env : TempEnv)
    (lo hi cp : Nat) (hPoint : cp = joinedPoint hi lo) (h₆ : 6 ≤ xs.length)
    (hhi : 55296 ≤ hi ∧ hi ≤ 56319) (hlo : 56320 ≤ lo ∧ lo ≤ 57343)
    (live : LiveReader a b last out xs m t)
    (args : RawArgs a env) (hc : env.get _cp = some (.Vint (i hi)))
    (hl : env.get _lo = some (.Vint (i lo))) :
    BranchOutcome a b last (atJoinPair m b env)
      (match emitCp (room a.dest a.cap) out cp with
       | .error e => .error e
       | .ok result => .again result ((xs.drop 6).map BitVec.toNat)) := by
  let pos := cursorIndex last xs
  let tf := joinedTemps a pos hi lo env
  have ex : ∃ m', storeCursor a m (pos+6) = some m' :=
    cursor_store_exists a m (pos+6) live.access.cursor
  refine Exists.elim ex ?_
  intro m' hw
  have hStart := join_pair_refines a m m' b env pos hi lo hhi.1 hlo.1 args.ctx hc hl
    live.positions.1 hw
  have hArgs := joined_args args pos hi lo
  have hCp : tf.get _cp = some (.Vint (i cp)) := by rw [hPoint]; exact PTree.gss _ _ _
  have ready := LiveReader.skip loc live 6 h₆ hArgs hw
  have bounds : 65536 ≤ cp ∧ cp < 1114112 := hPoint ▸ joinedPoint_bounds hi lo hhi hlo
  have hfree := Mem.free_isSome ready.access.stack
  have encode := supplementary_output_refines m' b tf a.cap cp a.dest out bounds.1
    (by omega : cp ≤ 0x10ffff) hcap hCp hArgs.dst hArgs.cap ready.emitter hfree
  cases he : emitCp (room a.dest a.cap) out cp with
  | error err =>
    rw [he] at encode
    obtain ⟨mf, n, hb, hRun, hwrites⟩ := encode
    exact ⟨_, hStart.trans hRun⟩
  | ok out' =>
    rw [he] at encode
    obtain ⟨mf, hRun, hwrites⟩ := encode
    have done := unicode_append a b last loc out out' (xs.drop 6) m' mf tf (afterFour tf) cp
      bounds.2 ready (emitted_args hArgs) he hwrites
    exact ⟨mf, afterFour tf, hStart.trans hRun, xs.drop 6, rfl, done⟩

theorem high_unicode_handler (a : ReaderCall) (b : Block) (last : Nat)
    (loc : ReaderLocations a b) (hLast : last < 2^64) (hCap : a.cap < 2^64) :
    HighUnicodeHandler a b last := by
  intro out xs m t hi live hCp hiLo hiHi
  let pos := cursorIndex last xs
  have total : pos+xs.length = last := Nat.sub_add_cancel live.range
  have hpr : pos ≤ last := by omega
  have leftLen : last-pos = xs.length := by omega
  have hFree := Mem.free_isSome live.access.stack
  by_cases hShort : xs.length < 6
  · have model : highPoint hi (xs.map BitVec.toNat) = .error .inval :=
      high_short hi _ (by simpa only [List.length_map] using hShort)
    unfold highUnicodeBranch
    rw [model]
    have hPath := surrogate_truncated_refines a m b t pos last hpr
      (by rw [leftLen]; exact hShort) live.args.ctx live.positions hFree
    exact ⟨_, hPath⟩
  obtain ⟨x,y,d₀,d₁,d₂,d₃,rest,hs⟩ := six_head xs (by omega)
  subst xs
  let bytes := x :: y :: d₀ :: d₁ :: d₂ :: d₃ :: rest
  have safe : pos+bytes.length < 2^64 := by rw [total]; exact hLast
  have xread := input_byte_load (a := a) (j := 0) live.input safe
    (show bytes[0]? = some x from rfl)
  simp only [Nat.add_zero] at xread
  have yread := input_byte_load (a := a) (j := 1) live.input safe
    (show bytes[1]? = some y from rfl)
  have check := surrogate_prefix_refines a m b t pos last x.toNat y.toNat
    (by rw [leftLen]; simp) (by rw [leftLen]; exact live.lengthFits)
    x.isLt y.isLt live.args.ctx live.positions xread yread hFree
  have lastFits : pos+2+4 < 2^64 := by
    have h : 6 ≤ bytes.length := by simp [bytes]
    omega
  by_cases hPrefix : x.toNat = 92 ∧ y.toNat = 117
  · rw [ite_eq_left hPrefix] at check
    let pref := secondPrefixTemps a pos last x.toNat y.toNat t
    let tok := secondHexTemps a pos pref
    let digits := [d₀,d₁,d₂,d₃]
    have read4 : InputAt a m (pos+2) digits := by
      have tail := live.input.drop 2 (by simp)
      have four := tail.take 4 (by simp)
      simpa only [List.drop_succ_cons, List.drop_zero, List.take_succ_cons, List.take_zero, digits] using four
    have hexChars : ∀ c ∈ digits.map BitVec.toNat, c < 256 := by
      intro c hc
      obtain ⟨d, hd, rfl⟩ := List.mem_map.mp hc
      exact d.isLt
    have readDigits := digits_load read4 lastFits rfl
    have args := prefix_args live.args pos last x.toNat y.toNat
    have hHex := second_hex_refines a m b pref pos (digits.map BitVec.toNat) rfl
      args.ctx live.positions.1 hexChars readDigits
    have checkedPrefix := check.trans hHex
    cases hValue : hex4 (digits.map BitVec.toNat) with
    | none =>
      have model : highPoint hi (bytes.map BitVec.toNat) = .error .inval := by
        simp only [digits, List.map_cons, List.map_nil] at hValue
        simp [bytes, highPoint, backslash, hPrefix.1, hPrefix.2, hValue]
      unfold highUnicodeBranch
      rw [show (x :: y :: d₀ :: d₁ :: d₂ :: d₃ :: rest).map BitVec.toNat =
        bytes.map BitVec.toNat from rfl, model]
      rw [hValue] at checkedPrefix
      have blocked := low_hex_result_refines m b tok (-1) hFree
      rw [ite_eq_left (show lowRejects (-1 : CC.Integers.Int) by decide)] at blocked
      exact ⟨_, checkedPrefix.trans blocked⟩
    | some lo =>
      rw [hValue] at checkedPrefix
      have loFit : lo < 65536 := hex4_lt _ _ _ _ _ hValue
      have decideLo := low_hex_result_refines m b tok (i lo) hFree
      by_cases good : 56320 ≤ lo ∧ lo ≤ 57343
      · have okLo : ¬lowRejects (i lo) := by
          intro hb
          exact (lowRejects_of_nat lo (by omega)).1 hb good
        rw [ite_eq_right okLo] at decideLo
        let env := afterLowTest tok (i lo)
        have hArgs := low_args args pos lo
        have hFirstCp : pref.get _cp = some (.Vint (i hi)) :=
          (secondPrefix_retains a pos last x.toNat y.toNat t _cp (by decide)).trans hCp
        have hHi : env.get _cp = some (.Vint (i hi)) := by
          simp (disch := decide) only [env, tok, afterLowTest, beforeLowTest, secondHexTemps, PTree.gso, hFirstCp]
        have hLo : env.get _lo = some (.Vint (i lo)) :=
          (PTree.gso _ _ _ _ (by decide : _t'16 ≠ _lo)).trans (PTree.gss _ _ _)
        have enough : 6 ≤ bytes.length := by simp [bytes]
        generalize hPoint : joinedPoint hi lo = cp
        have outPath := finish_pair a b last loc hCap out bytes m t env lo hi cp hPoint.symm enough
          ⟨hiLo,hiHi⟩ good live hArgs hHi hLo
        have model : highPoint hi (bytes.map BitVec.toNat) = .ok (cp, rest.map BitVec.toNat) := by
          simp only [digits, List.map_cons, List.map_nil] at hValue
          simp [bytes, highPoint, backslash, hPrefix.1, hPrefix.2, hValue, good.1, good.2, hPoint]
        unfold highUnicodeBranch
        rw [show (x :: y :: d₀ :: d₁ :: d₂ :: d₃ :: rest).map BitVec.toNat =
          bytes.map BitVec.toNat from rfl, model]
        exact BranchOutcome.prepend (checkedPrefix.trans decideLo) outPath
      · have badLo : lowRejects (i lo) := (lowRejects_of_nat lo (by omega)).2 good
        rw [ite_eq_left badLo] at decideLo
        have model : highPoint hi (bytes.map BitVec.toNat) = .error .inval := by
          simp only [digits, List.map_cons, List.map_nil] at hValue
          simp [bytes, highPoint, backslash, hPrefix.1, hPrefix.2, hValue, good]
        unfold highUnicodeBranch
        rw [show (x :: y :: d₀ :: d₁ :: d₂ :: d₃ :: rest).map BitVec.toNat =
          bytes.map BitVec.toNat from rfl, model]
        exact ⟨_, checkedPrefix.trans decideLo⟩
  · rw [ite_eq_right hPrefix] at check
    have hwrong : x.toNat ≠ backslash ∨ y.toNat ≠ 117 := by
      unfold backslash
      by_cases hx : x.toNat = 92
      · exact .inr (fun hy => hPrefix ⟨hx,hy⟩)
      · exact .inl hx
    have model : highPoint hi (bytes.map BitVec.toNat) = .error .inval := by
      simp only [bytes, List.map_cons, highPoint, ite_true, hwrong]
    unfold highUnicodeBranch
    rw [show (x :: y :: d₀ :: d₁ :: d₂ :: d₃ :: rest).map BitVec.toNat =
      bytes.map BitVec.toNat from rfl, model]
    exact ⟨_, check⟩

#print axioms high_unicode_handler

end JsonRefinement
