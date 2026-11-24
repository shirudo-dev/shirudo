-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import JsonUnicodeComposition

open CC ShirudoClight Json_reader
open CC.Integers (Ptrofs)
open Shirudo.JsonString

namespace JsonRefinement

private theorem uCodePoint_high (d₀ d₁ d₂ d₃ hi : Nat) (tail : List Nat)
    (hex : hex4 [d₀,d₁,d₂,d₃] = some hi) (high : 55296 ≤ hi ∧ hi ≤ 56319) :
    uCodePoint (d₀ :: d₁ :: d₂ :: d₃ :: tail) = highPoint hi tail := by
  rw [uCodePoint, hex]
  have h0 : hi ≠ 0 := by omega
  simp only [ite_eq_right h0, ite_eq_left high]
  rfl

private theorem uCodePoint_low (d₀ d₁ d₂ d₃ lo : Nat) (tail : List Nat)
    (hex : hex4 [d₀,d₁,d₂,d₃] = some lo) (low : 56320 ≤ lo ∧ lo ≤ 57343) :
    uCodePoint (d₀ :: d₁ :: d₂ :: d₃ :: tail) = .error .inval := by
  rw [uCodePoint, hex]
  have h0 : lo ≠ 0 := by omega
  have hi : ¬(55296 ≤ lo ∧ lo ≤ 56319) := by omega
  simp only [ite_eq_right h0, ite_eq_right hi, ite_eq_left low]

/-- All Unicode branches up to the second escape's high-surrogate
handler. It checks the actual first four-byte decode and consumption,
rejects short, invalid, NUL and lone-low inputs, and proves the BMP
output and cursor agree with the model. -/
theorem unicode_handler_from_high (a : ReaderCall) (b : Block) (last : Nat)
    (hpos : last < 2^64) (hcap : a.cap < 2^64) (loc : ReaderLocations a b)
    (high : HighUnicodeHandler a b last) : UnicodeHandler a b last := by
  intro out xs m t old he
  let pos := cursorIndex last xs
  have balance : pos + xs.length = last := Nat.sub_add_cancel old.range
  have diff : last-pos = xs.length := by omega
  by_cases short : xs.length < 4
  · have step := unicode_truncated_refines a m b t pos last (by omega) (by omega)
      he old.args.ctx old.positions (Mem.free_isSome old.access.stack)
    have model := uCodePoint_short (xs.map BitVec.toNat) (by simpa using short)
    rw [unicodeBranch, model]
    exact ⟨_, step⟩
  obtain ⟨a₀,a₁,a₂,a₃,tail,rfl⟩ := four_head xs (by omega)
  let full := a₀ :: a₁ :: a₂ :: a₃ :: tail
  let octets := [a₀,a₁,a₂,a₃]
  let digits := octets.map BitVec.toNat
  have hasFour : octets.length = 4 := rfl
  have posSpan : pos + octets.length < 2^64 := by
    have hfull : pos + full.length = last := balance
    simp only [octets, List.length_cons, List.length_nil] at *
    omega
  have digitSpan : InputAt a m pos octets :=
    old.input.take 4 (by simp)
  have byteValues : ∀ c ∈ digits, c < 256 := by
    intro c hc
    obtain ⟨u, _, eq⟩ := List.mem_map.mp hc
    rw [← eq]
    exact u.isLt
  have hexEntry := unicode_first_hex_refines a m b t pos last digits (by simp [digits, hasFour])
    (by omega) (by rw [diff]; exact old.lengthFits) he old.args.ctx old.positions byteValues
    (digits_load digitSpan posSpan hasFour)
  let ht := hexTemps a pos last t
  have hexArgs : RawArgs a ht := by
    refine ⟨?_, ?_, ?_⟩ <;>
      simp (disch := decide) only [ht, hexTemps, PTree.gso, old.args.ctx, old.args.dst, old.args.cap]
  cases hd : hex4 digits with
  | none =>
    have stop := invalid_hex_result_refines m b ht digits (.inl hd)
      (Mem.free_isSome old.access.stack)
    have model : uCodePoint (full.map BitVec.toNat) = .error .inval := by
      simp only [digits, octets, List.map_cons, List.map_nil] at hd
      simp only [full, List.map_cons, uCodePoint, hd]
    rw [unicodeBranch, model]
    exact ⟨_, hexEntry.trans stop⟩
  | some cp =>
    have digits4 : hex4 [a₀.toNat,a₁.toNat,a₂.toNat,a₃.toNat] = some cp := hd
    have hcfit : cp < 65536 := hex4_lt _ _ _ _ _ digits4
    by_cases hz : cp = 0
    · subst cp
      have stop := invalid_hex_result_refines m b ht digits (.inr hd)
        (Mem.free_isSome old.access.stack)
      have model : uCodePoint (full.map BitVec.toNat) = .error .inval := by
        simp only [full, List.map_cons, uCodePoint, digits4, ite_true]
      rw [unicodeBranch, model]
      exact ⟨_, hexEntry.trans stop⟩
    · have hc₀ : 0 < cp := Nat.pos_of_ne_zero hz
      have reach : run (atSwitch m b t) (.Returnstate (.Vint (i cp)) (hexCont b ht) m) := by
        rw [hd] at hexEntry
        exact hexEntry
      obtain ⟨m', hw⟩ := cursor_store_exists a m (pos+4) old.access.cursor
      let u := afterDigitsTemps a pos cp ht
      have ua : RawArgs a u := by
        refine ⟨?_, ?_, ?_⟩ <;>
          simp (disch := decide) only [u, afterDigitsTemps, withCp, PTree.gso,
            hexArgs.ctx, hexArgs.dst, hexArgs.cap]
      have afterDigits : LiveReader a b last out tail m' u :=
        old.skip loc 4 (by simp) ua hw
      by_cases hi : 55296 ≤ cp ∧ cp ≤ 56319
      · have consumed := consume_hex_digits a m m' b pos cp ht hc₀ hcfit hexArgs.ctx old.positions.1 hw
        have cpVal : u.get _cp = some (.Vint (i cp)) := by
          simp (disch := decide) only [u, afterDigitsTemps, withCp, PTree.gso, PTree.gss]
        have phase := select_surrogate_path m' b u cp hcfit cpVal
        rw [ite_eq_left hi] at phase
        let v := highFlag u cp
        have va : RawArgs a v := by
          refine ⟨?_, ?_, ?_⟩ <;>
            simp (disch := decide) only [v, highFlag, PTree.gso, ua.ctx, ua.dst, ua.cap]
        have positioned : LiveReader a b last out tail m' v := {afterDigits with args := va}
        have cp' : v.get _cp = some (.Vint (i cp)) :=
          (PTree.gso _ _ _ _ (by decide : _t'18 ≠ _cp)).trans cpVal
        have step := high out tail m' v cp positioned cp' hi.1 hi.2
        have model : uCodePoint (full.map BitVec.toNat) = highPoint cp (tail.map BitVec.toNat) :=
          uCodePoint_high _ _ _ _ _ _ digits4 hi
        rw [unicodeBranch, model]
        exact BranchOutcome.prepend (reach.trans (consumed.trans phase)) step
      by_cases lo : 56320 ≤ cp ∧ cp ≤ 57343
      · have stopped := lone_low_refines a m m' b ht pos cp lo hexArgs.ctx old.positions.1
          hw (Mem.free_isSome afterDigits.access.stack)
        have model : uCodePoint (full.map BitVec.toNat) = .error .inval :=
          uCodePoint_low _ _ _ _ _ _ digits4 lo
        rw [unicodeBranch, model]
        exact ⟨_, reach.trans stopped⟩
      · have hscalar : ¬(55296 ≤ cp ∧ cp ≤ 57343) := by omega
        have ec := decoded_bmp_refines a m m' b ht pos cp out hc₀ hcfit hscalar
          hexArgs.ctx old.positions.1 hw hexArgs.dst hexArgs.cap hcap afterDigits.emitter
          (Mem.free_isSome afterDigits.access.stack)
        have model : uCodePoint (full.map BitVec.toNat) = .ok (cp, tail.map BitVec.toNat) :=
          uCodePoint_bmp _ _ _ _ _ _ digits4 hz hscalar
        rw [unicodeBranch, model]
        cases em : emitCp (room a.dest a.cap) out cp with
        | error err =>
          rw [em] at ec
          simp only [em]
          obtain ⟨mf, _, _, done, _⟩ := ec
          exact ⟨_, reach.trans done⟩
        | ok result =>
          rw [em] at ec
          simp only [em]
          obtain ⟨mf, done, wrote⟩ := ec
          let tf := emittedBmp (afterBmpChecks a pos cp ht) (.Vint 0)
          have fa : RawArgs a tf := by
            refine ⟨?_, ?_, ?_⟩ <;>
              simp (disch := decide) only [tf, emittedBmp, afterBmpChecks, lowFlag, highFlag,
                afterDigitsTemps, withCp, PTree.gso, hexArgs.ctx, hexArgs.dst, hexArgs.cap]
          have final := unicode_append a b last loc out result tail m' mf u tf cp
            (by omega) afterDigits fa em wrote
          exact ⟨mf, tf, reach.trans done, tail, rfl, final⟩

#print axioms unicode_handler_from_high

end JsonRefinement
