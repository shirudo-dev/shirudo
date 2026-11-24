-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import MeasuredEventMemory

open CC Measured ShirudoClight
open CC.Integers (Ptrofs)
namespace MeasuredRefinement

set_option maxRecDepth 10000
set_option maxHeartbeats 4000000

/-- The last part of a load copies the name before touching the payload.
The model supplies the status on failure and the full entry on success. -/
theorem finish_load_copy (copy : StrscpyContract) {m : Mem} {s a n p : Address}
    {i : Nat} {le : TempEnv} {ns ps : List UInt8} (lay : Layout m s a) (hi : i < capacity)
    (hn : n.string m ns) (hp : p.string m ps)
    (hndisj : n.block ≠ a.block) (hpdisj : p.block ≠ a.block)
    (hptr : Mem.load .Mint64 m s.block (U (eexpr s.ofs)) = some a.val)
    (hts : le.get _s = some s.val) (hti : le.get _i = some (N i))
    (htn : le.get _name = some n.val) (htp : le.get _payload_hex = some p.val) :
    ∃ mf,
      Run (estate enCopy .Kstop le m)
        (.Returnstate (.Vint (if 257 ≤ ns.length ∨ 65 ≤ ps.length then -22 else 0)) .Kstop mf) ∧
      ((ns.length < 257 ∧ ps.length < 65) →
       ∃ mid,
          Mem.storebytes m a.block (U (a.name i).ofs) (memBytes (ns ++ [0])) = some mid ∧
          Mem.storebytes mid a.block (U (a.payload i).ofs) (memBytes (ps ++ [0])) = some mf) := by
  obtain ⟨mn, hstore⟩ := name_copy_exists lay hi ns
  let kn := copyNameCont le a
  let ln := copiedNameTemps le a (copyStatus ns 257)
  have hmem : Mem.storebytes m (a.name i).block (U (a.name i).ofs) (copied ns 257) = some mn := hstore
  have nameCall := strscpy_step copy m mn (a.name i) n ns 257 (Or.inl rfl) kn hndisj hn hmem
  have pre := (advance_sound (to_copy_name hptr hts hti htn)).trans nameCall
  have postName := from_copy_name mn le a ns
  by_cases hnl : 257 ≤ ns.length
  · rw [ite_eq_left hnl] at postName
    refine ⟨mn, ?_, ?_⟩
    · rw [ite_eq_left (Or.inl hnl)]
      exact pre.trans ((advance_sound postName).trans (failed_name_copy mn ln))
    · intro hf
      omega
  · rw [ite_eq_right hnl] at postName
    have lay' := layout_after_bytes lay hstore
    obtain ⟨mf, hpay⟩ := payload_copy_exists lay' hi ps
    have hptr' := (load_storebytes_other_block hstore lay.separated .Mint64).trans hptr
    have hpay' := (other_block_string hstore hpdisj).mpr hp
    have hs' : ln.get _s = some s.val :=
      (temp_get_set _ _ _ _ (by decide)).trans ((temp_get_set _ _ _ _ (by decide)).trans hts)
    have hi' : ln.get _i = some (N i) :=
      (temp_get_set _ _ _ _ (by decide)).trans ((temp_get_set _ _ _ _ (by decide)).trans hti)
    have hp' : ln.get _payload_hex = some p.val :=
      (temp_get_set _ _ _ _ (by decide)).trans ((temp_get_set _ _ _ _ (by decide)).trans htp)
    let kp := copyPayloadCont ln a
    have hmem' : Mem.storebytes mn (a.payload i).block (U (a.payload i).ofs) (copied ps 65) = some mf := hpay
    have payCall := strscpy_step copy mn mf (a.payload i) p ps 65 (Or.inr rfl) kp hpdisj hpay' hmem'
    have post := (advance_sound (to_copy_payload hptr' hs' hi' hp')).trans
      (payCall.trans (advance_sound (from_copy_payload mf ln a ps)))
    let lp := copiedPayloadTemps ln a (copyStatus ps 65) (decide (65 ≤ ps.length))
    have ret := copy_return mf lp (decide (65 ≤ ps.length)) (PTree.gss _ _ _)
    refine ⟨mf, ?_, ?_⟩
    · have hst : (if decide (65 ≤ ps.length) then (-22 : BitVec 32) else 0) =
          (if 257 ≤ ns.length ∨ 65 ≤ ps.length then -22 else 0) := by simp [hnl]
      rw [hst] at ret
      exact pre.trans ((advance_sound postName).trans (post.trans ret))
    · rintro ⟨hc₁, hc₂⟩
      refine ⟨mn, ?_, ?_⟩
      · simpa only [copied, List.take_of_length_le (by omega : ns.length ≤ 257 - 1)] using hstore
      · simpa only [copied, List.take_of_length_le (by omega : ps.length ≤ 65 - 1)] using hpay

theorem full_entry_after_copy {m mn mf : Mem} {s a : Address} {i : Nat} {ns ps : List UInt8}
    (lay : Layout m s a) (hi : i < capacity) (hn : 0 ∉ ns) (hp : 0 ∉ ps)
    (hns : ns.length < 257)
    (hnw : Mem.storebytes m a.block (U (a.name i).ofs) (memBytes (ns ++ [0])) = some mn)
    (hpw : Mem.storebytes mn a.block (U (a.payload i).ofs) (memBytes (ps ++ [0])) = some mf) :
    (a.name i).string mf ns ∧ (a.payload i).string mf ps := by
  have nsread : (a.name i).string mn ns := storebytes_result_string hn hnw
  have psread : (a.payload i).string mf ps := storebytes_result_string hp hpw
  have intact : U (a.name i).ofs + (ns.length + 1 : Nat) ≤ U (a.payload i).ofs := by
    rw [slot_name lay hi, slot_payload lay hi]
    change (a.ofs.toNat : _root_.Int) + (322 * i : Nat) + (ns.length + 1 : Nat) ≤
      (a.ofs.toNat : _root_.Int) + (322 * i : Nat) + 257
    omega
  exact ⟨(storebytes_preserves_string (p := a.name i) hpw (Or.inl intact)).mpr nsread, psread⟩

theorem old_entry_after_copy {m mn mf : Mem} {s a : Address} {i j : Nat}
    {ns ps : List UInt8} {e : Entry}
    (lay : Layout m s a) (hi : i < capacity) (hj : j < capacity) (hne : j ≠ i)
    (hns : ns.length < 257) (hps : ps.length < 65)
    (hnw : Mem.storebytes m a.block (U (a.name i).ofs) (memBytes (ns ++ [0])) = some mn)
    (hpw : Mem.storebytes mn a.block (U (a.payload i).ofs) (memBytes (ps ++ [0])) = some mf)
    (fit : EntryFits e) (hn : (a.name j).string m e.name) (hp : (a.payload j).string m e.payloadHex) :
    (a.name j).string mf e.name ∧ (a.payload j).string mf e.payloadHex := by
  have hlo : U (baseOfs a.ofs i) ≤ U (a.name i).ofs := by
    rw [slot_base lay hi, slot_name lay hi]; exact Int.le_refl _
  have hhi : U (a.name i).ofs + ((memBytes (ns ++ [0])).length : _root_.Int) ≤
      U (baseOfs a.ofs i) + 322 := by
    rw [slot_base lay hi, slot_name lay hi]
    have hlen : (memBytes (ns ++ [0])).length = ns.length + 1 := by simp [memBytes]
    rw [hlen]
    change (a.ofs.toNat : _root_.Int) + (322 * i : Nat) + (ns.length + 1 : Nat) ≤
      (a.ofs.toNat : _root_.Int) + (322 * i : Nat) + 322
    omega
  have hlo' : U (baseOfs a.ofs i) ≤ U (a.payload i).ofs := by
    rw [slot_base lay hi, slot_payload lay hi]
    change (a.ofs.toNat : _root_.Int) + (322 * i : Nat) ≤
      (a.ofs.toNat : _root_.Int) + (322 * i : Nat) + 257
    omega
  have hhi' : U (a.payload i).ofs + ((memBytes (ps ++ [0])).length : _root_.Int) ≤
      U (baseOfs a.ofs i) + 322 := by
    rw [slot_base lay hi, slot_payload lay hi]
    have hlen : (memBytes (ps ++ [0])).length = ps.length + 1 := by simp [memBytes]
    rw [hlen]
    change (a.ofs.toNat : _root_.Int) + (322 * i : Nat) + 257 + (ps.length + 1 : Nat) ≤
      (a.ofs.toNat : _root_.Int) + (322 * i : Nat) + 322
    omega
  obtain ⟨hname, hpay⟩ := other_slot_fields lay hi hj hne hnw hlo hhi fit
  obtain ⟨hname', hpay'⟩ := other_slot_fields (layout_after_bytes lay hnw) hi hj hne hpw hlo' hhi' fit
  exact ⟨hname'.mpr (hname.mpr hn), hpay'.mpr (hpay.mpr hp)⟩

end MeasuredRefinement
