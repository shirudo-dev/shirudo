-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import MeasuredEventResult

open CC Measured ShirudoClight
open CC.Integers (Ptrofs)
namespace MeasuredRefinement

set_option maxRecDepth 10000
set_option maxHeartbeats 4000000

def updateAt (es : List Entry) (i : Nat) (new : Entry) : List Entry :=
  if i < es.length then es.set i new else es ++ [new]

private theorem update_select (es : List Entry) (i : Nat) (new : Entry)
    (hi : i ≤ es.length) (j : Nat) (hj : j < (updateAt es i new).length) :
    (j = i ∧ (updateAt es i new)[j] = new) ∨
    ∃ hj' : j < es.length, j ≠ i ∧ (updateAt es i new)[j] = es[j] := by
  by_cases hp : i < es.length
  · have eq : updateAt es i new = es.set i new := by simp only [updateAt, hp, ite_true]
    have h : j < es.length := by simpa only [eq, List.length_set] using hj
    by_cases e : j = i
    · left
      subst j
      refine ⟨rfl, ?_⟩
      simp only [eq, List.getElem_set_self]
    · right
      refine ⟨h, e, ?_⟩
      simp only [eq, List.getElem_set_ne (fun h => e h.symm)]
  · have eq : updateAt es i new = es ++ [new] := by simp only [updateAt, hp, ite_false]
    have e : i = es.length := by omega
    have h : j < es.length + 1 := by simpa only [eq, List.length_append, List.length_singleton] using hj
    by_cases jh : j < es.length
    · right
      refine ⟨jh, by omega, ?_⟩
      simp only [eq]
      exact List.getElem_append_left jh
    · left
      have jeq : j = es.length := by omega
      refine ⟨by omega, ?_⟩
      simp only [eq]
      have hh := List.getElem_append_right (by omega : es.length ≤ j)
        (as := es) (bs := [new]) (h₂ := by simpa only [List.length_append, List.length_singleton] using h)
      exact hh.trans (by simp [jeq])

def loadOutcome (es : List Entry) (i : Nat) (ns ps : List UInt8) : Except Error (List Entry) :=
  if 257 ≤ ns.length ∨ 65 ≤ ps.length then .error .inval else .ok (updateAt es i ⟨ns, ps⟩)

private theorem load_at_slot (copy : StrscpyContract) {m : Mem} {s a n p : Address}
    {es : List Entry} {i : Nat} {le : TempEnv} {ns ps : List UInt8} (lay : Layout m s a)
    (hi : i ≤ es.length) (hic : i < capacity) (hc : es.length ≤ capacity)
    (hnewc : (updateAt es i ⟨ns, ps⟩).length ≤ capacity)
    (hn : n.string m ns) (hp : p.string m ps)
    (hndisj : n.block ≠ a.block) (hpdisj : p.block ≠ a.block)
    (hptr : Mem.load .Mint64 m s.block (U (eexpr s.ofs)) = some a.val)
    (hcount : Mem.load .Mint64 m s.block (U (cexpr s.ofs)) = some (N (updateAt es i ⟨ns, ps⟩).length))
    (hte : ScanTemps le 1 s n p.val i)
    (oldName : ∀ j (hj : j < es.length), (a.name j).string m es[j].name)
    (oldPayload : ∀ j (hj : j < es.length), (a.payload j).string m es[j].payloadHex)
    (fits : ∀ e ∈ es, EntryFits e) :
    TableRuns s a (estate enCopy .Kstop le m) (loadOutcome es i ns ps) := by
  obtain ⟨mf, run, wr⟩ := finish_load_copy copy lay hic hn hp hndisj hpdisj hptr
    hte.set hte.index hte.name hte.payload
  by_cases bad : 257 ≤ ns.length ∨ 65 ≤ ps.length
  · simp only [loadOutcome, bad, ite_true]
    exact ⟨mf, by simpa only [bad, ite_true] using run⟩
  · have hn' : ns.length < 257 := by omega
    have hp' : ps.length < 65 := by omega
    obtain ⟨mid, hnw, hpw⟩ := wr ⟨hn', hp'⟩
    simp only [loadOutcome, bad, ite_false]
    have hct := (load_storebytes_other_block hpw lay.separated .Mint64).trans
      ((load_storebytes_other_block hnw lay.separated .Mint64).trans hcount)
    have hpt := (load_storebytes_other_block hpw lay.separated .Mint64).trans
      ((load_storebytes_other_block hnw lay.separated .Mint64).trans hptr)
    have nw := full_entry_after_copy lay hic hn.1 hp.1 hn' hnw hpw
    let out := updateAt es i ⟨ns, ps⟩
    have post (j : Nat) (hj : j < out.length) :
        (a.name j).string mf out[j].name ∧ (a.payload j).string mf out[j].payloadHex ∧ EntryFits out[j] := by
      rcases update_select es i ⟨ns, ps⟩ hi j hj with ⟨h, he⟩ | ⟨hj', hnEq, he⟩
      · subst j
        change (a.name i).string mf (updateAt es i ⟨ns, ps⟩)[i].name ∧
          (a.payload i).string mf (updateAt es i ⟨ns, ps⟩)[i].payloadHex ∧
          EntryFits (updateAt es i ⟨ns, ps⟩)[i]
        rw [he]
        refine ⟨nw.1, nw.2, ?_, ?_⟩
        · change ns.length ≤ 256
          omega
        · change ps.length ≤ 64
          omega
      · change (a.name j).string mf (updateAt es i ⟨ns, ps⟩)[j].name ∧
          (a.payload j).string mf (updateAt es i ⟨ns, ps⟩)[j].payloadHex ∧
          EntryFits (updateAt es i ⟨ns, ps⟩)[j]
        rw [he]
        have hjc : j < capacity := Nat.lt_of_lt_of_le hj' hc
        have ff := fits _ (List.getElem_mem hj')
        obtain ⟨nRead, pRead⟩ := old_entry_after_copy lay hic hjc hnEq hn' hp' hnw hpw ff
          (oldName j hj') (oldPayload j hj')
        exact ⟨nRead, pRead, ff⟩
    refine ⟨mf, by simpa only [bad, ite_false] using run,
      layout_after_bytes (layout_after_bytes lay hnw) hpw,
      ⟨hnewc, hct, hpt, fun j hj => (post j hj).1, fun j hj => (post j hj).2.1⟩, ?_⟩
    intro e mem
    obtain ⟨j, hj, hj'⟩ := List.getElem_of_mem mem
    rw [← hj']
    exact (post j hj).2.2

private theorem update_model (es : List Entry) (ns ps : List UInt8) :
    model es (.load ns ps) =
      if find es ns = es.length ∧ es.length = capacity then .error .nospc
      else loadOutcome es (find es ns) ns ps := by
  simp only [model, Shirudo.Measured.measuredEvent, loadOutcome, updateAt]
  by_cases full : find es ns = es.length ∧ es.length = capacity
  · rw [ite_eq_left full, ite_eq_left full]
  · rw [ite_eq_right full, ite_eq_right full]
    have eq : (Shirudo.Measured.nameMax < ns.length ∨ Shirudo.Measured.payloadHexMax < ps.length) ↔
        (257 ≤ ns.length ∨ 65 ≤ ps.length) := by
      unfold Shirudo.Measured.nameMax Shirudo.Measured.payloadHexMax
      omega
    simp only [eq]
    by_cases bad : 257 ≤ ns.length ∨ 65 ≤ ps.length
    · rw [ite_eq_left bad, ite_eq_left bad]
    · rw [ite_eq_right bad, ite_eq_right bad]
      by_cases found : find es ns < es.length <;> simp only [found, ite_true, ite_false]

/-- The generated load agrees with the existing Lean model for replacement,
append, a full set, and either oversized C string. Both input strings are
separate from the writable table and count. -/
theorem load_event_refines (strcmp : StrcmpContract) (copy : StrscpyContract)
    {m : Mem} {s a n p : Address} {es : List Entry} {ns ps : List UInt8}
    (lay : Layout m s a) (hr : Reading m s a es) (fits : ∀ e ∈ es, EntryFits e)
    (hn : n.string m ns) (hp : p.string m ps)
    (hna : n.block ≠ a.block) (hpa : p.block ≠ a.block)
    (hns : n.block ≠ s.block) (hps : p.block ≠ s.block) :
    TableRuns s a (.Callstate (.Internal event) [.Vint 1, n.val, p.val, s.val] .Kstop m)
      (model es (.load ns ps)) := by
  let i := find es ns
  have hil : i ≤ es.length := List.findIdx_le_length
  have hcap : es.length ≤ capacity := hr.bounded
  obtain ⟨le, ht, run⟩ := measured_event_scan strcmp m s a n p.val 1 es ns hr hn (by decide)
  apply result_prefix (run.trans (select_load ht.kind))
  have g := load_guard hr ht.set ht.index hil
  let le' := le.set _t'8 (N es.length)
  have ht' : ScanTemps le' 1 s n p.val i :=
    scan_update ht _ _ (by decide) (by decide) (by decide) (by decide) (by decide)
  rw [update_model]
  by_cases he : i = es.length
  · rw [ite_eq_left he] at g
    apply result_prefix (advance_sound g)
    have ag := append_guard hr ht'.set
    by_cases hfull : es.length = capacity
    · rw [ite_eq_left hfull] at ag
      rw [ite_eq_left (show find es ns = es.length ∧ es.length = capacity from ⟨he, hfull⟩)]
      exact ⟨m, (advance_sound ag).trans (append_full _ _)⟩
    · rw [ite_eq_right hfull] at ag
      rw [ite_eq_right (show ¬(find es ns = es.length ∧ es.length = capacity) from fun hh => hfull hh.2)]
      have hinc : es.length + 1 ≤ capacity := by omega
      have hslot : i < capacity := by omega
      obtain ⟨mid, hw⟩ := store_count_exists lay (es.length + 1)
      let lx := le'.set _t'10 (N es.length)
      have htx : ScanTemps lx 1 s n p.val i :=
        scan_update ht' _ _ (by decide) (by decide) (by decide) (by decide) (by decide)
      have ar := append_count hr htx.set hw
      let ly := lx.set _t'9 (N es.length)
      have hty : ScanTemps ly 1 s n p.val i :=
        scan_update htx _ _ (by decide) (by decide) (by decide) (by decide) (by decide)
      apply result_prefix ((advance_sound ag).trans (advance_sound ar))
      have hu : (updateAt es i ⟨ns, ps⟩).length = es.length + 1 := by
        simp [updateAt, he]
      have hc : Mem.load .Mint64 mid s.block (U (cexpr s.ofs)) =
          some (N (updateAt es i ⟨ns, ps⟩).length) := by rw [hu]; exact store_count_reads hw
      have hn' := (store_count_string (a := n) hw hns).mpr hn
      have hp' := (store_count_string (a := p) hw hps).mpr hp
      obtain ⟨ptr, oldN, oldP⟩ := count_store_retains lay hr hw
      exact load_at_slot copy (count_store_layout lay hw) hil hslot hcap
        (by rw [hu]; exact hinc) hn' hp' hna hpa ptr hc hty oldN oldP fits
  · rw [ite_eq_right he] at g
    rw [ite_eq_right (show ¬(find es ns = es.length ∧ es.length = capacity) from fun hh => he hh.1)]
    apply result_prefix ((advance_sound g).trans load_to_copy)
    have hi : i < es.length := by omega
    have hslot : i < capacity := Nat.lt_of_lt_of_le hi hcap
    have hu : (updateAt es i ⟨ns, ps⟩).length = es.length := by
      simp only [updateAt, hi, ite_true, List.length_set]
    have hc : Mem.load .Mint64 m s.block (U (cexpr s.ofs)) =
        some (N (updateAt es i ⟨ns, ps⟩).length) := by rw [hu]; exact hr.count
    exact load_at_slot copy lay hil hslot hcap
      (by rw [hu]; exact hcap) hn hp hna hpa hr.ptr hc ht' hr.name hr.payload fits

#print axioms load_event_refines

end MeasuredRefinement
