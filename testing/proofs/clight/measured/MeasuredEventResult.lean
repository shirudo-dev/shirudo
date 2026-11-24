-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import MeasuredLoadFinish

open CC Measured ShirudoClight
open CC.Integers (Ptrofs)
namespace MeasuredRefinement

abbrev Event := Shirudo.Measured.Event
abbrev Error := Shirudo.Measured.Error
abbrev model := Shirudo.Measured.measuredEvent
abbrev find := Shirudo.Measured.find

def TableRuns (s a : Address) (start : State) : Except Error (List Entry) → Prop
  | .ok es => ∃ mf, Run start (.Returnstate (.Vint 0) .Kstop mf) ∧
      Layout mf s a ∧ Reading mf s a es ∧ ∀ e ∈ es, EntryFits e
  | .error e => ∃ mf, Run start
      (.Returnstate (.Vint (match e with | .inval => -22 | .nospc => -28)) .Kstop mf)

/-- Execute a proved prefix before a proved result. -/
theorem result_prefix {s a : Address} {start atBranch : State} {res : Except Error (List Entry)}
    (pre : Run start atBranch) (tail : TableRuns s a atBranch res) :
    TableRuns s a start res := by
  cases res with
  | error e => obtain ⟨mf, run⟩ := tail; exact ⟨mf, pre.trans run⟩
  | ok es => obtain ⟨mf, run, h⟩ := tail; exact ⟨mf, pre.trans run, h⟩

theorem init_event_refines {m : Mem} {s a : Address} {es : List Entry}
    (lay : Layout m s a) (hr : Reading m s a es) (nm pl : Val) :
    TableRuns s a (.Callstate (.Internal event) [.Vint 0, nm, pl, s.val] .Kstop m)
      (model es .init) := by
  obtain ⟨mf, hw⟩ := store_count_exists lay 0
  have hp := (store_count_ptr lay.setBound hw).trans hr.ptr
  refine ⟨mf, init_run m mf s nm pl hw, count_store_layout lay hw,
    ⟨by decide, store_count_reads hw, hp, ?_, ?_⟩, ?_⟩
  · intro i hi; nomatch hi
  · intro i hi; nomatch hi
  · simp

private theorem read_removed {m mid mf : Mem} {s a : Address} {es : List Entry} {i : Nat}
    (lay : Layout m s a) (hr : Reading m s a es) (fits : ∀ e ∈ es, EntryFits e)
    (hi : i < es.length) (hc : StoreCount m mid s (es.length - 1)) {raw : List MemVal}
    (hlen : raw.length = 322)
    (hread : Mem.loadbytes mid a.block (U (baseOfs a.ofs (es.length - 1))) 322 = some raw)
    (hwrite : Mem.storebytes mid a.block (U (baseOfs a.ofs i)) raw = some mf) :
    Reading mf s a (Shirudo.Measured.swapRemove es i) ∧
    ∀ e ∈ Shirudo.Measured.swapRemove es i, EntryFits e := by
  let src := es.length - 1
  have hsrc : src < es.length := by dsimp [src]; omega
  have hsCap : src < capacity := by have hcap : es.length ≤ capacity := hr.bounded; omega
  have hiCap : i < capacity := by have hcap : es.length ≤ capacity := hr.bounded; omega
  have heq : Shirudo.Measured.swapRemove es i = (es.set i es[src]).dropLast := by
    have hl : es.length - 1 < es.length := hsrc
    rw [Shirudo.Measured.swapRemove, List.getLast?_eq_getElem?, List.getElem?_eq_getElem hl]
  have hlen' : (Shirudo.Measured.swapRemove es i).length = es.length - 1 := by
    rw [heq, List.length_dropLast, List.length_set]
  have newAt (j : Nat) (hj : j < (Shirudo.Measured.swapRemove es i).length) :
      ∃ hj' : j < es.length,
        (Shirudo.Measured.swapRemove es i)[j] = if j = i then es[src] else es[j] := by
    have hk : j < es.length := by omega
    refine ⟨hk, ?_⟩
    simp only [heq, List.getElem_dropLast, List.getElem_set]
    by_cases h : j = i
    · simp [h]
    · simp [h, Ne.symm h]
  obtain ⟨hp, hn, hpl⟩ := count_store_retains lay hr hc
  have lay' := count_store_layout lay hc
  have moved := whole_copy_fields lay' hsCap hiCap hlen hread hwrite
    (hn src hsrc) (hpl src hsrc) (fits _ (List.getElem_mem hsrc))
  have keyof (j : Nat) (hj : j < (Shirudo.Measured.swapRemove es i).length) :
      (a.name j).string mf (Shirudo.Measured.swapRemove es i)[j].name ∧
      (a.payload j).string mf (Shirudo.Measured.swapRemove es i)[j].payloadHex ∧
      EntryFits (Shirudo.Measured.swapRemove es i)[j] := by
    obtain ⟨hj', he⟩ := newAt j hj
    rw [he]
    by_cases hh : j = i
    · subst j
      simp only [ite_true]
      exact ⟨moved.1, moved.2, fits _ (List.getElem_mem hsrc)⟩
    · simp only [hh, ite_false]
      have hjc : j < capacity := by have hcap : es.length ≤ capacity := hr.bounded; omega
      obtain ⟨hna, hpa⟩ := other_slot_fields lay' hiCap hjc hh hwrite (Int.le_refl _)
        (by rw [hlen]; exact Int.le_refl _) (fits _ (List.getElem_mem hj'))
      exact ⟨hna.mpr (hn j hj'), hpa.mpr (hpl j hj'), fits _ (List.getElem_mem hj')⟩
  have hct := (load_storebytes_other_block hwrite lay.separated .Mint64).trans (store_count_reads hc)
  have hpt := (load_storebytes_other_block hwrite lay.separated .Mint64).trans hp
  refine ⟨⟨by rw [hlen']; exact Nat.le_trans (Nat.sub_le _ _) hr.bounded, ?_, hpt, fun j hj => (keyof j hj).1,
    fun j hj => (keyof j hj).2.1⟩, ?_⟩
  · rw [hlen']; exact hct
  · intro e he
    obtain ⟨j, hj, hj'⟩ := List.getElem_of_mem he
    rw [← hj']
    exact (keyof j hj).2.2

theorem unload_event_refines (strcmp : StrcmpContract) {m : Mem} {s a n : Address} {es : List Entry}
    {ns qs : List UInt8} (lay : Layout m s a) (hr : Reading m s a es)
    (fits : ∀ e ∈ es, EntryFits e) (hn : n.string m ns) (pv : Val) :
    TableRuns s a (.Callstate (.Internal event) [.Vint 2, n.val, pv, s.val] .Kstop m)
      (model es (.unload ns qs)) := by
  let i := find es ns
  have hil : i ≤ es.length := List.findIdx_le_length
  obtain ⟨le, ht, run⟩ := measured_event_scan strcmp m s a n pv 2 es ns hr hn (by decide)
  apply result_prefix (run.trans (select_unload ht.kind))
  have g := unload_guard hr ht.set ht.index hil
  simp only [Shirudo.Measured.measuredEvent]
  by_cases hi : i < es.length
  · rw [ite_eq_left hi] at g
    rw [ite_eq_left hi]
    have hpos : 0 < es.length := by omega
    obtain ⟨mid, hw⟩ := store_count_exists lay (es.length - 1)
    have hs : (le.set _t'11 (N es.length)).get _s = some s.val :=
      (temp_get_set _ _ _ _ (by decide)).trans ht.set
    have hc := unload_count hr hs hpos hw
    have lay' := count_store_layout lay hw
    have his : i < capacity := by have hcap : es.length ≤ capacity := hr.bounded; omega
    have hsr : es.length - 1 < capacity := by have hcap : es.length ≤ capacity := hr.bounded; omega
    obtain ⟨raw, hlen, read⟩ := array_read lay' hsr
    obtain ⟨mf, write⟩ := array_write (bytes := raw) (ofs := U (baseOfs a.ofs i)) lay' his (Int.le_refl _) (by rw [hlen]; exact Int.le_refl _)
    have ptr := (store_count_ptr lay.setBound hw).trans hr.ptr
    have hs' : (removeTemps (le.set _t'11 (N es.length)) es.length).get _s = some s.val :=
      (temp_get_set _ _ _ _ (by decide)).trans ((temp_get_set _ _ _ _ (by decide)).trans hs)
    have hi' : (removeTemps (le.set _t'11 (N es.length)) es.length).get _i = some (N i) :=
      (temp_get_set _ _ _ _ (by decide)).trans ((temp_get_set _ _ _ _ (by decide)).trans
        ((temp_get_set _ _ _ _ (by decide)).trans ht.index))
    have hsrc : (removeTemps (le.set _t'11 (N es.length)) es.length).get _t'2 = some (N (es.length - 1)) :=
      PTree.gss _ _ _
    have path := unload_copy ptr hs' hi' hsrc (blockcopy_eval lay' hsr his read write)
    have ⟨post, fit⟩ := read_removed lay hr fits hi hw hlen read write
    exact ⟨mf, (advance_sound g).trans ((advance_sound hc).trans (advance_sound path)),
      layout_after_bytes lay' write, post, fit⟩
  · rw [ite_eq_right hi] at g
    rw [ite_eq_right hi]
    exact ⟨m, (advance_sound g).trans (unload_miss _ _), lay, hr, fits⟩

#print axioms init_event_refines
#print axioms unload_event_refines

end MeasuredRefinement
