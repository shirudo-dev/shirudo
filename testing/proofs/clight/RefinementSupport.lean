-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import Refinement

open CC
open CC.Integers (Ptrofs)
namespace ShirudoClight

theorem advance_add (ge : CGenv) (n k : Nat) (s mid : State)
    (h : advance ge n s = some mid) :
    advance ge (k + n) s = advance ge k mid := by
  induction n generalizing s with
  | zero =>
    have he : s = mid := Option.some.inj h
    subst mid
    rfl
  | succ n ih =>
    change (match doStep ge s with | some ([], dst) => advance ge n dst | _ => none) = some mid at h
    change (match doStep ge s with | some ([], dst) => advance ge (k + n) dst | _ => none) = _
    cases ht : doStep ge s with
    | none => simp [ht] at h
    | some step =>
      obtain ⟨trace, dst⟩ := step
      cases trace with
      | nil =>
        simp only [ht] at h ⊢
        exact ih dst h
      | cons event rest => simp [ht] at h

theorem getN_at (c : ZMap MemVal) (ofs : _root_.Int) (n i : Nat) (h : i < n) :
    (Mem.getN n ofs c)[i]? = some (ZMap.get (ofs + i) c) := by
  induction n generalizing i ofs with
  | zero => omega
  | succ n ih =>
    cases i with
    | zero => simp [Mem.getN]
    | succ i =>
      simp only [Mem.getN, List.getElem?_cons_succ]
      rw [ih (ofs + 1) i (by omega)]
      congr 2
      omega

theorem readable_at (m : Mem) (b : Block) (ofs : _root_.Int) (xs : List MemVal)
    (hm : Mem.loadbytes m b ofs (xs.length : _root_.Int) = some xs)
    (i : Nat) (hi : i < xs.length) :
    Mem.perm m b (ofs + i) .Cur .Readable = true := by
  have hp : Mem.rangePerm m b ofs (ofs + xs.length) .Cur .Readable = true := by
    unfold Mem.loadbytes at hm
    split at hm
    · assumption
    · contradiction
  exact Mem.rangePerm_perm m b ofs (ofs + xs.length) .Cur .Readable hp
    (ofs + i) (by omega) (by omega)

theorem load_byte_at (m : Mem) (b : Block) (ofs : _root_.Int) (xs : List MemVal)
    (hm : Mem.loadbytes m b ofs (xs.length : _root_.Int) = some xs)
    (i : Nat) (byte : MemVal) (hbyte : xs[i]? = some byte) :
    ∀ chunk, sizeChunkNat chunk = 1 → alignChunk chunk = 1 →
      Mem.load chunk m b (ofs + i) = some (decodeVal chunk [byte]) := by
  have hi : i < xs.length := by
    by_cases hi : i < xs.length
    · exact hi
    · simp [List.getElem?_eq_none (by omega : xs.length ≤ i)] at hbyte
  have hc : Mem.getN xs.length ofs (PMap.get b m.contents) = xs := by
    unfold Mem.loadbytes at hm
    split at hm
    · exact Option.some.inj (by simpa using hm)
    · contradiction
  have hbyte' : ZMap.get (ofs + i) (PMap.get b m.contents) = byte := by
    have h := getN_at (PMap.get b m.contents) ofs xs.length i hi
    rw [hc, hbyte] at h
    exact (Option.some.inj h).symm
  intro chunk hs ha
  have hperm := readable_at m b ofs xs hm i hi
  have hs' : sizeChunk chunk = 1 := by cases chunk <;> simp_all [sizeChunk, sizeChunkNat]
  have valid : Mem.validAccess m chunk b (ofs + i) .Readable = true := by
    unfold Mem.validAccess
    simp only [Bool.and_eq_true, hs', ha, Int.emod_one, beq_self_eq_true, and_true]
    apply Mem.rangePerm_intro
    intro pos lo up
    change ofs + i ≤ pos at lo
    change pos < ofs + i + 1 at up
    have he : pos = ofs + i := by omega
    simpa [he] using hperm
  rw [Mem.load, ite_eq_left valid, hs]
  simp only [Mem.getN, hbyte']

theorem storebytes_preserves_permissions {m m' : Mem} {b : Block} {ofs : _root_.Int}
    {xs : List MemVal} (h : Mem.storebytes m b ofs xs = some m')
    (other : Block) (lo hi : _root_.Int) (k : PermKind) (p : Permission) :
    Mem.rangePerm m' other lo hi k p = Mem.rangePerm m other lo hi k p :=
  Mem.rangePerm_congr (fun x => Mem.perm_storebytes h other x k p)

theorem loadbytes_storebytes_other {m m' : Mem} {b : Block} {ofs : _root_.Int}
    {xs : List MemVal} (h : Mem.storebytes m b ofs xs = some m')
    (other : Block) (start count : _root_.Int) (hne : other ≠ b) :
    Mem.loadbytes m' other start count = Mem.loadbytes m other start count := by
  unfold Mem.loadbytes
  rw [storebytes_preserves_permissions h, Mem.storebytes_contents h,
    PMap.gso _ _ _ _ (Ne.symm hne)]

theorem mem_setN_append (xs ys : List MemVal) (ofs : _root_.Int) (c : ZMap MemVal) :
    Mem.setN ys (ofs + xs.length) (Mem.setN xs ofs c) = Mem.setN (xs ++ ys) ofs c := by
  induction xs generalizing ofs c with
  | nil => simp [Mem.setN]
  | cons b xs ih =>
    simp only [List.length_cons, List.cons_append, Mem.setN]
    rw [show ofs + ((xs.length + 1 : Nat) : _root_.Int) = ofs + 1 + xs.length by omega]
    exact ih (ofs + 1) (ZMap.set ofs b c)

theorem existing_block_of_perm {m : Mem} {b : Block} {lo hi : _root_.Int}
    {p : Permission} (h : Mem.rangePerm m b lo hi .Cur p = true) (hne : lo < hi) :
    b ≠ m.nextblock := by
  intro he
  have hp := Mem.rangePerm_perm m b lo hi .Cur p h lo (Int.le_refl _) hne
  have hv := Mem.perm_valid_block m b lo .Cur p hp
  rw [he, Positive.lt_iff] at hv
  exact Nat.lt_irrefl _ hv

theorem loadbytes_range {m : Mem} {b : Block} {ofs n : _root_.Int}
    {xs : List MemVal} (h : Mem.loadbytes m b ofs n = some xs) :
    Mem.rangePerm m b ofs (ofs + n) .Cur .Readable = true := by
  unfold Mem.loadbytes at h
  split at h
  · assumption
  · contradiction

theorem existing_block_of_load {m : Mem} {b : Block} {ofs n : _root_.Int}
    {xs : List MemVal} (h : Mem.loadbytes m b ofs n = some xs) (hn : 0 < n) :
    b ≠ m.nextblock :=
  existing_block_of_perm (loadbytes_range h) (by omega)

theorem loadbytes_alloc_other (m : Mem) (lo hi ofs n : _root_.Int) (b : Block)
    (hb : b ≠ m.nextblock) :
    Mem.loadbytes (Mem.alloc m lo hi).1 b ofs n = Mem.loadbytes m b ofs n := by
  unfold Mem.loadbytes
  rw [Mem.rangePerm_congr (fun x => Mem.perm_alloc_other m lo hi b hb x .Cur .Readable),
    Mem.alloc_contents, PMap.gso _ _ _ _ (Ne.symm hb)]

/-- A terminating silent witness and an actual final state constrain every
finite prefix. CLean's determinacy accounts for the realized externals. -/
theorem all_prefixes (p : Program) {s final : State}
    (run : Steps (SStep p.globalenv (FunctionEntry2 p.globalenv)) s final)
    (stop : ∀ t next, ¬ Step2 p.globalenv final t next) :
    ∀ t reached, Star (Step2 p.globalenv) s t reached →
      t = E0 ∧ Steps (SStep p.globalenv (FunctionEntry2 p.globalenv)) reached final := by
  induction run with
  | refl source =>
    intro t reached h
    cases h with
    | refl => exact ⟨rfl, Steps.refl _⟩
    | step _ _ _ _ _ _ hr _ _ => exact (stop _ _ hr).elim
  | step source mid dest h1 h2 ih =>
    intro t reached h
    cases h with
    | refl => exact ⟨rfl, Steps.step _ _ _ h1 h2⟩
    | step _ t1 next t2 _ _ hr ht he =>
      obtain ⟨matchTrace, unique⟩ :=
        step_determ (entryDeterm_functionEntry2 p.globalenv)
          (program_symbolsInjective p) h1 hr
      have ht1 : t1 = E0 := by cases matchTrace; rfl
      have hnext := unique ht1.symm
      subst next
      obtain ⟨ht2, htail⟩ := ih stop _ _ ht
      exact ⟨by simp [he, ht1, ht2, Eapp, E0], htail⟩

end ShirudoClight
