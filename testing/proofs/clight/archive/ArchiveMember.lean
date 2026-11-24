-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import ArchiveRel
import ArchiveMemberFlow

open CC Archive_paths ShirudoClight
open CC.Integers (Ptrofs)
namespace ArchiveRefinement

set_option maxRecDepth 8192
set_option maxHeartbeats 3000000

theorem comp_nonempty (xs : List UInt8)
    (h : Shirudo.ArchivePath.relOk (bytes xs) = true) :
    comp xs ≠ [] := by
  cases xs with
  | nil => cases h
  | cons x xs =>
    intro e
    by_cases hx : x = slash
    · subst x
      cases h
    · have hp : notSlash x = true := by
        change (!(x == slash)) = true
        rw [beq_eq_false_iff_ne.mpr hx]
        rfl
      simp [hp] at e

theorem ptr_ne (m : Mem) (b : Block) (a q : Ptrofs)
    (ha : m.validPointer b (Ptrofs.unsigned a) = true)
    (hq : m.validPointer b (Ptrofs.unsigned q) = true)
    (hne : q ≠ a) :
    Cop.semBinaryOperation ge.genv_cenv .One (.Vptr b q) (tptr tuchar)
      (.Vptr b a) (tptr tuchar) m = some trueV := by
  have hv : Val.weakValidPtr (Mem.validPointer m) b (Ptrofs.unsigned a) = true := by
    simp only [Val.weakValidPtr, ha, Bool.true_or]
  have hw : Val.weakValidPtr (Mem.validPointer m) b (Ptrofs.unsigned q) = true := by
    simp only [Val.weakValidPtr, hq, Bool.true_or]
  have hc : Ptrofs.cmpu .Cne q a = true := by
    let q' : BitVec 64 := q
    let a' : BitVec 64 := a
    change (!(q' == a')) = true
    change q' ≠ a' at hne
    rw [beq_eq_false_iff_ne.mpr hne]
    rfl
  change (Val.cmplu_bool (Mem.validPointer m) .Cne (.Vptr b q) (.Vptr b a)).map Val.ofBool = _
  simp only [Val.cmplu_bool, Archi.ptr64, Bool.not_true, Bool.false_eq_true, ite_false,
    hv, hw, Bool.true_and, hc]
  rfl

theorem member_null_name (m : Mem) (p : Val) :
    StepsA (.Callstate (.Internal member) [nullPtr,p] .Kstop m) (ret false m) := by
  let k := mNameK (mInitial nullPtr p)
  exact (advance_sound (to_null_name m p)).trans
    ((call_in_context k rfl (rel_null m)).trans (advance_sound (mName_rejects m _)))

theorem member_null_member (contracts : StringContracts) (m : Mem) (literals : Literals m)
    (b : Block) (a : Ptrofs) (xs : List UInt8) (hs : CString m b a xs) :
    StepsA (.Callstate (.Internal member) [.Vptr b a,nullPtr] .Kstop m) (ret false m) := by
  let t := mInitial (.Vptr b a) nullPtr
  let k := mNameK t
  have h := (advance_sound (to_name_null_member m b a)).trans
    (call_in_context k rfl (rel_path_refines contracts m literals b a xs hs))
  cases hv : Shirudo.ArchivePath.relOk (bytes xs)
  · rw [hv] at h
    exact h.trans (advance_sound (mName_rejects m t))
  · rw [hv] at h
    exact h.trans (advance_sound (nullMember_rejects m t (PTree.gss _ _ _)))

theorem package_member_refines (contracts : StringContracts) (m : Mem) (literals : Literals m)
    (b p : Block) (a po : Ptrofs) (xs ys : List UInt8)
    (hs : CString m b a xs) (hp : CString m p po ys) :
    StepsA (.Callstate (.Internal member) [.Vptr b a,.Vptr p po] .Kstop m)
      (ret (Shirudo.ArchivePath.memberNameOk (bytes xs) (bytes ys)) m) := by
  let t0 := mInitial (.Vptr b a) (.Vptr p po)
  let k0 := mNameK t0
  let n := (comp xs).length
  let q := ptrAdd a n
  have hName := (advance_sound (to_name m b p a po)).trans
    (call_in_context k0 rfl (rel_path_refines contracts m literals b a xs hs))
  unfold Shirudo.ArchivePath.memberNameOk
  rw [bytes_comp]
  have bytes_length (zs : List UInt8) : (bytes zs).length = zs.length := by simp [bytes]
  simp only [bytes_length]
  change StepsA _ (ret (Shirudo.ArchivePath.relOk (bytes xs) && decide (n < xs.length) &&
    decide (bytes (comp xs) ≠ []) && decide ((bytes xs).take 2 ≠
      [Shirudo.ArchivePath.dot, Shirudo.ArchivePath.slash]) && Shirudo.ArchivePath.relOk (bytes ys) &&
    decide ((bytes xs).drop (n+1) = bytes ys)) m)
  cases hv : Shirudo.ArchivePath.relOk (bytes xs)
  · rw [hv] at hName
    simp only [Bool.false_and]
    exact hName.trans (advance_sound (mName_rejects m t0))
  · rw [hv] at hName
    have ht0n : t0.get _name = some (.Vptr b a) := by
      simp (disch := decide) only [t0, mInitial, PTree.gso, PTree.gss]
    have ht0p : t0.get _member = some (.Vptr p po) := PTree.gss _ _ _
    let t1 := (t0.set _t'1 trueV).set _t'2 falseV
    have sr := advance_sound (mSearch m b p a po t0 ht0n ht0p (ptr_bool m p po ys hp))
    have hlib := one_strchr (mSearchK t1) (contracts.strchr m b a xs hs)
    have firstRun := hName.trans (sr.trans hlib)
    by_cases hlt : n < xs.length
    · have ne : comp xs ≠ [] := comp_nonempty xs hv
      have nm : bytes (comp xs) ≠ [] := fun h =>
        ne (bytes_injective (ys := []) h)
      have db : decide (bytes (comp xs) ≠ []) = true := decide_eq_true nm
      simp only [Bool.true_and, hlt, decide_true, db]
      have hq : slashResult b a xs = .Vptr b q := by simp [slashResult, n, q, hlt]
      rw [hq] at firstRun
      have hqn : n ≤ xs.length := by omega
      have hct := cstring_drop hs n hqn
      have hqp := ptr_bool m b q _ hct
      have hStart := cstring_valid_pointer hs.memory 0 (Nat.zero_le _)
      simp only [Int.ofNat_zero, Int.add_zero] at hStart
      have hFound := cstring_valid_pointer hct.memory 0 (Nat.zero_le _)
      simp only [Int.ofNat_zero, Int.add_zero] at hFound
      have hdiff : q ≠ a := by
        intro e
        have hpOff := ptrAdd_unsigned a n (by have := hs.range; omega)
        change Ptrofs.unsigned q = _ at hpOff
        rw [e] at hpOff
        have hnon : n ≠ 0 := fun z => ne (List.length_eq_zero_iff.mp z)
        have hz : Ptrofs.unsigned a + (0 : Int) = Ptrofs.unsigned a + (n : Int) := by
          simpa only [Int.add_zero] using hpOff
        exact hnon (Int.ofNat_inj.mp (Int.add_left_cancel hz).symm)
      have htn : t1.get _name = some (.Vptr b a) := by
        simpa (disch := decide) only [t1, PTree.gso] using ht0n
      have sr2 := advance_sound (mSearch_found m b a q t1 htn hqp (ptr_ne m b a q hStart hFound hdiff))
      obtain ⟨r, hr, dotCall⟩ := contracts.strncmp m b a xs (litBlock ___stringlit_3) 0 [dot, slash] 2
        hs literals.dotSlash (by decide)
      have r2 := firstRun.trans (sr2.trans (one_strncmp (mDotK (foundTemps t1 b q)) dotCall))
      have bridge : (bytes xs).take 2 = [Shirudo.ArchivePath.dot, Shirudo.ArchivePath.slash] ↔
          xs.take 2 = [dot,slash] := by
        change ((List.map UInt8.toNat xs).take 2) = List.map UInt8.toNat [dot,slash] ↔ _
        rw [← List.map_take]
        exact ⟨bytes_injective, congrArg bytes⟩
      by_cases hzero : r = 0
      · subst r
        have f : decide ((bytes xs).take 2 ≠
            [Shirudo.ArchivePath.dot, Shirudo.ArchivePath.slash]) = false :=
          decide_eq_false (fun ne => ne (bridge.mpr (hr.mp rfl)))
        simp only [f, Bool.false_and]
        exact r2.trans (advance_sound (mDot_rejects m _))
      · have hd : ¬ (bytes xs).take 2 = [Shirudo.ArchivePath.dot, Shirudo.ArchivePath.slash] :=
          fun e => hzero (hr.mpr (bridge.mp e))
        have dt : decide ((bytes xs).take 2 ≠
            [Shirudo.ArchivePath.dot, Shirudo.ArchivePath.slash]) = true := decide_eq_true hd
        simp only [dt, Bool.true_and]
        let t2 := foundTemps t1 b q
        let t3 := dotOKTemps t2 r
        have ha : t2.get _member = some (.Vptr p po) := by
          simpa (disch := decide) only [t2, foundTemps, searched, t1, PTree.gso] using ht0p
        have toMember := advance_sound (mDot_accepts m p po t2 r hzero ha)
        have actualMember := call_in_context (mMemberK t3) rfl
          (rel_path_refines contracts m literals p po ys hp)
        have r3 := r2.trans (toMember.trans actualMember)
        cases hvp : Shirudo.ArchivePath.relOk (bytes ys)
        · rw [hvp] at r3
          simp only [Bool.false_and]
          exact r3.trans (advance_sound (mMember_rejects m _))
        · rw [hvp] at r3
          simp only [Bool.true_and]
          have hm : t3.get _member = some (.Vptr p po) := by
            simpa (disch := decide) only [t3, dotOKTemps, PTree.gso] using ha
          have hq' : t3.get _slash = some (.Vptr b q) := by
            simp (disch := decide) only [t3, t2, dotOKTemps, foundTemps, searched, PTree.gso, PTree.gss]
          have toCmp := advance_sound (mMember_accepts m b p q po t3 hm hq')
          have ht := cstring_drop hs (n+1) (by omega)
          have ht' : CString m b (ptrAdd q 1) (xs.drop (n+1)) := by
            simpa only [q, add_split] using ht
          obtain ⟨cr, ch, cc⟩ := contracts.strcmp m b (ptrAdd q 1) (xs.drop (n+1)) p po ys ht' hp
          have r4 := r3.trans (toCmp.trans (one_strcmp (mCompareK ((t3.set _t'9 trueV).set _t'8 trueV)) cc))
          have result : (bytes xs).drop (n+1) = bytes ys ↔ xs.drop (n+1) = ys := by
            change (xs.map UInt8.toNat).drop (n+1) = ys.map UInt8.toNat ↔ _
            rw [← List.map_drop]
            exact ⟨bytes_injective, congrArg bytes⟩
          by_cases hcr : cr = 0
          · subst cr
            simp only [result.mpr (ch.mp rfl), decide_true]
            exact r4.trans (advance_sound (mCompare_eq m _))
          · have heq : (bytes xs).drop (n+1) ≠ bytes ys := fun h => hcr (ch.mpr (result.mp h))
            rw [decide_eq_false heq]
            exact r4.trans (advance_sound (mCompare_ne m _ cr hcr))
    · have hq : slashResult b a xs = nullPtr := by simp [slashResult, n, hlt]
      rw [hq] at firstRun
      simp only [Bool.true_and, hlt, decide_false, Bool.false_and]
      exact firstRun.trans (advance_sound (mSearch_missing m t1))

#print axioms package_member_refines

end ArchiveRefinement
