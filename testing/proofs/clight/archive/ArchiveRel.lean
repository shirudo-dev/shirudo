-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import ArchiveScan

open CC Archive_paths ShirudoClight
open CC.Integers (Ptrofs)
namespace ArchiveRefinement

set_option maxRecDepth 8192
set_option maxHeartbeats 3000000

theorem one_external {ef tyargs tyres cc vargs k m v}
    (h : externalCall ef ge.genv_genv.toSenv vargs m E0 v m) :
    StepsA (.Callstate (.External ef tyargs tyres cc) vargs k m)
      (.Returnstate v k m) :=
  Steps.one (Step.external_function _ _ _ _ _ _ _ _ _ _ h)

theorem one_strchr {vargs m v} (k : Cont)
    (h : externalCall strchrFun ge.genv_genv.toSenv vargs m E0 v m) :
    StepsA (.Callstate strchrDef vargs k m) (.Returnstate v k m) := one_external h

theorem one_strlen {vargs m v} (k : Cont)
    (h : externalCall strlenFun ge.genv_genv.toSenv vargs m E0 v m) :
    StepsA (.Callstate strlenDef vargs k m) (.Returnstate v k m) := one_external h

theorem one_strncmp {vargs m v} (k : Cont)
    (h : externalCall strncmpFun ge.genv_genv.toSenv vargs m E0 v m) :
    StepsA (.Callstate strncmpDef vargs k m) (.Returnstate v k m) := one_external h

theorem one_strcmp {vargs m v} (k : Cont)
    (h : externalCall strcmpFun ge.genv_genv.toSenv vargs m E0 v m) :
    StepsA (.Callstate strcmpDef vargs k m) (.Returnstate v k m) := one_external h

theorem comp_le (xs : List UInt8) : (comp xs).length ≤ xs.length := by
  have h := congrArg List.length (split_comp xs)
  rw [List.length_append] at h
  omega

theorem scan_ready (contracts : StringContracts) (m : Mem) (b : Block) (a : Ptrofs)
    (t : TempEnv) (x : UInt8) (xs : List UInt8)
    (ht : t.get _p = some (.Vptr b a)) (hs : CString m b a (x::xs)) :
    let n := (comp (x::xs)).length
    let q := ptrAdd a n
    ∃ t', StepsA (loopAt t m) (compAt t' m) ∧ t'.get _p = some (.Vptr b a) ∧
      t'.get _q = some (.Vptr b q) ∧ t'.get _len = some (.Vlong (size n)) := by
  let whole := x::xs
  let n := (comp whole).length
  let q := ptrAdd a n
  let t1 := t.set _t'11 (.Vint (char x))
  have hp : t1.get _p = some (.Vptr b a) := by
    rw [PTree.gso _ _ _ _ (by decide : _t'11 ≠ _p)]
    exact ht
  have hload : hloadTy m b a x := by simpa only [List.headD_cons] using load_head hs
  have hcall := advance_sound (loop_to_search m b a t x ht hload (head_nonzero hs))
  have hlib := one_strchr (strchrK t1) (contracts.strchr m b a whole hs)
  have hlimit : n ≤ whole.length := comp_le _
  have qt := cstring_drop hs n hlimit
  have found : ∃ tf,
      StepsA (.Returnstate (slashResult b a whole) (strchrK t1) m)
        (atRel scanLen loopHead tf m) ∧
      tf.get _p = some (.Vptr b a) ∧ tf.get _q = some (.Vptr b q) := by
    by_cases hlt : n < whole.length
    · have hn : slashResult b a whole = .Vptr b q := by simp [slashResult, n, q, hlt]
      rw [hn]
      let tf := bindSearch t1 (.Vptr b q)
      have go := advance_sound (search_found m b q t1 (ptr_bool m b q _ qt))
      exact ⟨tf, go, by simpa (disch := decide) only [tf, bindSearch, PTree.gso] using hp, by
        simp only [tf, bindSearch, PTree.gss]⟩
    · have hn : slashResult b a whole = nullPtr := by simp [slashResult, n, hlt]
      rw [hn]
      have he : whole.length = n := by omega
      let t2 := bindSearch t1 nullPtr
      have hp2 : t2.get _p = some (.Vptr b a) := by
        simpa (disch := decide) only [t2, bindSearch, PTree.gso] using hp
      have go := advance_sound (search_missing m b a t1 hp)
      have len := one_strlen (strlenK t2) (contracts.strlen m b a whole hs)
      have back := advance_sound (apply_length m b a t2 whole.length hp2)
      let tf := (t2.set _t'4 (.Vlong (size whole.length))).set _q (.Vptr b q)
      refine ⟨tf, go.trans (len.trans ?_), ?_, ?_⟩
      · simpa only [tf, q, he] using back
      · simpa (disch := decide) only [tf, PTree.gso] using hp2
      · simp only [tf, PTree.gss]
  obtain ⟨tf, hfound, hfp, hfq⟩ := found
  have len := advance_sound (found_length m b a tf n hfp hfq)
  refine ⟨tf.set _len (.Vlong (size n)), hcall.trans (hlib.trans (hfound.trans len)), ?_, ?_, ?_⟩
  · simpa (disch := decide) only [PTree.gso] using hfp
  · simpa (disch := decide) only [PTree.gso] using hfq
  · exact PTree.gss _ _ _

theorem component_check (contracts : StringContracts) (literals : Literals m)
    (b : Block) (a : Ptrofs) (xs : List UInt8) (hs : CString m b a xs)
    (t : TempEnv) (ht : t.get _p = some (.Vptr b a))
    (hl : t.get _len = some (.Vlong (size (comp xs).length)))
    (_hq : t.get _q = some (.Vptr b (ptrAdd a (comp xs).length))) :
    if Shirudo.ArchivePath.bad ((bytes xs).takeWhile Shirudo.ArchivePath.notSlash) then StepsA (compAt t m) (ret false m)
    else ∃ t', StepsA (compAt t m) (posAt t' m) ∧ t'.get _q = t.get _q := by
  have hmodel : Shirudo.ArchivePath.bad ((bytes xs).takeWhile Shirudo.ArchivePath.notSlash) =
      (comp xs == [] || comp xs == [dot] || comp xs == [dot,dot]) := by
    rw [bytes_comp, relation_comp]
  let n := (comp xs).length
  have hn : n < 2^64 := by
    have hp := hs.range
    have hl : n ≤ xs.length := comp_le _
    omega
  have htake := comp_take xs
  change t.get _len = some (.Vlong (size n)) at hl
  have agree (k : Nat) (hk : n = k) (ys : List UInt8) : xs.take k = ys ↔ comp xs = ys := by
    rw [← hk, htake]
  have len_eq (ys : List UInt8) : comp xs = ys → n = ys.length := congrArg List.length
  by_cases hz : n = 0
  · have hc : comp xs = [] := List.length_eq_zero_iff.mp hz
    rw [hmodel, hc]
    have h := advance_sound (reject_zero m t (by simpa only [hz] using hl))
    exact h
  · by_cases ho : n = 1
    · have hout := advance_sound (to_oneCmp m b a t (by simpa only [ho] using hl) ht)
      obtain ⟨r, hr, ext⟩ := contracts.strncmp m b a xs (litBlock ___stringlit_2) 0 [dot] 1
        hs literals.oneDot (by decide)
      have run := hout.trans (one_strncmp (cmp1K t) ext)
      have hzero : comp xs ≠ [] := fun e => hz (len_eq [] e)
      have htwo : comp xs ≠ [dot,dot] := fun e => by have := len_eq [dot,dot] e; simp_all
      rw [hmodel, beq_eq_false_iff_ne.mpr hzero, beq_eq_false_iff_ne.mpr htwo]
      simp only [Bool.false_or, Bool.or_false]
      by_cases heq : r = 0
      · subst r
        have hh := (agree 1 ho [dot]).mp (hr.mp rfl)
        rw [beq_iff_eq.mpr hh]
        exact run.trans (advance_sound (from_oneCmp_eq m t))
      · have hh : comp xs ≠ [dot] := fun e => heq (hr.mpr ((agree 1 ho [dot]).mpr e))
        rw [beq_eq_false_iff_ne.mpr hh]
        refine ⟨_, run.trans (advance_sound (from_oneCmp_ne m t r heq (by simpa only [ho] using hl))), ?_⟩
        simp (disch := decide) only [PTree.gso]
    · by_cases htwo : n = 2
      · have hout := advance_sound (to_twoCmp m b a t (by simpa only [htwo] using hl) ht)
        obtain ⟨r, hr, ext⟩ := contracts.strncmp m b a xs (litBlock ___stringlit_1) 0 [dot,dot] 2
          hs literals.twoDots (by decide)
        have run := hout.trans (one_strncmp (cmp2K (t.set _t'5 falseV)) ext)
        have hzero : comp xs ≠ [] := fun e => hz (len_eq [] e)
        have hone : comp xs ≠ [dot] := fun e => ho (len_eq [dot] e)
        rw [hmodel, beq_eq_false_iff_ne.mpr hzero, beq_eq_false_iff_ne.mpr hone]
        simp only [Bool.false_or]
        by_cases heq : r = 0
        · subst r
          have hh := (agree 2 htwo [dot,dot]).mp (hr.mp rfl)
          rw [beq_iff_eq.mpr hh]
          exact run.trans (advance_sound (from_twoCmp_eq m (t.set _t'5 falseV)))
        · have hh : comp xs ≠ [dot,dot] := fun e => heq (hr.mpr ((agree 2 htwo [dot,dot]).mpr e))
          rw [beq_eq_false_iff_ne.mpr hh]
          refine ⟨_, run.trans (advance_sound (from_twoCmp_ne m (t.set _t'5 falseV) r heq)), ?_⟩
          simp (disch := decide) only [PTree.gso]
      · have hzero : comp xs ≠ [] := fun e => hz (len_eq [] e)
        have hone : comp xs ≠ [dot] := fun e => ho (len_eq [dot] e)
        have ht2 : comp xs ≠ [dot,dot] := fun e => htwo (len_eq [dot,dot] e)
        rw [hmodel, beq_eq_false_iff_ne.mpr hzero, beq_eq_false_iff_ne.mpr hone,
          beq_eq_false_iff_ne.mpr ht2]
        refine ⟨_, advance_sound (len_big m t n hn (by omega) hl), ?_⟩
        simp (disch := decide) only [PTree.gso]

theorem loop_refines (contracts : StringContracts) (m : Mem) (literals : Literals m)
    (b : Block) (a : Ptrofs) (xs : List UInt8) (hs : CString m b a xs)
    (t : TempEnv) (ht : t.get _p = some (.Vptr b a)) :
    StepsA (loopAt t m) (ret (Shirudo.ArchivePath.relLoop (bytes xs)) m) := by
  cases xs with
  | nil =>
    have hmodel : Shirudo.ArchivePath.relLoop (bytes []) = true := by rw [Shirudo.ArchivePath.relLoop]; rfl
    rw [hmodel]
    exact loop_empty m b a t ht hs
  | cons x xs =>
    let whole := x :: xs
    let n := (comp whole).length
    let q := ptrAdd a n
    have hn : n ≤ whole.length := comp_le _
    obtain ⟨t1, firstRun, hp, hq, hlen⟩ := scan_ready contracts m b a t x xs ht hs
    have checked := component_check contracts literals b a whole hs t1 hp hlen hq
    change StepsA (loopAt t m) (ret (Shirudo.ArchivePath.relLoop (bytes whole)) m)
    rw [Shirudo.ArchivePath.relLoop]
    have hne : bytes whole ≠ [] := by intro h; cases h
    simp only [hne, ite_false]
    by_cases hbad : Shirudo.ArchivePath.bad ((bytes whole).takeWhile Shirudo.ArchivePath.notSlash) = true
    · simp only [hbad, ite_true] at checked ⊢
      exact firstRun.trans checked
    · simp only [hbad] at checked ⊢
      obtain ⟨t2, hr, hkeep⟩ := checked
      rw [bytes_remain]
      have rs := cstring_drop hs n hn
      rw [remain_drop] at rs
      have hq2 := hkeep.trans hq
      cases hrest : remain whole with
      | nil =>
        change StepsA (loopAt t m) (ret true m)
        rw [hrest] at rs
        have ld : Mem.load .Mint8unsigned m b (Ptrofs.unsigned q) = some falseV := by
          simpa only [hloadTy, List.headD_nil, char_zero] using load_head rs
        have hnext := ptr_next m b q t2 false hq2 ld
        let t3 := (((t2.set _t'10 falseV).set _t'9 (.Vptr b q))).set _p (.Vptr b q)
        have hloop := loop_empty m b q t3 (PTree.gss _ _ _) rs
        exact firstRun.trans (hr.trans ((advance_sound hnext).trans hloop))
      | cons c tail =>
        have hc : c = slash := remain_first hrest
        subst c
        change StepsA (loopAt t m) (ret (Shirudo.ArchivePath.relLoop (bytes tail)) m)
        rw [hrest] at rs
        have ld : Mem.load .Mint8unsigned m b (Ptrofs.unsigned q) = some (.Vint 47) := by
          simpa only [hloadTy, List.headD_cons, char_slash] using load_head rs
        have hnext := ptr_next m b q t2 true hq2 ld
        let a' := ptrAdd q 1
        let t3 := (((t2.set _t'10 (.Vint 47)).set _t'9 (.Vptr b a'))).set _p (.Vptr b a')
        have hs' : CString m b a' tail := cstring_drop rs 1 (by simp)
        have hdec : tail.length < (x::xs).length := by
          have hh : (comp whole).length + (remain whole).length = whole.length := by
            simpa only [List.length_append] using congrArg List.length (split_comp whole)
          rw [hrest, List.length_cons] at hh
          change (comp whole).length + (tail.length + 1) = (x::xs).length at hh
          omega
        have tailRun := loop_refines contracts m literals b a' tail hs' t3 (PTree.gss _ _ _)
        exact firstRun.trans (hr.trans ((advance_sound hnext).trans tailRun))
termination_by xs.length

theorem rel_path_refines (contracts : StringContracts) (m : Mem) (literals : Literals m)
    (b : Block) (a : Ptrofs) (xs : List UInt8) (hs : CString m b a xs) :
    StepsA (.Callstate (.Internal rel) [.Vptr b a] .Kstop m) (ret (Shirudo.ArchivePath.relOk (bytes xs)) m) := by
  cases xs with
  | nil => exact rel_empty m b a hs
  | cons x xs =>
    by_cases he : x = slash
    · subst x
      exact rel_slash m b a xs hs
    · have hr := rel_enter_loop m b a x xs hs he
      have hx : x.toNat ≠ Shirudo.ArchivePath.slash := by
        intro h
        apply he
        exact UInt8.toNat_inj.mp h
      simp only [bytes, List.map_cons, Shirudo.ArchivePath.relOk, hx, ite_false]
      exact hr.trans (loop_refines contracts m literals b a (x :: xs) hs _
        (by simp (disch := decide) only [initTemps, PTree.gso, PTree.gss]))

#print axioms rel_path_refines

end ArchiveRefinement
