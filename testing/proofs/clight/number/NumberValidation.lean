-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import NumberOperations

open CC ShirudoClight Number

namespace NumberRefinement

set_option maxRecDepth 8192
set_option maxHeartbeats 2000000

theorem validateByte (b bin : Block) (m : Mem) (t : TempEnv) (a n base max i : Nat)
    (out : Val) (u : BitVec 8) (loc : Locals t (ptr bin a) out n base max i)
    (hload : Mem.loadv .Mint8unsigned m (ptr bin (a+i)) = some (charVal u))
    (hdigit : run (.Callstate (.Internal f_digit_value) [charVal u, v32 base] .Kstop m)
      (.Returnstate (digitRet (digitValue base u.toNat)) .Kstop m)) :
    let d := digitValue base u.toNat
    let t' := ((t.set _t'14 (charVal u)).set _t'1 (digitRet d)).set _d (digitRet d)
    run (S b valTail okK t m)
      (S b (if d.isNone then retInvalid else .Sskip) okK t' m) ∧
    Locals t' (ptr bin a) out n base max i := by
  let d := digitValue base u.toNat
  let t1 := t.set _t'14 (charVal u)
  let t2 := t1.set _t'1 (digitRet d)
  let t3 := t2.set _d (digitRet d)
  let afterSet := Stmt.Sset _d (.Etempvar _t'1 tint)
  let afterCall := Cont.Kseq afterSet (.Kseq testDigit okK)
  let afterRead := Cont.Kseq (callDigitStmt _t'14 _t'1) afterCall
  have h1 := keep loc _t'14 (charVal u) (by decide)
  have h2 := keep h1 _t'1 (digitRet d) (by decide)
  have h3 := keep h2 _d (digitRet d) (by decide)
  have prep : run (S b valTail okK t m) (S b (setByte _t'14) afterRead t m) :=
    advance_sound (n := 3) rfl
  have sread := doSet b m t afterRead _t'14 byteExpr (charVal u)
    (readByte loc.input loc.index hload)
  have next : run (S b .Sskip afterRead t1 m)
      (S b (callDigitStmt _t'14 _t'1) afterCall t1 m) := advance_sound (n := 1) rfl
  have dcall := callDigit b m t1 afterCall _t'14 _t'1 u base (PTree.gss _ _ _) h1.base hdigit
  have dstart : run (S b .Sskip afterCall t2 m)
      (S b afterSet (.Kseq testDigit okK) t2 m) := advance_sound (n := 1) rfl
  have dset := doSet b m t2 (.Kseq testDigit okK) _d (.Etempvar _t'1 tint)
    (digitRet d) (PTree.gss _ _ _)
  have testStart : run (S b .Sskip (.Kseq testDigit okK) t3 m)
      (S b testDigit okK t3 m) := advance_sound (n := 1) rfl
  have testEval : doEvalExpr ge (env b) t3 m digitBad = some (Val.ofBool d.isNone) := by
    have tget : t3.get _d = some (digitRet d) := PTree.gss _ _ _
    simp only [doEvalExpr, tget, typeof]
    cases hd : d with
    | none => rfl
    | some v =>
      change some (Val.ofBool ((BitVec.ofNat 32 v).slt (0 : BitVec 32))) = some (Val.ofBool false)
      have hs : (BitVec.ofNat 32 v).toInt = (v : Int) := digitSigned v (resultBound hd)
      have hnon : ¬ (v : Int) < 0 := by omega
      simp [BitVec.slt, hs, hnon]
  let choose := doChoose b m t3 okK digitBad retInvalid .Sskip d.isNone testEval (.inl rfl)
  exact ⟨prep.trans (sread.trans (next.trans (dcall.trans (dstart.trans
    (dset.trans (testStart.trans choose)))))), h3⟩

def digits (base : Nat) : List (BitVec 8) → Option (List Nat)
  | [] => some []
  | u :: us => do
    let d ← digitValue base u.toNat
    let ds ← digits base us
    return d :: ds

def inputFrom (m : Mem) (bin : Block) (a i : Nat) (us : List (BitVec 8)) : Prop :=
  ∀ j u, us[j]? = some u →
    Mem.loadv .Mint8unsigned m (ptr bin (a+(i+j))) = some (charVal u)

theorem inputHead {m : Mem} {bin : Block} {a i : Nat} {u : BitVec 8} {us : List (BitVec 8)}
    (h : inputFrom m bin a i (u :: us)) :
    Mem.loadv .Mint8unsigned m (ptr bin (a+i)) = some (charVal u) := by
  simpa only [Nat.add_zero] using h 0 u rfl

theorem inputTail {m : Mem} {bin : Block} {a i : Nat} {u : BitVec 8} {us : List (BitVec 8)}
    (h : inputFrom m bin a i (u :: us)) : inputFrom m bin a (i+1) us := by
  intro j x hx
  have hofs : i + 1 + j = i + (j+1) := by omega
  rw [hofs]
  exact h (j+1) x hx

theorem validateLoop (b bin : Block) (m : Mem) (a n base max : Nat) (out : Val)
    (hm : localAccess m b) (hn : n < 2^64)
    (hdigit : ∀ u : BitVec 8,
       run (.Callstate (.Internal f_digit_value) [charVal u, v32 base] .Kstop m)
         (.Returnstate (digitRet (digitValue base u.toNat)) .Kstop m)) :
    ∀ (us : List (BitVec 8)) (i : Nat) (t : TempEnv),
      i + us.length = n → inputFrom m bin a i us →
      Locals t (ptr bin a) out n base max i →
      match digits base us with
      | none => run (head1 b t m) (.Returnstate invalid .Kstop (Mem.uncheckedFree m b 0 8))
      | some _ => ∃ t', run (head1 b t m) (head2 b t' m) ∧ Locals t' (ptr bin a) out n base max 0 := by
  intro us
  induction us with
  | nil =>
    intro i t hi _ loc
    have hie : i = n := by simpa using hi
    subst i
    have guard := continueGuard valTail incrementStmt valK b t m n n hn hn loc.index loc.count
    rw [ite_eq_right (Nat.lt_irrefl _)] at guard
    refine ⟨t.set _i (v64 0), guard.trans ?_, setIndex loc⟩
    exact advance_sound (n := 7) rfl
  | cons u us ih =>
    intro i t hi hinput loc
    have hii : i < n := by simp only [List.length_cons] at hi; omega
    have guard := continueGuard valTail incrementStmt valK b t m i n
      (Nat.lt_trans hii hn) hn loc.index loc.count
    rw [ite_eq_left hii] at guard
    have start : run (S b .Sskip (kGuard loop1 valK) t m) (S b valTail okK t m) :=
      advance_sound (n := 1) rfl
    obtain ⟨bite, locals⟩ := validateByte b bin m t a n base max i out u loc (inputHead hinput) (hdigit u)
    let t' := ((t.set _t'14 (charVal u)).set _t'1 (digitRet (digitValue base u.toNat))).set
      _d (digitRet (digitValue base u.toNat))
    have prefixRun := guard.trans (start.trans bite)
    change run (head1 b t m) (S b (if (digitValue base u.toNat).isNone then retInvalid else .Sskip)
      okK t' m) at prefixRun
    cases hd : digitValue base u.toNat with
    | none =>
      have bad : run (head1 b t m) (S b retInvalid okK t' m) := by
        simpa only [hd, Option.isNone_none, Bool.true_eq, ite_true] using prefixRun
      have hnone : digits base (u :: us) = none := by
        simp only [digits, hd]
        rfl
      rw [hnone]
      exact bad.trans (returnCode b t' m okK rfl hm 22)
    | some d =>
      have ok : run (head1 b t m) (S b .Sskip okK t' m) := by
        simpa only [hd, Option.isNone_some, Bool.false_eq_true, ite_false] using prefixRun
      have incr := increment (loopL loop1) valK b t' m i locals.index
      have recur := ih (i+1) (t'.set _i (v64 (i+1))) (by simp only [List.length_cons] at hi; omega)
        (inputTail hinput) (setIndex locals)
      have joined := ok.trans incr
      cases hd2 : digits base us with
      | none =>
        rw [hd2] at recur
        simp only [digits, hd, hd2]
        exact joined.trans recur
      | some ds =>
        rw [hd2] at recur
        obtain ⟨t'', hr, hloc⟩ := recur
        simp only [digits, hd, hd2]
        exact ⟨t'', joined.trans hr, hloc⟩

end NumberRefinement
