-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import MeasuredLookup

open CC Measured ShirudoClight
open CC.Integers (Ptrofs)
namespace MeasuredRefinement

abbrev enTail := rest (rest event.fn_body)
abbrev enLoop := rest (first enTail)
abbrev enBody := loopBody enLoop
abbrev enNext := loopNext enLoop
abbrev enAfter := rest enTail
abbrev enK := Cont.Kseq enAfter .Kstop
abbrev enLoopK := Cont.Kloop1 enBody enNext enK
abbrev enWork := rest enBody
abbrev enCompare := rest enWork

def estate (s : Stmt) (k : Cont) (le : TempEnv) (m : Mem) : State :=
  .State event s k emptyEnv le m

def compareTemps (le : TempEnv) (n : Nat) (a : Address) : TempEnv :=
  (le.set _t'16 (N n)).set _t'15 a.val

def compareCont (le : TempEnv) (n : Nat) (a : Address) : Cont :=
  .Kcall (some _t'1) event emptyEnv (compareTemps le n a) (.Kseq enCompare enLoopK)

def scanTemps (ev : BitVec 32) (s n : Address) (p : Val) : TempEnv :=
  ((((((createUndefTemps event.fn_temps).set _event (.Vint ev)).set _name n.val
    ).set _payload_hex p).set _ctx s.val).set _s s.val).set _i (N 0)

structure ScanTemps (le : TempEnv) (ev : BitVec 32) (s n : Address) (p : Val)
    (i : Nat) : Prop where
  set : le.get _s = some s.val
  name : le.get _name = some n.val
  payload : le.get _payload_hex = some p
  index : le.get _i = some (N i)
  kind : le.get _event = some (.Vint ev)

theorem scan_update {le : TempEnv} {ev : BitVec 32} {s n : Address} {p : Val} {i : Nat}
    (h : ScanTemps le ev s n p i) (x : Ident) (v : Val)
    (hs : x ≠ _s) (hn : x ≠ _name) (hp : x ≠ _payload_hex) (hi : x ≠ _i)
    (he : x ≠ _event) : ScanTemps (le.set x v) ev s n p i := by
  exact ⟨(temp_get_set _ _ _ _ hs).trans h.set, (temp_get_set _ _ _ _ hn).trans h.name,
    (temp_get_set _ _ _ _ hp).trans h.payload, (temp_get_set _ _ _ _ hi).trans h.index,
    (temp_get_set _ _ _ _ he).trans h.kind⟩

private theorem scan_index {le : TempEnv} {ev : BitVec 32} {s n : Address} {p : Val} {i j : Nat}
    (h : ScanTemps le ev s n p i) : ScanTemps (le.set _i (N j)) ev s n p j := by
  exact ⟨(temp_get_set _ _ _ _ (by decide)).trans h.set,
    (temp_get_set _ _ _ _ (by decide)).trans h.name,
    (temp_get_set _ _ _ _ (by decide)).trans h.payload, PTree.gss _ _ _,
    (temp_get_set _ _ _ _ (by decide)).trans h.kind⟩

set_option pp.deepTerms false
set_option pp.maxSteps 150
set_option linter.unusedSimpArgs false
set_option maxRecDepth 10000
set_option maxHeartbeats 4000000

theorem valid_enter (m : Mem) (ev : BitVec 32) (s n : Address) (p : Val) (hne : ev ≠ 0#32) :
    advance ge 11 (.Callstate (.Internal event) [.Vint ev, n.val, p, s.val] .Kstop m) =
      some (estate enLoop enK (scanTemps ev s n p) m) := by
  let le := (((((createUndefTemps event.fn_temps).set _event (.Vint ev)).set _name n.val
    ).set _payload_hex p).set _ctx s.val).set _s s.val
  have pre : advance ge 5 (.Callstate (.Internal event) [.Vint ev, n.val, p, s.val] .Kstop m) =
      some (estate (first (rest event.fn_body)) (.Kseq enTail .Kstop) le m) := rfl
  rw [advance_add ge 5 6 _ _ pre]
  have cond : Cop.semBinaryOperation ge.genv_cenv .Oeq (.Vint ev) tint
      (.Vint (Integers.Int.repr 0)) tint m = some (Val.ofBool false) := by
    change some (Val.ofBool (ev == 0#32)) = _
    rw [beq_eq_false_iff_ne.mpr hne]
  have hget : le.get _event = some (.Vint ev) := rfl
  have one : doStep ge (estate (first (rest event.fn_body)) (.Kseq enTail .Kstop) le m) =
      some (E0, estate .Sskip (.Kseq enTail .Kstop) le m) := by
    simp only [estate, first, rest, f_measured_event, doStep, doEvalExpr, hget, typeof,
      cond, valueBool, Bool.false_eq_true, ite_false]
  rw [advance, one]
  rfl

theorem valid_scan_temps (ev : BitVec 32) (s n : Address) (p : Val) :
    ScanTemps (scanTemps ev s n p) ev s n p 0 := by constructor <;> rfl

private theorem scanGuard {m : Mem} {s n a : Address} {p : Val} {ev : BitVec 32}
    {es : List Entry} {le : TempEnv} {i : Nat} (hr : Reading m s a es)
    (ht : ScanTemps le ev s n p i) (hi : i ≤ es.length) :
    advance ge 6 (estate enLoop enK le m) =
      some (estate (if i < es.length then .Sskip else .Sbreak)
        (.Kseq enWork enLoopK) (le.set _t'16 (N es.length)) m) := by
  have hi' : i < 2^64 := by have := hr.bounded; unfold Shirudo.Measured.measuredMax at this; omega
  have hn : es.length < 2^64 := by have := hr.bounded; unfold Shirudo.Measured.measuredMax at this; omega
  have hc : doEvalExpr ge emptyEnv (le.set _t'16 (N es.length)) m
      (.Ebinop .Olt (.Etempvar _i tulong) (.Etempvar _t'16 tulong) tint) =
        some (Val.ofBool (decide (i < es.length))) := by
    have hix : (le.set _t'16 (N es.length)).get _i = some (N i) :=
      (temp_get_set _ _ _ _ (by decide)).trans ht.index
    simp only [doEvalExpr, hix, PTree.gss, typeof, idx_lt i es.length hi' hn m]
  have hcount := countEval hr ht.set
  simp only [countField] at hcount
  simp only [estate, enLoop, enK, enBody, enNext, enWork, enTail, f_measured_event, first, rest,
    loopBody, loopNext, advance, doStep, E0, hcount, hc, typeof, valueBool, decide_eq_true_eq]
  by_cases h : i < es.length <;> simp only [h, ite_true, ite_false] <;> rfl

private theorem to_compare {m : Mem} {s n a : Address} {p : Val} {ev : BitVec 32}
    {es : List Entry} {le : TempEnv} {i : Nat} (hr : Reading m s a es)
    (ht : ScanTemps le ev s n p i) :
    advance ge 6 (estate .Sskip (.Kseq enWork enLoopK) (le.set _t'16 (N es.length)) m) =
      some (.Callstate strcmpDef [(a.name i).val, n.val] (compareCont le es.length a) m) := by
  let t := le.set _t'16 (N es.length)
  have ht₁ : ScanTemps t ev s n p i :=
    scan_update ht _ _ (by decide) (by decide) (by decide) (by decide) (by decide)
  have ht₂ : ScanTemps (compareTemps le es.length a) ev s n p i :=
    scan_update ht₁ _ _ (by decide) (by decide) (by decide) (by decide) (by decide)
  have hp₁ : (compareTemps le es.length a).get _t'15 = some a.val := PTree.gss _ _ _
  have ha := nameArg (m := m) hp₁ ht₂.index
  have he := entriesEval hr ht₁.set
  change doEvalExpr ge emptyEnv (le.set _t'16 (N es.length)) m entryField = some a.val at he
  simp only [entryField] at he
  have hn : doEvalExpr ge emptyEnv (compareTemps le es.length a) m (.Etempvar _name (tptr tuchar)) =
      some n.val := ht₂.name
  simp only [compareTemps] at ha hn
  have hcast : Cop.semCast (a.name i).val (tarray tuchar 257) (tptr tuchar) m = some (a.name i).val := rfl
  simp only [estate, enWork, enLoopK, enBody, enNext, enK, enAfter, enLoop, enTail,
    f_measured_event, first, rest, loopBody, loopNext, advance, doStep, E0, he, Cop.classifyFun,
    doEvalExprlist, hn, ha, typeof, hcast]
  rfl

private theorem scan_past_end (le : TempEnv) (m : Mem) :
    advance ge 3 (estate .Sbreak (.Kseq enWork enLoopK) le m) =
      some (estate enAfter .Kstop le m) := rfl

private theorem scan_found (le : TempEnv) (m : Mem) (n : Nat) (a : Address) :
    advance ge 5 (.Returnstate (.Vint 0) (compareCont le n a) m) =
      some (estate enAfter .Kstop ((compareTemps le n a).set _t'1 (.Vint 0)) m) := by
  simp only [estate, compareCont, enCompare, enWork, enLoopK, enBody, enNext, enK, enAfter,
    enLoop, enTail, f_measured_event, first, rest, loopBody, loopNext, advance, doStep, E0,
    setOpttemp, doEvalExpr, PTree.gss, typeof, compareBool, valueBool, decide_eq_true (rfl : (0 : BitVec 32) = 0),
    ite_true]
  rfl

private theorem scan_next (le : TempEnv) (m : Mem) (n i : Nat) (a : Address) (r : BitVec 32)
    (hr : r ≠ 0#32)
    (hi : ((compareTemps le n a).set _t'1 (.Vint r)).get _i = some (N i)) :
    advance ge 6 (.Returnstate (.Vint r) (compareCont le n a) m) =
      some (estate enLoop enK (((compareTemps le n a).set _t'1 (.Vint r)).set _i (N (i + 1))) m) := by
  have hq : decide (r = 0) = false := decide_eq_false hr
  have hc : Cop.semUnaryOperation .Onotbool (.Vint r) tint m = some (Val.ofBool false) := by
    simpa only [hq] using compareBool r m
  simp only [estate, compareCont, enCompare, enWork, enLoopK, enBody, enNext, enK, enAfter,
    enLoop, enTail, f_measured_event, first, rest, loopBody, loopNext, advance, doStep, E0,
    setOpttemp, doEvalExpr, PTree.gss, typeof, hc, valueBool,
    Bool.false_eq_true, ite_false, hi, idx_add]
  try rfl

private theorem scanSuffix (strcmp : StrcmpContract) {m : Mem} {s a n : Address}
    {p : Val} {ev : BitVec 32} {es : List Entry} {ns : List UInt8}
    (hr : Reading m s a es) (hn : n.string m ns) (i : Nat) (hi : i ≤ es.length)
    (le : TempEnv) (ht : ScanTemps le ev s n p i) :
    ∃ le', ScanTemps le' ev s n p (i + (es.drop i).findIdx (fun e => e.name == ns)) ∧
      Run (estate enLoop enK le m) (estate enAfter .Kstop le' m) := by
  have guard := scanGuard hr ht hi
  by_cases hlt : i < es.length
  · rw [ite_eq_left hlt] at guard
    have stepCompare := (advance_sound guard).trans (advance_sound (to_compare hr ht))
    obtain ⟨r, hEq, call⟩ := strcmp_step strcmp m (a.name i) n es[i].name ns _ (hr.name i hlt) hn
    have htCompare : ScanTemps ((compareTemps le es.length a).set _t'1 (.Vint r)) ev s n p i :=
      scan_update (scan_update (scan_update ht _ _ (by decide) (by decide) (by decide) (by decide)
        (by decide)) _ _ (by decide) (by decide) (by decide) (by decide) (by decide))
        _ _ (by decide) (by decide) (by decide) (by decide) (by decide)
    rw [List.drop_eq_getElem_cons hlt]
    by_cases hName : r = 0#32
    · subst r
      simp only [List.findIdx_cons, hEq.mp rfl, beq_self_eq_true, ite_true, Nat.add_zero]
      exact ⟨_, htCompare, stepCompare.trans (call.trans (advance_sound (scan_found le m es.length a)))⟩
    · have hem : (es[i].name == ns) = false := beq_eq_false_iff_ne.mpr (fun h => hName (hEq.mpr h))
      have next := scan_next le m es.length i a r hName htCompare.index
      obtain ⟨le', htemps, run⟩ := scanSuffix strcmp hr hn (i + 1) (by omega) _ (scan_index htCompare)
      simp only [List.findIdx_cons, hem, Bool.false_eq_true, ite_false]
      exact ⟨le', by simpa only [Nat.add_assoc, Nat.add_comm 1] using htemps,
        stepCompare.trans (call.trans ((advance_sound next).trans run))⟩
  · rw [ite_eq_right hlt] at guard
    rw [List.drop_eq_nil_of_le (by omega : es.length ≤ i)]
    simp only [List.findIdx_nil, Nat.add_zero]
    exact ⟨_, scan_update ht _ _ (by decide) (by decide) (by decide) (by decide) (by decide),
      (advance_sound guard).trans (advance_sound (scan_past_end _ m))⟩
termination_by es.length - i
decreasing_by all_goals omega

/-- For every non-init event, the generated loop finds the first matching
name, or the count when the name is absent. This prefix preserves memory. -/
theorem measured_event_scan (strcmp : StrcmpContract) (m : Mem) (s a n : Address)
    (p : Val) (ev : BitVec 32) (es : List Entry) (ns : List UInt8) (hr : Reading m s a es)
    (hn : n.string m ns) (he : ev ≠ 0#32) :
    ∃ le, ScanTemps le ev s n p (Shirudo.Measured.find es ns) ∧
      Run (.Callstate (.Internal event) [.Vint ev, n.val, p, s.val] .Kstop m)
        (estate enAfter .Kstop le m) := by
  obtain ⟨le, ht, run⟩ := scanSuffix strcmp hr hn 0 (Nat.zero_le _) _ (valid_scan_temps ev s n p)
  rw [List.drop_zero, Nat.zero_add] at ht
  exact ⟨le, ht, (advance_sound (valid_enter m ev s n p he)).trans run⟩

#print axioms measured_event_scan

end MeasuredRefinement
