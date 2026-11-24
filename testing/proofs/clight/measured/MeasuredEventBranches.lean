-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import MeasuredEventScan
import MeasuredLayout

open CC Measured ShirudoClight
open CC.Integers (Ptrofs)
namespace MeasuredRefinement

abbrev enInit := first (rest event.fn_body)
abbrev enUnload := first enAfter
abbrev enUnloadBody := ifYes enUnload
abbrev enLoad := rest enAfter
abbrev enAdd := first enLoad
abbrev enCopy := rest enLoad
abbrev enLoadK := Cont.Kseq enLoad .Kstop
abbrev enAddK := Cont.Kseq enCopy .Kstop
abbrev enRemove := ifYes (rest (first enUnloadBody))
abbrev enRemoveK := Cont.Kseq (rest enUnloadBody) enLoadK
abbrev enAddMatch := rest enAdd
abbrev enAddBody := ifYes enAddMatch

set_option pp.deepTerms false
set_option pp.maxSteps 125
set_option linter.unusedSimpArgs false
set_option maxRecDepth 10000
set_option maxHeartbeats 4000000

theorem countLvalue {m : Mem} {s : Address} {le : TempEnv} (hs : le.get _s = some s.val) :
    doEvalLvalue ge emptyEnv le m countField = some (s.block, cexpr s.ofs, .Full) := by
  simp only [countField, doEvalLvalue, doEvalExpr, hs]
  rfl

theorem countStoreEval {m m' : Mem} {s : Address} {n : Nat} (hs : StoreCount m m' s n) :
    doAssignLoc ge.genv_cenv tulong m s.block (cexpr s.ofs) .Full (N n) = some m' := hs

/-- The real init branch writes the 64-bit count and returns success.
The two C string arguments are unused. -/
theorem init_run (m m' : Mem) (s : Address) (n p : Val) (hs : StoreCount m m' s 0) :
    Run (.Callstate (.Internal event) [.Vint 0, n, p, s.val] .Kstop m)
      (.Returnstate (.Vint 0) .Kstop m') := by
  let le := (((((createUndefTemps event.fn_temps).set _event (.Vint 0)).set _name n
    ).set _payload_hex p).set _ctx s.val).set _s s.val
  have setup : advance ge 7 (.Callstate (.Internal event) [.Vint 0, n, p, s.val] .Kstop m) =
      some (estate (first (ifYes enInit)) (.Kseq (rest (ifYes enInit)) (.Kseq enTail .Kstop)) le m) := rfl
  have hget : le.get _s = some s.val := rfl
  have hv := countLvalue (m := m) hget
  simp only [countField] at hv
  have ha := countStoreEval hs
  have finish : advance ge 3
      (estate (first (ifYes enInit)) (.Kseq (rest (ifYes enInit)) (.Kseq enTail .Kstop)) le m) =
      some (.Returnstate (.Vint 0) .Kstop m') := by
    have cast : Cop.semCast (.Vint (Integers.Int.repr 0)) tint tulong m = some (N 0) := rfl
    simp only [estate, enInit, first, rest, ifYes, f_measured_event, advance, doStep, E0,
      hv, typeof, doEvalExpr, cast, ha]
    rfl
  exact (advance_sound setup).trans (advance_sound finish)

private theorem branchKind (m : Mem) (le : TempEnv) (ev : BitVec 32)
    (he : le.get _event = some (.Vint ev)) :
    advance ge 2 (estate enAfter .Kstop le m) =
      some (estate (if ev = 2#32 then enUnloadBody else .Sskip) enLoadK le m) := by
  have hc : Cop.semBinaryOperation ge.genv_cenv .Oeq (.Vint ev) tint
      (.Vint (Integers.Int.repr 2)) tint m = some (Val.ofBool (decide (ev = 2#32))) := by
    change some (Val.ofBool (ev == 2#32)) = _
    by_cases h : ev = 2#32
    · rw [h]; rfl
    · rw [beq_eq_false_iff_ne.mpr h, decide_eq_false h]
  simp only [estate, enAfter, enTail, enUnload, enUnloadBody, enLoadK, enLoad,
    first, rest, ifYes, f_measured_event, advance, doStep, E0, doEvalExpr, he,
    typeof, hc, valueBool, decide_eq_true_eq]

theorem select_unload {m : Mem} {le : TempEnv} (he : le.get _event = some (.Vint 2)) :
    Run (estate enAfter .Kstop le m) (estate enUnloadBody enLoadK le m) := by
  have h := branchKind m le 2#32 he
  exact advance_sound h

theorem select_load {m : Mem} {le : TempEnv} (he : le.get _event = some (.Vint 1)) :
    Run (estate enAfter .Kstop le m) (estate enLoad .Kstop le m) := by
  have h := branchKind m le 1#32 he
  exact (advance_sound h).trans (advance_sound (show
    advance ge 1 (estate .Sskip enLoadK le m) = some (estate enLoad .Kstop le m) from rfl))

theorem unload_guard {m : Mem} {s a : Address} {es : List Entry} {i : Nat} {le : TempEnv}
    (hr : Reading m s a es) (hs : le.get _s = some s.val) (hi : le.get _i = some (N i))
    (hlim : i ≤ es.length) :
    advance ge 5 (estate enUnloadBody enLoadK le m) =
      some (estate (if i < es.length then enRemove else .Sskip) enRemoveK
        (le.set _t'11 (N es.length)) m) := by
  have hn : es.length < 2^64 := by have := hr.bounded; unfold capacity Shirudo.Measured.measuredMax at *; omega
  have hi' : i < 2^64 := by omega
  have hcount := countEval hr hs
  simp only [countField] at hcount
  have hix : (le.set _t'11 (N es.length)).get _i = some (N i) :=
    (temp_get_set _ _ _ _ (by decide)).trans hi
  have hc : doEvalExpr ge emptyEnv (le.set _t'11 (N es.length)) m
      (.Ebinop .Olt (.Etempvar _i tulong) (.Etempvar _t'11 tulong) tint) =
        some (Val.ofBool (decide (i < es.length))) := by
    simp only [doEvalExpr, hix, PTree.gss, typeof, idx_lt i es.length hi' hn m]
  simp only [estate, enUnloadBody, enUnload, enRemoveK, enRemove, enLoadK, enAfter, enTail, enLoad,
    first, rest, ifYes, f_measured_event, advance, doStep, E0, hcount, hc,
    typeof, valueBool, decide_eq_true_eq]

theorem unload_miss (m : Mem) (le : TempEnv) :
    Run (estate .Sskip enRemoveK le m) (.Returnstate (.Vint 0) .Kstop m) :=
  advance_sound (n := 2) rfl

private theorem idx_eq (i n : Nat) (hi : i < 2^64) (hn : n < 2^64) (m : Mem) :
    Cop.semBinaryOperation ge.genv_cenv .Oeq (N i) tulong (N n) tulong m =
      some (Val.ofBool (decide (i = n))) := by
  change some (Val.ofBool (w i == w n)) = _
  have equiv : w i = w n ↔ i = n := by
    constructor
    · intro hh
      have hv := congrArg BitVec.toNat hh
      simp only [w, BitVec.toNat_ofNat, Nat.mod_eq_of_lt hi, Nat.mod_eq_of_lt hn] at hv
      exact hv
    · intro hh; rw [hh]
  by_cases hh : i = n
  · rw [beq_iff_eq.mpr (equiv.mpr hh), decide_eq_true hh]
  · rw [beq_eq_false_iff_ne.mpr (fun he => hh (equiv.mp he)), decide_eq_false hh]

theorem load_guard {m : Mem} {s a : Address} {es : List Entry} {i : Nat} {le : TempEnv}
    (hr : Reading m s a es) (hs : le.get _s = some s.val) (hi : le.get _i = some (N i))
    (hlim : i ≤ es.length) :
    advance ge 5 (estate enLoad .Kstop le m) =
      some (estate (if i = es.length then enAddBody else .Sskip) enAddK
        (le.set _t'8 (N es.length)) m) := by
  have hn : es.length < 2^64 := by have := hr.bounded; unfold capacity Shirudo.Measured.measuredMax at *; omega
  have hi' : i < 2^64 := by omega
  have hcount := countEval hr hs
  simp only [countField] at hcount
  have hix : (le.set _t'8 (N es.length)).get _i = some (N i) :=
    (temp_get_set _ _ _ _ (by decide)).trans hi
  have hc : doEvalExpr ge emptyEnv (le.set _t'8 (N es.length)) m
      (.Ebinop .Oeq (.Etempvar _i tulong) (.Etempvar _t'8 tulong) tint) =
        some (Val.ofBool (decide (i = es.length))) := by
    simp only [doEvalExpr, hix, PTree.gss, typeof, idx_eq i es.length hi' hn m]
  simp only [estate, enAddBody, enAddMatch, enAddK, enAdd, enCopy, enLoad, enAfter, enTail,
    first, rest, ifYes, f_measured_event, advance, doStep, E0, hcount, hc,
    typeof, valueBool, decide_eq_true_eq]

abbrev enAppend := rest enAddBody
abbrev enAppendTest := rest (first enAddBody)

theorem append_guard {m : Mem} {s a : Address} {es : List Entry} {le : TempEnv}
    (hr : Reading m s a es) (hs : le.get _s = some s.val) :
    advance ge 5 (estate enAddBody enAddK le m) =
      some (estate (if es.length = capacity then ifYes enAppendTest else .Sskip)
        (.Kseq enAppend enAddK) (le.set _t'10 (N es.length)) m) := by
  have hn : es.length < 2^64 := by have := hr.bounded; unfold capacity Shirudo.Measured.measuredMax at *; omega
  have hcount := countEval hr hs
  simp only [countField] at hcount
  have hc : doEvalExpr ge emptyEnv (le.set _t'10 (N es.length)) m
      (.Ebinop .Oeq (.Etempvar _t'10 tulong) (.Econst_int (Integers.Int.repr 4096) tint) tint) =
        some (Val.ofBool (decide (es.length = capacity))) := by
    simp only [doEvalExpr, PTree.gss, typeof]
    change Cop.semBinaryOperation ge.genv_cenv .Oeq (N es.length) tulong (N capacity) tulong m = _
    exact idx_eq es.length capacity hn (by decide) m
  simp only [estate, enAddBody, enAddMatch, enAddK, enAdd, enCopy, enLoad, enAfter, enTail,
    enAppendTest, enAppend, first, rest, ifYes, f_measured_event, advance, doStep, E0, hcount, hc,
    typeof, valueBool, decide_eq_true_eq]

theorem append_full (m : Mem) (le : TempEnv) :
    Run (estate (ifYes enAppendTest) (.Kseq enAppend enAddK) le m)
      (.Returnstate (.Vint (-28)) .Kstop m) :=
  advance_sound (n := 1) rfl

theorem append_count {m m' : Mem} {s a : Address} {es : List Entry} {le : TempEnv}
    (hr : Reading m s a es) (hs : le.get _s = some s.val) (hw : StoreCount m m' s (es.length + 1)) :
    advance ge 6 (estate .Sskip (.Kseq enAppend enAddK) le m) =
      some (estate enCopy .Kstop (le.set _t'9 (N es.length)) m') := by
  have hcount := countEval hr hs
  simp only [countField] at hcount
  have hs' : (le.set _t'9 (N es.length)).get _s = some s.val :=
    (temp_get_set _ _ _ _ (by decide)).trans hs
  have hv := countLvalue (m := m) hs'
  simp only [countField] at hv
  have hidx : doEvalExpr ge emptyEnv (le.set _t'9 (N es.length)) m
      (.Ebinop .Oadd (.Etempvar _t'9 tulong) (.Econst_int (Integers.Int.repr 1) tint) tulong) =
      some (N (es.length + 1)) := by simp only [doEvalExpr, PTree.gss, typeof, idx_add]
  have ha := countStoreEval hw
  have hc : Cop.semCast (N (es.length + 1)) tulong tulong m = some (N (es.length + 1)) := rfl
  simp only [estate, enAddBody, enAddMatch, enAddK, enAdd, enCopy, enLoad, enAfter, enTail,
    enAppendTest, enAppend, first, rest, ifYes, f_measured_event, advance, doStep, E0,
    hcount, hv, hidx, hc, ha, typeof]
  try rfl

end MeasuredRefinement
