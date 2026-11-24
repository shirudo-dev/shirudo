-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import ArchiveSupport

open CC Archive_paths ShirudoClight
open CC.Integers (Ptrofs)
namespace ArchiveRefinement

set_option maxRecDepth 8192
set_option maxHeartbeats 3000000
set_option linter.unusedSimpArgs false

abbrev falseV : Val := .Vint 0
abbrev trueV : Val := .Vint 1
abbrev ret (flag : Bool) (m : Mem) := State.Returnstate (Val.ofBool flag) .Kstop m

theorem rel_null (m : Mem) :
    StepsA (.Callstate (.Internal rel) [nullPtr] .Kstop m) (ret false m) :=
  advance_sound (n := 15) rfl

abbrev initial (v : Val) := (createUndefTemps rel.fn_temps).set _name v
abbrev atStart (t : TempEnv) (m : Mem) := atRel (first relInit) (.Kseq (rest relInit) .Kstop) t m

theorem start_rel (m : Mem) (v : Val) :
    StepsA (.Callstate (.Internal rel) [v] .Kstop m) (atStart ((initial v).set _p v) m) := by
  exact advance_sound (n := 5) rfl

theorem bool_char (m : Mem) (x : Integers.Int) :
    Cop.boolVal (.Vint x) tuchar m = some (x != 0#32) := rfl

theorem bool_int (m : Mem) (x : Integers.Int) :
    Cop.boolVal (.Vint x) tint m = some (x != 0#32) := rfl

theorem not_ptr (m : Mem) (b : Block) (a : Ptrofs)
    (h : Cop.boolVal (.Vptr b a) (tptr tuchar) m = some true) :
    Cop.semUnaryOperation .Onotbool (.Vptr b a) (tptr tuchar) m = some falseV := by
  change (Cop.boolVal (.Vptr b a) (tptr tuchar) m).map (Val.ofBool ∘ Bool.not) = _
  rw [h]; rfl

theorem char_zero : char 0 = 0 := by decide
theorem char_slash : char slash = 47 := by decide

theorem char_deref (m : Mem) (b : Block) (a : Ptrofs) :
    doDerefLoc tuchar m b a .Full = Mem.load .Mint8unsigned m b (Ptrofs.unsigned a) := rfl

theorem ofBoolTrue : Val.ofBool true = trueV := rfl
theorem ofBoolFalse : Val.ofBool false = falseV := rfl

theorem bool_false (m : Mem) : Cop.boolVal falseV tint m = some false := rfl
theorem bool_true (m : Mem) : Cop.boolVal trueV tint m = some true := rfl
theorem bool_false_char (m : Mem) : Cop.boolVal falseV tuchar m = some false := rfl
theorem not_char_false (m : Mem) : Cop.semUnaryOperation .Onotbool falseV tuchar m = some trueV := rfl
theorem notChar (m : Mem) (x : Integers.Int) (h : x ≠ 0) :
    Cop.semUnaryOperation .Onotbool (.Vint x) tuchar m = some falseV := by
  change (Cop.boolVal (.Vint x) tuchar m).map (Val.ofBool ∘ Bool.not) = _
  rw [byte_bool m x h]; rfl

theorem bool_cast (m : Mem) (flag : Bool) :
    Cop.semCast (Val.ofBool flag) tint tbool m = some (Val.ofBool flag) := by cases flag <;> rfl

theorem cast_true (m : Mem) : Cop.semCast trueV tint tbool m = some trueV := rfl
theorem cast_false (m : Mem) : Cop.semCast falseV tint tbool m = some falseV := rfl
theorem cast_ptr (m : Mem) (b : Block) (a : Ptrofs) :
    Cop.semCast (.Vptr b a) (tptr tuchar) (tptr tuchar) m = some (.Vptr b a) := rfl
theorem cast_int (m : Mem) (x : Integers.Int) :
    Cop.semCast (.Vint x) tint tint m = some (.Vint x) := rfl

theorem bool_repr_zero (m : Mem) :
    Cop.boolVal (.Vint (Integers.Int.repr 0)) tint m = some false := rfl
theorem bool_repr_one (m : Mem) :
    Cop.boolVal (.Vint (Integers.Int.repr 1)) tint m = some true := rfl
theorem cast_repr_zero (m : Mem) :
    Cop.semCast (.Vint (Integers.Int.repr 0)) tint tbool m = some falseV := rfl
theorem cast_repr_one (m : Mem) :
    Cop.semCast (.Vint (Integers.Int.repr 1)) tint tbool m = some trueV := rfl

theorem cmp_char (m : Mem) (x : Integers.Int) :
    Cop.semBinaryOperation ge.genv_cenv .Oeq (.Vint x) tuchar (.Vint (Integers.Int.repr 47)) tint m =
      some (Val.ofBool (x == 47#32)) := rfl

macro "archive_ticks" "[" hs:Lean.Parser.Tactic.simpLemma,* "]" : tactic => `(tactic|
  repeat
      (rw [advance, doStep] <;>
        try simp (disch := decide) only [E0, doEvalExpr, typeof, char_deref, PTree.gss,
          PTree.gso, bool_false, bool_true, bool_false_char, not_char_false, bool_cast, cast_true, cast_false, cast_ptr, cast_int, Cop.classifyFun,
          Bool.false_eq_true, Bool.true_eq, ite_false, ite_true, beq_self_eq_true,
          setOpttemp, bool_repr_zero, bool_repr_one, cast_repr_zero, cast_repr_one, ofBoolTrue, ofBoolFalse, $hs,*]))

abbrev initTemps (v : Val) (x : Integers.Int) :=
  (((((initial v).set _p v).set _t'13 (.Vint x)).set _t'1 falseV).set _t'12 (.Vint x)).set _t'2 falseV

theorem rel_empty (m : Mem) (b : Block) (a : Ptrofs) (hs : CString m b a []) :
    StepsA (.Callstate (.Internal rel) [.Vptr b a] .Kstop m) (ret false m) := by
  apply (start_rel m (.Vptr b a)).trans
  apply advance_sound (n := 13)
  have hp := not_ptr m b a (ptr_bool m b a [] hs)
  have hm : Mem.load .Mint8unsigned m b (Ptrofs.unsigned a) = some falseV := by simpa only [hloadTy, List.headD_nil, char_zero] using load_head hs
  simp only [atStart, relInit, rel, f_bpm_archive_rel_ok, first, rest, atRel, initial]
  archive_ticks [hp, hm]
  all_goals rfl

theorem rel_slash (m : Mem) (b : Block) (a : Ptrofs) (xs : List UInt8)
    (hs : CString m b a (slash :: xs)) :
    StepsA (.Callstate (.Internal rel) [.Vptr b a] .Kstop m) (ret false m) := by
  apply (start_rel m (.Vptr b a)).trans
  apply advance_sound (n := 16)
  have hp := not_ptr m b a (ptr_bool m b a _ hs)
  have hm : Mem.load .Mint8unsigned m b (Ptrofs.unsigned a) = some (.Vint 47) := by
    simpa only [hloadTy, List.headD_cons, char_slash] using load_head hs
  have hnc : (47#32 : BitVec 32) ≠ 0 := by decide
  have hnot := notChar m 47 hnc
  simp only [atStart, relInit, rel, f_bpm_archive_rel_ok, first, rest, atRel, initial]
  archive_ticks [hp, hm, hnot, cmp_char]
  all_goals rfl

theorem rel_enter_loop (m : Mem) (b : Block) (a : Ptrofs) (x : UInt8)
    (xs : List UInt8) (hs : CString m b a (x::xs)) (hx : x ≠ slash) :
    StepsA (.Callstate (.Internal rel) [.Vptr b a] .Kstop m)
      (loopAt (initTemps (.Vptr b a) (char x)) m) := by
  apply (start_rel m (.Vptr b a)).trans
  apply advance_sound (n := 17)
  have hp := not_ptr m b a (ptr_bool m b a _ hs)
  have hm : Mem.load .Mint8unsigned m b (Ptrofs.unsigned a) = some (.Vint (char x)) := by
    simpa only [hloadTy, List.headD_cons] using load_head hs
  have hn := notChar m (char x) (head_nonzero hs)
  have hne : char x ≠ 47#32 := fun h => hx ((char_comp x).2.mp h)
  have hcBeq : (char x == 47#32) = false := beq_eq_false_iff_ne.mpr hne
  have hc : Cop.semBinaryOperation ge.genv_cenv .Oeq (.Vint (char x)) tuchar
        (.Vint (Integers.Int.repr 47)) tint m = some falseV := by
    rw [cmp_char, hcBeq]
    rfl
  let t := (initial (.Vptr b a)).set _p (.Vptr b a)
  have ht : t.get _name = some (.Vptr b a) := by
    simp (disch := decide) only [t, initial, PTree.gso, PTree.gss]
  change advance ge 17 (atStart t m) =
    some (loopAt ((((t.set _t'13 (.Vint (char x))).set _t'1 falseV).set _t'12 (.Vint (char x))).set _t'2 falseV) m)
  simp only [atStart, relInit, loopAt, loopKont, relLoopStmt, relEnd, rel, f_bpm_archive_rel_ok,
    first, rest, atRel]
  archive_ticks [hp, hm, hn, hc, ht]
  all_goals rfl

theorem loop_empty (m : Mem) (b : Block) (a : Ptrofs) (t : TempEnv)
    (ht : t.get _p = some (.Vptr b a)) (hs : CString m b a []) :
    StepsA (loopAt t m) (ret true m) := by
  apply advance_sound (n := 10)
  have hm : Mem.load .Mint8unsigned m b (Ptrofs.unsigned a) = some falseV := by simpa only [hloadTy, List.headD_nil, char_zero] using load_head hs
  simp (disch := decide) only [loopAt, relLoopStmt, relEnd, relInit, rel, f_bpm_archive_rel_ok, first, rest, atRel, advance, E0, doStep, doEvalExpr,
    PTree.gss, typeof, char_deref, ht, hm]
  all_goals rfl

theorem loop_to_search (m : Mem) (b : Block) (a : Ptrofs) (t : TempEnv) (x : UInt8)
    (ht : t.get _p = some (.Vptr b a)) (hl : hloadTy m b a x) (hz : char x ≠ 0) :
    advance ge 10 (loopAt t m) =
      some (.Callstate strchrDef [.Vptr b a, .Vint 47] (strchrK (t.set _t'11 (.Vint (char x)))) m) := by
  have hbool := byte_bool m (char x) hz
  unfold hloadTy at hl
  simp only [loopAt, loopKont, relLoopStmt, relEnd, relInit, rel, f_bpm_archive_rel_ok, first, rest, atRel]
  archive_ticks [ht, hl, hbool, doEvalExprlist]
  all_goals rfl

end ArchiveRefinement
