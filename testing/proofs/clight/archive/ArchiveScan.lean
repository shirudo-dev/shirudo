-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import ArchiveFlow
import ArchiveMath

open CC Archive_paths ShirudoClight
open CC.Integers (Ptrofs)
namespace ArchiveRefinement

set_option maxRecDepth 8192
set_option maxHeartbeats 3000000
set_option linter.unusedSimpArgs false

abbrev bindSearch (t : TempEnv) (q : Val) := (t.set _t'3 q).set _q q

theorem search_found (m : Mem) (b : Block) (q : Ptrofs) (t : TempEnv)
    (hq : Cop.boolVal (.Vptr b q) (tptr tuchar) m = some true) :
    advance ge 7 (.Returnstate (.Vptr b q) (strchrK t) m) =
      some (atRel scanLen loopHead (bindSearch t (.Vptr b q)) m) := by
  have hn := not_ptr m b q hq
  simp only [strchrK, scanTail, scanStart, relLoopStmt, relInit, loopBody, rel,
    f_bpm_archive_rel_ok, first, rest, atRel, loopHead]
  archive_ticks [hn]
  all_goals rfl

theorem search_missing (m : Mem) (b : Block) (a : Ptrofs) (t : TempEnv)
    (ht : t.get _p = some (.Vptr b a)) :
    advance ge 8 (.Returnstate nullPtr (strchrK t) m) =
      some (.Callstate strlenDef [.Vptr b a] (strlenK (bindSearch t nullPtr)) m) := by
  have hn : Cop.semUnaryOperation .Onotbool nullPtr (tptr tuchar) m = some trueV := rfl
  simp only [strchrK, scanTail, scanStart, relLoopStmt, relInit, loopBody, rel,
    f_bpm_archive_rel_ok, first, rest, atRel, loopHead]
  archive_ticks [hn, ht, doEvalExprlist]
  all_goals rfl

theorem ptr_plus_long (m : Mem) (b : Block) (a : Ptrofs) (n : Nat) :
    Cop.semBinaryOperation ge.genv_cenv .Oadd (.Vptr b a) (tptr tuchar)
      (.Vlong (size n)) tulong m = some (.Vptr b (ptrAdd a n)) := by
  let d : Ptrofs := size n
  have h : Ptrofs.of_int64 (size n) = d := by
    change BitVec.ofInt 64 ((size n).toNat : Int) = size n
    simp only [BitVec.ofInt_natCast, BitVec.ofNat_toNat, BitVec.setWidth_eq]
  change some (Val.Vptr b (Ptrofs.add a (Ptrofs.mul (Ptrofs.repr 1) (Ptrofs.of_int64 (size n))))) = _
  rw [h, mul_one]

theorem ptr_plus_one (m : Mem) (b : Block) (a : Ptrofs) :
    Cop.semBinaryOperation ge.genv_cenv .Oadd (.Vptr b a) (tptr tuchar)
      (.Vint (Integers.Int.repr 1)) tint m = some (.Vptr b (ptrAdd a 1)) := by
  let d : Ptrofs := Ptrofs.repr 1
  change some (Val.Vptr b (Ptrofs.add a (Ptrofs.mul (Ptrofs.repr 1) d))) = _
  rw [mul_one]
  rfl

theorem apply_length (m : Mem) (b : Block) (a : Ptrofs) (t : TempEnv) (n : Nat)
    (ht : t.get _p = some (.Vptr b a)) :
    advance ge 4 (.Returnstate (.Vlong (size n)) (strlenK t) m) =
      some (atRel scanLen loopHead ((t.set _t'4 (.Vlong (size n))).set _q (.Vptr b (ptrAdd a n))) m) := by
  have hp := ptr_plus_long m b a n
  simp only [strlenK, scanLen, scanFallback, scanTail, scanStart, relLoopStmt, relInit, loopBody,
    rel, f_bpm_archive_rel_ok, first, rest, atRel, loopHead]
  archive_ticks [ht, hp]
  all_goals rfl

abbrev compStmt := rest scanLen
abbrev colonStmt := first compStmt
abbrev tstStmt := first colonStmt
abbrev cmp1Test := first tstStmt
abbrev cmp2Test := rest tstStmt
abbrev retTest := rest colonStmt
abbrev posStmt := rest compStmt
abbrev compAt (t : TempEnv) (m : Mem) := atRel compStmt loopHead t m
abbrev posAt (t : TempEnv) (m : Mem) := atRel posStmt loopHead t m

theorem found_length (m : Mem) (b : Block) (a : Ptrofs) (t : TempEnv) (n : Nat)
    (ht : t.get _p = some (.Vptr b a)) (hq : t.get _q = some (.Vptr b (ptrAdd a n))) :
    advance ge 3 (atRel scanLen loopHead t m) =
      some (compAt (t.set _len (.Vlong (size n))) m) := by
  have hlen := len_ptr m b a n
  have hc : Cop.semCast (.Vlong (size n)) tlong tulong m = some (.Vlong (size n)) := rfl
  simp only [scanLen, scanTail, relLoopStmt, relInit, loopBody, rel,
    f_bpm_archive_rel_ok, first, rest, atRel, loopHead]
  archive_ticks [ht, hq, hlen, hc]
  all_goals rfl

abbrev chooseTrue (s : Stmt) : Stmt := match s with | .Sifthenelse _ y _ => y | _ => .Sskip
abbrev chooseFalse (s : Stmt) : Stmt := match s with | .Sifthenelse _ _ no => no | _ => .Sskip
abbrev cmp1Sub := chooseTrue (chooseFalse cmp1Test)
abbrev cmp2Sub := chooseTrue (chooseFalse cmp2Test)
abbrev cmp1K (t : TempEnv) :=
  Cont.Kcall (some _t'6) rel emptyEnv t
    (.Kseq (rest (first cmp1Sub)) (.Kseq (rest cmp1Sub)
      (.Kseq cmp2Test (.Kseq retTest (.Kseq posStmt loopHead)))))
abbrev cmp2K (t : TempEnv) :=
  Cont.Kcall (some _t'8) rel emptyEnv t
    (.Kseq (rest (first cmp2Sub)) (.Kseq (rest cmp2Sub) (.Kseq retTest (.Kseq posStmt loopHead))))

theorem len_not (m : Mem) (n : Nat) :
    Cop.semUnaryOperation .Onotbool (.Vlong (size n)) tulong m =
      some (Val.ofBool (size n == 0#64)) := by
  change some (Val.ofBool (!(!(size n == 0#64)))) = _
  rw [Bool.not_not]

theorem len_cmp (m : Mem) (n k : Nat) :
    Cop.semBinaryOperation ge.genv_cenv .Oeq (.Vlong (size n)) tulong
      (.Vlong (size k)) tulong m = some (Val.ofBool (size n == size k)) := rfl

theorem size0 : size 0 = 0#64 := rfl

theorem sizeof_2 (m : Mem) (t : TempEnv) :
    doEvalExpr ge emptyEnv t m (.Ebinop .Osub
      (.Esizeof (tarray tuchar 2) tulong) (.Econst_int 1 tint) tulong) =
      some (.Vlong (size 1)) := rfl
theorem sizeof_3 (m : Mem) (t : TempEnv) :
    doEvalExpr ge emptyEnv t m (.Ebinop .Osub
      (.Esizeof (tarray tuchar 3) tulong) (.Econst_int 1 tint) tulong) =
      some (.Vlong (size 2)) := rfl

theorem size_sub2 (m : Mem) :
    Cop.semBinaryOperation ge.genv_cenv .Osub (Val.Vptrofs (Ptrofs.repr (sizeof ge.genv_cenv (tarray tuchar 2)))) tulong
      (.Vint (Integers.Int.repr 1)) tint m = some (.Vlong (size 1)) := rfl
theorem size_sub3 (m : Mem) :
    Cop.semBinaryOperation ge.genv_cenv .Osub (Val.Vptrofs (Ptrofs.repr (sizeof ge.genv_cenv (tarray tuchar 3)))) tulong
      (.Vint (Integers.Int.repr 1)) tint m = some (.Vlong (size 2)) := rfl

macro "archive_compare" "[" hs:Lean.Parser.Tactic.simpLemma,* "]" : tactic => `(tactic|
  (simp only [compAt, posAt, compStmt, colonStmt, tstStmt, cmp1Test, cmp2Test, retTest, posStmt,
      cmp1K, cmp2K, cmp1Sub, cmp2Sub, chooseTrue, chooseFalse, scanLen, scanTail, relLoopStmt,
      relInit, loopBody, rel, f_bpm_archive_rel_ok, first, rest, atRel, loopHead]
   archive_ticks [len_not, len_cmp, sizeof_2, sizeof_3, size_sub2, size_sub3, doEvalExprlist, $hs,*]))

theorem reject_zero (m : Mem) (t : TempEnv) (ht : t.get _len = some (.Vlong (size 0))) :
    advance ge 11 (compAt t m) = some (ret false m) := by
  archive_compare [ht, size0]
  all_goals rfl

theorem to_oneCmp (m : Mem) (b : Block) (a : Ptrofs) (t : TempEnv)
    (ht : t.get _len = some (.Vlong (size 1))) (hp : t.get _p = some (.Vptr b a)) :
    advance ge 8 (compAt t m) =
      some (.Callstate strncmpDef [.Vptr b a, .Vptr (litBlock ___stringlit_2) 0, .Vlong (size 1)]
        (cmp1K t) m) := by
  have h0 : (size 1 == 0#64) = false := by decide
  archive_compare [ht, hp, h0]
  all_goals rfl

theorem to_twoCmp (m : Mem) (b : Block) (a : Ptrofs) (t : TempEnv)
    (ht : t.get _len = some (.Vlong (size 2))) (hp : t.get _p = some (.Vptr b a)) :
    advance ge 12 (compAt t m) =
      some (.Callstate strncmpDef [.Vptr b a, .Vptr (litBlock ___stringlit_1) 0, .Vlong (size 2)]
        (cmp2K (t.set _t'5 falseV)) m) := by
  have h0 : (size 2 == 0#64) = false := by decide
  have h1 : (size 2 == size 1) = false := by decide
  archive_compare [ht, hp, h0, h1]
  all_goals rfl

theorem len_big (m : Mem) (t : TempEnv) (n : Nat) (hn : n < 2^64) (hg : 3 ≤ n)
    (ht : t.get _len = some (.Vlong (size n))) :
    advance ge 13 (compAt t m) =
      some (posAt ((t.set _t'5 falseV).set _t'7 falseV) m) := by
  have h0 : (size n == 0#64) = false :=
    beq_eq_false_iff_ne.mpr (size_ne n 0 hn (by decide) (by omega))
  have h1 : (size n == size 1) = false :=
    beq_eq_false_iff_ne.mpr (size_ne n 1 hn (by decide) (by omega))
  have h2 : (size n == size 2) = false :=
    beq_eq_false_iff_ne.mpr (size_ne n 2 hn (by decide) (by omega))
  archive_compare [ht, h0, h1, h2]
  all_goals rfl

theorem notInt (m : Mem) (r : Integers.Int) (h : r ≠ 0) :
    Cop.semUnaryOperation .Onotbool (.Vint r) tint m = some falseV := by
  change (Cop.boolVal (.Vint r) tint m).map (Val.ofBool ∘ Bool.not) = _
  rw [int_bool m r h]; rfl

theorem not_int_zero (m : Mem) :
    Cop.semUnaryOperation .Onotbool falseV tint m = some trueV := rfl

theorem from_oneCmp_eq (m : Mem) (t : TempEnv) :
    advance ge 11 (.Returnstate falseV (cmp1K t) m) = some (ret false m) := by
  archive_compare [not_int_zero, cast_true]
  all_goals rfl

theorem from_oneCmp_ne (m : Mem) (t : TempEnv) (r : Integers.Int) (hr : r ≠ 0)
    (ht : t.get _len = some (.Vlong (size 1))) :
    advance ge 12 (.Returnstate (.Vint r) (cmp1K t) m) =
      some (posAt ((((t.set _t'6 (.Vint r)).set _t'5 falseV).set _t'5 falseV).set _t'7 falseV) m) := by
  have hx := notInt m r hr
  have h2 : (size 1 == size 2) = false := by decide
  archive_compare [ht, hx, h2, cast_false]
  all_goals rfl

theorem from_twoCmp_eq (m : Mem) (t : TempEnv) :
    advance ge 8 (.Returnstate falseV (cmp2K t) m) = some (ret false m) := by
  archive_compare [not_int_zero, cast_true]
  all_goals rfl

theorem from_twoCmp_ne (m : Mem) (t : TempEnv) (r : Integers.Int) (hr : r ≠ 0) :
    advance ge 8 (.Returnstate (.Vint r) (cmp2K t) m) =
      some (posAt (((t.set _t'8 (.Vint r)).set _t'7 falseV).set _t'7 falseV) m) := by
  have hx := notInt m r hr
  archive_compare [hx, cast_false]
  all_goals rfl

theorem ptr_next (m : Mem) (b : Block) (a : Ptrofs) (t : TempEnv) (flag : Bool)
    (ht : t.get _q = some (.Vptr b a))
    (hl : Mem.load .Mint8unsigned m b (Ptrofs.unsigned a) =
      some (if flag then (.Vint 47) else falseV)) :
    let a' := if flag then ptrAdd a 1 else a
    let t' := ((t.set _t'10 (if flag then (.Vint 47) else falseV)).set _t'9 (.Vptr b a')).set _p (.Vptr b a')
    advance ge 10 (posAt t m) = some (loopAt t' m) := by
  have hb : Cop.boolVal (.Vint 47) tuchar m = some true := rfl
  cases flag <;> simp only [Bool.false_eq_true, Bool.true_eq, ite_false, ite_true] at hl ⊢ <;>
    archive_compare [ht, hl, hb, ptr_plus_one, cast_ptr, loopAt, loopKont, relEnd]
  all_goals rfl

end ArchiveRefinement
