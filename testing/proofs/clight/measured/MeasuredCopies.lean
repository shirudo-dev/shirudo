-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import MeasuredEventBranches

open CC Measured ShirudoClight
open CC.Integers (Ptrofs)
namespace MeasuredRefinement

def strscpyFn : ExtFun :=
  .EF_external "strscpy" (mksignature [.Xptr, .Xptr, .Xlong] .Xlong cc_default)
def strscpyDef : FunDef := .External strscpyFn [tptr tuchar, tptr tuchar, tulong] tlong cc_default

def copyStatus (xs : List UInt8) (cap : Nat) : BitVec 64 :=
  if xs.length < cap then w xs.length else -7

def copied (xs : List UInt8) (cap : Nat) : List MemVal :=
  memBytes (xs.take (cap - 1) ++ [0])

/-- The two positive capacities here use the concrete strscpy behavior
included by measured-fold-model.c. Truncation writes the prefix and NUL
before returning -E2BIG. Source and destination occupy distinct blocks,
so the underlying memcpy is defined. -/
def StrscpyContract : Prop :=
  ∀ (m m' : Mem) (dst src : Address) (xs : List UInt8) (cap : Nat), cap = 257 ∨ cap = 65 →
    src.block ≠ dst.block → src.string m xs →
    Mem.storebytes m dst.block (U dst.ofs) (copied xs cap) = some m' →
    externalCall strscpyFn ge.genv_genv.toSenv [dst.val, src.val, N cap] m E0
      (.Vlong (copyStatus xs cap)) m'

theorem strscpy_step (contract : StrscpyContract) (m m' : Mem) (dst src : Address)
    (xs : List UInt8) (cap : Nat) (hc : cap = 257 ∨ cap = 65) (k : Cont)
    (hsep : src.block ≠ dst.block) (hs : src.string m xs)
    (hw : Mem.storebytes m dst.block (U dst.ofs) (copied xs cap) = some m') :
    Run (.Callstate strscpyDef [dst.val, src.val, N cap] k m)
      (.Returnstate (.Vlong (copyStatus xs cap)) k m') :=
  Steps.one (Step.external_function _ _ _ _ _ _ _ _ _ _ (contract m m' dst src xs cap hc hsep hs hw))

abbrev enRet := rest enCopy
abbrev enError := rest (first enCopy)
abbrev enOr := first (first enCopy)
abbrev enCopyTest := rest enOr
def ifNo : Stmt → Stmt | .Sifthenelse _ _ s => s | s => s
abbrev enSecond := ifNo enCopyTest
abbrev enErrK := Cont.Kseq enError (.Kseq enRet .Kstop)
def copyNameCont (le : TempEnv) (a : Address) : Cont :=
  .Kcall (some _t'3) event emptyEnv (le.set _t'7 a.val) (.Kseq enCopyTest enErrK)
def copiedNameTemps (le : TempEnv) (a : Address) (r : BitVec 64) : TempEnv :=
  (le.set _t'7 a.val).set _t'3 (.Vlong r)
def copyPayloadCont (le : TempEnv) (a : Address) : Cont :=
  .Kcall (some _t'5) event emptyEnv (le.set _t'6 a.val) (.Kseq (rest enSecond) enErrK)
def copiedPayloadTemps (le : TempEnv) (a : Address) (r : BitVec 64) (err : Bool) : TempEnv :=
  ((le.set _t'6 a.val).set _t'5 (.Vlong r)).set _t'4 (Val.ofBool err)

set_option pp.deepTerms false
set_option pp.maxSteps 130
set_option linter.unusedSimpArgs false
set_option maxRecDepth 10000
set_option maxHeartbeats 4000000

private theorem evalEntries {m : Mem} {s a : Address} {le : TempEnv}
    (h : Mem.load .Mint64 m s.block (U (eexpr s.ofs)) = some a.val)
    (hs : le.get _s = some s.val) :
    doEvalExpr ge emptyEnv le m entryField = some a.val := by
  simp only [entryField, doEvalExpr, hs]
  exact h

theorem load_to_copy {m : Mem} {le : TempEnv} :
    Run (estate .Sskip enAddK le m) (estate enCopy .Kstop le m) := advance_sound (n := 1) rfl

theorem to_copy_name {m : Mem} {s a n : Address} {i : Nat} {le : TempEnv}
    (hptr : Mem.load .Mint64 m s.block (U (eexpr s.ofs)) = some a.val)
    (hs : le.get _s = some s.val) (hi : le.get _i = some (N i))
    (hn : le.get _name = some n.val) :
    advance ge 7 (estate enCopy .Kstop le m) =
      some (.Callstate strscpyDef [(a.name i).val, n.val, N 257] (copyNameCont le a) m) := by
  let u := le.set _t'7 a.val
  have he := evalEntries hptr hs
  simp only [entryField] at he
  have ha := nameArg (m := m) (le := u) (x := _t'7) (PTree.gss _ _ _)
    ((temp_get_set _ _ _ _ (by decide)).trans hi)
  have hn' : doEvalExpr ge emptyEnv u m (.Etempvar _name (tptr tuchar)) = some n.val :=
    (temp_get_set _ _ _ _ (by decide)).trans hn
  simp only [u] at ha hn'
  have hcast : Cop.semCast (a.name i).val (tarray tuchar 257) (tptr tuchar) m = some (a.name i).val := rfl
  simp only [estate, enCopy, enLoad, enAfter, enTail, first, rest, f_measured_event, advance, doStep, E0,
    he, Cop.classifyFun, doEvalExprlist, ha, hn', typeof, hcast]
  rfl

theorem copy_cmp (m : Mem) (xs : List UInt8) (cap : Nat) (hc : cap = 257 ∨ cap = 65) :
    Cop.semBinaryOperation ge.genv_cenv .Olt (.Vlong (copyStatus xs cap)) tlong
      (.Vint (Integers.Int.repr 0)) tint m =
      some (Val.ofBool (decide (cap ≤ xs.length))) := by
  by_cases h : xs.length < cap
  · have hn : xs.length < 2^63 := by rcases hc with h | h <;> omega
    have hn' : ¬cap ≤ xs.length := by omega
    rw [copyStatus, ite_eq_left h, decide_eq_false hn']
    change some (Val.ofBool ((w xs.length).slt (0#64))) = some (Val.ofBool false)
    have v : (w xs.length).toInt = (xs.length : _root_.Int) := by
      rw [BitVec.toInt_eq_toNat_of_lt]
      · rw [BitVec.toNat_ofNat, Nat.mod_eq_of_lt (by omega : xs.length < 2^64)]
      · rw [BitVec.toNat_ofNat, Nat.mod_eq_of_lt (by omega : xs.length < 2^64)]
        omega
    rw [BitVec.slt_eq_decide, v]
    have nonneg : ¬(xs.length : _root_.Int) < (0#64).toInt := by change ¬(xs.length : _root_.Int) < 0; omega
    rw [decide_eq_false nonneg]
  · rw [copyStatus, ite_eq_right h, decide_eq_true (by omega : cap ≤ xs.length)]
    rfl

theorem from_copy_name (m : Mem) (le : TempEnv) (a : Address) (ns : List UInt8) :
    advance ge 3 (.Returnstate (.Vlong (copyStatus ns 257)) (copyNameCont le a) m) =
      some (estate (if 257 ≤ ns.length then ifYes enCopyTest else enSecond) enErrK
        (copiedNameTemps le a (copyStatus ns 257)) m) := by
  simp only [copyNameCont, copiedNameTemps, estate, enCopyTest, enErrK, enError, enRet,
    enOr, enSecond, enCopy, enLoad, enAfter, enTail, first, rest, ifYes, ifNo,
    f_measured_event, advance, doStep, E0, setOpttemp, doEvalExpr, PTree.gss,
    typeof, copy_cmp m ns 257 (Or.inl rfl), valueBool, decide_eq_true_eq]

theorem failed_name_copy (m : Mem) (le : TempEnv) :
    Run (estate (ifYes enCopyTest) enErrK le m) (.Returnstate (.Vint (-22)) .Kstop m) :=
  advance_sound (n := 4) (by
    simp only [estate, enCopyTest, enErrK, enError, enRet, enOr, enCopy, enLoad, enAfter, enTail,
      first, rest, ifYes, f_measured_event, advance, doStep, E0, doEvalExpr, PTree.gss, typeof]
    rfl)

theorem to_copy_payload {m : Mem} {s a p : Address} {i : Nat} {le : TempEnv}
    (hptr : Mem.load .Mint64 m s.block (U (eexpr s.ofs)) = some a.val)
    (hs : le.get _s = some s.val) (hi : le.get _i = some (N i))
    (hp : le.get _payload_hex = some p.val) :
    advance ge 5 (estate enSecond enErrK le m) =
      some (.Callstate strscpyDef [(a.payload i).val, p.val, N 65] (copyPayloadCont le a) m) := by
  let u := le.set _t'6 a.val
  have he := evalEntries hptr hs
  simp only [entryField] at he
  have ha : doEvalExpr ge emptyEnv u m
      (.Efield (.Ederef (.Ebinop .Oadd
          (.Etempvar _t'6 (tptr (.Tstruct _measured_entry noattr)))
          (.Etempvar _i tulong) (tptr (.Tstruct _measured_entry noattr)))
          (.Tstruct _measured_entry noattr)) _payload_hex (tarray tuchar 65)) =
      some (a.payload i).val := by
    have h1 : u.get _t'6 = some a.val := PTree.gss _ _ _
    have h2 : u.get _i = some (N i) := (temp_get_set _ _ _ _ (by decide)).trans hi
    simp only [doEvalExpr, h1, h2]
    rfl
  have hp' : doEvalExpr ge emptyEnv u m (.Etempvar _payload_hex (tptr tuchar)) = some p.val :=
    (temp_get_set _ _ _ _ (by decide)).trans hp
  simp only [u] at ha hp'
  have hcast : Cop.semCast (a.payload i).val (tarray tuchar 65) (tptr tuchar) m =
      some (a.payload i).val := rfl
  simp only [estate, enCopyTest, enErrK, enError, enRet, enOr, enSecond,
    enCopy, enLoad, enAfter, enTail, first, rest, ifNo, f_measured_event, advance, doStep, E0,
    he, Cop.classifyFun, doEvalExprlist, ha, hp', typeof, hcast]
  rfl

theorem from_copy_payload (m : Mem) (le : TempEnv) (a : Address) (xs : List UInt8) :
    advance ge 3 (.Returnstate (.Vlong (copyStatus xs 65)) (copyPayloadCont le a) m) =
      some (estate .Sskip enErrK (copiedPayloadTemps le a (copyStatus xs 65) (decide (65 ≤ xs.length))) m) := by
  have hc : Cop.semCast (Val.ofBool (decide (65 ≤ xs.length))) tint tbool m =
      some (Val.ofBool (decide (65 ≤ xs.length))) := by cases (decide (65 ≤ xs.length)) <;> rfl
  simp only [copyPayloadCont, copiedPayloadTemps, estate, enCopyTest, enErrK, enError, enRet,
    enOr, enSecond, enCopy, enLoad, enAfter, enTail, first, rest, ifNo, f_measured_event,
    advance, doStep, E0, setOpttemp, doEvalExpr, PTree.gss, typeof,
    copy_cmp m xs 65 (Or.inr rfl), hc]

theorem copy_return (m : Mem) (le : TempEnv) (err : Bool)
    (h : le.get _t'4 = some (Val.ofBool err)) :
    Run (estate .Sskip enErrK le m)
      (.Returnstate (.Vint (if err then -22 else 0)) .Kstop m) := by
  cases err with
  | false =>
    apply advance_sound (n := 4)
    simp only [estate, enErrK, enError, enRet, enCopy, enLoad, enAfter, enTail, first, rest,
      f_measured_event, advance, doStep, E0, doEvalExpr, h, typeof, valueBool, Bool.false_eq_true, ite_false]
    rfl
  | true =>
    apply advance_sound (n := 3)
    simp only [estate, enErrK, enError, enRet, enCopy, enLoad, enAfter, enTail, first, rest,
      f_measured_event, advance, doStep, E0, doEvalExpr, h, typeof, valueBool, ite_true]
    rfl

end MeasuredRefinement
