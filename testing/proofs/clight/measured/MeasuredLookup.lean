-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import MeasuredGenerated
import CStringSupport
import TerminationSupport
import Shirudo.Measured
import CCLib.HoareLong

open CC Measured ShirudoClight
open CC.Integers (Ptrofs)
namespace MeasuredRefinement

abbrev ge := Measured.prog.globalenv
abbrev Run := Steps (SStep ge (FunctionEntry2 ge))
abbrev holds := Measured.f_measured_holds
abbrev event := Measured.f_measured_event
abbrev Entry := Shirudo.Measured.Entry
abbrev w (n : Nat) : BitVec 64 := BitVec.ofNat 64 n
abbrev N (n : Nat) : Val := .Vlong (w n)
abbrev cexpr (ofs : Ptrofs) : Ptrofs := Ptrofs.add ofs (Ptrofs.repr 8)
abbrev eexpr (ofs : Ptrofs) : Ptrofs := Ptrofs.add ofs (Ptrofs.repr 0)
abbrev nameOfs (ofs : Ptrofs) (i : Nat) : Ptrofs :=
  Ptrofs.add (Ptrofs.add ofs (Ptrofs.mul (Ptrofs.repr 322) (Ptrofs.of_int64 (w i))))
    (Ptrofs.repr 0)
abbrev payloadOfs (ofs : Ptrofs) (i : Nat) : Ptrofs :=
  Ptrofs.add (Ptrofs.add ofs (Ptrofs.mul (Ptrofs.repr 322) (Ptrofs.of_int64 (w i))))
    (Ptrofs.repr 257)

structure Address where
  block : Block
  ofs : Ptrofs

def Address.val (p : Address) : Val := .Vptr p.block p.ofs

def Address.string (p : Address) (m : Mem) (xs : List UInt8) : Prop :=
  CStringAt m p.block (Ptrofs.unsigned p.ofs) xs

def Address.name (p : Address) (i : Nat) : Address := ⟨p.block, nameOfs p.ofs i⟩
def Address.payload (p : Address) (i : Nat) : Address := ⟨p.block, payloadOfs p.ofs i⟩

structure Reading (m : Mem) (s a : Address) (es : List Entry) : Prop where
  bounded : es.length ≤ Shirudo.Measured.measuredMax
  count : Mem.load .Mint64 m s.block (Ptrofs.unsigned (cexpr s.ofs)) = some (N es.length)
  ptr : Mem.load .Mint64 m s.block (Ptrofs.unsigned (eexpr s.ofs)) = some a.val
  name : ∀ i (hi : i < es.length), (a.name i).string m es[i].name
  payload : ∀ i (hi : i < es.length), (a.payload i).string m es[i].payloadHex

def strcmpFn : ExtFun := .EF_external "strcmp" (mksignature [.Xptr, .Xptr] .Xint cc_default)
def strcmpDef : FunDef := .External strcmpFn [tptr tuchar, tptr tuchar] tint cc_default

/-- Silent C strcmp, retaining only the zero/nonzero observation of its result. -/
def StrcmpContract : Prop :=
  ∀ m p q xs ys, Address.string p m xs → Address.string q m ys →
    ∃ r : BitVec 32, (r = 0 ↔ xs = ys) ∧
      externalCall strcmpFn ge.genv_genv.toSenv [p.val, q.val] m E0 (.Vint r) m

theorem strcmp_step (contract : StrcmpContract) (m : Mem) (p q : Address)
    (xs ys : List UInt8) (k : Cont) (hp : p.string m xs) (hq : q.string m ys) :
    ∃ r : BitVec 32, (r = 0 ↔ xs = ys) ∧
      Run (.Callstate strcmpDef [p.val, q.val] k m) (.Returnstate (.Vint r) k m) := by
  obtain ⟨r, hr, hc⟩ := contract m p q xs ys hp hq
  exact ⟨r, hr, Steps.one (Step.external_function _ _ _ _ _ _ _ _ _ _ hc)⟩

def first : Stmt → Stmt | .Ssequence s _ => s | s => s
def rest : Stmt → Stmt | .Ssequence _ s => s | s => s
def loopBody : Stmt → Stmt | .Sloop s _ => s | s => s
def loopNext : Stmt → Stmt | .Sloop _ s => s | s => s
def ifYes : Stmt → Stmt | .Sifthenelse _ s _ => s | s => s

abbrev hpLoop := rest (first holds.fn_body)
abbrev hpBody := loopBody hpLoop
abbrev hpNext := loopNext hpLoop
abbrev hpRet := rest holds.fn_body
abbrev hpK := Cont.Kseq hpRet .Kstop
abbrev hpLoopK := Cont.Kloop1 hpBody hpNext hpK
abbrev hpWork := rest hpBody
abbrev hpName := first (first hpWork)
abbrev hpPayloadTest := rest (first hpWork)
abbrev hpPayload := ifYes hpPayloadTest
abbrev hpBranch := rest hpWork

def hstate (s : Stmt) (k : Cont) (le : TempEnv) (m : Mem) : State :=
  .State holds s k emptyEnv le m

def holdEntry (s n p : Address) : TempEnv :=
  (((createUndefTemps holds.fn_temps).set _s s.val).set _name n.val).set _payload_hex p.val

def nameTemps (le : TempEnv) (n : Nat) (a : Address) : TempEnv :=
  (le.set _t'6 (N n)).set _t'5 a.val

def nameCont (le : TempEnv) (n : Nat) (a : Address) : Cont :=
  .Kcall (some _t'1) holds emptyEnv (nameTemps le n a)
    (.Kseq hpPayloadTest (.Kseq hpBranch hpLoopK))

def payloadTemps (le : TempEnv) (n : Nat) (a : Address) (r : BitVec 32) : TempEnv :=
  ((nameTemps le n a).set _t'1 (.Vint r)).set _t'4 a.val

def payloadCont (le : TempEnv) (n : Nat) (a : Address) (r : BitVec 32) : Cont :=
  .Kcall (some _t'3) holds emptyEnv (payloadTemps le n a r)
    (.Kseq (rest hpPayload) (.Kseq hpBranch hpLoopK))

abbrev tGet := @PTree.get Val

theorem temp_get_set (le : TempEnv) (x y : Ident) (v : Val) (h : x ≠ y) :
    (le.set x v).get y = le.get y :=
  PTree.gso x y v le h

structure Temps (le : TempEnv) (s n p : Address) (i : Nat) : Prop where
  set : le.get _s = some s.val
  name : le.get _name = some n.val
  payload : le.get _payload_hex = some p.val
  index : le.get _i = some (N i)

theorem tmp_update {le : TempEnv} {s n p : Address} {i : Nat}
    (h : Temps le s n p i) (x : Ident) (v : Val)
    (hs : x ≠ _s) (hn : x ≠ _name) (hp : x ≠ _payload_hex) (hi : x ≠ _i) :
    Temps (le.set x v) s n p i := by
  constructor
  · rw [temp_get_set _ _ _ _ hs]
    exact h.set
  · rw [temp_get_set _ _ _ _ hn]
    exact h.name
  · rw [temp_get_set _ _ _ _ hp]
    exact h.payload
  · rw [temp_get_set _ _ _ _ hi]
    exact h.index

theorem tmp_index {le : TempEnv} {s n p : Address} {i j : Nat}
    (h : Temps le s n p i) :
    Temps (le.set _i (N j)) s n p j := by
  exact ⟨(temp_get_set _ _ _ _ (by decide)).trans h.set,
    (temp_get_set _ _ _ _ (by decide)).trans h.name,
    (temp_get_set _ _ _ _ (by decide)).trans h.payload, PTree.gss _ _ _⟩

set_option pp.deepTerms false
set_option pp.maxSteps 160
set_option linter.unusedSimpArgs false
set_option maxRecDepth 10000
set_option maxHeartbeats 4000000

private theorem enter_holds (m : Mem) (s n p : Address) :
    advance ge 5 (.Callstate (.Internal holds) [s.val, n.val, p.val] .Kstop m) =
      some (hstate hpLoop hpK ((holdEntry s n p).set _i (N 0)) m) := by
  rfl

private theorem enter_temps (s n p : Address) :
    Temps ((holdEntry s n p).set _i (N 0)) s n p 0 := by
  constructor <;> rfl

def countField : Expr :=
  .Efield (.Ederef (.Etempvar _s (tptr (.Tstruct _measured_set noattr)))
    (.Tstruct _measured_set noattr)) _n tulong
def entryField : Expr :=
  .Efield (.Ederef (.Etempvar _s (tptr (.Tstruct _measured_set noattr)))
    (.Tstruct _measured_set noattr)) _entries (tptr (.Tstruct _measured_entry noattr))

theorem countEval {m : Mem} {s a : Address} {es : List Entry} {le : TempEnv}
    (h : Reading m s a es) (hs : le.get _s = some s.val) :
    doEvalExpr ge emptyEnv le m countField = some (N es.length) := by
  simp only [countField, doEvalExpr, hs]
  exact h.count

theorem entriesEval {m : Mem} {s a : Address} {es : List Entry} {le : TempEnv}
    (h : Reading m s a es) (hs : le.get _s = some s.val) :
    doEvalExpr ge emptyEnv le m entryField = some a.val := by
  simp only [entryField, doEvalExpr, hs]
  exact h.ptr

theorem idx_lt (i n : Nat) (hi : i < 2^64) (hn : n < 2^64) (m : Mem) :
    Cop.semBinaryOperation ge.genv_cenv .Olt (N i) tulong (N n) tulong m =
      some (Val.ofBool (decide (i < n))) := by
  change some (Val.ofBool ((w i).ult (w n))) = _
  simp [BitVec.ult, BitVec.toNat_ofNat, Nat.mod_eq_of_lt hi, Nat.mod_eq_of_lt hn]

theorem idx_add (i : Nat) (m : Mem) :
    Cop.semBinaryOperation ge.genv_cenv .Oadd (N i) tulong (.Vint (Integers.Int.repr 1)) tint m =
      some (N (i + 1)) := by
  change some (Val.Vlong (BitVec.ofNat 64 i + BitVec.ofNat 64 1)) =
    some (Val.Vlong (BitVec.ofNat 64 (i + 1)))
  rw [BitVec.ofNat_add]

theorem compareBool (r : BitVec 32) (m : Mem) :
    Cop.semUnaryOperation .Onotbool (.Vint r) tint m = some (Val.ofBool (decide (r = 0))) := by
  change some (Val.ofBool (!(!(r == 0#32)))) = some (Val.ofBool (decide (r = 0#32)))
  have h : (r == 0#32) = decide (r = 0#32) := by
    by_cases h : r = 0#32
    · simp [h]
    · rw [beq_eq_false_iff_ne.mpr h, decide_eq_false h]
  simpa only [Bool.not_not] using congrArg (fun b => some (Val.ofBool b)) h

theorem valueBool (b : Bool) (m : Mem) :
    Cop.boolVal (Val.ofBool b) tint m = some b := by cases b <;> rfl

private theorem compareCast (r : BitVec 32) (m : Mem) :
    Cop.semCast (Val.ofBool (decide (r = 0))) tint tbool m =
      some (Val.ofBool (decide (r = 0))) := by
  cases (decide (r = 0)) <;> rfl

private theorem holdGuard {m : Mem} {s n p a : Address} {es : List Entry} {le : TempEnv}
    {i : Nat} (hr : Reading m s a es) (ht : Temps le s n p i) (hi : i ≤ es.length) :
    advance ge 6 (hstate hpLoop hpK le m) =
      some (hstate (if i < es.length then .Sskip else .Sbreak)
        (.Kseq hpWork hpLoopK) (le.set _t'6 (N es.length)) m) := by
  have hi' : i < 2^64 := by have := hr.bounded; unfold Shirudo.Measured.measuredMax at this; omega
  have hn : es.length < 2^64 := by have := hr.bounded; unfold Shirudo.Measured.measuredMax at this; omega
  have hc : doEvalExpr ge emptyEnv (le.set _t'6 (N es.length)) m
      (.Ebinop .Olt (.Etempvar _i tulong) (.Etempvar _t'6 tulong) tint) =
        some (Val.ofBool (decide (i < es.length))) := by
    have hix : (le.set _t'6 (N es.length)).get _i = some (N i) :=
      (temp_get_set _ _ _ _ (by decide)).trans ht.index
    simp only [doEvalExpr, hix, PTree.gss, typeof, idx_lt i es.length hi' hn m]
  have hcount := countEval hr ht.set
  simp only [countField] at hcount
  simp only [hstate, hpLoop, hpK, hpBody, hpNext, hpWork, f_measured_holds, first, rest, loopBody,
    loopNext, advance, doStep, E0, hcount, hc, typeof, valueBool, decide_eq_true_eq]
  by_cases h : i < es.length <;> simp only [h, ite_true, ite_false] <;> rfl

private theorem holdNoMore {m : Mem} {le : TempEnv} :
    advance ge 4 (hstate .Sbreak (.Kseq hpWork hpLoopK) le m) =
      some (.Returnstate (Val.ofBool false) .Kstop m) := by rfl

theorem nameArg {m : Mem} {a : Address} {le : TempEnv} {x : Ident} {i : Nat}
    (hx : le.get x = some a.val) (hi : le.get _i = some (N i)) :
    doEvalExpr ge emptyEnv le m
      (.Efield (.Ederef (.Ebinop .Oadd (.Etempvar x (tptr (.Tstruct _measured_entry noattr)))
          (.Etempvar _i tulong) (tptr (.Tstruct _measured_entry noattr)))
          (.Tstruct _measured_entry noattr)) _name (tarray tuchar 257)) =
      some (a.name i).val := by
  simp only [doEvalExpr, hx, hi]
  rfl

private theorem payloadArg {m : Mem} {a : Address} {le : TempEnv} {x : Ident} {i : Nat}
    (hx : le.get x = some a.val) (hi : le.get _i = some (N i)) :
    doEvalExpr ge emptyEnv le m
      (.Efield (.Ederef (.Ebinop .Oadd (.Etempvar x (tptr (.Tstruct _measured_entry noattr)))
          (.Etempvar _i tulong) (tptr (.Tstruct _measured_entry noattr)))
          (.Tstruct _measured_entry noattr)) _payload_hex (tarray tuchar 65)) =
      some (a.payload i).val := by
  simp only [doEvalExpr, hx, hi]
  rfl

private theorem argCast (m : Mem) (p : Address) (len : Nat) :
    Cop.semCast p.val (tarray tuchar len) (tptr tuchar) m = some p.val := rfl

private theorem to_name {m : Mem} {s n p a : Address} {es : List Entry} {le : TempEnv}
    {i : Nat} (hr : Reading m s a es) (ht : Temps le s n p i) :
    advance ge 7 (hstate .Sskip (.Kseq hpWork hpLoopK) (le.set _t'6 (N es.length)) m) =
      some (.Callstate strcmpDef [(a.name i).val, n.val] (nameCont le es.length a) m) := by
  let t := le.set _t'6 (N es.length)
  have ht₁ : Temps t s n p i := tmp_update ht _ _ (by decide) (by decide) (by decide) (by decide)
  have ht₂ : Temps (nameTemps le es.length a) s n p i :=
    tmp_update ht₁ _ _ (by decide) (by decide) (by decide) (by decide)
  have hp₁ : (nameTemps le es.length a).get _t'5 = some a.val := PTree.gss _ _ _
  have ha := nameArg (m := m) hp₁ ht₂.index
  have he := entriesEval hr ht₁.set
  change doEvalExpr ge emptyEnv (le.set _t'6 (N es.length)) m entryField = some a.val at he
  simp only [entryField] at he
  have hn : doEvalExpr ge emptyEnv (nameTemps le es.length a) m (.Etempvar _name (tptr tuchar)) =
      some n.val := ht₂.name
  simp only [nameTemps] at ha hn
  simp only [hstate, hpWork, hpLoopK, hpBody, hpNext, hpK, hpRet, hpLoop, f_measured_holds,
    first, rest, loopBody, loopNext, advance, doStep, E0, he, Cop.classifyFun, doEvalExprlist,
    hn, ha, typeof, argCast]
  rfl

private theorem payloadSelect (m : Mem) (le : TempEnv) (n : Nat) (a : Address) (r : BitVec 32) :
    advance ge 3 (.Returnstate (.Vint r) (nameCont le n a) m) =
      some (hstate (if r = 0 then hpPayload else .Sset _t'2 (.Econst_int 0 tint))
        (.Kseq hpBranch hpLoopK) ((nameTemps le n a).set _t'1 (.Vint r)) m) := by
  simp only [nameCont, nameTemps, payloadTemps, hstate, hpPayloadTest, hpPayload, hpBranch,
    hpWork, hpLoopK, hpBody, hpNext, hpK, hpRet, hpLoop, f_measured_holds, first, rest, ifYes, loopBody,
    loopNext, advance, doStep, E0, setOpttemp, doEvalExpr, PTree.gss, compareBool, typeof, valueBool]
  by_cases h : r = 0#32 <;> simp [h] <;> rfl

private theorem to_payload {m : Mem} {s n p a : Address} {es : List Entry} {le : TempEnv}
    {i : Nat} {r : BitVec 32} (hr : Reading m s a es) (ht : Temps le s n p i) :
    advance ge 5 (hstate hpPayload (.Kseq hpBranch hpLoopK)
      ((nameTemps le es.length a).set _t'1 (.Vint r)) m) =
      some (.Callstate strcmpDef [(a.payload i).val, p.val] (payloadCont le es.length a r) m) := by
  have ht₁ : Temps (nameTemps le es.length a) s n p i :=
    tmp_update (tmp_update ht _ _ (by decide) (by decide) (by decide) (by decide))
      _ _ (by decide) (by decide) (by decide) (by decide)
  have ht₂ : Temps ((nameTemps le es.length a).set _t'1 (.Vint r)) s n p i :=
    tmp_update ht₁ _ _ (by decide) (by decide) (by decide) (by decide)
  have ht₃ : Temps (payloadTemps le es.length a r) s n p i :=
    tmp_update ht₂ _ _ (by decide) (by decide) (by decide) (by decide)
  have hp₁ : (payloadTemps le es.length a r).get _t'4 = some a.val := PTree.gss _ _ _
  have ha := payloadArg (m := m) hp₁ ht₃.index
  have he := entriesEval hr ht₂.set
  simp only [entryField] at he
  have hp : doEvalExpr ge emptyEnv (payloadTemps le es.length a r) m
      (.Etempvar _payload_hex (tptr tuchar)) = some p.val := ht₃.payload
  simp only [payloadTemps] at ha hp
  simp only [hstate, hpPayload, hpPayloadTest, hpBranch, hpWork, hpLoopK, hpBody, hpNext,
    hpK, hpRet, hpLoop, f_measured_holds, first, rest, ifYes, loopBody, loopNext, advance, doStep, E0,
    he, Cop.classifyFun, doEvalExprlist,
    hp, ha, typeof, argCast]
  rfl

private theorem test_payload (m : Mem) (le : TempEnv) (n : Nat) (a : Address) (r q : BitVec 32) :
    advance ge 4 (.Returnstate (.Vint q) (payloadCont le n a r) m) =
      some (hstate hpBranch hpLoopK
        (((payloadTemps le n a r).set _t'3 (.Vint q)).set _t'2 (Val.ofBool (decide (q = 0)))) m) := by
  simp only [payloadCont, hstate, hpPayload, hpPayloadTest, hpBranch, hpWork, hpLoopK, hpBody,
    hpNext, hpK, hpRet, hpLoop, f_measured_holds, first, rest, ifYes, loopBody, loopNext, advance,
    doStep, E0, setOpttemp, doEvalExpr, PTree.gss, typeof, compareBool, compareCast]

private theorem test_name_fail (m : Mem) (le : TempEnv) :
    advance ge 2 (hstate (.Sset _t'2 (.Econst_int 0 tint)) (.Kseq hpBranch hpLoopK) le m) =
      some (hstate hpBranch hpLoopK (le.set _t'2 (Val.ofBool false)) m) := rfl

private theorem branch_yes (m : Mem) (le : TempEnv) (hb : le.get _t'2 = some (Val.ofBool true)) :
    advance ge 2 (hstate hpBranch hpLoopK le m) = some (.Returnstate (Val.ofBool true) .Kstop m) := by
  simp only [hstate, hpBranch, hpWork, hpLoopK, hpBody, hpNext, hpK, hpRet, hpLoop, f_measured_holds,
    first, rest, loopBody, loopNext, advance, doStep, E0, doEvalExpr, hb, typeof, valueBool]
  rfl

private theorem branch_no (m : Mem) (le : TempEnv) (i : Nat)
    (hb : le.get _t'2 = some (Val.ofBool false)) (hi : le.get _i = some (N i)) :
    advance ge 4 (hstate hpBranch hpLoopK le m) =
      some (hstate hpLoop hpK (le.set _i (N (i + 1))) m) := by
  simp only [hstate, hpBranch, hpWork, hpLoopK, hpBody, hpNext, hpK, hpRet, hpLoop, f_measured_holds,
    first, rest, loopBody, loopNext, advance, doStep, E0, doEvalExpr, hb, typeof, valueBool, hi, idx_add,
    Bool.false_eq_true, ite_false]

private def matchEntry (n p : List UInt8) (e : Entry) : Bool :=
  e.name == n && e.payloadHex == p

private theorem lookupLoop (strcmp : StrcmpContract) {m : Mem} {s a n p : Address}
    {es : List Entry} {ns ps : List UInt8} (hr : Reading m s a es)
    (hn : n.string m ns) (hp : p.string m ps) (i : Nat) (hi : i ≤ es.length) (le : TempEnv)
    (ht : Temps le s n p i) :
    Run (hstate hpLoop hpK le m)
      (.Returnstate (Val.ofBool ((es.drop i).any (matchEntry ns ps))) .Kstop m) := by
  have guard := holdGuard hr ht hi
  by_cases hlt : i < es.length
  · rw [ite_eq_left hlt] at guard
    have stepName := (advance_sound guard).trans (advance_sound (to_name hr ht))
    obtain ⟨r, hEq, call⟩ := strcmp_step strcmp m (a.name i) n es[i].name ns _ (hr.name i hlt) hn
    have hSelect := payloadSelect m le es.length a r
    have path := stepName.trans (call.trans (advance_sound hSelect))
    have htName : Temps ((nameTemps le es.length a).set _t'1 (.Vint r)) s n p i :=
      tmp_update (tmp_update (tmp_update ht _ _ (by decide) (by decide) (by decide) (by decide))
        _ _ (by decide) (by decide) (by decide) (by decide))
          _ _ (by decide) (by decide) (by decide) (by decide)
    by_cases hName : r = 0
    · rw [ite_eq_left hName] at path
      have stepPayload := path.trans (advance_sound (to_payload (r := r) hr ht))
      obtain ⟨q, hEq', call'⟩ := strcmp_step strcmp m (a.payload i) p es[i].payloadHex ps _
        (hr.payload i hlt) hp
      have htest := test_payload m le es.length a r q
      let le' := ((payloadTemps le es.length a r).set _t'3 (.Vint q)).set _t'2
        (Val.ofBool (decide (q = 0)))
      have htemps : Temps le' s n p i := by
        dsimp only [le', payloadTemps]
        exact tmp_update (tmp_update (tmp_update htName _ _ (by decide) (by decide) (by decide) (by decide))
          _ _ (by decide) (by decide) (by decide) (by decide))
            _ _ (by decide) (by decide) (by decide) (by decide)
      have fromTest := stepPayload.trans (call'.trans (advance_sound htest))
      by_cases hPayload : q = 0
      · have hflag : le'.get _t'2 = some (Val.ofBool true) := by
          unfold le'
          rw [PTree.gss, decide_eq_true hPayload]
        rw [List.drop_eq_getElem_cons hlt]
        simp only [List.any_cons, matchEntry, hEq.mp hName, hEq'.mp hPayload,
          beq_self_eq_true, Bool.true_and, Bool.true_or]
        exact fromTest.trans (advance_sound (branch_yes m le' hflag))
      · have hflag : le'.get _t'2 = some (Val.ofBool false) := by
          unfold le'
          rw [PTree.gss, decide_eq_false hPayload]
        have hnext := branch_no m le' i hflag htemps.index
        rw [List.drop_eq_getElem_cons hlt]
        have hem : (es[i].payloadHex == ps) = false := beq_eq_false_iff_ne.mpr (fun h => hPayload (hEq'.mpr h))
        simp only [List.any_cons, matchEntry, hem, Bool.and_false, Bool.false_or]
        exact fromTest.trans ((advance_sound hnext).trans
          (lookupLoop strcmp hr hn hp (i + 1) (by omega) _ (tmp_index htemps)))
    · rw [ite_eq_right hName] at path
      let le' := ((nameTemps le es.length a).set _t'1 (.Vint r)).set _t'2 (Val.ofBool false)
      have hflag : le'.get _t'2 = some (Val.ofBool false) := PTree.gss _ _ _
      have htemps : Temps le' s n p i := tmp_update htName _ _ (by decide) (by decide) (by decide) (by decide)
      have hnext := branch_no m le' i hflag htemps.index
      rw [List.drop_eq_getElem_cons hlt]
      have hem : (es[i].name == ns) = false := beq_eq_false_iff_ne.mpr (fun h => hName (hEq.mpr h))
      simp only [List.any_cons, matchEntry, hem, Bool.false_and, Bool.false_or]
      exact path.trans ((advance_sound (test_name_fail m _)).trans ((advance_sound hnext).trans
        (lookupLoop strcmp hr hn hp (i + 1) (by omega) _ (tmp_index htemps))))
  · rw [ite_eq_right hlt] at guard
    rw [List.drop_eq_nil_of_le (by omega : es.length ≤ i)]
    exact (advance_sound guard).trans (advance_sound holdNoMore)
termination_by es.length - i
decreasing_by all_goals omega

/-- The generated measured-set lookup returns the model Boolean, preserving
all memory. Capacity is the one used by measured_set in Shirudo. -/
theorem measured_holds_refines (strcmp : StrcmpContract) (m : Mem) (s a n p : Address)
    (es : List Entry) (ns ps : List UInt8) (hr : Reading m s a es)
    (hn : n.string m ns) (hp : p.string m ps) :
    Run (.Callstate (.Internal holds) [s.val, n.val, p.val] .Kstop m)
      (.Returnstate (Val.ofBool (Shirudo.Measured.measuredHolds es ns ps)) .Kstop m) :=
  (advance_sound (enter_holds m s n p)).trans
    (by
      have run := lookupLoop strcmp hr hn hp 0 (Nat.zero_le _) _ (enter_temps s n p)
      rw [List.drop_zero] at run
      exact run)

theorem measured_holds_all_prefixes (strcmp : StrcmpContract) (m : Mem) (s a n p : Address)
    (es : List Entry) (ns ps : List UInt8) (hr : Reading m s a es)
    (hn : n.string m ns) (hp : p.string m ps) :
    ∀ t reached, Star (Step2 ge) (.Callstate (.Internal holds) [s.val, n.val, p.val] .Kstop m) t reached →
      t = E0 ∧ Run reached
        (.Returnstate (Val.ofBool (Shirudo.Measured.measuredHolds es ns ps)) .Kstop m) :=
  all_prefixes Measured.prog (measured_holds_refines strcmp m s a n p es ns ps hr hn hp)
    (return_stops ge _ m)

#print axioms measured_holds_refines
end MeasuredRefinement
