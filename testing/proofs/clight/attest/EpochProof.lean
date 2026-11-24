-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import attest_checks
import RefinementSupport
import Shirudo.AttestReplay

open CC ShirudoClight Attest_checks
open CC.Integers (Ptrofs)

namespace EpochProof

set_option maxRecDepth 32768
set_option maxHeartbeats 3000000
open Shirudo.AttestReplay

private abbrev ge := prog.globalenv
private abbrev f := f_verify_epoch
private abbrev verifyTy := Ty.Tstruct _verify noattr
private abbrev parseTy := Ty.Tstruct _parse noattr
private abbrev reporterTy := Ty.Tstruct _reporter noattr
private abbrev strTy := tptr tuchar
private abbrev wide (x : Nat) := Val.Vint (BitVec.ofNat 32 x)
private abbrev stepRun := Steps (SStep ge (FunctionEntry2 ge))

private abbrev off (o : Ptrofs) (n : Int) := Ptrofs.add o (Ptrofs.repr n)
private abbrev ptrAt (b : Block) (o : Ptrofs) (n : Int) := Val.Vptr b (off o n)
private abbrev ptrTy (s : Ident) := tptr (.Tstruct s noattr)
private abbrev field (reg owner member : Ident) (ty : Ty) : Expr :=
  .Efield (.Ederef (.Etempvar reg (ptrTy owner)) (.Tstruct owner noattr)) member ty

private def left : Stmt → Stmt
  | .Ssequence s _ => s
  | _ => .Sskip

private def right : Stmt → Stmt
  | .Ssequence _ s => s
  | _ => .Sskip

private abbrev afterRep := right f.fn_body
private abbrev checks := right afterRep
private abbrev countCheck := left checks
private abbrev secondCheck := right checks
private abbrev readEpoch := left countCheck
private abbrev readInitCount := left (right countCheck)
private abbrev callCount := right (right countCheck)

private abbrev S (s : Stmt) (k : Cont) (t : TempEnv) (m : Mem) :=
  State.State f s k emptyEnv t m

private abbrev temp (v : Val) := (createUndefTemps f.fn_temps).set _v v
private abbrev repAddr (b : Block) (o : Ptrofs) := ptrAt b o 0
private abbrev withRep (b : Block) (o : Ptrofs) :=
  (temp (.Vptr b o)).set _rep (repAddr b o)
private abbrev withParsed (b : Block) (o : Ptrofs) (p : Val) := (withRep b o).set _p p
private abbrev countK := Cont.Kseq secondCheck .Kstop

private abbrev countTy := [tptr reporterTy, tbool, strTy, tuint]
private abbrev countExt := ExtFun.EF_external "report_epoch_count" (mksignature [.Xptr,.Xbool,.Xptr,.Xint] .Xvoid cc_default)
private abbrev countFd := FunDef.External countExt countTy tvoid cc_default
private abbrev countFmt := Genv.symbolAddress ge.genv_genv ___stringlit_1 0

private abbrev statusTy := [tptr reporterTy, tbool, strTy]
private abbrev statusExt := ExtFun.EF_external "report_status" (mksignature [.Xptr,.Xbool,.Xptr] .Xvoid cc_default)
private abbrev statusFd := FunDef.External statusExt statusTy tvoid cc_default
private abbrev statusFmt := Genv.symbolAddress ge.genv_genv ___stringlit_2 0

private def start (m : Mem) (b : Block) (o : Ptrofs) : State :=
  .Callstate (.Internal f) [.Vptr b o] .Kstop m

private theorem set1 (s : Stmt) (id : Ident) (exp : Expr)
    (m : Mem) (k : Cont) (t : TempEnv) (v : Val)
    (he : s = .Sset id exp) (ev : doEvalExpr ge emptyEnv t m exp = some v) :
    stepRun (S s k t m) (S .Sskip k (t.set id v) m) := by
  subst s
  apply Steps.one
  apply doStep_sound
  simp only [doStep, ev]

private theorem eqWord (a b : Nat) (ha : a < 2^32) (hb : b < 2^32) :
    (BitVec.ofNat 32 a == BitVec.ofNat 32 b) = decide (a = b) := by
  by_cases h : a = b
  · simp [h]
  · have hn : BitVec.ofNat 32 a ≠ BitVec.ofNat 32 b := by
      intro q
      apply h
      have eq := congrArg BitVec.toNat q
      simpa [Nat.mod_eq_of_lt ha, Nat.mod_eq_of_lt hb] using eq
    simp [h, hn]

private theorem fieldEval (m : Mem) (t : TempEnv) (reg owner id : Ident) (ty : Ty)
    (b : Block) (o : Ptrofs) (fieldOfs : Int)
    (hreg : t.get reg = some (.Vptr b o))
    (layout : lvalOfField ge (.Tstruct owner noattr) id (.Vptr b o) =
      some (b, off o fieldOfs, .Full)) :
    doEvalExpr ge emptyEnv t m (field reg owner id ty) =
      doDerefLoc ty m b (off o fieldOfs) .Full := by
  have hval : doEvalExpr ge emptyEnv t m (.Ederef
      (.Etempvar reg (ptrTy owner)) (.Tstruct owner noattr)) = some (.Vptr b o) := by
    simp only [doEvalExpr, hreg]
    rfl
  rw [doEvalExpr, hval]
  simp only [typeof, layout]

structure EpochInputs (m : Mem) (b p : Block) (o po : Ptrofs) (st : St) (crc : BitVec 32) (cert : Nat) : Prop where
  parse : Mem.loadv .Mint64 m (ptrAt b o 40) = some (.Vptr p po)
  epoch : Mem.loadv .Mint32 m (ptrAt p po 12772) = some (wide st.epoch)
  total : Mem.loadv .Mint32 m (ptrAt p po 12768) = some (wide st.inits)
  certifyRc : Mem.loadv .Mint32 m (ptrAt b o 1804) = some (.Vint crc)
  haveReset : Mem.loadv .Mbool m (ptrAt p (off po 12776) 385) = some (Val.ofBool st.haveReset)
  resetCount : Mem.loadv .Mint32 m (ptrAt p (off po 12776) 388) = some (wide st.reset)
  certified : Mem.loadv .Mint32 m (ptrAt b (off o 1600) 72) = some (wide cert)

private abbrev countTemps (b p : Block) (o po : Ptrofs) (st : St) :=
  (withParsed b o (.Vptr p po) |>.set _t'6 (wide st.epoch)).set _t'7 (wide st.inits)

private abbrev countCont (b p : Block) (o po : Ptrofs) (st : St) :=
  Cont.Kcall none f emptyEnv (countTemps b p o po st) countK

private theorem enterCount (m : Mem) (b p : Block) (o po : Ptrofs) (st : St)
    (crc : BitVec 32) (cert : Nat) (hm : EpochInputs m b p o po st crc cert)
    (hepoch : st.epoch < 2^32) :
    stepRun (start m b o)
      (.Callstate countFd [repAddr b o, Val.ofBool (decide (st.epoch = 1)), countFmt, wide st.inits]
        (countCont b p o po st) m) := by
  let k := Cont.Kseq checks .Kstop
  let kp := Cont.Kseq (right countCheck) countK
  let kt := Cont.Kseq callCount countK
  have run0 : stepRun (start m b o) (S (left afterRep) k (withRep b o) m) :=
    advance_sound (n := 5) rfl
  have pEval := (fieldEval m (withRep b o) _v _verify _p (tptr parseTy) b o 40 rfl rfl).trans hm.parse
  have run1 := set1 (left afterRep) _p _ m k _ _ rfl pEval
  let t := withParsed b o (.Vptr p po)
  have run2 : stepRun (S .Sskip k t m) (S readEpoch kp t m) :=
    advance_sound (n := 3) rfl
  have eEval := (fieldEval m t _p _parse _inits_epoch tuint p po 12772 rfl rfl).trans hm.epoch
  have run3 := set1 readEpoch _t'6 _ m kp t _ rfl eEval
  let t' := t.set _t'6 (wide st.epoch)
  have run4 : stepRun (S .Sskip kp t' m) (S readInitCount kt t' m) :=
    advance_sound (n := 2) rfl
  have iEval := (fieldEval m t' _p _parse _inits tuint p po 12768 rfl rfl).trans hm.total
  have run5 := set1 readInitCount _t'7 _ m kt t' _ rfl iEval
  let t'' := countTemps b p o po st
  have run6 : stepRun (S .Sskip kt t'' m) (S callCount countK t'' m) :=
    advance_sound (n := 1) rfl
  have eq : (BitVec.ofNat 32 st.epoch == 1) = decide (st.epoch = 1) :=
    eqWord st.epoch 1 hepoch (by decide)
  have call : doStep ge (S callCount countK t'' m) = some
      (E0, .Callstate countFd [repAddr b o, Val.ofBool (decide (st.epoch = 1)), countFmt, wide st.inits]
        (countCont b p o po st) m) := by
    let check := Expr.Ebinop .Oeq (.Etempvar _t'6 tuint)
      (.Econst_int (Integers.Int.repr 1) tint) tint
    have val : doEvalExpr ge emptyEnv t'' m (.Etempvar _t'6 tuint) =
        some (wide st.epoch) := rfl
    have pass : doEvalExpr ge emptyEnv t'' m check =
        some (Val.ofBool (decide (st.epoch = 1))) := by
      rw [doEvalExpr, val]
      change some (Val.ofBool (BitVec.ofNat 32 st.epoch == 1)) = _
      exact congrArg (fun result => some (Val.ofBool result)) eq
    let callTy := Ty.Tfunction countTy tvoid cc_default
    let args := [Expr.Etempvar _rep (tptr reporterTy), check,
      .Evar ___stringlit_1 (tarray tuchar 60), .Etempvar _t'7 tuint]
    have gotArgs : doEvalExprlist ge emptyEnv t'' m args countTy =
        some [repAddr b o, Val.ofBool (decide (st.epoch = 1)), countFmt, wide st.inits] := by
      have simplify (q : Bool) : Cop.semCast (Val.ofBool q) tint tbool m =
          some (Val.ofBool q) := by cases q <;> rfl
      have rep : doEvalExpr ge emptyEnv t'' m (.Etempvar _rep (tptr reporterTy)) =
          some (repAddr b o) := rfl
      have castRep : Cop.semCast (repAddr b o) (tptr reporterTy) (tptr reporterTy) m =
          some (repAddr b o) := rfl
      change doEvalExprlist ge emptyEnv t'' m
        (.Etempvar _rep (tptr reporterTy) :: [check,
          .Evar ___stringlit_1 (tarray tuchar 60), .Etempvar _t'7 tuint])
        (tptr reporterTy :: [tbool, strTy, tuint]) = _
      have cs : Cop.semCast (Val.ofBool (decide (st.epoch = 1)))
          (typeof check) tbool m = some (Val.ofBool (decide (st.epoch = 1))) := simplify _
      simp only [doEvalExprlist, rep, pass, cs, show typeof (.Etempvar _rep (tptr reporterTy))
        = tptr reporterTy from rfl, castRep]
      rfl
    change doStep ge (S (.Scall none (.Evar _report_epoch_count callTy) args) countK t'' m) = _
    have classify : Cop.classifyFun (typeof (.Evar _report_epoch_count callTy)) =
        .f countTy tvoid cc_default := rfl
    have fn : doEvalExpr ge emptyEnv t'' m (.Evar _report_epoch_count callTy) =
        some (Genv.symbolAddress ge.genv_genv _report_epoch_count 0) := rfl
    simp only [doStep, classify, fn, gotArgs]
    rfl
  exact run0.trans (run1.trans (run2.trans (run3.trans (run4.trans
    (run5.trans (run6.trans (Steps.one (doStep_sound _ _ _ _ call))))))))

private def yes : Stmt → Stmt
  | .Sifthenelse _ s _ => s
  | _ => .Sskip

private def no : Stmt → Stmt
  | .Sifthenelse _ _ s => s
  | _ => .Sskip

private abbrev crcCheck := right secondCheck
private abbrev resetChecks := yes crcCheck
private abbrev resetGuard := right (left resetChecks)
private abbrev callReset := right resetChecks
private abbrev resetK := Cont.Kseq callReset .Kstop

private theorem branch (m : Mem) (s a b : Stmt) (exp : Expr) (k : Cont)
    (t : TempEnv) (ok : Bool) (he : s = .Sifthenelse exp a b)
    (ev : doEvalExpr ge emptyEnv t m exp = some (Val.ofBool ok))
    (boolTy : typeof exp = tbool ∨ typeof exp = tint) :
    stepRun (S s k t m) (S (if ok then a else b) k t m) := by
  subst s
  have hyes : Cop.boolVal (Val.ofBool ok) (typeof exp) m = some ok := by
    rcases boolTy with h | h <;> rw [h] <;> cases ok <;> rfl
  apply Steps.one
  apply doStep_sound
  simp only [doStep, ev, hyes]

private abbrev nested (reg owner mid inner id : Ident) (ty : Ty) : Expr :=
  .Efield (field reg owner mid (.Tstruct inner noattr)) id ty

private theorem nestedEval (m : Mem) (t : TempEnv) (reg owner mid inner id : Ident) (ty : Ty)
    (b : Block) (o : Ptrofs) (midOfs leafOfs : Int)
    (hreg : t.get reg = some (.Vptr b o))
    (hmid : lvalOfField ge (.Tstruct owner noattr) mid (.Vptr b o) =
      some (b, off o midOfs, .Full))
    (hfield : lvalOfField ge (.Tstruct inner noattr) id (ptrAt b o midOfs) =
      some (b, off (off o midOfs) leafOfs, .Full)) :
    doEvalExpr ge emptyEnv t m (nested reg owner mid inner id ty) =
      doDerefLoc ty m b (off (off o midOfs) leafOfs) .Full := by
  have hbase : doEvalExpr ge emptyEnv t m (field reg owner mid (.Tstruct inner noattr)) =
      some (ptrAt b o midOfs) := fieldEval m t reg owner mid _ b o _ hreg hmid
  rw [doEvalExpr, hbase]
  simp only [typeof, hfield]

private theorem chooseCertify (m : Mem) (b p : Block) (o po : Ptrofs) (st : St)
    (crc : BitVec 32) (cert : Nat) (hm : EpochInputs m b p o po st crc cert) :
    let t := (countTemps b p o po st).set _t'2 (.Vint crc)
    stepRun (.Returnstate .Vundef (countCont b p o po st) m)
      (S (if crc = 0 then resetChecks else .Sskip) .Kstop t m) := by
  dsimp only
  let before := countTemps b p o po st
  let k := Cont.Kseq crcCheck .Kstop
  let t := before.set _t'2 (.Vint crc)
  have prep : stepRun (.Returnstate .Vundef (countCont b p o po st) m)
      (S (left secondCheck) k before m) := advance_sound (n := 3) rfl
  have read := (fieldEval m before _v _verify _crc tint b o 1804 rfl rfl).trans hm.certifyRc
  have didRead := set1 (left secondCheck) _t'2 _ m k _ _ rfl read
  have next : stepRun (S .Sskip k t m) (S crcCheck .Kstop t m) := advance_sound (n := 1) rfl
  let e := Expr.Ebinop .Oeq (.Etempvar _t'2 tint) (.Econst_int (Integers.Int.repr 0) tint) tint
  have val : doEvalExpr ge emptyEnv t m (.Etempvar _t'2 tint) = some (.Vint crc) := rfl
  have ev : doEvalExpr ge emptyEnv t m e = some (Val.ofBool (decide (crc = 0))) := by
    rw [doEvalExpr, val]
    change some (Val.ofBool (crc == 0)) = _
    have eq : (crc == 0#32) = decide (crc = 0#32) := by
      by_cases hc : crc = 0#32 <;> simp [hc]
    exact congrArg (fun result => some (Val.ofBool result)) eq
  have choose := branch m crcCheck resetChecks .Sskip e .Kstop t _ rfl ev (Or.inr rfl)
  exact prep.trans (didRead.trans (next.trans (by simpa only [decide_eq_true_eq] using choose)))

private theorem resetArguments (m : Mem) (b p : Block) (o po : Ptrofs) (st : St)
    (cert : Nat) (hm : EpochInputs m b p o po st 0 cert)
    (hr : st.reset < 2^32) (hc : cert < 2^32) :
    let t := (countTemps b p o po st).set _t'2 (.Vint 0)
    ∃ t',
      stepRun (S resetChecks .Kstop t m) (S callReset .Kstop t' m) ∧
      t'.get _t'1 = some (Val.ofBool (st.haveReset && decide (st.reset = cert))) ∧
      t'.get _rep = some (repAddr b o) := by
  dsimp only
  let t := (countTemps b p o po st).set _t'2 (.Vint 0)
  let k := Cont.Kseq resetGuard resetK
  let a := left (left resetChecks)
  have prep : stepRun (S resetChecks .Kstop t m) (S a k t m) :=
    advance_sound (n := 2) rfl
  have ev := (nestedEval m t _p _parse _init _init_record _have_reset_count tbool
    p po 12776 385 rfl rfl rfl).trans hm.haveReset
  have read := set1 a _t'3 _ m k t _ rfl ev
  let t' := t.set _t'3 (Val.ofBool st.haveReset)
  have next : stepRun (S .Sskip k t' m) (S resetGuard resetK t' m) :=
    advance_sound (n := 1) rfl
  have sel := branch m resetGuard (yes resetGuard) (no resetGuard)
    (.Etempvar _t'3 tbool) resetK t' st.haveReset rfl (PTree.gss _ _ _) (Or.inl rfl)
  have sofar := prep.trans (read.trans (next.trans sel))
  cases hb : st.haveReset with
  | false =>
    have tail : stepRun (S (no resetGuard) resetK t' m)
        (S callReset .Kstop (t'.set _t'1 (Val.ofBool false)) m) :=
      advance_sound (n := 2) rfl
    rw [hb] at sofar
    exact ⟨_, sofar.trans tail, PTree.gss _ _ _, rfl⟩
  | true =>
    let arm := yes resetGuard
    let ka := Cont.Kseq (right arm) resetK
    let kb := Cont.Kseq (right (right arm)) resetK
    let ta := t'.set _t'4 (wide st.reset)
    let tb := ta.set _t'5 (wide cert)
    have s0 : stepRun (S arm resetK t' m) (S (left arm) ka t' m) :=
      advance_sound (n := 1) rfl
    have e1 := (nestedEval m t' _p _parse _init _init_record _reset_count tuint p po 12776 388 rfl rfl rfl).trans hm.resetCount
    have s1 := set1 (left arm) _t'4 _ m ka t' _ rfl e1
    have s2 : stepRun (S .Sskip ka ta m) (S (left (right arm)) kb ta m) :=
      advance_sound (n := 2) rfl
    have e2 := (nestedEval m ta _v _verify _certify _tpm_attest _reset_count tuint b o 1600 72 rfl rfl rfl).trans hm.certified
    have s3 := set1 (left (right arm)) _t'5 _ m kb ta _ rfl e2
    have s4 : stepRun (S .Sskip kb tb m) (S (right (right arm)) resetK tb m) :=
      advance_sound (n := 1) rfl
    let cmp := Expr.Ebinop .Oeq (.Etempvar _t'4 tuint) (.Etempvar _t'5 tuint) tint
    have leftVal : doEvalExpr ge emptyEnv tb m (.Etempvar _t'4 tuint) = some (wide st.reset) := rfl
    have rightVal : doEvalExpr ge emptyEnv tb m (.Etempvar _t'5 tuint) = some (wide cert) := rfl
    have eval : doEvalExpr ge emptyEnv tb m cmp = some (Val.ofBool (decide (st.reset = cert))) := by
      rw [doEvalExpr, leftVal, rightVal]
      change some (Val.ofBool (BitVec.ofNat 32 st.reset == BitVec.ofNat 32 cert)) = _
      rw [eqWord st.reset cert hr hc]
    have cast : doEvalExpr ge emptyEnv tb m (.Ecast cmp tbool) =
        some (Val.ofBool (decide (st.reset = cert))) := by
      rw [doEvalExpr, eval]
      cases decide (st.reset = cert) <;> rfl
    have s5 := set1 (right (right arm)) _t'1 _ m resetK tb _ rfl cast
    have s6 : stepRun (S .Sskip resetK (tb.set _t'1 (Val.ofBool (decide (st.reset = cert)))) m)
        (S callReset .Kstop (tb.set _t'1 (Val.ofBool (decide (st.reset = cert)))) m) :=
      advance_sound (n := 1) rfl
    refine ⟨tb.set _t'1 (Val.ofBool (decide (st.reset = cert))), ?_, ?_, rfl⟩
    · rw [hb] at sofar
      exact sofar.trans (s0.trans (s1.trans (s2.trans (s3.trans (s4.trans (s5.trans s6))))))
    · exact PTree.gss _ _ _

private abbrev statusCont (t : TempEnv) := Cont.Kcall none f emptyEnv t .Kstop

private theorem enterStatus (m : Mem) (t : TempEnv) (b : Block) (o : Ptrofs) (ok : Bool)
    (hb : t.get _t'1 = some (Val.ofBool ok)) (hr : t.get _rep = some (repAddr b o)) :
    stepRun (S callReset .Kstop t m)
      (.Callstate statusFd [repAddr b o, Val.ofBool ok, statusFmt] (statusCont t) m) := by
  let ty := Ty.Tfunction statusTy tvoid cc_default
  let fn := Expr.Evar _report_status ty
  let args := [Expr.Etempvar _rep (tptr reporterTy), .Etempvar _t'1 tbool,
    .Evar ___stringlit_2 (Ty.Tarray tuchar 58 noattr)]
  have hfn : doEvalExpr ge emptyEnv t m fn =
      some (Genv.symbolAddress ge.genv_genv _report_status 0) := rfl
  have hclass : Cop.classifyFun (typeof fn) = .f statusTy tvoid cc_default := rfl
  have hp : doEvalExprlist ge emptyEnv t m args statusTy =
      some [repAddr b o, Val.ofBool ok, statusFmt] := by
    simp only [args, doEvalExprlist, doEvalExpr, hr, hb, typeof]
    cases ok <;> rfl
  apply Steps.one
  apply doStep_sound
  change doStep ge (S (.Scall none fn args) .Kstop t m) = _
  simp only [doStep, hfn, hclass, hp]
  rfl

private theorem callReport (m mr : Mem) (ef : ExtFun) (ts : List Ty) (args : List Val)
    (k : Cont) (h : externalCall ef ge.genv_genv.toSenv args m E0 .Vundef mr) :
    stepRun (.Callstate (.External ef ts tvoid cc_default) args k m)
      (.Returnstate .Vundef k mr) :=
  Steps.one (Step.external_function _ _ _ _ _ _ _ _ _ _ h)

/-- The reporting adapters may update the reporter. The count report must
preserve the verifier inputs subsequently used by the reset-count check. -/
structure ReporterContract : Prop where
  count : ∀ m b p o po st crc cert, EpochInputs m b p o po st crc cert →
    ∃ mr, EpochInputs mr b p o po st crc cert ∧
      externalCall countExt ge.genv_genv.toSenv
        [repAddr b o, Val.ofBool (decide (st.epoch = 1)), countFmt, wide st.inits] m E0 .Vundef mr
  reset : ∀ m b o ok, ∃ mr, externalCall statusExt ge.genv_genv.toSenv
    [repAddr b o, Val.ofBool ok, statusFmt] m E0 .Vundef mr

/-- The epoch check reports the model's epoch predicate. On successful TPM
certification it also reports the model's reset-count predicate, then returns. -/
theorem verifyEpochRefines (m : Mem) (b p : Block) (o po : Ptrofs) (st : St)
    (crc : BitVec 32) (cert : Nat) (hm : EpochInputs m b p o po st crc cert)
    (he : st.epoch < 2^32) (hr : st.reset < 2^32) (hc : cert < 2^32)
    (report : ReporterContract) :
    let first := State.Callstate countFd
      [repAddr b o, Val.ofBool (decide (st.epoch = 1)), countFmt, wide st.inits]
      (countCont b p o po st) m
    stepRun (start m b o) first ∧
      ∃ mf, stepRun first (.Returnstate .Vundef .Kstop mf) ∧
        (crc = 0 → ∃ mr t,
          let second := State.Callstate statusFd
            [repAddr b o, Val.ofBool (st.haveReset && decide (st.reset = cert)), statusFmt]
            (statusCont t) mr
          stepRun first second ∧ stepRun second (.Returnstate .Vundef .Kstop mf)) := by
  dsimp only
  refine ⟨enterCount m b p o po st crc cert hm he, ?_⟩
  obtain ⟨mr, fields, call⟩ := report.count m b p o po st crc cert hm
  have before := callReport m mr countExt countTy _ (countCont b p o po st) call
  have next := chooseCertify mr b p o po st crc cert fields
  by_cases hcrc : crc = 0
  · subst crc
    obtain ⟨t, steps, ok, addr⟩ := resetArguments mr b p o po st cert fields hr hc
    have enter := enterStatus mr t b o _ ok addr
    rw [ite_eq_left rfl] at next
    have middle := before.trans (next.trans (steps.trans enter))
    obtain ⟨mf, endcall⟩ := report.reset mr b o (st.haveReset && decide (st.reset = cert))
    have exit := callReport mr mf statusExt statusTy _ (statusCont t) endcall
    have tail : stepRun (.Returnstate .Vundef (statusCont t) mf) (.Returnstate .Vundef .Kstop mf) :=
      advance_sound (n := 2) rfl
    exact ⟨mf, middle.trans (exit.trans tail), fun _ => ⟨mr, t, middle, exit.trans tail⟩⟩
  · rw [ite_eq_right hcrc] at next
    have tail : stepRun (S .Sskip .Kstop ((countTemps b p o po st).set _t'2 (.Vint crc)) mr)
        (.Returnstate .Vundef .Kstop mr) := advance_sound (n := 1) rfl
    exact ⟨mr, before.trans (next.trans tail), fun h => (hcrc h).elim⟩

#print axioms verifyEpochRefines

end EpochProof
