-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import LineContracts

open CC ShirudoClight Eventlog_line
open CC.Integers (Ptrofs)

namespace EventlogLine
open Shirudo.EventlogRecord

set_option maxRecDepth 32768
set_option maxHeartbeats 5000000
set_option pp.maxSteps 70

private def yes : Stmt → Stmt
  | .Sifthenelse _ s _ => s
  | _ => .Sskip

private def no : Stmt → Stmt
  | .Sifthenelse _ _ s => s
  | _ => .Sskip

private abbrev initK : Cont := .Kseq afterInit .Kstop
private abbrev doInit := yes initBranch
private abbrev initCallK : Cont :=
  .Kseq (right (left doInit)) (.Kseq (right doInit) initK)
private abbrev parseK : Cont := .Kseq (right (left afterInit)) (.Kseq (right afterInit) .Kstop)
private abbrev afterParse := right afterInit
private abbrev classBranch := left (right afterParse)
private abbrev afterClass := right (right afterParse)
private abbrev classK : Cont := .Kseq (right classBranch) (.Kseq afterClass .Kstop)
private abbrev seenBranch := left afterClass
private abbrev doEvent := right afterClass
private abbrev seenK : Cont := .Kseq doEvent .Kstop
private abbrev eventK : Cont := .Kseq (right doEvent) .Kstop

private abbrev cbTemp (t : TempEnv) (c : Callback) (fn data : Ident) :=
  (t.set fn c.ptr).set data c.data

private theorem setEval (e : Env) (t : TempEnv) (k : Cont) (m : Mem)
    (id : Ident) (expr : Expr) (v : Val)
    (h : doEvalExpr ge e t m expr = some v) :
    Run (S e t (.Sset id expr) k m) (S e (t.set id v) .Sskip k m) := by
  exact Steps.one (doStep_sound _ _ _ _ (by simp only [doStep, h]))

private theorem branch (e : Env) (t : TempEnv) (k : Cont) (m : Mem)
    (expr : Expr) (v : Val) (ifYes ifNo : Stmt) (b : Bool)
    (h : doEvalExpr ge e t m expr = some v)
    (hb : Cop.boolVal v (typeof expr) m = some b) :
    Run (S e t (.Sifthenelse expr ifYes ifNo) k m)
      (S e t (if b then ifYes else ifNo) k m) := by
  exact Steps.one (doStep_sound _ _ _ _ (by simp only [doStep, h, hb]))

private theorem bool_status (m : Mem) (r : Status) :
    Cop.boolVal (.Vint r) tint m = some (decide (r ≠ 0)) := by
  change some (!(r == (0 : BitVec 32))) = _
  have same : (r == (0 : BitVec 32)) = decide (r = 0) := by
    apply Bool.eq_iff_iff.mpr
    rw [beq_iff_eq, decide_eq_true_eq]
  rw [same]
  simp

private theorem classTest (e : Env) (t : TempEnv) (m : Mem) (ok : Bool) :
    Run (.Returnstate (Val.ofBool ok) (.Kcall (some _t'5) f e t classK) m)
      (S e (t.set _t'5 (Val.ofBool ok))
        (if ok then no (right classBranch) else yes (right classBranch))
        (.Kseq afterClass .Kstop) m) := by
  let u := t.set _t'5 (Val.ofBool ok)
  let k := Cont.Kseq afterClass .Kstop
  let cond := Expr.Eunop .Onotbool (.Etempvar _t'5 tbool) tint
  have prep : Run (.Returnstate (Val.ofBool ok) (.Kcall (some _t'5) f e t classK) m)
      (S e u (right classBranch) k m) := advance_sound (n := 2) rfl
  have read : doEvalExpr ge e u m cond = some (Val.ofBool (!ok)) := by
    simp only [cond, doEvalExpr, u, PTree.gss]
    cases ok <;> rfl
  have path := branch e u k m cond _ (yes (right classBranch)) (no (right classBranch)) (!ok)
    read (by cases ok <;> rfl)
  change Run (S e u (right classBranch) k m) _ at path
  exact prep.trans (by cases ok <;> exact path)

private def Exits (e : Env) (m : Mem) (r : Status) (src : State) : Prop :=
  ∃ mf, Run src (.Returnstate (.Vint r) .Kstop mf) ∧
    Mem.freeList m (blocksOfEnv ge.genv_cenv e) = some mf

private theorem endRun (e : Env) (t : TempEnv) (k : Cont) (m : Mem) (r : Status) (expr : Expr)
    (he : doEvalExpr ge e t m expr = some (.Vint r))
    (ht : typeof expr = tint) (hk : callCont k = .Kstop) (live : Live e m) :
    Exits e m r (S e t (.Sreturn (some expr)) k m) := by
  obtain ⟨mf, fre⟩ := live
  refine ⟨mf, Steps.one (doStep_sound _ _ _ _ ?_), fre⟩
  have hc : Cop.semCast (.Vint r) tint f.fn_return m = some (.Vint r) := rfl
  simp only [doStep, he, ht, hc, fre, hk]

-- Use reduction for the stretches between reads, calls, and returns.
local macro "walk" : tactic =>
  `(tactic| repeat first
    | exact Steps.refl _
    | refine Steps.step _ _ _ (doStep_sound _ _ _ _ (by
        first | rfl | simp only [doStep, doEvalExpr, PTree.gss] <;> rfl)) ?_)

private theorem atInit (a : Args) (e : Env) (m : Mem) (c : Callback)
    (cb : CallbackAt c m a) (link : CallbackLinked c) :
    Run (entryState a true e m)
      (.Callstate c.fn (eventArgs a c .init)
        (.Kcall (some _t'2) f e (cbTemp (setupTemps a true) c _t'12 _t'13) initCallK) m) := by
  let t := setupTemps a true
  let k : Cont := .Kseq (right (left (left doInit))) initCallK
  let kd : Cont := .Kseq (right (right (left (left doInit)))) initCallK
  have h1 : Run (entryState a true e m) (S e t (left (left (left doInit))) k m) := by walk
  have h2 : Run (S e t (left (left (left doInit))) k m)
      (S e (t.set _t'12 c.ptr) .Sskip k m) :=
    setEval e t k m _t'12 (ctxField _cb (tptr cbTy)) c.ptr (by
      change Mem.loadv .Mint64 m (ptrAt a.context a.offset 0) = _
      exact cb.1)
  have h3 : Run (S e (t.set _t'12 c.ptr) .Sskip k m)
      (S e (t.set _t'12 c.ptr) (left (right (left (left doInit)))) kd m) := by walk
  have h4 : Run (S e (t.set _t'12 c.ptr) (left (right (left (left doInit)))) kd m)
      (S e (cbTemp t c _t'12 _t'13) .Sskip kd m) :=
    setEval e _ kd m _t'13 (ctxField _ctx voidPtr) c.data (by
      change Mem.loadv .Mint64 m (ptrAt a.context a.offset 8) = _
      exact cb.2.1)
  have h5 : Run (S e (cbTemp t c _t'12 _t'13) .Sskip kd m)
      (S e (cbTemp t c _t'12 _t'13) (right (right (left (left doInit)))) initCallK m) := by walk
  have h6 : Run (S e (cbTemp t c _t'12 _t'13) (right (right (left (left doInit)))) initCallK m)
      (.Callstate c.fn (eventArgs a c .init) (.Kcall (some _t'2) f e (cbTemp t c _t'12 _t'13) initCallK) m) := by
    apply Steps.one
    apply doStep_sound
    let u := cbTemp t c _t'12 _t'13
    let z := Expr.Ecast (.Econst_int 0 tint) voidPtr
    let args := [Expr.Econst_int 0 tint, z, z, .Etempvar _t'13 voidPtr]
    change doStep ge (S e u (.Scall (some _t'2) (.Etempvar _t'12 (tptr cbTy)) args) initCallK m) = _
    have argsEval : doEvalExprlist ge e u m args cbArgs = some (eventArgs a c .init) := by
      have data : doEvalExpr ge e u m (.Etempvar _t'13 voidPtr) = some c.data := rfl
      simp only [args, doEvalExprlist, data, typeof, cb.2.2]
      rfl
    have classify : Cop.classifyFun (tptr cbTy) = .f cbArgs tint cc_default := rfl
    have fn : doEvalExpr ge e u m (.Etempvar _t'12 (tptr cbTy)) = some c.ptr := rfl
    simp only [doStep, typeof, classify, fn, argsEval, link.1, link.2, ite_true]
    rfl
  exact h1.trans (h2.trans (h3.trans (h4.trans (h5.trans h6))))

private theorem returnInit (a : Args) (e : Env) (m : Mem) (c : Callback) (rc : Status) :
    let t := (cbTemp (setupTemps a true) c _t'12 _t'13 |>.set _t'2 (.Vint rc)).set _ret (.Vint rc)
    let gate := right doInit
    Run (.Returnstate (.Vint rc)
      (.Kcall (some _t'2) f e (cbTemp (setupTemps a true) c _t'12 _t'13) initCallK) m)
      (S e t (if rc = 0 then no gate else yes gate) initK m) := by
  dsimp only
  let t := (cbTemp (setupTemps a true) c _t'12 _t'13 |>.set _t'2 (.Vint rc)).set _ret (.Vint rc)
  let k := right doInit
  have prep : Run (.Returnstate (.Vint rc)
      (.Kcall (some _t'2) f e (cbTemp (setupTemps a true) c _t'12 _t'13) initCallK) m)
      (S e t k initK m) := by walk
  have test := branch e t initK m (.Etempvar _ret tint) (.Vint rc) (yes k) (no k) _ (PTree.gss _ _ _)
    (bool_status m rc)
  change Run (S e t k initK m) _ at test
  exact prep.trans (by simpa [ite_not] using test)

private theorem atParse (a : Args) (e : Env) (m : Mem) (t : TempEnv)
    (shape : ∃ base, e = (allocate base).1)
    (input : ∃ b o, a.input = .Vptr b o)
    (line : t.get _line = some a.input) (len : t.get _len = some (.Vlong a.len)) :
    Run (S e t (.Sskip) initK m)
      (.Callstate jsonFd [a.input, .Vlong a.len, localPtr e _f, .Vlong 3]
        (.Kcall (some _t'4) f e t parseK) m) := by
  have prep : Run (S e t .Sskip initK m) (S e t (left (left afterInit)) parseK m) := by walk
  apply prep.trans
  apply Steps.one
  apply doStep_sound
  obtain ⟨base, rfl⟩ := shape
  obtain ⟨ib, io, hi⟩ := input
  let e := (allocate base).1
  change doStep ge (S e t (.Scall (some _t'4)
    (.Evar _json_parse (.Tfunction jsonArgs tint cc_default))
    [.Etempvar _line strTy, .Etempvar _len tulong, .Evar _f (tarray fieldTy 3),
     .Ebinop .Odiv (.Esizeof (tarray fieldTy 3) tulong) (.Esizeof fieldTy tulong) tulong])
    parseK m) = _
  have args : doEvalExprlist ge e t m
      [.Etempvar _line strTy, .Etempvar _len tulong, .Evar _f (tarray fieldTy 3),
       .Ebinop .Odiv (.Esizeof (tarray fieldTy 3) tulong) (.Esizeof fieldTy tulong) tulong]
        jsonArgs = some [a.input, .Vlong a.len, localPtr e _f, .Vlong 3] := by
    simp only [doEvalExprlist, doEvalExpr, line, len, hi]
    rfl
  rw [doStep]
  have fn : doEvalExpr ge e t m (.Evar _json_parse (.Tfunction jsonArgs tint cc_default)) =
      some (Genv.symbolAddress ge.genv_genv _json_parse 0) := rfl
  simp only [typeof, Cop.classifyFun, fn, args]
  rfl


private abbrev parseGate := right (left afterInit)
private abbrev parseError := yes parseGate
private abbrev errorGate := right (left parseError)

private theorem parseTest (e : Env) (t : TempEnv) (m : Mem) (rc : Status) :
    let t' := t.set _t'4 (.Vint rc)
    Run (.Returnstate (.Vint rc) (.Kcall (some _t'4) f e t parseK) m)
      (S e t' (if rc = 0 then no parseGate else parseError) (.Kseq afterParse .Kstop) m) := by
  dsimp only
  have h : Run (.Returnstate (.Vint rc) (.Kcall (some _t'4) f e t parseK) m)
      (S e (t.set _t'4 (.Vint rc)) parseGate (.Kseq afterParse .Kstop) m) := by walk
  have test := branch e (t.set _t'4 (.Vint rc)) (.Kseq afterParse .Kstop) m
    (.Etempvar _t'4 tint) (.Vint rc) parseError (no parseGate) _ (PTree.gss _ _ _)
    (bool_status m rc)
  change Run (S e (t.set _t'4 (.Vint rc)) parseGate (.Kseq afterParse .Kstop) m) _ at test
  exact h.trans (by simpa [ite_not] using test)

private theorem parseErrorReturn (a : Args) (e : Env) (t : TempEnv) (m : Mem) (rc : Status)
    (hu : t.get _u = some a.contextPtr) (saved : SavedAt m a rc) (live : Live e m) :
    Exits e m (if rc = 0 then invalid else rc) (S e t parseError (.Kseq afterParse .Kstop) m) := by
  let k : Cont := .Kseq afterParse .Kstop
  let k' : Cont := .Kseq (right parseError) k
  let k'' : Cont := .Kseq errorGate k'
  let t' := t.set _t'10 (.Vint rc)
  have hRead (u : TempEnv) (h : u.get _u = some a.contextPtr) :
      doEvalExpr ge e u m (ctxField _ret tint) = some (.Vint rc) := by
    simp only [doEvalExpr, h]
    exact saved
  have h1 : Run (S e t parseError k m) (S e t (left (left parseError)) k'' m) := by walk
  have h2 : Run (S e t (left (left parseError)) k'' m) (S e t' .Sskip k'' m) :=
    setEval e t k'' m _t'10 (ctxField _ret tint) (.Vint rc) (hRead t hu)
  have h3 : Run (S e t' .Sskip k'' m) (S e t' errorGate k' m) := by walk
  have test := branch e t' k' m (.Etempvar _t'10 tint) (.Vint rc)
    (yes errorGate) (no errorGate) _ (PTree.gss _ _ _) (bool_status m rc)
  change Run (S e t' errorGate k' m) _ at test
  have path : Run (S e t parseError k m)
      (S e t' (if rc = 0 then no errorGate else yes errorGate) k' m) :=
    h1.trans (h2.trans (h3.trans (by simpa [ite_not] using test)))
  by_cases hzero : rc = 0
  · rw [ite_eq_left hzero] at path ⊢
    let out := t'.set _t'3 (.Vint invalid)
    have h : Run (S e t' (no errorGate) k' m) (S e out (right parseError) k m) := by walk
    obtain ⟨mf, ret, freed⟩ := endRun e out k m invalid (.Etempvar _t'3 tint) (PTree.gss _ _ _) rfl rfl live
    exact ⟨mf, path.trans (h.trans ret), freed⟩
  · rw [ite_eq_right hzero] at path ⊢
    let more : Cont := .Kseq (right (yes errorGate)) k'
    let out := t'.set _t'11 (.Vint rc)
    have h4 : Run (S e t' (yes errorGate) k' m)
        (S e t' (left (yes errorGate)) more m) := by walk
    have h5 : Run (S e t' (left (yes errorGate)) more m) (S e out .Sskip more m) :=
      setEval e t' more m _t'11 (ctxField _ret tint) (.Vint rc)
        (hRead t' ((PTree.gso _ _ _ _ (by decide)).trans hu))
    let final := out.set _t'3 (.Vint rc)
    have next : Run (S e out .Sskip more m) (S e out (right (yes errorGate)) k' m) := by walk
    let expr := Expr.Ecast (.Etempvar _t'11 tint) tint
    have get : doEvalExpr ge e out m expr = some (.Vint rc) := by
      simp only [expr, doEvalExpr, out, PTree.gss]
      rfl
    have assign := setEval e out k' m _t'3 expr _ get
    have h6 : Run (S e out .Sskip more m) (S e final (right parseError) k m) :=
      next.trans (assign.trans (by walk))
    obtain ⟨mf, ret, freed⟩ := endRun e final k m rc (.Etempvar _t'3 tint) (PTree.gss _ _ _) rfl rfl live
    exact ⟨mf, path.trans (h4.trans (h5.trans (h6.trans ret))), freed⟩

private theorem initSuccess (e : Env) (t : TempEnv) (m : Mem)
    (init : t.get _is_init = some (Val.ofBool true)) (live : Live e m) :
    Exits e m 0 (S e t .Sskip (.Kseq afterParse .Kstop) m) := by
  let k : Cont := .Kseq (right afterParse) .Kstop
  have p : Run (S e t .Sskip (.Kseq afterParse .Kstop) m) (S e t (left afterParse) k m) := by walk
  have choose := branch e t k m (.Etempvar _is_init tbool) (Val.ofBool true)
    (yes (left afterParse)) (no (left afterParse)) true init rfl
  obtain ⟨mf, ret, freed⟩ := endRun e t k m 0 (.Econst_int 0 tint) rfl rfl rfl live
  exact ⟨mf, p.trans (choose.trans ret), freed⟩

private theorem atClass (base m : Mem) (t : TempEnv)
    (init : t.get _is_init = some (Val.ofBool false)) :
    let e := (allocate base).1
    Run (S e t .Sskip (.Kseq afterParse .Kstop) m)
      (.Callstate classFd [localPtr e _type, localPtr e _payload_type, localPtr e _load]
        (.Kcall (some _t'5) f e t classK) m) := by
  let e := (allocate base).1
  let k : Cont := .Kseq (right afterParse) .Kstop
  have p : Run (S e t .Sskip (.Kseq afterParse .Kstop) m) (S e t (left afterParse) k m) := by walk
  have choose := branch e t k m (.Etempvar _is_init tbool) (Val.ofBool false)
    (yes (left afterParse)) (no (left afterParse)) false init rfl
  exact p.trans (choose.trans (by walk))

private theorem unknownReturn (e : Env) (m : Mem) (t : TempEnv) (live : Live e m) :
    Exits e m 0 (.Returnstate (Val.ofBool false) (.Kcall (some _t'5) f e t classK) m) := by
  let t' := t.set _t'5 (Val.ofBool false)
  have h : Run (.Returnstate (Val.ofBool false) (.Kcall (some _t'5) f e t classK) m)
      (S e t' (yes (right classBranch)) (.Kseq afterClass .Kstop) m) := classTest e t m false
  obtain ⟨mf, ret, freed⟩ := endRun e t' (.Kseq afterClass .Kstop) m 0 (.Econst_int 0 tint) rfl rfl rfl live
  exact ⟨mf, h.trans ret, freed⟩

private theorem atSeen (base m : Mem) (t : TempEnv) (st : Top)
    (seen : SeenAt m (allocate base).1 st) :
    let e := (allocate base).1
    let t' := (t.set _t'5 (Val.ofBool true)).set _t'9 (Val.ofBool st.upatchSeen)
    Run (.Returnstate (Val.ofBool true) (.Kcall (some _t'5) f e t classK) m)
      (S e t' (right seenBranch) seenK m) := by
  let e := (allocate base).1
  let t' := t.set _t'5 (Val.ofBool true)
  let k := seenK
  let k' : Cont := .Kseq (right seenBranch) k
  have h : Run (.Returnstate (Val.ofBool true) (.Kcall (some _t'5) f e t classK) m)
      (S e t' (left seenBranch) k' m) := (classTest e t m true).trans (by walk)
  let expr := Expr.Efield (.Ederef (.Ebinop .Oadd (.Evar _f (tarray fieldTy 3))
    (.Econst_int 2 tint) (tptr fieldTy)) fieldTy) _seen tint
  have load := setEval e t' k' m _t'9 expr (Val.ofBool st.upatchSeen)
    (show Mem.loadv .Mint32 m (localPtr e _f 144) = some _ from seen)
  exact h.trans (load.trans (by walk))

private theorem missingReturn (e : Env) (m : Mem) (t : TempEnv)
    (seen : t.get _t'9 = some (Val.ofBool false)) (live : Live e m) :
    Exits e m invalid (S e t (right seenBranch) seenK m) := by
  let cond := Expr.Eunop .Onotbool (.Etempvar _t'9 tint) tint
  have pass : doEvalExpr ge e t m cond = some (Val.ofBool true) := by
    simp only [cond, doEvalExpr, seen]
    rfl
  have h := branch e t seenK m cond _ (yes (right seenBranch)) (no (right seenBranch)) true pass rfl
  obtain ⟨mf, ret, freed⟩ := endRun e t seenK m invalid
    (.Eunop .Oneg (.Econst_int 22 tint) tint) rfl rfl rfl live
  exact ⟨mf, h.trans ret, freed⟩

private abbrev eventCode (load : Bool) : Status := if load then 1 else 2
private abbrev eventTemps (t : TempEnv) (load : Bool) :=
  t |>.set _t'8 (Val.ofBool load) |>.set _t'6 (.Vint (eventCode load))

private theorem atMember (base m : Mem) (a : Args) (t : TempEnv) (load : Bool)
    (seen : t.get _t'9 = some (Val.ofBool true)) (hu : t.get _u = some a.contextPtr)
    (dir : Mem.loadv .Mbool m (localPtr (allocate base).1 _load) = some (Val.ofBool load))
    (link : FunctionSymbol ge _upatches_member memberFd) :
    let e := (allocate base).1
    Run (S e t (right seenBranch) seenK m)
      (.Callstate memberFd [a.contextPtr, .Vint (eventCode load)]
        (.Kcall (some _t'7) f e (eventTemps t load) eventK) m) := by
  let e := (allocate base).1
  let cond := Expr.Eunop .Onotbool (.Etempvar _t'9 tint) tint
  have pass : doEvalExpr ge e t m cond = some (Val.ofBool false) := by
    simp only [cond, doEvalExpr, seen]
    rfl
  have h := branch e t seenK m cond _ (yes (right seenBranch)) (no (right seenBranch)) false pass rfl
  let group := left (left doEvent)
  let code := right group
  let headK : Cont := .Kseq (right (left doEvent)) eventK
  let readK : Cont := .Kseq code headK
  have prep : Run (S e t (no (right seenBranch)) seenK m)
      (S e t (left group) readK m) := by walk
  let readRegs := t.set _t'8 (Val.ofBool load)
  have read := setEval e t readK m _t'8 (.Evar _load tbool) (Val.ofBool load) dir
  have gate : Run (S e readRegs .Sskip readK m) (S e readRegs code headK m) := by walk
  have choose := branch e readRegs headK m (.Etempvar _t'8 tbool) (Val.ofBool load)
    (yes code) (no code) load (PTree.gss _ _ _) (by cases load <;> rfl)
  let regs := eventTemps t load
  let target := Expr.Evar _upatches_member (.Tfunction CanonicalMemberProof.args tint cc_default)
  let args := [Expr.Etempvar _u (tptr contextTy), Expr.Etempvar _t'6 tint]
  have ready : Run (S e readRegs (if load then yes code else no code) headK m)
      (S e regs (.Scall (some _t'7) target args) eventK m) := by cases load <;> walk
  obtain ⟨_, fn, found⟩ := link.eval e regs m (by rfl) CanonicalMemberProof.args tint cc_default
  have hargs : doEvalExprlist ge e regs m args CanonicalMemberProof.args =
      some [a.contextPtr, .Vint (eventCode load)] := by
    have hu' : regs.get _u = some a.contextPtr :=
      (PTree.gso _ _ _ _ (by decide)).trans ((PTree.gso _ _ _ _ (by decide)).trans hu)
    have hc : regs.get _t'6 = some (.Vint (eventCode load)) := PTree.gss _ _ _
    simp only [args, doEvalExprlist, doEvalExpr, hu', hc]
    rfl
  have called : Run (S e regs (.Scall (some _t'7) target args) eventK m)
      (.Callstate memberFd [a.contextPtr, .Vint (eventCode load)]
        (.Kcall (some _t'7) f e regs eventK) m) :=
    Steps.one (doStep_sound _ _ _ _ (callStep (by rfl) fn hargs found rfl))
  exact h.trans (prep.trans (read.trans (gate.trans (choose.trans (ready.trans called)))))

private theorem eventReturn (e : Env) (t : TempEnv) (m : Mem) (rc : Status) (live : Live e m) :
    Exits e m rc (.Returnstate (.Vint rc) (.Kcall (some _t'7) f e t eventK) m) := by
  let t' := t.set _t'7 (.Vint rc)
  have h : Run (.Returnstate (.Vint rc) (.Kcall (some _t'7) f e t eventK) m)
      (S e t' (right doEvent) .Kstop m) := by walk
  obtain ⟨mf, ret, fre⟩ := endRun e t' .Kstop m rc (.Etempvar _t'7 tint) (PTree.gss _ _ _) rfl rfl live
  exact ⟨mf, h.trans ret, fre⟩

/-- The callback history is observed immediately before the line releases
its stack. The terminal Clight memory includes that release. -/
def Matches (obs : Observation) (e : Env) (src : State) (out : Delivery) : Prop :=
  ∃ mf beforeFree, Run src (.Returnstate (.Vint out.status) .Kstop mf) ∧
    obs beforeFree out.attempted ∧
    Mem.freeList beforeFree (blocksOfEnv ge.genv_cenv e) = some mf

private theorem Matches.prepend {obs e src mid out}
    (path : Run src mid) (h : Matches obs e mid out) : Matches obs e src out := by
  obtain ⟨mf, owned, run, obs, free⟩ := h
  exact ⟨mf, owned, path.trans run, obs, free⟩

private theorem Exits.matches {obs e m r src} (h : Exits e m r src) (prior : List Shirudo.Measured.Event)
    (ho : obs m prior) : Matches obs e src ⟨prior, r⟩ := by
  obtain ⟨mf, ran, free⟩ := h
  exact ⟨mf, m, ran, ho, free⟩

private theorem not_nextblock {m : Mem} {b : Block} {o : CC.Z}
    (h : Mem.perm m b o .Cur .Freeable = true) : b ≠ m.nextblock := by
  intro eq
  have bound := Mem.perm_valid_block m b o .Cur .Freeable h
  rw [eq, Positive.lt_iff] at bound
  exact Nat.lt_irrefl _ bound

private theorem freeList_under_frame {m m' mf : Mem} {slots : List (Block × CC.Z × CC.Z)}
    (h : Mem.freeList m slots = some mf)
    (keep : ∀ b o, Mem.perm m b o .Cur .Freeable = true →
      (∃ lo hi, (b, lo, hi) ∈ slots) → Mem.perm m' b o .Cur .Freeable = true) :
    ∃ mf', Mem.freeList m' slots = some mf' := by
  induction slots generalizing m m' with
  | nil => exact ⟨m', rfl⟩
  | cons slot tail ih =>
    obtain ⟨b, lo, hi⟩ := slot
    cases hf : Mem.free m b lo hi with
    | none => simp [Mem.freeList, hf] at h
    | some mid =>
      have freeable : Mem.rangePerm m b lo hi .Cur .Freeable = true := by
        unfold Mem.free at hf
        split at hf
        · assumption
        · contradiction
      have freeable' : Mem.rangePerm m' b lo hi .Cur .Freeable = true := by
        apply Mem.rangePerm_intro
        intro o lower upper
        exact keep b o (Mem.rangePerm_perm _ _ _ _ _ _ freeable o lower upper)
          ⟨lo, hi, List.mem_cons_self⟩
      have htail : Mem.freeList mid tail = some mf := by simpa [Mem.freeList, hf] using h
      let mid' := Mem.uncheckedFree m' b lo hi
      obtain ⟨last, done⟩ := ih (m' := mid') htail (fun c o hp ⟨l, r, mem⟩ => by
        have owned : ∃ l r, (c, l, r) ∈ (b, lo, hi) :: tail :=
          ⟨l, r, List.mem_cons_of_mem _ mem⟩
        rw [Mem.free_result hf] at hp
        by_cases other : c = b
        · subst c
          by_cases outside : o < lo ∨ hi ≤ o
          · rw [Mem.perm_free_outside _ _ _ _ _ _ _ outside] at hp ⊢
            exact keep b o hp owned
          · have lower : lo ≤ o := Int.le_of_not_gt (fun ht => outside (.inl ht))
            have upper : o < hi := Int.lt_of_not_ge (fun ht => outside (.inr ht))
            rw [Mem.perm_free_inside _ _ _ _ _ _ _ lower upper] at hp
            contradiction
        · rw [Mem.perm_free_other _ _ _ _ _ other] at hp ⊢
          exact keep c o hp owned)
      exact ⟨last, by simpa [Mem.freeList, Mem.free_isSome freeable'] using done⟩

private theorem live_under_frame {e : Env} {m m' : Mem} (live : Live e m)
    (keep : ∀ b o, Mem.perm m b o .Cur .Freeable = true →
      (∃ lo hi, (b, lo, hi) ∈ blocksOfEnv ge.genv_cenv e) →
      Mem.perm m' b o .Cur .Freeable = true) :
    Live e m' :=
  freeList_under_frame live.choose_spec keep

structure Links (obs : Observation) (c : Callback) : Prop where
  callback : CallbackLinked c
  classify : ClassifierLink obs c
  compare : RecordParse.ZeroCompareContract
  member : FunctionSymbol ge _upatches_member memberFd
  memberSymbols : CanonicalMemberProof.Links ge
  name : MemberProof.NameContract ge
  hex : CanonicalMemberProof.DecodeBytesContract ge
  encode : CanonicalMemberProof.EncodeContract ge
  observe : MemberObservation obs

private theorem runParsed (base m : Mem) (a : Args) (t : TempEnv) (st : Top)
    (prior : List Shirudo.Measured.Event) (obs : Observation) (sink : Sink) (c : Callback)
    (init : t.get _is_init = some (Val.ofBool false)) (hu : t.get _u = some a.contextPtr)
    (parsed : ParsedAt m (allocate base).1 a st) (live : Live (allocate base).1 m)
    (cb : CallbackAt c m a) (ho : obs m prior)
    (links : Links obs c) (callback : CallbackContract obs sink c) :
    let e := (allocate base).1
    Matches obs e (S e t .Sskip (.Kseq afterParse .Kstop) m) (postDelivery sink prior st) := by
  let e := (allocate base).1
  let ck := Cont.Kcall (some _t'5) f e t classK
  obtain ⟨m', call, dir, parsed', live', cb', ho'⟩ :=
    classify_from_refinement links.classify links.compare m e a st prior parsed live cb ho
  have classify := atClass base m t init
  apply Matches.prepend classify
  cases hc : upatchRecordClass st.type with
  | none =>
    rw [hc] at call
    have called : Run (.Callstate classFd [localPtr e _type, localPtr e _payload_type, localPtr e _load] ck m)
        (.Returnstate (Val.ofBool false) ck m') :=
      Steps.one (Step.external_function _ _ _ _ _ _ _ _ _ _ call)
    apply Matches.prepend called
    simpa only [postDelivery, finish, hc, deliver] using
      (unknownReturn e m' t live').matches prior ho'
  | some pair =>
    obtain ⟨kind, load⟩ := pair
    rw [hc] at call dir
    have called : Run (.Callstate classFd [localPtr e _type, localPtr e _payload_type, localPtr e _load] ck m)
        (.Returnstate (Val.ofBool true) ck m') :=
      Steps.one (Step.external_function _ _ _ _ _ _ _ _ _ _ call)
    apply Matches.prepend called
    apply Matches.prepend (atSeen base m' t st parsed'.2.1)
    let u := (t.set _t'5 (Val.ofBool true)).set _t'9 (Val.ofBool st.upatchSeen)
    have getU : u.get _u = some a.contextPtr :=
      (PTree.gso _ _ _ _ (by decide)).trans ((PTree.gso _ _ _ _ (by decide)).trans hu)
    change Matches obs e (S e u (right seenBranch) seenK m') _
    cases hseen : st.upatchSeen
    · have h : u.get _t'9 = some (Val.ofBool false) := by rw [← hseen]; exact PTree.gss _ _ _
      simpa only [postDelivery, finish, hc, hseen, Bool.false_and, Bool.false_eq_true, ite_false] using
        (missingReturn e m' u h live').matches prior ho'
    · have h : u.get _t'9 = some (Val.ofBool true) := by rw [← hseen]; exact PTree.gss _ _ _
      apply Matches.prepend (atMember base m' a u load h getU dir links.member)
      let mk := Cont.Kcall (some _t'7) f e (eventTemps u load) eventK
      let loc := memberLocation a
      have hcb : Mem.load Mptr m' a.context (Ptrofs.unsigned a.offset) = some c.ptr := by
        have eq : Ptrofs.add a.offset 0 = a.offset := BitVec.add_zero _
        have read := cb'.1
        change Mem.load Mptr m' a.context (Ptrofs.unsigned (Ptrofs.add a.offset 0)) = some c.ptr at read
        rwa [eq] at read
      have hctx : Mem.load Mptr m' a.context (Ptrofs.unsigned (loc.at 8)) = some c.data := cb'.2.1
      have value : (∃ w, c.data = .Vlong w) ∨ (∃ b o, c.data = .Vptr b o) := by
        have cast := cb'.2.2
        cases h : c.data <;> rw [h] at cast <;> try contradiction
        · exact Or.inl ⟨_, rfl⟩
        · exact Or.inr ⟨_, _, rfl⟩
      have prepared := CanonicalMemberProof.prepare (ge := ge) (fun _ _ _ => rfl)
        links.memberSymbols links.hex links.name links.encode loc (eventCode load)
        m' st.name st.payload parsed'.2.2 c.ptr c.data c.fn hcb hctx value
        links.callback.1 links.callback.2
      cases hok : memberValid st.name st.payload
      · simp only [hok, Bool.false_eq_true, ite_false] at prepared
        obtain ⟨rejected, ran, frame⟩ := prepared
        apply Matches.prepend (call_in_context mk rfl ran)
        change Matches obs e (.Returnstate (.Vint invalid) mk rejected) _
        have live'' := live_under_frame live' (fun b o h _ => by
          have ne := not_nextblock h
          rw [(frame b ne).perm o .Cur .Freeable]
          exact h)
        simpa only [postDelivery, finish, hc, hseen, hok, Bool.true_and, Bool.false_eq_true, ite_false] using
          (eventReturn e (eventTemps u load) rejected invalid live'').matches prior
            (links.observe.rejected m' rejected prior frame ho')
      · simp only [hok, ite_true] at prepared
        obtain ⟨checked, ready, frame, name, payload, stackLive⟩ := prepared
        apply Matches.prepend (steps_append mk rfl ready)
        let ev := event load st.name (canonicalPayload st.payload)
        have hpay : PayloadAt checked a ev := by cases load <;> exact ⟨name, payload⟩
        have hne := existing_block_of_load parsed'.2.2.nameAt.2 (by omega)
        have contextBound := parsed'.2.2.contextOffset
        have payloadBound := parsed'.2.2.payloadOffset
        have cbChecked : CallbackAt c checked a := by
          refine ⟨?_, ?_, ?_⟩
          · change Mem.load .Mint64 checked a.context (Ptrofs.unsigned (loc.at 0)) = some c.ptr
            rw [show loc.at 0 = a.offset from BitVec.add_zero _]
            exact (frame.loadPrefix hne .Mint64 (Ptrofs.unsigned a.offset)
              (by rw [payloadBound]; exact Int.add_le_add_left (by decide : (8 : _root_.Int) ≤ 273) _)).trans hcb
          · exact (frame.loadPrefix hne .Mint64 (Ptrofs.unsigned (loc.at 8))
              (by
                rw [contextBound, payloadBound]
                change (_ + 8) + 8 ≤ _
                rw [Int.add_assoc]
                exact Int.add_le_add_left (by decide : (8 + 8 : _root_.Int) ≤ 273) _)).trans hctx
          · rcases value with ⟨w, q⟩ | ⟨b, o, q⟩ <;> rw [q] <;> rfl
        have liveChecked := live_under_frame live' (fun b o h _ => by
          rw [frame.perm b (not_nextblock h) o .Cur .Freeable]
          exact h)
        obtain ⟨returned, ran, kept, _, _, observed, scratch⟩ :=
          callback a e checked prior ev (some m'.nextblock) cbChecked liveChecked
            (links.observe.prepared a m' checked prior frame ho') hpay
        let ck := CanonicalMemberProof.beforeCallback loc (eventCode load) m'.nextblock c.ptr c.data
        have ran' : Run (.Callstate c.fn (loc.cb (eventCode load) c.data) .Kstop checked)
            (.Returnstate (.Vint (sink prior ev)) .Kstop returned) := by
          cases load <;> exact ran
        apply Matches.prepend (call_in_context (appendCont mk ck) rfl ran')
        have canFree : Mem.rangePerm returned m'.nextblock 0 32 .Cur .Freeable = true :=
          (Mem.rangePerm_congr (fun o => (scratch _ rfl).perm o .Cur .Freeable)).trans stackLive
        let released := Mem.uncheckedFree returned m'.nextblock 0 32
        have releasedRun := CanonicalMemberProof.afterCallback (ge := ge) loc (eventCode load)
          m'.nextblock c.ptr c.data returned (sink prior ev) canFree
        apply Matches.prepend (steps_append mk rfl releasedRun)
        change Matches obs e (.Returnstate (.Vint (sink prior ev)) mk released) _
        have liveReleased := live_under_frame live' (fun b o h owned => by
          have neq := not_nextblock h
          rw [Mem.perm_free_other returned m'.nextblock 0 32 b neq]
          have same := (kept b (.inr (.inr (.inl owned)))).2
          have eq : returned.perm b o .Cur .Freeable = checked.perm b o .Cur .Freeable := by
            unfold Mem.perm
            rw [← same]
          rw [eq, frame.perm b neq o .Cur .Freeable]
          exact h)
        have hret := (eventReturn e (eventTemps u load) released (sink prior ev) liveReleased).matches
          (prior ++ [ev]) (links.observe.released a m' checked returned _ frame (scratch _ rfl) observed)
        simpa only [postDelivery, finish, hc, hseen, hok, Bool.and_self, ite_true, deliver_single] using hret

private theorem runAfterInit (base m seeded : Mem) (a : Args) (t : TempEnv)
    (isInit : Bool) (val : JVal) (prior : List Shirudo.Measured.Event) (incoming : Status)
    (obs : Observation) (sink : Sink) (c : Callback) (decode : Decoder)
    (keys : SchemaKeysAt m) (decoded : DecodedAt decode a m val)
    (line : t.get _line = some a.input) (len : t.get _len = some (.Vlong a.len))
    (init : t.get _is_init = some (Val.ofBool isInit)) (hu : t.get _u = some a.contextPtr)
    (schema : writeAll (allocate base).2 (schemaWrites (allocate base).1 a isInit) = some seeded)
    (frame : KeepsFrame a (allocate base).1 seeded m)
    (cb : CallbackAt c m a) (live : Live (allocate base).1 m)
    (ho : obs m prior) (saved : SavedAt m a incoming)
    (json : JsonContract obs sink c decode isInit val) (set : SetEntryContract obs sink c)
    (links : Links obs c) (callback : CallbackContract obs sink c) :
    let e := (allocate base).1
    Matches obs e (S e t .Sskip initK m) (parsedDelivery sink prior incoming isInit (dispatch isInit val)) := by
  let e := (allocate base).1
  let d := dispatch isInit val
  let r := parseDelivery sink prior d
  let k := Cont.Kcall (some _t'4) f e t parseK
  have input : ∃ b o, a.input = .Vptr b o := by
    obtain ⟨b, o, _, ptr, _, _, _⟩ := decoded
    exact ⟨b, o, ptr⟩
  have callsite := atParse a e m t ⟨base, rfl⟩ input line len
  obtain ⟨rc, m', parse, hrc, live', cb', ho', saved', parsed⟩ :=
    json set a e m seeded prior incoming ⟨_, schema⟩ frame keys decoded cb live ho saved
  have call : Run (.Callstate jsonFd [a.input, .Vlong a.len, localPtr e _f, .Vlong 3] k m)
      (.Returnstate (.Vint rc) k m') := Steps.one (Step.external_function _ _ _ _ _ _ _ _ _ _ parse)
  apply Matches.prepend (callsite.trans call)
  have tested := parseTest e t m' rc
  dsimp only at tested
  let u := t.set _t'4 (.Vint rc)
  have getU : u.get _u = some a.contextPtr := (PTree.gso _ _ _ _ (by decide)).trans hu
  have getInit : u.get _is_init = some (Val.ofBool isInit) :=
    (PTree.gso _ _ _ _ (by decide)).trans init
  by_cases hzero : rc = 0
  · have hOk : ¬ parseRejected d r := fun h => (hrc.mpr h) hzero
    have hz : r.status = 0 :=
      Classical.byContradiction (fun h => hOk (Or.inr h))
    rw [ite_eq_left hzero] at tested
    apply Matches.prepend tested
    change Matches obs e (S e u .Sskip (.Kseq afterParse .Kstop) m')
      (parsedDelivery sink prior incoming isInit d)
    unfold parsedDelivery
    rw [ite_eq_right hOk]
    cases isInit
    · exact runParsed base m' a u d.top r.attempted obs sink c getInit getU
        (parsed hzero) live' cb' ho' links callback
    · have h := (initSuccess e u m' getInit live').matches r.attempted ho'
      change Matches obs e _ r
      have eq : (⟨r.attempted, 0⟩ : Delivery) = r := by rw [← hz]
      rw [← eq]
      exact h
  · rw [ite_eq_right hzero] at tested
    apply Matches.prepend tested
    change Matches obs e (S e u parseError (.Kseq afterParse .Kstop) m')
      (parsedDelivery sink prior incoming isInit d)
    unfold parsedDelivery
    have reject : parseRejected d r := hrc.mp hzero
    rw [ite_eq_left reject]
    exact (parseErrorReturn a e u m' _ getU saved' live').matches r.attempted ho'

private theorem keepsRefl (a : Args) (e : Env) (m : Mem) : KeepsFrame a e m m :=
  fun _ _ => ⟨rfl, rfl⟩

/-- Runs the generated line callback from its C call boundary. The parser
takes the decoded record under the explicit schema and set-entry contracts.
The initial store witness accounts for the writable caller buffers and
the fresh schema frame. -/
theorem upatches_line_refines (base seeded : Mem) (a : Args) (isInit : Bool) (val : JVal)
    (prior : List Shirudo.Measured.Event) (incoming : Status) (obs : Observation) (sink : Sink) (c : Callback)
    (decode : Decoder) (keys : SchemaKeysAt seeded) (decoded : DecodedAt decode a seeded val)
    (schema : writeAll (allocate base).2 (schemaWrites (allocate base).1 a isInit) = some seeded)
    (cb : CallbackAt c seeded a) (live : Live (allocate base).1 seeded)
    (ho : obs seeded prior) (saved : SavedAt seeded a incoming)
    (json : JsonContract obs sink c decode isInit val) (set : SetEntryContract obs sink c)
    (links : Links obs c) (callback : CallbackContract obs sink c) :
    Matches obs (allocate base).1 (start a isInit base) (lineDelivery sink prior incoming isInit val) := by
  let e := (allocate base).1
  apply Matches.prepend (setup_run a isInit base seeded schema)
  cases isInit
  · have h : Run (entryState a false e seeded)
        (S e (setupTemps a false) .Sskip initK seeded) := by walk
    exact Matches.prepend h (runAfterInit base seeded seeded a (setupTemps a false) false val
      prior incoming obs sink c decode keys decoded rfl rfl rfl rfl schema (keepsRefl a e seeded) cb live ho saved
      json set links callback)
  · let t := cbTemp (setupTemps a true) c _t'12 _t'13
    let k := Cont.Kcall (some _t'2) f e t initCallK
    let rc := sink prior .init
    let u := (t.set _t'2 (.Vint rc)).set _ret (.Vint rc)
    apply Matches.prepend (atInit a e seeded c cb links.callback)
    obtain ⟨m', ran, frame, live', cb', ho', _⟩ := callback a e seeded prior .init none cb live ho trivial
    apply Matches.prepend (call_in_context k rfl ran)
    have tested := returnInit a e m' c rc
    dsimp only at tested
    by_cases hzero : rc = 0
    · rw [ite_eq_left hzero] at tested
      apply Matches.prepend tested
      change Matches obs e (S e u .Sskip initK m') _
      have savedEq : Mem.loadv .Mint32 seeded a.statusPtr = Mem.loadv .Mint32 m' a.statusPtr := by
        obtain ⟨content, access⟩ := frame a.context (Or.inl rfl)
        change Mem.load .Mint32 seeded a.context _ = Mem.load .Mint32 m' a.context _
        unfold Mem.load
        have same : ∀ o, Mem.perm seeded a.context o .Cur .Readable =
            Mem.perm m' a.context o .Cur .Readable := by
          intro o
          unfold Mem.perm
          rw [access]
        rw [Mem.validAccess_congr same, content]
      have hSaved : SavedAt m' a incoming := savedEq.symm.trans saved
      have cont := runAfterInit base m' seeded a u true val (prior ++ [.init]) incoming obs sink c
        decode (keys.kept frame) (decoded.kept frame) rfl rfl rfl rfl schema frame cb' live' ho' hSaved
        json set links callback
      have ok : sink prior .init = 0 := hzero
      simpa only [lineDelivery, ite_true, deliver_single, ok, ne_eq, not_true_eq_false, ite_false] using cont
    · rw [ite_eq_right hzero] at tested
      apply Matches.prepend tested
      change Matches obs e (S e u (.Sreturn (some (.Etempvar _ret tint))) initK m') _
      have h := (endRun e u initK m' rc (.Etempvar _ret tint) (PTree.gss _ _ _) rfl rfl live').matches
        (prior ++ [.init]) ho'
      have err : sink prior .init ≠ 0 := hzero
      simpa only [lineDelivery, ite_true, deliver_single, ite_eq_left err] using h

/-- For a nonfailing callback and a fresh status, the original model gives
the exact successful event list and distinguishes EINVAL on rejection. -/
theorem upatches_line_model {obs e src} (prior : List Shirudo.Measured.Event)
    (isInit : Bool) (val : JVal)
    (ran : Matches obs e src (lineDelivery (fun _ _ => 0) prior 0 isInit val)) :
    match upatchesLine isInit val with
    | none => ∃ attempted, Matches obs e src ⟨attempted, invalid⟩
    | some events => Matches obs e src ⟨prior ++ events, 0⟩ := by
  have spec := lineDelivery_upatchesLine prior isInit val
  let out := lineDelivery (fun _ _ => 0) prior 0 isInit val
  change Matches obs e src out at ran
  change (match upatchesLine isInit val with
    | none => out.status = invalid
    | some events => out = ⟨prior ++ events, 0⟩) at spec
  cases hmodel : upatchesLine isInit val with
  | none =>
    rw [hmodel] at spec
    refine ⟨out.attempted, ?_⟩
    have h : out = ⟨out.attempted, invalid⟩ := by rw [← spec]
    rwa [← h]
  | some events =>
    rw [hmodel] at spec
    change out = ⟨prior ++ events, 0⟩ at spec
    change Matches obs e src ⟨prior ++ events, 0⟩
    rwa [← spec]

#print axioms upatches_line_refines
#print axioms upatches_line_model

end EventlogLine
