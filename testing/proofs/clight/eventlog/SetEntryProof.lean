-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import MemberProof

open CC ShirudoClight Eventlog_member
open CC.Integers (Ptrofs)
open Shirudo.EventlogRecord

namespace SetEntryProof

variable {ge : CGenv}
private abbrev f := f_upatches_set_entry
private abbrev member := f_upatch_member_valid
private abbrev Run (ge : CGenv) := Steps (SStep ge (FunctionEntry2 ge))
private abbrev setTy := Ty.Tstruct _upatches_set noattr
private abbrev ctxTy := Ty.Tstruct _upatches_ctx noattr
private abbrev fieldTy := Ty.Tstruct _json_field noattr
private abbrev ptrTy := tptr tuchar
private abbrev cbArgs := [tint, ptrTy, ptrTy, tptr tvoid]
private abbrev cbTy := Ty.Tfunction cbArgs tint cc_default

/-- Only the three structs touched by the handler constrain the linked
program's composite environment. A callback can use its own structs. -/
structure CompositeLayout (ge : CGenv) : Prop where
  setField : ∀ id b ofs, lvalOfField ge setTy id (.Vptr b ofs) =
    lvalOfField prog.globalenv setTy id (.Vptr b ofs)
  ctxField : ∀ id b ofs, lvalOfField ge ctxTy id (.Vptr b ofs) =
    lvalOfField prog.globalenv ctxTy id (.Vptr b ofs)
  schemaField : ∀ id b ofs, lvalOfField ge fieldTy id (.Vptr b ofs) =
    lvalOfField prog.globalenv fieldTy id (.Vptr b ofs)
  schemaSize : sizeof ge.genv_cenv fieldTy = 56

theorem exported_layout : CompositeLayout prog.globalenv :=
  ⟨fun _ _ _ => rfl, fun _ _ _ => rfl, fun _ _ _ => rfl, rfl⟩

structure Addresses where
  setBlock : Block
  setOfs : Ptrofs
  ctxBlock : Block
  ctxOfs : Ptrofs
  schemaBlock : Block
  schemaOfs : Ptrofs

private def offset (ofs : Ptrofs) (n : CC.Z) : Ptrofs :=
  Ptrofs.add ofs (Ptrofs.repr n)

private def atOffset (ofs : Ptrofs) (n : CC.Z) : CC.Z :=
  Ptrofs.unsigned (offset ofs n)

def Addresses.arg (a : Addresses) : Val := .Vptr a.setBlock a.setOfs

def Addresses.nameOfs (a : Addresses) : Ptrofs := offset a.ctxOfs 16

def Addresses.payloadOfs (a : Addresses) : Ptrofs := offset a.ctxOfs 273

def Addresses.retOfs (a : Addresses) : Ptrofs := offset a.ctxOfs 340

private def hold (a : Addresses) (m : Mem) (chunk : Chunk) (ofs : Ptrofs) : Bool :=
  Mem.validAccess m chunk a.ctxBlock (Ptrofs.unsigned ofs) .Writable

/-- Bytes, flags and writable fields at entry, after JSON has populated
one object. Offset deltas express the x86-64 struct and array layout. -/
structure EntryMemory (a : Addresses) (m : Mem) (e : Entry)
    (callback context : Val) : Prop where
  setCtx : Mem.load Mptr m a.setBlock (atOffset a.setOfs 0) = some (.Vptr a.ctxBlock a.ctxOfs)
  setSchema : Mem.load Mptr m a.setBlock (atOffset a.setOfs 8) =
    some (.Vptr a.schemaBlock a.schemaOfs)
  seenName : Mem.load .Mint32 m a.schemaBlock (atOffset a.schemaOfs 32) =
    some (Val.ofBool e.seenName)
  seenPayload : Mem.load .Mint32 m a.schemaBlock (atOffset a.schemaOfs 88) =
    some (Val.ofBool e.seenPayload)
  name : CStringAt m a.ctxBlock (Ptrofs.unsigned a.nameOfs) e.name
  payload : CStringAt m a.ctxBlock (Ptrofs.unsigned a.payloadOfs) e.payload
  payloadLength : e.payload.length < 65
  callback : Mem.load Mptr m a.ctxBlock (atOffset a.ctxOfs 0) = some callback
  context : Mem.load Mptr m a.ctxBlock (atOffset a.ctxOfs 8) = some context
  nameWrite : hold a m .Mint8unsigned a.nameOfs = true
  payloadWrite : hold a m .Mint8unsigned a.payloadOfs = true
  retWrite : hold a m .Mint32 a.retOfs = true
  nameOffset : Ptrofs.unsigned a.nameOfs = (Ptrofs.unsigned a.ctxOfs : _root_.Int) + 16
  payloadOffset : Ptrofs.unsigned a.payloadOfs = (Ptrofs.unsigned a.ctxOfs : _root_.Int) + 273
  retOffset : Ptrofs.unsigned a.retOfs = (Ptrofs.unsigned a.ctxOfs : _root_.Int) + 340

def loadArgs (a : Addresses) (context : Val) : List Val :=
  [.Vint 1, .Vptr a.ctxBlock a.nameOfs, .Vptr a.ctxBlock a.payloadOfs, context]

/-- The callback can change its own state and emit a trace. It returns an
arbitrary C int and keeps the parser's three blocks intact. The caller
passes the validated strings in their original buffers, before clearing. -/
structure CallbackContract (ge : CGenv) (a : Addresses)
    (callback context : Val) (fn : FunDef) : Prop where
  resolve : Genv.findFunct ge.genv_genv callback = some fn
  signature : typeOfFundef fn = cbTy
  contextValue : (∃ n, context = .Vlong n) ∨ (∃ b ofs, context = .Vptr b ofs)
  call : ∀ m (e : Entry), memberValid e.name e.payload = true →
    CStringAt m a.ctxBlock (Ptrofs.unsigned a.nameOfs) e.name →
    CStringAt m a.ctxBlock (Ptrofs.unsigned a.payloadOfs) e.payload →
    ∃ trace status after,
      Star (Step2 ge) (.Callstate fn (loadArgs a context) .Kstop m)
        trace (.Returnstate (.Vint status) .Kstop after) ∧
      MemberProof.BlockFrame m after a.setBlock ∧
      MemberProof.BlockFrame m after a.schemaBlock ∧
      MemberProof.BlockFrame m after a.ctxBlock

private def left : Stmt → Stmt
  | .Ssequence s _ => s
  | _ => .Sskip

private def right : Stmt → Stmt
  | .Ssequence _ s => s
  | _ => .Sskip

private def yes : Stmt → Stmt
  | .Sifthenelse _ s _ => s
  | _ => .Sskip

private def no : Stmt → Stmt
  | .Sifthenelse _ _ s => s
  | _ => .Sskip

private abbrev body := right (right f.fn_body)
private abbrev check := left body
private abbrev test := right check
private abbrev flagGroup := left (left check)
private abbrev nameFlag := left (right flagGroup)
private abbrev payloadGroup := no (right (right flagGroup))
private abbrev payloadFlag := left (right payloadGroup)
private abbrev afterFlags := right (left check)
private abbrev validGroup := no afterFlags
private abbrev finish := right body
private abbrev callGroup := left (left finish)
private abbrev retStore := right (left finish)
private abbrev nameClear := left (right finish)
private abbrev payloadClear := left (right (right finish))
private abbrev retRead := left (right (right (right finish)))
private abbrev returnStmt := right (right (right (right finish)))

private def temps (a : Addresses) : TempEnv :=
  ((createUndefTemps f.fn_temps).set _arg a.arg).set _s a.arg
    |>.set _u (.Vptr a.ctxBlock a.ctxOfs)

private def seenTemps (a : Addresses) (name payload : Bool) : TempEnv :=
  let p := Val.Vptr a.schemaBlock a.schemaOfs
  let t := temps a |>.set _t'8 p |>.set _t'9 (Val.ofBool name)
  if name then
    t |>.set _t'10 p |>.set _t'11 (Val.ofBool payload) |>.set _t'1 (Val.ofBool (!payload))
  else
    t |>.set _t'1 (Val.ofBool true)

private abbrev state (stmt : Stmt) (k : Cont) (t : TempEnv) (m : Mem) :=
  State.State f stmt k emptyEnv t m

def start (a : Addresses) (m : Mem) : State := .Callstate (.Internal f) [a.arg] .Kstop m

set_option maxRecDepth 8192
set_option maxHeartbeats 2000000
set_option pp.maxSteps 100

private theorem evalField {t : TempEnv} {m : Mem} {base : Expr} {id : Ident} {ty : Ty}
    {b : Block} {ofs : Ptrofs}
    (hbase : doEvalExpr ge emptyEnv t m base = some (.Vptr b ofs))
    (hfield : lvalOfField ge (typeof base) id (.Vptr b ofs) =
      lvalOfField prog.globalenv (typeof base) id (.Vptr b ofs)) :
    doEvalExpr ge emptyEnv t m (.Efield base id ty) =
      match lvalOfField prog.globalenv (typeof base) id (.Vptr b ofs) with
      | some (loc, pos, bf) => doDerefLoc ty m loc pos bf
      | none => none := by
  simp only [doEvalExpr, hbase, hfield]
  rfl

private abbrev ctxExpr := Expr.Ederef (.Etempvar _u (tptr ctxTy)) ctxTy

private theorem ctxFieldVal (layout : CompositeLayout ge) (a : Addresses) (t : TempEnv)
    (m : Mem) (id : Ident) (ty : Ty) (hu : t.get _u = some (.Vptr a.ctxBlock a.ctxOfs)) :
    doEvalExpr ge emptyEnv t m (.Efield ctxExpr id ty) =
      match lvalOfField prog.globalenv ctxTy id (.Vptr a.ctxBlock a.ctxOfs) with
      | some (loc, pos, bf) => doDerefLoc ty m loc pos bf
      | none => none :=
  evalField (show doEvalExpr ge emptyEnv t m ctxExpr = _ from by
    simp only [doEvalExpr, hu]
    rfl) (layout.ctxField _ _ _)

private theorem schemaAddress (layout : CompositeLayout ge) (a : Addresses) (t : TempEnv)
    (m : Mem) (id : Ident) (i : CC.Integers.Int)
    (ht : t.get id = some (.Vptr a.schemaBlock a.schemaOfs)) :
    doEvalExpr ge emptyEnv t m (.Ederef
      (.Ebinop .Oadd (.Etempvar id (tptr fieldTy)) (.Econst_int i tint) (tptr fieldTy))
      fieldTy) =
      some (.Vptr a.schemaBlock (Ptrofs.add a.schemaOfs
        (Ptrofs.mul 56 (Cop.ptrofsOfInt .Signed i)))) := by
  simp only [doEvalExpr, ht]
  change (match some (Val.Vptr a.schemaBlock (Ptrofs.add a.schemaOfs
      (Ptrofs.mul (Ptrofs.repr (sizeof ge.genv_cenv fieldTy)) (Cop.ptrofsOfInt .Signed i)))) with
    | some (Val.Vptr b ofs) => doDerefLoc fieldTy m b ofs .Full
    | _ => none) = _
  rw [layout.schemaSize]
  rfl

private theorem stepSet {id : Ident} {expr : Expr} {k : Cont}
    {t : TempEnv} {m : Mem} {v : Val}
    (h : doEvalExpr ge emptyEnv t m expr = some v) :
    doStep ge (state (.Sset id expr) k t m) = some (E0, state .Sskip k (t.set id v) m) := by
  rw [doStep, h]

private theorem seenExec (layout : CompositeLayout ge) (a : Addresses) (m : Mem) (e : Entry) (cb ctx : Val)
    (h : EntryMemory a m e cb ctx) :
    ∃ n, advance ge n (start a m) =
      some (state afterFlags (.Kseq test (.Kseq finish .Kstop))
        (seenTemps a e.seenName e.seenPayload) m) := by
  let t₀ := (createUndefTemps f.fn_temps).set _arg a.arg |>.set _s a.arg
  let k := Cont.Kseq test (.Kseq finish .Kstop)
  let ks := Cont.Kseq afterFlags k
  let setExpr := Expr.Ederef (.Etempvar _s (tptr setTy)) setTy
  let uExpr := Expr.Efield setExpr _u (tptr ctxTy)
  let schemaExpr := Expr.Efield setExpr _entry (tptr fieldTy)
  let seenExpr (id : Ident) (i : CC.Integers.Int) := Expr.Efield
    (.Ederef (.Ebinop .Oadd (.Etempvar id (tptr fieldTy)) (.Econst_int i tint)
      (tptr fieldTy)) fieldTy) _seen tint
  let p := Val.Vptr a.schemaBlock a.schemaOfs
  let t := temps a
  let t₁ := t.set _t'8 p
  let t₂ := t₁.set _t'9 (Val.ofBool e.seenName)
  let nameTest := right (right flagGroup)
  have first : advance ge 5 (start a m) =
      some (state (.Sset _u uExpr) (.Kseq body .Kstop) t₀ m) := rfl
  have uRead : doEvalExpr ge emptyEnv t₀ m uExpr = some (.Vptr a.ctxBlock a.ctxOfs) :=
    (evalField (by rfl : doEvalExpr ge emptyEnv t₀ m setExpr = some a.arg)
      (layout.setField _ _ _)).trans h.setCtx
  have uStep := stepSet (id := _u) (k := .Kseq body .Kstop) uRead
  have preFlags : advance ge 5 (state .Sskip (.Kseq body .Kstop) t m) =
      some (state (.Sset _t'8 schemaExpr) (.Kseq (right flagGroup) ks) t m) := rfl
  have schemaRead : doEvalExpr ge emptyEnv t m schemaExpr = some p :=
    (evalField (by rfl : doEvalExpr ge emptyEnv t m setExpr = some a.arg)
      (layout.setField _ _ _)).trans h.setSchema
  have schemaStep := stepSet (id := _t'8) (k := .Kseq (right flagGroup) ks) schemaRead
  have preName : advance ge 2 (state .Sskip (.Kseq (right flagGroup) ks) t₁ m) =
      some (state nameFlag (.Kseq nameTest ks) t₁ m) := rfl
  have nameRead : doEvalExpr ge emptyEnv t₁ m (seenExpr _t'8 0) =
      some (Val.ofBool e.seenName) := by
    refine (evalField (schemaAddress layout a t₁ m _t'8 0 rfl)
      (layout.schemaField _ _ _)).trans ?_
    change Mem.load .Mint32 m a.schemaBlock
      (Ptrofs.unsigned (Ptrofs.add (Ptrofs.add a.schemaOfs 0) 32)) = _
    rw [show Ptrofs.add a.schemaOfs 0 = a.schemaOfs from BitVec.add_zero _]
    exact h.seenName
  have nameStep : doStep ge (state nameFlag (.Kseq nameTest ks) t₁ m) =
      some (E0, state .Sskip (.Kseq nameTest ks) t₂ m) :=
    stepSet nameRead
  have branch (e' : Bool) :
      advance ge 2 (state .Sskip (.Kseq nameTest ks) (t₁.set _t'9 (Val.ofBool e')) m) =
        some (state (if e' then payloadGroup else yes nameTest) ks
          (t₁.set _t'9 (Val.ofBool e')) m) := by cases e' <;> rfl
  have gate : advance ge 17 (start a m) =
      some (state (if e.seenName then payloadGroup else yes nameTest) ks t₂ m) := by
    change advance ge (12 + 5) _ = _
    rw [advance_add _ 5 12 _ _ first, advance, uStep]
    change advance ge (6 + 5) (state .Sskip (.Kseq body .Kstop) t m) = _
    rw [advance_add _ 5 6 _ _ preFlags, advance, schemaStep]
    change advance ge (3 + 2) (state .Sskip (.Kseq (right flagGroup) ks) t₁ m) = _
    rw [advance_add _ 2 3 _ _ preName, advance, nameStep]
    exact branch _
  cases hn : e.seenName
  · refine ⟨19, ?_⟩
    change advance ge (2 + 17) _ = _
    rw [advance_add _ 17 2 _ _ gate]
    simp only [t₂, hn, Bool.false_eq_true, ↓reduceIte]
    rfl
  · let t₃ := t₂.set _t'10 p
    let t₄ := t₃.set _t'11 (Val.ofBool e.seenPayload)
    let kp := Cont.Kseq (right payloadGroup) ks
    let kv := Cont.Kseq (right (right payloadGroup)) ks
    have prePayload : advance ge 1 (state payloadGroup ks t₂ m) =
        some (state (.Sset _t'10 schemaExpr) kp t₂ m) := rfl
    have reload : doEvalExpr ge emptyEnv t₂ m schemaExpr = some p :=
      (evalField (by rfl : doEvalExpr ge emptyEnv t₂ m setExpr = some a.arg)
        (layout.setField _ _ _)).trans h.setSchema
    have reloadStep := stepSet (id := _t'10) (k := kp) reload
    have second : advance ge 2 (state .Sskip kp t₃ m) =
        some (state payloadFlag kv t₃ m) := rfl
    have payloadRead : doEvalExpr ge emptyEnv t₃ m (seenExpr _t'10 1) =
        some (Val.ofBool e.seenPayload) := by
      refine (evalField (schemaAddress layout a t₃ m _t'10 1 rfl)
        (layout.schemaField _ _ _)).trans ?_
      change Mem.load .Mint32 m a.schemaBlock
        (Ptrofs.unsigned (Ptrofs.add (Ptrofs.add a.schemaOfs 56) 32)) = _
      rw [show Ptrofs.add (Ptrofs.add a.schemaOfs 56) 32 = Ptrofs.add a.schemaOfs 88
        from BitVec.add_assoc _ _ _]
      exact h.seenPayload
    have payloadStep : doStep ge (state payloadFlag kv t₃ m) =
        some (E0, state .Sskip kv t₄ m) :=
      stepSet payloadRead
    refine ⟨25, ?_⟩
    change advance ge (8 + 17) _ = _
    rw [advance_add _ 17 8 _ _ gate, hn, ite_eq_left rfl]
    change advance ge (7 + 1) _ = _
    rw [advance_add _ 1 7 _ _ prePayload, advance, reloadStep]
    change advance ge (4 + 2) (state .Sskip kp t₃ m) = _
    rw [advance_add _ 2 4 _ _ second, advance, payloadStep]
    cases hp : e.seenPayload <;> simp [seenTemps, hn, hp, t₄, t₃, t₂] <;> rfl

private abbrev checkCont := Cont.Kseq test (.Kseq finish .Kstop)
private abbrev checkedTemps (a : Addresses) := seenTemps a true true
private abbrev memberCont (a : Addresses) :=
  Cont.Kcall (some _t'3) f emptyEnv (checkedTemps a) (.Kseq (right validGroup) checkCont)

private theorem missingField (a : Addresses) (m : Mem) (name payload : Bool)
    (h : (name && payload) = false) :
    advance ge 5 (state afterFlags checkCont (seenTemps a name payload) m) =
      some (.Returnstate (.Vint (-22)) .Kstop m) := by
  cases name <;> cases payload <;> first | rfl | contradiction

private theorem toMember (layout : CompositeLayout ge) (a : Addresses) (m : Mem)
    (link : FunctionSymbol ge _upatch_member_valid (.Internal member)) :
    advance ge 3 (state afterFlags checkCont (checkedTemps a) m) =
      some (.Callstate (.Internal member)
        [.Vptr a.ctxBlock a.nameOfs, .Vptr a.ctxBlock a.payloadOfs] (memberCont a) m) := by
  let target := Expr.Evar _upatch_member_valid (.Tfunction [ptrTy, ptrTy] tbool cc_default)
  let args := [Expr.Efield ctxExpr _name (tarray tuchar 257),
    Expr.Efield ctxExpr _payload_hex (tarray tuchar 65)]
  let t := checkedTemps a
  let k := Cont.Kseq (right validGroup) checkCont
  have pre : advance ge 2 (state afterFlags checkCont t m) =
      some (state (.Scall (some _t'3) target args) k t m) := rfl
  obtain ⟨b, he, hf⟩ := link.eval emptyEnv t m (by rfl) [ptrTy, ptrTy] tbool cc_default
  change advance ge (1 + 2) _ = _
  have name : doEvalExpr ge emptyEnv t m (.Efield ctxExpr _name (tarray tuchar 257)) =
      some (.Vptr a.ctxBlock a.nameOfs) := ctxFieldVal layout a t m _ _ rfl
  have payload : doEvalExpr ge emptyEnv t m (.Efield ctxExpr _payload_hex (tarray tuchar 65)) =
      some (.Vptr a.ctxBlock a.payloadOfs) := ctxFieldVal layout a t m _ _ rfl
  have ha : doEvalExprlist ge emptyEnv t m args [ptrTy, ptrTy] =
      some [.Vptr a.ctxBlock a.nameOfs, .Vptr a.ctxBlock a.payloadOfs] := by
    simp only [args, doEvalExprlist, name, payload]
    rfl
  rw [advance_add _ 2 1 _ _ pre, advance, callStep (by rfl) he ha hf (by rfl)]
  rfl

private abbrev passedTemps (a : Addresses) :=
  checkedTemps a |>.set _t'3 (Val.ofBool true) |>.set _t'2 (Val.ofBool false)

private theorem invalidMember (a : Addresses) (m : Mem) :
    advance ge 6 (.Returnstate (Val.ofBool false) (memberCont a) m) =
      some (.Returnstate (.Vint (-22)) .Kstop m) := rfl

private theorem validMember (a : Addresses) (m : Mem) :
    advance ge 6 (.Returnstate (Val.ofBool true) (memberCont a) m) =
      some (state finish .Kstop (passedTemps a) m) := rfl

private def callbackTemps (a : Addresses) (cb ctx : Val) : TempEnv :=
  passedTemps a |>.set _t'6 cb |>.set _t'7 ctx

private abbrev afterCallback := Cont.Kseq retStore (.Kseq (right finish) .Kstop)

def callbackCont (a : Addresses) (cb ctx : Val) : Cont :=
  .Kcall (some _t'4) f emptyEnv (callbackTemps a cb ctx) afterCallback

private theorem toCallback (layout : CompositeLayout ge) (a : Addresses) (m : Mem) (cb ctx : Val) (fd : FunDef)
    (contract : CallbackContract ge a cb ctx fd)
    (hcb : Mem.load Mptr m a.ctxBlock (atOffset a.ctxOfs 0) = some cb)
    (hctx : Mem.load Mptr m a.ctxBlock (atOffset a.ctxOfs 8) = some ctx) :
    advance ge 9 (state finish .Kstop (passedTemps a) m) =
      some (.Callstate fd (loadArgs a ctx) (callbackCont a cb ctx) m) := by
  let ptr := ctxExpr
  let cbExpr := Expr.Efield ptr _cb (tptr cbTy)
  let ctxExpr := Expr.Efield ptr _ctx (tptr tvoid)
  let t := passedTemps a
  let tc := t.set _t'6 cb
  let tk := callbackTemps a cb ctx
  let kc := Cont.Kseq (right callGroup) afterCallback
  let kk := Cont.Kseq (right (right callGroup)) afterCallback
  have first : advance ge 3 (state finish .Kstop t m) =
      some (state (.Sset _t'6 cbExpr) kc t m) := rfl
  have cbRead : doEvalExpr ge emptyEnv t m cbExpr = some cb :=
    (ctxFieldVal layout a t m _ _ rfl).trans hcb
  have cbStep := stepSet (id := _t'6) (k := kc) cbRead
  have second : advance ge 2 (state .Sskip kc tc m) =
      some (state (.Sset _t'7 ctxExpr) kk tc m) := rfl
  have ctxRead : doEvalExpr ge emptyEnv tc m ctxExpr = some ctx :=
    (ctxFieldVal layout a tc m _ _ rfl).trans hctx
  have ctxStep := stepSet (id := _t'7) (k := kk) ctxRead
  let target := Expr.Etempvar _t'6 (tptr cbTy)
  let args := [Expr.Econst_int 1 tint, .Efield ptr _name (tarray tuchar 257),
    .Efield ptr _payload_hex (tarray tuchar 65), .Etempvar _t'7 (tptr tvoid)]
  have third : advance ge 1 (state .Sskip kk tk m) =
      some (state (.Scall (some _t'4) target args) afterCallback tk m) := rfl
  change advance ge (6 + 3) _ = _
  rw [advance_add _ 3 6 _ _ first, advance, cbStep]
  change advance ge (3 + 2) _ = _
  rw [advance_add _ 2 3 _ _ second, advance, ctxStep]
  have nameArg (context : Val) : doEvalExpr ge emptyEnv (callbackTemps a cb context) m
      (.Efield ptr _name (tarray tuchar 257)) = some (.Vptr a.ctxBlock a.nameOfs) :=
    ctxFieldVal layout a (callbackTemps a cb context) m _ _ rfl
  have payloadArg (context : Val) : doEvalExpr ge emptyEnv (callbackTemps a cb context) m
      (.Efield ptr _payload_hex (tarray tuchar 65)) = some (.Vptr a.ctxBlock a.payloadOfs) :=
    ctxFieldVal layout a (callbackTemps a cb context) m _ _ rfl
  have ha : doEvalExprlist ge emptyEnv tk m args cbArgs = some (loadArgs a ctx) := by
    rcases contract.contextValue with ⟨n, he⟩ | ⟨b, ofs, he⟩
    · simp only [tk, he, args, doEvalExprlist, nameArg, payloadArg]
      rfl
    · simp only [tk, he, args, doEvalExprlist, nameArg, payloadArg]
      rfl
  change advance ge (1 + 1) (state .Sskip kk tk m) = _
  rw [advance_add _ 1 1 _ _ third, advance,
    callStep (by rfl) (by rfl : doEvalExpr ge emptyEnv tk m target = some cb)
      ha contract.resolve contract.signature]
  rfl

private theorem stepAssign {l r : Expr} {k : Cont} {t : TempEnv}
    {m m' : Mem} {b : Block} {ofs : Ptrofs} {v v' : Val}
    (hl : doEvalLvalue ge emptyEnv t m l = some (b, ofs, .Full))
    (hr : doEvalExpr ge emptyEnv t m r = some v)
    (hc : Cop.semCast v (typeof r) (typeof l) m = some v')
    (hs : doAssignLoc ge.genv_cenv (typeof l) m b ofs .Full v' = some m') :
    doStep ge (state (.Sassign l r) k t m) = some (E0, state .Sskip k t m') := by
  simp only [doStep, hl, hr, hc, hs]

private abbrev zchar := Val.Vint 0

/-- The handler's own writes, in execution order, beginning with the
memory returned by the callback. -/
def Writes (a : Addresses) (rc : CC.Integers.Int) (before after : Mem) : Prop :=
  ∃ mr mn,
    Mem.store .Mint32 before a.ctxBlock (Ptrofs.unsigned a.retOfs) (.Vint rc) = some mr ∧
    Mem.store .Mint8unsigned mr a.ctxBlock (Ptrofs.unsigned a.nameOfs) zchar = some mn ∧
    Mem.store .Mint8unsigned mn a.ctxBlock (Ptrofs.unsigned a.payloadOfs) zchar = some after

private theorem storeExists (m : Mem) (b : Block) (ofs : CC.Z) (chunk : Chunk) (v : Val)
    (h : Mem.validAccess m chunk b ofs .Writable = true) :
    ∃ m', Mem.store chunk m b ofs v = some m' := by
  unfold Mem.store
  rw [h]
  exact ⟨_, rfl⟩

/-- For every callback status, the handler stores it, clears the two
C strings, and returns the stored status. -/
theorem return_after_load (layout : CompositeLayout ge) (a : Addresses) (m mc : Mem) (e : Entry) (cb ctx : Val)
    (rc : CC.Integers.Int) (h : EntryMemory a m e cb ctx)
    (frame : MemberProof.BlockFrame m mc a.ctxBlock) :
    ∃ mf, Run ge (.Returnstate (.Vint rc) (callbackCont a cb ctx) mc)
        (.Returnstate (.Vint rc) .Kstop mf) ∧
      Writes a rc mc mf ∧
      Mem.load .Mint32 mf a.ctxBlock (Ptrofs.unsigned a.retOfs) = some (.Vint rc) ∧
      Mem.load .Mint8unsigned mf a.ctxBlock (Ptrofs.unsigned a.nameOfs) = some zchar ∧
      Mem.load .Mint8unsigned mf a.ctxBlock (Ptrofs.unsigned a.payloadOfs) = some zchar := by
  have writable (chunk : Chunk) (ofs : Ptrofs) (hw : hold a m chunk ofs = true) :
      Mem.validAccess mc chunk a.ctxBlock (Ptrofs.unsigned ofs) .Writable = true :=
    (Mem.validAccess_congr (fun o => frame.perm o .Cur .Writable)).trans hw
  obtain ⟨mr, sr⟩ := storeExists mc a.ctxBlock (Ptrofs.unsigned a.retOfs) .Mint32
    (.Vint rc) (writable _ _ h.retWrite)
  obtain ⟨mn, sn⟩ := storeExists mr a.ctxBlock (Ptrofs.unsigned a.nameOfs) .Mint8unsigned zchar
    ((Mem.validAccess_store_eq sr _ _ _ _).trans (writable _ _ h.nameWrite))
  obtain ⟨mf, sp⟩ := storeExists mn a.ctxBlock (Ptrofs.unsigned a.payloadOfs) .Mint8unsigned zchar
    ((Mem.validAccess_store_eq sn _ _ _ _).trans
      ((Mem.validAccess_store_eq sr _ _ _ _).trans (writable _ _ h.payloadWrite)))
  have rn : Ptrofs.unsigned a.nameOfs + (1 : _root_.Int) ≤ Ptrofs.unsigned a.retOfs := by
    rw [h.nameOffset, h.retOffset]
    let o : _root_.Int := Ptrofs.unsigned a.ctxOfs
    change o + 16 + 1 ≤ o + 340
    rw [_root_.Int.add_assoc]
    exact _root_.Int.add_le_add_left (by decide : (16 + 1 : _root_.Int) ≤ 340) o
  have rp : Ptrofs.unsigned a.payloadOfs + (1 : _root_.Int) ≤ Ptrofs.unsigned a.retOfs := by
    rw [h.payloadOffset, h.retOffset]
    let o : _root_.Int := Ptrofs.unsigned a.ctxOfs
    change o + 273 + 1 ≤ o + 340
    rw [_root_.Int.add_assoc]
    exact _root_.Int.add_le_add_left (by decide : (273 + 1 : _root_.Int) ≤ 340) o
  have np : Ptrofs.unsigned a.nameOfs + (1 : _root_.Int) ≤ Ptrofs.unsigned a.payloadOfs := by
    rw [h.nameOffset, h.payloadOffset]
    let o : _root_.Int := Ptrofs.unsigned a.ctxOfs
    change o + 16 + 1 ≤ o + 273
    rw [_root_.Int.add_assoc]
    exact _root_.Int.add_le_add_left (by decide : (16 + 1 : _root_.Int) ≤ 273) o
  have retVal : Mem.load .Mint32 mf a.ctxBlock (Ptrofs.unsigned a.retOfs) = some (.Vint rc) := by
    rw [Mem.load_store_other sp _ _ _ (.inr (.inr rp)),
      Mem.load_store_other sn _ _ _ (.inr (.inr rn)), Mem.load_store_same sr]
    rfl
  have nameZero : Mem.load .Mint8unsigned mf a.ctxBlock (Ptrofs.unsigned a.nameOfs) =
      some zchar := by
    rw [Mem.load_store_other sp _ _ _ (.inr (.inl np)), Mem.load_store_same sn]
    rfl
  have payloadZero : Mem.load .Mint8unsigned mf a.ctxBlock (Ptrofs.unsigned a.payloadOfs) =
      some zchar := Mem.load_store_same sp
  refine ⟨mf, advance_sound (n := 14) ?_, ⟨mr, mn, sr, sn, sp⟩, retVal, nameZero, payloadZero⟩
  let t := (callbackTemps a cb ctx).set _t'4 (.Vint rc)
  let k₁ := Cont.Kseq (right finish) .Kstop
  let k₂ := Cont.Kseq (right (right finish)) .Kstop
  let k₃ := Cont.Kseq (right (right (right finish))) .Kstop
  let k₄ := Cont.Kseq returnStmt .Kstop
  let ptr := ctxExpr
  let retExpr := Expr.Efield ptr _ret tint
  let bufExpr (id : Ident) (cap : CC.Z) := Expr.Ederef
    (.Ebinop .Oadd (.Efield ptr id (tarray tuchar cap)) (.Econst_int 0 tint) (tptr tuchar)) tuchar
  let zero := Expr.Econst_int 0 tint
  have first : advance ge 2 (.Returnstate (.Vint rc) (callbackCont a cb ctx) mc) =
      some (state retStore k₁ t mc) := rfl
  have retLval : doEvalLvalue ge emptyEnv t mc retExpr =
      some (a.ctxBlock, a.retOfs, .Full) := layout.ctxField _ _ _
  have firstStore : doStep ge (state retStore k₁ t mc) = some (E0, state .Sskip k₁ t mr) :=
    stepAssign (l := retExpr) (r := .Etempvar _t'4 tint) retLval rfl rfl sr
  have second : advance ge 2 (state .Sskip k₁ t mr) = some (state nameClear k₂ t mr) := rfl
  have secondStore : doStep ge (state nameClear k₂ t mr) = some (E0, state .Sskip k₂ t mn) := by
    apply stepAssign (l := bufExpr _name 257) (r := zero) (v' := zchar) (ofs := a.nameOfs)
    · have name : doEvalExpr ge emptyEnv t mr (.Efield ptr _name (tarray tuchar 257)) =
          some (.Vptr a.ctxBlock a.nameOfs) := ctxFieldVal layout a t mr _ _ rfl
      simp only [bufExpr, doEvalLvalue]
      rw [doEvalExpr, name]
      change some (a.ctxBlock, Ptrofs.add a.nameOfs 0, Bitfield.Full) = _
      rw [show Ptrofs.add _ 0 = _ from BitVec.add_zero _]
    · rfl
    · rfl
    · exact sn
  have third : advance ge 2 (state .Sskip k₂ t mn) = some (state payloadClear k₃ t mn) := rfl
  have thirdStore : doStep ge (state payloadClear k₃ t mn) = some (E0, state .Sskip k₃ t mf) := by
    apply stepAssign (l := bufExpr _payload_hex 65) (r := zero) (v' := zchar) (ofs := a.payloadOfs)
    · have payload : doEvalExpr ge emptyEnv t mn (.Efield ptr _payload_hex (tarray tuchar 65)) =
          some (.Vptr a.ctxBlock a.payloadOfs) := ctxFieldVal layout a t mn _ _ rfl
      simp only [bufExpr, doEvalLvalue]
      rw [doEvalExpr, payload]
      change some (a.ctxBlock, Ptrofs.add a.payloadOfs 0, Bitfield.Full) = _
      rw [show Ptrofs.add _ 0 = _ from BitVec.add_zero _]
    · rfl
    · rfl
    · exact sp
  have fourth : advance ge 2 (state .Sskip k₃ t mf) = some (state retRead k₄ t mf) := rfl
  have gotRet : doEvalExpr ge emptyEnv t mf retExpr = some (.Vint rc) :=
    (ctxFieldVal layout a t mf _ _ rfl).trans retVal
  have readStep : doStep ge (state retRead k₄ t mf) =
      some (E0, state .Sskip k₄ (t.set _t'5 (.Vint rc)) mf) := stepSet gotRet
  change advance ge (12 + 2) _ = _
  rw [advance_add _ 2 12 _ _ first, advance, firstStore]
  change advance ge (9 + 2) _ = _
  rw [advance_add _ 2 9 _ _ second, advance, secondStore]
  change advance ge (6 + 2) _ = _
  rw [advance_add _ 2 6 _ _ third, advance, thirdStore]
  change advance ge (3 + 2) _ = _
  rw [advance_add _ 2 3 _ _ fourth, advance, readStep]
  rfl

private theorem appendRun {s mid dst : State} {t₁ t₂ : Trace}
    (first : Star (Step2 ge) s t₁ mid)
    (last : Star (Step2 ge) mid t₂ dst) :
    Star (Step2 ge) s (Eapp t₁ t₂) dst := by
  induction first with
  | refl => exact last
  | step _ _ _ _ _ _ step _ he ih =>
    apply Star.step _ _ _ _ _ _ step (ih last)
    rw [he]
    exact List.append_assoc _ _ _

/-- The existing model's branch once the entry object has been parsed. -/
theorem setElem_after_entry (t : Top) (e : Entry) (fields : List (Str × JVal))
    (parsed : entryObj t.name t.payload fields = some e) :
    setElem t (.obj fields) =
      if e.seenName && e.seenPayload && memberValid e.name e.payload then
        some { t with name := [], payload := [], loads := t.loads ++ [(e.name, e.payload)] }
      else none := by
  simp only [setElem, parsed]

def Protected (a : Addresses) (before after : Mem) : Prop :=
  MemberProof.BlockFrame before after a.setBlock ∧
  MemberProof.BlockFrame before after a.schemaBlock ∧
  MemberProof.BlockFrame before after a.ctxBlock

/-- The call cut points identify the one load call and show that the
generated handler reaches it before any of its three writes. The trace of
the handler is exactly the trace supplied by that callback. -/
def LoadExecution (ge : CGenv) (a : Addresses) (m : Mem)
    (e : Entry) (cb ctx : Val) (fn : FunDef) : Prop :=
  let tail := callbackCont a cb ctx
  ∃ checked returned final trace status,
    Run ge (start a m) (.Callstate fn (loadArgs a ctx) tail checked) ∧
    Protected a m checked ∧
    CStringAt checked a.ctxBlock (Ptrofs.unsigned a.nameOfs) e.name ∧
    CStringAt checked a.ctxBlock (Ptrofs.unsigned a.payloadOfs) e.payload ∧
    Star (Step2 ge) (.Callstate fn (loadArgs a ctx) tail checked)
      trace (.Returnstate (.Vint status) tail returned) ∧
    Protected a checked returned ∧
    Run ge (.Returnstate (.Vint status) tail returned)
      (.Returnstate (.Vint status) .Kstop final) ∧
    Star (Step2 ge) (start a m)
      trace (.Returnstate (.Vint status) .Kstop final) ∧
    Writes a status returned final ∧
    Mem.load .Mint32 final a.ctxBlock (Ptrofs.unsigned a.retOfs) = some (.Vint status) ∧
    Mem.load .Mint8unsigned final a.ctxBlock (Ptrofs.unsigned a.nameOfs) = some (.Vint 0) ∧
    Mem.load .Mint8unsigned final a.ctxBlock (Ptrofs.unsigned a.payloadOfs) = some (.Vint 0)

private theorem existingBlock {m : Mem} {chunk : Chunk} {b : Block} {ofs : _root_.Int}
    {v : Val} (h : Mem.load chunk m b ofs = some v) (hs : (0 : _root_.Int) < sizeChunk chunk) :
    b ≠ m.nextblock := by
  unfold Mem.load at h
  split at h
  next access =>
    simp only [Mem.validAccess, Bool.and_eq_true] at access
    exact existing_block_of_perm access.1
      (show ofs < ofs + (sizeChunk chunk : _root_.Int) from by omega)
  next => contradiction

/-- At the post-JSON boundary the existing set model determines admission
and appends exactly the load that the callback receives. Callback I/O and
its arbitrary status are specified by the execution contract. -/
theorem upatches_set_entry_refines (layout : CompositeLayout ge) (a : Addresses) (m : Mem) (t : Top) (e : Entry)
    (fields : List (Str × JVal)) (cb ctx : Val) (fn : FunDef)
    (parsed : entryObj t.name t.payload fields = some e)
    (h : EntryMemory a m e cb ctx)
    (memberLink : FunctionSymbol ge _upatch_member_valid (.Internal member))
    (links : MemberProof.Links ge)
    (nameContract : MemberProof.NameContract ge) (decodeContract : MemberProof.DecodeContract ge)
    (callback : CallbackContract ge a cb ctx fn) :
    match setElem t (.obj fields) with
    | none => ∃ final, Run ge (start a m) (.Returnstate (.Vint (-22)) .Kstop final) ∧
        Protected a m final
    | some next =>
        next = { t with name := [], payload := [], loads := t.loads ++ [(e.name, e.payload)] } ∧
        LoadExecution ge a m e cb ctx fn := by
  have self (b : Block) : MemberProof.BlockFrame m m b :=
    ⟨rfl, fun _ _ _ => rfl⟩
  obtain ⟨steps, first⟩ := seenExec layout a m e cb ctx h
  rw [setElem_after_entry t e fields parsed]
  have rejected (hflags : (e.seenName && e.seenPayload) = false) :
      ∃ final, Run ge (start a m) (.Returnstate (.Vint (-22)) .Kstop final) ∧
        Protected a m final :=
    ⟨m, (advance_sound first).trans (advance_sound
      (missingField a m e.seenName e.seenPayload hflags)), self _, self _, self _⟩
  cases hn : e.seenName <;> cases hp : e.seenPayload
  case false.false => exact rejected (by rw [hn, hp]; rfl)
  case false.true => exact rejected (by rw [hn, hp]; rfl)
  case true.false => exact rejected (by rw [hn, hp]; rfl)
  have initial : Run ge (start a m)
      (.Callstate (.Internal member) [.Vptr a.ctxBlock a.nameOfs, .Vptr a.ctxBlock a.payloadOfs]
        (memberCont a) m) := by
    rw [hn, hp] at first
    exact (advance_sound first).trans (advance_sound (toMember layout a m memberLink))
  have bound : e.payload.length < Shirudo.Hex.sizeMax := by
    exact Nat.lt_trans h.payloadLength (by decide)
  obtain ⟨checked, run, frame⟩ := MemberProof.upatch_member_valid_refines m
    a.ctxBlock a.ctxBlock a.nameOfs a.payloadOfs e.name e.payload h.name h.payload bound
    links nameContract decodeContract
  have saved : Protected a m checked := by
    refine ⟨frame _ ?_, frame _ ?_, frame _ ?_⟩
    · exact existingBlock h.setCtx (by decide)
    · exact existingBlock h.seenName (by decide)
    · exact existing_block_of_load h.name.2 (by omega)
  have nestedRun := call_in_context (memberCont a) rfl run
  cases hv : memberValid e.name e.payload
  · rw [hv] at nestedRun
    exact ⟨checked, initial.trans (nestedRun.trans (advance_sound (invalidMember a checked))),
      saved⟩
  · rw [hv] at nestedRun
    have ready := initial.trans (nestedRun.trans (advance_sound (validMember a checked)))
    obtain ⟨setFrame, schemaFrame, ctxFrame⟩ := saved
    have name : CStringAt checked a.ctxBlock (Ptrofs.unsigned a.nameOfs) e.name :=
      ⟨h.name.1, (ctxFrame.loadbytes _ _).trans h.name.2⟩
    have payload : CStringAt checked a.ctxBlock (Ptrofs.unsigned a.payloadOfs) e.payload :=
      ⟨h.payload.1, (ctxFrame.loadbytes _ _).trans h.payload.2⟩
    have entered := ready.trans (advance_sound (toCallback layout a checked cb ctx fn callback
      ((ctxFrame.load _ _).trans h.callback) ((ctxFrame.load _ _).trans h.context)))
    obtain ⟨trace, status, returned, callbackRun, savedSet, savedSchema, savedCtx⟩ :=
      callback.call checked e hv name payload
    have called := star_append (callbackCont a cb ctx) rfl callbackRun
    obtain ⟨final, finished, stores, retValue, nameZero, payloadZero⟩ :=
      return_after_load layout a m returned e cb ctx status h
        (ctxFrame.trans savedCtx)
    have total := appendRun entered.toStar (appendRun called finished.toStar)
    exact ⟨rfl, checked, returned, final, trace, status, entered,
      ⟨setFrame, schemaFrame, ctxFrame⟩, name, payload, called,
      ⟨savedSet, savedSchema, savedCtx⟩, finished, by simpa [Eapp, E0] using total,
      stores, retValue, nameZero, payloadZero⟩

#print axioms return_after_load
#print axioms upatches_set_entry_refines

end SetEntryProof
