-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import JsonReaderProof
import JsonUtf8EmitProof

open CC ShirudoClight Json_reader
open CC.Integers (Ptrofs)
open Shirudo.JsonString

namespace JsonRefinement

def ifThen : Stmt → Stmt
  | .Sifthenelse _ s _ => s
  | _ => .Sskip

def escapeStmt := ifThen (right loopDispatch)
def switchSeq := right (right escapeStmt)
def switchStmt := left switchSeq
def afterSwitch := right switchSeq

def atSwitch (m : Mem) (b : Block) (t : TempEnv) : State :=
  .State f switchStmt (.Kseq afterSwitch loopCont) (frameEnv b) t m

def loadedEscape (a : ReaderCall) (pos last e : Nat) (t : TempEnv) : TempEnv :=
  let t := t.set _t'49 (ptr a pos)
  let t := t.set _t'50 (ptr a last)
  let t := t.set _t'3 (ptr a pos)
  let t := t.set _t'48 (.Vint (byteArg e))
  t.set _e (.Vint (byteArg e))

set_option pp.maxSteps 130
set_option maxHeartbeats 9000000
set_option maxRecDepth 8192

private theorem signed_char_fin : ∀ (b : Fin 256),
    Cop.semCast (.Vint (byteArg b.val)) tuchar tuchar Mem.empty =
      some (.Vint (byteArg b.val)) := by
  decide +kernel

private theorem signed_char_id (m : Mem) (e : Nat) (h : e < 256) :
    Cop.semCast (.Vint (byteArg e)) tuchar tuchar m = some (.Vint (byteArg e)) :=
  signed_char_fin ⟨e, h⟩

set_option linter.unusedSimpArgs false in
theorem escape_eof_refines (a : ReaderCall) (m : Mem) (b : Block) (t : TempEnv)
    (pos : Nat) (hp : pos < 2^64) (hs : side a m pos pos)
    (ht : t.get _c = some (contextVal a)) (hc : t.get _ch = some (.Vint (i 92)))
    (hf : Mem.free m b 0 8 = some (Mem.uncheckedFree m b 0 8)) :
    run (atDispatch m b t) (.Returnstate (.Vint (errno .inval)) .Kstop (Mem.uncheckedFree m b 0 8)) := by
  obtain ⟨⟨hpos, hlast⟩, hs⟩ := hs
  have hpl : lvalOfField ge (.Tstruct _pctx noattr) _p (.Vptr a.context a.contextOffset) =
      some (a.context, a.contextOffset, .Full) := p_lvalue a
  have hel : lvalOfField ge (.Tstruct _pctx noattr) _end (.Vptr a.context a.contextOffset) =
      some (a.context, endOffset a, .Full) := e_lvalue a
  have hg := p_ge a m pos pos hp hp hs
  have hq : Cop.semBinaryOperation ge.genv_cenv .Oeq (.Vint (i 92)) tuchar
      (.Vint (CC.Integers.Int.repr 34)) tint m = some (Val.ofBool false) := rfl
  have hb : Cop.semBinaryOperation ge.genv_cenv .Oeq (.Vint (i 92)) tuchar
      (.Vint (CC.Integers.Int.repr 92)) tint m = some (Val.ofBool true) := rfl
  apply advance_sound (n := 13)
  simp only [atDispatch, loopDispatch, loopCont, loopBody, loopStep, loopStmt, finishStmt,
    afterOpening, firstStmt, left, right, f, f_parse_string, advance, E0, doStep, doEvalExpr, typeof,
    ht, contextVal, ctx_value, hpl, p_deref _ _ _ hpos, hel, e_deref _ _ _ hlast,
    PTree.gss, PTree.gso _ _ _ _ (by decide : _t'49 ≠ _c),
    PTree.gso _ _ _ _ (by decide : _t'50 ≠ _t'49),
    hc, hq, hb, hg, Nat.le_refl, decide_true, bool_ofBool, Bool.false_eq_true, ite_true, ite_false,
    free_frame _ _ hf, callCont]
  rfl

set_option linter.unusedSimpArgs false in
theorem escape_read (a : ReaderCall) (m m' : Mem) (b : Block) (t : TempEnv)
    (pos last e : Nat) (ho : last < 2^64) (hl : pos < last) (he : e < 256)
    (hs : side a m pos last)
    (ht : t.get _c = some (contextVal a)) (hc : t.get _ch = some (.Vint (i 92)))
    (hread : Mem.load .Mint8unsigned m' a.input (Ptrofs.unsigned (p pos)) =
      some (.Vint (byteArg e)))
    (hw : storeCursor a m (pos+1) = some m') :
    run (atDispatch m b t) (atSwitch m' b (loadedEscape a pos last e t)) := by
  obtain ⟨⟨hpos, hlast⟩, hs⟩ := hs
  have hpl : lvalOfField ge (.Tstruct _pctx noattr) _p (.Vptr a.context a.contextOffset) =
      some (a.context, a.contextOffset, .Full) := p_lvalue a
  have hel : lvalOfField ge (.Tstruct _pctx noattr) _end (.Vptr a.context a.contextOffset) =
      some (a.context, endOffset a, .Full) := e_lvalue a
  have hg : Cop.semBinaryOperation ge.genv_cenv .Oge (.Vptr a.input (p pos)) (tptr tuchar)
      (.Vptr a.input (p last)) (tptr tuchar) m = some (Val.ofBool (decide (last ≤ pos))) :=
    p_ge a m pos last ho (by omega) hs
  have hn : Cop.semBinaryOperation ge.genv_cenv .Oadd (.Vptr a.input (p pos)) (tptr tuchar)
      (.Vint (CC.Integers.Int.repr 1)) tint m = some (.Vptr a.input (p (pos+1))) :=
    ptr_inc a m pos
  have hh : doAssignLoc ge.genv_cenv (tptr tuchar) m a.context a.contextOffset .Full
      (.Vptr a.input (p (pos+1))) = some m' := hw
  have hpcast : Cop.semCast (.Vptr a.input (p (pos+1))) (tptr tuchar) (tptr tuchar) m =
      some (.Vptr a.input (p (pos+1))) := rfl
  have hq : Cop.semBinaryOperation ge.genv_cenv .Oeq (.Vint (i 92)) tuchar
      (.Vint (CC.Integers.Int.repr 34)) tint m = some (Val.ofBool false) := rfl
  have hb : Cop.semBinaryOperation ge.genv_cenv .Oeq (.Vint (i 92)) tuchar
      (.Vint (CC.Integers.Int.repr 92)) tint m = some (Val.ofBool true) := rfl
  apply advance_sound (n := 26)
  simp only [atDispatch, loopDispatch, loopCont, loopBody, loopStep, loopStmt, finishStmt,
    afterOpening, firstStmt, left, right, f, f_parse_string, advance, E0, doStep, doEvalExpr, typeof,
    ht, contextVal, ctx_value, hpl, p_deref _ _ _ hpos, hel, e_deref _ _ _ hlast,
    PTree.gss, PTree.gso _ _ _ _ (by decide : _t'49 ≠ _c),
    PTree.gso _ _ _ _ (by decide : _t'50 ≠ _t'49), PTree.gso _ _ _ _ (by decide : _t'50 ≠ _c),
    PTree.gso _ _ _ _ (by decide : _t'3 ≠ _c),
    hc, hq, hb, hg, decide_eq_false (show ¬last ≤ pos by omega), bool_ofBool, Bool.false_eq_true,
    ite_true, ite_false, doEvalLvalue, ptr, hn, hpcast, hh, char_load _ _ _ _ hread, signed_char_id _ _ he]
  rfl


def switchLabels : LStmts :=
  match switchStmt with | .Sswitch _ cases => cases | _ => .LSnil

def escapeKey (e : Nat) : CC.Z :=
  (Cop.semSwitchArg (.Vint (byteArg e)) tuchar).getD 0

def selected (e : Nat) : LStmts := selectSwitch (escapeKey e) switchLabels

def caseTail (e : Nat) : Stmt :=
  match selected e with
  | .LSnil => .Sskip
  | .LScons _ _ tail => seqOfLabeledStatement tail

def switchCont : Cont := .Kswitch (.Kseq afterSwitch loopCont)

def atSelected (m : Mem) (b : Block) (t : TempEnv) (e : Nat) : State :=
  .State f (seqOfLabeledStatement (selected e)) switchCont (frameEnv b) t m

theorem select_escape (m : Mem) (b : Block) (t : TempEnv) (e : Nat)
    (he : t.get _e = some (.Vint (byteArg e))) :
    run (atSwitch m b t) (atSelected m b t e) := by
  have ht : switchStmt = .Sswitch (.Etempvar _e tuchar) switchLabels := rfl
  apply advance_sound (n := 1)
  simp only [advance, atSwitch, ht, doStep, doEvalExpr, he, typeof]
  rfl

def simpleId (e : Nat) : Ident :=
  if e = 34 then _t'4
  else if e = 92 then _t'5
  else if e = 47 then _t'6
  else if e = 98 then _t'7
  else if e = 102 then _t'8
  else if e = 110 then _t'9
  else if e = 114 then _t'10
  else _t'11

private def simpleSave (e : Nat) : Stmt := .Sset _ret (.Etempvar (simpleId e) tint)
private def afterEmit (e : Nat) : Cont :=
  .Kseq (simpleSave e) (.Kseq .Sbreak (.Kseq (caseTail e) switchCont))

private def simpleContext (e : Nat) (b : Block) (t : TempEnv) : Cont :=
  .Kcall (some (simpleId e)) f (frameEnv b) t (afterEmit e)

private def emitTy := Ty.Tfunction [tptr tuchar, tulong, tptr tulong, tuchar] tint cc_default

private def emitStmt (e byte : Nat) : Stmt :=
  .Scall (some (simpleId e)) (.Evar _emit_byte emitTy)
    [.Etempvar _dst (tptr tuchar), .Etempvar _cap tulong,
     .Eaddrof (.Evar _len tulong) (tptr tulong),
     .Econst_int (i byte) tint]

private theorem simple_values (e byte : Nat) (h : simpleEscape e = some byte) :
    (e = 34 ∧ byte = 34) ∨ (e = 92 ∧ byte = 92) ∨
    (e = 47 ∧ byte = 47) ∨ (e = 98 ∧ byte = 8) ∨
    (e = 102 ∧ byte = 12) ∨ (e = 110 ∧ byte = 10) ∨
    (e = 114 ∧ byte = 13) ∨ (e = 116 ∧ byte = 9) := by
  unfold simpleEscape at h
  repeat' first | split at h | contradiction
  all_goals simp_all

private theorem simple_site (m : Mem) (b : Block) (t : TempEnv) (e byte : Nat)
    (h : simpleEscape e = some byte) :
    run (atSelected m b t e)
      (.State f (emitStmt e byte) (afterEmit e) (frameEnv b) t m) := by
  rcases simple_values e byte h with h | h | h | h | h | h | h | h
  all_goals obtain ⟨rfl, rfl⟩ := h
  all_goals exact advance_sound (n := 3) rfl

private theorem emit_value (m : Mem) (byte : Nat) (hb : byte < 256) :
    Cop.semCast (.Vint (i byte)) tint tuchar m = some (.Vint (i byte)) := by
  change some (Val.Vint (CC.Integers.Int.zero_ext 8 (i byte))) = _
  rw [zero_ext8_repr byte hb]

set_option linter.unusedSimpArgs false in
private theorem emit_site (m : Mem) (b : Block) (t : TempEnv) (e byte cap : Nat)
    (dst : Option (Block × Ptrofs))
    (hb : byte < 256) (hd : t.get _dst = some (destVal dst))
    (hc : t.get _cap = some (.Vlong (w cap))) :
    run (.State f (emitStmt e byte) (afterEmit e) (frameEnv b) t m)
      (.Callstate (.Internal f_emit_byte)
        [destVal dst, .Vlong (w cap), .Vptr b 0, .Vint (i byte)] (simpleContext e b t) m) := by
  let sym := (ge.genv_genv.findSymbol _emit_byte).getD Positive.xH
  have hvar : lvalOfVar ge (frameEnv b) _emit_byte emitTy = some (sym, 0, .Full) := rfl
  have hfun : doDerefLoc emitTy m sym 0 .Full = some (.Vptr sym 0) := rfl
  have hfd : ge.genv_genv.findFunct (.Vptr sym 0) = some (.Internal f_emit_byte) := rfl
  have hlen : lvalOfVar ge (frameEnv b) _len tulong = some (b, 0, .Full) := rfl
  have hdst : Cop.semCast (destVal dst) (tptr tuchar) (tptr tuchar) m = some (destVal dst) := by
    cases dst with
    | none => rfl
    | some pair => rcases pair with ⟨db, ofs⟩; rfl
  apply advance_sound (n := 1)
  simp only [advance, E0, doStep, emitStmt, emitTy, Cop.classifyFun, typeof,
    doEvalExpr, doEvalLvalue, doEvalExprlist, hvar, hfun, hfd, hd, hc, hlen,
    hdst, emit_value _ _ hb]
  rfl

def doneTemps (t : TempEnv) (e : Nat) (v : Val) : TempEnv :=
  (t.set (simpleId e) v).set _ret v

set_option linter.unusedSimpArgs false in
private theorem post_simple_error (m : Mem) (b : Block) (t : TempEnv) (e : Nat) (err : Err)
    (hf : Mem.free m b 0 8 = some (Mem.uncheckedFree m b 0 8)) :
    run (.Returnstate (.Vint (errno err)) (simpleContext e b t) m)
      (.Returnstate (.Vint (errno err)) .Kstop (Mem.uncheckedFree m b 0 8)) := by
  have h : Cop.boolVal (.Vint (errno err)) tint m = some true := by cases err <;> rfl
  have hs : afterSwitch = .Sifthenelse (.Etempvar _ret tint)
      (.Sreturn (some (.Etempvar _ret tint))) .Sskip := rfl
  apply advance_sound (n := 9)
  simp only [advance, E0, doStep, simpleContext, afterEmit, simpleSave, switchCont,
    setOpttemp, PTree.gss, hs, doEvalExpr, typeof, h, ite_true, callCont, free_frame _ _ hf]
  rfl

set_option linter.unusedSimpArgs false in
private theorem post_simple_ok (m : Mem) (b : Block) (t : TempEnv) (e : Nat) :
    run (.Returnstate (.Vint 0) (simpleContext e b t) m)
      (loopHead m b (doneTemps t e (.Vint 0))) := by
  have hs : afterSwitch = .Sifthenelse (.Etempvar _ret tint)
      (.Sreturn (some (.Etempvar _ret tint))) .Sskip := rfl
  apply advance_sound (n := 10)
  simp only [advance, E0, doStep, simpleContext, afterEmit, simpleSave, switchCont,
    setOpttemp, PTree.gss, hs, doEvalExpr, typeof,
    show Cop.boolVal (.Vint 0) tint m = some false from rfl, Bool.false_eq_true, ite_false,
    loopCont, loopStep, loopStmt, afterOpening, firstStmt, left, right, f, f_parse_string]
  rfl

/-- Generated simple escape branch. The cursor has already consumed the
escape byte. The model output step controls its exact return and write. -/
theorem simple_switch_refines (m : Mem) (b : Block) (t : TempEnv) (e byte cap : Nat)
    (dst : Option (Block × Ptrofs)) (out : List Nat)
    (hs : simpleEscape e = some byte)
    (he : t.get _e = some (.Vint (byteArg e))) (hd : t.get _dst = some (destVal dst))
    (hc : t.get _cap = some (.Vlong (w cap))) (hcap : cap < 2^64)
    (buf : EmitBuffers dst b 0 cap out.length m)
    (hf : Mem.free m b 0 8 = some (Mem.uncheckedFree m b 0 8)) :
    match emit (room dst cap) out byte with
    | .error err =>
      run (atSwitch m b t)
        (.Returnstate (.Vint (errno err)) .Kstop (Mem.uncheckedFree m b 0 8))
    | .ok out' =>
      ∃ m₁ m',
        run (atSwitch m b t) (loopHead m' b (doneTemps t e (.Vint 0))) ∧
        storeDest dst m out.length byte = some m₁ ∧
        storeLen m₁ b 0 out'.length = some m' := by
  have hb : byte < 256 := by
    rcases simple_values e byte hs with h | h | h | h | h | h | h | h <;> omega
  have journey := (select_escape m b t e he).trans
    ((simple_site m b t e byte hs).trans (emit_site m b t e byte cap dst hb hd hc))
  have emits := emit_byte_refines ge m dst b 0 out cap byte buf.lengthFits hcap buf.lengthValue
    buf.destination buf.lengthWritable (buf.writable out.length)
  cases hx : emit (room dst cap) out byte with
  | error err =>
    rw [hx] at emits
    let k := simpleContext e b t
    exact journey.trans ((call_in_context k rfl emits).trans (post_simple_error m b t e err hf))
  | ok out' =>
    rw [hx] at emits
    obtain ⟨m₁, m', hm, h1, h2⟩ := emits
    let k := simpleContext e b t
    exact ⟨m₁, m', journey.trans ((call_in_context k rfl hm).trans (post_simple_ok m' b t e)), h1, h2⟩

private def caseKeys : LStmts → List CC.Z
  | .LSnil => []
  | .LScons none _ tail => caseKeys tail
  | .LScons (some k) _ tail => k :: caseKeys tail

private theorem case_miss (n : CC.Z) (ls : LStmts) (h : n ∉ caseKeys ls) :
    selectSwitchCase n ls = none := by
  cases ls with
  | LSnil => rfl
  | LScons label s tail =>
    cases label with
    | none => exact case_miss n tail h
    | some key =>
      have hn : key ≠ n := by
        intro hk
        subst key
        exact h List.mem_cons_self
      have ht : n ∉ caseKeys tail := fun hm => h (List.mem_cons_of_mem key hm)
      simp only [selectSwitchCase, hn, ite_false, case_miss n tail ht]
termination_by structural ls

private theorem default_key_fin : ∀ e : Fin 256,
    simpleEscape e.val = none → e.val ≠ 117 →
    escapeKey e.val ∉ [34, 92, 47, 98, 102, 110, 114, 116, 117] := by
  decide +kernel

set_option linter.unusedSimpArgs false in
theorem invalid_switch_refines (m : Mem) (b : Block) (t : TempEnv) (e : Nat)
    (he : t.get _e = some (.Vint (byteArg e))) (hb : e < 256)
    (hs : simpleEscape e = none) (hu : e ≠ 117)
    (hf : Mem.free m b 0 8 = some (Mem.uncheckedFree m b 0 8)) :
    run (atSwitch m b t) (.Returnstate (.Vint (errno .inval)) .Kstop (Mem.uncheckedFree m b 0 8)) := by
  have hn : escapeKey e ∉ caseKeys switchLabels := default_key_fin ⟨e, hb⟩ hs hu
  have hdefault := case_miss (escapeKey e) switchLabels hn
  refine (select_escape m b t e he).trans ?_
  have hselected : selected e = selectSwitchDefault switchLabels := by simp [selected, selectSwitch, hdefault]
  have hd : seqOfLabeledStatement (selectSwitchDefault switchLabels) =
      .Ssequence (.Sreturn (some (.Eunop .Oneg (.Econst_int (i 22) tint) tint))) .Sskip := rfl
  apply advance_sound (n := 2)
  simp only [atSelected, hselected, hd, advance, E0, doStep, doEvalExpr, typeof,
    free_frame _ _ hf, callCont, switchCont, loopCont]
  rfl

#print axioms simple_switch_refines
#print axioms invalid_switch_refines
#print axioms escape_eof_refines
#print axioms escape_read


/-- One full simple escape branch, starting immediately after the
backslash. The output transition operates on the cursor-updated memory. -/
theorem escape_simple_refines (a : ReaderCall) (m m' : Mem) (b : Block) (t : TempEnv)
    (pos last e byte : Nat) (out : List Nat)
    (ho : last < 2^64) (hl : pos < last) (he : e < 256) (hs : simpleEscape e = some byte)
    (hr : side a m pos last) (ht : t.get _c = some (contextVal a))
    (hc : t.get _ch = some (.Vint (i 92)))
    (hd : t.get _dst = some (destVal a.dest)) (hcap : t.get _cap = some (.Vlong (w a.cap)))
    (hfit : a.cap < 2^64)
    (hread : Mem.load .Mint8unsigned m' a.input (Ptrofs.unsigned (p pos)) =
      some (.Vint (byteArg e)))
    (hw : storeCursor a m (pos+1) = some m')
    (buf : EmitBuffers a.dest b 0 a.cap out.length m')
    (hf : Mem.free m' b 0 8 = some (Mem.uncheckedFree m' b 0 8)) :
    match emit (room a.dest a.cap) out byte with
    | .error err =>
      run (atDispatch m b t)
        (.Returnstate (.Vint (errno err)) .Kstop (Mem.uncheckedFree m' b 0 8))
    | .ok out' =>
      ∃ m₁ mf,
        run (atDispatch m b t) (loopHead mf b (doneTemps (loadedEscape a pos last e t) e (.Vint 0))) ∧
        storeDest a.dest m' out.length byte = some m₁ ∧
        storeLen m₁ b 0 out'.length = some mf := by
  let next := loadedEscape a pos last e t
  have hd' : next.get _dst = some (destVal a.dest) := by
    simp only [next, loadedEscape, PTree.gso _ _ _ _ (by decide : _e ≠ _dst),
      PTree.gso _ _ _ _ (by decide : _t'48 ≠ _dst), PTree.gso _ _ _ _ (by decide : _t'3 ≠ _dst),
      PTree.gso _ _ _ _ (by decide : _t'50 ≠ _dst), PTree.gso _ _ _ _ (by decide : _t'49 ≠ _dst), hd]
  have hcap' : next.get _cap = some (.Vlong (w a.cap)) := by
    simp only [next, loadedEscape, PTree.gso _ _ _ _ (by decide : _e ≠ _cap),
      PTree.gso _ _ _ _ (by decide : _t'48 ≠ _cap), PTree.gso _ _ _ _ (by decide : _t'3 ≠ _cap),
      PTree.gso _ _ _ _ (by decide : _t'50 ≠ _cap), PTree.gso _ _ _ _ (by decide : _t'49 ≠ _cap), hcap]
  have ep := escape_read a m m' b t pos last e ho hl he hr ht hc hread hw
  have step := simple_switch_refines m' b next e byte a.cap a.dest out hs (PTree.gss _ _ _)
    hd' hcap' hfit buf hf
  cases hx : emit (room a.dest a.cap) out byte with
  | error err => rw [hx] at step; exact ep.trans step
  | ok xs =>
    rw [hx] at step
    obtain ⟨m₁, mf, hrun, hd', hl'⟩ := step
    exact ⟨m₁, mf, ep.trans hrun, hd', hl'⟩

#print axioms escape_simple_refines

end JsonRefinement
