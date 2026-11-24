-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import JsonReaderProof
import JsonUtf8EmitProof

open CC ShirudoClight Json_reader
open CC.Integers (Ptrofs)
open Shirudo.JsonString

namespace JsonRefinement

set_option pp.maxSteps 100

private abbrev rawAfterWidth := right rawStmt
private abbrev rawCopy := right rawAfterWidth
private abbrev rawCopyFirst := left rawCopy
private abbrev rawCopyTail := right rawCopy
private abbrev rawInner := left rawCopyTail
private abbrev rawAfterCopy := right rawCopyTail

private def rawCountTemps (n : Nat) (t : TempEnv) : TempEnv :=
  let wi := Val.Vlong (w n)
  (t.set _t'24 wi).set _n wi

private def rawFirstCont (b : Block) (n : Nat) (t : TempEnv) : Cont :=
  .Kcall (some _t'25) f (frameEnv b) (rawCountTemps n t)
    (.Kseq (right rawCopyFirst) (.Kseq rawCopyTail loopCont))

private abbrev rawByteCall (a : ReaderCall) (b : Block) (ch : Nat) (k : Cont) (m : Mem) : State :=
  .Callstate (.Internal f_emit_byte)
    [destVal a.dest, .Vlong (w a.cap), .Vptr b 0, .Vint (i ch)] k m

private theorem not_long (m : Mem) (n : Nat) (hn : 0 < n) (hfit : n < 2^64) :
    Cop.semUnaryOperation .Onotbool (.Vlong (w n)) tulong m = some (.Vint 0) := by
  have nonzero : w n ≠ 0 := by
    intro h
    have h' := congrArg BitVec.toNat h
    rw [u64_toNat_repr, Nat.mod_eq_of_lt hfit] at h'
    change n = 0 at h'
    omega
  have ne : Integers.Int64.eq (w n) 0 = false := by
    change ((w n) == 0) = false
    exact beq_eq_false_iff_ne.mpr nonzero
  change some (Val.ofBool (!(!(Integers.Int64.eq (w n) 0)))) = _
  rw [ne]
  rfl

private theorem get_count (n : Nat) (t : TempEnv) :
    (rawCountTemps n t).get _n = some (.Vlong (w n)) := PTree.gss _ _ _

private theorem get_other_count (n : Nat) (t : TempEnv) (id : Ident)
    (hn : _n ≠ id) (hx : _t'24 ≠ id) :
    (rawCountTemps n t).get id = t.get id :=
  (PTree.gso _ _ _ _ hn).trans (PTree.gso _ _ _ _ hx)

private theorem len_addr (b : Block) (t : TempEnv) (m : Mem) :
    doEvalExpr ge (frameEnv b) t m (.Eaddrof (.Evar _len tulong) (tptr tulong)) =
      some (.Vptr b 0) := rfl

set_option linter.unusedSimpArgs false in
private theorem emit_raw_first (a : ReaderCall) (b : Block) (n ch : Nat) (t : TempEnv) (m : Mem)
    (hn : 0 < n) (hfit : n < 2^64) (hbyte : ch < 256)
    (hd : t.get _dst = some (destVal a.dest)) (hcap : t.get _cap = some (.Vlong (w a.cap)))
    (hch : t.get _ch = some (.Vint (i ch))) :
    run (.Returnstate (.Vlong (w n)) (widthCont b t) m)
      (rawByteCall a b ch (rawFirstCont b n t) m) := by
  have hc := get_count n t
  have hd' := (get_other_count n t _dst (by decide) (by decide)).trans hd
  have hl' := (get_other_count n t _cap (by decide) (by decide)).trans hcap
  have hh' := (get_other_count n t _ch (by decide) (by decide)).trans hch
  let signature := Ty.Tfunction [tptr tuchar, tulong, tptr tulong, tuchar] tint cc_default
  let fnBlock := (ge.genv_genv.findSymbol _emit_byte).getD Positive.xH
  have hvar : lvalOfVar ge (frameEnv b) _emit_byte signature = some (fnBlock, 0, .Full) := rfl
  have hptr : doDerefLoc signature m fnBlock 0 .Full = some (.Vptr fnBlock 0) := rfl
  have hfn : ge.genv_genv.findFunct (.Vptr fnBlock 0) = some (.Internal f_emit_byte) := rfl
  have hcast : Cop.semCast (destVal a.dest) (tptr tuchar) (tptr tuchar) m = some (destVal a.dest) := by
    cases h : a.dest <;> simp [destVal, h] <;> rfl
  have hfalse : Cop.boolVal (.Vint 0) tint m = some false := rfl
  apply advance_sound (n := 10)
  simp only [widthCont, rawStmt, ifElse, afterOpening, firstStmt, loopDispatch, loopBody, loopStmt, loopStep, finishStmt,
    loopCont, left, right, f, f_parse_string, advance, doStep, E0, setOpttemp, doEvalExpr,
    typeof, PTree.gss, not_long m n hn hfit, hfalse, Bool.false_eq_true, ite_false,
    Cop.classifyFun, doEvalExprlist, unsigned_char_id m ch hbyte, hcast, hvar, hptr, hfn,
    show (t.set _t'24 (.Vlong (w n))).set _n (.Vlong (w n)) = rawCountTemps n t from rfl,
    hc, hd', hl', hh', signature, fnBlock, len_addr]
  rfl

private def rawRetTemps (n : Nat) (t : TempEnv) (status : Integers.Int) : TempEnv :=
  ((rawCountTemps n t).set _t'25 (.Vint status)).set _ret (.Vint status)

private def rawOneTemps (t : TempEnv) : TempEnv :=
  ((rawRetTemps 1 t 0).set _t'27 (.Vlong (w 0)) |>.set _n (.Vlong (w 0)))
    |>.set _t'26 (.Vint 0)

private theorem status_not_error (m : Mem) (err : Err) :
    Cop.semUnaryOperation .Onotbool (.Vint (errno err)) tint m = some (.Vint 0) := by
  cases err <;> rfl

private theorem status_error_true (m : Mem) (err : Err) :
    Cop.boolVal (.Vint (errno err)) tint m = some true := by
  cases err <;> rfl

set_option linter.unusedSimpArgs false in
private theorem raw_first_error (b : Block) (n : Nat) (t : TempEnv) (m : Mem) (err : Err)
    (hf : Mem.free m b 0 8 = some (Mem.uncheckedFree m b 0 8)) :
    run (.Returnstate (.Vint (errno err)) (rawFirstCont b n t) m)
      (.Returnstate (.Vint (errno err)) .Kstop (Mem.uncheckedFree m b 0 8)) := by
  have falseVal : Cop.boolVal (.Vint 0) tint m = some false := rfl
  have falseConst : Cop.boolVal (.Vint (Integers.Int.repr 0)) tint m = some false := rfl
  apply advance_sound (n := 17)
  simp only [rawFirstCont, rawCopyFirst, rawCopy, rawCopyTail, rawAfterWidth, rawStmt,
    ifElse, afterOpening, firstStmt, loopDispatch, loopBody, loopStmt, loopStep, finishStmt,
    loopCont, left, right, f, f_parse_string, advance, doStep, E0, setOpttemp, doEvalExpr,
    typeof, PTree.gss, PTree.gso _ _ _ _ (by decide : _t'26 ≠ _ret),
    status_not_error, status_error_true, falseVal, falseConst, Bool.false_eq_true, ite_false, ite_true,
    free_frame _ _ hf, callCont]
  rfl

set_option linter.unusedSimpArgs false in
private theorem raw_one_done (b : Block) (t : TempEnv) (m : Mem) :
    run (.Returnstate (.Vint 0) (rawFirstCont b 1 t) m)
      (loopHead m b (rawOneTemps t)) := by
  have tcount : (rawRetTemps 1 t 0).get _n = some (.Vlong (w 1)) := by
    rw [rawRetTemps, PTree.gso _ _ _ _ (by decide : _ret ≠ _n),
      PTree.gso _ _ _ _ (by decide : _t'25 ≠ _n)]
    exact get_count 1 t
  dsimp only [rawRetTemps] at tcount
  have zeroNot : Cop.semUnaryOperation .Onotbool (.Vint 0) tint m = some (.Vint 1) := rfl
  have trueVal : Cop.boolVal (.Vint 1) tint m = some true := rfl
  have falseVal : Cop.boolVal (.Vint 0) tint m = some false := rfl
  have falseConst : Cop.boolVal (.Vint (Integers.Int.repr 0)) tint m = some false := rfl
  have dec : Cop.semBinaryOperation ge.genv_cenv .Osub (.Vlong (w 1)) tulong
      (.Vint (Integers.Int.repr 1)) tint m = some (.Vlong (w 0)) := rfl
  have boolCast : Cop.semCast (.Vlong (w 0)) tulong tbool m = some (.Vint 0) := rfl
  apply advance_sound (n := 24)
  simp only [rawFirstCont, rawCopyFirst, rawCopy, rawCopyTail, rawAfterWidth, rawStmt,
    ifElse, afterOpening, firstStmt, loopDispatch, loopHead, loopBody, loopStmt, loopStep,
    finishStmt, loopCont, left, right, f, f_parse_string, advance, doStep, E0, setOpttemp,
    doEvalExpr, typeof, PTree.gss, PTree.gso _ _ _ _ (by decide : _n ≠ _t'27),
    PTree.gso _ _ _ _ (by decide : _n ≠ _ret),
    PTree.gso _ _ _ _ (by decide : _t'26 ≠ _ret),
    PTree.gso _ _ _ _ (by decide : _t'27 ≠ _ret),
    zeroNot, trueVal, falseVal, Bool.false_eq_true, ite_false, ite_true, tcount,
    dec, boolCast,
    show Cop.semCast (.Vlong (w 0)) tulong tulong m = some (.Vlong (w 0)) from rfl]
  rfl

private theorem raw_temp_get (a : ReaderCall) (pos last : Nat) (t : TempEnv) (id : Ident)
    (h33 : _t'33 ≠ id) (h34 : _t'34 ≠ id) (h35 : _t'35 ≠ id) :
    (rawTemps a pos last t).get id = t.get id :=
  (PTree.gso _ _ _ _ h35).trans ((PTree.gso _ _ _ _ h34).trans (PTree.gso _ _ _ _ h33))

private theorem model_raw_one (r : Room) (out : List Nat) (ch : Nat) (rest : List Nat)
    (hl : 32 ≤ ch) (hq : ch ≠ 34) (hbs : ch ≠ 92) (hw : width (ch :: rest) = 1) :
    readerBranch r out (ch :: rest) =
      match emit r out ch with
      | .error err => .error err
      | .ok out' => .again out' rest := by
  have hlow : ¬ch < 32 := Nat.not_lt.mpr hl
  simp only [readerBranch, quote, backslash, hq, hbs, hlow, ite_false,
    hw, List.take_succ_cons, List.take_zero, List.drop_zero, emitAll]
  cases emit r out ch <;> rfl

/-- A full raw-byte iteration when the verified UTF-8 width is one.
An emission error exits with the same status as the model. On success
the generated code executes the exact byte and length writes and
returns to the next outer parse iteration. The incoming state has
already consumed the raw input's first byte. -/
theorem raw_width_one_step (a : ReaderCall) (m : Mem) (b : Block) (t : TempEnv)
    (pos : Nat) (byte : Byte) (tail : List Byte) (out : List Nat)
    (hl : 32 ≤ byte.toNat) (hq : byte.toNat ≠ 34) (hbs : byte.toNat ≠ 92)
    (ht : t.get _c = some (contextVal a)) (hh : t.get _ch = some (.Vint (i byte.toNat)))
    (hd : t.get _dst = some (destVal a.dest)) (hc : t.get _cap = some (.Vlong (w a.cap)))
    (hs : ReadPosition a m (pos+1) (pos+(byte :: tail).length))
    (hsize : (byte :: tail).length < 2^64)
    (hspan : (p pos : BitVec 64).toNat + (byte :: tail).length ≤ 2^64)
    (hbytes : Mem.loadbytes m a.input (Ptrofs.unsigned (p pos))
      ((byte :: tail).length : _root_.Int) = some ((byte :: tail).map MemVal.Byte))
    (hw : width ((byte :: tail).map BitVec.toNat) = 1)
    (hcap : a.cap < 2^64) (buf : EmitBuffers a.dest b 0 a.cap out.length m)
    (hf : Mem.free m b 0 8 = some (Mem.uncheckedFree m b 0 8)) :
    match readerBranch (room a.dest a.cap) out ((byte :: tail).map BitVec.toNat) with
    | .error err => run (atDispatch m b t)
        (.Returnstate (.Vint (errno err)) .Kstop (Mem.uncheckedFree m b 0 8))
    | .again out' _ => ∃ m₁ m',
        run (atDispatch m b t) (loopHead m' b (rawOneTemps (rawTemps a pos (pos+(byte :: tail).length) t))) ∧
        storeDest a.dest m out.length byte.toNat = some m₁ ∧ storeLen m₁ b 0 out'.length = some m'
    | .closed _ _ => False := by
  let ch := byte.toNat
  have hb : ch < 256 := byte.isLt
  let len := (byte :: tail).length
  let rt := rawTemps a pos (pos+len) t
  have first := raw_width_refines a m b t pos ch (byte :: tail)
    (by simp) hb hl hq hbs ht hh hs hsize hspan hbytes
  rw [hw] at first
  have pre :=
    emit_raw_first a b 1 ch rt m (by decide) (by decide) hb
      ((raw_temp_get a pos (pos+len) t _dst (by decide) (by decide) (by decide)).trans hd)
      ((raw_temp_get a pos (pos+len) t _cap (by decide) (by decide) (by decide)).trans hc)
      ((raw_temp_get a pos (pos+len) t _ch (by decide) (by decide) (by decide)).trans hh)
  have start := first.trans pre
  have next := emit_byte_refines ge m a.dest b 0 out a.cap ch buf.lengthFits hcap
    buf.lengthValue buf.destination buf.lengthWritable (buf.writable _)
  change (match readerBranch (room a.dest a.cap) out (ch :: tail.map BitVec.toNat) with
    | .error err => _
    | .again out' rest => _
    | .closed _ _ => False)
  rw [model_raw_one _ _ _ _ hl hq hbs hw]
  cases he : emit (room a.dest a.cap) out ch with
  | error err =>
    rw [he] at next
    have r := call_in_context (rawFirstCont b 1 rt) rfl next
    exact start.trans (r.trans (raw_first_error b 1 rt m err hf))
  | ok result =>
    rw [he] at next
    obtain ⟨m₁, m', r, hd', hl'⟩ := next
    have r' := call_in_context (rawFirstCont b 1 rt) rfl r
    exact ⟨m₁, m', start.trans (r'.trans (raw_one_done b rt m')), hd', hl'⟩

#print axioms raw_width_one_step

private abbrev rawInnerKont := Cont.Kseq rawAfterCopy loopCont

private def rawHead (m : Mem) (b : Block) (t : TempEnv) : State :=
  .State f rawInner rawInnerKont (frameEnv b) t m

private def innerBody : Stmt :=
  match rawInner with
  | .Sloop body _ => body
  | _ => .Sskip

private def innerIncr : Stmt :=
  match rawInner with
  | .Sloop _ incr => incr
  | _ => .Sskip

private abbrev innerKont := Cont.Kloop1 innerBody innerIncr rawInnerKont
private abbrev saveNextRet := right (right innerBody)

private def rawNextTemps (a : ReaderCall) (t : TempEnv) (remain pos ch : Nat) : TempEnv :=
  let u := t.set _t'27 (.Vlong (w remain))
  let u := u.set _n (.Vlong (w remain))
  let u := u.set _t'26 (.Vint 1)
  let u := u.set _t'28 (ptr a pos)
  u.set _t'32 (.Vint (byteArg ch))

private def rawNextCont (b : Block) (t : TempEnv) : Cont :=
  .Kcall (some _t'29) f (frameEnv b) t (.Kseq saveNextRet innerKont)

set_option linter.unusedSimpArgs false in
private theorem raw_enter_inner (b : Block) (n : Nat) (t : TempEnv) (m : Mem) :
    run (.Returnstate (.Vint 0) (rawFirstCont b n t) m)
      (rawHead m b (rawRetTemps n t 0)) := by
  apply advance_sound (n := 5)
  simp only [rawFirstCont, rawCopyFirst, rawCopy, rawCopyTail, rawAfterWidth, rawStmt,
    ifElse, afterOpening, firstStmt, loopDispatch, loopBody, loopStmt, loopStep, finishStmt,
    loopCont, left, right, f, f_parse_string, advance, doStep, E0, setOpttemp, doEvalExpr,
    typeof, PTree.gss]
  rfl

private theorem long_as_bool (m : Mem) (n : Nat) (hn : 0 < n) (hfit : n < 2^64) :
    Cop.semCast (.Vlong (w n)) tulong tbool m = some (.Vint 1) := by
  have nonzero : w n ≠ 0 := by
    intro h
    have h' := congrArg BitVec.toNat h
    rw [u64_toNat_repr, Nat.mod_eq_of_lt hfit] at h'
    change n = 0 at h'
    omega
  have ne : Integers.Int64.eq (w n) 0 = false := by
    change ((w n) == 0) = false
    exact beq_eq_false_iff_ne.mpr nonzero
  change some (Val.Vint (if Integers.Int64.eq (w n) 0 then 0 else 1)) = _
  rw [ne]
  rfl

set_option linter.unusedSimpArgs false in
private theorem raw_next_call (a : ReaderCall) (b : Block) (t : TempEnv) (m m' : Mem)
    (remain pos ch : Nat) (hr : 0 < remain) (hfit : remain < 2^64) (hbyte : ch < 256)
    (hc : t.get _c = some (contextVal a)) (hd : t.get _dst = some (destVal a.dest))
    (hcap : t.get _cap = some (.Vlong (w a.cap)))
    (hn : t.get _n = some (.Vlong (w (remain+1)))) (hret : t.get _ret = some (.Vint 0))
    (hp : Mem.load .Mint64 m a.context (Ptrofs.unsigned a.contextOffset) = some (ptr a pos))
    (hs : storeCursor a m (pos+1) = some m')
    (hb : Mem.load .Mint8unsigned m' a.input (Ptrofs.unsigned (p pos)) = some (.Vint (byteArg ch))) :
    run (rawHead m b t)
      (rawByteCall a b ch (rawNextCont b (rawNextTemps a t remain pos ch)) m') := by
  have zeroNot : Cop.semUnaryOperation .Onotbool (.Vint 0) tint m = some (.Vint 1) := rfl
  have trueVal : Cop.boolVal (.Vint 1) tint m = some true := rfl
  have dec : Cop.semBinaryOperation ge.genv_cenv .Osub (.Vlong (w (remain+1))) tulong
      (.Vint (Integers.Int.repr 1)) tint m = some (.Vlong (w remain)) := by
    change some (Val.Vlong (Integers.Int64.sub (w (remain+1)) (w 1))) = _
    rw [u64_sub (remain+1) 1 (by omega), Nat.add_sub_cancel]
  have hpl : lvalOfField ge (.Tstruct _pctx noattr) _p (.Vptr a.context a.contextOffset) =
      some (a.context, a.contextOffset, .Full) := p_lvalue a
  have hnext : Cop.semBinaryOperation ge.genv_cenv .Oadd (.Vptr a.input (p pos)) (tptr tuchar)
      (.Vint (Integers.Int.repr 1)) tint m = some (.Vptr a.input (p (pos+1))) := ptr_inc a m pos
  have hassign : doAssignLoc ge.genv_cenv (tptr tuchar) m a.context a.contextOffset .Full
      (.Vptr a.input (p (pos+1))) = some m' := hs
  have hcastptr : Cop.semCast (.Vptr a.input (p (pos+1))) (tptr tuchar) (tptr tuchar) m =
      some (.Vptr a.input (p (pos+1))) := rfl
  let signature := Ty.Tfunction [tptr tuchar, tulong, tptr tulong, tuchar] tint cc_default
  let fnBlock := (ge.genv_genv.findSymbol _emit_byte).getD Positive.xH
  have hvar : lvalOfVar ge (frameEnv b) _emit_byte signature = some (fnBlock, 0, .Full) := rfl
  have hptr : doDerefLoc signature m' fnBlock 0 .Full = some (.Vptr fnBlock 0) := rfl
  have hfn : ge.genv_genv.findFunct (.Vptr fnBlock 0) = some (.Internal f_emit_byte) := rfl
  have hcast : Cop.semCast (destVal a.dest) (tptr tuchar) (tptr tuchar) m' = some (destVal a.dest) := by
    cases h : a.dest <;> simp [destVal, h] <;> rfl
  apply advance_sound (n := 25)
  simp (disch := decide) only [rawHead, rawInner, rawInnerKont, rawAfterCopy, rawCopyTail,
    rawCopy, rawAfterWidth, rawStmt, ifElse, afterOpening, firstStmt, loopDispatch,
    loopBody, loopStmt, loopStep, finishStmt, loopCont, left, right, f, f_parse_string,
    advance, doStep, E0, doEvalExpr, typeof, PTree.gss, PTree.gso, zeroNot, trueVal,
    ite_true, hret, hn, dec, long_as_bool m remain hr hfit,
    show Cop.semCast (.Vlong (w remain)) tulong tulong m = some (.Vlong (w remain)) from rfl,
    hc, contextVal, ctx_value, hpl, p_deref a m pos hp, ptr, hnext, hcastptr, doEvalLvalue,
    hassign, char_load _ _ _ _ hb, Cop.classifyFun, doEvalExprlist, signature, hvar, hptr,
    hfn, fnBlock, hcast, hd, hcap, unsigned_char_cast m' ch hbyte, unsigned_char_id m' ch hbyte,
    len_addr]
  rfl

private def returnedNext (t : TempEnv) (status : Integers.Int) : TempEnv :=
  ((t.set _t'29 (.Vint status)).set _ret (.Vint status))

set_option linter.unusedSimpArgs false in
private theorem raw_next_resumed (b : Block) (t : TempEnv) (m : Mem) (status : Integers.Int) :
    run (.Returnstate (.Vint status) (rawNextCont b t) m) (rawHead m b (returnedNext t status)) := by
  apply advance_sound (n := 5)
  simp only [rawNextCont, saveNextRet, innerKont, innerBody, innerIncr, rawInnerKont,
    rawInner, rawCopy, rawCopyTail, rawAfterCopy, rawAfterWidth, rawStmt, ifElse,
    afterOpening, firstStmt, loopDispatch, loopBody, loopStmt, loopStep, finishStmt, loopCont,
    left, right, f, f_parse_string, advance, doStep, E0, setOpttemp, doEvalExpr, typeof, PTree.gss]
  rfl

set_option linter.unusedSimpArgs false in
private theorem raw_inner_error (b : Block) (t : TempEnv) (m : Mem) (err : Err)
    (hr : t.get _ret = some (.Vint (errno err)))
    (hf : Mem.free m b 0 8 = some (Mem.uncheckedFree m b 0 8)) :
    run (rawHead m b t) (.Returnstate (.Vint (errno err)) .Kstop (Mem.uncheckedFree m b 0 8)) := by
  have falseConst : Cop.boolVal (.Vint (Integers.Int.repr 0)) tint m = some false := rfl
  apply advance_sound (n := 12)
  simp only [rawHead, rawInnerKont, rawInner, rawCopy, rawCopyTail, rawAfterCopy,
    rawAfterWidth, rawStmt, ifElse, afterOpening, firstStmt, loopDispatch, loopBody, loopStmt,
    loopStep, finishStmt, loopCont, left, right, f, f_parse_string, advance, doStep, E0,
    doEvalExpr, typeof, PTree.gss, PTree.gso _ _ _ _ (by decide : _t'26 ≠ _ret),
    hr, status_not_error, status_error_true, show Cop.boolVal (.Vint 0) tint m = some false from rfl,
    falseConst, Bool.false_eq_true, ite_false, ite_true, free_frame _ _ hf, callCont]
  rfl

private def afterRaw (t : TempEnv) : TempEnv :=
  ((t.set _t'27 (.Vlong (w 0))).set _n (.Vlong (w 0))).set _t'26 (.Vint 0)

set_option linter.unusedSimpArgs false in
private theorem raw_inner_done (b : Block) (t : TempEnv) (m : Mem)
    (hn : t.get _n = some (.Vlong (w 1))) (hr : t.get _ret = some (.Vint 0)) :
    run (rawHead m b t) (loopHead m b (afterRaw t)) := by
  have zeroNot : Cop.semUnaryOperation .Onotbool (.Vint 0) tint m = some (.Vint 1) := rfl
  have trueVal : Cop.boolVal (.Vint 1) tint m = some true := rfl
  have falseVal : Cop.boolVal (.Vint 0) tint m = some false := rfl
  have dec : Cop.semBinaryOperation ge.genv_cenv .Osub (.Vlong (w 1)) tulong
      (.Vint (Integers.Int.repr 1)) tint m = some (.Vlong (w 0)) := rfl
  have boolCast : Cop.semCast (.Vlong (w 0)) tulong tbool m = some (.Vint 0) := rfl
  apply advance_sound (n := 19)
  simp (disch := decide) only [rawHead, rawInnerKont, rawInner, rawCopy, rawCopyTail, rawAfterCopy,
    rawAfterWidth, rawStmt, ifElse, afterOpening, firstStmt, loopDispatch, loopHead, loopBody,
    loopStmt, loopStep, finishStmt, loopCont, left, right, f, f_parse_string, advance, doStep, E0,
    doEvalExpr, typeof, PTree.gss, PTree.gso, hn, hr, zeroNot, trueVal, falseVal, Bool.false_eq_true,
    ite_false, ite_true, dec, boolCast,
    show Cop.semCast (.Vlong (w 0)) tulong tulong m = some (.Vlong (w 0)) from rfl]
  rfl

structure RawLocations (a : ReaderCall) (b : Block) : Prop where
  inputContext : a.input ≠ a.context
  lengthContext : b ≠ a.context
  inputLength : a.input ≠ b
  destination : ∀ db ofs, a.dest = some (db, ofs) →
    a.input ≠ db ∧ a.context ≠ db ∧ b ≠ db

private def RawBytes (a : ReaderCall) (m : Mem) : Nat → List Byte → Prop
  | _, [] => True
  | pos, c :: cs =>
    Mem.load .Mint8unsigned m a.input (Ptrofs.unsigned (p pos)) =
      some (.Vint (byteArg c.toNat)) ∧ RawBytes a m (pos+1) cs

private theorem raw_bytes_frame (a : ReaderCall) {m mf : Mem}
    (h : ∀ ofs, Mem.load .Mint8unsigned mf a.input ofs = Mem.load .Mint8unsigned m a.input ofs)
    (pos : Nat) (xs : List Byte) (src : RawBytes a m pos xs) : RawBytes a mf pos xs := by
  induction xs generalizing pos with
  | nil => trivial
  | cons x xs ih =>
    exact ⟨(h _).trans src.1, ih (pos+1) src.2⟩

theorem raw_perm_frame {m mf : Mem} (h : mf.access = m.access) (b : Block)
    (ofs : _root_.Int) (k : PermKind) (p : Permission) :
    Mem.perm mf b ofs k p = Mem.perm m b ofs k p := by simp only [Mem.perm, h]

theorem raw_access_frame {m mf : Mem} (h : mf.access = m.access) (c : Chunk) (b : Block)
    (ofs : _root_.Int) (p : Permission) :
    Mem.validAccess mf c b ofs p = Mem.validAccess m c b ofs p := by
  simp only [Mem.validAccess, Mem.rangePerm_congr (fun x => raw_perm_frame h b x .Cur p)]

theorem raw_stack_frame {m mf : Mem} (h : mf.access = m.access) (b : Block) :
    Mem.rangePerm mf b 0 8 .Cur .Freeable = Mem.rangePerm m b 0 8 .Cur .Freeable :=
  Mem.rangePerm_congr (fun x => raw_perm_frame h b x .Cur .Freeable)

theorem raw_dest_access {dst : Option (Block × Ptrofs)} {m m' : Mem} {n c : Nat}
    (h : storeDest dst m n c = some m') : m'.access = m.access := by
  cases dst with
  | none => cases h; rfl
  | some dest => rcases dest with ⟨_, _⟩; exact Mem.store_access h

theorem raw_dest_load {dst : Option (Block × Ptrofs)} {m m' : Mem} {n c : Nat}
    (h : storeDest dst m n c = some m') (ck : Chunk) (b : Block) (ofs : _root_.Int)
    (hsep : ∀ db dofs, dst = some (db, dofs) → b ≠ db) :
    Mem.load ck m' b ofs = Mem.load ck m b ofs := by
  cases dst with
  | none => cases h; rfl
  | some dest =>
    rcases dest with ⟨db, dofs⟩
    exact Mem.load_store_other h ck b ofs (.inl (hsep db dofs rfl))

theorem raw_emit_frame {dst : Option (Block × Ptrofs)} {m mf : Mem}
    {b : Block} {cap n n' : Nat} (old : EmitBuffers dst b 0 cap n m)
    (h : mf.access = m.access) (hfit : n' < 2^64)
    (hl : Mem.load .Mint64 mf b 0 = some (.Vlong (w n'))) : EmitBuffers dst b 0 cap n' mf := by
  refine ⟨hfit, hl, (raw_access_frame h _ _ _ _).trans old.lengthWritable, ?_, ?_⟩
  · cases dst with
    | none => trivial
    | some dest =>
      rcases dest with ⟨db, ofs⟩
      simpa only [destValid, Mem.weakValidPointer, Mem.validPointer, raw_perm_frame h] using old.destination
  · intro j jmax jcap
    have hr := old.writable j jmax jcap
    cases dst with
    | none => trivial
    | some dest => rcases dest with ⟨db, ofs⟩; simpa only [destWritable, raw_access_frame h] using hr

private structure RawBuffers (a : ReaderCall) (b : Block) (pos : Nat) (xs : List Byte)
    (n : Nat) (m : Mem) : Prop where
  source : RawBytes a m pos xs
  cursor : Mem.load .Mint64 m a.context (Ptrofs.unsigned a.contextOffset) = some (ptr a pos)
  cursorWritable : Mem.validAccess m .Mint64 a.context (Ptrofs.unsigned a.contextOffset) .Writable = true
  emitter : EmitBuffers a.dest b 0 a.cap n m
  stack : Mem.rangePerm m b 0 8 .Cur .Freeable = true

private theorem raw_cursor_store_exists {a : ReaderCall} {m : Mem} (pos : Nat)
    (h : Mem.validAccess m .Mint64 a.context (Ptrofs.unsigned a.contextOffset) .Writable = true) :
    ∃ m', storeCursor a m pos = some m' := by
  simp [storeCursor, Mem.store, h]

private theorem raw_buffers_cursor {a : ReaderCall} {b : Block} {pos n : Nat}
    {c : Byte} {cs : List Byte} {m m' : Mem} (loc : RawLocations a b)
    (buf : RawBuffers a b pos (c :: cs) n m)
    (hs : storeCursor a m (pos+1) = some m') :
    RawBuffers a b (pos+1) cs n m' ∧ Mem.load .Mint8unsigned m' a.input (Ptrofs.unsigned (p pos)) =
      some (.Vint (byteArg c.toNat)) := by
  have step : Mem.store .Mint64 m a.context (Ptrofs.unsigned a.contextOffset)
      (ptr a (pos+1)) = some m' := hs
  have h := Mem.store_access step
  have src (ofs : _root_.Int) :
      Mem.load .Mint8unsigned m' a.input ofs = Mem.load .Mint8unsigned m a.input ofs :=
    Mem.load_store_other step _ _ _ (.inl loc.inputContext)
  have hl := (Mem.load_store_other step .Mint64 b 0 (.inl loc.lengthContext)).trans buf.emitter.lengthValue
  exact ⟨⟨raw_bytes_frame a src _ _ buf.source.2, Mem.load_store_same step,
    (raw_access_frame h _ _ _ _).trans buf.cursorWritable,
    raw_emit_frame buf.emitter h buf.emitter.lengthFits hl,
    (raw_stack_frame h _).trans buf.stack⟩, (src _).trans buf.source.1⟩

private theorem raw_buffers_emit {a : ReaderCall} {b : Block} {pos n c : Nat}
    {xs : List Byte} {m md mf : Mem} (loc : RawLocations a b)
    (buf : RawBuffers a b pos xs n m) (nfit : n+1 < 2^64)
    (hd : storeDest a.dest m n c = some md) (hl : storeLen md b 0 (n+1) = some mf) :
    RawBuffers a b pos xs (n+1) mf := by
  have lenStore : Mem.store .Mint64 md b 0 (.Vlong (w (n+1))) = some mf := hl
  have h := (Mem.store_access lenStore).trans (raw_dest_access hd)
  have src (ofs : _root_.Int) :
      Mem.load .Mint8unsigned mf a.input ofs = Mem.load .Mint8unsigned m a.input ofs :=
    (Mem.load_store_other lenStore _ _ _ (.inl loc.inputLength)).trans
      (raw_dest_load hd _ _ _ (fun db ofs he => (loc.destination db ofs he).1))
  have cur := (Mem.load_store_other lenStore .Mint64 a.context (Ptrofs.unsigned a.contextOffset)
    (.inl loc.lengthContext.symm)).trans
      (raw_dest_load hd .Mint64 a.context (Ptrofs.unsigned a.contextOffset)
        (fun db ofs he => (loc.destination db ofs he).2.1))
  exact ⟨raw_bytes_frame a src _ _ buf.source, cur.trans buf.cursor,
    (raw_access_frame h _ _ _ _).trans buf.cursorWritable,
    raw_emit_frame buf.emitter h nfit (Mem.load_store_same lenStore),
    (raw_stack_frame h _).trans buf.stack⟩

structure RawArgs (a : ReaderCall) (t : TempEnv) : Prop where
  ctx : t.get _c = some (contextVal a)
  dst : t.get _dst = some (destVal a.dest)
  cap : t.get _cap = some (.Vlong (w a.cap))

private theorem raw_arg_frame {a : ReaderCall} {t t' : TempEnv} (h : RawArgs a t)
    (hctx : t'.get _c = t.get _c) (hdst : t'.get _dst = t.get _dst)
    (hcap : t'.get _cap = t.get _cap) : RawArgs a t' :=
  ⟨hctx.trans h.ctx, hdst.trans h.dst, hcap.trans h.cap⟩

/-- Each continuation byte advances the input, writes the output byte
when requested, and increments the saved decoded length, in that order. -/
inductive RawWrites (a : ReaderCall) (b : Block) :
    Nat → Nat → List Byte → Mem → Mem → Prop where
  | nil (pos n : Nat) (m : Mem) : RawWrites a b pos n [] m m
  | cons {pos n : Nat} {c : Byte} {cs : List Byte} {m m₁ m₂ m₃ mf : Mem} :
      storeCursor a m (pos+1) = some m₁ → storeDest a.dest m₁ n c.toNat = some m₂ →
      storeLen m₂ b 0 (n+1) = some m₃ →
      RawWrites a b (pos+1) (n+1) cs m₃ mf → RawWrites a b pos n (c :: cs) m mf

private def RawCopyOutcome (a : ReaderCall) (b : Block) (pos : Nat) (xs : List Byte)
    (out : List Nat) (m : Mem) (t : TempEnv) : Except Err (List Nat) → Prop
  | .error err => ∃ mf, run (rawHead m b t) (.Returnstate (.Vint (errno err)) .Kstop mf)
  | .ok result => ∃ mf tf, run (rawHead m b t) (loopHead mf b tf) ∧
      RawArgs a tf ∧ RawBuffers a b (pos+xs.length) [] result.length mf ∧
      RawWrites a b pos out.length xs m mf

private theorem emit_success_length {r : Room} {out out' : List Nat} {byte : Nat}
    (h : emit r out byte = .ok out') : out'.length = out.length+1 := by
  rw [emit_eq _ _ _ _ h]
  simp

private theorem raw_emit_bound {a : ReaderCall} {out out' : List Nat} {ch : Nat}
    (h : emit (room a.dest a.cap) out ch = .ok out') : out.length+1 < 2^64 := by
  unfold emit at h
  split at h
  · contradiction
  · rename_i hmax
    change ¬16777216 ≤ out.length at hmax
    omega

private theorem raw_copy_refines (a : ReaderCall) (b : Block) (loc : RawLocations a b)
    (hcap : a.cap < 2^64) (xs : List Byte) (pos : Nat) (out : List Nat) (m : Mem) (t : TempEnv)
    (hsize : xs.length+1 < 2^64) (aargs : RawArgs a t)
    (hn : t.get _n = some (.Vlong (w (xs.length+1)))) (hret : t.get _ret = some (.Vint 0))
    (buf : RawBuffers a b pos xs out.length m) :
    RawCopyOutcome a b pos xs out m t (emitAll (room a.dest a.cap) out (xs.map BitVec.toNat)) := by
  induction xs generalizing pos out m t with
  | nil =>
    have done := raw_inner_done b t m hn hret
    have ta : RawArgs a (afterRaw t) := by
      apply raw_arg_frame aargs <;> simp (disch := decide) only [afterRaw, PTree.gso]
    -- Lookup after setting distinct temporary identifiers preserves their previous values.
    exact ⟨m, afterRaw t, done, ta, by simpa using buf, RawWrites.nil pos out.length m⟩
  | cons c cs ih =>
    obtain ⟨m₁, hcursor⟩ := raw_cursor_store_exists (pos+1) buf.cursorWritable
    obtain ⟨nextBuf, byteRead⟩ := raw_buffers_cursor loc buf hcursor
    have remainFits : cs.length+1 < 2^64 := by simp only [List.length_cons] at hsize; omega
    let tc := rawNextTemps a t (cs.length+1) pos c.toNat
    let kc := rawNextCont b tc
    have first := raw_next_call a b t m m₁ (cs.length+1) pos c.toNat
      (by omega) remainFits c.isLt aargs.ctx aargs.dst aargs.cap hn hret buf.cursor hcursor byteRead
    have ea := nextBuf.emitter
    have emitted := emit_byte_refines ge m₁ a.dest b 0 out a.cap c.toNat
      ea.lengthFits hcap ea.lengthValue ea.destination ea.lengthWritable (ea.writable _)
    simp only [List.map_cons, emitAll]
    cases he : emit (room a.dest a.cap) out c.toNat with
    | error err =>
      rw [he] at emitted
      have returned := call_in_context kc rfl emitted
      have resume := raw_next_resumed b tc m₁ (errno err)
      have stop := raw_inner_error b (returnedNext tc (errno err)) m₁ err
        (PTree.gss _ _ _) (Mem.free_isSome nextBuf.stack)
      exact ⟨_, first.trans (returned.trans (resume.trans stop))⟩
    | ok out' =>
      rw [he] at emitted
      obtain ⟨m₂, m₃, executed, hdest, hlen⟩ := emitted
      have outEq := emit_success_length he
      rw [outEq] at hlen
      have updated := raw_buffers_emit loc nextBuf (raw_emit_bound he) hdest hlen
      let tf := returnedNext tc 0
      have newArgs : RawArgs a tf := by
        apply raw_arg_frame aargs <;>
          simp (disch := decide) only [tf, tc, returnedNext, rawNextTemps, PTree.gso]
      have newN : tf.get _n = some (.Vlong (w (cs.length+1))) := by
        simp (disch := decide) only [tf, tc, returnedNext, rawNextTemps, PTree.gso, PTree.gss]
      have nxt := ih (pos+1) out' m₃ tf remainFits newArgs newN (PTree.gss _ _ _)
        (by rw [outEq]; exact updated)
      have pre := first.trans ((call_in_context kc rfl executed).trans (raw_next_resumed b tc m₃ 0))
      cases rest : emitAll (room a.dest a.cap) out' (cs.map BitVec.toNat) with
      | error err =>
        rw [rest] at nxt
        obtain ⟨mf, hs⟩ := nxt
        simp only [rest]
        exact ⟨mf, pre.trans hs⟩
      | ok result =>
        rw [rest] at nxt
        obtain ⟨mf, te, hs, ta, fin, writes⟩ := nxt
        rw [outEq] at writes
        have posEq : pos + (c :: cs).length = (pos+1) + cs.length := by simp; omega
        simp only [rest]
        exact ⟨mf, te, pre.trans hs, ta, by rw [posEq]; exact fin, .cons hcursor hdest hlen writes⟩

theorem raw_ptr_unsigned (pos : Nat) (h : pos < 2^64) :
    Ptrofs.unsigned (p pos) = (pos : _root_.Int) := by
  exact u64_unsigned pos h

private theorem signed_octet (b : Byte) :
    decodeVal .Mint8unsigned [MemVal.Byte b] = .Vint (byteArg b.toNat) := by
  have h : ∀ b : Fin 256,
      decodeVal .Mint8unsigned [MemVal.Byte (BitVec.ofNat 8 b.val)] =
        .Vint (byteArg b.val) := by decide +kernel
  have eq : BitVec.ofNat 8 b.toNat = b  := (BitVec.ofNat_toNat 8 b).trans (BitVec.setWidth_eq b)
  simpa only [eq] using h ⟨b.toNat, b.isLt⟩

private theorem raw_bytes_of_span (a : ReaderCall) (m : Mem) (pos : Nat) (xs : List Byte)
    (hpos : pos + xs.length < 2^64)
    (hread : Mem.loadbytes m a.input (pos : _root_.Int) (xs.length : _root_.Int) =
      some (xs.map MemVal.Byte)) : RawBytes a m pos xs := by
  induction xs generalizing pos with
  | nil => trivial
  | cons b bs ih =>
    have hxs : Mem.loadbytes m a.input (pos : _root_.Int)
        ((((b :: bs).map MemVal.Byte).length : Nat) : _root_.Int) =
        some ((b :: bs).map MemVal.Byte) := by simpa only [List.length_map] using hread
    have char := load_byte_at m a.input (pos : _root_.Int) ((b :: bs).map MemVal.Byte)
      hxs 0 (.Byte b) rfl .Mint8unsigned rfl rfl
    simp only [Int.ofNat_zero, Int.add_zero, signed_octet] at char
    have rest := loadbytes_drop hxs 1 (by simp)
    have hpos' : (pos+1)+bs.length < 2^64 := by simp only [List.length_cons] at hpos; omega
    refine ⟨?_, ih (pos+1) hpos' ?_⟩
    · rw [raw_ptr_unsigned pos (by omega)]
      exact char
    · simpa only [List.map_cons, List.length_cons, List.length_map, Nat.add_sub_cancel,
        List.drop_succ_cons, List.drop_zero, Int.natCast_add, Int.ofNat_one] using rest

private theorem raw_bytes_take (a : ReaderCall) (m : Mem) (p : Nat) (xs : List Byte)
    (h : RawBytes a m p xs) (n : Nat) : RawBytes a m p (xs.take n) := by
  induction xs generalizing p n with
  | nil => simpa only [List.take_nil] using h
  | cons b bs ih =>
    cases n with
    | zero => trivial
    | succ n => exact ⟨h.1, ih (p+1) h.2 n⟩

theorem model_raw_positive (r : Room) (out : List Nat) (byte : Byte) (tail : List Byte)
    (n : Nat) (hl : 32 ≤ byte.toNat) (hq : byte.toNat ≠ 34) (hbs : byte.toNat ≠ 92)
    (hw : width ((byte :: tail).map BitVec.toNat) = n+1) :
    readerBranch r out ((byte :: tail).map BitVec.toNat) =
      match emitAll r out ((byte :: tail.take n).map BitVec.toNat) with
      | .error err => .error err
      | .ok out' => .again out' ((tail.drop n).map BitVec.toNat) := by
  have hlow : ¬byte.toNat < 32 := Nat.not_lt.mpr hl
  simp only [List.map_cons] at hw ⊢
  simp only [readerBranch, quote, backslash, hq, hbs, hlow, ite_false, hw,
    List.take_succ_cons, List.map_take, List.map_drop]
  rfl

/-- All valid raw bytes are copied by the actual parser for widths one
through four. An error stops with the model's exact error code. On
success the cursor advances by the width, the first byte and its length
update execute, and each remaining byte executes the ordered updates
described by `RawWrites` before the next outer iteration. -/
theorem raw_width_positive_step (a : ReaderCall) (m : Mem) (b : Block) (t : TempEnv)
    (pos n : Nat) (byte : Byte) (tail : List Byte) (out : List Nat)
    (hl : 32 ≤ byte.toNat) (hq : byte.toNat ≠ 34) (hbs : byte.toNat ≠ 92)
    (hargs : RawArgs a t) (hh : t.get _ch = some (.Vint (i byte.toNat)))
    (hs : ReadPosition a m (pos+1) (pos+(byte :: tail).length))
    (hpos : pos + (byte :: tail).length < 2^64)
    (hbytes : Mem.loadbytes m a.input (Ptrofs.unsigned (p pos))
      ((byte :: tail).length : _root_.Int) = some ((byte :: tail).map MemVal.Byte))
    (hw : width ((byte :: tail).map BitVec.toNat) = n+1)
    (hcap : a.cap < 2^64) (buf : EmitBuffers a.dest b 0 a.cap out.length m)
    (loc : RawLocations a b)
    (hwrite : Mem.validAccess m .Mint64 a.context (Ptrofs.unsigned a.contextOffset) .Writable = true)
    (hstack : Mem.rangePerm m b 0 8 .Cur .Freeable = true) :
    match readerBranch (room a.dest a.cap) out ((byte :: tail).map BitVec.toNat) with
    | .error err => ∃ mf, run (atDispatch m b t) (.Returnstate (.Vint (errno err)) .Kstop mf)
    | .again out' _ => ∃ mf tf m₁ m₂,
        run (atDispatch m b t) (loopHead mf b tf) ∧ RawArgs a tf ∧
        Mem.load .Mint64 mf a.context (Ptrofs.unsigned a.contextOffset) = some (ptr a (pos+n+1)) ∧
        Mem.load .Mint64 mf b 0 = some (.Vlong (w out'.length)) ∧
        storeDest a.dest m out.length byte.toNat = some m₁ ∧
        storeLen m₁ b 0 (out.length+1) = some m₂ ∧
        RawWrites a b (pos+1) (out.length+1) (tail.take n) m₂ mf
    | .closed _ _ => False := by
  let ch := byte.toNat
  let len := (byte :: tail).length
  let rt := rawTemps a pos (pos+len) t
  have hnle := (width_le ((byte :: tail).map BitVec.toNat)).1
  rw [hw, List.length_map, List.length_cons] at hnle
  have hn : n ≤ tail.length := by omega
  have hlen : len < 2^64 := by change pos+len < 2^64 at hpos; omega
  have hnfit : n+1 < 2^64 := by simp only [len, List.length_cons] at hlen; omega
  have span : (p pos : BitVec 64).toNat + len ≤ 2^64 := by
    change (w pos).toNat + len ≤ 2^64
    rw [u64_toNat_repr, Nat.mod_eq_of_lt (by omega : pos < 18446744073709551616)]
    omega
  have init := raw_width_refines a m b t pos ch (byte :: tail) (by simp) byte.isLt
    hl hq hbs hargs.ctx hh hs hlen span hbytes
  rw [hw] at init
  have rcontext : RawArgs a rt := by
    apply raw_arg_frame hargs <;> exact raw_temp_get _ _ _ _ _ (by decide) (by decide) (by decide)
  have byteArg' : rt.get _ch = some (.Vint (i ch)) :=
    (raw_temp_get _ _ _ _ _ (by decide) (by decide) (by decide)).trans hh
  have begin := init.trans (emit_raw_first a b (n+1) ch rt m (by omega) hnfit byte.isLt
    rcontext.dst rcontext.cap byteArg')
  have first := emit_byte_refines ge m a.dest b 0 out a.cap ch buf.lengthFits hcap
    buf.lengthValue buf.destination buf.lengthWritable (buf.writable _)
  rw [model_raw_positive _ _ _ _ _ hl hq hbs hw]
  simp only [List.map_cons, emitAll]
  cases he : emit (room a.dest a.cap) out ch with
  | error err =>
    rw [he] at first
    have body := call_in_context (rawFirstCont b (n+1) rt) rfl first
    exact ⟨_, begin.trans (body.trans (raw_first_error b (n+1) rt m err (Mem.free_isSome hstack)))⟩
  | ok out₁ =>
    rw [he] at first
    obtain ⟨m₁, m₂, first, hd, hl⟩ := first
    have hEq := emit_success_length he
    rw [hEq] at hl
    have reads : RawBytes a m pos (byte :: tail) := by
      apply raw_bytes_of_span _ _ _ _ hpos
      rwa [raw_ptr_unsigned pos (by omega)] at hbytes
    let cs := tail.take n
    have hb0 : RawBuffers a b (pos+1) cs out.length m :=
      ⟨raw_bytes_take a m (pos+1) tail reads.2 n, hs.1, hwrite, buf, hstack⟩
    have hb1 := raw_buffers_emit loc hb0 (raw_emit_bound he) hd hl
    let tr := rawRetTemps (n+1) rt 0
    have rargs : RawArgs a tr := by
      apply raw_arg_frame rcontext <;>
        simp (disch := decide) only [tr, rawRetTemps, rawCountTemps, PTree.gso]
    have cslen : cs.length = n := by simp [cs, Nat.min_eq_left hn]
    have rc : tr.get _n = some (.Vlong (w (cs.length+1))) := by
      rw [cslen]
      simp (disch := decide) only [tr, rawRetTemps, rawCountTemps, PTree.gso, PTree.gss]
    have rest := raw_copy_refines a b loc hcap cs (pos+1) out₁ m₂ tr
      (by rw [cslen]; exact hnfit) rargs rc (PTree.gss _ _ _) (by rw [hEq]; exact hb1)
    have pre := begin.trans ((call_in_context (rawFirstCont b (n+1) rt) rfl first).trans
      (raw_enter_inner b (n+1) rt m₂))
    cases hfinal : emitAll (room a.dest a.cap) out₁ (cs.map BitVec.toNat) with
    | error err =>
      rw [hfinal] at rest
      obtain ⟨mf, done⟩ := rest
      simp only [cs] at hfinal
      simp only [hfinal]
      exact ⟨mf, pre.trans done⟩
    | ok result =>
      rw [hfinal] at rest
      obtain ⟨mf, tf, done, finalArgs, finalBuf, writes⟩ := rest
      rw [hEq] at writes
      have cur := finalBuf.cursor
      rw [cslen, show pos+1+n = pos+n+1 by omega] at cur
      simp only [cs] at hfinal
      simp only [hfinal]
      exact ⟨mf, tf, m₁, m₂, pre.trans done, finalArgs, cur,
        finalBuf.emitter.lengthValue, hd, hl, writes⟩

#print axioms raw_width_positive_step

end JsonRefinement
