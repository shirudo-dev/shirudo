-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import JsonSurrogateProof

open CC ShirudoClight Json_reader
open CC.Integers (Ptrofs)
open Shirudo.JsonString

namespace JsonRefinement

set_option pp.maxSteps 140
set_option maxHeartbeats 8000000
set_option maxRecDepth 8192

private def lit (n : Nat) : Expr := .Econst_int (i n) tint
private def cpVar := Expr.Etempvar _cp tint
private def shiftExpr (n : Nat) : Expr := .Ebinop .Oshr cpVar (lit n) tint
private def tag (n : Nat) (e : Expr) : Expr := .Ebinop .Oor (lit n) e tint
private def follow (e : Expr) : Expr := tag 128 (.Ebinop .Oand e (lit 63) tint)

private def firstExpr := tag 240 (shiftExpr 18)
private def secondExpr := follow (shiftExpr 12)
private def thirdExpr := follow (shiftExpr 6)
private def fourthExpr := follow cpVar

private def firstByte (cp : Nat) := 240 ||| (cp >>> 18)
private def continuationByte (n : Nat) := 128 ||| (n &&& 63)
private def secondByte (cp : Nat) := continuationByte (cp >>> 12)
private def thirdByte (cp : Nat) := continuationByte (cp >>> 6)
private def fourthByte (cp : Nat) := continuationByte cp

private theorem firstFits (cp : Nat) (h : cp ≤ 0x10ffff) : firstByte cp < 256 := by
  unfold firstByte
  have hn : cp >>> 18 < 16 := by rw [shr]; omega
  rw [or_low 240 _ (by decide) (by omega) (by omega)]
  omega

private theorem followFits (n : Nat) : continuationByte n < 256 := by
  unfold continuationByte
  rw [and3f, or_low 128 _ (by decide) (by omega) (by omega)]
  omega

private theorem sem_shift (m : Mem) (n k : Nat) (hn : n < 2^31) (hk : k < 32) :
    Cop.semBinaryOperation ge.genv_cenv .Oshr (.Vint (i n)) tint
      (.Vint (i k)) tint m = some (.Vint (i (n >>> k))) := by
  have hnt : (i n).toNat = n := by
    rw [u32_toNat_repr, Nat.mod_eq_of_lt (by omega : n < 4294967296)]
  have hkt : (i k).toNat = k := by
    rw [u32_toNat_repr, Nat.mod_eq_of_lt (by omega : k < 4294967296)]
  have hbound : Integers.Int.ltu (i k) Integers.Int.iwordsize = true := by
    change decide ((i k).toNat < (32 : BitVec 32).toNat) = true
    rw [hkt]
    exact decide_eq_true hk
  change (if Integers.Int.ltu (i k) Integers.Int.iwordsize then
    some (Val.Vint (Integers.Int.shr (i n) (i k))) else none) = _
  rw [hbound]
  change some (Val.Vint ((i n).sshiftRight (i k).toNat)) = _
  have msb : (i n).msb = false := by
    rw [BitVec.msb_eq_false_iff_two_mul_lt, hnt]
    omega
  rw [hkt, BitVec.sshiftRight_eq_of_msb_false msb]
  congr 2
  apply BitVec.eq_of_toNat_eq
  rw [BitVec.toNat_ushiftRight, hnt, u32_toNat_repr,
    Nat.mod_eq_of_lt (by have := Nat.shiftRight_le n k; omega : n >>> k < 4294967296)]

private theorem sem_pack (m : Mem) (a b : Nat) :
    Cop.semBinaryOperation ge.genv_cenv .Oor (.Vint (i a)) tint
      (.Vint (i b)) tint m = some (.Vint (i (a ||| b))) := by
  change some (Val.Vint (BitVec.ofInt 32 a ||| BitVec.ofInt 32 b)) =
    some (Val.Vint (BitVec.ofInt 32 ((a ||| b : Nat) : _root_.Int)))
  rw [BitVec.ofInt_natCast 32 a, BitVec.ofInt_natCast 32 b,
    BitVec.ofInt_natCast 32 (a ||| b), BitVec.ofNat_or]

private theorem sem_mask (m : Mem) (a b : Nat) :
    Cop.semBinaryOperation ge.genv_cenv .Oand (.Vint (i a)) tint
      (.Vint (i b)) tint m = some (.Vint (i (a &&& b))) := by
  change some (Val.Vint (BitVec.ofInt 32 a &&& BitVec.ofInt 32 b)) =
    some (Val.Vint (BitVec.ofInt 32 ((a &&& b : Nat) : _root_.Int)))
  rw [BitVec.ofInt_natCast 32 a, BitVec.ofInt_natCast 32 b,
    BitVec.ofInt_natCast 32 (a &&& b), BitVec.ofNat_and]

private theorem eval_first (m : Mem) (b : Block) (t : TempEnv) (cp : Nat)
    (hcp : cp < 2^31) (ht : t.get _cp = some (.Vint (i cp))) :
    doEvalExpr ge (frameEnv b) t m firstExpr = some (.Vint (i (firstByte cp))) := by
  simp only [firstExpr, tag, shiftExpr, cpVar, lit, doEvalExpr, typeof, ht,
    sem_shift m cp 18 hcp (by decide), sem_pack, firstByte]

private theorem eval_follow_shift (m : Mem) (b : Block) (t : TempEnv) (cp k : Nat)
    (hcp : cp < 2^31) (hk : k < 32) (ht : t.get _cp = some (.Vint (i cp))) :
    doEvalExpr ge (frameEnv b) t m (follow (shiftExpr k)) =
      some (.Vint (i (continuationByte (cp >>> k)))) := by
  simp only [follow, tag, shiftExpr, cpVar, lit, doEvalExpr, typeof, ht,
    sem_shift m cp k hcp hk, sem_mask, sem_pack, continuationByte]

private theorem eval_follow_last (m : Mem) (b : Block) (t : TempEnv) (cp : Nat)
    (ht : t.get _cp = some (.Vint (i cp))) :
    doEvalExpr ge (frameEnv b) t m fourthExpr = some (.Vint (i (fourthByte cp))) := by
  simp only [fourthExpr, follow, tag, cpVar, lit, doEvalExpr, typeof, ht,
    sem_mask, sem_pack, fourthByte, continuationByte]

private def emitSig := Ty.Tfunction [tptr tuchar, tulong, tptr tulong, tuchar] tint cc_default

private def rememberRet (id : Ident) : Stmt := .Sset _ret (.Etempvar id tint)

private def emitBlock (id : Ident) (e : Expr) : Stmt :=
  .Ssequence (.Scall (some id) (.Evar _emit_byte emitSig)
    [.Etempvar _dst (tptr tuchar), .Etempvar _cap tulong,
     .Eaddrof (.Evar _len tulong) (tptr tulong), e]) (rememberRet id)

private def guarded (id : Ident) (e : Expr) : Stmt :=
  .Sifthenelse (.Eunop .Onotbool (.Etempvar _ret tint) tint) (emitBlock id e) .Sskip

private def lastGuard := guarded _t'23 fourthExpr
private def secondTail := Stmt.Ssequence (guarded _t'22 thirdExpr) lastGuard
private def firstTail := Stmt.Ssequence (guarded _t'21 secondExpr) secondTail
private def fourBlock := Stmt.Ssequence (emitBlock _t'20 firstExpr) firstTail
private def encodeBreak : Cont := .Kseq .Sbreak unicodeBase

private def firstFollow : Cont := .Kseq firstTail encodeBreak
private def secondFollow : Cont := .Kseq secondTail encodeBreak
private def thirdFollow : Cont := .Kseq lastGuard encodeBreak

private def encodeCallCont (id : Ident) (b : Block) (t : TempEnv) (k : Cont) : Cont :=
  .Kcall (some id) f (frameEnv b) t (.Kseq (rememberRet id) k)

private def encodeCall (dst : Option (Block × Ptrofs)) (cap : Nat) (b : Block)
    (byte : Nat) (k : Cont) (m : Mem) : State :=
  .Callstate (.Internal f_emit_byte)
    [destVal dst, .Vlong (w cap), .Vptr b 0, .Vint (i byte)] k m

private def saved (t : TempEnv) (id : Ident) (res : CC.Integers.Int) : TempEnv :=
  (t.set id (.Vint res)).set _ret (.Vint res)

private def t0 (t : TempEnv) := saved t _t'20 0
private def t1 (t : TempEnv) := saved (t0 t) _t'21 0
private def t2 (t : TempEnv) := saved (t1 t) _t'22 0
def afterFour (t : TempEnv) := saved (t2 t) _t'23 0

private def k0 (b : Block) (t : TempEnv) := encodeCallCont _t'20 b t firstFollow
private def k1 (b : Block) (t : TempEnv) := encodeCallCont _t'21 b (t0 t) secondFollow
private def k2 (b : Block) (t : TempEnv) := encodeCallCont _t'22 b (t1 t) thirdFollow
private def k3 (b : Block) (t : TempEnv) := encodeCallCont _t'23 b (t2 t) encodeBreak

private theorem read_saved (t : TempEnv) (id key : Ident) (res : CC.Integers.Int)
    (hid : id ≠ key) (hret : _ret ≠ key) :
    (saved t id res).get key = t.get key := by
  simp only [saved, PTree.gso _ _ _ _ hid, PTree.gso _ _ _ _ hret]

set_option linter.unusedSimpArgs false in
private theorem emit_site (dst : Option (Block × Ptrofs)) (m : Mem) (b : Block)
    (t : TempEnv) (k : Cont) (id : Ident) (e : Expr) (cap byte : Nat)
    (hbyte : byte < 256) (hTy : typeof e = tint)
    (hval : doEvalExpr ge (frameEnv b) t m e = some (.Vint (i byte)))
    (hd : t.get _dst = some (destVal dst)) (hc : t.get _cap = some (.Vlong (w cap))) :
    run (.State f (emitBlock id e) k (frameEnv b) t m)
      (encodeCall dst cap b byte (encodeCallCont id b t k) m) := by
  let sym := (ge.genv_genv.findSymbol _emit_byte).getD Positive.xH
  have hvar : lvalOfVar ge (frameEnv b) _emit_byte
      (.Tfunction [tptr tuchar, tulong, tptr tulong, tuchar] tint cc_default) =
      some (sym, 0, .Full) := rfl
  have hfn : doDerefLoc (.Tfunction [tptr tuchar, tulong, tptr tulong, tuchar] tint cc_default)
      m sym 0 .Full = some (.Vptr sym 0) := rfl
  have hfd : ge.genv_genv.findFunct (.Vptr sym 0) = some (.Internal f_emit_byte) := rfl
  have hlen : lvalOfVar ge (frameEnv b) _len tulong = some (b, 0, .Full) := rfl
  have hcast : Cop.semCast (destVal dst) (tptr tuchar) (tptr tuchar) m = some (destVal dst) := by
    cases dst with
    | none => rfl
    | some pair => rcases pair with ⟨db, ofs⟩; rfl
  have hb : Cop.semCast (.Vint (i byte)) tint tuchar m = some (.Vint (i byte)) := by
    change some (Val.Vint (CC.Integers.Int.zero_ext 8 (i byte))) = _
    rw [zero_ext8_repr byte hbyte]
  unfold typeof at hTy
  have hcl : Cop.semCast (.Vlong (w cap)) tulong tulong m = some (.Vlong (w cap)) := rfl
  have hlp : Cop.semCast (.Vptr b 0) (tptr tulong) (tptr tulong) m = some (.Vptr b 0) := rfl
  apply advance_sound (n := 2)
  simp only [advance, E0, doStep, emitBlock, emitSig, doEvalExprlist, doEvalExpr, doEvalLvalue,
    typeof, Cop.classifyFun, hvar, hfn, hfd, hlen, hcast, hb, hTy, hval, hd, hc, hcl, hlp]
  rfl

set_option linter.unusedSimpArgs false in
private theorem start_four (m : Mem) (b : Block) (t : TempEnv) (cp : Nat)
    (hlo : 65536 ≤ cp) (hhi : cp ≤ 0x10ffff) (hc : t.get _cp = some (.Vint (i cp))) :
    run (atUnicodeOutput m b t)
      (.State f (emitBlock _t'20 firstExpr) firstFollow (frameEnv b) t m) := by
  let bmp := ifThen (left unicodeOutput)
  have shape : unicodeOutput = .Ssequence
    (.Sifthenelse (.Ebinop .Olt cpVar (lit 65536) tint) bmp fourBlock) .Sbreak := rfl
  have hlt : Cop.semBinaryOperation ge.genv_cenv .Olt (.Vint (i cp)) tint
      (.Vint (i 65536)) tint m = some (Val.ofBool false) := by
    have h := cmp_i32_lt m cp 65536 (by omega) (by decide)
    rw [decide_eq_false (show ¬cp < 65536 from Nat.not_lt.mpr hlo)] at h
    exact h
  apply advance_sound (n := 3)
  simp only [advance, E0, doStep, atUnicodeOutput, shape, cpVar, lit, doEvalExpr, typeof, hc, hlt,
    bool_ofBool, Bool.false_eq_true, ite_false, fourBlock]
  rfl

private theorem save_result (m : Mem) (b : Block) (t : TempEnv) (k : Cont)
    (id : Ident) (v : CC.Integers.Int) :
    run (.Returnstate (.Vint v) (encodeCallCont id b t k) m)
      (.State f .Sskip k (frameEnv b) (saved t id v) m) :=
  advance_sound (n := 3) (by
    simp only [advance, E0, doStep, encodeCallCont, rememberRet, setOpttemp, doEvalExpr, PTree.gss, saved])


private structure EmitArgs (t : TempEnv) (dst : Option (Block × Ptrofs)) (cap cp : Nat) : Prop where
  code : t.get _cp = some (.Vint (i cp))
  dest : t.get _dst = some (destVal dst)
  capVal : t.get _cap = some (.Vlong (w cap))

private theorem saved_args {t : TempEnv} {dst : Option (Block × Ptrofs)} {cap cp : Nat}
    (h : EmitArgs t dst cap cp) (id : Ident) (v : CC.Integers.Int)
    (hpc : id ≠ _cp) (hd : id ≠ _dst) (hc : id ≠ _cap) :
    EmitArgs (saved t id v) dst cap cp :=
  ⟨(read_saved t id _cp v hpc (by decide)).trans h.code,
    (read_saved t id _dst v hd (by decide)).trans h.dest,
    (read_saved t id _cap v hc (by decide)).trans h.capVal⟩

set_option linter.unusedSimpArgs false in
private theorem guarded_then (m : Mem) (b : Block) (t : TempEnv) (k : Cont)
    (id : Ident) (e : Expr) (h : t.get _ret = some (.Vint 0)) :
    run (.State f (guarded id e) k (frameEnv b) t m)
      (.State f (emitBlock id e) k (frameEnv b) t m) := by
  apply advance_sound (n := 1)
  simp only [advance, E0, doStep, guarded, doEvalExpr, typeof, h,
    show Cop.semUnaryOperation .Onotbool (.Vint 0) tint m = some (.Vint 1) from rfl,
    show Cop.boolVal (.Vint 1) tint m = some true from rfl, ite_true]

set_option linter.unusedSimpArgs false in
private theorem guarded_else (m : Mem) (b : Block) (t : TempEnv) (k : Cont)
    (id : Ident) (e : Expr) (err : Err) (h : t.get _ret = some (.Vint (errno err))) :
    run (.State f (guarded id e) k (frameEnv b) t m)
      (.State f .Sskip k (frameEnv b) t m) := by
  have hn : Cop.semUnaryOperation .Onotbool (.Vint (errno err)) tint m = some (.Vint 0) := by
    cases err <;> rfl
  apply advance_sound (n := 1)
  simp only [advance, E0, doStep, guarded, doEvalExpr, typeof, h, hn,
    show Cop.boolVal (.Vint 0) tint m = some false from rfl, Bool.false_eq_true, ite_false]

private theorem step_seq (m : Mem) (b : Block) (t : TempEnv) (s rest : Stmt) :
    run (.State f .Sskip (.Kseq (.Ssequence s rest) encodeBreak) (frameEnv b) t m)
      (.State f s (.Kseq rest encodeBreak) (frameEnv b) t m) :=
  advance_sound (n := 2) rfl

private theorem step_last (m : Mem) (b : Block) (t : TempEnv) (s : Stmt) :
    run (.State f .Sskip (.Kseq s encodeBreak) (frameEnv b) t m)
      (.State f s encodeBreak (frameEnv b) t m) :=
  advance_sound (n := 1) rfl

private theorem enter_break (m : Mem) (b : Block) (t : TempEnv) :
    run (.State f .Sskip encodeBreak (frameEnv b) t m) (unicodeBreak m b t) :=
  advance_sound (n := 1) rfl

private theorem fail_tail_last (m : Mem) (b : Block) (t : TempEnv) (err : Err)
    (hr : t.get _ret = some (.Vint (errno err))) :
    run (.State f .Sskip thirdFollow (frameEnv b) t m) (unicodeBreak m b t) :=
  (step_last m b t lastGuard).trans
    ((guarded_else m b t encodeBreak _t'23 fourthExpr err hr).trans (enter_break m b t))

private theorem fail_tail_third (m : Mem) (b : Block) (t : TempEnv) (err : Err)
    (hr : t.get _ret = some (.Vint (errno err))) :
    run (.State f .Sskip secondFollow (frameEnv b) t m) (unicodeBreak m b t) :=
  (step_seq m b t (guarded _t'22 thirdExpr) lastGuard).trans
    ((guarded_else m b t thirdFollow _t'22 thirdExpr err hr).trans (fail_tail_last m b t err hr))

private theorem fail_tail_second (m : Mem) (b : Block) (t : TempEnv) (err : Err)
    (hr : t.get _ret = some (.Vint (errno err))) :
    run (.State f .Sskip firstFollow (frameEnv b) t m) (unicodeBreak m b t) :=
  (step_seq m b t (guarded _t'21 secondExpr) secondTail).trans
    ((guarded_else m b t secondFollow _t'21 secondExpr err hr).trans (fail_tail_third m b t err hr))

private theorem second_call (m : Mem) (b : Block) (t : TempEnv) (cap cp : Nat)
    (dst : Option (Block × Ptrofs)) (hfit : cp < 2^31) (arg : EmitArgs t dst cap cp) :
    run (.Returnstate (.Vint 0) (k0 b t) m)
      (encodeCall dst cap b (secondByte cp) (k1 b t) m) := by
  let u := t0 t
  have hu : EmitArgs u dst cap cp := saved_args arg _t'20 0 (by decide) (by decide) (by decide)
  refine (save_result m b t firstFollow _t'20 0).trans ?_
  refine (step_seq m b u (guarded _t'21 secondExpr) secondTail).trans ?_
  refine (guarded_then m b u secondFollow _t'21 secondExpr (PTree.gss _ _ _)).trans ?_
  exact emit_site dst m b u secondFollow _t'21 secondExpr cap (secondByte cp) (followFits _) rfl
    (eval_follow_shift m b u cp 12 hfit (by decide) hu.code) hu.dest hu.capVal

private theorem third_call (m : Mem) (b : Block) (t : TempEnv) (cap cp : Nat)
    (dst : Option (Block × Ptrofs)) (hfit : cp < 2^31) (arg : EmitArgs (t0 t) dst cap cp) :
    run (.Returnstate (.Vint 0) (k1 b t) m)
      (encodeCall dst cap b (thirdByte cp) (k2 b t) m) := by
  let u := t1 t
  have hu : EmitArgs u dst cap cp := saved_args arg _t'21 0 (by decide) (by decide) (by decide)
  refine (save_result m b (t0 t) secondFollow _t'21 0).trans ?_
  refine (step_seq m b u (guarded _t'22 thirdExpr) lastGuard).trans ?_
  refine (guarded_then m b u thirdFollow _t'22 thirdExpr (PTree.gss _ _ _)).trans ?_
  exact emit_site dst m b u thirdFollow _t'22 thirdExpr cap (thirdByte cp) (followFits _) rfl
    (eval_follow_shift m b u cp 6 hfit (by decide) hu.code) hu.dest hu.capVal

private theorem last_call (m : Mem) (b : Block) (t : TempEnv) (cap cp : Nat)
    (dst : Option (Block × Ptrofs)) (arg : EmitArgs (t1 t) dst cap cp) :
    run (.Returnstate (.Vint 0) (k2 b t) m)
      (encodeCall dst cap b (fourthByte cp) (k3 b t) m) := by
  let u := t2 t
  have hu : EmitArgs u dst cap cp := saved_args arg _t'22 0 (by decide) (by decide) (by decide)
  refine (save_result m b (t1 t) thirdFollow _t'22 0).trans ?_
  refine (step_last m b u lastGuard).trans ?_
  refine (guarded_then m b u encodeBreak _t'23 fourthExpr (PTree.gss _ _ _)).trans ?_
  exact emit_site dst m b u encodeBreak _t'23 fourthExpr cap (fourthByte cp) (followFits _) rfl
    (eval_follow_last m b u cp hu.code) hu.dest hu.capVal


private def Failure (b : Block) (k : Cont) : Prop :=
  ∀ m err,
    Mem.free m b 0 8 = some (Mem.uncheckedFree m b 0 8) →
    run (.Returnstate (.Vint (errno err)) k m)
      (.Returnstate (.Vint (errno err)) .Kstop (Mem.uncheckedFree m b 0 8))

private theorem fail0 (b : Block) (t : TempEnv) : Failure b (k0 b t) := by
  intro m err hf
  let u := saved t _t'20 (errno err)
  have hr : u.get _ret = some (.Vint (errno err)) := PTree.gss _ _ _
  exact (save_result m b t firstFollow _t'20 (errno err)).trans
    ((fail_tail_second m b u err hr).trans (unicode_error m b u err hr hf))

private theorem fail1 (b : Block) (t : TempEnv) : Failure b (k1 b t) := by
  intro m err hf
  let u := saved (t0 t) _t'21 (errno err)
  have hr : u.get _ret = some (.Vint (errno err)) := PTree.gss _ _ _
  exact (save_result m b (t0 t) secondFollow _t'21 (errno err)).trans
    ((fail_tail_third m b u err hr).trans (unicode_error m b u err hr hf))

private theorem fail2 (b : Block) (t : TempEnv) : Failure b (k2 b t) := by
  intro m err hf
  let u := saved (t1 t) _t'22 (errno err)
  have hr : u.get _ret = some (.Vint (errno err)) := PTree.gss _ _ _
  exact (save_result m b (t1 t) thirdFollow _t'22 (errno err)).trans
    ((fail_tail_last m b u err hr).trans (unicode_error m b u err hr hf))

private theorem fail3 (b : Block) (t : TempEnv) : Failure b (k3 b t) := by
  intro m err hf
  let u := saved (t2 t) _t'23 (errno err)
  have hr : u.get _ret = some (.Vint (errno err)) := PTree.gss _ _ _
  exact (save_result m b (t2 t) encodeBreak _t'23 (errno err)).trans
    ((enter_break m b u).trans (unicode_error m b u err hr hf))

private theorem end_four (m : Mem) (b : Block) (t : TempEnv) :
    run (.Returnstate (.Vint 0) (k3 b t) m) (loopHead m b (afterFour t)) :=
  (save_result m b (t2 t) encodeBreak _t'23 0).trans
    ((enter_break m b (afterFour t)).trans
      (unicode_success m b (afterFour t) (PTree.gss _ _ _)))

private inductive EncodeTail (dst : Option (Block × Ptrofs)) (cap : Nat) (b : Block)
    (done : Mem → State) : Cont → List Nat → Prop where
  | last {k : Cont} : Failure b k →
      (∀ m, run (.Returnstate (.Vint 0) k m) (done m)) →
      EncodeTail dst cap b done k []
  | more {k k' : Cont} {x : Nat} {xs : List Nat} : Failure b k →
      (∀ m, run (.Returnstate (.Vint 0) k m) (encodeCall dst cap b x k' m)) →
      isCallCont k' = true → EncodeTail dst cap b done k' xs →
      EncodeTail dst cap b done k (x :: xs)

private def byteSequenceOutcome (dst : Option (Block × Ptrofs)) (b : Block)
    (n : Nat) (bytes : List Nat) (m : Mem) (source : State) (done : Mem → State) :
    Except Err (List Nat) → Prop
  | .error err => ∃ mf count, count < bytes.length ∧
      run source (.Returnstate (.Vint (errno err)) .Kstop (Mem.uncheckedFree mf b 0 8)) ∧
      Writes dst b 0 n (bytes.take count) m mf
  | .ok _ => ∃ mf, run source (done mf) ∧ Writes dst b 0 n bytes m mf

private theorem continue_encoding (dst : Option (Block × Ptrofs)) (cap : Nat) (b : Block)
    (hcap : cap < 2^64) (done : Mem → State) (k : Cont) (hk : isCallCont k = true)
    (x : Nat) (xs : List Nat) (tail : EncodeTail dst cap b done k xs)
    (m : Mem) (out : List Nat) (buf : EmitBuffers dst b 0 cap out.length m)
    (hf : Mem.free m b 0 8 = some (Mem.uncheckedFree m b 0 8)) :
    byteSequenceOutcome dst b out.length (x :: xs) m (encodeCall dst cap b x k m) done
      (emitAll (room dst cap) out (x :: xs)) := by
  have step := emit_byte_refines ge m dst b 0 out cap x buf.lengthFits hcap buf.lengthValue
    buf.destination buf.lengthWritable (buf.writable _)
  simp only [emitAll]
  cases h : emit (room dst cap) out x with
  | error err =>
    rw [h] at step
    have segment := call_in_context k hk step
    cases tail with
    | last stop _ => exact ⟨m, 0, by simp, segment.trans (stop m err hf), .nil _ _⟩
    | more stop _ _ _ => exact ⟨m, 0, by simp, segment.trans (stop m err hf), .nil _ _⟩
  | ok out' =>
    have hlen : out'.length = out.length + 1 := by
      rw [emit_eq _ _ _ _ h]
      simp
    rw [h] at step
    obtain ⟨m₁, m₂, hr, hd, hl⟩ := step
    rw [hlen] at hl
    have segment := call_in_context k hk hr
    have newbuf := buffers_step buf (emit_more_room h) hd hl
    have free₂ := free_after_writes (Writes.cons hd hl (Writes.nil _ _)) b hf
    cases tail with
    | last _ end' =>
      exact ⟨m₂, segment.trans (end' m₂), .cons hd hl (.nil _ _)⟩
    | @more _ k' y ys _ next hk' tail =>
      have more := continue_encoding dst cap b hcap done k' hk' y ys tail m₂ out'
        (by rw [hlen]; exact newbuf) free₂
      cases hn : emitAll (room dst cap) out' (y :: ys) with
      | error err =>
        rw [hn] at more
        simp only [hn]
        obtain ⟨mf, n, hb, hp, hwr⟩ := more
        rw [hlen] at hwr
        exact ⟨mf, n+1, by simp at *; omega,
          segment.trans ((next m₂).trans hp), .cons hd hl hwr⟩
      | ok result =>
        rw [hn] at more
        simp only [hn]
        obtain ⟨mf, hp, hwr⟩ := more
        rw [hlen] at hwr
        exact ⟨mf, segment.trans ((next m₂).trans hp), .cons hd hl hwr⟩
termination_by xs.length

/-- Supplementary-plane code points follow the generated sequence of
four emitter calls. Each successful call writes the next model byte and
increments length. The first error skips the rest and returns its status. -/
theorem supplementary_output_refines (m : Mem) (b : Block) (t : TempEnv) (cap cp : Nat)
    (dst : Option (Block × Ptrofs)) (out : List Nat)
    (hlo : 65536 ≤ cp) (hhi : cp ≤ 0x10ffff) (hcap : cap < 2^64)
    (hp : t.get _cp = some (.Vint (i cp))) (hd : t.get _dst = some (destVal dst))
    (hc : t.get _cap = some (.Vlong (w cap))) (buf : EmitBuffers dst b 0 cap out.length m)
    (hf : Mem.free m b 0 8 = some (Mem.uncheckedFree m b 0 8)) :
    match emitCp (room dst cap) out cp with
    | .error err => ∃ mf count, count < (cpBytes cp).length ∧
        run (atUnicodeOutput m b t)
          (.Returnstate (.Vint (errno err)) .Kstop (Mem.uncheckedFree mf b 0 8)) ∧
        Writes dst b 0 out.length ((cpBytes cp).take count) m mf
    | .ok _ => ∃ mf, run (atUnicodeOutput m b t) (loopHead mf b (afterFour t)) ∧
        Writes dst b 0 out.length (cpBytes cp) m mf := by
  have ha : EmitArgs t dst cap cp := ⟨hp, hd, hc⟩
  have ha₀ : EmitArgs (t0 t) dst cap cp := saved_args ha _t'20 0 (by decide) (by decide) (by decide)
  have ha₁ : EmitArgs (t1 t) dst cap cp := saved_args ha₀ _t'21 0 (by decide) (by decide) (by decide)
  let done := fun m' => loopHead m' b (afterFour t)
  have tail : EncodeTail dst cap b done (k0 b t) [secondByte cp, thirdByte cp, fourthByte cp] :=
    .more (fail0 b t) (fun m' => second_call m' b t cap cp dst (by omega) ha) rfl
      (.more (fail1 b t) (fun m' => third_call m' b t cap cp dst (by omega) ha₀) rfl
        (.more (fail2 b t) (fun m' => last_call m' b t cap cp dst ha₁) rfl
          (.last (fail3 b t) (fun m' => end_four m' b t))))
  have start := (start_four m b t cp hlo hhi hp).trans (
    emit_site dst m b t firstFollow _t'20 firstExpr cap (firstByte cp) (firstFits cp hhi)
      rfl (eval_first m b t cp (by omega) hp) hd hc)
  have enc := continue_encoding dst cap b hcap done (k0 b t) rfl (firstByte cp)
    [secondByte cp, thirdByte cp, fourthByte cp] tail m out buf hf
  have model : cpBytes cp = [firstByte cp, secondByte cp, thirdByte cp, fourthByte cp] := by
    simp [cpBytes, utf8Four, show ¬cp < 128 by omega, show ¬cp < 2048 by omega,
      show ¬cp < 65536 by omega, firstByte, secondByte, thirdByte, fourthByte, continuationByte]
  rw [emitCp_eq, model]
  cases hh : emitAll (room dst cap) out [firstByte cp, secondByte cp, thirdByte cp, fourthByte cp] with
  | error err =>
    rw [hh] at enc
    obtain ⟨mf, n, hcount, he, hw⟩ := enc
    exact ⟨mf, n, hcount, start.trans he, hw⟩
  | ok result =>
    rw [hh] at enc
    obtain ⟨mf, he, hw⟩ := enc
    exact ⟨mf, start.trans he, hw⟩

#print axioms supplementary_output_refines
#print axioms second_call
#print axioms last_call
#print axioms start_four
#print axioms emit_site

theorem afterFour_retains (t : TempEnv) (id : Ident)
    (h : id ∉ [_ret, _t'20, _t'21, _t'22, _t'23]) :
    (afterFour t).get id = t.get id := by
  have ne (k : Ident) (hk : k ∈ [_ret, _t'20, _t'21, _t'22, _t'23]) : k ≠ id := by
    intro he
    subst id
    exact h hk
  simp only [afterFour, t2, t1, t0, saved,
    PTree.gso _ _ _ _ (ne _ret (by simp)),
    PTree.gso _ _ _ _ (ne _t'20 (by simp)),
    PTree.gso _ _ _ _ (ne _t'21 (by simp)),
    PTree.gso _ _ _ _ (ne _t'22 (by simp)),
    PTree.gso _ _ _ _ (ne _t'23 (by simp))]

end JsonRefinement
