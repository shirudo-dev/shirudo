-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import JsonEscapeProof

open CC ShirudoClight Json_reader
open CC.Integers (Ptrofs)
open Shirudo.JsonString

namespace JsonRefinement

set_option pp.maxSteps 130
set_option maxHeartbeats 9000000
set_option maxRecDepth 8192

def unicodeStmt := left (seqOfLabeledStatement (selected 117))
def afterUnicodeRange := right unicodeStmt
def unicodeAfterHex := right afterUnicodeRange
def unicodeSetCp := right (left afterUnicodeRange)

def unicodeBase : Cont := .Kseq (caseTail 117) switchCont

def atUnicode (m : Mem) (b : Block) (t : TempEnv) : State :=
  .State f unicodeStmt unicodeBase (frameEnv b) t m

def hexTemps (a : ReaderCall) (pos last : Nat) (t : TempEnv) : TempEnv :=
  let t := t.set _t'46 (ptr a last)
  let t := t.set _t'47 (ptr a pos)
  t.set _t'45 (ptr a pos)

def hexCont (b : Block) (t : TempEnv) : Cont :=
  .Kcall (some _t'12) f (frameEnv b) t
    (.Kseq unicodeSetCp (.Kseq unicodeAfterHex unicodeBase))

private theorem unicode_select (m : Mem) (b : Block) (t : TempEnv)
    (he : t.get _e = some (.Vint (byteArg 117))) :
    run (atSwitch m b t) (atUnicode m b t) :=
  (select_escape m b t 117 he).trans (advance_sound (n := 1) rfl)

theorem signed64_nat (n : Nat) (hn : n < 2^63) : (w n).toInt = (n : _root_.Int) := by
  have hnat : (w n).toNat = n := CC.u64_toNat n (by omega)
  have hmod : 2 * (w n).toNat < 2^64 := by rw [hnat]; omega
  rw [BitVec.toInt_eq_toNat_cond, ite_eq_left hmod, hnat]

private theorem range_lt4 (m : Mem) (n : Nat) (hn : n < 2^63) :
    Cop.semBinaryOperation ge.genv_cenv .Olt (.Vlong (w n)) tlong
      (.Vint (CC.Integers.Int.repr 4)) tint m =
      some (Val.ofBool (decide (n < 4))) := by
  change some (Val.ofBool ((w n).slt (w 4))) = _
  rw [BitVec.slt_eq_decide, signed64_nat n hn]
  change some (Val.ofBool (decide ((n : _root_.Int) < 4))) = _
  by_cases hh : n < 4
  · rw [decide_eq_true hh, decide_eq_true (by omega : (n : _root_.Int) < 4)]
  · rw [decide_eq_false hh, decide_eq_false (by omega : ¬(n : _root_.Int) < 4)]


def fieldExpr (id : Ident) : Expr :=
  .Efield (.Ederef (.Etempvar _c (tptr (.Tstruct _pctx noattr)))
    (.Tstruct _pctx noattr)) id (tptr tuchar)

def invalidStmt : Stmt :=
  .Sreturn (some (.Eunop .Oneg (.Econst_int (CC.Integers.Int.repr 22) tint) tint))

private def rangeTest : Expr :=
  .Ebinop .Olt
    (.Ebinop .Osub (.Etempvar _t'46 (tptr tuchar))
      (.Etempvar _t'47 (tptr tuchar)) tlong)
    (.Econst_int (CC.Integers.Int.repr 4) tint) tint

private def unicodeGuard : Stmt := .Sifthenelse rangeTest invalidStmt .Sskip

private def rangeTemps (a : ReaderCall) (pos last : Nat) (t : TempEnv) : TempEnv :=
  (t.set _t'46 (ptr a last)).set _t'47 (ptr a pos)

private def afterRangeLoads (m : Mem) (b : Block) (t : TempEnv) : State :=
  .State f unicodeGuard (.Kseq afterUnicodeRange unicodeBase) (frameEnv b) t m

set_option linter.unusedSimpArgs false in
private theorem unicode_precheck (a : ReaderCall) (m : Mem) (b : Block) (t : TempEnv)
    (pos last : Nat) (ht : t.get _c = some (contextVal a)) (hs : ReadPosition a m pos last) :
    advance ge 7 (atUnicode m b t) = some (afterRangeLoads m b (rangeTemps a pos last t)) := by
  have shape : unicodeStmt = .Ssequence
      (.Ssequence (.Sset _t'46 (fieldExpr _end))
        (.Ssequence (.Sset _t'47 (fieldExpr _p)) unicodeGuard)) afterUnicodeRange := rfl
  have hp : lvalOfField ge (.Tstruct _pctx noattr) _p (.Vptr a.context a.contextOffset) =
      some (a.context, a.contextOffset, .Full) := p_lvalue a
  have he : lvalOfField ge (.Tstruct _pctx noattr) _end (.Vptr a.context a.contextOffset) =
      some (a.context, endOffset a, .Full) := e_lvalue a
  simp only [atUnicode, shape, advance, E0, doStep, doEvalExpr, fieldExpr, typeof,
    ht, contextVal, ctx_value, hp, he, p_deref _ _ _ hs.1, e_deref _ _ _ hs.2,
    PTree.gso _ _ _ _ (by decide : _t'46 ≠ _c)]
  rfl

private theorem range_pos (a : ReaderCall) (pos last : Nat) (t : TempEnv) :
    (rangeTemps a pos last t).get _t'47 = some (ptr a pos) := PTree.gss _ _ _

private theorem range_last (a : ReaderCall) (pos last : Nat) (t : TempEnv) :
    (rangeTemps a pos last t).get _t'46 = some (ptr a last) := by
  unfold rangeTemps
  rw [PTree.gso _ _ _ _ (by decide : _t'47 ≠ _t'46), PTree.gss]

private theorem range_branch (a : ReaderCall) (m : Mem) (b : Block) (t : TempEnv)
    (pos last : Nat) (hord : pos ≤ last) (hfit : last-pos < 2^63) :
    advance ge 1 (afterRangeLoads m b (rangeTemps a pos last t)) =
      some (.State f (if last-pos < 4 then invalidStmt else .Sskip)
        (.Kseq afterUnicodeRange unicodeBase) (frameEnv b) (rangeTemps a pos last t) m) := by
  simp only [afterRangeLoads, unicodeGuard, rangeTest, advance, E0, doStep, doEvalExpr,
    typeof, range_pos, range_last, ptr_delta a m last pos hord, range_lt4 m _ hfit, bool_ofBool]
  by_cases hh : last-pos < 4 <;> simp [hh]

theorem unicode_truncated_refines (a : ReaderCall) (m : Mem) (b : Block) (t : TempEnv)
    (pos last : Nat) (horder : pos ≤ last) (hshort : last-pos < 4)
    (he : t.get _e = some (.Vint (byteArg 117)))
    (ht : t.get _c = some (contextVal a)) (hs : ReadPosition a m pos last)
    (hf : Mem.free m b 0 8 = some (Mem.uncheckedFree m b 0 8)) :
    run (atSwitch m b t) (.Returnstate (.Vint (errno .inval)) .Kstop (Mem.uncheckedFree m b 0 8)) := by
  have path := (unicode_select m b t he).trans (advance_sound (unicode_precheck a m b t pos last ht hs))
  have choice := range_branch a m b t pos last horder (by omega)
  rw [ite_eq_left hshort] at choice
  refine path.trans ((advance_sound choice).trans ?_)
  apply advance_sound (n := 1)
  simp only [advance, E0, doStep, doEvalExpr, invalidStmt, typeof, free_frame _ _ hf, callCont,
    unicodeBase, switchCont, loopCont]
  rfl

private def hexTy := Ty.Tfunction [tptr tuchar] tint cc_default

set_option linter.unusedSimpArgs false in
private theorem hex_call_site (a : ReaderCall) (m : Mem) (b : Block) (t : TempEnv)
    (pos last : Nat) (ht : t.get _c = some (contextVal a))
    (hs : ReadPosition a m pos last) :
    advance ge 7 (.State f .Sskip (.Kseq afterUnicodeRange unicodeBase) (frameEnv b)
      (rangeTemps a pos last t) m) =
    some (.Callstate (.Internal f_hex4) [ptr a pos] (hexCont b (hexTemps a pos last t)) m) := by
  have shape : afterUnicodeRange = .Ssequence
      (.Ssequence
        (.Ssequence (.Sset _t'45 (fieldExpr _p))
          (.Scall (some _t'12) (.Evar _hex4 hexTy) [ .Etempvar _t'45 (tptr tuchar) ]))
        unicodeSetCp) unicodeAfterHex := rfl
  let sym := (ge.genv_genv.findSymbol _hex4).getD Positive.xH
  have hv : lvalOfVar ge (frameEnv b) _hex4 hexTy = some (sym, 0, .Full) := rfl
  have hd : doDerefLoc hexTy m sym 0 .Full = some (.Vptr sym 0) := rfl
  have hf : ge.genv_genv.findFunct (.Vptr sym 0) = some (.Internal f_hex4) := rfl
  have hp : lvalOfField ge (.Tstruct _pctx noattr) _p (.Vptr a.context a.contextOffset) =
      some (a.context, a.contextOffset, .Full) := p_lvalue a
  have hc : (rangeTemps a pos last t).get _c = some (contextVal a) := by
    simp only [rangeTemps, PTree.gso _ _ _ _ (by decide : _t'47 ≠ _c),
      PTree.gso _ _ _ _ (by decide : _t'46 ≠ _c), ht]
  have hpcast : Cop.semCast (ptr a pos) (tptr tuchar) (tptr tuchar) m = some (ptr a pos) := rfl
  simp only [shape, advance, E0, doStep, doEvalExpr, fieldExpr, typeof,
    hc, contextVal, ctx_value, hp, p_deref _ _ _ hs.1, PTree.gss, hexTy,
    Cop.classifyFun, doEvalExprlist, hv, hd, hf, hpcast]
  rfl

private theorem unicode_call_hex4 (a : ReaderCall) (m : Mem) (b : Block) (t : TempEnv)
    (pos last : Nat) (hlen : 4 ≤ last-pos) (hfit : last-pos < 2^63)
    (he : t.get _e = some (.Vint (byteArg 117)))
    (ht : t.get _c = some (contextVal a)) (hs : ReadPosition a m pos last) :
    run (atSwitch m b t) (.Callstate (.Internal f_hex4) [ptr a pos]
      (hexCont b (hexTemps a pos last t)) m) := by
  have path := (unicode_select m b t he).trans (advance_sound (unicode_precheck a m b t pos last ht hs))
  have choice := range_branch a m b t pos last (by omega) hfit
  rw [ite_eq_right (show ¬last-pos < 4 by omega)] at choice
  exact path.trans ((advance_sound choice).trans (advance_sound (hex_call_site a m b t pos last ht hs)))

/-- The Unicode branch calls the actual verified four-digit helper on
the first digit, preserving input and context memory through its return. -/
theorem unicode_first_hex_refines (a : ReaderCall) (m : Mem) (b : Block) (t : TempEnv)
    (pos last : Nat) (digits : List Nat) (hsize : digits.length = 4)
    (hlen : 4 ≤ last-pos) (hfit : last-pos < 2^63)
    (he : t.get _e = some (.Vint (byteArg 117)))
    (ht : t.get _c = some (contextVal a)) (hs : ReadPosition a m pos last)
    (hbytes : ∀ c ∈ digits, c < 256)
    (hl : ∀ j c, digits[j]? = some c →
      Mem.load .Mint8unsigned m a.input (Ptrofs.unsigned (hexOffset (p pos) j)) =
        some (.Vint (byteArg c))) :
    run (atSwitch m b t)
      (.Returnstate (nibbleVal (hex4 digits)) (hexCont b (hexTemps a pos last t)) m) := by
  have start := unicode_call_hex4 a m b t pos last hlen hfit he ht hs
  have step := hex4_refines m a.input (p pos) digits hsize hbytes hl
  exact start.trans (call_in_context (hexCont b (hexTemps a pos last t)) rfl step)


private def cpGuard : Stmt :=
  .Sifthenelse (.Ebinop .Ole (.Etempvar _cp tint) (.Econst_int (CC.Integers.Int.repr 0) tint) tint)
    invalidStmt .Sskip

def afterCpGuard := right unicodeAfterHex
def afterUnicodeCursor := right afterCpGuard

private theorem cpGuardSyntax : unicodeAfterHex = .Ssequence cpGuard afterCpGuard := rfl

def withCp (t : TempEnv) (v : Val) : TempEnv :=
  (t.set _t'12 v).set _cp v

private theorem remember_cp (m : Mem) (b : Block) (t : TempEnv) (x : CC.Integers.Int) :
    advance ge 4 (.Returnstate (.Vint x) (hexCont b t) m) =
      some (.State f unicodeAfterHex unicodeBase (frameEnv b) (withCp t (.Vint x)) m) := by
  have hs : unicodeSetCp = .Sset _cp (.Etempvar _t'12 tint) := rfl
  simp only [advance, E0, doStep, doEvalExpr, setOpttemp, PTree.gss, hexCont, hs, withCp]

set_option linter.unusedSimpArgs false in
private theorem rejected_cp (m : Mem) (b : Block) (t : TempEnv) (x : CC.Integers.Int)
    (hx : Cop.semBinaryOperation ge.genv_cenv .Ole (.Vint x) tint
      (.Vint (CC.Integers.Int.repr 0)) tint m = some (Val.ofBool true))
    (hf : Mem.free m b 0 8 = some (Mem.uncheckedFree m b 0 8)) :
    run (.Returnstate (.Vint x) (hexCont b t) m)
      (.Returnstate (.Vint (errno .inval)) .Kstop (Mem.uncheckedFree m b 0 8)) := by
  refine (advance_sound (remember_cp m b t x)).trans ?_
  apply advance_sound (n := 3)
  simp only [advance, E0, doStep, doEvalExpr, typeof, withCp, PTree.gss,
    cpGuardSyntax, cpGuard, invalidStmt, hx, bool_ofBool, ite_true,
    free_frame _ _ hf, callCont, unicodeBase, switchCont, loopCont]
  rfl

/-- Invalid digits or a NUL code point take the actual parser's rejection
branch immediately after the four-digit helper. -/
theorem invalid_hex_result_refines (m : Mem) (b : Block) (t : TempEnv) (digits : List Nat)
    (hbad : hex4 digits = none ∨ hex4 digits = some 0)
    (hf : Mem.free m b 0 8 = some (Mem.uncheckedFree m b 0 8)) :
    run (.Returnstate (nibbleVal (hex4 digits)) (hexCont b t) m)
      (.Returnstate (.Vint (errno .inval)) .Kstop (Mem.uncheckedFree m b 0 8)) := by
  rcases hbad with h | h <;> rw [h] <;> exact rejected_cp m b t _ rfl hf


theorem cmp_i32_lt (m : Mem) (x y : Nat) (hx : x < 2^31) (hy : y < 2^31) :
    Cop.semBinaryOperation ge.genv_cenv .Olt (.Vint (i x)) tint (.Vint (i y)) tint m =
      some (Val.ofBool (decide (x < y))) := by
  change some (Val.ofBool ((i x).slt (i y))) = _
  have hxs : (i x).toInt = (x : _root_.Int) := i32_signed_repr x hx
  have hys : (i y).toInt = (y : _root_.Int) := i32_signed_repr y hy
  rw [BitVec.slt_eq_decide, hxs, hys]
  by_cases h : x < y
  · rw [decide_eq_true h, decide_eq_true (by omega : (x : _root_.Int) < y)]
  · rw [decide_eq_false h, decide_eq_false (by omega : ¬(x : _root_.Int) < y)]

private theorem cmp_i32_le (m : Mem) (x y : Nat) (hx : x < 2^31) (hy : y < 2^31) :
    Cop.semBinaryOperation ge.genv_cenv .Ole (.Vint (i x)) tint (.Vint (i y)) tint m =
      some (Val.ofBool (decide (x ≤ y))) := by
  change some (Val.ofBool (!(i y).slt (i x))) = _
  have hxs : (i x).toInt = (x : _root_.Int) := i32_signed_repr x hx
  have hys : (i y).toInt = (y : _root_.Int) := i32_signed_repr y hy
  rw [BitVec.slt_eq_decide, hxs, hys]
  by_cases h : x ≤ y
  · rw [decide_eq_true h, decide_eq_false (by omega : ¬(y : _root_.Int) < x)]
    rfl
  · rw [decide_eq_false h, decide_eq_true (by omega : (y : _root_.Int) < x)]
    rfl

private theorem cmp_i32_ge (m : Mem) (x y : Nat) (hx : x < 2^31) (hy : y < 2^31) :
    Cop.semBinaryOperation ge.genv_cenv .Oge (.Vint (i x)) tint (.Vint (i y)) tint m =
      some (Val.ofBool (decide (y ≤ x))) :=
  cmp_i32_le m y x hy hx

theorem pointer_add_int (a : ReaderCall) (m : Mem) (pos count : Nat) (hc : count < 2^31) :
    Cop.semBinaryOperation ge.genv_cenv .Oadd (ptr a pos) (tptr tuchar)
      (.Vint (i count)) tint m = some (ptr a (pos+count)) := by
  change some (Val.Vptr a.input (Ptrofs.add (p pos) (Ptrofs.mul 1 (Ptrofs.of_ints (i count))))) = _
  have hmul : Ptrofs.mul 1 (Ptrofs.of_ints (i count)) = Ptrofs.of_ints (i count) := BitVec.one_mul _
  rw [hmul]
  have hs : (i count).toInt = (count : _root_.Int) := i32_signed_repr count hc
  change some (Val.Vptr a.input (BitVec.ofInt 64 (pos : _root_.Int) +
    BitVec.ofInt 64 (i count).toInt)) = _
  rw [hs, ← BitVec.ofInt_add]
  rfl

def afterDigitsTemps (a : ReaderCall) (pos cp : Nat) (t : TempEnv) : TempEnv :=
  (withCp t (.Vint (i cp))).set _t'44 (ptr a pos)

def atSurrogateCheck (m : Mem) (b : Block) (t : TempEnv) : State :=
  .State f afterUnicodeCursor unicodeBase (frameEnv b) t m

set_option linter.unusedSimpArgs false in
/-- On a positive decoded four-digit result, the actual reader advances
the cursor past all four digits before checking the surrogate range. -/
theorem consume_hex_digits (a : ReaderCall) (m m' : Mem) (b : Block)
    (pos cp : Nat) (t : TempEnv) (hc : 0 < cp) (hcfit : cp < 65536)
    (ht : t.get _c = some (contextVal a))
    (hr : Mem.load .Mint64 m a.context (Ptrofs.unsigned a.contextOffset) = some (ptr a pos))
    (hw : storeCursor a m (pos+4) = some m') :
    run (.Returnstate (.Vint (i cp)) (hexCont b t) m)
      (atSurrogateCheck m' b (afterDigitsTemps a pos cp t)) := by
  have hc' : (withCp t (.Vint (i cp))).get _c = some (contextVal a) := by
    simp only [withCp, PTree.gso _ _ _ _ (by decide : _cp ≠ _c),
      PTree.gso _ _ _ _ (by decide : _t'12 ≠ _c), ht]
  have hwctx : ((withCp t (.Vint (i cp))).set _t'44 (ptr a pos)).get _c =
      some (contextVal a) :=
    (PTree.gso _ _ _ _ (by decide : _t'44 ≠ _c)).trans hc'
  have hcp : (withCp t (.Vint (i cp))).get _cp = some (.Vint (i cp)) := PTree.gss _ _ _
  have hc0 : Cop.semBinaryOperation ge.genv_cenv .Ole (.Vint (i cp)) tint
      (.Vint (CC.Integers.Int.repr 0)) tint m = some (Val.ofBool false) := by
    have h := cmp_i32_le m cp 0 (by omega) (by decide)
    rw [decide_eq_false (show ¬cp ≤ 0 by omega)] at h
    exact h
  have hp : lvalOfField ge (.Tstruct _pctx noattr) _p (.Vptr a.context a.contextOffset) =
      some (a.context, a.contextOffset, .Full) := p_lvalue a
  have hand := pointer_add_int a m pos 4 (by decide)
  have hplus : Cop.semBinaryOperation ge.genv_cenv .Oadd (ptr a pos) (tptr tuchar)
      (.Vint (CC.Integers.Int.repr 4)) tint m = some (ptr a (pos+4)) := hand
  have ha : doAssignLoc ge.genv_cenv (tptr tuchar) m a.context a.contextOffset .Full
      (ptr a (pos+4)) = some m' := hw
  have hcast : Cop.semCast (ptr a (pos+4)) (tptr tuchar) (tptr tuchar) m =
      some (ptr a (pos+4)) := rfl
  have shape : afterCpGuard = .Ssequence
      (.Ssequence (.Sset _t'44 (fieldExpr _p))
        (.Sassign (fieldExpr _p)
          (.Ebinop .Oadd (.Etempvar _t'44 (tptr tuchar))
            (.Econst_int (CC.Integers.Int.repr 4) tint) (tptr tuchar))))
      afterUnicodeCursor := rfl
  refine (advance_sound (remember_cp m b t (i cp))).trans ?_
  apply advance_sound (n := 9)
  simp only [advance, E0, doStep, doEvalExpr, doEvalLvalue, typeof, cpGuardSyntax,
    cpGuard, hcp, hc0, bool_ofBool, Bool.false_eq_true, ite_false, shape,
    fieldExpr, hc', hwctx, contextVal, ctx_value, hp, p_deref _ _ _ hr, hplus,
    PTree.gss, hcast, ha]
  rfl


def unicodeOutput := right afterUnicodeCursor
def highDecision := right (left afterUnicodeCursor)
def highPath := ifThen highDecision
def lowPath := ifElse highDecision

def afterSurrogate : Cont := .Kseq unicodeOutput unicodeBase

def atHigh (m : Mem) (b : Block) (t : TempEnv) : State :=
  .State f highPath afterSurrogate (frameEnv b) t m

def atLow (m : Mem) (b : Block) (t : TempEnv) : State :=
  .State f lowPath afterSurrogate (frameEnv b) t m

def atUnicodeOutput (m : Mem) (b : Block) (t : TempEnv) : State :=
  .State f unicodeOutput unicodeBase (frameEnv b) t m

private def inRangeAssign (id : Ident) (lo hi : Nat) : Stmt :=
  .Sifthenelse
    (.Ebinop .Oge (.Etempvar _cp tint) (.Econst_int (i lo) tint) tint)
    (.Sset id (.Ecast (.Ebinop .Ole (.Etempvar _cp tint) (.Econst_int (i hi) tint) tint) tbool))
    (.Sset id (.Econst_int (i 0) tint))

private theorem cast_bool_boot (m : Mem) (b : Bool) :
    Cop.semCast (Val.ofBool b) tint tbool m = some (Val.ofBool b) := by cases b <;> rfl

set_option linter.unusedSimpArgs false in
private theorem inRange_set (m : Mem) (b : Block) (t : TempEnv) (k : Cont)
    (id : Ident) (cp lo hi : Nat) (hcp : cp < 2^31) (hl : lo < 2^31) (hh : hi < 2^31)
    (hc : t.get _cp = some (.Vint (i cp))) :
    advance ge 2 (.State f (inRangeAssign id lo hi) k (frameEnv b) t m) =
      some (.State f .Sskip k (frameEnv b)
        (t.set id (Val.ofBool (decide (lo ≤ cp ∧ cp ≤ hi)))) m) := by
  by_cases hb : lo ≤ cp
  · simp only [advance, E0, doStep, doEvalExpr, typeof, inRangeAssign, hc,
      cmp_i32_ge m cp lo hcp hl, cmp_i32_le m cp hi hcp hh, cast_bool_boot,
      bool_ofBool, hb, decide_true, ite_true, true_and]
  · simp only [advance, E0, doStep, doEvalExpr, typeof, inRangeAssign, hc,
      cmp_i32_ge m cp lo hcp hl, bool_ofBool, hb, decide_false, Bool.false_eq_true,
      ite_false, false_and]
    rfl

def highFlag (t : TempEnv) (cp : Nat) : TempEnv :=
  t.set _t'18 (Val.ofBool (decide (55296 ≤ cp ∧ cp ≤ 56319)))

set_option linter.unusedSimpArgs false in
theorem select_surrogate_path (m : Mem) (b : Block) (t : TempEnv) (cp : Nat)
    (hfit : cp < 65536) (ht : t.get _cp = some (.Vint (i cp))) :
    run (atSurrogateCheck m b t)
      (if 55296 ≤ cp ∧ cp ≤ 56319 then atHigh m b (highFlag t cp)
       else atLow m b (highFlag t cp)) := by
  let k := Cont.Kseq highDecision afterSurrogate
  let t' := highFlag t cp
  have a : advance ge 2 (atSurrogateCheck m b t) =
      some (.State f (inRangeAssign _t'18 55296 56319) k (frameEnv b) t m) := rfl
  have b' := inRange_set m b t k _t'18 cp 55296 56319 (by omega) (by decide) (by decide) ht
  refine (advance_sound a).trans ((advance_sound b').trans ?_)
  have shape : highDecision = .Sifthenelse (.Etempvar _t'18 tint) highPath lowPath := rfl
  have ht' : t'.get _t'18 = some (Val.ofBool (decide (55296 ≤ cp ∧ cp ≤ 56319))) :=
    PTree.gss _ _ _
  apply advance_sound (n := 2)
  change advance ge 2 (.State f .Sskip k (frameEnv b) t' m) = _
  by_cases h : 55296 ≤ cp ∧ cp ≤ 56319
  · rw [ite_eq_left h]
    simp only [advance, E0, doStep, doEvalExpr, typeof, k, shape, ht', decide_eq_true h,
      bool_ofBool, ite_true, atHigh]
    rfl
  · rw [ite_eq_right h]
    simp only [advance, E0, doStep, doEvalExpr, typeof, k, shape, ht', decide_eq_false h,
      bool_ofBool, Bool.false_eq_true, ite_false, atLow]
    rfl

def lowFlag (t : TempEnv) (cp : Nat) : TempEnv :=
  t.set _t'17 (Val.ofBool (decide (56320 ≤ cp ∧ cp ≤ 57343)))

private def lowDecision : Stmt :=
  .Sifthenelse (.Etempvar _t'17 tint) invalidStmt .Sskip

set_option linter.unusedSimpArgs false in
theorem low_surrogate_path (m : Mem) (b : Block) (t : TempEnv) (cp : Nat)
    (hfit : cp < 65536) (ht : t.get _cp = some (.Vint (i cp))) :
    run (atLow m b t)
      (if 56320 ≤ cp ∧ cp ≤ 57343 then
          .State f invalidStmt afterSurrogate (frameEnv b) (lowFlag t cp) m
       else atUnicodeOutput m b (lowFlag t cp)) := by
  let k := Cont.Kseq lowDecision afterSurrogate
  let t' := lowFlag t cp
  have a : advance ge 1 (atLow m b t) =
      some (.State f (inRangeAssign _t'17 56320 57343) k (frameEnv b) t m) := rfl
  have b' := inRange_set m b t k _t'17 cp 56320 57343 (by omega) (by decide) (by decide) ht
  refine (advance_sound a).trans ((advance_sound b').trans ?_)
  have ht' : t'.get _t'17 = some (Val.ofBool (decide (56320 ≤ cp ∧ cp ≤ 57343))) :=
    PTree.gss _ _ _
  by_cases h : 56320 ≤ cp ∧ cp ≤ 57343
  · rw [ite_eq_left h]
    apply advance_sound (n := 2)
    change advance ge 2 (.State f .Sskip k (frameEnv b) t' m) = _
    simp only [advance, E0, doStep, doEvalExpr, typeof, k, lowDecision, ht', decide_eq_true h,
      bool_ofBool, ite_true]
    rfl
  · rw [ite_eq_right h]
    apply advance_sound (n := 3)
    change advance ge 3 (.State f .Sskip k (frameEnv b) t' m) = _
    simp only [advance, E0, doStep, doEvalExpr, typeof, k, lowDecision, ht', decide_eq_false h,
      bool_ofBool, Bool.false_eq_true, ite_false, afterSurrogate, atUnicodeOutput]
    rfl

theorem invalid_terminates (m : Mem) (b : Block) (t : TempEnv) (k : Cont)
    (hk : callCont k = .Kstop)
    (hf : Mem.free m b 0 8 = some (Mem.uncheckedFree m b 0 8)) :
    run (.State f invalidStmt k (frameEnv b) t m)
      (.Returnstate (.Vint (errno .inval)) .Kstop (Mem.uncheckedFree m b 0 8)) := by
  apply advance_sound (n := 1)
  simp only [advance, E0, doStep, doEvalExpr, invalidStmt, typeof, free_frame _ _ hf, hk]
  rfl


def unicodeBreak (m : Mem) (b : Block) (t : TempEnv) : State :=
  .State f .Sbreak unicodeBase (frameEnv b) t m

set_option linter.unusedSimpArgs false in
theorem unicode_success (m : Mem) (b : Block) (t : TempEnv)
    (ht : t.get _ret = some (.Vint 0)) :
    run (unicodeBreak m b t) (loopHead m b t) := by
  have hs : afterSwitch = .Sifthenelse (.Etempvar _ret tint)
      (.Sreturn (some (.Etempvar _ret tint))) .Sskip := rfl
  apply advance_sound (n := 6)
  simp only [advance, E0, doStep, unicodeBreak, unicodeBase, switchCont, hs,
    doEvalExpr, typeof, ht, show Cop.boolVal (.Vint 0) tint m = some false from rfl,
    Bool.false_eq_true, ite_false, loopCont, loopStep, loopStmt, afterOpening, firstStmt,
    left, right, f, f_parse_string]
  rfl

set_option linter.unusedSimpArgs false in
theorem unicode_error (m : Mem) (b : Block) (t : TempEnv) (err : Err)
    (ht : t.get _ret = some (.Vint (errno err)))
    (hf : Mem.free m b 0 8 = some (Mem.uncheckedFree m b 0 8)) :
    run (unicodeBreak m b t)
      (.Returnstate (.Vint (errno err)) .Kstop (Mem.uncheckedFree m b 0 8)) := by
  have hh : Cop.boolVal (.Vint (errno err)) tint m = some true := by cases err <;> rfl
  have hs : afterSwitch = .Sifthenelse (.Etempvar _ret tint)
      (.Sreturn (some (.Etempvar _ret tint))) .Sskip := rfl
  apply advance_sound (n := 5)
  simp only [advance, E0, doStep, unicodeBreak, unicodeBase, switchCont, hs,
    doEvalExpr, typeof, ht, hh, ite_true, free_frame _ _ hf, callCont, loopCont]
  rfl

private theorem free_storeDest {dst : Option (Block × Ptrofs)} {m m' : Mem} {n x : Nat}
    (h : storeDest dst m n x = some m') (b : Block)
    (hf : Mem.free m b 0 8 = some (Mem.uncheckedFree m b 0 8)) :
    Mem.free m' b 0 8 = some (Mem.uncheckedFree m' b 0 8) := by
  cases dst with
  | none => cases h; exact hf
  | some pair =>
    rcases pair with ⟨out, ofs⟩
    exact preserve_free h b hf

theorem free_after_writes {dst : Option (Block × Ptrofs)} {lb : Block} {lo : Ptrofs}
    {n : Nat} {xs : List Nat} {m m' : Mem} (h : Writes dst lb lo n xs m m') (b : Block)
    (hf : Mem.free m b 0 8 = some (Mem.uncheckedFree m b 0 8)) :
    Mem.free m' b 0 8 = some (Mem.uncheckedFree m' b 0 8) := by
  induction h with
  | nil => exact hf
  | cons hd hl _ ih =>
    exact ih (preserve_free hl b (free_storeDest hd b hf))

private def bmpTy := Ty.Tfunction [tptr tuchar, tulong, tptr tulong, tuint] tint cc_default

private def saveUnicode (id : Ident) : Stmt := .Sset _ret (.Etempvar id tint)

private def bmpCont (b : Block) (t : TempEnv) : Cont :=
  .Kcall (some _t'19) f (frameEnv b) t
    (.Kseq (saveUnicode _t'19) (.Kseq .Sbreak unicodeBase))

def emittedBmp (t : TempEnv) (v : Val) : TempEnv :=
  (t.set _t'19 v).set _ret v

set_option linter.unusedSimpArgs false in
private theorem bmp_calls (m : Mem) (b : Block) (t : TempEnv) (cap cp : Nat)
    (dst : Option (Block × Ptrofs)) (hfit : cp < 65536)
    (hpc : t.get _cp = some (.Vint (i cp))) (hd : t.get _dst = some (destVal dst))
    (hc : t.get _cap = some (.Vlong (w cap))) :
    run (atUnicodeOutput m b t)
      (.Callstate (.Internal f_utf8_emit)
        [destVal dst, .Vlong (w cap), .Vptr b 0, .Vint (i cp)] (bmpCont b t) m) := by
  let rest := ifElse (left unicodeOutput)
  have shape : unicodeOutput = .Ssequence
    (.Sifthenelse (.Ebinop .Olt (.Etempvar _cp tint)
      (.Econst_int (CC.Integers.Int.repr 65536) tint) tint)
      (.Ssequence (.Scall (some _t'19) (.Evar _utf8_emit bmpTy)
        [.Etempvar _dst (tptr tuchar), .Etempvar _cap tulong,
         .Eaddrof (.Evar _len tulong) (tptr tulong), .Etempvar _cp tint])
        (saveUnicode _t'19)) rest) .Sbreak := rfl
  have hlt : Cop.semBinaryOperation ge.genv_cenv .Olt (.Vint (i cp)) tint
      (.Vint (CC.Integers.Int.repr 65536)) tint m = some (Val.ofBool true) := by
    have hh := cmp_i32_lt m cp 65536 (by omega) (by decide)
    rw [decide_eq_true hfit] at hh
    exact hh
  let symbol := (ge.genv_genv.findSymbol _utf8_emit).getD Positive.xH
  have hvar : lvalOfVar ge (frameEnv b) _utf8_emit bmpTy = some (symbol, 0, .Full) := rfl
  have hfun : doDerefLoc bmpTy m symbol 0 .Full = some (.Vptr symbol 0) := rfl
  have hfd : ge.genv_genv.findFunct (.Vptr symbol 0) = some (.Internal f_utf8_emit) := rfl
  have hlen : lvalOfVar ge (frameEnv b) _len tulong = some (b, 0, .Full) := rfl
  have hcast : Cop.semCast (destVal dst) (tptr tuchar) (tptr tuchar) m = some (destVal dst) := by
    cases dst with
    | none => rfl
    | some pair => rcases pair with ⟨db, ofs⟩; rfl
  apply advance_sound (n := 4)
  simp only [advance, E0, doStep, atUnicodeOutput, shape, doEvalExpr, typeof, bool_ofBool,
    hpc, hlt, ite_true, doEvalExprlist, Cop.classifyFun, bmpTy, hvar, hfun,
    hfd, hd, hc, hlen, doEvalLvalue, hcast]
  rfl

private theorem bmp_returns (m : Mem) (b : Block) (t : TempEnv) (v : Val) :
    run (.Returnstate v (bmpCont b t) m) (unicodeBreak m b (emittedBmp t v)) :=
  advance_sound (n := 4) (by
    simp only [advance, E0, doStep, bmpCont, saveUnicode, setOpttemp, doEvalExpr,
      PTree.gss, unicodeBreak, emittedBmp])

/-- Generated output branch for any BMP code point that has passed the
surrogate checks. The loop resumes on successful emission. The first
emission error returns its exact status and preserves the ordered writes
made before that error. -/
theorem bmp_output_refines (m : Mem) (b : Block) (t : TempEnv) (cap cp : Nat)
    (dst : Option (Block × Ptrofs)) (out : List Nat) (hfit : cp < 65536) (hcap : cap < 2^64)
    (hpc : t.get _cp = some (.Vint (i cp))) (hd : t.get _dst = some (destVal dst))
    (hc : t.get _cap = some (.Vlong (w cap))) (buf : EmitBuffers dst b 0 cap out.length m)
    (hf : Mem.free m b 0 8 = some (Mem.uncheckedFree m b 0 8)) :
    match utf8Emit (room dst cap) out cp with
    | .error err => ∃ mf count, count < (cpBytes cp).length ∧
        run (atUnicodeOutput m b t)
          (.Returnstate (.Vint (errno err)) .Kstop (Mem.uncheckedFree mf b 0 8)) ∧
        Writes dst b 0 out.length ((cpBytes cp).take count) m mf
    | .ok _ => ∃ mf, run (atUnicodeOutput m b t) (loopHead mf b (emittedBmp t (.Vint 0))) ∧
        Writes dst b 0 out.length (cpBytes cp) m mf := by
  have start := bmp_calls m b t cap cp dst hfit hpc hd hc
  have emit := utf8_emit_refines m dst b 0 out cap cp hfit hcap buf
  cases h : utf8Emit (room dst cap) out cp with
  | error err =>
    rw [h] at emit
    obtain ⟨mf, n, hcount, hemit, hw⟩ := emit
    have segment := call_in_context (bmpCont b t) rfl hemit
    have r := bmp_returns mf b t (.Vint (errno err))
    have stop := unicode_error mf b (emittedBmp t (.Vint (errno err))) err (PTree.gss _ _ _)
      (free_after_writes hw b hf)
    exact ⟨mf, n, hcount, start.trans (segment.trans (r.trans stop)), hw⟩
  | ok next =>
    rw [h] at emit
    obtain ⟨mf, hemit, hw⟩ := emit
    have segment := call_in_context (bmpCont b t) rfl hemit
    have r := bmp_returns mf b t (.Vint 0)
    have resume := unicode_success mf b (emittedBmp t (.Vint 0)) (PTree.gss _ _ _)
    exact ⟨mf, start.trans (segment.trans (r.trans resume)), hw⟩


private theorem get_after_digits (a : ReaderCall) (pos cp : Nat) (t : TempEnv)
    (id : Ident) (h44 : _t'44 ≠ id) (h12 : _t'12 ≠ id) (hcp : _cp ≠ id) :
    (afterDigitsTemps a pos cp t).get id = t.get id := by
  simp only [afterDigitsTemps, withCp, PTree.gso _ _ _ _ h44,
    PTree.gso _ _ _ _ hcp, PTree.gso _ _ _ _ h12]

private theorem cp_after_digits (a : ReaderCall) (pos cp : Nat) (t : TempEnv) :
    (afterDigitsTemps a pos cp t).get _cp = some (.Vint (i cp)) := by
  simp only [afterDigitsTemps, withCp,
    PTree.gso _ _ _ _ (by decide : _t'44 ≠ _cp), PTree.gss]

def afterBmpChecks (a : ReaderCall) (pos cp : Nat) (t : TempEnv) : TempEnv :=
  lowFlag (highFlag (afterDigitsTemps a pos cp t) cp) cp

private theorem bmp_checks (m : Mem) (b : Block) (t : TempEnv) (cp : Nat)
    (hfit : cp < 65536) (hvalid : ¬(55296 ≤ cp ∧ cp ≤ 57343))
    (hcp : t.get _cp = some (.Vint (i cp))) :
    run (atSurrogateCheck m b t) (atUnicodeOutput m b (lowFlag (highFlag t cp) cp)) := by
  have phase₁ := select_surrogate_path m b t cp hfit hcp
  rw [ite_eq_right (show ¬(55296 ≤ cp ∧ cp ≤ 56319) by omega)] at phase₁
  have ht : (highFlag t cp).get _cp = some (.Vint (i cp)) :=
    (PTree.gso _ _ _ _ (by decide : _t'18 ≠ _cp)).trans hcp
  have phase₂ := low_surrogate_path m b (highFlag t cp) cp hfit ht
  rw [ite_eq_right (show ¬(56320 ≤ cp ∧ cp ≤ 57343) by omega)] at phase₂
  exact phase₁.trans phase₂

/-- The generated reader consumes the four digits of a nonzero BMP
scalar, emits its exact model bytes, and resumes at the next loop head. -/
theorem decoded_bmp_refines (a : ReaderCall) (m m' : Mem) (b : Block) (t : TempEnv)
    (pos cp : Nat) (out : List Nat)
    (hc₀ : 0 < cp) (hc₁ : cp < 65536) (hs : ¬(55296 ≤ cp ∧ cp ≤ 57343))
    (ht : t.get _c = some (contextVal a))
    (hread : Mem.load .Mint64 m a.context (Ptrofs.unsigned a.contextOffset) = some (ptr a pos))
    (hstore : storeCursor a m (pos+4) = some m')
    (hd : t.get _dst = some (destVal a.dest))
    (hc : t.get _cap = some (.Vlong (w a.cap))) (hcap : a.cap < 2^64)
    (buf : EmitBuffers a.dest b 0 a.cap out.length m')
    (hf : Mem.free m' b 0 8 = some (Mem.uncheckedFree m' b 0 8)) :
    match emitCp (room a.dest a.cap) out cp with
    | .error err => ∃ mf count, count < (cpBytes cp).length ∧
        run (.Returnstate (.Vint (i cp)) (hexCont b t) m)
          (.Returnstate (.Vint (errno err)) .Kstop (Mem.uncheckedFree mf b 0 8)) ∧
        Writes a.dest b 0 out.length ((cpBytes cp).take count) m' mf
    | .ok _ => ∃ mf, run (.Returnstate (.Vint (i cp)) (hexCont b t) m)
          (loopHead mf b (emittedBmp (afterBmpChecks a pos cp t) (.Vint 0))) ∧
        Writes a.dest b 0 out.length (cpBytes cp) m' mf := by
  have enter := consume_hex_digits a m m' b pos cp t hc₀ hc₁ ht hread hstore
  have check := bmp_checks m' b (afterDigitsTemps a pos cp t) cp hc₁ hs
    (cp_after_digits a pos cp t)
  let u := afterBmpChecks a pos cp t
  have hp : u.get _cp = some (.Vint (i cp)) := by
    simp only [u, afterBmpChecks, lowFlag, highFlag,
      PTree.gso _ _ _ _ (by decide : _t'17 ≠ _cp), PTree.gso _ _ _ _ (by decide : _t'18 ≠ _cp),
      cp_after_digits]
  have hd' : u.get _dst = some (destVal a.dest) := by
    simp only [u, afterBmpChecks, lowFlag, highFlag,
      PTree.gso _ _ _ _ (by decide : _t'17 ≠ _dst), PTree.gso _ _ _ _ (by decide : _t'18 ≠ _dst),
      get_after_digits a pos cp t _dst (by decide) (by decide) (by decide), hd]
  have hc' : u.get _cap = some (.Vlong (w a.cap)) := by
    simp only [u, afterBmpChecks, lowFlag, highFlag,
      PTree.gso _ _ _ _ (by decide : _t'17 ≠ _cap), PTree.gso _ _ _ _ (by decide : _t'18 ≠ _cap),
      get_after_digits a pos cp t _cap (by decide) (by decide) (by decide), hc]
  have output := bmp_output_refines m' b u a.cap cp a.dest out hc₁ hcap hp hd' hc' buf hf
  have path := enter.trans check
  unfold emitCp
  rw [ite_eq_left hc₁]
  cases hx : utf8Emit (room a.dest a.cap) out cp with
  | error err =>
    rw [hx] at output
    obtain ⟨mf, n, hn, hr, hw⟩ := output
    exact ⟨mf, n, hn, path.trans hr, hw⟩
  | ok xs =>
    rw [hx] at output
    obtain ⟨mf, hr, hw⟩ := output
    exact ⟨mf, path.trans hr, hw⟩

/-- A lone low surrogate is rejected after consumption of its four
digits, before any output-byte stores. -/
theorem lone_low_refines (a : ReaderCall) (m m' : Mem) (b : Block) (t : TempEnv)
    (pos cp : Nat) (hs : 56320 ≤ cp ∧ cp ≤ 57343)
    (ht : t.get _c = some (contextVal a))
    (hread : Mem.load .Mint64 m a.context (Ptrofs.unsigned a.contextOffset) = some (ptr a pos))
    (hstore : storeCursor a m (pos+4) = some m')
    (hf : Mem.free m' b 0 8 = some (Mem.uncheckedFree m' b 0 8)) :
    run (.Returnstate (.Vint (i cp)) (hexCont b t) m)
      (.Returnstate (.Vint (errno .inval)) .Kstop (Mem.uncheckedFree m' b 0 8)) := by
  let u := afterDigitsTemps a pos cp t
  have enter := consume_hex_digits a m m' b pos cp t (by omega) (by omega) ht hread hstore
  have hc : u.get _cp = some (.Vint (i cp)) := cp_after_digits a pos cp t
  have first := select_surrogate_path m' b u cp (by omega) hc
  rw [ite_eq_right (show ¬(55296 ≤ cp ∧ cp ≤ 56319) by omega)] at first
  have hh : (highFlag u cp).get _cp = some (.Vint (i cp)) :=
    (PTree.gso _ _ _ _ (by decide : _t'18 ≠ _cp)).trans hc
  have last := low_surrogate_path m' b (highFlag u cp) cp (by omega) hh
  rw [ite_eq_left hs] at last
  exact enter.trans (first.trans (last.trans (invalid_terminates m' b _ afterSurrogate rfl hf)))

#print axioms decoded_bmp_refines
#print axioms lone_low_refines

#print axioms bmp_output_refines
#print axioms select_surrogate_path
#print axioms low_surrogate_path
#print axioms consume_hex_digits
#print axioms unicode_truncated_refines
#print axioms unicode_first_hex_refines
#print axioms invalid_hex_result_refines

end JsonRefinement
