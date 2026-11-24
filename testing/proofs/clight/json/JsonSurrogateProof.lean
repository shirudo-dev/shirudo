-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import JsonUnicodeProof

open CC ShirudoClight Json_reader
open CC.Integers (Ptrofs)
open Shirudo.JsonString

namespace JsonRefinement

set_option pp.maxSteps 115
set_option maxHeartbeats 9000000
set_option maxRecDepth 8192

private def cst (n : Nat) : Expr := .Econst_int (i n) tint

private def invalidFlag (id : Ident) : Stmt := .Sset id (cst 1)

private def setNe (id arg : Ident) (c : Nat) : Stmt :=
  .Sset id (.Ecast (.Ebinop .One (.Etempvar arg tuchar) (cst c) tint) tbool)

private def ptrAt (id : Ident) (n : Nat) : Expr :=
  .Ebinop .Oadd (.Etempvar id (tptr tuchar)) (cst n) (tptr tuchar)

private def highRead (tmpPtr tmpByte result : Ident) (offset byte : Nat) : Stmt :=
  .Ssequence (.Sset tmpPtr (fieldExpr _p))
    (.Ssequence (.Sset tmpByte (.Ederef (ptrAt tmpPtr offset) tuchar))
      (setNe result tmpByte byte))

private def highRange : Expr :=
  .Ebinop .Olt (.Ebinop .Osub (.Etempvar _t'40 (tptr tuchar))
    (.Etempvar _t'41 (tptr tuchar)) tlong) (cst 6) tint

private def highFirst : Stmt :=
  .Ssequence (.Sset _t'40 (fieldExpr _end))
    (.Ssequence (.Sset _t'41 (fieldExpr _p))
      (.Sifthenelse highRange (invalidFlag _t'13)
        (highRead _t'42 _t'43 _t'13 0 92)))

private def highSecond : Stmt :=
  .Sifthenelse (.Etempvar _t'13 tint) (invalidFlag _t'14)
    (highRead _t'38 _t'39 _t'14 1 117)

private def highReject : Stmt :=
  .Sifthenelse (.Etempvar _t'14 tint) invalidStmt .Sskip

def highTail := right highPath

private theorem highShape : highPath =
    .Ssequence (.Ssequence (.Ssequence highFirst highSecond) highReject) highTail := rfl

private theorem lt6 (m : Mem) (n : Nat) (hn : n < 2^63) :
    Cop.semBinaryOperation ge.genv_cenv .Olt (.Vlong (w n)) tlong
      (.Vint (i 6)) tint m = some (Val.ofBool (decide (n < 6))) := by
  change some (Val.ofBool ((w n).slt (w 6))) = _
  rw [BitVec.slt_eq_decide, signed64_nat n hn]
  change some (Val.ofBool (decide ((n : _root_.Int) < 6))) = _
  by_cases h : n < 6
  · rw [decide_eq_true h, decide_eq_true (by omega : (n : _root_.Int) < 6)]
  · rw [decide_eq_false h, decide_eq_false (by omega : ¬(n : _root_.Int) < 6)]

private def highRangeTemps (a : ReaderCall) (pos last : Nat) (t : TempEnv) : TempEnv :=
  (t.set _t'40 (ptr a last)).set _t'41 (ptr a pos)

private def highAfterRange : Cont :=
  .Kseq highSecond (.Kseq highReject (.Kseq highTail afterSurrogate))

private def beforeHighRange (m : Mem) (b : Block) (t : TempEnv) : State :=
  .State f (.Sifthenelse highRange (invalidFlag _t'13)
    (highRead _t'42 _t'43 _t'13 0 92)) highAfterRange (frameEnv b) t m

set_option linter.unusedSimpArgs false in
private theorem highRange_entry (a : ReaderCall) (m : Mem) (b : Block) (t : TempEnv)
    (pos last : Nat) (ht : t.get _c = some (contextVal a)) (hs : ReadPosition a m pos last) :
    run (atHigh m b t) (beforeHighRange m b (highRangeTemps a pos last t)) := by
  have hp : lvalOfField ge (.Tstruct _pctx noattr) _p (.Vptr a.context a.contextOffset) =
      some (a.context, a.contextOffset, .Full) := p_lvalue a
  have he : lvalOfField ge (.Tstruct _pctx noattr) _end (.Vptr a.context a.contextOffset) =
      some (a.context, endOffset a, .Full) := e_lvalue a
  apply advance_sound (n := 9)
  simp only [atHigh, highShape, highFirst, advance, E0, doStep, doEvalExpr, typeof, fieldExpr,
    ht, contextVal, ctx_value, hp, he, p_deref _ _ _ hs.1, e_deref _ _ _ hs.2,
    PTree.gso _ _ _ _ (by decide : _t'40 ≠ _c)]
  rfl

set_option linter.unusedSimpArgs false in
private theorem highRange_branch (a : ReaderCall) (m : Mem) (b : Block) (t : TempEnv)
    (pos last : Nat) (hord : pos ≤ last) (hfit : last-pos < 2^63) :
    run (beforeHighRange m b (highRangeTemps a pos last t))
      (.State f (if last-pos < 6 then invalidFlag _t'13
          else highRead _t'42 _t'43 _t'13 0 92)
        highAfterRange (frameEnv b) (highRangeTemps a pos last t) m) := by
  apply advance_sound (n := 1)
  simp only [beforeHighRange, highRange, cst, advance, E0, doStep, typeof, doEvalExpr,
    highRangeTemps, PTree.gss, PTree.gso _ _ _ _ (by decide : _t'41 ≠ _t'40),
    ptr_delta a m last pos hord, lt6 m _ hfit, bool_ofBool]
  by_cases h : last-pos < 6
  · rw [ite_eq_left h]
    simp [decide_eq_true h]
  · rw [ite_eq_right h]
    simp [decide_eq_false h]

set_option linter.unusedSimpArgs false in
private theorem high_short_return (m : Mem) (b : Block) (t : TempEnv)
    (hf : Mem.free m b 0 8 = some (Mem.uncheckedFree m b 0 8)) :
    run (.State f (invalidFlag _t'13) highAfterRange (frameEnv b) t m)
      (.Returnstate (.Vint (errno .inval)) .Kstop (Mem.uncheckedFree m b 0 8)) := by
  apply advance_sound (n := 7)
  simp only [advance, E0, doStep, doEvalExpr, typeof, highAfterRange, highSecond, highReject,
    invalidFlag, invalidStmt, cst, PTree.gss,
    show Cop.boolVal (.Vint (i 1)) tint m = some true from rfl,
    ite_true, free_frame _ _ hf, callCont, afterSurrogate, unicodeBase, switchCont, loopCont]
  rfl

/-- A high surrogate with fewer than six following bytes is rejected
without trying to read either byte of a second escape. -/
theorem surrogate_truncated_refines (a : ReaderCall) (m : Mem) (b : Block) (t : TempEnv)
    (pos last : Nat) (hord : pos ≤ last) (hshort : last-pos < 6)
    (ht : t.get _c = some (contextVal a)) (hs : ReadPosition a m pos last)
    (hf : Mem.free m b 0 8 = some (Mem.uncheckedFree m b 0 8)) :
    run (atHigh m b t) (.Returnstate (.Vint (errno .inval)) .Kstop (Mem.uncheckedFree m b 0 8)) := by
  have start := highRange_entry a m b t pos last ht hs
  have branch := highRange_branch a m b t pos last hord (by omega)
  rw [ite_eq_left hshort] at branch
  exact start.trans (branch.trans (high_short_return m b _ hf))

private theorem prefix_cmp_fin : ∀ x : Fin 256,
    Cop.semBinaryOperation ge.genv_cenv .One (.Vint (byteArg x.val)) tuchar
      (.Vint (i 92)) tint Mem.empty = some (Val.ofBool (decide (x.val ≠ 92))) ∧
    Cop.semBinaryOperation ge.genv_cenv .One (.Vint (byteArg x.val)) tuchar
      (.Vint (i 117)) tint Mem.empty = some (Val.ofBool (decide (x.val ≠ 117))) := by
  decide +kernel

private theorem prefix_cmp (m : Mem) (x c : Nat) (hx : x < 256) (hc : c = 92 ∨ c = 117) :
    Cop.semBinaryOperation ge.genv_cenv .One (.Vint (byteArg x)) tuchar
      (.Vint (i c)) tint m = some (Val.ofBool (decide (x ≠ c))) := by
  rcases hc with rfl | rfl
  · exact (prefix_cmp_fin ⟨x,hx⟩).1
  · exact (prefix_cmp_fin ⟨x,hx⟩).2

private theorem cast_bool (m : Mem) (b : Bool) :
    Cop.semCast (Val.ofBool b) tint tbool m = some (Val.ofBool b) := by cases b <;> rfl

def highReadTemps (a : ReaderCall) (pos _offset x c : Nat) (t : TempEnv)
    (tmpPtr tmpByte result : Ident) : TempEnv :=
  let t := t.set tmpPtr (ptr a pos)
  let t := t.set tmpByte (.Vint (byteArg x))
  t.set result (Val.ofBool (decide (x ≠ c)))

set_option linter.unusedSimpArgs false in
private theorem high_read_prefix_byte (a : ReaderCall) (m : Mem) (b : Block) (t : TempEnv)
    (k : Cont) (pos offset x c : Nat) (tmpPtr tmpByte result : Ident)
    (hc : c = 92 ∨ c = 117) (hfit : offset < 2^31) (hx : x < 256)
    (ht : t.get _c = some (contextVal a))
    (hp : Mem.load .Mint64 m a.context (Ptrofs.unsigned a.contextOffset) = some (ptr a pos))
    (hr : Mem.load .Mint8unsigned m a.input (Ptrofs.unsigned (p (pos+offset))) =
      some (.Vint (byteArg x))) :
    run (.State f (highRead tmpPtr tmpByte result offset c) k (frameEnv b) t m)
      (.State f .Sskip k (frameEnv b) (highReadTemps a pos offset x c t tmpPtr tmpByte result) m) := by
  have hpl : lvalOfField ge (.Tstruct _pctx noattr) _p (.Vptr a.context a.contextOffset) =
      some (a.context, a.contextOffset, .Full) := p_lvalue a
  have hptr : Cop.semBinaryOperation ge.genv_cenv .Oadd (ptr a pos) (tptr tuchar)
      (.Vint (i offset)) tint m = some (.Vptr a.input (p (pos+offset))) :=
    pointer_add_int a m pos offset hfit
  apply advance_sound (n := 7)
  simp only [advance, E0, doStep, doEvalExpr, typeof, highRead, fieldExpr, setNe, ptrAt, cst,
    ht, contextVal, ctx_value, hpl, p_deref _ _ _ hp, PTree.gss, hptr, char_load _ _ _ _ hr,
    prefix_cmp m x c hx hc, cast_bool, highReadTemps]


def firstPrefixTemps (a : ReaderCall) (pos last x : Nat) (t : TempEnv) : TempEnv :=
  highReadTemps a pos 0 x 92 (highRangeTemps a pos last t) _t'42 _t'43 _t'13

def secondPrefixTemps (a : ReaderCall) (pos last x y : Nat) (t : TempEnv) : TempEnv :=
  highReadTemps a pos 1 y 117 (firstPrefixTemps a pos last x t) _t'38 _t'39 _t'14

def atHighTail (m : Mem) (b : Block) (t : TempEnv) : State :=
  .State f highTail afterSurrogate (frameEnv b) t m

private def secondCont : Cont := .Kseq highReject (.Kseq highTail afterSurrogate)

private theorem highRange_ctx (a : ReaderCall) (pos last : Nat) (t : TempEnv)
    (hc : t.get _c = some (contextVal a)) :
    (highRangeTemps a pos last t).get _c = some (contextVal a) := by
  simp only [highRangeTemps, PTree.gso _ _ _ _ (by decide : _t'40 ≠ _c),
    PTree.gso _ _ _ _ (by decide : _t'41 ≠ _c), hc]

private theorem firstPrefix_ctx (a : ReaderCall) (pos last x : Nat) (t : TempEnv)
    (hc : t.get _c = some (contextVal a)) :
    (firstPrefixTemps a pos last x t).get _c = some (contextVal a) := by
  simp only [firstPrefixTemps, highReadTemps, PTree.gso _ _ _ _ (by decide : _t'42 ≠ _c),
    PTree.gso _ _ _ _ (by decide : _t'43 ≠ _c), PTree.gso _ _ _ _ (by decide : _t'13 ≠ _c),
    highRange_ctx a pos last t hc]

private theorem secondPrefix_ctx (a : ReaderCall) (pos last x y : Nat) (t : TempEnv)
    (hc : t.get _c = some (contextVal a)) :
    (secondPrefixTemps a pos last x y t).get _c = some (contextVal a) := by
  simp only [secondPrefixTemps, highReadTemps, PTree.gso _ _ _ _ (by decide : _t'38 ≠ _c),
    PTree.gso _ _ _ _ (by decide : _t'39 ≠ _c), PTree.gso _ _ _ _ (by decide : _t'14 ≠ _c),
    firstPrefix_ctx a pos last x t hc]

set_option linter.unusedSimpArgs false in
private theorem bad_first (m : Mem) (b : Block) (t : TempEnv)
    (ht : t.get _t'13 = some (.Vint 1))
    (hf : Mem.free m b 0 8 = some (Mem.uncheckedFree m b 0 8)) :
    run (.State f .Sskip highAfterRange (frameEnv b) t m)
      (.Returnstate (.Vint (errno .inval)) .Kstop (Mem.uncheckedFree m b 0 8)) := by
  apply advance_sound (n := 6)
  simp only [advance, E0, doStep, doEvalExpr, typeof, highAfterRange, highSecond, highReject,
    invalidFlag, invalidStmt, cst, PTree.gss, ht,
    show Cop.boolVal (.Vint (i 1)) tint m = some true from rfl,
    show Cop.boolVal (.Vint 1) tint m = some true from rfl,
    ite_true, free_frame _ _ hf, callCont, afterSurrogate, unicodeBase, switchCont, loopCont]
  rfl

set_option linter.unusedSimpArgs false in
private theorem good_first (m : Mem) (b : Block) (t : TempEnv)
    (ht : t.get _t'13 = some (.Vint 0)) :
    run (.State f .Sskip highAfterRange (frameEnv b) t m)
      (.State f (highRead _t'38 _t'39 _t'14 1 117) secondCont (frameEnv b) t m) := by
  apply advance_sound (n := 2)
  simp only [advance, E0, doStep, doEvalExpr, typeof, highAfterRange, highSecond,
    ht, show Cop.boolVal (.Vint 0) tint m = some false from rfl, Bool.false_eq_true, ite_false]
  rfl

set_option linter.unusedSimpArgs false in
private theorem high_second_done (m : Mem) (b : Block) (t : TempEnv) (x : Bool)
    (ht : t.get _t'14 = some (Val.ofBool x))
    (hf : Mem.free m b 0 8 = some (Mem.uncheckedFree m b 0 8)) :
    run (.State f .Sskip secondCont (frameEnv b) t m)
      (if x then .Returnstate (.Vint (errno .inval)) .Kstop (Mem.uncheckedFree m b 0 8)
       else atHighTail m b t) := by
  cases x <;> apply advance_sound (n := 3)
  · simp only [advance, E0, doStep, doEvalExpr, typeof, secondCont, highReject, ht,
      bool_ofBool, Bool.false_eq_true, ite_false, atHighTail]
  · simp only [advance, E0, doStep, doEvalExpr, typeof, secondCont, highReject, invalidStmt,
      ht, bool_ofBool, ite_true, free_frame _ _ hf, callCont, afterSurrogate, unicodeBase,
      switchCont, loopCont]
    rfl

/-- The generated high-surrogate branch checks both literal bytes of
the following escape. Valid prefixes proceed to the second hex helper. -/
theorem surrogate_prefix_refines (a : ReaderCall) (m : Mem) (b : Block) (t : TempEnv)
    (pos last x y : Nat) (henough : 6 ≤ last-pos) (hfit : last-pos < 2^63)
    (hx : x < 256) (hy : y < 256)
    (ht : t.get _c = some (contextVal a)) (hs : ReadPosition a m pos last)
    (hfirst : Mem.load .Mint8unsigned m a.input (Ptrofs.unsigned (p pos)) =
      some (.Vint (byteArg x)))
    (hsecond : Mem.load .Mint8unsigned m a.input (Ptrofs.unsigned (p (pos+1))) =
      some (.Vint (byteArg y)))
    (hf : Mem.free m b 0 8 = some (Mem.uncheckedFree m b 0 8)) :
    run (atHigh m b t)
      (if x = 92 ∧ y = 117 then atHighTail m b (secondPrefixTemps a pos last x y t)
       else .Returnstate (.Vint (errno .inval)) .Kstop (Mem.uncheckedFree m b 0 8)) := by
  have start := highRange_entry a m b t pos last ht hs
  have branch := highRange_branch a m b t pos last (by omega) hfit
  rw [ite_eq_right (show ¬last-pos < 6 by omega)] at branch
  have h0 := high_read_prefix_byte a m b (highRangeTemps a pos last t) highAfterRange
    pos 0 x 92 _t'42 _t'43 _t'13 (.inl rfl) (by decide) hx (highRange_ctx a pos last t ht) hs.1 hfirst
  have initial := start.trans (branch.trans h0)
  let u := firstPrefixTemps a pos last x t
  have htag : u.get _t'13 = some (Val.ofBool (decide (x ≠ 92))) :=
    PTree.gss _ _ _
  by_cases h : x = 92
  · have htag' : u.get _t'13 = some (.Vint 0) := by
      rw [htag, decide_eq_false (by simp [h] : ¬x ≠ 92)]
      rfl
    have next := good_first m b u htag'
    have h1 := high_read_prefix_byte a m b u secondCont pos 1 y 117 _t'38 _t'39 _t'14
      (.inr rfl) (by decide) hy (firstPrefix_ctx a pos last x t ht) hs.1 hsecond
    let v := secondPrefixTemps a pos last x y t
    have hv : v.get _t'14 = some (Val.ofBool (decide (y ≠ 117))) := PTree.gss _ _ _
    have tail := high_second_done m b v (decide (y ≠ 117)) hv hf
    have path := initial.trans (next.trans (h1.trans tail))
    by_cases h' : y = 117
    · rw [ite_eq_left ⟨h,h'⟩]
      rw [decide_eq_false (by simp [h'] : ¬y ≠ 117)] at path
      exact path
    · rw [ite_eq_right (show ¬(x = 92 ∧ y = 117) from fun hxy => h' hxy.2)]
      rw [decide_eq_true h'] at path
      exact path
  · rw [ite_eq_right (show ¬(x = 92 ∧ y = 117) from fun hxy => h hxy.1)]
    have htag' : u.get _t'13 = some (.Vint 1) := by
      rw [htag, decide_eq_true h]
      rfl
    exact initial.trans (bad_first m b u htag' hf)

def secondHexTail := right highTail
def setLowHex := right (left highTail)

def secondHexTemps (a : ReaderCall) (pos : Nat) (t : TempEnv) : TempEnv :=
  t.set _t'37 (ptr a pos)

def secondHexCont (b : Block) (t : TempEnv) : Cont :=
  .Kcall (some _t'15) f (frameEnv b) t
    (.Kseq setLowHex (.Kseq secondHexTail afterSurrogate))

private def lowHexTy := Ty.Tfunction [tptr tuchar] tint cc_default

set_option linter.unusedSimpArgs false in
private theorem surrogate_calls_hex (a : ReaderCall) (m : Mem) (b : Block) (t : TempEnv)
    (pos : Nat) (hc : t.get _c = some (contextVal a))
    (hr : Mem.load .Mint64 m a.context (Ptrofs.unsigned a.contextOffset) = some (ptr a pos)) :
    run (atHighTail m b t) (.Callstate (.Internal f_hex4) [ptr a (pos+2)]
      (secondHexCont b (secondHexTemps a pos t)) m) := by
  have shape : highTail = .Ssequence
      (.Ssequence (.Ssequence (.Sset _t'37 (fieldExpr _p))
        (.Scall (some _t'15) (.Evar _hex4 lowHexTy) [ptrAt _t'37 2])) setLowHex) secondHexTail := rfl
  have hp : lvalOfField ge (.Tstruct _pctx noattr) _p (.Vptr a.context a.contextOffset) =
      some (a.context, a.contextOffset, .Full) := p_lvalue a
  let sym := (ge.genv_genv.findSymbol _hex4).getD Positive.xH
  have hv : lvalOfVar ge (frameEnv b) _hex4 lowHexTy = some (sym, 0, .Full) := rfl
  have hd : doDerefLoc lowHexTy m sym 0 .Full = some (.Vptr sym 0) := rfl
  have hf : ge.genv_genv.findFunct (.Vptr sym 0) = some (.Internal f_hex4) := rfl
  have hcast : Cop.semCast (ptr a (pos+2)) (tptr tuchar) (tptr tuchar) m =
      some (ptr a (pos+2)) := rfl
  apply advance_sound (n := 6)
  simp only [advance, E0, doStep, doEvalExpr, typeof, atHighTail, shape, fieldExpr, hc, contextVal,
    ctx_value, hp, p_deref _ _ _ hr, PTree.gss, doEvalExprlist, Cop.classifyFun, lowHexTy, hv, hd, hf,
    ptrAt, cst, pointer_add_int a m pos 2 (by decide), hcast]
  rfl

/-- The supplementary-plane branch calls the generated four-digit
helper at exactly the right offset past the following escape prefix. -/
theorem second_hex_refines (a : ReaderCall) (m : Mem) (b : Block) (t : TempEnv)
    (pos : Nat) (digits : List Nat) (hsize : digits.length = 4)
    (hc : t.get _c = some (contextVal a))
    (hr : Mem.load .Mint64 m a.context (Ptrofs.unsigned a.contextOffset) = some (ptr a pos))
    (hbytes : ∀ c ∈ digits, c < 256)
    (hl : ∀ j c, digits[j]? = some c →
      Mem.load .Mint8unsigned m a.input (Ptrofs.unsigned (hexOffset (p (pos+2)) j)) =
        some (.Vint (byteArg c))) :
    run (atHighTail m b t) (.Returnstate (nibbleVal (hex4 digits))
      (secondHexCont b (secondHexTemps a pos t)) m) :=
  (surrogate_calls_hex a m b t pos hc hr).trans
    (call_in_context (secondHexCont b (secondHexTemps a pos t)) rfl
      (hex4_refines m a.input (p (pos+2)) digits hsize hbytes hl))


def joinedPoint (hi lo : Nat) : Nat :=
  65536 + ((hi - 55296) <<< 10) + (lo - 56320)

def afterLowStatus := right secondHexTail

def atJoinPair (m : Mem) (b : Block) (t : TempEnv) : State :=
  .State f afterLowStatus afterSurrogate (frameEnv b) t m

def beforeLowTest (t : TempEnv) (x : CC.Integers.Int) : TempEnv :=
  (t.set _t'15 (.Vint x)).set _lo (.Vint x)

def lowRejects (x : CC.Integers.Int) : Prop := x.toInt < 56320 ∨ 57343 < x.toInt

instance (x : CC.Integers.Int) : Decidable (lowRejects x) := inferInstanceAs
  (Decidable (x.toInt < 56320 ∨ 57343 < x.toInt))

def afterLowTest (t : TempEnv) (x : CC.Integers.Int) : TempEnv :=
  (beforeLowTest t x).set _t'16 (Val.ofBool (decide (lowRejects x)))

private def checkLoRange : Stmt :=
  .Sifthenelse (.Ebinop .Olt (.Etempvar _lo tint) (cst 56320) tint)
    (invalidFlag _t'16)
    (.Sset _t'16 (.Ecast (.Ebinop .Ogt (.Etempvar _lo tint) (cst 57343) tint) tbool))

private def rejectLoFlag : Stmt :=
  .Sifthenelse (.Etempvar _t'16 tint) invalidStmt .Sskip

private theorem cmp_lo_lt (m : Mem) (x : CC.Integers.Int) :
    Cop.semBinaryOperation ge.genv_cenv .Olt (.Vint x) tint (.Vint (i 56320)) tint m =
      some (Val.ofBool (decide (x.toInt < 56320))) := by
  change some (Val.ofBool (x.slt (i 56320))) = _
  rw [BitVec.slt_eq_decide]
  rfl

private theorem cmp_lo_gt (m : Mem) (x : CC.Integers.Int) :
    Cop.semBinaryOperation ge.genv_cenv .Ogt (.Vint x) tint (.Vint (i 57343)) tint m =
      some (Val.ofBool (decide (57343 < x.toInt))) := by
  change some (Val.ofBool ((i 57343).slt x)) = _
  rw [BitVec.slt_eq_decide]
  rfl

private theorem read_lo_result (m : Mem) (b : Block) (t : TempEnv) (x : CC.Integers.Int) :
    advance ge 6 (.Returnstate (.Vint x) (secondHexCont b t) m) =
      some (.State f checkLoRange (.Kseq rejectLoFlag (.Kseq afterLowStatus afterSurrogate))
        (frameEnv b) (beforeLowTest t x) m) := by
  have hsave : setLowHex = .Sset _lo (.Etempvar _t'15 tint) := rfl
  have htail : secondHexTail =
      .Ssequence (.Ssequence checkLoRange rejectLoFlag) afterLowStatus := rfl
  simp only [advance, E0, doStep, doEvalExpr, setOpttemp, PTree.gss, secondHexCont, hsave, htail]
  rfl

set_option linter.unusedSimpArgs false in
private theorem decide_lo (m : Mem) (b : Block) (t : TempEnv) (x : CC.Integers.Int) :
    advance ge 2 (.State f checkLoRange (.Kseq rejectLoFlag (.Kseq afterLowStatus afterSurrogate))
        (frameEnv b) (beforeLowTest t x) m) =
      some (.State f .Sskip (.Kseq rejectLoFlag (.Kseq afterLowStatus afterSurrogate))
        (frameEnv b) (afterLowTest t x) m) := by
  have hh : (beforeLowTest t x).get _lo = some (.Vint x) := PTree.gss _ _ _
  by_cases hl : x.toInt < 56320
  · have inv : lowRejects x := Or.inl hl
    simp only [checkLoRange, advance, E0, doStep, doEvalExpr, typeof, hh, cst, cmp_lo_lt,
      decide_eq_true hl, bool_ofBool, ite_true, invalidFlag, afterLowTest, decide_eq_true inv]
    rfl
  · have he : decide (lowRejects x) = decide (57343 < x.toInt) := by
      by_cases hu : 57343 < x.toInt
      · simp [lowRejects, hu]
      · simp [lowRejects, hu, hl]
    simp only [checkLoRange, advance, E0, doStep, doEvalExpr, typeof, hh, cst, cmp_lo_lt,
      decide_eq_false hl, bool_ofBool, Bool.false_eq_true, ite_false, cmp_lo_gt, cast_bool,
      afterLowTest, he]

set_option linter.unusedSimpArgs false in
/-- The decoded second escape must be a low surrogate. Invalid digits,
a nonsurrogate, or another high surrogate take the same exact error path. -/
theorem low_hex_result_refines (m : Mem) (b : Block) (t : TempEnv) (x : CC.Integers.Int)
    (hf : Mem.free m b 0 8 = some (Mem.uncheckedFree m b 0 8)) :
    run (.Returnstate (.Vint x) (secondHexCont b t) m)
      (if lowRejects x then .Returnstate (.Vint (errno .inval)) .Kstop (Mem.uncheckedFree m b 0 8)
       else atJoinPair m b (afterLowTest t x)) := by
  have start := (advance_sound (read_lo_result m b t x)).trans (advance_sound (decide_lo m b t x))
  refine start.trans ?_
  have hh : (afterLowTest t x).get _t'16 = some (Val.ofBool (decide (lowRejects x))) :=
    PTree.gss _ _ _
  by_cases h : lowRejects x
  · rw [ite_eq_left h]
    apply advance_sound (n := 3)
    simp only [advance, E0, doStep, doEvalExpr, typeof, rejectLoFlag, hh, decide_eq_true h,
      bool_ofBool, ite_true, invalidStmt, free_frame _ _ hf, callCont,
      afterSurrogate, unicodeBase, switchCont, loopCont]
    rfl
  · rw [ite_eq_right h]
    apply advance_sound (n := 3)
    simp only [advance, E0, doStep, doEvalExpr, typeof, rejectLoFlag, hh, decide_eq_false h,
      bool_ofBool, Bool.false_eq_true, ite_false, atJoinPair]

private theorem cp_sub (m : Mem) (x y : Nat) (h : y ≤ x) :
    Cop.semBinaryOperation ge.genv_cenv .Osub (.Vint (i x)) tint (.Vint (i y)) tint m =
      some (.Vint (i (x-y))) := by
  change some (Val.Vint (BitVec.ofInt 32 x - BitVec.ofInt 32 y)) = _
  rw [BitVec.sub_eq_add_neg, ← BitVec.ofInt_neg, ← BitVec.ofInt_add,
    ← Int.sub_eq_add_neg, ← Int.ofNat_sub h]
  rfl

private theorem cp_add (m : Mem) (x y : Nat) :
    Cop.semBinaryOperation ge.genv_cenv .Oadd (.Vint (i x)) tint (.Vint (i y)) tint m =
      some (.Vint (i (x+y))) := by
  change some (Val.Vint (BitVec.ofInt 32 x + BitVec.ofInt 32 y)) = _
  rw [← BitVec.ofInt_add]
  rfl

private theorem cp_shift (m : Mem) (n : Nat) :
    Cop.semBinaryOperation ge.genv_cenv .Oshl (.Vint (i n)) tint (.Vint (i 10)) tint m =
      some (.Vint (i (n <<< 10))) := by
  change some (Val.Vint (BitVec.ofInt 32 n <<< (10 : Nat))) =
    some (Val.Vint (BitVec.ofInt 32 ((n <<< 10 : Nat) : _root_.Int)))
  rw [BitVec.ofInt_natCast 32 n, BitVec.ofInt_natCast 32 (n <<< 10)]
  congr 2
  apply BitVec.eq_of_toNat_eq
  simp only [BitVec.toNat_shiftLeft, BitVec.toNat_ofNat, Nat.shiftLeft_eq]
  change n % 4294967296 * 1024 % 4294967296 = n * 1024 % 4294967296
  rw [Nat.mul_mod n 1024 4294967296]

private def cpMath : Expr :=
  .Ebinop .Oadd
    (.Ebinop .Oadd (cst 65536)
      (.Ebinop .Oshl (.Ebinop .Osub (.Etempvar _cp tint) (cst 55296) tint) (cst 10) tint)
      tint)
    (.Ebinop .Osub (.Etempvar _lo tint) (cst 56320) tint) tint

def joinedTemps (a : ReaderCall) (pos hi lo : Nat) (t : TempEnv) : TempEnv :=
  (t.set _t'36 (ptr a pos)).set _cp (.Vint (i (joinedPoint hi lo)))

set_option linter.unusedSimpArgs false in
/-- A valid pair consumes the second escape and constructs the model's
supplementary-plane code point, with the exact cursor store. -/
theorem join_pair_refines (a : ReaderCall) (m m' : Mem) (b : Block) (t : TempEnv)
    (pos hi lo : Nat) (hb : 55296 ≤ hi) (hl : 56320 ≤ lo)
    (ht : t.get _c = some (contextVal a))
    (hhi : t.get _cp = some (.Vint (i hi))) (hlo : t.get _lo = some (.Vint (i lo)))
    (hp : Mem.load .Mint64 m a.context (Ptrofs.unsigned a.contextOffset) = some (ptr a pos))
    (hs : storeCursor a m (pos+6) = some m') :
    run (atJoinPair m b t) (atUnicodeOutput m' b (joinedTemps a pos hi lo t)) := by
  have shape : afterLowStatus = .Ssequence
    (.Ssequence (.Sset _t'36 (fieldExpr _p)) (.Sassign (fieldExpr _p) (ptrAt _t'36 6)))
    (.Sset _cp cpMath) := rfl
  have hc : lvalOfField ge (.Tstruct _pctx noattr) _p (.Vptr a.context a.contextOffset) =
      some (a.context, a.contextOffset, .Full) := p_lvalue a
  have hw : doAssignLoc ge.genv_cenv (tptr tuchar) m a.context a.contextOffset .Full
      (ptr a (pos+6)) = some m' := hs
  have hcast : Cop.semCast (ptr a (pos+6)) (tptr tuchar) (tptr tuchar) m =
      some (ptr a (pos+6)) := rfl
  let u := t.set _t'36 (ptr a pos)
  let middle := State.State f (.Sset _cp cpMath) afterSurrogate (frameEnv b) u m'
  have step : advance ge 6 (atJoinPair m b t) = some middle := by
    simp only [advance, E0, doStep, doEvalExpr, doEvalLvalue, typeof, atJoinPair, shape,
      fieldExpr, contextVal, ctx_value, hc, ht, p_deref _ _ _ hp, hw, hcast,
      ptrAt, cst, pointer_add_int a m pos 6 (by decide), PTree.gss,
      PTree.gso _ _ _ _ (by decide : _t'36 ≠ _c)]
    rfl
  have vh : u.get _cp = some (.Vint (i hi)) :=
    (PTree.gso _ _ _ _ (by decide : _t'36 ≠ _cp)).trans hhi
  have vl : u.get _lo = some (.Vint (i lo)) :=
    (PTree.gso _ _ _ _ (by decide : _t'36 ≠ _lo)).trans hlo
  have compute : doEvalExpr ge (frameEnv b) u m' cpMath =
      some (.Vint (i (joinedPoint hi lo))) := by
    simp only [cpMath, cst, doEvalExpr, typeof, vh, vl, cp_sub _ _ _ hb,
      cp_sub _ _ _ hl, cp_shift, cp_add]
    rfl
  refine (advance_sound step).trans ?_
  apply advance_sound (n := 2)
  simp only [middle, advance, E0, doStep, compute, afterSurrogate, atUnicodeOutput]
  rfl

#print axioms low_hex_result_refines
#print axioms join_pair_refines
#print axioms surrogate_prefix_refines
#print axioms second_hex_refines
#print axioms surrogate_truncated_refines

theorem secondPrefix_retains (a : ReaderCall) (pos last x y : Nat) (t : TempEnv)
    (id : Ident) (h : id ∉ [_t'40, _t'41, _t'42, _t'43, _t'13, _t'38, _t'39, _t'14]) :
    (secondPrefixTemps a pos last x y t).get id = t.get id := by
  have ne (k : Ident) (hk : k ∈ [_t'40, _t'41, _t'42, _t'43, _t'13, _t'38, _t'39, _t'14]) : k ≠ id := by
    intro he
    subst id
    exact h hk
  simp only [secondPrefixTemps, firstPrefixTemps, highReadTemps, highRangeTemps,
    PTree.gso _ _ _ _ (ne _t'40 (by simp)),
    PTree.gso _ _ _ _ (ne _t'41 (by simp)),
    PTree.gso _ _ _ _ (ne _t'42 (by simp)),
    PTree.gso _ _ _ _ (ne _t'43 (by simp)),
    PTree.gso _ _ _ _ (ne _t'13 (by simp)),
    PTree.gso _ _ _ _ (ne _t'38 (by simp)),
    PTree.gso _ _ _ _ (ne _t'39 (by simp)),
    PTree.gso _ _ _ _ (ne _t'14 (by simp))]

theorem joinedPoint_bounds (hi lo : Nat)
    (hhi : 55296 ≤ hi ∧ hi ≤ 56319) (hlo : 56320 ≤ lo ∧ lo ≤ 57343) :
    65536 ≤ joinedPoint hi lo ∧ joinedPoint hi lo < 1114112 := by
  unfold joinedPoint
  rw [Nat.shiftLeft_eq]
  omega

theorem lowRejects_of_nat (lo : Nat) (h : lo < 2^31) :
    lowRejects (i lo) ↔ ¬(56320 ≤ lo ∧ lo ≤ 57343) := by
  have hh : (i lo).toInt = (lo : _root_.Int) := i32_signed_repr lo h
  unfold lowRejects
  rw [hh]
  omega

end JsonRefinement
