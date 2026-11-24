-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import hex_decode
import CStringSupport
import CallContextSupport
import ByteStoreSupport
import JsonNibbleProof

open CC ShirudoClight Hex_decode
open CC.Integers (Ptrofs)

namespace HexDecodeEntry
open Shirudo.Hex

private abbrev ge := prog.globalenv
private abbrev f := f_hex_decode
private abbrev strTy := tptr tuchar
private abbrev word (n : Nat) := Integers.Int64.repr (n : Int)
private abbrev v64 (n : Nat) := Val.Vlong (word n)
private abbrev invalid : Val := .Vint (-22)
private abbrev strlen := ExtFun.EF_external "strlen" (mksignature [.Xptr] .Xlong cc_default)
private abbrev mul := ExtFun.EF_external "size_mul"
  (mksignature [.Xlong, .Xlong] .Xlong cc_default)
private abbrev lenFd := FunDef.External strlen [strTy] tulong cc_default
private abbrev mulFd := FunDef.External mul [tulong, tulong] tulong cc_default
private abbrev Run := Steps (SStep ge (FunctionEntry2 ge))

private def left : Stmt → Stmt
  | .Ssequence s _ => s
  | _ => .Sskip

private def right : Stmt → Stmt
  | .Ssequence _ s => s
  | _ => .Sskip

private abbrev loopAndReturn := right f.fn_body
private abbrev gate := right (left f.fn_body)
private abbrev mulStmt := right (left (left f.fn_body))
private abbrev afterMul := Cont.Kseq gate (.Kseq loopAndReturn .Kstop)
private abbrev afterLength := Cont.Kseq mulStmt afterMul

private def temps (h o : Val) (n : Nat) : TempEnv :=
  (((createUndefTemps f.fn_temps).set _hex h).set _out o).set _n (v64 n)

private abbrev ck (id : Ident) (t : TempEnv) (k : Cont) : Cont :=
  .Kcall (some id) f emptyEnv t k

private abbrev S (s : Stmt) (k : Cont) (t : TempEnv) (m : Mem) : State :=
  .State f s k emptyEnv t m

private abbrev start (m : Mem) (h o : Val) (n : Nat) : State :=
  .Callstate (.Internal f) [h, o, v64 n] .Kstop m

set_option maxRecDepth 8192
set_option maxHeartbeats 2000000

private theorem entry (m : Mem) (bi bo : Block) (oi oo : Ptrofs) (n : Nat) :
    let h := Val.Vptr bi oi
    let o := Val.Vptr bo oo
    advance ge 5 (start m h o n) =
      some (.Callstate lenFd [h] (ck _t'1 (temps h o n) afterLength) m) := by rfl

private theorem nextMul (m : Mem) (bi bo : Block) (oi oo : Ptrofs) (n len : Nat) :
    let t := temps (.Vptr bi oi) (.Vptr bo oo) n
    advance ge 3 (.Returnstate (v64 len) (ck _t'1 t afterLength) m) =
      some (.Callstate mulFd [v64 n, v64 2] (ck _t'2 (t.set _t'1 (v64 len)) afterMul) m) := by rfl

private theorem nextGate (m : Mem) (bi bo : Block) (oi oo : Ptrofs) (n len need : Nat) :
    let t := (temps (.Vptr bi oi) (.Vptr bo oo) n).set _t'1 (v64 len)
    advance ge 2 (.Returnstate (v64 need) (ck _t'2 t afterMul) m) =
      some (S gate (.Kseq loopAndReturn .Kstop) (t.set _t'2 (v64 need)) m) := by rfl

private theorem word_ne (a b : Nat) (ha : a ≤ sizeMax) (hb : b ≤ sizeMax)
    (hne : a ≠ b) : word a ≠ word b := by
  intro he
  have h := congrArg BitVec.toNat he
  have hw (x : Nat) (hx : x ≤ sizeMax) : (word x).toNat = x := by
    have hlt : x < 2^64 := by unfold sizeMax at hx; omega
    simpa [Integers.Int64.repr, Integers.MI.repr, BitVec.toNat_ofInt] using Nat.mod_eq_of_lt hlt
  exact hne ((hw a ha).symm.trans (h.trans (hw b hb)))

private theorem mismatch (m : Mem) (bi bo : Block) (oi oo : Ptrofs) (n len need : Nat)
    (hne : word len ≠ word need) :
    let t := ((temps (.Vptr bi oi) (.Vptr bo oo) n).set _t'1 (v64 len)).set _t'2 (v64 need)
    advance ge 2 (S gate (.Kseq loopAndReturn .Kstop) t m) =
      some (.Returnstate invalid .Kstop m) := by
  let t := (temps (.Vptr bi oi) (.Vptr bo oo) n |>.set _t'1 (v64 len)).set _t'2 (v64 need)
  let cond := Expr.Ebinop .One (.Etempvar _t'1 tulong) (.Etempvar _t'2 tulong) tint
  let err := Stmt.Sreturn (some (.Eunop .Oneg (.Econst_int (Integers.Int.repr 22) tint) tint))
  let k := Cont.Kseq loopAndReturn .Kstop
  have he : doEvalExpr ge emptyEnv t m cond = some (Val.ofBool true) := by
    change some (Val.ofBool (!(word len == word need))) = _
    rw [beq_eq_false_iff_ne.mpr hne]
    rfl
  have step : doStep ge (S gate k t m) = some (E0, S err k t m) := by
    change doStep ge (S (.Sifthenelse cond err .Sskip) k t m) = _
    rw [doStep, he]
    rfl
  change advance ge 2 (S gate k t m) = _
  rw [advance, step]
  rfl

def LengthContract : Prop :=
  ∀ m b ofs xs, CStringAt m b (Ptrofs.unsigned ofs) xs → xs.length < sizeMax →
    externalCall strlen ge.genv_genv.toSenv [.Vptr b ofs] m E0 (v64 xs.length) m

def MulContract : Prop :=
  ∀ m n, n ≤ sizeMax → externalCall mul ge.genv_genv.toSenv [v64 n, v64 2]
    m E0 (v64 (sizeMul n 2)) m

theorem reject_length (m : Mem) (bi bo : Block) (oi oo : Ptrofs) (n : Nat)
    (xs : List UInt8) (hs : CStringAt m bi (Ptrofs.unsigned oi) xs)
    (hlen : xs.length < sizeMax) (hn : n ≤ sizeMax)
    (mismatchLength : xs.length ≠ sizeMul n 2)
    (hstrlen : LengthContract) (hmul : MulContract) :
    decode (xs.map UInt8.toNat) n = none ∧
    Run (start m (.Vptr bi oi) (.Vptr bo oo) n) (.Returnstate invalid .Kstop m) := by
  have hmodel : decode (xs.map UInt8.toNat) n = none := by simp [decode, mismatchLength]
  have hmulFits : sizeMul n 2 ≤ sizeMax := by unfold sizeMul; split <;> omega
  have hne := word_ne _ _ (Nat.le_of_lt hlen) hmulFits mismatchLength
  refine ⟨hmodel, (advance_sound (entry m bi bo oi oo n)).trans ?_⟩
  refine (Steps.one (Step.external_function _ _ _ _ _ _ _ _ _ _ (hstrlen m bi oi xs hs hlen))).trans ?_
  refine (advance_sound (nextMul m bi bo oi oo n xs.length)).trans ?_
  refine (Steps.one (Step.external_function _ _ _ _ _ _ _ _ _ _ (hmul m n hn))).trans ?_
  exact (advance_sound (nextGate m bi bo oi oo n xs.length (sizeMul n 2))).trans
    (advance_sound (mismatch m bi bo oi oo n xs.length (sizeMul n 2) hne))

/-- The decoder's internal digit conversion is the same Clight function
proved for the JSON reader, including all 32-bit inputs. -/
theorem decoder_nibble_refines (m : Mem) (c : BitVec 32) :
    Run (.Callstate (.Internal f_hex_nibble) [.Vint c] .Kstop m)
      (.Returnstate (nibbleResult c) .Kstop m) :=
  JsonNibbleProof.nibble_refines ge m c

#print axioms reject_length
#print axioms decoder_nibble_refines


open ShirudoClight

private def setExpr : Stmt → Expr
  | .Sset _ e => e
  | _ => .Econst_int (Integers.Int.repr 0) tint

private def yes : Stmt → Stmt
  | .Sifthenelse _ s _ => s
  | _ => .Sskip

private def testExpr : Stmt → Expr
  | .Sifthenelse e _ _ => e
  | _ => .Econst_int (Integers.Int.repr 0) tint

private abbrev loop := right (left loopAndReturn)
private abbrev afterLoop := Cont.Kseq (right loopAndReturn) .Kstop
private abbrev loopBody := match loop with
  | .Sloop body _ => body
  | _ => .Sskip
private abbrev increment := match loop with
  | .Sloop _ inc => inc
  | _ => .Sskip
private abbrev loopK := Cont.Kloop1 loopBody increment afterLoop
private abbrev guard := left loopBody
private abbrev pair := right loopBody
private abbrev hiSeq := left pair
private abbrev loSeq := left (right pair)
private abbrev tests := right (right pair)
private abbrev hiRead := left (left hiSeq)
private abbrev hiCall := right (left hiSeq)
private abbrev hiSet := right hiSeq
private abbrev loRead := left (left loSeq)
private abbrev loCall := right (left loSeq)
private abbrev loSet := right loSeq
private abbrev writeByte := right tests
private abbrev badTests := left tests

private structure Locals (t : TempEnv) (bi bo : Block) (a z n i : Nat) : Prop where
  input : t.get _hex = some (.Vptr bi (Ptrofs.repr (a : Int)))
  output : t.get _out = some (.Vptr bo (Ptrofs.repr (z : Int)))
  count : t.get _n = some (v64 n)
  index : t.get _i = some (v64 i)

private theorem step1 {s next : State} (h : doStep ge s = some (E0, next)) : Run s next :=
  Steps.one (doStep_sound _ _ _ _ h)

private theorem select (m : Mem) (t : TempEnv) (k : Cont) (e : Expr) (a b : Stmt) (ok : Bool)
    (hv : doEvalExpr ge emptyEnv t m e = some (Val.ofBool ok))
    (ht : typeof e = tint) :
    Run (S (.Sifthenelse e a b) k t m) (S (if ok then a else b) k t m) := by
  have hb : Cop.boolVal (Val.ofBool ok) tint m = some ok := by cases ok <;> rfl
  apply step1
  simp only [S, doStep, hv, ht, hb]

private theorem evalSet (m : Mem) (t : TempEnv) (k : Cont) (e : Expr) (id : Ident) (v : Val)
    (hv : doEvalExpr ge emptyEnv t m e = some v) :
    Run (S (.Sset id e) k t m) (S .Sskip k (t.set id v) m) := by
  apply step1
  simp only [S, doStep, hv]

private theorem wordNat (n : Nat) (hn : n < 2^64) : (word n).toNat = n := by
  simpa [Integers.Int64.repr, Integers.MI.repr, BitVec.toNat_ofInt] using Nat.mod_eq_of_lt hn

private theorem wordLit (n : Nat) : word n = BitVec.ofNat 64 n := by
  change BitVec.ofInt 64 (n : Int) = _
  exact BitVec.ofInt_natCast _ _

private theorem guardEval (m : Mem) {t : TempEnv} {bi bo : Block} {a z n i : Nat}
    (h : Locals t bi bo a z n i) (hn : n < 2^64) (hi : i < 2^64) :
    doEvalExpr ge emptyEnv t m (testExpr guard) = some (Val.ofBool (decide (i < n))) := by
  have hv (k : Ident) (j : Nat) (h : t.get k = some (v64 j)) :
      doEvalExpr ge emptyEnv t m (.Etempvar k tulong) = some (v64 j) := h
  change doEvalExpr ge emptyEnv t m (.Ebinop .Olt (.Etempvar _i tulong) (.Etempvar _n tulong) tint) = _
  rw [doEvalExpr, hv _ _ h.index, hv _ _ h.count]
  change some (Val.ofBool ((word i).ult (word n))) = _
  simp [BitVec.ult, wordNat i hi, wordNat n hn]

private theorem goBody (m : Mem) {t : TempEnv} {bi bo : Block} {a z n i : Nat}
    (h : Locals t bi bo a z n i) (hn : n < 2^64) (hi : i < n) :
    Run (S loop afterLoop t m) (S pair loopK t m) := by
  have first : Run (S loop afterLoop t m) (S guard (.Kseq pair loopK) t m) :=
    advance_sound (n := 2) rfl
  have he := guardEval m h hn (Nat.lt_trans hi hn)
  rw [decide_eq_true hi] at he
  exact first.trans ((select m t (.Kseq pair loopK) _ .Sskip .Sbreak true he rfl).trans
    (advance_sound (n := 1) rfl))

private theorem loopExit (m : Mem) {t : TempEnv} {bi bo : Block} {a z n : Nat}
    (h : Locals t bi bo a z n n) (hn : n < 2^64) :
    Run (S loop afterLoop t m) (.Returnstate (.Vint 0) .Kstop m) := by
  have first : Run (S loop afterLoop t m) (S guard (.Kseq pair loopK) t m) :=
    advance_sound (n := 2) rfl
  have he := guardEval m h hn hn
  rw [decide_eq_false (Nat.lt_irrefl n)] at he
  exact first.trans ((select m t (.Kseq pair loopK) _ .Sskip .Sbreak false he rfl).trans
    (advance_sound (n := 4) rfl))

private theorem pointerAdd (m : Mem) (b : Block) (base idx : Nat) :
    Cop.semBinaryOperation ge.genv_cenv .Oadd (.Vptr b (Ptrofs.repr (base : Int))) strTy
      (v64 idx) tulong m = some (.Vptr b (Ptrofs.repr ((base + idx : Nat) : Int))) := by
  have hptr : Ptrofs.of_int64 (word idx) = word idx := by
    change Integers.Int64.repr ((word idx).toNat : Int) = word idx
    change BitVec.ofInt 64 ((word idx).toNat : Int) = _
    rw [BitVec.ofInt_natCast, BitVec.ofNat_toNat, BitVec.setWidth_eq]
  change some (Val.Vptr b (Ptrofs.add (word base) (Ptrofs.mul 1 (Ptrofs.of_int64 (word idx))))) = _
  rw [hptr]
  change some (Val.Vptr b (BitVec.add (word base) (BitVec.mul (1#64) (word idx)))) =
    some (Val.Vptr b (word (base + idx)))
  simp [wordLit, BitVec.ofNat_add]

private abbrev atInput (e : Expr) := Expr.Ebinop .Oadd (.Etempvar _hex strTy) e strTy
private abbrev indexExpr := Expr.Etempvar _i tulong
private abbrev scale := Expr.Ebinop .Omul (.Econst_int (Integers.Int.repr 2) tint) indexExpr tulong
private abbrev scalePlus := Expr.Ebinop .Oadd scale (.Econst_int (Integers.Int.repr 1) tint) tulong

private theorem evalScale (m : Mem) (t : TempEnv) (i : Nat) (h : t.get _i = some (v64 i)) :
    doEvalExpr ge emptyEnv t m scale = some (v64 (2 * i)) := by
  have hv : doEvalExpr ge emptyEnv t m indexExpr = some (v64 i) := h
  rw [doEvalExpr, hv]
  change some (Val.Vlong (2 * word i)) = _
  simp [wordLit, BitVec.ofNat_mul]

private theorem evalScalePlus (m : Mem) (t : TempEnv) (i : Nat)
    (h : t.get _i = some (v64 i)) :
    doEvalExpr ge emptyEnv t m scalePlus = some (v64 (2 * i + 1)) := by
  rw [doEvalExpr, evalScale m t i h]
  change some (Val.Vlong (word (2 * i) + 1)) = _
  simp [wordLit, BitVec.ofNat_add]

private theorem evalLoad (m : Mem) (t : TempEnv) (bin : Block) (a j : Nat) (e : Expr) (byte : BitVec 32)
    (ht : typeof e = tulong)
    (hb : t.get _hex = some (.Vptr bin (Ptrofs.repr (a : Int))))
    (hi : doEvalExpr ge emptyEnv t m e = some (v64 j))
    (hload : Mem.loadv .Mint8unsigned m
      (.Vptr bin (Ptrofs.repr ((a + j : Nat) : Int))) = some (.Vint byte)) :
    doEvalExpr ge emptyEnv t m (.Ederef (atInput e) tuchar) = some (.Vint byte) := by
  have hb' : doEvalExpr ge emptyEnv t m (.Etempvar _hex strTy) = _ := hb
  have hp : doEvalExpr ge emptyEnv t m (atInput e) =
      some (.Vptr bin (Ptrofs.repr ((a + j : Nat) : Int))) := by
    rw [doEvalExpr, hb', hi, ht]
    exact pointerAdd m bin a j
  rw [doEvalExpr, hp]
  exact hload

private abbrev octet (b : UInt8) : Val := .Vint (BitVec.ofNat 32 b.toNat)

private def nibCode : Option Nat → Val
  | none => .Vint (-1)
  | some d => .Vint (BitVec.ofNat 32 d)

private theorem octetNibble (b : UInt8) :
    nibbleResult (BitVec.ofNat 32 b.toNat) = nibCode (nibble b.toNat) := by
  have h : ∀ n : Fin 256, nibbleResult (BitVec.ofNat 32 n.val) = nibCode (nibble n.val) :=
    by decide +kernel
  exact h ⟨b.toNat, b.toNat_lt⟩

private theorem callNibble (m : Mem) (t : TempEnv) (k : Cont) (x r : Ident) (b : UInt8)
    (h : t.get x = some (octet b)) :
    let fn := Expr.Evar _hex_nibble (.Tfunction [tint] tint cc_default)
    Run (S (.Scall (some r) fn [.Etempvar x tuchar]) k t m)
      (S .Sskip k (t.set r (nibCode (nibble b.toNat))) m) := by
  dsimp only
  let fn := Expr.Evar _hex_nibble (.Tfunction [tint] tint cc_default)
  let c := Cont.Kcall (some r) f emptyEnv t k
  have eval : doEvalExprlist ge emptyEnv t m [.Etempvar x tuchar] [tint] = some [octet b] := by
    rw [doEvalExprlist, show doEvalExpr ge emptyEnv t m (.Etempvar x tuchar) = some (octet b) from h]
    rfl
  have call : Run (S (.Scall (some r) fn [.Etempvar x tuchar]) k t m)
      (.Callstate (.Internal f_hex_nibble) [octet b] c m) := by
    apply step1
    change doStep ge (S (.Scall (some r) fn [.Etempvar x tuchar]) k t m) = _
    have cl : Cop.classifyFun (typeof fn) = .f [tint] tint cc_default := rfl
    have resolve : doEvalExpr ge emptyEnv t m fn =
      some (Genv.symbolAddress ge.genv_genv _hex_nibble 0) := rfl
    simp only [doStep, cl, resolve, eval]
    rfl
  have hNib := decoder_nibble_refines m (BitVec.ofNat 32 b.toNat)
  rw [octetNibble] at hNib
  exact call.trans ((call_in_context c rfl hNib).trans (advance_sound (n := 1) rfl))

private theorem locSet {t : TempEnv} {bi bo : Block} {a z n i : Nat}
    (h : Locals t bi bo a z n i) (x : Ident) (v : Val)
    (hh : _hex ≠ x) (ho : _out ≠ x) (hn : _n ≠ x) (hi : _i ≠ x) :
    Locals (t.set x v) bi bo a z n i := by
  have get (key : Ident) (hne : key ≠ x) : (t.set x v).get key = t.get key :=
    PTree.gso _ _ _ _ hne.symm
  exact ⟨(get _ hh).trans h.input, (get _ ho).trans h.output,
    (get _ hn).trans h.count, (get _ hi).trans h.index⟩

private abbrev hiK := Cont.Kseq (right pair) loopK
private abbrev loK := Cont.Kseq tests loopK

private def nibHi (t : TempEnv) (b : UInt8) : TempEnv :=
  t |>.set _t'7 (octet b) |>.set _t'3 (nibCode (nibble b.toNat)) |>.set _hi (nibCode (nibble b.toNat))

private def nibLo (t : TempEnv) (b : UInt8) : TempEnv :=
  t |>.set _t'6 (octet b) |>.set _t'4 (nibCode (nibble b.toNat)) |>.set _lo (nibCode (nibble b.toNat))

private theorem loadPair (m : Mem) {t : TempEnv} {bi bo : Block} {a z n i : Nat}
    (h : Locals t bi bo a z n i) (hbyte lbyte : UInt8)
    (hhi : Mem.loadv .Mint8unsigned m (.Vptr bi (Ptrofs.repr ((a + (2 * i) : Nat) : Int))) =
      some (octet hbyte))
    (hlo : Mem.loadv .Mint8unsigned m (.Vptr bi (Ptrofs.repr ((a + (2 * i + 1) : Nat) : Int))) =
      some (octet lbyte)) :
    let t' := nibLo (nibHi t hbyte) lbyte
    Run (S pair loopK t m) (S tests loopK t' m) ∧ Locals t' bi bo a z n i := by
  dsimp only
  let t1 := t.set _t'7 (octet hbyte)
  let d := nibCode (nibble hbyte.toNat)
  let t2 := t1.set _t'3 d
  let th := t2.set _hi d
  let hk := Cont.Kseq hiSet hiK
  let hk' := Cont.Kseq hiCall hk
  have hiEnter : Run (S pair loopK t m) (S hiRead hk' t m) :=
    advance_sound (n := 3) rfl
  have hiStep := evalSet m t hk' (.Ederef (atInput scale) tuchar) _t'7 (octet hbyte)
    (evalLoad m t bi a (2 * i) scale _ rfl h.input (evalScale m t i h.index) hhi)
  have hiToCall : Run (S .Sskip hk' t1 m) (S hiCall hk t1 m) :=
    advance_sound (n := 1) rfl
  have hiExec := callNibble m t1 hk _t'7 _t'3 hbyte (PTree.gss _ _ _)
  have hiToSet : Run (S .Sskip hk t2 m) (S hiSet hiK t2 m) :=
    advance_sound (n := 1) rfl
  have hiStepSet := evalSet m t2 hiK (.Etempvar _t'3 tint) _hi d (PTree.gss _ _ _)
  have lh : Locals th bi bo a z n i :=
    locSet (locSet (locSet h _ _ (by decide) (by decide) (by decide) (by decide)) _ _
      (by decide) (by decide) (by decide) (by decide)) _ _
      (by decide) (by decide) (by decide) (by decide)
  let t3 := th.set _t'6 (octet lbyte)
  let dl := nibCode (nibble lbyte.toNat)
  let t4 := t3.set _t'4 dl
  let tl := t4.set _lo dl
  let lk := Cont.Kseq loSet loK
  let lk' := Cont.Kseq loCall lk
  have loEnter : Run (S .Sskip hiK th m) (S loRead lk' th m) :=
    advance_sound (n := 4) rfl
  have loStep := evalSet m th lk' (.Ederef (atInput scalePlus) tuchar) _t'6 (octet lbyte)
    (evalLoad m th bi a (2 * i + 1) scalePlus _ rfl lh.input (evalScalePlus m th i lh.index) hlo)
  have loToCall : Run (S .Sskip lk' t3 m) (S loCall lk t3 m) :=
    advance_sound (n := 1) rfl
  have loExec := callNibble m t3 lk _t'6 _t'4 lbyte (PTree.gss _ _ _)
  have loToSet : Run (S .Sskip lk t4 m) (S loSet loK t4 m) :=
    advance_sound (n := 1) rfl
  have loStepSet := evalSet m t4 loK (.Etempvar _t'4 tint) _lo dl (PTree.gss _ _ _)
  have loEnd : Run (S .Sskip loK tl m) (S tests loopK tl m) :=
    advance_sound (n := 1) rfl
  refine ⟨hiEnter.trans (hiStep.trans (hiToCall.trans (hiExec.trans
    (hiToSet.trans (hiStepSet.trans (loEnter.trans (loStep.trans
      (loToCall.trans (loExec.trans (loToSet.trans (loStepSet.trans loEnd))))))))))), ?_⟩
  exact locSet (locSet (locSet lh _ _ (by decide) (by decide) (by decide) (by decide)) _ _
    (by decide) (by decide) (by decide) (by decide)) _ _
    (by decide) (by decide) (by decide) (by decide)

private def no : Stmt → Stmt
  | .Sifthenelse _ _ s => s
  | _ => .Sskip

private abbrev error1 := left badTests
private abbrev error2 := right badTests
private abbrev errK := Cont.Kseq writeByte loopK
private abbrev firstErrorK := Cont.Kseq error2 errK

private theorem negEval (m : Mem) (t : TempEnv) (id : Ident) (d : Option Nat)
    (hd : ∀ v, d = some v → v < 16) (h : t.get id = some (nibCode d)) :
    doEvalExpr ge emptyEnv t m
      (.Ebinop .Olt (.Etempvar id tint) (.Econst_int (Integers.Int.repr 0) tint) tint) =
      some (Val.ofBool d.isNone) := by
  have hv : doEvalExpr ge emptyEnv t m (.Etempvar id tint) = some (nibCode d) := h
  rw [doEvalExpr, hv]
  cases d with
  | none => rfl
  | some v =>
    have cases4 : ∀ a : Fin 16, (BitVec.ofNat 32 a.val).slt 0 = false := by decide
    change some (Val.ofBool ((BitVec.ofNat 32 v).slt 0)) = some (Val.ofBool false)
    rw [cases4 ⟨v, hd v rfl⟩]

private theorem pairCheck (m : Mem) (t : TempEnv) (hi lo : Option Nat)
    (hhi : t.get _hi = some (nibCode hi)) (hlo : t.get _lo = some (nibCode lo))
    (hh : ∀ v, hi = some v → v < 16) (hl : ∀ v, lo = some v → v < 16) :
    Run (S tests loopK t m)
      (if hi.isNone || lo.isNone then State.Returnstate invalid .Kstop m
      else S writeByte loopK (t.set _t'5 (Val.ofBool false)) m) := by
  have begin : Run (S tests loopK t m) (S error1 firstErrorK t m) :=
    advance_sound (n := 2) rfl
  have ehi : doEvalExpr ge emptyEnv t m (testExpr error1) = some (Val.ofBool hi.isNone) :=
    negEval m t _hi hi hh hhi
  have hbranch := select m t firstErrorK _ (yes error1) (no error1) hi.isNone ehi rfl
  have fhi : Run (S (yes error1) firstErrorK t m)
      (S error2 errK (t.set _t'5 (Val.ofBool true)) m) :=
    advance_sound (n := 2) rfl
  have el : doEvalExpr ge emptyEnv t m (setExpr (no error1)) = some (Val.ofBool lo.isNone) := by
    have he := negEval m t _lo lo hl hlo
    change doEvalExpr ge emptyEnv t m (.Ecast
      (.Ebinop .Olt (.Etempvar _lo tint) (.Econst_int (Integers.Int.repr 0) tint) tint) tbool) = _
    rw [doEvalExpr, he]
    cases lo <;> rfl
  have afterLow : Run (S .Sskip firstErrorK (t.set _t'5 (Val.ofBool lo.isNone)) m)
      (S error2 errK (t.set _t'5 (Val.ofBool lo.isNone)) m) := advance_sound (n := 1) rfl
  have flo := (evalSet m t firstErrorK _ _t'5 _ el).trans afterLow
  have finish (bad : Bool) :
      Run (S error2 errK (t.set _t'5 (Val.ofBool bad)) m)
        (if bad then State.Returnstate invalid .Kstop m
        else S writeByte loopK (t.set _t'5 (Val.ofBool false)) m) := by
    let t' := t.set _t'5 (Val.ofBool bad)
    have eval : doEvalExpr ge emptyEnv t' m (testExpr error2) = some (Val.ofBool bad) :=
      PTree.gss _ _ _
    have step := select m t' errK _ (yes error2) (no error2) bad eval rfl
    cases bad <;> exact step.trans (advance_sound (n := 1) rfl)
  cases hi with
  | none =>
    exact begin.trans (hbranch.trans (fhi.trans (finish true)))
  | some d =>
    exact begin.trans (hbranch.trans (flo.trans (finish lo.isNone)))

private def pairValue (hi lo : Nat) : Nat := (hi <<< 4) ||| lo

private theorem byteArith (m : Mem) (t : TempEnv) (hi lo : Nat)
    (hbhi : hi < 16) (hblo : lo < 16)
    (hhi : t.get _hi = some (nibCode (some hi))) (hlo : t.get _lo = some (nibCode (some lo))) :
    let l := Expr.Etempvar _lo tint
    let h := Expr.Etempvar _hi tint
    let shifted := Expr.Ebinop .Oshl h (.Econst_int (Integers.Int.repr 4) tint) tint
    let both := Expr.Ebinop .Oor shifted l tint
    doEvalExpr ge emptyEnv t m (.Ecast both tuchar) = some (.Vint (BitVec.ofNat 32 (pairValue hi lo))) := by
  dsimp only
  simp only [doEvalExpr, hhi, hlo]
  change some (Val.Vint (Integers.Int.zero_ext 8 ((BitVec.ofNat 32 hi <<< 4)
      ||| BitVec.ofNat 32 lo))) = _
  have calcSmall : ∀ h l : Fin 16,
      Integers.Int.zero_ext 8 ((BitVec.ofNat 32 h.val <<< 4) ||| BitVec.ofNat 32 l.val) =
        BitVec.ofNat 32 (pairValue h.val l.val) := by decide +kernel
  exact congrArg (fun b => some (Val.Vint b)) (calcSmall ⟨hi, hbhi⟩ ⟨lo, hblo⟩)

private theorem writeOne (m m' : Mem) {t : TempEnv} {bi bo : Block} {a z n i : Nat}
    (h : Locals t bi bo a z n i) (hi lo : Nat) (hbhi : hi < 16) (hblo : lo < 16)
    (hhi : t.get _hi = some (nibCode (some hi))) (hlo : t.get _lo = some (nibCode (some lo)))
    (write : Mem.storev .Mint8unsigned m (.Vptr bo (Ptrofs.repr ((z + i : Nat) : Int)))
      (.Vint (BitVec.ofNat 32 (pairValue hi lo))) = some m') :
    Run (S writeByte loopK t m) (S loop afterLoop (t.set _i (v64 (i + 1))) m') ∧
      Locals (t.set _i (v64 (i + 1))) bi bo a z n (i + 1) := by
  let dest := Expr.Ebinop .Oadd (.Etempvar _out strTy) indexExpr strTy
  have evalIdx : doEvalExpr ge emptyEnv t m indexExpr = some (v64 i) := h.index
  have evalOut : doEvalExpr ge emptyEnv t m (.Etempvar _out strTy) =
    some (.Vptr bo (Ptrofs.repr (z : Int))) := h.output
  have destH : doEvalExpr ge emptyEnv t m dest = some (.Vptr bo (Ptrofs.repr ((z+i : Nat) : Int))) := by
    rw [doEvalExpr, evalOut, evalIdx]
    exact pointerAdd m bo z i
  let dst := Expr.Ederef dest tuchar
  let l := Expr.Etempvar _lo tint
  let hp := Expr.Etempvar _hi tint
  let shifted := Expr.Ebinop .Oshl hp (.Econst_int (Integers.Int.repr 4) tint) tint
  let src := Expr.Ecast (.Ebinop .Oor shifted l tint) tuchar
  have addr : doEvalLvalue ge emptyEnv t m dst =
      some (bo, Ptrofs.repr ((z+i : Nat) : Int), Bitfield.Full) := by
    rw [doEvalLvalue, destH]
  have value := byteArith m t hi lo hbhi hblo hhi hlo
  have cast : Cop.semCast (.Vint (BitVec.ofNat 32 (pairValue hi lo)))
      (typeof src) (typeof dst) m = some (.Vint (BitVec.ofNat 32 (pairValue hi lo))) := by
    have size : pairValue hi lo < 256 := (pair_byte _ _ hbhi hblo).1
    have conv : ∀ x : Fin 256, Integers.Int.zero_ext 8 (BitVec.ofNat 32 x.val) =
        BitVec.ofNat 32 x.val := by decide +kernel
    exact congrArg (fun b => some (Val.Vint b)) (conv ⟨_, size⟩)
  have effects : doAssignLoc ge.genv_cenv (typeof dst) m bo (Ptrofs.repr ((z+i : Nat) : Int))
      .Full (.Vint (BitVec.ofNat 32 (pairValue hi lo))) = some m' := write
  have runWrite : Run (S writeByte loopK t m) (S .Sskip loopK t m') := by
    apply step1
    change doStep ge (S (.Sassign dst src) loopK t m) = _
    simp only [S, doStep, addr, show doEvalExpr ge emptyEnv t m src = _ from value, cast, effects]
  let k2 := Cont.Kloop2 loopBody increment afterLoop
  have toIncrement : Run (S .Sskip loopK t m') (S increment k2 t m') :=
    advance_sound (n := 1) rfl
  have valInc : doEvalExpr ge emptyEnv t m' (setExpr increment) = some (v64 (i + 1)) := by
    have hget : doEvalExpr ge emptyEnv t m' indexExpr = some (v64 i) := h.index
    change doEvalExpr ge emptyEnv t m' (.Ebinop .Oadd indexExpr
      (.Econst_int (Integers.Int.repr 1) tint) tulong) = _
    rw [doEvalExpr, hget]
    change some (Val.Vlong (word i + 1)) = _
    simp [wordLit, BitVec.ofNat_add]
  have inc := evalSet m' t k2 _ _i _ valInc
  refine ⟨runWrite.trans (toIncrement.trans (inc.trans (advance_sound (n := 1) rfl))), ?_⟩
  have hl (x : Ident) (he : x ≠ _i) : (t.set _i (v64 (i + 1))).get x = t.get x :=
    PTree.gso _ _ _ _ he.symm
  exact ⟨(hl _ (by decide)).trans h.input, (hl _ (by decide)).trans h.output,
    (hl _ (by decide)).trans h.count, PTree.gss _ _ _⟩

private theorem byteAt (m : Mem) (bi : Block) (a j : Nat) (xs : List UInt8) (b : UInt8)
    (hx : CStringAt m bi (a : Int) xs) (hi : j < xs.length)
    (hj : a + j < 2^64) (get : xs[j]? = some b) :
    Mem.loadv .Mint8unsigned m (.Vptr bi (Ptrofs.repr ((a+j : Nat) : Int))) = some (octet b) := by
  have hofs : Ptrofs.unsigned (Ptrofs.repr ((a+j : Nat) : Int)) = ((a+j : Nat) : Int) := by
    change ((word (a+j)).toNat : Int) = _
    rw [wordNat _ hj]
  change Mem.load .Mint8unsigned m bi (Ptrofs.unsigned (Ptrofs.repr ((a+j : Nat) : Int))) = _
  rw [hofs, show ((a+j : Nat) : Int) = (a : Int) + j by omega,
    cstring_load hx j (Nat.le_of_lt hi) .Mint8unsigned rfl rfl, get]
  have bytes : ∀ x : Fin 256, decodeVal .Mint8unsigned [.Byte (BitVec.ofNat 8 x.val)] =
      .Vint (BitVec.ofNat 32 x.val) := by decide +kernel
  exact congrArg some (bytes ⟨b.toNat, b.toNat_lt⟩)

private theorem validOut (m : Mem) (bo : Block) (z n i : Nat)
    (hw : Mem.rangePerm m bo (z : Int) ((z+n : Nat) : Int) .Cur .Writable = true)
    (hi : i < n) (hz : z + i < 2^64) (byte : Nat) :
    ∃ mf, Mem.storev .Mint8unsigned m (.Vptr bo (Ptrofs.repr ((z+i : Nat) : Int)))
      (.Vint (BitVec.ofNat 32 byte)) = some mf := by
  have hptr : Ptrofs.unsigned (Ptrofs.repr ((z+i : Nat) : Int)) = ((z+i : Nat) : Int) := by
    change ((word (z+i)).toNat : Int) = _
    rw [wordNat _ hz]
  change ∃ mf, Mem.store .Mint8unsigned m bo (Ptrofs.unsigned (Ptrofs.repr ((z+i : Nat) : Int)))
      (.Vint (BitVec.ofNat 32 byte)) = some mf
  rw [hptr]
  have valid : Mem.validAccess m .Mint8unsigned bo ((z+i : Nat) : Int) .Writable = true := by
    unfold Mem.validAccess
    simp only [sizeChunk, alignChunk, Int.emod_one, beq_self_eq_true, Bool.and_true]
    apply Mem.rangePerm_intro
    intro pos hlo hhi
    exact Mem.rangePerm_perm m bo _ _ .Cur .Writable hw pos (by omega) (by omega)
  unfold Mem.store
  rw [valid]
  exact ⟨_, rfl⟩

/-- The writes are successive stores to the caller's output span. -/
inductive Writes (bo : Block) : Nat → List Nat → Mem → Mem → Prop where
  | nil (z m) : Writes bo z [] m m
  | cons {z b : Nat} {bs m m1 m2} :
    Mem.storev .Mint8unsigned m (.Vptr bo (Ptrofs.repr (z : Int)))
        (.Vint (BitVec.ofNat 32 b)) = some m1 →
    Writes bo (z+1) bs m1 m2 →
    Writes bo z (b :: bs) m m2

def Decodes (bo : Block) (pos remaining : Nat) (m mf : Mem) : Option (List Nat) → Prop
  | some xs => Writes bo pos xs m mf
  | none => ∃ prefixBytes : List Nat, prefixBytes.length ≤ remaining ∧ Writes bo pos prefixBytes m mf

def decodeCode : Option (List Nat) → Val
  | some _ => .Vint 0
  | none => invalid

theorem Writes.access {b z xs m m'} (h : Writes b z xs m m') : m'.access = m.access := by
  induction h with
  | nil => rfl
  | cons hs _ ih =>
    exact ih.trans (Mem.store_access (show Mem.store .Mint8unsigned _ b _ _ = _ from hs))

theorem Writes.loadOther {b z xs m m'} (h : Writes b z xs m m')
    (c : Chunk) (b' : Block) (ofs : Int) (sep : b' ≠ b) :
    Mem.load c m' b' ofs = Mem.load c m b' ofs := by
  induction h with
  | nil => rfl
  | cons hs _ ih =>
    exact ih.trans (Mem.load_store_other
      (show Mem.store .Mint8unsigned _ b _ _ = _ from hs) c b' ofs (Or.inl sep))

private theorem writeLeavesInputs (m m1 : Mem) (bi bo : Block) (a z i : Nat)
    (xs : List UInt8) (b : Nat) (hb : bi ≠ bo)
    (h : Mem.storev .Mint8unsigned m (.Vptr bo (Ptrofs.repr ((z+i : Nat) : Int)))
      (.Vint (BitVec.ofNat 32 b)) = some m1)
    (hs : CStringAt m bi (a : Int) xs) :
    CStringAt m1 bi (a : Int) xs := by
  refine ⟨hs.1, ?_⟩
  have hw : Mem.store .Mint8unsigned m bo (Ptrofs.unsigned (Ptrofs.repr ((z+i : Nat) : Int)))
      (.Vint (BitVec.ofNat 32 b)) = some m1 := h
  have hw' : Mem.store .Mint8signed m bo (Ptrofs.unsigned (Ptrofs.repr ((z+i : Nat) : Int)))
      (.Vint (BitVec.ofNat 32 b)) = some m1 := hw
  rw [signed_char_store_eq] at hw'
  exact (loadbytes_storebytes_other hw' bi _ _ hb).trans hs.2

private theorem writeLeavesRange (m m1 : Mem) (bo : Block) (z n i b : Nat)
    (h : Mem.storev .Mint8unsigned m (.Vptr bo (Ptrofs.repr ((z+i : Nat) : Int)))
      (.Vint (BitVec.ofNat 32 b)) = some m1)
    (hw : Mem.rangePerm m bo (z : Int) ((z+n : Nat) : Int) .Cur .Writable = true) :
    Mem.rangePerm m1 bo (z : Int) ((z+n : Nat) : Int) .Cur .Writable = true := by
  have store : Mem.store .Mint8unsigned m bo (Ptrofs.unsigned (Ptrofs.repr ((z+i : Nat) : Int)))
      (.Vint (BitVec.ofNat 32 b)) = some m1 := h
  exact Mem.rangePerm_store store _ _ _ _ _ hw

private theorem iterate (xs tail : List UInt8) (bi bo : Block) (a z n : Nat) (sep : bi ≠ bo)
    (ha : a + xs.length < 2^64) (hz : z + n ≤ 2^64) (hLen : xs.length = 2*n) (hn : n < 2^64)
    (i : Nat) (hi : i ≤ n) (t : TempEnv) (m : Mem)
    (hrest : xs.drop (2*i) = tail) (hl : Locals t bi bo a z n i)
    (hs : CStringAt m bi (a : Int) xs)
    (hw : Mem.rangePerm m bo (z : Int) ((z+n : Nat) : Int) .Cur .Writable = true) :
    let result := decodePairs (tail.map UInt8.toNat)
    ∃ mf, Run (S loop afterLoop t m) (.Returnstate (decodeCode result) .Kstop mf) ∧
      Decodes bo (z+i) (n-i) m mf result := by
  have ht : tail.length = 2*(n-i) := by simp [← hrest, hLen]; omega
  cases tail with
  | nil =>
    simp at ht
    have hi' : i = n := by omega
    subst i
    exact ⟨m, loopExit m hl hn, .nil _ _⟩
  | cons b tail =>
    cases tail with
    | nil => simp at ht; omega
    | cons c rest =>
      have ii : i < n := by simp at ht; omega
      have getb : xs[2*i]? = some b := by
        have q := congrArg (fun l : List UInt8 => l[0]?) hrest
        simpa [List.getElem?_drop] using q
      have getc : xs[2*i+1]? = some c := by
        have q := congrArg (fun l : List UInt8 => l[1]?) hrest
        simpa [List.getElem?_drop, Nat.add_comm, Nat.add_left_comm] using q
      have rb := byteAt m bi a (2*i) xs b hs (by omega) (by omega) getb
      have rc := byteAt m bi a (2*i+1) xs c hs (by omega) (by omega) getc
      let finish := nibLo (nibHi t b) c
      have ⟨stepPair, locals⟩ := loadPair m hl b c rb rc
      have high : finish.get _hi = some (nibCode (nibble b.toNat)) := by
        unfold finish nibLo nibHi
        rw [PTree.gso _ _ _ _ (by decide), PTree.gso _ _ _ _ (by decide),
          PTree.gso _ _ _ _ (by decide), PTree.gss]
      have low : finish.get _lo = some (nibCode (nibble c.toNat)) := PTree.gss _ _ _
      have run := (goBody m hl hn ii).trans stepPair
      have check := pairCheck m finish _ _ high low (nibble_lt _) (nibble_lt _)
      simp only [List.map_cons, decodePairs]
      cases hb : nibble b.toNat <;> cases hc : nibble c.toNat
      all_goals rw [hb, hc] at check
      all_goals try exact ⟨m, run.trans check, [], by simp, .nil _ _⟩
      rename_i upper lower
      have upperFit := nibble_lt _ _ hb
      have lowerFit := nibble_lt _ _ hc
      let ready := finish.set _t'5 (Val.ofBool false)
      have rLoc : Locals ready bi bo a z n i :=
        locSet locals _ _ (by decide) (by decide) (by decide) (by decide)
      have rhi : ready.get _hi = some (nibCode (some upper)) :=
        (PTree.gso _ _ _ _ (by decide) : ready.get _hi = finish.get _hi).trans (hb ▸ high)
      have rlo : ready.get _lo = some (nibCode (some lower)) :=
        (PTree.gso _ _ _ _ (by decide) : ready.get _lo = finish.get _lo).trans (hc ▸ low)
      let value := pairValue upper lower
      obtain ⟨m1, hwrite⟩ := validOut m bo z n i hw ii (by omega) value
      obtain ⟨runWrite, nextLocal⟩ := writeOne m m1 rLoc upper lower upperFit lowerFit rhi rlo hwrite
      have loopRun := run.trans (check.trans runWrite)
      have keepStr := writeLeavesInputs m m1 bi bo a z i xs value sep hwrite hs
      have keepOut := writeLeavesRange m m1 bo z n i value hwrite hw
      have remain : xs.drop (2*(i+1)) = rest := by
        rw [show 2 * (i+1) = 2*i + 2 by omega, ← List.drop_drop, hrest]
        rfl
      obtain ⟨mf, rloop, effect⟩ := iterate xs rest bi bo a z n sep ha hz hLen hn (i+1)
        (by omega) _ m1 remain nextLocal keepStr keepOut
      cases hd : decodePairs (rest.map UInt8.toNat) with
      | none =>
        rw [hd] at rloop effect
        obtain ⟨bs, hb, writes⟩ := effect
        refine ⟨mf, loopRun.trans rloop, value :: bs, by simp; omega, .cons hwrite ?_⟩
        simpa only [Nat.add_assoc] using writes
      | some bs =>
        rw [hd] at rloop effect
        refine ⟨mf, loopRun.trans rloop, .cons hwrite ?_⟩
        simpa only [Decodes, Nat.add_assoc] using effect
termination_by tail.length
decreasing_by
  simp_all
  omega

private theorem passLength (m : Mem) (bi bo : Block) (a z n len : Nat) :
    let t := ((temps (.Vptr bi (Ptrofs.repr (a : Int))) (.Vptr bo (Ptrofs.repr (z : Int))) n
      ).set _t'1 (v64 len)).set _t'2 (v64 len)
    Run (S gate (.Kseq loopAndReturn .Kstop) t m)
      (S loop afterLoop (t.set _i (v64 0)) m) ∧ Locals (t.set _i (v64 0)) bi bo a z n 0 := by
  dsimp only
  let t := ((temps (.Vptr bi (Ptrofs.repr (a : Int))) (.Vptr bo (Ptrofs.repr (z : Int))) n
    ).set _t'1 (v64 len)).set _t'2 (v64 len)
  have ev : doEvalExpr ge emptyEnv t m (testExpr gate) = some (Val.ofBool false) := by
    change some (Val.ofBool (!(word len == word len))) = _
    simp
  have first := select m t (.Kseq loopAndReturn .Kstop) _ (yes gate) (no gate) false ev rfl
  have hnext : Run (S .Sskip (.Kseq loopAndReturn .Kstop) t m) (S loop afterLoop (t.set _i (v64 0)) m) :=
    advance_sound (n := 5) rfl
  exact ⟨first.trans hnext, ⟨rfl, rfl, rfl, rfl⟩⟩

/-- The decoder returns the error or decoded bytes of the existing Hex
model. Its input and output occupy separate blocks. A rejected digit
pair can leave a written prefix of the output. -/
theorem hex_decode_refines (m : Mem) (bi bo : Block) (a z n : Nat) (xs : List UInt8)
    (hs : CStringAt m bi (a : Int) xs) (ha : a + xs.length < 2^64)
    (hz : z + n ≤ 2^64) (hxlen : xs.length < sizeMax) (hn : n ≤ sizeMax)
    (hw : Mem.rangePerm m bo (z : Int) ((z+n : Nat) : Int) .Cur .Writable = true)
    (sep : bi ≠ bo) (hstrlen : LengthContract) (hmul : MulContract) :
    let r := decode (xs.map UInt8.toNat) n
    ∃ mf, Run (start m (.Vptr bi (Ptrofs.repr (a : Int))) (.Vptr bo (Ptrofs.repr (z : Int))) n)
        (.Returnstate (decodeCode r) .Kstop mf) ∧ Decodes bo z n m mf r := by
  dsimp only
  have hlo : Ptrofs.unsigned (Ptrofs.repr (a : Int)) = (a : Int) := by
    change ((word a).toNat : Int) = _
    rw [wordNat _ (by omega)]
  let oi := Ptrofs.repr (a : Int)
  let oo := Ptrofs.repr (z : Int)
  have hs' : CStringAt m bi (Ptrofs.unsigned oi) xs := by rwa [hlo]
  by_cases hlen : xs.length = sizeMul n 2
  · have exactLength : xs.length = 2 * n := by
      unfold sizeMul at hlen
      split at hlen <;> omega
    have fit : n < 2^64 := by unfold sizeMax at hn; omega
    have g := passLength m bi bo a z n xs.length
    have pre :
      ∃ t, Run (start m (.Vptr bi oi) (.Vptr bo oo) n) (S loop afterLoop t m) ∧ Locals t bi bo a z n 0 := by
      refine ⟨_, (advance_sound (entry m bi bo oi oo n)).trans ?_, g.2⟩
      refine (Steps.one (Step.external_function _ _ _ _ _ _ _ _ _ _ (hstrlen m bi oi xs hs' hxlen))).trans ?_
      refine (advance_sound (nextMul m bi bo oi oo n xs.length)).trans ?_
      have mulStep := hmul m n hn
      rw [← hlen] at mulStep
      refine (Steps.one (Step.external_function _ _ _ _ _ _ _ _ _ _ mulStep)).trans ?_
      exact (advance_sound (nextGate m bi bo oi oo n xs.length xs.length)).trans g.1
    obtain ⟨t, init, locals⟩ := pre
    obtain ⟨mf, run, effect⟩ := iterate xs xs bi bo a z n sep ha hz exactLength fit 0
      (Nat.zero_le _) t m (by simp) locals hs hw
    have hr : decode (xs.map UInt8.toNat) n = decodePairs (xs.map UInt8.toNat) := by
      simp [decode, hlen]
    rw [hr]
    exact ⟨mf, init.trans run, effect⟩
  · obtain ⟨model, run⟩ := reject_length m bi bo oi oo n xs hs' hxlen hn hlen hstrlen hmul
    rw [model]
    exact ⟨m, run, [], by simp, .nil _ _⟩

#print axioms hex_decode_refines
end HexDecodeEntry
