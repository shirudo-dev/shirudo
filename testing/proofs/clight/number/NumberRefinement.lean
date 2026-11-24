-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import RefinementSupport
import CallContextSupport
import OverflowProof
import Shirudo.Number
import CCLib.HoareLong

open CC ShirudoClight Number

namespace NumberRefinement

abbrev ge := Number.prog.globalenv
abbrev f := Number.f_parse_base
abbrev run (s t : State) := Steps (SStep ge (FunctionEntry2 ge)) s t
abbrev v32 (n : Nat) : Val := .Vint (BitVec.ofNat 32 n)
abbrev v64 (n : Nat) : Val := .Vlong (BitVec.ofNat 64 n)
abbrev word (n : Nat) := BitVec.ofNat 64 n
abbrev ptr (b : Block) (n : Nat) : Val := .Vptr b (BitVec.ofNat 64 n)
abbrev invalid : Val := .Vint (-22)
abbrev rangeError : Val := .Vint (-34)
abbrev digitValue (base c : Nat) : Option Nat :=
  (Shirudo.Hex.nibble c).bind fun d => if d < 10 || base == 16 then some d else none
abbrev digitRet (d : Option Nat) : Val :=
  match d with
  | none => .Vint (-1)
  | some n => v32 n

def seqL : Stmt → Stmt
  | .Ssequence s _ => s
  | _ => .Sskip
def seqR : Stmt → Stmt
  | .Ssequence _ t => t
  | _ => .Sskip
def loopL : Stmt → Stmt
  | .Sloop s _ => s
  | _ => .Sskip
def loopR : Stmt → Stmt
  | .Sloop _ t => t
  | _ => .Sskip
def cond : Stmt → Expr
  | .Sifthenelse e _ _ => e
  | _ => .Econst_int 0 tint

abbrev init := seqL f.fn_body
abbrev emptyTest := seqL (seqR f.fn_body)
abbrev loops := seqR (seqR f.fn_body)
abbrev loop1 := seqR (seqL loops)
abbrev rest := seqR loops
abbrev loop2 := seqR (seqL rest)
abbrev finish := seqR rest

abbrev env (localBlock : Block) : Env := emptyEnv.set _v (localBlock, tulong)
abbrev S (b : Block) (s : Stmt) (k : Cont) (t : TempEnv) (m : Mem) : State :=
  .State f s k (env b) t m
abbrev kLoop (l : Stmt) (k : Cont) := Cont.Kloop1 (loopL l) (loopR l) k
abbrev kGuard (l : Stmt) (k : Cont) := Cont.Kseq (seqR (loopL l)) (kLoop l k)
abbrev head1 (b : Block) (t : TempEnv) (m : Mem) := S b loop1 (.Kseq rest .Kstop) t m
abbrev head2 (b : Block) (t : TempEnv) (m : Mem) := S b loop2 (.Kseq finish .Kstop) t m

set_option maxRecDepth 8192
set_option maxHeartbeats 2000000

theorem one {s t : State} (h : doStep ge s = some (E0, t)) : run s t :=
  Steps.one (doStep_sound ge _ _ _ h)

-- The standard octet decoder gives the same unsigned char passed by the exporter.
abbrev charVal (u : BitVec 8) := decodeVal .Mint8unsigned [.Byte u]

def entered (input output : Val) (n base max : Nat) : TempEnv :=
  ((((createUndefTemps f.fn_temps).set _s input).set _len (v64 n)).set _base (v32 base)).set
    _max (v64 max) |>.set _out output

def localAccess (m : Mem) (b : Block) : Prop := Mem.rangePerm m b 0 8 .Cur .Freeable = true

theorem localAccess_alloc (m : Mem) : localAccess (Mem.alloc m 0 8).1 m.nextblock := by
  apply Mem.rangePerm_intro
  intro pos hlo hhi
  exact Mem.perm_alloc_same m 0 8 pos .Cur hlo hhi

theorem localAccess_store {m m' : Mem} {b b' : Block} {ofs : CC.Z} {v : Val}
    (hm : localAccess m b) (hs : Mem.store .Mint64 m b' ofs v = some m') :
    localAccess m' b := by
  unfold localAccess at *
  rwa [Mem.rangePerm_store_eq hs]

theorem writable_local {m : Mem} {b : Block} (hm : localAccess m b) :
    Mem.validAccess m .Mint64 b 0 .Writable = true := by
  unfold Mem.validAccess
  simp only [Bool.and_eq_true]
  refine ⟨Mem.rangePerm_intro _ _ _ _ _ _ ?_, rfl⟩
  intro pos hlo hhi
  have hp := Mem.rangePerm_perm m b 0 8 .Cur .Freeable hm pos hlo hhi
  exact Mem.perm_implies hp (by decide)

theorem store_local {m : Mem} {b : Block} (hm : localAccess m b) (v : Val) :
    ∃ m', Mem.store .Mint64 m b 0 v = some m' := by
  unfold Mem.store
  rw [writable_local hm]
  exact ⟨_, rfl⟩

theorem read_written {m m' : Mem} {b : Block} {v : BitVec 64}
    (h : Mem.store .Mint64 m b 0 (.Vlong v) = some m') :
    Mem.load .Mint64 m' b 0 = some (.Vlong v) := by
  rw [Mem.load_store_same h]
  rfl

theorem free_local {m : Mem} {b : Block} (hm : localAccess m b) :
    Mem.freeList m (blocksOfEnv ge.genv_cenv (env b)) =
      some (Mem.uncheckedFree m b 0 8) := by
  change (match Mem.free m b 0 8 with | none => none | some m' => some m') = _
  rw [Mem.free_isSome hm]

theorem entry (m : Mem) (input output : Val) (n base max : Nat) :
    run (.Callstate (.Internal f) [input, v64 n, v32 base, v64 max, output] .Kstop m)
      (S m.nextblock init (.Kseq (seqR f.fn_body) .Kstop)
        (entered input output n base max) (Mem.alloc m 0 8).1) :=
  advance_sound (n := 2) rfl

theorem enter_init (m m' : Mem) (b : Block) (t : TempEnv)
    (h : Mem.store .Mint64 m b 0 (v64 0) = some m') :
    run (S b init (.Kseq (seqR f.fn_body) .Kstop) t m)
      (S b emptyTest (.Kseq loops .Kstop) t m') := by
  have first : run (S b init (.Kseq (seqR f.fn_body) .Kstop) t m)
      (S b .Sskip (.Kseq (seqR f.fn_body) .Kstop) t m') := by
    apply one
    have lhs : doEvalLvalue ge (env b) t m (.Evar _v tulong) =
        some (b, Integers.Ptrofs.zero, .Full) := rfl
    have rhs : Cop.semCast (.Vint (Integers.Int.repr 0)) tint tulong m =
        some (v64 0) := rfl
    have hs : doAssignLoc ge.genv_cenv tulong m b Integers.Ptrofs.zero .Full (v64 0) =
        some m' := h
    change doStep ge (S b (.Sassign (.Evar _v tulong) (.Econst_int (Integers.Int.repr 0) tint))
      (.Kseq (seqR f.fn_body) .Kstop) t m) = _
    simp only [doStep, lhs, doEvalExpr, typeof, rhs, hs]
  exact first.trans (advance_sound (n := 2) rfl)

structure Locals (t : TempEnv) (input output : Val) (n base max i : Nat) : Prop where
  input : t.get _s = some input
  count : t.get _len = some (v64 n)
  base : t.get _base = some (v32 base)
  max : t.get _max = some (v64 max)
  output : t.get _out = some output
  index : t.get _i = some (v64 i)

theorem entered_locals (input output : Val) (n base max : Nat) :
    Locals ((entered input output n base max).set _i (v64 0)) input output n base max 0 :=
  ⟨rfl, rfl, rfl, rfl, rfl, rfl⟩

theorem keep {t : TempEnv} {input output : Val} {n base max i : Nat}
    (h : Locals t input output n base max i) (id : Ident) (v : Val)
    (hi : id ≠ _s ∧ id ≠ _len ∧ id ≠ _base ∧ id ≠ _max ∧ id ≠ _out ∧ id ≠ _i) :
    Locals (t.set id v) input output n base max i :=
  ⟨(PTree.gso _ _ _ _ hi.1).trans h.input, (PTree.gso _ _ _ _ hi.2.1).trans h.count,
    (PTree.gso _ _ _ _ hi.2.2.1).trans h.base, (PTree.gso _ _ _ _ hi.2.2.2.1).trans h.max,
    (PTree.gso _ _ _ _ hi.2.2.2.2.1).trans h.output,
    (PTree.gso _ _ _ _ hi.2.2.2.2.2).trans h.index⟩

theorem setIndex {t : TempEnv} {input output : Val} {n base max i j : Nat}
    (h : Locals t input output n base max i) :
    Locals (t.set _i (v64 j)) input output n base max j :=
  ⟨(PTree.gso _ _ _ _ (by decide)).trans h.input,
    (PTree.gso _ _ _ _ (by decide)).trans h.count,
    (PTree.gso _ _ _ _ (by decide)).trans h.base,
    (PTree.gso _ _ _ _ (by decide)).trans h.max,
    (PTree.gso _ _ _ _ (by decide)).trans h.output, PTree.gss _ _ _⟩

theorem isZero64 (n : Nat) (hn : n < 2^64) :
    Integers.Int64.eq (word n) Integers.Int64.zero = decide (n = 0) := by
  change Integers.Int64.eq (BitVec.ofNat 64 n) (BitVec.ofNat 64 0) = _
  have hh := u64_eq n 0 hn (by decide)
  simpa only [u64_repr_ofNat] using hh

theorem chooseEmpty (m : Mem) (b : Block) (t : TempEnv) (n : Nat)
    (hcount : t.get _len = some (v64 n)) (hn : n < 2^64) :
    run (S b emptyTest (.Kseq loops .Kstop) t m)
      (S b (if n = 0 then Stmt.Sreturn (some (.Eunop .Oneg
        (.Econst_int (Integers.Int.repr 22) tint) tint)) else .Sskip)
        (.Kseq loops .Kstop) t m) := by
  apply one
  have he : doEvalExpr ge (env b) t m (cond emptyTest) = some (Val.ofBool (decide (n = 0))) := by
    change (match t.get _len with
      | some x => Cop.semUnaryOperation .Onotbool x tulong m
      | none => none) = _
    rw [hcount]
    change some (Val.ofBool (!(!Integers.Int64.eq (word n) Integers.Int64.zero))) = _
    rw [Bool.not_not, isZero64 n hn]
  have hb (d : Bool) : Cop.boolVal (Val.ofBool d) tint m = some d := by cases d <;> rfl
  change doStep ge (S b (.Sifthenelse (cond emptyTest) _
    .Sskip) (.Kseq loops .Kstop) t m) = _
  have ht : typeof (cond emptyTest) = tint := rfl
  simp only [doStep, he, ht, hb, decide_eq_true_eq]

theorem returnCode (b : Block) (t : TempEnv) (m : Mem) (k : Cont) (h : callCont k = .Kstop)
    (hm : localAccess m b) (c : Nat) :
    run (S b (.Sreturn (some (.Eunop .Oneg (.Econst_int (Integers.Int.repr (c : Int)) tint) tint))) k t m)
      (.Returnstate (.Vint (-Integers.Int.repr (c : Int))) .Kstop (Mem.uncheckedFree m b 0 8)) := by
  apply one
  have hh : Cop.semCast (.Vint (-Integers.Int.repr (c : Int))) tint tint m =
      some (.Vint (-Integers.Int.repr (c : Int))) := rfl
  have hev : doEvalExpr ge (env b) t m
      (.Eunop .Oneg (.Econst_int (Integers.Int.repr (c : Int)) tint) tint) =
      some (.Vint (-Integers.Int.repr (c : Int))) := rfl
  have hret : f.fn_return = tint := rfl
  simp only [doStep, hev, typeof, hret, hh, free_local hm, h]

theorem enterLoop1 (m : Mem) (b : Block) (t : TempEnv) :
    run (S b .Sskip (.Kseq loops .Kstop) t m)
      (head1 b (t.set _i (v64 0)) m) :=
  advance_sound (n := 5) rfl

abbrev guardExpr := Expr.Ebinop .Olt (.Etempvar _i tulong) (.Etempvar _len tulong) tint
abbrev guardStmt := Stmt.Sifthenelse guardExpr .Sskip .Sbreak
abbrev incrementExpr := Expr.Ebinop .Oadd (.Etempvar _i tulong) (.Econst_int (Integers.Int.repr 1) tint) tulong
abbrev incrementStmt := Stmt.Sset _i incrementExpr

theorem continueGuard (tail incr : Stmt) (k : Cont) (b : Block) (t : TempEnv) (m : Mem)
    (i n : Nat) (hi : i < 2^64) (hn : n < 2^64)
    (hindex : t.get _i = some (v64 i)) (hcount : t.get _len = some (v64 n)) :
    run (S b (.Sloop (.Ssequence guardStmt tail) incr) k t m)
      (S b (if i < n then .Sskip else .Sbreak)
        (.Kseq tail (.Kloop1 (.Ssequence guardStmt tail) incr k)) t m) := by
  have first : run (S b (.Sloop (.Ssequence guardStmt tail) incr) k t m)
      (S b guardStmt (.Kseq tail (.Kloop1 (.Ssequence guardStmt tail) incr k)) t m) :=
    advance_sound (n := 2) rfl
  apply first.trans
  apply one
  have he : doEvalExpr ge (env b) t m guardExpr =
      some (Val.ofBool (decide (i < n))) := by
    simp only [doEvalExpr, hindex, hcount, typeof]
    change some (Val.ofBool (Integers.Int64.ltu (word i) (word n))) = _
    have hh := u64_ltu i n hi hn
    rw [u64_repr_ofNat, u64_repr_ofNat] at hh
    rw [hh]
  have hb (d : Bool) : Cop.boolVal (Val.ofBool d) tint m = some d := by cases d <;> rfl
  simp only [doStep, he, typeof, hb, decide_eq_true_eq]

theorem readByte {t : TempEnv} {m : Mem} {b bin : Block} {a i : Nat} {u : BitVec 8}
    (hs : t.get _s = some (ptr bin a)) (hi : t.get _i = some (v64 i))
    (h : Mem.loadv .Mint8unsigned m (ptr bin (a+i)) = some (charVal u)) :
    doEvalExpr ge (env b) t m (.Ederef
        (.Ebinop .Oadd (.Etempvar _s (tptr tuchar)) (.Etempvar _i tulong) (tptr tuchar))
        tuchar) = some (charVal u) := by
  have addr : doEvalExpr ge (env b) t m (.Ebinop .Oadd
      (.Etempvar _s (tptr tuchar)) (.Etempvar _i tulong) (tptr tuchar))
      = some (ptr bin (a+i)) := by
    change (match t.get _s, t.get _i with
      | some x, some y => Cop.semBinaryOperation ge.genv_cenv .Oadd x (tptr tuchar) y tulong m
      | _, _ => none) = _
    rw [hs, hi]
    change some (Val.Vptr bin (Integers.Ptrofs.add (word a)
      (Integers.Ptrofs.mul Integers.Ptrofs.one (Integers.Ptrofs.of_int64 (word i))))) = _
    have hp : Integers.Ptrofs.of_int64 (word i) = word i := by
      change Integers.Int64.repr (Integers.Int64.unsigned (word i)) = word i
      exact repr64_unsigned _
    rw [hp]
    have hmul : Integers.Ptrofs.mul Integers.Ptrofs.one (word i) = word i := by
      change (1 : BitVec 64) * word i = word i
      exact BitVec.one_mul _
    rw [hmul]
    have hadd : Integers.Ptrofs.add (word a) (word i) = word (a+i) := by
      change BitVec.ofNat 64 a + BitVec.ofNat 64 i = BitVec.ofNat 64 (a+i)
      exact (BitVec.ofNat_add _ _).symm
    rw [hadd]
  change (match doEvalExpr ge (env b) t m (.Ebinop .Oadd
      (.Etempvar _s (tptr tuchar)) (.Etempvar _i tulong) (tptr tuchar)) with
    | some (.Vptr l ofs) => doDerefLoc tuchar m l ofs .Full
    | _ => none) = _
  rw [addr]
  exact h

theorem increment (body : Stmt) (k : Cont) (b : Block) (t : TempEnv) (m : Mem)
    (i : Nat) (hi : t.get _i = some (v64 i)) :
    run (S b .Sskip (.Kloop1 body incrementStmt k) t m)
      (S b (.Sloop body incrementStmt) k (t.set _i (v64 (i+1))) m) := by
  have h : doEvalExpr ge (env b) t m incrementExpr = some (v64 (i+1)) := by
    simp only [doEvalExpr, hi, typeof]
    change some (Val.Vlong (word i + word 1)) = _
    rw [← BitVec.ofNat_add]
  let k2 := Cont.Kloop2 body incrementStmt k
  have first : run (S b .Sskip (.Kloop1 body incrementStmt k) t m)
      (S b incrementStmt k2 t m) := advance_sound (n := 1) rfl
  have step : run (S b incrementStmt k2 t m)
      (S b .Sskip k2 (t.set _i (v64 (i+1))) m) := by
    apply one
    simp only [doStep, h]
  exact first.trans (step.trans (advance_sound (n := 1) rfl))

end NumberRefinement
