-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import JsonHex4Proof
import Utf8Refinement

open CC ShirudoClight Json_reader
open CC.Integers (Ptrofs)
open Shirudo.JsonString

namespace JsonRefinement

abbrev ge := Json_reader.prog.globalenv
abbrev f := f_parse_string
abbrev run := Steps (SStep ge (FunctionEntry2 ge))

def left : Stmt → Stmt
  | .Ssequence a _ => a
  | _ => .Sskip

def right : Stmt → Stmt
  | .Ssequence _ b => b
  | _ => .Sskip

structure ReaderCall where
  context : Block
  contextOffset : Ptrofs
  input : Block
  start : Nat
  dest : Option (Block × Ptrofs)
  cap : Nat

def endOffset (a : ReaderCall) : Ptrofs :=
  Ptrofs.add a.contextOffset (p 8)

def ptr (a : ReaderCall) (pos : Nat) : Val :=
  .Vptr a.input (p pos)

def contextVal (a : ReaderCall) : Val :=
  .Vptr a.context a.contextOffset

private def args (a : ReaderCall) : List Val :=
  [contextVal a, destVal a.dest, .Vlong (w a.cap)]

def call (a : ReaderCall) (m : Mem) : State :=
  .Callstate (.Internal f) (args a) .Kstop m

def frameEnv (b : Block) : Env := emptyEnv.set _len (b, tulong)
def allocated (m : Mem) : Mem := (Mem.alloc m 0 8).1

private def initialTemps (a : ReaderCall) : TempEnv :=
  let t := createUndefTemps f.fn_temps
  let t := t.set _c (contextVal a)
  let t := t.set _dst (destVal a.dest)
  t.set _cap (.Vlong (w a.cap))

def ReadPosition (a : ReaderCall) (m : Mem) (lo hi : Nat) : Prop :=
  Mem.load .Mint64 m a.context (Ptrofs.unsigned a.contextOffset) = some (ptr a lo) ∧
  Mem.load .Mint64 m a.context (Ptrofs.unsigned (endOffset a)) = some (ptr a hi)

def ValidPosition (a : ReaderCall) (m : Mem) (lo hi : Nat) : Prop :=
  Mem.weakValidPointer m a.input (Ptrofs.unsigned (p lo)) = true ∧
  Mem.weakValidPointer m a.input (Ptrofs.unsigned (p hi)) = true

def side (a : ReaderCall) (m : Mem) (lo hi : Nat) : Prop :=
  ReadPosition a m lo hi ∧ ValidPosition a m lo hi

def firstStmt := right f.fn_body
private def atGuard (a : ReaderCall) (m : Mem) (fresh : Block) : State :=
  .State f firstStmt .Kstop (frameEnv fresh) (initialTemps a) m

theorem frame_blocks (fresh : Block) :
    blocksOfEnv ge.genv_cenv (frameEnv fresh) = [(fresh, 0, 8)] := rfl

private theorem alloc_perm (m : Mem) (q : Permission) :
    Mem.rangePerm (allocated m) m.nextblock 0 8 .Cur q = true := by
  apply Mem.rangePerm_intro
  intro x hx hx'
  have hf := Mem.perm_alloc_same m 0 8 x .Cur hx hx'
  exact Mem.perm_implies hf (by cases q <;> decide)

private theorem init_store_exists (m : Mem) :
    ∃ m', storeLen (allocated m) m.nextblock 0 0 = some m' := by
  have h : Mem.validAccess (allocated m) .Mint64 m.nextblock
      (Ptrofs.unsigned (0#64 : Ptrofs)) .Writable = true := by
    change (Mem.rangePerm (allocated m) m.nextblock 0 8 .Cur .Writable && true) = true
    rw [alloc_perm m .Writable]
    rfl
  simp [storeLen, Mem.store, h]

private theorem init_entry (a : ReaderCall) (m : Mem) :
    advance ge 2 (call a m) =
    some (.State f (left f.fn_body) (.Kseq firstStmt .Kstop)
      (frameEnv m.nextblock) (initialTemps a) (allocated m)) := rfl

private theorem init_step (a : ReaderCall) (m m' : Mem)
    (h : storeLen (allocated m) m.nextblock 0 0 = some m') :
    advance ge 2 (.State f (left f.fn_body) (.Kseq firstStmt .Kstop)
      (frameEnv m.nextblock) (initialTemps a) (allocated m)) =
    some (atGuard a m' m.nextblock) := by
  have ha : doAssignLoc ge.genv_cenv tulong (allocated m) m.nextblock 0 .Full (.Vlong 0) =
      some m' := h
  have hl : lvalOfVar ge (frameEnv m.nextblock) _len tulong = some (m.nextblock, 0, .Full) := rfl
  have hc : Cop.semCast (.Vint (CC.Integers.Int.repr 0)) tint tulong (allocated m) =
      some (.Vlong 0) := rfl
  simp only [advance, E0, doStep, f, f_parse_string, left, doEvalLvalue,
    doEvalExpr, typeof, hl, hc, ha]
  rfl

theorem read_alloc_init (m m' : Mem) (b : Block) (ofs : _root_.Int)
    (chunk : Chunk) (hne : b ≠ m.nextblock)
    (h : storeLen (allocated m) m.nextblock 0 0 = some m') :
    Mem.load chunk m' b ofs = Mem.load chunk m b ofs := by
  rw [Mem.load_store_other h chunk b ofs (.inl hne), allocated,
    Mem.load_alloc_other m 0 8 chunk b hne ofs]

private theorem weak_alloc_init (m m' : Mem) (b : Block) (ofs : _root_.Int)
    (hne : b ≠ m.nextblock) (h : storeLen (allocated m) m.nextblock 0 0 = some m') :
    Mem.weakValidPointer m' b ofs = Mem.weakValidPointer m b ofs := by
  unfold Mem.weakValidPointer Mem.validPointer
  simp only [Mem.perm_store h, allocated, Mem.perm_alloc_other m 0 8 b hne]

theorem side_init (a : ReaderCall) (m m' : Mem) (lo hi : Nat)
    (hc : a.context ≠ m.nextblock) (hi' : a.input ≠ m.nextblock)
    (hs : side a m lo hi)
    (h : storeLen (allocated m) m.nextblock 0 0 = some m') :
    side a m' lo hi := by
  unfold side ReadPosition ValidPosition at hs ⊢
  simpa only [read_alloc_init _ _ _ _ _ hc h, weak_alloc_init _ _ _ _ hi' h] using hs

theorem free_init (m m' : Mem)
    (h : storeLen (allocated m) m.nextblock 0 0 = some m') :
    Mem.free m' m.nextblock 0 8 = some (Mem.uncheckedFree m' m.nextblock 0 8) := by
  apply Mem.free_isSome
  rw [Mem.rangePerm_store_eq h]
  exact alloc_perm m .Freeable

theorem free_frame (m : Mem) (b : Block)
    (hf : Mem.free m b 0 8 = some (Mem.uncheckedFree m b 0 8)) :
    Mem.freeList m (blocksOfEnv ge.genv_cenv (frameEnv b)) =
      some (Mem.uncheckedFree m b 0 8) := by
  simp [frame_blocks, Mem.freeList, hf]

private abbrev ctxTy : Ty := .Tstruct _pctx noattr

private theorem ctx_lookup (a : ReaderCall) :
    (initialTemps a).get _c = some (contextVal a) := rfl

theorem ctx_value (a : ReaderCall) (m : Mem) :
    doDerefLoc ctxTy m a.context a.contextOffset .Full = some (contextVal a) := rfl

theorem p_lvalue (a : ReaderCall) :
    lvalOfField ge ctxTy _p (contextVal a) = some (a.context, a.contextOffset, .Full) := by
  change some (a.context, Ptrofs.add a.contextOffset 0, Bitfield.Full) = _
  rw [show Ptrofs.add a.contextOffset 0 = a.contextOffset from BitVec.add_zero _]

theorem e_lvalue (a : ReaderCall) :
    lvalOfField ge ctxTy _end (contextVal a) = some (a.context, endOffset a, .Full) := rfl

theorem p_deref (a : ReaderCall) (m : Mem) (pos : Nat)
    (h : Mem.load .Mint64 m a.context (Ptrofs.unsigned a.contextOffset) = some (ptr a pos)) :
    doDerefLoc (tptr tuchar) m a.context a.contextOffset .Full = some (ptr a pos) := h

theorem e_deref (a : ReaderCall) (m : Mem) (pos : Nat)
    (h : Mem.load .Mint64 m a.context (Ptrofs.unsigned (endOffset a)) = some (ptr a pos)) :
    doDerefLoc (tptr tuchar) m a.context (endOffset a) .Full = some (ptr a pos) := h

theorem p_ge (a : ReaderCall) (m : Mem) (lo hi : Nat)
    (hhi : hi < 2^64) (hlo : lo < 2^64) (h : ValidPosition a m lo hi) :
    Cop.semBinaryOperation ge.genv_cenv .Oge (ptr a lo) (tptr tuchar)
      (ptr a hi) (tptr tuchar) m = some (Val.ofBool (decide (hi ≤ lo))) := by
  rcases h with ⟨hl, hh⟩
  have hl' : Val.weakValidPtr (Mem.validPointer m) a.input (Ptrofs.unsigned (p lo)) = true := hl
  have hh' : Val.weakValidPtr (Mem.validPointer m) a.input (Ptrofs.unsigned (p hi)) = true := hh
  simp only [ptr, Cop.semBinaryOperation, Cop.semCmp, Cop.classifyCmp, typeconv,
    Cop.cmpPtr, Archi.ptr64, Val.cmplu_bool, Bool.not_true, Bool.false_eq_true,
    ↓reduceIte, hl', hh', Bool.and_self, Option.map_some]
  exact congrArg (some ∘ Val.ofBool) (CC.cmpu_ge_nat lo hi hlo hhi)

theorem bool_ofBool (m : Mem) (b : Bool) :
    Cop.boolVal (Val.ofBool b) tint m = some b := by cases b <;> rfl

theorem char_load (a : ReaderCall) (m : Mem) (pos c : Nat)
    (h : Mem.load .Mint8unsigned m a.input (Ptrofs.unsigned (p pos)) = some (.Vint (byteArg c))) :
    doDerefLoc tuchar m a.input (p pos) .Full = some (.Vint (byteArg c)) := h

private theorem quote_cmp_fin :
    ∀ (c : Fin 256),
    Cop.semBinaryOperation ge.genv_cenv .One (.Vint (byteArg c.val)) tuchar
      (.Vint (CC.Integers.Int.repr 34)) tint Mem.empty =
      some (Val.ofBool (decide (c.val ≠ 34))) := by
  decide +kernel

private theorem quote_cmp (m : Mem) (c : Nat) (h : c < 256) :
    Cop.semBinaryOperation ge.genv_cenv .One (.Vint (byteArg c)) tuchar
      (.Vint (CC.Integers.Int.repr 34)) tint m =
      some (Val.ofBool (decide (c ≠ 34))) :=
  quote_cmp_fin ⟨c, h⟩

set_option pp.maxSteps 80
set_option maxRecDepth 8192
set_option maxHeartbeats 9000000

set_option linter.unusedSimpArgs false in
private theorem guard_empty (a : ReaderCall) (m : Mem) (b : Block)
    (ho : a.start < 2^64) (hs : side a m a.start a.start)
    (hf : Mem.free m b 0 8 = some (Mem.uncheckedFree m b 0 8)) :
    run (atGuard a m b) (.Returnstate (.Vint (errno .inval)) .Kstop (Mem.uncheckedFree m b 0 8)) := by
  obtain ⟨⟨hp, he⟩, hs⟩ := hs
  have hpl : lvalOfField ge (.Tstruct _pctx noattr) _p (.Vptr a.context a.contextOffset) =
      some (a.context, a.contextOffset, .Full) := p_lvalue a
  have hel : lvalOfField ge (.Tstruct _pctx noattr) _end (.Vptr a.context a.contextOffset) =
      some (a.context, endOffset a, .Full) := e_lvalue a
  have hg := p_ge a m a.start a.start ho ho hs
  apply advance_sound (n := 13)
  simp only [atGuard, firstStmt, f, f_parse_string, right, advance, E0, doStep, doEvalExpr, typeof,
    ctx_lookup, contextVal, ctx_value, hpl, p_deref _ _ _ hp, hel, e_deref _ _ _ he,
    PTree.gso _ _ _ _ (by decide : _t'55 ≠ _c), PTree.gss,
    PTree.gso _ _ _ _ (by decide : _t'56 ≠ _t'55),
    hg, Nat.le_refl, decide_true, bool_ofBool, ite_true,
    show Cop.boolVal (.Vint (CC.Integers.Int.repr 1)) tint m = some true from rfl,
    show Cop.boolVal (.Vint 1) tint m = some true from rfl,
    free_frame _ _ hf, callCont]
  rfl

set_option linter.unusedSimpArgs false in
private theorem guard_nonquote (a : ReaderCall) (m : Mem) (b : Block)
    (last ch : Nat) (ho : last < 2^64) (hlt : a.start < last) (hc : ch < 256)
    (hq : ch ≠ 34) (hs : side a m a.start last)
    (hb : Mem.load .Mint8unsigned m a.input (Ptrofs.unsigned (p a.start)) =
           some (.Vint (byteArg ch)))
    (hf : Mem.free m b 0 8 = some (Mem.uncheckedFree m b 0 8)) :
    run (atGuard a m b) (.Returnstate (.Vint (errno .inval)) .Kstop (Mem.uncheckedFree m b 0 8)) := by
  obtain ⟨⟨hp, he⟩, hs⟩ := hs
  have hpl : lvalOfField ge (.Tstruct _pctx noattr) _p (.Vptr a.context a.contextOffset) =
      some (a.context, a.contextOffset, .Full) := p_lvalue a
  have hel : lvalOfField ge (.Tstruct _pctx noattr) _end (.Vptr a.context a.contextOffset) =
      some (a.context, endOffset a, .Full) := e_lvalue a
  have hg : Cop.semBinaryOperation ge.genv_cenv .Oge (.Vptr a.input (p a.start)) (tptr tuchar)
      (.Vptr a.input (p last)) (tptr tuchar) m = some (Val.ofBool (decide (last ≤ a.start))) :=
    p_ge a m a.start last ho (by omega) hs
  apply advance_sound (n := 19)
  simp only [atGuard, firstStmt, f, f_parse_string, right, advance, E0, doStep, doEvalExpr, typeof,
    ctx_lookup, contextVal, ctx_value, hpl, p_deref _ _ _ hp, hel, e_deref _ _ _ he,
    PTree.gso _ _ _ _ (by decide : _t'55 ≠ _c), PTree.gss,
    PTree.gso _ _ _ _ (by decide : _t'56 ≠ _t'55),
    PTree.gso _ _ _ _ (by decide : _t'56 ≠ _c),
    hg, decide_eq_false (show ¬last ≤ a.start by omega), bool_ofBool, Bool.false_eq_true,
    ite_false, ite_true, ptr, char_load _ _ _ _ hb, quote_cmp _ _ hc, decide_eq_true hq,
    show Cop.semCast (Val.ofBool true) tint tbool m = some (.Vint 1) from rfl,
    show Cop.boolVal (.Vint (CC.Integers.Int.repr 1)) tint m = some true from rfl,
    show Cop.boolVal (.Vint 1) tint m = some true from rfl,
    free_frame _ _ hf, callCont]
  rfl


/-- Entry rejection of the actual string reader agrees with the model
for missing opening quotes. The unread tail has arbitrary length and
its contents have no effect on this branch. The caller's loads are preserved. -/
theorem reject_opening_refines (a : ReaderCall) (m : Mem) (s : List Nat)
    (ho : a.start + s.length < 2^64)
    (hc : a.context ≠ m.nextblock) (hi : a.input ≠ m.nextblock)
    (hs : side a m a.start (a.start + s.length))
    (hfirst : ∀ c : Nat, s.head? = some c →
      c < 256 ∧ c ≠ 34 ∧ Mem.load .Mint8unsigned m a.input (Ptrofs.unsigned (p a.start)) =
        some (.Vint (byteArg c))) :
    readString (room a.dest a.cap) s = .error .inval ∧
    ∃ m',
      run (call a m) (.Returnstate (.Vint (errno .inval)) .Kstop m') ∧
      ∀ chunk block ofs, block ≠ m.nextblock →
        Mem.load chunk m' block ofs = Mem.load chunk m block ofs := by
  obtain ⟨m₀, hstore⟩ := init_store_exists m
  have h0 := side_init a m m₀ a.start (a.start + s.length) hc hi hs hstore
  have hf := free_init m m₀ hstore
  have entered := (advance_sound (init_entry a m)).trans (advance_sound (init_step a m m₀ hstore))
  have tail : run (atGuard a m₀ m.nextblock)
      (.Returnstate (.Vint (errno .inval)) .Kstop (Mem.uncheckedFree m₀ m.nextblock 0 8)) := by
    cases s with
    | nil => simpa using guard_empty a m₀ m.nextblock (by simpa using ho) (by simpa using h0) hf
    | cons c ss =>
      obtain ⟨hb, hq, hl⟩ := hfirst c rfl
      have hl' := (read_alloc_init m m₀ a.input (Ptrofs.unsigned (p a.start))
          .Mint8unsigned hi hstore).trans hl
      exact guard_nonquote a m₀ m.nextblock (a.start + (c::ss).length) c
        ho (by simp) hb hq h0 hl' hf
  refine ⟨?_, Mem.uncheckedFree m₀ m.nextblock 0 8, entered.trans tail, ?_⟩
  · cases s with
    | nil => rfl
    | cons c ss =>
      have h := (hfirst c rfl).2.1
      simp [readString, quote, h]
  · intro chunk block ofs hn
    rw [Mem.load_free_other m₀ m.nextblock 0 8 chunk block hn ofs,
      read_alloc_init m m₀ block ofs chunk hn hstore]


def afterOpening := right firstStmt
def loopStmt := left (right afterOpening)
def finishStmt := right (right afterOpening)
def loopHead (m : Mem) (b : Block) (t : TempEnv) : State :=
  .State f loopStmt (.Kseq finishStmt .Kstop) (frameEnv b) t m

def storeCursor (a : ReaderCall) (m : Mem) (pos : Nat) : Option Mem :=
  Mem.store .Mint64 m a.context (Ptrofs.unsigned a.contextOffset) (ptr a pos)

theorem ptr_inc (a : ReaderCall) (m : Mem) (pos : Nat) :
    Cop.semBinaryOperation ge.genv_cenv .Oadd (ptr a pos) (tptr tuchar)
      (.Vint (CC.Integers.Int.repr 1)) tint m = some (ptr a (pos+1)) := by
  change some (Val.Vptr a.input (Ptrofs.add (p pos) 1)) = some (ptr a (pos+1))
  change some (Val.Vptr a.input (BitVec.ofInt 64 (pos : _root_.Int) +
    BitVec.ofInt 64 1)) = some (ptr a (pos+1))
  rw [← BitVec.ofInt_add]
  rfl

def openTemps (a : ReaderCall) (last : Nat) : TempEnv :=
  let t := initialTemps a
  let t := t.set _t'55 (ptr a a.start)
  let t := t.set _t'56 (ptr a last)
  let t := t.set _t'57 (ptr a a.start)
  let t := t.set _t'58 (.Vint (byteArg 34))
  let t := t.set _t'1 (.Vint 0)
  t.set _t'54 (ptr a a.start)

set_option linter.unusedSimpArgs false in
private theorem guard_open (a : ReaderCall) (m m' : Mem) (b : Block)
    (last : Nat) (ho : last < 2^64) (hlt : a.start < last)
    (hs : side a m a.start last)
    (hb : Mem.load .Mint8unsigned m a.input (Ptrofs.unsigned (p a.start)) =
           some (.Vint (byteArg 34)))
    (hw : storeCursor a m (a.start+1) = some m') :
    run (atGuard a m b) (loopHead m' b (openTemps a last)) := by
  obtain ⟨⟨hp, he⟩, hs⟩ := hs
  have hpl : lvalOfField ge (.Tstruct _pctx noattr) _p (.Vptr a.context a.contextOffset) =
      some (a.context, a.contextOffset, .Full) := p_lvalue a
  have hel : lvalOfField ge (.Tstruct _pctx noattr) _end (.Vptr a.context a.contextOffset) =
      some (a.context, endOffset a, .Full) := e_lvalue a
  have hg : Cop.semBinaryOperation ge.genv_cenv .Oge (.Vptr a.input (p a.start)) (tptr tuchar)
      (.Vptr a.input (p last)) (tptr tuchar) m = some (Val.ofBool (decide (last ≤ a.start))) :=
    p_ge a m a.start last ho (by omega) hs
  have hn : Cop.semBinaryOperation ge.genv_cenv .Oadd (.Vptr a.input (p a.start)) (tptr tuchar)
      (.Vint (CC.Integers.Int.repr 1)) tint m = some (.Vptr a.input (p (a.start+1))) :=
    ptr_inc a m a.start
  have hh : doAssignLoc ge.genv_cenv (tptr tuchar) m a.context a.contextOffset .Full
      (.Vptr a.input (p (a.start+1))) = some m' := hw
  have hpcast : Cop.semCast (.Vptr a.input (p (a.start+1))) (tptr tuchar) (tptr tuchar) m =
      some (.Vptr a.input (p (a.start+1))) := rfl
  apply advance_sound (n := 26)
  simp only [atGuard, firstStmt, f, f_parse_string, right, advance, E0, doStep, doEvalExpr, typeof,
    ctx_lookup, contextVal, ctx_value, hpl, p_deref _ _ _ hp, hel, e_deref _ _ _ he, PTree.gss,
    PTree.gso _ _ _ _ (by decide : _t'55 ≠ _c),
    PTree.gso _ _ _ _ (by decide : _t'56 ≠ _t'55),
    PTree.gso _ _ _ _ (by decide : _t'56 ≠ _c),
    PTree.gso _ _ _ _ (by decide : _t'57 ≠ _c),
    PTree.gso _ _ _ _ (by decide : _t'58 ≠ _c),
    PTree.gso _ _ _ _ (by decide : _t'1 ≠ _c),
    PTree.gso _ _ _ _ (by decide : _t'54 ≠ _c),
    hg, decide_eq_false (show ¬last ≤ a.start by omega), bool_ofBool, Bool.false_eq_true,
    ite_false, ite_true, ptr, char_load _ _ _ _ hb, quote_cmp m 34 (by decide), decide_eq_false (by decide : ¬34 ≠ 34),
    show Cop.semCast (Val.ofBool false) tint tbool m = some (.Vint 0) from rfl,
    show Cop.boolVal (.Vint 0) tint m = some false from rfl,
    doEvalLvalue, hn, hpcast, hh]
  rfl


def loopBody : Stmt :=
  match loopStmt with | .Sloop body _ => body | _ => .Sskip

def loopStep : Stmt :=
  match loopStmt with | .Sloop _ step => step | _ => .Sskip

def loopCont : Cont := .Kloop1 loopBody loopStep (.Kseq finishStmt .Kstop)

def loopDispatch := right (right (right loopBody))

def atDispatch (m : Mem) (fresh : Block) (t : TempEnv) : State :=
  .State f loopDispatch loopCont (frameEnv fresh) t m

def loadedByte (a : ReaderCall) (pos last byte : Nat) (t : TempEnv) : TempEnv :=
  let t := t.set _t'52 (ptr a pos)
  let t := t.set _t'53 (ptr a last)
  let t := t.set _t'2 (ptr a pos)
  let t := t.set _t'51 (.Vint (byteArg byte))
  t.set _ch (.Vint (i byte))

private theorem unsigned_char_fin : ∀ (b : Fin 256),
    Cop.semCast (.Vint (byteArg b.val)) tuchar tuchar Mem.empty = some (.Vint (i b.val)) := by
  decide +kernel

theorem unsigned_char_cast (m : Mem) (byte : Nat) (hb : byte < 256) :
    Cop.semCast (.Vint (byteArg byte)) tuchar tuchar m = some (.Vint (i byte)) :=
  unsigned_char_fin ⟨byte, hb⟩

theorem unsigned_char_id (m : Mem) (byte : Nat) (hb : byte < 256) :
    Cop.semCast (.Vint (i byte)) tuchar tuchar m = some (.Vint (i byte)) := by
  have h : CC.Integers.Int.zero_ext 8 (i byte) = i byte := zero_ext8_repr byte hb
  change some (Val.Vint (CC.Integers.Int.zero_ext 8 (i byte))) = _
  rw [h]

set_option linter.unusedSimpArgs false in
theorem loop_eof (a : ReaderCall) (m : Mem) (b : Block) (t : TempEnv)
    (pos : Nat) (ho : pos < 2^64) (hs : side a m pos pos)
    (ht : t.get _c = some (contextVal a))
    (hf : Mem.free m b 0 8 = some (Mem.uncheckedFree m b 0 8)) :
    run (loopHead m b t) (.Returnstate (.Vint (errno .inval)) .Kstop (Mem.uncheckedFree m b 0 8)) := by
  obtain ⟨⟨hp, he⟩, hs⟩ := hs
  have hpl : lvalOfField ge (.Tstruct _pctx noattr) _p (.Vptr a.context a.contextOffset) =
      some (a.context, a.contextOffset, .Full) := p_lvalue a
  have hel : lvalOfField ge (.Tstruct _pctx noattr) _end (.Vptr a.context a.contextOffset) =
      some (a.context, endOffset a, .Full) := e_lvalue a
  have hg := p_ge a m pos pos ho ho hs
  apply advance_sound (n := 12)
  simp only [loopHead, finishStmt, loopStmt, afterOpening, firstStmt, left, right, f, f_parse_string,
    advance, E0, doStep, doEvalExpr, typeof, ht, contextVal, ctx_value, hpl,
    p_deref _ _ _ hp, hel, e_deref _ _ _ he, PTree.gss,
    PTree.gso _ _ _ _ (by decide : _t'52 ≠ _c),
    PTree.gso _ _ _ _ (by decide : _t'53 ≠ _t'52), hg, Nat.le_refl, decide_true,
    bool_ofBool, ite_true, free_frame _ _ hf, callCont]
  rfl

set_option linter.unusedSimpArgs false in
theorem loop_read (a : ReaderCall) (m m' : Mem) (b : Block) (t : TempEnv)
    (pos last byte : Nat) (ho : last < 2^64) (hlt : pos < last) (hbyte : byte < 256)
    (hs : side a m pos last)
    (ht : t.get _c = some (contextVal a))
    (hb : Mem.load .Mint8unsigned m' a.input (Ptrofs.unsigned (p pos)) =
           some (.Vint (byteArg byte)))
    (hw : storeCursor a m (pos+1) = some m') :
    run (loopHead m b t) (atDispatch m' b (loadedByte a pos last byte t)) := by
  obtain ⟨⟨hp, he⟩, hs⟩ := hs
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
  apply advance_sound (n := 24)
  simp only [loopHead, finishStmt, loopStmt, afterOpening, firstStmt, left, right, f, f_parse_string,
    advance, E0, doStep, doEvalExpr, typeof, ht, contextVal, ctx_value, hpl,
    p_deref _ _ _ hp, hel, e_deref _ _ _ he, PTree.gss,
    PTree.gso _ _ _ _ (by decide : _t'52 ≠ _c),
    PTree.gso _ _ _ _ (by decide : _t'53 ≠ _t'52),
    PTree.gso _ _ _ _ (by decide : _t'53 ≠ _c),
    PTree.gso _ _ _ _ (by decide : _t'2 ≠ _c),
    hg, decide_eq_false (show ¬last ≤ pos by omega), bool_ofBool, Bool.false_eq_true,
    ite_false, doEvalLvalue, ptr, hn, hpcast, hh, char_load _ _ _ _ hb,
    unsigned_char_cast _ _ hbyte, unsigned_char_id _ _ hbyte]
  rfl


def atFinish (m : Mem) (b : Block) (t : TempEnv) : State :=
  .State f finishStmt .Kstop (frameEnv b) t m

set_option linter.unusedSimpArgs false in
theorem dispatch_quote (m : Mem) (b : Block) (t : TempEnv)
    (hh : t.get _ch = some (.Vint (i 34))) :
    run (atDispatch m b t) (atFinish m b t) := by
  have hq : Cop.semBinaryOperation ge.genv_cenv .Oeq (.Vint (i 34)) tuchar
      (.Vint (CC.Integers.Int.repr 34)) tint m = some (Val.ofBool true) := rfl
  apply advance_sound (n := 5)
  simp only [atDispatch, loopDispatch, loopCont, loopBody, loopStep, loopStmt, finishStmt,
    afterOpening, firstStmt, left, right, f, f_parse_string, advance, E0, doStep, doEvalExpr,
    typeof, hh, hq, bool_ofBool, ite_true]
  rfl

private theorem char_test_fin :
    ∀ d : Fin 32,
    Cop.semBinaryOperation ge.genv_cenv .Oeq (.Vint (i d.val)) tuchar
      (.Vint (CC.Integers.Int.repr 34)) tint Mem.empty = some (Val.ofBool false) ∧
    Cop.semBinaryOperation ge.genv_cenv .Oeq (.Vint (i d.val)) tuchar
      (.Vint (CC.Integers.Int.repr 92)) tint Mem.empty = some (Val.ofBool false) ∧
    Cop.semBinaryOperation ge.genv_cenv .Olt (.Vint (i d.val)) tuchar
      (.Vint (CC.Integers.Int.repr 32)) tint Mem.empty = some (Val.ofBool true) := by
  decide +kernel

set_option linter.unusedSimpArgs false in
theorem dispatch_control (m : Mem) (b : Block) (t : TempEnv) (c : Nat)
    (hc : c < 32) (hh : t.get _ch = some (.Vint (i c)))
    (hf : Mem.free m b 0 8 = some (Mem.uncheckedFree m b 0 8)) :
    run (atDispatch m b t) (.Returnstate (.Vint (errno .inval)) .Kstop (Mem.uncheckedFree m b 0 8)) := by
  obtain ⟨hq, hbs, hl⟩ := char_test_fin ⟨c, hc⟩
  have hq' : Cop.semBinaryOperation ge.genv_cenv .Oeq (.Vint (i c)) tuchar
      (.Vint (CC.Integers.Int.repr 34)) tint m = some (Val.ofBool false) := hq
  have hbs' : Cop.semBinaryOperation ge.genv_cenv .Oeq (.Vint (i c)) tuchar
      (.Vint (CC.Integers.Int.repr 92)) tint m = some (Val.ofBool false) := hbs
  have hl' : Cop.semBinaryOperation ge.genv_cenv .Olt (.Vint (i c)) tuchar
      (.Vint (CC.Integers.Int.repr 32)) tint m = some (Val.ofBool true) := hl
  apply advance_sound (n := 6)
  simp only [atDispatch, loopDispatch, loopCont, loopBody, loopStep, loopStmt, finishStmt,
    afterOpening, firstStmt, left, right, f, f_parse_string, advance, E0, doStep, doEvalExpr,
    typeof, hh, hq', hbs', hl', bool_ofBool, Bool.false_eq_true, ite_false, ite_true,
    free_frame _ _ hf, callCont]
  rfl

private theorem dest_true (m : Mem) (b : Block) (ofs : Ptrofs)
    (hv : destValid (some (b, ofs)) m) :
    Cop.boolVal (.Vptr b ofs) (tptr tuchar) m = some true := by
  change (if Mem.weakValidPointer m b (Ptrofs.unsigned ofs) then some true else none) = _
  rw [show Mem.weakValidPointer m b (Ptrofs.unsigned ofs) = true from hv]
  rfl

set_option linter.unusedSimpArgs false in
theorem finish_count_only (m : Mem) (b : Block) (t : TempEnv)
    (hd : t.get _dst = some (.Vlong 0))
    (hf : Mem.free m b 0 8 = some (Mem.uncheckedFree m b 0 8)) :
    run (atFinish m b t) (.Returnstate (.Vint 0) .Kstop (Mem.uncheckedFree m b 0 8)) := by
  have hd' : Cop.boolVal (.Vlong 0) (tptr tuchar) m = some false := rfl
  apply advance_sound (n := 11)
  simp only [atFinish, finishStmt, afterOpening, firstStmt, right, f, f_parse_string,
    advance, E0, doStep, doEvalExpr, typeof, hd, hd', PTree.gss,
    PTree.gso _ _ _ _ (by decide : _t'30 ≠ _dst), Bool.false_eq_true, ite_false,
    show Cop.boolVal (.Vint (CC.Integers.Int.repr 0)) tint m = some false from rfl,
    free_frame _ _ hf, callCont]
  rfl

set_option linter.unusedSimpArgs false in
theorem finish_cap_zero (m : Mem) (b db : Block) (ofs : Ptrofs) (t : TempEnv)
    (hd : t.get _dst = some (.Vptr db ofs)) (hcap : t.get _cap = some (.Vlong 0))
    (hv : destValid (some (db, ofs)) m)
    (hf : Mem.free m b 0 8 = some (Mem.uncheckedFree m b 0 8)) :
    run (atFinish m b t) (.Returnstate (.Vint (errno .noSpace)) .Kstop (Mem.uncheckedFree m b 0 8)) := by
  apply advance_sound (n := 7)
  simp only [atFinish, finishStmt, afterOpening, firstStmt, right, f, f_parse_string,
    advance, E0, doStep, doEvalExpr, typeof, hd, dest_true _ _ _ hv, ite_true,
    PTree.gss, hcap,
    show Cop.semUnaryOperation .Onotbool (.Vlong 0) tulong m = some (.Vint 1) from rfl,
    show Cop.semCast (.Vint 1) tint tbool m = some (.Vint 1) from rfl,
    show Cop.boolVal (.Vint 1) tint m = some true from rfl,
    free_frame _ _ hf, callCont]
  rfl

private theorem not_capacity (m : Mem) (cap : Nat) (hc : cap < 2^64) (hp : 0 < cap) :
    Cop.semUnaryOperation .Onotbool (.Vlong (w cap)) tulong m = some (.Vint 0) := by
  change some (Val.ofBool (!(!CC.Integers.Int64.eq (w cap) 0))) = _
  have he : CC.Integers.Int64.eq (w cap) 0 = false := by
    change CC.Integers.Int64.eq (w cap) (w 0) = false
    rw [u64_eq cap 0 hc (by decide), decide_eq_false (by omega : cap ≠ 0)]
  rw [he]
  rfl

private theorem offset_to_n (m : Mem) (db : Block) (ofs : Ptrofs) (n : Nat) :
    Cop.semBinaryOperation ge.genv_cenv .Oadd (.Vptr db ofs) (tptr tuchar) (.Vlong (w n)) tulong m =
      some (.Vptr db (Ptrofs.add ofs (Ptrofs.of_int64 (w n)))) := by
  change some (Val.Vptr db (Ptrofs.add ofs (Ptrofs.mul 1 (Ptrofs.of_int64 (w n))))) = _
  rw [show Ptrofs.mul 1 (Ptrofs.of_int64 (w n)) = Ptrofs.of_int64 (w n) from BitVec.one_mul _]

set_option linter.unusedSimpArgs false in
theorem finish_nul (m m' : Mem) (b db : Block) (ofs : Ptrofs) (t : TempEnv)
    (cap n : Nat) (hc : cap < 2^64) (hp : 0 < cap)
    (hd : t.get _dst = some (.Vptr db ofs)) (hcap : t.get _cap = some (.Vlong (w cap)))
    (hv : destValid (some (db, ofs)) m)
    (hn : Mem.load .Mint64 m b 0 = some (.Vlong (w n)))
    (hw : storeDest (some (db, ofs)) m n 0 = some m')
    (hf : Mem.free m' b 0 8 = some (Mem.uncheckedFree m' b 0 8)) :
    run (atFinish m b t) (.Returnstate (.Vint 0) .Kstop (Mem.uncheckedFree m' b 0 8)) := by
  have hl : lvalOfVar ge (frameEnv b) _len tulong = some (b, 0, .Full) := rfl
  have hr : doDerefLoc tulong m b 0 .Full = some (.Vlong (w n)) := hn
  have ha : doAssignLoc ge.genv_cenv tuchar m db (Ptrofs.add ofs (Ptrofs.of_int64 (w n))) .Full
      (.Vint 0) = some m' := hw
  apply advance_sound (n := 15)
  simp only [atFinish, finishStmt, afterOpening, firstStmt, right, f, f_parse_string,
    advance, E0, doStep, doEvalExpr, typeof, hd, dest_true _ _ _ hv, ite_true,
    PTree.gss, PTree.gso _ _ _ _ (by decide : _t'30 ≠ _dst),
    PTree.gso _ _ _ _ (by decide : _t'31 ≠ _dst), hcap, not_capacity m cap hc hp,
    show Cop.semCast (.Vint 0) tint tbool m = some (.Vint 0) from rfl,
    show Cop.boolVal (.Vint 0) tint m = some false from rfl,
    Bool.false_eq_true, ite_false, hl, hr, doEvalLvalue, offset_to_n,
    show Cop.semCast (.Vint (CC.Integers.Int.repr 0)) tint tuchar m = some (.Vint 0) from rfl,
    ha, free_frame _ _ hf, callCont]
  rfl


private theorem cursor_writable_init (a : ReaderCall) (m m' : Mem)
    (hctx : a.context ≠ m.nextblock)
    (hi : storeLen (allocated m) m.nextblock 0 0 = some m')
    (hw : Mem.validAccess m .Mint64 a.context
      (Ptrofs.unsigned a.contextOffset) .Writable = true) :
    Mem.validAccess m' .Mint64 a.context (Ptrofs.unsigned a.contextOffset) .Writable = true := by
  rw [Mem.validAccess_store_eq hi]
  have he := Mem.validAccess_congr
    (m1 := allocated m) (m2 := m) (chunk := .Mint64) (b := a.context)
    (ofs := Ptrofs.unsigned a.contextOffset) (p := .Writable)
    (fun x => Mem.perm_alloc_other m 0 8 a.context hctx x .Cur .Writable)
  exact he.trans hw

theorem cursor_store_exists (a : ReaderCall) (m : Mem) (x : Nat)
    (hw : Mem.validAccess m .Mint64 a.context
      (Ptrofs.unsigned a.contextOffset) .Writable = true) :
    ∃ m', storeCursor a m x = some m' := by
  simp [storeCursor, Mem.store, hw]

theorem weak_store {chunk : Chunk} {m m' : Mem} {b : Block} {ofs : _root_.Int} {v : Val}
    (hw : Mem.store chunk m b ofs v = some m') (b' : Block) (o : _root_.Int) :
    Mem.weakValidPointer m' b' o = Mem.weakValidPointer m b' o := by
  unfold Mem.weakValidPointer Mem.validPointer
  simp only [Mem.perm_store hw]

theorem side_cursor (a : ReaderCall) (m m' : Mem) (p' last : Nat)
    (sep : Ptrofs.unsigned a.contextOffset + 8 = Ptrofs.unsigned (endOffset a))
    (he : Mem.load .Mint64 m a.context (Ptrofs.unsigned (endOffset a)) = some (ptr a last))
    (hv : ValidPosition a m p' last)
    (hw : storeCursor a m p' = some m') :
    side a m' p' last := by
  have hsep : Ptrofs.unsigned a.contextOffset + sizeChunk .Mint64 ≤
      Ptrofs.unsigned (endOffset a) := by simpa [sizeChunk] using Int.le_of_eq sep
  have hend := Mem.load_store_other hw .Mint64 a.context
    (Ptrofs.unsigned (endOffset a)) (.inr (.inr hsep))
  exact ⟨⟨Mem.load_store_same hw, hend.trans he⟩,
    (weak_store hw _ _).trans hv.1, (weak_store hw _ _).trans hv.2⟩

theorem preserve_free {m m' : Mem} {b : Block} {chunk : Chunk}
    {ofs : _root_.Int} {v : Val} (hw : Mem.store chunk m b ofs v = some m')
    (fresh : Block) (hf : Mem.free m fresh 0 8 = some (Mem.uncheckedFree m fresh 0 8)) :
    Mem.free m' fresh 0 8 = some (Mem.uncheckedFree m' fresh 0 8) := by
  apply Mem.free_isSome
  rw [Mem.rangePerm_store_eq hw]
  exact Mem.free_rangePerm hf

private theorem first_byte_init (a : ReaderCall) (m m' : Mem) (pos c : Nat)
    (hi : a.input ≠ m.nextblock) (h : storeLen (allocated m) m.nextblock 0 0 = some m')
    (hb : Mem.load .Mint8unsigned m a.input (Ptrofs.unsigned (p pos)) = some (.Vint (byteArg c))) :
    Mem.load .Mint8unsigned m' a.input (Ptrofs.unsigned (p pos)) = some (.Vint (byteArg c)) :=
  (read_alloc_init m m' a.input (Ptrofs.unsigned (p pos)) .Mint8unsigned hi h).trans hb

/-- The addresses shared by the whole string reader. Buffers and the two
context fields are separate, and the cursor field can be written. -/
structure ReaderBuffers (a : ReaderCall) (m : Mem) (last : Nat) : Prop where
  contextFresh : a.context ≠ m.nextblock
  inputFresh : a.input ≠ m.nextblock
  inputSeparate : a.input ≠ a.context
  fieldSeparate : Ptrofs.unsigned a.contextOffset + 8 = Ptrofs.unsigned (endOffset a)
  positions : side a m a.start last
  cursorWritable : Mem.validAccess m .Mint64 a.context (Ptrofs.unsigned a.contextOffset) .Writable = true
  destFresh : ∀ db ofs, a.dest = some (db, ofs) → db ≠ m.nextblock
  destSeparate : ∀ db ofs, a.dest = some (db, ofs) → db ≠ a.context
  destValid : destValid a.dest m
  capFits : a.cap < 2^64

theorem entered_and_open (a : ReaderCall) (m : Mem) (last : Nat)
    (hm : ReaderBuffers a m last) (ho : last < 2^64) (hlt : a.start < last)
    (hb : Mem.load .Mint8unsigned m a.input (Ptrofs.unsigned (p a.start)) =
      some (.Vint (byteArg 34))) :
    ∃ m₀ m₁, run (call a m) (loopHead m₁ m.nextblock (openTemps a last)) ∧
      storeLen (allocated m) m.nextblock 0 0 = some m₀ ∧
      storeCursor a m₀ (a.start+1) = some m₁ := by
  obtain ⟨m₀, h0⟩ := init_store_exists m
  have hw₀ := cursor_writable_init a m m₀ hm.contextFresh h0 hm.cursorWritable
  obtain ⟨m₁, h1⟩ := cursor_store_exists a m₀ (a.start+1) hw₀
  have hin := side_init a m m₀ a.start last hm.contextFresh hm.inputFresh hm.positions h0
  have hread := first_byte_init a m m₀ a.start 34 hm.inputFresh h0 hb
  have t := (advance_sound (init_entry a m)).trans (advance_sound (init_step a m m₀ h0))
  exact ⟨m₀, m₁, t.trans (guard_open a m₀ m₁ m.nextblock last ho hlt hin hread h1), h0, h1⟩

/-- An input containing just the opening quote stops at the generated
loop's end check, returns the model's EINVAL, and has consumed the quote. -/
theorem unterminated_opening_refines (a : ReaderCall) (m : Mem)
    (hbuf : ReaderBuffers a m (a.start+1)) (ho : a.start+1 < 2^64)
    (hb : Mem.load .Mint8unsigned m a.input (Ptrofs.unsigned (p a.start)) = some (.Vint (byteArg 34))) :
    readString (room a.dest a.cap) [34] = .error .inval ∧
    ∃ m', run (call a m) (.Returnstate (.Vint (errno .inval)) .Kstop m') ∧
      Mem.load .Mint64 m' a.context (Ptrofs.unsigned a.contextOffset) = some (ptr a (a.start+1)) := by
  obtain ⟨m₀, m₁, hrun, h0, h1⟩ := entered_and_open a m (a.start+1) hbuf ho (by omega) hb
  have hbefore := side_init a m m₀ a.start (a.start+1) hbuf.contextFresh hbuf.inputFresh hbuf.positions h0
  have hf := preserve_free h1 m.nextblock (free_init m m₀ h0)
  have hs := side_cursor a m₀ m₁ (a.start+1) (a.start+1) hbuf.fieldSeparate
    hbefore.1.2 ⟨hbefore.2.2, hbefore.2.2⟩ h1
  have hnext : (openTemps a (a.start+1)).get _c = some (contextVal a) := rfl
  refine ⟨by simp [readString, readLoop, quote], _, hrun.trans (loop_eof a m₁ _ _ _ ho hs hnext hf), ?_⟩
  rw [Mem.load_free_other m₁ m.nextblock 0 8 .Mint64 a.context hbuf.contextFresh]
  exact hs.1.1

def closedStatus (a : ReaderCall) : CC.Integers.Int :=
  if a.dest.isSome ∧ a.cap = 0 then errno .noSpace else 0

/-- Read a closed empty JSON string at any position, including against
arbitrary unread suffixes. This covers all representable destination
capacities and the null-destination mode. -/
theorem closed_empty_refines (a : ReaderCall) (m : Mem) (suffix : List Nat)
    (hbuf : ReaderBuffers a m (a.start+2+suffix.length))
    (ho : a.start+2+suffix.length < 2^64)
    (hfirst : Mem.load .Mint8unsigned m a.input (Ptrofs.unsigned (p a.start)) =
      some (.Vint (byteArg 34)))
    (hsecond : Mem.load .Mint8unsigned m a.input (Ptrofs.unsigned (p (a.start+1))) =
      some (.Vint (byteArg 34)))
    (hmid : Mem.weakValidPointer m a.input (Ptrofs.unsigned (p (a.start+1))) = true)
    (hdw : 0 < a.cap → destWritable a.dest m 0) :
    readString (room a.dest a.cap) (34::34::suffix) =
      (if a.dest.isSome ∧ a.cap = 0 then .error .noSpace else .ok ([], suffix)) ∧
    ∃ m',
      run (call a m) (.Returnstate (.Vint (closedStatus a)) .Kstop m') ∧
      Mem.load .Mint64 m' a.context (Ptrofs.unsigned a.contextOffset) = some (ptr a (a.start+2)) ∧
      ∀ db ofs, a.dest = some (db, ofs) → 0 < a.cap →
        Mem.load .Mint8unsigned m' db (Ptrofs.unsigned ofs) = some (.Vint 0) := by
  let last := a.start+2+suffix.length
  obtain ⟨m₀, m₁, run₁, h0, h1⟩ := entered_and_open a m last hbuf ho (by omega) hfirst
  have hw0 := cursor_writable_init a m m₀ hbuf.contextFresh h0 hbuf.cursorWritable
  have hw1 := (Mem.validAccess_store_eq h1 .Mint64 a.context
    (Ptrofs.unsigned a.contextOffset) .Writable).trans hw0
  obtain ⟨m₂, h2⟩ := cursor_store_exists a m₁ (a.start+2) hw1
  have hbefore := side_init a m m₀ a.start last hbuf.contextFresh hbuf.inputFresh hbuf.positions h0
  have hmid₀ := (weak_alloc_init m m₀ a.input (Ptrofs.unsigned (p (a.start+1)))
    hbuf.inputFresh h0).trans hmid
  have hs := side_cursor a m₀ m₁ (a.start+1) last hbuf.fieldSeparate
    hbefore.1.2 ⟨hmid₀, hbefore.2.2⟩ h1
  have hr0 := first_byte_init a m m₀ (a.start+1) 34 hbuf.inputFresh h0 hsecond
  have hr1 := (Mem.load_store_other h1 .Mint8unsigned a.input
    (Ptrofs.unsigned (p (a.start+1))) (.inl hbuf.inputSeparate)).trans hr0
  have hr2 := (Mem.load_store_other h2 .Mint8unsigned a.input
    (Ptrofs.unsigned (p (a.start+1))) (.inl hbuf.inputSeparate)).trans hr1
  let temps := loadedByte a (a.start+1) last 34 (openTemps a last)
  have run₂ := loop_read a m₁ m₂ m.nextblock (openTemps a last)
    (a.start+1) last 34 ho (by omega) (by decide) hs rfl hr2 h2
  have stage := run₁.trans (run₂.trans (dispatch_quote m₂ m.nextblock temps rfl))
  have cur₂ : Mem.load .Mint64 m₂ a.context (Ptrofs.unsigned a.contextOffset) =
      some (ptr a (a.start+2)) := Mem.load_store_same h2
  have free₂ := preserve_free h2 m.nextblock (preserve_free h1 m.nextblock (free_init m m₀ h0))
  refine ⟨?_, ?_⟩
  · simp [readString, show (34 : Nat) = quote from rfl, readLoop_quote, room]
    by_cases h : a.dest.isSome = true ∧ a.cap = 0 <;> simp [h]
  · cases hh : a.dest with
    | none =>
      have hd : temps.get _dst = some (.Vlong 0) := by
        change some (destVal a.dest) = _; rw [hh]; rfl
      have done := stage.trans (finish_count_only m₂ m.nextblock temps hd free₂)
      refine ⟨Mem.uncheckedFree m₂ m.nextblock 0 8, ?_, ?_, ?_⟩
      · simpa [closedStatus, hh] using done
      · rw [Mem.load_free_other m₂ m.nextblock 0 8 .Mint64 a.context hbuf.contextFresh]
        exact cur₂
      · simp
    | some pair =>
      rcases pair with ⟨db, ofs⟩
      have hd : temps.get _dst = some (.Vptr db ofs) := by
        change some (destVal a.dest) = _; rw [hh]; rfl
      have hb : db ≠ m.nextblock := hbuf.destFresh db ofs hh
      have hd₀ : Mem.weakValidPointer m db (Ptrofs.unsigned ofs) = true := by
        have h := hbuf.destValid; rw [hh] at h; exact h
      have hd₂ : destValid (some (db, ofs)) m₂ :=
        (weak_store h2 _ _).trans ((weak_store h1 _ _).trans
          ((weak_alloc_init m m₀ db _ hb h0).trans hd₀))
      by_cases cap₀ : a.cap = 0
      · have hc : temps.get _cap = some (.Vlong 0) := by
          change some (Val.Vlong (w a.cap)) = _; rw [cap₀]; rfl
        have done := stage.trans (finish_cap_zero m₂ m.nextblock db ofs temps hd hc hd₂ free₂)
        refine ⟨Mem.uncheckedFree m₂ m.nextblock 0 8, ?_, ?_, ?_⟩
        · simpa [closedStatus, hh, cap₀] using done
        · rw [Mem.load_free_other m₂ m.nextblock 0 8 .Mint64 a.context hbuf.contextFresh]
          exact cur₂
        · simp [cap₀]
      · have cap' : 0 < a.cap := by omega
        have hloc : Ptrofs.add ofs (Ptrofs.of_int64 (w 0)) = ofs := BitVec.add_zero _
        have hw : Mem.validAccess m .Mint8unsigned db (Ptrofs.unsigned ofs) .Writable = true := by
          have h := hdw cap'
          rw [hh] at h
          change Mem.validAccess m .Mint8unsigned db
            (Ptrofs.unsigned (Ptrofs.add ofs (Ptrofs.of_int64 (w 0)))) .Writable = true at h
          rwa [hloc] at h
        have he := Mem.validAccess_congr
          (m1 := allocated m) (m2 := m) (chunk := .Mint8unsigned) (b := db)
          (ofs := Ptrofs.unsigned ofs) (p := .Writable)
          (fun x => Mem.perm_alloc_other m 0 8 db hb x .Cur .Writable)
        have hw₂ : Mem.validAccess m₂ .Mint8unsigned db (Ptrofs.unsigned ofs) .Writable = true := by
          rw [Mem.validAccess_store_eq h2, Mem.validAccess_store_eq h1,
            Mem.validAccess_store_eq h0, he, hw]
        obtain ⟨m₃, h3⟩ : ∃ m₃, Mem.store .Mint8unsigned m₂ db (Ptrofs.unsigned ofs) (.Vint 0) = some m₃ := by
          simp [Mem.store, hw₂]
        have hz : storeDest (some (db, ofs)) m₂ 0 0 = some m₃ := by
          change Mem.store .Mint8unsigned m₂ db
            (Ptrofs.unsigned (Ptrofs.add ofs (Ptrofs.of_int64 (w 0)))) (.Vint 0) = some m₃
          rw [hloc]
          exact h3
        have len₀ := Mem.load_store_same h0
        have len₁ := (Mem.load_store_other h1 .Mint64 m.nextblock 0 (.inl (Ne.symm hbuf.contextFresh))).trans len₀
        have len₂ : Mem.load .Mint64 m₂ m.nextblock 0 = some (.Vlong (w 0)) :=
          (Mem.load_store_other h2 .Mint64 m.nextblock 0 (.inl (Ne.symm hbuf.contextFresh))).trans len₁
        have done := stage.trans (finish_nul m₂ m₃ m.nextblock db ofs temps a.cap 0 hbuf.capFits cap'
          hd rfl hd₂ len₂ hz (preserve_free h3 m.nextblock free₂))
        refine ⟨Mem.uncheckedFree m₃ m.nextblock 0 8, ?_, ?_, ?_⟩
        · simpa [closedStatus, hh, cap₀] using done
        · rw [Mem.load_free_other m₃ m.nextblock 0 8 .Mint64 a.context hbuf.contextFresh]
          exact (Mem.load_store_other h3 .Mint64 a.context (Ptrofs.unsigned a.contextOffset)
            (.inl (Ne.symm (hbuf.destSeparate db ofs hh)))).trans cur₂
        · intro nb no heq _
          cases heq
          rw [Mem.load_free_other m₃ m.nextblock 0 8 .Mint8unsigned db hb]
          exact Mem.load_store_same h3



/-- The actual reader consumes and rejects any first unescaped control
byte, for any unread suffix, at a valid caller-supplied cursor. -/
theorem rejects_control_refines (a : ReaderCall) (m : Mem) (ch : Nat) (suffix : List Nat)
    (hc : ch < 32)
    (hbuf : ReaderBuffers a m (a.start+2+suffix.length))
    (ho : a.start+2+suffix.length < 2^64)
    (hfirst : Mem.load .Mint8unsigned m a.input (Ptrofs.unsigned (p a.start)) =
      some (.Vint (byteArg 34)))
    (hsecond : Mem.load .Mint8unsigned m a.input (Ptrofs.unsigned (p (a.start+1))) =
      some (.Vint (byteArg ch)))
    (hmid : Mem.weakValidPointer m a.input (Ptrofs.unsigned (p (a.start+1))) = true) :
    readString (room a.dest a.cap) (34::ch::suffix) = .error .inval ∧
    ∃ m', run (call a m) (.Returnstate (.Vint (errno .inval)) .Kstop m') ∧
      Mem.load .Mint64 m' a.context (Ptrofs.unsigned a.contextOffset) = some (ptr a (a.start+2)) := by
  let last := a.start+2+suffix.length
  obtain ⟨m₀, m₁, run₁, h0, h1⟩ := entered_and_open a m last hbuf ho (by omega) hfirst
  have hw0 := cursor_writable_init a m m₀ hbuf.contextFresh h0 hbuf.cursorWritable
  have hw1 := (Mem.validAccess_store_eq h1 .Mint64 a.context
    (Ptrofs.unsigned a.contextOffset) .Writable).trans hw0
  obtain ⟨m₂, h2⟩ := cursor_store_exists a m₁ (a.start+2) hw1
  have hbefore := side_init a m m₀ a.start last hbuf.contextFresh hbuf.inputFresh hbuf.positions h0
  have hmid₀ := (weak_alloc_init m m₀ a.input (Ptrofs.unsigned (p (a.start+1)))
    hbuf.inputFresh h0).trans hmid
  have hs := side_cursor a m₀ m₁ (a.start+1) last hbuf.fieldSeparate
    hbefore.1.2 ⟨hmid₀, hbefore.2.2⟩ h1
  have hr0 := first_byte_init a m m₀ (a.start+1) ch hbuf.inputFresh h0 hsecond
  have hr1 := (Mem.load_store_other h1 .Mint8unsigned a.input
    (Ptrofs.unsigned (p (a.start+1))) (.inl hbuf.inputSeparate)).trans hr0
  have hr2 := (Mem.load_store_other h2 .Mint8unsigned a.input
    (Ptrofs.unsigned (p (a.start+1))) (.inl hbuf.inputSeparate)).trans hr1
  let temps := loadedByte a (a.start+1) last ch (openTemps a last)
  have run₂ := loop_read a m₁ m₂ m.nextblock (openTemps a last)
    (a.start+1) last ch ho (by omega) (by omega) hs rfl hr2 h2
  have free₂ := preserve_free h2 m.nextblock (preserve_free h1 m.nextblock (free_init m m₀ h0))
  have hh : temps.get _ch = some (.Vint (i ch)) := rfl
  have stage := run₁.trans (run₂.trans (dispatch_control m₂ m.nextblock temps ch hc hh free₂))
  refine ⟨?_, Mem.uncheckedFree m₂ m.nextblock 0 8, stage, ?_⟩
  · simp only [readString, show (34 : Nat) = quote from rfl]
    rw [readLoop.eq_def]
    have hq : ch ≠ quote := by unfold quote; omega
    have hb : ch ≠ backslash := by unfold backslash; omega
    simp [hq, hb, hc]
  · rw [Mem.load_free_other m₂ m.nextblock 0 8 .Mint64 a.context hbuf.contextFresh]
    exact Mem.load_store_same h2

/-- One iteration of the JSON string model, ending at an error, at the
closing quote, or at the next loop head with a shorter byte suffix. -/
inductive ReaderBranch
  | error (err : Err)
  | closed (out rest : List Nat)
  | again (out rest : List Nat)

def readerBranch (r : Room) (out : List Nat) (s : List Nat) : ReaderBranch :=
  match s with
  | [] => .error .inval
  | ch :: rest =>
    if ch = quote then .closed out rest
    else if ch = backslash then
      match rest with
      | [] => .error .inval
      | e :: tail =>
        match simpleEscape e with
        | some v =>
          match emit r out v with
          | .error x => .error x
          | .ok out' => .again out' tail
        | none =>
          if e ≠ 0x75 then .error .inval
          else
            match uCodePoint tail with
            | .error x => .error x
            | .ok (cp, rest') =>
              match emitCp r out cp with
              | .error x => .error x
              | .ok out' => .again out' rest'
    else if ch < 0x20 then .error .inval
    else
      match width (ch :: rest) with
      | 0 => .error .inval
      | n + 1 =>
        match emitAll r out ((ch :: rest).take (n + 1)) with
        | .error x => .error x
        | .ok out' => .again out' (rest.drop n)

private theorem readLoop_one (r : Room) (out s : List Nat) :
    readLoop r out s =
      match readerBranch r out s with
      | .error err => .error err
      | .closed out' rest => .ok (out', rest)
      | .again out' rest => readLoop r out' rest := by
  have hneq : backslash ≠ quote := by decide
  rw [readLoop.eq_def]
  unfold readerBranch
  split
  · simp [*]
  · split
    · simp [*]
    · split
      · split
        · simp [*]
        · split
          · split <;> simp [*]
          · split
            · simp [*]
            · split
              · simp [*]
              · split <;> simp [*]
      · split
        · simp [*]
        · split
          · simp [*]
          · split <;> (simp only [List.take_succ_cons] at *; simp [*])

private theorem next_shorter (r : Room) (out s next rest : List Nat)
    (h : readerBranch r out s = .again next rest) :
    rest.length < s.length := by
  unfold readerBranch at h
  split at h
  · contradiction
  · split at h
    · contradiction
    · split at h
      · split at h
        · contradiction
        · split at h
          · split at h
            · contradiction
            · cases h; simp; omega
          · split at h
            · contradiction
            · split at h
              · contradiction
              · rename_i hc
                split at h
                · contradiction
                · cases h
                  have := uCodePoint_shorter _ _ _ hc
                  simp only [List.length_cons]
                  omega
      · split at h
        · contradiction
        · split at h
          · contradiction
          · split at h
            · contradiction
            · cases h
              simp
              omega

private def ReaderInvariant := List Nat → List Nat → Mem → TempEnv → Prop

/-- Per-iteration obligations retain the generated control states. A
successful closing-quote path reaches the epilogue, which is separate
because its NUL-capacity check happens after the loop. -/
def BranchContract (r : Room) (fresh : Block) (inv : ReaderInvariant) : Prop :=
  ∀ out s m t, inv out s m t →
    match readerBranch r out s with
    | .error err =>
      ∃ mf, run (loopHead m fresh t) (.Returnstate (.Vint (errno err)) .Kstop mf)
    | .closed out' rest =>
      ∃ mf tf, run (loopHead m fresh t) (atFinish mf fresh tf) ∧ inv out' rest mf tf
    | .again out' rest =>
      ∃ mf tf, run (loopHead m fresh t) (loopHead mf fresh tf) ∧ inv out' rest mf tf

def LoopOutcome (fresh : Block) (inv : ReaderInvariant) (m : Mem) (t : TempEnv) :
    Except Err (List Nat × List Nat) → Prop
  | .error err => ∃ mf, run (loopHead m fresh t) (.Returnstate (.Vint (errno err)) .Kstop mf)
  | .ok (out, rest) => ∃ mf tf, run (loopHead m fresh t) (atFinish mf fresh tf) ∧ inv out rest mf tf

/-- Arbitrary-input loop induction from one-iteration proofs. The
contract leaves the Unicode branches and cursor/output invariant to be
proved against the generated code. -/
theorem loop_refines_from_branches (r : Room) (b : Block) (inv : ReaderInvariant)
    (hb : BranchContract r b inv) (out s : List Nat) (m : Mem) (t : TempEnv)
    (hi : inv out s m t) :
    LoopOutcome b inv m t (readLoop r out s) := by
  have ht := hb out s m t hi
  rw [readLoop_one]
  cases hn : readerBranch r out s with
  | error err =>
    rw [hn] at ht
    exact ht
  | closed out' rest =>
    rw [hn] at ht
    exact ht
  | again out' rest =>
    rw [hn] at ht
    obtain ⟨mf, tf, segment, hin⟩ := ht
    have more := loop_refines_from_branches r b inv hb out' rest mf tf hin
    change LoopOutcome b inv m t (readLoop r out' rest)
    cases he : readLoop r out' rest with
    | error err =>
      rw [he] at more
      obtain ⟨mz, hz⟩ := more
      exact ⟨mz, segment.trans hz⟩
    | ok parsed =>
      rcases parsed with ⟨parsed, tail⟩
      rw [he] at more
      obtain ⟨mz, tz, hz, hInv⟩ := more
      exact ⟨mz, tz, segment.trans hz, hInv⟩
termination_by s.length
decreasing_by exact next_shorter r out s out' rest hn


private theorem pointer_sub_nat (hi lo : Nat) (h : lo ≤ hi) :
    Ptrofs.sub (p hi) (p lo) = p (hi-lo) := by
  change BitVec.ofInt 64 hi - BitVec.ofInt 64 lo = BitVec.ofInt 64 ((hi-lo : Nat) : _root_.Int)
  rw [BitVec.sub_eq_add_neg, ← BitVec.ofInt_neg, ← BitVec.ofInt_add, ← Int.sub_eq_add_neg,
    ← Int.ofNat_sub h]

private theorem ptr_dec (a : ReaderCall) (m : Mem) (pos : Nat) :
    Cop.semBinaryOperation ge.genv_cenv .Osub (ptr a (pos+1)) (tptr tuchar)
      (.Vint (CC.Integers.Int.repr 1)) tint m = some (ptr a pos) := by
  change some (Val.Vptr a.input (Ptrofs.sub (p (pos+1)) (p 1))) = _
  rw [pointer_sub_nat (pos+1) 1 (by omega), Nat.add_sub_cancel]
  rfl

theorem ptr_delta (a : ReaderCall) (m : Mem) (last pos : Nat) (h : pos ≤ last) :
    Cop.semBinaryOperation ge.genv_cenv .Osub (ptr a last) (tptr tuchar)
      (ptr a pos) (tptr tuchar) m = some (.Vlong (w (last-pos))) := by
  simp only [ptr, Cop.semBinaryOperation, Cop.semSub, Cop.classifySub, ↓reduceIte]
  change some (Val.Vlong (BitVec.zeroExtend 64 ((Ptrofs.sub (p last) (p pos) : BitVec 64).sdiv 1))) = _
  have he : ((Ptrofs.sub (p last) (p pos) : BitVec 64).sdiv 1) =
      Ptrofs.sub (p last) (p pos) := BitVec.sdiv_one
  rw [he, pointer_sub_nat last pos h, BitVec.zeroExtend_eq_setWidth]
  exact congrArg (fun n => some (Val.Vlong n)) (BitVec.setWidth_eq (p (last-pos) : BitVec 64))

private theorem remaining_add (m : Mem) (n : Nat) :
    Cop.semBinaryOperation ge.genv_cenv .Oadd (.Vlong (w n)) tulong
      (.Vint (CC.Integers.Int.repr 1)) tint m = some (.Vlong (w (n+1))) := by
  change some (Val.Vlong (CC.Integers.Int64.add (w n) (w 1))) = _
  rw [u64_add]

def ifElse : Stmt → Stmt
  | .Sifthenelse _ _ s => s
  | _ => .Sskip

def rawStmt := ifElse (ifElse (right loopDispatch))

def rawTemps (a : ReaderCall) (pos last : Nat) (t : TempEnv) : TempEnv :=
  let t := t.set _t'33 (ptr a (pos+1))
  let t := t.set _t'34 (ptr a last)
  t.set _t'35 (ptr a (pos+1))

def widthCont (b : Block) (t : TempEnv) : Cont :=
  .Kcall (some _t'24) f (frameEnv b) t
    (.Kseq (right (left rawStmt)) (.Kseq (right rawStmt) loopCont))

private theorem raw_test_fin :
    ∀ d : Fin 256,
    Cop.semBinaryOperation ge.genv_cenv .Oeq (.Vint (i d.val)) tuchar
      (.Vint (CC.Integers.Int.repr 34)) tint Mem.empty = some (Val.ofBool (decide (d.val = 34))) ∧
    Cop.semBinaryOperation ge.genv_cenv .Oeq (.Vint (i d.val)) tuchar
      (.Vint (CC.Integers.Int.repr 92)) tint Mem.empty = some (Val.ofBool (decide (d.val = 92))) ∧
    Cop.semBinaryOperation ge.genv_cenv .Olt (.Vint (i d.val)) tuchar
      (.Vint (CC.Integers.Int.repr 32)) tint Mem.empty = some (Val.ofBool (decide (d.val < 32))) := by
  decide +kernel

set_option linter.unusedSimpArgs false in
private theorem raw_call_width (a : ReaderCall) (m : Mem) (b : Block) (t : TempEnv)
    (pos len ch : Nat) (hlen : 0 < len) (hc : ch < 256) (hl : 32 ≤ ch)
    (hq : ch ≠ 34) (hbs : ch ≠ 92) (ht : t.get _c = some (contextVal a))
    (hh : t.get _ch = some (.Vint (i ch)))
    (hs : ReadPosition a m (pos+1) (pos+len)) :
    run (atDispatch m b t) (.Callstate (.Internal f_utf8_width)
      [ptr a pos, .Vlong (w len)] (widthCont b (rawTemps a pos (pos+len) t)) m) := by
  obtain ⟨rq, rb, rl⟩ := raw_test_fin ⟨ch, hc⟩
  have hq' : Cop.semBinaryOperation ge.genv_cenv .Oeq (.Vint (i ch)) tuchar
      (.Vint (CC.Integers.Int.repr 34)) tint m = some (Val.ofBool false) := by
    exact show Cop.semBinaryOperation ge.genv_cenv .Oeq (.Vint (i ch)) tuchar
      (.Vint (CC.Integers.Int.repr 34)) tint Mem.empty = some (Val.ofBool false) by
        simpa only [decide_eq_false hq] using rq
  have hb' : Cop.semBinaryOperation ge.genv_cenv .Oeq (.Vint (i ch)) tuchar
      (.Vint (CC.Integers.Int.repr 92)) tint m = some (Val.ofBool false) := by
    exact show Cop.semBinaryOperation ge.genv_cenv .Oeq (.Vint (i ch)) tuchar
      (.Vint (CC.Integers.Int.repr 92)) tint Mem.empty = some (Val.ofBool false) by
        simpa only [decide_eq_false hbs] using rb
  have hl' : Cop.semBinaryOperation ge.genv_cenv .Olt (.Vint (i ch)) tuchar
      (.Vint (CC.Integers.Int.repr 32)) tint m = some (Val.ofBool false) := by
    exact show Cop.semBinaryOperation ge.genv_cenv .Olt (.Vint (i ch)) tuchar
      (.Vint (CC.Integers.Int.repr 32)) tint Mem.empty = some (Val.ofBool false) by
        simpa only [decide_eq_false (by omega : ¬ch < 32)] using rl
  have hpl : lvalOfField ge (.Tstruct _pctx noattr) _p (.Vptr a.context a.contextOffset) =
      some (a.context, a.contextOffset, .Full) := p_lvalue a
  have hel : lvalOfField ge (.Tstruct _pctx noattr) _end (.Vptr a.context a.contextOffset) =
      some (a.context, endOffset a, .Full) := e_lvalue a
  have hdelta := ptr_delta a m (pos+len) (pos+1) (by omega)
  rw [show pos + len - (pos+1) = len-1 by omega] at hdelta
  have hn := remaining_add m (len-1)
  rw [Nat.sub_add_cancel (by omega : 1 ≤ len)] at hn
  let fnSig := Ty.Tfunction [tptr tuchar, tulong] tulong cc_default
  let symbol := (ge.genv_genv.findSymbol _utf8_width).getD Positive.xH
  have hvar : lvalOfVar ge (frameEnv b) _utf8_width fnSig = some (symbol, 0, .Full) := rfl
  have hfun : doDerefLoc fnSig m symbol 0 .Full = some (.Vptr symbol 0) := rfl
  have hfd : ge.genv_genv.findFunct (.Vptr symbol 0) = some (.Internal f_utf8_width) := rfl
  apply advance_sound (n := 17)
  simp only [atDispatch, loopDispatch, loopCont, loopBody, loopStep, loopStmt, finishStmt,
    afterOpening, firstStmt, left, right, f, f_parse_string, advance, E0, doStep, doEvalExpr,
    typeof, hh, hq', hb', hl', bool_ofBool, Bool.false_eq_true, ite_false,
    ht, contextVal, ctx_value, hpl, p_deref _ _ _ hs.1, hel, e_deref _ _ _ hs.2,
    PTree.gss, PTree.gso _ _ _ _ (by decide : _t'33 ≠ _c),
    PTree.gso _ _ _ _ (by decide : _t'34 ≠ _c), PTree.gso _ _ _ _ (by decide : _t'35 ≠ _t'33),
    PTree.gso _ _ _ _ (by decide : _t'34 ≠ _t'33), PTree.gso _ _ _ _ (by decide : _t'35 ≠ _t'34),
    Cop.classifyFun, doEvalExprlist, ptr_dec, hdelta, hn, fnSig, hvar, hfun, symbol, hfd,
    show Cop.semCast (.Vlong (w (len-1))) tlong tulong m = some (.Vlong (w (len-1))) from rfl,
    show Cop.semCast (ptr a pos) (tptr tuchar) (tptr tuchar) m = some (ptr a pos) from rfl,
    show Cop.semCast (.Vlong (w len)) tulong tulong m = some (.Vlong (w len)) from rfl]
  rfl

/-- The raw-byte branch actually invokes the verified UTF-8 width
function with exactly the unread input span starting at the initial
byte. On return, memory is unchanged and the result is the Lean width. -/
theorem raw_width_refines (a : ReaderCall) (m : Mem) (b : Block) (t : TempEnv)
    (pos ch : Nat) (xs : List Byte)
    (hlen : 0 < xs.length) (hc : ch < 256) (hl : 32 ≤ ch)
    (hq : ch ≠ 34) (hbs : ch ≠ 92)
    (ht : t.get _c = some (contextVal a)) (hh : t.get _ch = some (.Vint (i ch)))
    (hs : ReadPosition a m (pos+1) (pos+xs.length))
    (hsize : xs.length < 2^64)
    (hspan : (p pos : BitVec 64).toNat + xs.length ≤ 2^64)
    (hbytes : Mem.loadbytes m a.input (Ptrofs.unsigned (p pos)) (xs.length : _root_.Int) =
      some (xs.map MemVal.Byte)) :
    run (atDispatch m b t) (.Returnstate
      (.Vlong (w (width (xs.map BitVec.toNat))))
      (widthCont b (rawTemps a pos (pos+xs.length) t)) m) := by
  have href := Utf8Proof.utf8_width_in_context ge m a.input (p pos) xs
    (widthCont b (rawTemps a pos (pos+xs.length) t)) rfl hsize hspan hbytes
  have same : Utf8.f_utf8_width = f_utf8_width := rfl
  rw [same] at href
  exact (raw_call_width a m b t pos xs.length ch hlen hc hl hq hbs ht hh hs).trans href


set_option linter.unusedSimpArgs false in
private theorem raw_width_zero_exit (m : Mem) (b : Block) (t : TempEnv)
    (hf : Mem.free m b 0 8 = some (Mem.uncheckedFree m b 0 8)) :
    run (.Returnstate (.Vlong 0) (widthCont b t) m)
      (.Returnstate (.Vint (errno .inval)) .Kstop (Mem.uncheckedFree m b 0 8)) := by
  apply advance_sound (n := 7)
  simp only [widthCont, rawStmt, ifElse, loopDispatch, loopCont, loopBody, loopStep,
    loopStmt, finishStmt, afterOpening, firstStmt, left, right, f, f_parse_string,
    advance, E0, doStep, doEvalExpr, typeof, setOpttemp, PTree.gss,
    show Cop.semUnaryOperation .Onotbool (.Vlong 0) tulong m = some (.Vint 1) from rfl,
    show Cop.boolVal (.Vint 1) tint m = some true from rfl, ite_true,
    free_frame _ _ hf, callCont]
  rfl

/-- The raw input branch rejects every unread span with zero model
width. The theorem starts after the first byte has advanced the cursor. -/
theorem raw_zero_width_refines (a : ReaderCall) (m : Mem) (b : Block) (t : TempEnv)
    (pos ch : Nat) (xs : List Byte)
    (hlen : 0 < xs.length) (hc : ch < 256) (hl : 32 ≤ ch)
    (hq : ch ≠ 34) (hbs : ch ≠ 92)
    (ht : t.get _c = some (contextVal a)) (hh : t.get _ch = some (.Vint (i ch)))
    (hs : ReadPosition a m (pos+1) (pos+xs.length))
    (hsize : xs.length < 2^64)
    (hspan : (p pos : BitVec 64).toNat + xs.length ≤ 2^64)
    (hbytes : Mem.loadbytes m a.input (Ptrofs.unsigned (p pos)) (xs.length : _root_.Int) =
      some (xs.map MemVal.Byte))
    (bad : width (xs.map BitVec.toNat) = 0)
    (hf : Mem.free m b 0 8 = some (Mem.uncheckedFree m b 0 8)) :
    run (atDispatch m b t)
      (.Returnstate (.Vint (errno .inval)) .Kstop (Mem.uncheckedFree m b 0 8)) := by
  have hw := raw_width_refines a m b t pos ch xs hlen hc hl hq hbs ht hh hs hsize hspan hbytes
  rw [bad] at hw
  exact hw.trans (raw_width_zero_exit m b (rawTemps a pos (pos+xs.length) t) hf)

#print axioms raw_width_refines
#print axioms raw_zero_width_refines
#print axioms loop_refines_from_branches
#print axioms reject_opening_refines
#print axioms unterminated_opening_refines
#print axioms closed_empty_refines
#print axioms rejects_control_refines
#print axioms finish_nul
#print axioms loop_read
#print axioms guard_open

end JsonRefinement
