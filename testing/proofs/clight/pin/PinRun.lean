-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import pin_codec
import ByteStoreSupport
import CCLib.HoareArray
import TerminationSupport
import Shirudo.PinName

open CC ShirudoClight Pin_codec
open CC.Integers (Ptrofs)
namespace PinRefinement

set_option maxRecDepth 8192
set_option maxHeartbeats 5000000
set_option pp.deepTerms false
set_option pp.maxSteps 170

abbrev ge := Pin_codec.prog.globalenv
abbrev runs := Steps (SStep ge (FunctionEntry2 ge))
abbrev enc := f_upatch_bpffs_name
abbrev dec := f_upatch_name_from_bpffs
abbrev word (i : Nat) : Val := .Vlong (BitVec.ofNat 64 i)
abbrev w (i : Nat) : BitVec 64 := BitVec.ofNat 64 i
abbrev charBits (x : UInt8) : BitVec 32 := (BitVec.ofNat 8 x.toNat).zeroExtend 32
abbrev chr (x : UInt8) : Val := .Vint (charBits x)
abbrev finish (code : Integers.Int) (m : Mem) := State.Returnstate (.Vint code) .Kstop m
abbrev state (f : Function) (s : Stmt) (k : Cont) (t : TempEnv) (m : Mem) :=
  State.State f s k emptyEnv t m

structure Buffers where
  outB : Block
  outOfs : Ptrofs
  inB : Block
  inOfs : Ptrofs
  cap : Nat

abbrev Buffers.dst (a : Buffers) := Val.Vptr a.outB a.outOfs
abbrev Buffers.src (a : Buffers) := Val.Vptr a.inB a.inOfs
abbrev source (fn : Function) (a : Buffers) (m : Mem) :=
  State.Callstate (.Internal fn) [a.dst, word a.cap, a.src] .Kstop m

def sLeft : Stmt → Stmt | .Ssequence s _ => s | _ => .Sskip
def sRight : Stmt → Stmt | .Ssequence _ s => s | _ => .Sskip
def unloop : Stmt → Stmt | .Sloop s _ => s | _ => .Sskip
def loopIncr : Stmt → Stmt | .Sloop _ s => s | _ => .Sskip

abbrev decTail := sRight dec.fn_body
abbrev decLoop := sRight (sLeft decTail)
abbrev decEnd := sRight decTail
abbrev decK := Cont.Kseq decEnd .Kstop
abbrev decAt := state dec decLoop decK

abbrev encTail := sRight enc.fn_body
abbrev encRest := sRight encTail
abbrev encAfterCap := sRight encRest
abbrev encLoop := sRight (sLeft encAfterCap)
abbrev encEnd := sRight encAfterCap
abbrev encK := Cont.Kseq encEnd .Kstop
abbrev encAt := state enc encLoop encK

def boundary : State → Bool
  | .Returnstate _ .Kstop _ => true
  | .State _ (.Sloop _ _) _ _ _ _ => true
  | .Callstate (.External _ _ _ _) _ _ _ => true
  | _ => false

def segment : Nat → State → Option State
  | 0, _ => none
  | n+1, s =>
    if boundary s then some s
    else match doStep ge s with
      | some ([], t) => segment n t
      | _ => none

theorem segment_next {n : Nat} {s t goal : State}
    (h : boundary s = false) (he : doStep ge s = some (E0, t))
    (hr : segment n t = some goal) : segment (n + 1) s = some goal := by
  simp only [segment, h, Bool.false_eq_true, ite_false, he, E0, hr]

theorem segment_sound {n : Nat} {s t : State} (h : segment n s = some t) :
    runs s t := by
  induction n generalizing s with
  | zero => simp [segment] at h
  | succ n ih =>
    rw [segment] at h
    split at h
    · cases h
      exact Steps.refl _
    · split at h
      · rename_i he
        exact Steps.step _ _ _ (doStep_sound ge _ _ _ he) (ih h)
      · simp at h

theorem get_set (i j : Positive) (v : Val) (t : TempEnv) :
    (t.set i v).get j = if i = j then some v else t.get j := by
  by_cases h : i = j
  · subst j
    simp
  · simp [h, PTree.gso _ _ _ _ h]

theorem char_store_bits (x : UInt8) :
    encodeVal .Mint8unsigned (chr x) = [MemVal.Byte (BitVec.ofNat 8 x.toNat)] := by
  have hj : ∀ j : Fin 256, encodeVal .Mint8unsigned (.Vint ((BitVec.ofNat 8 j.val).zeroExtend 32)) =
      [MemVal.Byte (BitVec.ofNat 8 j.val)] := by decide +kernel
  exact hj ⟨x.toNat, x.toNat_lt⟩

theorem char_eq (x : UInt8) :
    decodeVal .Mint8unsigned [.Byte (BitVec.ofNat 8 x.toNat)] = chr x := by
  have hj : ∀ j : Fin 256, decodeVal .Mint8unsigned [.Byte (BitVec.ofNat 8 j.val)] =
      Val.Vint ((BitVec.ofNat 8 j.val).zeroExtend 32) := by decide +kernel
  exact hj ⟨x.toNat, x.toNat_lt⟩

theorem char_cast (m : Mem) (x : UInt8) :
    Cop.semCast (chr x) tuchar tuchar m = some (chr x) := by
  have checked : ∀ i : Fin 256,
      Cop.semCast (.Vint ((BitVec.ofNat 8 i.val).zeroExtend 32)) tuchar tuchar Mem.empty =
        some (.Vint ((BitVec.ofNat 8 i.val).zeroExtend 32)) := by decide +kernel
  exact checked ⟨x.toNat, x.toNat_lt⟩

theorem char_cmp_fin (x : UInt8) :
    ((charBits x == 0#32) = (x == 0)) ∧
    ((charBits x == 46#32) = (x == 46)) ∧
    ((charBits x == 100#32) = (x == 100)) ∧
    ((charBits x == 126#32) = (x == 126)) := by
  have h : ∀ i : Fin 256,
      let y := UInt8.ofNat i.val
      ((charBits y == 0#32) = (y == 0)) ∧ ((charBits y == 46#32) = (y == 46)) ∧
      ((charBits y == 100#32) = (y == 100)) ∧ ((charBits y == 126#32) = (y == 126)) := by decide +kernel
  simpa only [UInt8.ofNat_toNat] using h ⟨x.toNat, x.toNat_lt⟩

theorem ptr_index (m : Mem) (b : Block) (o : Ptrofs) (i : Nat) :
    Cop.semBinaryOperation ge.genv_cenv .Oadd (.Vptr b o) (tptr tuchar) (word i) tulong m =
      some (.Vptr b (Ptrofs.add o (Ptrofs.repr (i : Int)))) := by
  have hc : Ptrofs.of_int64 (w i) = Ptrofs.repr (i : Int) := by
    change Integers.Int64.repr ((w i).toNat : Int) = Integers.Int64.repr (i : Int)
    change BitVec.ofInt 64 ((w i).toNat : Int) = w i
    rw [BitVec.ofInt_natCast, BitVec.ofNat_toNat, BitVec.setWidth_eq]
  change some (Val.Vptr b (Ptrofs.add o (Ptrofs.mul 1 (Ptrofs.of_int64 (w i))))) = _
  rw [hc]
  exact congrArg (fun z => some (Val.Vptr b (Ptrofs.add o z)))
    (BitVec.one_mul (show BitVec 64 from Ptrofs.repr (i : Int)))

theorem ptr_not (m : Mem) (b : Block) (o : Ptrofs)
    (h : Mem.validPointer m b (Ptrofs.unsigned o) = true) :
    Cop.semUnaryOperation .Onotbool (.Vptr b o) (tptr tuchar) m = some (.Vint 0) := by
  have hb : Cop.boolVal (.Vptr b o) (tptr tuchar) m = some true := by
    change (if Mem.weakValidPointer m b (Ptrofs.unsigned o) then some true else none) = _
    simp [Mem.weakValidPointer, h]
  change Cop.semNotbool (.Vptr b o) (tptr tuchar) m = _
  rw [Cop.semNotbool, hb]
  rfl

theorem deref_char (m : Mem) (b : Block) (o : Ptrofs) :
    doDerefLoc tuchar m b o .Full = Mem.load .Mint8unsigned m b (Ptrofs.unsigned o) := rfl

theorem assign_char (m : Mem) (b : Block) (o : Ptrofs) (v : Val) :
    doAssignLoc ge.genv_cenv tuchar m b o .Full v = Mem.store .Mint8unsigned m b (Ptrofs.unsigned o) v := rfl

theorem char_bool (m : Mem) (x : UInt8) :
    Cop.boolVal (chr x) tuchar m = some (x != 0) := by
  change some (!(charBits x == 0#32)) = some (!(x == 0))
  rw [(char_cmp_fin x).1]

theorem char_dot (m : Mem) (x : UInt8) :
    Cop.semBinaryOperation ge.genv_cenv .Oeq (chr x) tuchar (.Vint (Integers.Int.repr 46)) tint m =
      some (Val.ofBool (x == 46)) := by
  change some (Val.ofBool (charBits x == 46#32)) = _
  rw [(char_cmp_fin x).2.1]

theorem char_tilde (m : Mem) (x : UInt8) :
    Cop.semBinaryOperation ge.genv_cenv .Oeq (chr x) tuchar (.Vint (Integers.Int.repr 126)) tint m =
      some (Val.ofBool (x == 126)) := by
  change some (Val.ofBool (charBits x == 126#32)) = _
  rw [(char_cmp_fin x).2.2.2]

theorem char_letterD (m : Mem) (x : UInt8) :
    Cop.semBinaryOperation ge.genv_cenv .One (chr x) tuchar (.Vint (Integers.Int.repr 100)) tint m =
      some (Val.ofBool (x != 100)) := by
  change some (Val.ofBool (!(charBits x == 100#32))) = some (Val.ofBool (!(x == 100)))
  rw [(char_cmp_fin x).2.2.1]

theorem int_bool (m : Mem) (b : Bool) :
    Cop.boolVal (Val.ofBool b) tint m = some b := by cases b <;> rfl

theorem bool0 (m : Mem) : Cop.boolVal (.Vint 0#32) tint m = some false := rfl
theorem bool1 (m : Mem) : Cop.boolVal (.Vint 1#32) tint m = some true := rfl
theorem cast_bool (m : Mem) (b : Bool) :
    Cop.semCast (Val.ofBool b) tint tbool m = some (Val.ofBool b) := by cases b <;> rfl
theorem cast0 (m : Mem) : Cop.semCast (.Vint 0#32) tint tbool m = some (Val.ofBool false) := rfl
theorem cast1 (m : Mem) : Cop.semCast (.Vint 1#32) tint tbool m = some (Val.ofBool true) := rfl
theorem int_not (m : Mem) (b : Bool) :
    Cop.semUnaryOperation .Onotbool (Val.ofBool b) tint m = some (Val.ofBool (!b)) := by cases b <;> rfl

theorem word_zero (m : Mem) :
    Cop.semCast (.Vint (Integers.Int.repr 0)) tint tulong m = some (word 0) := rfl

theorem add_one (m : Mem) (n : Nat) :
    Cop.semBinaryOperation ge.genv_cenv .Oadd (word n) tulong
      (.Vint (Integers.Int.repr 1)) tint m = some (word (n + 1)) := by
  change some (Val.Vlong (w n + w 1)) = _
  simp only [word, w, BitVec.ofNat_add]

theorem word_lt (m : Mem) (i n : Nat) (hi : i < 2^64) (hn : n < 2^64) :
    Cop.semBinaryOperation ge.genv_cenv .Olt (word i) tulong (word n) tulong m =
      some (Val.ofBool (decide (i < n))) := by
  change some (Val.ofBool (decide ((w i).toNat < (w n).toNat))) = _
  rw [BitVec.toNat_ofNat, BitVec.toNat_ofNat, Nat.mod_eq_of_lt hi, Nat.mod_eq_of_lt hn]

theorem word_ge (m : Mem) (i n : Nat) (hi : i < 2^64) (hn : n < 2^64) :
    Cop.semBinaryOperation ge.genv_cenv .Oge (word i) tulong (word n) tulong m =
      some (Val.ofBool (decide (n ≤ i))) := by
  change some (Val.ofBool (!(decide ((w i).toNat < (w n).toNat)))) = _
  rw [BitVec.toNat_ofNat, BitVec.toNat_ofNat, Nat.mod_eq_of_lt hi, Nat.mod_eq_of_lt hn]
  by_cases h : i < n <;> simp [h, show n ≤ i ↔ ¬ i < n by omega]

theorem cap_test (m : Mem) (cap : Nat) (hc : cap < 2^64) :
    Cop.semBinaryOperation ge.genv_cenv .Oeq (word cap) tulong
      (.Vint (Integers.Int.repr 0)) tint m = some (Val.ofBool (decide (cap = 0))) := by
  change some (Val.ofBool (w cap == 0#64)) = _
  have hr : (w cap == 0#64) = decide (cap = 0) := by
    by_cases h : cap = 0
    · subst cap; rfl
    · have ht : w cap ≠ 0#64 := by
        intro he
        have h' := congrArg BitVec.toNat he
        rw [BitVec.toNat_ofNat, Nat.mod_eq_of_lt hc] at h'
        exact h h'
      rw [beq_eq_false_iff_ne.mpr ht, decide_eq_false h]
  rw [hr]

def startTemps (fn : Function) (out name : Val) (cap : Nat) : TempEnv :=
  (((createUndefTemps fn.fn_temps).set _out out).set _out_sz (word cap)).set _name name

def codec (encode : Bool) : Function := if encode then enc else dec

theorem enter (encode : Bool) (out name : Val) (cap : Nat) (m : Mem) :
    let fn := codec encode
    advance ge 1 (.Callstate (.Internal fn) [out, word cap, name] .Kstop m) =
      some (state fn fn.fn_body .Kstop (startTemps fn out name cap) m) := by
  cases encode <;> rfl

theorem cast_chr0 (m : Mem) : Cop.semCast (.Vint (Integers.Int.repr 0)) tint tuchar m = some (chr 0) := rfl
theorem cast_chr46 (m : Mem) : Cop.semCast (.Vint (Integers.Int.repr 46)) tint tuchar m = some (chr 46) := rfl
theorem cast_chr100 (m : Mem) : Cop.semCast (.Vint (Integers.Int.repr 100)) tint tuchar m = some (chr 100) := rfl
theorem cast_chr126 (m : Mem) : Cop.semCast (.Vint (Integers.Int.repr 126)) tint tuchar m = some (chr 126) := rfl

macro "pin_control" : tactic => `(tactic|
  simp (disch := decide) only [doStep, doEvalExpr, doEvalLvalue, typeof, setOpttemp,
    get_set, startTemps, Buffers.dst, Buffers.src, PTree.gss, ite_eq_left, ite_eq_right, ite_true, ite_false, Bool.false_eq_true,
    Bool.not_true, Bool.not_false, Bool.not_not, Bool.true_eq, Bool.true_and, Bool.false_and,
    Bool.and_true, Bool.and_false, Option.map_some, List.nil_eq, E0,
    int_bool, bool0, bool1, cast_bool, cast0, cast1, int_not, char_bool, char_cast,
    word_zero, cast_chr0, cast_chr46, cast_chr100, cast_chr126, add_one, ptr_index, deref_char, assign_char, char_dot, char_tilde, char_letterD,
    freeList_emptyEnv, *])

macro "pin_next" : tactic => `(tactic|
  refine segment_next rfl (by first | (pin_control <;> rfl) | rfl) ?_)

end PinRefinement
