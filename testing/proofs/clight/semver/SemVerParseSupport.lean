-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import semver_parse
import BufferSupport
import CallContextSupport
import Shirudo.SemVer

open CC ShirudoClight Semver_parse
open CC.Integers (Ptrofs)

namespace SemVerParse
open Shirudo.SemVer

abbrev ge := prog.globalenv
abbrev Run := Steps (SStep ge (FunctionEntry2 ge))
abbrev cstr := tptr tuchar
abbrev word (n : Nat) : Val := .Vlong (BitVec.ofNat 64 n)
abbrev byte (x : UInt8) : BitVec 32 := (BitVec.ofNat 8 x.toNat).zeroExtend 32
abbrev bv (x : UInt8) : Val := .Vint (byte x)
abbrev bytes (xs : List UInt8) := xs.map UInt8.toNat
abbrev ptr (b : Block) (o : Nat) : Val := .Vptr b (BitVec.ofNat 64 o)

def SpanAt (m : Mem) (b : Block) (o : Nat) (xs : List UInt8) : Prop :=
  Mem.loadbytes m b (o : Int) (xs.length : Int) = some (memBytes xs)

def alnum (x : UInt8) : Bool :=
  isDigit x.toNat || (65 ≤ x.toNat && x.toNat ≤ 90) || (97 ≤ x.toNat && x.toNat ≤ 122)

def digitCount (xs : List UInt8) : Nat :=
  (xs.takeWhile (fun x => isDigit x.toNat)).length

abbrev alnumExt := ExtFun.EF_external "isalnum" (mksignature [.Xint] .Xint cc_default)
abbrev digitsExt := ExtFun.EF_external "digits" (mksignature [.Xptr, .Xlong] .Xlong cc_default)
abbrev alnumFd := FunDef.External alnumExt [tint] tint cc_default
abbrev digitsFd := FunDef.External digitsExt [cstr, tulong] tulong cc_default

/-- The C locale classifies an unsigned input byte. Only zero versus nonzero matters. -/
def AlnumContract : Prop :=
  ∀ m x, ∃ ret : BitVec 32, (ret != 0) = alnum x ∧
    externalCall alnumExt ge.genv_genv.toSenv [bv x] m E0 (.Vint ret) m

/-- `digits` reads a counted span and returns the length of its initial digit run. -/
def DigitsContract : Prop :=
  ∀ m b o xs, o < 2^64 → xs.length < 2^64 → SpanAt m b o xs →
    externalCall digitsExt ge.genv_genv.toSenv [ptr b o, word xs.length] m E0
      (word (digitCount xs)) m

theorem extStep (ef : ExtFun) (ts : List Ty) (r : Ty) (k : Cont)
    (args : List Val) (m md : Mem) (v : Val)
    (h : externalCall ef ge.genv_genv.toSenv args m E0 v md) :
    Run (.Callstate (.External ef ts r cc_default) args k m) (.Returnstate v k md) :=
  Steps.one (Step.external_function _ _ _ _ _ _ _ _ _ _ h)

def left : Stmt → Stmt
  | .Ssequence a _ => a
  | _ => .Sskip

def right : Stmt → Stmt
  | .Ssequence _ b => b
  | _ => .Sskip

def body : Stmt → Stmt
  | .Sloop a _ => a
  | _ => .Sskip

def incr : Stmt → Stmt
  | .Sloop _ b => b
  | _ => .Sskip

theorem tempGet (t : TempEnv) (i j : Ident) (v : Val) :
    (t.set i v).get j = if i = j then some v else t.get j := by
  split
  · next h => subst j; exact PTree.gss _ _ _
  · next h => exact PTree.gso _ _ _ _ h

theorem unsigned_word (n : Nat) (h : n < 2^64) :
    (BitVec.ofNat 64 n).toNat = n := by simp [Nat.mod_eq_of_lt h]

theorem offset_unsigned (n : Nat) (h : n < 2^64) :
    Ptrofs.unsigned (BitVec.ofNat 64 n) = (n : Int) := by
  change ((BitVec.ofNat 64 n).toNat : Int) = _
  rw [unsigned_word n h]

theorem add_word (a b : Nat) :
    BitVec.ofNat 64 a + BitVec.ofNat 64 b = BitVec.ofNat 64 (a + b) :=
  (BitVec.ofNat_add a b).symm

theorem add_ptr (m : Mem) (b : Block) (o i : Nat) :
    Cop.semBinaryOperation ge.genv_cenv .Oadd (ptr b o) cstr (word i) tulong m =
      some (ptr b (o + i)) := by
  change some (Val.Vptr b
    (Ptrofs.add (BitVec.ofNat 64 o) (Ptrofs.mul 1 (Ptrofs.of_int64 (BitVec.ofNat 64 i))))) = _
  have hc : Ptrofs.of_int64 (BitVec.ofNat 64 i) = BitVec.ofNat 64 i := by
    change BitVec.ofInt 64 ((BitVec.ofNat 64 i).toNat : Int) = _
    rw [BitVec.ofInt_natCast, BitVec.ofNat_toNat, BitVec.setWidth_eq]
  rw [hc]
  have hmul : Ptrofs.mul 1 (BitVec.ofNat 64 i) = BitVec.ofNat 64 i :=
    BitVec.one_mul (x := BitVec.ofNat 64 i)
  rw [hmul]
  exact congrArg (fun off : BitVec 64 => some (Val.Vptr b off)) (add_word o i)

theorem long_lt (m : Mem) (a b : Nat) (ha : a < 2^64) (hb : b < 2^64) :
    Cop.semBinaryOperation ge.genv_cenv .Olt (word a) tulong (word b) tulong m =
      some (Val.ofBool (decide (a < b))) := by
  change some (Val.ofBool (decide ((BitVec.ofNat 64 a).toNat < (BitVec.ofNat 64 b).toNat))) = _
  rw [unsigned_word a ha, unsigned_word b hb]

theorem long_eq (m : Mem) (a b : Nat) (ha : a < 2^64) (hb : b < 2^64) :
    Cop.semBinaryOperation ge.genv_cenv .Oeq (word a) tulong (word b) tulong m =
      some (Val.ofBool (decide (a = b))) := by
  change some (Val.ofBool ((BitVec.ofNat 64 a) == (BitVec.ofNat 64 b))) = _
  congr 2
  apply Bool.eq_iff_iff.mpr
  simp only [beq_iff_eq, decide_eq_true_eq]
  rw [← BitVec.toNat_inj, unsigned_word a ha, unsigned_word b hb]

theorem long_gt_one (m : Mem) (a : Nat) (ha : a < 2^64) :
    Cop.semBinaryOperation ge.genv_cenv .Ogt (word a) tulong (.Vint 1#32) tint m =
      some (Val.ofBool (decide (1 < a))) := long_lt m 1 a (by decide) ha

theorem long_gt_zero (m : Mem) (a : Nat) (ha : a < 2^64) :
    Cop.semBinaryOperation ge.genv_cenv .Ogt (word a) tulong (.Vint 0#32) tint m =
      some (Val.ofBool (decide (0 < a))) := long_lt m 0 a (by decide) ha

theorem long_bool (m : Mem) (n : Nat) (h : n < 2^64) :
    Cop.boolVal (word n) tulong m = some (decide (n ≠ 0)) := by
  change some (!(BitVec.ofNat 64 n == 0#64)) = _
  have hn := unsigned_word n h
  by_cases hz : n = 0
  · subst n; rfl
  · have hm : BitVec.ofNat 64 n ≠ 0#64 := by
      intro e
      rw [e] at hn
      exact hz hn.symm
    simp [hm, hz]

theorem byte_nat (x : UInt8) : (byte x).toNat = x.toNat := by
  simp

theorem byte_cmp (x : UInt8) (n : Nat) (hn : n < 2^32) :
    (byte x == BitVec.ofNat 32 n) = decide (x.toNat = n) := by
  apply Bool.eq_iff_iff.mpr
  simp [← BitVec.toNat_inj, Nat.mod_eq_of_lt hn]

theorem byte_eq (m : Mem) (x : UInt8) (n : Nat) (hn : n < 2^32) :
    Cop.semBinaryOperation ge.genv_cenv .Oeq (bv x) tuchar (.Vint (BitVec.ofNat 32 n)) tint m =
      some (Val.ofBool (decide (x.toNat = n))) := by
  change some (Val.ofBool (byte x == BitVec.ofNat 32 n)) = _
  rw [byte_cmp x n hn]

theorem byte_ne (m : Mem) (x : UInt8) (n : Nat) (hn : n < 2^32) :
    Cop.semBinaryOperation ge.genv_cenv .One (bv x) tuchar (.Vint (BitVec.ofNat 32 n)) tint m =
      some (Val.ofBool (decide (x.toNat ≠ n))) := by
  change some (Val.ofBool (!(byte x == BitVec.ofNat 32 n))) = _
  rw [byte_cmp x n hn]
  rfl

theorem span_load {m : Mem} {b : Block} {o : Nat} {xs : List UInt8}
    (h : SpanAt m b o xs) (i : Nat) (hi : i < xs.length) :
    Mem.load .Mint8unsigned m b ((o + i : Nat) : Int) = some (bv xs[i]) := by
  have hx : Mem.loadbytes m b (o : Int) ((memBytes xs).length : Int) =
      some (memBytes xs) := by simpa [SpanAt, memBytes] using h
  rw [Int.natCast_add]
  have hget : (memBytes xs)[i]? = some (.Byte (BitVec.ofNat 8 xs[i].toNat)) := by
    simp [memBytes, List.getElem?_eq_getElem hi]
  have hd := load_byte_at m b _ _ hx i _ hget .Mint8unsigned rfl rfl
  have decode : ∀ x : BitVec 8,
      decodeVal .Mint8unsigned [.Byte x] = .Vint (x.zeroExtend 32) := by decide +kernel
  rw [decode] at hd
  exact hd

theorem span_drop {m : Mem} {b : Block} {o : Nat} {xs : List UInt8}
    (h : SpanAt m b o xs) (i : Nat) (hi : i ≤ xs.length) :
    SpanAt m b (o + i) (xs.drop i) := by
  have hx : Mem.loadbytes m b (o : Int) ((memBytes xs).length : Int) =
      some (memBytes xs) := by simpa [SpanAt, memBytes] using h
  have hd := loadbytes_drop hx i (by simpa [SpanAt, memBytes] using hi)
  simpa only [SpanAt, Int.natCast_add, List.length_drop, memBytes, List.length_map,
    List.map_drop] using hd

theorem span_take {m : Mem} {b : Block} {o : Nat} {xs : List UInt8}
    (h : SpanAt m b o xs) (i : Nat) (hi : i ≤ xs.length) :
    SpanAt m b o (xs.take i) := by
  have hx : Mem.loadbytes m b (o : Int) ((memBytes xs).length : Int) =
      some (memBytes xs) := by simpa [SpanAt, memBytes] using h
  have hd := loadbytes_take hx i (by simpa [SpanAt, memBytes] using hi)
  simpa [SpanAt, memBytes, List.map_take, Nat.min_eq_left hi] using hd

theorem digitCount_le (xs : List UInt8) : digitCount xs ≤ xs.length :=
  by
    induction xs with
    | nil => decide
    | cons x xs ih =>
      cases h : isDigit x.toNat <;> simp [digitCount, h] at * <;> omega

theorem digitCount_eq_length (xs : List UInt8) :
    digitCount xs = xs.length ↔ numeric (bytes xs) = true := by
  induction xs with
  | nil => decide
  | cons x xs ih =>
    simp only [digitCount, List.takeWhile_cons, List.map_cons, numeric,
      List.all_cons, Bool.and_eq_true, List.length_cons] at *
    cases isDigit x.toNat <;> simp [ih]

end SemVerParse
