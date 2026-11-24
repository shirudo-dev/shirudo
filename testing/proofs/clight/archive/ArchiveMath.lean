-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import ArchiveSupport

open CC ShirudoClight
open CC.Integers (Ptrofs)
namespace ArchiveRefinement

set_option maxRecDepth 8192
set_option maxHeartbeats 2000000

theorem bytes_injective {xs ys : List UInt8} (h : bytes xs = bytes ys) : xs = ys := by
  have he := congrArg (List.map UInt8.ofNat) h
  simpa [bytes, List.map_map, Function.comp_def] using he

theorem byte_pred (c : UInt8) :
    Shirudo.ArchivePath.notSlash c.toNat = notSlash c := by
  have finite : ∀ k : Fin 256, Shirudo.ArchivePath.notSlash (UInt8.ofNat k.val).toNat =
      notSlash (UInt8.ofNat k.val) := by decide +kernel
  simpa using finite ⟨c.toNat, c.toBitVec.isLt⟩

theorem bytes_comp (xs : List UInt8) :
    (bytes xs).takeWhile Shirudo.ArchivePath.notSlash = bytes (comp xs) := by
  induction xs with
  | nil => rfl
  | cons b bs ih =>
    simp only [bytes, List.map_cons, List.takeWhile_cons, byte_pred]
    cases h : notSlash b <;> simp_all [bytes]

theorem bytes_remain (xs : List UInt8) :
    (bytes xs).dropWhile Shirudo.ArchivePath.notSlash = bytes (remain xs) := by
  induction xs with
  | nil => rfl
  | cons b bs ih =>
    simp only [bytes, List.map_cons, List.dropWhile_cons, byte_pred]
    cases h : notSlash b <;> simp_all [bytes]

theorem relation_comp (xs : List UInt8) :
    Shirudo.ArchivePath.bad (bytes (comp xs)) =
      (comp xs == [] || comp xs == [dot] || comp xs == [dot,dot]) := by
  have eq (ys : List UInt8) : (bytes (comp xs) == bytes ys) = (comp xs == ys) := by
    by_cases h : comp xs = ys
    · simp [h]
    · have h' : bytes (comp xs) ≠ bytes ys := fun e => h (bytes_injective e)
      rw [beq_eq_false_iff_ne.mpr h', beq_eq_false_iff_ne.mpr h]
  change ((bytes (comp xs) == bytes []) || (bytes (comp xs) == bytes [dot]) ||
    (bytes (comp xs) == bytes [dot,dot])) = _
  rw [eq, eq, eq]

theorem split_comp (xs : List UInt8) : comp xs ++ remain xs = xs :=
  List.takeWhile_append_dropWhile

theorem comp_take (xs : List UInt8) : xs.take (comp xs).length = comp xs := by
  calc
    _ = (comp xs ++ remain xs).take (comp xs).length := congrArg (List.take _) (split_comp xs).symm
    _ = _ := List.take_left

theorem remain_drop (xs : List UInt8) : xs.drop (comp xs).length = remain xs := by
  calc
    _ = (comp xs ++ remain xs).drop (comp xs).length := congrArg (List.drop _) (split_comp xs).symm
    _ = _ := List.drop_left

theorem remain_empty {xs : List UInt8} (h : remain xs = []) :
    comp xs = xs := by simpa [h] using split_comp xs

theorem remain_first {xs : List UInt8} {c : UInt8} {tail : List UInt8}
    (h : remain xs = c :: tail) : c = slash := by
  have he := List.head_dropWhile_not notSlash (l := xs) (by simp [h])
  simp [h, notSlash] at he
  exact he

theorem comp_lt {xs : List UInt8} {tail : List UInt8}
    (h : remain xs = slash :: tail) : (comp xs).length < xs.length := by
  have e := congrArg List.length (split_comp xs)
  simp only [h, List.length_append, List.length_cons] at e
  omega

theorem add_split (a : Ptrofs) (n : Nat) : ptrAdd (ptrAdd a n) 1 = ptrAdd a (n+1) := by
  let av : BitVec 64 := a
  change av + BitVec.ofNat 64 n + BitVec.ofNat 64 1 = av + BitVec.ofNat 64 (n+1)
  rw [BitVec.ofNat_add, BitVec.add_assoc]

theorem mul_one (a : Ptrofs) : Ptrofs.mul (Ptrofs.repr 1) a = a := by
  let av : BitVec 64 := a
  change (1#64) * av = av
  exact BitVec.one_mul av

theorem len_ptr (m : Mem) (b : Block) (a : Ptrofs) (n : Nat) :
    Cop.semBinaryOperation ge.genv_cenv .Osub (.Vptr b (ptrAdd a n)) (tptr tuchar)
      (.Vptr b a) (tptr tuchar) m = some (.Vlong (size n)) := by
  change (if b = b then some (Val.Vlong (Integers.MI.divs
    (Ptrofs.sub (ptrAdd a n) a) (Ptrofs.repr 1))) else none) = _
  rw [ite_eq_left rfl]
  let av : BitVec 64 := a
  change some (Val.Vlong (((av + size n) - av).sdiv 1#64)) = _
  rw [BitVec.sdiv_one, BitVec.add_comm av, BitVec.add_sub_cancel]

theorem size_ne (n i : Nat) (hn : n < 2^64) (hi : i < 2^64) (hne : n ≠ i) :
    size n ≠ size i := by
  intro e
  have h := congrArg BitVec.toNat e
  simp only [size, BitVec.toNat_ofNat, Nat.mod_eq_of_lt hn, Nat.mod_eq_of_lt hi] at h
  exact hne h

end ArchiveRefinement
