-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import RefinementSupport

open CC
open CC.Integers (Ptrofs)
namespace ShirudoClight

theorem getN_drop (c : ZMap MemVal) (ofs : _root_.Int) (n i : Nat) (h : i ≤ n) :
    (Mem.getN n ofs c).drop i = Mem.getN (n - i) (ofs + i) c := by
  induction i generalizing n ofs with
  | zero => simp
  | succ i ih =>
    cases n with
    | zero => omega
    | succ n =>
      simp only [Mem.getN, List.drop_succ_cons, Nat.succ_sub_succ_eq_sub]
      rw [ih (ofs + 1) n (by omega)]
      rw [show ofs + 1 + (i : _root_.Int) = ofs + (Nat.succ i : Nat) by omega]

theorem loadbytes_drop {m : Mem} {b : Block} {ofs : _root_.Int} {xs : List MemVal}
    (hm : Mem.loadbytes m b ofs (xs.length : _root_.Int) = some xs)
    (i : Nat) (hi : i ≤ xs.length) :
    Mem.loadbytes m b (ofs + i) ((xs.length - i : Nat) : _root_.Int) =
      some (xs.drop i) := by
  have hr := loadbytes_range hm
  have hd : Mem.rangePerm m b (ofs + i) (ofs + i + ((xs.length - i : Nat) : _root_.Int))
      .Cur .Readable = true := by
    apply Mem.rangePerm_intro
    intro pos hlo hhi
    exact Mem.rangePerm_perm m b ofs (ofs + xs.length) .Cur .Readable hr pos
      (by omega) (by omega)
  rw [Mem.loadbytes_result hr] at hm
  have hs : Mem.getN xs.length ofs (PMap.get b m.contents) = xs :=
    Option.some.inj (by simpa using hm)
  have hdrop := getN_drop (PMap.get b m.contents) ofs xs.length i hi
  rw [hs] at hdrop
  rw [Mem.loadbytes_result hd]
  simpa using congrArg some hdrop.symm

/-- Exact bytes of an initialized NUL-terminated C string in memory. -/
def CStringAt (m : Mem) (b : Block) (ofs : _root_.Int) (xs : List UInt8) : Prop :=
  0 ∉ xs ∧ Mem.loadbytes m b ofs ((xs.length + 1 : Nat) : _root_.Int) =
    some (memBytes (xs ++ [0]))

theorem cstring_load {m : Mem} {b : Block} {ofs : _root_.Int} {xs : List UInt8}
    (hs : CStringAt m b ofs xs) (i : Nat) (hi : i ≤ xs.length)
    (chunk : Chunk) (sz : sizeChunkNat chunk = 1) (align : alignChunk chunk = 1) :
    Mem.load chunk m b (ofs + i) =
      some (decodeVal chunk [(.Byte (BitVec.ofNat 8 (xs[i]?.getD 0).toNat))]) := by
  have hx : Mem.loadbytes m b ofs ((memBytes (xs ++ [0])).length : _root_.Int) =
      some (memBytes (xs ++ [0])) := by simpa [memBytes] using hs.2
  apply load_byte_at m b ofs _ hx i _ _ chunk sz align
  simp only [memBytes, List.getElem?_map]
  by_cases hlt : i < xs.length
  · rw [List.getElem?_append_left hlt, List.getElem?_eq_getElem hlt]
    rfl
  · have he : i = xs.length := by omega
    subst i
    rw [List.getElem?_append_right (Nat.le_refl _), Nat.sub_self,
      List.getElem?_eq_none (Nat.le_refl _)]
    rfl

theorem cstring_valid_pointer {m : Mem} {b : Block} {ofs : Ptrofs} {xs : List UInt8}
    (hs : CStringAt m b (Ptrofs.unsigned ofs) xs)
    (i : Nat) (hi : i ≤ xs.length) :
    Mem.validPointer m b (Ptrofs.unsigned ofs + i) = true := by
  have hx : Mem.loadbytes m b (Ptrofs.unsigned ofs)
      ((memBytes (xs ++ [0])).length : _root_.Int) = some (memBytes (xs ++ [0])) := by
    simpa [memBytes] using hs.2
  have hl : i < (memBytes (xs ++ [0])).length := by simp [memBytes]; omega
  unfold Mem.validPointer
  exact Mem.perm_implies (readable_at m b _ _ hx i hl) (by decide)

end ShirudoClight
