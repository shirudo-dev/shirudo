-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import PinExec

open CC ShirudoClight Pin_codec
open CC.Integers (Ptrofs)
namespace PinRefinement

set_option maxRecDepth 8192
set_option maxHeartbeats 3000000

def Input (m : Mem) (a : Buffers) (i : Nat) (xs : List UInt8) : Prop :=
  (0 ∉ xs) ∧ ∀ k, k ≤ xs.length → readAt m a (i+k) (xs[k]?.getD 0)

def Writable (m : Mem) (a : Buffers) : Prop :=
  ∀ j : Nat, j < a.cap → Mem.perm m a.outB (offset a.outOfs j) .Cur .Writable = true

structure Limits (a : Buffers) (n : Nat) : Prop where
  cap : a.cap < 2^64
  inp : a.inOfs.toNat + n < 2^64
  out : a.outOfs.toNat + a.cap ≤ 2^64
  disj : a.outB ≠ a.inB ∨ Ptrofs.unsigned a.outOfs + a.cap ≤ Ptrofs.unsigned a.inOfs ∨
    Ptrofs.unsigned a.inOfs + (n : Int) + 1 ≤ Ptrofs.unsigned a.outOfs

theorem access_point {m : Mem} {a : Buffers} (h : Writable m a) (j : Nat) (hj : j < a.cap) :
    Mem.validAccess m .Mint8unsigned a.outB (offset a.outOfs j) .Writable = true := by
  have hperm : Mem.rangePerm m a.outB (offset a.outOfs j) (offset a.outOfs j + 1) .Cur .Writable = true := by
    apply Mem.rangePerm_intro
    intro ofs lo hi
    have eq : ofs = offset a.outOfs j := by omega
    rw [eq]
    exact h j hj
  simp only [Mem.validAccess, alignChunk, sizeChunk, hperm, Int.emod_one, beq_self_eq_true, Bool.and_true]

theorem write_exists {m : Mem} {a : Buffers} (h : Writable m a) (j : Nat)
    (hj : j < a.cap) (x : UInt8) : ∃ m', writeAt m m' a j x := by
  change ∃ m', Mem.store .Mint8unsigned m a.outB (offset a.outOfs j) (chr x) = some m'
  simp only [Mem.store, access_point h j hj, ite_true, Option.some.injEq]
  exact ⟨_, rfl⟩

theorem write_preserves_writable {m m' : Mem} {a : Buffers} {j : Nat} {x : UInt8}
    (h : Writable m a) (hw : writeAt m m' a j x) : Writable m' a := by
  intro k hk
  rw [Mem.perm_store hw]
  exact h k hk

theorem add_ofs (o : Ptrofs) (i : Nat) (h : o.toNat + i < 2^64) :
    offset o i = Ptrofs.unsigned o + i :=
  ptrofs_add_unsigned o i h

theorem write_disjoint_load {m m' : Mem} {a : Buffers} {n i j : Nat} {x : UInt8}
    (lim : Limits a n) (hi : i ≤ n) (hj : j < a.cap) (hw : writeAt m m' a j x) :
    Mem.load .Mint8unsigned m' a.inB (offset a.inOfs i) =
      Mem.load .Mint8unsigned m a.inB (offset a.inOfs i) := by
  apply Mem.load_store_other hw
  have hia := add_ofs a.inOfs i (by have := lim.inp; omega)
  have hja := add_ofs a.outOfs j (by have := lim.out; omega)
  rcases lim.disj with h | h | h
  · exact Or.inl (Ne.symm h)
  · right; right
    change offset a.outOfs j + 1 ≤ offset a.inOfs i
    rw [hja, hia]
    exact Int.le_trans (by rw [Int.add_assoc]; exact Int.add_le_add_left (by omega : (j : Int) + 1 ≤ (a.cap : Int)) _)
      (Int.le_trans h (Int.le_add_of_nonneg_right (Int.natCast_nonneg i)))
  · right; left
    change offset a.inOfs i + 1 ≤ offset a.outOfs j
    rw [hia, hja]
    exact Int.le_trans (by exact Int.add_le_add_right (Int.add_le_add_left (by omega : (i : Int) ≤ (n : Int)) _) 1)
      (Int.le_trans h (Int.le_add_of_nonneg_right (Int.natCast_nonneg j)))

theorem write_preserves_input {m m' : Mem} {a : Buffers} {n i j : Nat} {xs : List UInt8}
    {x : UInt8} (lim : Limits a n) (hi : i+xs.length ≤ n)
    (inp : Input m a i xs) (hj : j < a.cap) (hw : writeAt m m' a j x) : Input m' a i xs := by
  refine ⟨inp.1, fun k hk => ?_⟩
  change Mem.load .Mint8unsigned m' a.inB (offset a.inOfs (i+k)) = _
  rw [write_disjoint_load lim (by omega) hj hw]
  exact inp.2 k hk

theorem input_head {m : Mem} {a : Buffers} {i : Nat} {x : UInt8} {xs : List UInt8}
    (h : Input m a i (x::xs)) : readAt m a i x := by
  simpa using h.2 0 (by simp)

theorem input_tail {m : Mem} {a : Buffers} {i : Nat} {x : UInt8} {xs : List UInt8}
    (h : Input m a i (x::xs)) : Input m a (i+1) xs := by
  refine ⟨fun h0 => h.1 (List.mem_cons_of_mem _ h0), fun k hk => ?_⟩
  have h' := h.2 (k+1) (by simp only [List.length_cons]; omega)
  simpa only [List.getElem?_cons_succ, Nat.add_assoc, Nat.add_comm 1 k] using h'

theorem input_empty {m : Mem} {a : Buffers} {i : Nat} (h : Input m a i []) :
    readAt m a i 0 := by
  simpa using h.2 0 (by simp)

theorem input_start {m : Mem} {a : Buffers} {xs : List UInt8}
    (lim : Limits a xs.length) (h : CStringAt m a.inB (Ptrofs.unsigned a.inOfs) xs) :
    Input m a 0 xs := by
  refine ⟨h.1, fun k hk => ?_⟩
  simp only [Nat.zero_add]
  change Mem.load .Mint8unsigned m a.inB (offset a.inOfs k) = _
  rw [add_ofs _ _ (by have := lim.inp; omega), cstring_load h k hk .Mint8unsigned rfl rfl, char_eq]

theorem output_valid {m : Mem} {a : Buffers} (hw : Writable m a) (hp : 0 < a.cap) :
    Mem.validPointer m a.outB (Ptrofs.unsigned a.outOfs) = true := by
  have hh := hw 0 hp
  rw [add_ofs _ _ (by exact Nat.add_zero _ ▸ ptrofs_toNat_lt a.outOfs), Int.ofNat_zero, Int.add_zero] at hh
  exact Mem.perm_implies hh (by decide)

structure Image (m₀ m : Mem) (a : Buffers) (written : List Nat) : Prop where
  access : m.access = m₀.access
  next : m.nextblock = m₀.nextblock
  contents : PMap.get a.outB m.contents =
    Mem.setN (memBytes (written.map UInt8.ofNat)) (Ptrofs.unsigned a.outOfs)
      (PMap.get a.outB m₀.contents)
  others : ∀ b, b ≠ a.outB → PMap.get b m.contents = PMap.get b m₀.contents

theorem Image.empty (m : Mem) (a : Buffers) : Image m m a [] := ⟨rfl,rfl,rfl,fun _ _ => rfl⟩

theorem Image.add {m₀ m m' : Mem} {a : Buffers} {written : List Nat} {x : UInt8}
    (h : Image m₀ m a written) (of : a.outOfs.toNat + written.length < 2^64)
    (hw : writeAt m m' a written.length x) : Image m₀ m' a (written ++ [x.toNat]) := by
  refine ⟨(Mem.store_access hw).trans h.access, (Mem.store_nextblock hw).trans h.next, ?_, ?_⟩
  · rw [Mem.store_contents hw, PMap.gss, h.contents, char_store_bits, add_ofs _ _ of]
    have app := mem_setN_append (memBytes (written.map UInt8.ofNat))
      [.Byte (BitVec.ofNat 8 x.toNat)] (Ptrofs.unsigned a.outOfs) (PMap.get a.outB m₀.contents)
    simpa [memBytes, List.map_append] using app
  · intro b hb
    rw [Mem.store_contents hw, PMap.gso _ _ _ _ (Ne.symm hb), h.others b hb]

theorem Image.readback {m₀ m : Mem} {a : Buffers} {out : List Nat}
    (h : Image m₀ m a out) (lim : a.outOfs.toNat + a.cap ≤ 2^64)
    (hw : Writable m a) (hlen : out.length ≤ a.cap) :
    Mem.loadbytes m a.outB (Ptrofs.unsigned a.outOfs) (out.length : Int) =
      some (memBytes (out.map UInt8.ofNat)) := by
  have hp : Mem.rangePerm m a.outB (Ptrofs.unsigned a.outOfs)
      (Ptrofs.unsigned a.outOfs + out.length) .Cur .Writable = true := by
    apply Mem.rangePerm_intro
    intro off hlo hhi
    let j := (off-Ptrofs.unsigned a.outOfs).toNat
    have he : off = Ptrofs.unsigned a.outOfs + (j : _root_.Int) := by dsimp [j]; omega
    have hj : j < a.cap := by dsimp [j]; omega
    rw [he, ← add_ofs _ _ (by omega)]
    exact hw j hj
  have hr := Mem.rangePerm_implies hp (show permOrder .Writable .Readable = true by decide)
  rw [Mem.loadbytes_result hr, h.contents, Int.toNat_natCast]
  have hh := Mem.getN_setN_same (memBytes (out.map UInt8.ofNat)) (Ptrofs.unsigned a.outOfs)
    (PMap.get a.outB m₀.contents)
  simpa [memBytes] using congrArg some hh

end PinRefinement
