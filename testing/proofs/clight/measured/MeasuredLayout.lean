-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import MeasuredLookup
import BufferSupport

open CC Measured ShirudoClight
open CC.Integers (Ptrofs)
namespace MeasuredRefinement

abbrev capacity : Nat := Shirudo.Measured.measuredMax
def baseOfs (o : Ptrofs) (i : Nat) : Ptrofs :=
  Ptrofs.add o (Ptrofs.mul (Ptrofs.repr 322) (Ptrofs.of_int64 (w i)))
abbrev U := Ptrofs.unsigned

/-- Owned, writable storage with the measured-set and entries in distinct
memory blocks. The offsets let the caller place either at any aligned
location in its block without wrapping. -/
structure Layout (m : Mem) (s a : Address) : Prop where
  separated : s.block ≠ a.block
  setBound : s.ofs.toNat + 16 ≤ 2^64
  entryBound : a.ofs.toNat + 322 * capacity ≤ 2^64
  countWrite : Mem.validAccess m .Mint64 s.block (U (cexpr s.ofs)) .Writable = true
  arrayWrite : Mem.rangePerm m a.block (U a.ofs) (U a.ofs + (322 * capacity : Nat)) .Cur .Writable = true

/-- Only the two NUL-terminated fields are abstracted. Letter contents and
bytes past either terminating NUL can be arbitrary. -/
def EntryFits (e : Entry) : Prop :=
  e.name.length ≤ Shirudo.Measured.nameMax ∧ e.payloadHex.length ≤ Shirudo.Measured.payloadHexMax

def StoreCount (m m' : Mem) (s : Address) (n : Nat) : Prop :=
  Mem.store .Mint64 m s.block (U (cexpr s.ofs)) (N n) = some m'

private theorem add_const_unsigned (ofs : Ptrofs) (d : Nat) (h : ofs.toNat + d < 2^64) :
    U (Ptrofs.add ofs (BitVec.ofNat 64 d)) = U ofs + (d : _root_.Int) := by
  have hd : d < 2^64 := by omega
  let ov : BitVec 64 := ofs
  change (((ov + BitVec.ofNat 64 d).toNat : Nat) : _root_.Int) =
    (ofs.toNat : _root_.Int) + (d : _root_.Int)
  have h' : ov.toNat + d < 2^64 := h
  rw [BitVec.toNat_add, BitVec.toNat_ofNat, Nat.mod_eq_of_lt hd, Nat.mod_eq_of_lt h', Int.natCast_add]
  rfl

theorem eexpr_identity (o : Ptrofs) : U (eexpr o) = U o := by
  have ho := BitVec.add_zero (show BitVec 64 from o)
  exact congrArg U ho

theorem count_offset {o : Ptrofs} (h : o.toNat + 16 ≤ 2^64) :
    U (cexpr o) = U o + 8 := add_const_unsigned o 8 (by omega)

private theorem encodedIndex (i : Nat) : Ptrofs.of_int64 (w i) = BitVec.ofNat 64 i := by
  change BitVec.ofInt 64 ((BitVec.ofNat 64 i).toNat : _root_.Int) = _
  apply BitVec.eq_of_toNat_eq
  simp only [BitVec.toNat_ofInt]
  have h := (BitVec.ofNat 64 i).isLt
  omega

theorem base_offsets {o : Ptrofs} {i : Nat} (h : o.toNat + 322 * i < 2^64) :
    U (baseOfs o i) = U o + (322 * i : Nat) := by
  have hi : i < 2^64 := by omega
  unfold baseOfs
  rw [encodedIndex]
  change U (Ptrofs.add o ((BitVec.ofNat 64 322) * (BitVec.ofNat 64 i))) = _
  rw [← BitVec.ofNat_mul]
  exact add_const_unsigned o (322 * i) h

theorem name_offsets {o : Ptrofs} {i : Nat} (h : o.toNat + 322 * i < 2^64) :
    U (nameOfs o i) = U o + (322 * i : Nat) := by
  change U (Ptrofs.add (baseOfs o i) (Ptrofs.repr 0)) = _
  exact (eexpr_identity _).trans (base_offsets h)

theorem payload_offsets {o : Ptrofs} {i : Nat} (h : o.toNat + 322 * i + 257 < 2^64) :
    U (payloadOfs o i) = U o + (322 * i : Nat) + 257 := by
  have hb := base_offsets (o := o) (i := i) (by omega)
  have hb' : (((baseOfs o i).toNat : Nat) : _root_.Int) = (o.toNat : _root_.Int) + (322 * i : Nat) := hb
  change U (Ptrofs.add (baseOfs o i) (Ptrofs.repr 257)) = _
  have hstep := add_const_unsigned (baseOfs o i) 257 (by omega)
  exact hstep.trans (congrArg (fun x => x + 257) hb)

theorem store_count_exists {m : Mem} {s a : Address} (layout : Layout m s a) (n : Nat) :
    ∃ m', StoreCount m m' s n := by
  unfold StoreCount Mem.store
  rw [layout.countWrite]
  exact ⟨_, rfl⟩

theorem store_count_reads {m m' : Mem} {s : Address} {n : Nat} (hs : StoreCount m m' s n) :
    Mem.load .Mint64 m' s.block (U (cexpr s.ofs)) = some (N n) := Mem.load_store_same hs

theorem store_count_ptr {m m' : Mem} {s : Address} {n : Nat}
    (hfit : s.ofs.toNat + 16 ≤ 2^64) (hs : StoreCount m m' s n) :
    Mem.load .Mint64 m' s.block (U (eexpr s.ofs)) =
      Mem.load .Mint64 m s.block (U (eexpr s.ofs)) := by
  apply Mem.load_store_other hs
  right; left
  rw [eexpr_identity, count_offset hfit]
  exact Int.le_refl _

theorem store_count_string {m m' : Mem} {s a : Address} {n : Nat}
    {xs : List UInt8} (hs : StoreCount m m' s n) (hsep : a.block ≠ s.block) :
    a.string m' xs ↔ a.string m xs := by
  have eq :
      Mem.loadbytes m' a.block (U a.ofs) (xs.length + 1 : Nat) =
      Mem.loadbytes m a.block (U a.ofs) (xs.length + 1 : Nat) := by
    unfold Mem.loadbytes
    rw [Mem.rangePerm_store_eq hs, Mem.store_contents hs, PMap.gso _ _ _ _ hsep.symm]
  unfold Address.string CStringAt
  rw [eq]

theorem count_store_layout {m m' : Mem} {s a : Address} {n : Nat}
    (layout : Layout m s a) (hs : StoreCount m m' s n) : Layout m' s a where
  separated := layout.separated
  setBound := layout.setBound
  entryBound := layout.entryBound
  countWrite := (Mem.validAccess_store_eq hs _ _ _ _).trans layout.countWrite
  arrayWrite := (Mem.rangePerm_store_eq hs _ _ _ _ _).trans layout.arrayWrite

theorem count_store_retains {m m' : Mem} {s a : Address} {es : List Entry} {n : Nat}
    (layout : Layout m s a) (hr : Reading m s a es) (hs : StoreCount m m' s n) :
    Mem.load .Mint64 m' s.block (U (eexpr s.ofs)) = some a.val ∧
    (∀ i (hi : i < es.length), (a.name i).string m' es[i].name) ∧
    (∀ i (hi : i < es.length), (a.payload i).string m' es[i].payloadHex) := by
  exact ⟨(store_count_ptr layout.setBound hs).trans hr.ptr,
    fun i hi => (store_count_string (a := a.name i) hs layout.separated.symm).mpr (hr.name i hi),
    fun i hi => (store_count_string (a := a.payload i) hs layout.separated.symm).mpr (hr.payload i hi)⟩

theorem load_storebytes_other_block {m m' : Mem} {b b' : Block} {ofs ofs' : _root_.Int}
    {xs : List MemVal} (hs : Mem.storebytes m b ofs xs = some m') (hb : b' ≠ b)
    (c : Chunk) :
    Mem.load c m' b' ofs' = Mem.load c m b' ofs' := by
  unfold Mem.load Mem.validAccess
  rw [storebytes_preserves_permissions hs, Mem.storebytes_contents hs, PMap.gso _ _ _ _ hb.symm]

theorem loadbytes_storebytes_disjoint {m m' : Mem} {b : Block} {ofs ofs' : _root_.Int}
    {xs : List MemVal} (hs : Mem.storebytes m b ofs xs = some m') (n : Nat)
    (hdisj : ofs' + (n : _root_.Int) ≤ ofs ∨ ofs + (xs.length : _root_.Int) ≤ ofs') :
    Mem.loadbytes m' b ofs' n = Mem.loadbytes m b ofs' n := by
  unfold Mem.loadbytes
  rw [storebytes_preserves_permissions hs, Mem.storebytes_contents hs, PMap.gss]
  have h := Mem.getN_setN_outside xs n ofs ofs' (PMap.get b m.contents) hdisj
  rw [Int.toNat_natCast, h]

theorem storebytes_preserves_string {m m' : Mem} {p : Address} {ofs : _root_.Int}
    {xs : List MemVal} (hs : Mem.storebytes m p.block ofs xs = some m')
    {name : List UInt8}
    (hdisj : U p.ofs + (name.length + 1 : Nat) ≤ ofs ∨ ofs + (xs.length : Nat) ≤ U p.ofs) :
    p.string m' name ↔ p.string m name := by
  unfold Address.string CStringAt
  rw [loadbytes_storebytes_disjoint hs _ hdisj]

theorem storebytes_result_string {m m' : Mem} {p : Address} {xs : List UInt8}
    (hzero : 0 ∉ xs)
    (hs : Mem.storebytes m p.block (U p.ofs) (memBytes (xs ++ [0])) = some m') :
    p.string m' xs := by
  have hlen : (memBytes (xs ++ [0])).length = xs.length + 1 := by simp [memBytes]
  have hw : Mem.rangePerm m p.block (U p.ofs) (U p.ofs + (memBytes (xs ++ [0])).length)
      .Cur .Writable = true := by
    unfold Mem.storebytes at hs
    split at hs
    · assumption
    · contradiction
  have hr := Mem.rangePerm_implies hw (by decide : permOrder .Writable .Readable = true)
  have hp := (storebytes_preserves_permissions hs _ _ _ .Cur .Readable).trans hr
  have got := Mem.loadbytes_storebytes_same hs hp
  rw [hlen] at got
  exact ⟨hzero, got⟩

end MeasuredRefinement
