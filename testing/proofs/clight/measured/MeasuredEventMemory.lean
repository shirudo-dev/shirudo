-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import MeasuredUnload
import MeasuredCopies

open CC Measured ShirudoClight
open CC.Integers (Ptrofs)
namespace MeasuredRefinement

set_option maxHeartbeats 4000000

theorem slot_base {m : Mem} {s a : Address} {i : Nat} (lay : Layout m s a) (hi : i < capacity) :
    U (baseOfs a.ofs i) = U a.ofs + (322 * i : Nat) :=
  base_offsets (by have := lay.entryBound; omega)

theorem slot_name {m : Mem} {s a : Address} {i : Nat} (lay : Layout m s a) (hi : i < capacity) :
    U (a.name i).ofs = U a.ofs + (322 * i : Nat) :=
  name_offsets (by have := lay.entryBound; omega)

theorem slot_payload {m : Mem} {s a : Address} {i : Nat} (lay : Layout m s a) (hi : i < capacity) :
    U (a.payload i).ofs = U a.ofs + (322 * i : Nat) + 257 :=
  payload_offsets (by have := lay.entryBound; omega)

theorem layout_after_bytes {m m' : Mem} {s a : Address} {ofs : _root_.Int} {raw : List MemVal}
    (lay : Layout m s a) (h : Mem.storebytes m a.block ofs raw = some m') : Layout m' s a where
  separated := lay.separated
  setBound := lay.setBound
  entryBound := lay.entryBound
  countWrite := by
    unfold Mem.validAccess
    rw [storebytes_preserves_permissions h]
    exact lay.countWrite
  arrayWrite := (storebytes_preserves_permissions h _ _ _ _ _).trans lay.arrayWrite

theorem array_write {m : Mem} {s a : Address} {i : Nat} {ofs : _root_.Int} {bytes : List MemVal}
    (lay : Layout m s a) (hi : i < capacity)
    (hlo : U (baseOfs a.ofs i) ≤ ofs)
    (hhi : ofs + (bytes.length : _root_.Int) ≤ U (baseOfs a.ofs i) + 322) :
    ∃ m', Mem.storebytes m a.block ofs bytes = some m' := by
  apply Mem.storebytes_isSome
  have bo := slot_base lay hi
  have bot : (U a.ofs : _root_.Int) ≤ U (baseOfs a.ofs i) := by
    rw [bo]
    change (a.ofs.toNat : _root_.Int) ≤ (a.ofs.toNat : _root_.Int) + (322 * i : Nat)
    omega
  have top : (U (baseOfs a.ofs i) : _root_.Int) + 322 ≤ U a.ofs + (322 * capacity : Nat) := by
    rw [bo]
    change (a.ofs.toNat : _root_.Int) + (322 * i : Nat) + 322 ≤
      (a.ofs.toNat : _root_.Int) + (322 * capacity : Nat)
    omega
  exact rangePerm_subrange lay.arrayWrite (Int.le_trans bot hlo) (Int.le_trans hhi top)

theorem array_read {m : Mem} {s a : Address} {i : Nat}
    (lay : Layout m s a) (hi : i < capacity) :
    ∃ raw, raw.length = 322 ∧ Mem.loadbytes m a.block (U (baseOfs a.ofs i)) 322 = some raw := by
  have bo := slot_base lay hi
  have bot : (U a.ofs : _root_.Int) ≤ U (baseOfs a.ofs i) := by
    rw [bo]
    change (a.ofs.toNat : _root_.Int) ≤ (a.ofs.toNat : _root_.Int) + (322 * i : Nat)
    omega
  have top : (U (baseOfs a.ofs i) : _root_.Int) + 322 ≤ U a.ofs + (322 * capacity : Nat) := by
    rw [bo]
    change (a.ofs.toNat : _root_.Int) + (322 * i : Nat) + 322 ≤
      (a.ofs.toNat : _root_.Int) + (322 * capacity : Nat)
    omega
  have hw := rangePerm_subrange lay.arrayWrite bot top
  have hr := Mem.rangePerm_implies hw (by decide : permOrder .Writable .Readable = true)
  rw [Mem.loadbytes_result hr]
  refine ⟨_, ?_, rfl⟩
  have aux (n : Nat) (ofs : _root_.Int) (c : ZMap MemVal) : (Mem.getN n ofs c).length = n := by
    induction n generalizing ofs with
    | zero => rfl
    | succ n ih => simp [Mem.getN, ih]
  exact aux 322 _ _

theorem other_block_string {m m' : Mem} {a p : Address} {ofs : _root_.Int} {raw : List MemVal}
    {xs : List UInt8} (h : Mem.storebytes m a.block ofs raw = some m')
    (sep : p.block ≠ a.block) : p.string m' xs ↔ p.string m xs := by
  unfold Address.string CStringAt
  rw [loadbytes_storebytes_other h _ _ _ sep]

theorem name_copy_exists {m : Mem} {s a : Address} {i : Nat}
    (lay : Layout m s a) (hi : i < capacity) (xs : List UInt8) :
    ∃ m', Mem.storebytes m a.block (U (a.name i).ofs) (copied xs 257) = some m' := by
  have hlen : (copied xs 257).length ≤ 257 := by
    simp only [copied, memBytes, List.length_map, List.length_append, List.length_take,
      List.length_singleton]
    omega
  apply array_write lay hi
  · rw [slot_name lay hi, slot_base lay hi]; exact Int.le_refl _
  · rw [slot_name lay hi, slot_base lay hi]; omega

theorem payload_copy_exists {m : Mem} {s a : Address} {i : Nat}
    (lay : Layout m s a) (hi : i < capacity) (xs : List UInt8) :
    ∃ m', Mem.storebytes m a.block (U (a.payload i).ofs) (copied xs 65) = some m' := by
  have hlen : (copied xs 65).length ≤ 65 := by
    simp only [copied, memBytes, List.length_map, List.length_append, List.length_take,
      List.length_singleton]
    omega
  apply array_write lay hi
  · rw [slot_payload lay hi, slot_base lay hi]
    change (a.ofs.toNat : _root_.Int) + (322 * i : Nat) ≤
      (a.ofs.toNat : _root_.Int) + (322 * i : Nat) + 257
    omega
  · rw [slot_payload lay hi, slot_base lay hi]
    change (a.ofs.toNat : _root_.Int) + (322 * i : Nat) + 257 + (copied xs 65).length ≤
      (a.ofs.toNat : _root_.Int) + (322 * i : Nat) + 322
    omega

/-- Any store inside one struct leaves the abstract fields in other
structs byte-for-byte unchanged. -/
theorem other_slot_string {m m' : Mem} {s a : Address} {i j : Nat} {ofs : _root_.Int}
    {raw : List MemVal} {xs : List UInt8}
    (lay : Layout m s a) (hi : i < capacity) (hj : j < capacity) (hne : j ≠ i)
    (hw : Mem.storebytes m a.block ofs raw = some m')
    (hlo : U (baseOfs a.ofs i) ≤ ofs)
    (hhi : ofs + (raw.length : _root_.Int) ≤ U (baseOfs a.ofs i) + 322)
    (field : Address) (hb : field.block = a.block)
    (hfl : U (baseOfs a.ofs j) ≤ U field.ofs)
    (hfh : U field.ofs + (xs.length + 1 : Nat) ≤ U (baseOfs a.ofs j) + 322) :
    field.string m' xs ↔ field.string m xs := by
  have hw' : Mem.storebytes m field.block ofs raw = some m' := by rw [hb]; exact hw
  apply storebytes_preserves_string hw'
  rw [slot_base lay hi] at hlo hhi
  rw [slot_base lay hj] at hfl hfh
  change (a.ofs.toNat : _root_.Int) + (322 * i : Nat) ≤ ofs at hlo
  change ofs + (raw.length : _root_.Int) ≤ (a.ofs.toNat : _root_.Int) + (322 * i : Nat) + 322 at hhi
  change (a.ofs.toNat : _root_.Int) + (322 * j : Nat) ≤ (field.ofs.toNat : _root_.Int) at hfl
  change (field.ofs.toNat : _root_.Int) + (xs.length + 1 : Nat) ≤
    (a.ofs.toNat : _root_.Int) + (322 * j : Nat) + 322 at hfh
  change (field.ofs.toNat : _root_.Int) + (xs.length + 1 : Nat) ≤ ofs ∨
    ofs + (raw.length : _root_.Int) ≤ (field.ofs.toNat : _root_.Int)
  by_cases hh : j < i
  · left; omega
  · right; omega

theorem other_slot_fields {m m' : Mem} {s a : Address} {i j : Nat} {ofs : _root_.Int}
    {raw : List MemVal} {e : Entry}
    (lay : Layout m s a) (hi : i < capacity) (hj : j < capacity) (hne : j ≠ i)
    (hw : Mem.storebytes m a.block ofs raw = some m')
    (hlo : U (baseOfs a.ofs i) ≤ ofs)
    (hhi : ofs + (raw.length : _root_.Int) ≤ U (baseOfs a.ofs i) + 322)
    (hfit : EntryFits e) :
    (((a.name j).string m' e.name) ↔ ((a.name j).string m e.name)) ∧
    (((a.payload j).string m' e.payloadHex) ↔ ((a.payload j).string m e.payloadHex)) := by
  obtain ⟨hn, hp⟩ := hfit
  change e.name.length ≤ 256 at hn
  change e.payloadHex.length ≤ 64 at hp
  constructor
  · apply other_slot_string lay hi hj hne hw hlo hhi (a.name j) rfl
    · rw [slot_base lay hj, slot_name lay hj]; exact Int.le_refl _
    · rw [slot_base lay hj, slot_name lay hj]
      change (a.ofs.toNat : _root_.Int) + (322 * j : Nat) + (e.name.length + 1 : Nat) ≤
        (a.ofs.toNat : _root_.Int) + (322 * j : Nat) + 322
      omega
  · apply other_slot_string lay hi hj hne hw hlo hhi (a.payload j) rfl
    · rw [slot_base lay hj, slot_payload lay hj]
      change (a.ofs.toNat : _root_.Int) + (322 * j : Nat) ≤
        (a.ofs.toNat : _root_.Int) + (322 * j : Nat) + 257
      omega
    · rw [slot_base lay hj, slot_payload lay hj]
      change (a.ofs.toNat : _root_.Int) + (322 * j : Nat) + 257 + (e.payloadHex.length + 1 : Nat) ≤
        (a.ofs.toNat : _root_.Int) + (322 * j : Nat) + 322
      omega

private theorem window {m : Mem} {b : Block} {ofs : _root_.Int}
    {raw : List MemVal} (hr : Mem.loadbytes m b ofs (raw.length : _root_.Int) = some raw)
    (i n : Nat) (hi : i + n ≤ raw.length) :
    Mem.loadbytes m b (ofs + i) (n : _root_.Int) = some ((raw.drop i).take n) := by
  have hload := loadbytes_drop hr i (by omega)
  have hd : (raw.drop i).length = raw.length - i := List.length_drop
  rw [← hd] at hload
  exact loadbytes_take hload n (by omega)

theorem whole_copy_fields {m m' : Mem} {s a : Address} {src dst : Nat} {raw : List MemVal}
    {e : Entry} (lay : Layout m s a) (hs : src < capacity) (hd : dst < capacity)
    (hlen : raw.length = 322)
    (hr : Mem.loadbytes m a.block (U (baseOfs a.ofs src)) 322 = some raw)
    (hw : Mem.storebytes m a.block (U (baseOfs a.ofs dst)) raw = some m')
    (hn : (a.name src).string m e.name) (hp : (a.payload src).string m e.payloadHex)
    (fit : EntryFits e) :
    (a.name dst).string m' e.name ∧ (a.payload dst).string m' e.payloadHex := by
  have hww : Mem.rangePerm m a.block (U (baseOfs a.ofs dst))
      (U (baseOfs a.ofs dst) + raw.length) .Cur .Writable = true := by
    unfold Mem.storebytes at hw
    split at hw
    · assumption
    · contradiction
  have hread := Mem.rangePerm_implies hww (by decide : permOrder .Writable .Readable = true)
  have hread' := (storebytes_preserves_permissions hw _ _ _ .Cur .Readable).trans hread
  have hdst := Mem.loadbytes_storebytes_same hw hread'
  have hsrc : Mem.loadbytes m a.block (U (baseOfs a.ofs src)) (raw.length : _root_.Int) = some raw := by
    rw [hlen]; exact hr
  have eq1 : U (a.name src).ofs = U (baseOfs a.ofs src) + (0 : Nat) := by
    rw [slot_name lay hs, slot_base lay hs]; rfl
  have eq2 : U (a.name dst).ofs = U (baseOfs a.ofs dst) + (0 : Nat) := by
    rw [slot_name lay hd, slot_base lay hd]; rfl
  have eq3 : U (a.payload src).ofs = U (baseOfs a.ofs src) + (257 : Nat) := by
    rw [slot_payload lay hs, slot_base lay hs]; rfl
  have eq4 : U (a.payload dst).ofs = U (baseOfs a.ofs dst) + (257 : Nat) := by
    rw [slot_payload lay hd, slot_base lay hd]; rfl
  have a1 : 0 + (e.name.length + 1) ≤ raw.length := by
    have h := fit.1; change e.name.length ≤ 256 at h; omega
  have a2 : 257 + (e.payloadHex.length + 1) ≤ raw.length := by
    have h := fit.2; change e.payloadHex.length ≤ 64 at h; omega
  change CStringAt m a.block (U (a.name src).ofs) e.name at hn
  change CStringAt m a.block (U (a.payload src).ofs) e.payloadHex at hp
  constructor
  · refine ⟨hn.1, ?_⟩
    change Mem.loadbytes m' a.block (U (a.name dst).ofs) (e.name.length + 1 : Nat) = _
    rw [eq2]
    have step := hn.2
    rw [eq1] at step
    exact (window hdst 0 (e.name.length + 1) a1).trans ((window hsrc 0 (e.name.length + 1) a1).symm.trans step)
  · refine ⟨hp.1, ?_⟩
    change Mem.loadbytes m' a.block (U (a.payload dst).ofs) (e.payloadHex.length + 1 : Nat) = _
    rw [eq4]
    have step := hp.2
    rw [eq3] at step
    exact (window hdst 257 (e.payloadHex.length + 1) a2).trans ((window hsrc 257 (e.payloadHex.length + 1) a2).symm.trans step)

end MeasuredRefinement
