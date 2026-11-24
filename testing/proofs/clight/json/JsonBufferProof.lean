-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import JsonRawProof
import ByteStoreSupport

open CC ShirudoClight Json_reader
open CC.Integers (Ptrofs)
open Shirudo.JsonString

namespace JsonRefinement

def outputOffset (ofs : Ptrofs) (n : Nat) : _root_.Int :=
  Ptrofs.unsigned (Ptrofs.add ofs (Ptrofs.of_int64 (w n)))

def OutputAt (a : ReaderCall) (m : Mem) (out : List Nat) : Prop :=
  ∀ db ofs, a.dest = some (db, ofs) → ∀ j byte, out[j]? = some byte →
    Mem.load .Mint8unsigned m db (outputOffset ofs j) = some (.Vint (byteArg byte))

def OutputRange (a : ReaderCall) : Prop :=
  ∀ db ofs, a.dest = some (db, ofs) → ofs.toNat + a.cap ≤ 2^64

theorem output_offset (ofs : Ptrofs) (n : Nat) (h : ofs.toNat+n < 2^64) :
    outputOffset ofs n = Ptrofs.unsigned ofs + n := by
  change (((ofs + Ptrofs.of_int64 (w n)).toNat : Nat) : _root_.Int) = _
  have hn : n < 18446744073709551616 := by omega
  have hof : (Ptrofs.of_int64 (w n)).toNat = n := by
    change (BitVec.ofInt 64 ((w n).toNat : _root_.Int)).toNat = n
    rw [u64_toNat_repr, Nat.mod_eq_of_lt hn, BitVec.toNat_ofInt]
    omega
  rw [BitVec.toNat_add, hof]
  change (((ofs.toNat + n) % 2^64 : Nat) : _root_.Int) = _
  rw [Nat.mod_eq_of_lt h]
  exact Int.natCast_add _ _


theorem loadbytes_store_frame {m mf : Mem} {b : Block} {ofs : _root_.Int}
    {chunk : Chunk} {v : Val} (hs : Mem.store chunk m b ofs v = some mf)
    (other : Block) (start count : _root_.Int) (hne : other ≠ b) :
    Mem.loadbytes mf other start count = Mem.loadbytes m other start count := by
  unfold Mem.loadbytes
  rw [Mem.rangePerm_store_eq hs, Mem.store_contents hs, PMap.gso _ _ _ _ hne.symm]

theorem destination_loadbytes_frame {dst : Option (Block × Ptrofs)} {m mf : Mem}
    {n c : Nat} (h : storeDest dst m n c = some mf)
    (b : Block) (ofs count : _root_.Int) (hne : ∀ db dofs, dst = some (db, dofs) → b ≠ db) :
    Mem.loadbytes mf b ofs count = Mem.loadbytes m b ofs count := by
  cases dst with
  | none => cases h; rfl
  | some dest =>
    rcases dest with ⟨db, dofs⟩
    exact loadbytes_store_frame h b ofs count (hne db dofs rfl)

theorem output_load_frame {a : ReaderCall} {m mf : Mem} {out : List Nat}
    (hr : OutputAt a m out)
    (hs : ∀ db ofs, a.dest = some (db, ofs) → ∀ j,
      Mem.load .Mint8unsigned mf db (outputOffset ofs j) =
        Mem.load .Mint8unsigned m db (outputOffset ofs j)) :
    OutputAt a mf out :=
  fun db ofs hd j byte hj => (hs db ofs hd j).trans (hr db ofs hd j byte hj)

theorem output_other_store {a : ReaderCall} {m mf : Mem} {out : List Nat} {b : Block}
    {ofs : _root_.Int} {chunk : Chunk} {v : Val}
    (hr : OutputAt a m out) (hs : Mem.store chunk m b ofs v = some mf)
    (hne : ∀ db dofs, a.dest = some (db, dofs) → db ≠ b) : OutputAt a mf out :=
  output_load_frame hr (fun db dofs hd j => Mem.load_store_other hs .Mint8unsigned db (outputOffset dofs j) (.inl (hne db dofs hd)))

private theorem dest_byte_readback (c : Nat) (hc : c < 256) :
    Val.loadResult .Mint8unsigned (.Vint (Integers.Int.zero_ext 8 (Integers.Int.zero_ext 8 (i c)))) =
      .Vint (byteArg c) := by
  have h : ∀ c : Fin 256,
      Val.loadResult .Mint8unsigned (.Vint (Integers.Int.zero_ext 8 (Integers.Int.zero_ext 8 (i c.val)))) =
        .Vint (byteArg c.val) := by decide +kernel
  exact h ⟨c, hc⟩

theorem output_append_after_store {a : ReaderCall} {m mf : Mem} {out : List Nat} {byte : Nat}
    (range : OutputRange a) (hroom : ∀ db ofs, a.dest = some (db, ofs) → out.length < a.cap)
    (hc : byte < 256) (hs : storeDest a.dest m out.length byte = some mf)
    (old : OutputAt a m out) : OutputAt a mf (out ++ [byte]) := by
  intro db ofs hd j x hx
  rw [hd] at hs
  have hs' : Mem.store .Mint8unsigned m db (outputOffset ofs out.length)
      (.Vint (Integers.Int.zero_ext 8 (Integers.Int.zero_ext 8 (i byte)))) = some mf := hs
  have hfit := range db ofs hd
  have hr := hroom db ofs hd
  by_cases hj : j < out.length
  · have hload := old db ofs hd j x (by rwa [List.getElem?_append_left hj] at hx)
    have hbefore : outputOffset ofs j + 1 ≤ outputOffset ofs out.length := by
      rw [output_offset ofs j (by omega), output_offset ofs out.length (by omega)]
      omega
    exact (Mem.load_store_other hs' _ _ _ (.inr (.inl hbefore))).trans hload
  · have heq : j = out.length := by
      have hlt : j < (out ++ [byte]).length := by
        by_cases yes : j < (out ++ [byte]).length
        · exact yes
        · simp only [List.getElem?_eq_none (Nat.not_lt.mp yes), reduceCtorEq] at hx
      simp only [List.length_append, List.length_cons, List.length_nil, Nat.zero_add] at hlt
      omega
    subst j
    rw [List.getElem?_append_right (Nat.le_refl _), Nat.sub_self] at hx
    have heq := Option.some.inj hx
    subst x
    exact (Mem.load_store_same hs').trans (congrArg some (dest_byte_readback byte hc))

structure ReaderLocations (a : ReaderCall) (b : Block) : Prop where
  buffers : RawLocations a b
  fields : Ptrofs.unsigned a.contextOffset + 8 = Ptrofs.unsigned (endOffset a)
  output : OutputRange a

structure StoreFrame (a : ReaderCall) (m mf : Mem) : Prop where
  access : mf.access = m.access
  source : ∀ ofs count, Mem.loadbytes mf a.input ofs count = Mem.loadbytes m a.input ofs count
  endField : Mem.load .Mint64 mf a.context (Ptrofs.unsigned (endOffset a)) =
    Mem.load .Mint64 m a.context (Ptrofs.unsigned (endOffset a))

theorem StoreFrame.refl (a : ReaderCall) (m : Mem) : StoreFrame a m m :=
  ⟨rfl, fun _ _ => rfl, rfl⟩

theorem StoreFrame.trans {a : ReaderCall} {m m' mf : Mem}
    (left : StoreFrame a m m') (right : StoreFrame a m' mf) : StoreFrame a m mf :=
  ⟨right.access.trans left.access, fun x n => (right.source x n).trans (left.source x n),
    right.endField.trans left.endField⟩

theorem cursor_store_frame {a : ReaderCall} {b : Block} {m mf : Mem} {pos : Nat}
    (loc : ReaderLocations a b) (h : storeCursor a m pos = some mf) : StoreFrame a m mf := by
  have hs : Mem.store .Mint64 m a.context (Ptrofs.unsigned a.contextOffset)
      (ptr a pos) = some mf := h
  exact ⟨Mem.store_access hs, fun ofs count =>
    loadbytes_store_frame hs _ ofs count loc.buffers.inputContext,
    Mem.load_store_other hs _ _ _ (.inr (.inr (Int.le_of_eq loc.fields)))⟩

theorem cursor_store_preserves_output {a : ReaderCall} {b : Block} {m mf : Mem} {pos : Nat}
    {out : List Nat} (loc : ReaderLocations a b) (h : storeCursor a m pos = some mf)
    (hout : OutputAt a m out) : OutputAt a mf out :=
  output_other_store hout h (fun db ofs hd => (loc.buffers.destination db ofs hd).2.1.symm)

theorem destination_store_frame {a : ReaderCall} {b : Block} {m mf : Mem} {n byte : Nat}
    (loc : ReaderLocations a b) (h : storeDest a.dest m n byte = some mf) : StoreFrame a m mf :=
  ⟨raw_dest_access h, fun ofs count => destination_loadbytes_frame h _ ofs count
      (fun db dofs hd => (loc.buffers.destination db dofs hd).1),
    raw_dest_load h _ _ _ (fun db ofs hd => (loc.buffers.destination db ofs hd).2.1)⟩

theorem length_store_frame {a : ReaderCall} {b : Block} {m mf : Mem} {n : Nat}
    (loc : ReaderLocations a b) (h : storeLen m b 0 n = some mf) : StoreFrame a m mf := by
  have hs : Mem.store .Mint64 m b 0 (.Vlong (w n)) = some mf := h
  exact ⟨Mem.store_access hs, fun ofs count =>
    loadbytes_store_frame hs _ ofs count loc.buffers.inputLength,
    Mem.load_store_other hs _ _ _ (.inl loc.buffers.lengthContext.symm)⟩

theorem output_step {a : ReaderCall} {b : Block} {m m₁ mf : Mem} {out : List Nat} {c : Nat}
    (loc : ReaderLocations a b) (hfit : ∀ db ofs, a.dest = some (db, ofs) → out.length < a.cap)
    (hc : c < 256) (hd : storeDest a.dest m out.length c = some m₁)
    (hl : storeLen m₁ b 0 (out.length+1) = some mf) (old : OutputAt a m out) :
    OutputAt a mf (out ++ [c]) := by
  have h := output_append_after_store loc.output hfit hc hd old
  exact output_other_store h hl (fun db ofs he => (loc.buffers.destination db ofs he).2.2.symm)

theorem writers_preserve_cursor {a : ReaderCall} {b : Block} {m m₁ mf : Mem} {n n' c : Nat}
    (loc : ReaderLocations a b) (hd : storeDest a.dest m n c = some m₁)
    (hl : storeLen m₁ b 0 n' = some mf) :
    Mem.load .Mint64 mf a.context (Ptrofs.unsigned a.contextOffset) =
      Mem.load .Mint64 m a.context (Ptrofs.unsigned a.contextOffset) :=
  (Mem.load_store_other hl _ _ _ (.inl loc.buffers.lengthContext.symm)).trans
    (raw_dest_load hd _ _ _ (fun db ofs he => (loc.buffers.destination db ofs he).2.1))

theorem emit_out_fit {r : Room} {out result bytes : List Nat}
    (oldFit : r.dst = true → 0 < r.cap → out.length < r.cap)
    (hr : emitAll r out bytes = .ok result) :
    r.dst = true → 0 < r.cap → result.length < r.cap := by
  induction bytes generalizing out with
  | nil =>
    have eq := emitAll_eq _ [] _ _ hr
    simpa [eq] using oldFit
  | cons c cs ih =>
    simp only [emitAll] at hr
    cases he : emit r out c with
    | error err => rw [he] at hr; contradiction
    | ok next =>
      rw [he] at hr
      apply ih (out := next) ?_ hr
      intro dst _
      have he' := he
      unfold emit at he'
      split at he'
      · contradiction
      · split at he'
        · contradiction
        · rename_i guard
          have fit : out.length+1 < r.cap := by
            by_cases h : r.cap ≤ out.length+1
            · exact (guard ⟨dst, h⟩).elim
            · omega
          rw [emit_eq _ _ _ _ he]
          simpa using fit

theorem emits_memory {a : ReaderCall} {b : Block} {m mf : Mem} {out bytes : List Nat}
    (loc : ReaderLocations a b) (hbytes : ∀ c ∈ bytes, c < 256)
    (hfit : ∀ db ofs, a.dest = some (db, ofs) → 0 < bytes.length →
      out.length+bytes.length < a.cap)
    (old : OutputAt a m out)
    (writes : Writes a.dest b 0 out.length bytes m mf) :
    OutputAt a mf (out ++ bytes) ∧ StoreFrame a m mf ∧
      Mem.load .Mint64 mf a.context (Ptrofs.unsigned a.contextOffset) =
        Mem.load .Mint64 m a.context (Ptrofs.unsigned a.contextOffset) := by
  induction bytes generalizing out m mf with
  | nil =>
    cases writes
    exact ⟨by simpa using old, StoreFrame.refl _ _, rfl⟩
  | cons byte tail ih =>
    cases writes with
    | cons hd hl writes =>
      have hnear : ∀ db ofs, a.dest = some (db, ofs) → out.length < a.cap := by
        intro db ofs h
        have := hfit db ofs h (by simp)
        omega
      have hout₁ := output_step loc hnear (hbytes _ List.mem_cons_self) hd hl old
      have hN : (out ++ [byte]).length = out.length+1 := by simp
      have hfit' : ∀ db ofs, a.dest = some (db, ofs) → 0 < tail.length →
          (out ++ [byte]).length+tail.length < a.cap := by
        intro db ofs he _
        have := hfit db ofs he (by simp)
        simp only [hN, List.length_cons] at *
        omega
      have hbytes' : ∀ c ∈ tail, c < 256 := fun c hc => hbytes c (List.mem_cons_of_mem _ hc)
      have hworks := ih hbytes' hfit' hout₁ (by rw [hN]; exact writes)
      obtain ⟨outFrame, frame, cur⟩ := hworks
      refine ⟨by simpa [List.append_assoc] using outFrame, ?_, ?_⟩
      · exact ((destination_store_frame loc hd).trans (length_store_frame loc hl)).trans frame
      · exact cur.trans (writers_preserve_cursor loc hd hl)

theorem raw_writes_memory {a : ReaderCall} {b : Block} {m mf : Mem} {pos : Nat}
    {out : List Nat} {bytes : List Byte}
    (loc : ReaderLocations a b)
    (hfit : ∀ db ofs, a.dest = some (db, ofs) → 0 < bytes.length →
      out.length+bytes.length < a.cap)
    (old : OutputAt a m out)
    (writes : RawWrites a b pos out.length bytes m mf) :
    OutputAt a mf (out ++ bytes.map BitVec.toNat) ∧ StoreFrame a m mf := by
  induction bytes generalizing out pos m mf with
  | nil =>
    cases writes
    exact ⟨by simpa using old, StoreFrame.refl _ _⟩
  | cons byte tail ih =>
    cases writes with
    | cons hp hd hl writes =>
      have hnear : ∀ db ofs, a.dest = some (db, ofs) → out.length < a.cap := by
        intro db ofs h
        have := hfit db ofs h (by simp)
        omega
      have before := cursor_store_preserves_output loc hp old
      have after := output_step loc hnear byte.isLt hd hl before
      have hN : (out ++ [byte.toNat]).length = out.length+1 := by simp
      have hfit' : ∀ db ofs, a.dest = some (db, ofs) → 0 < tail.length →
          (out ++ [byte.toNat]).length+tail.length < a.cap := by
        intro db ofs h _
        have := hfit db ofs h (by simp)
        simp only [hN, List.length_cons] at *
        omega
      obtain ⟨output, frame⟩ := ih hfit' after (by rw [hN]; exact writes)
      refine ⟨by simpa [List.append_assoc] using output, ?_⟩
      exact (((cursor_store_frame loc hp).trans (destination_store_frame loc hd)).trans
        (length_store_frame loc hl)).trans frame

theorem emit_max {r : Room} {out result bytes : List Nat} (old : out.length ≤ r.max)
    (h : emitAll r out bytes = .ok result) : result.length ≤ r.max := by
  induction bytes generalizing out with
  | nil =>
    have eq := emitAll_eq _ [] _ _ h
    simpa [eq] using old
  | cons c cs ih =>
    simp only [emitAll] at h
    cases he : emit r out c with
    | error err => rw [he] at h; contradiction
    | ok next =>
      rw [he] at h
      apply ih (out := next) ?_ h
      have he' := he
      unfold emit at he'
      split at he'
      · contradiction
      · rename_i guard
        rw [emit_eq _ _ _ _ he]
        simp
        omega

theorem emit_nonempty_fit {r : Room} {out result bytes : List Nat}
    (h : emitAll r out bytes = .ok result) (hn : 0 < bytes.length) (hd : r.dst = true) :
    result.length < r.cap := by
  cases bytes with
  | nil => simp at hn
  | cons c cs =>
    simp only [emitAll] at h
    cases he : emit r out c with
    | error err => rw [he] at h; contradiction
    | ok next =>
      rw [he] at h
      have hs := he
      unfold emit at hs
      split at hs
      · contradiction
      · split at hs
        · contradiction
        · rename_i guard
          have hp : next.length < r.cap := by
            rw [emit_eq _ _ _ _ he]
            simp only [List.length_append, List.length_cons, List.length_nil, Nat.zero_add]
            by_cases le : r.cap ≤ out.length+1
            · exact (guard ⟨hd, le⟩).elim
            · omega
          exact emit_out_fit (fun _ _ => hp) h hd (by omega)

end JsonRefinement
