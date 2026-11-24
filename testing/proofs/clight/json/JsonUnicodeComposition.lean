-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import JsonEscapeComposition
import JsonSurrogateProof

open CC ShirudoClight Json_reader
open CC.Integers (Ptrofs)
open Shirudo.JsonString

namespace JsonRefinement

theorem input_byte_load {a : ReaderCall} {m : Mem} {pos j : Nat} {xs : List Byte} {byte : Byte}
    (h : InputAt a m pos xs) (hf : pos+xs.length < 2^64) (hb : xs[j]? = some byte) :
    Mem.load .Mint8unsigned m a.input (Ptrofs.unsigned (p (pos+j))) =
      some (.Vint (byteArg byte.toNat)) := by
  have hj : j < xs.length := by
    by_cases h : j < xs.length
    · exact h
    · simp [List.getElem?_eq_none (Nat.not_lt.mp h)] at hb
  have tail := h.drop j (Nat.le_of_lt hj)
  have hh : (xs.drop j)[0]? = some byte := by simpa only [List.getElem?_drop, Nat.add_zero] using hb
  cases hd : xs.drop j with
  | nil => simp [hd] at hh
  | cons b bs =>
    simp only [hd, List.getElem?_cons_zero, Option.some.injEq] at hh
    subst b
    rw [hd] at tail
    exact span_load_head tail (by omega)

theorem InputAt.take {a : ReaderCall} {m : Mem} {pos : Nat} {xs : List Byte}
    (h : InputAt a m pos xs) (n : Nat) (hn : n ≤ xs.length) :
    InputAt a m pos (xs.take n) := by
  have repr : Mem.loadbytes m a.input (pos : _root_.Int)
      ((xs.map MemVal.Byte).length : _root_.Int) = some (xs.map MemVal.Byte) := by
    simpa only [InputAt, List.length_map] using h
  have part := loadbytes_take repr n (by simpa using hn)
  simpa only [InputAt, List.length_take, Nat.min_eq_left hn, List.map_take] using part

theorem small_hex_offset (pos j : Nat) (hj : j < 2^31) :
    hexOffset (p pos) j = p (pos+j) := by
  have h : Integers.Int.signed (i j) = (j : _root_.Int) := i32_signed_repr j hj
  unfold hexOffset Ptrofs.of_ints
  change Integers.MI.signed (i j) = (j : _root_.Int) at h
  rw [h]
  change BitVec.ofInt 64 pos + BitVec.ofInt 64 j = BitVec.ofInt 64 ((pos+j : Nat) : _root_.Int)
  rw [← BitVec.ofInt_add, Int.natCast_add]

theorem digits_load {a : ReaderCall} {m : Mem} {pos : Nat} {xs : List Byte}
    (h : InputAt a m pos xs) (hf : pos+xs.length < 2^64) (h4 : xs.length = 4) :
    ∀ j c, (xs.map BitVec.toNat)[j]? = some c →
      Mem.load .Mint8unsigned m a.input (Ptrofs.unsigned (hexOffset (p pos) j)) =
        some (.Vint (byteArg c)) := by
  intro j c hx
  rw [List.getElem?_map] at hx
  cases read : xs[j]? with
  | none => simp [read] at hx
  | some byte =>
    simp only [read, Option.map_some, Option.some.injEq] at hx
    subst c
    have hj : j < 2^31 := by
      by_cases hn : j < xs.length
      · omega
      · simp [List.getElem?_eq_none (Nat.not_lt.mp hn)] at read
    rw [small_hex_offset pos j hj]
    exact input_byte_load h hf read

theorem four_head {α : Type} (xs : List α) (h : 4 ≤ xs.length) :
    ∃ a b c d tail, xs = a :: b :: c :: d :: tail := by
  rcases xs with _ | ⟨a, xs⟩
  · simp at h
  rcases xs with _ | ⟨b, xs⟩
  · simp at h
  rcases xs with _ | ⟨c, xs⟩
  · simp at h
  rcases xs with _ | ⟨d, xs⟩
  · simp at h
  exact ⟨a,b,c,d,xs,rfl⟩

theorem uCodePoint_short (xs : List Nat) (h : xs.length < 4) :
    uCodePoint xs = .error .inval := by
  rcases xs with _ | ⟨_, xs⟩
  · rfl
  rcases xs with _ | ⟨_, xs⟩
  · rfl
  rcases xs with _ | ⟨_, xs⟩
  · rfl
  rcases xs with _ | ⟨_, xs⟩
  · rfl
  simp at h
  omega

theorem point_bytes_bounded (cp : Nat) (hf : cp < 1114112) :
    ∀ c ∈ cpBytes cp, c < 256 := by
  have cont (x : Nat) : 128 ||| (x &&& 63) < 256 := by
    have hlo : x &&& 63 < 64 := by rw [and3f]; omega
    rw [or_low 128 _ (by decide) (by omega) hlo]
    omega
  unfold cpBytes
  by_cases h1 : cp < 128
  · simp [h1, show cp < 256 by omega]
  by_cases h2 : cp < 2048
  · have ht : cp >>> 6 < 32 := by rw [shr]; omega
    have tag : 192 ||| (cp >>> 6) < 256 := by
      rw [or_low 192 _ (by decide) (by omega) (by omega)]
      omega
    simp [h1, h2, tag, cont]
  by_cases h3 : cp < 65536
  · have ht : cp >>> 12 < 16 := by rw [shr]; omega
    have tag : 224 ||| (cp >>> 12) < 256 := by
      rw [or_low 224 _ (by decide) (by omega) (by omega)]
      omega
    simp [h1, h2, h3, tag, cont]
  · have ht : cp >>> 18 ≤ 4 := by rw [shr]; omega
    have tag : 240 ||| (cp >>> 18) < 256 := by
      rw [or_low 240 _ (by decide) (by omega) (by omega)]
      omega
    simp [h1, h2, h3, utf8Four, tag, cont]

theorem point_bytes_nonempty (cp : Nat) : 0 < (cpBytes cp).length := by
  unfold cpBytes
  split <;> try simp
  split <;> try simp
  split <;> simp [utf8Four]

/-- Interprets the exact sequence of Unicode stores as a decoded output prefix.
The input cursor has already reached the next unread byte. -/
theorem unicode_append (a : ReaderCall) (b : Block) (last : Nat)
    (loc : ReaderLocations a b) (out out' : List Nat) (xs : List Byte)
    (m mf : Mem) (t tf : TempEnv) (cp : Nat) (hf : cp < 1114112)
    (old : LiveReader a b last out xs m t) (hargs : RawArgs a tf)
    (he : emitCp (room a.dest a.cap) out cp = .ok out')
    (writes : Writes a.dest b 0 out.length (cpBytes cp) m mf) :
    LiveReader a b last out' xs mf tf := by
  rw [emitCp_eq] at he
  have heq := emitAll_eq _ _ _ _ he
  have hfit : ∀ db ofs, a.dest = some (db, ofs) → 0 < (cpBytes cp).length →
      out.length + (cpBytes cp).length < a.cap := by
    intro db ofs h _
    have result := emit_nonempty_fit he (point_bytes_nonempty cp) (by simp [room, h])
    rw [heq, List.length_append] at result
    exact result
  obtain ⟨outRead, frame, cur⟩ := emits_memory loc (point_bytes_bounded cp hf) hfit old.output writes
  rw [← heq] at outRead
  have lens : Mem.load .Mint64 mf b 0 = some (.Vlong (w out'.length)) := by
    have hlen :
        ∀ (n : Nat) (bs : List Nat) (m mf : Mem),
          Mem.load .Mint64 m b 0 = some (.Vlong (w n)) →
          Writes a.dest b 0 n bs m mf →
          Mem.load .Mint64 mf b 0 = some (.Vlong (w (n+bs.length))) := by
      intro n bs m mf h wr
      induction wr with
      | nil => simpa using h
      | @cons n x tail m md m' mf hd hl wr ih =>
        have ans := ih (Mem.load_store_same hl)
        rw [List.length_cons, show n+(tail.length+1) = n+1+tail.length by omega]
        exact ans
    rw [heq, List.length_append]
    exact hlen _ _ _ _ old.outLength writes
  have nxt := old.advance frame 0 (Nat.zero_le _) (by simp [cur, old.positions.1])
    lens outRead (old.outputFits.emitAll he) hargs
  exact nxt

theorem LiveReader.skip {a : ReaderCall} {b : Block} {last : Nat} {out : List Nat}
    {xs : List Byte} {m mf : Mem} {t tf : TempEnv}
    (loc : ReaderLocations a b) (old : LiveReader a b last out xs m t)
    (n : Nat) (hn : n ≤ xs.length) (hargs : RawArgs a tf)
    (hstore : storeCursor a m (cursorIndex last xs+n) = some mf) :
    LiveReader a b last out (xs.drop n) mf tf := by
  have length' := (Mem.load_store_other hstore .Mint64 b 0
    (.inl loc.buffers.lengthContext)).trans old.outLength
  exact old.advance (cursor_store_frame loc hstore) n hn
    (Mem.load_store_same hstore) length'
    (cursor_store_preserves_output loc hstore old.output) old.outputFits hargs

def highPoint (hi : Nat) (tail : List Nat) : Except Err (Nat × List Nat) :=
  match tail with
  | p0 :: p1 :: a :: b :: c :: d :: rest =>
    if p0 ≠ backslash ∨ p1 ≠ 0x75 then .error .inval
    else match hex4 [a,b,c,d] with
      | none => .error .inval
      | some lo =>
        if 0xdc00 ≤ lo ∧ lo ≤ 0xdfff then .ok (joinedPoint hi lo, rest)
        else .error .inval
  | _ => .error .inval

def highUnicodeBranch (r : Room) (out : List Nat) (hi : Nat) (tail : List Nat) : ReaderBranch :=
  match highPoint hi tail with
  | .error e => .error e
  | .ok (cp, rest) =>
    match emitCp r out cp with
    | .error e => .error e
    | .ok result => .again result rest

def HighUnicodeHandler (a : ReaderCall) (b : Block) (last : Nat) : Prop :=
  ∀ out tail m t hi, LiveReader a b last out tail m t →
    t.get _cp = some (.Vint (i hi)) → 55296 ≤ hi → hi ≤ 56319 →
    BranchOutcome a b last (atHigh m b t)
      (highUnicodeBranch (room a.dest a.cap) out hi (tail.map BitVec.toNat))

end JsonRefinement
