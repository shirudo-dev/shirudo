-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import JsonLoopProof
import TerminationSupport

open CC ShirudoClight Json_reader
open CC.Integers (Ptrofs)
open Shirudo.JsonString

namespace JsonRefinement

/-- The source and optional output are caller-owned and are disjoint
from the parser context and its fresh stack length cell. -/
structure ReaderPrecondition (a : ReaderCall) (m : Mem) (xs : List Byte) : Prop where
  pointers : ReaderBuffers a m (a.start+xs.length)
  input : InputAt a m a.start xs
  fits : a.start + xs.length < 2^64
  lengthFits : xs.length < 2^63
  destination : OutputRange a
  separate : ∀ db ofs, a.dest = some (db, ofs) → a.input ≠ db
  writable : ∀ j, j < a.cap → destWritable a.dest m j

theorem ReaderPrecondition.locations {a : ReaderCall} {m : Mem} {xs : List Byte}
    (h : ReaderPrecondition a m xs) : ReaderLocations a m.nextblock :=
  ⟨⟨h.pointers.inputSeparate, h.pointers.contextFresh.symm, h.pointers.inputFresh,
    fun b ofs hd => ⟨h.separate b ofs hd, (h.pointers.destSeparate b ofs hd).symm,
      (h.pointers.destFresh b ofs hd).symm⟩⟩,
    h.pointers.fieldSeparate, h.destination⟩

def ReaderReturn (a : ReaderCall) (last : Nat) (source : State)
    (result : Except Err (List Nat × List Nat)) : Prop :=
  match result with
  | .error err => ∃ mf, run source (.Returnstate (.Vint (errno err)) .Kstop mf)
  | .ok (out, rest) => ∃ mf, run source (.Returnstate (.Vint 0) .Kstop mf) ∧
      Mem.load .Mint64 mf a.context (Ptrofs.unsigned a.contextOffset) =
        some (ptr a (last-rest.length)) ∧ OutputAt a mf (out ++ [0])

theorem ReaderReturn.prepend {a : ReaderCall} {last : Nat} {s s' : State}
    {res : Except Err (List Nat × List Nat)} (pre : run s s') (h : ReaderReturn a last s' res) :
    ReaderReturn a last s res := by
  cases res with
  | error err =>
    obtain ⟨m, done⟩ := h
    exact ⟨m, pre.trans done⟩
  | ok pair =>
    rcases pair with ⟨out, rest⟩
    obtain ⟨m, done, cur, bytes⟩ := h
    exact ⟨m, pre.trans done, cur, bytes⟩

private theorem close_preserves_output (a : ReaderCall) (b : Block) (m : Mem) (out : List Nat)
    (loc : ReaderLocations a b) (h : OutputAt a m out) :
    OutputAt a (Mem.uncheckedFree m b 0 8) out := by
  apply output_load_frame h
  intro db ofs hd j
  exact Mem.load_free_other m b 0 8 .Mint8unsigned db
    (loc.buffers.destination db ofs hd).2.2.symm (outputOffset ofs j)

theorem finish_model (a : ReaderCall) (b : Block) (last : Nat)
    (loc : ReaderLocations a b) (hcap : a.cap < 2^64)
    (out : List Nat) (xs : List Byte) (m : Mem) (t : TempEnv)
    (old : LiveReader a b last out xs m t) :
    ReaderReturn a last (atFinish m b t)
      (if a.dest.isSome = true ∧ a.cap = 0 then .error .noSpace
        else .ok (out, xs.map BitVec.toNat)) := by
  have current : Mem.load .Mint64 (Mem.uncheckedFree m b 0 8) a.context
      (Ptrofs.unsigned a.contextOffset) = some (ptr a (cursorIndex last xs)) :=
    (Mem.load_free_other m b 0 8 .Mint64 a.context loc.buffers.lengthContext.symm _).trans
      old.positions.1
  cases hd : a.dest with
  | none =>
    have dest : t.get _dst = some (.Vlong 0) := old.args.dst.trans (by rw [hd]; rfl)
    simp only [Option.isSome_none, Bool.false_eq_true, false_and, ite_false]
    refine ⟨_, finish_count_only m b t dest (Mem.free_isSome old.access.stack), ?_, ?_⟩
    · simpa only [List.length_map, cursorIndex] using current
    · intro db ofs h
      rw [hd] at h
      contradiction
  | some dbPtr =>
    rcases dbPtr with ⟨db, ofs⟩
    have dest : t.get _dst = some (.Vptr db ofs) := old.args.dst.trans (by rw [hd]; rfl)
    have valid : destValid (some (db, ofs)) m := by rw [← hd]; exact old.access.destination
    by_cases hz : a.cap = 0
    · have cap : t.get _cap = some (.Vlong 0) := old.args.cap.trans (by rw [hz]; rfl)
      simp only [Option.isSome_some, true_and, hz, ite_true]
      exact ⟨_, finish_cap_zero m b db ofs t dest cap valid (Mem.free_isSome old.access.stack)⟩
    · have hc : 0 < a.cap := by omega
      have fit : out.length < a.cap := old.outputFits.capacity (by simp [hd]) hc
      have writable := old.access.writable out.length fit
      rw [hd] at writable
      have ha : Mem.validAccess m .Mint8unsigned db (outputOffset ofs out.length) .Writable = true := writable
      obtain ⟨md, hw⟩ : ∃ m', Mem.store .Mint8unsigned m db (outputOffset ofs out.length) (.Vint 0) =
          some m' := by simp [Mem.store, ha]
      have hstore : storeDest (some (db, ofs)) m out.length 0 = some md := hw
      have hs : storeDest a.dest m out.length 0 = some md := by rw [hd]; exact hstore
      have frame := destination_store_frame loc hs
      have done := finish_nul m md b db ofs t a.cap out.length hcap hc dest old.args.cap valid
        old.outLength hstore (Mem.free_isSome (old.access.frame frame.access).stack)
      have read := raw_dest_load hs .Mint64 a.context (Ptrofs.unsigned a.contextOffset)
        (fun db ofs he => (loc.buffers.destination db ofs he).2.1)
      have out' := output_append_after_store loc.output
        (fun _ _ _ => fit) (by decide : 0 < 256) hs old.output
      simp only [Option.isSome_some, true_and, hz, ite_false]
      refine ⟨_, done, ?_, close_preserves_output a b md (out ++ [0]) loc out'⟩
      rw [Mem.load_free_other md b 0 8 .Mint64 a.context loc.buffers.lengthContext.symm _, read,
        old.positions.1, List.length_map]
      rfl

private theorem open_reader (a : ReaderCall) (m : Mem) (byte : Byte) (xs : List Byte)
    (pre : ReaderPrecondition a m (byte :: xs)) (hq : byte.toNat = 34) :
    let last := a.start + (byte :: xs).length
    ∃ mf, run (call a m) (loopHead mf m.nextblock (openTemps a last)) ∧
      LiveReader a m.nextblock last [] xs mf (openTemps a last) := by
  let last := a.start + (byte :: xs).length
  have hqRead := span_load_head pre.input (by have := pre.fits; omega)
  rw [hq] at hqRead
  obtain ⟨m₀, mf, entered, store₀, store₁⟩ := entered_and_open a m last pre.pointers
    pre.fits (by simp [last]) hqRead
  let b := m.nextblock
  let orig := allocated m
  have perm : ∀ x, 0 ≤ x → x < 8 →
      Mem.perm orig b x .Cur .Freeable = true :=
    fun x lo hi => Mem.perm_alloc_same m 0 8 x .Cur lo hi
  have freeable : Mem.rangePerm orig b 0 8 .Cur .Freeable = true :=
    Mem.rangePerm_intro _ _ _ _ _ _ perm
  have lengthW : Mem.validAccess orig .Mint64 b 0 .Writable = true := by
    have h := Mem.rangePerm_implies freeable (by decide : permOrder .Freeable .Writable = true)
    simpa [Mem.validAccess, sizeChunk, alignChunk] using h
  have permOther (c : Block) (hn : c ≠ b) (ofs : _root_.Int) (k : PermKind) (p : Permission) :
      Mem.perm orig c ofs k p = Mem.perm m c ofs k p :=
    Mem.perm_alloc_other m 0 8 c hn ofs k p
  have accessOther (ck : Chunk) (c : Block) (ofs : _root_.Int) (hn : c ≠ b) :
      Mem.validAccess orig ck c ofs .Writable = Mem.validAccess m ck c ofs .Writable :=
    Mem.validAccess_congr (fun x => permOther c hn x .Cur .Writable)
  have wcur := (accessOther .Mint64 a.context (Ptrofs.unsigned a.contextOffset)
    pre.pointers.contextFresh).trans pre.pointers.cursorWritable
  have endValid : Mem.weakValidPointer orig a.input (Ptrofs.unsigned (p last)) = true := by
    simpa only [Mem.weakValidPointer, Mem.validPointer, permOther a.input pre.pointers.inputFresh]
      using pre.pointers.positions.2.2
  have destV : destValid a.dest orig := by
    cases hd : a.dest with
    | none => simp [destValid]
    | some dest =>
      rcases dest with ⟨db, ofs⟩
      have h := pre.pointers.destFresh db ofs hd
      have hv := pre.pointers.destValid
      simpa only [hd, destValid, Mem.weakValidPointer, Mem.validPointer, permOther db h] using hv
  have destW : ∀ j, j < a.cap → destWritable a.dest orig j := by
    intro j hj
    have h := pre.writable j hj
    cases hd : a.dest with
    | none => simp [destWritable]
    | some dest =>
      rcases dest with ⟨db, ofs⟩
      have sep := pre.pointers.destFresh db ofs hd
      simpa only [hd, destWritable, accessOther _ _ _ sep] using h
  have access : ReaderAccess a b last orig :=
    ⟨wcur, lengthW, endValid, destV, destW, freeable⟩
  have frames := (length_store_frame pre.locations store₀).trans (cursor_store_frame pre.locations store₁)
  have length0 : Mem.load .Mint64 m₀ b 0 = some (.Vlong (w 0)) := Mem.load_store_same store₀
  have length' := (Mem.load_store_other store₁ .Mint64 b 0
    (.inl pre.locations.buffers.lengthContext)).trans length0
  have hspan : InputAt a mf a.start (byte :: xs) := by
    unfold InputAt
    rw [frames.source]
    change Mem.loadbytes (Mem.alloc m 0 8).1 a.input (a.start : _root_.Int)
      ((byte :: xs).length : _root_.Int) = _
    rw [loadbytes_alloc_other m 0 8 _ _ a.input pre.pointers.inputFresh]
    exact pre.input
  have inp := hspan.drop 1 (by simp)
  have idx : cursorIndex last xs = a.start+1 := by simp [last, cursorIndex]; omega
  have pe := (side_init a m m₀ a.start last pre.pointers.contextFresh pre.pointers.inputFresh
    pre.pointers.positions store₀).1.2
  have once := cursor_store_frame pre.locations store₁
  have pos : ReadPosition a mf (cursorIndex last xs) last :=
    ⟨by rw [idx]; exact Mem.load_store_same store₁, once.endField.trans pe⟩
  have args : RawArgs a (openTemps a last) := ⟨rfl, rfl, rfl⟩
  have out : OutputAt a mf [] := by intro _ _ _ j _ h; simp at h
  have fits : OutputFits a [] := ⟨by decide, fun _ hp => hp⟩
  have hLen : xs.length ≤ last := by simp [last]; omega
  have hSize : xs.length < 2^63 := by have := pre.lengthFits; simp only [List.length_cons] at this; omega
  refine ⟨mf, entered, hLen, hSize, pos, ?_, out, fits, length', args, access.frame frames.access⟩
  rw [idx]
  exact inp

/-- The generated string reader refines the original whole-string spec
once the escape handler discharges the generated escape transitions.
All entry, raw-byte, quote, and finalization transitions are checked here. -/
theorem parse_string_from_escape (a : ReaderCall) (m : Mem) (bs : List Byte)
    (pre : ReaderPrecondition a m bs)
    (escape : EscapeHandler a m.nextblock (a.start+bs.length)) :
    ReaderReturn a (a.start+bs.length) (call a m) (readString (room a.dest a.cap) (bs.map BitVec.toNat)) := by
  cases bs with
  | nil =>
    have pure := reject_opening_refines a m [] (by simpa using pre.fits)
      pre.pointers.contextFresh pre.pointers.inputFresh
      (by simpa using pre.pointers.positions) (by intro _ h; cases h)
    obtain ⟨_, mf, hrun, _⟩ := pure
    exact ⟨mf, hrun⟩
  | cons q xs =>
    let last := a.start + (q :: xs).length
    by_cases hq : q.toNat = 34
    · obtain ⟨mf, opened, live⟩ := open_reader a m q xs pre hq
      let t := openTemps a last
      let r := room a.dest a.cap
      let inv := LoopInvariant a m.nextblock last
      have contract := reader_loop_contract a m.nextblock last pre.locations pre.fits pre.pointers.capFits escape
      have lp := loop_refines_from_branches r m.nextblock inv contract [] (xs.map BitVec.toNat)
        mf t ⟨xs, rfl, live⟩
      simp only [List.map_cons, readString, quote, hq]
      change ReaderReturn a last (call a m)
        (match readLoop r [] (xs.map BitVec.toNat) with
        | .error x => .error x
        | .ok (out, rest) => if r.dst = true ∧ r.cap = 0 then .error .noSpace else .ok (out, rest))
      cases he : readLoop r [] (xs.map BitVec.toNat) with
      | error err =>
        rw [he] at lp
        obtain ⟨endMem, reach⟩ := lp
        exact ⟨endMem, opened.trans reach⟩
      | ok result =>
        rcases result with ⟨out, rest⟩
        rw [he] at lp
        obtain ⟨atEnd, temps, reach, finalLive⟩ := lp
        obtain ⟨left, rfl, here⟩ := finalLive
        exact ReaderReturn.prepend (opened.trans reach)
          (finish_model a m.nextblock last pre.locations pre.pointers.capFits out left atEnd temps here)
    · have hfirst : ∀ c : Nat, (q.toNat :: xs.map BitVec.toNat).head? = some c →
          c < 256 ∧ c ≠ 34 ∧ Mem.load .Mint8unsigned m a.input (Ptrofs.unsigned (p a.start)) =
            some (.Vint (byteArg c)) := by
        intro c h
        have eq : q.toNat = c := Option.some.inj h
        subst c
        exact ⟨q.isLt, hq, span_load_head pre.input (by have := pre.fits; omega)⟩
      obtain ⟨eq, mf, stopped, _⟩ := reject_opening_refines a m (q.toNat :: xs.map BitVec.toNat)
        (by simpa using pre.fits) pre.pointers.contextFresh pre.pointers.inputFresh
        (by simpa using pre.pointers.positions) hfirst
      rw [List.map_cons, eq]
      exact ⟨mf, stopped⟩

#print axioms parse_string_from_escape

end JsonRefinement
