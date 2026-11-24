-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import JsonBufferProof

open CC ShirudoClight Json_reader
open CC.Integers (Ptrofs)
open Shirudo.JsonString

namespace JsonRefinement

def cursorIndex (last : Nat) (xs : List Byte) : Nat := last - xs.length

def InputAt (a : ReaderCall) (m : Mem) (pos : Nat) (xs : List Byte) : Prop :=
  Mem.loadbytes m a.input (pos : _root_.Int) (xs.length : _root_.Int) = some (xs.map MemVal.Byte)

structure ReaderAccess (a : ReaderCall) (b : Block) (last : Nat) (m : Mem) : Prop where
  cursor : Mem.validAccess m .Mint64 a.context (Ptrofs.unsigned a.contextOffset) .Writable = true
  length : Mem.validAccess m .Mint64 b 0 .Writable = true
  endValid : Mem.weakValidPointer m a.input (Ptrofs.unsigned (p last)) = true
  destination : destValid a.dest m
  writable : ∀ j, j < a.cap → destWritable a.dest m j
  stack : Mem.rangePerm m b 0 8 .Cur .Freeable = true

theorem ReaderAccess.frame {a : ReaderCall} {b : Block} {last : Nat} {m mf : Mem}
    (old : ReaderAccess a b last m) (access : mf.access = m.access) :
    ReaderAccess a b last mf := by
  refine ⟨(raw_access_frame access _ _ _ _).trans old.cursor,
    (raw_access_frame access _ _ _ _).trans old.length, ?_, ?_, ?_,
    (raw_stack_frame access _).trans old.stack⟩
  · simpa only [Mem.weakValidPointer, Mem.validPointer, raw_perm_frame access] using old.endValid
  · cases hdst : a.dest with
    | none => simp [destValid]
    | some dst =>
      rcases dst with ⟨db, ofs⟩
      simpa only [hdst, destValid, Mem.weakValidPointer, Mem.validPointer,
        raw_perm_frame access] using old.destination
  · intro j hj
    cases hdst : a.dest with
    | none => simp [destWritable]
    | some dst =>
      rcases dst with ⟨db, ofs⟩
      simpa only [hdst, destWritable, raw_access_frame access] using old.writable j hj

structure OutputFits (a : ReaderCall) (out : List Nat) : Prop where
  limit : out.length ≤ 16777216
  capacity : a.dest.isSome = true → 0 < a.cap → out.length < a.cap

structure LiveReader (a : ReaderCall) (b : Block) (last : Nat) (out : List Nat)
    (xs : List Byte) (m : Mem) (t : TempEnv) : Prop where
  range : xs.length ≤ last
  lengthFits : xs.length < 2^63
  positions : ReadPosition a m (cursorIndex last xs) last
  input : InputAt a m (cursorIndex last xs) xs
  output : OutputAt a m out
  outputFits : OutputFits a out
  outLength : Mem.load .Mint64 m b 0 = some (.Vlong (w out.length))
  args : RawArgs a t
  access : ReaderAccess a b last m

def LoopInvariant (a : ReaderCall) (b : Block) (last : Nat)
    (out s : List Nat) (m : Mem) (t : TempEnv) : Prop :=
  ∃ xs : List Byte, xs.map BitVec.toNat = s ∧ LiveReader a b last out xs m t

theorem InputAt.drop {a : ReaderCall} {m : Mem} {pos : Nat} {xs : List Byte}
    (h : InputAt a m pos xs) (n : Nat) (hn : n ≤ xs.length) :
    InputAt a m (pos+n) (xs.drop n) := by
  have hrepr : Mem.loadbytes m a.input (pos : _root_.Int)
      ((xs.map MemVal.Byte).length : _root_.Int) = some (xs.map MemVal.Byte) := by
    simpa only [InputAt, List.length_map] using h
  have part := loadbytes_drop hrepr n (by simpa using hn)
  simpa only [List.length_map, List.length_drop, List.map_drop, Int.natCast_add, InputAt] using part

theorem LiveReader.advance {a : ReaderCall} {b : Block} {last : Nat} {out out' : List Nat}
    {xs : List Byte} {m mf : Mem} {t tf : TempEnv}
    (old : LiveReader a b last out xs m t) (frame : StoreFrame a m mf)
    (n : Nat) (hn : n ≤ xs.length)
    (cur : Mem.load .Mint64 mf a.context (Ptrofs.unsigned a.contextOffset) =
      some (ptr a (cursorIndex last xs+n)))
    (len : Mem.load .Mint64 mf b 0 = some (.Vlong (w out'.length)))
    (outBytes : OutputAt a mf out') (fits : OutputFits a out') (args : RawArgs a tf) :
    LiveReader a b last out' (xs.drop n) mf tf := by
  have idx : cursorIndex last (xs.drop n) = cursorIndex last xs + n := by
    unfold cursorIndex
    rw [List.length_drop]
    have := old.range
    omega
  have source : InputAt a mf (cursorIndex last xs) xs := by
    unfold InputAt
    rw [frame.source]
    exact old.input
  refine ⟨by rw [List.length_drop]; have := old.range; omega,
    by rw [List.length_drop]; have := old.lengthFits; omega, ?_, ?_,
    outBytes, fits, len, args, old.access.frame frame.access⟩
  · exact ⟨by rw [idx]; exact cur, frame.endField.trans old.positions.2⟩
  · rw [idx]
    exact source.drop n hn

theorem OutputFits.emitAll {a : ReaderCall} {out out' bs : List Nat}
    (h : OutputFits a out) (he : emitAll (room a.dest a.cap) out bs = .ok out') :
    OutputFits a out' :=
  ⟨emit_max h.limit he, emit_out_fit h.capacity he⟩

theorem LiveReader.emitter {a : ReaderCall} {b : Block} {last : Nat} {out : List Nat}
    {xs : List Byte} {m : Mem} {t : TempEnv} (h : LiveReader a b last out xs m t) :
    EmitBuffers a.dest b 0 a.cap out.length m :=
  ⟨by have := h.outputFits.limit; omega, h.outLength, h.access.length, h.access.destination,
    fun j _ hj => h.access.writable j (by omega)⟩

theorem span_load_head {a : ReaderCall} {m : Mem} {pos : Nat} {byte : Byte}
    {xs : List Byte} (h : InputAt a m pos (byte :: xs)) (hpos : pos < 2^64) :
    Mem.load .Mint8unsigned m a.input (Ptrofs.unsigned (p pos)) =
      some (.Vint (byteArg byte.toNat)) := by
  have reprRead : Mem.loadbytes m a.input (pos : _root_.Int)
      (((byte :: xs).map MemVal.Byte).length : _root_.Int) =
      some ((byte :: xs).map MemVal.Byte) := by simpa only [InputAt, List.length_map] using h
  have first := load_byte_at m a.input (pos : _root_.Int) _ reprRead 0 (.Byte byte)
    rfl .Mint8unsigned rfl rfl
  have one : decodeVal .Mint8unsigned [MemVal.Byte byte] = .Vint (byteArg byte.toNat) := by
    have finite : ∀ n : Fin 256, decodeVal .Mint8unsigned [.Byte (BitVec.ofNat 8 n.val)] =
        .Vint (byteArg n.val) := by decide +kernel
    have byte_eq := (BitVec.ofNat_toNat 8 byte).trans (BitVec.setWidth_eq byte)
    simpa only [byte_eq] using finite ⟨byte.toNat, byte.isLt⟩
  rw [raw_ptr_unsigned _ hpos]
  simpa only [Int.ofNat_zero, Int.add_zero, one] using first

theorem weak_valid_head {a : ReaderCall} {m : Mem} {pos : Nat} {byte : Byte}
    {xs : List Byte} (h : InputAt a m pos (byte :: xs)) (hpos : pos < 2^64) :
    Mem.weakValidPointer m a.input (Ptrofs.unsigned (p pos)) = true := by
  have hr : Mem.loadbytes m a.input (pos : _root_.Int)
      (((byte :: xs).map MemVal.Byte).length : _root_.Int) =
      some ((byte :: xs).map MemVal.Byte) := by simpa only [InputAt, List.length_map] using h
  have readable := readable_at m a.input (pos : _root_.Int) _ hr 0 (by simp)
  simp only [Int.ofNat_zero, Int.add_zero] at readable
  have hn := Mem.perm_implies readable (by decide : permOrder .Readable .Nonempty = true)
  simp only [Mem.weakValidPointer, Mem.validPointer, raw_ptr_unsigned pos hpos, hn, Bool.true_or]

theorem LiveReader.load_dispatch {a : ReaderCall} {b : Block} {last : Nat} {out : List Nat}
    {byte : Byte} {xs : List Byte} {m : Mem} {t : TempEnv}
    (loc : ReaderLocations a b) (hpos : last < 2^64)
    (old : LiveReader a b last out (byte :: xs) m t) :
    let pos := cursorIndex last (byte :: xs)
    ∃ mf,
      let tf := loadedByte a pos last byte.toNat t
      run (loopHead m b t) (atDispatch mf b tf) ∧
      storeCursor a m (pos+1) = some mf ∧
      RawArgs a tf ∧ tf.get _ch = some (.Vint (i byte.toNat)) := by
  let pos := cursorIndex last (byte :: xs)
  have pBefore : pos < last := by
    have h := old.range
    simp only [List.length_cons] at h
    dsimp [pos, cursorIndex]
    omega
  obtain ⟨mf, hw⟩ := cursor_store_exists a m (pos+1) old.access.cursor
  have hwFrame := cursor_store_frame loc hw
  have oldInput : InputAt a mf pos (byte :: xs) := by
    unfold InputAt; rw [hwFrame.source]; exact old.input
  have read := span_load_head oldInput (by omega)
  have valid : side a m pos last :=
    ⟨old.positions, weak_valid_head old.input (by omega), old.access.endValid⟩
  have entered := loop_read a m mf b t pos last byte.toNat hpos pBefore byte.isLt
    valid old.args.ctx read hw
  let tf := loadedByte a pos last byte.toNat t
  have dst : RawArgs a tf := by
    refine ⟨?_, ?_, ?_⟩ <;>
      simp (disch := decide) only [tf, loadedByte, PTree.gso, old.args.ctx, old.args.dst, old.args.cap]
  exact ⟨mf, entered, hw, dst, PTree.gss _ _ _⟩

theorem LiveReader.dispatch_frame {a : ReaderCall} {b : Block} {last : Nat} {out : List Nat}
    {byte : Byte} {xs : List Byte} {m m' : Mem} {t t' : TempEnv}
    (loc : ReaderLocations a b) (old : LiveReader a b last out (byte :: xs) m t)
    (hstore : storeCursor a m (cursorIndex last (byte :: xs)+1) = some m')
    (args : RawArgs a t') :
    LiveReader a b last out xs m' t' := by
  have hstore' : Mem.store .Mint64 m a.context (Ptrofs.unsigned a.contextOffset)
      (ptr a (cursorIndex last (byte :: xs)+1)) = some m' := hstore
  have hlen := (Mem.load_store_other hstore' .Mint64 b 0 (.inl loc.buffers.lengthContext)).trans old.outLength
  have h := old.advance (cursor_store_frame loc hstore) 1 (by simp)
    (Mem.load_store_same hstore') hlen (cursor_store_preserves_output loc hstore old.output)
    old.outputFits args
  exact h

def BranchOutcome (a : ReaderCall) (b : Block) (last : Nat) (source : State) :
    ReaderBranch → Prop
  | .error err => ∃ mf, run source (.Returnstate (.Vint (errno err)) .Kstop mf)
  | .closed out rest => ∃ mf tf, run source (atFinish mf b tf) ∧ LoopInvariant a b last out rest mf tf
  | .again out rest => ∃ mf tf, run source (loopHead mf b tf) ∧ LoopInvariant a b last out rest mf tf

theorem BranchOutcome.prepend {a : ReaderCall} {b : Block} {last : Nat} {s s' : State}
    {br : ReaderBranch} (step : run s s') (h : BranchOutcome a b last s' br) :
    BranchOutcome a b last s br := by
  cases br with
  | error err =>
    obtain ⟨mf, p⟩ := h
    exact ⟨mf, step.trans p⟩
  | closed out rest =>
    obtain ⟨mf, tf, p, hInv⟩ := h
    exact ⟨mf, tf, step.trans p, hInv⟩
  | again out rest =>
    obtain ⟨mf, tf, p, hInv⟩ := h
    exact ⟨mf, tf, step.trans p, hInv⟩

/-- Escape cases start at the actual dispatch state after consuming
the backslash. A completed escape restores the same parser invariant
at its exact continuation position. -/
def EscapeHandler (a : ReaderCall) (b : Block) (last : Nat) : Prop :=
  ∀ out xs m t, LiveReader a b last out xs m t → t.get _ch = some (.Vint (i 92)) →
    BranchOutcome a b last (atDispatch m b t)
      (readerBranch (room a.dest a.cap) out (92 :: xs.map BitVec.toNat))

private theorem raw_after_dispatch (a : ReaderCall) (b : Block) (last : Nat) (m m' : Mem)
    (out : List Nat) (byte : Byte) (xs : List Byte) (t t' : TempEnv)
    (loc : ReaderLocations a b) (hpos : last < 2^64) (hcap : a.cap < 2^64)
    (hl : 32 ≤ byte.toNat) (hq : byte.toNat ≠ 34) (hbs : byte.toNat ≠ 92)
    (old : LiveReader a b last out (byte :: xs) m t)
    (hstore : storeCursor a m (cursorIndex last (byte :: xs)+1) = some m')
    (args : RawArgs a t') (ch : t'.get _ch = some (.Vint (i byte.toNat))) :
    BranchOutcome a b last (atDispatch m' b t')
      (readerBranch (room a.dest a.cap) out ((byte :: xs).map BitVec.toNat)) := by
  let pos := cursorIndex last (byte :: xs)
  let bs := byte :: xs
  have hbalance : pos + bs.length = last := Nat.sub_add_cancel old.range
  have saved := old.dispatch_frame loc hstore args
  have before := cursor_store_frame loc hstore
  have input : Mem.loadbytes m' a.input (Ptrofs.unsigned (p pos)) (bs.length : _root_.Int) =
      some (bs.map MemVal.Byte) := by
    rw [raw_ptr_unsigned _ (by omega), before.source]
    exact old.input
  have ctx : ReadPosition a m' (pos+1) (pos+bs.length) := by
    rw [hbalance]
    exact ⟨Mem.load_store_same hstore, before.endField.trans old.positions.2⟩
  cases hw : width (bs.map BitVec.toNat) with
  | zero =>
    have span : (p pos : BitVec 64).toNat + bs.length ≤ 2^64 := by
      change (w pos).toNat + bs.length ≤ 2^64
      rw [u64_toNat_repr, Nat.mod_eq_of_lt (by omega : pos < 18446744073709551616)]
      omega
    have rejected := raw_zero_width_refines a m' b t' pos byte.toNat bs (by simp [bs])
      byte.isLt hl hq hbs args.ctx ch ctx (by omega) span input hw
      (Mem.free_isSome saved.access.stack)
    have noctrl := Nat.not_lt.mpr hl
    have hw' : width (byte.toNat :: xs.map BitVec.toNat) = 0 := hw
    simp only [List.map_cons, readerBranch, quote, backslash, hq, hbs, noctrl, ite_false, hw']
    exact ⟨_, rejected⟩
  | succ n =>
    have hw' : width ((byte :: xs).map BitVec.toNat) = n+1 := hw
    have hlen := (width_le ((byte :: xs).map BitVec.toNat)).1
    rw [hw', List.length_map] at hlen
    have hstep := raw_width_positive_step a m' b t' pos n byte xs out hl hq hbs args ch
      ctx (by change pos + bs.length < 2^64; omega) input hw' hcap saved.emitter loc.buffers saved.access.cursor saved.access.stack
    rw [model_raw_positive _ _ _ _ _ hl hq hbs hw'] at hstep ⊢
    let decoded := (byte :: xs.take n).map BitVec.toNat
    cases he : emitAll (room a.dest a.cap) out decoded with
    | error err =>
      change emitAll (room a.dest a.cap) out ((byte :: xs.take n).map BitVec.toNat) = .error err at he
      rw [he] at hstep
      exact hstep
    | ok result =>
      change emitAll (room a.dest a.cap) out ((byte :: xs.take n).map BitVec.toNat) = .ok result at he
      rw [he] at hstep
      obtain ⟨mf, tf, d₁, d₂, reach, args, cur, len, hd, hl, copies⟩ := hstep
      have hEq := emitAll_eq _ _ _ _ he
      have hfit : ∀ db ofs, a.dest = some (db, ofs) → out.length + decoded.length < a.cap := by
        intro db ofs hs
        have fits := emit_nonempty_fit he (by simp) (by simp [room, hs])
        rw [hEq, List.length_append] at fits
        exact fits
      have onestep : OutputAt a d₂ (out ++ [byte.toNat]) :=
        output_step loc (fun db ofs h => by have := hfit db ofs h; omega) byte.isLt hd hl saved.output
      have h₁ : (out ++ [byte.toNat]).length = out.length+1 := by simp
      have hrest : ∀ db ofs, a.dest = some (db, ofs) → 0 < (xs.take n).length →
          (out ++ [byte.toNat]).length + (xs.take n).length < a.cap := by
        intro db ofs h _
        simpa [decoded, Nat.add_assoc, Nat.add_comm, Nat.add_left_comm] using hfit db ofs h
      obtain ⟨outcome, frame⟩ := raw_writes_memory loc hrest onestep (by rw [h₁]; exact copies)
      have fullFrame := before.trans (((destination_store_frame loc hd).trans
        (length_store_frame loc hl)).trans frame)
      have output : OutputAt a mf result := by
        rw [hEq]
        simpa only [List.map_cons, List.append_assoc, List.singleton_append] using outcome
      have remainder := old.advance fullFrame (n+1) hlen
        (by simpa [Nat.add_assoc] using cur) len output (old.outputFits.emitAll he) args
      exact ⟨mf, tf, reach, xs.drop n, rfl, remainder⟩

theorem reader_loop_contract (a : ReaderCall) (b : Block) (last : Nat)
    (loc : ReaderLocations a b) (hpos : last < 2^64) (hcap : a.cap < 2^64)
    (escape : EscapeHandler a b last) :
    BranchContract (room a.dest a.cap) b (LoopInvariant a b last) := by
  intro out s m t inv
  obtain ⟨bs, rfl, old⟩ := inv
  change BranchOutcome a b last (loopHead m b t)
    (readerBranch (room a.dest a.cap) out (bs.map BitVec.toNat))
  cases bs with
  | nil =>
    have hs : side a m last last := by
      have hp := old.positions
      change ReadPosition a m last last at hp
      exact ⟨hp, old.access.endValid, old.access.endValid⟩
    exact ⟨_, loop_eof a m b t last hpos hs old.args.ctx (Mem.free_isSome old.access.stack)⟩
  | cons byte xs =>
    obtain ⟨mf, dispatch, hs, args, ch⟩ := old.load_dispatch loc hpos
    let tf := loadedByte a (cursorIndex last (byte :: xs)) last byte.toNat t
    have live := old.dispatch_frame loc hs args
    change PTree.get _ch tf = some (.Vint (i byte.toNat)) at ch
    apply BranchOutcome.prepend dispatch
    change BranchOutcome a b last (atDispatch mf b tf) _
    by_cases hq : byte.toNat = 34
    · have qc := dispatch_quote mf b tf (ch.trans (congrArg (fun x => some (Val.Vint (i x))) hq))
      simp only [List.map_cons, readerBranch, quote, hq, ite_true]
      exact ⟨mf, tf, qc, xs, rfl, live⟩
    by_cases he : byte.toNat = 92
    · have result := escape out xs mf tf live (ch.trans (congrArg (fun x => some (Val.Vint (i x))) he))
      simpa only [List.map_cons, he] using result
    by_cases hctrl : byte.toNat < 32
    · have failed := dispatch_control mf b tf byte.toNat hctrl ch
        (Mem.free_isSome live.access.stack)
      simp only [List.map_cons, readerBranch, quote, backslash, hq, he, hctrl, ite_false, ite_true]
      exact ⟨_, failed⟩
    · exact raw_after_dispatch a b last m mf out byte xs t tf loc hpos hcap
        (Nat.not_lt.mp hctrl) hq he old hs args ch

end JsonRefinement
