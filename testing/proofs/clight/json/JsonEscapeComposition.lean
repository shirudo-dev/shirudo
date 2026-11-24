-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import JsonLoopProof
import JsonUnicodeProof

open CC ShirudoClight Json_reader
open CC.Integers (Ptrofs)
open Shirudo.JsonString

namespace JsonRefinement

def unicodeBranch (r : Room) (out s : List Nat) : ReaderBranch :=
  match uCodePoint s with
  | .error e => .error e
  | .ok (cp, rest) =>
    match emitCp r out cp with
    | .error e => .error e
    | .ok result => .again result rest

def UnicodeHandler (a : ReaderCall) (b : Block) (last : Nat) : Prop :=
  ∀ out xs m t, LiveReader a b last out xs m t → t.get _e = some (.Vint (byteArg 117)) →
    BranchOutcome a b last (atSwitch m b t)
      (unicodeBranch (room a.dest a.cap) out (xs.map BitVec.toNat))

theorem simple_success_byte {e c : Nat} (h : simpleEscape e = some c) : c < 256 := by
  have tiny := simpleEscape_ascii e c h
  omega

theorem simple_append (a : ReaderCall) (b : Block) (last : Nat)
    (loc : ReaderLocations a b) (out out' : List Nat) (xs : List Byte)
    (m md mf : Mem) (t tf : TempEnv) (c : Nat) (hc : c < 256)
    (old : LiveReader a b last out xs m t) (hargs : RawArgs a tf)
    (he : emit (room a.dest a.cap) out c = .ok out')
    (hd : storeDest a.dest m out.length c = some md)
    (hl : storeLen md b 0 out'.length = some mf) :
    LiveReader a b last out' xs mf tf := by
  have hm : emitAll (room a.dest a.cap) out [c] = .ok out' := by simp [emitAll, he]
  have hfit : ∀ db ofs, a.dest = some (db, ofs) → out.length < a.cap := by
    intro db ofs hs
    have ht := emit_nonempty_fit hm (by simp) (by simp [room, hs])
    change out'.length < a.cap at ht
    rw [emit_eq _ _ _ _ he] at ht
    simp only [List.length_append, List.length_cons, List.length_nil, Nat.zero_add] at ht
    omega
  have hEq := emit_eq _ _ _ _ he
  have hlen : out'.length = out.length+1 := by simp [hEq]
  have hl' := hl
  rw [hlen] at hl'
  have frame := (destination_store_frame loc hd).trans (length_store_frame loc hl)
  have hcur := (writers_preserve_cursor loc hd hl).trans old.positions.1
  have hOut := output_step loc hfit hc hd hl' old.output
  rw [← hEq] at hOut
  have nxt := old.advance frame 0 (Nat.zero_le _) (by simpa using hcur)
    (Mem.load_store_same hl) hOut (old.outputFits.emitAll hm) hargs
  exact nxt

/-- The escape handler reduces to the generated Unicode branch.
All simple escape, invalid letter, and end-of-input branches are checked. -/
theorem escape_handler_from_unicode (a : ReaderCall) (b : Block) (last : Nat)
    (hpos : last < 2^64) (hcap : a.cap < 2^64) (loc : ReaderLocations a b)
    (unicode : UnicodeHandler a b last) : EscapeHandler a b last := by
  intro out xs m t old ch
  cases xs with
  | nil =>
    have ctx : ReadPosition a m last last := old.positions
    have s : side a m last last := ⟨ctx, old.access.endValid, old.access.endValid⟩
    exact ⟨_, escape_eof_refines a m b t last hpos s old.args.ctx ch
      (Mem.free_isSome old.access.stack)⟩
  | cons e tail =>
    let pos := cursorIndex last (e :: tail)
    have before : pos < last := by
      have h := old.range
      simp only [List.length_cons] at h
      change last - (tail.length+1) < last
      omega
    obtain ⟨m', hw⟩ := cursor_store_exists a m (pos+1) old.access.cursor
    have frame := cursor_store_frame loc hw
    have source : InputAt a m' pos (e :: tail) := by unfold InputAt; rw [frame.source]; exact old.input
    have valid : side a m pos last :=
      ⟨old.positions, weak_valid_head old.input (by omega), old.access.endValid⟩
    have read := span_load_head source (by omega)
    let t' := loadedEscape a pos last e.toNat t
    have newArgs : RawArgs a t' := by
      refine ⟨?_, ?_, ?_⟩ <;>
        simp (disch := decide) only [t', loadedEscape, PTree.gso, old.args.ctx, old.args.dst, old.args.cap]
    have saved := old.dispatch_frame loc hw newArgs
    have savedE : t'.get _e = some (.Vint (byteArg e.toNat)) := PTree.gss _ _ _
    have entered := escape_read a m m' b t pos last e.toNat hpos before e.isLt valid
      old.args.ctx ch read hw
    cases he : simpleEscape e.toNat with
    | none =>
      by_cases uh : e.toNat = 117
      · have test : t'.get _e = some (.Vint (byteArg 117)) :=
          savedE.trans (congrArg (fun x => some (Val.Vint (byteArg x))) uh)
        have done := unicode out tail m' t' saved test
        simp only [List.map_cons, readerBranch, quote, backslash,
          ite_false, ite_true, uh, show (92 : Nat) ≠ 34 by decide]
        exact BranchOutcome.prepend entered done
      · have done := invalid_switch_refines m' b t' e.toNat savedE e.isLt he uh
          (Mem.free_isSome saved.access.stack)
        simp only [List.map_cons, readerBranch, quote, backslash,
          ite_false, ite_true, he, show (92 : Nat) ≠ 34 by decide]
        rw [ite_eq_left uh]
        exact ⟨_, entered.trans done⟩
    | some c =>
      have done := escape_simple_refines a m m' b t pos last e.toNat c out hpos before e.isLt he
        valid old.args.ctx ch old.args.dst old.args.cap hcap read hw saved.emitter
        (Mem.free_isSome saved.access.stack)
      simp only [List.map_cons, readerBranch, quote, backslash, ite_false, ite_true, he, show (92 : Nat) ≠ 34 by decide]
      cases hout : emit (room a.dest a.cap) out c with
      | error err =>
        rw [hout] at done
        exact ⟨_, done⟩
      | ok result =>
        rw [hout] at done
        obtain ⟨md, mf, run, write, count⟩ := done
        let tf := doneTemps t' e.toNat (.Vint 0)
        have preserve : ∀ v : Fin 256, simpleId v.val ≠ _c ∧
            simpleId v.val ≠ _dst ∧ simpleId v.val ≠ _cap := by decide +kernel
        obtain ⟨h1, h2, h3⟩ := preserve ⟨e.toNat, e.isLt⟩
        change simpleId e.toNat ≠ _c at h1
        change simpleId e.toNat ≠ _dst at h2
        change simpleId e.toNat ≠ _cap at h3
        have args : RawArgs a tf := by
          refine ⟨?_, ?_, ?_⟩ <;>
            simp (disch := decide) only [tf, doneTemps, PTree.gso, PTree.gso _ _ _ _ h1, PTree.gso _ _ _ _ h2, PTree.gso _ _ _ _ h3,
              newArgs.ctx, newArgs.dst, newArgs.cap]
        have resultLive := simple_append a b last loc out result tail m' md mf t' tf c
          (simple_success_byte he) saved args hout write count
        exact ⟨mf, tf, run, tail, rfl, resultLive⟩

end JsonRefinement
