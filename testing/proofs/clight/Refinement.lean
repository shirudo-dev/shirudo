-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import Clightdefs
import Shirudo.Hex
import Shirudo.Events

open CC
open CC.Integers (Ptrofs)

namespace ShirudoClight

/-- Successful evaluation by CLean's interpreter yields an execution in
the relational semantics. Stop at the exact endpoint, including memory. -/
def advance (ge : CGenv) : Nat → State → Option State
  | 0, s => some s
  | n + 1, s =>
    match doStep ge s with
    | some ([], next) => advance ge n next
    | _ => none

theorem advance_sound {ge : CGenv} {n : Nat} {s dst : State}
    (h : advance ge n s = some dst) :
    Steps (SStep ge (FunctionEntry2 ge)) s dst := by
  induction n generalizing s with
  | zero =>
    have he : s = dst := Option.some.inj h
    subst he
    exact Steps.refl _
  | succ n ih =>
    cases hs : doStep ge s with
    | none => simp [advance, hs] at h
    | some p =>
      obtain ⟨trace, next⟩ := p
      cases trace with
      | nil =>
        exact Steps.step _ _ _ (doStep_sound ge s _ _ hs)
          (ih (by simpa [advance, hs] using h))
      | cons event rest => simp [advance, hs] at h

/-- Relate the C return value to the existing nibble model. C takes a
signed int; every negative input is outside the digit ranges. -/
def nibbleResult (c : BitVec 32) : Val :=
  .Vint <| if c.toInt < 0 then -1 else
    match Shirudo.Hex.nibble c.toInt.toNat with
    | some n => BitVec.ofNat 32 n
    | none => -1

/-- A SHA-256 outcome allowed by the `chain-events.c` CBMC model:
an arbitrary status and digest, with zero output on failure. -/
structure HashResult where
  status : BitVec 32
  digest : Shirudo.Events.Digest

def HashResult.output (r : HashResult) : Shirudo.Events.Digest :=
  if r.status = 0 then r.digest else Shirudo.Events.Digest.zero

def memBytes (xs : List UInt8) : List MemVal :=
  xs.map fun b => .Byte (BitVec.ofNat 8 b.toNat)

/-- The external model records its input through the domain of `hash`.
This is the single-call case of `sha256_buffer` in `chain-events.c`. -/
def sha256Buffer (hash : List UInt8 → HashResult)
    (args : List Val) (before : Mem) (ret : Val) (after : Mem) : Prop :=
  ∃ b offset n out outOffset input,
    args = [.Vptr b offset, .Vlong n, .Vptr out outOffset] ∧
    Mem.loadbytes before b (Ptrofs.unsigned offset) (n.toNat : CC.Z) =
      some (memBytes input) ∧
    ret = .Vint (hash input).status ∧
    Mem.storebytes before out (Ptrofs.unsigned outOffset)
      (memBytes (hash input).output.bytes) = some after

end ShirudoClight
