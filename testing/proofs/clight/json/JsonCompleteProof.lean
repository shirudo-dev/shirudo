-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import JsonUnicodeFirst
import JsonUnicodePair
import JsonStringRefinement

open CC ShirudoClight Json_reader
open Shirudo.JsonString

namespace JsonRefinement

/-- The generated JSON string reader implements the existing Lean model
for every readable, representable input span. Success returns exactly
the decoded bytes and NUL when a destination is supplied, with the
cursor at the start of the model's unread suffix. Failure returns the
model's exact error code. -/
theorem parse_string_refines (a : ReaderCall) (m : Mem) (bs : List Byte)
    (pre : ReaderPrecondition a m bs) :
    ReaderReturn a (a.start+bs.length) (call a m)
      (readString (room a.dest a.cap) (bs.map BitVec.toNat)) :=
  parse_string_from_escape a m bs pre
    (escape_handler_from_unicode a m.nextblock _ pre.fits pre.pointers.capFits pre.locations
      (unicode_handler_from_high a m.nextblock _ pre.fits pre.pointers.capFits pre.locations
        (high_unicode_handler a m.nextblock _ pre.locations pre.fits pre.pointers.capFits)))

/-- Every execution prefix is silent and continues to the same modeled
return state. Accessibility rules out infinite execution. -/
theorem parse_string_terminates (a : ReaderCall) (m : Mem) (bs : List Byte)
    (pre : ReaderPrecondition a m bs) :
    let source := call a m
    ∃ status mf,
      let final := State.Returnstate (.Vint status) .Kstop mf
      run source final ∧
      (∀ t reached, Star (Step2 ge) source t reached → t = E0 ∧ run reached final) ∧
      Acc (fun after before => ∃ t, Step2 ge before t after) source := by
  have refin := parse_string_refines a m bs pre
  have complete (status : Integers.Int) (mf : Mem)
      (reach : run (call a m) (.Returnstate (.Vint status) .Kstop mf)) :
      (∀ t reached, Star (Step2 ge) (call a m) t reached →
        t = E0 ∧ run reached (.Returnstate (.Vint status) .Kstop mf)) ∧
      Acc (fun after before => ∃ t, Step2 ge before t after) (call a m) :=
    ⟨all_prefixes Json_reader.prog reach (return_stops ge _ mf),
      terminates Json_reader.prog reach (return_stops ge _ mf)⟩
  cases outcome : readString (room a.dest a.cap) (bs.map BitVec.toNat) with
  | error err =>
    rw [outcome] at refin
    obtain ⟨mf, reach⟩ := refin
    exact ⟨errno err, mf, reach, complete _ _ reach⟩
  | ok result =>
    rcases result with ⟨out, rest⟩
    rw [outcome] at refin
    obtain ⟨mf, reach, _, _⟩ := refin
    exact ⟨0, mf, reach, complete 0 _ reach⟩

#print axioms parse_string_refines
#print axioms parse_string_terminates

end JsonRefinement
