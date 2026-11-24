-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import NumberParser
import TerminationSupport

open CC ShirudoClight

namespace NumberRefinement

private inductive Parser where
  | decimal
  | hexadecimal

private def Parser.fn : Parser → Function
  | .decimal => Number.f_parse_u64
  | .hexadecimal => Number.f_parse_x64

private def Parser.radix : Parser → Nat
  | .decimal => 10
  | .hexadecimal => 16

private theorem Parser.supported (parser : Parser) :
    parser.radix = 10 ∨ parser.radix = 16 := by
  cases parser
  · exact Or.inl rfl
  · exact Or.inr rfl

private def parseCont (parser : Parser) (input out : Val) (n max : Nat) : Cont :=
  let temps := createUndefTemps parser.fn.fn_temps
  let temps := temps.set Number._s input
  let temps := temps.set Number._len (v64 n)
  let temps := temps.set Number._max (v64 max)
  let temps := temps.set Number._out out
  .Kcall (some Number._t'1) parser.fn emptyEnv temps
    (.Kseq (seqR parser.fn.fn_body) .Kstop)

private theorem enterPublic (parser : Parser) (m : Mem) (bin bout : Block) (a n max : Nat)
    (ofs : Integers.Ptrofs) :
    advance ge 3
      (.Callstate (.Internal parser.fn) [ptr bin a, v64 n, v64 max, .Vptr bout ofs] .Kstop m) =
      some (.Callstate (.Internal f) [ptr bin a, v64 n, v32 parser.radix, v64 max, .Vptr bout ofs]
        (parseCont parser (ptr bin a) (.Vptr bout ofs) n max) m) := by
  cases parser <;> rfl

private theorem exitPublic (parser : Parser) (m : Mem) (input out : Val) (n max : Nat) (r : Result) :
    advance ge 3 (.Returnstate r.code (parseCont parser input out n max) m) =
      some (.Returnstate r.code .Kstop m) := by
  cases parser <;> cases r <;> rfl

/-- The public parser returns the same error and memory result as
the verified call at the corresponding base. The wrapper introduces no external calls. -/
private theorem public_refines_span (parser : Parser) (m : Mem) (bin bout : Block) (a max : Nat)
    (ofs : Integers.Ptrofs) (us : List (BitVec 8))
    (hmax : bounded max) (hlen : bounded us.length) (ha : a + us.length ≤ 2^64)
    (hread : Mem.loadbytes m bin (a : Int) (us.length : Int) = some (us.map MemVal.Byte))
    (hwrite : Mem.validAccess m .Mint64 bout ofs.unsigned .Writable = true) :
    let source := State.Callstate (.Internal parser.fn)
      [ptr bin a, v64 us.length, v64 max, .Vptr bout ofs] .Kstop m
    ∃ mf,
      let final := State.Returnstate (model parser.radix max us).code .Kstop mf
      run source final ∧ (model parser.radix max us).effect m mf bout ofs ∧
      (∀ t reached, Star (Step2 ge) source t reached → t = E0 ∧ run reached final) ∧
      Acc (fun next current => ∃ t, Step2 ge current t next) source := by
  obtain ⟨mf, hrun, heffect⟩ :=
    parse_base_refines_span m bin bout a ofs parser.radix max us parser.supported hmax hlen ha hread hwrite
  have inner := call_in_context (parseCont parser (ptr bin a) (.Vptr bout ofs) us.length max) rfl hrun
  have exit := advance_sound (exitPublic parser mf (ptr bin a) (.Vptr bout ofs) us.length max (model parser.radix max us))
  have whole := (advance_sound (enterPublic parser m bin bout a us.length max ofs)).trans (inner.trans exit)
  exact ⟨mf, whole, heffect,
    all_prefixes Number.prog whole (return_stops ge _ mf),
    terminates Number.prog whole (return_stops ge _ mf)⟩

theorem parse_u64_refines_span (m : Mem) (bin bout : Block) (a max : Nat)
    (ofs : Integers.Ptrofs) (us : List (BitVec 8))
    (hmax : bounded max) (hlen : bounded us.length) (ha : a + us.length ≤ 2^64)
    (hread : Mem.loadbytes m bin (a : Int) (us.length : Int) = some (us.map MemVal.Byte))
    (hwrite : Mem.validAccess m .Mint64 bout ofs.unsigned .Writable = true) :
    let source := State.Callstate (.Internal Number.f_parse_u64)
      [ptr bin a, v64 us.length, v64 max, .Vptr bout ofs] .Kstop m
    ∃ mf,
      let final := State.Returnstate (model 10 max us).code .Kstop mf
      run source final ∧ (model 10 max us).effect m mf bout ofs ∧
      (∀ t reached, Star (Step2 ge) source t reached → t = E0 ∧ run reached final) ∧
      Acc (fun next current => ∃ t, Step2 ge current t next) source :=
  public_refines_span .decimal m bin bout a max ofs us hmax hlen ha hread hwrite

theorem parse_x64_refines_span (m : Mem) (bin bout : Block) (a max : Nat)
    (ofs : Integers.Ptrofs) (us : List (BitVec 8))
    (hmax : bounded max) (hlen : bounded us.length) (ha : a + us.length ≤ 2^64)
    (hread : Mem.loadbytes m bin (a : Int) (us.length : Int) = some (us.map MemVal.Byte))
    (hwrite : Mem.validAccess m .Mint64 bout ofs.unsigned .Writable = true) :
    let source := State.Callstate (.Internal Number.f_parse_x64)
      [ptr bin a, v64 us.length, v64 max, .Vptr bout ofs] .Kstop m
    ∃ mf,
      let final := State.Returnstate (model 16 max us).code .Kstop mf
      run source final ∧ (model 16 max us).effect m mf bout ofs ∧
      (∀ t reached, Star (Step2 ge) source t reached → t = E0 ∧ run reached final) ∧
      Acc (fun next current => ∃ t, Step2 ge current t next) source :=
  public_refines_span .hexadecimal m bin bout a max ofs us hmax hlen ha hread hwrite

#print axioms parse_u64_refines_span
#print axioms parse_x64_refines_span

end NumberRefinement
