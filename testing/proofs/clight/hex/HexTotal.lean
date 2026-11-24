-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import HexRefinement
import TerminationSupport

open CC ShirudoClight
open CC.Integers (Ptrofs)

namespace HexRefinement

private abbrev p := Hex_encoder.prog
private abbrev ptr (b : Block) (n : Nat) : Val := .Vptr b (Ptrofs.repr (n : Int))
private abbrev lengthArg (n : Nat) : Val := .Vlong (Integers.Int64.repr (n : Int))
private abbrev tableBlock : Block :=
  (p.globalenv.genv_genv.findSymbol Hex_encoder._d).getD Positive.xH

theorem hex_encode_total (m : Mem) (bin bout : Block) (a z : Nat) (xs : List Nat)
    (ha₀ : a < 2^64) (ha : a+xs.length ≤ 2^64) (hz : z+2*xs.length < 2^64)
    (hdisj : bin ≠ bout ∨ a+xs.length ≤ z ∨ z+2*xs.length < a)
    (htdisj : tableBlock ≠ bout ∨ 16 ≤ z) (ht : Table m)
    (hw : Writable m bout z xs.length) (hbyte : ∀ x ∈ xs, x < 256)
    (hread : ∀ j : Nat, j < xs.length → Mem.load .Mint8unsigned m bin
      ((a+j : Nat) : Int) = some (.Vint (Integers.Int.repr (xs.getD j 0 : Nat)))) :
    let source := State.Callstate (.Internal Hex_encoder.f_hex_encode)
      [ptr bin a, lengthArg xs.length, ptr bout z] .Kstop m
    ∃ mf,
      let final := State.Returnstate .Vundef .Kstop mf
      Steps (SStep p.globalenv (FunctionEntry2 p.globalenv)) source final ∧
      Mem.loadbytes mf bout (z : Int) ((2*xs.length+1 : Nat) : Int) =
        some (pack (Shirudo.Hex.encode xs ++ [0])) ∧
      mf.access = m.access ∧ mf.nextblock = m.nextblock ∧
      (∀ (b : Block) (off : _root_.Int),
        b ≠ bout ∨ off < (z : _root_.Int) ∨
        (z : _root_.Int) + ((2*xs.length+1 : Nat) : _root_.Int) ≤ off →
        ZMap.get off (PMap.get b mf.contents) = ZMap.get off (PMap.get b m.contents)) ∧
      (∀ t reached, Star (Step2 p.globalenv) source t reached →
        t = E0 ∧ Steps (SStep p.globalenv (FunctionEntry2 p.globalenv)) reached final) ∧
      Acc (fun next current => ∃ t, Step2 p.globalenv current t next) source := by
  obtain ⟨mf, hrun, hout, hperm, hnext, hframe⟩ :=
    hex_encode_refines m bin bout a z xs ha₀ ha hz hdisj htdisj ht hw hbyte hread
  exact ⟨mf, hrun, hout, hperm, hnext, hframe,
    all_prefixes p hrun (return_stops p.globalenv _ mf),
    terminates p hrun (return_stops p.globalenv _ mf)⟩

#print axioms hex_encode_total

end HexRefinement
