-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import CStringSupport
import CCLib.HoareLong

open CC
open CC.Integers (Ptrofs)

namespace ShirudoClight

theorem rangePerm_subrange {m : Mem} {b : Block} {lo hi lo' hi' : _root_.Int}
    {k : PermKind} {p : Permission}
    (outer : Mem.rangePerm m b lo hi k p = true)
    (hl : lo ≤ lo') (hh : hi' ≤ hi) :
    Mem.rangePerm m b lo' hi' k p = true := by
  apply Mem.rangePerm_intro
  intro x hx hy
  exact Mem.rangePerm_perm _ _ _ _ _ _ outer x (by omega) (by omega)

theorem getN_take (c : ZMap MemVal) (ofs : _root_.Int) (n i : Nat) (h : i ≤ n) :
    (Mem.getN n ofs c).take i = Mem.getN i ofs c := by
  induction i generalizing n ofs with
  | zero => rfl
  | succ i ih =>
    cases n with
    | zero => omega
    | succ n =>
      simp only [Mem.getN, List.take_succ_cons]
      rw [ih (ofs + 1) n (by omega)]

theorem loadbytes_take {m : Mem} {b : Block} {ofs : _root_.Int} {xs : List MemVal}
    (hm : Mem.loadbytes m b ofs (xs.length : _root_.Int) = some xs)
    (i : Nat) (hi : i ≤ xs.length) :
    Mem.loadbytes m b ofs (i : _root_.Int) = some (xs.take i) := by
  have hr := loadbytes_range hm
  have ht : Mem.rangePerm m b ofs (ofs + (i : _root_.Int)) .Cur .Readable = true :=
    rangePerm_subrange hr (Int.le_refl _) (by omega)
  rw [Mem.loadbytes_result hr] at hm
  have hget : Mem.getN xs.length ofs (PMap.get b m.contents) = xs :=
    Option.some.inj (by simpa using hm)
  rw [Mem.loadbytes_result ht, Int.toNat_natCast, ← getN_take _ _ _ _ hi, hget]

theorem cstring_take {m : Mem} {b : Block} {ofs : _root_.Int} {xs : List UInt8}
    (hs : CStringAt m b ofs xs) (i : Nat) (hi : i ≤ xs.length) :
    Mem.loadbytes m b ofs (i : _root_.Int) = some (memBytes (xs.take i)) := by
  have hlen : (memBytes (xs ++ [0])).length = xs.length + 1 := by simp [memBytes]
  have h := loadbytes_take (xs := memBytes (xs ++ [0])) (by rw [hlen]; exact hs.2)
    i (by omega)
  simpa only [memBytes, ← List.map_take, List.take_append_of_le_length hi] using h

end ShirudoClight
