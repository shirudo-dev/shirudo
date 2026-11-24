-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import BufferSupport

open CC

namespace ShirudoClight

/-- A one-byte C store has exactly the range check and effects of storing
the corresponding byte representation. -/
theorem signed_char_store_eq (m : Mem) (b : Block) (ofs : _root_.Int) (v : Integers.Int) :
    Mem.store .Mint8signed m b ofs (.Vint v) =
      Mem.storebytes m b ofs (encodeVal .Mint8signed (.Vint v)) := by
  have len : (encodeVal .Mint8signed (.Vint v)).length = 1 := rfl
  simp only [Mem.store, Mem.validAccess, sizeChunk, alignChunk, Int.emod_one,
    beq_self_eq_true, Bool.and_true, Mem.storebytes, len]
  rfl

theorem storebytes_contents_append {m m₁ m₂ : Mem} {b : Block} {ofs : _root_.Int}
    {xs ys : List MemVal} (hx : Mem.storebytes m b ofs xs = some m₁)
    (hy : Mem.storebytes m₁ b (ofs + xs.length) ys = some m₂) :
    PMap.get b m₂.contents = Mem.setN (xs ++ ys) ofs (PMap.get b m.contents) := by
  rw [Mem.storebytes_contents hy, Mem.storebytes_contents hx, PMap.gss, PMap.gss, mem_setN_append]

end ShirudoClight
