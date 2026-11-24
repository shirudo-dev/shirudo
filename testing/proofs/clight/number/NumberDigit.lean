-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import NumberRefinement

open CC ShirudoClight Number NumberRefinement

namespace NumberRefinement

set_option maxRecDepth 8192
set_option maxHeartbeats 500000

theorem below_succ {P : Nat → Prop} {N : Nat}
    (earlier : ∀ x, x < N → P x) (last : P N) :
    ∀ x, x < N + 1 → P x := by
  intro x hx
  rcases Nat.lt_or_eq_of_le (Nat.le_of_lt_succ hx) with h | h
  · exact earlier x h
  · rw [h]
    exact last

theorem below_zero {P : Nat → Prop} : ∀ x, x < 0 → P x :=
  fun _ h => (Nat.not_lt_zero _ h).elim

def DigitReturn (m : Mem) (base n : Nat) : Prop :=
  run (.Callstate (.Internal f_digit_value) [charVal (BitVec.ofNat 8 n), v32 base] .Kstop m)
    (.Returnstate (digitRet (digitValue base n)) .Kstop m)

theorem digit10_16 (m : Mem) : ∀ n, n < 16 → DigitReturn m 10 n := by
  refine @below_succ (DigitReturn m 10) 15 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 14 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 13 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 12 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 11 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 10 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 9 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 8 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 7 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 6 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 5 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 4 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 3 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 2 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 1 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 0 ?_ (advance_sound (n := 31) rfl)
  exact below_zero

theorem digit10_32 (m : Mem) : ∀ n, n < 32 → DigitReturn m 10 n := by
  refine @below_succ (DigitReturn m 10) 31 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 30 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 29 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 28 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 27 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 26 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 25 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 24 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 23 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 22 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 21 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 20 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 19 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 18 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 17 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 16 ?_ (advance_sound (n := 31) rfl)
  exact digit10_16 m

theorem digit10_48 (m : Mem) : ∀ n, n < 48 → DigitReturn m 10 n := by
  refine @below_succ (DigitReturn m 10) 47 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 46 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 45 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 44 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 43 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 42 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 41 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 40 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 39 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 38 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 37 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 36 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 35 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 34 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 33 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 32 ?_ (advance_sound (n := 31) rfl)
  exact digit10_32 m

theorem digit10_64 (m : Mem) : ∀ n, n < 64 → DigitReturn m 10 n := by
  refine @below_succ (DigitReturn m 10) 63 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 62 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 61 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 60 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 59 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 58 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 57 ?_ (advance_sound (n := 8) rfl)
  refine @below_succ (DigitReturn m 10) 56 ?_ (advance_sound (n := 8) rfl)
  refine @below_succ (DigitReturn m 10) 55 ?_ (advance_sound (n := 8) rfl)
  refine @below_succ (DigitReturn m 10) 54 ?_ (advance_sound (n := 8) rfl)
  refine @below_succ (DigitReturn m 10) 53 ?_ (advance_sound (n := 8) rfl)
  refine @below_succ (DigitReturn m 10) 52 ?_ (advance_sound (n := 8) rfl)
  refine @below_succ (DigitReturn m 10) 51 ?_ (advance_sound (n := 8) rfl)
  refine @below_succ (DigitReturn m 10) 50 ?_ (advance_sound (n := 8) rfl)
  refine @below_succ (DigitReturn m 10) 49 ?_ (advance_sound (n := 8) rfl)
  refine @below_succ (DigitReturn m 10) 48 ?_ (advance_sound (n := 8) rfl)
  exact digit10_48 m

theorem digit10_80 (m : Mem) : ∀ n, n < 80 → DigitReturn m 10 n := by
  refine @below_succ (DigitReturn m 10) 79 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 78 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 77 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 76 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 75 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 74 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 73 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 72 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 71 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 70 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 69 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 68 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 67 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 66 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 65 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 64 ?_ (advance_sound (n := 31) rfl)
  exact digit10_64 m

theorem digit10_96 (m : Mem) : ∀ n, n < 96 → DigitReturn m 10 n := by
  refine @below_succ (DigitReturn m 10) 95 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 94 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 93 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 92 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 91 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 90 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 89 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 88 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 87 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 86 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 85 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 84 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 83 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 82 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 81 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 80 ?_ (advance_sound (n := 31) rfl)
  exact digit10_80 m

theorem digit10_112 (m : Mem) : ∀ n, n < 112 → DigitReturn m 10 n := by
  refine @below_succ (DigitReturn m 10) 111 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 110 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 109 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 108 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 107 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 106 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 105 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 104 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 103 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 102 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 101 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 100 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 99 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 98 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 97 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 96 ?_ (advance_sound (n := 31) rfl)
  exact digit10_96 m

theorem digit10_128 (m : Mem) : ∀ n, n < 128 → DigitReturn m 10 n := by
  refine @below_succ (DigitReturn m 10) 127 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 126 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 125 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 124 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 123 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 122 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 121 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 120 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 119 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 118 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 117 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 116 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 115 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 114 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 113 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 112 ?_ (advance_sound (n := 31) rfl)
  exact digit10_112 m

theorem digit10_144 (m : Mem) : ∀ n, n < 144 → DigitReturn m 10 n := by
  refine @below_succ (DigitReturn m 10) 143 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 142 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 141 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 140 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 139 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 138 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 137 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 136 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 135 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 134 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 133 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 132 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 131 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 130 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 129 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 128 ?_ (advance_sound (n := 31) rfl)
  exact digit10_128 m

theorem digit10_160 (m : Mem) : ∀ n, n < 160 → DigitReturn m 10 n := by
  refine @below_succ (DigitReturn m 10) 159 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 158 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 157 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 156 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 155 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 154 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 153 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 152 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 151 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 150 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 149 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 148 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 147 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 146 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 145 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 144 ?_ (advance_sound (n := 31) rfl)
  exact digit10_144 m

theorem digit10_176 (m : Mem) : ∀ n, n < 176 → DigitReturn m 10 n := by
  refine @below_succ (DigitReturn m 10) 175 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 174 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 173 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 172 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 171 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 170 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 169 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 168 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 167 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 166 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 165 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 164 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 163 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 162 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 161 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 160 ?_ (advance_sound (n := 31) rfl)
  exact digit10_160 m

theorem digit10_192 (m : Mem) : ∀ n, n < 192 → DigitReturn m 10 n := by
  refine @below_succ (DigitReturn m 10) 191 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 190 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 189 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 188 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 187 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 186 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 185 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 184 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 183 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 182 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 181 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 180 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 179 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 178 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 177 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 176 ?_ (advance_sound (n := 31) rfl)
  exact digit10_176 m

theorem digit10_208 (m : Mem) : ∀ n, n < 208 → DigitReturn m 10 n := by
  refine @below_succ (DigitReturn m 10) 207 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 206 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 205 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 204 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 203 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 202 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 201 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 200 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 199 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 198 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 197 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 196 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 195 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 194 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 193 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 192 ?_ (advance_sound (n := 31) rfl)
  exact digit10_192 m

theorem digit10_224 (m : Mem) : ∀ n, n < 224 → DigitReturn m 10 n := by
  refine @below_succ (DigitReturn m 10) 223 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 222 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 221 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 220 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 219 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 218 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 217 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 216 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 215 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 214 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 213 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 212 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 211 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 210 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 209 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 208 ?_ (advance_sound (n := 31) rfl)
  exact digit10_208 m

theorem digit10_240 (m : Mem) : ∀ n, n < 240 → DigitReturn m 10 n := by
  refine @below_succ (DigitReturn m 10) 239 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 238 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 237 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 236 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 235 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 234 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 233 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 232 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 231 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 230 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 229 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 228 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 227 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 226 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 225 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 224 ?_ (advance_sound (n := 31) rfl)
  exact digit10_224 m

theorem digit10_256 (m : Mem) : ∀ n, n < 256 → DigitReturn m 10 n := by
  refine @below_succ (DigitReturn m 10) 255 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 254 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 253 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 252 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 251 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 250 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 249 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 248 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 247 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 246 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 245 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 244 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 243 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 242 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 241 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 10) 240 ?_ (advance_sound (n := 31) rfl)
  exact digit10_240 m

theorem digit16_16 (m : Mem) : ∀ n, n < 16 → DigitReturn m 16 n := by
  refine @below_succ (DigitReturn m 16) 15 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 14 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 13 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 12 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 11 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 10 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 9 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 8 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 7 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 6 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 5 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 4 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 3 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 2 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 1 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 0 ?_ (advance_sound (n := 31) rfl)
  exact below_zero

theorem digit16_32 (m : Mem) : ∀ n, n < 32 → DigitReturn m 16 n := by
  refine @below_succ (DigitReturn m 16) 31 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 30 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 29 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 28 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 27 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 26 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 25 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 24 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 23 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 22 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 21 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 20 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 19 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 18 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 17 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 16 ?_ (advance_sound (n := 31) rfl)
  exact digit16_16 m

theorem digit16_48 (m : Mem) : ∀ n, n < 48 → DigitReturn m 16 n := by
  refine @below_succ (DigitReturn m 16) 47 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 46 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 45 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 44 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 43 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 42 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 41 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 40 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 39 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 38 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 37 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 36 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 35 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 34 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 33 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 32 ?_ (advance_sound (n := 31) rfl)
  exact digit16_32 m

theorem digit16_64 (m : Mem) : ∀ n, n < 64 → DigitReturn m 16 n := by
  refine @below_succ (DigitReturn m 16) 63 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 62 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 61 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 60 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 59 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 58 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 57 ?_ (advance_sound (n := 8) rfl)
  refine @below_succ (DigitReturn m 16) 56 ?_ (advance_sound (n := 8) rfl)
  refine @below_succ (DigitReturn m 16) 55 ?_ (advance_sound (n := 8) rfl)
  refine @below_succ (DigitReturn m 16) 54 ?_ (advance_sound (n := 8) rfl)
  refine @below_succ (DigitReturn m 16) 53 ?_ (advance_sound (n := 8) rfl)
  refine @below_succ (DigitReturn m 16) 52 ?_ (advance_sound (n := 8) rfl)
  refine @below_succ (DigitReturn m 16) 51 ?_ (advance_sound (n := 8) rfl)
  refine @below_succ (DigitReturn m 16) 50 ?_ (advance_sound (n := 8) rfl)
  refine @below_succ (DigitReturn m 16) 49 ?_ (advance_sound (n := 8) rfl)
  refine @below_succ (DigitReturn m 16) 48 ?_ (advance_sound (n := 8) rfl)
  exact digit16_48 m

theorem digit16_80 (m : Mem) : ∀ n, n < 80 → DigitReturn m 16 n := by
  refine @below_succ (DigitReturn m 16) 79 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 78 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 77 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 76 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 75 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 74 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 73 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 72 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 71 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 70 ?_ (advance_sound (n := 30) rfl)
  refine @below_succ (DigitReturn m 16) 69 ?_ (advance_sound (n := 30) rfl)
  refine @below_succ (DigitReturn m 16) 68 ?_ (advance_sound (n := 30) rfl)
  refine @below_succ (DigitReturn m 16) 67 ?_ (advance_sound (n := 30) rfl)
  refine @below_succ (DigitReturn m 16) 66 ?_ (advance_sound (n := 30) rfl)
  refine @below_succ (DigitReturn m 16) 65 ?_ (advance_sound (n := 30) rfl)
  refine @below_succ (DigitReturn m 16) 64 ?_ (advance_sound (n := 31) rfl)
  exact digit16_64 m

theorem digit16_96 (m : Mem) : ∀ n, n < 96 → DigitReturn m 16 n := by
  refine @below_succ (DigitReturn m 16) 95 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 94 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 93 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 92 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 91 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 90 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 89 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 88 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 87 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 86 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 85 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 84 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 83 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 82 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 81 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 80 ?_ (advance_sound (n := 31) rfl)
  exact digit16_80 m

theorem digit16_112 (m : Mem) : ∀ n, n < 112 → DigitReturn m 16 n := by
  refine @below_succ (DigitReturn m 16) 111 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 110 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 109 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 108 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 107 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 106 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 105 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 104 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 103 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 102 ?_ (advance_sound (n := 19) rfl)
  refine @below_succ (DigitReturn m 16) 101 ?_ (advance_sound (n := 19) rfl)
  refine @below_succ (DigitReturn m 16) 100 ?_ (advance_sound (n := 19) rfl)
  refine @below_succ (DigitReturn m 16) 99 ?_ (advance_sound (n := 19) rfl)
  refine @below_succ (DigitReturn m 16) 98 ?_ (advance_sound (n := 19) rfl)
  refine @below_succ (DigitReturn m 16) 97 ?_ (advance_sound (n := 19) rfl)
  refine @below_succ (DigitReturn m 16) 96 ?_ (advance_sound (n := 31) rfl)
  exact digit16_96 m

theorem digit16_128 (m : Mem) : ∀ n, n < 128 → DigitReturn m 16 n := by
  refine @below_succ (DigitReturn m 16) 127 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 126 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 125 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 124 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 123 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 122 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 121 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 120 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 119 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 118 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 117 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 116 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 115 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 114 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 113 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 112 ?_ (advance_sound (n := 31) rfl)
  exact digit16_112 m

theorem digit16_144 (m : Mem) : ∀ n, n < 144 → DigitReturn m 16 n := by
  refine @below_succ (DigitReturn m 16) 143 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 142 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 141 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 140 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 139 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 138 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 137 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 136 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 135 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 134 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 133 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 132 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 131 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 130 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 129 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 128 ?_ (advance_sound (n := 31) rfl)
  exact digit16_128 m

theorem digit16_160 (m : Mem) : ∀ n, n < 160 → DigitReturn m 16 n := by
  refine @below_succ (DigitReturn m 16) 159 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 158 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 157 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 156 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 155 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 154 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 153 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 152 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 151 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 150 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 149 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 148 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 147 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 146 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 145 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 144 ?_ (advance_sound (n := 31) rfl)
  exact digit16_144 m

theorem digit16_176 (m : Mem) : ∀ n, n < 176 → DigitReturn m 16 n := by
  refine @below_succ (DigitReturn m 16) 175 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 174 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 173 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 172 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 171 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 170 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 169 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 168 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 167 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 166 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 165 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 164 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 163 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 162 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 161 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 160 ?_ (advance_sound (n := 31) rfl)
  exact digit16_160 m

theorem digit16_192 (m : Mem) : ∀ n, n < 192 → DigitReturn m 16 n := by
  refine @below_succ (DigitReturn m 16) 191 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 190 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 189 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 188 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 187 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 186 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 185 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 184 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 183 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 182 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 181 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 180 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 179 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 178 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 177 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 176 ?_ (advance_sound (n := 31) rfl)
  exact digit16_176 m

theorem digit16_208 (m : Mem) : ∀ n, n < 208 → DigitReturn m 16 n := by
  refine @below_succ (DigitReturn m 16) 207 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 206 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 205 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 204 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 203 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 202 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 201 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 200 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 199 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 198 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 197 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 196 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 195 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 194 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 193 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 192 ?_ (advance_sound (n := 31) rfl)
  exact digit16_192 m

theorem digit16_224 (m : Mem) : ∀ n, n < 224 → DigitReturn m 16 n := by
  refine @below_succ (DigitReturn m 16) 223 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 222 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 221 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 220 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 219 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 218 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 217 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 216 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 215 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 214 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 213 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 212 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 211 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 210 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 209 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 208 ?_ (advance_sound (n := 31) rfl)
  exact digit16_208 m

theorem digit16_240 (m : Mem) : ∀ n, n < 240 → DigitReturn m 16 n := by
  refine @below_succ (DigitReturn m 16) 239 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 238 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 237 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 236 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 235 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 234 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 233 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 232 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 231 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 230 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 229 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 228 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 227 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 226 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 225 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 224 ?_ (advance_sound (n := 31) rfl)
  exact digit16_224 m

theorem digit16_256 (m : Mem) : ∀ n, n < 256 → DigitReturn m 16 n := by
  refine @below_succ (DigitReturn m 16) 255 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 254 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 253 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 252 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 251 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 250 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 249 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 248 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 247 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 246 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 245 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 244 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 243 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 242 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 241 ?_ (advance_sound (n := 31) rfl)
  refine @below_succ (DigitReturn m 16) 240 ?_ (advance_sound (n := 31) rfl)
  exact digit16_240 m

theorem readDigit (m : Mem) (base : Nat) (hb : base = 10 ∨ base = 16) (u : BitVec 8) :
    run (.Callstate (.Internal f_digit_value) [charVal u, v32 base] .Kstop m)
      (.Returnstate (digitRet (digitValue base u.toNat)) .Kstop m) := by
  rcases hb with rfl | rfl
  · simpa only [DigitReturn, BitVec.ofNat_toNat, BitVec.setWidth_eq] using digit10_256 m u.toNat u.isLt
  · simpa only [DigitReturn, BitVec.ofNat_toNat, BitVec.setWidth_eq] using digit16_256 m u.toNat u.isLt

end NumberRefinement
