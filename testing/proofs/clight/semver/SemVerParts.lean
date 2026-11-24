-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import SemVerParseSupport

open CC ShirudoClight

namespace SemVerParse
open Shirudo.SemVer

/-- Insert a separator only when its suffix exists. -/
def withSep {α : Type} (sep : α) (rest : Option (List α)) : List α :=
  match rest with
  | none => []
  | some xs => sep :: xs

theorem withSep_map (f : α → β) (sep : α) (rest : Option (List α)) :
    (withSep sep rest).map f = withSep (f sep) (rest.map (List.map f)) := by
  cases rest <;> rfl

theorem byte_roundtrip (xs : List UInt8) : (bytes xs).map UInt8.ofNat = xs := by
  simp [List.map_map, Function.comp_def]

theorem bytes_inj {x y : List UInt8} (h : bytes x = bytes y) : x = y := by
  simpa only [byte_roundtrip] using congrArg (List.map UInt8.ofNat) h

private theorem validParts (s : List Nat) (ma mi pa : Nat) (pre build : List (List Nat))
    (h : semverParse s = .valid ma mi pa pre build) :
    ∃ a b c, splitOn 46 (breakAt 45 (breakAt 43 s).1).1 = [a, b, c] ∧
      numeral a = some ma ∧ numeral b = some mi ∧ numeral c = some pa ∧
      identifiers true (breakAt 45 (breakAt 43 s).1).2 = some pre ∧
      identifiers false (breakAt 43 s).2 = some build := by
  unfold semverParse at h
  split at h
  · next a b c hs =>
    split at h
    · next ha hb hc hp hbld =>
      simp only [Version.valid.injEq] at h
      obtain ⟨rfl, rfl, rfl, rfl, rfl⟩ := h
      exact ⟨a, b, c, hs, ha, hb, hc, hp, hbld⟩
    · simp at h
  · simp at h

private theorem appendBreak (sep : Nat) (xs : List Nat) :
    (breakAt sep xs).1 ++ withSep sep (breakAt sep xs).2 = xs := by
  have h := rejoin_breakAt sep xs
  cases hbr : breakAt sep xs with
  | mk l r =>
    rw [hbr] at h
    cases r <;> simpa [rejoin, withSep] using h

private theorem includedBytes {xs : List UInt8} {ys : List Nat}
    (h : ∀ y ∈ ys, y ∈ bytes xs) : bytes (ys.map UInt8.ofNat) = ys := by
  induction ys with
  | nil => rfl
  | cons a as ih =>
    obtain ⟨x, _, he⟩ := List.mem_map.1 (h a List.mem_cons_self)
    simp only [List.map_cons, ← he, UInt8.ofNat_toNat,
      ih (fun b hb => h b (List.mem_cons_of_mem _ hb))]

structure ParsedParts (input : List UInt8) (ma mi pa : Nat)
    (pre build : List (List Nat)) where
  major : List UInt8
  minor : List UInt8
  patch : List UInt8
  preBytes : Option (List UInt8)
  buildBytes : Option (List UInt8)
  text : input = major ++ [46] ++ minor ++ [46] ++ patch ++
    withSep 45 preBytes ++ withSep 43 buildBytes
  majorValue : numeral (bytes major) = some ma
  minorValue : numeral (bytes minor) = some mi
  patchValue : numeral (bytes patch) = some pa
  preIds : identifiers true (preBytes.map bytes) = some pre
  buildIds : identifiers false (buildBytes.map bytes) = some build

theorem successfulParts (xs : List UInt8) (ma mi pa : Nat) (pre build : List (List Nat))
    (h : semverParse (bytes xs) = .valid ma mi pa pre build) :
    Nonempty (ParsedParts xs ma mi pa pre build) := by
  obtain ⟨a, b, c, hcore, hm, hn, hp, hpre, hbuild⟩ := validParts _ _ _ _ _ _ h
  let plus := breakAt 43 (bytes xs)
  let dash := breakAt 45 plus.1
  have hsplit : splitOn 46 dash.1 = [a,b,c] := hcore
  have he := joinOn_splitOn 46 dash.1
  rw [hsplit] at he
  have hes : a ++ [46] ++ b ++ [46] ++ c = dash.1 := by
    simpa [joinOn, List.append_assoc] using he
  have hr := appendBreak 43 (bytes xs)
  have hr' := appendBreak 45 plus.1
  change plus.1 ++ withSep 43 plus.2 = bytes xs at hr
  change dash.1 ++ withSep 45 dash.2 = plus.1 at hr'
  rw [← hes] at hr'
  rw [← hr'] at hr
  have aBytes : bytes (a.map UInt8.ofNat) = a :=
    includedBytes (fun y hy => by rw [← hr]; simp [hy])
  have bBytes : bytes (b.map UInt8.ofNat) = b :=
    includedBytes (fun y hy => by rw [← hr]; simp [hy])
  have cBytes : bytes (c.map UInt8.ofNat) = c :=
    includedBytes (fun y hy => by rw [← hr]; simp [hy])
  have preRound : (dash.2.map (List.map UInt8.ofNat)).map bytes = dash.2 := by
    cases hd : dash.2 with
    | none => rfl
    | some ys =>
      simp only [Option.map_some, Option.some.injEq]
      apply includedBytes
      intro y hy
      rw [← hr]
      simp [withSep, hd, hy]
  have buildRound : (plus.2.map (List.map UInt8.ofNat)).map bytes = plus.2 := by
    cases hb : plus.2 with
    | none => rfl
    | some ys =>
      simp only [Option.map_some, Option.some.injEq]
      apply includedBytes
      intro y hy
      rw [← hr]
      simp [withSep, hb, hy]
  refine ⟨⟨a.map UInt8.ofNat, b.map UInt8.ofNat, c.map UInt8.ofNat,
    dash.2.map (List.map UInt8.ofNat), plus.2.map (List.map UInt8.ofNat),
    ?_, ?_, ?_, ?_, ?_, ?_⟩⟩
  · apply bytes_inj
    simpa only [List.map_append, withSep_map, aBytes, bBytes, cBytes,
      preRound, buildRound,
      show bytes [46] = [46] by rfl, show (45 : UInt8).toNat = 45 by rfl,
      show (43 : UInt8).toNat = 43 by rfl] using hr.symm
  · simpa only [aBytes] using hm
  · simpa only [bBytes] using hn
  · simpa only [cBytes] using hp
  · simpa only [preRound] using hpre
  · simpa only [buildRound] using hbuild


theorem breakAt_withSep (sep : Nat) (xs : List Nat) (rest : Option (List Nat))
    (h : sep ∉ xs) : breakAt sep (xs ++ withSep sep rest) = (xs, rest) := by
  induction xs with
  | nil => cases rest <;> simp [withSep, breakAt]
  | cons x xs ih =>
    simp only [List.mem_cons, not_or] at h
    have hne : x ≠ sep := Ne.symm h.1
    simp only [List.cons_append, breakAt, hne, ite_false, ih h.2]

theorem splitOn_withSep (sep : Nat) (xs rest : List Nat) (h : sep ∉ xs) :
    splitOn sep (xs ++ sep :: rest) = xs :: splitOn sep rest := by
  induction xs with
  | nil => simp [splitOn]
  | cons x xs ih =>
    simp only [List.mem_cons, not_or] at h
    have hne : x ≠ sep := Ne.symm h.1
    simp only [List.cons_append, splitOn, hne, ite_false, ih h.2]

theorem splitOn_withoutSep (sep : Nat) (xs : List Nat) (h : sep ∉ xs) :
    splitOn sep xs = [xs] := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    simp only [List.mem_cons, not_or] at h
    have hne : x ≠ sep := Ne.symm h.1
    simp only [splitOn, hne, ite_false, ih h.2]

theorem numeral_noSeparator (xs : List Nat) (v sep : Nat)
    (h : numeral xs = some v) (hsep : isDigit sep = false) : sep ∉ xs := by
  have hc := (numeral_some _ _ h).1
  simp only [canonical, Bool.and_eq_true] at hc
  intro hm
  have hn := List.all_eq_true.1 hc.1.2 sep hm
  simp_all

theorem identifiers_noPlus (xs : List Nat) (ids : List (List Nat))
    (h : identifiers true (some xs) = some ids) : 43 ∉ xs := by
  have hs := identifiers_some true (some xs) ids h
  obtain ⟨text, he, he'⟩ := hs.resolve_left (by simp)
  simp only [Option.some.injEq] at he
  subst text
  have hok := identifiers_ok true (some xs) ids h
  have heq := joinOn_splitOn 46 xs
  rw [← he'] at heq
  have hall : ∀ l ∈ ids, 43 ∉ l := by
    intro l hin hx
    have hi := hok l hin
    simp only [identOk, Bool.and_eq_true] at hi
    have hh := List.all_eq_true.1 hi.1.2 43 hx
    contradiction
  have allJoin (zs : List (List Nat)) (h : ∀ l ∈ zs, 43 ∉ l) : 43 ∉ joinOn 46 zs := by
    induction zs with
    | nil => simp [joinOn]
    | cons a as ih =>
      have ha := h a List.mem_cons_self
      cases as with
      | nil => simpa [joinOn] using ha
      | cons b bs =>
        simp only [joinOn, List.mem_append, List.mem_cons, not_or]
        exact ⟨ha, by decide, ih (fun l hl => h l (List.mem_cons_of_mem _ hl))⟩
  rw [← heq]
  exact allJoin ids hall

theorem modelAcceptsParts (xs : List UInt8) (ma mi pa : Nat) (pre build : List (List Nat))
    (parts : ParsedParts xs ma mi pa pre build) :
    semverParse (bytes xs) = .valid ma mi pa pre build := by
  let a := bytes parts.major
  let b := bytes parts.minor
  let c := bytes parts.patch
  let pr := parts.preBytes.map bytes
  let bd := parts.buildBytes.map bytes
  let core := a ++ [46] ++ b ++ [46] ++ c
  have htext : bytes xs = (core ++ withSep 45 pr) ++ withSep 43 bd := by
    rw [parts.text]
    simp only [core, a, b, c, pr, bd, List.map_append, withSep_map,
      show bytes [46] = [46] by rfl, show (45 : UInt8).toNat = 45 by rfl,
      show (43 : UInt8).toNat = 43 by rfl]
  have hcore (sep : Nat) (hd : isDigit sep = false) (hdot : sep ≠ 46) : sep ∉ core := by
    simp only [core, List.mem_append, List.mem_singleton, not_or]
    exact ⟨⟨⟨⟨numeral_noSeparator a ma sep parts.majorValue hd, hdot⟩,
      numeral_noSeparator b mi sep parts.minorValue hd⟩, hdot⟩,
      numeral_noSeparator c pa sep parts.patchValue hd⟩
  have hpre : 43 ∉ withSep 45 pr := by
    have hp : identifiers true pr = some pre := parts.preIds
    cases hpr : pr with
    | none => simp [withSep]
    | some text =>
      rw [hpr] at hp
      have hno := identifiers_noPlus _ _ hp
      simpa [withSep] using hno
  have h43 : breakAt 43 (bytes xs) = (core ++ withSep 45 pr, bd) := by
    rw [htext]
    apply breakAt_withSep
    simp only [List.mem_append, not_or]
    exact ⟨hcore 43 (by decide) (by decide), hpre⟩
  have h45 : breakAt 45 (core ++ withSep 45 pr) = (core, pr) :=
    breakAt_withSep _ _ _ (hcore 45 (by decide) (by decide))
  have h46 : splitOn 46 core = [a, b, c] := by
    simp only [core, List.append_assoc, List.cons_append, List.nil_append]
    rw [splitOn_withSep _ _ _ (numeral_noSeparator a ma 46 parts.majorValue (by decide)),
      splitOn_withSep _ _ _ (numeral_noSeparator b mi 46 parts.minorValue (by decide)),
      splitOn_withoutSep _ _ (numeral_noSeparator c pa 46 parts.patchValue (by decide))]
  have hp : identifiers true pr = some pre := parts.preIds
  have hb : identifiers false bd = some build := parts.buildIds
  have ha : numeral a = some ma := parts.majorValue
  have hn : numeral b = some mi := parts.minorValue
  have hc : numeral c = some pa := parts.patchValue
  unfold semverParse
  simp only [h43, h45, h46, hp, hb, ha, hn, hc]

end SemVerParse
