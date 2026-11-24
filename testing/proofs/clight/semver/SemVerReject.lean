-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import SemVerParseRefinement
import TerminationSupport

open CC ShirudoClight Semver_parse

namespace SemVerParse
open Shirudo.SemVer

private def coreNext (o : Nat) (i : Fin 3) (part : List UInt8) :=
  o + part.length + (if i.val < 2 then 1 else 0)

private structure CoreAdvance (m : Mem) (bin bout : Block) (o : Nat) (i : Fin 3)
    (t : TempEnv) (input : List UInt8) where
  part : List UInt8
  rest : List UInt8
  value : Nat
  mem : Mem
  temps : TempEnv
  text : input = part ++ (if i.val < 2 then 46 :: rest else rest)
  numeral : numeral (bytes part) = some value
  frame : Frame m mem bout ((8*i.val : Nat) : Int)
  cstring : CStringAt mem bin (coreNext o i part : Int) rest
  range : coreNext o i part + rest.length < 2^64
  next : CoreTemps temps bin bout (coreNext o i part) (i.val+1)
  run : Run (coreHead t m) (coreHead temps mem)

private theorem coreAttempt (hlen : StrlenContract) (hd : DigitsContract)
    (hnum : ParseNumberContract) (m : Mem) (bin bout : Block) (o : Nat)
    (i : Fin 3) (t : TempEnv) (xs : List UInt8)
    (ht : CoreTemps t bin bout o i.val) (hne : bin ≠ bout)
    (hs : CStringAt m bin (o : Int) xs) (hr : o+xs.length < 2^64)
    (hw : Mem.validAccess m .Mint64 bout ((8*i.val : Nat) : Int) .Writable = true) :
    (∃ mf, Run (coreHead t m) (.Returnstate (Val.ofBool false) .Kstop mf)) ∨
      Nonempty (CoreAdvance m bin bout o i t xs) := by
  obtain ⟨ds, rest, he, hDigits, hrest⟩ := splitDigits xs
  have hSpan : CStringAt m bin (o : Int) (ds ++ rest) := he ▸ hs
  have hBound : o + (ds ++ rest).length < 2^64 := he ▸ hr
  by_cases hprefix : ds = [] ∨ leadingZero (bytes ds) = true
  · exact Or.inl ⟨m, coreRejectPrefix hlen hd m bin bout o i t ds rest ht hSpan hBound
      hDigits hrest hprefix⟩
  · have hCanonical := not_or.mp hprefix
    have hzero : leadingZero (bytes ds) = false := Bool.eq_false_iff.mpr hCanonical.2
    by_cases hbad : numeral (bytes ds) = none ∨ (i.val < 2 ∧ (rest.headD 0).toNat ≠ 46)
    · exact Or.inl (coreRejectNumberOrDot hlen hd hnum m bin bout o i t ds rest ht hne
        hSpan hBound hw hCanonical.1 hDigits hzero hrest hbad)
    · have hb := not_or.mp hbad
      cases hv : numeral (bytes ds) with
      | none => exact (hb.1 hv).elim
      | some v =>
        have hdot : i.val < 2 → ∃ tail, rest = 46 :: tail := by
          intro hh
          have hhead : (rest.headD 0).toNat = 46 := Classical.byContradiction
            (fun hz => hb.2 ⟨hh, hz⟩)
          cases rest with
          | nil => contradiction
          | cons x ys =>
            have hx : x = 46 := UInt8.toNat_inj.mp hhead
            subst x
            exact ⟨ys, rfl⟩
        obtain ⟨mf, _, hf, tf, hh, hrun⟩ :=
          coreSuccess hlen hd hnum m bin bout o i t ds rest v ht hne
            hSpan hBound hw hv hrest hdot
        have hread := hf.cstring hne hSpan
        by_cases hi : i.val < 2
        · obtain ⟨tail, heRest⟩ := hdot hi
          have ht' : CStringAt mf bin (coreNext o i ds : Int) tail := by
            have hdrop := cstring_drop hread (ds.length+1) (by simp [heRest])
            simpa [coreNext, hi, heRest, Nat.add_assoc] using hdrop
          refine Or.inr ⟨⟨ds, tail, v, mf, tf, ?_, hv, hf, ht', ?_, hh, hrun⟩⟩
          · simpa only [heRest, hi, ite_true] using he
          · simp only [List.length_append, heRest, List.length_cons] at hBound
            simp only [coreNext, hi, ite_true]
            omega
        · have hTail : CStringAt mf bin (coreNext o i ds : Int) rest := by
            simpa [coreNext, hi] using cstring_drop hread ds.length (by simp)
          refine Or.inr ⟨⟨ds, rest, v, mf, tf, ?_, hv, hf, hTail, ?_, hh, hrun⟩⟩
          · simpa only [hi, ite_false] using he
          · simp only [List.length_append] at hBound
            simp only [coreNext, hi, ite_false, Nat.add_zero]
            omega

private theorem splitPlus (xs : List UInt8) :
    ∃ pre bld, xs = pre ++ withSep 43 bld ∧ 43 ∉ bytes pre := by
  induction xs with
  | nil => exact ⟨[], none, rfl, by simp⟩
  | cons x xs ih =>
    by_cases hx : x = 43
    · subst x
      exact ⟨[], some xs, rfl, by simp⟩
    · obtain ⟨pre, bld, he, hn⟩ := ih
      have hn' : x.toNat ≠ 43 := by
        intro h
        exact hx (UInt8.toNat_inj.mp h)
      exact ⟨x :: pre, bld, by rw [he]; rfl, by simp [Ne.symm hn', hn]⟩

private theorem suffixParts (xs : List UInt8) :
    (∃ pre bld, xs = withSep 45 pre ++ withSep 43 bld ∧
        ∀ s, pre = some s → 43 ∉ bytes s) ∨
      (∃ x tail, xs = x :: tail ∧ x.toNat ≠ 45 ∧ x.toNat ≠ 43) := by
  cases xs with
  | nil => exact Or.inl ⟨none, none, rfl, by simp⟩
  | cons x xs =>
    by_cases h45 : x.toNat = 45
    · have hx : x = 45 := UInt8.toNat_inj.mp h45
      subst x
      obtain ⟨pre, bld, he, hp⟩ := splitPlus xs
      refine Or.inl ⟨some pre, bld, by rw [he]; rfl, ?_⟩
      intro text ht
      cases ht
      exact hp
    · by_cases h43 : x.toNat = 43
      · have hx : x = 43 := UInt8.toNat_inj.mp h43
        subst x
        exact Or.inl ⟨none, some xs, rfl, by simp⟩
      · exact Or.inr ⟨x, xs, rfl, h45, h43⟩

/-- An invalid model result always takes a false-return path in the generated
parser. The caller supplies writable output cells even when parsing fails. -/
theorem semver_parse_refines_invalid (ha : AlnumContract) (hd : DigitsContract)
    (hlen : StrlenContract) (hscan : SpanUntilContract) (hnum : ParseNumberContract)
    (m : Mem) (bin bout : Block) (o : Nat) (xs invalid : List UInt8)
    (hne : bin ≠ bout) (hlit : plusBlock ≠ bout)
    (hs : CStringAt m bin (o : Int) xs) (hr : o + xs.length < 2^64)
    (hplus : CStringAt m plusBlock 0 [43]) (hw : OutputAt m bout)
    (h : semverParse (bytes xs) = .invalid (bytes invalid)) :
    ∃ mf, Run (.Callstate (.Internal f_semver_parse) [ptr bin o, ptr bout 0] .Kstop m)
      (.Returnstate (Val.ofBool false) .Kstop mf) := by
  obtain ⟨t, ht, henter⟩ := parseEnter m bin bout o
  rcases coreAttempt hlen hd hnum m bin bout o ⟨0, by decide⟩ t xs ht hne hs hr
      (hw 0 (by decide)) with ⟨f, hret⟩ | haStep
  · exact ⟨f, henter.trans hret⟩
  obtain ⟨a⟩ := haStep
  rcases coreAttempt hlen hd hnum a.mem bin bout _ ⟨1, by decide⟩ a.temps a.rest
      a.next hne a.cstring a.range (a.frame.writable (hw 1 (by decide))) with ⟨f, hret⟩ | hbStep
  · exact ⟨f, henter.trans (a.run.trans hret)⟩
  obtain ⟨b⟩ := hbStep
  rcases coreAttempt hlen hd hnum b.mem bin bout _ ⟨2, by decide⟩ b.temps b.rest
      b.next hne b.cstring b.range (b.frame.writable (a.frame.writable (hw 2 (by decide)))) with
      ⟨f, hret⟩ | hcStep
  · exact ⟨f, henter.trans (a.run.trans (b.run.trans hret))⟩
  obtain ⟨c⟩ := hcStep
  have hstart := henter.trans (a.run.trans (b.run.trans
    (c.run.trans (coreExit c.mem c.temps bin bout _ c.next))))
  have hp := c.frame.writable (b.frame.writable (a.frame.writable (hw 3 (by decide))))
  have hl := c.frame.writable (b.frame.writable (a.frame.writable (hw 4 (by decide))))
  have hplus' := c.frame.cstring hlit (b.frame.cstring hlit (a.frame.cstring hlit hplus))
  rcases suffixParts c.rest with ⟨pre, build, hsRest, hpre⟩ | ⟨x, ys, hrest, h45, h43⟩
  · have hbad : identifiers true (pre.map bytes) = none ∨
          identifiers false (build.map bytes) = none := by
      cases hp : identifiers true (pre.map bytes) with
      | none => exact Or.inl rfl
      | some pr =>
        cases hb : identifiers false (build.map bytes) with
        | none => exact Or.inr rfl
        | some bu =>
          have he : xs = a.part ++ [46] ++ b.part ++ [46] ++ c.part ++
              withSep 45 pre ++ withSep 43 build := by
            calc
              xs = a.part ++ 46 :: a.rest := a.text
              _ = a.part ++ 46 :: (b.part ++ 46 :: b.rest) :=
                congrArg (fun tail => a.part ++ 46 :: tail) b.text
              _ = a.part ++ 46 :: (b.part ++ 46 :: (c.part ++ c.rest)) :=
                congrArg (fun tail => a.part ++ 46 :: (b.part ++ 46 :: tail)) c.text
              _ = a.part ++ 46 :: (b.part ++ 46 ::
                    (c.part ++ (withSep 45 pre ++ withSep 43 build))) :=
                congrArg (fun tail => a.part ++ 46 :: (b.part ++ 46 :: (c.part ++ tail))) hsRest
              _ = _ := by simp only [List.append_assoc, List.cons_append, List.nil_append]
          let parts : ParsedParts xs a.value b.value c.value pr bu :=
            ⟨a.part, b.part, c.part, pre, build, he, a.numeral, b.numeral, c.numeral, hp, hb⟩
          have hvalid := modelAcceptsParts xs a.value b.value c.value pr bu parts
          rw [h] at hvalid
          contradiction
    obtain ⟨mf, hbad⟩ := suffixRejectIdentifiers ha hd hlen hscan c.mem bin bout _ c.temps
      pre build c.next hne hlit (hsRest ▸ c.cstring) (hsRest ▸ c.range) hplus' hp hl hpre hbad
    exact ⟨mf, hstart.trans hbad⟩
  · obtain ⟨mf, hbad⟩ := suffixRejectGarbage c.mem bin bout _ c.temps x ys c.next hne
      (hrest ▸ c.cstring) (hrest ▸ c.range) hp hl h45 h43
    exact ⟨mf, hstart.trans hbad⟩

#print axioms semver_parse_refines_invalid


/-- The successful return stores all modeled core numbers and a prerelease
view into the original input. An invalid return may leave partial writes. -/
def ParseLayout (m : Mem) (bin bout : Block) (o : Nat) (xs : List UInt8) :
    Version → Prop
  | .invalid _ => True
  | .valid ma mi pa pre build =>
    ∃ parts : ParsedParts xs ma mi pa pre build,
      Mem.load .Mint64 m bout 0 = some (word ma) ∧
      Mem.load .Mint64 m bout 8 = some (word mi) ∧
      Mem.load .Mint64 m bout 16 = some (word pa) ∧
      PreLayout m bin bout (o + parts.major.length + 1 +
        parts.minor.length + 1 + parts.patch.length) parts.preBytes

/-- The Clight parser returns the model's acceptance bit and realizes its
successful output layout. Every execution prefix extends to this result. -/
theorem semver_parse_refines (ha : AlnumContract) (hd : DigitsContract)
    (hlen : StrlenContract) (hspan : SpanUntilContract) (hnum : ParseNumberContract)
    (m : Mem) (bin bout : Block) (o : Nat) (xs : List UInt8)
    (hne : bin ≠ bout) (hlit : plusBlock ≠ bout)
    (hs : CStringAt m bin (o : Int) xs) (hr : o + xs.length < 2^64)
    (hplus : CStringAt m plusBlock 0 [43]) (hw : OutputAt m bout) :
    let source := State.Callstate (.Internal f_semver_parse) [ptr bin o, ptr bout 0] .Kstop m
    let model := semverParse (bytes xs)
    ∃ mf,
      let final := State.Returnstate (Val.ofBool model.isValid) .Kstop mf
      Run source final ∧ ParseLayout mf bin bout o xs model ∧
      (∀ t reached, Star (Step2 ge) source t reached → t = E0 ∧ Run reached final) := by
  cases h : semverParse (bytes xs) with
  | invalid refused =>
    have hr' := semverParse_invalid (bytes xs) refused h
    rw [hr'] at h
    obtain ⟨mf, hrun⟩ := semver_parse_refines_invalid ha hd hlen hspan hnum m bin bout o xs xs
      hne hlit hs hr hplus hw h
    exact ⟨mf, hrun, trivial, all_prefixes Semver_parse.prog hrun (return_stops ge _ mf)⟩
  | valid ma mi pa pre build =>
    obtain ⟨parts, mf, hrun, hma, hmi, hpa, hpre⟩ :=
      semver_parse_refines_success ha hd hlen hspan hnum m bin bout o xs ma mi pa pre build
        hne hlit hs hr hplus hw h
    exact ⟨mf, hrun, ⟨parts, hma, hmi, hpa, hpre⟩,
      all_prefixes Semver_parse.prog hrun (return_stops ge _ mf)⟩

#print axioms semver_parse_refines

end SemVerParse
