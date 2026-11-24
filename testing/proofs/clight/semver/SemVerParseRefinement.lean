-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import SemVerSuffix

open CC ShirudoClight Semver_parse

namespace SemVerParse
open Shirudo.SemVer

/-- The five writable cells of a `struct semver` at the base of its block. -/
def OutputAt (m : Mem) (b : Block) : Prop :=
  ∀ i : Nat, i < 5 → Mem.validAccess m .Mint64 b ((8*i : Nat) : Int) .Writable = true

private theorem dropPrefix {m : Mem} {b : Block} {o : Nat} {pre suffix : List UInt8}
    (h : CStringAt m b (o : Int) (pre ++ suffix)) :
    CStringAt m b ((o+pre.length : Nat) : Int) suffix := by
  simpa using cstring_drop h pre.length (by simp)

private theorem delimited (pre bld : Option (List UInt8)) :
    ∀ x tail, withSep 45 pre ++ withSep 43 bld = x :: tail → isDigit x.toNat = false := by
  cases pre <;> cases bld <;> intro x tail h <;> simp [withSep] at h
  all_goals obtain ⟨rfl, rfl⟩ := h; decide

/-- Every version accepted by the Lean model is accepted by the generated
parser. Its three core cells hold the exact modeled numbers. The prerelease
pointer and length select the original bytes immediately after the dash. -/
theorem semver_parse_refines_success (ha : AlnumContract) (hd : DigitsContract)
    (hlen : StrlenContract) (hscan : SpanUntilContract) (hnum : ParseNumberContract)
    (m : Mem) (bin bout : Block) (o : Nat) (xs : List UInt8)
    (ma mi pa : Nat) (pre build : List (List Nat))
    (hne : bin ≠ bout) (hlit : plusBlock ≠ bout)
    (hs : CStringAt m bin (o : Int) xs) (hr : o + xs.length < 2^64)
    (hplus : CStringAt m plusBlock 0 [43]) (hw : OutputAt m bout)
    (h : semverParse (bytes xs) = .valid ma mi pa pre build) :
    ∃ (parts : ParsedParts xs ma mi pa pre build) (m' : Mem),
      Run (.Callstate (.Internal f_semver_parse) [ptr bin o, ptr bout 0] .Kstop m)
        (.Returnstate (Val.ofBool true) .Kstop m') ∧
      Mem.load .Mint64 m' bout 0 = some (word ma) ∧
      Mem.load .Mint64 m' bout 8 = some (word mi) ∧
      Mem.load .Mint64 m' bout 16 = some (word pa) ∧
      PreLayout m' bin bout (o + parts.major.length + 1 +
        parts.minor.length + 1 + parts.patch.length) parts.preBytes := by
  obtain ⟨parts⟩ := successfulParts xs ma mi pa pre build h
  let s := withSep 45 parts.preBytes ++ withSep 43 parts.buildBytes
  let a := parts.major
  let b := parts.minor
  let c := parts.patch
  let endA := o+a.length+1
  let endB := endA+b.length+1
  let dash := endB+c.length
  have he : xs = a ++ 46 :: (b ++ 46 :: (c ++ s)) := by
    simpa only [s, a, b, c, List.append_assoc, List.cons_append, List.nil_append] using parts.text
  have hsA := he ▸ hs
  have hra : o + (a ++ 46 :: (b ++ 46 :: (c ++ s))).length < 2^64 := he ▸ hr
  have hrb : endA + (b ++ 46 :: (c ++ s)).length < 2^64 := by
    simp only [List.length_append, List.length_cons] at hra ⊢
    unfold endA
    omega
  have hrc : endB + (c ++ s).length < 2^64 := by
    simp only [List.length_append, List.length_cons] at hrb ⊢
    unfold endB
    omega
  have hrs : dash + s.length < 2^64 := by
    simp only [List.length_append] at hrc
    unfold dash
    omega
  have hdot : ∀ (tail : List UInt8) x z, 46 :: tail = x :: z → isDigit x.toNat = false := by
    intro tail x z he
    cases he
    decide
  obtain ⟨t0, ht0, he0⟩ := parseEnter m bin bout o
  obtain ⟨m1, ha1, hf1, t1, ht1, haRun⟩ :=
    coreSuccess hlen hd hnum m bin bout o ⟨0, by decide⟩ t0 a (46 :: (b ++ 46 :: (c ++ s))) ma
      ht0 hne hsA hra (hw 0 (by decide)) parts.majorValue
      (hdot _) (fun _ => ⟨_, rfl⟩)
  have hsB : CStringAt m1 bin (endA : Int) (b ++ 46 :: (c ++ s)) := by
    have hh := hf1.cstring hne hsA
    have hhead : CStringAt m1 bin (o : Int) ((a ++ [46]) ++ (b ++ 46 :: (c ++ s))) := by
      simpa only [List.append_assoc, List.singleton_append] using hh
    simpa only [endA, List.length_append, List.length_singleton, Nat.add_assoc] using dropPrefix hhead
  obtain ⟨m2, hb2, hf2, t2, ht2, hbRun⟩ :=
    coreSuccess hlen hd hnum m1 bin bout endA ⟨1, by decide⟩ t1 b (46 :: (c ++ s)) mi
      ht1 hne hsB hrb (hf1.writable (hw 1 (by decide))) parts.minorValue
      (hdot _) (fun _ => ⟨_, rfl⟩)
  have hsC : CStringAt m2 bin (endB : Int) (c ++ s) := by
    have hh := hf2.cstring hne hsB
    have hhead : CStringAt m2 bin (endA : Int) ((b ++ [46]) ++ (c ++ s)) := by
      simpa only [List.append_assoc, List.singleton_append] using hh
    simpa only [endB, List.length_append, List.length_singleton, Nat.add_assoc] using dropPrefix hhead
  obtain ⟨m3, hc3, hf3, t3, ht3, hcRun⟩ :=
    coreSuccess hlen hd hnum m2 bin bout endB ⟨2, by decide⟩ t2 c s pa
      ht2 hne hsC hrc (hf2.writable (hf1.writable (hw 2 (by decide))))
      parts.patchValue (delimited parts.preBytes parts.buildBytes) (by
        intro impossible
        exact (Nat.lt_irrefl 2 impossible).elim)
  have h3 : CoreTemps t3 bin bout dash 3 := by simpa [dash] using ht3
  have hsS : CStringAt m3 bin (dash : Int) s := dropPrefix (hf3.cstring hne hsC)
  have hplus3 := hf3.cstring hlit (hf2.cstring hlit (hf1.cstring hlit hplus))
  obtain ⟨m4, hsRun, hfS, hcoreS⟩ :=
    suffixAccepted ha hd hlen hscan m3 bin bout dash t3 parts.preBytes parts.buildBytes pre build
      h3 hne hlit hsS hrs hplus3 (hf3.writable (hf2.writable (hf1.writable (hw 3 (by decide)))))
      (hf3.writable (hf2.writable (hf1.writable (hw 4 (by decide)))))
      parts.preIds parts.buildIds
  have hloadA := hf3.cell (pos := 0) (Or.inl (by decide)) (hf2.cell (pos := 0) (Or.inl (by decide)) ha1)
  have hloadB := hf3.cell (pos := 8) (Or.inl (by decide)) hb2
  refine ⟨parts, m4, he0.trans (haRun.trans (hbRun.trans (hcRun.trans
    ((coreExit m3 t3 bin bout dash h3).trans hsRun)))), ?_, ?_, ?_, hfS⟩
  · exact (hcoreS 0 (by decide)).trans hloadA
  · exact (hcoreS 8 (by decide)).trans hloadB
  · exact (hcoreS 16 (by decide)).trans hc3

#print axioms semver_parse_refines_success

end SemVerParse
