-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import SemVerCore
import SemVerParts
import SemVerIdentifiers

open CC ShirudoClight Semver_parse
open CC.Integers (Ptrofs)

namespace SemVerParse
open Shirudo.SemVer

set_option maxRecDepth 8192
set_option maxHeartbeats 1500000

def plusBlock : Block := (ge.genv_genv.findSymbol ___stringlit_1).getD (Positive.ofNat 1)
abbrev spanUntilExt := ExtFun.EF_external "span_until"
  (mksignature [.Xptr, .Xlong, .Xptr] .Xlong cc_default)
abbrev spanUntilFd := FunDef.External spanUntilExt [cstr, tulong, cstr] tulong cc_default

/-- The prerequisite literal is initialized. The call returns the prefix before
the first plus byte within the supplied span and preserves memory. -/
def SpanUntilContract : Prop :=
  ∀ m b (o : Nat) xs, o + xs.length < 2^64 → SpanAt m b o xs →
    CStringAt m plusBlock 0 [43] →
    externalCall spanUntilExt ge.genv_genv.toSenv [ptr b o, word xs.length, ptr plusBlock 0]
      m E0 (word ((breakAt 43 (bytes xs)).1.length)) m

private abbrev postPre (t : TempEnv) (m : Mem) :=
  parseStmt (right (right (right suffixCode))) .Kstop t m

private def SuffixTemps (t : TempEnv) (bin bout : Block) (o : Nat) : Prop :=
  t.get _p = some (ptr bin o) ∧ t.get _v = some (ptr bout 0)

private theorem preAddr (b : Block) :
    lvalOfField ge versionTy _pre (ptr b 0) = some (b, (24 : Ptrofs), .Full) := rfl

private theorem preLenAddr (b : Block) :
    lvalOfField ge versionTy _pre_len (ptr b 0) = some (b, (32 : Ptrofs), .Full) := rfl

private theorem nullVal (m : Mem) :
    Cop.semCast (.Vint 0#32) tint (tptr tvoid) m = some (.Vlong 0) := rfl

private theorem assignNull (m : Mem) (b : Block) :
    doAssignLoc ge.genv_cenv cstr m b (24 : Ptrofs) .Full (.Vlong 0) =
      Mem.store .Mint64 m b 24 (.Vlong 0) := rfl

private theorem assignPre (m : Mem) (b bin : Block) (o : Nat) :
    doAssignLoc ge.genv_cenv cstr m b (24 : Ptrofs) .Full (ptr bin o) =
      Mem.store .Mint64 m b 24 (ptr bin o) := rfl

private theorem assignLen (m : Mem) (b : Block) (n : Nat) :
    doAssignLoc ge.genv_cenv tulong m b (32 : Ptrofs) .Full (word n) =
      Mem.store .Mint64 m b 32 (word n) := rfl

private theorem assignZero (m : Mem) (b : Block) :
    doAssignLoc ge.genv_cenv tulong m b (32 : Ptrofs) .Full (.Vlong 0) =
      Mem.store .Mint64 m b 32 (.Vlong 0) := rfl

private theorem storeFrame {m m' : Mem} {b : Block} {o : Int} {v : Val}
    (h : Mem.store .Mint64 m b o v = some m') : Frame m m' b o := by
  refine ⟨?_, ?_, fun c b a => Mem.validAccess_store_eq h c b a .Writable⟩
  · intro c b a hdisj
    apply Mem.load_store_other h c b a
    simpa [sizeChunk] using hdisj
  · intro other a n hne
    unfold Mem.loadbytes
    rw [Mem.rangePerm_store_eq h, Mem.store_contents h, PMap.gso _ _ _ _ (Ne.symm hne)]

private theorem writeCell (m : Mem) (b : Block) (o : Int) (v : Val)
    (h : Mem.validAccess m .Mint64 b o .Writable = true) :
    ∃ m', Mem.store .Mint64 m b o v = some m' := by
  simp only [Mem.store, h, ite_true]
  exact ⟨_, rfl⟩

private theorem readCell {m m' : Mem} {b : Block} {o : Int} {v : Val}
    (h : Mem.store .Mint64 m b o v = some m')
    (hv : Val.loadResult .Mint64 v = v) :
    Mem.load .Mint64 m' b o = some v := by
  rw [Mem.load_store_same h, hv]

private theorem clearPre (m : Mem) (bin bout : Block) (o : Nat) (t : TempEnv)
    (ht : SuffixTemps t bin bout o)
    (hp : Mem.validAccess m .Mint64 bout 24 .Writable = true)
    (hl : Mem.validAccess m .Mint64 bout 32 .Writable = true) :
    ∃ m1 m2, Frame m m1 bout 24 ∧ Frame m1 m2 bout 32 ∧
      Mem.load .Mint64 m2 bout 24 = some (.Vlong 0) ∧
      Mem.load .Mint64 m2 bout 32 = some (.Vlong 0) ∧
      Run (parseStmt suffixCode .Kstop t m)
        (parseStmt (right (right suffixCode)) .Kstop t m2) := by
  obtain ⟨m1, h1⟩ := writeCell m bout 24 (.Vlong 0) hp
  obtain ⟨m2, h2⟩ := writeCell m1 bout 32 (.Vlong 0) ((storeFrame h1).2.2 _ _ _ |>.trans hl)
  refine ⟨m1, m2, storeFrame h1, storeFrame h2,
    ((storeFrame h2).1 _ _ _ (Or.inr (Or.inl (by decide)))).trans (readCell h1 rfl),
    readCell h2 rfl, ?_⟩
  obtain ⟨hpt, hv⟩ := ht
  have haddr1 : doAssignLoc ge.genv_cenv cstr m bout (24 : Ptrofs) .Full (.Vlong 0) = some m1 :=
    (assignNull m bout).trans h1
  have haddr2 : doAssignLoc ge.genv_cenv tulong m1 bout (32 : Ptrofs) .Full (.Vlong 0) = some m2 :=
    (assignZero m1 bout).trans h2
  have hn := nullVal m
  have hnp : Cop.semCast (.Vlong 0) (tptr tvoid) cstr m = some (.Vlong 0) := rfl
  have hl0 : Cop.semCast (.Vint 0#32) tint tulong m1 = some (.Vlong 0) := rfl
  have hD0 : doDerefLoc (Ty.Tstruct _semver noattr) m bout 0#64 .Full =
      some (ptr bout 0) := rfl
  have hD1 : doDerefLoc (Ty.Tstruct _semver noattr) m1 bout 0#64 .Full =
      some (ptr bout 0) := rfl
  have hpre : lvalOfField ge (Ty.Tstruct _semver noattr) _pre (ptr bout 0) =
      some (bout, (24 : Ptrofs), .Full) := preAddr bout
  have hlen : lvalOfField ge (Ty.Tstruct _semver noattr) _pre_len (ptr bout 0) =
      some (bout, (32 : Ptrofs), .Full) := preLenAddr bout
  repeat (first
    | exact Steps.refl _
    | parse_next)

private theorem restHead (part : Option (List UInt8)) :
    (withSep (43 : UInt8) part).headD 0 = if part.isSome then 43 else 0 := by
  cases part <;> rfl

private theorem headRead {m : Mem} {b : Block} {o : Nat} {xs : List UInt8}
    (h : CStringAt m b (o : Int) xs) (ho : o < 2^64) :
    doDerefLoc tuchar m b (BitVec.ofNat 64 o) .Full = some (bv (xs.headD 0)) := by
  have hx := cstring_read h 0 (Nat.zero_le _)
  rw [Nat.add_zero] at hx
  exact readChar m b o _ ho (by cases xs <;> exact hx)

private theorem preAbsent (m : Mem) (bin bout : Block) (o : Nat)
    (t : TempEnv) (bld : Option (List UInt8)) (ht : SuffixTemps t bin bout o)
    (hr : o + (withSep 43 bld).length < 2^64)
    (hs : CStringAt m bin (o : Int) (withSep 43 bld)) :
    ∃ t', Run (parseStmt (right (right suffixCode)) .Kstop t m) (postPre t' m) ∧
      SuffixTemps t' bin bout o := by
  obtain ⟨hpt, hv⟩ := ht
  have hread := headRead hs (by omega)
  rw [restHead] at hread
  cases bld <;> (
    refine ⟨?_, ?_, ?_⟩
    case refine_2 => repeat (first | exact Steps.refl _ | parse_next)
    case refine_3 => unfold SuffixTemps; parse_simp)

private theorem prePresent (ha : AlnumContract) (hd : DigitsContract)
    (hstrlen : StrlenContract) (hspan : SpanUntilContract)
    (m : Mem) (bin bout : Block) (o : Nat) (t : TempEnv) (pre : List UInt8)
    (bld : Option (List UInt8)) (ids : List (List Nat)) (ht : SuffixTemps t bin bout o)
    (hr : o + (45 :: pre ++ withSep 43 bld).length < 2^64)
    (hs : CStringAt m bin (o : Int) (45 :: pre ++ withSep 43 bld))
    (hplus : CStringAt m plusBlock 0 [43])
    (hp : Mem.validAccess m .Mint64 bout 24 .Writable = true)
    (hl : Mem.validAccess m .Mint64 bout 32 .Writable = true)
    (hids : identifiers true (some (bytes pre)) = some ids) :
    ∃ m1 m2, Frame m m1 bout 24 ∧ Frame m1 m2 bout 32 ∧
      Mem.load .Mint64 m2 bout 24 = some (ptr bin (o+1)) ∧
      Mem.load .Mint64 m2 bout 32 = some (word pre.length) ∧
      ∃ t', Run (parseStmt (right (right suffixCode)) .Kstop t m) (postPre t' m2) ∧
        SuffixTemps t' bin bout (o + (1 + pre.length)) := by
  have hleft : CStringAt m bin ((o+1 : Nat) : Int) (pre ++ withSep 43 bld) := by
    simpa using cstring_drop hs 1 (by simp)
  have hbound : o+1+(pre ++ withSep 43 bld).length < 2^64 := by simp at hr ⊢; omega
  have hlength := hstrlen m bin (o+1) (pre ++ withSep 43 bld) hbound hleft
  have hspanFull := cstring_span hleft
  have hspanPre : SpanAt m bin (o+1) pre := by simpa using span_take hspanFull pre.length (by simp)
  have hscan := hspan m bin (o+1) (pre ++ withSep 43 bld) hbound hspanFull hplus
  have hcut : (breakAt 43 (bytes (pre ++ withSep 43 bld))).1.length = pre.length := by
    change (breakAt 43 ((pre ++ withSep 43 bld).map UInt8.toNat)).1.length = _
    rw [List.map_append, withSep_map, show (43 : UInt8).toNat = 43 by rfl,
      breakAt_withSep _ _ _ (identifiers_noPlus _ _ hids)]
    simp
  rw [hcut] at hscan
  have hvalidate := semver_identifiers_refines ha hd m bin (o+1) pre true (by simp at hbound; omega) hspanPre
  simp only [hids, Option.isSome_some] at hvalidate
  obtain ⟨m1, h1⟩ := writeCell m bout 24 (ptr bin (o+1)) hp
  obtain ⟨m2, h2⟩ := writeCell m1 bout 32 (word pre.length) ((storeFrame h1).2.2 _ _ _ |>.trans hl)
  refine ⟨m1, m2, storeFrame h1, storeFrame h2,
    ((storeFrame h2).1 _ _ _ (Or.inr (Or.inl (by decide)))).trans (readCell h1 rfl),
    readCell h2 rfl, ?_⟩
  obtain ⟨hpt, hv⟩ := ht
  have haddr1 := (assignPre m bout bin (o+1)).trans h1
  have haddr2 := (assignLen m1 bout pre.length).trans h2
  have hD0 : doDerefLoc (Ty.Tstruct _semver noattr) m bout 0#64 .Full =
      some (ptr bout 0) := rfl
  have hD1 : doDerefLoc (Ty.Tstruct _semver noattr) m1 bout 0#64 .Full =
      some (ptr bout 0) := rfl
  have hpre : lvalOfField ge (Ty.Tstruct _semver noattr) _pre (ptr bout 0) =
      some (bout, (24 : Ptrofs), .Full) := preAddr bout
  have hlen : lvalOfField ge (Ty.Tstruct _semver noattr) _pre_len (ptr bout 0) =
      some (bout, (32 : Ptrofs), .Full) := preLenAddr bout
  have hread := headRead hs (by omega)
  change doDerefLoc tuchar m bin (BitVec.ofNat 64 o) .Full = some (bv 45) at hread
  refine ⟨?_, ?_, ?_⟩
  case refine_2 =>
    repeat (first
      | exact Steps.refl _
      | refine (extStep _ _ _ _ _ _ _ _ hlength).trans ?_
      | refine (extStep _ _ _ _ _ _ _ _ hscan).trans ?_
      | refine (call_in_context _ (by rfl) hvalidate).trans ?_
      | parse_next)
  case refine_3 =>
    unfold SuffixTemps
    parse_simp

private theorem buildAccepted (ha : AlnumContract) (hd : DigitsContract)
    (hstrlen : StrlenContract) (m : Mem) (bin bout : Block) (o : Nat) (t : TempEnv)
    (bld : Option (List UInt8)) (ids : List (List Nat))
    (ht : SuffixTemps t bin bout o)
    (hr : o + (withSep 43 bld).length < 2^64)
    (hs : CStringAt m bin (o : Int) (withSep 43 bld))
    (hids : identifiers false (bld.map bytes) = some ids) :
    Run (postPre t m) (.Returnstate (Val.ofBool true) .Kstop m) := by
  obtain ⟨hpt, hv⟩ := ht
  have hread := headRead hs (by omega)
  cases bld with
  | none =>
    change doDerefLoc tuchar m bin (BitVec.ofNat 64 o) .Full = some (bv 0) at hread
    repeat (first | exact Steps.refl _ | parse_next)
  | some bld =>
    change doDerefLoc tuchar m bin (BitVec.ofNat 64 o) .Full = some (bv 43) at hread
    have htail : CStringAt m bin ((o+1 : Nat) : Int) bld := by
      simpa [withSep] using cstring_drop hs 1 (by simp [withSep])
    have htailBound : o+1+bld.length < 2^64 := by simp [withSep] at hr; omega
    have hlength := hstrlen m bin (o+1) bld htailBound htail
    have hid := semver_identifiers_refines ha hd m bin (o+1) bld false htailBound (cstring_span htail)
    simp only [Option.map_some] at hids
    simp only [hids, Option.isSome_some] at hid
    have hend : CStringAt m bin ((o+(1+bld.length) : Nat) : Int) [] := by
      simpa only [List.drop_length, Nat.add_assoc] using cstring_drop htail bld.length (Nat.le_refl _)
    have hnull := headRead hend (by omega)
    change doDerefLoc tuchar m bin (BitVec.ofNat 64 (o+(1+bld.length))) .Full = some (bv 0) at hnull
    repeat (first
      | exact Steps.refl _
      | refine (extStep _ _ _ _ _ _ _ _ hlength).trans ?_
      | refine (call_in_context _ (by rfl) hid).trans ?_
      | parse_next)


theorem Frame.cstring {m m' : Mem} {bout bin : Block} {ofs pos : Int} {xs : List UInt8}
    (h : Frame m m' bout ofs) (hne : bin ≠ bout) (hs : CStringAt m bin pos xs) :
    CStringAt m' bin pos xs :=
  ⟨hs.1, (h.2.1 _ _ _ hne).trans hs.2⟩

theorem Frame.writable {m m' : Mem} {bout b : Block} {ofs pos : Int}
    (h : Frame m m' bout ofs) (ha : Mem.validAccess m .Mint64 b pos .Writable = true) :
    Mem.validAccess m' .Mint64 b pos .Writable = true :=
  (h.2.2 _ _ _).trans ha

theorem Frame.cell {m m' : Mem} {bout : Block} {ofs pos : Int} {v : Val}
    (h : Frame m m' bout ofs) (hne : pos + 8 ≤ ofs ∨ ofs + 8 ≤ pos)
    (hv : Mem.load .Mint64 m bout pos = some v) :
    Mem.load .Mint64 m' bout pos = some v :=
  (h.1 _ _ _ (by simpa [sizeChunk] using Or.inr (a := bout ≠ bout) hne)).trans hv

/-- An absent prerelease has a null pointer and zero length. A present one
is a view into the input block immediately after its dash. -/
def PreLayout (m : Mem) (bin bout : Block) (dash : Nat)
    (pre : Option (List UInt8)) : Prop :=
  match pre with
  | none => Mem.load .Mint64 m bout 24 = some (.Vlong 0) ∧
      Mem.load .Mint64 m bout 32 = some (.Vlong 0)
  | some xs => Mem.load .Mint64 m bout 24 = some (ptr bin (dash+1)) ∧
      Mem.load .Mint64 m bout 32 = some (word xs.length) ∧
      SpanAt m bin (dash+1) xs

theorem suffixAccepted (ha : AlnumContract) (hd : DigitsContract)
    (hlen : StrlenContract) (hspan : SpanUntilContract)
    (m : Mem) (bin bout : Block) (o : Nat) (t : TempEnv)
    (pre bld : Option (List UInt8)) (preIds buildIds : List (List Nat))
    (ht : CoreTemps t bin bout o 3) (hne : bin ≠ bout) (hglob : plusBlock ≠ bout)
    (hs : CStringAt m bin (o : Int) (withSep 45 pre ++ withSep 43 bld))
    (hr : o + (withSep 45 pre ++ withSep 43 bld).length < 2^64)
    (hplus : CStringAt m plusBlock 0 [43])
    (hp : Mem.validAccess m .Mint64 bout 24 .Writable = true)
    (hl : Mem.validAccess m .Mint64 bout 32 .Writable = true)
    (hpreIds : identifiers true (pre.map bytes) = some preIds)
    (hbldIds : identifiers false (bld.map bytes) = some buildIds) :
    ∃ m', Run (parseStmt suffixCode .Kstop t m) (.Returnstate (Val.ofBool true) .Kstop m') ∧
      PreLayout m' bin bout o pre ∧
      (∀ a, a + 8 ≤ 24 → Mem.load .Mint64 m' bout a = Mem.load .Mint64 m bout a) := by
  have htemps := And.intro ht.1 ht.2.1
  obtain ⟨m1, m2, hf1, hf2, hreadP, hreadL, hclear⟩ :=
    clearPre m bin bout o t htemps hp hl
  have hs2 := hf2.cstring hne (hf1.cstring hne hs)
  have hplus2 := hf2.cstring hglob (hf1.cstring hglob hplus)
  have hcore : ∀ a, a + 8 ≤ 24 → Mem.load .Mint64 m2 bout a = Mem.load .Mint64 m bout a := by
    intro a h
    exact (hf2.1 _ _ _ (Or.inr (Or.inl (by simpa [sizeChunk] using Int.le_trans h (by decide : (24 : Int) ≤ 32))))).trans
      (hf1.1 _ _ _ (Or.inr (Or.inl (by simpa [sizeChunk] using h))))
  cases pre with
  | none =>
    simp only [withSep, List.nil_append] at hr hs2
    obtain ⟨u, hnone, hu⟩ := preAbsent m2 bin bout o t bld htemps hr hs2
    exact ⟨m2, hclear.trans (hnone.trans
      (buildAccepted ha hd hlen m2 bin bout o u bld buildIds hu hr hs2 hbldIds)),
      ⟨hreadP, hreadL⟩, hcore⟩
  | some pre =>
    simp only [withSep, List.cons_append] at hs2
    change o + (45 :: pre ++ withSep 43 bld).length < 2^64 at hr
    obtain ⟨m3, m4, hf3, hf4, hptr, hlength, u, hsome, hu⟩ :=
      prePresent ha hd hlen hspan m2 bin bout o t pre bld preIds htemps hr hs2 hplus2
        (hf2.writable (hf1.writable hp)) (hf2.writable (hf1.writable hl)) hpreIds
    have hs4 := hf4.cstring hne (hf3.cstring hne hs2)
    have hdrop : 1+pre.length ≤ (45 :: pre ++ withSep 43 bld).length := by
      simp only [List.length_cons, List.length_append]
      omega
    have hdropped := cstring_drop hs4 (1+pre.length) hdrop
    have hdropped' : CStringAt m4 bin ((o+(1+pre.length) : Nat) : Int) (withSep 43 bld) := by
      change CStringAt m4 bin ((o+(1+pre.length) : Nat) : Int)
        ((45 :: pre ++ withSep 43 bld).drop (1+pre.length)) at hdropped
      rw [show (45 :: pre ++ withSep 43 bld).drop (1+pre.length) = withSep 43 bld by
        rw [Nat.add_comm 1]
        simp] at hdropped
      exact hdropped
    have hr' : o+(1+pre.length)+(withSep 43 bld).length < 2^64 := by
      simp at hr
      omega
    have hpr' := cstring_drop hs4 1 (by simp)
    have hpr : SpanAt m4 bin (o+1) pre := by
      simpa [SpanAt] using cstring_take hpr' pre.length (by simp)
    refine ⟨m4, hclear.trans (hsome.trans (buildAccepted ha hd hlen m4 bin bout
      (o+(1+pre.length)) u bld buildIds hu hr' hdropped' hbldIds)), ⟨hptr, hlength, hpr⟩, ?_⟩
    intro a ha'
    exact (hf4.1 _ _ _ (Or.inr (Or.inl (by simpa [sizeChunk] using Int.le_trans ha' (by decide : (24 : Int) ≤ 32))))).trans
      ((hf3.1 _ _ _ (Or.inr (Or.inl (by simpa [sizeChunk] using ha')))).trans (hcore a ha'))


private theorem buildRejected (ha : AlnumContract) (hd : DigitsContract)
    (hstrlen : StrlenContract) (m : Mem) (bin bout : Block) (o : Nat) (t : TempEnv)
    (bld : List UInt8) (ht : SuffixTemps t bin bout o)
    (hr : o + (43 :: bld).length < 2^64)
    (hs : CStringAt m bin (o : Int) (43 :: bld))
    (hids : identifiers false (some (bytes bld)) = none) :
    Run (postPre t m) (.Returnstate (Val.ofBool false) .Kstop m) := by
  obtain ⟨hpt, hv⟩ := ht
  have hread := headRead hs (by omega)
  change doDerefLoc tuchar m bin (BitVec.ofNat 64 o) .Full = some (bv 43) at hread
  have htail : CStringAt m bin ((o+1 : Nat) : Int) bld := by
    simpa using cstring_drop hs 1 (by simp)
  have htailBound : o+1+bld.length < 2^64 := by simp at hr; omega
  have hlength := hstrlen m bin (o+1) bld htailBound htail
  have hid := semver_identifiers_refines ha hd m bin (o+1) bld false htailBound (cstring_span htail)
  simp only [hids, Option.isSome_none] at hid
  repeat (first
    | exact Steps.refl _
    | refine (extStep _ _ _ _ _ _ _ _ hlength).trans ?_
    | refine (call_in_context _ (by rfl) hid).trans ?_
    | parse_next)

private theorem preRejected (ha : AlnumContract) (hd : DigitsContract)
    (hstrlen : StrlenContract) (hspan : SpanUntilContract)
    (m : Mem) (bin bout : Block) (o : Nat) (t : TempEnv) (pre : List UInt8)
    (bld : Option (List UInt8)) (ht : SuffixTemps t bin bout o)
    (hr : o + (45 :: pre ++ withSep 43 bld).length < 2^64)
    (hs : CStringAt m bin (o : Int) (45 :: pre ++ withSep 43 bld))
    (hplus : CStringAt m plusBlock 0 [43])
    (hnoPlus : 43 ∉ bytes pre)
    (hids : identifiers true (some (bytes pre)) = none) :
    Run (parseStmt (right (right suffixCode)) .Kstop t m)
      (.Returnstate (Val.ofBool false) .Kstop m) := by
  obtain ⟨hpt, hv⟩ := ht
  have hleft : CStringAt m bin ((o+1 : Nat) : Int) (pre ++ withSep 43 bld) := by
    simpa using cstring_drop hs 1 (by simp)
  have hbound : o+1+(pre ++ withSep 43 bld).length < 2^64 := by simp at hr ⊢; omega
  have hlength := hstrlen m bin (o+1) (pre ++ withSep 43 bld) hbound hleft
  have hspanFull := cstring_span hleft
  have hspanPre : SpanAt m bin (o+1) pre := by simpa using span_take hspanFull pre.length (by simp)
  have hscan := hspan m bin (o+1) (pre ++ withSep 43 bld) hbound hspanFull hplus
  have hcut : (breakAt 43 (bytes (pre ++ withSep 43 bld))).1.length = pre.length := by
    change (breakAt 43 ((pre ++ withSep 43 bld).map UInt8.toNat)).1.length = _
    rw [List.map_append, withSep_map, show (43 : UInt8).toNat = 43 by rfl,
      breakAt_withSep _ _ _ hnoPlus]
    simp
  rw [hcut] at hscan
  have hid := semver_identifiers_refines ha hd m bin (o+1) pre true (by simp at hbound; omega) hspanPre
  simp only [hids, Option.isSome_none] at hid
  have hread := headRead hs (by omega)
  change doDerefLoc tuchar m bin (BitVec.ofNat 64 o) .Full = some (bv 45) at hread
  repeat (first
    | exact Steps.refl _
    | refine (extStep _ _ _ _ _ _ _ _ hlength).trans ?_
    | refine (extStep _ _ _ _ _ _ _ _ hscan).trans ?_
    | refine (call_in_context _ (by rfl) hid).trans ?_
    | parse_next)

theorem suffixRejectGarbage (m : Mem) (bin bout : Block) (o : Nat) (t : TempEnv)
    (x : UInt8) (xs : List UInt8)
    (ht : CoreTemps t bin bout o 3) (hne : bin ≠ bout)
    (hs : CStringAt m bin (o : Int) (x :: xs))
    (hr : o + (x :: xs).length < 2^64)
    (hp : Mem.validAccess m .Mint64 bout 24 .Writable = true)
    (hl : Mem.validAccess m .Mint64 bout 32 .Writable = true)
    (h45 : x.toNat ≠ 45) (h43 : x.toNat ≠ 43) :
    ∃ m', Run (parseStmt suffixCode .Kstop t m) (.Returnstate (Val.ofBool false) .Kstop m') := by
  have htemps := And.intro ht.1 ht.2.1
  obtain ⟨m1, m2, hf1, hf2, _, _, hclear⟩ := clearPre m bin bout o t htemps hp hl
  refine ⟨m2, hclear.trans ?_⟩
  have hs2 := hf2.cstring hne (hf1.cstring hne hs)
  obtain ⟨hpt, hv⟩ := htemps
  have hread := headRead hs2 (by omega)
  change doDerefLoc tuchar m2 bin (BitVec.ofNat 64 o) .Full = some (bv x) at hread
  have hz : x.toNat ≠ 0 := by
    intro h
    apply hs.1
    have hx : x = 0 := UInt8.toNat_inj.mp h
    rw [hx]
    exact List.mem_cons_self
  repeat (first | exact Steps.refl _ | parse_next)

theorem suffixRejectIdentifiers (ha : AlnumContract) (hd : DigitsContract)
    (hlen : StrlenContract) (hspan : SpanUntilContract)
    (m : Mem) (bin bout : Block) (o : Nat) (t : TempEnv)
    (pre bld : Option (List UInt8))
    (ht : CoreTemps t bin bout o 3) (hne : bin ≠ bout) (hglob : plusBlock ≠ bout)
    (hs : CStringAt m bin (o : Int) (withSep 45 pre ++ withSep 43 bld))
    (hr : o + (withSep 45 pre ++ withSep 43 bld).length < 2^64)
    (hplus : CStringAt m plusBlock 0 [43])
    (hp : Mem.validAccess m .Mint64 bout 24 .Writable = true)
    (hl : Mem.validAccess m .Mint64 bout 32 .Writable = true)
    (hnoPlus : ∀ text, pre = some text → 43 ∉ bytes text)
    (hbad : identifiers true (pre.map bytes) = none ∨ identifiers false (bld.map bytes) = none) :
    ∃ m', Run (parseStmt suffixCode .Kstop t m) (.Returnstate (Val.ofBool false) .Kstop m') := by
  have htemps := And.intro ht.1 ht.2.1
  obtain ⟨m1, m2, hf1, hf2, _, _, hclear⟩ := clearPre m bin bout o t htemps hp hl
  have hs2 := hf2.cstring hne (hf1.cstring hne hs)
  have hplus2 := hf2.cstring hglob (hf1.cstring hglob hplus)
  cases pre with
  | none =>
    simp only [withSep, List.nil_append] at hr hs2
    have hb := hbad.resolve_left (by simp [identifiers])
    cases bld with
    | none => contradiction
    | some bld =>
      obtain ⟨u, hnone, hu⟩ := preAbsent m2 bin bout o t (some bld) htemps hr hs2
      exact ⟨m2, hclear.trans (hnone.trans
        (buildRejected ha hd hlen m2 bin bout o u bld hu hr hs2 hb))⟩
  | some pre =>
    simp only [withSep, List.cons_append] at hs2
    change o + (45 :: pre ++ withSep 43 bld).length < 2^64 at hr
    cases hids : identifiers true (some (bytes pre)) with
    | none =>
      exact ⟨m2, hclear.trans (preRejected ha hd hlen hspan m2 bin bout o t pre bld htemps
        hr hs2 hplus2 (hnoPlus pre rfl) hids)⟩
    | some preIds =>
      have hb := hbad.resolve_left (by simpa only [Option.map_some, hids, reduceCtorEq] using
        (show ¬(some preIds : Option (List (List Nat))) = none by simp))
      cases bld with
      | none => contradiction
      | some bld =>
        obtain ⟨m3, m4, hf3, hf4, _, _, u, hsome, hu⟩ :=
          prePresent ha hd hlen hspan m2 bin bout o t pre (some bld) preIds htemps hr hs2 hplus2
            (hf2.writable (hf1.writable hp)) (hf2.writable (hf1.writable hl)) hids
        have hs4 := hf4.cstring hne (hf3.cstring hne hs2)
        have hdrop : 1+pre.length ≤ (45 :: pre ++ withSep 43 (some bld)).length := by
          simp only [List.length_cons, List.length_append]
          omega
        have hdropped := cstring_drop hs4 (1+pre.length) hdrop
        have hdropped' : CStringAt m4 bin ((o+(1+pre.length) : Nat) : Int) (43 :: bld) := by
          simpa [withSep, Nat.add_comm 1] using hdropped
        have hr' : o+(1+pre.length)+(43 :: bld).length < 2^64 := by
          simp [withSep] at hr ⊢
          omega
        exact ⟨m4, hclear.trans (hsome.trans
          (buildRejected ha hd hlen m4 bin bout (o+(1+pre.length)) u bld hu hr' hdropped' hb))⟩

end SemVerParse
