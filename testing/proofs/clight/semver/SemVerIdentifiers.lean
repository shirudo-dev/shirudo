-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import SemVerStep

open CC ShirudoClight Semver_parse

namespace SemVerParse
open Shirudo.SemVer

private abbrev f := f_semver_identifiers
private abbrev stmt (s : Stmt) (k : Cont) (t : TempEnv) (m : Mem) :=
  State.State f s k emptyEnv t m
private abbrev finish (ok : Bool) (m : Mem) := State.Returnstate (Val.ofBool ok) .Kstop m

private abbrev outer := left (right f.fn_body)
private abbrev done := right (right f.fn_body)
private abbrev outerK : Cont := .Kseq done .Kstop
private abbrev outerBody := right (body outer)
private abbrev outerBodyK : Cont := .Kloop1 (body outer) (incr outer) outerK
private abbrev inner := left (right outerBody)
private abbrev checkIdent := right (right outerBody)
private abbrev innerK : Cont := .Kseq checkIdent outerBodyK
private abbrev innerBody := body inner
private abbrev innerBodyK : Cont := .Kloop1 innerBody (incr inner) innerK

private def readPos (t : TempEnv) (b : Block) (o len i : Nat) (pre : Bool) :=
  t.get _s = some (ptr b o) ∧ t.get _len = some (word len) ∧
  t.get _i = some (word i) ∧ t.get _prerelease = some (Val.ofBool pre)

private theorem afterLimit (m : Mem) (t : TempEnv) (b : Block) (o len i n : Nat) (pre : Bool)
    (h : readPos t b o len i pre) (hn : t.get _n = some (word n))
    (hl : len < 2^64) (he : i + n = len) :
    ∃ t', readPos t' b o len i pre ∧ t'.get _n = some (word n) ∧
      Run (stmt inner innerK t m) (stmt checkIdent outerBodyK t' m) := by
  obtain ⟨hs, hlen, hi, hp⟩ := h
  have hlt : ¬ i + n < len := by omega
  have hc := long_lt m (i+n) len (by omega) hl
  refine ⟨t.set _t'1 (.Vint 0), ?_, ?_, ?_⟩
  · unfold readPos
    semver_simp
  · semver_simp
  · change Run (stmt (.Sloop innerBody .Sskip) innerK t m) _
    repeat (first | exact Steps.refl _ | (rw [addOneValue]; exact Steps.refl _) | semver_next)


private abbrev acceptByte := right innerBody
private abbrev classK : Cont :=
  .Kseq (right (left (left acceptByte))) (.Kseq (right (left acceptByte))
    (.Kseq (right acceptByte) innerBodyK))

private def haveByte (t : TempEnv) (x : UInt8) : TempEnv :=
  ((t.set _t'13 (bv x)).set _t'1 (Val.ofBool true)).set _t'12 (bv x)

private theorem afterDot (m : Mem) (t : TempEnv) (b : Block) (o len i n : Nat)
    (pre : Bool) (x : UInt8)
    (h : readPos t b o len i pre) (hn : t.get _n = some (word n))
    (hl : i + n < len) (hr : o + len < 2^64)
    (hx : x.toNat = 46)
    (hread : Mem.load .Mint8unsigned m b ((o + (i+n) : Nat) : Int) = some (bv x)) :
    ∃ t', readPos t' b o len i pre ∧ t'.get _n = some (word n) ∧
      Run (stmt inner innerK t m) (stmt checkIdent outerBodyK t' m) := by
  obtain ⟨hs, hlen, hi, hp⟩ := h
  have hc := long_lt m (i+n) len (by omega) (by omega)
  have hd := readChar m b (o + (i+n)) x (by omega) hread
  refine ⟨(t.set _t'13 (bv x)).set _t'1 (Val.ofBool false), ?_, ?_, ?_⟩
  · unfold readPos
    semver_simp
  · semver_simp
  · change Run (stmt (.Sloop innerBody .Sskip) innerK t m) _
    repeat (first | exact Steps.refl _ | (rw [addOneValue]; exact Steps.refl _) | semver_next)

private theorem callAlnum (m : Mem) (t : TempEnv) (b : Block) (o len i n : Nat)
    (pre : Bool) (x : UInt8)
    (h : readPos t b o len i pre) (hn : t.get _n = some (word n))
    (hl : i + n < len) (hr : o + len < 2^64)
    (hx : x.toNat ≠ 46)
    (hread : Mem.load .Mint8unsigned m b ((o + (i+n) : Nat) : Int) = some (bv x)) :
    Run (stmt inner innerK t m)
      (.Callstate alnumFd [bv x] (.Kcall (some _t'2) f emptyEnv (haveByte t x) classK) m) := by
  obtain ⟨hs, hlen, hi, hp⟩ := h
  have hc := long_lt m (i+n) len (by omega) (by omega)
  have hd := readChar m b (o + (i+n)) x (by omega) hread
  change Run (stmt (.Sloop innerBody .Sskip) innerK t m) _
  repeat (first | exact Steps.refl _ | (rw [addOneValue]; exact Steps.refl _) | semver_next)

private theorem resumeClass (t : TempEnv) (m : Mem) (ret : BitVec 32) :
    Run (.Returnstate (.Vint ret) (.Kcall (some _t'2) f emptyEnv t classK) m)
      (stmt (.Sifthenelse (.Eunop .Onotbool (.Etempvar _t'2 tint) tint)
          (right (left (left acceptByte)) |> fun s => match s with
            | .Sifthenelse _ yes _ => yes | _ => .Sskip)
          (.Sset _t'3 (.Econst_int 0 tint)))
        (.Kseq (right (left acceptByte)) (.Kseq (right acceptByte) innerBodyK))
        (t.set _t'2 (.Vint ret)) m) :=
  advance_sound (n := 2) rfl

private def afterClass (t : TempEnv) (x : UInt8) (ret : BitVec 32) (n : Nat) : TempEnv :=
  let t := (haveByte t x).set _t'2 (.Vint ret)
  let t := if ret != 0 then t else t.set _t'11 (bv x)
  (t.set _t'3 (.Vint 0)).set _n (word (n+1))

private theorem runByte (ha : AlnumContract) (m : Mem) (t : TempEnv)
    (b : Block) (o len i n : Nat) (pre : Bool) (x : UInt8)
    (h : readPos t b o len i pre) (hn : t.get _n = some (word n))
    (hl : i + n < len) (hr : o + len < 2^64)
    (hx : x.toNat ≠ 46)
    (hread : Mem.load .Mint8unsigned m b ((o + (i+n) : Nat) : Int) = some (bv x)) :
    if isIdentByte x.toNat then
      ∃ t', readPos t' b o len i pre ∧ t'.get _n = some (word (n+1)) ∧
        Run (stmt inner innerK t m) (stmt inner innerK t' m)
    else Run (stmt inner innerK t m) (finish false m) := by
  obtain ⟨ret, hret, he⟩ := ha m x
  have hcall := (callAlnum m t b o len i n pre x h hn hl hr hx hread).trans
    ((extStep _ _ _ _ _ _ _ _ he).trans (resumeClass (haveByte t x) m ret))
  obtain ⟨hs, hlen, hi, hp⟩ := h
  have hd := readChar m b (o + (i+n)) x (by omega) hread
  have hc : isIdentByte x.toNat = ((ret != 0) || decide (x.toNat = 45)) := by
    rw [hret]
    rfl
  rw [hc]
  clear hret hc
  cases hsign : (ret != 0)
  · by_cases hchar : x.toNat = 45
    · simp only [hchar, decide_true, Bool.false_or, ite_true]
      refine ⟨afterClass t x ret n, ?_, ?_, hcall.trans ?_⟩
      · unfold afterClass haveByte readPos
        semver_simp
      · unfold afterClass haveByte
        semver_simp
      · simp only [afterClass, hsign, Bool.false_eq_true, ite_false]
        unfold haveByte
        repeat (first | exact Steps.refl _ | (rw [addOneValue]; exact Steps.refl _) | semver_next)
    · simp only [hchar, decide_false, Bool.false_or, Bool.false_eq_true, ite_false]
      refine hcall.trans ?_
      unfold haveByte
      repeat (first | exact Steps.refl _ | (rw [addOneValue]; exact Steps.refl _) | semver_next)
  · simp only [Bool.true_or, ite_true]
    refine ⟨afterClass t x ret n, ?_, ?_, hcall.trans ?_⟩
    · unfold afterClass haveByte readPos
      semver_simp
    · unfold afterClass haveByte
      semver_simp
    · simp only [afterClass, hsign, ite_true]
      unfold haveByte
      repeat (first | exact Steps.refl _ | (rw [addOneValue]; exact Steps.refl _) | semver_next)


private theorem scanIdentifier (ha : AlnumContract) (m : Mem) (b : Block)
    (o len i n : Nat) (pre : Bool) (t : TempEnv) (id rest : List UInt8)
    (hpos : readPos t b o len i pre) (hn : t.get _n = some (word n))
    (hr : o + len < 2^64) (hl : i + n + (id ++ rest).length = len)
    (hspan : SpanAt m b (o + (i+n)) (id ++ rest))
    (hsep : ∀ x ∈ id, x.toNat ≠ 46)
    (hend : ∀ x xs, rest = x :: xs → x.toNat = 46) :
    if id.all (fun x => isIdentByte x.toNat) then
      ∃ t', readPos t' b o len i pre ∧ t'.get _n = some (word (n+id.length)) ∧
        Run (stmt inner innerK t m) (stmt checkIdent outerBodyK t' m)
    else Run (stmt inner innerK t m) (finish false m) := by
  induction id generalizing t n with
  | nil =>
    simp only [List.all_nil, ite_true, List.length_nil, Nat.add_zero]
    cases rest with
    | nil =>
      exact afterLimit m t b o len i n pre hpos hn (by omega) (by simpa using hl)
    | cons x xs =>
      have hx := hend x xs rfl
      have hd := span_load hspan 0 (by simp)
      simp only [Nat.add_zero, List.nil_append, List.getElem_cons_zero] at hd
      exact afterDot m t b o len i n pre x hpos hn (by simp at hl; omega) hr hx hd
  | cons x xs ih =>
    have hfirst := span_load hspan 0 (by simp)
    simp only [Nat.add_zero, List.cons_append, List.getElem_cons_zero] at hfirst
    have hstep := runByte ha m t b o len i n pre x hpos hn (by simp at hl; omega) hr
      (hsep x List.mem_cons_self) hfirst
    cases hx : isIdentByte x.toNat
    · simpa only [List.all_cons, hx, Bool.false_and, Bool.false_eq_true, ite_false] using hstep
    · simp only [List.all_cons, hx, Bool.true_and, ite_true] at hstep ⊢
      obtain ⟨t', hp', hn', hstep⟩ := hstep
      have htail := span_drop hspan 1 (by simp)
      rw [show o + (i+n)+1 = o + (i+(n+1)) by omega] at htail
      have hnext := ih (n+1) t' hp' hn' (by simp at hl ⊢; omega) (by simpa using htail)
        (fun y hy => hsep y (List.mem_cons_of_mem _ hy))
      cases hv : xs.all (fun x => isIdentByte x.toNat)
      · simp only [hv, Bool.false_eq_true, ite_false] at hnext ⊢
        exact hstep.trans hnext
      · simp only [hv, ite_true] at hnext ⊢
        obtain ⟨u, hu, hnu, hnext⟩ := hnext
        refine ⟨u, hu, ?_, hstep.trans hnext⟩
        simpa only [List.length_cons, Nat.add_assoc, Nat.add_comm 1] using hnu

private def afterCheck := right checkIdent
private def checkFlag := right (left checkIdent)
private abbrev flagK : Cont := .Kseq afterCheck outerBodyK

private theorem checkEmpty (m : Mem) (b : Block) (o len i : Nat) (pre : Bool) (t : TempEnv)
    (h : readPos t b o len i pre) (hn : t.get _n = some (word 0)) :
    Run (stmt checkIdent outerBodyK t m) (finish false m) := by
  obtain ⟨hs, hl, hi, hp⟩ := h
  repeat (first | exact Steps.refl _ | semver_next)

private def willCheckDigits (pre : Bool) (xs : List UInt8) : Bool :=
  pre && decide (1 < xs.length) && decide ((xs.headD 0).toNat = 48)

private theorem leadingExpr (pre : Bool) (xs : List UInt8) :
    willCheckDigits pre xs = (pre && leadingZero (bytes xs)) := by
  cases xs with
  | nil => cases pre <;> rfl
  | cons x xs =>
    cases xs with
    | nil => cases pre <;> rfl
    | cons y ys =>
      have h : decide (x.toNat = 48) = (x.toNat == 48) :=
        Bool.eq_iff_iff.mpr (by simp)
      simp [willCheckDigits, leadingZero, h]

private theorem afterCheckFlag (hd : DigitsContract) (m : Mem) (b : Block)
    (o len i : Nat) (pre : Bool) (t : TempEnv) (xs : List UInt8)
    (h : readPos t b o len i pre) (hn : t.get _n = some (word xs.length))
    (hne : xs ≠ []) (hr : o + len < 2^64) (hiLen : i + xs.length ≤ len)
    (hspan : SpanAt m b (o+i) xs) :
    ∃ u, readPos u b o len i pre ∧ u.get _n = some (word xs.length) ∧
      u.get _t'4 = some (Val.ofBool (willCheckDigits pre xs && numeric (bytes xs))) ∧
      Run (stmt checkIdent outerBodyK t m) (stmt checkFlag flagK u m) := by
  obtain ⟨hs, hlen, hi, hp⟩ := h
  have hxlen : xs.length < 2^64 := by omega
  have hnonzero : xs.length ≠ 0 := by simpa using hne
  have hx := span_load hspan 0 (by omega)
  rw [Nat.add_zero] at hx
  have hh : xs[0] = xs.headD 0 := by cases xs <;> simp_all
  rw [hh] at hx
  have hRead := readChar m b (o+i) _ (by omega) hx
  have hdiglen := digitCount_le xs
  have hdigit : decide (digitCount xs = xs.length) = numeric (bytes xs) := by
    apply Bool.eq_iff_iff.mpr
    simpa only [decide_eq_true_eq] using digitCount_eq_length xs
  have hc := long_gt_one m xs.length hxlen
  cases pre
  · refine ⟨((t.set _t'5 (.Vint 0)).set _t'6 (.Vint 0)).set _t'4 (Val.ofBool false),
        ?_, ?_, ?_, ?_⟩
    · unfold readPos
      semver_simp
    · semver_simp
    · unfold willCheckDigits
      semver_simp
    · repeat (first | exact Steps.refl _ | semver_next)
  · by_cases hlong : 1 < xs.length
    · by_cases hz : (xs.headD 0).toNat = 48
      · let u := (((t.set _t'5 (Val.ofBool true)).set _t'10 (bv (xs.headD 0))).set
            _t'6 (Val.ofBool true))
        let flag := Val.ofBool (numeric (bytes xs))
        refine ⟨((u.set _t'7 (word (digitCount xs))).set _t'4 flag).set _t'4 flag, ?_, ?_, ?_, ?_⟩
        · unfold readPos u
          semver_simp
        · unfold u
          semver_simp
        · unfold u flag willCheckDigits
          semver_simp
        · let k : Cont := .Kcall (some _t'7) f emptyEnv u
            (.Kseq (.Sset _t'4 (.Ecast (.Ebinop .Oeq (.Etempvar _t'7 tulong)
              (.Etempvar _n tulong) tint) tbool)) (.Kseq (.Sset _t'4 (.Ecast (.Etempvar _t'4 tint) tbool))
                (.Kseq checkFlag flagK)))
          have hcall : Run (stmt checkIdent outerBodyK t m)
              (.Callstate digitsFd [ptr b (o+i), word xs.length] k m) := by
            unfold k u
            repeat (first | exact Steps.refl _ | semver_next)
          refine hcall.trans ((extStep _ _ _ _ _ _ _ _
            (hd m b (o+i) xs (by omega) hxlen hspan)).trans ?_)
          unfold k u flag
          repeat (first | exact Steps.refl _ | semver_next)
      · refine ⟨((((t.set _t'5 (Val.ofBool true)).set _t'10 (bv (xs.headD 0))).set
            _t'6 (Val.ofBool false)).set _t'4 (Val.ofBool false)), ?_, ?_, ?_, ?_⟩
        · unfold readPos
          semver_simp
        · semver_simp
        · unfold willCheckDigits
          semver_simp
        · repeat (first | exact Steps.refl _ | semver_next)
    · refine ⟨((t.set _t'5 (Val.ofBool false)).set _t'6 (.Vint 0)).set _t'4 (Val.ofBool false),
          ?_, ?_, ?_, ?_⟩
      · unfold readPos
        semver_simp
      · semver_simp
      · unfold willCheckDigits
        semver_simp
      · repeat (first | exact Steps.refl _ | semver_next)


private theorem flagsRejected (m : Mem) (t : TempEnv)
    (h : t.get _t'4 = some (Val.ofBool true)) :
    Run (stmt checkFlag flagK t m) (finish false m) := by
  repeat (first | exact Steps.refl _ | semver_next)

private theorem openOuter (m : Mem) (t : TempEnv) (b : Block) (o len i : Nat)
    (pre : Bool) (hp : readPos t b o len i pre) (hr : len < 2^64) (hi : i < len) :
    Run (stmt outer outerK t m) (stmt inner innerK (t.set _n (word 0)) m) := by
  obtain ⟨hs, hlen, hindex, hp⟩ := hp
  have hc := long_lt m i len (by omega) hr
  repeat (first | exact Steps.refl _ | semver_next)

private theorem closeOuter (m : Mem) (t : TempEnv) (b : Block) (o len : Nat) (pre : Bool)
    (hp : readPos t b o len len pre) (hr : len < 2^64) :
    Run (stmt outer outerK t m) (finish (decide (0 < len)) m) := by
  obtain ⟨hs, hlen, hindex, hp⟩ := hp
  have hc := long_lt m len len hr hr
  have hz := long_gt_zero m len hr
  repeat (first | exact Steps.refl _ | semver_next)
  cases h : decide (0 < len) <;> (repeat (first | exact Steps.refl _ | semver_next))

private theorem advanceOuter (m : Mem) (t : TempEnv) (b : Block) (o len i n : Nat) (pre : Bool)
    (hp : readPos t b o len i pre) (hn : t.get _n = some (word n))
    (ht : t.get _t'4 = some (Val.ofBool false))
    (hr : len < 2^64) (_hi : 0 < n) (hj : i + n ≤ len) :
    if i+n+1 = len then Run (stmt checkFlag flagK t m) (finish false m)
    else
      let j := if i+n < len then i+n+1 else i+n
      ∃ u, readPos u b o len j pre ∧
        Run (stmt checkFlag flagK t m) (stmt outer outerK u m) := by
  obtain ⟨hs, hlen, hindex, hpre⟩ := hp
  have hc := long_lt m (i+n) len (by omega) hr
  by_cases hlt : i+n < len
  · have he := long_eq m (i+n+1) len (by omega) hr
    by_cases hj' : i+n+1 = len
    · simp only [hj', ite_true]
      repeat (first | exact Steps.refl _ | semver_next)
    · simp only [hj', ite_false, hlt, ite_true]
      let u := (((t.set _i (word (i+n))).set _t'9 (word (i+n+1))).set
        _i (word (i+n+1))).set _t'8 (Val.ofBool false)
      refine ⟨u, ?_, ?_⟩
      · unfold readPos u
        semver_simp
      · unfold u
        repeat (first | exact Steps.refl _ | semver_next)
  · have hj' : i+n+1 ≠ len := by omega
    simp only [hj', ite_false, hlt]
    let u := (t.set _i (word (i+n))).set _t'8 (.Vint 0)
    refine ⟨u, ?_, ?_⟩
    · unfold readPos u
      semver_simp
    · unfold u
      repeat (first | exact Steps.refl _ | semver_next)

private theorem splitPrefix (id tail : List UInt8)
    (hsep : ∀ x ∈ id, x.toNat ≠ 46)
    (htail : ∀ x xs, tail = x :: xs → x.toNat = 46) :
    splitOn 46 (bytes (id ++ tail)) =
      bytes id :: (match tail with
        | [] => []
        | _ :: xs => splitOn 46 (bytes xs)) := by
  induction id with
  | nil =>
    cases tail with
    | nil => rfl
    | cons x xs => simp [splitOn, htail x xs rfl]
  | cons x xs ih =>
    simp only [List.cons_append, List.map_cons, splitOn, hsep x List.mem_cons_self, ite_false]
    rw [ih (fun y hy => hsep y (List.mem_cons_of_mem _ hy))]

private theorem splitParts (xs : List UInt8) :
    ∃ id tail, xs = id ++ tail ∧ (∀ x ∈ id, x.toNat ≠ 46) ∧
      (∀ x rest, tail = x :: rest → x.toNat = 46) := by
  induction xs with
  | nil => exact ⟨[], [], rfl, by simp, by simp⟩
  | cons x xs ih =>
    by_cases hx : x.toNat = 46
    · exact ⟨[], x::xs, rfl, by simp, by simp_all⟩
    · obtain ⟨id, tail, hxs, hsep, htail⟩ := ih
      exact ⟨x::id, tail, by simp [hxs], by simpa [hx] using hsep, htail⟩

private theorem allBytes (xs : List UInt8) :
    (bytes xs).all isIdentByte = xs.all (fun x => isIdentByte x.toNat) := by
  induction xs with
  | nil => rfl
  | cons x xs ih => simp only [List.map_cons, List.all_cons, ih]

private theorem runOuter (ha : AlnumContract) (hd : DigitsContract)
    (m : Mem) (b : Block) (o len : Nat) (pre : Bool) (hr : o + len < 2^64)
    (remaining : List UInt8) (i : Nat) (t : TempEnv)
    (hp : readPos t b o len i pre) (hl : i + remaining.length = len)
    (hne : remaining ≠ []) (hspan : SpanAt m b (o+i) remaining) :
    Run (stmt outer outerK t m)
      (finish ((splitOn 46 (bytes remaining)).all (identOk pre)) m) := by
  obtain ⟨id, tail, he, hsep, htail⟩ := splitParts remaining
  subst remaining
  have henter := openOuter m t b o len i pre hp (by omega)
    (by
      have hh : (id ++ tail).length ≠ 0 := by simpa using hne
      omega)
  have hp' : readPos (t.set _n (word 0)) b o len i pre := by
    obtain ⟨hs, hlen, hi, hpre⟩ := hp
    unfold readPos
    semver_simp
  have hs := scanIdentifier ha m b o len i 0 pre (t.set _n (word 0)) id tail hp'
    (PTree.gss _ _ _) hr (by simpa using hl) (by simpa using hspan) hsep htail
  rw [splitPrefix id tail hsep htail, List.all_cons, identOk, allBytes]
  cases hall : id.all (fun x => isIdentByte x.toNat)
  · simp only [hall, ite_false, Bool.false_eq_true] at hs
    simpa using henter.trans hs
  · simp only [hall, ite_true, Nat.zero_add] at hs
    obtain ⟨u, hu, hnu, hs⟩ := hs
    by_cases hid : id = []
    · subst id
      simpa using henter.trans (hs.trans (checkEmpty m b o len i pre u hu hnu))
    · have hnlen : 0 < id.length := by cases id <;> simp_all
      have hcheck := afterCheckFlag hd m b o len i pre u id hu hnu hid hr
        (by simp at hl; omega) (by simpa using span_take hspan id.length (by simp))
      obtain ⟨v, hv, hnv, hflag, hcheck⟩ := hcheck
      have hfront := henter.trans (hs.trans hcheck)
      have hzero : (bytes id).isEmpty = false := by cases id <;> simp_all
      have hb : (pre && numeric (bytes id) && leadingZero (bytes id)) =
          (willCheckDigits pre id && numeric (bytes id)) := by
        rw [leadingExpr, Bool.and_assoc, Bool.and_assoc,
          Bool.and_comm (numeric (bytes id))]
      simp only [hzero, Bool.not_false, Bool.true_and, hb]
      cases hbad : willCheckDigits pre id && numeric (bytes id)
      · simp only [hbad, Bool.not_false, Bool.true_and] at hflag ⊢
        have hnext := advanceOuter m v b o len i id.length pre hv hnv hflag
          (by omega) hnlen (by simp at hl; omega)
        cases tail with
        | nil =>
          have hend : i+id.length = len := by simpa using hl
          simp only [show i+id.length+1 ≠ len by omega, ite_false,
            show ¬i+id.length < len by omega] at hnext
          obtain ⟨w, hw, hnext⟩ := hnext
          rw [hend] at hw
          have hf := closeOuter m w b o len pre hw (by omega)
          simpa only [List.all_nil, decide_eq_true (show 0 < len by omega)] using
            hfront.trans (hnext.trans hf)
        | cons dot rest =>
          have hend : i+id.length+1+rest.length = len := by simp at hl; omega
          by_cases hrest : rest = []
          · subst rest
            have hlast : i+id.length+1 = len := by simpa using hend
            simp only [hlast, ite_true] at hnext
            simpa [splitOn, identOk] using hfront.trans hnext
          · have hrestLen : 0 < rest.length := by cases rest <;> simp_all
            simp only [show i+id.length+1 ≠ len by omega,
              show i+id.length < len by omega, ite_false, ite_true] at hnext
            obtain ⟨w, hw, hnext⟩ := hnext
            have hrSpan := span_drop hspan (id.length+1) (by simp)
            have hdropped : (id ++ dot :: rest).drop (id.length+1) = rest := by simp
            rw [hdropped, show o+i+(id.length+1) = o+(i+id.length+1) by omega] at hrSpan
            exact hfront.trans (hnext.trans (runOuter ha hd m b o len pre hr rest
              (i+id.length+1) w hw hend hrest hrSpan))
      · simp only [hbad, Bool.not_true, Bool.false_and] at hflag ⊢
        exact hfront.trans (flagsRejected m v hflag)
termination_by remaining.length
decreasing_by omega

private def startTemps (b : Block) (o len : Nat) (pre : Bool) :=
  ((((createUndefTemps f.fn_temps).set _s (ptr b o)).set _len (word len)).set
    _prerelease (Val.ofBool pre)).set _i (word 0)

private theorem enterIdentifiers (m : Mem) (b : Block) (o len : Nat) (pre : Bool) :
    Run (.Callstate (.Internal f) [ptr b o, word len, Val.ofBool pre] .Kstop m)
      (stmt outer outerK (startTemps b o len pre) m) :=
  advance_sound (n := 5) rfl

/-- The identifier validator accepts exactly the present spans accepted by the
existing model. It leaves the input and all other memory unchanged. -/
theorem semver_identifiers_refines (ha : AlnumContract) (hd : DigitsContract)
    (m : Mem) (b : Block) (o : Nat) (xs : List UInt8) (pre : Bool)
    (hr : o + xs.length < 2^64) (hspan : SpanAt m b o xs) :
    Run (.Callstate (.Internal f_semver_identifiers)
        [ptr b o, word xs.length, Val.ofBool pre] .Kstop m)
      (finish (identifiers pre (some (bytes xs))).isSome m) := by
  have henter := enterIdentifiers m b o xs.length pre
  have ht : readPos (startTemps b o xs.length pre) b o xs.length 0 pre := by
    unfold startTemps readPos
    semver_simp
  have hm : (identifiers pre (some (bytes xs))).isSome =
      (splitOn 46 (bytes xs)).all (identOk pre) := by
    change (if (splitOn 46 (bytes xs)).all (identOk pre) then
      some (splitOn 46 (bytes xs)) else none).isSome = _
    cases (splitOn 46 (bytes xs)).all (identOk pre) <;> rfl
  rw [hm]
  by_cases hnil : xs = []
  · subst xs
    exact henter.trans (closeOuter m _ b o 0 pre ht (by decide))
  · refine henter.trans (runOuter ha hd m b o xs.length pre hr xs 0 _ ht (by simp)
      hnil ?_)
    simpa using hspan

#print axioms semver_identifiers_refines

end SemVerParse
