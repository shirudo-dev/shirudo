-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import SemVerStep
import SemVerNumber

open CC ShirudoClight Semver_parse
open CC.Integers (Ptrofs)

namespace SemVerParse
open Shirudo.SemVer

set_option maxRecDepth 8192
set_option maxHeartbeats 3500000

abbrev parseFn := f_semver_parse
abbrev versionTy := Ty.Tstruct _semver noattr
abbrev versionPtr := tptr versionTy
abbrev coreLoop := right (left (right parseFn.fn_body))
abbrev suffixCode := right (right parseFn.fn_body)
abbrev parseStmt (s : Stmt) (k : Cont) (t : TempEnv) (m : Mem) :=
  State.State parseFn s k emptyEnv t m
abbrev coreHead (t : TempEnv) (m : Mem) :=
  parseStmt coreLoop (.Kseq suffixCode .Kstop) t m

abbrev strlenExt := ExtFun.EF_external "strlen" (mksignature [.Xptr] .Xlong cc_default)
abbrev strlenFd := FunDef.External strlenExt [cstr] tulong cc_default

/-- `strlen` returns the length up to the first NUL and preserves memory. -/
def StrlenContract : Prop :=
  ∀ m b (o : Nat) xs, o + xs.length < 2^64 → CStringAt m b (o : Int) xs →
    externalCall strlenExt ge.genv_genv.toSenv [ptr b o] m E0 (word xs.length) m

theorem cstring_span {m : Mem} {b : Block} {o : Nat} {xs : List UInt8}
    (h : CStringAt m b (o : Int) xs) : SpanAt m b o xs :=
  cstring_take h xs.length (Nat.le_refl _) |>.trans (by rw [List.take_length])

theorem cstring_drop {m : Mem} {b : Block} {o : Nat} {xs : List UInt8}
    (h : CStringAt m b (o : Int) xs) (n : Nat) (hn : n ≤ xs.length) :
    CStringAt m b ((o+n : Nat) : Int) (xs.drop n) := by
  refine ⟨fun hmem => h.1 (List.mem_of_mem_drop hmem), ?_⟩
  have hx : Mem.loadbytes m b (o : Int) ((memBytes (xs ++ [0])).length : Int) =
      some (memBytes (xs ++ [0])) := by simpa [memBytes] using h.2
  have hlen : (memBytes (xs ++ [0])).length = xs.length+1 := by simp [memBytes]
  have hd := loadbytes_drop hx n (by omega)
  rw [hlen] at hd
  simp only [memBytes, ← List.map_drop, List.drop_append_of_le_length hn] at hd
  rw [Int.natCast_add, List.length_drop, show xs.length - n + 1 = xs.length + 1 - n by omega]
  exact hd

theorem cstring_read {m : Mem} {b : Block} {o : Nat} {xs : List UInt8}
    (h : CStringAt m b (o : Int) xs) (i : Nat) (hi : i ≤ xs.length) :
    Mem.load .Mint8unsigned m b ((o+i : Nat) : Int) = some (bv (xs[i]?.getD 0)) := by
  have hd : ∀ x : BitVec 8, decodeVal .Mint8unsigned [.Byte x] =
      .Vint (x.zeroExtend 32) := by decide +kernel
  have hl := cstring_load h i hi .Mint8unsigned rfl rfl
  rw [hd] at hl
  simpa only [Int.natCast_add] using hl

theorem addPtrZero (m : Mem) (b : Block) (o : Nat) :
    Cop.semBinaryOperation ge.genv_cenv .Oadd (ptr b o) cstr (.Vint 0#32) tint m =
      some (ptr b o) := by
  change some (Val.Vptr b (Ptrofs.add (BitVec.ofNat 64 o) 0)) = _
  exact congrArg (fun off : BitVec 64 => some (Val.Vptr b off))
    (BitVec.add_zero (x := BitVec.ofNat 64 o))

theorem addPtrOne (m : Mem) (b : Block) (o : Nat) :
    Cop.semBinaryOperation ge.genv_cenv .Oadd (ptr b o) cstr (.Vint 1#32) tint m =
      some (ptr b (o+1)) := by
  change some (Val.Vptr b (Ptrofs.add (BitVec.ofNat 64 o) 1)) = _
  exact congrArg (fun off : BitVec 64 => some (Val.Vptr b off)) (add_word o 1)

theorem castPtr (m : Mem) (b : Block) (o : Nat) :
    Cop.semCast (ptr b o) cstr cstr m = some (ptr b o) := rfl

theorem coreAddr (m : Mem) (b : Block) (i : Fin 3) :
    Cop.semBinaryOperation ge.genv_cenv .Oadd (ptr b 0) (tarray tulong 3)
      (.Vint (BitVec.ofNat 32 i.val)) tint m = some (ptr b (8*i.val)) := by
  have hi : i.val = 0 ∨ i.val = 1 ∨ i.val = 2 := by omega
  rcases hi with h | h | h <;> rw [h] <;> rfl

theorem versionDeref (m : Mem) (b : Block) :
    doDerefLoc versionTy m b 0 .Full = some (ptr b 0) := rfl

theorem arrayAddr (b : Block) :
    lvalOfField ge versionTy _core (ptr b 0) = some (b, (0 : Ptrofs), .Full) := rfl

theorem arrayRead (m : Mem) (b : Block) :
    doDerefLoc (tarray tulong 3) m b 0 .Full = some (ptr b 0) := rfl

theorem castCorePtr (m : Mem) (b : Block) (o : Nat) :
    Cop.semCast (ptr b o) (tptr tulong) (tptr tulong) m = some (ptr b o) := rfl

theorem maxWord : Integers.Int64.repr (-1) = BitVec.ofNat 64 u64Max := rfl

theorem longConstAdd (m : Mem) (n : Nat) :
    Cop.semBinaryOperation ge.genv_cenv .Oadd (.Vint 1#32) tint (word n) tulong m =
      some (word (1+n)) := addLong m 1 n

theorem boolCastInt (m : Mem) (v : BitVec 32) :
    Cop.semCast (.Vint v) tint tbool m = some (Val.ofBool (v != 0)) := by
  by_cases h : v = 0#32
  · subst v; rfl
  · change some (Val.Vint (if v == 0 then 0 else 1)) = _
    simp [h, Val.ofBool, bne] <;> rfl

theorem notBool (m : Mem) (v : Bool) :
    Cop.semUnaryOperation .Onotbool (Val.ofBool v) tbool m = some (Val.ofBool (!v)) :=
  by cases v <;> rfl

theorem notByte (m : Mem) (x : UInt8) :
    Cop.semUnaryOperation .Onotbool (bv x) tuchar m = some (Val.ofBool (decide (x.toNat = 0))) := by
  change some (Val.ofBool (!(!(byte x == 0#32)))) = _
  rw [Bool.not_not, byte_cmp x 0 (by decide)]

macro "parse_simp" : tactic => `(tactic|
  simp (disch := first | decide | omega) only [doStep, doEvalExpr, doEvalLvalue,
    doEvalExprlist, typeof, setOpttemp, Cop.classifyFun, tempGet,
    castBool, boolBool, intOfBool, intNot, longNot, boolCastInt, notBool, notByte,
    addLong, addOne, longConstAdd, castLong, castPtr, castCorePtr, castByte, promoteByte,
    readChar, add_ptr, addPtrZero, addPtrOne, long_lt, long_gt_one, long_gt_zero, long_eq,
    maxWord, versionDeref, arrayAddr, arrayRead, coreAddr, byte_eq, byte_ne, freeList_emptyEnv,
    addOneValue, callCont, ite_eq_left, ite_eq_right, ite_true, ite_false,
    Bool.false_eq_true, Bool.not_true, Bool.not_false, Bool.not_not,
    Bool.true_and, Bool.false_and, Bool.and_false, Bool.and_true,
    E0, Nat.zero_add, Nat.add_zero, decide_eq_true, decide_eq_false, and_self, true_and, and_true,
    show Integers.Int.repr 0 = 0#32 by rfl,
    show Integers.Int.repr 1 = 1#32 by rfl,
    show Integers.Int.repr 2 = 2#32 by rfl,
    show Integers.Int.repr 3 = 3#32 by rfl,
    show Integers.Int.repr 43 = 43#32 by rfl,
    show Integers.Int.repr 45 = 45#32 by rfl,
    show Integers.Int.repr 46 = 46#32 by rfl,
    show Integers.Int.repr 48 = 48#32 by rfl,
    *])

macro "parse_next" : tactic => `(tactic|
  exposeClightStatement <;> refine (one (by first | (parse_simp <;> rfl) | rfl)).trans ?_)

def CoreTemps (t : TempEnv) (bin bout : Block) (o i : Nat) : Prop :=
  t.get _p = some (ptr bin o) ∧ t.get _v = some (ptr bout 0) ∧
    t.get _i = some (.Vint (BitVec.ofNat 32 i))

private def initialTemps (bin bout : Block) (o : Nat) :=
  let t := ((createUndefTemps parseFn.fn_temps).set _s (ptr bin o)).set _v (ptr bout 0)
  ((t.set _p (ptr bin o)).set _i (.Vint 0))

theorem parseEnter (m : Mem) (bin bout : Block) (o : Nat) :
    ∃ t, CoreTemps t bin bout o 0 ∧
      Run (.Callstate (.Internal parseFn) [ptr bin o, ptr bout 0] .Kstop m) (coreHead t m) := by
  refine ⟨initialTemps bin bout o, ?_, advance_sound (n := 8) rfl⟩
  unfold CoreTemps initialTemps
  parse_simp <;> rfl

theorem coreExit (m : Mem) (t : TempEnv) (bin bout : Block) (o : Nat)
    (h : CoreTemps t bin bout o 3) :
    Run (coreHead t m) (parseStmt suffixCode .Kstop t m) := by
  obtain ⟨hp, hv, hi⟩ := h
  repeat (first | exact Steps.refl _ | parse_next)


theorem digitCount_append (xs rest : List UInt8)
    (h : numeric (bytes xs) = true)
    (hrest : ∀ x tail, rest = x :: tail → isDigit x.toNat = false) :
    digitCount (xs ++ rest) = xs.length := by
  induction xs with
  | nil =>
    simp only [List.nil_append, List.length_nil]
    cases rest with
    | nil => rfl
    | cons x tail => simp [digitCount, hrest x tail rfl]
  | cons x xs ih =>
    simp only [numeric, List.map_cons, List.all_cons, Bool.and_eq_true] at h
    simp only [digitCount, List.cons_append, List.takeWhile_cons, h.1, ite_true,
      List.length_cons]
    exact congrArg (· + 1) (ih h.2)

private theorem canonicalHead (xs : List UInt8) (h : leadingZero (bytes xs) = false)
    (hl : 1 < xs.length) : (xs.headD 0).toNat ≠ 48 := by
  cases xs with
  | nil => simp at hl
  | cons x xs =>
    cases xs with
    | nil => simp at hl
    | cons y ys => simpa [leadingZero] using h

def Frame (before after : Mem) (bout : Block) (out : Int) : Prop :=
  (∀ c b a, b ≠ bout ∨ a + sizeChunk c ≤ out ∨ out + 8 ≤ a →
    Mem.load c after b a = Mem.load c before b a) ∧
  (∀ b a n, b ≠ bout → Mem.loadbytes after b a n = Mem.loadbytes before b a n) ∧
  (∀ c b a, Mem.validAccess after c b a .Writable =
    Mem.validAccess before c b a .Writable)

theorem coreSuccess
    (strlen : StrlenContract) (digits : DigitsContract) (number : ParseNumberContract)
    (m : Mem) (bin bout : Block) (o : Nat) (i : Fin 3) (t : TempEnv)
    (xs rest : List UInt8) (v : Nat)
    (ht : CoreTemps t bin bout o i.val) (hsep : bin ≠ bout)
    (hs : CStringAt m bin (o : Int) (xs ++ rest))
    (hr : o + (xs ++ rest).length < 2^64)
    (hwrite : Mem.validAccess m .Mint64 bout ((8*i.val : Nat) : Int) .Writable = true)
    (hvalue : numeral (bytes xs) = some v)
    (hrest : ∀ x tail, rest = x :: tail → isDigit x.toNat = false)
    (hdot : i.val < 2 → ∃ tail, rest = 46 :: tail) :
    ∃ m', Mem.load .Mint64 m' bout ((8*i.val : Nat) : Int) = some (word v) ∧
      Frame m m' bout ((8*i.val : Nat) : Int) ∧
      ∃ t', CoreTemps t' bin bout (o + xs.length + (if i.val < 2 then 1 else 0))
        (i.val+1) ∧ Run (coreHead t m) (coreHead t' m') := by
  obtain ⟨hcanon, _⟩ := numeral_some _ _ hvalue
  have hx : xs ≠ [] := by
    intro hz
    subst xs
    contradiction
  have hc : numeric (bytes xs) = true ∧ leadingZero (bytes xs) = false := by
    simp only [canonical, Bool.and_eq_true, Bool.not_eq_true'] at hcanon
    exact ⟨hcanon.1.2, hcanon.2⟩
  obtain ⟨hnum, hzero⟩ := hc
  have hcount := digitCount_append xs rest hnum hrest
  have hbound : o + xs.length < 2^64 := by simp at hr; omega
  have hstr := strlen m bin o (xs ++ rest) hr hs
  have hfull := cstring_span hs
  have hdigit := digits m bin o (xs ++ rest) (by omega) (by omega) hfull
  rw [hcount] at hdigit
  have hpart : SpanAt m bin o xs := by
    simpa using span_take hfull xs.length (by simp)
  let out : Ptrofs := BitVec.ofNat 64 (8*i.val)
  have hoff : out.unsigned = ((8*i.val : Nat) : Int) :=
    offset_unsigned _ (by have hi := i.isLt; omega)
  obtain ⟨m', hcall, hload, hframe, hbytes, hw⟩ :=
    numberCall number m bin bout o out xs hpart hbound (by simpa only [hoff] using hwrite) hx hnum hzero
  simp only [hvalue, Option.isSome_some, ite_true] at hcall
  have hload' := hload v hvalue
  rw [hoff] at hload' hframe
  refine ⟨m', hload', ⟨hframe, hbytes, hw⟩, ?_⟩
  obtain ⟨hp, hv, hi⟩ := ht
  have hs' : CStringAt m' bin (o : Int) (xs ++ rest) :=
    ⟨hs.1, (hbytes _ _ _ hsep).trans hs.2⟩
  have hl0 : xs.length ≠ 0 := by simpa using hx
  have hl := long_gt_one m xs.length (by omega)
  have hHead : doDerefLoc tuchar m bin (BitVec.ofNat 64 o) .Full =
      some (bv (xs.headD 0)) := by
    have hh := span_load hpart 0 (by omega)
    rw [Nat.add_zero] at hh
    have he : xs[0] = xs.headD 0 := by cases xs <;> simp_all
    rw [he] at hh
    exact readChar m bin o _ (by omega) hh
  have hDotRead (h : i.val < 2) :
      doDerefLoc tuchar m' bin (BitVec.ofNat 64 (o+xs.length)) .Full =
        some (bv 46) := by
    obtain ⟨tail, he⟩ := hdot h
    have hc := cstring_drop hs' xs.length (by simp)
    have hc' : CStringAt m' bin ((o+xs.length : Nat) : Int) ((46 : UInt8) :: tail) := by
      simpa [he] using hc
    have hd := cstring_read hc' 0 (by simp)
    simp only [Nat.add_zero, List.getElem?_cons_zero, Option.getD_some] at hd
    exact readChar m' bin _ _ hbound hd
  have hlt : i.val < 3 := i.isLt
  have hiCases : i.val = 0 ∨ i.val = 1 ∨ i.val = 2 := by omega
  have hrun : ∃ t', Run (coreHead t m) (coreHead t' m') ∧
      CoreTemps t' bin bout (o + xs.length + (if i.val < 2 then 1 else 0)) (i.val+1) := by
    by_cases hlong : 1 < xs.length
    all_goals
      try have hHeadNot := canonicalHead xs hzero hlong
      rcases hiCases with hik | hik | hik
      all_goals
        have hc := coreAddr m bout i
        rw [hik] at hc hi
        have hNumber := hcall
        change externalCall parseNumberExt ge.genv_genv.toSenv
          [ptr bin o, word xs.length, word u64Max, ptr bout (8*i.val)] m E0
          (.Vint 0#32) m' at hNumber
        rw [hik] at hNumber
        simp only [hik, Nat.reduceLT, ite_true, ite_false, Nat.add_zero, Nat.reduceAdd]
        try have hD := hDotRead (by omega)
        refine ⟨?_, ?_, ?_⟩
        case refine_2 => repeat (first
            | exact Steps.refl _
            | refine (extStep _ _ _ _ _ _ _ _ hstr).trans ?_
            | refine (extStep _ _ _ _ _ _ _ _ hdigit).trans ?_
            | refine (extStep _ _ _ _ _ _ _ _ hNumber).trans ?_
            | parse_next)
        case refine_3 =>
          unfold CoreTemps
          parse_simp <;> rfl
  obtain ⟨t', hrun, ht'⟩ := hrun
  exact ⟨t', ht', hrun⟩


/-- Partition a C string at the byte immediately after its initial digit run. -/
theorem splitDigits (text : List UInt8) :
    ∃ xs rest, text = xs ++ rest ∧ numeric (bytes xs) = true ∧
      (∀ x tail, rest = x :: tail → isDigit x.toNat = false) := by
  induction text with
  | nil => exact ⟨[], [], rfl, rfl, by simp⟩
  | cons x tail ih =>
    cases hx : isDigit x.toNat
    · exact ⟨[], x :: tail, rfl, rfl, by simp_all⟩
    · obtain ⟨xs, rest, he, hnum, hstop⟩ := ih
      refine ⟨x :: xs, rest, by rw [he]; rfl, ?_, hstop⟩
      change (isDigit x.toNat && numeric (bytes xs)) = true
      simp [hx, hnum]

/-- Reject a missing digits run or a multi-digit core number starting with zero. -/
theorem coreRejectPrefix (hlen : StrlenContract) (hd : DigitsContract)
    (m : Mem) (bin bout : Block) (o : Nat) (i : Fin 3) (t : TempEnv)
    (xs rest : List UInt8)
    (ht : CoreTemps t bin bout o i.val)
    (hs : CStringAt m bin (o : Int) (xs ++ rest))
    (hr : o + (xs ++ rest).length < 2^64)
    (hdigits : numeric (bytes xs) = true)
    (hrest : ∀ x tail, rest = x :: tail → isDigit x.toNat = false)
    (hbad : xs = [] ∨ leadingZero (bytes xs) = true) :
    Run (coreHead t m) (.Returnstate (Val.ofBool false) .Kstop m) := by
  obtain ⟨hp, hv, hi⟩ := ht
  have hcount := digitCount_append xs rest hdigits hrest
  have hstr := hlen m bin o (xs ++ rest) hr hs
  have hdigit := hd m bin o (xs ++ rest) (by omega) (by omega) (cstring_span hs)
  rw [hcount] at hdigit
  have hlt : i.val < 3 := i.isLt
  have hiCases : i.val = 0 ∨ i.val = 1 ∨ i.val = 2 := by omega
  rcases hbad with hnil | hlead
  · subst xs
    rcases hiCases with hindex | hindex | hindex <;> (
      rw [hindex] at hi
      repeat (first
        | exact Steps.refl _
        | refine (extStep _ _ _ _ _ _ _ _ hstr).trans ?_
        | refine (extStep _ _ _ _ _ _ _ _ hdigit).trans ?_
        | parse_next))
  · have hlong : 1 < xs.length ∧ (xs.headD 0).toNat = 48 := by
      cases xs with
      | nil => contradiction
      | cons x ys =>
        cases ys with
        | nil => contradiction
        | cons y zs => simpa [leadingZero] using hlead
    have hh := cstring_read hs 0 (Nat.zero_le _)
    rw [Nat.add_zero] at hh
    have hh' : ((xs ++ rest)[0]?.getD 0) = xs.headD 0 := by cases xs <;> simp_all
    rw [hh'] at hh
    have hread := readChar m bin o _ (by omega) hh
    have hxl : xs.length < 2^64 := by simp at hr; omega
    have hcmp := long_gt_one m xs.length hxl
    have hcheck := longNot m xs.length hxl
    obtain ⟨hone, hzero⟩ := hlong
    have hnonzero : xs.length ≠ 0 := by omega
    rcases hiCases with hindex | hindex | hindex <;> (
      rw [hindex] at hi
      repeat (first
        | exact Steps.refl _
        | refine (extStep _ _ _ _ _ _ _ _ hstr).trans ?_
        | refine (extStep _ _ _ _ _ _ _ _ hdigit).trans ?_
        | parse_next))


/-- Once a canonical prefix has been found, overflow or a missing dot
at either of the two required separators produces a false return. -/
theorem coreRejectNumberOrDot (hlen : StrlenContract) (hd : DigitsContract)
    (hn : ParseNumberContract) (m : Mem) (bin bout : Block) (o : Nat)
    (i : Fin 3) (t : TempEnv) (xs rest : List UInt8)
    (ht : CoreTemps t bin bout o i.val) (hsep : bin ≠ bout)
    (hs : CStringAt m bin (o : Int) (xs ++ rest))
    (hr : o + (xs ++ rest).length < 2^64)
    (hw : Mem.validAccess m .Mint64 bout ((8*i.val : Nat) : Int) .Writable = true)
    (hne : xs ≠ []) (hnum : numeric (bytes xs) = true)
    (hzero : leadingZero (bytes xs) = false)
    (hrest : ∀ x tail, rest = x :: tail → isDigit x.toNat = false)
    (hbad : numeral (bytes xs) = none ∨ (i.val < 2 ∧ (rest.headD 0).toNat ≠ 46)) :
    ∃ m', Run (coreHead t m) (.Returnstate (Val.ofBool false) .Kstop m') := by
  obtain ⟨hp, hv, hi⟩ := ht
  have hcount := digitCount_append xs rest hnum hrest
  have hxlen : o + xs.length < 2^64 := by simp at hr; omega
  have hstr := hlen m bin o (xs ++ rest) hr hs
  have hfull := cstring_span hs
  have hdigit := hd m bin o (xs ++ rest) (by omega) (by omega) hfull
  rw [hcount] at hdigit
  have hpart : SpanAt m bin o xs := by
    simpa using span_take hfull xs.length (by simp)
  let out : Ptrofs := BitVec.ofNat 64 (8*i.val)
  have hoff : out.unsigned = ((8*i.val : Nat) : Int) :=
    offset_unsigned _ (by have hi := i.isLt; omega)
  obtain ⟨m', hcall, _, _, hbytes, _⟩ :=
    numberCall hn m bin bout o out xs hpart hxlen (by simpa only [hoff] using hw)
      hne hnum hzero
  refine ⟨m', ?_⟩
  have hlen0 : xs.length ≠ 0 := by simpa using hne
  have hlead := long_gt_one m xs.length (by omega)
  have hHead : doDerefLoc tuchar m bin (BitVec.ofNat 64 o) .Full =
      some (bv (xs.headD 0)) := by
    have hh := span_load hpart 0 (by omega)
    rw [Nat.add_zero] at hh
    have he : xs[0] = xs.headD 0 := by cases xs <;> simp_all
    rw [he] at hh
    exact readChar m bin o _ (by omega) hh
  have hs' : CStringAt m' bin (o : Int) (xs ++ rest) :=
    ⟨hs.1, (hbytes _ _ _ hsep).trans hs.2⟩
  have hDotRead :
      doDerefLoc tuchar m' bin (BitVec.ofNat 64 (o+xs.length)) .Full =
        some (bv (rest.headD 0)) := by
    have hc : CStringAt m' bin ((o+xs.length : Nat) : Int) rest := by
      simpa using cstring_drop hs' xs.length (by simp)
    have hd := cstring_read hc 0 (Nat.zero_le _)
    rw [Nat.add_zero] at hd
    exact readChar m' bin _ _ hxlen (by cases rest <;> exact hd)
  have hiLt := i.isLt
  have hIc : i.val = 0 ∨ i.val = 1 ∨ i.val = 2 := by omega
  cases hrnum : numeral (bytes xs)
  · simp only [hrnum, Option.isSome_none, Bool.false_eq_true, ite_false] at hcall
    by_cases hlong : 1 < xs.length
    all_goals
      try have hHeadNot := canonicalHead xs hzero hlong
      rcases hIc with hidx | hidx | hidx
      all_goals
        rw [hidx] at hi
        change externalCall parseNumberExt ge.genv_genv.toSenv
          [ptr bin o, word xs.length, word u64Max, ptr bout (8*i.val)] m E0
          NumberRefinement.rangeError m' at hcall
        rw [hidx] at hcall
        repeat (first
          | exact Steps.refl _
          | refine (extStep _ _ _ _ _ _ _ _ hstr).trans ?_
          | refine (extStep _ _ _ _ _ _ _ _ hdigit).trans ?_
          | refine (extStep _ _ _ _ _ _ _ _ hcall).trans ?_
          | parse_next)
  · have ⟨hdot, hnotdot⟩ := hbad.resolve_left (by simp [hrnum])
    simp only [hrnum, Option.isSome_some, ite_true] at hcall
    have hIc : i.val = 0 ∨ i.val = 1 := by omega
    by_cases hlong : 1 < xs.length
    all_goals
      try have hHeadNot := canonicalHead xs hzero hlong
      rcases hIc with hidx | hidx
      all_goals
        rw [hidx] at hi
        change externalCall parseNumberExt ge.genv_genv.toSenv
          [ptr bin o, word xs.length, word u64Max, ptr bout (8*i.val)] m E0
          (.Vint 0#32) m' at hcall
        rw [hidx] at hcall
        repeat (first
          | exact Steps.refl _
          | refine (extStep _ _ _ _ _ _ _ _ hstr).trans ?_
          | refine (extStep _ _ _ _ _ _ _ _ hdigit).trans ?_
          | refine (extStep _ _ _ _ _ _ _ _ hcall).trans ?_
          | parse_next)

end SemVerParse
