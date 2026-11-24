-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import prerelease_compare
import SemVerFallback
import BufferSupport
import CCLib.HoareArray

open CC ShirudoClight Prerelease_compare
open CC.Integers (Ptrofs)

namespace PrereleaseProof

set_option maxRecDepth 8192
set_option maxHeartbeats 5000000
set_option pp.maxSteps 80
open Shirudo.SemVer

private abbrev ge := prog.globalenv
private abbrev f := f_prerelease_compare
private abbrev Run := Steps (SStep ge (FunctionEntry2 ge))
private abbrev word (n : Nat) := BitVec.ofNat 64 n
private abbrev u (n : Nat) := Val.Vlong (word n)
private abbrev ptr (b : Block) (o : Ptrofs) (n : Nat) := Val.Vptr b (Ptrofs.add o (Ptrofs.repr (n : Int)))

private def code : Ordering → BitVec 32
  | .lt => -1
  | .eq => 0
  | .gt => 1

private def sign (v : BitVec 32) : Ordering :=
  if v = 0 then .eq else if (0#32).slt v then .gt else .lt

private abbrev bytes (xs : List Nat) := memBytes (xs.map UInt8.ofNat)
private def Span (m : Mem) (b : Block) (o : Ptrofs) (xs : List Nat) : Prop :=
  Mem.loadbytes m b (Ptrofs.unsigned o) (xs.length : Int) = some (bytes xs)

private def Valid (ids : List (List Nat)) : Prop := ∀ id ∈ ids, identOk true id = true

private theorem validHead {x : List Nat} {xs : List (List Nat)} (h : Valid (x :: xs)) :
    x ≠ [] ∧ 46 ∉ x ∧ ∀ u ∈ x, u < 256 := by
  have hx := h x (by simp)
  simp only [identOk, Bool.and_eq_true] at hx
  refine ⟨by simpa using hx.1.1, ?_, ?_⟩
  · intro dot
    have hd := List.all_eq_true.mp hx.1.2 46 dot
    contradiction
  · intro n hn
    have hb := List.all_eq_true.mp hx.1.2 n hn
    simp only [isIdentByte, isDigit, Bool.or_eq_true, Bool.and_eq_true,
      decide_eq_true_eq, beq_iff_eq] at hb
    omega

private def rest (xs : List (List Nat)) : List Nat :=
  if xs = [] then [] else 46 :: joinOn 46 xs

private theorem join_cons (x : List Nat) (xs : List (List Nat)) :
    joinOn 46 (x :: xs) = x ++ rest xs := by cases xs <;> simp [joinOn, rest]

private theorem break_append (x y : List Nat) (h : 46 ∉ x) :
    breakAt 46 (x ++ y) = (x ++ (breakAt 46 y).1, (breakAt 46 y).2) := by
  induction x with
  | nil => simp
  | cons a x ih =>
    simp only [List.mem_cons, not_or] at h
    simp [breakAt, Ne.symm h.1, ih h.2]

private theorem break_join (x : List Nat) (xs : List (List Nat)) (h : 46 ∉ x) :
    breakAt 46 (joinOn 46 (x :: xs)) =
      (x, if xs = [] then none else some (joinOn 46 xs)) := by
  rw [join_cons, break_append x _ h]
  cases xs <;> simp [rest, breakAt]

private theorem span_take {m : Mem} {b : Block} {o : Ptrofs} {xs : List Nat}
    (h : Span m b o xs) (n : Nat) (hn : n ≤ xs.length) : Span m b o (xs.take n) := by
  have hl : (bytes xs).length = xs.length := by simp [memBytes]
  have ht := loadbytes_take (xs := bytes xs) (by rwa [hl]) n (by rwa [hl])
  simpa only [Span, List.length_take, Nat.min_eq_left hn, memBytes, List.map_take] using ht

private theorem wordNat {n : Nat} (h : n < 2^64) : (word n).toNat = n :=
  Nat.mod_eq_of_lt h

private theorem unsigned_add (o : Ptrofs) (n : Nat) (h : o.toNat + n < 2^64) :
    Ptrofs.unsigned (Ptrofs.add o (Ptrofs.repr (n : Int))) = Ptrofs.unsigned o + n :=
  ptrofs_add_unsigned o n h

private theorem span_drop {m : Mem} {b : Block} {o : Ptrofs} {xs : List Nat}
    (h : Span m b o xs) (n : Nat) (hn : n ≤ xs.length) (hf : o.toNat + n < 2^64) :
    Span m b (Ptrofs.add o (Ptrofs.repr (n : Int))) (xs.drop n) := by
  have hl : (bytes xs).length = xs.length := by simp [memBytes]
  have ht := loadbytes_drop (xs := bytes xs) (by rwa [hl]) n (by rwa [hl])
  simpa only [Span, unsigned_add o n hf, List.length_drop, memBytes, List.length_map, List.map_drop] using ht

private theorem dot_pointer {m : Mem} {b : Block} {o : Ptrofs} {xs : List Nat}
    (h : Span m b o xs) (n : Nat) (hn : n < xs.length) (hf : o.toNat + n < 2^64) :
    Mem.weakValidPointer m b (Ptrofs.unsigned (Ptrofs.add o (Ptrofs.repr (n : Int)))) = true := by
  have hl : (bytes xs).length = xs.length := by simp [memBytes]
  rw [unsigned_add o n hf]
  have hp := readable_at m b _ (bytes xs) (by rwa [hl]) n (by rwa [hl])
  unfold Mem.weakValidPointer Mem.validPointer
  rw [Mem.perm_implies hp (by decide), Bool.true_or]

private abbrev searchTy := [tptr tvoid, tint, tulong]
private abbrev digitsTy := [tptr tuchar, tulong]
private abbrev compareTy := [tptr tvoid, tptr tvoid, tulong]
private abbrev searchExt := ExtFun.EF_external "memchr"
  (mksignature [.Xptr, .Xint, .Xlong] .Xptr cc_default)
private abbrev digitsExt := ExtFun.EF_external "digits"
  (mksignature [.Xptr, .Xlong] .Xlong cc_default)
private abbrev compareExt := ExtFun.EF_external "memcmp"
  (mksignature [.Xptr, .Xptr, .Xlong] .Xint cc_default)

private def searchResult (b : Block) (o : Ptrofs) (xs : List Nat) : Val :=
  match breakAt 46 xs with
  | (_, none) => .Vlong 0
  | (pre, some _) => ptr b o pre.length

/-- Find the first dot in the readable span, or return NULL. -/
def MemchrContract : Prop := ∀ m b o xs,
  Span m b o xs → (∀ u ∈ xs, u < 256) →
  externalCall searchExt ge.genv_genv.toSenv [.Vptr b o, .Vint 46, u xs.length]
    m E0 (searchResult b o xs) m

/-- Count the initial run of decimal digits in the readable span. -/
def DigitsContract : Prop := ∀ m b o xs,
  Span m b o xs → (∀ u ∈ xs, u < 256) →
  externalCall digitsExt ge.genv_genv.toSenv [.Vptr b o, u xs.length]
    m E0 (u (xs.takeWhile isDigit).length) m

/-- Compare equal-length readable spans by their bytes, with arbitrary result magnitude. -/
def MemcmpContract : Prop := ∀ m ba bb oa ob as bs,
  Span m ba oa as → Span m bb ob bs → as.length = bs.length →
  (∀ u ∈ as, u < 256) → (∀ u ∈ bs, u < 256) →
  ∃ v, sign v = memcmp as bs ∧
    externalCall compareExt ge.genv_genv.toSenv [.Vptr ba oa, .Vptr bb ob, u as.length]
      m E0 (.Vint v) m

private theorem externalStep (ef : ExtFun) (ts : List Ty) (r : Ty) (k : Cont)
    (args : List Val) (m : Mem) (v : Val)
    (h : externalCall ef ge.genv_genv.toSenv args m E0 v m) :
    Run (.Callstate (.External ef ts r cc_default) args k m) (.Returnstate v k m) :=
  Steps.one (Step.external_function _ _ _ _ _ _ _ _ _ _ h)

private def left : Stmt → Stmt
  | .Ssequence s _ => s
  | _ => .Sskip

private def yes : Stmt → Stmt
  | .Sifthenelse _ s _ => s
  | _ => .Sskip

private def no : Stmt → Stmt
  | .Sifthenelse _ _ s => s
  | _ => .Sskip

private def right : Stmt → Stmt
  | .Ssequence _ s => s
  | _ => .Sskip

private def loopBody : Stmt → Stmt
  | .Sloop body _ => body
  | _ => .Sskip

private abbrev loop := left f.fn_body
private abbrev body := loopBody loop
private abbrev kLoop := Cont.Kseq (right f.fn_body) .Kstop
private abbrev kBody := Cont.Kloop1 body .Sskip kLoop
private abbrev CS (s : Stmt) (k : Cont) (t : TempEnv) (m : Mem) :=
  State.State f s k emptyEnv t m

private def cursor (t : TempEnv) (a b : Val) (la lb : Nat) :=
  (((t.set _a a).set _la (u la)).set _b b).set _lb (u lb)

private theorem wordBool (m : Mem) (n : Nat) (hf : n < 2^64) :
    Cop.boolVal (u n) tulong m = some (decide (n ≠ 0)) := by
  change some (!(word n == 0#64)) = _
  have hw := wordNat hf
  by_cases hn : n = 0
  · subst n; rfl
  · have he : word n ≠ 0#64 := fun h => hn (by simpa [h] using hw.symm)
    rw [show (word n == 0#64) = false from beq_eq_false_iff_ne.mpr he]
    simp [hn]

private theorem wordCast (m : Mem) (n : Nat) (hf : n < 2^64) :
    Cop.semCast (u n) tulong tbool m = some (Val.ofBool (decide (n ≠ 0))) := by
  have he := wordBool m n hf
  change some (!(word n == 0#64)) = _ at he
  change some (Val.Vint (if word n == 0#64 then 0 else 1)) = _
  have he := Option.some.inj he
  cases h : (word n == 0#64) <;> rw [← he, h] <;> rfl

private theorem flagBool (m : Mem) (flag : Bool) :
    Cop.boolVal (Val.ofBool flag) tint m = some flag := by cases flag <;> rfl

private theorem flagTruth (m : Mem) (flag : Bool) :
    Cop.boolVal (Val.ofBool flag) tbool m = some flag := by cases flag <;> rfl

private theorem flagCast (m : Mem) (flag : Bool) :
    Cop.semCast (Val.ofBool flag) tbool tbool m = some (Val.ofBool flag) := by
  cases flag <;> rfl

private theorem next {s final : State} (mid : State)
    (h : doStep ge s = some (E0, mid)) (tail : Run mid final) : Run s final :=
  Steps.step _ _ _ (doStep_sound _ _ _ _ h) tail

/-- Replay a silent interpreter step, using the given facts to resolve
branches and symbolic offsets. -/
local macro "tick" "[" hs:Lean.Parser.Tactic.simpLemma,* "]" : tactic => `(tactic|
  refine next _ (by
    first
    | (conv => lhs; arg 2; whnf; first | (arg 2; whnf) | skip
       rw [doStep]
       simp (disch := decide) only [doEvalExpr, doEvalExprlist, typeof, cursor, Cop.classifyFun,
          PTree.gss, PTree.gso, ite_true, ite_false, setOpttemp, flagBool, flagTruth,
          Bool.false_eq_true, Bool.true_eq, decide_eq_true_eq,
          show (!Integers.Int.eq Integers.Int.one Integers.Int.zero) = true from rfl,
          show (!Integers.Int.eq Integers.Int.zero Integers.Int.zero) = false from rfl,
          $hs,*] <;> rfl)
    | rfl) ?_)

private abbrev kAtSearchA := Cont.Kseq (right (left (right body)))
  (.Kseq (right (right body)) kBody)
private abbrev searchB := left (right (right body))
private abbrev afterSearch := right (right (right body))
private abbrev kAtSearchB := Cont.Kseq (right searchB) (.Kseq afterSearch kBody)

private abbrev countA := left (right (right afterSearch))
private abbrev afterCountA := right (right (right afterSearch))
private abbrev afterCounts := right afterCountA
private abbrev kCountA := Cont.Kseq (right countA) (.Kseq afterCountA kBody)
private abbrev checkIds := left afterCounts
private abbrev afterIds := right afterCounts

private abbrev searchFd := FunDef.External searchExt searchTy (tptr tvoid) cc_default
private abbrev digitsFd := FunDef.External digitsExt digitsTy tulong cc_default
private abbrev cmpFd := FunDef.External compareExt compareTy tint cc_default

private abbrev callk (id : Ident) (t : TempEnv) (k : Cont) :=
  Cont.Kcall (some id) f emptyEnv t k

private theorem pointerBool (m : Mem) (b : Block) (o : Ptrofs)
    (h : Mem.weakValidPointer m b (Ptrofs.unsigned o) = true) :
    Cop.boolVal (.Vptr b o) (tptr tuchar) m = some true := by
  change (if Mem.weakValidPointer m b (Ptrofs.unsigned o) then some true else none) = _
  rw [ite_eq_left h]

private theorem pointerDiff (m : Mem) (b : Block) (o : Ptrofs) (n : Nat) :
    Cop.semBinaryOperation ge.genv_cenv .Osub (ptr b o n) (tptr tuchar)
      (.Vptr b o) (tptr tuchar) m = some (u n) := by
  simp only [ptr, Cop.semBinaryOperation, Cop.semSub, Cop.classifySub, ↓reduceIte]
  have hd (x y : BitVec 64) : (x + y) - x = y :=
    (congrArg (· - x) (BitVec.add_comm x y)).trans (BitVec.add_sub_cancel y x)
  have h (x : BitVec 64) : (BitVec.zeroExtend 64 (x.sdiv 1#64)) = x := by
    rw [BitVec.sdiv_one, BitVec.zeroExtend_eq_setWidth, BitVec.setWidth_eq]
  change some (Val.Vlong (BitVec.zeroExtend 64
    (BitVec.sdiv (BitVec.sub (BitVec.add o (word n)) o) (1#64)))) = _
  exact congrArg (fun v : BitVec 64 => some (Val.Vlong v))
    ((congrArg (fun x : BitVec 64 => BitVec.zeroExtend 64 (x.sdiv 1#64)) (hd o (word n))).trans
      (h (word n)))

private def sepVal (b : Block) (o : Ptrofs) (n : Nat) (more : Bool) : Val :=
  if more then ptr b o n else .Vlong 0

private theorem sepBool (m : Mem) (b : Block) (o : Ptrofs) (n : Nat) (more : Bool)
    (h : more = true → Mem.weakValidPointer m b
      (Ptrofs.unsigned (Ptrofs.add o (Ptrofs.repr (n : Int)))) = true) :
    Cop.boolVal (sepVal b o n more) (tptr tuchar) m = some more := by
  cases more
  · rfl
  · exact pointerBool m b _ (h rfl)

private theorem toSearch (m : Mem) (t : TempEnv) (ba bb : Block) (oa ob : Ptrofs) (la lb : Nat)
    (ha : la ≠ 0) (hb : lb ≠ 0) (fa : la < 2^64) (fb : lb < 2^64) :
    let a := Val.Vptr ba oa
    let b := Val.Vptr bb ob
    let t := cursor t a b la lb
    let t' := t.set _t'1 (Val.ofBool true)
    Run (CS loop kLoop t m)
      (.Callstate searchFd [a, .Vint 46, u la] (callk _t'2 t' kAtSearchA) m) := by
  dsimp only
  refine (advance_sound (ge := ge) (n := 3) rfl).trans ?_
  have ba : Cop.boolVal (u la) tulong m = some true := by rw [wordBool m la fa, decide_eq_true ha]
  have cb : Cop.semCast (u lb) tulong tbool m = some (Val.ofBool true) := by
    rw [wordCast m lb fb, decide_eq_true hb]
  tick [ba]
  tick [cb]
  tick []
  tick []
  tick []
  tick []
  tick []
  tick []
  exact Steps.refl _

private theorem findB (m : Mem) (t : TempEnv) (ba bb : Block) (oa ob : Ptrofs)
    (la lb : Nat) (da : Val) :
    let t := (cursor t (.Vptr ba oa) (.Vptr bb ob) la lb).set _t'1 (Val.ofBool true)
    let t' := (t.set _t'2 da).set _da da
    Run (.Returnstate da (callk _t'2 t kAtSearchA) m)
      (.Callstate searchFd [.Vptr bb ob, .Vint 46, u lb] (callk _t'3 t' kAtSearchB) m) := by
  dsimp only
  iterate 7 tick []
  exact Steps.refl _

private def searched (t : TempEnv) (da db : Val) :=
  (((t.set _t'2 da).set _da da).set _t'3 db).set _db db

private def counted (t : TempEnv) (na nb : Nat) :=
  (((t.set _t'4 (u na)).set _na (u na)).set _t'5 (u nb)).set _nb (u nb)

private theorem findLengths (m : Mem) (t : TempEnv) (ba bb : Block) (oa ob : Ptrofs)
    (la lb na nb : Nat) (ma mb : Bool)
    (ha : ma = false → la = na) (hb : mb = false → lb = nb)
    (va : ma = true → Mem.weakValidPointer m ba
      (Ptrofs.unsigned (Ptrofs.add oa (Ptrofs.repr (na : Int)))) = true)
    (vb : mb = true → Mem.weakValidPointer m bb
      (Ptrofs.unsigned (Ptrofs.add ob (Ptrofs.repr (nb : Int)))) = true) :
    let da := sepVal ba oa na ma
    let db := sepVal bb ob nb mb
    let t := (cursor t (.Vptr ba oa) (.Vptr bb ob) la lb).set _t'1 (Val.ofBool true)
    Run (.Returnstate db (callk _t'3 ((t.set _t'2 da).set _da da) kAtSearchB) m)
      (.Callstate digitsFd [.Vptr ba oa, u na]
        (callk _t'6 (counted (searched t da db) na nb) kCountA) m) := by
  dsimp only
  have sa := sepBool m ba oa na ma va
  have sb := sepBool m bb ob nb mb vb
  cases ma <;> cases mb
  all_goals
    try (have ea := ha rfl; subst la)
    try (have eb := hb rfl; subst lb)
    simp only [sepVal, Bool.false_eq_true, ite_false, ite_true] at sa sb
    have da n : Cop.semCast (u n) tlong tulong m = some (u n) := rfl
    have db n : Cop.semCast (u n) tulong tulong m = some (u n) := rfl
    iterate 6 tick []
    tick [sepVal, Bool.false_eq_true, Bool.true_eq, sa]
    tick [sepVal, pointerDiff, da, db]
    iterate 5 tick []
    tick [sepVal, Bool.false_eq_true, Bool.true_eq, sb]
    tick [sepVal, pointerDiff, da, db]
    iterate 6 tick []
    exact Steps.refl _

private theorem sameWord {a b : Nat} (ha : a < 2^64) (hb : b < 2^64) :
    (word a == word b) = decide (a = b) := by
  by_cases h : a = b
  · subst b; simp
  · have hne : word a ≠ word b := by
      intro e
      apply h
      rw [← wordNat ha, ← wordNat hb, e]
    rw [beq_eq_false_iff_ne.mpr hne, decide_eq_false h]

private theorem wordEq (m : Mem) (a b : Nat) (ha : a < 2^64) (hb : b < 2^64) :
    Cop.semBinaryOperation ge.genv_cenv .Oeq (u a) tulong (u b) tulong m =
      some (Val.ofBool (decide (a = b))) := by
  change some (Val.ofBool (word a == word b)) = _
  rw [sameWord ha hb]

private theorem wordNe (m : Mem) (a b : Nat) (ha : a < 2^64) (hb : b < 2^64) :
    Cop.semBinaryOperation ge.genv_cenv .One (u a) tulong (u b) tulong m =
      some (Val.ofBool (decide (a ≠ b))) := by
  change some (Val.ofBool (!(word a == word b))) = _
  rw [sameWord ha hb]; cases h : decide (a = b) <;> simp_all

private theorem wordLt (m : Mem) (a b : Nat) (ha : a < 2^64) (hb : b < 2^64) :
    Cop.semBinaryOperation ge.genv_cenv .Olt (u a) tulong (u b) tulong m =
      some (Val.ofBool (decide (a < b))) := by
  change some (Val.ofBool (decide ((word a).toNat < (word b).toNat))) = _
  rw [wordNat ha, wordNat hb]

private theorem wordGt (m : Mem) (a b : Nat) (ha : a < 2^64) (hb : b < 2^64) :
    Cop.semBinaryOperation ge.genv_cenv .Ogt (u a) tulong (u b) tulong m =
      some (Val.ofBool (decide (b < a))) := by
  change some (Val.ofBool (decide ((word b).toNat < (word a).toNat))) = _
  rw [wordNat ha, wordNat hb]

private theorem flagAsBool (m : Mem) (flag : Bool) :
    Cop.semCast (Val.ofBool flag) tint tbool m = some (Val.ofBool flag) := by
  cases flag <;> rfl

private theorem takeDigits (xs : List Nat) :
    decide ((xs.takeWhile isDigit).length = xs.length) = numeric xs := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    cases hx : isDigit x <;> simp [List.takeWhile, numeric, hx] at ih ⊢
    exact ih

private def classified (t : TempEnv) (a b : List Nat) :=
  t |>.set _t'6 (u (a.takeWhile isDigit).length) |>.set _numa (Val.ofBool (numeric a))
    |>.set _t'7 (u (b.takeWhile isDigit).length) |>.set _numb (Val.ofBool (numeric b))

private theorem callDigits (m : Mem) (t : TempEnv) (ba bb : Block) (oa ob : Ptrofs)
    (la lb : Nat) (a b : List Nat) (da db : Val)
    (fa : a.length < 2^64) (fb : b.length < 2^64)
    (md : DigitsContract) (ha : Span m ba oa a) (hb : Span m bb ob b)
    (aa : ∀ u ∈ a, u < 256) (ab : ∀ u ∈ b, u < 256) :
    let t0 := (cursor t (.Vptr ba oa) (.Vptr bb ob) la lb).set _t'1 (Val.ofBool true)
    let t1 := counted (searched t0 da db) a.length b.length
    Run (.Callstate digitsFd [.Vptr ba oa, u a.length] (callk _t'6 t1 kCountA) m)
      (CS checkIds (.Kseq afterIds kBody) (classified t1 a b) m) := by
  dsimp only
  have ar := md m ba oa a ha aa
  have br := md m bb ob b hb ab
  have le (xs : List Nat) : (xs.takeWhile isDigit).length ≤ xs.length := by
    induction xs with
    | nil => decide
    | cons x xs ih => cases hx : isDigit x <;> simp [List.takeWhile, hx, ih]
  have fl (xs : List Nat) (hf : xs.length < 2^64) : (xs.takeWhile isDigit).length < 2^64 :=
    Nat.lt_of_le_of_lt (le xs) hf
  have ae := wordEq m _ _ (fl a fa) fa
  have be := wordEq m _ _ (fl b fb) fb
  rw [takeDigits] at ae be
  refine (externalStep digitsExt digitsTy tulong _ _ m _ ar).trans ?_
  iterate 2 tick []
  tick [counted, wordEq, ae, flagAsBool]
  iterate 4 tick [counted, searched]
  refine (externalStep digitsExt digitsTy tulong _ _ m _ br).trans ?_
  iterate 2 tick []
  tick [counted, wordEq, be, flagAsBool]
  iterate 2 tick []
  exact Steps.refl _

private theorem memcmpTake (a b : List Nat) :
    let n := min a.length b.length
    memcmp (a.take n) (b.take n) = memcmp a b := by
  induction a generalizing b with
  | nil => cases b <;> rfl
  | cons x a ih =>
    cases b with
    | nil => rfl
    | cons y b =>
      dsimp only
      rw [List.length_cons, List.length_cons, Nat.succ_min_succ]
      simp only [List.take_succ_cons, memcmp_cons]
      rw [ih b]

private theorem sign_zero (v : BitVec 32) : sign v = .eq ↔ v = 0 := by
  unfold sign
  by_cases hz : v = 0 <;> simp [hz] <;> split <;> simp

private theorem compareMemory (mc : MemcmpContract) {m : Mem}
    {ba bb : Block} {oa ob : Ptrofs} {a b : List Nat}
    (ha : Span m ba oa a) (hb : Span m bb ob b)
    (aa : ∀ u ∈ a, u < 256) (ab : ∀ u ∈ b, u < 256) (k : Cont) :
    let n := min a.length b.length
    ∃ v, sign v = memcmp a b ∧
      Run (.Callstate cmpFd [.Vptr ba oa, .Vptr bb ob, u n] k m) (.Returnstate (.Vint v) k m) := by
  dsimp only
  let n := min a.length b.length
  have na : n ≤ a.length := Nat.min_le_left _ _
  have nb : n ≤ b.length := Nat.min_le_right _ _
  obtain ⟨v, hv, hc⟩ := mc m ba bb oa ob (a.take n) (b.take n)
    (span_take ha n na) (span_take hb n nb)
    (by simp [List.length_take, Nat.min_eq_left na, Nat.min_eq_left nb])
    (fun _ h => aa _ (List.mem_of_mem_take h)) (fun _ h => ab _ (List.mem_of_mem_take h))
  rw [memcmpTake] at hv
  rw [List.length_take, Nat.min_eq_left na] at hc
  exact ⟨v, hv, externalStep compareExt compareTy tint k _ m _ hc⟩

private def compared (m : Mem) (t : TempEnv) (ba bb : Block) (oa ob : Ptrofs)
    (la lb na nb : Nat) (ord : Ordering) : Prop :=
  ∃ t' v,
    Run (CS checkIds (.Kseq afterIds kBody) t m) (CS afterIds kBody t' m) ∧
    sign v = ord ∧ t'.get _c = some (.Vint v) ∧
    t'.get _a = some (.Vptr ba oa) ∧ t'.get _b = some (.Vptr bb ob) ∧
    t'.get _la = some (u la) ∧ t'.get _lb = some (u lb) ∧
    t'.get _na = some (u na) ∧ t'.get _nb = some (u nb)

private theorem intTruth (m : Mem) (v : BitVec 32) :
    Cop.boolVal (.Vint v) tint m = some (decide (v ≠ 0)) := by
  change some (!(v == 0#32)) = _
  by_cases h : v = 0
  · subst v; rfl
  · rw [beq_eq_false_iff_ne.mpr (show v ≠ 0#32 from h), decide_eq_true h]; rfl

private theorem notInt (m : Mem) (v : BitVec 32) :
    Cop.semUnaryOperation .Onotbool (.Vint v) tint m = some (Val.ofBool (decide (v = 0))) := by
  change (Cop.boolVal (.Vint v) tint m).map (Val.ofBool ∘ Bool.not) = _
  rw [intTruth]; by_cases h : v = 0 <;> simp [h]

private theorem flagNe (m : Mem) (a b : Bool) :
    Cop.semBinaryOperation ge.genv_cenv .One (Val.ofBool a) tbool (Val.ofBool b) tbool m =
      some (Val.ofBool (a != b)) := by
  cases a <;> cases b <;> rfl

private theorem intPos (m : Mem) (v : BitVec 32) :
    Cop.semBinaryOperation ge.genv_cenv .Ogt (.Vint v) tint (.Vint (Integers.Int.repr 0)) tint m =
      some (Val.ofBool ((0#32).slt v)) := rfl

local macro "compare_frame" : tactic => `(tactic|
  simp (disch := decide) only [classified, counted, searched, cursor,
    PTree.gso, PTree.gss, and_self, and_true] <;> rfl)

private theorem compareNumeric (m : Mem) (t : TempEnv) (ba bb : Block) (oa ob : Ptrofs)
    (la lb : Nat) (a b : List Nat) (da db : Val)
    (fa : a.length < 2^64) (fb : b.length < 2^64)
    (ha : Span m ba oa a) (hb : Span m bb ob b)
    (aa : ∀ u ∈ a, u < 256) (ab : ∀ u ∈ b, u < 256) (mc : MemcmpContract)
    (eitherNumeric : numeric a = true ∨ numeric b = true) :
    let t0 := (cursor t (.Vptr ba oa) (.Vptr bb ob) la lb).set _t'1 (Val.ofBool true)
    let t1 := counted (searched t0 da db) a.length b.length
    compared m (classified t1 a b) ba bb oa ob la lb a.length b.length (identCmp a b) := by
  dsimp only
  have wn := wordNe m a.length b.length fa fb
  have wg := wordGt m a.length b.length fa fb
  have hc := compareMemory mc ha hb aa ab
  unfold compared
  cases an : numeric a <;> cases bn : numeric b
  case false.true =>
    refine ⟨?_, 1, ?_, ?_, ?_⟩
    rotate_left
    · iterate 12 tick [classified, an, bn, flagNe]
      exact Steps.refl _
    · simp [identCmp, an, bn, sign]
    · compare_frame
  case true.false =>
    refine ⟨?_, -1, ?_, ?_, ?_⟩
    rotate_left
    · iterate 12 tick [classified, an, bn, flagNe]
      exact Steps.refl _
    · simp [identCmp, an, bn, sign]
    · compare_frame
  case true.true =>
    by_cases hn : a.length = b.length
    · have cond := wn.trans (congrArg (fun q => some (Val.ofBool q))
        (decide_eq_false (show ¬ a.length ≠ b.length from not_not_intro hn)))
      obtain ⟨v, hv, hrun⟩ := hc
        (callk _t'9
          ((classified (counted (searched ((cursor t (.Vptr ba oa) (.Vptr bb ob) la lb).set
            _t'1 (Val.ofBool true)) da db) a.length b.length) a b).set _t'15 (Val.ofBool true))
          (.Kseq (right (no (left (yes (right checkIds))))) (.Kseq
            (right (yes (right checkIds))) (.Kseq afterIds kBody))))
      have hm : min a.length b.length = a.length := Nat.min_eq_left (by omega)
      rw [hm] at hrun
      refine ⟨?_, v, ?_, ?_, ?_⟩
      rotate_left
      · iterate 9 tick [classified, counted, searched, an, bn, flagCast, flagAsBool,
          cond]
        simp only [classified, an, bn] at hrun
        refine hrun.trans ?_
        iterate 6 tick []
        exact Steps.refl _
      · simpa [identCmp, an, bn, numCmp, hn] using hv
      · compare_frame
    · have hn' := wn.trans (congrArg (fun q => some (Val.ofBool q)) (decide_eq_true hn))
      by_cases hgt : b.length < a.length
      · have hg := wg.trans (congrArg (fun q => some (Val.ofBool q)) (decide_eq_true hgt))
        refine ⟨?_, 1, ?_, ?_, ?_⟩
        rotate_left
        · iterate 15 tick [classified, counted, searched, an, bn, flagCast,
            hn', hg]
          exact Steps.refl _
        · simp [identCmp, an, bn, numCmp, hn, hgt, sign]
        · compare_frame
      · have hg := wg.trans (congrArg (fun q => some (Val.ofBool q)) (decide_eq_false hgt))
        refine ⟨?_, -1, ?_, ?_, ?_⟩
        rotate_left
        · iterate 15 tick [classified, counted, searched, an, bn, flagCast,
            hn', hg]
          exact Steps.refl _
        · simp [identCmp, an, bn, numCmp, hn, hgt, sign]
        · compare_frame
  case false.false => simp [an, bn] at eitherNumeric

private theorem compareAlnum (m : Mem) (t : TempEnv) (ba bb : Block) (oa ob : Ptrofs)
    (la lb : Nat) (a b : List Nat) (da db : Val)
    (fa : a.length < 2^64) (fb : b.length < 2^64)
    (ha : Span m ba oa a) (hb : Span m bb ob b)
    (aa : ∀ u ∈ a, u < 256) (ab : ∀ u ∈ b, u < 256) (mc : MemcmpContract)
    (an : numeric a = false) (bn : numeric b = false) :
    let t0 := (cursor t (.Vptr ba oa) (.Vptr bb ob) la lb).set _t'1 (Val.ofBool true)
    let t1 := counted (searched t0 da db) a.length b.length
    compared m (classified t1 a b) ba bb oa ob la lb a.length b.length (identCmp a b) := by
  dsimp only
  have wn := wordNe m a.length b.length fa fb
  have wl := wordLt m a.length b.length fa fb
  have wg := wordGt m a.length b.length fa fb
  have hc := compareMemory mc ha hb aa ab
  unfold compared
  let alpha := no (no (right checkIds))
  let t0 := classified (counted (searched ((cursor t (.Vptr ba oa) (.Vptr bb ob) la lb).set
    _t'1 (Val.ofBool true)) da db) a.length b.length) a b
  let t1 := (t0.set _t'15 (Val.ofBool false)).set _t'11 (u (min a.length b.length))
  let k := callk _t'12 t1
    (.Kseq (right (left alpha)) (.Kseq (right alpha) (.Kseq afterIds kBody)))
  have start : Run (CS checkIds (.Kseq afterIds kBody) t0 m)
      (.Callstate cmpFd [.Vptr ba oa, .Vptr bb ob, u (min a.length b.length)] k m) := by
    dsimp only [k, t1, t0]
    by_cases ht : a.length < b.length
    · rw [Nat.min_eq_left (by omega : a.length ≤ b.length)]
      have hl := wl.trans (congrArg (fun q => some (Val.ofBool q)) (decide_eq_true ht))
      iterate 13 tick [classified, counted, searched, an, bn, flagNe, hl]
      simp only [classified, an, bn]
      exact Steps.refl _
    · rw [Nat.min_eq_right (by omega : b.length ≤ a.length)]
      have hl := wl.trans (congrArg (fun q => some (Val.ofBool q)) (decide_eq_false ht))
      iterate 13 tick [classified, counted, searched, an, bn, flagNe, hl]
      simp only [classified, an, bn]
      exact Steps.refl _
  obtain ⟨v, hv, hr⟩ := hc k
  have ord : identCmp a b = alnumCmp a b := by simp [identCmp, an, bn]
  by_cases hz : v = 0
  · have hm : memcmp a b = .eq := by rw [← hv, hz]; rfl
    have ord : identCmp a b = cmpNat a.length b.length := by rw [ord]; simp [alnumCmp, hm]
    subst v
    by_cases hn : a.length = b.length
    · have cond := wn.trans (congrArg (fun q => some (Val.ofBool q))
        (decide_eq_false (show ¬ a.length ≠ b.length from not_not_intro hn)))
      refine ⟨?_, 0, start.trans (hr.trans ?_), ?_, ?_⟩
      rotate_left
      · dsimp only [k, t1, t0]
        iterate 10 tick [notInt, flagAsBool, counted, searched, classified, cond]
        exact Steps.refl _
      · rw [ord, hn, cmpNat_self]; rfl
      · compare_frame
    · have hn' := wn.trans (congrArg (fun q => some (Val.ofBool q)) (decide_eq_true hn))
      by_cases hgt : b.length < a.length
      · have hg := wg.trans (congrArg (fun q => some (Val.ofBool q)) (decide_eq_true hgt))
        refine ⟨?_, 1, start.trans (hr.trans ?_), ?_, ?_⟩
        rotate_left
        · dsimp only [k, t1, t0]
          iterate 15 tick [notInt, flagAsBool, counted, searched, classified, hn', hg]
          exact Steps.refl _
        · rw [ord, cmpNat_of_gt hgt]; rfl
        · compare_frame
      · have hg := wg.trans (congrArg (fun q => some (Val.ofBool q)) (decide_eq_false hgt))
        refine ⟨?_, -1, start.trans (hr.trans ?_), ?_, ?_⟩
        rotate_left
        · dsimp only [k, t1, t0]
          iterate 15 tick [notInt, flagAsBool, counted, searched, classified, hn', hg]
          exact Steps.refl _
        · rw [ord, cmpNat_of_lt (by omega)]; rfl
        · compare_frame
  · have hnot := (notInt m v).trans
      (congrArg (fun q => some (Val.ofBool q)) (decide_eq_false hz))
    refine ⟨?_, v, start.trans (hr.trans ?_), ?_, ?_⟩
    rotate_left
    · dsimp only [k, t1, t0]
      iterate 10 tick [hnot]
      exact Steps.refl _
    · have hneq : memcmp a b ≠ .eq := fun h => hz ((sign_zero v).mp (hv.trans h))
      rw [ord, hv, alnumCmp]
      cases hx : memcmp a b with
      | lt => rfl
      | eq => exact (hneq hx).elim
      | gt => rfl
    · compare_frame

private theorem identifiersCompare (m : Mem) (t : TempEnv) (ba bb : Block) (oa ob : Ptrofs)
    (la lb : Nat) (a b : List Nat) (da db : Val)
    (fa : a.length < 2^64) (fb : b.length < 2^64)
    (ha : Span m ba oa a) (hb : Span m bb ob b)
    (aa : ∀ u ∈ a, u < 256) (ab : ∀ u ∈ b, u < 256) (mc : MemcmpContract) :
    let t0 := (cursor t (.Vptr ba oa) (.Vptr bb ob) la lb).set _t'1 (Val.ofBool true)
    let t1 := counted (searched t0 da db) a.length b.length
    compared m (classified t1 a b) ba bb oa ob la lb a.length b.length (identCmp a b) := by
  cases an : numeric a <;> cases bn : numeric b
  · exact compareAlnum m t ba bb oa ob la lb a b da db fa fb ha hb aa ab mc an bn
  · exact compareNumeric m t ba bb oa ob la lb a b da db fa fb ha hb aa ab mc (Or.inr bn)
  · exact compareNumeric m t ba bb oa ob la lb a b da db fa fb ha hb aa ab mc (Or.inl an)
  · exact compareNumeric m t ba bb oa ob la lb a b da db fa fb ha hb aa ab mc (Or.inl an)

private theorem ptrAdd (m : Mem) (b : Block) (o : Ptrofs) (n : Nat) :
    Cop.semBinaryOperation ge.genv_cenv .Oadd (.Vptr b o) (tptr tuchar) (u n) tulong m =
      some (ptr b o n) := by
  have h : Ptrofs.of_int64 (word n) = Ptrofs.repr (n : Int) := by
    change BitVec.ofInt 64 ((word n).toNat : Int) = BitVec.ofInt 64 (n : Int)
    rw [BitVec.ofInt_natCast, BitVec.ofInt_natCast, BitVec.ofNat_toNat, BitVec.setWidth_eq]
  change some (Val.Vptr b (Ptrofs.add o (Ptrofs.mul (Ptrofs.repr 1) (Ptrofs.of_int64 (word n))))) = _
  rw [h]
  have mul_one (x : BitVec 64) : (1#64) * x = x := BitVec.one_mul x
  have hx : Ptrofs.mul (Ptrofs.repr 1) (Ptrofs.repr (n : Int)) = Ptrofs.repr (n : Int) :=
    mul_one (Ptrofs.repr (n : Int))
  rw [hx]

private theorem ptrOne (m : Mem) (b : Block) (o : Ptrofs) :
    Cop.semBinaryOperation ge.genv_cenv .Oadd (.Vptr b o) (tptr tuchar)
      (.Vint (Integers.Int.repr 1)) tint m = some (ptr b o 1) := rfl

private theorem ptrSucc (o : Ptrofs) (n : Nat) :
    Ptrofs.add (Ptrofs.add o (Ptrofs.repr (n : Int))) (Ptrofs.repr 1) =
      Ptrofs.add o (Ptrofs.repr ((n + 1 : Nat) : Int)) := by
  have h (v : BitVec 64) :
      (v + BitVec.ofInt 64 n) + BitVec.ofInt 64 1 = v + BitVec.ofInt 64 ((n + 1 : Nat) : Int) := by
    rw [BitVec.add_assoc, ← BitVec.ofInt_add, Int.natCast_add]
    rfl
  exact h o

private theorem wordSub (m : Mem) (n k : Nat) (h : k ≤ n) :
    Cop.semBinaryOperation ge.genv_cenv .Osub (u n) tulong (u k) tulong m =
      some (u (n - k)) := by
  change some (Val.Vlong (word n - word k)) = _
  simp only [word, ← BitVec.ofInt_natCast]
  rw [BitVec.sub_eq_add_neg, ← BitVec.ofInt_neg, ← BitVec.ofInt_add, ← Int.sub_eq_add_neg,
    ← Int.ofNat_sub h, BitVec.ofInt_natCast]

private theorem wordSubOne (m : Mem) (n : Nat) (h : 1 ≤ n) :
    Cop.semBinaryOperation ge.genv_cenv .Osub (u n) tulong
      (.Vint (Integers.Int.repr 1)) tint m = some (u (n - 1)) :=
  wordSub m n 1 h

private theorem set_same {t : TempEnv} {i : Ident} {v : Val} (h : t.get i = some v) :
    t.set i v = t := by
  induction i generalizing t with
  | xH => cases t <;> simp_all [PTree.get, PTree.set]
  | xO i ih =>
    cases t <;> simp_all [PTree.get, PTree.set]
  | xI i ih =>
    cases t <;> simp_all [PTree.get, PTree.set]

private theorem cursor_same {t : TempEnv} {a b : Val} {la lb : Nat}
    (ha : t.get _a = some a) (hb : t.get _b = some b)
    (hla : t.get _la = some (u la)) (hlb : t.get _lb = some (u lb)) :
    cursor t a b la lb = t := by
  simp only [cursor, set_same ha, set_same hb, set_same hla, set_same hlb]

private theorem cursor_refl {t : TempEnv} {a b : Val} {la lb : Nat} {m : Mem}
    (ha : t.get _a = some a) (hb : t.get _b = some b)
    (hla : t.get _la = some (u la)) (hlb : t.get _lb = some (u lb)) :
    Run (CS loop kLoop t m) (CS loop kLoop (cursor t a b la lb) m) := by
  rw [cursor_same ha hb hla hlb]
  exact Steps.refl _

private theorem exhausted (m : Mem) (t : TempEnv) (a b : Val) (la lb : Nat)
    (fa : la < 2^64) (fb : lb < 2^64) (stop : la = 0 ∨ lb = 0) :
    Run (CS loop kLoop (cursor t a b la lb) m)
      (.Returnstate (.Vint (code (cmpNat la lb))) .Kstop m) := by
  rcases stop with rfl | rfl
  · by_cases h : lb = 0
    · subst lb
      rw [cmpNat_self]
      iterate 19 tick []
      exact Steps.refl _
    · rw [cmpNat_of_lt (Nat.pos_of_ne_zero h)]
      have hb : Cop.boolVal (u lb) tulong m = some true := by
        rw [wordBool m lb fb, decide_eq_true h]
      iterate 19 tick [hb]
      exact Steps.refl _
  · by_cases h : la = 0
    · subst la
      rw [cmpNat_self]
      iterate 19 tick []
      exact Steps.refl _
    · rw [cmpNat_of_gt (Nat.pos_of_ne_zero h)]
      have ha : Cop.boolVal (u la) tulong m = some true := by
        rw [wordBool m la fa, decide_eq_true h]
      iterate 15 tick [ha]
      exact Steps.refl _

private theorem returnUnequal (m : Mem) (t : TempEnv) (v : BitVec 32)
    (hc : t.get _c = some (.Vint v)) (hn : v ≠ 0#32) :
    Run (CS afterIds kBody t m) (.Returnstate (.Vint (code (sign v))) .Kstop m) := by
  have truth : Cop.boolVal (.Vint v) tint m = some true := by
    exact (intTruth m v).trans (congrArg some (decide_eq_true (show v ≠ 0 from hn)))
  cases hp : (0#32).slt v
  · have ho : sign v = .lt := by simp [sign, hn, hp]
    rw [ho]
    iterate 7 tick [hc, truth, intPos, hp]
    exact Steps.refl _
  · have ho : sign v = .gt := by simp [sign, hn, hp]
    rw [ho]
    iterate 7 tick [hc, truth, intPos, hp]
    exact Steps.refl _

private def skipDot (n : Nat) := if n = 0 then 0 else 1

private theorem advanceEqual (m : Mem) (t : TempEnv) (ba bb : Block) (oa ob : Ptrofs)
    (la lb na nb : Nat)
    (ca : t.get _a = some (.Vptr ba oa)) (cb : t.get _b = some (.Vptr bb ob))
    (cla : t.get _la = some (u la)) (clb : t.get _lb = some (u lb))
    (cna : t.get _na = some (u na)) (cnb : t.get _nb = some (u nb))
    (cc : t.get _c = some (.Vint 0))
    (fa : la < 2^64) (fb : lb < 2^64) (ha : na ≤ la) (hb : nb ≤ lb) :
    ∃ t',
      Run (CS afterIds kBody t m) (CS loop kLoop
        (cursor t' (ptr ba oa (na + skipDot (la - na)))
          (ptr bb ob (nb + skipDot (lb - nb)))
          (la - na - skipDot (la - na)) (lb - nb - skipDot (lb - nb))) m) := by
  have sa := wordSub m la na ha
  have sb := wordSub m lb nb hb
  have ca0 := wordBool m (la - na) (by omega)
  have cb0 := wordBool m (lb - nb) (by omega)
  by_cases za : la - na = 0 <;> by_cases zb : lb - nb = 0
  all_goals
    simp only [skipDot, za, zb, ite_true, ite_false, Nat.add_zero, Nat.sub_zero]
    refine ⟨?_, ?_⟩
    rotate_left
    iterate 16 tick [cc, ca, cb, cla, clb, cna, cnb, ptrAdd, sa, sb]
    have ea : Cop.boolVal (u (la - na)) tulong m = some (if la - na = 0 then false else true) := by
      rw [ca0]
      by_cases h : la - na = 0 <;> simp [h]
    tick [ea, za]
    first
    | (have su := wordSubOne m (la - na) (by omega)
       iterate 5 tick [ptrOne, ptr, ptrSucc, su])
    | tick []
    have eb : Cop.boolVal (u (lb - nb)) tulong m = some (if lb - nb = 0 then false else true) := by
      rw [cb0]
      by_cases h : lb - nb = 0 <;> simp [h]
    tick [eb, zb]
    first
    | (have su := wordSubOne m (lb - nb) (by omega)
       iterate 5 tick [ptrOne, ptr, ptrSucc, su])
    | tick []
    tick []
    change Run (CS loop kLoop _ m) _
    refine cursor_refl ?_ ?_ ?_ ?_
    all_goals
      simp (disch := decide) only [PTree.gss, PTree.gso, ptr] <;> first
      | exact congrArg (fun o => some (Val.Vptr ba o)) (ptrSucc oa na)
      | exact congrArg (fun o => some (Val.Vptr bb o)) (ptrSucc ob nb)

private abbrev len (xs : List (List Nat)) := (joinOn 46 xs).length
private abbrev headEnd (x : List Nat) (xs : List (List Nat)) :=
  x.length + skipDot (len (x :: xs) - x.length)

private theorem joined_nonempty {x : List Nat} {xs : List (List Nat)} (h : Valid (x :: xs)) :
    len (x :: xs) ≠ 0 := by
  have hn := (validHead h).1
  simp only [len, join_cons, List.length_append]
  have hlen : x.length ≠ 0 := fun e => hn (List.length_eq_zero_iff.mp e)
  omega

private theorem joined_octets {xs : List (List Nat)} (h : Valid xs) :
    ∀ u ∈ joinOn 46 xs, u < 256 := by
  induction xs with
  | nil => simp [joinOn]
  | cons a xs ih =>
    intro u hu
    rw [join_cons, List.mem_append] at hu
    rcases hu with ha | hr
    · exact (validHead h).2.2 u ha
    · cases xs with
      | nil => simp [rest] at hr
      | cons b xs =>
        simp only [rest, List.cons_ne_nil, ite_false, List.mem_cons] at hr
        rcases hr with rfl | hr
        · decide
        · exact ih (fun id hi => h id (List.mem_cons_of_mem _ hi)) u hr

private theorem firstSpan {m : Mem} {b : Block} {o : Ptrofs} {x : List Nat}
    {xs : List (List Nat)} (hm : Span m b o (joinOn 46 (x :: xs))) : Span m b o x := by
  rw [join_cons] at hm
  have ht := span_take hm x.length (by simp)
  rwa [List.take_append_of_le_length (Nat.le_refl _), List.take_length] at ht

private theorem search_sep (b : Block) (o : Ptrofs) (x : List Nat) (xs : List (List Nat))
    (h : 46 ∉ x) :
    searchResult b o (joinOn 46 (x :: xs)) = sepVal b o x.length (!xs.isEmpty) := by
  unfold searchResult
  rw [break_join x xs h]
  cases xs <;> rfl

private theorem dot_inside (x : List Nat) (xs : List (List Nat)) (h : !xs.isEmpty = true) :
    x.length < (joinOn 46 (x :: xs)).length := by
  cases xs with
  | nil => cases h
  | cons y ys => simp [joinOn]

private theorem tail_len (x : List Nat) (xs : List (List Nat)) :
    headEnd x xs + len xs = len (x :: xs) := by
  cases xs <;> simp [headEnd, len, joinOn, skipDot] <;> omega

private theorem skip_len (x : List Nat) (xs : List (List Nat)) :
    len (x :: xs) - x.length - skipDot (len (x :: xs) - x.length) = len xs := by
  have h := tail_len x xs
  dsimp only [headEnd] at h
  omega

private theorem join_drop (x : List Nat) (xs : List (List Nat)) :
    (joinOn 46 (x :: xs)).drop (headEnd x xs) = joinOn 46 xs := by
  cases xs with
  | nil => simp [headEnd, joinOn, skipDot]
  | cons y ys =>
    have he : headEnd x (y :: ys) = x.length + 1 := by
      simp [headEnd, len, join_cons, rest, skipDot]
    rw [he, join_cons]
    simp [rest, ← List.drop_drop]

private theorem suffixSpan {m : Mem} {b : Block} {o : Ptrofs} {x : List Nat}
    {xs : List (List Nat)} (hm : Span m b o (joinOn 46 (x :: xs)))
    (hf : o.toNat + len (x :: xs) < 2^64) :
    Span m b (Ptrofs.add o (Ptrofs.repr (headEnd x xs : Int))) (joinOn 46 xs) := by
  have hn := tail_len x xs
  have h := span_drop hm (headEnd x xs) (by change headEnd x xs ≤ len (x :: xs); omega) (by omega)
  rwa [join_drop] at h

private theorem suffix_fits (o : Ptrofs) (x : List Nat) (xs : List (List Nat))
    (h : o.toNat + len (x :: xs) < 2^64) :
    (Ptrofs.add o (Ptrofs.repr (headEnd x xs : Int))).toNat + len xs < 2^64 := by
  have hn := tail_len x xs
  have ho := unsigned_add o (headEnd x xs) (by omega)
  change (((Ptrofs.add o (Ptrofs.repr (headEnd x xs : Int))).toNat : Nat) : Int) =
    (o.toNat : Int) + headEnd x xs at ho
  omega

private theorem compareLoop (m : Mem) (ba bb : Block)
    (mh : MemchrContract) (md : DigitsContract) (mc : MemcmpContract)
    (x y : List (List Nat)) (t : TempEnv) (oa ob : Ptrofs)
    (va : Valid x) (vb : Valid y)
    (ha : Span m ba oa (joinOn 46 x)) (hb : Span m bb ob (joinOn 46 y))
    (fa : oa.toNat + len x < 2^64) (fb : ob.toNat + len y < 2^64) :
    Run (CS loop kLoop (cursor t (.Vptr ba oa) (.Vptr bb ob) (len x) (len y)) m)
      (.Returnstate (.Vint (code (lex identCmp x y))) .Kstop m) := by
  induction x generalizing y t oa ob with
  | nil =>
    have er := exhausted m t (.Vptr ba oa) (.Vptr bb ob) 0 (len y)
      (by decide) (by omega) (Or.inl rfl)
    cases y with
    | nil => exact er
    | cons y ys =>
      have h := joined_nonempty vb
      simpa only [lex, cmpNat_of_lt (Nat.pos_of_ne_zero h), show len [] = 0 from rfl] using er
  | cons a xs ih =>
    have nz := joined_nonempty va
    cases y with
    | nil =>
      have er := exhausted m t (.Vptr ba oa) (.Vptr bb ob) (len (a :: xs)) 0
        (by omega) (by decide) (Or.inr rfl)
      simpa only [lex, cmpNat_of_gt (Nat.pos_of_ne_zero nz), show len [] = 0 from rfl] using er
    | cons b ys =>
      have mz := joined_nonempty vb
      obtain ⟨_, dotA, aa⟩ := validHead va
      obtain ⟨_, dotB, ab⟩ := validHead vb
      let la := len (a :: xs)
      let lb := len (b :: ys)
      let da := sepVal ba oa a.length (!xs.isEmpty)
      let db := sepVal bb ob b.length (!ys.isEmpty)
      have headA : a.length ≤ len (a :: xs) := by simp [len, join_cons]
      have headB : b.length ≤ len (b :: ys) := by simp [len, join_cons]
      have findA := mh m ba oa (joinOn 46 (a :: xs)) ha (joined_octets va)
      have findB' := mh m bb ob (joinOn 46 (b :: ys)) hb (joined_octets vb)
      rw [search_sep ba oa a xs dotA] at findA
      rw [search_sep bb ob b ys dotB] at findB'
      have p1 := toSearch m t ba bb oa ob la lb nz mz (by omega) (by omega)
      let t0 := (cursor t (.Vptr ba oa) (.Vptr bb ob) la lb).set _t'1 (Val.ofBool true)
      have p2 := externalStep searchExt searchTy (tptr tvoid) (callk _t'2 t0 kAtSearchA)
        _ m da findA
      have p3 := findB m t ba bb oa ob la lb da
      have p4 := externalStep searchExt searchTy (tptr tvoid)
        (callk _t'3 ((t0.set _t'2 da).set _da da) kAtSearchB) _ m db findB'
      have p5 := findLengths m t ba bb oa ob la lb a.length b.length (!xs.isEmpty) (!ys.isEmpty)
        (by cases xs <;> simp [la, len, joinOn]) (by cases ys <;> simp [lb, len, joinOn])
        (fun e => dot_pointer ha a.length (dot_inside a xs e) (by omega))
        (fun e => dot_pointer hb b.length (dot_inside b ys e) (by omega))
      have p6 := callDigits m t ba bb oa ob la lb a b da db
        (by omega) (by omega) md (firstSpan ha) (firstSpan hb) aa ab
      obtain ⟨t', v, p7, ho, hc, pa, pb, cla, clb, cna, cnb⟩ :=
        identifiersCompare m t ba bb oa ob la lb a b da db (by omega) (by omega)
          (firstSpan ha) (firstSpan hb) aa ab mc
      have start := p1.trans (p2.trans (p3.trans (p4.trans (p5.trans (p6.trans p7)))))
      rw [lex_cons]
      by_cases he : identCmp a b = .eq
      · have hz := (sign_zero v).mp (ho.trans he)
        subst v
        have ⟨t'', step⟩ := advanceEqual m t' ba bb oa ob la lb a.length b.length
          pa pb cla clb cna cnb hc (by omega) (by omega) headA headB
        rw [show la = len (a :: xs) from rfl, show lb = len (b :: ys) from rfl,
          skip_len, skip_len] at step
        rw [ite_eq_left he]
        apply start.trans (step.trans ?_)
        apply ih ys t'' _ _ (fun id hi => va id (List.mem_cons_of_mem _ hi))
          (fun id hi => vb id (List.mem_cons_of_mem _ hi)) (suffixSpan ha fa) (suffixSpan hb fb)
          (suffix_fits oa a xs fa) (suffix_fits ob b ys fb)
      · have hv : v ≠ 0 := fun hz => he (ho.symm.trans ((sign_zero _).mpr hz))
        rw [ite_eq_right he, ← ho]
        exact start.trans (returnUnequal m t' v hc hv)

private theorem enter (m : Mem) (ba bb : Block) (oa ob : Ptrofs) (la lb : Nat) :
    Run (.Callstate (.Internal f) [.Vptr ba oa, u la, .Vptr bb ob, u lb] .Kstop m)
      (CS loop kLoop (cursor (createUndefTemps f.fn_temps) (.Vptr ba oa) (.Vptr bb ob) la lb) m) :=
  advance_sound (n := 2) rfl

/-- The exported comparator returns the modeled order for nonempty parsed spans. -/
theorem prereleaseCompareRefines
    (m : Mem) (sa sb ba bb : Block) (oa ob : Ptrofs) (x y : List (List Nat))
    (ha : SemVerFallback.PreSpan m sa x ba oa) (hb : SemVerFallback.PreSpan m sb y bb ob)
    (nx : x ≠ []) (ny : y ≠ [])
    (ia : SemVerFallback.PreInput x oa) (ib : SemVerFallback.PreInput y ob)
    (mh : MemchrContract) (md : DigitsContract) (mc : MemcmpContract) :
    Run (.Callstate (.Internal f) [.Vptr ba oa, u (len x), .Vptr bb ob, u (len y)] .Kstop m)
      (.Returnstate (.Vint (code (preCmp x y))) .Kstop m) := by
  rw [preCmp, ite_eq_right (not_or_intro nx ny)]
  exact (enter m ba bb oa ob (len x) (len y)).trans
    (compareLoop m ba bb mh md mc x y _ _ _ ia.1 ib.1 (ha.bytes nx) (hb.bytes ny)
      ia.2.1 ib.2.1)

#print axioms prereleaseCompareRefines

end PrereleaseProof
