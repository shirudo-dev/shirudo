-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import NumberDigit
import NumberValidation
import NumberCalculation

open CC ShirudoClight Number OverflowProof

namespace NumberRefinement

set_option maxRecDepth 8192
set_option maxHeartbeats 3000000
set_option linter.unusedSimpArgs false

theorem digitLongCast (m : Mem) (d : Nat) (hd : d < 16) :
    Cop.semCast (v32 d) tint tulong m = some (v64 d) := by
  change some (Val.Vlong (Integers.Int64.repr (Integers.Int.signed (BitVec.ofNat 32 d)))) = _
  rw [digitSigned d hd, u64_repr_ofNat]

theorem readForArithmetic (b bin : Block) (m : Mem) (t : TempEnv) (a n base max i : Nat)
    (out : Val) (u : BitVec 8) (d : Nat) (loc : Locals t (ptr bin a) out n base max i)
    (hb : base = 10 ∨ base = 16)
    (hload : Mem.loadv .Mint8unsigned m (ptr bin (a+i)) = some (charVal u))
    (hd : digitValue base u.toNat = some d) :
    ∃ t', run (S b val2Tail live2 t m) (S b mathStmt live2 t' m) ∧
      Locals t' (ptr bin a) out n base max i ∧ t'.get _d__1 = some (v64 d) := by
  let t1 := t.set _t'13 (charVal u)
  let t2 := t1.set _t'2 (v32 d)
  let t3 := t2.set _d__1 (v64 d)
  let castExpr := Expr.Ecast (.Etempvar _t'2 tint) tulong
  let afterCast := Cont.Kseq mathStmt live2
  let afterCall := Cont.Kseq (.Sset _d__1 castExpr) afterCast
  let afterRead := Cont.Kseq (callDigitStmt _t'13 _t'2) afterCall
  have h1 := keep loc _t'13 (charVal u) (by decide)
  have h2 := keep h1 _t'2 (v32 d) (by decide)
  have h3 := keep h2 _d__1 (v64 d) (by decide)
  have prep : run (S b val2Tail live2 t m) (S b (setByte _t'13) afterRead t m) :=
    advance_sound (n := 3) rfl
  have sread := doSet b m t afterRead _t'13 byteExpr (charVal u)
    (readByte loc.input loc.index hload)
  have next : run (S b .Sskip afterRead t1 m)
      (S b (callDigitStmt _t'13 _t'2) afterCall t1 m) := advance_sound (n := 1) rfl
  have dcall := callDigit b m t1 afterCall _t'13 _t'2 u base (PTree.gss _ _ _) h1.base (readDigit m base hb u)
  rw [hd] at dcall
  have st : run (S b .Sskip afterCall t2 m)
      (S b (.Sset _d__1 castExpr) afterCast t2 m) := advance_sound (n := 1) rfl
  have hcast : doEvalExpr ge (env b) t2 m castExpr = some (v64 d) := by
    have htemp : t2.get _t'2 = some (v32 d) := PTree.gss _ _ _
    simp only [castExpr, doEvalExpr, htemp, typeof, digitLongCast m d (resultBound hd)]
  have cast := doSet b m t2 afterCast _d__1 castExpr (v64 d) hcast
  have done : run (S b .Sskip afterCast t3 m) (S b mathStmt live2 t3 m) := advance_sound (n := 1) rfl
  exact ⟨t3, prep.trans (sread.trans (next.trans (dcall.trans (st.trans (cast.trans done))))),
    h3, PTree.gss _ _ _⟩

theorem inputPreserved {m m' : Mem} {b bin : Block} {a i : Nat} {us : List (BitVec 8)}
    (h : inputFrom m bin a i us) (hh : SameOutside b m m') (hne : bin ≠ b) :
    inputFrom m' bin a i us := by
  intro j u hu
  simp only [ptr, Mem.loadv] at *
  rw [(hh .Mint8unsigned bin _ hne).1]
  exact h j u hu

abbrev storeOutput := Stmt.Sassign (.Ederef (.Etempvar _out (tptr tulong)) tulong) (.Etempvar _t'9 tulong)
abbrev retSuccess := Stmt.Sreturn (some (.Econst_int (Integers.Int.repr 0) tint))

theorem finishValue (b bout : Block) (ofs : Integers.Ptrofs) (m : Mem) (t : TempEnv) (v : Nat)
    (hout : t.get _out = some (.Vptr bout ofs)) (hb : bout ≠ b)
    (hm : localAccess m b) (hv : Mem.load .Mint64 m b 0 = some (v64 v))
    (hw : Mem.validAccess m .Mint64 bout ofs.unsigned .Writable = true) :
    ∃ mf, run (S b finish .Kstop t m) (.Returnstate (v32 0) .Kstop mf) ∧
      Mem.load .Mint64 mf bout ofs.unsigned = some (v64 v) := by
  let t' := t.set _t'9 (v64 v)
  let k := Cont.Kseq retSuccess .Kstop
  obtain ⟨m1, hs⟩ : ∃ m1, Mem.store .Mint64 m bout ofs.unsigned (v64 v) = some m1 := by
    unfold Mem.store
    rw [hw]
    exact ⟨_, rfl⟩
  have r0 : run (S b finish .Kstop t m) (S b (.Sset _t'9 localExpr) (.Kseq storeOutput k) t m) :=
    advance_sound (n := 2) rfl
  have r1 := doSet b m t (.Kseq storeOutput k) _t'9 localExpr (v64 v) (localEval m b t (word v) hv)
  have r2 : run (S b .Sskip (.Kseq storeOutput k) t' m) (S b storeOutput k t' m) :=
    advance_sound (n := 1) rfl
  have r3 : run (S b storeOutput k t' m) (S b .Sskip k t' m1) := by
    have hl : doEvalLvalue ge (env b) t' m (.Ederef (.Etempvar _out (tptr tulong)) tulong) =
        some (bout, ofs, .Full) := by
      have ho : t'.get _out = some (.Vptr bout ofs) := (PTree.gso _ _ _ _ (by decide)).trans hout
      simp only [doEvalLvalue, doEvalExpr, ho]
    have hr : doEvalExpr ge (env b) t' m (.Etempvar _t'9 tulong) = some (v64 v) :=
      PTree.gss _ _ _
    have hc : Cop.semCast (v64 v) tulong tulong m = some (v64 v) := rfl
    have ha : doAssignLoc ge.genv_cenv tulong m bout ofs .Full (v64 v) = some m1 := hs
    apply one
    simp only [doStep, hl, hr, typeof, hc, ha]
  have r4 : run (S b .Sskip k t' m1) (S b retSuccess .Kstop t' m1) := advance_sound (n := 1) rfl
  have r5 : run (S b retSuccess .Kstop t' m1)
      (.Returnstate (v32 0) .Kstop (Mem.uncheckedFree m1 b 0 8)) := by
    apply one
    have hfree := free_local (localAccess_store hm hs)
    have hcast : Cop.semCast (.Vint (Integers.Int.repr 0)) tint tint m1 = some (v32 0) := rfl
    have hrType : f.fn_return = tint := rfl
    simp only [doStep, doEvalExpr, typeof, hrType, hcast, hfree]
    rfl
  refine ⟨_, r0.trans (r1.trans (r2.trans (r3.trans (r4.trans r5)))), ?_⟩
  rw [Mem.load_free_other m1 b 0 8 .Mint64 bout hb, Mem.load_store_same hs]
  rfl

abbrev bounded (v : Nat) := v < 2^64

theorem successfulStepBound (base max v d r : Nat)
    (h : Shirudo.Number.step base max (some v) d = some r) : bounded r := by
  simp only [Shirudo.Number.step] at h
  split at h
  next good =>
    cases h
    exact good.1
  next _ => contradiction

theorem wordNat (v : Nat) (hv : bounded v) : (word v).toNat = v := by
  change (BitVec.ofNat 64 v).toNat = v
  rw [BitVec.toNat_ofNat, Nat.mod_eq_of_lt hv]

abbrev foldDigits (base max v : Nat) (ds : List Nat) :=
  ds.foldl (Shirudo.Number.step base max) (some v)
abbrev checkedCode (value : Option Nat) : Val := if value.isSome then v32 0 else rangeError

def checkedOutput (b bout : Block) (ofs : Integers.Ptrofs) (m mf : Mem) (value : Option Nat) : Prop :=
  match value with
  | none => SameOutside b m mf
  | some v => Mem.load .Mint64 mf bout ofs.unsigned = some (v64 v)

theorem arithmeticLoop (b bin bout : Block) (ofs : Integers.Ptrofs) (a n base max : Nat)
    (hb : base = 10 ∨ base = 16) (hn : bounded n) (hmax : bounded max)
    (hbin : bin ≠ b) (hbout : bout ≠ b) :
    ∀ (us : List (BitVec 8)) (ds : List Nat) (i v : Nat) (t : TempEnv) (m : Mem),
      digits base us = some ds → i + us.length = n → inputFrom m bin a i us →
      Locals t (ptr bin a) (.Vptr bout ofs) n base max i →
      localAccess m b → bounded v → Mem.load .Mint64 m b 0 = some (v64 v) →
      Mem.validAccess m .Mint64 bout ofs.unsigned .Writable = true →
      ∃ mf, run (head2 b t m) (.Returnstate (checkedCode (foldDigits base max v ds)) .Kstop mf) ∧
        checkedOutput b bout ofs m mf (foldDigits base max v ds) := by
  intro us
  induction us with
  | nil =>
    intro ds i v t m hd hi _ loc hm _ hv hout
    have hds : [] = ds := Option.some.inj hd
    subst ds
    have hie : i = n := by simpa using hi
    subst i
    have guard := continueGuard val2Tail incrementStmt k2 b t m n n hn hn loc.index loc.count
    rw [ite_eq_right (Nat.lt_irrefl _)] at guard
    have exitLoop : run (S b .Sbreak (kGuard loop2 k2) t m) (S b finish .Kstop t m) :=
      advance_sound (n := 3) rfl
    obtain ⟨mf, hf, hout'⟩ := finishValue b bout ofs m t v loc.output hbout hm hv hout
    exact ⟨mf, guard.trans (exitLoop.trans hf), hout'⟩
  | cons u us ih =>
    intro ds i v t m hd hi hinput loc hm hvn hv hout
    have hii : i < n := by simp only [List.length_cons] at hi; omega
    have guard := continueGuard val2Tail incrementStmt k2 b t m i n (Nat.lt_trans hii hn) hn loc.index loc.count
    rw [ite_eq_left hii] at guard
    have start : run (S b .Sskip (kGuard loop2 k2) t m) (S b val2Tail live2 t m) :=
      advance_sound (n := 1) rfl
    have validBase : base < 2^32 := by rcases hb with rfl | rfl <;> decide
    cases hdu : digitValue base u.toNat with
    | none =>
      have hh : digits base (u :: us) = none := by simp only [digits, hdu]; rfl
      rw [hh] at hd
      contradiction
    | some d =>
      cases ht : digits base us with
      | none =>
        have hh : digits base (u :: us) = none := by simp only [digits, hdu, ht]; rfl
        rw [hh] at hd
        contradiction
      | some restDigits =>
        have hh : digits base (u :: us) = some (d :: restDigits) := by
          simp only [digits, hdu, ht]
          rfl
        have hds := Option.some.inj (hh.symm.trans hd)
        subst ds
        obtain ⟨t1, hread, loc1, hd1⟩ := readForArithmetic b bin m t a n base max i
          (.Vptr bout ofs) u d loc hb (inputHead hinput) hdu
        have dBound : bounded d := Nat.lt_trans (resultBound hdu) (by decide)
        obtain ⟨m2, t2, hfr, hm2, loc2, hc⟩ := calculate b m t1 (ptr bin a) (.Vptr bout ofs)
          n base max i (word v) (word d) loc1 validBase hmax hm hv hd1
        rw [wordNat v hvn, wordNat d dBound] at hc
        have toMath : run (head2 b t m) (S b mathStmt live2 t1 m) :=
          guard.trans (start.trans hread)
        cases hstep : Shirudo.Number.step base max (some v) d with
        | none =>
          rw [hstep] at hc
          change ∃ mf, run (head2 b t m)
              (.Returnstate (checkedCode (restDigits.foldl (Shirudo.Number.step base max)
                (Shirudo.Number.step base max (some v) d))) .Kstop mf) ∧
              checkedOutput b bout ofs m mf (restDigits.foldl (Shirudo.Number.step base max)
                (Shirudo.Number.step base max (some v) d))
          simp only [hstep, Shirudo.Number.foldl_none]
          exact ⟨_, toMath.trans hc, hfr.trans (freeOutside m2 b)⟩
        | some v' =>
          rw [hstep] at hc
          obtain ⟨mathRun, val'⟩ := hc
          have incr := increment (loopL loop2) k2 b t2 m2 i loc2.index
          have ho' := (hfr .Mint64 bout ofs.unsigned hbout).2.trans hout
          obtain ⟨mf, tailRun, result⟩ := ih restDigits (i+1) v' (t2.set _i (v64 (i+1))) m2 ht
            (by simp only [List.length_cons] at hi; omega)
            (inputPreserved (inputTail hinput) hfr hbin) (setIndex loc2)
            hm2 (successfulStepBound base max v d v' hstep) val' ho'
          have foldEq : foldDigits base max v (d :: restDigits) = foldDigits base max v' restDigits := by
            simp only [List.foldl]
            rw [hstep]
          rw [foldEq]
          refine ⟨mf, toMath.trans (mathRun.trans (incr.trans tailRun)), ?_⟩
          cases hFold : foldDigits base max v' restDigits with
          | none =>
            rw [hFold] at result
            exact hfr.trans result
          | some x =>
            rw [hFold] at result
            exact result

inductive Result where
  | invalid
  | overflow
  | value (v : Nat)

def model (base max : Nat) (us : List (BitVec 8)) : Result :=
  if us.isEmpty then .invalid
  else match digits base us with
    | none => .invalid
    | some ds =>
      match Shirudo.Number.parse base max ds with
      | none => .overflow
      | some v => .value v

def Result.code : Result → Val
  | .invalid => NumberRefinement.invalid
  | .overflow => rangeError
  | .value _ => v32 0

def Result.effect (m mf : Mem) (bout : Block) (ofs : Integers.Ptrofs) : Result → Prop
  | .invalid | .overflow => SameOutside m.nextblock m mf
  | .value v => Mem.load .Mint64 mf bout ofs.unsigned = some (v64 v)

theorem parse_base_refines (m : Mem) (bin bout : Block) (a : Nat) (ofs : Integers.Ptrofs)
    (base max : Nat) (us : List (BitVec 8)) (baseOK : base = 10 ∨ base = 16)
    (hmax : bounded max) (hlen : bounded us.length)
    (hbin : us ≠ [] → bin ≠ m.nextblock) (hbout : bout ≠ m.nextblock)
    (hread : inputFrom m bin a 0 us)
    (hwrite : Mem.validAccess m .Mint64 bout ofs.unsigned .Writable = true) :
    ∃ mf, run (.Callstate (.Internal f)
        [ptr bin a, v64 us.length, v32 base, v64 max, .Vptr bout ofs] .Kstop m)
      (.Returnstate (model base max us).code .Kstop mf) ∧
      (model base max us).effect m mf bout ofs := by
  let b := m.nextblock
  let input := ptr bin a
  let out := Val.Vptr bout ofs
  let n := us.length
  let t := entered input out n base max
  let ma := (Mem.alloc m 0 8).1
  have ac := localAccess_alloc m
  obtain ⟨m0, hs⟩ := store_local ac (v64 0)
  have ac0 := localAccess_store ac hs
  have ha := (allocOutside m).trans (storeOutside hs)
  have r1 := entry m input out n base max
  have r2 := enter_init ma m0 b t hs
  have hc : t.get _len = some (v64 n) := rfl
  have r3 := chooseEmpty m0 b t n hc hlen
  have early := r1.trans (r2.trans r3)
  cases hus : us with
  | nil =>
    have nzero : n = 0 := congrArg List.length hus
    rw [ite_eq_left nzero] at early
    have done := returnCode b t m0 (.Kseq loops .Kstop) rfl ac0 22
    refine ⟨_, ?_, ha.trans (freeOutside m0 b)⟩
    change run (.Callstate (.Internal f) [input, v64 0, v32 base, v64 max, out] .Kstop m)
      (.Returnstate invalid .Kstop (Mem.uncheckedFree m0 b 0 8))
    have joined : run (.Callstate (.Internal f) [input, v64 n, v32 base, v64 max, out] .Kstop m)
        (.Returnstate invalid .Kstop (Mem.uncheckedFree m0 b 0 8)) := early.trans done
    rwa [nzero] at joined
  | cons u tail =>
    have hn : n ≠ 0 := by
      change us.length ≠ 0
      rw [hus]
      simp
    rw [ite_eq_right hn] at early
    let t0 := t.set _i (v64 0)
    have step1 : run (S b .Sskip (.Kseq loops .Kstop) t m0) (head1 b t0 m0) :=
      enterLoop1 m0 b t
    have e := early.trans step1
    have initLoc : Locals t0 input out n base max 0 := entered_locals input out n base max
    have binOK : bin ≠ b := hbin (by rw [hus]; simp)
    have ih := inputPreserved hread ha binOK
    have valid := validateLoop b bin m0 a n base max out ac0 hlen (readDigit m0 base baseOK)
      us 0 t0 (Nat.zero_add _) ih initLoc
    cases hd : digits base us with
    | none =>
      rw [hd] at valid
      have hm : model base max (u :: tail) = .invalid := by
        have h := hus ▸ hd
        simp only [model, List.isEmpty_cons, Bool.false_eq_true, ite_false, h]
      rw [hm]
      refine ⟨_, ?_, ha.trans (freeOutside m0 b)⟩
      have heq : n = (u :: tail).length := congrArg List.length hus
      change run (.Callstate (.Internal f) [input, v64 (u :: tail).length, v32 base, v64 max, out] .Kstop m)
        (.Returnstate invalid .Kstop (Mem.uncheckedFree m0 b 0 8))
      simpa only [heq] using e.trans valid
    | some ds =>
      rw [hd] at valid
      obtain ⟨t1, validated, loc⟩ := valid
      have s0 : Mem.load .Mint64 m0 b 0 = some (v64 0) := read_written hs
      have ho := (ha .Mint64 bout ofs.unsigned hbout).2.trans hwrite
      obtain ⟨mf, whole, effect⟩ := arithmeticLoop b bin bout ofs a n base max
        baseOK hlen hmax binOK hbout us ds 0 0 t1 m0 hd (Nat.zero_add _) ih loc ac0
        (by decide) s0 ho
      have full := e.trans (validated.trans whole)
      change ∃ mf, run (.Callstate (.Internal f)
          [input, v64 (u :: tail).length, v32 base, v64 max, out] .Kstop m)
        (.Returnstate (model base max (u :: tail)).code .Kstop mf) ∧
        (model base max (u :: tail)).effect m mf bout ofs
      have heq : n = (u :: tail).length := congrArg List.length hus
      rw [← heq]
      cases hfold : Shirudo.Number.parse base max ds with
      | none =>
        have h : digits base (u :: tail) = some ds := by simpa only [hus] using hd
        have hm : model base max (u :: tail) = .overflow := by
          simp only [model, List.isEmpty_cons, Bool.false_eq_true, ite_false, h, hfold]
        rw [hm]
        change foldDigits base max 0 ds = none at hfold
        rw [hfold] at full effect
        exact ⟨mf, full, ha.trans effect⟩
      | some v =>
        have h : digits base (u :: tail) = some ds := by simpa only [hus] using hd
        have hm : model base max (u :: tail) = .value v := by
          simp only [model, List.isEmpty_cons, Bool.false_eq_true, ite_false, h, hfold]
        rw [hm]
        change foldDigits base max 0 ds = some v at hfold
        rw [hfold] at full effect
        exact ⟨mf, full, effect⟩

/-- A readable byte span with representable offsets supplies exactly the
    signed-character loads performed by both Clight loops. -/
theorem inputFrom_span (m : Mem) (bin : Block) (a : Nat) (us : List (BitVec 8))
    (ha : a + us.length ≤ 2^64)
    (hread : Mem.loadbytes m bin (a : Int) (us.length : Int) = some (us.map MemVal.Byte)) :
    inputFrom m bin a 0 us := by
  intro j u hu
  have hj : j < us.length := by
    by_cases hn : j < us.length
    · exact hn
    · simp [List.getElem?_eq_none (by omega : us.length ≤ j)] at hu
  have hjmem : (us.map MemVal.Byte)[j]? = some (MemVal.Byte u) := by
    simp only [List.getElem?_map, hu, Option.map_some]
  have hr : Mem.loadbytes m bin (a : Int) ((us.map MemVal.Byte).length : Int) =
      some (us.map MemVal.Byte) := by simpa only [List.length_map] using hread
  have hload := load_byte_at m bin (a : Int) (us.map MemVal.Byte)
    hr j (MemVal.Byte u) hjmem .Mint8unsigned rfl rfl
  have haf : a+j < 2^64 := by omega
  have ho : Integers.Ptrofs.unsigned (word (a+j)) = ((a+j : Nat) : Int) := by
    change Integers.Int64.unsigned (BitVec.ofNat 64 (a+j)) = _
    have h := u64_unsigned (a+j) haf
    rwa [u64_repr_ofNat] at h
  simp only [Nat.zero_add, ptr, Mem.loadv, ho, Int.natCast_add]
  exact hload

/-- The two-loop generated parser refines the shipped Lean number model at
    the byte-buffer boundary, including error priority and the output cell. -/
theorem parse_base_refines_span (m : Mem) (bin bout : Block) (a : Nat) (ofs : Integers.Ptrofs)
    (base max : Nat) (us : List (BitVec 8)) (baseOK : base = 10 ∨ base = 16)
    (hmax : bounded max) (hlen : bounded us.length) (ha : a + us.length ≤ 2^64)
    (hread : Mem.loadbytes m bin (a : Int) (us.length : Int) = some (us.map MemVal.Byte))
    (hwrite : Mem.validAccess m .Mint64 bout ofs.unsigned .Writable = true) :
    ∃ mf, run (.Callstate (.Internal f)
        [ptr bin a, v64 us.length, v32 base, v64 max, .Vptr bout ofs] .Kstop m)
      (.Returnstate (model base max us).code .Kstop mf) ∧
      (model base max us).effect m mf bout ofs := by
  have hi : us ≠ [] → bin ≠ m.nextblock := by
    intro h
    apply existing_block_of_load hread
    have hp : us.length ≠ 0 := by simpa using h
    omega
  have ho : bout ≠ m.nextblock := by
    let off : Int := ofs.unsigned
    have hw : Mem.rangePerm m bout off (off + 8) .Cur .Writable = true := by
      have hw := hwrite
      simp only [Mem.validAccess, Bool.and_eq_true] at hw
      exact hw.1
    exact existing_block_of_perm hw (by omega)
  exact parse_base_refines m bin bout a ofs base max us baseOK hmax hlen hi ho
    (inputFrom_span m bin a us ha hread) hwrite

#print axioms parse_base_refines_span

end NumberRefinement
