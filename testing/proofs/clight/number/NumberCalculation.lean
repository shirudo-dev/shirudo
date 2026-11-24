-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import NumberOperations
import NumberArithmetic

open CC ShirudoClight Number OverflowProof

namespace NumberRefinement

set_option maxRecDepth 8192
set_option maxHeartbeats 3000000
set_option linter.unusedSimpArgs false

abbrev val2Tail := seqR (loopL loop2)
abbrev mathStmt := seqR val2Tail
abbrev k2 := Cont.Kseq finish .Kstop
abbrev live2 := kLoop loop2 k2
abbrev exitRange := seqR mathStmt
abbrev limitBranch := seqR (seqL mathStmt)
abbrev chooseAdd := seqR (seqL (seqL mathStmt))
abbrev sumBody := Stmt.Ssequence
    (.Ssequence (.Ssequence (.Sset _t'11 localExpr) addCall) (boolCall _t'6 _t'7))
    (.Sset _t'5 (.Ecast (.Etempvar _t'7 tbool) tbool))
abbrev maxExpr := Expr.Ecast (.Ebinop .Ogt (.Etempvar _t'10 tulong)
  (.Etempvar _max tulong) tint) tbool
abbrev maxBody := Stmt.Ssequence (.Sset _t'10 localExpr) (.Sset _t'8 maxExpr)
abbrev retRange := Stmt.Sreturn (some (.Eunop .Oneg (.Econst_int (Integers.Int.repr 34) tint) tint))
abbrev flagSet (id : Ident) := Stmt.Sset id (.Econst_int (Integers.Int.repr 1) tint)

abbrev doneRange (b : Block) (m : Mem) := State.Returnstate rangeError .Kstop
  (Mem.uncheckedFree m b 0 8)

theorem exitDecision (b : Block) (m : Mem) (t : TempEnv) (flag : Bool)
    (hflag : t.get _t'8 = some (Val.ofBool flag)) (hm : localAccess m b) :
    run (S b .Sskip (.Kseq exitRange live2) t m)
      (if flag then doneRange b m else S b .Sskip live2 t m) := by
  have start : run (S b .Sskip (.Kseq exitRange live2) t m)
      (S b exitRange live2 t m) := advance_sound (n := 1) rfl
  have choose := doChoose b m t live2 (.Etempvar _t'8 tint) retRange .Sskip flag hflag (.inl rfl)
  apply start.trans
  apply choose.trans
  cases flag
  · exact Steps.refl _
  · exact returnCode b t m live2 rfl hm 34

theorem flagLimit (b : Block) (m : Mem) (t : TempEnv) (flag : Bool)
    (hflag : t.get _t'5 = some (Val.ofBool flag)) :
    run (S b .Sskip (.Kseq limitBranch (.Kseq exitRange live2)) t m)
      (S b (if flag then flagSet _t'8 else maxBody) (.Kseq exitRange live2) t m) := by
  have h1 : run (S b .Sskip (.Kseq limitBranch (.Kseq exitRange live2)) t m)
      (S b limitBranch (.Kseq exitRange live2) t m) := advance_sound (n := 1) rfl
  exact h1.trans (doChoose b m t (.Kseq exitRange live2)
    (.Etempvar _t'5 tint) (flagSet _t'8) maxBody flag hflag (.inl rfl))

theorem returnOverflow (b : Block) (m : Mem) (t : TempEnv)
    (hflag : t.get _t'5 = some (Val.ofBool true)) (hm : localAccess m b) :
    run (S b .Sskip (.Kseq limitBranch (.Kseq exitRange live2)) t m) (doneRange b m) := by
  have h1 := flagLimit b m t true hflag
  have h2 : run (S b (flagSet _t'8) (.Kseq exitRange live2) t m)
      (S b .Sskip (.Kseq exitRange live2) (t.set _t'8 (Val.ofBool true)) m) :=
    advance_sound (n := 1) rfl
  exact h1.trans (h2.trans (exitDecision b m _ true (PTree.gss _ _ _) hm))

theorem checkMax (b : Block) (m : Mem) (t : TempEnv) (v : BitVec 64) (max : Nat)
    (hmax : max < 2^64) (hflag : t.get _t'5 = some (Val.ofBool false))
    (hv : Mem.load .Mint64 m b 0 = some (.Vlong v))
    (hm : localAccess m b) (hlim : t.get _max = some (v64 max)) :
    let bit := decide (max < v.toNat)
    let t' := (t.set _t'10 (.Vlong v)).set _t'8 (Val.ofBool bit)
    run (S b .Sskip (.Kseq limitBranch (.Kseq exitRange live2)) t m)
      (if bit then doneRange b m else S b .Sskip live2 t' m) := by
  let tz := t.set _t'10 (.Vlong v)
  let bit := decide (max < v.toNat)
  let t' := tz.set _t'8 (Val.ofBool bit)
  let k := Cont.Kseq exitRange live2
  have h1 := flagLimit b m t false hflag
  have prep : run (S b maxBody k t m) (S b (.Sset _t'10 localExpr)
      (.Kseq (.Sset _t'8 maxExpr) k) t m) := advance_sound (n := 1) rfl
  have h2 := doSet b m t (.Kseq (.Sset _t'8 maxExpr) k) _t'10 localExpr (.Vlong v)
    (localEval m b t v hv)
  have h3 : run (S b .Sskip (.Kseq (.Sset _t'8 maxExpr) k) tz m)
      (S b (.Sset _t'8 maxExpr) k tz m) := advance_sound (n := 1) rfl
  have hvz : tz.get _t'10 = some (.Vlong v) := PTree.gss _ _ _
  have hlz : tz.get _max = some (v64 max) := (PTree.gso _ _ _ _ (by decide)).trans hlim
  have h4 := doSet b m tz k _t'8 maxExpr (Val.ofBool bit) (evalOverMax m b tz v max hmax hvz hlz)
  exact h1.trans (prep.trans (h2.trans (h3.trans (h4.trans (exitDecision b m t' bit
    (PTree.gss _ _ _) hm)))))

theorem addPath (b : Block) (m m' : Mem) (t : TempEnv) (v d : BitVec 64)
    (hv : Mem.load .Mint64 m b 0 = some (.Vlong v)) (hd : t.get _d__1 = some (.Vlong d))
    (hs : Mem.store .Mint64 m b 0 (.Vlong (v+d)) = some m') :
    let bit := (v+d).ult v
    let val := Val.ofBool bit
    let t' := (((t.set _t'11 (.Vlong v)).set _t'6 val).set _t'7 val).set _t'5 val
    run (S b sumBody (.Kseq limitBranch (.Kseq exitRange live2)) t m)
      (S b .Sskip (.Kseq limitBranch (.Kseq exitRange live2)) t' m') := by
  let vflag := Val.ofBool ((v+d).ult v)
  let ta := t.set _t'11 (.Vlong v)
  let tb := ta.set _t'6 vflag
  let tc := tb.set _t'7 vflag
  let fin := Expr.Ecast (.Etempvar _t'7 tbool) tbool
  let k := Cont.Kseq limitBranch (.Kseq exitRange live2)
  let kb := Cont.Kseq (.Sset _t'5 fin) k
  let ka := Cont.Kseq (boolCall _t'6 _t'7) kb
  have prep : run (S b sumBody k t m) (S b (.Sset _t'11 localExpr) (.Kseq addCall ka) t m) :=
    advance_sound (n := 3) rfl
  have s1 := doSet b m t (.Kseq addCall ka) _t'11 localExpr (.Vlong v) (localEval m b t v hv)
  have s2 : run (S b .Sskip (.Kseq addCall ka) ta m) (S b addCall ka ta m) :=
    advance_sound (n := 1) rfl
  have s3 := doAdd b m m' ta ka v d (PTree.gss _ _ _) ((PTree.gso _ _ _ _ (by decide)).trans hd) hs
  have s4 : run (S b .Sskip ka tb m') (S b (boolCall _t'6 _t'7) kb tb m') := advance_sound (n := 1) rfl
  have s5 := doBoolCall b m' tb kb _t'6 _t'7 ((v+d).ult v) (PTree.gss _ _ _)
  have s6 : run (S b .Sskip kb tc m') (S b (.Sset _t'5 fin) k tc m') := advance_sound (n := 1) rfl
  have s7 := doSet b m' tc k _t'5 fin vflag (evalCastBool m' b tc _t'7 ((v+d).ult v) (PTree.gss _ _ _))
  exact prep.trans (s1.trans (s2.trans (s3.trans (s4.trans (s5.trans (s6.trans s7))))))

theorem mulPath (b : Block) (m m' : Mem) (t : TempEnv) (v : BitVec 64) (base : BitVec 32)
    (hv : Mem.load .Mint64 m b 0 = some (.Vlong v)) (hb : t.get _base = some (.Vint base))
    (hs : Mem.store .Mint64 m b 0 (.Vlong (v * factor64 base)) = some m') :
    let bit := productFlag v base
    let val := Val.ofBool bit
    let t' := (((t.set _t'12 (.Vlong v)).set _t'3 val).set _t'4 val)
    run (S b mathStmt live2 t m)
      (S b (if bit then flagSet _t'5 else sumBody) (.Kseq limitBranch (.Kseq exitRange live2)) t' m') := by
  let bit := productFlag v base
  let val := Val.ofBool bit
  let ta := t.set _t'12 (.Vlong v)
  let tb := ta.set _t'3 val
  let tc := tb.set _t'4 val
  let k := Cont.Kseq limitBranch (.Kseq exitRange live2)
  let kb := Cont.Kseq chooseAdd k
  let ka := Cont.Kseq (boolCall _t'3 _t'4) kb
  have prep : run (S b mathStmt live2 t m) (S b (.Sset _t'12 localExpr) (.Kseq mulCall ka) t m) :=
    advance_sound (n := 5) rfl
  have s1 := doSet b m t (.Kseq mulCall ka) _t'12 localExpr (.Vlong v) (localEval m b t v hv)
  have s2 : run (S b .Sskip (.Kseq mulCall ka) ta m) (S b mulCall ka ta m) :=
    advance_sound (n := 1) rfl
  have s3 := doMul b m m' ta ka v base (PTree.gss _ _ _) ((PTree.gso _ _ _ _ (by decide)).trans hb) hs
  have s4 : run (S b .Sskip ka tb m') (S b (boolCall _t'3 _t'4) kb tb m') := advance_sound (n := 1) rfl
  have s5 := doBoolCall b m' tb kb _t'3 _t'4 bit (PTree.gss _ _ _)
  have s6 : run (S b .Sskip kb tc m') (S b chooseAdd k tc m') := advance_sound (n := 1) rfl
  have s7 := doChoose b m' tc k (.Etempvar _t'4 tbool) (flagSet _t'5) sumBody
    bit (PTree.gss _ _ _) (.inr rfl)
  exact prep.trans (s1.trans (s2.trans (s3.trans (s4.trans (s5.trans (s6.trans s7))))))

theorem calculate (b : Block) (m : Mem) (t : TempEnv) (input out : Val)
    (n base max i : Nat) (v d : BitVec 64)
    (loc : Locals t input out n base max i) (hbase : base < 2^32) (hmax : max < 2^64)
    (hm : localAccess m b) (hv : Mem.load .Mint64 m b 0 = some (.Vlong v))
    (hd : t.get _d__1 = some (.Vlong d)) :
    ∃ m' t', SameOutside b m m' ∧ localAccess m' b ∧ Locals t' input out n base max i ∧
      match Shirudo.Number.step base max (some v.toNat) d.toNat with
      | none => run (S b mathStmt live2 t m) (doneRange b m')
      | some v' => run (S b mathStmt live2 t m) (S b .Sskip live2 t' m') ∧
          Mem.load .Mint64 m' b 0 = some (v64 v') := by
  let basev := BitVec.ofNat 32 base
  let prod := v * factor64 basev
  let mulflag := productFlag v basev
  let vm := Val.ofBool mulflag
  let tm := (((t.set _t'12 (.Vlong v)).set _t'3 vm).set _t'4 vm)
  let k := Cont.Kseq limitBranch (.Kseq exitRange live2)
  have hb : basev.toNat = base := by simp [basev, Nat.mod_eq_of_lt hbase]
  have hstep := shim_step_refines basev max v d
  rw [hb] at hstep
  obtain ⟨m1, hs1⟩ := store_local hm (.Vlong prod)
  have f1 := storeOutside hs1
  have free1 := localAccess_store hm hs1
  have prodread := read_written hs1
  have mul := mulPath b m m1 t v basev hv loc.base hs1
  have locm := keep (keep (keep loc _t'12 (.Vlong v) (by decide)) _t'3 vm (by decide)) _t'4 vm (by decide)
  change run (S b mathStmt live2 t m) (S b (if mulflag then flagSet _t'5 else sumBody) k tm m1) at mul
  cases hf1 : mulflag with
  | true =>
    rw [hf1] at mul
    have mulbad : run (S b mathStmt live2 t m) (S b (flagSet _t'5) k tm m1) := mul
    let tf := tm.set _t'5 (Val.ofBool true)
    have s : run (S b (flagSet _t'5) k tm m1) (S b .Sskip k tf m1) := advance_sound (n := 1) rfl
    have hfail := returnOverflow b m1 tf (PTree.gss _ _ _) free1
    have hmflag : productFlag v basev = true := hf1
    rw [← hstep]
    simp only [shimStep, hmflag, ite_true]
    exact ⟨m1, tf, f1, free1, keep locm _t'5 (Val.ofBool true) (by decide),
      mulbad.trans (s.trans hfail)⟩
  | false =>
    rw [hf1] at mul
    have mulok : run (S b mathStmt live2 t m) (S b sumBody k tm m1) := mul
    have hd' : tm.get _d__1 = some (.Vlong d) :=
      (PTree.gso _ _ _ _ (by decide)).trans ((PTree.gso _ _ _ _ (by decide)).trans
        ((PTree.gso _ _ _ _ (by decide)).trans hd))
    let sum := prod + d
    let addflag := sum.ult prod
    let vs := Val.ofBool addflag
    let ts := ((((tm.set _t'11 (.Vlong prod)).set _t'6 vs).set _t'7 vs).set _t'5 vs)
    obtain ⟨m2, hs2⟩ := store_local free1 (.Vlong sum)
    have f2 := f1.trans (storeOutside hs2)
    have free2 := localAccess_store free1 hs2
    have sumread := read_written hs2
    have add := addPath b m1 m2 tm prod d prodread hd' hs2
    have locs := keep (keep (keep (keep locm _t'11 (.Vlong prod) (by decide))
      _t'6 vs (by decide)) _t'7 vs (by decide)) _t'5 vs (by decide)
    have through : run (S b mathStmt live2 t m) (S b .Sskip k ts m2) := mulok.trans add
    have hmflag : productFlag v basev = false := hf1
    cases hf2 : addflag with
    | true =>
      have hh : ts.get _t'5 = some (Val.ofBool true) := by
        change ts.get _t'5 = some (Val.ofBool true)
        have hg : ts.get _t'5 = some (Val.ofBool addflag) := PTree.gss _ _ _
        rwa [hf2] at hg
      have hsum : (prod+d).ult prod = true := hf2
      simp only [prod] at hsum
      rw [← hstep]
      simp only [shimStep, hmflag, hsum, Bool.false_eq_true, Bool.true_or, ite_false, ite_true]
      exact ⟨m2, ts, f2, free2, locs, through.trans (returnOverflow b m2 ts hh free2)⟩
    | false =>
      have hh : ts.get _t'5 = some (Val.ofBool false) := by
        have hg : ts.get _t'5 = some (Val.ofBool addflag) := PTree.gss _ _ _
        rwa [hf2] at hg
      have mx := checkMax b m2 ts sum max hmax hh sumread free2 locs.max
      have hsum : (prod+d).ult prod = false := hf2
      simp only [prod] at hsum
      rw [← hstep]
      simp only [shimStep, hmflag, hsum, Bool.false_eq_true, Bool.false_or, ite_false]
      let bit := decide (max < sum.toNat)
      let tf := (ts.set _t'10 (.Vlong sum)).set _t'8 (Val.ofBool bit)
      have locf := keep (keep locs _t'10 (.Vlong sum) (by decide)) _t'8 (Val.ofBool bit) (by decide)
      change ∃ m' t', SameOutside b m m' ∧ localAccess m' b ∧ Locals t' input out n base max i ∧
        match (if bit then none else some sum.toNat) with
        | none => run (S b mathStmt live2 t m) (doneRange b m')
        | some v' => run (S b mathStmt live2 t m) (S b .Sskip live2 t' m') ∧
            Mem.load .Mint64 m' b 0 = some (v64 v')
      change run (S b .Sskip k ts m2) (if bit then doneRange b m2 else S b .Sskip live2 tf m2) at mx
      cases hbit : bit with
      | true =>
        rw [hbit] at mx
        exact ⟨m2, tf, f2, free2, locf, through.trans mx⟩
      | false =>
        rw [hbit] at mx
        have normalize : BitVec.ofNat 64 sum.toNat = sum := by simp
        have hload : Mem.load .Mint64 m2 b 0 = some (v64 sum.toNat) := by
          change Mem.load .Mint64 m2 b 0 = some (.Vlong (BitVec.ofNat 64 sum.toNat))
          rwa [normalize]
        exact ⟨m2, tf, f2, free2, locf, through.trans mx, hload⟩

end NumberRefinement
