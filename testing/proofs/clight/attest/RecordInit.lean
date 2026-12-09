-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import RecordCommit

open CC ShirudoClight Attest_record RecordCommit
open CC.Integers (Ptrofs)
open Shirudo Events AttestReplay

namespace RecordInit

set_option maxRecDepth 32768
set_option maxHeartbeats 4000000

private abbrev initBody := yes (rhs dispatch)
private abbrev ipart := rhs (rhs (rhs (rhs (rhs initBody))))
private abbrev initCopy := ipart
private abbrev resetAssignments := rhs (rhs (rhs (rhs initCopy)))
private abbrev saveAnchor := rhs (rhs resetAssignments)
private abbrev afterAnchor := rhs saveAnchor
abbrev counters := rhs afterAnchor
private abbrev addInit := lhs counters
private abbrev afterAdd := rhs counters
private abbrev updateEpoch := lhs afterAdd
private abbrev epochCondition := lhs updateEpoch
abbrev afterEpoch := rhs afterAdd
private abbrev initField := field _in _init_record
abbrev initsOfs : Int := 23576
abbrev epochOfs : Int := 23580
private abbrev initOfs : Int := 23584
abbrev haveOfs : Int := 385
abbrev resetOfs : Int := 388

private abbrev iread (t : TempEnv) (b : Block) (o : Ptrofs) :=
  t.set _in (addr b o initOfs)

private theorem keep {t : TempEnv} {a b : Ident} {v : Val} (hne : a ≠ b) :
    (t.set a v).get b = t.get b := PTree.gso _ _ _ _ hne

private theorem setRun (e : Env) (t : TempEnv) (m : Mem) (k : Cont) (s : Stmt)
    (id : Ident) (x : Expr) (v : Val) (hs : s = .Sset id x)
    (hx : doEvalExpr ge e t m x = some v) :
    Run (S s k e t m) (S .Sskip k e (t.set id v) m) := by
  subst s
  apply Steps.one
  apply doStep_sound
  simp only [S, doStep, hx]

private theorem assignRun (e : Env) (t : TempEnv) (m m' : Mem) (k : Cont)
    (s : Stmt) (lhs rhs : Expr) (b : Block) (o : Ptrofs) (v cast : Val)
    (hs : s = .Sassign lhs rhs)
    (hl : doEvalLvalue ge e t m lhs = some (b, o, .Full))
    (hr : doEvalExpr ge e t m rhs = some v)
    (hc : Cop.semCast v (typeof rhs) (typeof lhs) m = some cast)
    (hw : doAssignLoc ge.genv_cenv (typeof lhs) m b o .Full cast = some m') :
    Run (S s k e t m) (S .Sskip k e t m') := by
  subst s
  apply Steps.one
  apply doStep_sound
  simp only [S, doStep, hl, hr, hc, hw]

private theorem branchRun (e : Env) (t : TempEnv) (m : Mem) (k : Cont)
    (s : Stmt) (a b : Stmt) (x : Expr) (value : Bool)
    (hs : s = .Sifthenelse x a b) (hx : doEvalExpr ge e t m x = some (Val.ofBool value))
    (ht : typeof x = tbool ∨ typeof x = tint) :
    Run (S s k e t m) (S (if value then a else b) k e t m) := by
  subst s
  have hb : Cop.boolVal (Val.ofBool value) (typeof x) m = some value := by
    rcases ht with ht | ht <;> rw [ht] <;> cases value <;> rfl
  apply Steps.one
  apply doStep_sound
  simp only [S, doStep, hx, hb]

private theorem addWord (n : Nat) : BitVec.ofNat 32 n + 1 = BitVec.ofNat 32 (n + 1) := by
  rw [BitVec.ofNat_add]
  rfl

private theorem unsignedSum (e : Env) (t : TempEnv) (m : Mem) (id : Ident) (n : Nat)
    (h : t.get id = some (v32 n)) :
    doEvalExpr ge e t m (.Ebinop .Oadd (.Etempvar id tuint) (.Econst_int 1 tint) tuint) =
      some (v32 (n + 1)) := by
  simp only [doEvalExpr, h]
  exact congrArg (fun x => some (.Vint x : Val)) (addWord n)

/-- Increment the total at the first init counter assignment. The epoch
calculation starts with the newly stored total. -/
private theorem addTotal (e : Env) (t : TempEnv) (m m' : Mem) (k : Cont)
    (b : Block) (o : Ptrofs) (n : Nat)
    (hp : t.get _p = some (.Vptr b o))
    (hr : Mem.loadv .Mint32 m (addr b o initsOfs) = some (v32 n))
    (hw : Mem.storev .Mint32 m (addr b o initsOfs) (v32 (n + 1)) = some m') :
    Run (S counters k e t m) (S afterAdd k e (t.set _t'63 (v32 n)) m') := by
  let after := Cont.Kseq afterAdd k
  let atAssign := Cont.Kseq (rhs addInit) after
  let t' := t.set _t'63 (v32 n)
  have prep : Run (S counters k e t m) (S (lhs addInit) atAssign e t m) :=
    advance_sound (n := 2) rfl
  have hv := (fieldValue e t m _p _parse _inits tuint b o initsOfs hp rfl).trans hr
  have read := setRun e t m atAssign (lhs addInit) _t'63 (pfield _inits tuint) _ rfl hv
  have next : Run (S .Sskip atAssign e t' m) (S (rhs addInit) after e t' m) :=
    advance_sound (n := 1) rfl
  have lv := fieldLvalue e t' m _p _parse _inits tuint b o initsOfs
    ((keep (by decide)).trans hp) rfl
  let sum := Expr.Ebinop .Oadd (.Etempvar _t'63 tuint) (.Econst_int 1 tint) tuint
  have vSum : doEvalExpr ge e t' m sum = some (v32 (n+1)) :=
    unsignedSum e t' m _t'63 n (PTree.gss _ _ _)
  have wrote := assignRun e t' m m' after (rhs addInit) (pfield _inits tuint) sum
    b (atOffset o initsOfs) _ _ rfl lv vSum rfl hw
  have finish : Run (S .Sskip after e t' m') (S afterAdd k e t' m') :=
    advance_sound (n := 1) rfl
  exact prep.trans (read.trans (next.trans (wrote.trans finish)))

private abbrev decideFirst := rhs epochCondition
private abbrev checkHaves := no decideFirst
private abbrev readHave := lhs (lhs checkHaves)
private abbrev testHave := rhs (lhs checkHaves)
private abbrev testBoth := rhs checkHaves
private abbrev readReset := lhs (lhs (yes testBoth))
private abbrev compareReset := rhs (lhs (yes testBoth))

private theorem eq32 (a b : Nat) (ha : a < 2^32) (hb : b < 2^32) :
    (BitVec.ofNat 32 a == BitVec.ofNat 32 b) = decide (a = b) := by
  by_cases h : a = b
  · simp [h]
  · have hn : BitVec.ofNat 32 a ≠ BitVec.ofNat 32 b := by
      intro hbits
      apply h
      simpa [Nat.mod_eq_of_lt ha, Nat.mod_eq_of_lt hb] using congrArg BitVec.toNat hbits
    simp [h, hn]

private theorem eqExpr (e : Env) (t : TempEnv) (m : Mem) (n : Nat) (hn : n < 2^32)
    (ht : t.get _t'60 = some (v32 n)) :
    doEvalExpr ge e t m
      (.Ebinop .Oeq (.Etempvar _t'60 tuint) (.Econst_int 1 tint) tint) =
      some (Val.ofBool (decide (n = 1))) := by
  simp only [doEvalExpr, ht]
  change some (Val.ofBool (BitVec.ofNat 32 n == BitVec.ofNat 32 1)) = _
  rw [eq32 n 1 hn (by decide)]

private theorem neExpr (e : Env) (t : TempEnv) (m : Mem) (a b : Nat)
    (ha : a < 2^32) (hb : b < 2^32)
    (ht : t.get _t'61 = some (v32 a)) (hp : t.get _prev_reset = some (v32 b)) :
    doEvalExpr ge e t m
      (.Ecast (.Ebinop .One (.Etempvar _t'61 tuint) (.Etempvar _prev_reset tuint) tint) tbool) =
      some (Val.ofBool (decide (a ≠ b))) := by
  have he : doEvalExpr ge e t m
      (.Ebinop .One (.Etempvar _t'61 tuint) (.Etempvar _prev_reset tuint) tint) =
      some (Val.ofBool (decide (a ≠ b))) := by
    simp only [doEvalExpr, ht, hp]
    change some (Val.ofBool (!(BitVec.ofNat 32 a == BitVec.ofNat 32 b))) = _
    rw [eq32 a b ha hb]
    by_cases h : a = b <;> simp [h]
  rw [doEvalExpr, he]
  have castBool (x : Bool) : Cop.semCast (Val.ofBool x) tint tbool m = some (Val.ofBool x) := by
    cases x <;> rfl
  exact castBool _

private theorem setTestTrue (e : Env) (t : TempEnv) (m : Mem) (k : Cont) :
    Run (S (yes decideFirst) k e t m)
      (S .Sskip k e (t.set _t'25 (Val.ofBool true)) m) :=
  advance_sound (n := 1) rfl

private theorem compareWhenBoth (e : Env) (t : TempEnv) (m : Mem) (k : Cont)
    (b : Block) (o : Ptrofs) (old new : Nat) (hOld : old < 2^32) (hNew : new < 2^32)
    (hi : t.get _in = some (addr b o initOfs))
    (hp : t.get _prev_reset = some (v32 old))
    (hc : Mem.loadv .Mint32 m (addr b (atOffset o initOfs) resetOfs) = some (v32 new))
    (ht : t.get _t'26 = some (Val.ofBool true)) :
    Run (S testBoth k e t m)
      (S .Sskip k e (((t.set _t'61 (v32 new)).set _t'25 (Val.ofBool (decide (new ≠ old)))).set
        _t'25 (Val.ofBool (decide (new ≠ old)))) m) := by
  let t' := t.set _t'61 (v32 new)
  let kb := Cont.Kseq (rhs (yes testBoth)) k
  let kc := Cont.Kseq compareReset kb
  have choose := branchRun e t m k testBoth (yes testBoth) (no testBoth)
    (.Etempvar _t'26 tint) true rfl ht (Or.inr rfl)
  have prep : Run (S (yes testBoth) k e t m) (S readReset kc e t m) :=
    advance_sound (n := 2) rfl
  have hv := (fieldValue e t m _in _init_record _reset_count tuint b (atOffset o initOfs)
    resetOfs hi rfl).trans hc
  have read := setRun e t m kc readReset _t'61 (initField _reset_count tuint) _ rfl hv
  have next : Run (S .Sskip kc e t' m) (S compareReset kb e t' m) :=
    advance_sound (n := 1) rfl
  let cmp := Expr.Ecast
    (.Ebinop .One (.Etempvar _t'61 tuint) (.Etempvar _prev_reset tuint) tint) tbool
  have ev := neExpr e t' m new old hNew hOld (PTree.gss _ _ _) ((keep (by decide)).trans hp)
  have stored := setRun e t' m kb compareReset _t'25 cmp _ rfl ev
  let u := t'.set _t'25 (Val.ofBool (decide (new ≠ old)))
  have after : Run (S .Sskip kb e u m) (S (rhs (yes testBoth)) k e u m) :=
    advance_sound (n := 1) rfl
  have repeatCast : Run (S (rhs (yes testBoth)) k e u m)
      (S .Sskip k e (u.set _t'25 (Val.ofBool (decide (new ≠ old)))) m) := by
    let cast := Expr.Ecast (.Etempvar _t'25 tint) tbool
    have h : u.get _t'25 = some (Val.ofBool (decide (new ≠ old))) := PTree.gss _ _ _
    have castVal : doEvalExpr ge e u m cast = some (Val.ofBool (decide (new ≠ old))) := by
      simp only [cast, doEvalExpr, h]
      cases decide (new ≠ old) <;> rfl
    exact setRun e u m k (rhs (yes testBoth)) _t'25 cast _ rfl castVal
  exact choose.trans (prep.trans (read.trans (next.trans (stored.trans (after.trans repeatCast)))))

private theorem compareUnlessBoth (e : Env) (t : TempEnv) (m : Mem) (k : Cont)
    (ht : t.get _t'26 = some (Val.ofBool false)) :
    Run (S testBoth k e t m) (S .Sskip k e (t.set _t'25 (Val.ofBool false)) m) := by
  have choose := branchRun e t m k testBoth (yes testBoth) (no testBoth)
    (.Etempvar _t'26 tint) false rfl ht (Or.inr rfl)
  exact choose.trans (advance_sound (n := 1) rfl)

private theorem decideHaves (e : Env) (t : TempEnv) (m : Mem) (k : Cont)
    (b : Block) (o : Ptrofs) (old new : Nat) (oldHave newHave : Bool)
    (ho : old < 2^32) (hn : new < 2^32)
    (hi : t.get _in = some (addr b o initOfs))
    (hp : t.get _p = some (.Vptr b o))
    (hc : t.get _prev_reset = some (v32 old))
    (hh : t.get _prev_have = some (Val.ofBool oldHave))
    (hr : Mem.loadv .Mint32 m (addr b (atOffset o initOfs) resetOfs) = some (v32 new))
    (hv : Mem.loadv .Mbool m (addr b (atOffset o initOfs) haveOfs) = some (Val.ofBool newHave)) :
    ∃ u, Run (S checkHaves k e t m) (S .Sskip k e u m) ∧
      u.get _p = some (.Vptr b o) ∧
      u.get _in = some (addr b o initOfs) ∧
      u.get _t'25 = some (Val.ofBool (newHave && oldHave && decide (new ≠ old))) := by
  let kb := Cont.Kseq testBoth k
  let kh := Cont.Kseq testHave kb
  let t' := t.set _t'62 (Val.ofBool newHave)
  let u := t'.set _t'26 (Val.ofBool (newHave && oldHave))
  have prep : Run (S checkHaves k e t m) (S readHave kh e t m) :=
    advance_sound (n := 2) rfl
  have readVal := (fieldValue e t m _in _init_record _have_reset_count tbool
    b (atOffset o initOfs) haveOfs hi rfl).trans hv
  have read := setRun e t m kh readHave _t'62 (initField _have_reset_count tbool) _ rfl readVal
  have next : Run (S .Sskip kh e t' m) (S testHave kb e t' m) :=
    advance_sound (n := 1) rfl
  have choose := branchRun e t' m kb testHave (yes testHave) (no testHave)
    (.Etempvar _t'62 tbool) newHave rfl (PTree.gss _ _ _) (Or.inl rfl)
  have save : Run (S (if newHave then yes testHave else no testHave) kb e t' m)
      (S testBoth k e u m) := by
    cases newHave
    · exact advance_sound (n := 2) rfl
    · have ht : t'.get _prev_have = some (Val.ofBool oldHave) := (keep (by decide)).trans hh
      have ev : doEvalExpr ge e t' m (.Ecast (.Etempvar _prev_have tbool) tbool) =
          some (Val.ofBool oldHave) := by
        simp only [doEvalExpr, ht]
        cases oldHave <;> rfl
      have store := setRun e t' m kb (yes testHave) _t'26 (.Ecast (.Etempvar _prev_have tbool) tbool)
        _ rfl ev
      exact store.trans (advance_sound (n := 1) rfl)
  have reach := prep.trans (read.trans (next.trans (choose.trans save)))
  have up : u.get _p = some (.Vptr b o) := (keep (by decide)).trans ((keep (by decide)).trans hp)
  have ui : u.get _in = some (addr b o initOfs) := (keep (by decide)).trans ((keep (by decide)).trans hi)
  have ur : u.get _prev_reset = some (v32 old) := (keep (by decide)).trans ((keep (by decide)).trans hc)
  have ub : u.get _t'26 = some (Val.ofBool (newHave && oldHave)) := PTree.gss _ _ _
  cases both : (newHave && oldHave)
  · have done := compareUnlessBoth e u m k (by simpa only [both] using ub)
    exact ⟨_, reach.trans done, (keep (by decide)).trans up, (keep (by decide)).trans ui,
      PTree.gss _ _ _⟩
  · have done := compareWhenBoth e u m k b o old new ho hn ui ur hr
      (by simpa only [both] using ub)
    exact ⟨_, reach.trans done,
      (keep (by decide)).trans ((keep (by decide)).trans ((keep (by decide)).trans up)),
      (keep (by decide)).trans ((keep (by decide)).trans ((keep (by decide)).trans ui)),
      PTree.gss _ _ _⟩

private theorem decideEpoch (e : Env) (t : TempEnv) (m : Mem) (k : Cont)
    (b : Block) (o : Ptrofs) (inits old new : Nat) (oldHave newHave : Bool)
    (hinits : inits < 2^32) (ho : old < 2^32) (hn : new < 2^32)
    (hp : t.get _p = some (.Vptr b o))
    (hi : t.get _in = some (addr b o initOfs))
    (hc : t.get _prev_reset = some (v32 old))
    (hh : t.get _prev_have = some (Val.ofBool oldHave))
    (ht : Mem.loadv .Mint32 m (addr b o initsOfs) = some (v32 inits))
    (hr : Mem.loadv .Mint32 m (addr b (atOffset o initOfs) resetOfs) = some (v32 new))
    (hv : Mem.loadv .Mbool m (addr b (atOffset o initOfs) haveOfs) = some (Val.ofBool newHave)) :
    ∃ u, Run (S epochCondition k e t m) (S .Sskip k e u m) ∧ u.get _p = some (.Vptr b o) ∧
      u.get _in = some (addr b o initOfs) ∧
      u.get _t'25 = some (Val.ofBool (decide (inits = 1) ||
        (newHave && oldHave && decide (new ≠ old)))) := by
  let kr := Cont.Kseq decideFirst k
  let t' := t.set _t'60 (v32 inits)
  have prep : Run (S epochCondition k e t m) (S (lhs epochCondition) kr e t m) :=
    advance_sound (n := 1) rfl
  have ev := (fieldValue e t m _p _parse _inits tuint b o initsOfs hp rfl).trans ht
  have read := setRun e t m kr (lhs epochCondition) _t'60 (pfield _inits tuint) _ rfl ev
  have next : Run (S .Sskip kr e t' m) (S decideFirst k e t' m) := advance_sound (n := 1) rfl
  let cmp := Expr.Ebinop .Oeq (.Etempvar _t'60 tuint) (.Econst_int 1 tint) tint
  have choose := branchRun e t' m k decideFirst (yes decideFirst) (no decideFirst) cmp _
    rfl (eqExpr e t' m inits hinits (PTree.gss _ _ _)) (Or.inr rfl)
  have reach := prep.trans (read.trans (next.trans choose))
  have pt : t'.get _p = some (.Vptr b o) := (keep (by decide)).trans hp
  have it : t'.get _in = some (addr b o initOfs) := (keep (by decide)).trans hi
  by_cases first : inits = 1
  · simp only [first, decide_true, Bool.true_or, ite_true] at reach ⊢
    exact ⟨_, reach.trans (setTestTrue e t' m k), (keep (by decide)).trans pt,
      (keep (by decide)).trans it, PTree.gss _ _ _⟩
  · simp only [first, decide_false, Bool.false_or] at reach ⊢
    obtain ⟨u, done, up, ui, ub⟩ := decideHaves e t' m k b o old new oldHave newHave ho hn
      ((keep (by decide)).trans hi) pt ((keep (by decide)).trans hc)
      ((keep (by decide)).trans hh) hr hv
    exact ⟨u, reach.trans done, up, ui, ub⟩

private theorem writeEpoch (e : Env) (t : TempEnv) (m m' : Mem) (k : Cont)
    (b : Block) (o : Ptrofs) (epoch : Nat) (newEpoch : Bool)
    (hp : t.get _p = some (.Vptr b o))
    (hi : t.get _in = some (addr b o initOfs))
    (hb : t.get _t'25 = some (Val.ofBool newEpoch))
    (hr : Mem.loadv .Mint32 m (addr b o epochOfs) = some (v32 epoch))
    (hw : Mem.storev .Mint32 m (addr b o epochOfs)
      (v32 (if newEpoch then 1 else epoch + 1)) = some m') :
    ∃ u, Run (S (rhs updateEpoch) k e t m) (S .Sskip k e u m') ∧
      u.get _p = some (.Vptr b o) ∧ u.get _in = some (addr b o initOfs) := by
  let branch := rhs updateEpoch
  have choose := branchRun e t m k branch (yes branch) (no branch)
    (.Etempvar _t'25 tint) newEpoch rfl hb (Or.inr rfl)
  cases newEpoch
  · let t' := t.set _t'59 (v32 epoch)
    let incrementArm := no branch
    let ka := Cont.Kseq (rhs incrementArm) k
    have prep : Run (S incrementArm k e t m) (S (lhs incrementArm) ka e t m) :=
      advance_sound (n := 1) rfl
    have ev := (fieldValue e t m _p _parse _inits_epoch tuint b o epochOfs hp rfl).trans hr
    have read := setRun e t m ka (lhs incrementArm) _t'59 (pfield _inits_epoch tuint) _ rfl ev
    have next : Run (S .Sskip ka e t' m) (S (rhs incrementArm) k e t' m) :=
      advance_sound (n := 1) rfl
    have hp' : t'.get _p = some (.Vptr b o) := (keep (by decide)).trans hp
    have lv := fieldLvalue e t' m _p _parse _inits_epoch tuint b o epochOfs hp' rfl
    let sum := Expr.Ebinop .Oadd (.Etempvar _t'59 tuint) (.Econst_int 1 tint) tuint
    have add := unsignedSum e t' m _t'59 epoch (PTree.gss _ _ _)
    have wrote := assignRun e t' m m' k (rhs incrementArm) (pfield _inits_epoch tuint) sum
      b (atOffset o epochOfs) _ _ rfl lv add rfl hw
    exact ⟨t', choose.trans (prep.trans (read.trans (next.trans wrote))), hp', (keep (by decide)).trans hi⟩
  · have lv := fieldLvalue e t m _p _parse _inits_epoch tuint b o epochOfs hp rfl
    have wrote := assignRun e t m m' k (yes branch) (pfield _inits_epoch tuint)
      (.Econst_int 1 tint) b (atOffset o epochOfs) _ _ rfl lv rfl rfl hw
    exact ⟨t, choose.trans wrote, hp, hi⟩

def startsEpoch (st : St) (reset : Int) : Bool :=
  decide (st.inits + 1 = 1) ||
    (decide (0 ≤ reset) && st.haveReset && decide (u32 reset ≠ st.reset))

private def initState (st : St) (reset : Int) (d : Digest) : St :=
  { recs := [(d, false)]
    inits := st.inits + 1
    epoch := if startsEpoch st reset then 1 else st.epoch + 1
    haveReset := decide (0 ≤ reset)
    reset := u32 reset
    initDigest := d }

private theorem init_model (sha : List UInt8 → Digest) (st : St) (reset : Int) (d : Digest)
    (hc : st.recs.length < recordsMax) (hr : reset ≤ 4294967295) :
    step sha st ⟨true, some d, .init reset true⟩ = some (initState st reset d) := by
  have cond : (startsEpoch st reset = true) ↔
      (st.inits + 1 = 1 ∨ (0 ≤ reset ∧ st.haveReset = true ∧ u32 reset ≠ st.reset)) := by
    simp [startsEpoch, and_assoc]
  simp [step, Nat.not_le_of_lt hc, Int.not_lt.mpr hr, initState, cond]

private theorem readTotalAfterStore {m m' : Mem} {b : Block} {o : Ptrofs} {n : Nat}
    (h : Mem.storev .Mint32 m (addr b o initsOfs) (v32 n) = some m') :
    Mem.loadv .Mint32 m' (addr b o initsOfs) = some (v32 n) :=
  Mem.load_store_same h

private theorem u32_bound (reset : Int) : u32 reset < 2^32 := by
  unfold u32
  have h0 : 0 ≤ reset % 4294967296 := Int.emod_nonneg _ (by decide)
  have h1 : reset % 4294967296 < 4294967296 := Int.emod_lt_of_pos _ (by decide)
  omega

/-- After successful init decoding and field stores, the actual callback
increments the total and either starts or increments the epoch. The
decoded init snapshot supplies the remembered pre-init reset fields and
the new reset fields already stored by the callback. Counts must fit in
the C words, including the possible increment. The continuation still
has to reset and prepare record slot zero. -/
theorem init_counters_refine (sha : List UInt8 → Digest) (st : St) (reset : Int) (d : Digest)
    (e : Env) (t : TempEnv) (m counted out : Mem) (k : Cont) (b : Block) (o : Ptrofs)
    (hcap : st.recs.length < recordsMax) (hreset : reset ≤ 4294967295)
    (hn : st.inits + 1 < 2^32) (he : st.epoch + 1 < 2^32) (ho : st.reset < 2^32)
    (hp : t.get _p = some (.Vptr b o))
    (hi : t.get _in = some (addr b o initOfs))
    (hprev : t.get _prev_reset = some (v32 st.reset))
    (hh : t.get _prev_have = some (Val.ofBool st.haveReset))
    (ht : Mem.loadv .Mint32 m (addr b o initsOfs) = some (v32 st.inits))
    (hw : Mem.storev .Mint32 m (addr b o initsOfs) (v32 (st.inits + 1)) = some counted)
    (hr : Mem.loadv .Mint32 counted (addr b (atOffset o initOfs) resetOfs) = some (v32 (u32 reset)))
    (hv : Mem.loadv .Mbool counted (addr b (atOffset o initOfs) haveOfs) =
      some (Val.ofBool (decide (0 ≤ reset))))
    (hEpoch : Mem.loadv .Mint32 counted (addr b o epochOfs) = some (v32 st.epoch))
    (hStore : Mem.storev .Mint32 counted (addr b o epochOfs)
      (v32 (if startsEpoch st reset then 1 else st.epoch + 1)) = some out) :
    ∃ u next, Run (S counters k e t m) (S afterEpoch k e u out) ∧
      u.get _p = some (.Vptr b o) ∧
      u.get _in = some (addr b o initOfs) ∧
      step sha st ⟨true, some d, .init reset true⟩ = some next ∧
      next.recs = [(d, false)] ∧
      Mem.loadv .Mint32 counted (addr b o initsOfs) = some (v32 next.inits) ∧
      Mem.loadv .Mint32 out (addr b o epochOfs) = some (v32 next.epoch) ∧
      next.inits < 2^32 ∧ next.epoch < 2^32 := by
  let t' := t.set _t'63 (v32 st.inits)
  let both := Cont.Kseq afterEpoch k
  let pending := Cont.Kseq (rhs updateEpoch) both
  have total := addTotal e t m counted k b o st.inits hp ht hw
  have loadTotal := readTotalAfterStore hw
  have enter : Run (S afterAdd k e t' counted) (S epochCondition pending e t' counted) :=
    advance_sound (n := 2) rfl
  obtain ⟨u, calculation, up, ui, ub⟩ := decideEpoch e t' counted pending b o (st.inits + 1)
    st.reset (u32 reset) st.haveReset (decide (0 ≤ reset)) hn ho (u32_bound reset)
    ((keep (by decide)).trans hp) ((keep (by decide)).trans hi)
    ((keep (by decide)).trans hprev) ((keep (by decide)).trans hh) loadTotal hr hv
  have resume : Run (S .Sskip pending e u counted) (S (rhs updateEpoch) both e u counted) :=
    advance_sound (n := 1) rfl
  obtain ⟨v, finish, vp, vi⟩ := writeEpoch e u counted out both b o st.epoch (startsEpoch st reset)
    up ui ub hEpoch hStore
  have done : Run (S .Sskip both e v out) (S afterEpoch k e v out) :=
    advance_sound (n := 1) rfl
  refine ⟨v, initState st reset d, total.trans (enter.trans (calculation.trans
    (resume.trans (finish.trans done)))), vp, vi, init_model sha st reset d hcap hreset, rfl,
    loadTotal, Mem.load_store_same hStore, hn, ?_⟩
  change (if startsEpoch st reset then 1 else st.epoch + 1) < 2^32
  split
  · decide
  · exact he

private abbrev recResetOfs : Int := 22736

private theorem resetLowWord (reset : Int) :
    BitVec.truncate 32 (BitVec.ofInt 64 reset) = BitVec.ofNat 32 (u32 reset) := by
  apply BitVec.eq_of_toNat_eq
  change ((BitVec.ofInt 64 reset).toNat % 2^32) = (BitVec.ofNat 32 (u32 reset)).toNat
  rw [BitVec.toNat_ofInt, BitVec.toNat_ofNat]
  unfold u32
  have high : 0 ≤ reset % 18446744073709551616 := Int.emod_nonneg _ (by decide)
  have low : 0 ≤ reset % 4294967296 := Int.emod_nonneg _ (by decide)
  have same : reset % 18446744073709551616 % 4294967296 = reset % 4294967296 := by
    omega
  omega

private theorem signedReset (e : Env) (t : TempEnv) (m : Mem) (reset : Int)
    (lower : -2^63 ≤ reset) (upper : reset < 2^63)
    (h : t.get _t'65 = some (word reset)) :
    doEvalExpr ge e t m (.Ebinop .Oge (.Etempvar _t'65 tlong) (.Econst_int 0 tint) tint) =
      some (Val.ofBool (decide (0 ≤ reset))) := by
  simp only [doEvalExpr, h]
  have asInt : (BitVec.ofInt 64 reset).toInt = reset :=
    BitVec.toInt_ofInt_eq_self (by decide) lower upper
  change some (Val.ofBool (!(BitVec.ofInt 64 reset).slt 0)) = _
  simp only [BitVec.slt, asInt]
  have hle : (!decide (reset < 0)) = decide (0 ≤ reset) := by
    by_cases hh : reset < 0
    · have hh' : ¬ 0 ≤ reset := by omega
      simp [hh, hh']
    · have hh' : 0 ≤ reset := by omega
      simp [hh, hh']
  change some (Val.ofBool (!decide (reset < 0))) = _
  rw [hle]

private theorem resetCast (e : Env) (t : TempEnv) (m : Mem) (reset : Int)
    (h : t.get _t'64 = some (word reset)) :
    doEvalExpr ge e t m (.Ecast (.Etempvar _t'64 tlong) tuint) = some (v32 (u32 reset)) := by
  simp only [doEvalExpr, h]
  exact congrArg (fun v => some (Val.Vint v)) (resetLowWord reset)

/-- A decoded signed reset value supplies both fields of the init
record. This proves the signed presence test and the low-word store
even for a missing (negative) reset count. The init guards have already
accepted the decoded input at this point. -/
theorem init_reset_fields (e : Env) (t : TempEnv) (m has out : Mem)
    (k : Cont) (b : Block) (o : Ptrofs) (reset : Int)
    (lower : -2^63 ≤ reset) (upper : reset < 2^63)
    (hp : t.get _p = some (.Vptr b o))
    (hi : t.get _in = some (addr b o initOfs))
    (hr : Mem.loadv .Mint64 m (addr b o recResetOfs) = some (word reset))
    (hh : Mem.storev .Mbool m (addr b (atOffset o initOfs) haveOfs)
      (Val.ofBool (decide (0 ≤ reset))) = some has)
    (hr' : Mem.loadv .Mint64 has (addr b o recResetOfs) = some (word reset))
    (hw : Mem.storev .Mint32 has (addr b (atOffset o initOfs) resetOfs)
      (v32 (u32 reset)) = some out) :
    ∃ u, Run (S resetAssignments k e t m) (S saveAnchor k e u out) ∧
      u.get _p = some (.Vptr b o) ∧ u.get _in = some (addr b o initOfs) := by
  let rr := pfield _rec_reset tlong
  let havePair := lhs resetAssignments
  let resetPair := lhs (rhs resetAssignments)
  let afterHave := Cont.Kseq (rhs resetAssignments) k
  let beforeHave := Cont.Kseq (rhs havePair) afterHave
  let afterReset := Cont.Kseq saveAnchor k
  let beforeReset := Cont.Kseq (rhs resetPair) afterReset
  let t' := t.set _t'65 (word reset)
  let u := t'.set _t'64 (word reset)
  have enter : Run (S resetAssignments k e t m) (S (lhs havePair) beforeHave e t m) :=
    advance_sound (n := 2) rfl
  have read := setRun e t m beforeHave (lhs havePair) _t'65 rr _ rfl
    ((fieldValue e t m _p _parse _rec_reset tlong b o recResetOfs hp rfl).trans hr)
  have next : Run (S .Sskip beforeHave e t' m) (S (rhs havePair) afterHave e t' m) :=
    advance_sound (n := 1) rfl
  have lhave := fieldLvalue e t' m _in _init_record _have_reset_count tbool b
    (atOffset o initOfs) haveOfs ((keep (by decide)).trans hi) rfl
  let sign := Expr.Ebinop .Oge (.Etempvar _t'65 tlong) (.Econst_int 0 tint) tint
  have hsign := signedReset e t' m reset lower upper (PTree.gss _ _ _)
  have castBool (x : Bool) : Cop.semCast (Val.ofBool x) tint tbool m = some (Val.ofBool x) := by
    cases x <;> rfl
  have wrote := assignRun e t' m has afterHave (rhs havePair) (initField _have_reset_count tbool)
    sign b (atOffset (atOffset o initOfs) haveOfs) _ _ rfl lhave hsign (castBool _) hh
  have resume : Run (S .Sskip afterHave e t' has) (S (lhs resetPair) beforeReset e t' has) :=
    advance_sound (n := 3) rfl
  have dp : t'.get _p = some (.Vptr b o) := (keep (by decide)).trans hp
  have rd := setRun e t' has beforeReset (lhs resetPair) _t'64 rr _ rfl
    ((fieldValue e t' has _p _parse _rec_reset tlong b o recResetOfs dp rfl).trans hr')
  have nextReset : Run (S .Sskip beforeReset e u has) (S (rhs resetPair) afterReset e u has) :=
    advance_sound (n := 1) rfl
  have ui : u.get _in = some (addr b o initOfs) := (keep (by decide)).trans ((keep (by decide)).trans hi)
  have lreset := fieldLvalue e u has _in _init_record _reset_count tuint b
    (atOffset o initOfs) resetOfs ui rfl
  have saved := assignRun e u has out afterReset (rhs resetPair) (initField _reset_count tuint)
    (.Ecast (.Etempvar _t'64 tlong) tuint) b (atOffset (atOffset o initOfs) resetOfs) _ _
    rfl lreset (resetCast e u has reset (PTree.gss _ _ _)) rfl hw
  have done : Run (S .Sskip afterReset e u out) (S saveAnchor k e u out) :=
    advance_sound (n := 1) rfl
  exact ⟨u, enter.trans (read.trans (next.trans (wrote.trans (resume.trans (rd.trans
    (nextReset.trans (saved.trans done))))))), (keep (by decide)).trans dp, ui⟩

#print axioms init_counters_refine
#print axioms init_reset_fields

end RecordInit
