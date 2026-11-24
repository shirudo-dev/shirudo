-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import eventlog_types
import CStringSupport
import Shirudo.EventlogRecord

open CC ShirudoClight Eventlog_types Shirudo.EventlogRecord
open CC.Integers (Ptrofs)

namespace RecordParse
private abbrev ge := prog.globalenv
private abbrev f := f_eventlog_upatch_record_parse
private abbrev Run := Steps (SStep ge (FunctionEntry2 ge))
private abbrev strTy := tptr tuchar
private abbrev w64 (i : Nat) := Val.Vlong (Integers.Int64.repr (i : Int))

private def left : Stmt → Stmt
  | .Ssequence a _ => a
  | _ => .Sskip

private def right : Stmt → Stmt
  | .Ssequence _ b => b
  | _ => .Sskip

private def yes : Stmt → Stmt
  | .Sifthenelse _ a _ => a
  | _ => .Sskip

private abbrev loop := right (left f.fn_body)
private abbrev loopBody := match loop with
  | .Sloop b _ => b
  | _ => .Sskip
private abbrev inc := match loop with
  | .Sloop _ c => c
  | _ => .Sskip
private abbrev loopK := Cont.Kseq (right f.fn_body) .Kstop
private abbrev bodyK := Cont.Kloop1 loopBody inc loopK
private abbrev afterGuard := right loopBody
private abbrev readName := left (left afterGuard)
private abbrev compare := right (left afterGuard)
private abbrev test := right afterGuard
private abbrev compareK := Cont.Kseq test bodyK
private abbrev readK := Cont.Kseq compare compareK

private def row : Fin 4 → UpatchKind × Bool
  | 0 => (.bpf, true)
  | 1 => (.bpf, false)
  | 2 => (.java, true)
  | 3 => (.java, false)

private def lit : Fin 4 → Ident
  | 0 => ___stringlit_8
  | 1 => ___stringlit_6
  | 2 => ___stringlit_4
  | 3 => ___stringlit_2

private def code (k : UpatchKind) : Val :=
  .Vint (match k with | .bpf => 1 | .java => 2)

private abbrev entryName (i : Fin 4) := upatchRecordName (row i).1 (row i).2
private abbrev entryPtr (i : Fin 4) := Genv.symbolAddress ge.genv_genv (lit i) 0
private abbrev tablePtr (i : Fin 4) (ofs : Nat) :=
  Genv.symbolAddress ge.genv_genv _upatch_records (Ptrofs.repr ((24*i.val + ofs : Nat) : Int))

/-- Initialized read-only record names and fields, with the caller's other
blocks left abstract. -/
structure TableAt (m : Mem) : Prop where
  names : ∀ i, ∃ b, entryPtr i = .Vptr b 0 ∧ CStringAt m b 0 (entryName i)
  nameFields : ∀ i, Mem.loadv .Mint64 m (tablePtr i 0) = some (entryPtr i)
  kindFields : ∀ i, Mem.loadv .Mint32 m (tablePtr i 16) = some (code (row i).1)
  loadFields : ∀ i, Mem.loadv .Mbool m (tablePtr i 20) = some (Val.ofBool (row i).2)

private abbrev atRow (id : Ident) (ty : Ty) : Expr :=
  let s := Ty.Tstruct __129 noattr
  .Efield (.Ederef (.Ebinop .Oadd (.Evar _upatch_records (tarray s 4))
    (.Etempvar _i tulong) (tptr s)) s) id ty

private abbrev S (s : Stmt) (k : Cont) (t : TempEnv) (m : Mem) := State.State f s k emptyEnv t m
private abbrev cmpExt := ExtFun.EF_external "strcmp" (mksignature [.Xptr,.Xptr] .Xint cc_default)
private abbrev cmpFd := FunDef.External cmpExt [strTy,strTy] tint cc_default

structure Args where
  record : Val
  kindOut : Val
  loadOut : Val

private def temps (a : Args) : TempEnv :=
  (createUndefTemps f.fn_temps |>.set _record a.record |>.set _type a.kindOut)
    |>.set _load a.loadOut |>.set _i (w64 0)

private abbrev initial (a : Args) (m : Mem) :=
  State.Callstate (.Internal f) [a.record,a.kindOut,a.loadOut] .Kstop m

private theorem startLoop (m : Mem) (bi bt bl : Block) (oi ot ol : Ptrofs) :
    let a : Args := ⟨.Vptr bi oi,.Vptr bt ot,.Vptr bl ol⟩
    Run (initial a m) (S loop loopK (temps a) m) := advance_sound (n := 5) rfl

set_option maxRecDepth 8192
set_option maxHeartbeats 3000000

private theorem loadRow (m : Mem) (t : TempEnv) (i : Fin 4)
    (hi : t.get _i = some (w64 i.val)) :
    doEvalExpr ge emptyEnv t m (atRow _record strTy) = Mem.loadv .Mint64 m (tablePtr i 0) ∧
    doEvalExpr ge emptyEnv t m (atRow _type tuint) = Mem.loadv .Mint32 m (tablePtr i 16) ∧
    doEvalExpr ge emptyEnv t m (atRow _load tbool) = Mem.loadv .Mbool m (tablePtr i 20) := by
  have f : i.val = 0 ∨ i.val = 1 ∨ i.val = 2 ∨ i.val = 3 := by omega
  have ev : doEvalExpr ge emptyEnv t m (.Etempvar _i tulong) = some (w64 i.val) := hi
  let s := Ty.Tstruct __129 noattr
  let p := Expr.Ebinop .Oadd (.Evar _upatch_records (tarray s 4))
    (.Etempvar _i tulong) (tptr s)
  have base : doEvalExpr ge emptyEnv t m p = some (tablePtr i 0) := by
    have tbl : doEvalExpr ge emptyEnv t m (.Evar _upatch_records (tarray s 4)) =
        some (Genv.symbolAddress ge.genv_genv _upatch_records 0) := rfl
    change doEvalExpr ge emptyEnv t m (.Ebinop .Oadd (.Evar _upatch_records (tarray s 4))
      (.Etempvar _i tulong) (tptr s)) = _
    rw [doEvalExpr, tbl, ev]
    obtain ⟨i, hi⟩ := i
    rcases f with he | he | he | he <;> simp only [] at he <;> subst i <;> rfl
  have fieldEval (id : Ident) (ty : Ty) :
      doEvalExpr ge emptyEnv t m (atRow id ty) =
        (lvalOfField ge s id (tablePtr i 0) >>= fun (b,o,bf) => doDerefLoc ty m b o bf) := by
    change doEvalExpr ge emptyEnv t m (.Efield (.Ederef p s) id ty) = _
    rw [doEvalExpr, doEvalExpr, base]
    change (match lvalOfField ge s id (tablePtr i 0) with
      | some (b,o,bf) => doDerefLoc ty m b o bf
      | none => none) = _
    cases lvalOfField ge s id (tablePtr i 0) with
    | none => rfl
    | some result =>
      obtain ⟨b, o, bf⟩ := result
      rfl
  refine ⟨(fieldEval _ _).trans ?_, (fieldEval _ _).trans ?_, (fieldEval _ _).trans ?_⟩
  all_goals
    obtain ⟨i, hi⟩ := i
    rcases f with he | he | he | he <;> simp only [] at he <;> subst i <;> rfl

private theorem set1 (m : Mem) (t : TempEnv) (k : Cont) (s : Stmt) (id : Ident) (e : Expr) (v : Val)
    (hs : s = .Sset id e) (he : doEvalExpr ge emptyEnv t m e = some v) :
    Run (S s k t m) (S .Sskip k (t.set id v) m) := by
  subst s
  apply Steps.one
  apply doStep_sound
  simp only [doStep, he]

private theorem reachCompare (m : Mem) (t : TempEnv) (i : Fin 4) (bi : Block) (oi : Ptrofs)
    (hi : t.get _i = some (w64 i.val)) (hr : t.get _record = some (.Vptr bi oi))
    (h : TableAt m) :
    Run (S loop loopK t m)
      (.Callstate cmpFd [entryPtr i, .Vptr bi oi] (.Kcall (some _t'1) f emptyEnv
        (t.set _t'4 (entryPtr i)) compareK) m) := by
  let expr := Expr.Ebinop .Olt (.Etempvar _i tulong)
    (.Ebinop .Odiv (.Esizeof (tarray (.Tstruct __129 noattr) 4) tulong)
      (.Esizeof (.Tstruct __129 noattr) tulong) tulong) tint
  let k := Cont.Kseq afterGuard bodyK
  have reads : doEvalExpr ge emptyEnv t m expr = some (Val.ofBool true) := by
    have ev : doEvalExpr ge emptyEnv t m (.Etempvar _i tulong) = some (w64 i.val) := hi
    rw [doEvalExpr,ev]
    have hyes : ∀ n : Fin 4, (Integers.Int64.repr (n.val : Int)).ult 4 = true := by decide
    change some (Val.ofBool ((Integers.Int64.repr (i.val : Int)).ult 4)) = _
    rw [hyes i]
  have pre : Run (S loop loopK t m) (S (left loopBody) k t m) :=
    advance_sound (n := 2) rfl
  have step : doStep ge (S (left loopBody) k t m) = some (E0,S .Sskip k t m) := by
    change doStep ge (S (.Sifthenelse expr .Sskip .Sbreak) k t m) = _
    rw [doStep, reads]
    rfl
  have go : Run (S .Sskip k t m) (S readName readK t m) :=
    advance_sound (n := 3) rfl
  have gotName := set1 m t readK readName _t'4 _ _ rfl
    ((loadRow m t i hi).1.trans (h.nameFields i))
  let u := t.set _t'4 (entryPtr i)
  have beforeCall : Run (S .Sskip readK u m) (S compare compareK u m) :=
    advance_sound (n := 1) rfl
  have call : doStep ge (S compare compareK u m) =
      some (E0,.Callstate cmpFd [entryPtr i,.Vptr bi oi] (.Kcall (some _t'1) f emptyEnv u compareK) m) := by
    let fn := Expr.Evar _strcmp (.Tfunction [strTy,strTy] tint cc_default)
    let arg1 := Expr.Etempvar _t'4 strTy
    let arg2 := Expr.Etempvar _record strTy
    have find : doEvalExpr ge emptyEnv u m fn = some (Genv.symbolAddress ge.genv_genv _strcmp 0) := rfl
    have e1 : doEvalExpr ge emptyEnv u m arg1 = some (entryPtr i) := PTree.gss _ _ _
    have e2 : doEvalExpr ge emptyEnv u m arg2 = some (.Vptr bi oi) :=
      (PTree.gso _ _ _ _ (by decide) : u.get _record = t.get _record).trans hr
    have args : doEvalExprlist ge emptyEnv u m [arg1,arg2] [strTy,strTy] =
        some [entryPtr i,.Vptr bi oi] := by
      obtain ⟨b,he,-⟩ := h.names i
      simp only [doEvalExprlist,e1,e2,he,show typeof arg1 = strTy from rfl,
        show typeof arg2 = strTy from rfl]
      rfl
    change doStep ge (S (.Scall (some _t'1) fn [arg1,arg2]) compareK u m) = _
    have c : Cop.classifyFun (typeof fn) = .f [strTy,strTy] tint cc_default := rfl
    simp only [doStep,c,find,args]
    rfl
  exact pre.trans ((Steps.one (doStep_sound _ _ _ _ step)).trans
    (go.trans (gotName.trans (beforeCall.trans (Steps.one (doStep_sound _ _ _ _ call))))))

private abbrev compareCont (t : TempEnv) (i : Fin 4) :=
  Cont.Kcall (some _t'1) f emptyEnv (t.set _t'4 (entryPtr i)) compareK

private abbrev afterCompare (t : TempEnv) (i : Fin 4) (v : BitVec 32) :=
  (t.set _t'4 (entryPtr i)).set _t'1 (.Vint v)

private theorem chooseEntry (m : Mem) (t : TempEnv) (i : Fin 4) (v : BitVec 32) :
    Run (.Returnstate (.Vint v) (compareCont t i) m)
      (S (if v = 0 then yes test else .Sskip) bodyK (afterCompare t i v) m) := by
  let u := afterCompare t i v
  let cond := Expr.Eunop .Onotbool (.Etempvar _t'1 tint) tint
  have pre : Run (.Returnstate (.Vint v) (compareCont t i) m) (S test bodyK u m) :=
    advance_sound (n := 2) rfl
  have steps : Run (S test bodyK u m)
      (S (if v = 0 then yes test else .Sskip) bodyK u m) := by
    apply Steps.one
    apply doStep_sound
    have ev : doEvalExpr ge emptyEnv u m (.Etempvar _t'1 tint) = some (.Vint v) :=
      PTree.gss _ _ _
    have check : doEvalExpr ge emptyEnv u m cond = some (Val.ofBool (decide (v = 0))) := by
      change doEvalExpr ge emptyEnv u m (.Eunop .Onotbool (.Etempvar _t'1 tint) tint) = _
      rw [doEvalExpr,ev]
      change some (Val.ofBool (!(!Integers.Int.eq v Integers.Int.zero))) = _
      have h : Integers.Int.eq v Integers.Int.zero = decide (v = 0) := by
        change (v == (0 : BitVec 32)) = decide (v = 0)
        by_cases hv : v = 0#32 <;> simp [hv]
      rw [h, Bool.not_not]
    change doStep ge (S (.Sifthenelse cond (yes test) .Sskip) bodyK u m) = _
    have truth : Cop.boolVal (Val.ofBool (decide (v = 0))) (typeof cond) m =
        some (decide (v = 0)) := by cases decide (v = 0) <;> rfl
    rw [doStep, check]
    change (match Cop.boolVal (Val.ofBool (decide (v = 0))) (typeof cond) m with
      | some b => some (E0, S (if b then yes test else .Sskip) bodyK u m)
      | none => none) = _
    rw [truth]
    simp only [decide_eq_true_eq]
  exact pre.trans steps

private theorem nextEntry (m : Mem) (t : TempEnv) (i : Fin 4) (v : BitVec 32)
    (hi : t.get _i = some (w64 i.val)) :
    Run (S .Sskip bodyK (afterCompare t i v) m)
      (S loop loopK ((afterCompare t i v).set _i (w64 (i.val + 1))) m) := by
  let u := afterCompare t i v
  let k := Cont.Kloop2 loopBody inc loopK
  have pre : Run (S .Sskip bodyK u m) (S inc k u m) := advance_sound (n := 1) rfl
  let operand := Expr.Etempvar _i tulong
  let plus := Expr.Ebinop .Oadd operand (.Econst_int (Integers.Int.repr 1) tint) tulong
  have get : doEvalExpr ge emptyEnv u m operand = some (w64 i.val) :=
    (PTree.gso _ _ _ _ (by decide) : u.get _i = (t.set _t'4 (entryPtr i)).get _i).trans
      ((PTree.gso _ _ _ _ (by decide) : (t.set _t'4 (entryPtr i)).get _i = t.get _i).trans hi)
  have ev : doEvalExpr ge emptyEnv u m plus = some (w64 (i.val + 1)) := by
    rw [doEvalExpr,get]
    have h : i.val = 0 ∨ i.val = 1 ∨ i.val = 2 ∨ i.val = 3 := by omega
    rcases h with h | h | h | h <;> rw [h] <;> rfl
  have step := set1 m u k inc _i plus _ rfl ev
  exact pre.trans (step.trans (advance_sound (n := 1) rfl))

private theorem endTable (m : Mem) (t : TempEnv) (hi : t.get _i = some (w64 4)) :
    Run (S loop loopK t m) (.Returnstate (Val.ofBool false) .Kstop m) := by
  let cond := Expr.Ebinop .Olt (.Etempvar _i tulong)
    (.Ebinop .Odiv (.Esizeof (tarray (.Tstruct __129 noattr) 4) tulong)
      (.Esizeof (.Tstruct __129 noattr) tulong) tulong) tint
  let k := Cont.Kseq afterGuard bodyK
  have pre : Run (S loop loopK t m) (S (left loopBody) k t m) :=
    advance_sound (n := 2) rfl
  have eval : doEvalExpr ge emptyEnv t m cond = some (Val.ofBool false) := by
    have ev : doEvalExpr ge emptyEnv t m (.Etempvar _i tulong) = some (w64 4) := hi
    rw [doEvalExpr,ev]
    rfl
  have test : Run (S (left loopBody) k t m) (S .Sbreak k t m) := by
    apply Steps.one
    apply doStep_sound
    change doStep ge (S (.Sifthenelse cond .Sskip .Sbreak) k t m) = _
    rw [doStep,eval]
    rfl
  exact pre.trans (test.trans (advance_sound (n := 4) rfl))

/-- Only the zero result is used. The string comparison leaves memory
as it was at the call. -/
def ZeroCompareContract : Prop :=
  ∀ m b c o q xs ys,
    CStringAt m b (Ptrofs.unsigned o) xs →
    CStringAt m c (Ptrofs.unsigned q) ys →
    ∃ v : BitVec 32, (v = 0 ↔ xs = ys) ∧
      externalCall cmpExt ge.genv_genv.toSenv [.Vptr b o, .Vptr c q] m E0 (.Vint v) m

private theorem compareEntry (m : Mem) (t : TempEnv) (i : Fin 4) (b : Block) (o : Ptrofs)
    (record : List UInt8) (hi : t.get _i = some (w64 i.val))
    (ht : t.get _record = some (.Vptr b o)) (table : TableAt m)
    (input : CStringAt m b (Ptrofs.unsigned o) record) (sc : ZeroCompareContract) :
    (∃ v, record = entryName i ∧ Run (S loop loopK t m)
      (S (yes test) bodyK (afterCompare t i v) m)) ∨
    (∃ v, record ≠ entryName i ∧ Run (S loop loopK t m)
      (S loop loopK ((afterCompare t i v).set _i (w64 (i.val + 1))) m)) := by
  obtain ⟨c,hc,hs⟩ := table.names i
  obtain ⟨v,hv,call⟩ := sc m c b 0 o _ _ hs input
  rw [← hc] at call
  have stepped : Run (.Callstate cmpFd [entryPtr i, .Vptr b o] (compareCont t i) m)
      (.Returnstate (.Vint v) (compareCont t i) m) :=
    Steps.one (Step.external_function _ _ _ _ _ _ _ _ _ _ call)
  have common := (reachCompare m t i b o hi ht table).trans (stepped.trans (chooseEntry m t i v))
  by_cases h : v = 0
  · rw [ite_eq_left h] at common
    exact Or.inl ⟨v, (hv.mp h).symm, common⟩
  · rw [ite_eq_right h] at common
    exact Or.inr ⟨v, fun e => h (hv.mpr e.symm), common.trans (nextEntry m t i v hi)⟩

private theorem setOut (m m' : Mem) (t : TempEnv) (k : Cont) (s : Stmt)
    (out id : Ident) (ty : Ty) (b : Block) (o : Ptrofs) (chunk : Chunk) (v : Val)
    (hs : s = .Sassign (.Ederef (.Etempvar out (tptr ty)) ty) (.Etempvar id ty))
    (hp : t.get out = some (.Vptr b o)) (hv : t.get id = some v)
    (ha : accessMode ty = .By_value chunk)
    (cast : Cop.semCast v ty ty m = some v)
    (store : Mem.storev chunk m (.Vptr b o) v = some m') :
    Run (S s k t m) (S .Sskip k t m') := by
  subst s
  apply Steps.one
  apply doStep_sound
  simp only [doStep, doEvalLvalue, doEvalExpr, hp, hv, typeof, cast, doAssignLoc, ha, store]

/-- The two out-parameters are writable and the kind store preserves
the table's load flag used by the following instruction. -/
def OutputLayout (m : Mem) (bt bl : Block) (ot ol : Ptrofs) : Prop :=
  ∀ i, ∃ m' mf,
    Mem.storev .Mint32 m (.Vptr bt ot) (code (row i).1) = some m' ∧
    Mem.loadv .Mbool m' (tablePtr i 20) = some (Val.ofBool (row i).2) ∧
    Mem.storev .Mbool m' (.Vptr bl ol) (Val.ofBool (row i).2) = some mf

private theorem writeEntry (m : Mem) (t : TempEnv) (i : Fin 4)
    (bt bl : Block) (ot ol : Ptrofs)
    (hi : t.get _i = some (w64 i.val)) (ht : t.get _type = some (.Vptr bt ot))
    (hl : t.get _load = some (.Vptr bl ol)) (table : TableAt m)
    (out : OutputLayout m bt bl ot ol) :
    ∃ m' mf, Mem.storev .Mint32 m (.Vptr bt ot) (code (row i).1) = some m' ∧
      Mem.storev .Mbool m' (.Vptr bl ol) (Val.ofBool (row i).2) = some mf ∧
      Run (S (yes test) bodyK t m) (.Returnstate (Val.ofBool true) .Kstop mf) := by
  let arm := yes test
  let rhs := right arm
  let k := Cont.Kseq rhs bodyK
  let l := Cont.Kseq (right (left arm)) k
  let k' := Cont.Kseq (right rhs) bodyK
  let l' := Cont.Kseq (right (left rhs)) k'
  let u := t.set _t'3 (code (row i).1)
  let v := u.set _t'2 (Val.ofBool (row i).2)
  obtain ⟨m', mf, putKind, readLoad, putLoad⟩ := out i
  have s0 : Run (S arm bodyK t m) (S (left (left arm)) l t m) := advance_sound (n := 2) rfl
  have s1 := set1 m t l (left (left arm)) _t'3 _ _ rfl
    ((loadRow m t i hi).2.1.trans (table.kindFields i))
  have s2 : Run (S .Sskip l u m) (S (right (left arm)) k u m) := advance_sound (n := 1) rfl
  have castKind : Cop.semCast (code (row i).1) tuint tuint m = some (code (row i).1) := by
    cases (row i).1 <;> rfl
  have s3 := setOut m m' u k (right (left arm)) _type _t'3 tuint bt ot .Mint32 _
    rfl ((PTree.gso _ _ _ _ (by decide)).trans ht) (PTree.gss _ _ _) rfl castKind putKind
  have s4 : Run (S .Sskip k u m') (S (left (left rhs)) l' u m') := advance_sound (n := 3) rfl
  have h : u.get _i = some (w64 i.val) := (PTree.gso _ _ _ _ (by decide)).trans hi
  have s5 := set1 m' u l' (left (left rhs)) _t'2 _ _ rfl ((loadRow m' u i h).2.2.trans readLoad)
  have s6 : Run (S .Sskip l' v m') (S (right (left rhs)) k' v m') := advance_sound (n := 1) rfl
  have castLoad : Cop.semCast (Val.ofBool (row i).2) tbool tbool m' =
      some (Val.ofBool (row i).2) := by cases (row i).2 <;> rfl
  have s7 := setOut m' mf v k' (right (left rhs)) _load _t'2 tbool bl ol .Mbool _
    rfl ((PTree.gso _ _ _ _ (by decide)).trans
      ((PTree.gso _ _ _ _ (by decide)).trans hl)) (PTree.gss _ _ _) rfl castLoad putLoad
  have s8 : Run (S .Sskip k' v mf) (.Returnstate (Val.ofBool true) .Kstop mf) :=
    advance_sound (n := 2) rfl
  exact ⟨m', mf, putKind, putLoad,
    s0.trans (s1.trans (s2.trans (s3.trans (s4.trans (s5.trans (s6.trans (s7.trans s8)))))))⟩

private def rows : List (Fin 4) := [0, 1, 2, 3]

private def pick (s : List UInt8) (n : Nat) : Option (Fin 4) :=
  (rows.drop n).find? (fun i => s == entryName i)

private theorem pickNext (s : List UInt8) (n : Nat) (hn : n < 4) :
    pick s n = if s = entryName ⟨n, hn⟩ then some ⟨n, hn⟩ else pick s (n + 1) := by
  have h : n = 0 ∨ n = 1 ∨ n = 2 ∨ n = 3 := by omega
  rcases h with rfl | rfl | rfl | rfl
  · change pick s 0 = if s = entryName 0 then some 0 else pick s 1
    by_cases eq : s = entryName 0 <;> simp [pick, rows, List.find?_cons, eq]
  · change pick s 1 = if s = entryName 1 then some 1 else pick s 2
    by_cases eq : s = entryName 1 <;> simp [pick, rows, List.find?_cons, eq]
  · change pick s 2 = if s = entryName 2 then some 2 else pick s 3
    by_cases eq : s = entryName 2 <;> simp [pick, rows, List.find?_cons, eq]
  · change pick s 3 = if s = entryName 3 then some 3 else pick s 4
    by_cases eq : s = entryName 3 <;> simp [pick, rows, eq]

private theorem pickModel (s : List UInt8) :
    (pick s 0).map row = upatchRecordClass s := by
  by_cases h0 : s = tLoad
  · subst s; decide
  by_cases h1 : s = tUnload
  · subst s; decide
  by_cases h2 : s = tJavaLoad
  · subst s; decide
  by_cases h3 : s = tJavaUnload
  · subst s; decide
  · simp [pick, rows, row, entryName, upatchRecordName, upatchRecordClass, h0, h1, h2, h3]

private structure Registers (t : TempEnv) (n : Nat) (bi bt bl : Block) (oi ot ol : Ptrofs) : Prop where
  index : t.get _i = some (w64 n)
  record : t.get _record = some (.Vptr bi oi)
  kind : t.get _type = some (.Vptr bt ot)
  load : t.get _load = some (.Vptr bl ol)

private theorem keepRegs (t : TempEnv) (i : Fin 4) (v : BitVec 32)
    (bi bt bl : Block) (oi ot ol : Ptrofs) (h : Registers t i.val bi bt bl oi ot ol) :
    Registers (afterCompare t i v) i.val bi bt bl oi ot ol := by
  refine ⟨?_, ?_, ?_, ?_⟩
  all_goals
    rw [PTree.gso _ _ _ _ (by decide), PTree.gso _ _ _ _ (by decide)]
  · exact h.index
  · exact h.record
  · exact h.kind
  · exact h.load

def Result (m mf : Mem) (bt bl : Block) (ot ol : Ptrofs)
    (v : Val) : Option (UpatchKind × Bool) → Prop
  | none => v = Val.ofBool false ∧ mf = m
  | some (kind, load) => v = Val.ofBool true ∧ ∃ m',
      Mem.storev .Mint32 m (.Vptr bt ot) (code kind) = some m' ∧
      Mem.storev .Mbool m' (.Vptr bl ol) (Val.ofBool load) = some mf

private theorem runFrom (m : Mem) (t : TempEnv) (n : Nat) (hn : n ≤ 4)
    (bi bt bl : Block) (oi ot ol : Ptrofs) (s : List UInt8)
    (r : Registers t n bi bt bl oi ot ol)
    (input : CStringAt m bi (Ptrofs.unsigned oi) s)
    (table : TableAt m) (out : OutputLayout m bt bl ot ol) (sc : ZeroCompareContract) :
    ∃ v mf, Run (S loop loopK t m) (.Returnstate v .Kstop mf) ∧
      Result m mf bt bl ot ol v ((pick s n).map row) := by
  by_cases hn4 : n = 4
  · subst n
    exact ⟨_, m, endTable m t r.index, rfl, rfl⟩
  have hi : n < 4 := by omega
  let i : Fin 4 := ⟨n, hi⟩
  rcases compareEntry m t i bi oi s r.index r.record table input sc with
    ⟨v, hits, steps⟩ | ⟨v, misses, steps⟩
  · have kept := keepRegs t i v bi bt bl oi ot ol r
    obtain ⟨m', mf, hk, hl, finish⟩ := writeEntry m _ i bt bl ot ol
      kept.index kept.kind kept.load table out
    refine ⟨_, mf, steps.trans finish, ?_⟩
    rw [pickNext s n hi, ite_eq_left hits]
    exact ⟨rfl, m', hk, hl⟩
  · let u := (afterCompare t i v).set _i (w64 (n + 1))
    have kept := keepRegs t i v bi bt bl oi ot ol r
    have regs : Registers u (n + 1) bi bt bl oi ot ol :=
      ⟨PTree.gss _ _ _, (PTree.gso _ _ _ _ (by decide)).trans kept.record,
        (PTree.gso _ _ _ _ (by decide)).trans kept.kind,
        (PTree.gso _ _ _ _ (by decide)).trans kept.load⟩
    obtain ⟨v', mf, rest, result⟩ := runFrom m u (n + 1) (by omega)
      bi bt bl oi ot ol s regs input table out sc
    refine ⟨v', mf, steps.trans rest, ?_⟩
    rw [pickNext s n hi, ite_eq_right misses]
    exact result
termination_by 4 - n

/-- The actual table walk recognizes the four record names, writes the
kind and direction on a match, and leaves memory alone on a miss. -/
theorem recordParseRefines (m : Mem) (bi bt bl : Block) (oi ot ol : Ptrofs) (s : List UInt8)
    (input : CStringAt m bi (Ptrofs.unsigned oi) s) (table : TableAt m)
    (out : OutputLayout m bt bl ot ol) (sc : ZeroCompareContract) :
    let a : Args := ⟨.Vptr bi oi, .Vptr bt ot, .Vptr bl ol⟩
    ∃ v mf, Run (initial a m) (.Returnstate v .Kstop mf) ∧
      Result m mf bt bl ot ol v (upatchRecordClass s) := by
  let a : Args := ⟨.Vptr bi oi, .Vptr bt ot, .Vptr bl ol⟩
  have regs : Registers (temps a) 0 bi bt bl oi ot ol := ⟨rfl, rfl, rfl, rfl⟩
  obtain ⟨v, mf, rest, result⟩ := runFrom m _ 0 (by decide) bi bt bl oi ot ol s
    regs input table out sc
  rw [pickModel s] at result
  exact ⟨v, mf, (startLoop m bi bt bl oi ot ol).trans rest, result⟩

#print axioms recordParseRefines

end RecordParse
