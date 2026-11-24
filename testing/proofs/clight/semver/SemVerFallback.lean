-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import semver_compare
import CStringSupport
import Shirudo.SemVer

open CC ShirudoClight Semver_compare
open CC.Integers (Ptrofs)

namespace SemVerFallback
open Shirudo.SemVer

private abbrev ge := prog.globalenv
private abbrev f := f_bpm_semver_compare
private abbrev cstr := tptr tuchar
private abbrev versionTy := Ty.Tstruct _semver noattr
private abbrev parseExt := ExtFun.EF_external "semver_parse"
  (mksignature [.Xptr, .Xptr] .Xbool cc_default)
private abbrev strcmpExt := ExtFun.EF_external "strcmp"
  (mksignature [.Xptr, .Xptr] .Xint cc_default)
private abbrev parseFd := FunDef.External parseExt [cstr, tptr versionTy] tbool cc_default
private abbrev strcmpFd := FunDef.External strcmpExt [cstr, cstr] tint cc_default
private abbrev Run := Steps (SStep ge (FunctionEntry2 ge))

private def left : Stmt → Stmt
  | .Ssequence s _ => s
  | _ => .Sskip

private def right : Stmt → Stmt
  | .Ssequence _ s => s
  | _ => .Sskip

private def yes : Stmt → Stmt
  | .Sifthenelse _ s _ => s
  | _ => .Sskip

private def env (sa sb : Block) : Env :=
  (emptyEnv.set _va (sa, versionTy)).set _vb (sb, versionTy)

private abbrev second := right f.fn_body
private abbrev cmp := right second
private abbrev fallback := yes (right (left cmp))
private abbrev normalize := right (right fallback)

private def temps (a b : Val) : TempEnv :=
  ((createUndefTemps f.fn_temps).set _a a).set _b b

private def callA (a b : Val) (sa sb : Block) : Cont :=
  .Kcall (some _t'1) f (env sa sb) (temps a b)
    (.Kseq (right (left f.fn_body)) (.Kseq second .Kstop))

private def tempA (a b : Val) (ok : Bool) : TempEnv :=
  (temps a b |>.set _t'1 (Val.ofBool ok)).set _sa (Val.ofBool ok)

private def callB (a b : Val) (sa sb : Block) (okA : Bool) : Cont :=
  .Kcall (some _t'2) f (env sa sb) (tempA a b okA)
    (.Kseq (right (left second)) (.Kseq cmp .Kstop))

private def tempB (a b : Val) (okA okB : Bool) : TempEnv :=
  (tempA a b okA |>.set _t'2 (Val.ofBool okB)).set _sb (Val.ofBool okB)

private def callCmp (a b : Val) (sa sb : Block) : Cont :=
  .Kcall (some _t'4) f (env sa sb) ((tempB a b false false).set _t'6 (Val.ofBool true))
    (.Kseq (right (left (right fallback))) (.Kseq normalize (.Kseq (right cmp) .Kstop)))

private def code : Ordering → Val
  | .lt => .Vint (-1)
  | .eq => .Vint 0
  | .gt => .Vint 1

private def valid : Version → Bool
  | .valid .. => true
  | .invalid _ => false

set_option maxRecDepth 8192
set_option maxHeartbeats 2500000
set_option pp.maxSteps 100

private theorem enter (m : Mem) (ba bb : Block) (oa ob : Ptrofs) :
    let (m1, sa) := Mem.alloc m 0 40
    let (m2, sb) := Mem.alloc m1 0 40
    let a := Val.Vptr ba oa
    let b := Val.Vptr bb ob
    advance ge 4 (.Callstate (.Internal f) [a, b] .Kstop m) =
      some (.Callstate parseFd [a, .Vptr sa 0] (callA a b sa sb) m2) := by
  rfl

private theorem nextParse (m : Mem) (ba bb sa sb : Block) (oa ob : Ptrofs)
    (ok : Bool) :
    let a := Val.Vptr ba oa
    let b := Val.Vptr bb ob
    advance ge 7 (.Returnstate (Val.ofBool ok) (callA a b sa sb) m) =
      some (.Callstate parseFd [b, .Vptr sb 0] (callB a b sa sb ok) m) := by
  cases ok <;> rfl

private theorem cmpInvalid (m : Mem) (ba bb sa sb : Block) (oa ob : Ptrofs) :
    let a := Val.Vptr ba oa
    let b := Val.Vptr bb ob
    advance ge 16 (.Returnstate (Val.ofBool false) (callB a b sa sb false) m) =
      some (.Callstate strcmpFd [a, b] (callCmp a b sa sb) m) := by
  rfl

private def retOne := match left fallback with
  | .Sifthenelse _ s _ => right s
  | _ => .Sskip

private def ct (a b : Val) (okA okB : Bool) : TempEnv :=
  (tempB a b okA okB |>.set _t'6 (Val.ofBool true))
    |>.set _t'3 (if okA then .Vint 1 else .Vint (-1))

private theorem signRet (m : Mem) (ba bb sa sb : Block) (oa ob : Ptrofs)
    (okA okB : Bool) (h : okA ≠ okB) :
    let a := Val.Vptr ba oa
    let b := Val.Vptr bb ob
    advance ge 16 (.Returnstate (Val.ofBool okB) (callB a b sa sb okA) m) =
      some (.State f retOne (.Kseq (right fallback) (.Kseq (right cmp) .Kstop))
        (env sa sb) (ct a b okA okB) m) := by
  cases okA <;> cases okB <;> first | contradiction | rfl

private theorem finish (m mf : Mem) (e : Env) (t : TempEnv) (k : Cont)
    (id : Ident) (v : BitVec 32) (h : t.get id = some (.Vint v))
    (hk : callCont k = .Kstop)
    (hm : Mem.freeList m (blocksOfEnv ge.genv_cenv e) = some mf) :
    Run (.State f (.Sreturn (some (.Etempvar id tint))) k e t m)
      (.Returnstate (.Vint v) .Kstop mf) := by
  apply advance_sound (n := 1)
  have rhs : Cop.semCast (.Vint v) tint f.fn_return m = some (.Vint v) := rfl
  have step : doStep ge (.State f (.Sreturn (some (.Etempvar id tint))) k e t m) =
      some (E0, .Returnstate (.Vint v) .Kstop mf) := by
    simp only [doStep, doEvalExpr, h, typeof, rhs, hm, hk]
  rw [advance, step]
  rfl

private abbrev kNorm : Cont := .Kseq (right normalize) (.Kseq (right cmp) .Kstop)
private abbrev normState (s : Stmt) (m : Mem) (sa sb : Block) (t : TempEnv) :=
  State.State f s kNorm (env sa sb) t m

private def no : Stmt → Stmt
  | .Sifthenelse _ _ s => s
  | _ => .Sskip

private abbrev testGt := left normalize
private abbrev testLt := no testGt
private abbrev thenGt := yes testGt
private abbrev thenLt := yes testLt
private abbrev thenEq := no testLt

private def signedOrder (v : BitVec 32) : Ordering :=
  if 0 < v.toInt then .gt else if v.toInt < 0 then .lt else .eq

private theorem normalizeCmp (m mf : Mem) (ba bb sa sb : Block) (oa ob : Ptrofs)
    (v : BitVec 32) (hf : Mem.freeList m (blocksOfEnv ge.genv_cenv (env sa sb)) = some mf) :
    Run (.Returnstate (.Vint v) (callCmp (.Vptr ba oa) (.Vptr bb ob) sa sb) m)
      (.Returnstate (code (signedOrder v)) .Kstop mf) := by
  let t := tempB (.Vptr ba oa) (.Vptr bb ob) false false
    |>.set _t'6 (Val.ofBool true) |>.set _t'4 (.Vint v) |>.set _c (.Vint v)
  have start : advance ge 5 (.Returnstate (.Vint v) (callCmp (.Vptr ba oa) (.Vptr bb ob) sa sb) m) =
      some (normState testGt m sa sb t) := by rfl
  have truth (b : Bool) : Cop.boolVal (Val.ofBool b) tint m = some b := by
    cases b <;> rfl
  have gt : doStep ge (normState testGt m sa sb t) =
      some (E0, normState (if 0 < v.toInt then thenGt else testLt) m sa sb t) := by
    let e := Expr.Ebinop .Ogt (.Etempvar _c tint) (.Econst_int (Integers.Int.repr 0) tint) tint
    have he : doEvalExpr ge (env sa sb) t m e = some (Val.ofBool ((0#32).slt v)) := rfl
    change doStep ge (normState (.Sifthenelse e thenGt testLt) m sa sb t) = _
    rw [doStep, he]
    simp [show typeof e = tint from rfl, truth, BitVec.slt_eq_decide]
  have lt : doStep ge (normState testLt m sa sb t) =
      some (E0, normState (if v.toInt < 0 then thenLt else thenEq) m sa sb t) := by
    let e := Expr.Ebinop .Olt (.Etempvar _c tint) (.Econst_int (Integers.Int.repr 0) tint) tint
    have he : doEvalExpr ge (env sa sb) t m e = some (Val.ofBool (v.slt (0#32))) := rfl
    change doStep ge (normState (.Sifthenelse e thenLt thenEq) m sa sb t) = _
    rw [doStep, he]
    simp [show typeof e = tint from rfl, truth, BitVec.slt_eq_decide]
  have finishAs (n : Nat) (s : Stmt) (w : BitVec 32)
      (h : advance ge n (normState s m sa sb t) =
        some (.State f (right normalize) (.Kseq (right cmp) .Kstop) (env sa sb)
          (t.set _t'5 (.Vint w)) m)) :
      Run (normState s m sa sb t) (.Returnstate (.Vint w) .Kstop mf) :=
    (advance_sound h).trans (finish m mf _ _ _ _ w (PTree.gss _ _ _) rfl hf)
  unfold signedOrder
  by_cases g : 0 < v.toInt
  · rw [ite_eq_left g] at gt ⊢
    exact (advance_sound start).trans (Steps.step _ _ _ (doStep_sound _ _ _ _ gt)
      (finishAs 2 thenGt 1 rfl))
  · rw [ite_eq_right g] at gt ⊢
    have go := (advance_sound start).trans (Steps.one (doStep_sound _ _ _ _ gt))
    by_cases l : v.toInt < 0
    · rw [ite_eq_left l] at lt ⊢
      exact go.trans (Steps.step _ _ _ (doStep_sound _ _ _ _ lt) (finishAs 5 thenLt (-1) rfl))
    · rw [ite_eq_right l] at lt ⊢
      exact go.trans (Steps.step _ _ _ (doStep_sound _ _ _ _ lt) (finishAs 5 thenEq 0 rfl))

private theorem localsFree (m md : Mem)
    (ha : md.access = (Mem.alloc (Mem.alloc m 0 40).1 0 40).1.access) :
    ∃ mf, Mem.freeList md (blocksOfEnv ge.genv_cenv (env m.nextblock m.nextblock.succ)) = some mf := by
  let ma := (Mem.alloc m 0 40).1
  let mb := (Mem.alloc ma 0 40).1
  let a := m.nextblock
  let b := ma.nextblock
  have sep : a ≠ b := by
    change m.nextblock ≠ m.nextblock.succ
    intro he
    have h := congrArg Positive.toNat he
    simp at h
  have ra : Mem.rangePerm md a 0 40 .Cur .Freeable = true := by
    apply Mem.rangePerm_intro
    intro pos lo hi
    have perm : Mem.perm md a pos .Cur .Freeable = Mem.perm mb a pos .Cur .Freeable := by
      unfold Mem.perm
      rw [ha]
    rw [perm, Mem.perm_alloc_other ma 0 40 a sep]
    exact Mem.perm_alloc_same m 0 40 pos .Cur lo hi
  have rb : Mem.rangePerm md b 0 40 .Cur .Freeable = true := by
    apply Mem.rangePerm_intro
    intro pos lo hi
    have perm : Mem.perm md b pos .Cur .Freeable = Mem.perm mb b pos .Cur .Freeable := by
      unfold Mem.perm
      rw [ha]
    rw [perm]
    exact Mem.perm_alloc_same ma 0 40 pos .Cur lo hi
  change ∃ mf, Mem.freeList md [(b, 0, 40), (a, 0, 40)] = some mf
  have rem : Mem.rangePerm (Mem.uncheckedFree md b 0 40) a 0 40 .Cur .Freeable = true := by
    apply Mem.rangePerm_intro
    intro pos lo hi
    rw [Mem.perm_free_other md b 0 40 a sep]
    exact Mem.rangePerm_perm md a 0 40 .Cur .Freeable ra pos lo hi
  refine ⟨Mem.uncheckedFree (Mem.uncheckedFree md b 0 40) a 0 40, ?_⟩
  simp only [Mem.freeList, Mem.free_isSome rb, Mem.free_isSome rem]

private theorem sameAccessAllocCString (m : Mem) (b : Block) (ofs : Ptrofs) (xs : List UInt8)
    (hx : CStringAt m b (Ptrofs.unsigned ofs) xs) :
    CStringAt (Mem.alloc m 0 40).1 b (Ptrofs.unsigned ofs) xs := by
  have h := existing_block_of_load hx.2 (by omega)
  exact ⟨hx.1, (loadbytes_alloc_other m 0 40 _ _ b h).trans hx.2⟩

/-- The fallback only uses the parser's success bit. A parse can write
its local version and preserves the C strings and access permissions. -/
def ParseContract : Prop :=
  ∀ m bin ofs dest xs, CStringAt m bin (Ptrofs.unsigned ofs) xs →
    Mem.rangePerm m dest 0 40 .Cur .Writable = true →
    ∃ md, md.access = m.access ∧
      (∀ block pos count, block ≠ dest → Mem.loadbytes md block pos count =
        Mem.loadbytes m block pos count) ∧
      externalCall parseExt ge.genv_genv.toSenv [.Vptr bin ofs, .Vptr dest 0] m E0
        (Val.ofBool (valid (semverParse (xs.map UInt8.toNat)))) md

/-- Only the sign of the comparison is fixed by strcmp. -/
def StrcmpContract : Prop :=
  ∀ m ba bb oa ob a b,
    CStringAt m ba (Ptrofs.unsigned oa) a →
    CStringAt m bb (Ptrofs.unsigned ob) b →
    ∃ v, signedOrder v = strcmp (a.map UInt8.toNat) (b.map UInt8.toNat) ∧
      externalCall strcmpExt ge.genv_genv.toSenv [.Vptr ba oa, .Vptr bb ob] m E0 (.Vint v) m

private theorem extStep (ef : ExtFun) (ts : List Ty) (r : Ty) (k : Cont)
    (args : List Val) (m md : Mem) (v : Val)
    (h : externalCall ef ge.genv_genv.toSenv args m E0 v md) :
    Run (.Callstate (.External ef ts r cc_default) args k m) (.Returnstate v k md) :=
  Steps.one (Step.external_function _ _ _ _ _ _ _ _ _ _ h)

private theorem different (m mf : Mem) (ba bb sa sb : Block) (oa ob : Ptrofs)
    (okA okB : Bool) (h : okA ≠ okB)
    (hf : Mem.freeList m (blocksOfEnv ge.genv_cenv (env sa sb)) = some mf) :
    Run (.Returnstate (Val.ofBool okB) (callB (.Vptr ba oa) (.Vptr bb ob) sa sb okA) m)
      (.Returnstate (if okA then .Vint 1 else .Vint (-1)) .Kstop mf) := by
  refine (advance_sound (signRet m ba bb sa sb oa ob okA okB h)).trans ?_
  cases okA <;> exact finish m mf _ _ _ _ _ (PTree.gss _ _ _) rfl hf

theorem bpm_semver_compare_refines_fallback (m : Mem) (ba bb : Block) (oa ob : Ptrofs)
    (as bs : List UInt8)
    (ha : CStringAt m ba (Ptrofs.unsigned oa) as)
    (hb : CStringAt m bb (Ptrofs.unsigned ob) bs)
    (hinvalid : valid (semverParse (as.map UInt8.toNat)) = false ∨
      valid (semverParse (bs.map UInt8.toNat)) = false)
    (hparse : ParseContract) (hstrcmp : StrcmpContract) :
    ∃ mf, Run (.Callstate (.Internal f) [.Vptr ba oa, .Vptr bb ob] .Kstop m)
      (.Returnstate (code (compareStrings (as.map UInt8.toNat) (bs.map UInt8.toNat))) .Kstop mf) := by
  let a := Val.Vptr ba oa
  let b := Val.Vptr bb ob
  let m1 := (Mem.alloc m 0 40).1
  let m2 := (Mem.alloc m1 0 40).1
  let sa := m.nextblock
  let sb := m1.nextblock
  have a2 := sameAccessAllocCString m1 ba oa as (sameAccessAllocCString m ba oa as ha)
  have b2 := sameAccessAllocCString m1 bb ob bs (sameAccessAllocCString m bb ob bs hb)
  have hba := existing_block_of_load ha.2 (by omega)
  have hbb := existing_block_of_load hb.2 (by omega)
  have hsa : sa ≠ sb := by
    intro h
    have hn := congrArg Positive.toNat h
    change m.nextblock.toNat = m.nextblock.succ.toNat at hn
    simp at hn
  have wa : Mem.rangePerm m2 sa 0 40 .Cur .Writable = true := by
    apply Mem.rangePerm_implies (p := .Freeable) _ (by decide)
    apply Mem.rangePerm_intro
    intro pos lo hi
    rw [Mem.perm_alloc_other m1 0 40 sa hsa]
    exact Mem.perm_alloc_same m 0 40 pos .Cur lo hi
  obtain ⟨m3, a3, f3, e3⟩ := hparse m2 ba oa sa as a2 wa
  have b3 : CStringAt m3 bb (Ptrofs.unsigned ob) bs := ⟨b2.1, (f3 _ _ _ hbb).trans b2.2⟩
  have wb : Mem.rangePerm m3 sb 0 40 .Cur .Writable = true := by
    apply Mem.rangePerm_implies (p := .Freeable) _ (by decide)
    apply Mem.rangePerm_intro
    intro pos lo hi
    unfold Mem.perm
    rw [a3]
    exact Mem.perm_alloc_same m1 0 40 pos .Cur lo hi
  obtain ⟨m4, a4, f4, e4⟩ := hparse m3 bb ob sb bs b3 wb
  have ha1 := sameAccessAllocCString m ba oa as ha
  have hb1 := sameAccessAllocCString m bb ob bs hb
  have hasb := existing_block_of_load ha1.2 (by omega)
  have hbsb := existing_block_of_load hb1.2 (by omega)
  obtain ⟨mf, hf⟩ := localsFree m m4 (a4.trans a3)
  have r (pa pb : Version) (epa : semverParse (as.map UInt8.toNat) = pa)
      (epb : semverParse (bs.map UInt8.toNat) = pb) :
      Run (.Callstate (.Internal f) [a,b] .Kstop m)
        (.Returnstate (Val.ofBool (valid pb)) (callB a b sa sb (valid pa)) m4) := by
    rw [epa] at e3
    rw [epb] at e4
    exact (advance_sound (enter m ba bb oa ob)).trans
      ((extStep parseExt _ _ _ _ m2 m3 _ e3).trans
      ((advance_sound (nextParse m3 ba bb sa sb oa ob (valid pa))).trans
      (extStep parseExt _ _ _ _ m3 m4 _ e4)))
  cases epa : semverParse (as.map UInt8.toNat) <;>
    cases epb : semverParse (bs.map UInt8.toNat)
  · simp [epa, epb, valid] at hinvalid
  · simp only [compareStrings, epa, epb, semverCompare, code]
    exact ⟨mf, (r _ _ epa epb).trans (different m4 mf ba bb sa sb oa ob true false (by decide) hf)⟩
  · simp only [compareStrings, epa, epb, semverCompare, code]
    exact ⟨mf, (r _ _ epa epb).trans (different m4 mf ba bb sa sb oa ob false true (by decide) hf)⟩
  · have a4s : CStringAt m4 ba (Ptrofs.unsigned oa) as :=
      ⟨a2.1, (f4 _ _ _ hasb).trans ((f3 _ _ _ hba).trans a2.2)⟩
    have b4s : CStringAt m4 bb (Ptrofs.unsigned ob) bs :=
      ⟨b3.1, (f4 _ _ _ hbsb).trans b3.2⟩
    obtain ⟨v, hv, ev⟩ := hstrcmp m4 ba bb oa ob as bs a4s b4s
    have run := (r _ _ epa epb).trans ((advance_sound (cmpInvalid m4 ba bb sa sb oa ob)).trans
        ((extStep strcmpExt _ _ _ _ m4 m4 _ ev).trans (normalizeCmp m4 mf ba bb sa sb oa ob v hf)))
    rw [hv] at run
    simpa [compareStrings, epa, epb, semverCompare,
      semverParse_invalid _ _ epa, semverParse_invalid _ _ epb] using ⟨mf, run⟩

#print axioms bpm_semver_compare_refines_fallback


private abbrev validBranch := right cmp
private abbrev afterCore := right validBranch
private abbrev coreLoop := right (left validBranch)
private abbrev leftCore := match coreLoop with
  | .Sloop body _ => body
  | _ => .Sskip
private abbrev rightCore := match coreLoop with
  | .Sloop _ inc => inc
  | _ => .Sskip
private abbrev kCore := Cont.Kseq afterCore .Kstop
private abbrev kCoreBody := Cont.Kloop1 leftCore rightCore kCore
private abbrev coreGuard := left leftCore
private abbrev coreCompare := right leftCore

private abbrev CS (s : Stmt) (k : Cont) (sa sb : Block) (t : TempEnv) (m : Mem) :=
  State.State f s k (env sa sb) t m
private abbrev int (n : Nat) := Val.Vint (Integers.Int.repr (n : Int))
private abbrev wide (n : Nat) := Val.Vlong (Integers.Int64.repr (n : Int))

private theorem validStart (m : Mem) (ba bb sa sb : Block) (oa ob : Ptrofs) :
    let a := Val.Vptr ba oa
    let b := Val.Vptr bb ob
    let t := tempB a b true true |>.set _t'6 (Val.ofBool false) |>.set _i (int 0)
    Run (.Returnstate (Val.ofBool true) (callB a b sa sb true) m)
      (CS coreLoop kCore sa sb t m) := by
  dsimp only
  first | exact advance_sound (n := 15) rfl | exact advance_sound (n := 16) rfl
        | exact advance_sound (n := 17) rfl | exact advance_sound (n := 18) rfl

private theorem choose (m : Mem) (sa sb : Block) (t : TempEnv) (k : Cont)
    (x : Expr) (a b : Stmt) (ok : Bool)
    (h : doEvalExpr ge (env sa sb) t m x = some (Val.ofBool ok)) (ht : typeof x = tint) :
    Run (CS (.Sifthenelse x a b) k sa sb t m)
        (CS (if ok then a else b) k sa sb t m) := by
  have hb : Cop.boolVal (Val.ofBool ok) tint m = some ok := by cases ok <;> rfl
  apply Steps.one
  apply doStep_sound
  simp only [doStep, h, ht, hb]

private theorem setTemp (m : Mem) (sa sb : Block) (t : TempEnv) (k : Cont)
    (id : Ident) (e : Expr) (v : Val) (h : doEvalExpr ge (env sa sb) t m e = some v) :
    Run (CS (.Sset id e) k sa sb t m) (CS .Sskip k sa sb (t.set id v) m) := by
  apply Steps.one
  apply doStep_sound
  simp only [doStep, h]

private theorem enterCoreBody (m : Mem) (sa sb : Block) (t : TempEnv) (i : Nat)
    (hi : i ≤ 3) (h : t.get _i = some (int i)) :
    Run (CS coreLoop kCore sa sb t m)
      (if i < 3 then CS coreCompare kCoreBody sa sb t m
        else CS afterCore .Kstop sa sb t m) := by
  have prefixRun : Run (CS coreLoop kCore sa sb t m)
      (CS coreGuard (.Kseq coreCompare kCoreBody) sa sb t m) :=
    advance_sound (n := 2) rfl
  let x := Expr.Ebinop .Olt (.Etempvar _i tint) (.Econst_int (Integers.Int.repr 3) tint) tint
  have val : doEvalExpr ge (env sa sb) t m (.Etempvar _i tint) = some (int i) := h
  have ev : doEvalExpr ge (env sa sb) t m x = some (Val.ofBool (decide (i < 3))) := by
    rw [doEvalExpr, val]
    have finite : ∀ j : Fin 4, Cop.semBinaryOperation ge.genv_cenv .Olt (int j.val)
        tint (int 3) tint Mem.empty = some (Val.ofBool (decide (j.val < 3))) := by decide +kernel
    exact finite ⟨i, by omega⟩
  have r := choose m sa sb t (.Kseq coreCompare kCoreBody) x .Sskip .Sbreak (decide (i < 3)) ev rfl
  by_cases hit : i < 3
  · rw [ite_eq_left hit]
    simp only [decide_eq_true hit, ite_true] at r
    exact prefixRun.trans (r.trans (advance_sound (n := 1) rfl))
  · rw [ite_eq_right hit]
    simp only [decide_eq_false hit, Bool.false_eq_true, ite_false] at r
    exact prefixRun.trans (r.trans (advance_sound (n := 3) rfl))

private def coreRead (id : Ident) : Expr :=
  .Ederef (.Ebinop .Oadd (.Efield (.Evar id versionTy) _core (tarray tulong 3))
    (.Etempvar _i tint) (tptr tulong)) tulong

private theorem coreLoad (m : Mem) (sa sb : Block) (t : TempEnv) (i : Nat)
    (hi : i < 3) (hidx : t.get _i = some (int i)) (id : Ident)
    {blk : Block} (hid : id = _va ∧ blk = sa ∨ id = _vb ∧ blk = sb) :
    doEvalExpr ge (env sa sb) t m (coreRead id) = Mem.load .Mint64 m blk (8*i : Nat) := by
  rcases hid with ⟨rfl, eq⟩ | ⟨rfl, eq⟩
  all_goals
    subst blk
    simp only [coreRead, doEvalExpr, hidx]
    have h : i = 0 ∨ i = 1 ∨ i = 2 := by omega
    rcases h with rfl | rfl | rfl <;> rfl

private abbrev readA := left coreCompare
private abbrev readB := left (right coreCompare)
private abbrev cmpCoreVals := right (right coreCompare)
private abbrev compareNonempty := yes cmpCoreVals
private abbrev leftNonempty := left compareNonempty
private abbrev gtTest := right (right leftNonempty)
private abbrev coreRet := right compareNonempty
private abbrev kReturn := Cont.Kseq coreRet kCoreBody

private theorem toNatWide (n : Nat) (hn : n < 2^64) :
    (Integers.Int64.repr (n : Int)).toNat = n := by
  simpa [Integers.Int64.repr, Integers.MI.repr, BitVec.toNat_ofInt] using Nat.mod_eq_of_lt hn

private theorem nextIndex (m : Mem) (sa sb : Block) (t : TempEnv) (i : Nat)
    (hi : i < 3) (h : t.get _i = some (int i)) :
    Run (CS .Sskip kCoreBody sa sb t m) (CS coreLoop kCore sa sb (t.set _i (int (i+1))) m) := by
  let k2 := Cont.Kloop2 leftCore rightCore kCore
  have a : Run (CS .Sskip kCoreBody sa sb t m) (CS rightCore k2 sa sb t m) :=
    advance_sound (n := 1) rfl
  let e := Expr.Ebinop .Oadd (.Etempvar _i tint) (.Econst_int (Integers.Int.repr 1) tint) tint
  have ep : doEvalExpr ge (env sa sb) t m (.Etempvar _i tint) = some (int i) := h
  have add : doEvalExpr ge (env sa sb) t m e = some (int (i+1)) := by
    rw [doEvalExpr, ep]
    have hc : i = 0 ∨ i = 1 ∨ i = 2 := by omega
    rcases hc with rfl | rfl | rfl <;> rfl
  exact a.trans ((setTemp m sa sb t k2 _i e _ add).trans (advance_sound (n := 1) rfl))

private theorem oneCore (m mf : Mem) (sa sb : Block) (t : TempEnv) (i a b : Nat)
    (hi : i < 3) (hidx : t.get _i = some (int i)) (ha : a < 2^64) (hb : b < 2^64)
    (hsa : Mem.load .Mint64 m sa (8*i : Nat) = some (wide a))
    (hsb : Mem.load .Mint64 m sb (8*i : Nat) = some (wide b))
    (hf : Mem.freeList m (blocksOfEnv ge.genv_cenv (env sa sb)) = some mf) :
    let t' := t |>.set _t'19 (wide a) |>.set _t'20 (wide b) |>.set _i (int (i+1))
    Run (CS coreCompare kCoreBody sa sb t m)
      (if a = b then CS coreLoop kCore sa sb t' m else
        .Returnstate (code (cmpNat a b)) .Kstop mf) := by
  dsimp only
  let ka := Cont.Kseq (right coreCompare) kCoreBody
  let kb := Cont.Kseq cmpCoreVals kCoreBody
  let ta := t.set _t'19 (wide a)
  let tb := ta.set _t'20 (wide b)
  have preserved (te : TempEnv) (id : Ident) (v : Val) (hne : id ≠ _i)
      (h : te.get _i = some (int i)) : (te.set id v).get _i = some (int i) :=
    (PTree.gso _ _ _ _ hne).trans h
  have ia := preserved t _t'19 (wide a) (by decide) hidx
  have ib := preserved ta _t'20 (wide b) (by decide) ia
  have ea := (coreLoad m sa sb t i hi hidx _va (Or.inl ⟨rfl,rfl⟩)).trans hsa
  have eb := (coreLoad m sa sb ta i hi ia _vb (Or.inr ⟨rfl,rfl⟩)).trans hsb
  have a0 : Run (CS coreCompare kCoreBody sa sb t m) (CS readA ka sa sb t m) :=
    advance_sound (n := 1) rfl
  have a1 := setTemp m sa sb t ka _t'19 _ _ ea
  have a2 : Run (CS .Sskip ka sa sb ta m) (CS readB kb sa sb ta m) :=
    advance_sound (n := 2) rfl
  have a3 := setTemp m sa sb ta kb _t'20 _ _ eb
  have a4 : Run (CS .Sskip kb sa sb tb m) (CS cmpCoreVals kCoreBody sa sb tb m) :=
    advance_sound (n := 1) rfl
  have before := a0.trans (a1.trans (a2.trans (a3.trans a4)))
  let x := Expr.Ebinop .One (.Etempvar _t'19 tulong) (.Etempvar _t'20 tulong) tint
  have lhs : doEvalExpr ge (env sa sb) tb m (.Etempvar _t'19 tulong) = some (wide a) :=
    (PTree.gso _ _ _ _ (by decide) : tb.get _t'19 = ta.get _t'19).trans (PTree.gss _ _ _)
  have rhs : doEvalExpr ge (env sa sb) tb m (.Etempvar _t'20 tulong) = some (wide b) :=
    PTree.gss _ _ _
  have cmp : doEvalExpr ge (env sa sb) tb m x = some (Val.ofBool (decide (a ≠ b))) := by
    rw [doEvalExpr, lhs, rhs]
    change some (Val.ofBool (!(Integers.Int64.repr (a : Int) ==
      Integers.Int64.repr (b : Int)))) = _
    have eq : (Integers.Int64.repr (a : Int) == Integers.Int64.repr (b : Int)) =
        decide (a = b) := by
      by_cases h : a = b
      · simp [h]
      · have hword : Integers.Int64.repr (a : Int) ≠ Integers.Int64.repr (b : Int) := by
          intro eq
          exact h ((toNatWide a ha).symm.trans
            ((congrArg BitVec.toNat eq).trans (toNatWide b hb)))
        simp [h, hword]
    by_cases h : a = b <;> simp [eq, h]
  have bt := choose m sa sb tb kCoreBody x compareNonempty .Sskip (decide (a ≠ b)) cmp rfl
  by_cases he : a = b
  · rw [ite_eq_left he]
    simp [he] at bt
    exact before.trans (bt.trans (nextIndex m sa sb tb i hi ib))
  · rw [ite_eq_right he]
    simp only [decide_eq_true he, ite_true] at bt
    let kt := Cont.Kseq (right leftNonempty) kReturn
    let ku := Cont.Kseq gtTest kReturn
    let tc := tb.set _t'21 (wide a)
    let td := tc.set _t'22 (wide b)
    have ia' := preserved tb _t'21 (wide a) (by decide) ib
    have fa := (coreLoad m sa sb tb i hi ib _va (Or.inl ⟨rfl,rfl⟩)).trans hsa
    have fb := (coreLoad m sa sb tc i hi ia' _vb (Or.inr ⟨rfl,rfl⟩)).trans hsb
    have p0 : Run (CS compareNonempty kCoreBody sa sb tb m)
        (CS (left leftNonempty) kt sa sb tb m) := advance_sound (n := 2) rfl
    have p1 := setTemp m sa sb tb kt _t'21 _ _ fa
    have p2 : Run (CS .Sskip kt sa sb tc m) (CS (left (right leftNonempty)) ku sa sb tc m) :=
      advance_sound (n := 2) rfl
    have p3 := setTemp m sa sb tc ku _t'22 _ _ fb
    have p4 : Run (CS .Sskip ku sa sb td m) (CS gtTest kReturn sa sb td m) :=
      advance_sound (n := 1) rfl
    let y := Expr.Ebinop .Ogt (.Etempvar _t'21 tulong) (.Etempvar _t'22 tulong) tint
    have va : doEvalExpr ge (env sa sb) td m (.Etempvar _t'21 tulong) = some (wide a) :=
      (PTree.gso _ _ _ _ (by decide) : td.get _t'21 = tc.get _t'21).trans (PTree.gss _ _ _)
    have vb : doEvalExpr ge (env sa sb) td m (.Etempvar _t'22 tulong) = some (wide b) :=
      PTree.gss _ _ _
    have cmp2 : doEvalExpr ge (env sa sb) td m y = some (Val.ofBool (decide (b<a))) := by
      rw [doEvalExpr, va, vb]
      change some (Val.ofBool ((Integers.Int64.repr (b : Int)).ult
        (Integers.Int64.repr (a : Int)))) = _
      simp [BitVec.ult, toNatWide a ha, toNatWide b hb]
    have endChoice := choose m sa sb td kReturn y (yes gtTest) (no gtTest) (decide (b<a)) cmp2 rfl
    have pre := before.trans (bt.trans (p0.trans (p1.trans (p2.trans (p3.trans p4)))))
    by_cases gh : b < a
    · rw [cmpNat_of_gt gh]
      simp only [decide_eq_true gh, ite_true] at endChoice
      have ex : Run (CS (yes gtTest) kReturn sa sb td m)
          (CS coreRet kCoreBody sa sb (td.set _t'7 (.Vint 1)) m) := advance_sound (n := 2) rfl
      exact pre.trans (endChoice.trans (ex.trans (finish m mf _ _ _ _ _ (PTree.gss _ _ _) rfl hf)))
    · have lt' : a < b := by omega
      rw [cmpNat_of_lt lt']
      simp only [decide_eq_false gh, Bool.false_eq_true, ite_false] at endChoice
      have ex : Run (CS (no gtTest) kReturn sa sb td m)
          (CS coreRet kCoreBody sa sb (td.set _t'7 (.Vint (-1))) m) := advance_sound (n := 2) rfl
      exact pre.trans (endChoice.trans (ex.trans (finish m mf _ _ _ _ _ (PTree.gss _ _ _) rfl hf)))


private def CoreFields (m : Mem) (slot : Block) (index : Nat) (words : List Nat) : Prop :=
  ∀ j (hj : j < words.length),
    words[j] < 2^64 ∧ Mem.load .Mint64 m slot (8*(index+j) : Nat) = some (wide words[j])

private theorem nextFields (m : Mem) (b : Block) (i x : Nat) (xs : List Nat)
    (h : CoreFields m b i (x :: xs)) : CoreFields m b (i+1) xs := by
  intro j hj
  have he : i + Nat.succ j = i+1+j := by omega
  have h' := h (Nat.succ j) (Nat.succ_lt_succ hj)
  change xs[j] < 2^64 ∧ Mem.load .Mint64 m b (8*(i + Nat.succ j) : Nat)
    = some (wide xs[j]) at h'
  rwa [← he]

private theorem runCore (m mf : Mem) (sa sb : Block) (i : Nat)
    (t : TempEnv) (as bs : List Nat) (hi : i ≤ 3)
    (lengthA : as.length = 3-i) (lengthB : bs.length = 3-i)
    (prev : t.get _i = some (int i))
    (ha : CoreFields m sa i as) (hb : CoreFields m sb i bs)
    (hf : Mem.freeList m (blocksOfEnv ge.genv_cenv (env sa sb)) = some mf) :
    let cmp := lex cmpNat as bs
    (cmp ≠ .eq ∧ Run (CS coreLoop kCore sa sb t m) (.Returnstate (code cmp) .Kstop mf)) ∨
      (cmp = .eq ∧ ∃ tt, Run (CS coreLoop kCore sa sb t m) (CS afterCore .Kstop sa sb tt m)) := by
  cases as with
  | nil =>
    have i3 : i = 3 := by simp at lengthA; omega
    have hb' : bs = [] := List.length_eq_zero_iff.mp (by omega)
    subst bs
    exact Or.inr ⟨rfl, t, by simpa [i3] using enterCoreBody m sa sb t i hi prev⟩
  | cons a as =>
    cases bs with
    | nil => simp at lengthA lengthB; omega
    | cons b bs =>
      have idx : i < 3 := by simp at lengthA; omega
      have enter := enterCoreBody m sa sb t i hi prev
      rw [ite_eq_left idx] at enter
      obtain ⟨aBound, ra⟩ := ha 0 (by simp)
      obtain ⟨bBound, rb⟩ := hb 0 (by simp)
      simp only [List.getElem_cons_zero, Nat.add_zero] at aBound bBound ra rb
      have run := enter.trans (oneCore m mf sa sb t i a b idx prev aBound bBound ra rb hf)
      by_cases eq : a = b
      · rw [ite_eq_left eq] at run
        have h := runCore m mf sa sb (i+1)
          (t |>.set _t'19 (wide a) |>.set _t'20 (wide b) |>.set _i (int (i+1)))
          as bs (by omega) (by simp at lengthA; omega) (by simp at lengthB; omega)
          (PTree.gss _ _ _) (nextFields m sa i a as ha) (nextFields m sb i b bs hb) hf
        have hs : lex cmpNat (a :: as) (b :: bs) = lex cmpNat as bs := by simp [lex, eq, cmpNat_self]
        dsimp only
        rw [hs]
        rcases h with ⟨hn, r⟩ | ⟨hn, tt, r⟩
        · exact Or.inl ⟨hn, run.trans r⟩
        · exact Or.inr ⟨hn, tt, run.trans r⟩
      · rw [ite_eq_right eq] at run
        have hn : cmpNat a b ≠ .eq := fun h => eq (cmpNat_total.eq_iff a b |>.mp h)
        have hs : lex cmpNat (a :: as) (b :: bs) = cmpNat a b := by
          unfold lex
          cases c : cmpNat a b <;> simp [c] at hn ⊢
        dsimp only
        rw [hs]
        exact Or.inl ⟨hn, run⟩
termination_by as.length
decreasing_by
  simp_all
  omega

theorem validCoreRefines (m mf : Mem) (ba bb sa sb : Block) (oa ob : Ptrofs)
    (majorA minorA patchA majorB minorB patchB : Nat)
    (ha : CoreFields m sa 0 [majorA, minorA, patchA])
    (hb : CoreFields m sb 0 [majorB, minorB, patchB])
    (hf : Mem.freeList m (blocksOfEnv ge.genv_cenv (env sa sb)) = some mf) :
    let a := Val.Vptr ba oa
    let b := Val.Vptr bb ob
    let result := lex cmpNat [majorA, minorA, patchA] [majorB, minorB, patchB]
    let start := State.Returnstate (Val.ofBool true) (callB a b sa sb true) m
    (result ≠ .eq ∧ Run start (.Returnstate (code result) .Kstop mf)) ∨
      (result = .eq ∧ ∃ tt, Run start (CS afterCore .Kstop sa sb tt m)) := by
  let a := Val.Vptr ba oa
  let b := Val.Vptr bb ob
  let t := tempB a b true true |>.set _t'6 (Val.ofBool false) |>.set _i (int 0)
  have pre := validStart m ba bb sa sb oa ob
  have core := runCore m mf sa sb 0 t _ _ (by decide) rfl rfl (PTree.gss _ _ _) ha hb hf
  rcases core with ⟨h, r⟩ | ⟨h, tt, r⟩
  · exact Or.inl ⟨h, pre.trans r⟩
  · exact Or.inr ⟨h, tt, pre.trans r⟩

#print axioms validCoreRefines

private abbrev tlen (id : Ident) := Expr.Efield (.Evar id versionTy) _pre_len tulong
private abbrev tpre (id : Ident) := Expr.Efield (.Evar id versionTy) _pre cstr

private theorem evalLen (m : Mem) (sa sb : Block) (t : TempEnv) (id : Ident) {blk : Block}
    (hid : id = _va ∧ blk = sa ∨ id = _vb ∧ blk = sb) :
    doEvalExpr ge (env sa sb) t m (tlen id) = Mem.load .Mint64 m blk 32 := by
  rcases hid with ⟨rfl, e⟩ | ⟨rfl,e⟩ <;> subst blk <;> rfl

private theorem evalPre (m : Mem) (sa sb : Block) (t : TempEnv) (id : Ident) {blk : Block}
    (hid : id = _va ∧ blk = sa ∨ id = _vb ∧ blk = sb) :
    doEvalExpr ge (env sa sb) t m (tpre id) = Mem.load .Mint64 m blk 24 := by
  rcases hid with ⟨rfl, e⟩ | ⟨rfl,e⟩ <;> subst blk <;> rfl

private theorem wordTrue (m : Mem) (n : Nat) (hn : n < 2^64) :
    Cop.boolVal (wide n) tulong m = some (decide (n ≠ 0)) := by
  change some (!(Integers.Int64.repr (n : Int) == 0)) = _
  by_cases h : n = 0
  · subst n; rfl
  · have hword : Integers.Int64.repr (n : Int) ≠ 0 := by
      intro eq
      apply h
      rw [← toNatWide n hn, eq]
      rfl
    have hw : (Integers.Int64.repr (n : Int) == 0#64) = false :=
      beq_eq_false_iff_ne.mpr hword
    change some (!(Integers.Int64.repr (n : Int) == 0#64)) = _
    rw [hw, decide_eq_true h]
    rfl

private abbrev finalLength := left afterCore
private abbrev prePath := right afterCore
private abbrev kPre := Cont.Kseq prePath .Kstop
private abbrev finalGuard := right finalLength
private abbrev readFirstLen := left (left finalLength)
private abbrev lenAIsZero := right (left finalLength)

private theorem checkFirstLen (m : Mem) (sa sb : Block) (t : TempEnv) (n : Nat)
    (hn : n < 2^64) (ha : Mem.load .Mint64 m sa 32 = some (wide n)) :
    let t' := t.set _t'17 (wide n)
    Run (CS afterCore .Kstop sa sb t m)
      (CS (if n = 0 then yes lenAIsZero else no lenAIsZero)
        (.Kseq finalGuard kPre) sa sb t' m) := by
  dsimp only
  let k := Cont.Kseq finalGuard kPre
  let before := Cont.Kseq lenAIsZero k
  let t' := t.set _t'17 (wide n)
  have r0 : Run (CS afterCore .Kstop sa sb t m) (CS readFirstLen before sa sb t m) :=
    advance_sound (n := 3) rfl
  have er := (evalLen m sa sb t _va (Or.inl ⟨rfl,rfl⟩)).trans ha
  have r1 := setTemp m sa sb t before _t'17 _ _ er
  have r2 : Run (CS .Sskip before sa sb t' m) (CS lenAIsZero k sa sb t' m) :=
    advance_sound (n := 1) rfl
  let cond := Expr.Eunop .Onotbool (.Etempvar _t'17 tulong) tint
  have eval : doEvalExpr ge (env sa sb) t' m cond = some (Val.ofBool (decide (n = 0))) := by
    have h : doEvalExpr ge (env sa sb) t' m (.Etempvar _t'17 tulong) = some (wide n) := PTree.gss _ _ _
    rw [doEvalExpr, h]
    change Cop.semNotbool (wide n) tulong m = _
    rw [Cop.semNotbool, wordTrue m n hn]
    by_cases e : n = 0 <;> simp [e, Val.ofBool, Val.Vtrue, Val.Vfalse]
  have r3 := choose m sa sb t' k cond (yes lenAIsZero) (no lenAIsZero) (decide (n = 0)) eval rfl
  simpa only [decide_eq_true_eq] using r0.trans (r1.trans (r2.trans r3))


private theorem whenLong (m : Mem) (sa sb : Block) (t : TempEnv) (k : Cont)
    (id : Ident) (a b : Stmt) (n : Nat) (hn : n < 2^64) (h : t.get id = some (wide n)) :
    Run (CS (.Sifthenelse (.Etempvar id tulong) a b) k sa sb t m)
      (CS (if n = 0 then b else a) k sa sb t m) := by
  have eval : doEvalExpr ge (env sa sb) t m (.Etempvar id tulong) = some (wide n) := h
  apply Steps.one
  apply doStep_sound
  rw [doStep, eval]
  simp only [typeof, wordTrue m n hn, decide_eq_true_eq]
  by_cases hzero : n = 0 <;> simp [hzero]

private theorem notLong (m : Mem) (sa sb : Block) (t : TempEnv) (id : Ident)
    (n : Nat) (hn : n < 2^64) (h : t.get id = some (wide n)) :
    doEvalExpr ge (env sa sb) t m
      (.Ecast (.Eunop .Onotbool (.Etempvar id tulong) tint) tbool) =
      some (Val.ofBool (decide (n = 0))) := by
  have he : doEvalExpr ge (env sa sb) t m (.Etempvar id tulong) = some (wide n) := h
  simp only [doEvalExpr, h, typeof, Cop.semUnaryOperation, Cop.semNotbool, wordTrue m n hn]
  by_cases hzero : n = 0 <;> simp [hzero, Val.ofBool, Val.Vtrue, Val.Vfalse] <;> rfl

private def finalFlag (a b : Nat) : Bool := decide (a = 0 ∨ b = 0)

private theorem prepareFinal (m : Mem) (sa sb : Block) (t : TempEnv) (a b : Nat)
    (ha : a < 2^64) (hb : b < 2^64)
    (la : Mem.load .Mint64 m sa 32 = some (wide a))
    (lb : Mem.load .Mint64 m sb 32 = some (wide b)) :
    ∃ t',
      Run (CS afterCore .Kstop sa sb t m) (CS finalGuard kPre sa sb t' m) ∧
      t'.get _t'9 = some (Val.ofBool (finalFlag a b)) := by
  let k := Cont.Kseq finalGuard kPre
  let ta := t.set _t'17 (wide a)
  have start := checkFirstLen m sa sb t a ha la
  by_cases az : a = 0
  · rw [ite_eq_left az] at start
    have next : Run (CS (yes lenAIsZero) k sa sb ta m)
        (CS finalGuard kPre sa sb (ta.set _t'9 (Val.ofBool true)) m) :=
      advance_sound (n := 2) rfl
    refine ⟨_, start.trans next, ?_⟩
    simpa only [finalFlag, az, true_or, decide_true] using
      (PTree.gss _ (Val.ofBool true) ta)
  · rw [ite_eq_right az] at start
    let stmt := no lenAIsZero
    let kt := Cont.Kseq (right stmt) k
    let tb := ta.set _t'18 (wide b)
    let flag := Val.ofBool (decide (b = 0))
    have next : Run (CS stmt k sa sb ta m) (CS (left stmt) kt sa sb ta m) :=
      advance_sound (n := 1) rfl
    have load := (evalLen m sa sb ta _vb (Or.inr ⟨rfl, rfl⟩)).trans lb
    have afterLoad := setTemp m sa sb ta kt _t'18 _ _ load
    have frame : Run (CS .Sskip kt sa sb tb m) (CS (right stmt) k sa sb tb m) :=
      advance_sound (n := 1) rfl
    have afterCheck := setTemp m sa sb tb k _t'9 _ flag
      (notLong m sa sb tb _t'18 b hb (PTree.gss _ _ _))
    have endCheck : Run (CS .Sskip k sa sb (tb.set _t'9 flag) m)
        (CS finalGuard kPre sa sb (tb.set _t'9 flag) m) := advance_sound (n := 1) rfl
    refine ⟨_, start.trans (next.trans (afterLoad.trans (frame.trans
      (afterCheck.trans endCheck)))), ?_⟩
    simpa only [finalFlag, az, false_or] using (PTree.gss _ flag tb)

private theorem chooseFinal (m : Mem) (sa sb : Block) (t : TempEnv) (flag : Bool)
    (h : t.get _t'9 = some (Val.ofBool flag)) :
    Run (CS finalGuard kPre sa sb t m)
      (CS (if flag then yes finalGuard else .Sskip) kPre sa sb t m) :=
  choose m sa sb t kPre (.Etempvar _t'9 tint) (yes finalGuard) .Sskip flag h rfl

private theorem literalResult (m : Mem) (sa sb : Block) (t : TempEnv) (k : Cont)
    (val : BitVec 32) :
    let arg := Expr.Ecast (.Etempvar _t'8 tint) tint
    Run (CS (.Sset _t'8 arg) k sa sb (t.set _t'8 (.Vint val)) m)
      (CS .Sskip k sa sb ((t.set _t'8 (.Vint val)).set _t'8 (.Vint val)) m) := by
  apply setTemp
  have h : doEvalExpr ge (env sa sb) (t.set _t'8 (.Vint val)) m (.Etempvar _t'8 tint) =
      some (.Vint val) := PTree.gss _ _ _
  rw [doEvalExpr, h]
  rfl

private theorem emptyPrerelease (m mf : Mem) (sa sb : Block) (t : TempEnv)
    (a b : Nat) (ha : a < 2^64) (hb : b < 2^64)
    (la : Mem.load .Mint64 m sa 32 = some (wide a))
    (lb : Mem.load .Mint64 m sb 32 = some (wide b))
    (h : a = 0 ∨ b = 0)
    (hf : Mem.freeList m (blocksOfEnv ge.genv_cenv (env sa sb)) = some mf) :
    let result := if a ≠ 0 then Ordering.lt else if b ≠ 0 then .gt else .eq
    Run (CS afterCore .Kstop sa sb t m) (.Returnstate (code result) .Kstop mf) := by
  dsimp only
  obtain ⟨t', run, flag⟩ := prepareFinal m sa sb t a b ha hb la lb
  have flagTrue : t'.get _t'9 = some (Val.ofBool true) := by simpa [finalFlag, h] using flag
  let arm := yes finalGuard
  let k := Cont.Kseq (right arm) kPre
  let ka := Cont.Kseq (right (left arm)) k
  let ta := t'.set _t'15 (wide a)
  have entered := run.trans (chooseFinal m sa sb t' true flagTrue)
  have pre : Run (CS arm kPre sa sb t' m) (CS (left (left arm)) ka sa sb t' m) :=
    advance_sound (n := 2) rfl
  have load := (evalLen m sa sb t' _va (Or.inl ⟨rfl, rfl⟩)).trans la
  have after := setTemp m sa sb t' ka _t'15 _ _ load
  let nz := right (left arm)
  have next : Run (CS .Sskip ka sa sb ta m) (CS nz k sa sb ta m) :=
    advance_sound (n := 1) rfl
  have chooseA : Run (CS nz k sa sb ta m)
      (CS (if a = 0 then no nz else yes nz) k sa sb ta m) :=
    whenLong m sa sb ta k _t'15 (yes nz) (no nz) a ha (PTree.gss _ _ _)
  have prefixRun := entered.trans (pre.trans (after.trans (next.trans chooseA)))
  by_cases az : a = 0
  · rw [ite_eq_left az] at prefixRun
    rw [ite_eq_right (not_not_intro az)]
    let check := no nz
    let kb := Cont.Kseq (right check) k
    let tb := ta.set _t'16 (wide b)
    have s0 : Run (CS check k sa sb ta m) (CS (left check) kb sa sb ta m) :=
      advance_sound (n := 1) rfl
    have s1 := setTemp m sa sb ta kb _t'16 _ _
      ((evalLen m sa sb ta _vb (Or.inr ⟨rfl,rfl⟩)).trans lb)
    have s2 : Run (CS .Sskip kb sa sb tb m) (CS (right check) k sa sb tb m) :=
      advance_sound (n := 1) rfl
    let test := right check
    have s3 : Run (CS test k sa sb tb m)
        (CS (if b = 0 then no test else yes test) k sa sb tb m) :=
      whenLong m sa sb tb k _t'16 (yes test) (no test) b hb (PTree.gss _ _ _)
    have prefix2 := prefixRun.trans (s0.trans (s1.trans (s2.trans s3)))
    have finishCase (stmt : Stmt) (c : BitVec 32)
        (start : Run (CS stmt k sa sb tb m)
          (CS (right stmt) k sa sb (tb.set _t'8 (.Vint c)) m))
        (shape : right stmt = .Sset _t'8 (.Ecast (.Etempvar _t'8 tint) tint)) :
        Run (CS stmt k sa sb tb m) (.Returnstate (.Vint c) .Kstop mf) := by
      have step := literalResult m sa sb tb k c
      have done : Run (CS .Sskip k sa sb
          ((tb.set _t'8 (.Vint c)).set _t'8 (.Vint c)) m)
          (CS (right arm) kPre sa sb ((tb.set _t'8 (.Vint c)).set _t'8 (.Vint c)) m) :=
        advance_sound (n := 1) rfl
      rw [shape] at start
      exact start.trans (step.trans (done.trans
        (finish m mf _ _ _ _ _ (PTree.gss _ _ _) rfl hf)))
    by_cases bz : b = 0
    · rw [ite_eq_left bz] at prefix2
      rw [ite_eq_right (not_not_intro bz)]
      exact prefix2.trans (finishCase (no test) 0 (advance_sound (n := 3) rfl) rfl)
    · rw [ite_eq_right bz] at prefix2
      rw [ite_eq_left bz]
      exact prefix2.trans (finishCase (yes test) 1 (advance_sound (n := 3) rfl) rfl)
  · rw [ite_eq_right az] at prefixRun
    rw [ite_eq_left az]
    have step : Run (CS (yes nz) k sa sb ta m)
        (CS (right arm) kPre sa sb (ta.set _t'8 (.Vint (-1))) m) :=
      advance_sound (n := 2) rfl
    exact prefixRun.trans (step.trans (finish m mf _ _ _ _ _ (PTree.gss _ _ _) rfl hf))


private abbrev preExt := ExtFun.EF_external "prerelease_compare"
  (mksignature [.Xptr, .Xlong, .Xptr, .Xlong] .Xint cc_default)
private abbrev preTypes := [cstr,tulong,cstr,tulong]
private abbrev preFd := FunDef.External preExt preTypes tint cc_default
private abbrev firstPre := left (left prePath)
private abbrev restPre := right (left prePath)
private abbrev kPreCall := Cont.Kseq (right prePath) .Kstop

private abbrev preWord (n : Nat) := Val.Vlong (Integers.Int64.repr (n : Int))

/-- A parsed prerelease field is its original dot-separated byte span. -/
structure PreSpan (m : Mem) (out : Block) (ids : List (List Nat)) (b : Block) (o : Ptrofs) : Prop where
  lengthFits : (joinOn 46 ids).length < 2^64
  lengthZero : (joinOn 46 ids).length = 0 ↔ ids = []
  length : Mem.load .Mint64 m out 32 = some (preWord (joinOn 46 ids).length)
  addr : ids ≠ [] → Mem.load .Mint64 m out 24 = some (.Vptr b o)
  bytes : ids ≠ [] → Mem.loadbytes m b (Ptrofs.unsigned o) ((joinOn 46 ids).length : Int) =
    some (memBytes ((joinOn 46 ids).map UInt8.ofNat))
  octets : ∀ u ∈ joinOn 46 ids, u < 256

/-- Valid prerelease identifiers contain no dot. The end offset fits the
pointer width and the length fits signed `ptrdiff_t` on x86-64. -/
def PreInput (ids : List (List Nat)) (o : Ptrofs) : Prop :=
  (∀ id ∈ ids, identOk true id = true) ∧
    o.toNat + (joinOn 46 ids).length < 2^64 ∧ (joinOn 46 ids).length < 2^63

/-- The remaining comparison call consumes the two parsed spans and
returns the modeled identifier order without modifying memory. -/
def PrereleaseContract : Prop :=
  ∀ m sa sb x y ba bb oa ob,
    PreSpan m sa x ba oa → PreSpan m sb y bb ob → x ≠ [] → y ≠ [] →
    PreInput x oa → PreInput y ob →
    externalCall preExt ge.genv_genv.toSenv
      [.Vptr ba oa, preWord (joinOn 46 x).length, .Vptr bb ob, preWord (joinOn 46 y).length]
      m E0 (code (preCmp x y)) m

private theorem presentPrerelease (m mf : Mem) (sa sb ba bb : Block) (oa ob : Ptrofs)
    (t : TempEnv) (x y : List (List Nat))
    (ha : PreSpan m sa x ba oa) (hb : PreSpan m sb y bb ob)
    (hx : x ≠ []) (hy : y ≠ []) (ia : PreInput x oa) (ib : PreInput y ob)
    (contract : PrereleaseContract)
    (hf : Mem.freeList m (blocksOfEnv ge.genv_cenv (env sa sb)) = some mf) :
    Run (CS afterCore .Kstop sa sb t m) (.Returnstate (code (preCmp x y)) .Kstop mf) := by
  let a := (joinOn 46 x).length
  let b := (joinOn 46 y).length
  have az : a ≠ 0 := fun h => hx (ha.lengthZero.mp h)
  have bz : b ≠ 0 := fun h => hy (hb.lengthZero.mp h)
  obtain ⟨t', run, flag⟩ := prepareFinal m sa sb t a b ha.lengthFits hb.lengthFits ha.length hb.length
  have flagFalse : t'.get _t'9 = some (Val.ofBool false) := by
    simpa only [finalFlag, az, bz, or_self, decide_false] using flag
  let ta := t'.set _t'11 (.Vptr ba oa)
  let tb := ta.set _t'12 (preWord a)
  let tc := tb.set _t'13 (.Vptr bb ob)
  let td := tc.set _t'14 (preWord b)
  have sa0 := run.trans (chooseFinal m sa sb t' false flagFalse)
  have s0 : Run (CS .Sskip kPre sa sb t' m)
      (CS firstPre (.Kseq restPre kPreCall) sa sb t' m) := advance_sound (n := 3) rfl
  have s1 := setTemp m sa sb t' (.Kseq restPre kPreCall) _t'11 _ _
    ((evalPre m sa sb t' _va (Or.inl ⟨rfl,rfl⟩)).trans (ha.addr hx))
  have s2 : Run (CS .Sskip (.Kseq restPre kPreCall) sa sb ta m)
      (CS (left restPre) (.Kseq (right restPre) kPreCall) sa sb ta m) :=
    advance_sound (n := 2) rfl
  have s3 := setTemp m sa sb ta (.Kseq (right restPre) kPreCall) _t'12 _ _
    ((evalLen m sa sb ta _va (Or.inl ⟨rfl,rfl⟩)).trans ha.length)
  have s4 : Run (CS .Sskip (.Kseq (right restPre) kPreCall) sa sb tb m)
      (CS (left (right restPre)) (.Kseq (right (right restPre)) kPreCall) sa sb tb m) :=
    advance_sound (n := 2) rfl
  have s5 := setTemp m sa sb tb (.Kseq (right (right restPre)) kPreCall) _t'13 _ _
    ((evalPre m sa sb tb _vb (Or.inr ⟨rfl,rfl⟩)).trans (hb.addr hy))
  let pair := right (right restPre)
  have s6 : Run (CS .Sskip (.Kseq pair kPreCall) sa sb tc m)
      (CS (left pair) (.Kseq (right pair) kPreCall) sa sb tc m) :=
    advance_sound (n := 2) rfl
  have s7 := setTemp m sa sb tc (.Kseq (right pair) kPreCall) _t'14 _ _
    ((evalLen m sa sb tc _vb (Or.inr ⟨rfl,rfl⟩)).trans hb.length)
  have s8 : Run (CS .Sskip (.Kseq (right pair) kPreCall) sa sb td m)
      (CS (right pair) kPreCall sa sb td m) := advance_sound (n := 1) rfl
  let args := [.Vptr ba oa, preWord a, .Vptr bb ob, preWord b]
  let k := Cont.Kcall (some _t'10) f (env sa sb) td kPreCall
  have call : Run (CS (right pair) kPreCall sa sb td m) (.Callstate preFd args k m) := by
    let ty := Ty.Tfunction preTypes tint cc_default
    let fn := Expr.Evar _prerelease_compare ty
    let passed := [Expr.Etempvar _t'11 cstr, .Etempvar _t'12 tulong,
      .Etempvar _t'13 cstr, .Etempvar _t'14 tulong]
    have e1 : td.get _t'11 = some (.Vptr ba oa) :=
      (PTree.gso _ _ _ _ (by decide) : td.get _t'11 = tc.get _t'11).trans
      ((PTree.gso _ _ _ _ (by decide) : tc.get _t'11 = tb.get _t'11).trans
        ((PTree.gso _ _ _ _ (by decide) : tb.get _t'11 = ta.get _t'11).trans (PTree.gss _ _ _)))
    have e2 : td.get _t'12 = some (preWord a) :=
      (PTree.gso _ _ _ _ (by decide) : td.get _t'12 = tc.get _t'12).trans
      ((PTree.gso _ _ _ _ (by decide) : tc.get _t'12 = tb.get _t'12).trans (PTree.gss _ _ _))
    have e3 : td.get _t'13 = some (.Vptr bb ob) :=
      (PTree.gso _ _ _ _ (by decide) : td.get _t'13 = tc.get _t'13).trans (PTree.gss _ _ _)
    have e4 : td.get _t'14 = some (preWord b) := PTree.gss _ _ _
    have ea : doEvalExprlist ge (env sa sb) td m passed preTypes = some args := by
      simp only [passed, doEvalExprlist, doEvalExpr, typeof, e1, e2, e3, e4]
      rfl
    have ec : Cop.classifyFun (typeof fn) = .f preTypes tint cc_default := rfl
    have find : doEvalExpr ge (env sa sb) td m fn =
      some (Genv.symbolAddress ge.genv_genv _prerelease_compare 0) := rfl
    apply Steps.one
    apply doStep_sound
    change doStep ge (CS (.Scall (some _t'10) fn passed) kPreCall sa sb td m) = _
    simp only [doStep, ec, find, ea]
    rfl
  have result := extStep preExt preTypes tint k args m m _
    (contract m sa sb x y ba bb oa ob ha hb hx hy ia ib)
  have post : Run (.Returnstate (code (preCmp x y)) k m)
      (CS (right prePath) .Kstop sa sb (td.set _t'10 (code (preCmp x y))) m) :=
    advance_sound (n := 2) rfl
  have ret : Run (CS (right prePath) .Kstop sa sb (td.set _t'10 (code (preCmp x y))) m)
      (.Returnstate (code (preCmp x y)) .Kstop mf) := by
    cases h : preCmp x y <;> exact finish m mf _ _ _ _ _ (PTree.gss _ _ _) rfl hf
  exact sa0.trans (s0.trans (s1.trans (s2.trans (s3.trans (s4.trans (s5.trans
    (s6.trans (s7.trans (s8.trans (call.trans (result.trans (post.trans ret))))))))))))

/-- From the successful parser returns, the comparator implements the Lean
ordering. Only nonempty prerelease spans invoke the external comparison. -/
theorem validComparisonRefines (m mf : Mem) (ba bb sa sb : Block) (oa ob : Ptrofs)
    (ma na pa mb nb pb : Nat) (x y buildA buildB : List (List Nat))
    (ha : CoreFields m sa 0 [ma, na, pa]) (hb : CoreFields m sb 0 [mb, nb, pb])
    (baPre bbPre : Block) (oaPre obPre : Ptrofs)
    (hpa : PreSpan m sa x baPre oaPre) (hpb : PreSpan m sb y bbPre obPre)
    (ia : PreInput x oaPre) (ib : PreInput y obPre)
    (hf : Mem.freeList m (blocksOfEnv ge.genv_cenv (env sa sb)) = some mf)
    (hcmp : PrereleaseContract) :
    Run (.Returnstate (Val.ofBool true) (callB (.Vptr ba oa) (.Vptr bb ob) sa sb true) m)
      (.Returnstate (code (semverCompare (.valid ma na pa x buildA) (.valid mb nb pb y buildB)))
        .Kstop mf) := by
  rcases validCoreRefines m mf ba bb sa sb oa ob ma na pa mb nb pb ha hb hf with
    ⟨h, run⟩ | ⟨h, t, run⟩
  · cases ord : lex cmpNat [ma, na, pa] [mb, nb, pb] with
    | lt => simpa [semverCompare, ord] using run
    | eq => exact (h ord).elim
    | gt => simpa [semverCompare, ord] using run
  · have order : semverCompare (.valid ma na pa x buildA) (.valid mb nb pb y buildB) =
        preCmp x y := by simp only [semverCompare, h]
    rw [order]
    by_cases hx : x = []
    · have zero := hpa.lengthZero.mpr hx
      have step := emptyPrerelease m mf sa sb t _ _ hpa.lengthFits hpb.lengthFits
        hpa.length hpb.length (Or.inl zero) hf
      simpa [preCmp, hx, joinOn, hpb.lengthZero] using run.trans step
    · by_cases hy : y = []
      · have zero := hpb.lengthZero.mpr hy
        have step := emptyPrerelease m mf sa sb t _ _ hpa.lengthFits hpb.lengthFits
          hpa.length hpb.length (Or.inr zero) hf
        simpa [preCmp, hx, hy, zero, hpa.lengthZero] using run.trans step
      · exact run.trans (presentPrerelease m mf sa sb baPre bbPre oaPre obPre t x y
          hpa hpb hx hy ia ib hcmp hf)

#print axioms validComparisonRefines

end SemVerFallback
