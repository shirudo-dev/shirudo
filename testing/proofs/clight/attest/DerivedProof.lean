-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import attest_derived
import CStringSupport
import TerminationSupport
import Shirudo.AttestReplay

open CC ShirudoClight Attest_derived
open CC.Integers (Ptrofs)
open Shirudo.AttestReplay
open Shirudo.Events (Digest)

namespace DerivedProof

set_option maxRecDepth 32768
set_option maxHeartbeats 3000000

private abbrev ge := prog.globalenv
private abbrev f := f_verify_derived
private abbrev word (i : Nat) := Val.Vlong (BitVec.ofNat 64 i)
private abbrev structTy (id : Ident) := Ty.Tstruct id noattr
private abbrev ptrTy (id : Ident) := tptr (structTy id)
private abbrev off (o : Ptrofs) (n : CC.Z) := Ptrofs.add o (Ptrofs.repr n)
private abbrev readAt (m : Mem) (chunk : Chunk) (b : Block) (o : Ptrofs) (n : CC.Z) :=
  Mem.loadv chunk m (.Vptr b (off o n))

structure Layout where
  verifyBlock : Block
  verifyOfs : Ptrofs
  parseBlock : Block
  parseOfs : Ptrofs
  recordsBlock : Block
  recordsOfs : Ptrofs

private abbrev Layout.verifyPtr (a : Layout) := Val.Vptr a.verifyBlock a.verifyOfs
private abbrev Layout.parsePtr (a : Layout) := Val.Vptr a.parseBlock a.parseOfs
private abbrev Layout.recordsPtr (a : Layout) := Val.Vptr a.recordsBlock a.recordsOfs
private abbrev recordOfs (a : Layout) (i : Nat) :=
  Ptrofs.add a.recordsOfs (Ptrofs.mul (Ptrofs.repr 369) (Ptrofs.of_int64 (BitVec.ofNat 64 i)))

/-- The loads used by the loop and the bounded strings used by the reporter.
The attestation model supplies digest/flag pairs. The caller supplies the
original type and label bytes for each failed record separately. -/
structure Inputs (m : Mem) (a : Layout) (st : St)
    (recordText : Nat → List UInt8 × List UInt8) : Prop where
  verifyBound : a.verifyOfs.toNat + 48 ≤ 2^64
  parseBound : a.parseOfs.toNat + 23576 ≤ 2^64
  recordsBound : a.recordsOfs.toNat + 369 * st.recs.length ≤ 2^64
  parse : readAt m .Mint64 a.verifyBlock a.verifyOfs 40 = some a.parsePtr
  count : readAt m .Mint64 a.parseBlock a.parseOfs 23568 = some (word st.recs.length)
  records : readAt m .Mint64 a.parseBlock a.parseOfs 23560 = some a.recordsPtr
  derived : ∀ i entry, st.recs[i]? = some entry → 0 < i →
    readAt m .Mbool a.recordsBlock (recordOfs a i) 368 = some (Val.ofBool entry.2)
  strings : ∀ i d, st.recs[i]? = some (d, false) → 0 < i →
    (recordText i).1.length < 16 ∧ (recordText i).2.length < 320 ∧
      CStringAt m a.recordsBlock (Ptrofs.unsigned (off (recordOfs a i) 0)) (recordText i).1 ∧
      CStringAt m a.recordsBlock (Ptrofs.unsigned (off (recordOfs a i) 16)) (recordText i).2

private abbrev reportTypes := [ptrTy _reporter, tbool, tptr tuchar, tulong, tptr tuchar, tptr tuchar]
private abbrev reportExt := ExtFun.EF_external "report_derived_failure"
  (mksignature [.Xptr, .Xbool, .Xptr, .Xlong, .Xptr, .Xptr] .Xvoid cc_default)
private abbrev reportFd := FunDef.External reportExt reportTypes tvoid cc_default

/-- A report passes the reporter, false, the exported format, and the index,
type pointer and label pointer of the failed record. -/
def reportArgs (a : Layout) (i : Nat) : List Val :=
  [.Vptr a.verifyBlock (off a.verifyOfs 0), Val.ofBool false,
    Genv.symbolAddress ge.genv_genv ___stringlit_1 0, word i,
    .Vptr a.recordsBlock (off (recordOfs a i) 0),
    .Vptr a.recordsBlock (off (recordOfs a i) 16)]

/-- A successful adapter call preserves every input load and the original
string bytes for the remaining calls. -/
def ReporterContract (a : Layout) (st : St) (recordText : Nat → List UInt8 × List UInt8) : Prop :=
  ∀ m i d, Inputs m a st recordText → st.recs[i]? = some (d, false) → 0 < i →
    ∃ after, Inputs after a st recordText ∧
      externalCall reportExt ge.genv_genv.toSenv (reportArgs a i) m E0 .Vundef after

/-- External calls with a name can be observed at their Clight call states.
CLean's own trace stays silent under the reporting contract. -/
private def observe : State → List (ExtFun × List Val)
  | .Callstate (.External (.EF_external name sig) _ _ _) args _ _ =>
    [(.EF_external name sig, args)]
  | _ => []

/-- A silent Clight execution with the ordered arguments of its external calls. -/
inductive ReportingRun : State → State → List (ExtFun × List Val) → Prop
  | refl (s) : ReportingRun s s []
  | step {s mid dst calls} (h : Step2 ge s E0 mid) (rest : ReportingRun mid dst calls) :
    ReportingRun s dst (observe s ++ calls)

private theorem ReportingRun.trans {s mid dst cs ds}
    (h : ReportingRun s mid cs) (tail : ReportingRun mid dst ds) :
    ReportingRun s dst (cs ++ ds) := by
  induction h with
  | refl => exact tail
  | step step _ ih => simpa only [List.append_assoc] using ReportingRun.step step (ih tail)

private theorem quietStep {s dst} (h : doStep ge s = some (E0, dst)) :
    observe s = [] := by
  cases s with
  | Callstate fd args k m =>
    cases fd with
    | Internal => rfl
    | External ef tys ty cc =>
      cases ef <;> try rfl
      simp [doStep, doExternalCall] at h
  | _ => rfl

private theorem quiet {n s dst} (h : advance ge n s = some dst) : ReportingRun s dst [] := by
  induction n generalizing s with
  | zero =>
    have hs : s = dst := Option.some.inj h
    exact hs ▸ .refl s
  | succ n ih =>
    cases he : doStep ge s with
    | none => simp [advance, he] at h
    | some p =>
      obtain ⟨tr, next⟩ := p
      cases tr with
      | nil =>
        have run := ReportingRun.step (doStep_sound ge s _ _ he)
          (ih (by simpa [advance, he] using h))
        simpa only [quietStep he, List.nil_append] using run
      | cons => simp [advance, he] at h

private theorem ReportingRun.quiet_trans {s mid dst calls}
    (run : ReportingRun s mid []) (tail : ReportingRun mid dst calls) :
    ReportingRun s dst calls := run.trans tail

private def left (s : Stmt) : Stmt :=
  match s with | .Ssequence a _ => a | _ => .Sskip

private def right (s : Stmt) : Stmt :=
  match s with | .Ssequence _ b => b | _ => .Sskip

private def loopPart (s : Stmt) (body : Bool) : Stmt :=
  match s with | .Sloop a b => if body then a else b | _ => .Sskip

private def thenPart (s : Stmt) : Stmt :=
  match s with | .Sifthenelse _ a _ => a | _ => .Sskip

private abbrev loop := right (right f.fn_body)
private abbrev body := loopPart loop true
private abbrev increment := loopPart loop false
private abbrev guard := right (left body)
private abbrev scan := right body
private abbrev readFlag := left (right scan)
private abbrev flagCheck := right (right scan)
private abbrev reportBody := thenPart flagCheck
private abbrev reportCall := right (right reportBody)
private abbrev loopK := Cont.Kloop1 body increment .Kstop
private abbrev nextK := Cont.Kloop2 body increment .Kstop

private abbrev S (s : Stmt) (k : Cont) (t : TempEnv) (m : Mem) :=
  State.State f s k emptyEnv t m

def start (m : Mem) (a : Layout) : State :=
  .Callstate (.Internal f) [a.verifyPtr] .Kstop m

private abbrev indexExpr := Expr.Etempvar _i tulong
private abbrev field (reg owner member : Ident) (ty : Ty) : Expr :=
  .Efield (.Ederef (.Etempvar reg (ptrTy owner)) (structTy owner)) member ty

private theorem setTemp {id e k t m v}
    (ev : doEvalExpr ge emptyEnv t m e = some v) :
    ReportingRun (S (.Sset id e) k t m) (S .Sskip k (t.set id v) m) [] :=
  quiet (n := 1) (by
    simp only [advance, doStep, ev]
    rfl)

private theorem fieldEval (m : Mem) (t : TempEnv) (reg owner id : Ident) (ty : Ty)
    (b : Block) (o : Ptrofs) (delta : CC.Z)
    (hreg : t.get reg = some (.Vptr b o))
    (layout : lvalOfField ge (structTy owner) id (.Vptr b o) = some (b, off o delta, .Full)) :
    doEvalExpr ge emptyEnv t m (field reg owner id ty) =
      doDerefLoc ty m b (off o delta) .Full := by
  have hval : doEvalExpr ge emptyEnv t m (.Ederef
      (.Etempvar reg (ptrTy owner)) (structTy owner)) = some (.Vptr b o) := by
    simp only [doEvalExpr, hreg]
    rfl
  rw [doEvalExpr, hval]
  simp only [typeof, layout]

private theorem enterLoop (m : Mem) (a : Layout) (st : St) (txt)
    (hm : Inputs m a st txt) :
    ∃ t, ReportingRun (start m a) (S loop .Kstop t m) [] ∧
      t.get _v = some a.verifyPtr ∧ t.get _p = some a.parsePtr ∧ t.get _i = some (word 1) := by
  let t := (createUndefTemps f.fn_temps).set _v a.verifyPtr
  let k := Cont.Kseq (right f.fn_body) .Kstop
  have prep : ReportingRun (start m a) (S (left f.fn_body) k t m) [] := quiet (n := 2) rfl
  have ev := (fieldEval m t _v _verify _p (ptrTy _parse) a.verifyBlock a.verifyOfs
    40 rfl rfl).trans hm.parse
  have read : ReportingRun (S (left f.fn_body) k t m)
      (S .Sskip k (t.set _p a.parsePtr) m) [] := setTemp ev
  let t' := t.set _p a.parsePtr
  have init : ReportingRun (S .Sskip k t' m) (S loop .Kstop (t'.set _i (word 1)) m) [] :=
    quiet (n := 4) rfl
  exact ⟨t'.set _i (word 1), prep.quiet_trans (read.quiet_trans init), rfl, rfl, rfl⟩

private structure LoopTemps (a : Layout) (i : Nat) (t : TempEnv) : Prop where
  verify : t.get _v = some a.verifyPtr
  parsed : t.get _p = some a.parsePtr
  index : t.get _i = some (word i)

private theorem LoopTemps.setOther {a i t} (h : LoopTemps a i t) (id : Ident) (v : Val)
    (hv : _v ≠ id) (hp : _p ≠ id) (hi : _i ≠ id) : LoopTemps a i (t.set id v) :=
  ⟨(PTree.gso _ _ _ _ hv.symm).trans h.verify, (PTree.gso _ _ _ _ hp.symm).trans h.parsed,
    (PTree.gso _ _ _ _ hi.symm).trans h.index⟩

private theorem branch {m t k yes no e} (ok : Bool)
    (ev : doEvalExpr ge emptyEnv t m e = some (Val.ofBool ok)) (ty : typeof e = tint) :
    ReportingRun (S (.Sifthenelse e yes no) k t m)
      (S (if ok then yes else no) k t m) [] := by
  have test : Cop.boolVal (Val.ofBool ok) (typeof e) m = some ok := by
    rw [ty]
    cases ok <;> rfl
  apply quiet (n := 1)
  simp only [advance, doStep, ev, test]
  rfl

private theorem checkCount (m : Mem) (a : Layout) (st : St) (txt) (i : Nat) (t : TempEnv)
    (hm : Inputs m a st txt) (ht : LoopTemps a i t)
    (hi : i < 2^64) (hn : st.recs.length < 2^64) :
    let t' := t.set _t'5 (word st.recs.length)
    ReportingRun (S loop .Kstop t m)
      (S (if i < st.recs.length then .Sskip else .Sbreak) (.Kseq scan loopK) t' m) [] ∧
      LoopTemps a i t' := by
  dsimp only
  let k := Cont.Kseq scan loopK
  let t' := t.set _t'5 (word st.recs.length)
  let e := field _p _parse _n_recs tulong
  have prep : ReportingRun (S loop .Kstop t m) (S (.Sset _t'5 e) (.Kseq guard k) t m) [] :=
    quiet (n := 3) rfl
  have ev := (fieldEval m t _p _parse _n_recs tulong a.parseBlock a.parseOfs
    23568 ht.parsed rfl).trans hm.count
  have rd := setTemp (id := _t'5) (k := .Kseq guard k) ev
  have next : ReportingRun (S .Sskip (.Kseq guard k) t' m) (S guard k t' m) [] := quiet (n := 1) rfl
  have ht' : LoopTemps a i t' := ht.setOther _ _ (by decide) (by decide) (by decide)
  let cmp := Expr.Ebinop .Olt indexExpr (.Etempvar _t'5 tulong) tint
  have ei : doEvalExpr ge emptyEnv t' m indexExpr = some (word i) := ht'.index
  have en : doEvalExpr ge emptyEnv t' m (.Etempvar _t'5 tulong) = some (word st.recs.length) :=
    PTree.gss _ _ _
  have test : doEvalExpr ge emptyEnv t' m cmp = some (Val.ofBool (decide (i < st.recs.length))) := by
    rw [doEvalExpr, ei, en]
    change some (Val.ofBool (decide ((BitVec.ofNat 64 i).toNat <
      (BitVec.ofNat 64 st.recs.length).toNat))) = _
    rw [BitVec.toNat_ofNat, Nat.mod_eq_of_lt hi, BitVec.toNat_ofNat, Nat.mod_eq_of_lt hn]
  refine ⟨prep.quiet_trans (rd.quiet_trans (next.quiet_trans ?_)), ht'⟩
  change ReportingRun (S (.Sifthenelse cmp .Sskip .Sbreak) k t' m)
    (S (if i < st.recs.length then .Sskip else .Sbreak) k t' m) []
  simpa only [decide_eq_true_eq] using branch (k := k) (yes := .Sskip) (no := .Sbreak) _ test rfl

private abbrev recsExpr := field _p _parse _recs (ptrTy _record)

private theorem loadRecords {m a st txt i t} (hm : Inputs m a st txt) (ht : LoopTemps a i t) :
    doEvalExpr ge emptyEnv t m recsExpr = some a.recordsPtr :=
  (fieldEval m t _p _parse _recs (ptrTy _record) a.parseBlock a.parseOfs
    23560 ht.parsed rfl).trans hm.records

private abbrev recordField (reg member : Ident) (ty : Ty) : Expr :=
  .Efield (.Ederef (.Ebinop .Oadd (.Etempvar reg (ptrTy _record)) indexExpr (ptrTy _record))
    (structTy _record)) member ty

private theorem recordFieldEval (m : Mem) (a : Layout) (i : Nat) (t : TempEnv) (reg member : Ident)
    (ty : Ty) (delta : CC.Z) (hi : t.get _i = some (word i))
    (hb : t.get reg = some a.recordsPtr)
    (layout : lvalOfField ge (structTy _record) member (.Vptr a.recordsBlock (recordOfs a i)) =
      some (a.recordsBlock, off (recordOfs a i) delta, .Full)) :
    doEvalExpr ge emptyEnv t m (recordField reg member ty) =
      doDerefLoc ty m a.recordsBlock (off (recordOfs a i) delta) .Full := by
  let addr := Expr.Ebinop .Oadd (.Etempvar reg (ptrTy _record)) indexExpr (ptrTy _record)
  have eb : doEvalExpr ge emptyEnv t m (.Etempvar reg (ptrTy _record)) = some a.recordsPtr := hb
  have ei : doEvalExpr ge emptyEnv t m indexExpr = some (word i) := hi
  have ea : doEvalExpr ge emptyEnv t m addr = some (.Vptr a.recordsBlock (recordOfs a i)) := by
    rw [doEvalExpr, eb, ei]
    rfl
  have ed : doEvalExpr ge emptyEnv t m (.Ederef addr (structTy _record)) =
      some (.Vptr a.recordsBlock (recordOfs a i)) := by
    rw [doEvalExpr, ea]
    rfl
  rw [doEvalExpr, ed]
  simp only [typeof, layout]

private theorem checkFlag (m : Mem) (a : Layout) (st : St) (txt) (i : Nat) (t : TempEnv)
    (entry : Digest × Bool) (hm : Inputs m a st txt) (ht : LoopTemps a i t)
    (hi : 0 < i) (hentry : st.recs[i]? = some entry) :
    ∃ t', ReportingRun (S .Sskip (.Kseq scan loopK) t m)
      (S (if entry.2 then .Sskip else reportBody) loopK t' m) [] ∧ LoopTemps a i t' := by
  let k := Cont.Kseq (right scan) loopK
  let k' := Cont.Kseq flagCheck loopK
  let t' := t.set _t'1 a.recordsPtr
  let t'' := t'.set _t'2 (Val.ofBool entry.2)
  have prep : ReportingRun (S .Sskip (.Kseq scan loopK) t m)
      (S (.Sset _t'1 recsExpr) k t m) [] := quiet (n := 2) rfl
  have rd := setTemp (id := _t'1) (k := k) (loadRecords hm ht)
  have next : ReportingRun (S .Sskip k t' m) (S readFlag k' t' m) [] := quiet (n := 2) rfl
  have ht' : LoopTemps a i t' := ht.setOther _ _ (by decide) (by decide) (by decide)
  let fld := recordField _t'1 _derived tbool
  have ev := (recordFieldEval m a i t' _t'1 _derived tbool 368 ht'.index
    (PTree.gss _ _ _) rfl).trans (hm.derived i entry hentry hi)
  have flag : ReportingRun (S readFlag k' t' m) (S .Sskip k' t'' m) [] := setTemp ev
  have test : ReportingRun (S .Sskip k' t'' m) (S flagCheck loopK t'' m) [] := quiet (n := 1) rfl
  let notFlag := Expr.Eunop .Onotbool (.Etempvar _t'2 tbool) tint
  have value : doEvalExpr ge emptyEnv t'' m (.Etempvar _t'2 tbool) = some (Val.ofBool entry.2) :=
    PTree.gss _ _ _
  have cond : doEvalExpr ge emptyEnv t'' m notFlag = some (Val.ofBool (!entry.2)) := by
    rw [doEvalExpr, value]
    cases entry.2 <;> rfl
  have choose := branch (k := loopK) (yes := reportBody) (no := .Sskip) _ cond rfl
  refine ⟨t'', prep.quiet_trans (rd.quiet_trans (next.quiet_trans
    (flag.quiet_trans (test.quiet_trans ?_)))), ht'.setOther _ _ (by decide) (by decide) (by decide)⟩
  change ReportingRun (S (.Sifthenelse notFlag reportBody .Sskip) loopK t'' m)
    (S (if entry.2 then .Sskip else reportBody) loopK t'' m) []
  cases h : entry.2 <;> rw [h] at choose <;> exact choose

private theorem nextIteration (m : Mem) (a : Layout) (i : Nat) (t : TempEnv)
    (ht : LoopTemps a i t) :
    ∃ t', ReportingRun (S .Sskip loopK t m) (S loop .Kstop t' m) [] ∧
      LoopTemps a (i + 1) t' := by
  let t' := t.set _i (word (i + 1))
  have prep : ReportingRun (S .Sskip loopK t m) (S increment nextK t m) [] := quiet (n := 1) rfl
  let sum := Expr.Ebinop .Oadd indexExpr (.Econst_int (Integers.Int.repr 1) tint) tulong
  have ei : doEvalExpr ge emptyEnv t m indexExpr = some (word i) := ht.index
  have ev : doEvalExpr ge emptyEnv t m sum = some (word (i + 1)) := by
    rw [doEvalExpr, ei]
    change some (Val.Vlong (BitVec.ofNat 64 i + 1)) = some (Val.Vlong (BitVec.ofNat 64 (i + 1)))
    rw [BitVec.ofNat_add]
    rfl
  have set : ReportingRun (S increment nextK t m) (S .Sskip nextK t' m) [] := setTemp ev
  have next : ReportingRun (S .Sskip nextK t' m) (S loop .Kstop t' m) [] := quiet (n := 1) rfl
  exact ⟨t', prep.quiet_trans (set.quiet_trans next),
    ⟨(PTree.gso _ _ _ _ (by decide)).trans ht.verify,
     (PTree.gso _ _ _ _ (by decide)).trans ht.parsed, PTree.gss _ _ _⟩⟩

private theorem enterReport (m : Mem) (a : Layout) (st : St) (txt) (i : Nat) (t : TempEnv)
    (hm : Inputs m a st txt) (ht : LoopTemps a i t) :
    ∃ t', ReportingRun (S reportBody loopK t m)
      (.Callstate reportFd (reportArgs a i) (.Kcall none f emptyEnv t' loopK) m) [] ∧
      LoopTemps a i t' := by
  let k := Cont.Kseq (right reportBody) loopK
  let k' := Cont.Kseq reportCall loopK
  let t₁ := t.set _t'3 a.recordsPtr
  let t₂ := t₁.set _t'4 a.recordsPtr
  have ht₁ : LoopTemps a i t₁ := ht.setOther _ _ (by decide) (by decide) (by decide)
  have ht₂ : LoopTemps a i t₂ := ht₁.setOther _ _ (by decide) (by decide) (by decide)
  have prep : ReportingRun (S reportBody loopK t m) (S (.Sset _t'3 recsExpr) k t m) [] :=
    quiet (n := 1) rfl
  have readType := setTemp (id := _t'3) (k := k) (loadRecords hm ht)
  have next : ReportingRun (S .Sskip k t₁ m) (S (.Sset _t'4 recsExpr) k' t₁ m) [] :=
    quiet (n := 2) rfl
  have readLabel := setTemp (id := _t'4) (k := k') (loadRecords hm ht₁)
  have ready : ReportingRun (S .Sskip k' t₂ m) (S reportCall loopK t₂ m) [] :=
    quiet (n := 1) rfl
  let rep := Expr.Eaddrof (field _v _verify _rep (structTy _reporter)) (ptrTy _reporter)
  let fmt := Expr.Evar ___stringlit_1 (tarray tuchar 67)
  let type := recordField _t'3 _type (tarray tuchar 16)
  let label := recordField _t'4 _label (tarray tuchar 320)
  have er : doEvalExpr ge emptyEnv t₂ m rep = some (.Vptr a.verifyBlock (off a.verifyOfs 0)) := by
    simp only [rep, doEvalExpr, doEvalLvalue, ht₂.verify]
    rfl
  have ei : doEvalExpr ge emptyEnv t₂ m indexExpr = some (word i) := ht₂.index
  have et : doEvalExpr ge emptyEnv t₂ m type =
      some (.Vptr a.recordsBlock (off (recordOfs a i) 0)) :=
    recordFieldEval m a i t₂ _t'3 _type _ 0 ht₂.index
      ((PTree.gso _ _ _ _ (by decide)).trans (PTree.gss _ _ _)) rfl
  have el : doEvalExpr ge emptyEnv t₂ m label =
      some (.Vptr a.recordsBlock (off (recordOfs a i) 16)) :=
    recordFieldEval m a i t₂ _t'4 _label _ 16 ht₂.index (PTree.gss _ _ _) rfl
  let args := [rep, Expr.Econst_int (Integers.Int.repr 0) tint, fmt, indexExpr, type, label]
  have ev : doEvalExprlist ge emptyEnv t₂ m args reportTypes = some (reportArgs a i) := by
    simp only [args, doEvalExprlist, er, ei, et, el, typeof]
    rfl
  let fn := Expr.Evar _report_derived_failure (Ty.Tfunction reportTypes tvoid cc_default)
  have ef : doEvalExpr ge emptyEnv t₂ m fn =
      some (Genv.symbolAddress ge.genv_genv _report_derived_failure 0) := rfl
  have cls : Cop.classifyFun (typeof fn) = .f reportTypes tvoid cc_default := rfl
  have call : ReportingRun (S reportCall loopK t₂ m)
      (.Callstate reportFd (reportArgs a i) (.Kcall none f emptyEnv t₂ loopK) m) [] := by
    apply quiet (n := 1)
    change advance ge 1 (S (.Scall none fn args) loopK t₂ m) = _
    simp only [advance, doStep, ef, cls, ev]
    rfl
  exact ⟨t₂, prep.quiet_trans (readType.quiet_trans (next.quiet_trans
    (readLabel.quiet_trans (ready.quiet_trans call)))), ht₂⟩

private theorem reportFailure (m : Mem) (a : Layout) (st : St) (txt) (i : Nat) (t : TempEnv)
    (d : Digest) (hm : Inputs m a st txt) (ht : LoopTemps a i t) (hi : 0 < i)
    (entry : st.recs[i]? = some (d, false)) (report : ReporterContract a st txt) :
    ∃ after t', ReportingRun (S reportBody loopK t m) (S .Sskip loopK t' after)
        [(reportExt, reportArgs a i)] ∧ Inputs after a st txt ∧ LoopTemps a i t' := by
  obtain ⟨t', enter, ht'⟩ := enterReport m a st txt i t hm ht
  obtain ⟨after, hm', call⟩ := report m i d hm entry hi
  let k := Cont.Kcall none f emptyEnv t' loopK
  have ret : ReportingRun (.Returnstate .Vundef k after) (S .Sskip loopK t' after) [] :=
    quiet (n := 1) rfl
  have step : Step2 ge (.Callstate reportFd (reportArgs a i) k m) E0
      (.Returnstate .Vundef k after) :=
    Step.external_function _ _ _ _ _ _ _ _ _ _ call
  exact ⟨after, t', enter.quiet_trans (.step step ret), hm', ht'⟩

/-- The report sequence is the original indices of the failed records,
with their arguments, in input order. -/
def failureReports (a : Layout) (first : Nat) (records : List (Digest × Bool)) :
    List (ExtFun × List Val) :=
  (records.zipIdx first).filterMap fun (entry, i) =>
    if entry.2 then none else some (reportExt, reportArgs a i)

private theorem failureReports_cons (a : Layout) (i : Nat) (entry : Digest × Bool)
    (rest : List (Digest × Bool)) :
    failureReports a i (entry :: rest) =
      if entry.2 then failureReports a (i + 1) rest
      else (reportExt, reportArgs a i) :: failureReports a (i + 1) rest := by
  cases h : entry.2 <;> simp only [failureReports, List.zipIdx_cons, List.filterMap_cons, h] <;> rfl

private theorem reportsEmpty (a : Layout) (first : Nat) (records : List (Digest × Bool)) :
    failureReports a first records = [] ↔ ∀ entry ∈ records, entry.2 = true := by
  induction records generalizing first with
  | nil => simp [failureReports]
  | cons entry rest ih =>
    rw [failureReports_cons]
    cases h : entry.2 <;> simp [h, ih]

private theorem runLoop (a : Layout) (st : St) (txt) (report : ReporterContract a st txt)
    (bound : st.recs.length ≤ recordsMax) (entries : List (Digest × Bool)) (i : Nat)
    (suffix : st.recs.drop i = entries) (hi : 0 < i) (hi' : i ≤ max 1 st.recs.length)
    (t : TempEnv) (m : Mem) (hm : Inputs m a st txt) (ht : LoopTemps a i t) :
    ∃ after, ReportingRun (S loop .Kstop t m) (.Returnstate .Vundef .Kstop after)
      (failureReports a i entries) ∧ Inputs after a st txt := by
  have hn64 : st.recs.length < 2^64 := by
    unfold recordsMax at bound
    omega
  have hi64 : i < 2^64 := by omega
  obtain ⟨guardRun, guardTemps⟩ := checkCount m a st txt i t hm ht hi64 hn64
  let t' := t.set _t'5 (word st.recs.length)
  have remaining := congrArg List.length suffix
  rw [List.length_drop] at remaining
  cases entries with
  | nil =>
    have stop : ¬ i < st.recs.length := by simp only [List.length_nil] at remaining; omega
    rw [ite_eq_right stop] at guardRun
    have exit : ReportingRun (S .Sbreak (.Kseq scan loopK) t' m)
        (.Returnstate .Vundef .Kstop m) [] := quiet (n := 3) rfl
    exact ⟨m, guardRun.quiet_trans exit, hm⟩
  | cons entry rest =>
    have more : i < st.recs.length := by simp only [List.length_cons] at remaining; omega
    rw [ite_eq_left more] at guardRun
    have current : st.recs[i]? = some entry := by
      have first : (st.recs.drop i)[0]? = some entry := by rw [suffix]; rfl
      simpa only [List.getElem?_drop, Nat.add_zero] using first
    have later : st.recs.drop (i + 1) = rest := by
      rw [← List.drop_drop, suffix]
      rfl
    obtain ⟨flagTemps, flag, hflagTemps⟩ :=
      checkFlag m a st txt i t' entry hm guardTemps hi current
    have continueRun {mf tf calls}
        (toEnd : ReportingRun (S loop .Kstop t m) (S .Sskip loopK tf mf) calls)
        (hmem : Inputs mf a st txt) (htf : LoopTemps a i tf) :
        ∃ after, ReportingRun (S loop .Kstop t m) (.Returnstate .Vundef .Kstop after)
          (calls ++ failureReports a (i + 1) rest) ∧ Inputs after a st txt := by
      obtain ⟨nextTemps, next, hnextTemps⟩ := nextIteration mf a i tf htf
      obtain ⟨after, tail, hafter⟩ := runLoop a st txt report bound rest (i + 1) later
        (by omega) (by omega) nextTemps mf hmem hnextTemps
      exact ⟨after, toEnd.trans (next.quiet_trans tail), hafter⟩
    obtain ⟨digest, derived⟩ := entry
    cases derived with
    | true =>
      simpa only [failureReports_cons, ite_true, List.nil_append]
        using continueRun (guardRun.quiet_trans flag) hm hflagTemps
    | false =>
      obtain ⟨after, reportTemps, didReport, afterInputs, hreportTemps⟩ :=
        reportFailure m a st txt i flagTemps digest hm hflagTemps hi current report
      simpa only [failureReports_cons, Bool.false_eq_true, ite_false, List.singleton_append] using
        continueRun ((guardRun.quiet_trans flag).quiet_trans didReport) afterInputs hreportTemps
termination_by structural entries

private theorem ReportingRun.unique {s final calls} (run : ReportingRun s final calls)
    (terminal : ∀ tr next, ¬ Step2 ge final tr next) :
    ∀ {final' calls'}, ReportingRun s final' calls' →
      (∀ tr next, ¬ Step2 ge final' tr next) → final' = final ∧ calls' = calls := by
  induction run with
  | refl =>
    intro final' calls' other terminal'
    cases other with
    | refl => exact ⟨rfl, rfl⟩
    | step step _ => exact (terminal _ _ step).elim
  | step step _ ih =>
    intro final' calls' other terminal'
    cases other with
    | refl =>
      exact (terminal' _ _ step).elim
    | step next tail =>
      obtain ⟨_, same⟩ := step_determ (entryDeterm_functionEntry2 ge)
        (program_symbolsInjective prog) step next
      cases same rfl
      obtain ⟨hf, hc⟩ := ih terminal tail terminal'
      exact ⟨hf, by rw [hc]⟩

/-- Starting at index 1, the complete Clight run reports exactly the
records whose derivation flags are false. -/
theorem verifyDerivedRefines (m : Mem) (a : Layout) (st : St) (txt)
    (hm : Inputs m a st txt) (bound : st.recs.length ≤ recordsMax)
    (report : ReporterContract a st txt) :
    ∃ after, Inputs after a st txt ∧
      ∀ final calls, ReportingRun (start m a) (.Returnstate .Vundef .Kstop final) calls ↔
        final = after ∧ calls = failureReports a 1 st.recs.tail := by
  obtain ⟨t, enter, hv, hp, hi⟩ := enterLoop m a st txt hm
  obtain ⟨after, finish, hafter⟩ :=
    runLoop a st txt report bound st.recs.tail 1 (by cases st.recs <;> rfl)
      (by decide) (Nat.le_max_left _ _) t m hm ⟨hv, hp, hi⟩
  have run := enter.quiet_trans finish
  refine ⟨after, hafter, ?_⟩
  intro final calls
  constructor
  · intro other
    obtain ⟨hf, hc⟩ := run.unique (return_stops ge _ _) other (return_stops ge _ _)
    cases hf
    exact ⟨rfl, hc⟩
  · rintro ⟨rfl, rfl⟩
    exact run

/-- The check passes exactly when the run returns without a failure
report, which is the derived predicate in `AttestReplay.Passes`. -/
theorem verifyDerivedPasses (m : Mem) (a : Layout) (st : St) (txt)
    (hm : Inputs m a st txt) (bound : st.recs.length ≤ recordsMax)
    (report : ReporterContract a st txt) :
    (∃ final, ReportingRun (start m a) (.Returnstate .Vundef .Kstop final) []) ↔
      ∀ entry ∈ st.recs.tail, entry.2 = true := by
  obtain ⟨after, _, run⟩ := verifyDerivedRefines m a st txt hm bound report
  rw [← reportsEmpty a 1 st.recs.tail]
  constructor
  · rintro ⟨final, done⟩
    exact ((run final []).mp done).2.symm
  · intro noFailures
    exact ⟨after, (run after []).mpr ⟨rfl, noFailures.symm⟩⟩

#print axioms verifyDerivedRefines
#print axioms verifyDerivedPasses

end DerivedProof
