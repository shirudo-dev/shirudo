-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import ReplayLoop

open CC Attest_replay ShirudoClight Shirudo.AttestReplay
open CC.Integers (Ptrofs)
open Shirudo.Events (Digest fold)

namespace AttestReplayProof

set_option maxRecDepth 32768
set_option maxHeartbeats 3000000

private abbrev compareGuard := lhs (lhs replayReport)
private abbrev plural := rhs (lhs replayReport)
private abbrev emit := rhs replayReport
private abbrev pluralK := Cont.Kseq emit .Kstop
private abbrev fmt := ___stringlit_3

private abbrev tailArg (n : Nat) := if n = 1 then sym ___stringlit_2 else sym ___stringlit_1

private abbrev reportExtra (n : Nat) : List Val := [.Vlong (idx n), tailArg n]

private theorem compareOrFail (m : Mem) (chain v p : Block) (vo po : Ptrofs)
    (t : TempEnv) (n : Nat) (replayed : Bool) (d certified : Digest)
    (regs : LoopRegs t v p vo po n replayed) (stack : ReplayStack m chain d)
    (reg : digestAt m v (off vo 1842) certified) (compare : CompareContract) :
    ∃ t', Run (RS replayReport .Kstop chain t m) (RS plural pluralK chain t' m) ∧
      t'.get _v = some (.Vptr v vo) ∧ t'.get _p = some (.Vptr p po) ∧
      t'.get _t'2 = some (Val.ofBool (replayed && digestEq d certified)) := by
  let k := Cont.Kseq plural pluralK
  let exp := Expr.Etempvar _replayed tbool
  have eval : doEvalExpr ge (byteStack _chain chain) t m exp =
      some (Val.ofBool replayed) := regs.replayed
  have first : advance ge 2 (RS replayReport .Kstop chain t m) =
      some (RS compareGuard k chain t m) := rfl
  cases replayed with
  | false =>
    let tf := t.set _t'2 (Val.ofBool false)
    have choice : advance ge 3 (RS compareGuard k chain t m) =
        some (RS plural pluralK chain tf m) := by
      change advance ge 3 (RS (.Sifthenelse exp (yes compareGuard)
        (.Sset _t'2 (.Econst_int 0 tint))) k chain t m) = _
      rw [advance, doStep, eval]
      rfl
    exact ⟨tf, (advance_sound first).trans (advance_sound choice),
      (PTree.gso _ _ _ _ (by decide)).trans regs.verify,
      (PTree.gso _ _ _ _ (by decide)).trans regs.parse, PTree.gss _ _ _⟩
  | true =>
    let compareThenSet := yes compareGuard
    let kc := Cont.Kcall (some _t'3) replayFn (byteStack _chain chain) t
      (.Kseq (rhs compareThenSet) k)
    have choose : advance ge 2 (RS compareGuard k chain t m) =
        some (RS (lhs compareThenSet) (.Kseq (rhs compareThenSet) k) chain t m) := by
      change advance ge 2 (RS (.Sifthenelse exp compareThenSet
        (.Sset _t'2 (.Econst_int 0 tint))) k chain t m) = _
      rw [advance, doStep, eval]
      rfl
    let verifyTy := Ty.Tstruct _verify noattr
    let base := Expr.Etempvar _v (tptr verifyTy)
    let addr := Expr.Efield (.Ederef base verifyTy) _reg_value (tarray tuchar 32)
    let args := [Expr.Evar _chain (tarray tuchar 32), addr, .Econst_int 32 tint]
    let tys := [tptr tvoid, tptr tvoid, tulong]
    have aEval : doEvalExpr ge (byteStack _chain chain) t m addr =
        some (ptr v vo 1842) := by
      have hv : doEvalExpr ge (byteStack _chain chain) t m base = some (.Vptr v vo) :=
        regs.verify
      have hd : doEvalExpr ge (byteStack _chain chain) t m (.Ederef base verifyTy) =
          some (.Vptr v vo) := by rw [doEvalExpr, hv]; rfl
      rw [doEvalExpr, hd]
      rfl
    have passed : doEvalExprlist ge (byteStack _chain chain) t m args tys =
        some [.Vptr chain 0, ptr v vo 1842, .Vlong 32] := by
      have chainEval : doEvalExpr ge (byteStack _chain chain) t m
          (.Evar _chain (tarray tuchar 32)) = some (.Vptr chain 0) := rfl
      simp only [args, tys, doEvalExprlist, chainEval, aEval]
      rfl
    have invoke : doStep ge (RS (lhs compareThenSet) (.Kseq (rhs compareThenSet) k) chain t m) =
        some (E0, .Callstate cmpFd [.Vptr chain 0, ptr v vo 1842, .Vlong 32] kc m) := by
      change doStep ge (RS (.Scall (some _t'3)
        (.Evar _memneq_explicit (.Tfunction tys tint cc_default)) args)
        (.Kseq (rhs compareThenSet) k) chain t m) = _
      simp only [doStep, typeof, Cop.classifyFun]
      have fn : doEvalExpr ge (byteStack _chain chain) t m
          (.Evar _memneq_explicit (.Tfunction tys tint cc_default)) =
          some (sym _memneq_explicit) := rfl
      rw [fn]
      change (match doEvalExprlist ge (byteStack _chain chain) t m args tys with
        | some values => some (E0, State.Callstate cmpFd values kc m)
        | none => none) = _
      rw [passed]
    have cmp := compareStep m kc chain v 0 (off vo 1842) d certified compare stack.digest reg
    let t' := t.set _t'3 (Val.ofBool (!digestEq d certified))
    let tf := t'.set _t'2 (Val.ofBool (digestEq d certified))
    have back (ok : Bool) :
        advance ge 4 (.Returnstate (Val.ofBool (!ok)) kc m) = some
          (RS plural pluralK chain
            ((t.set _t'3 (Val.ofBool (!ok))).set _t'2 (Val.ofBool ok)) m) := by
      have first : advance ge 2 (.Returnstate (Val.ofBool (!ok)) kc m) = some
          (RS (rhs compareThenSet) k chain (t.set _t'3 (Val.ofBool (!ok))) m) := rfl
      rw [show (4 : Nat) = 2 + 2 by decide, advance_add _ _ _ _ _ first]
      let temp := t.set _t'3 (Val.ofBool (!ok))
      let exp := Expr.Etempvar _t'3 tint
      have val : doEvalExpr ge (byteStack _chain chain) temp m exp =
          some (Val.ofBool (!ok)) := PTree.gss _ _ _
      change advance ge 2 (RS (.Sset _t'2 (.Ecast (.Eunop .Onotbool exp tint) tbool))
        k chain temp m) = _
      rw [advance, doStep, doEvalExpr, doEvalExpr, val]
      cases ok <;> rfl
    exact ⟨tf, (advance_sound first).trans ((advance_sound choose).trans
        ((Steps.one (doStep_sound _ _ _ _ invoke)).trans (cmp.trans
          (advance_sound (back (digestEq d certified)))))),
      (PTree.gso _ _ _ _ (by decide)).trans ((PTree.gso _ _ _ _ (by decide)).trans regs.verify),
      (PTree.gso _ _ _ _ (by decide)).trans ((PTree.gso _ _ _ _ (by decide)).trans regs.parse),
      PTree.gss _ _ _⟩

private theorem reachCountReport (m : Mem) (chain v p : Block) (vo po : Ptrofs)
    (t : TempEnv) (n : Nat) (cap : n < 2^64) (ok : Bool)
    (pv : t.get _v = some (.Vptr v vo)) (pp : t.get _p = some (.Vptr p po))
    (flag : t.get _t'2 = some (Val.ofBool ok))
    (count : load m .Mint64 p (off po 12760) = some (.Vlong (idx n))) :
    ∃ after : TempEnv, Run (RS plural pluralK chain t m)
      (.Callstate countFd (reportArgs v vo ok fmt (reportExtra n))
        (.Kcall none replayFn (byteStack _chain chain) after .Kstop) m) := by
  let k := Cont.Kseq emit .Kstop
  let tp := set64 t _t'6 (idx n)
  let ts := tp.set _t'4 (tailArg n)
  let tf := set64 ts _t'5 (idx n)
  have a : advance ge 1 (RS plural pluralK chain t m) =
      some (RS (lhs plural) (.Kseq (rhs plural) k) chain t m) := rfl
  have b := loadCountStep m chain p po t (lhs plural) (.Kseq (rhs plural) k) _t'6 n rfl count pp
  have suffix : advance ge 4 (RS .Sskip (.Kseq (rhs plural) k) chain tp m) =
      some (RS emit .Kstop chain ts m) := by
    let read := Expr.Etempvar _t'6 tulong
    let check := Expr.Ebinop .Oeq read (.Econst_int 1 tint) tint
    let one := Stmt.Sset _t'4 (.Ecast (.Evar ___stringlit_2 (tarray tuchar 1)) (tptr tuchar))
    let many := Stmt.Sset _t'4 (.Ecast (.Evar ___stringlit_1 (tarray tuchar 2)) (tptr tuchar))
    have hread : doEvalExpr ge (byteStack _chain chain) tp m read =
        some (.Vlong (idx n)) := PTree.gss _ _ _
    have hword : (idx n == 1) = decide (n = 1) := indexEq n 1 cap (by decide)
    have hv : doEvalExpr ge (byteStack _chain chain) tp m check =
        some (Val.ofBool (decide (n = 1))) := by
      rw [doEvalExpr, hread]
      change some (Val.ofBool (idx n == 1)) = _
      rw [hword]
    change advance ge 3 (RS (.Sifthenelse check one many) k chain tp m) = _
    rw [advance, doStep, hv]
    by_cases hn : n = 1
    · rw [show decide (n = 1) = true from decide_eq_true hn]
      change advance ge 2 (RS one k chain tp m) = _
      simp only [ts, tailArg, ite_eq_left hn]
      rfl
    · rw [show decide (n = 1) = false from decide_eq_false hn]
      change advance ge 2 (RS many k chain tp m) = _
      simp only [ts, tailArg, ite_eq_right hn]
      rfl
  let ke := Cont.Kseq (rhs emit) .Kstop
  have enter : advance ge 1 (RS emit .Kstop chain ts m) =
      some (RS (lhs emit) ke chain ts m) := rfl
  have parseAt : ts.get _p = some (.Vptr p po) :=
    (PTree.gso _ _ _ _ (by decide)).trans ((PTree.gso _ _ _ _ (by decide)).trans pp)
  have countArg := loadCountStep m chain p po ts (lhs emit) ke _t'5 n rfl count parseAt
  have call : advance ge 2 (RS .Sskip ke chain tf m) = some
      (.Callstate countFd (reportArgs v vo ok fmt (reportExtra n))
        (.Kcall none replayFn (byteStack _chain chain) tf .Kstop) m) := by
    let verifyTy := Ty.Tstruct _verify noattr
    let repTy := Ty.Tstruct _reporter noattr
    let vArg := Expr.Etempvar _v (tptr verifyTy)
    let rep := Expr.Eaddrof (.Efield (.Ederef vArg verifyTy) _rep repTy) (tptr repTy)
    let args := [rep, .Etempvar _t'2 tint, .Evar fmt (tarray tuchar 53),
      .Etempvar _t'5 tulong, .Etempvar _t'4 (tptr tuchar)]
    let tys := [tptr repTy, tbool, tptr tuchar, tulong, tptr tuchar]
    have pv' : doEvalExpr ge (byteStack _chain chain) tf m vArg = some (.Vptr v vo) :=
      (PTree.gso _ _ _ _ (by decide)).trans ((PTree.gso _ _ _ _ (by decide)).trans
        ((PTree.gso _ _ _ _ (by decide)).trans pv))
    have repEval : doEvalExpr ge (byteStack _chain chain) tf m rep =
        some (ptr v vo 0) := by
      have hv : doEvalExpr ge (byteStack _chain chain) tf m (.Ederef vArg verifyTy) =
          some (.Vptr v vo) := by rw [doEvalExpr, pv']; rfl
      rw [doEvalExpr, doEvalLvalue, hv]
      rfl
    have fok : doEvalExpr ge (byteStack _chain chain) tf m (.Etempvar _t'2 tint) =
        some (Val.ofBool ok) :=
      (PTree.gso _ _ _ _ (by decide)).trans ((PTree.gso _ _ _ _ (by decide)).trans
        ((PTree.gso _ _ _ _ (by decide)).trans flag))
    have fcount : doEvalExpr ge (byteStack _chain chain) tf m (.Etempvar _t'5 tulong) =
        some (.Vlong (idx n)) := PTree.gss _ _ _
    have farg : doEvalExpr ge (byteStack _chain chain) tf m (.Etempvar _t'4 (tptr tuchar)) =
        some (tailArg n) := (PTree.gso _ _ _ _ (by decide)).trans (PTree.gss _ _ _)
    have ffmt : doEvalExpr ge (byteStack _chain chain) tf m (.Evar fmt (tarray tuchar 53)) =
        some (sym fmt) := rfl
    have argsEval : doEvalExprlist ge (byteStack _chain chain) tf m args tys =
        some (reportArgs v vo ok fmt (reportExtra n)) := by
      have castBool : Cop.semCast (Val.ofBool ok) tint tbool m = some (Val.ofBool ok) := by
        cases ok <;> rfl
      have str (x : Val) (h : ∃ b o, x = .Vptr b o) :
          Cop.semCast x (tptr tuchar) (tptr tuchar) m = some x := by
        obtain ⟨b, o, eq⟩ := h
        subst x
        rfl
      have pTail : ∃ b o, tailArg n = .Vptr b o := by
        by_cases eq : n = 1
        · rw [tailArg, ite_eq_left eq]; exact ⟨_, _, rfl⟩
        · rw [tailArg, ite_eq_right eq]; exact ⟨_, _, rfl⟩
      have castLast := str _ pTail
      simp only [args, tys, doEvalExprlist, repEval, typeof, fok, castBool, ffmt, fcount, farg]
      rw [castLast]
      rfl
    change advance ge 1 (RS (.Scall none (.Evar _report_count (.Tfunction tys tvoid cc_default))
      args) .Kstop chain tf m) = _
    simp only [advance, doStep, typeof, Cop.classifyFun]
    have fn : doEvalExpr ge (byteStack _chain chain) tf m
        (.Evar _report_count (.Tfunction tys tvoid cc_default)) =
        some (sym _report_count) := rfl
    rw [fn]
    change (match (match doEvalExprlist ge (byteStack _chain chain) tf m args tys with
      | some values => some (E0, State.Callstate countFd values
          (.Kcall none replayFn (byteStack _chain chain) tf .Kstop) m)
      | none => none) with
      | some ([], dest) => some dest
      | _ => none) = _
    rw [argsEval]
    rfl
  exact ⟨tf, (advance_sound a).trans ((Steps.one (doStep_sound _ _ _ _ b)).trans
    ((advance_sound suffix).trans ((advance_sound enter).trans
      ((Steps.one (doStep_sound _ _ _ _ countArg)).trans (advance_sound call)))))⟩


/-- Replay visits the digest array in order from the zero register and
counts all entries after index zero. An error prevents acceptance even
if a later fold reaches the certified value. On success the report
checks exactly the replay predicate in AttestReplay.Passes. -/
theorem verifyReplayRefines (sha : List UInt8 → Digest) (hash : List UInt8 → HashResult)
    (hashAgrees : ∀ input, (hash input).status = 0 → (hash input).digest = sha input)
    (m : Mem) (v p records : Block) (vo po ro : Ptrofs)
    (st : St) (certified : Digest) (runtime : BitVec 64) (failed : BitVec 32)
    (cap : st.recs.length < 2^64)
    (hv : v ≠ m.nextblock) (hp : p ≠ m.nextblock) (hr : records ≠ m.nextblock)
    (hpv : p ≠ v) (hrv : records ≠ v) (layout : vo.unsigned + 1896 ≤ 2^64)
    (memory : ReplayMemory m v p records vo po ro st certified failed runtime)
    (failedBound : failed.toInt < 2147483647)
    (hashCalls : HashContracts hash) (compare : CompareContract)
    (report : ReportContract countExt fmt (reportExtra st.recs.length)) :
    let ds := st.recs.map Prod.fst
    let outcome := ds.foldl (replayStep (optionalHash hash)) (Digest.zero, true)
    let ok := outcome.2 && digestEq outcome.1 certified
    (ok = true ↔ replayHashesOk sha (optionalHash hash) Digest.zero ds ∧
      ds.foldl (fold sha) Digest.zero = certified) ∧
    ∃ reported t final,
      Run (replayStart m v vo)
        (.Callstate countFd (reportArgs v vo ok fmt (reportExtra st.recs.length))
          (.Kcall none replayFn (byteStack _chain m.nextblock) t .Kstop) reported) ∧
      Run (.Callstate countFd (reportArgs v vo ok fmt (reportExtra st.recs.length))
          (.Kcall none replayFn (byteStack _chain m.nextblock) t .Kstop) reported)
        (.Returnstate .Vundef .Kstop final) ∧
      failedAt final v vo (failures failed ok) ∧
      runtimeAt final v vo (runtime + idx (st.recs.length - 1)) := by
  let ds := st.recs.map Prod.fst
  let outcome := ds.foldl (replayStep (optionalHash hash)) (Digest.zero, true)
  let ok := outcome.2 && digestEq outcome.1 certified
  have hHash (input : List UInt8) (d : Digest) (h : optionalHash hash input = some d) :
      d = sha input := by
    unfold optionalHash at h
    split at h
    · rename_i succeeded
      exact (Option.some.inj h).symm.trans (hashAgrees input succeeded)
    · exact ((Option.some_ne_none d) h.symm).elim
  have hs := replaySteps_success sha (optionalHash hash) hHash ds Digest.zero true
  have exactResult : ok = true ↔ replayHashesOk sha (optionalHash hash) Digest.zero ds ∧
      ds.foldl (fold sha) Digest.zero = certified := by
    change (outcome.2 && digestEq outcome.1 certified) = true ↔ _
    rw [Bool.and_eq_true, digestEq_iff]
    have flag : outcome.2 = true ↔ replayHashesOk sha (optionalHash hash) Digest.zero ds := by
      simpa using hs.2
    constructor
    · rintro ⟨success, same⟩
      exact ⟨flag.mp success, (hs.1 success).symm.trans same⟩
    · rintro ⟨success, same⟩
      have status := flag.mpr success
      exact ⟨status, (hs.1 status).trans same⟩
  obtain ⟨a, t, initial, regs0, stack0, fields0⟩ :=
    replayPrefix m v p records vo po ro st certified failed runtime memory hv hp hr
  have fields : ReplayMemory a v p records vo po ro st certified failed (runtime + idx (0 - 1)) := by
    have eq : runtime + idx (0 - 1) = runtime := BitVec.add_zero _
    rw [eq]
    exact fields0
  obtain ⟨b, u, loop, regs, stack, mem⟩ := replayLoopRun a m.nextblock v p records
    vo po ro t st 0 st.recs.length (by simp) cap Digest.zero certified true failed runtime
    hash hashCalls regs0 stack0 fields hv hp hr hpv hrv layout
  obtain ⟨u', evaluated, pv, pp, flag⟩ := compareOrFail b m.nextblock v p vo po u st.recs.length
    outcome.2 outcome.1 certified regs stack mem.fields.certified compare
  obtain ⟨u'', invoke⟩ := reachCountReport b m.nextblock v p vo po u' st.recs.length
    cap ok pv pp flag mem.fields.count
  obtain ⟨after, wrote, counter, runtimeFrame, stackPerms⟩ :=
    report b v vo ok failed mem.fields.failedCount failedBound
  let k := Cont.Kcall none replayFn (byteStack _chain m.nextblock) u'' .Kstop
  have hfree := (stackPerms m.nextblock 0 32).trans stack.freeable
  let final := Mem.uncheckedFree after m.nextblock 0 32
  have ret : advance ge 2 (.Returnstate .Vundef k after) =
      some (.Returnstate .Vundef .Kstop final) := by
    have stateAfter : advance ge 1 (.Returnstate .Vundef k after) =
        some (RS .Sskip .Kstop m.nextblock u'' after) := rfl
    rw [show (2 : Nat) = 1 + 1 by decide, advance_add _ _ _ _ _ stateAfter]
    have stackList : blocksOfEnv ge.genv_cenv (byteStack _chain m.nextblock) =
        [(m.nextblock, 0, 32)] := rfl
    simp only [advance, doStep, stackList, Mem.freeList, Mem.free_isSome hfree]
    rfl
  have reportRun : Run (.Callstate countFd
      (reportArgs v vo ok fmt (reportExtra st.recs.length)) k b) (.Returnstate .Vundef k after) :=
    reportStep countExt _ _ b after k wrote
  refine ⟨exactResult, b, u'', final,
    initial.trans (loop.trans (evaluated.trans invoke)),
    reportRun.trans (advance_sound ret), ?_, ?_⟩
  · exact (Mem.load_free_other after m.nextblock 0 32 .Mint32 v hv _).trans counter
  · exact (Mem.load_free_other after m.nextblock 0 32 .Mint64 v hv _).trans
      (runtimeFrame.trans mem.runtimeValue)

#print axioms verifyReplayRefines

end AttestReplayProof
