-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import ReplayMemory
import FoldProof

open CC Attest_replay ShirudoClight Shirudo.AttestReplay
open CC.Integers (Ptrofs)
open Shirudo.Events (Digest)

namespace AttestReplayProof

set_option maxRecDepth 32768
set_option maxHeartbeats 5000000

abbrev replayFn := f_verify_replay
abbrev replayStart (m : Mem) (v : Block) (vo : Ptrofs) :=
  State.Callstate (.Internal replayFn) [.Vptr v vo] .Kstop m

abbrev RS (s : Stmt) (k : Cont) (chain : Block) (t : TempEnv) (m : Mem) :=
  State.State replayFn s k (byteStack _chain chain) t m

private def dropSequences : Nat → Stmt → Stmt
  | 0, s => s
  | n + 1, s => dropSequences n (rhs s)

private abbrev zeroInit := rhs (rhs replayFn.fn_body)
private abbrev afterZero := dropSequences 32 zeroInit
abbrev replayLoop := rhs (lhs afterZero)
abbrev replayReport := rhs afterZero
abbrev replayTail := Cont.Kseq replayReport .Kstop

private def loopBody : Stmt → Stmt
  | .Sloop a _ => a
  | _ => .Sskip

private def loopNext : Stmt → Stmt
  | .Sloop _ b => b
  | _ => .Sskip

private abbrev body := loopBody replayLoop
private abbrev next := loopNext replayLoop
private abbrev iterK := Cont.Kloop1 body next replayTail
private abbrev gate := lhs body
private abbrev batch := rhs body
private abbrev countBranch := rhs gate
private abbrev foldGroup := lhs batch
private abbrev tick := rhs batch
private abbrev foldInvoke := lhs foldGroup
private abbrev callFold := rhs foldInvoke
private abbrev foldBranch := rhs foldGroup

abbrev idx (i : Nat) : BitVec 64 := BitVec.ofNat 64 i

theorem indexEq (i j : Nat) (hi : i < 2^64) (hj : j < 2^64) :
    (idx i == idx j) = decide (i = j) := by
  by_cases eq : i = j
  · simp [eq]
  · have ne : idx i ≠ idx j := by
      intro h
      have bits := congrArg BitVec.toNat h
      exact eq (by simpa [Nat.mod_eq_of_lt hi, Nat.mod_eq_of_lt hj] using bits)
    rw [beq_eq_false_iff_ne.mpr ne, decide_eq_false eq]

structure LoopRegs (t : TempEnv) (v p : Block) (vo po : Ptrofs) (i : Nat) (ok : Bool) : Prop where
  verify : t.get _v = some (.Vptr v vo)
  parse : t.get _p = some (.Vptr p po)
  index : t.get _i = some (.Vlong (idx i))
  replayed : t.get _replayed = some (Val.ofBool ok)

structure ReplayStack (m : Mem) (chain : Block) (d : Digest) : Prop where
  digest : digestAt m chain 0 d
  freeable : Mem.rangePerm m chain 0 32 .Cur .Freeable = true

def optionalHash (hash : List UInt8 → HashResult) (input : List UInt8) : Option Digest :=
  if (hash input).status = 0 then some (hash input).digest else none

abbrev HashContracts (hash : List UInt8 → HashResult) :=
  (∀ args m ret after, FoldProof.memcpyResult args m ret after →
    externalCall FoldProof.memcpy ge.genv_genv.toSenv args m E0 ret after) ∧
  (∀ args m ret after, sha256Buffer hash args m ret after →
    externalCall FoldProof.sha256 ge.genv_genv.toSenv args m E0 ret after)

theorem replayPrefix (m : Mem) (v p records : Block) (vo po ro : Ptrofs)
    (st : St) (certified : Digest) (failed : BitVec 32) (runtime : BitVec 64)
    (mem : ReplayMemory m v p records vo po ro st certified failed runtime)
    (hv : v ≠ m.nextblock) (hp : p ≠ m.nextblock) (hr : records ≠ m.nextblock) :
    ∃ after t, Run (replayStart m v vo) (RS replayLoop replayTail m.nextblock t after) ∧
      LoopRegs t v p vo po 0 true ∧ ReplayStack after m.nextblock Digest.zero ∧
      ReplayMemory after v p records vo po ro st certified failed runtime := by
  let chain := m.nextblock
  let a := newStack m
  let t0 := (createUndefTemps replayFn.fn_temps).set _v (.Vptr v vo)
  let t1 := t0.set _p (.Vptr p po)
  let t2 := t1.set _replayed (Val.ofBool true)
  let fin := t2.set _i (.Vlong 0)
  let k := Cont.Kseq (rhs replayFn.fn_body) .Kstop
  have first : advance ge 2 (replayStart m v vo) =
      some (RS (lhs replayFn.fn_body) k chain t0 a) := rfl
  have rd := (sameAlloc m v hv).load .Mint64 (off vo 40)
  rw [mem.fields.parse] at rd
  have read := (show doStep ge (RS (lhs replayFn.fn_body) k chain t0 a) =
      some (E0, RS .Sskip k chain t1 a) by
    change (match load a .Mint64 v (off vo 40) with
      | some x => some (E0, RS .Sskip k chain (t0.set _p x) a)
      | none => none) = _
    rw [rd])
  have beginZero : advance ge 4 (RS .Sskip k chain t1 a) =
      some (RS zeroInit .Kstop chain t2 a) := rfl
  have cap : Mem.rangePerm a chain 0 32 .Cur .Freeable = true :=
    Mem.rangePerm_intro _ _ _ _ _ _
      (fun x hlo hhi => Mem.perm_alloc_same m 0 32 x .Cur hlo hhi)
  have write := Mem.rangePerm_implies cap (show permOrder .Freeable .Writable from by decide)
  obtain ⟨after, wiped, bytes, frame, perms⟩ := runZeros replayFn a chain _chain t2 0 32
    (by decide) .Kstop afterZero write
  have hz : zeroInit = writeZeros _chain 0 32 afterZero := rfl
  rw [← hz] at wiped
  have headRun : advance ge 4 (RS afterZero .Kstop chain t2 after) =
      some (RS replayLoop replayTail chain fin after) := rfl
  have hfree := (perms chain 0 32 .Cur .Freeable).trans cap
  have hbytes : digestAt after chain 0 Digest.zero := by
    have canRead := Mem.rangePerm_implies hfree (show permOrder .Freeable .Readable from by decide)
    change Mem.loadbytes after chain 0 32 = _
    rw [Mem.loadbytes_result canRead, bytes]
    have exactBytes := Mem.getN_setN_same (List.replicate 32 (MemVal.Byte 0)) 0
      (PMap.get chain a.contents)
    exact congrArg some exactBytes
  refine ⟨after, fin, (advance_sound first).trans ((Steps.one (doStep_sound _ _ _ _ read)).trans
    ((advance_sound beginZero).trans (wiped.trans (advance_sound headRun)))),
    ⟨rfl, rfl, rfl, rfl⟩, ⟨hbytes, hfree⟩, ?_⟩
  exact replayMemory_frame mem ((sameAlloc m v hv).trans (frame _ hv))
    ((sameAlloc m p hp).trans (frame _ hp)) ((sameAlloc m records hr).trans (frame _ hr))

abbrev set64 (t : TempEnv) (reg : Ident) (n : BitVec 64) := t.set reg (.Vlong n)

theorem loadCountStep (m : Mem) (chain p : Block) (po : Ptrofs) (t : TempEnv)
    (s : Stmt) (k : Cont) (reg : Ident) (n : Nat)
    (hs : s = .Sset reg (.Efield
      (.Ederef (.Etempvar _p (tptr (.Tstruct _parse noattr))) (.Tstruct _parse noattr))
      _n_recs tulong))
    (read : load m .Mint64 p (off po 12760) = some (.Vlong (idx n)))
    (hp : t.get _p = some (.Vptr p po)) :
    doStep ge (RS s k chain t m) = some (E0, RS .Sskip k chain (set64 t reg (idx n)) m) := by
  subst s
  simp only [doStep, doEvalExpr, hp]
  change (match load m .Mint64 p (off po 12760) with
    | some val => some (E0, RS .Sskip k chain (t.set reg val) m)
    | none => none) = _
  rw [read]

private theorem countGuard (m : Mem) (chain p : Block) (po : Ptrofs) (t : TempEnv)
    (i n : Nat) (hi : i < 2^64) (hn : n < 2^64)
    (read : load m .Mint64 p (off po 12760) = some (.Vlong (idx n)))
    (hp : t.get _p = some (.Vptr p po)) (hindex : t.get _i = some (.Vlong (idx i))) :
    Run (RS replayLoop replayTail chain t m)
      (RS (if i < n then .Sskip else .Sbreak) (.Kseq batch iterK)
        chain (set64 t _t'9 (idx n)) m) := by
  let k := Cont.Kseq batch iterK
  let t' := set64 t _t'9 (idx n)
  have a : advance ge 3 (RS replayLoop replayTail chain t m) =
      some (RS (lhs gate) (.Kseq countBranch k) chain t m) := rfl
  have b := loadCountStep m chain p po t (lhs gate) (.Kseq countBranch k) _t'9 n rfl read hp
  have c : advance ge 1 (RS .Sskip (.Kseq countBranch k) chain t' m) =
      some (RS countBranch k chain t' m) := rfl
  have d : doStep ge (RS countBranch k chain t' m) =
      some (E0, RS (if i < n then .Sskip else .Sbreak) k chain t' m) := by
    have geti : doEvalExpr ge (byteStack _chain chain) t' m (.Etempvar _i tulong) =
        some (.Vlong (idx i)) := by
      simpa only [doEvalExpr, t', set64, PTree.gso _ _ _ _ (by decide : _t'9 ≠ _i)] using hindex
    have getn : doEvalExpr ge (byteStack _chain chain) t' m (.Etempvar _t'9 tulong) =
        some (.Vlong (idx n)) := by simp only [doEvalExpr, t', set64, PTree.gss]
    let test := Expr.Ebinop .Olt (.Etempvar _i tulong) (.Etempvar _t'9 tulong) tint
    have eval : doEvalExpr ge (byteStack _chain chain) t' m test =
        some (Val.ofBool (decide (i < n))) := by
      rw [doEvalExpr, geti, getn]
      change some (Val.ofBool ((idx i).ult (idx n))) = _
      simp [BitVec.ult, Nat.mod_eq_of_lt hi, Nat.mod_eq_of_lt hn]
    change doStep ge (RS (.Sifthenelse test .Sskip .Sbreak) k chain t' m) = _
    rw [doStep, eval]
    by_cases lt : i < n <;> simp [lt] <;> rfl
  exact (advance_sound a).trans ((Steps.one (doStep_sound _ _ _ _ b)).trans
    ((advance_sound c).trans (Steps.one (doStep_sound _ _ _ _ d))))

private theorem enterFold (m : Mem) (chain p records : Block) (po ro : Ptrofs) (t : TempEnv)
    (i : Nat) (hindex : t.get _i = some (.Vlong (idx i)))
    (hp : t.get _p = some (.Vptr p po))
    (read : load m .Mint64 p (off po 12752) = some (.Vptr records ro)) :
    let tt := t.set _t'8 (.Vptr records ro)
    let k := Cont.Kseq foldBranch (.Kseq tick iterK)
    Run (RS .Sskip (.Kseq batch iterK) chain t m)
      (.Callstate (.Internal f_chain_fold)
        [.Vptr chain 0, .Vptr records (recordDigestOffset ro (idx i))]
        (.Kcall (some _t'1) replayFn (byteStack _chain chain) tt k) m) := by
  let tt := t.set _t'8 (.Vptr records ro)
  let k := Cont.Kseq foldBranch (.Kseq tick iterK)
  let kc := Cont.Kseq callFold k
  have a : advance ge 4 (RS .Sskip (.Kseq batch iterK) chain t m) =
      some (RS (lhs foldInvoke) kc chain t m) := rfl
  have b : doStep ge (RS (lhs foldInvoke) kc chain t m) =
      some (E0, RS .Sskip kc chain tt m) := by
    let exp := Expr.Efield
      (.Ederef (.Etempvar _p (tptr (.Tstruct _parse noattr))) (.Tstruct _parse noattr))
      _recs (tptr (.Tstruct _record noattr))
    change doStep ge (RS (.Sset _t'8 exp) kc chain t m) = _
    simp only [doStep, exp, doEvalExpr, hp]
    change (match load m .Mint64 p (off po 12752) with
      | some value => some (E0, RS .Sskip kc chain (t.set _t'8 value) m)
      | none => none) = _
    rw [read]
  have c : advance ge 2 (RS .Sskip kc chain tt m) =
      some (.Callstate (.Internal f_chain_fold)
        [.Vptr chain 0, .Vptr records (recordDigestOffset ro (idx i))]
        (.Kcall (some _t'1) replayFn (byteStack _chain chain) tt k) m) := by
    have iEval : doEvalExpr ge (byteStack _chain chain) tt m (.Etempvar _i tulong) =
        some (.Vlong (idx i)) := by
      simpa only [doEvalExpr, tt, PTree.gso _ _ _ _ (by decide : _t'8 ≠ _i)] using hindex
    let e := byteStack _chain chain
    let recordTy := Ty.Tstruct _record noattr
    let recordPtr := Expr.Ebinop .Oadd (.Etempvar _t'8 (tptr recordTy))
      (.Etempvar _i tulong) (tptr recordTy)
    have rEval : doEvalExpr ge e tt m recordPtr =
        some (.Vptr records (Ptrofs.add ro (Ptrofs.mul (Ptrofs.repr 369) (Ptrofs.of_int64 (idx i))))) := by
      have base : doEvalExpr ge e tt m (.Etempvar _t'8 (tptr recordTy)) =
          some (.Vptr records ro) := by simp only [doEvalExpr, tt, PTree.gss]
      rw [doEvalExpr, iEval, base]
      rfl
    let d := Expr.Efield (.Ederef recordPtr recordTy) _digest (tarray tuchar 32)
    have dEval : doEvalExpr ge e tt m d =
        some (.Vptr records (recordDigestOffset ro (idx i))) := by
      have dref : doEvalExpr ge e tt m (.Ederef recordPtr recordTy) =
          doEvalExpr ge e tt m recordPtr := by
        change (match doEvalExpr ge e tt m recordPtr with
          | some (.Vptr c o) => doDerefLoc recordTy m c o .Full
          | _ => none) = _
        rw [rEval]
        rfl
      rw [doEvalExpr, dref, rEval]
      rfl
    let args := [Expr.Evar _chain (tarray tuchar 32), d]
    let tys := [tptr tuchar, tptr tuchar]
    have vals : doEvalExprlist ge e tt m args tys =
        some [.Vptr chain 0, .Vptr records (recordDigestOffset ro (idx i))] := by
      have head : doEvalExpr ge e tt m (.Evar _chain (tarray tuchar 32)) =
          some (.Vptr chain 0) := rfl
      simp only [args, tys, doEvalExprlist, head, dEval]
      rfl
    change advance ge 1 (RS callFold k chain tt m) = _
    change advance ge 1 (RS (.Scall (some _t'1)
      (.Evar _chain_fold (.Tfunction tys tint cc_default)) args) k chain tt m) = _
    have fnEval : doEvalExpr ge (byteStack _chain chain) tt m
        (.Evar _chain_fold (.Tfunction tys tint cc_default)) =
        some (sym _chain_fold) := rfl
    change doEvalExprlist ge (byteStack _chain chain) tt m args tys = _ at vals
    simp only [advance, doStep, typeof, Cop.classifyFun]
    rw [fnEval]
    change (match (match doEvalExprlist ge (byteStack _chain chain) tt m args tys with
      | some passed => some (E0, State.Callstate (.Internal f_chain_fold) passed
        (.Kcall (some _t'1) replayFn (byteStack _chain chain) tt k) m)
      | none => none) with
      | some ([], dest) => some dest
      | _ => none) = _
    rw [vals]
    rfl
  exact (advance_sound a).trans ((Steps.one (doStep_sound _ _ _ _ b)).trans (advance_sound c))


private theorem LoopRegs.setAux {t : TempEnv} {v p : Block} {vo po : Ptrofs} {i : Nat} {ok : Bool}
    (h : LoopRegs t v p vo po i ok) (reg : Ident) (val : Val)
    (hv : reg ≠ _v) (hp : reg ≠ _p) (hi : reg ≠ _i) (hok : reg ≠ _replayed) :
    LoopRegs (t.set reg val) v p vo po i ok :=
  ⟨(PTree.gso _ _ _ _ hv).trans h.verify, (PTree.gso _ _ _ _ hp).trans h.parse,
   (PTree.gso _ _ _ _ hi).trans h.index, (PTree.gso _ _ _ _ hok).trans h.replayed⟩

private theorem afterFold (m : Mem) (chain v p : Block) (vo po : Ptrofs) (t : TempEnv)
    (i : Nat) (ok : Bool) (status : BitVec 32)
    (regs : LoopRegs t v p vo po i ok) :
    ∃ t', Run (.Returnstate (.Vint status)
        (.Kcall (some _t'1) replayFn (byteStack _chain chain) t (.Kseq foldBranch (.Kseq tick iterK))) m)
      (RS tick iterK chain t' m) ∧ LoopRegs t' v p vo po i (if status = 0 then ok else false) := by
  let t1 := t.set _t'1 (.Vint status)
  have regs1 := regs.setAux _t'1 (.Vint status) (by decide) (by decide) (by decide) (by decide)
  let t2 := t1.set _replayed (Val.ofBool false)
  let k := Cont.Kseq tick iterK
  have resume : advance ge 2 (.Returnstate (.Vint status)
      (.Kcall (some _t'1) replayFn (byteStack _chain chain) t (.Kseq foldBranch k)) m) =
      some (RS foldBranch k chain t1 m) := rfl
  let exp := Expr.Etempvar _t'1 tint
  have ev : doEvalExpr ge (byteStack _chain chain) t1 m exp = some (.Vint status) :=
    PTree.gss _ _ _
  have choose : doStep ge (RS foldBranch k chain t1 m) =
      some (E0, RS (if status = 0 then .Sskip else yes foldBranch) k chain t1 m) := by
    change doStep ge (RS (.Sifthenelse exp (yes foldBranch) .Sskip) k chain t1 m) = _
    rw [doStep, ev]
    change some (E0, RS (if !(status == 0) then yes foldBranch else .Sskip) k chain t1 m) = _
    by_cases eq : status = 0 <;> simp [eq]
  have entered := (advance_sound resume).trans (Steps.one (doStep_sound _ _ _ _ choose))
  by_cases eq : status = 0
  · rw [ite_eq_left eq] at entered ⊢
    exact ⟨t1, entered.trans (advance_sound (n := 1) rfl), regs1⟩
  · rw [ite_eq_right eq] at entered ⊢
    have regs2 : LoopRegs t2 v p vo po i false :=
      ⟨(PTree.gso _ _ _ _ (by decide)).trans regs1.verify,
       (PTree.gso _ _ _ _ (by decide)).trans regs1.parse,
       (PTree.gso _ _ _ _ (by decide)).trans regs1.index, PTree.gss _ _ _⟩
    exact ⟨t2, entered.trans (advance_sound (n := 2) rfl), regs2⟩

private theorem nextIndex (m : Mem) (chain v p : Block) (vo po : Ptrofs) (t : TempEnv)
    (i : Nat) (ok : Bool) (regs : LoopRegs t v p vo po i ok) :
    let after := set64 t _i (idx (i + 1))
    Run (RS .Sskip iterK chain t m) (RS replayLoop replayTail chain after m) ∧
      LoopRegs after v p vo po (i + 1) ok := by
  let k := Cont.Kloop2 body next replayTail
  let after := set64 t _i (idx (i + 1))
  have enter : advance ge 1 (RS .Sskip iterK chain t m) = some (RS next k chain t m) := rfl
  have updated : doStep ge (RS next k chain t m) = some (E0, RS .Sskip k chain after m) := by
    let arg := Expr.Etempvar _i tulong
    have read : doEvalExpr ge (byteStack _chain chain) t m arg = some (.Vlong (idx i)) :=
      regs.index
    let exp := Expr.Ebinop .Oadd arg (.Econst_int 1 tint) tulong
    have value : doEvalExpr ge (byteStack _chain chain) t m exp =
        some (.Vlong (idx (i + 1))) := by
      rw [doEvalExpr, read]
      change some (Val.Vlong (idx i + 1)) = _
      exact congrArg (fun x => some (Val.Vlong x)) (BitVec.ofNat_add i 1).symm
    change doStep ge (RS (.Sset _i exp) k chain t m) = _
    rw [doStep, value]
  have cont : advance ge 1 (RS .Sskip k chain after m) =
      some (RS replayLoop replayTail chain after m) := rfl
  exact ⟨(advance_sound enter).trans ((Steps.one (doStep_sound _ _ _ _ updated)).trans
      (advance_sound cont)),
    ⟨(PTree.gso _ _ _ _ (by decide)).trans regs.verify,
     (PTree.gso _ _ _ _ (by decide)).trans regs.parse, PTree.gss _ _ _,
     (PTree.gso _ _ _ _ (by decide)).trans regs.replayed⟩⟩

private theorem tickRun (m : Mem) (chain v p records : Block) (vo po ro : Ptrofs) (t : TempEnv)
    (i : Nat) (hi : i < 2^64) (ok : Bool) (st : St) (cert : Digest) (failed : BitVec 32)
    (runtime : BitVec 64) (regs : LoopRegs t v p vo po i ok)
    (mem : ReplayMemory m v p records vo po ro st cert failed (runtime + idx (i - 1)))
    (hp : p ≠ v) (hr : records ≠ v) (layout : vo.unsigned + 1896 ≤ 2^64) :
    ∃ after t', Run (RS tick iterK chain t m) (RS replayLoop replayTail chain t' after) ∧
      LoopRegs t' v p vo po (i + 1) ok ∧
      ReplayMemory after v p records vo po ro st cert failed (runtime + idx (i + 1 - 1)) ∧
      (∀ lo hi k p, Mem.rangePerm after chain lo hi k p = Mem.rangePerm m chain lo hi k p) ∧
      (chain ≠ v → ∀ o n, Mem.loadbytes after chain o n = Mem.loadbytes m chain o n) := by
  let exp := Expr.Etempvar _i tulong
  have eval : doEvalExpr ge (byteStack _chain chain) t m exp = some (.Vlong (idx i)) :=
    regs.index
  have hword : (idx i == 0) = decide (i = 0) := indexEq i 0 hi (by decide)
  have choose : doStep ge (RS tick iterK chain t m) =
      some (E0, RS (if i = 0 then .Sskip else yes tick) iterK chain t m) := by
    change doStep ge (RS (.Sifthenelse exp (yes tick) .Sskip) iterK chain t m) = _
    rw [doStep, eval]
    change some (E0, RS (if !(idx i == 0) then yes tick else .Sskip) iterK chain t m) = _
    rw [hword]
    by_cases eq : i = 0 <;> simp [eq]
  have chosen : Run (RS tick iterK chain t m)
      (RS (if i = 0 then .Sskip else yes tick) iterK chain t m) :=
    Steps.one (doStep_sound _ _ _ _ choose)
  by_cases eq : i = 0
  · subst i
    have cont := nextIndex m chain v p vo po t 0 ok regs
    exact ⟨m, _, chosen.trans cont.1, cont.2, mem,
      fun _ _ _ _ => rfl, fun _ _ _ => rfl⟩
  · rw [ite_eq_right eq] at chosen
    let current := runtime + idx (i - 1)
    let updated := runtime + idx (i + 1 - 1)
    have hsum : current + 1 = updated := by
      have hi' : (i - 1) + 1 = i + 1 - 1 := by omega
      unfold current updated
      rw [← hi', BitVec.add_assoc]
      exact congrArg (runtime + ·) (BitVec.ofNat_add (i - 1) 1).symm
    have existsStore : ∃ after, Mem.store .Mint64 m v (off vo 1888).unsigned
        (.Vlong updated) = some after := by
      unfold Mem.store
      rw [ite_eq_left mem.runtimeWrite]
      exact ⟨_, rfl⟩
    obtain ⟨after, store⟩ := existsStore
    let k := Cont.Kseq (rhs (yes tick)) iterK
    let t1 := set64 t _t'7 current
    have enter : advance ge 1 (RS (yes tick) iterK chain t m) =
        some (RS (lhs (yes tick)) k chain t m) := rfl
    let verifyTy := Ty.Tstruct _verify noattr
    let runtimeField := Expr.Efield (.Ederef (.Etempvar _v (tptr verifyTy)) verifyTy)
      _runtime tulong
    have hbase : doEvalExpr ge (byteStack _chain chain) t m
        (.Etempvar _v (tptr verifyTy)) = some (.Vptr v vo) := regs.verify
    have read : doEvalExpr ge (byteStack _chain chain) t m runtimeField = some (.Vlong current) := by
      have hderef : doEvalExpr ge (byteStack _chain chain) t m
          (.Ederef (.Etempvar _v (tptr verifyTy)) verifyTy) = some (.Vptr v vo) := by
        rw [doEvalExpr, hbase]
        rfl
      rw [doEvalExpr, hderef]
      exact mem.runtimeValue
    have loadStep : doStep ge (RS (lhs (yes tick)) k chain t m) =
        some (E0, RS .Sskip k chain t1 m) := by
      change doStep ge (RS (.Sset _t'7 runtimeField) k chain t m) = _
      rw [doStep, read]
    have regs1 := regs.setAux _t'7 (.Vlong current) (by decide) (by decide) (by decide) (by decide)
    have assign : doStep ge (RS (rhs (yes tick)) iterK chain t1 m) =
        some (E0, RS .Sskip iterK chain t1 after) := by
      have hb : doEvalExpr ge (byteStack _chain chain) t1 m
          (.Etempvar _v (tptr verifyTy)) = some (.Vptr v vo) := regs1.verify
      have field : doEvalLvalue ge (byteStack _chain chain) t1 m runtimeField =
          some (v, off vo 1888, .Full) := by
        have hderef : doEvalExpr ge (byteStack _chain chain) t1 m
            (.Ederef (.Etempvar _v (tptr verifyTy)) verifyTy) = some (.Vptr v vo) := by
          rw [doEvalExpr, hb]
          rfl
        rw [doEvalLvalue, hderef]
        rfl
      let src := Expr.Ebinop .Oadd (.Etempvar _t'7 tulong) (.Econst_int 1 tint) tulong
      have old : doEvalExpr ge (byteStack _chain chain) t1 m (.Etempvar _t'7 tulong) =
          some (.Vlong current) := PTree.gss _ _ _
      have result : doEvalExpr ge (byteStack _chain chain) t1 m src =
          some (.Vlong updated) := by
        rw [doEvalExpr, old]
        change some (Val.Vlong (current + 1)) = _
        rw [hsum]
      change doStep ge (RS (.Sassign runtimeField src) iterK chain t1 m) = _
      rw [doStep, field, result]
      change (match Mem.store .Mint64 m v (off vo 1888).unsigned (.Vlong updated) with
        | some m' => some (E0, RS .Sskip iterK chain t1 m')
        | none => none) = _
      rw [store]
    have run := chosen.trans ((advance_sound enter).trans
      ((Steps.one (doStep_sound _ _ _ _ loadStep)).trans
      ((advance_sound (n := 1) rfl).trans (Steps.one (doStep_sound _ _ _ _ assign)))))
    have cont := nextIndex after chain v p vo po t1 i ok regs1
    exact ⟨after, _, run.trans cont.1, cont.2, replayMemory_runtimeStore mem hp hr layout store,
      fun _ _ _ _ => Mem.rangePerm_store_eq store .., fun h o n => by
        have preserve := sameStore store chain h
        unfold Mem.loadbytes
        rw [preserve.permissions, preserve.contents]⟩


private theorem countBlockExisting (m : Mem) (p : Block) (po : Ptrofs) (n : Nat)
    (read : load m .Mint64 p (off po 12760) = some (.Vlong (idx n))) :
    p ≠ m.nextblock := by
  change Mem.load .Mint64 m p (off po 12760).unsigned = _ at read
  unfold Mem.load at read
  split at read
  · rename_i valid
    simp only [Mem.validAccess, Bool.and_eq_true] at valid
    have range : Mem.rangePerm m p (off po 12760).unsigned
        ((off po 12760).unsigned + 8) .Cur .Readable = true :=
      valid.1
    exact existing_block_of_perm range (Int.lt_add_of_pos_right _ (by decide))
  · contradiction

private theorem replayIteration (m : Mem) (chain v p records : Block) (vo po ro : Ptrofs)
    (t : TempEnv) (st : St) (i : Nat) (hi : i < st.recs.length)
    (cap : st.recs.length < 2^64) (d cert : Digest) (ok : Bool)
    (failed : BitVec 32) (runtime : BitVec 64) (hash : List UInt8 → HashResult)
    (contracts : HashContracts hash)
    (regs : LoopRegs t v p vo po i ok) (stack : ReplayStack m chain d)
    (mem : ReplayMemory m v p records vo po ro st cert failed (runtime + idx (i - 1)))
    (hv : v ≠ chain) (hp : p ≠ chain) (hr : records ≠ chain)
    (hpv : p ≠ v) (hrv : records ≠ v) (layout : vo.unsigned + 1896 ≤ 2^64) :
    let result := replayStep (optionalHash hash) (d, ok) st.recs[i].1
    ∃ after t', Run (RS replayLoop replayTail chain t m) (RS replayLoop replayTail chain t' after) ∧
      LoopRegs t' v p vo po (i + 1) result.2 ∧ ReplayStack after chain result.1 ∧
      ReplayMemory after v p records vo po ro st cert failed (runtime + idx (i + 1 - 1)) := by
  let ev := st.recs[i].1
  let result := hash (d.bytes ++ ev.bytes)
  let t1 := set64 t _t'9 (idx st.recs.length)
  let t2 := t1.set _t'8 (.Vptr records ro)
  let kc := Cont.Kcall (some _t'1) replayFn (byteStack _chain chain) t2
    (.Kseq foldBranch (.Kseq tick iterK))
  have inWord : i < 2^64 := Nat.lt_trans hi cap
  have guarded := countGuard m chain p po t i st.recs.length inWord cap
    mem.fields.count regs.parse regs.index
  rw [ite_eq_left hi] at guarded
  have regs1 := regs.setAux _t'9 (.Vlong (idx st.recs.length))
    (by decide) (by decide) (by decide) (by decide)
  have enter := enterFold m chain p records po ro t1 i regs1.index regs1.parse mem.fields.recs
  have recordBytes := mem.fields.digest i hi
  have chainExists := existing_block_of_perm stack.freeable (by decide)
  have recExists := existing_block_of_load recordBytes (by decide)
  have writable := Mem.rangePerm_implies stack.freeable
    (show permOrder .Freeable .Writable from by decide)
  have bindings : FoldProof.Bindings ge := ⟨⟨_, rfl, rfl⟩, ⟨_, rfl, rfl⟩⟩
  obtain ⟨folded, foldedRun, newDigest, contents, perms⟩ :=
    FoldProof.chain_fold_in_env bindings hash d ev m chain records 0
      (recordDigestOffset ro (idx i)) chainExists recExists stack.digest recordBytes
      writable contracts.1 contracts.2
  change Run (.Callstate (.Internal f_chain_fold)
    [.Vptr chain 0, .Vptr records (recordDigestOffset ro (idx i))] .Kstop m)
    (.Returnstate (.Vint result.status) .Kstop folded) at foldedRun
  have call := call_in_context kc rfl foldedRun
  have regs2 := regs1.setAux _t'8 (.Vptr records ro) (by decide) (by decide) (by decide) (by decide)
  obtain ⟨t3, flag, regs3⟩ := afterFold folded chain v p vo po t2 i ok result.status regs2
  have keep (b : Block) (h : b ≠ chain) (fresh : b ≠ m.nextblock) : SameBlock m folded b :=
    ⟨contents b h fresh, fun lo hi k p => perms b lo hi k p fresh⟩
  have foldedMem := replayMemory_frame mem
    (keep v hv (existing_block_of_load mem.fields.certified (by decide)))
    (keep p hp (countBlockExisting m p po _ mem.fields.count)) (keep records hr recExists)
  obtain ⟨after, t4, inc, regs4, mem4, incPerm, incDigest⟩ :=
    tickRun folded chain v p records vo po ro t3 i inWord _ st cert failed runtime
      regs3 foldedMem hpv hrv layout
  have expected : replayStep (optionalHash hash) (d, ok) ev =
      (result.output, if result.status = 0 then ok else false) := by
    change replayStep (optionalHash hash) (d, ok) ev =
      (result.output, if result.status = 0 then ok else false)
    unfold replayStep optionalHash
    change (match (if result.status = 0 then some result.digest else none) with
      | some x => (x, ok)
      | none => (Digest.zero, false)) = _
    unfold HashResult.output
    by_cases status : result.status = 0
    · rw [ite_eq_left status, ite_eq_left status, ite_eq_left status]
    · rw [ite_eq_right status, ite_eq_right status, ite_eq_right status]
  change ∃ after t', _ ∧ LoopRegs t' v p vo po (i + 1) (replayStep (optionalHash hash) (d, ok) ev).2 ∧
    ReplayStack after chain (replayStep (optionalHash hash) (d, ok) ev).1 ∧ _
  rw [expected]
  have read : digestAt after chain 0 result.output :=
    (incDigest hv.symm 0 32).trans newDigest
  have free := (incPerm 0 32 .Cur .Freeable).trans
    ((perms chain 0 32 .Cur .Freeable chainExists).trans stack.freeable)
  exact ⟨after, t4, guarded.trans (enter.trans (call.trans (flag.trans inc))),
    regs4, ⟨read, free⟩, mem4⟩

theorem replayLoopRun (m : Mem) (chain v p records : Block) (vo po ro : Ptrofs)
    (t : TempEnv) (st : St) (i remaining : Nat) (sizei : i + remaining = st.recs.length)
    (cap : st.recs.length < 2^64) (d cert : Digest) (ok : Bool)
    (failed : BitVec 32) (runtime : BitVec 64) (hash : List UInt8 → HashResult)
    (contracts : HashContracts hash)
    (regs : LoopRegs t v p vo po i ok) (stack : ReplayStack m chain d)
    (mem : ReplayMemory m v p records vo po ro st cert failed (runtime + idx (i - 1)))
    (hv : v ≠ chain) (hp : p ≠ chain) (hr : records ≠ chain)
    (hpv : p ≠ v) (hrv : records ≠ v) (layout : vo.unsigned + 1896 ≤ 2^64) :
    let result := ((st.recs.map Prod.fst).drop i).foldl (replayStep (optionalHash hash)) (d, ok)
    ∃ after t', Run (RS replayLoop replayTail chain t m) (RS replayReport .Kstop chain t' after) ∧
      LoopRegs t' v p vo po st.recs.length result.2 ∧ ReplayStack after chain result.1 ∧
      ReplayMemory after v p records vo po ro st cert failed (runtime + idx (st.recs.length - 1)) := by
  induction remaining generalizing m t i d ok with
  | zero =>
    have eq : i = st.recs.length := by omega
    subst i
    rw [List.drop_eq_nil_of_le (by simp), List.foldl_nil]
    have guarded := countGuard m chain p po t st.recs.length st.recs.length cap cap
      mem.fields.count regs.parse regs.index
    rw [ite_eq_right (Nat.lt_irrefl _)] at guarded
    let t1 := set64 t _t'9 (idx st.recs.length)
    have tail : advance ge 3 (RS .Sbreak (.Kseq batch iterK) chain t1 m) =
        some (RS replayReport .Kstop chain t1 m) := rfl
    exact ⟨m, t1, guarded.trans (advance_sound tail), regs.setAux _t'9 (.Vlong (idx st.recs.length))
      (by decide) (by decide) (by decide) (by decide), stack, mem⟩
  | succ remaining ih =>
    have hi : i < st.recs.length := by omega
    obtain ⟨mid, t', step, regs', stack', mem'⟩ := replayIteration m chain v p records vo po ro
      t st i hi cap d cert ok failed runtime hash contracts regs stack mem hv hp hr hpv hrv layout
    let r := replayStep (optionalHash hash) (d, ok) st.recs[i].1
    obtain ⟨after, fin, tail, regEnd, stackEnd, memEnd⟩ :=
      ih mid t' (i + 1) (by omega) r.1 r.2 regs' stack' mem'
    have rest : (st.recs.map Prod.fst).drop i =
        st.recs[i].1 :: (st.recs.map Prod.fst).drop (i + 1) := by
      have valid : i < (st.recs.map Prod.fst).length := by simpa using hi
      rw [List.drop_eq_getElem_cons valid, List.getElem_map]
    rw [rest, List.foldl_cons]
    exact ⟨after, fin, step.trans tail, regEnd, stackEnd, memEnd⟩

end AttestReplayProof
