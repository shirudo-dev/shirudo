-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import chain_history
import Refinement

open CC ShirudoClight
open CC.Integers (Ptrofs)
namespace HistoryProof

abbrev Digest := Shirudo.Events.Digest
private abbrev ge := Chain_history.prog.globalenv
private abbrev f := Chain_history.f_chain_history_step
private def tag := Shirudo.Events.tagHistory ++ [0]
private def tagBlock : Block :=
  (ge.genv_genv.findSymbol Chain_history._tag).getD Positive.xH

private def copyTy : List Ty := [tptr tvoid, tptr tvoid, tulong]
private def hashTy : List Ty := [tptr tvoid, tulong, tptr tuchar]
private def clearTy : List Ty := [tptr tvoid, tint, tulong]
private def memcpy : ExtFun := .EF_external "memcpy"
  (mksignature [.Xptr, .Xptr, .Xlong] .Xptr cc_default)
private def sha256 : ExtFun := .EF_external "sha256_buffer"
  (mksignature [.Xptr, .Xlong, .Xptr] .Xint cc_default)
private def memset : ExtFun := .EF_external "memset"
  (mksignature [.Xptr, .Xint, .Xlong] .Xptr cc_default)
private def copyFd : FunDef := .External memcpy copyTy (tptr tvoid) cc_default
private def hashFd : FunDef := .External sha256 hashTy tint cc_default
private def clearFd : FunDef := .External memset clearTy (tptr tvoid) cc_default

structure Buffers where
  prev : Block
  op : Block
  out : Block
  prevOfs : Ptrofs
  opOfs : Ptrofs
  outOfs : Ptrofs

private def Buffers.p (b : Buffers) : Val := .Vptr b.prev b.prevOfs
private def Buffers.o (b : Buffers) : Val := .Vptr b.op b.opOfs
private def Buffers.d (b : Buffers) : Val := .Vptr b.out b.outOfs

private def locals (b : Block) : Env := emptyEnv.set Chain_history._buf (b, tarray tuchar 85)
private def temps (b : Buffers) : TempEnv :=
  (((createUndefTemps f.fn_temps).set Chain_history._prev b.p
    ).set Chain_history._operation_digest b.o).set Chain_history._out b.d

private def seqTail : Stmt → Stmt
  | .Ssequence _ rest => rest
  | _ => .Sskip

private def tail1 := seqTail f.fn_body
private def tail2 := seqTail tail1
private def tail3 := seqTail tail2
private def returnStmt := Stmt.Sreturn (some (.Etempvar Chain_history._ret tint))
private def saveStatus := Stmt.Sset Chain_history._ret (.Etempvar Chain_history._t'1 tint)

private def copyCont (b : Block) (args : Buffers) (rest : Stmt) : Cont :=
  .Kcall none f (locals b) (temps args) (.Kseq rest .Kstop)
private def hashCont (b : Block) (args : Buffers) : Cont :=
  .Kcall (some Chain_history._t'1) f (locals b) (temps args)
    (.Kseq saveStatus (.Kseq (seqTail tail3) .Kstop))
private def clearCont (b : Block) (args : Buffers) (status : BitVec 32) : Cont :=
  .Kcall none f (locals b)
    (((temps args).set Chain_history._t'1 (.Vint status)).set Chain_history._ret (.Vint status))
    (.Kseq returnStmt .Kstop)

set_option maxRecDepth 8192
set_option maxHeartbeats 3000000

private theorem start (m : Mem) (args : Buffers) :
    advance ge 3 (.Callstate (.Internal f) [args.p, args.o, args.d] .Kstop m) =
      some (.Callstate copyFd [.Vptr m.nextblock 0, .Vptr tagBlock 0, .Vlong 21]
        (copyCont m.nextblock args tail1) (Mem.alloc m 0 85).1) := by
  cases args <;> rfl

private theorem nextPrev (m : Mem) (b : Block) (args : Buffers) :
    advance ge 4 (.Returnstate (.Vptr b 0) (copyCont b args tail1) m) =
      some (.Callstate copyFd [.Vptr b 21, args.p, .Vlong 32] (copyCont b args tail2) m) := by
  cases args <;> rfl

private theorem nextOp (m : Mem) (b : Block) (args : Buffers) :
    advance ge 4 (.Returnstate (.Vptr b 21) (copyCont b args tail2) m) =
      some (.Callstate copyFd [.Vptr b 53, args.o, .Vlong 32] (copyCont b args tail3) m) := by
  cases args <;> rfl

private theorem nextHash (m : Mem) (b : Block) (args : Buffers) :
    advance ge 5 (.Returnstate (.Vptr b 53) (copyCont b args tail3) m) =
      some (.Callstate hashFd [.Vptr b 0, .Vlong 85, args.d] (hashCont b args) m) := by
  cases args <;> rfl

private theorem set_append (xs ys : List MemVal) (ofs : _root_.Int) (c : ZMap MemVal) :
    Mem.setN ys (ofs + xs.length) (Mem.setN xs ofs c) = Mem.setN (xs ++ ys) ofs c := by
  induction xs generalizing ofs c with
  | nil => simp [Mem.setN]
  | cons b xs ih =>
    simp only [List.length_cons, List.cons_append, Mem.setN]
    rw [show ofs + ((xs.length + 1 : Nat) : _root_.Int) = ofs + 1 + xs.length by omega]
    exact ih (ofs + 1) (ZMap.set ofs b c)

private theorem storeRange {m m' : Mem} {b : Block} {ofs : _root_.Int}
    {xs : List MemVal} (h : Mem.storebytes m b ofs xs = some m')
    (other : Block) (lo hi : _root_.Int) (p : Permission) :
    Mem.rangePerm m' other lo hi .Cur p = Mem.rangePerm m other lo hi .Cur p :=
  Mem.rangePerm_congr (fun x => Mem.perm_storebytes h other x .Cur p)

private theorem allocRange (m : Mem) (lo hi : _root_.Int)
    (hlo : 0 ≤ lo) (hhi : hi ≤ 85) :
    Mem.rangePerm (Mem.alloc m 0 85).1 m.nextblock lo hi .Cur .Freeable = true :=
  Mem.rangePerm_intro _ _ _ _ _ _
    (fun x hx hy => Mem.perm_alloc_same m 0 85 x .Cur (by omega) (by omega))

private theorem loadAfterAlloc (m : Mem) (b : Block) (ofs n : _root_.Int)
    (hb : b ≠ m.nextblock) :
    Mem.loadbytes (Mem.alloc m 0 85).1 b ofs n = Mem.loadbytes m b ofs n := by
  unfold Mem.loadbytes
  rw [Mem.rangePerm_congr (fun x => Mem.perm_alloc_other m 0 85 b hb x .Cur .Readable),
    Mem.alloc_contents, PMap.gso _ _ _ _ (Ne.symm hb)]

private theorem loadAfterStore {m m' : Mem} {b : Block} {ofs : _root_.Int}
    {xs : List MemVal} (h : Mem.storebytes m b ofs xs = some m')
    (other : Block) (start count : _root_.Int) (hne : other ≠ b) :
    Mem.loadbytes m' other start count = Mem.loadbytes m other start count := by
  unfold Mem.loadbytes
  rw [Mem.rangePerm_congr (fun x => Mem.perm_storebytes h other x .Cur .Readable),
    Mem.storebytes_contents h, PMap.gso _ _ _ _ (Ne.symm hne)]

/-- The byte-copy contract used by the CBMC model, restricted to valid
nonoverlapping copy locations. -/
def CopyContract : Prop :=
  ∀ m m' dst src dstOfs srcOfs n xs,
    dst ≠ src →
    Mem.loadbytes m src (Ptrofs.unsigned srcOfs) (n.toNat : _root_.Int) = some xs →
    Mem.storebytes m dst (Ptrofs.unsigned dstOfs) xs = some m' →
    externalCall memcpy ge.genv_genv.toSenv
      [.Vptr dst dstOfs, .Vptr src srcOfs, .Vlong n] m E0 (.Vptr dst dstOfs) m'

private theorem copyStep (contract : CopyContract) (k : Cont)
    (m m' : Mem) (dst src : Block) (dstOfs srcOfs : Ptrofs)
    (n : BitVec 64) (xs : List MemVal) (hne : dst ≠ src)
    (hload : Mem.loadbytes m src (Ptrofs.unsigned srcOfs) (n.toNat : _root_.Int) = some xs)
    (hstore : Mem.storebytes m dst (Ptrofs.unsigned dstOfs) xs = some m') :
    Steps (SStep ge (FunctionEntry2 ge))
      (.Callstate copyFd [.Vptr dst dstOfs, .Vptr src srcOfs, .Vlong n] k m)
      (.Returnstate (.Vptr dst dstOfs) k m') :=
  Steps.one (Step.external_function _ _ _ _ _ _ _ _ _ _
    (contract m m' dst src dstOfs srcOfs n xs hne hload hstore))

/-- The generated code reaches SHA-256 with precisely the message in
`Shirudo.Events.historyBytes`, for arbitrary digest values and valid input
blocks. The theorem uses the byte-copy contract from the CBMC model. -/
theorem chain_history_message (contract : CopyContract) (m : Mem) (args : Buffers)
    (prev op : Digest) (htne : tagBlock ≠ m.nextblock)
    (hpne : args.prev ≠ m.nextblock) (hone : args.op ≠ m.nextblock)
    (ht : Mem.loadbytes m tagBlock 0 21 = some (memBytes tag))
    (hp : Mem.loadbytes m args.prev (Ptrofs.unsigned args.prevOfs) 32 = some (memBytes prev.bytes))
    (ho : Mem.loadbytes m args.op (Ptrofs.unsigned args.opOfs) 32 = some (memBytes op.bytes)) :
    ∃ atHash, Steps (SStep ge (FunctionEntry2 ge))
      (.Callstate (.Internal f) [args.p, args.o, args.d] .Kstop m)
      (.Callstate hashFd [.Vptr m.nextblock 0, .Vlong 85, args.d] (hashCont m.nextblock args) atHash) ∧
    (Mem.loadbytes atHash m.nextblock 0 85 =
      some (memBytes (Shirudo.Events.historyBytes prev op))) ∧
    Mem.rangePerm atHash m.nextblock 0 85 .Cur .Freeable = true ∧
    ∀ other lo hi p, other ≠ m.nextblock →
      Mem.rangePerm atHash other lo hi .Cur p = Mem.rangePerm m other lo hi .Cur p := by
  let b := m.nextblock
  let m0 := (Mem.alloc m 0 85).1
  have lenT : (memBytes tag).length = 21 := rfl
  have lenP : (memBytes prev.bytes).length = 32 := by simp [memBytes, prev.length_eq]
  have lenO : (memBytes op.bytes).length = 32 := by simp [memBytes, op.length_eq]
  have w1 : Mem.rangePerm m0 b 0 (0 + ↑(memBytes tag).length) .Cur .Writable = true := by
    rw [lenT]
    exact Mem.rangePerm_implies (allocRange m 0 21 (by decide) (by decide)) (by decide)
  obtain ⟨m1, wT⟩ := Mem.storebytes_isSome w1
  have w2 : Mem.rangePerm m1 b 21 (21 + ↑(memBytes prev.bytes).length) .Cur .Writable = true := by
    rw [lenP, storeRange wT]
    exact Mem.rangePerm_implies (allocRange m 21 53 (by decide) (by decide)) (by decide)
  obtain ⟨m2, wP⟩ := Mem.storebytes_isSome w2
  have w3 : Mem.rangePerm m2 b 53 (53 + ↑(memBytes op.bytes).length) .Cur .Writable = true := by
    rw [lenO, storeRange wP, storeRange wT]
    exact Mem.rangePerm_implies (allocRange m 53 85 (by decide) (by decide)) (by decide)
  obtain ⟨m3, wO⟩ := Mem.storebytes_isSome w3
  have rT : Mem.loadbytes m0 tagBlock 0 21 = some (memBytes tag) :=
    (loadAfterAlloc m tagBlock 0 21 htne).trans ht
  have rP : Mem.loadbytes m1 args.prev (Ptrofs.unsigned args.prevOfs) 32 = some (memBytes prev.bytes) := by
    rw [loadAfterStore wT _ _ _ hpne]
    exact (loadAfterAlloc m _ _ _ hpne).trans hp
  have rO : Mem.loadbytes m2 args.op (Ptrofs.unsigned args.opOfs) 32 = some (memBytes op.bytes) := by
    rw [loadAfterStore wP _ _ _ hone, loadAfterStore wT _ _ _ hone]
    exact (loadAfterAlloc m _ _ _ hone).trans ho
  refine ⟨m3, ?_, ?_, ?_, ?_⟩
  · exact (advance_sound (start m args)).trans
      ((copyStep contract _ _ _ _ _ 0 0 21 _ (Ne.symm htne) rT wT).trans
      ((advance_sound (nextPrev m1 b args)).trans
      ((copyStep contract _ _ _ _ _ 21 args.prevOfs 32 _ (Ne.symm hpne) rP wP).trans
      ((advance_sound (nextOp m2 b args)).trans
      ((copyStep contract _ _ _ _ _ 53 args.opOfs 32 _ (Ne.symm hone) rO wO).trans
        (advance_sound (nextHash m3 b args)))))))
  · have rp : Mem.rangePerm m3 b 0 85 .Cur .Readable = true := by
      rw [storeRange wO, storeRange wP, storeRange wT]
      exact Mem.rangePerm_implies (allocRange m 0 85 (by decide) (by decide)) (by decide)
    rw [Mem.loadbytes_result (by simpa using rp),
      Mem.storebytes_contents wO, PMap.gss, Mem.storebytes_contents wP, PMap.gss,
      Mem.storebytes_contents wT, PMap.gss]
    have hTP := set_append (memBytes tag) (memBytes prev.bytes) 0
      (PMap.get b m0.contents)
    rw [lenT] at hTP
    change Mem.setN (memBytes prev.bytes) 21 _ = _ at hTP
    rw [hTP]
    have hAll := set_append (memBytes tag ++ memBytes prev.bytes) (memBytes op.bytes) 0
      (PMap.get b m0.contents)
    simp only [List.length_append, lenT, lenP] at hAll
    change Mem.setN (memBytes op.bytes) 53 _ = _ at hAll
    rw [hAll]
    have h := Mem.getN_setN_same (memBytes tag ++ memBytes prev.bytes ++ memBytes op.bytes) 0
      (PMap.get b m0.contents)
    simp only [List.length_append, lenT, lenP, lenO] at h
    change Mem.getN 85 _ _ = _ at h
    change some (Mem.getN 85 _ _) = _
    rw [h]
    simp [Shirudo.Events.historyBytes, tag, memBytes, List.map_append]
  · rw [storeRange wO, storeRange wP, storeRange wT]
    exact allocRange m 0 85 (by decide) (by decide)
  · intro other lo hi p hne
    rw [storeRange wO, storeRange wP, storeRange wT]
    exact Mem.rangePerm_congr
      (fun x => Mem.perm_alloc_other m 0 85 other hne x .Cur p)

theorem initialized_tag :
    Mem.loadbytes (Chain_history.prog.initMem.getD Mem.empty) tagBlock 0 21 =
      some (memBytes tag) := by decide +kernel


private def saved (args : Buffers) (status : BitVec 32) : TempEnv :=
    (((temps args).set Chain_history._t'1 (.Vint status)).set Chain_history._ret (.Vint status))

private theorem zeroPath (m : Mem) (b : Block) (args : Buffers) :
    advance ge 7 (.Returnstate (.Vint 0) (hashCont b args) m) =
      some (.State f returnStmt .Kstop (locals b) (saved args 0) m) := by
  cases args <;> rfl

private theorem errorPath (m : Mem) (b : Block) (args : Buffers) (status : BitVec 32)
    (hnz : status ≠ 0) :
    advance ge 7 (.Returnstate (.Vint status) (hashCont b args) m) =
      some (.Callstate clearFd [args.d, .Vint 0, .Vlong 32] (clearCont b args status) m) := by
  have hg : Cop.boolVal (.Vint status) tint m = some true := by
    change some (!(status == (0#32))) = some true
    have he : status ≠ 0#32 := hnz
    simp [he]
  have hpre : advance ge 5 (.Returnstate (.Vint status) (hashCont b args) m) =
      some (.State f (match seqTail tail3 with | .Ssequence c _ => c | _ => .Sskip)
        (.Kseq returnStmt .Kstop) (locals b) (saved args status) m) := by
    cases args <;> rfl
  have splitAdvance (i j : Nat) (s t : State) (hh : advance ge i s = some t) :
      advance ge (j + i) s = advance ge j t := by
    induction i generalizing s with
    | zero =>
      have he : s = t := Option.some.inj hh
      subst t
      rfl
    | succ i ih =>
      change (match doStep ge s with | some ([], n) => advance ge i n | _ => none) = some t at hh
      change (match doStep ge s with | some ([], n) => advance ge (j + i) n | _ => none) = _
      cases hs : doStep ge s with
      | none => simp [hs] at hh
      | some p =>
        obtain ⟨trace, dst⟩ := p
        cases trace with
        | cons e ts => simp [hs] at hh
        | nil =>
          simp only [hs] at hh ⊢
          exact ih dst hh
  refine (splitAdvance 5 2 _ _ hpre).trans ?_
  have rd : (saved args status).get Chain_history._ret = some (.Vint status) :=
    PTree.gss _ _ _
  have hstep : doStep ge (.State f
      (match seqTail tail3 with | .Ssequence c _ => c | _ => .Sskip)
      (.Kseq returnStmt .Kstop) (locals b) (saved args status) m) =
    some (E0, .State f
      (match (match seqTail tail3 with | .Ssequence c _ => c | _ => .Sskip) with
        | .Sifthenelse _ c _ => c | _ => .Sskip)
      (.Kseq returnStmt .Kstop) (locals b) (saved args status) m) := by
    have h := hg
    simp only [tail3, tail2, tail1, seqTail, Chain_history.f_chain_history_step,
      doStep, doEvalExpr, rd, typeof, h]
    rfl
  rw [advance, hstep]
  cases args <;> rfl

private theorem clearPath (m : Mem) (b : Block) (args : Buffers) (status : BitVec 32) :
    advance ge 2 (.Returnstate args.d (clearCont b args status) m) =
      some (.State f returnStmt .Kstop (locals b) (saved args status) m) := by
  cases args <;> rfl

private theorem returnPath (m m' : Mem) (b : Block) (args : Buffers) (status : BitVec 32)
    (hfree : Mem.free m b 0 85 = some m') :
    advance ge 1 (.State f returnStmt .Kstop (locals b) (saved args status) m) =
      some (.Returnstate (.Vint status) .Kstop m') := by
  have blocks : blocksOfEnv ge.genv_cenv (locals b) = [(b, 0, 85)] := rfl
  simp only [advance, doStep, E0, returnStmt, doEvalExpr, saved, PTree.gss, blocks, typeof, callCont]
  have cast : Cop.semCast (.Vint status) tint f.fn_return m = some (.Vint status) := rfl
  rw [cast]
  simp [Mem.freeList, hfree]

/-- SHA-256 may select any digest and status allowed by the CBMC
model. On a failed hash that model writes zeros. -/
def HashContract (hash : List UInt8 → HashResult) : Prop :=
  ∀ args before ret after, sha256Buffer hash args before ret after →
    externalCall sha256 ge.genv_genv.toSenv args before E0 ret after

def ClearContract : Prop :=
  ∀ m m' dst ofs,
    Mem.storebytes m dst (Ptrofs.unsigned ofs) (memBytes Shirudo.Events.Digest.zero.bytes) = some m' →
    externalCall memset ge.genv_genv.toSenv [.Vptr dst ofs, .Vint 0, .Vlong 32]
      m E0 (.Vptr dst ofs) m'

private theorem leaveHistory (m : Mem) (b : Block) (args : Buffers) (status : BitVec 32)
    (hne : args.out ≠ b) (hfree : Mem.rangePerm m b 0 85 .Cur .Freeable = true)
    (expected : Digest)
    (hread : Mem.loadbytes m args.out (Ptrofs.unsigned args.outOfs) 32 = some (memBytes expected.bytes)) :
    ∃ after, Steps (SStep ge (FunctionEntry2 ge))
      (.State f returnStmt .Kstop (locals b) (saved args status) m)
      (.Returnstate (.Vint status) .Kstop after) ∧
      Mem.loadbytes after args.out (Ptrofs.unsigned args.outOfs) 32 = some (memBytes expected.bytes) := by
  refine ⟨Mem.uncheckedFree m b 0 85, advance_sound (returnPath m _ b args status
    (Mem.free_isSome hfree)), ?_⟩
  unfold Mem.loadbytes at hread ⊢
  rw [Mem.rangePerm_congr (fun x => Mem.perm_free_other m b 0 85 args.out hne x .Cur .Readable),
    Mem.uncheckedFree_contents]
  exact hread

private theorem loadWritten (m m' : Mem) (args : Buffers) (result : Digest)
    (hw : Mem.rangePerm m args.out (Ptrofs.unsigned args.outOfs)
      (Ptrofs.unsigned args.outOfs + 32) .Cur .Writable = true)
    (hs : Mem.storebytes m args.out (Ptrofs.unsigned args.outOfs) (memBytes result.bytes) = some m') :
    Mem.loadbytes m' args.out (Ptrofs.unsigned args.outOfs) 32 = some (memBytes result.bytes) := by
  have len : (memBytes result.bytes).length = 32 := by simp [memBytes, result.length_eq]
  have hr : Mem.rangePerm m' args.out (Ptrofs.unsigned args.outOfs)
      (Ptrofs.unsigned args.outOfs + ↑(memBytes result.bytes).length) .Cur .Readable = true := by
    rw [storeRange hs, len]
    exact Mem.rangePerm_implies hw (by decide)
  simpa only [len, show ((32 : Nat) : CC.Z) = 32 from rfl] using Mem.loadbytes_storebytes_same hs hr

/-- The exported history step matches the existing Events hash model on
success, and propagates the status and zeroes the output on failure. -/
theorem chain_history_refines (copy : CopyContract) (clear : ClearContract)
    (hash : List UInt8 → HashResult) (sha : HashContract hash)
    (m : Mem) (args : Buffers) (prev op : Digest)
    (htne : tagBlock ≠ m.nextblock) (hpne : args.prev ≠ m.nextblock)
    (hone : args.op ≠ m.nextblock) (hdne : args.out ≠ m.nextblock)
    (ht : Mem.loadbytes m tagBlock 0 21 = some (memBytes tag))
    (hp : Mem.loadbytes m args.prev (Ptrofs.unsigned args.prevOfs) 32 = some (memBytes prev.bytes))
    (ho : Mem.loadbytes m args.op (Ptrofs.unsigned args.opOfs) 32 = some (memBytes op.bytes))
    (hw : Mem.rangePerm m args.out (Ptrofs.unsigned args.outOfs)
      (Ptrofs.unsigned args.outOfs + 32) .Cur .Writable = true) :
    let result := hash (Shirudo.Events.historyBytes prev op)
    let expected := if result.status = 0 then
      Shirudo.Events.historyStep (fun xs => (hash xs).digest) prev op else Shirudo.Events.Digest.zero
    ∃ after, Steps (SStep ge (FunctionEntry2 ge))
      (.Callstate (.Internal f) [args.p, args.o, args.d] .Kstop m)
      (.Returnstate (.Vint result.status) .Kstop after) ∧
    Mem.loadbytes after args.out (Ptrofs.unsigned args.outOfs) 32 =
      some (memBytes expected.bytes) := by
  intro result expected
  change ∃ after, Steps (SStep ge (FunctionEntry2 ge))
      (.Callstate (.Internal f) [args.p, args.o, args.d] .Kstop m)
      (.Returnstate (.Vint result.status) .Kstop after) ∧
    Mem.loadbytes after args.out (Ptrofs.unsigned args.outOfs) 32 =
      some (memBytes result.output.bytes)
  let b := m.nextblock
  obtain ⟨mHash, runPrefix, hs, hlocal, hperm⟩ :=
    chain_history_message copy m args prev op htne hpne hone ht hp ho
  have hWritable : Mem.rangePerm mHash args.out (Ptrofs.unsigned args.outOfs)
      (Ptrofs.unsigned args.outOfs + 32) .Cur .Writable = true := by
    rw [hperm _ _ _ _ hdne]
    exact hw
  have len : (memBytes result.output.bytes).length = 32 :=
    by simp [memBytes, result.output.length_eq]
  have hW : Mem.rangePerm mHash args.out (Ptrofs.unsigned args.outOfs)
      (Ptrofs.unsigned args.outOfs + ↑(memBytes result.output.bytes).length) .Cur .Writable = true := by
    rw [len]
    exact hWritable
  obtain ⟨mOut, wOut⟩ := Mem.storebytes_isSome hW
  have hmodel : sha256Buffer hash [.Vptr b 0, .Vlong 85, args.d] mHash
      (.Vint result.status) mOut :=
    ⟨b, 0, 85, args.out, args.outOfs, Shirudo.Events.historyBytes prev op,
      rfl, hs, rfl, wOut⟩
  have hashStep := Steps.one (R := SStep ge (FunctionEntry2 ge))
    (Step.external_function sha256 hashTy tint cc_default _ (hashCont b args) _ _ _ _
      (sha _ _ _ _ hmodel))
  have hfree : Mem.rangePerm mOut b 0 85 .Cur .Freeable = true := by
    rw [storeRange wOut]
    exact hlocal
  by_cases hzero : result.status = 0
  · obtain ⟨after, runEnd, hread⟩ :=
      leaveHistory mOut b args 0 hdne hfree result.output
        (loadWritten mHash mOut args result.output hWritable wOut)
    refine ⟨after, ?_, hread⟩
    rw [hzero] at hashStep ⊢
    exact runPrefix.trans (hashStep.trans
      ((advance_sound (zeroPath mOut b args)).trans runEnd))
  · have zeroLen : (memBytes Shirudo.Events.Digest.zero.bytes).length = 32 :=
      by simp [memBytes, Shirudo.Events.Digest.zero]
    have hwOut : Mem.rangePerm mOut args.out (Ptrofs.unsigned args.outOfs)
        (Ptrofs.unsigned args.outOfs + 32) .Cur .Writable = true := by
      rw [storeRange wOut]
      exact hWritable
    have hWZero : Mem.rangePerm mOut args.out (Ptrofs.unsigned args.outOfs)
        (Ptrofs.unsigned args.outOfs + ↑(memBytes Shirudo.Events.Digest.zero.bytes).length) .Cur .Writable = true := by
      rw [zeroLen]
      exact hwOut
    obtain ⟨mClear, wClear⟩ := Mem.storebytes_isSome hWZero
    have hfree' : Mem.rangePerm mClear b 0 85 .Cur .Freeable = true := by
      rw [storeRange wClear]
      exact hfree
    have clearStep := Steps.one (R := SStep ge (FunctionEntry2 ge))
      (Step.external_function memset clearTy (tptr tvoid) cc_default _
        (clearCont b args result.status) _ _ _ _ (clear _ _ _ _ wClear))
    obtain ⟨after, runEnd, hread⟩ :=
      leaveHistory mClear b args result.status hdne hfree' Shirudo.Events.Digest.zero
        (loadWritten mOut mClear args Shirudo.Events.Digest.zero hwOut wClear)
    refine ⟨after, runPrefix.trans (hashStep.trans
      ((advance_sound (errorPath mOut b args result.status hzero)).trans
      (clearStep.trans ((advance_sound (clearPath mClear b args result.status)).trans runEnd)))), ?_⟩
    simpa only [HashResult.output, hzero, ite_false] using hread

#print axioms chain_history_refines


private theorem existing_block_of_perm {m : Mem} {b : Block} {lo hi : _root_.Int}
    {p : Permission} (h : Mem.rangePerm m b lo hi .Cur p = true) (hne : lo < hi) :
    b ≠ m.nextblock := by
  intro he
  have hp := Mem.rangePerm_perm m b lo hi .Cur p h lo (Int.le_refl _) hne
  have hvalid := Mem.perm_valid_block m b lo .Cur p hp
  rw [he, Positive.lt_iff] at hvalid
  exact Nat.lt_irrefl _ hvalid

private theorem existing_block_of_load {m : Mem} {b : Block} {ofs n : _root_.Int}
    {xs : List MemVal} (h : Mem.loadbytes m b ofs n = some xs) (hn : 0 < n) :
    b ≠ m.nextblock := by
  unfold Mem.loadbytes at h
  split at h
  · rename_i hp
    exact existing_block_of_perm hp (by omega)
  · cases h

/-- The literal keeps its generated value when the caller allocates buffers. -/
theorem history_tag_after_alloc (m : Mem) (lo hi : _root_.Int)
    (h : Mem.loadbytes m tagBlock 0 21 = some (memBytes tag)) :
    Mem.loadbytes (Mem.alloc m lo hi).1 tagBlock 0 21 = some (memBytes tag) := by
  have hb := existing_block_of_load h (by decide)
  unfold Mem.loadbytes at h ⊢
  rw [Mem.rangePerm_congr (fun x => Mem.perm_alloc_other m lo hi tagBlock hb x .Cur .Readable),
    Mem.alloc_contents, PMap.gso _ _ _ _ (Ne.symm hb)]
  exact h

/-- The literal keeps its generated value when the caller stores into another block. -/
theorem history_tag_after_store {m m' : Mem} {dst : Block} {ofs : _root_.Int}
    {data : List MemVal} (hstore : Mem.storebytes m dst ofs data = some m')
    (hne : tagBlock ≠ dst) (h : Mem.loadbytes m tagBlock 0 21 = some (memBytes tag)) :
    Mem.loadbytes m' tagBlock 0 21 = some (memBytes tag) :=
  (loadAfterStore hstore tagBlock 0 21 hne).trans h

/-- Each execution prefix agrees with the witness from the existing history proof.
The empty trace also excludes a competing visible step. -/
private theorem history_prefix {s final : State}
    (run : Steps (SStep ge (FunctionEntry2 ge)) s final)
    (stop : ∀ t next, ¬ Step2 ge final t next) :
    ∀ t reached, Star (Step2 ge) s t reached →
      t = E0 ∧ Steps (SStep ge (FunctionEntry2 ge)) reached final := by
  induction run with
  | refl source =>
    intro t reached h
    cases h with
    | refl => exact ⟨rfl, Steps.refl _⟩
    | step _ _ _ _ _ _ hr _ _ => exact (stop _ _ hr).elim
  | step source mid dest h1 h2 ih =>
    intro t reached h
    cases h with
    | refl => exact ⟨rfl, Steps.step _ _ _ h1 h2⟩
    | step _ t1 next t2 _ _ hr ht he =>
      obtain ⟨matchTrace, unique⟩ :=
        step_determ (entryDeterm_functionEntry2 ge)
          (program_symbolsInjective Chain_history.prog) h1 hr
      have ht1 : t1 = E0 := by cases matchTrace; rfl
      have hnext := unique ht1.symm
      subst next
      obtain ⟨ht2, htail⟩ := ih stop _ _ ht
      exact ⟨by simp [he, ht1, ht2, Eapp, E0], htail⟩

/-- A valid call terminates silently and every Clight execution prefix under
these realized external contracts leads to the specified return and output.
Inputs and output may alias because the digests are copied before the hash.
The initialized tag is preserved by allocation and stores to other blocks. -/
theorem chain_history_refines_all (copy : CopyContract) (clear : ClearContract)
    (hash : List UInt8 → HashResult) (sha : HashContract hash)
    (m : Mem) (args : Buffers) (prev op : Digest)
    (ht : Mem.loadbytes m tagBlock 0 21 = some (memBytes tag))
    (hp : Mem.loadbytes m args.prev (Ptrofs.unsigned args.prevOfs) 32 = some (memBytes prev.bytes))
    (ho : Mem.loadbytes m args.op (Ptrofs.unsigned args.opOfs) 32 = some (memBytes op.bytes))
    (hw : Mem.rangePerm m args.out (Ptrofs.unsigned args.outOfs)
      (Ptrofs.unsigned args.outOfs + 32) .Cur .Writable = true) :
    let result := hash (Shirudo.Events.historyBytes prev op)
    let expected := if result.status = 0 then
      Shirudo.Events.historyStep (fun xs => (hash xs).digest) prev op else Shirudo.Events.Digest.zero
    let source := State.Callstate (.Internal f) [args.p, args.o, args.d] .Kstop m
    ∃ after,
      let final := State.Returnstate (.Vint result.status) .Kstop after
      Steps (SStep ge (FunctionEntry2 ge)) source final ∧
      Mem.loadbytes after args.out (Ptrofs.unsigned args.outOfs) 32 =
        some (memBytes expected.bytes) ∧
      ∀ t reached, Star (Step2 ge) source t reached →
        t = E0 ∧ Steps (SStep ge (FunctionEntry2 ge)) reached final := by
  obtain ⟨after, run, readOut⟩ := chain_history_refines copy clear hash sha m args prev op
    (existing_block_of_load ht (by decide)) (existing_block_of_load hp (by decide))
    (existing_block_of_load ho (by decide)) (existing_block_of_perm hw (by omega)) ht hp ho hw
  exact ⟨after, run, readOut, history_prefix run (fun _ _ => finalState_nostep (.intro _ _))⟩

#print axioms chain_history_refines_all

end HistoryProof
