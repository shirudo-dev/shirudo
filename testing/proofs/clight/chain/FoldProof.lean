-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import RefinementSupport
import FoldGenerated

open CC ShirudoClight
open CC.Integers (Ptrofs)

namespace FoldProof

private theorem getN_append (count tail : Nat) (offset : Int) (contents : ZMap MemVal) :
    Mem.getN (count + tail) offset contents =
      Mem.getN count offset contents ++ Mem.getN tail (offset + count) contents := by
  induction count generalizing offset with
  | zero => simp [Mem.getN]
  | succ count ih =>
    rw [show count + 1 + tail = count + tail + 1 by omega]
    simp only [Mem.getN, List.cons_append]
    rw [ih]
    simp [Int.natCast_succ, Int.add_left_comm, Int.add_comm]

private theorem memBytes_append (left right : List UInt8) :
    memBytes (left ++ right) = memBytes left ++ memBytes right := by
  simp [memBytes]

/-- Reading an adjacent pair of 32-byte copies gives exactly the input
that Shirudo.Events.fold passes to SHA-256. -/
theorem read_copied_pair (m m1 m2 : Mem) (buf : Block)
    (r event : Shirudo.Events.Digest)
    (h1 : Mem.storebytes m buf 0 (memBytes r.bytes) = some m1)
    (h2 : Mem.storebytes m1 buf 32 (memBytes event.bytes) = some m2)
    (hread : Mem.rangePerm m2 buf 0 64 .Cur .Readable = true) :
    Mem.loadbytes m2 buf 0 64 = some (memBytes (r.bytes ++ event.bytes)) := by
  rw [Mem.loadbytes_result (by simpa using hread), memBytes_append]
  change some (Mem.getN (32 + 32) 0 (PMap.get buf m2.contents)) = _
  rw [getN_append, Mem.storebytes_contents h2, PMap.gss]
  have hr_len : (memBytes r.bytes).length = 32 := by simp [memBytes, r.length_eq]
  have he_len : (memBytes event.bytes).length = 32 := by simp [memBytes, event.length_eq]
  rw [show (0 : Int) + ((32 : Nat) : Int) = 32 by decide,
    Mem.getN_setN_outside _ 32 32 0 _ (Or.inl (by decide)),
    Mem.storebytes_contents h1, PMap.gss]
  have hleft := Mem.getN_setN_same (memBytes r.bytes) 0 (PMap.get buf m.contents)
  have hright := Mem.getN_setN_same (memBytes event.bytes) 32
    (Mem.setN (memBytes r.bytes) 0 (PMap.get buf m.contents))
  rw [hr_len] at hleft
  rw [he_len] at hright
  rw [hleft, hright]

/-- The CBMC bytewise memcpy model reads the source and writes exactly
that slice to the destination. -/
def memcpyResult (args : List Val) (before : Mem) (ret : Val) (after : Mem) : Prop :=
  ∃ dst dstOffset src srcOffset n bytes,
    args = [.Vptr dst dstOffset, .Vptr src srcOffset, .Vlong n] ∧
    Mem.loadbytes before src (Ptrofs.unsigned srcOffset) (n.toNat : CC.Z) = some bytes ∧
    ret = .Vptr dst dstOffset ∧
    Mem.storebytes before dst (Ptrofs.unsigned dstOffset) bytes = some after

theorem fold_hash_result (hash : List UInt8 → HashResult)
    (r event : Shirudo.Events.Digest) (m m1 m2 m3 : Mem) (buf dst : Block)
    (dstOffset : Ptrofs)
    (h1 : Mem.storebytes m buf 0 (memBytes r.bytes) = some m1)
    (h2 : Mem.storebytes m1 buf 32 (memBytes event.bytes) = some m2)
    (hread : Mem.rangePerm m2 buf 0 64 .Cur .Readable = true)
    (hout : Mem.storebytes m2 dst (Ptrofs.unsigned dstOffset)
      (memBytes (hash (r.bytes ++ event.bytes)).output.bytes) = some m3) :
    sha256Buffer hash [.Vptr buf 0, .Vlong 64, .Vptr dst dstOffset] m2
      (.Vint (hash (r.bytes ++ event.bytes)).status) m3 :=
  ⟨buf, 0, 64, dst, dstOffset, r.bytes ++ event.bytes,
    rfl, read_copied_pair m m1 m2 buf r event h1 h2 hread, rfl, hout⟩

private abbrev chainId := Fold._chain
private abbrev eventId := Fold._event
private abbrev catId := Fold._cat
private abbrev retId := Fold._t'1
private abbrev copyId := Fold._memcpy
private abbrev hashId := Fold._sha256_buffer

def copyTys : List Ty := [tptr tvoid, tptr tvoid, tulong]
def hashTys : List Ty := [tptr tvoid, tulong, tptr tuchar]
def memcpy : ExtFun :=
  .EF_external "memcpy" (mksignature [.Xptr, .Xptr, .Xlong] .Xptr cc_default)
def sha256 : ExtFun :=
  .EF_external "sha256_buffer" (mksignature [.Xptr, .Xlong, .Xptr] .Xint cc_default)
def copyFd : FunDef := .External memcpy copyTys (tptr tvoid) cc_default
def hashFd : FunDef := .External sha256 hashTys tint cc_default

private def catTy : Ty := .Tarray tuchar 64 noattr
private def cat : Expr := .Evar catId catTy
private def chain : Expr := .Etempvar chainId (tptr tuchar)
private def ev : Expr := .Etempvar eventId (tptr tuchar)

private def copyStmt (dst src : Expr) : Stmt :=
  .Scall none (.Evar copyId (.Tfunction copyTys (tptr tvoid) cc_default))
    [dst, src, .Econst_int 32 tint]
private def copyEvent : Stmt := copyStmt
  (.Ebinop .Oadd cat (.Econst_int 32 tint) (tptr tuchar)) ev
private def hashStmt : Stmt :=
  .Scall (some retId) (.Evar hashId (.Tfunction hashTys tint cc_default))
    [cat, .Esizeof catTy tulong, chain]
private def retStmt : Stmt := .Sreturn (some (.Etempvar retId tint))

private abbrev f := Fold.f_chain_fold
variable {ge : CGenv}

structure Bindings (ge : CGenv) : Prop where
  copy : ∃ b, Genv.findSymbol ge.genv_genv copyId = some b ∧
    Genv.findFunctPtr ge.genv_genv b = some copyFd
  hash : ∃ b, Genv.findSymbol ge.genv_genv hashId = some b ∧
    Genv.findFunctPtr ge.genv_genv b = some hashFd
private def locals (b : Block) : Env := emptyEnv.set catId (b, catTy)
private def temps (chain event : Val) : TempEnv :=
  ((createUndefTemps f.fn_temps).set chainId chain).set eventId event

private def copyChainCont (b : Block) (chain event : Val) : Cont :=
  .Kcall none f (locals b) (temps chain event)
    (.Kseq (.Ssequence copyEvent (.Ssequence hashStmt retStmt)) .Kstop)
private def copyEventCont (b : Block) (chain event : Val) : Cont :=
  .Kcall none f (locals b) (temps chain event) (.Kseq (.Ssequence hashStmt retStmt) .Kstop)
private def hashCont (b : Block) (chain event : Val) : Cont :=
  .Kcall (some retId) f (locals b) (temps chain event) (.Kseq retStmt .Kstop)

private theorem enterExternal (m : Mem) (k : Cont) (e : Env) (t : TempEnv)
    (id : Ident) (dest : Option Ident) (ef : ExtFun) (tys : List Ty) (res : Ty)
    (args : List Expr) (vals : List Val) (b : Block)
    (localNone : e.get id = none)
    (symbol : Genv.findSymbol ge.genv_genv id = some b)
    (fn : Genv.findFunctPtr ge.genv_genv b = some (.External ef tys res cc_default))
    (eval : doEvalExprlist ge e t m args tys = some vals) :
    doStep ge (.State f (.Scall dest (.Evar id (.Tfunction tys res cc_default)) args) k e t m) =
      some (E0, .Callstate (.External ef tys res cc_default) vals (.Kcall dest f e t k) m) := by
  have evalFn : doEvalExpr ge e t m (.Evar id (.Tfunction tys res cc_default)) =
      some (.Vptr b 0) := by
    simp only [doEvalExpr, lvalOfVar, localNone, symbol, doDerefLoc, accessMode]
    rfl
  have funAt : Genv.findFunct ge.genv_genv (.Vptr b 0) =
      some (.External ef tys res cc_default) := fn
  simp only [doStep, typeof, Cop.classifyFun, evalFn, eval, funAt, typeOfFundef, ite_true]

set_option maxRecDepth 8192 in
private theorem reach_copy_chain (bindings : Bindings ge)
    (m : Mem) (rc ev : Block) (ro eo : Ptrofs) :
    advance ge 3 (.Callstate (.Internal f) [.Vptr rc ro, .Vptr ev eo] .Kstop m) =
      some (.Callstate copyFd [.Vptr m.nextblock 0, .Vptr rc ro, .Vlong 32]
        (copyChainCont m.nextblock (.Vptr rc ro) (.Vptr ev eo)) (Mem.alloc m 0 64).1) := by
  obtain ⟨b, hs, hf⟩ := bindings.copy
  let args := [cat, chain, .Econst_int 32 tint]
  let t := temps (.Vptr rc ro) (.Vptr ev eo)
  let k := Cont.Kseq (.Ssequence copyEvent (.Ssequence hashStmt retStmt)) .Kstop
  have pre : advance ge 2 (.Callstate (.Internal f) [.Vptr rc ro, .Vptr ev eo] .Kstop m) =
      some (.State f (copyStmt cat chain) k (locals m.nextblock) t (Mem.alloc m 0 64).1) := rfl
  rw [show (3 : Nat) = 1 + 2 by decide, advance_add _ _ _ _ _ pre]
  have call := enterExternal (ge := ge) (Mem.alloc m 0 64).1 k (locals m.nextblock) t
    copyId none memcpy copyTys (tptr tvoid) args [.Vptr m.nextblock 0, .Vptr rc ro, .Vlong 32]
    b rfl hs hf rfl
  simp only [advance, show copyStmt cat chain = .Scall none
    (.Evar copyId (.Tfunction copyTys (tptr tvoid) cc_default)) args from rfl, call]
  rfl

set_option maxRecDepth 8192 in
private theorem reach_copy_event (bindings : Bindings ge)
    (m : Mem) (b rc eventBlock : Block) (ro eo : Ptrofs) :
    advance ge 4 (.Returnstate (.Vptr b 0)
      (copyChainCont b (.Vptr rc ro) (.Vptr eventBlock eo)) m) =
      some (.Callstate copyFd [.Vptr b 32, .Vptr eventBlock eo, .Vlong 32]
        (copyEventCont b (.Vptr rc ro) (.Vptr eventBlock eo)) m) := by
  obtain ⟨sym, hs, hf⟩ := bindings.copy
  let t := temps (.Vptr rc ro) (.Vptr eventBlock eo)
  let k := Cont.Kseq (.Ssequence hashStmt retStmt) .Kstop
  let args : List Expr := [.Ebinop .Oadd cat (.Econst_int 32 tint) (tptr tuchar), ev]
  have pre : advance ge 3 (.Returnstate (.Vptr b 0)
      (copyChainCont b (.Vptr rc ro) (.Vptr eventBlock eo)) m) =
      some (.State f copyEvent k (locals b) t m) := rfl
  rw [show (4 : Nat) = 1 + 3 by decide, advance_add _ _ _ _ _ pre]
  have call := enterExternal (ge := ge) m k (locals b) t
    copyId none memcpy copyTys (tptr tvoid) (args ++ [.Econst_int 32 tint])
    [.Vptr b 32, .Vptr eventBlock eo, .Vlong 32] sym rfl hs hf rfl
  simp only [advance, show copyEvent = .Scall none
    (.Evar copyId (.Tfunction copyTys (tptr tvoid) cc_default))
      (args ++ [.Econst_int 32 tint]) from rfl, call]
  rfl

set_option maxRecDepth 8192 in
private theorem reach_sha (bindings : Bindings ge)
    (m : Mem) (b rc ev : Block) (ro eo : Ptrofs) :
    advance ge 4 (.Returnstate (.Vptr b 32)
      (copyEventCont b (.Vptr rc ro) (.Vptr ev eo)) m) =
      some (.Callstate hashFd [.Vptr b 0, .Vlong 64, .Vptr rc ro]
        (hashCont b (.Vptr rc ro) (.Vptr ev eo)) m) := by
  obtain ⟨sym, hs, hf⟩ := bindings.hash
  let t := temps (.Vptr rc ro) (.Vptr ev eo)
  let k := Cont.Kseq retStmt .Kstop
  let args := [cat, .Esizeof catTy tulong, chain]
  have pre : advance ge 3 (.Returnstate (.Vptr b 32)
      (copyEventCont b (.Vptr rc ro) (.Vptr ev eo)) m) =
      some (.State f hashStmt k (locals b) t m) := rfl
  rw [show (4 : Nat) = 1 + 3 by decide, advance_add _ _ _ _ _ pre]
  have call := enterExternal (ge := ge) m k (locals b) t
    hashId (some retId) sha256 hashTys tint args
    [.Vptr b 0, .Vlong 64, .Vptr rc ro] sym rfl hs hf rfl
  simp only [advance, show hashStmt = .Scall (some retId)
    (.Evar hashId (.Tfunction hashTys tint cc_default)) args from rfl, call]
  rfl

set_option maxRecDepth 8192 in
private theorem reach_return (m mf : Mem) (b rc ev : Block) (ro eo : Ptrofs)
    (status : BitVec 32) (hfree : Mem.free m b 0 64 = some mf) :
    advance ge 3 (.Returnstate (.Vint status)
      (hashCont b (.Vptr rc ro) (.Vptr ev eo)) m) =
      some (.Returnstate (.Vint status) .Kstop mf) := by
  have blocks : blocksOfEnv ge.genv_cenv (locals b) = [(b, 0, 64)] := rfl
  simp only [hashCont, advance, doStep, E0, retStmt, doEvalExpr, setOpttemp, PTree.gss,
    blocks, typeof, callCont]
  have cast : Cop.semCast (.Vint status) tint f.fn_return m = some (.Vint status) := rfl
  rw [cast]
  simp [Mem.freeList, hfree]


private theorem alloc_loadbytes (m : Mem) (b : Block) (ofs n : Int)
    (hb : b ≠ m.nextblock) :
    Mem.loadbytes (Mem.alloc m 0 64).1 b ofs n = Mem.loadbytes m b ofs n := by
  unfold Mem.loadbytes
  rw [Mem.rangePerm_congr (fun x => Mem.perm_alloc_other m 0 64 b hb x .Cur .Readable),
    Mem.alloc_contents, PMap.gso _ _ _ _ (Ne.symm hb)]

private theorem store_loadbytes_other {m m' : Mem} {b : Block} {ofs : Int}
    {data : List MemVal} (h : Mem.storebytes m b ofs data = some m')
    (other : Block) (start n : Int) (hne : other ≠ b) :
    Mem.loadbytes m' other start n = Mem.loadbytes m other start n := by
  unfold Mem.loadbytes
  rw [Mem.rangePerm_congr (fun x => Mem.perm_storebytes h other x .Cur .Readable),
    Mem.storebytes_contents h, PMap.gso _ _ _ _ (Ne.symm hne)]

private theorem free_loadbytes_other (m : Mem) (b other : Block) (start n : Int)
    (hne : other ≠ b) :
    Mem.loadbytes (Mem.uncheckedFree m b 0 64) other start n =
      Mem.loadbytes m other start n := by
  unfold Mem.loadbytes
  rw [Mem.rangePerm_congr (fun x => Mem.perm_free_other m b 0 64 other hne x .Cur .Readable),
    Mem.uncheckedFree_contents]

private theorem store_range_other {m m' : Mem} {b : Block} {ofs : Int}
    {data : List MemVal} (h : Mem.storebytes m b ofs data = some m')
    (other : Block) (lo hi : Int) (p : Permission) :
    Mem.rangePerm m' other lo hi .Cur p = Mem.rangePerm m other lo hi .Cur p :=
  Mem.rangePerm_congr (fun x => Mem.perm_storebytes h other x .Cur p)

private theorem alloc_range (m : Mem) (lo hi : Int)
    (hlo : 0 ≤ lo) (hhi : hi ≤ 64) :
    Mem.rangePerm (Mem.alloc m 0 64).1 m.nextblock lo hi .Cur .Freeable = true :=
  Mem.rangePerm_intro _ _ _ _ _ _
    (fun x hx hy => Mem.perm_alloc_same m 0 64 x .Cur (by omega) (by omega))

private theorem copy_exec (k : Cont) (args : List Val) (m m' : Mem) (ret : Val)
    (hcopy : ∀ args m ret m', memcpyResult args m ret m' →
      externalCall memcpy ge.genv_genv.toSenv args m E0 ret m')
    (h : memcpyResult args m ret m') :
    Steps (SStep ge (FunctionEntry2 ge))
      (.Callstate copyFd args k m) (.Returnstate ret k m') :=
  Steps.one (Step.external_function _ _ _ _ _ _ _ _ _ _ (hcopy _ _ _ _ h))

private theorem sha_exec (hash : List UInt8 → HashResult)
    (k : Cont) (args : List Val) (m m' : Mem) (ret : Val)
    (hsha : ∀ args m ret m', sha256Buffer hash args m ret m' →
      externalCall sha256 ge.genv_genv.toSenv args m E0 ret m')
    (h : sha256Buffer hash args m ret m') :
    Steps (SStep ge (FunctionEntry2 ge))
      (.Callstate hashFd args k m) (.Returnstate ret k m') :=
  Steps.one (Step.external_function _ _ _ _ _ _ _ _ _ _ (hsha _ _ _ _ h))

set_option maxRecDepth 8192 in
/-- The call to SHA-256 sees exactly the existing Events model's input.
The caller gets the hash return code and the model digest, or zero on
failure, for every choice of modeled result. The two read buffers may alias. -/
theorem chain_fold_in_env (bindings : Bindings ge) (hash : List UInt8 → HashResult)
    (r event : Shirudo.Events.Digest) (m : Mem) (rc ev : Block) (ro eo : Ptrofs)
    (hrc : rc ≠ m.nextblock) (hev : ev ≠ m.nextblock)
    (hreadR : Mem.loadbytes m rc (Ptrofs.unsigned ro) 32 = some (memBytes r.bytes))
    (hreadE : Mem.loadbytes m ev (Ptrofs.unsigned eo) 32 = some (memBytes event.bytes))
    (hwrite : Mem.rangePerm m rc (Ptrofs.unsigned ro) (Ptrofs.unsigned ro + 32)
      .Cur .Writable = true)
    (hcopy : ∀ args m ret m', memcpyResult args m ret m' →
      externalCall memcpy ge.genv_genv.toSenv args m E0 ret m')
    (hsha : ∀ args m ret m', sha256Buffer hash args m ret m' →
      externalCall sha256 ge.genv_genv.toSenv args m E0 ret m') :
    let result := hash (r.bytes ++ event.bytes)
    let expected := if result.status = 0 then
      Shirudo.Events.fold (fun bytes => (hash bytes).digest) r event
      else Shirudo.Events.Digest.zero
    ∃ after, Steps (SStep ge (FunctionEntry2 ge))
      (.Callstate (.Internal f) [.Vptr rc ro, .Vptr ev eo] .Kstop m)
      (.Returnstate (.Vint result.status) .Kstop after) ∧
      Mem.loadbytes after rc (Ptrofs.unsigned ro) 32 = some (memBytes expected.bytes) ∧
      (∀ other, other ≠ rc → other ≠ m.nextblock →
        PMap.get other after.contents = PMap.get other m.contents) ∧
      (∀ other lo hi k p, other ≠ m.nextblock →
        Mem.rangePerm after other lo hi k p = Mem.rangePerm m other lo hi k p) := by
  let b := m.nextblock
  let m0 := (Mem.alloc m 0 64).1
  let result := hash (r.bytes ++ event.bytes)
  change ∃ after, Steps (SStep ge (FunctionEntry2 ge))
    (.Callstate (.Internal f) [.Vptr rc ro, .Vptr ev eo] .Kstop m)
    (.Returnstate (.Vint result.status) .Kstop after) ∧
      Mem.loadbytes after rc (Ptrofs.unsigned ro) 32 = some (memBytes result.output.bytes) ∧ _
  have lengthR : (memBytes r.bytes).length = 32 := by simp [memBytes, r.length_eq]
  have lengthE : (memBytes event.bytes).length = 32 := by simp [memBytes, event.length_eq]
  have lengthOut : (memBytes result.output.bytes).length = 32 :=
    by simp [memBytes, result.output.length_eq]
  have write1 : Mem.rangePerm m0 b 0 (0 + ↑(memBytes r.bytes).length) .Cur .Writable = true := by
    rw [lengthR]
    exact Mem.rangePerm_implies (alloc_range m 0 32 (by decide) (by decide)) (by decide)
  obtain ⟨m1, hm1⟩ := Mem.storebytes_isSome write1
  have write2 : Mem.rangePerm m1 b 32 (32 + ↑(memBytes event.bytes).length) .Cur .Writable = true := by
    rw [lengthE, store_range_other hm1]
    exact Mem.rangePerm_implies (alloc_range m 32 64 (by decide) (by decide)) (by decide)
  obtain ⟨m2, hm2⟩ := Mem.storebytes_isSome write2
  have writeOut : Mem.rangePerm m2 rc (Ptrofs.unsigned ro)
      (Ptrofs.unsigned ro + ↑(memBytes result.output.bytes).length) .Cur .Writable = true := by
    rw [lengthOut, store_range_other hm2, store_range_other hm1]
    rw [Mem.rangePerm_congr (fun x => Mem.perm_alloc_other m 0 64 rc hrc x .Cur .Writable)]
    exact hwrite
  obtain ⟨m3, hm3⟩ := Mem.storebytes_isSome writeOut
  have hcat : Mem.rangePerm m2 b 0 64 .Cur .Readable = true := by
    rw [store_range_other hm2, store_range_other hm1]
    exact Mem.rangePerm_implies (alloc_range m 0 64 (by decide) (by decide)) (by decide)
  have hfree : Mem.rangePerm m3 b 0 64 .Cur .Freeable = true := by
    rw [store_range_other hm3, store_range_other hm2, store_range_other hm1]
    exact alloc_range m 0 64 (by decide) (by decide)
  have outRead : Mem.loadbytes m3 rc (Ptrofs.unsigned ro) 32 =
      some (memBytes result.output.bytes) := by
    have hp : Mem.rangePerm m3 rc (Ptrofs.unsigned ro)
        (Ptrofs.unsigned ro + ↑(memBytes result.output.bytes).length) .Cur .Readable = true := by
      rw [store_range_other hm3]
      exact Mem.rangePerm_implies writeOut (by decide)
    simpa only [lengthOut, show ((32 : Nat) : CC.Z) = 32 from rfl] using
      Mem.loadbytes_storebytes_same hm3 hp
  have firstCopy : memcpyResult [.Vptr b 0, .Vptr rc ro, .Vlong 32]
      m0 (.Vptr b 0) m1 := by
    refine ⟨b, 0, rc, ro, 32, memBytes r.bytes, rfl, ?_, rfl, hm1⟩
    exact (alloc_loadbytes m rc (Ptrofs.unsigned ro) 32 hrc).trans hreadR
  have secondCopy : memcpyResult [.Vptr b 32, .Vptr ev eo, .Vlong 32]
      m1 (.Vptr b 32) m2 := by
    refine ⟨b, 32, ev, eo, 32, memBytes event.bytes, rfl, ?_, rfl, hm2⟩
    change Mem.loadbytes m1 ev (Ptrofs.unsigned eo) 32 = _
    rw [store_loadbytes_other hm1 ev (Ptrofs.unsigned eo) 32 hev]
    exact (alloc_loadbytes m ev (Ptrofs.unsigned eo) 32 hev).trans hreadE
  refine ⟨Mem.uncheckedFree m3 b 0 64, ?_, (free_loadbytes_other _ _ _ _ _ hrc).trans outRead,
    ?_, ?_⟩
  · exact (advance_sound (reach_copy_chain bindings m rc ev ro eo)).trans
      ((copy_exec _ _ _ _ _ hcopy firstCopy).trans
      ((advance_sound (reach_copy_event bindings m1 b rc ev ro eo)).trans
      ((copy_exec _ _ _ _ _ hcopy secondCopy).trans
      ((advance_sound (reach_sha bindings m2 b rc ev ro eo)).trans
      ((sha_exec hash _ _ _ _ _ hsha
          (fold_hash_result hash r event m0 m1 m2 m3 b rc ro hm1 hm2 hcat hm3)).trans
        (advance_sound (reach_return m3 _ b rc ev ro eo result.status
          (Mem.free_isSome hfree))))))))
  · intro other hc hb
    rw [Mem.uncheckedFree_contents, Mem.storebytes_contents hm3,
      PMap.gso _ _ _ _ (Ne.symm hc), Mem.storebytes_contents hm2,
      PMap.gso _ _ _ _ (Ne.symm hb), Mem.storebytes_contents hm1,
      PMap.gso _ _ _ _ (Ne.symm hb), Mem.alloc_contents, PMap.gso _ _ _ _ (Ne.symm hb)]
  · intro other lo hi k p hb
    rw [Mem.rangePerm_congr (fun x => Mem.perm_free_other m3 b 0 64 other hb x k p)]
    rw [Mem.rangePerm_congr (fun x => Mem.perm_storebytes hm3 other x k p),
      Mem.rangePerm_congr (fun x => Mem.perm_storebytes hm2 other x k p),
      Mem.rangePerm_congr (fun x => Mem.perm_storebytes hm1 other x k p)]
    exact Mem.rangePerm_congr (fun x => Mem.perm_alloc_other m 0 64 other hb x k p)

private abbrev foldEnv := Fold.prog.globalenv

theorem chain_fold_refines (hash : List UInt8 → HashResult)
    (r event : Shirudo.Events.Digest) (m : Mem) (rc ev : Block) (ro eo : Ptrofs)
    (hrc : rc ≠ m.nextblock) (hev : ev ≠ m.nextblock)
    (hreadR : Mem.loadbytes m rc (Ptrofs.unsigned ro) 32 = some (memBytes r.bytes))
    (hreadE : Mem.loadbytes m ev (Ptrofs.unsigned eo) 32 = some (memBytes event.bytes))
    (hwrite : Mem.rangePerm m rc (Ptrofs.unsigned ro) (Ptrofs.unsigned ro + 32)
      .Cur .Writable = true)
    (hcopy : ∀ args m ret m', memcpyResult args m ret m' →
      externalCall memcpy foldEnv.genv_genv.toSenv args m E0 ret m')
    (hsha : ∀ args m ret m', sha256Buffer hash args m ret m' →
      externalCall sha256 foldEnv.genv_genv.toSenv args m E0 ret m') :
    let result := hash (r.bytes ++ event.bytes)
    let expected := if result.status = 0 then
      Shirudo.Events.fold (fun bytes => (hash bytes).digest) r event
      else Shirudo.Events.Digest.zero
    ∃ after, Steps (SStep foldEnv (FunctionEntry2 foldEnv))
      (.Callstate (.Internal f) [.Vptr rc ro, .Vptr ev eo] .Kstop m)
      (.Returnstate (.Vint result.status) .Kstop after) ∧
      Mem.loadbytes after rc (Ptrofs.unsigned ro) 32 = some (memBytes expected.bytes) := by
  have bindings : Bindings foldEnv := ⟨⟨_, rfl, rfl⟩, ⟨_, rfl, rfl⟩⟩
  obtain ⟨after, run, read, _, _⟩ :=
    chain_fold_in_env bindings hash r event m rc ev ro eo hrc hev hreadR hreadE hwrite hcopy hsha
  exact ⟨after, run, read⟩

#print axioms chain_fold_refines
end FoldProof
