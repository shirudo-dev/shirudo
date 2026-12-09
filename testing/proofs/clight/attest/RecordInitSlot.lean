-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import RecordInit

open CC ShirudoClight Attest_record RecordCommit RecordInit
open CC.Integers (Ptrofs)
open Shirudo Events AttestReplay

namespace RecordInitSlot

set_option maxRecDepth 32768
set_option maxHeartbeats 4000000

abbrev recsOfs : Int := 23560
abbrev initOfs : Int := 23584
abbrev initDigestOfs : Int := 400
abbrev digestOfs : Int := 336
abbrev recordSize : Nat := 369
abbrev resetCount := lhs afterEpoch
abbrev prepare := rhs afterEpoch
abbrev resetPointer := lhs prepare
abbrev afterPointer := rhs prepare
abbrev zero := lhs afterPointer
abbrev copies := rhs afterPointer
abbrev copyType := lhs copies
abbrev copyDigest := rhs copies

private abbrev clearTy := [tptr tvoid, tint, tulong]
private abbrev copyTy := [tptr tvoid, tptr tvoid, tulong]
private abbrev clearExt := ExtFun.EF_external "memset"
  (mksignature [.Xptr, .Xint, .Xlong] .Xptr cc_default)
private abbrev copyExt := ExtFun.EF_external "memcpy"
  (mksignature [.Xptr, .Xptr, .Xlong] .Xptr cc_default)
private abbrev clearFd := FunDef.External clearExt clearTy (tptr tvoid) cc_default
private abbrev copyFd := FunDef.External copyExt copyTy (tptr tvoid) cc_default
def zeroBytes := memBytes (List.replicate recordSize 0)
def initBytes := memBytes (ascii "init" ++ [0])

/-- Contracts for the callback's external byte operations, including the
literal copy emitted for strscpy_literal. The memory hypotheses model
the exact zero and copy effects on their destination ranges. -/
structure ByteCalls : Prop where
  clear : ∀ m out b o,
    Mem.storebytes m b (Ptrofs.unsigned o) zeroBytes = some out →
    externalCall clearExt ge.genv_genv.toSenv [.Vptr b o, .Vint 0, .Vlong 369]
      m E0 (.Vptr b o) out
  copy : ∀ m out dst src dstOfs srcOfs ns bytes,
    dst ≠ src →
    Mem.loadbytes m src (Ptrofs.unsigned srcOfs) (ns.toNat : Int) = some bytes →
    Mem.storebytes m dst (Ptrofs.unsigned dstOfs) bytes = some out →
    externalCall copyExt ge.genv_genv.toSenv [.Vptr dst dstOfs, .Vptr src srcOfs, .Vlong ns]
      m E0 (.Vptr dst dstOfs) out

private theorem keep {t : TempEnv} {a b : Ident} {v : Val} (hne : a ≠ b) :
    (t.set a v).get b = t.get b := PTree.gso _ _ _ _ hne

private theorem addZero (o : Ptrofs) : Ptrofs.add o 0 = o := BitVec.add_zero o

private theorem prepareClear (e : Env) (t : TempEnv) (m reset : Mem) (k : Cont)
    (b rb : Block) (o ro : Ptrofs)
    (hp : t.get _p = some (.Vptr b o)) (hFn : e.get _memset = none)
    (hw : Mem.storev .Mint64 m (addr b o countOffset) (v64 0) = some reset)
    (hr : Mem.loadv .Mint64 reset (addr b o recsOfs) = some (.Vptr rb ro)) :
    let t' := (t.set _t'58 (.Vptr rb ro)).set _r (.Vptr rb ro)
    Run (S afterEpoch k e t m)
      (.Callstate clearFd [.Vptr rb ro, .Vint 0, .Vlong 369]
        (.Kcall none f e t' (.Kseq copies k)) reset) := by
  dsimp only
  let ready := Cont.Kseq prepare k
  let more := Cont.Kseq afterPointer k
  let assigning := Cont.Kseq (rhs resetPointer) more
  let counted := t.set _t'58 (.Vptr rb ro)
  let t' := counted.set _r (.Vptr rb ro)
  have enter : Run (S afterEpoch k e t m) (S resetCount ready e t m) :=
    advance_sound (n := 1) rfl
  have resetStep : doStep ge (S resetCount ready e t m) =
      some (E0, S .Sskip ready e t reset) := by
    change doStep ge (S (.Sassign (pfield _n_recs tulong) (.Econst_int 0 tint)) ready e t m) = _
    have loc := fieldLvalue e t m _p _parse _n_recs tulong b o countOffset hp rfl
    simp only [S, doStep, loc]
    change (match Mem.storev .Mint64 m (addr b o countOffset) (v64 0) with
      | some m' => some (E0, S .Sskip ready e t m')
      | none => none) = _
    rw [hw]
  have next : Run (S .Sskip ready e t reset) (S (lhs resetPointer) assigning e t reset) :=
    advance_sound (n := 3) rfl
  let src := pfield _recs (tptr (.Tstruct _record noattr))
  have readPtr := (fieldValue e t reset _p _parse _recs (tptr (.Tstruct _record noattr))
    b o recsOfs hp rfl).trans hr
  have readStep : doStep ge (S (lhs resetPointer) assigning e t reset) =
      some (E0, S .Sskip assigning e counted reset) := by
    change doStep ge (S (.Sset _t'58 src) assigning e t reset) = _
    have ev : doEvalExpr ge e t reset src = some (.Vptr rb ro) := readPtr
    simp only [S, doStep, ev]
    rfl
  have nextRead : Run (S .Sskip assigning e counted reset)
      (S (rhs resetPointer) more e counted reset) := advance_sound (n := 1) rfl
  let ty := tptr (.Tstruct _record noattr)
  let exp := Expr.Ebinop .Oadd (.Etempvar _t'58 ty) (.Econst_int 0 tint) ty
  have readAdd : doEvalExpr ge e counted reset exp = some (.Vptr rb ro) := by
    have ht : counted.get _t'58 = some (.Vptr rb ro) := PTree.gss _ _ _
    simp only [exp, doEvalExpr, ht]
    change some (Val.Vptr rb (Ptrofs.add ro 0)) = _
    rw [addZero]
  have ptrStep : doStep ge (S (rhs resetPointer) more e counted reset) =
      some (E0, S .Sskip more e t' reset) := by
    change doStep ge (S (.Sset _r exp) more e counted reset) = _
    simp only [S, doStep, readAdd]
    rfl
  have nextPtr : Run (S .Sskip more e t' reset)
      (.Callstate clearFd [.Vptr rb ro, .Vint 0, .Vlong 369]
        (.Kcall none f e t' (.Kseq copies k)) reset) := by
    let kc := Cont.Kseq copies k
    have prep : Run (S .Sskip more e t' reset) (S zero kc e t' reset) :=
      advance_sound (n := 2) rfl
    have step : doStep ge (S zero kc e t' reset) = some
        (E0, .Callstate clearFd [.Vptr rb ro, .Vint 0, .Vlong 369] (.Kcall none f e t' kc) reset) := by
      let args := [Expr.Etempvar _r ty, .Econst_int 0 tint, .Esizeof (.Tstruct _record noattr) tulong]
      let fn := Expr.Evar _memset (.Tfunction clearTy (tptr tvoid) cc_default)
      change doStep ge (S (.Scall none fn args) kc e t' reset) = _
      have hf : doEvalExpr ge e t' reset fn = some (Genv.symbolAddress ge.genv_genv _memset 0) := by
        simp only [fn, doEvalExpr, lvalOfVar, hFn]
        rfl
      simp only [doStep, hf]
      change (match doEvalExprlist ge e t' reset args clearTy with
        | some xs => some (E0, State.Callstate clearFd xs (.Kcall none f e t' kc) reset)
        | none => none) = _
      have hr : t'.get _r = some (.Vptr rb ro) := PTree.gss _ _ _
      simp only [args, doEvalExprlist, doEvalExpr, hr]
      rfl
    exact prep.trans (Steps.one (doStep_sound _ _ _ _ step))
  exact enter.trans ((Steps.one (doStep_sound _ _ _ _ resetStep)).trans (next.trans
    ((Steps.one (doStep_sound _ _ _ _ readStep)).trans (nextRead.trans
      ((Steps.one (doStep_sound _ _ _ _ ptrStep)).trans nextPtr)))))

/-- Reset n_recs, select the first record independently of the old
slot, zero it, and copy the init type and decoded digest into it.
The record and init structure reside in distinct allocations. -/
theorem init_slot_calls (contract : ByteCalls)
    (e : Env) (t : TempEnv) (m reset cleared named out : Mem)
    (b rb lit : Block) (o ro : Ptrofs) (d : Digest)
    (hp : t.get _p = some (.Vptr b o))
    (hi : t.get _in = some (addr b o initOfs))
    (hNewCount : Mem.storev .Mint64 m (addr b o countOffset) (v64 0) = some reset)
    (hRecs : Mem.loadv .Mint64 reset (addr b o recsOfs) = some (.Vptr rb ro))
    (hClearFn : e.get _memset = none) (hCopyFn : e.get _memcpy = none)
    (hNotParse : rb ≠ b) (hNotLiteral : rb ≠ lit) (hl : e.get ___stringlit_1 = none) (hLitAddr : Genv.findSymbol ge.genv_genv ___stringlit_1 = some lit)
    (hclear : Mem.storebytes reset rb (Ptrofs.unsigned ro) zeroBytes = some cleared)
    (hLiteral : Mem.loadbytes cleared lit 0 5 = some initBytes)
    (hName : Mem.storebytes cleared rb (Ptrofs.unsigned ro) initBytes = some named)
    (hDigest : Mem.loadbytes named b (Ptrofs.unsigned (atOffset (atOffset o initOfs) initDigestOfs))
      32 = some (memBytes d.bytes))
    (hCopy : Mem.storebytes named rb (Ptrofs.unsigned (atOffset ro digestOfs))
      (memBytes d.bytes) = some out) :
    ∃ u, Run (S afterEpoch (.Kseq suffix .Kstop) e t m) (S suffix .Kstop e u out) ∧
      u.get _p = some (.Vptr b o) := by
  let k := Cont.Kseq suffix .Kstop
  let u := (t.set _t'58 (.Vptr rb ro)).set _r (.Vptr rb ro)
  let noArgs := Cont.Kcall none f e u (.Kseq copies k)
  have enter := prepareClear e t m reset k b rb o ro hp hClearFn hNewCount hRecs
  have clearedRun : Run (.Callstate clearFd [.Vptr rb ro, .Vint 0, .Vlong 369] noArgs reset)
      (.Returnstate (.Vptr rb ro) noArgs cleared) :=
    Steps.one (Step.external_function _ _ _ _ _ _ _ _ _ _ (contract.clear _ _ _ _ hclear))
  let loopBreak := Cont.Kloop1
    (match copyType with | .Sloop s _ => s | _ => .Sskip) .Sbreak (.Kseq copyDigest k)
  let copyTypeK := Cont.Kcall none f e u loopBreak
  let typeDst := addr rb ro 0
  have toName : Run (.Returnstate (.Vptr rb ro) noArgs cleared)
      (.Callstate copyFd [typeDst, .Vptr lit 0, .Vlong 5] copyTypeK cleared) := by
    let call := match copyType with | .Sloop s _ => s | _ => .Sskip
    have prep : Run (.Returnstate (.Vptr rb ro) noArgs cleared) (S call loopBreak e u cleared) :=
      advance_sound (n := 4) rfl
    have step : doStep ge (S call loopBreak e u cleared) =
        some (E0, .Callstate copyFd [typeDst, .Vptr lit 0, .Vlong 5] copyTypeK cleared) := by
      let ty := tarray tuchar 16
      let dst := field _r _record _type ty
      let args := [dst, .Evar ___stringlit_1 (tarray tuchar 5), .Esizeof (tarray tuchar 5) tulong]
      let fn := Expr.Evar _memcpy (.Tfunction copyTy (tptr tvoid) cc_default)
      change doStep ge (S (.Scall none fn args) loopBreak e u cleared) = _
      have hf : doEvalExpr ge e u cleared fn = some (Genv.symbolAddress ge.genv_genv _memcpy 0) := by
        simp only [fn, doEvalExpr, lvalOfVar, hCopyFn]
        rfl
      simp only [doStep, hf]
      change (match doEvalExprlist ge e u cleared args copyTy with
        | some xs => some (E0, State.Callstate copyFd xs copyTypeK cleared)
        | none => none) = _
      have reg : u.get _r = some (.Vptr rb ro) := PTree.gss _ _ _
      have target : doEvalExpr ge e u cleared dst = some typeDst :=
        fieldValue e u cleared _r _record _type ty rb ro 0 reg rfl
      simp only [args, doEvalExprlist, target]
      have readLiteral : doEvalExpr ge e u cleared (.Evar ___stringlit_1 (tarray tuchar 5)) =
          some (.Vptr lit 0) := by
        simp only [doEvalExpr, lvalOfVar, hl]
        have hp : doDerefLoc (tarray tuchar 5) cleared lit 0 .Full = some (.Vptr lit 0) := rfl
        change (match Genv.findSymbol ge.genv_genv ___stringlit_1 with
          | some g => doDerefLoc (tarray tuchar 5) cleared g 0 .Full
          | none => none) = _
        rw [hLitAddr]
        exact hp
      rw [readLiteral]
      rfl
    exact prep.trans (Steps.one (doStep_sound _ _ _ _ step))
  have namedRun : Run (.Callstate copyFd [typeDst, .Vptr lit 0, .Vlong 5] copyTypeK cleared)
      (.Returnstate typeDst copyTypeK named) := by
    rw [show typeDst = .Vptr rb ro from congrArg (Val.Vptr rb) (addZero ro)]
    exact Steps.one (Step.external_function _ _ _ _ _ _ _ _ _ _
      (contract.copy _ _ _ _ _ _ _ _ hNotLiteral hLiteral hName))
  let digestK := Cont.Kcall none f e u k
  let digestSrc := addr b (atOffset o initOfs) initDigestOfs
  let digestDst := addr rb ro digestOfs
  have inTemp : u.get _in = some (addr b o initOfs) :=
    (keep (by decide)).trans ((keep (by decide)).trans hi)
  have toCopy : Run (.Returnstate typeDst copyTypeK named)
      (.Callstate copyFd [digestDst, digestSrc, .Vlong 32] digestK named) := by
    have prep : Run (.Returnstate typeDst copyTypeK named) (S copyDigest k e u named) :=
      advance_sound (n := 4) rfl
    have src := fieldValue e u named _in _init_record _digest (tarray tuchar 32) b
      (atOffset o initOfs) initDigestOfs inTemp rfl
    have ev : doEvalExpr ge e u named
        (field _in _init_record _digest (tarray tuchar 32)) = some digestSrc := src
    have step : doStep ge (S copyDigest k e u named) = some
        (E0, .Callstate copyFd [digestDst, digestSrc, .Vlong 32] digestK named) := by
      let fn := Expr.Evar _memcpy (.Tfunction copyTy (tptr tvoid) cc_default)
      let dst := field _r _record _digest (tarray tuchar 32)
      let src := field _in _init_record _digest (tarray tuchar 32)
      change doStep ge (S (.Scall none fn [dst, src, .Econst_int 32 tint]) k e u named) = _
      have vs : doEvalExpr ge e u named src = some digestSrc := ev
      have listArgs : doEvalExprlist ge e u named [dst, src, .Econst_int 32 tint] copyTy =
          some [digestDst, digestSrc, .Vlong 32] := by
        have reg : u.get _r = some (.Vptr rb ro) := PTree.gss _ _ _
        have target : doEvalExpr ge e u named dst = some digestDst :=
          fieldValue e u named _r _record _digest (tarray tuchar 32) rb ro digestOfs reg rfl
        simp only [doEvalExprlist, vs, target]
        rfl
      have hf : doEvalExpr ge e u named fn = some (Genv.symbolAddress ge.genv_genv _memcpy 0) := by
        simp only [fn, doEvalExpr, lvalOfVar, hCopyFn]
        rfl
      simp only [doStep, hf]
      change (match doEvalExprlist ge e u named [dst, src, .Econst_int 32 tint] copyTy with
        | some vals => some (E0, State.Callstate copyFd vals digestK named)
        | none => none) = _
      rw [listArgs]
    exact prep.trans (Steps.one (doStep_sound _ _ _ _ step))
  have copied : Run (.Callstate copyFd [digestDst, digestSrc, .Vlong 32] digestK named)
      (.Returnstate digestDst digestK out) :=
    Steps.one (Step.external_function _ _ _ _ _ _ _ _ _ _
      (contract.copy _ _ _ _ _ _ _ _ hNotParse hDigest hCopy))
  have resume : Run (.Returnstate digestDst digestK out) (S suffix .Kstop e u out) :=
    advance_sound (n := 2) rfl
  exact ⟨u, enter.trans (clearedRun.trans (toName.trans (namedRun.trans (toCopy.trans
    (copied.trans resume))))), (keep (by decide)).trans ((keep (by decide)).trans hp)⟩

private theorem readBackBytes {m out : Mem} {b : Block} {o : Int} {bytes : List MemVal}
    (h : Mem.storebytes m b o bytes = some out) :
    Mem.loadbytes out b o (bytes.length : Int) = some bytes := by
  have write : Mem.rangePerm m b o (o + (bytes.length : Int)) .Cur .Writable = true := by
    unfold Mem.storebytes at h
    split at h
    · assumption
    · contradiction
  have read := Mem.rangePerm_implies write (by decide : permOrder .Writable .Readable = true)
  exact Mem.loadbytes_storebytes_same h
    ((Mem.rangePerm_congr (fun a => Mem.perm_storebytes h b a .Cur .Readable)).trans read)

private theorem byteStoreFrame {m out : Mem} {b other : Block} {o : Int} {bytes : List MemVal}
    (h : Mem.storebytes m b o bytes = some out) (c : Chunk) (a : Int)
    (sep : other ≠ b ∨ o + (bytes.length : Int) ≤ a) :
    Mem.load c out other a = Mem.load c m other a := by
  unfold Mem.load
  rw [Mem.validAccess_congr (m1 := out) (m2 := m) (chunk := c) (b := other)
    (ofs := a) (p := .Readable) (fun i => Mem.perm_storebytes h other i .Cur .Readable)]
  split
  · rw [Mem.storebytes_contents h]
    rcases sep with hne | after
    · rw [PMap.gso _ _ _ _ (Ne.symm hne)]
    · by_cases eq : other = b
      · subst other
        rw [PMap.gss, Mem.getN_setN_outside _ _ _ _ _ (Or.inr after)]
      · rw [PMap.gso _ _ _ _ (Ne.symm eq)]
  · rfl

private theorem decodeByte (x : UInt8) :
    decodeVal .Mint8unsigned [.Byte (BitVec.ofNat 8 x.toNat)] = v32 x.toNat := by
  have checked : ∀ i : Fin 256,
      decodeVal .Mint8unsigned [.Byte (BitVec.ofNat 8 i.val)] = v32 i.val := by decide +kernel
  exact checked ⟨x.toNat, x.toNat_lt⟩

/-- The memset and copies tested by init_slot_calls leave the record
count zero and exactly the projected digest and false derived bit in
slot zero, ready for the common success suffix. -/
theorem init_slot_project (b rb : Block) (o ro : Ptrofs)
    (m reset cleared named out : Mem) (d : Digest)
    (hsep : rb ≠ b) (hro : (Ptrofs.unsigned ro : Int) + 369 < 18446744073709551616)
    (hcount : Mem.storev .Mint64 m (addr b o countOffset) (v64 0) = some reset)
    (hzero : Mem.storebytes reset rb (Ptrofs.unsigned ro) zeroBytes = some cleared)
    (htype : Mem.storebytes cleared rb (Ptrofs.unsigned ro) initBytes = some named)
    (hdig : Mem.storebytes named rb (Ptrofs.unsigned (atOffset ro digestOfs))
      (memBytes d.bytes) = some out) :
    Mem.loadv .Mint64 out (addr b o countOffset) = some (v64 0) ∧
      Slot out rb ro 0 (d, false) := by
  let base : Int := Ptrofs.unsigned ro
  have bound : base + 369 < 18446744073709551616 := hro
  have digAt : Ptrofs.unsigned (atOffset ro digestOfs) = base + 336 :=
    offsetUnsigned ro digestOfs (by decide) (show base + 336 < 18446744073709551616 by omega)
  rw [digAt] at hdig
  have len : (memBytes d.bytes).length = 32 := by simp [memBytes, d.length_eq]
  have digestRead := readBackBytes hdig
  refine ⟨?_, ?_, ?_⟩
  · change Mem.load .Mint64 out b (Ptrofs.unsigned (atOffset o countOffset)) = _
    rw [byteStoreFrame hdig _ _ (Or.inl hsep.symm), byteStoreFrame htype _ _ (Or.inl hsep.symm),
      byteStoreFrame hzero _ _ (Or.inl hsep.symm)]
    exact Mem.load_store_same hcount
  · intro j
    have hj : j.val < d.bytes.length := by simp [d.length_eq]
    have atByte : (memBytes d.bytes)[j.val]? = some (.Byte (BitVec.ofNat 8 d.bytes[j.val].toNat)) := by
      simp only [memBytes, List.getElem?_map, List.getElem?_eq_getElem hj, Option.map_some]
    have got := load_byte_at out rb (base + 336) (memBytes d.bytes) digestRead j.val _ atByte
      .Mint8unsigned rfl rfl
    rw [decodeByte] at got
    simpa only [Int.ofNat_zero, Int.zero_mul, Int.add_zero] using got
  · have got := load_byte_at cleared rb base zeroBytes (readBackBytes hzero) 368
      (.Byte 0) (by decide) .Mbool rfl rfl
    change Mem.load .Mbool cleared rb (base + 368) = some (Val.ofBool false) at got
    have frameType : base + (initBytes.length : Int) ≤ base + 368 := by
      change base + 5 ≤ base + 368
      omega
    have frameDigest : base + 336 + ((memBytes d.bytes).length : Int) ≤ base + 368 := by
      rw [len]
      change base + 336 + 32 ≤ base + 368
      omega
    change Mem.load .Mbool out rb (base + 368) = some (Val.ofBool false)
    rw [byteStoreFrame hdig _ _ (Or.inr frameDigest), byteStoreFrame htype _ _ (Or.inr frameType)]
    exact got


/-- From the decoded init snapshot at the counter update, the callback
selects the same singleton record sequence as AttestReplay.step and
returns success with that sequence in memory. The byte helpers use
their zeroing and copying contracts, the counter stores use writable
memory, and the parse, records and stack objects occupy separate
blocks. The earlier init guard and decoded-field preparation are a cut
point of this theorem. -/
theorem init_commit_refines (contract : ByteCalls)
    (sha : List UInt8 → Digest) (st : St) (resetValue : Int) (d : Digest)
    (e : Env) (t : TempEnv) (b rb lit : Block) (o ro : Ptrofs)
    (m counted epoch reset zeroed named prepared appended cleared final : Mem)
    (hcap : st.recs.length < recordsMax) (hreset : resetValue ≤ 4294967295)
    (hn : st.inits + 1 < 2^32) (he : st.epoch + 1 < 2^32) (ho : st.reset < 2^32)
    (hp : t.get _p = some (.Vptr b o))
    (hi : t.get _in = some (addr b o initOfs))
    (hPrevReset : t.get _prev_reset = some (v32 st.reset))
    (hPrevHave : t.get _prev_have = some (Val.ofBool st.haveReset))
    (hInits : Mem.loadv .Mint32 m (addr b o initsOfs) = some (v32 st.inits))
    (storeInits : Mem.storev .Mint32 m (addr b o initsOfs) (v32 (st.inits + 1)) = some counted)
    (hNewReset : Mem.loadv .Mint32 counted (addr b (atOffset o initOfs) resetOfs) =
      some (v32 (u32 resetValue)))
    (hNewHave : Mem.loadv .Mbool counted (addr b (atOffset o initOfs) haveOfs) =
      some (Val.ofBool (decide (0 ≤ resetValue))))
    (hEpoch : Mem.loadv .Mint32 counted (addr b o epochOfs) = some (v32 st.epoch))
    (storeEpoch : Mem.storev .Mint32 counted (addr b o epochOfs)
      (v32 (if startsEpoch st resetValue then 1 else st.epoch + 1)) = some epoch)
    (storeReset : Mem.storev .Mint64 epoch (addr b o countOffset) (v64 0) = some reset)
    (hRecs : Mem.loadv .Mint64 reset (addr b o recsOfs) = some (.Vptr rb ro))
    (hClearFn : e.get _memset = none) (hCopyFn : e.get _memcpy = none)
    (hNotParse : rb ≠ b) (hNotLiteral : rb ≠ lit) (hl : e.get ___stringlit_1 = none)
    (hLitAddr : Genv.findSymbol ge.genv_genv ___stringlit_1 = some lit)
    (storeZero : Mem.storebytes reset rb (Ptrofs.unsigned ro) zeroBytes = some zeroed)
    (hLiteral : Mem.loadbytes zeroed lit 0 5 = some initBytes)
    (storeName : Mem.storebytes zeroed rb (Ptrofs.unsigned ro) initBytes = some named)
    (hDigest : Mem.loadbytes named b (Ptrofs.unsigned (atOffset (atOffset o initOfs) initDigestOfs))
      32 = some (memBytes d.bytes))
    (storeDigest : Mem.storebytes named rb (Ptrofs.unsigned (atOffset ro digestOfs))
      (memBytes d.bytes) = some prepared)
    (hb : (Ptrofs.unsigned o : Int) + countOffset + 8 < 2^64)
    (hro : (Ptrofs.unsigned ro : Int) + 369 < 18446744073709551616)
    (hstack : OwnStack e b ∧ OwnStack e rb)
    (storeCount : Mem.storev .Mint64 prepared (addr b o countOffset) (v64 1) = some appended)
    (hScratch : clearStores b o appended = some cleared)
    (hFree : Mem.freeList cleared (blocksOfEnv ge.genv_cenv e) = some final) :
    ∃ next, step sha st ⟨true, some d, .init resetValue true⟩ = some next ∧
      Run (S counters (.Kseq suffix .Kstop) e t m) (.Returnstate (.Vint 0) .Kstop final) ∧
      Mem.loadv .Mint64 final (addr b o countOffset) = some (v64 next.recs.length) ∧
      Entries final rb ro next.recs ∧
      Mem.loadv .Mint32 counted (addr b o initsOfs) = some (v32 next.inits) ∧
      Mem.loadv .Mint32 epoch (addr b o epochOfs) = some (v32 next.epoch) := by
  obtain ⟨u, next, countRun, up, ui, model, recs, total, ep, _, _⟩ :=
    init_counters_refine sha st resetValue d e t m counted epoch (.Kseq suffix .Kstop) b o
      hcap hreset hn he ho hp hi hPrevReset hPrevHave hInits storeInits hNewReset hNewHave hEpoch storeEpoch
  obtain ⟨v, slotRun, vp⟩ := init_slot_calls contract e u epoch reset zeroed named prepared b rb lit
    o ro d up ui storeReset hRecs hClearFn hCopyFn hNotParse hNotLiteral hl hLitAddr storeZero
    hLiteral storeName hDigest storeDigest
  obtain ⟨count, slot⟩ := init_slot_project b rb o ro epoch reset zeroed named prepared d
    hNotParse hro storeReset storeZero storeName storeDigest
  have empty : Entries prepared rb ro [] := fun _ hi => by simp at hi
  obtain ⟨commit, countResult, entries⟩ := commit_entries e v b rb o ro prepared appended
    cleared final [] (d, false) vp hNotParse hb hstack count storeCount hScratch hFree empty slot
  refine ⟨next, model, countRun.trans (slotRun.trans commit), ?_, ?_, total, ep⟩
  · rw [recs]
    exact countResult
  · rw [recs]
    exact entries

#print axioms init_slot_calls
#print axioms init_slot_project
#print axioms init_commit_refines

end RecordInitSlot
