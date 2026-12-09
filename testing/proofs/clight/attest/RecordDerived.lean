-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import RecordCommit
import Shirudo.EventlogRecord

open CC ShirudoClight Attest_record RecordCommit
open CC.Integers (Ptrofs)
open Shirudo Events AttestReplay EventlogRecord

namespace RecordDerived

set_option maxRecDepth 32768
set_option maxHeartbeats 5000000

abbrev upatchChoice := no (rhs dispatch)
abbrev upatchBody := yes (rhs upatchChoice)
abbrev treeChoice := no (rhs upatchChoice)
abbrev treeBody := yes (rhs treeChoice)
abbrev keyChoice := no (rhs treeChoice)
abbrev keyBody := yes (rhs keyChoice)

inductive Branch where
  | upatch
  | tree
  | key

private def Branch.ready : Branch → Stmt
  | .upatch => rhs (rhs upatchBody)
  | .tree => rhs (rhs treeBody)
  | .key => rhs keyBody

private def Branch.gate : Branch → Ident
  | .upatch => _t'32
  | .tree => _t'40
  | .key => _t'45

private def Branch.eventVar : Branch → Ident
  | .upatch => _event
  | .tree => _event__1
  | .key => _event__2

private def Branch.cmpResult : Branch → Ident
  | .upatch => _t'30
  | .tree => _t'36
  | .key => _t'42

/-- Label formatting in the tree and key cases follows digest comparison.
The upatch label was copied earlier, when the name was validated. -/
def Branch.afterCompare (branch : Branch) : Stmt :=
  match branch with
  | .upatch => .Sskip
  | .tree | .key => rhs (yes branch.ready)

private def Branch.compareK (branch : Branch) (k : Cont) : Cont :=
  match branch with
  | .upatch => k
  | .tree | .key => .Kseq branch.afterCompare k

private def Branch.compareStmt (branch : Branch) : Stmt :=
  match branch with
  | .upatch => yes branch.ready
  | .tree | .key => lhs (yes branch.ready)

private abbrev argsTy := [tptr tvoid, tptr tvoid, tulong]
private abbrev compareExt := ExtFun.EF_external "memneq_explicit"
  (mksignature [.Xptr, .Xptr, .Xlong] .Xint cc_default)
private abbrev compareFd := FunDef.External compareExt argsTy tint cc_default
private abbrev digestExpr := field _r _record _digest (tarray tuchar 32)
private abbrev derivedExpr := field _r _record _derived tbool

private abbrev cmp (event record : Digest) : Val :=
  Val.ofBool (!(event.bytes == record.bytes))

/-- Compare the two 32-byte digests without changing memory. One is
written by the hash helper and one is decoded from the record. -/
def CompareContract : Prop :=
  ∀ m eb rb eo ro event record,
    Mem.loadbytes m eb (Ptrofs.unsigned eo) 32 = some (memBytes event.bytes) →
    Mem.loadbytes m rb (Ptrofs.unsigned (atOffset ro 336)) 32 = some (memBytes record.bytes) →
    externalCall compareExt ge.genv_genv.toSenv [.Vptr eb eo, addr rb ro 336, .Vlong 32]
      m E0 (cmp event record) m

private theorem branchGate (branch : Branch) (e : Env) (t : TempEnv) (m : Mem) (k : Cont)
    (valid : Bool) (h : t.get branch.gate = some (Val.ofBool valid)) :
    Run (S branch.ready k e t m) (S (if valid then yes branch.ready else .Sskip) k e t m) := by
  have hstmt : branch.ready =
      .Sifthenelse (.Etempvar branch.gate tint) (yes branch.ready) .Sskip := by
    cases branch <;> rfl
  have go : doStep ge (S branch.ready k e t m) =
      some (E0, S (if valid then yes branch.ready else .Sskip) k e t m) := by
    rw [hstmt]
    simp only [S, doStep, doEvalExpr, h]
    cases branch <;> cases valid <;> rfl
  exact Steps.one (doStep_sound _ _ _ _ go)

private abbrev comparison (branch : Branch) : Stmt :=
  .Scall (some branch.cmpResult) (.Evar _memneq_explicit (.Tfunction argsTy tint cc_default))
    [.Evar branch.eventVar (tarray tuchar 32), digestExpr, .Econst_int 32 tint]

private abbrev storeDerived (branch : Branch) : Stmt :=
  .Sassign derivedExpr (.Eunop .Onotbool (.Etempvar branch.cmpResult tint) tint)

private abbrev pending (branch : Branch) (k : Cont) : Cont :=
  .Kseq (storeDerived branch) (branch.compareK k)

private def comparisonEntry (branch : Branch) (k : Cont) (e : Env) (t : TempEnv) : Cont :=
  .Kcall (some branch.cmpResult) f e t (pending branch k)

private theorem enterCompare (branch : Branch) (e : Env) (t : TempEnv)
    (m : Mem) (k : Cont) (eb rb : Block) (ro : Ptrofs)
    (he : e.get branch.eventVar = some (eb, tarray tuchar 32))
    (hFn : e.get _memneq_explicit = none)
    (hr : t.get _r = some (.Vptr rb ro)) :
    Run (S (yes branch.ready) k e t m)
      (.Callstate compareFd [.Vptr eb 0, addr rb ro 336, .Vlong 32]
        (comparisonEntry branch k e t) m) := by
  have prep : Run (S (yes branch.ready) k e t m) (S (comparison branch) (pending branch k) e t m) := by
    cases branch
    · exact advance_sound (n := 1) rfl
    · exact advance_sound (n := 2) rfl
    · exact advance_sound (n := 2) rfl
  let ev := Expr.Evar branch.eventVar (tarray tuchar 32)
  have src : doEvalExpr ge e t m ev = some (.Vptr eb 0) := by
    simp only [ev, doEvalExpr, lvalOfVar, he]
    rfl
  have dest : doEvalExpr ge e t m digestExpr = some (addr rb ro 336) :=
    fieldValue e t m _r _record _digest (tarray tuchar 32) rb ro 336 hr rfl
  have vals : doEvalExprlist ge e t m [ev, digestExpr, .Econst_int 32 tint] argsTy =
      some [.Vptr eb 0, addr rb ro 336, .Vlong 32] := by
    simp only [doEvalExprlist, src, dest]
    rfl
  have enter : doStep ge (S (comparison branch) (pending branch k) e t m) =
      some (E0, .Callstate compareFd [.Vptr eb 0, addr rb ro 336, .Vlong 32]
        (comparisonEntry branch k e t) m) := by
    let fn := Expr.Evar _memneq_explicit (.Tfunction argsTy tint cc_default)
    have hf : doEvalExpr ge e t m fn = some (Genv.symbolAddress ge.genv_genv _memneq_explicit 0) := by
      simp only [fn, doEvalExpr, lvalOfVar, hFn]
      rfl
    change doStep ge (S (.Scall (some branch.cmpResult) fn
      [ev, digestExpr, .Econst_int 32 tint]) (pending branch k) e t m) = _
    simp only [doStep, hf]
    change (match doEvalExprlist ge e t m [ev, digestExpr, .Econst_int 32 tint] argsTy with
      | some xs => some (E0, State.Callstate compareFd xs (comparisonEntry branch k e t) m)
      | none => none) = _
    rw [vals]
  exact prep.trans (Steps.one (doStep_sound _ _ _ _ enter))

private theorem compareAndAssign (contract : CompareContract) (branch : Branch)
    (e : Env) (t : TempEnv) (m out : Mem) (k : Cont) (eb rb : Block) (ro : Ptrofs)
    (event record : Digest)
    (hFn : e.get _memneq_explicit = none)
    (hr : t.get _r = some (.Vptr rb ro))
    (he : e.get branch.eventVar = some (eb, tarray tuchar 32))
    (hevent : Mem.loadbytes m eb 0 32 = some (memBytes event.bytes))
    (hrecord : Mem.loadbytes m rb (Ptrofs.unsigned (atOffset ro 336)) 32 =
      some (memBytes record.bytes))
    (hw : Mem.storev .Mbool m (addr rb ro 368)
      (Val.ofBool (event.bytes == record.bytes)) = some out) :
    Run (S (yes branch.ready) k e t m)
      (S .Sskip (branch.compareK k) e (t.set branch.cmpResult (cmp event record)) out) := by
  let ck := comparisonEntry branch k e t
  let tk := branch.compareK k
  let t' := t.set branch.cmpResult (cmp event record)
  have enter := enterCompare branch e t m k eb rb ro he hFn hr
  have native : Run (.Callstate compareFd [.Vptr eb 0, addr rb ro 336, .Vlong 32] ck m)
      (.Returnstate (cmp event record) ck m) :=
    Steps.one (Step.external_function _ _ _ _ _ _ _ _ _ _
      (contract _ _ _ _ _ event record hevent hrecord))
  have next : Run (.Returnstate (cmp event record) ck m) (S (storeDerived branch) tk e t' m) :=
    advance_sound (n := 2) rfl
  have hr' : t'.get _r = some (.Vptr rb ro) :=
    (PTree.gso _ _ _ _ (by cases branch <;> decide)).trans hr
  have loc := fieldLvalue e t' m _r _record _derived tbool rb ro 368 hr' rfl
  let result := Expr.Eunop .Onotbool (.Etempvar branch.cmpResult tint) tint
  have rv : doEvalExpr ge e t' m result = some (Val.ofBool (event.bytes == record.bytes)) := by
    have ht : t'.get branch.cmpResult = some (cmp event record) := PTree.gss _ _ _
    simp only [result, doEvalExpr, ht]
    cases heq : event.bytes == record.bytes <;> simp [cmp, heq] <;> rfl
  have cast : Cop.semCast (Val.ofBool (event.bytes == record.bytes)) tint tbool m =
      some (Val.ofBool (event.bytes == record.bytes)) := by
    cases event.bytes == record.bytes <;> rfl
  have wrote : doStep ge (S (storeDerived branch) tk e t' m) =
      some (E0, S .Sskip tk e t' out) := by
    change doStep ge (S (.Sassign derivedExpr result) tk e t' m) = _
    simp only [S, doStep, loc, rv, show typeof result = tint from rfl,
      show typeof derivedExpr = tbool from rfl, cast]
    change (match Mem.storev .Mbool m (addr rb ro 368)
        (Val.ofBool (event.bytes == record.bytes)) with
      | some out => some (E0, S .Sskip tk e t' out)
      | none => none) = _
    rw [hw]
  exact enter.trans (native.trans (next.trans (Steps.one (doStep_sound _ _ _ _ wrote))))

/-- On successful hashing, each actual callback branch compares the
hash to the record digest and stores the model's derived bit. The
successful hash contract supplies the event digest in the branch's
local buffer. Tree and key label formatting follows this cut. -/
theorem derived_success (contract : CompareContract) (branch : Branch)
    (sha : List UInt8 → Digest) (ev : Events.Event) (d : Digest)
    (e : Env) (t : TempEnv) (m out : Mem) (k : Cont) (eb rb : Block) (ro : Ptrofs)
    (hGate : t.get branch.gate = some (Val.ofBool true))
    (hFn : e.get _memneq_explicit = none)
    (hr : t.get _r = some (.Vptr rb ro))
    (he : e.get branch.eventVar = some (eb, tarray tuchar 32))
    (hevent : Mem.loadbytes m eb 0 32 = some (memBytes (ev.digest sha).bytes))
    (hrecord : Mem.loadbytes m rb (Ptrofs.unsigned (atOffset ro 336)) 32 =
      some (memBytes d.bytes))
    (hw : Mem.storev .Mbool m (addr rb ro 368)
      (Val.ofBool (derivedOf sha (some ev) d)) = some out) :
    ∃ u, Run (S branch.ready k e t m) (S branch.afterCompare k e u out) ∧
      Mem.loadv .Mbool out (addr rb ro 368) = some (Val.ofBool (derivedOf sha (some ev) d)) := by
  let u := t.set branch.cmpResult (cmp (ev.digest sha) d)
  have first := branchGate branch e t m k true hGate
  have compared := compareAndAssign contract branch e t m out k eb rb ro (ev.digest sha) d
    hFn hr he hevent hrecord hw
  have next : Run (S .Sskip (branch.compareK k) e u out) (S branch.afterCompare k e u out) := by
    cases branch
    · exact Steps.refl _
    · exact advance_sound (n := 1) rfl
    · exact advance_sound (n := 1) rfl
  have readBack := Mem.load_store_same hw
  have heq : Val.loadResult .Mbool (Val.ofBool (derivedOf sha (some ev) d)) =
      Val.ofBool (derivedOf sha (some ev) d) := by
    cases derivedOf sha (some ev) d <;> rfl
  exact ⟨u, first.trans (compared.trans next), by simpa only [Mem.loadv, heq] using readBack⟩

/-- An unavailable event skips comparison and leaves the zeroed derived
flag alone. A missing event covers failed decoding or hashing and, for
tree records, a nonpositive sequence number. -/
theorem derived_unavailable (branch : Branch) (sha : List UInt8 → Digest) (d : Digest)
    (e : Env) (t : TempEnv) (m : Mem) (k : Cont) (rb : Block) (ro : Ptrofs)
    (hGate : t.get branch.gate = some (Val.ofBool false))
    (hzero : Mem.loadv .Mbool m (addr rb ro 368) = some (Val.ofBool false)) :
    Run (S branch.ready k e t m) (S .Sskip k e t m) ∧
      Mem.loadv .Mbool m (addr rb ro 368) = some (Val.ofBool (derivedOf sha none d)) :=
  ⟨branchGate branch e t m k false hGate, hzero⟩

def Branch.kind (branch : Branch) (event : Option Events.Event) : Kind :=
  match branch with
  | .upatch => .upatch true event
  | .tree | .key => .other event

/-- For each branch whose event could not be decoded or hashed, the
callback returns success with the underived slot appended. Upatch
name validation and the initial tree label have already succeeded. -/
theorem unavailable_append (branch : Branch) (sha : List UInt8 → Digest) (st : St) (d : Digest)
    (e : Env) (t : TempEnv) (b rb : Block) (o ro : Ptrofs)
    (m counted cleared final : Mem)
    (hcap : st.recs.length < recordsMax)
    (hGate : t.get branch.gate = some (Val.ofBool false))
    (hp : t.get _p = some (.Vptr b o)) (hsep : rb ≠ b)
    (hb : (Ptrofs.unsigned o : Int) + countOffset + 8 < 2^64)
    (hstack : OwnStack e b ∧ OwnStack e rb)
    (hn : Mem.loadv .Mint64 m (addr b o countOffset) = some (v64 st.recs.length))
    (hw : Mem.storev .Mint64 m (addr b o countOffset) (v64 (st.recs.length + 1)) = some counted)
    (hc : clearStores b o counted = some cleared)
    (hf : Mem.freeList cleared (blocksOfEnv ge.genv_cenv e) = some final)
    (hxs : Entries m rb ro st.recs)
    (he : Slot m rb ro st.recs.length (d, false)) :
    ∃ next, step sha st ⟨true, some d, branch.kind none⟩ = some next ∧
      Run (S branch.ready (.Kseq suffix .Kstop) e t m)
        (.Returnstate (.Vint 0) .Kstop final) ∧
      Mem.loadv .Mint64 final (addr b o countOffset) = some (v64 next.recs.length) ∧
      Entries final rb ro next.recs := by
  let k := Cont.Kseq suffix .Kstop
  have gate := branchGate branch e t m k false hGate
  have resume : Run (S .Sskip k e t m) (S suffix .Kstop e t m) :=
    advance_sound (n := 1) rfl
  have kind : branch.kind none = .upatch true none ∨ branch.kind none = .other none := by
    cases branch
    · exact Or.inl rfl
    · exact Or.inr rfl
    · exact Or.inr rfl
  obtain ⟨next, model, commit, count, entries⟩ := append_refines sha st
    ⟨true, some d, branch.kind none⟩ d none e t b rb o ro m counted cleared final hcap
    ⟨rfl, rfl, kind⟩ hp hsep hb hstack hn hw hc hf hxs he
  exact ⟨next, model, gate.trans (resume.trans commit), count, entries⟩

#print axioms unavailable_append

private abbrev wordGuard := rhs (lhs body)
private abbrev digestGuard := rhs (lhs zeroed)

private theorem reject22 (s : Stmt) (k : Cont) (e : Env) (t : TempEnv) (m final : Mem)
    (hs : s = .Sreturn (some (.Eunop .Oneg (.Econst_int 22 tint) tint)))
    (hf : Mem.freeList m (blocksOfEnv ge.genv_cenv e) = some final) :
    Run (S s k e t m) (.Returnstate (.Vint (-22)) (callCont k) final) := by
  rw [hs]
  apply Steps.one
  apply doStep_sound
  change (match Mem.freeList m (blocksOfEnv ge.genv_cenv e) with
    | some out => some (E0, State.Returnstate (.Vint (-22)) (callCont k) out)
    | none => none) = _
  rw [hf]

/-- A non-word type is rejected on the result of record_word(), before
the callback touches the pending record. -/
theorem invalid_type_word (sha : List UInt8 → Digest) (st : St) (r : Rec)
    (e : Env) (t : TempEnv) (m final : Mem)
    (hcap : st.recs.length < recordsMax) (hword : r.word = false)
    (hval : t.get _t'1 = some (Val.ofBool r.word))
    (hf : Mem.freeList m (blocksOfEnv ge.genv_cenv e) = some final) :
    step sha st r = none ∧
      Run (S wordGuard (.Kseq checkedWord .Kstop) e t m)
        (.Returnstate (.Vint (-22)) .Kstop final) := by
  refine ⟨by simp [step, Nat.not_le_of_lt hcap, hword], ?_⟩
  let k := Cont.Kseq checkedWord .Kstop
  let c := Expr.Eunop .Onotbool (.Etempvar _t'1 tbool) tint
  have eval : doEvalExpr ge e t m c = some (Val.ofBool true) := by
    simp only [c, doEvalExpr, hval, hword]
    rfl
  have go : doStep ge (S wordGuard k e t m) = some (E0, S (yes wordGuard) k e t m) := by
    change doStep ge (S (.Sifthenelse c (yes wordGuard) .Sskip) k e t m) = _
    simp only [doStep, eval]
    rfl
  exact (Steps.one (doStep_sound _ _ _ _ go)).trans (reject22 _ k e t m final rfl hf)

/-- The common type-copy and digest check rejects a missing decoded
digest before any dispatch. The record's scratch may contain the copy
and a written prefix from the failed decoder. -/
theorem invalid_digest (sha : List UInt8 → Digest) (st : St) (r : Rec)
    (e : Env) (t : TempEnv) (m final : Mem)
    (hcap : st.recs.length < recordsMax) (hword : r.word = true) (hd : r.digest = none)
    (hval : t.get _t'3 = some (Val.ofBool true))
    (hf : Mem.freeList m (blocksOfEnv ge.genv_cenv e) = some final) :
    step sha st r = none ∧
      Run (S digestGuard (.Kseq checks .Kstop) e t m)
        (.Returnstate (.Vint (-22)) .Kstop final) := by
  refine ⟨by simp [step, Nat.not_le_of_lt hcap, hword, hd], ?_⟩
  let k := Cont.Kseq checks .Kstop
  have go : doStep ge (S digestGuard k e t m) = some (E0, S (yes digestGuard) k e t m) := by
    change doStep ge (S (.Sifthenelse (.Etempvar _t'3 tint) (yes digestGuard) .Sskip) k e t m) = _
    simp only [doStep, doEvalExpr, hval]
    rfl
  exact (Steps.one (doStep_sound _ _ _ _ go)).trans (reject22 _ k e t m final rfl hf)

#print axioms invalid_type_word
#print axioms invalid_digest

/-- The typed event supplied by a decoded payload and a recognized
record word. The classifier and name validator use the models checked
in RecordParse and NameRefinement. -/
def upatchEvent (kind : UpatchKind × Bool) (name : List UInt8) (payload : Digest) :
    Events.Event :=
  match kind with
  | (.bpf, true) => .load name payload
  | (.bpf, false) => .unload name payload
  | (.java, true) => .javaLoad name payload
  | (.java, false) => .javaUnload name payload

private abbrev nameCheck := lhs upatchBody
private abbrev nameGate := rhs (lhs nameCheck)
private abbrev checkNameResult := rhs nameCheck
private abbrev hashUpatch := rhs upatchBody

/-- Once the name validator returns false for a classified upatch type,
the callback refuses the record before copying the label or hashing a
payload. The scratch that is already prepared is left alone. -/
theorem invalid_upatch_name (sha : List UInt8 → Digest) (st : St) (d : Digest)
    (type name : List UInt8) (kind : UpatchKind × Bool) (payload : Option Digest)
    (e : Env) (t : TempEnv) (m final : Mem)
    (hcap : st.recs.length < recordsMax)
    (_classified : upatchRecordClass type = some kind)
    (hname : nameValid name = false)
    (hval : t.get _t'27 = some (Val.ofBool (nameValid name)))
    (hf : Mem.freeList m (blocksOfEnv ge.genv_cenv e) = some final) :
    let r : Rec := ⟨true, some d, .upatch (nameValid name) (payload.map (upatchEvent kind name))⟩
    step sha st r = none ∧
      Run (S nameGate (.Kseq checkNameResult (.Kseq hashUpatch (.Kseq suffix .Kstop))) e t m)
        (.Returnstate (.Vint (-22)) .Kstop final) := by
  dsimp only
  refine ⟨by simp [step, Nat.not_le_of_lt hcap, hname], ?_⟩
  let next := Cont.Kseq hashUpatch (.Kseq suffix .Kstop)
  let after := Cont.Kseq checkNameResult next
  have skipLabel : doStep ge (S nameGate after e t m) = some (E0, S (yes nameGate) after e t m) := by
    let condition := Expr.Eunop .Onotbool (.Etempvar _t'27 tbool) tint
    change doStep ge (S (.Sifthenelse condition (yes nameGate) (no nameGate)) after e t m) = _
    have hv : doEvalExpr ge e t m condition = some (Val.ofBool true) := by
      simp only [condition, doEvalExpr, hval, hname]
      rfl
    simp only [doStep, hv]
    rfl
  let u := t.set _t'28 (.Vint 1)
  have flag : Run (S (yes nameGate) after e t m) (S checkNameResult next e u m) :=
    advance_sound (n := 2) rfl
  have choose : doStep ge (S checkNameResult next e u m) =
      some (E0, S (yes checkNameResult) next e u m) := by
    change doStep ge (S (.Sifthenelse (.Etempvar _t'28 tint) (yes checkNameResult) .Sskip) next e u m) = _
    have hv : u.get _t'28 = some (.Vint 1) := PTree.gss _ _ _
    simp only [doStep, doEvalExpr, hv]
    rfl
  have reject : doStep ge (S (yes checkNameResult) next e u m) =
      some (E0, .Returnstate (.Vint (-22)) .Kstop final) := by
    change (match Mem.freeList m (blocksOfEnv ge.genv_cenv e) with
      | some out => some (E0, State.Returnstate (.Vint (-22)) .Kstop out)
      | none => none) = _
    rw [hf]
  exact (Steps.one (doStep_sound _ _ _ _ skipLabel)).trans
    (flag.trans ((Steps.one (doStep_sound _ _ _ _ choose)).trans
      (Steps.one (doStep_sound _ _ _ _ reject))))

#print axioms invalid_upatch_name

private abbrev treeHash := rhs treeBody
private abbrev treeDecodeAndHash := lhs treeHash
private abbrev readTreeSeq := lhs treeDecodeAndHash
private abbrev treeSeqTest := rhs readTreeSeq

/-- After the basic tree label has been accepted, the callback tests
the decoded signed sequence before touching the operation digest.
Positive sequences go to decoding and other sequences skip it. -/
theorem tree_sequence_gate (e : Env) (t : TempEnv) (m : Mem)
    (k : Cont) (b : Block) (o : Ptrofs) (seq : Int)
    (hs : Events.S64 seq)
    (hp : t.get _p = some (.Vptr b o))
    (hread : Mem.loadv .Mint64 m (addr b o 23416) = some (word seq)) :
    let pending := Cont.Kseq (rhs treeDecodeAndHash) (.Kseq (rhs treeHash) k)
    Run (S treeHash k e t m)
      (S (if 0 < seq then yes treeSeqTest else no treeSeqTest)
        pending e (t.set _t'54 (word seq)) m) := by
  dsimp only
  let kn := Cont.Kseq (rhs treeDecodeAndHash) (.Kseq (rhs treeHash) k)
  let ks := Cont.Kseq treeSeqTest kn
  let u := t.set _t'54 (word seq)
  have enter : Run (S treeHash k e t m) (S (lhs readTreeSeq) ks e t m) :=
    advance_sound (n := 3) rfl
  have rd := (fieldValue e t m _p _parse _tree_seq tlong b o 23416 hp rfl).trans hread
  have read : doStep ge (S (lhs readTreeSeq) ks e t m) = some (E0, S .Sskip ks e u m) := by
    change doStep ge (S (.Sset _t'54 (pfield _tree_seq tlong)) ks e t m) = _
    simp only [doStep, rd]
    rfl
  have next : Run (S .Sskip ks e u m) (S treeSeqTest kn e u m) := advance_sound (n := 1) rfl
  let condition := Expr.Ebinop .Ogt (.Etempvar _t'54 tlong) (.Econst_int 0 tint) tint
  have sign : doEvalExpr ge e u m condition = some (Val.ofBool (decide (0 < seq))) := by
    have got : u.get _t'54 = some (word seq) := PTree.gss _ _ _
    simp only [condition, doEvalExpr, got]
    change some (Val.ofBool ((0 : BitVec 64).slt (BitVec.ofInt 64 seq))) = _
    have si : (BitVec.ofInt 64 seq).toInt = seq :=
      BitVec.toInt_ofInt_eq_self (by decide) hs.1 hs.2
    rw [BitVec.slt, si]
    rfl
  have chosen : doStep ge (S treeSeqTest kn e u m) =
      some (E0, S (if 0 < seq then yes treeSeqTest else no treeSeqTest) kn e u m) := by
    change doStep ge (S (.Sifthenelse condition (yes treeSeqTest) (no treeSeqTest)) kn e u m) = _
    simp only [doStep, sign]
    by_cases h : 0 < seq <;> simp only [h, decide_true, decide_false, ite_true, ite_false] <;> rfl
  exact enter.trans ((Steps.one (doStep_sound _ _ _ _ read)).trans
    (next.trans (Steps.one (doStep_sound _ _ _ _ chosen))))

#print axioms tree_sequence_gate

/-- A decoded type that reached the final discriminator and is not a
key revocation has no event to derive. The pending slot is committed
as the model's underived record. Earlier type checks are a cut point. -/
theorem unknown_type_append (sha : List UInt8 → Digest) (st : St) (d : Digest)
    (e : Env) (t : TempEnv) (b rb : Block) (o ro : Ptrofs)
    (m counted cleared final : Mem) (comparison : BitVec 32)
    (hcap : st.recs.length < recordsMax)
    (hcmp : comparison ≠ 0) (hKey : t.get _t'47 = some (.Vint comparison))
    (hp : t.get _p = some (.Vptr b o)) (hsep : rb ≠ b)
    (hb : (Ptrofs.unsigned o : Int) + countOffset + 8 < 2^64)
    (hstack : OwnStack e b ∧ OwnStack e rb)
    (hn : Mem.loadv .Mint64 m (addr b o countOffset) = some (v64 st.recs.length))
    (hw : Mem.storev .Mint64 m (addr b o countOffset) (v64 (st.recs.length + 1)) = some counted)
    (hc : clearStores b o counted = some cleared)
    (hf : Mem.freeList cleared (blocksOfEnv ge.genv_cenv e) = some final)
    (hxs : Entries m rb ro st.recs)
    (he : Slot m rb ro st.recs.length (d, false)) :
    ∃ next, step sha st ⟨true, some d, .other none⟩ = some next ∧
      Run (S (rhs keyChoice) (.Kseq suffix .Kstop) e t m)
        (.Returnstate (.Vint 0) .Kstop final) ∧
      Mem.loadv .Mint64 final (addr b o countOffset) = some (v64 next.recs.length) ∧
      Entries final rb ro next.recs := by
  let k := Cont.Kseq suffix .Kstop
  let condition := Expr.Eunop .Onotbool (.Etempvar _t'47 tint) tint
  have hval : doEvalExpr ge e t m condition = some (Val.ofBool false) := by
    simp only [condition, doEvalExpr, hKey]
    change some (Val.ofBool (!(!(comparison == 0#32)))) = _
    have eqZero : (comparison == 0#32) = false := by
      cases h : comparison == 0#32
      · rfl
      · exact (hcmp (beq_iff_eq.1 h)).elim
    rw [eqZero]
    rfl
  have gv : doStep ge (S (rhs keyChoice) k e t m) = some (E0, S .Sskip k e t m) := by
    change doStep ge (S (.Sifthenelse condition keyBody .Sskip) k e t m) = _
    simp only [doStep, hval]
    rfl
  have resume : Run (S .Sskip k e t m) (S suffix .Kstop e t m) :=
    advance_sound (n := 1) rfl
  obtain ⟨next, model, commit, count, entries⟩ := append_refines sha st
    ⟨true, some d, .other none⟩ d none e t b rb o ro m counted cleared final hcap
    ⟨rfl, rfl, Or.inr rfl⟩ hp hsep hb hstack hn hw hc hf hxs he
  exact ⟨next, model, (Steps.one (doStep_sound _ _ _ _ gv)).trans (resume.trans commit),
    count, entries⟩

#print axioms unknown_type_append

/-- The formatting sites use the original argument list in the fixed
arity export. The adapter contract describes the bytes in the report
label and its status; AttestReplay has no label field. -/
inductive LabelSite where
  | sequence
  | operation
  | certificate

def LabelSite.text (site : LabelSite) (seq : Int) (digest : List UInt8) : List UInt8 :=
  match site with
  | .sequence => ascii ("seq " ++ toString seq)
  | .operation => ascii ("seq " ++ toString seq ++ " operation ") ++ digest.take 12
  | .certificate => ascii "certificate " ++ digest.take 12

/-- Given the signed tree sequence and the appropriate prefix-free hex
string, the caller expects the adapter to write the formatted label
and return its length. The label is disjoint from the digest and
derived flag. A formatter error is excluded from a replay success. -/
def LabelWrite (site : LabelSite) (seq : Int) (hex : List UInt8)
    (m out : Mem) (rb : Block) (ro : Ptrofs) (status : BitVec 32) : Prop :=
  let bytes := site.text seq hex
  bytes.length < 320 ∧ status = BitVec.ofNat 32 bytes.length ∧
    Mem.storebytes m rb (Ptrofs.unsigned (atOffset ro 16)) (memBytes (bytes ++ [0])) = some out

private def LabelSite.guard : LabelSite → Stmt
  | .sequence => rhs (lhs treeBody)
  | .operation => rhs (Branch.tree.afterCompare)
  | .certificate => rhs (Branch.key.afterCompare)

private def LabelSite.status : LabelSite → Ident
  | .sequence => _t'35
  | .operation => _t'37
  | .certificate => _t'43

/-- The actual sign check after each formatting site continues on
success and returns -E2BIG on a negative adapter status. The adapter's
byte and status effects enter before this cut. -/
theorem label_guard (site : LabelSite) (status : BitVec 32) (e : Env) (t : TempEnv) (m : Mem)
    (k : Cont) (final : Mem)
    (hr : t.get site.status = some (.Vint status))
    (hf : status.slt 0 = true → Mem.freeList m (blocksOfEnv ge.genv_cenv e) = some final) :
    Run (S site.guard k e t m)
      (if status.slt 0 then .Returnstate (.Vint (-7)) (callCont k) final
       else S .Sskip k e t m) := by
  let check := Expr.Ebinop .Olt (.Etempvar site.status tint) (.Econst_int 0 tint) tint
  let err := Stmt.Sreturn (some (.Eunop .Oneg (.Econst_int 7 tint) tint))
  have stmt : site.guard = .Sifthenelse check err .Sskip := by cases site <;> rfl
  have ev : doEvalExpr ge e t m check = some (Val.ofBool (status.slt 0)) := by
    simp only [check, doEvalExpr, hr]
    rfl
  have cond : Cop.boolVal (Val.ofBool (status.slt 0)) tint m = some (status.slt 0) := by
    cases status.slt 0 <;> rfl
  have step : doStep ge (S site.guard k e t m) =
      some (E0, S (if status.slt 0 then err else .Sskip) k e t m) := by
    rw [stmt]
    simp only [S, doStep, ev]
    change (match Cop.boolVal (Val.ofBool (status.slt 0)) tint m with
      | some b => some (E0, S (if b then err else .Sskip) k e t m)
      | none => none) = _
    rw [cond]
  have reach : Run (S site.guard k e t m) (S (if status.slt 0 then err else .Sskip) k e t m) :=
    Steps.one (doStep_sound _ _ _ _ step)
  cases neg : status.slt 0
  · simpa only [neg, Bool.false_eq_true, ite_false] using reach
  · have finish : doStep ge (S err k e t m) =
        some (E0, .Returnstate (.Vint (-7)) (callCont k) final) := by
      change (match Mem.freeList m (blocksOfEnv ge.genv_cenv e) with
        | some out => some (E0, State.Returnstate (.Vint (-7)) (callCont k) out)
        | none => none) = _
      rw [hf neg]
    have intoError : Run (S site.guard k e t m) (S err k e t m) := by
      simpa only [neg, ite_true] using reach
    exact intoError.trans (Steps.one (doStep_sound _ _ _ _ finish))

/-- The label contract returns a length below the buffer capacity, so
the guard takes the success continuation with exactly that label store. -/
theorem formatted_label_passes (site : LabelSite) (seq : Int) (hex : List UInt8)
    (e : Env) (t : TempEnv) (m out : Mem) (k : Cont) (rb : Block) (ro : Ptrofs)
    (status : BitVec 32) (hwrite : LabelWrite site seq hex m out rb ro status)
    (hr : t.get site.status = some (.Vint status)) :
    Run (S site.guard k e t out) (S .Sskip k e t out) := by
  let n := (site.text seq hex).length
  obtain ⟨hn, hstatus, _⟩ := hwrite
  have hBound : n < 320 := hn
  have asInt : (BitVec.ofNat 32 n).toInt = (n : Int) := by
    rw [← BitVec.ofInt_natCast]
    exact BitVec.toInt_ofInt_eq_self (by decide) (by omega) (by omega)
  have nonnegative : status.slt 0 = false := by
    rw [hstatus, BitVec.slt, asInt]
    change decide ((n : Int) < 0) = false
    simp
  have done := label_guard site status e t out k out hr (fun bad => by
    rw [nonnegative] at bad
    contradiction)
  simpa only [nonnegative, Bool.false_eq_true, ite_false] using done

#print axioms formatted_label_passes

#print axioms label_guard

#print axioms derived_success
#print axioms derived_unavailable

end RecordDerived
