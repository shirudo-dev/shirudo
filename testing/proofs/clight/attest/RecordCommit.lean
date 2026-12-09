-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import attest_record
import RefinementSupport
import Shirudo.AttestReplay

open CC ShirudoClight Attest_record
open CC.Integers (Ptrofs)
open Shirudo Events AttestReplay

namespace RecordCommit

set_option maxRecDepth 32768
set_option maxHeartbeats 4000000

abbrev ge := prog.globalenv
abbrev f := f_on_record
abbrev Run := Steps (SStep ge (FunctionEntry2 ge))
abbrev S (s : Stmt) (k : Cont) (e : Env) (t : TempEnv) (m : Mem) :=
  State.State f s k e t m
abbrev atOffset (o : Ptrofs) (n : Int) := Ptrofs.add o (Ptrofs.repr n)
abbrev addr (b : Block) (o : Ptrofs) (n : Int) := Val.Vptr b (atOffset o n)
abbrev v32 (n : Nat) := Val.Vint (BitVec.ofNat 32 n)
abbrev v64 (n : Nat) := Val.Vlong (BitVec.ofNat 64 n)
abbrev word (z : Int) := Val.Vlong (BitVec.ofInt 64 z)

def lhs : Stmt → Stmt
  | .Ssequence a _ => a
  | _ => .Sskip

def rhs : Stmt → Stmt
  | .Ssequence _ a => a
  | _ => .Sskip

def yes : Stmt → Stmt
  | .Sifthenelse _ a _ => a
  | _ => .Sskip

def no : Stmt → Stmt
  | .Sifthenelse _ _ a => a
  | _ => .Sskip

abbrev body := rhs (rhs f.fn_body)
abbrev checkedWord := rhs body
abbrev located := rhs checkedWord
abbrev zeroed := rhs located
abbrev checks := rhs zeroed
abbrev dispatch := lhs checks
abbrev suffix := rhs checks
abbrev increment := lhs suffix
abbrev scratch := rhs suffix

abbrev field (reg owner id : Ident) (ty : Ty) : Expr :=
  .Efield (.Ederef (.Etempvar reg (tptr (.Tstruct owner noattr)))
    (.Tstruct owner noattr)) id ty

abbrev pfield := field _p _parse
abbrev ptemps (t : TempEnv) (b : Block) (o : Ptrofs) := t.set _p (.Vptr b o)
abbrev countOffset : Int := 23568

theorem fieldLvalue (e : Env) (t : TempEnv) (m : Mem) (reg owner id : Ident)
    (ty : Ty) (b : Block) (o : Ptrofs) (n : Int)
    (hr : t.get reg = some (.Vptr b o))
    (hl : lvalOfField ge (.Tstruct owner noattr) id (.Vptr b o) =
      some (b, atOffset o n, .Full)) :
    doEvalLvalue ge e t m (field reg owner id ty) = some (b, atOffset o n, .Full) := by
  simp only [doEvalLvalue, doEvalExpr, hr]
  exact hl

theorem fieldValue (e : Env) (t : TempEnv) (m : Mem) (reg owner id : Ident)
    (ty : Ty) (b : Block) (o : Ptrofs) (n : Int)
    (hr : t.get reg = some (.Vptr b o))
    (hl : lvalOfField ge (.Tstruct owner noattr) id (.Vptr b o) =
      some (b, atOffset o n, .Full)) :
    doEvalExpr ge e t m (field reg owner id ty) = doDerefLoc ty m b (atOffset o n) .Full := by
  simp only [doEvalExpr, hr]
  change (match lvalOfField ge _ id (.Vptr b o) with
    | some (loc, ofs, bf) => doDerefLoc ty m loc ofs bf
    | none => none) = _
  simp only [typeof, hl]

private def retZero : Stmt := .Sreturn (some (.Econst_int 0 tint))

/-- The first byte of each per-element string and the complete signed
scalar scratch fields. The other bytes of each string are left alone. -/
private inductive Clear where
  | firstByte (id : Ident) (size : Int)
  | signedLong (id : Ident) (negative : Bool)

private def clearFields : List Clear :=
  [.firstByte _type 16, .firstByte _digest_hex 65, .firstByte _pcr_before_hex 65,
   .firstByte _phase_before_hex 65, .firstByte _nv_name_hex 69, .firstByte _anchor_digest_hex 65,
   .firstByte _chain_hex 65, .firstByte _upatch_name 257, .firstByte _upatch_payload_hex 65,
   .firstByte _tree_id 257, .firstByte _tree_op 16, .firstByte _tree_digest_hex 72,
   .firstByte _key_fingerprint 65, .firstByte _key_sha_hex 65, .firstByte _anchor 128,
   .firstByte _writer_public_hex 769, .firstByte _bound_in 8, .signedLong _tree_seq false,
   .signedLong _rec_pcr true, .signedLong _rec_phase_pcr true, .signedLong _rec_reset true]

private def Clear.lhs : Clear → Expr
  | .firstByte id size =>
      .Ederef (.Ebinop .Oadd (pfield id (tarray tuchar size)) (.Econst_int 0 tint)
        (tptr tuchar)) tuchar
  | .signedLong id _ => pfield id tlong

private def Clear.value : Clear → Expr
  | .signedLong _ true => .Eunop .Oneg (.Econst_int 1 tint) tint
  | _ => .Econst_int 0 tint

private def Clear.id : Clear → Ident
  | .firstByte id _ | .signedLong id _ => id

private def Clear.stmt (x : Clear) := Stmt.Sassign x.lhs x.value

private def Clear.chunk : Clear → Chunk
  | .firstByte .. => .Mint8unsigned
  | .signedLong .. => .Mint64

private def Clear.out : Clear → Val
  | .firstByte .. => .Vint 0
  | .signedLong _ negative => if negative then word (-1) else word 0

private def Clear.offset (x : Clear) : Int :=
  match PTree.get _parse ge.genv_cenv with
  | none => 0
  | some co =>
    match fieldOffset ge.genv_cenv x.id co.co_members with
    | .OK (n, _) => n
    | .Error _ => 0

private def Clear.store (x : Clear) (b : Block) (o : Ptrofs) (m : Mem) : Option Mem :=
  Mem.storev x.chunk m (addr b o x.offset) x.out

def clearStores (b : Block) (o : Ptrofs) (m : Mem) : Option Mem :=
  clearFields.foldlM (fun m x => x.store b o m) m

private def clearBody (xs : List Clear) : Stmt :=
  xs.foldr (fun x s => .Ssequence x.stmt s) retZero

private theorem scratch_shape : scratch = clearBody clearFields := by rfl

private theorem scratch_field (x : Clear) (hx : x ∈ clearFields)
    (b : Block) (o : Ptrofs) :
    lvalOfField ge (.Tstruct _parse noattr) x.id (.Vptr b o) =
      some (b, atOffset o x.offset, .Full) := by
  cases x with
  | firstByte id size =>
    simp only [clearFields, List.mem_cons, List.not_mem_nil, or_false, reduceCtorEq] at hx
    rcases hx with h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h
    all_goals cases h; rfl
  | signedLong id neg =>
    simp only [clearFields, List.mem_cons, List.not_mem_nil, or_false, false_or, reduceCtorEq] at hx
    rcases hx with h | h | h | h
    all_goals cases h; rfl

private theorem addZero (o : Ptrofs) : Ptrofs.add o 0 = o := by
  exact BitVec.add_zero o

private theorem clearStep (x : Clear) (hx : x ∈ clearFields)
    (b : Block) (o : Ptrofs) (e : Env) (t : TempEnv) (m : Mem) (k : Cont)
    (hp : t.get _p = some (.Vptr b o)) :
    doStep ge (S x.stmt k e t m) = (x.store b o m).map (fun out => (E0, S .Sskip k e t out)) := by
  have hl := scratch_field x hx b o
  cases x with
  | firstByte id size =>
    have ev := fieldValue e t m _p _parse id (tarray tuchar size) b o _ hp hl
    change doEvalExpr ge e t m (pfield id (tarray tuchar size)) =
      some (addr b o (Clear.firstByte id size).offset) at ev
    have lv : doEvalLvalue ge e t m (Clear.firstByte id size).lhs =
        some (b, atOffset o (Clear.firstByte id size).offset, .Full) := by
      let array := pfield id (tarray tuchar size)
      let exp := Expr.Ebinop .Oadd array (.Econst_int 0 tint) (tptr tuchar)
      have hExp : doEvalExpr ge e t m exp = some (addr b o (Clear.firstByte id size).offset) := by
        simp only [exp, doEvalExpr]
        have readArray : doEvalExpr ge e t m array =
            some (addr b o (Clear.firstByte id size).offset) := ev
        rw [readArray]
        change some (Val.Vptr b (Ptrofs.add (atOffset o (Clear.firstByte id size).offset) 0)) = _
        rw [addZero]
      change doEvalLvalue ge e t m (.Ederef exp tuchar) = _
      rw [doEvalLvalue, hExp]
    simp only [Clear.stmt, S, doStep, lv]
    change (match (Clear.firstByte id size).store b o m with
      | some m' => some (E0, S .Sskip k e t m')
      | none => none) = _
    cases (Clear.firstByte id size).store b o m <;> rfl
  | signedLong id neg =>
    have lv : doEvalLvalue ge e t m (Clear.signedLong id neg).lhs =
        some (b, atOffset o (Clear.signedLong id neg).offset, .Full) :=
      fieldLvalue e t m _p _parse id tlong b o _ hp hl
    have same : ∀ v : Option Mem,
        (match v with | some m' => some (E0, S .Sskip k e t m') | none => none) =
          v.map (fun out => (E0, S .Sskip k e t out)) := by intro v; cases v <;> rfl
    cases neg <;> simp only [Clear.stmt, S, doStep, lv] <;>
      first | exact same (Clear.signedLong id false |>.store b o m)
            | exact same (Clear.signedLong id true |>.store b o m)

private theorem clearRun (xs : List Clear) (hx : ∀ x ∈ xs, x ∈ clearFields)
    (e : Env) (t : TempEnv) (b : Block) (o : Ptrofs) (hp : t.get _p = some (.Vptr b o))
    (m mf : Mem) (hs : xs.foldlM (fun m x => x.store b o m) m = some mf) :
    Run (S (clearBody xs) .Kstop e t m) (S retZero .Kstop e t mf) := by
  induction xs generalizing m with
  | nil =>
    have he : m = mf := Option.some.inj hs
    subst mf
    exact Steps.refl _
  | cons x xs ih =>
    simp only [List.foldlM_cons] at hs
    cases hw : x.store b o m with
    | none => simp [hw] at hs
    | some m' =>
      have hrest : xs.foldlM (fun m x => x.store b o m) m' = some mf := by
        simpa [hw] using hs
      let k := Cont.Kseq (clearBody xs) .Kstop
      have a : Run (S (clearBody (x :: xs)) .Kstop e t m) (S x.stmt k e t m) :=
        advance_sound (n := 1) rfl
      have hstep := clearStep x (hx x (List.mem_cons_self)) b o e t m k hp
      rw [hw] at hstep
      have c : Run (S .Sskip k e t m') (S (clearBody xs) .Kstop e t m') :=
        advance_sound (n := 1) rfl
      exact a.trans ((Steps.one (doStep_sound _ _ _ _ hstep)).trans
        (c.trans (ih (fun y hy => hx y (List.mem_cons_of_mem _ hy)) m' hrest)))


/-- A callback that reaches its shared success suffix has a pending entry
at the current count. Only the count and the per-element scratch are
written in this suffix. The caller supplies writable memory and owns
the callback's temporary allocations. -/
theorem commit_suffix (e : Env) (t : TempEnv) (b : Block) (o : Ptrofs)
    (m counted cleared final : Mem) (n : Nat)
    (hp : t.get _p = some (.Vptr b o))
    (hn : Mem.loadv .Mint64 m (addr b o countOffset) = some (v64 n))
    (hw : Mem.storev .Mint64 m (addr b o countOffset) (v64 (n + 1)) = some counted)
    (hc : clearStores b o counted = some cleared)
    (hf : Mem.freeList cleared (blocksOfEnv ge.genv_cenv e) = some final) :
    Run (S suffix .Kstop e t m) (.Returnstate (.Vint 0) .Kstop final) := by
  let next := Cont.Kseq scratch .Kstop
  let save := Cont.Kseq (rhs increment) next
  let t' := t.set _t'51 (v64 n)
  have enter : Run (S suffix .Kstop e t m) (S (lhs increment) save e t m) :=
    advance_sound (n := 2) rfl
  have readCount : doEvalExpr ge e t m (pfield _n_recs tulong) = some (v64 n) :=
    (fieldValue e t m _p _parse _n_recs tulong b o _ hp rfl).trans hn
  have read : doStep ge (S (lhs increment) save e t m) =
      some (E0, S .Sskip save e t' m) := by
    change doStep ge (S (.Sset _t'51 (pfield _n_recs tulong)) save e t m) = _
    simp only [S, doStep, readCount]
    rfl
  have nextStmt : Run (S .Sskip save e t' m) (S (rhs increment) next e t' m) :=
    advance_sound (n := 1) rfl
  have lv := fieldLvalue e t' m _p _parse _n_recs tulong b o countOffset
    (by change (t.set _t'51 (v64 n)).get _p = _; rw [PTree.gso _ _ _ _ (by decide)]; exact hp) rfl
  let sum := Expr.Ebinop .Oadd (.Etempvar _t'51 tulong) (.Econst_int 1 tint) tulong
  have readSum : doEvalExpr ge e t' m sum = some (v64 (n + 1)) := by
    have temp : doEvalExpr ge e t' m (.Etempvar _t'51 tulong) = some (v64 n) :=
      PTree.gss _ _ _
    simp only [sum, doEvalExpr, show t'.get _t'51 = some (v64 n) from temp]
    change some (Val.Vlong (BitVec.ofNat 64 n + 1)) =
      some (Val.Vlong (BitVec.ofNat 64 (n + 1)))
    rw [BitVec.ofNat_add]
    rfl
  have wrote : doStep ge (S (rhs increment) next e t' m) =
      some (E0, S .Sskip next e t' counted) := by
    change doStep ge (S (.Sassign (pfield _n_recs tulong) sum) next e t' m) = _
    simp only [S, doStep, lv, readSum]
    change (match Mem.storev .Mint64 m (addr b o countOffset) (v64 (n + 1)) with
      | some out => some (E0, S .Sskip next e t' out)
      | none => none) = _
    rw [hw]
  have resume : Run (S .Sskip next e t' counted) (S scratch .Kstop e t' counted) :=
    advance_sound (n := 1) rfl
  have clear : Run (S scratch .Kstop e t' counted) (S retZero .Kstop e t' cleared) := by
    rw [scratch_shape]
    apply clearRun clearFields (fun _ h => h) e t' b o _ counted cleared hc
    change (t.set _t'51 (v64 n)).get _p = _
    rw [PTree.gso _ _ _ _ (by decide)]
    exact hp
  have ret : doStep ge (S retZero .Kstop e t' cleared) =
      some (E0, .Returnstate (.Vint 0) .Kstop final) := by
    simp only [S, retZero, doStep, doEvalExpr]
    change (match Mem.freeList cleared (blocksOfEnv ge.genv_cenv e) with
      | some out => some (E0, State.Returnstate (.Vint 0) .Kstop out)
      | none => none) = _
    rw [hf]
  exact enter.trans ((Steps.one (doStep_sound _ _ _ _ read)).trans
    (nextStmt.trans ((Steps.one (doStep_sound _ _ _ _ wrote)).trans
      (resume.trans (clear.trans (Steps.one (doStep_sound _ _ _ _ ret)))))))

private theorem clearsBeforeCount (x : Clear) (hx : x ∈ clearFields) :
    0 ≤ x.offset ∧ x.offset + (sizeChunk x.chunk : Int) ≤ countOffset := by
  simp only [clearFields, List.mem_cons, List.not_mem_nil, or_false] at hx
  rcases hx with h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h | h
    | h | h | h
  all_goals subst x; decide

/-- Offsets for fields in the parse object are evaluated without wrapping. -/
theorem offsetUnsigned (o : Ptrofs) (n : Int) (hn : 0 ≤ n)
    (h : (Ptrofs.unsigned o : Int) + n < 2^64) :
    Ptrofs.unsigned (atOffset o n) = (Ptrofs.unsigned o : Int) + n := by
  let z : BitVec 64 := o
  let base : Nat := z.toNat
  have bound : (base : Int) + n < 18446744073709551616 := h
  have hNat : n.toNat < 18446744073709551616 := by omega
  have hr : BitVec.ofInt 64 n = BitVec.ofNat 64 n.toNat := by
    apply BitVec.eq_of_toNat_eq
    rw [BitVec.toNat_ofInt, BitVec.toNat_ofNat]
    change (n % 18446744073709551616).toNat = n.toNat % 18446744073709551616
    rw [Int.emod_eq_of_lt hn (by omega), Nat.mod_eq_of_lt hNat]
  change ((z + BitVec.ofInt 64 n).toNat : Int) = (base : Int) + n
  rw [hr, BitVec.toNat_add, BitVec.toNat_ofNat, Nat.mod_eq_of_lt hNat]
  change (((base + n.toNat) % 18446744073709551616 : Nat) : Int) = (base : Int) + n
  rw [Nat.mod_eq_of_lt (by omega)]
  omega

private theorem foldClearLoad (xs : List Clear) (hs : ∀ x ∈ xs, x ∈ clearFields)
    (b rb : Block) (o : Ptrofs) (ofs : Int) (chunk : Chunk) (m out : Mem)
    (hb : (Ptrofs.unsigned o : Int) + countOffset + 8 < 2^64)
    (hd : rb ≠ b ∨ (Ptrofs.unsigned o : Int) + countOffset ≤ ofs)
    (h : xs.foldlM (fun m x => x.store b o m) m = some out) :
    Mem.load chunk out rb ofs = Mem.load chunk m rb ofs := by
  induction xs generalizing m with
  | nil =>
    have eq : m = out := Option.some.inj h
    subst out
    rfl
  | cons x xs ih =>
    simp only [List.foldlM_cons] at h
    cases hw : x.store b o m with
    | none => simp [hw] at h
    | some m' =>
      have ht : xs.foldlM (fun m x => x.store b o m) m' = some out := by simpa [hw] using h
      have tail := ih (fun y hy => hs y (List.mem_cons_of_mem _ hy)) m' ht
      obtain ⟨nonneg, before⟩ := clearsBeforeCount x (hs x List.mem_cons_self)
      let base : Int := Ptrofs.unsigned o
      let size : Int := sizeChunk x.chunk
      have hsize : 0 ≤ size := by
        cases x
        · exact (by decide : (0 : Int) ≤ 1)
        · exact (by decide : (0 : Int) ≤ 8)
      have before' : x.offset + size ≤ 23568 := before
      have hb' : base + 23568 + 8 < 18446744073709551616 := hb
      have hoff : base + x.offset < 18446744073709551616 := by omega
      have offset := offsetUnsigned o x.offset nonneg hoff
      change Mem.store x.chunk m b (Ptrofs.unsigned (atOffset o x.offset)) x.out = some m' at hw
      rw [offset] at hw
      exact tail.trans (Mem.load_store_other hw chunk rb ofs
        (hd.imp_right (fun hcount => Or.inr (by
          have hcount' : base + 23568 ≤ ofs := hcount
          have hout : base + x.offset + size ≤ ofs := by omega
          exact hout))))

/-- The shared scratch writes preserve the record buffer and every parse
field from the record count onward. -/
theorem clearStores_frame (b rb : Block) (o : Ptrofs) (ofs : Int) (chunk : Chunk)
    (m out : Mem) (hb : (Ptrofs.unsigned o : Int) + countOffset + 8 < 2^64)
    (hd : rb ≠ b ∨ (Ptrofs.unsigned o : Int) + countOffset ≤ ofs)
    (h : clearStores b o m = some out) :
    Mem.load chunk out rb ofs = Mem.load chunk m rb ofs :=
  foldClearLoad clearFields (fun _ hx => hx) b rb o ofs chunk m out hb hd h

/-- The slot layout projected by AttestReplay: 32 digest bytes and the
derived flag. Type and label are read by reports and excluded from St. -/
def Slot (m : Mem) (b : Block) (o : Ptrofs) (i : Nat) (entry : Digest × Bool) : Prop :=
  let base := (Ptrofs.unsigned o : Int) + (i : Int) * 369
  (∀ j : Fin 32, Mem.load .Mint8unsigned m b (base + 336 + j.val) =
      some (v32 (entry.1.bytes[j.val]'(by have := entry.1.length_eq; omega)).toNat)) ∧
    Mem.load .Mbool m b (base + 368) = some (Val.ofBool entry.2)

def Entries (m : Mem) (b : Block) (o : Ptrofs) (xs : List (Digest × Bool)) : Prop :=
  ∀ (i : Nat) (hi : i < xs.length), Slot m b o i xs[i]

theorem slot_frame {m m' : Mem} {b : Block} {o : Ptrofs} {i : Nat}
    {entry : Digest × Bool} (h : Slot m b o i entry)
    (frame : ∀ chunk ofs, Mem.load chunk m' b ofs = Mem.load chunk m b ofs) :
    Slot m' b o i entry := by
  unfold Slot at h ⊢
  constructor
  · intro j
    rw [frame]
    exact h.1 j
  · rw [frame]
    exact h.2

private theorem freeLoads (bs : List (Block × Int × Int)) (m out : Mem) (b : Block)
    (sep : ∀ q ∈ bs, b ≠ q.1) (h : Mem.freeList m bs = some out)
    (c : Chunk) (o : Int) : Mem.load c out b o = Mem.load c m b o := by
  induction bs generalizing m with
  | nil =>
    have eq : m = out := Option.some.inj h
    subst out
    rfl
  | cons q qs ih =>
    obtain ⟨a, lo, hi⟩ := q
    simp only [Mem.freeList] at h
    cases hf : Mem.free m a lo hi with
    | none => simp [hf] at h
    | some m' =>
      have ht : Mem.freeList m' qs = some out := by simpa [hf] using h
      have kept := ih m' (fun q hq => sep q (List.mem_cons_of_mem _ hq)) ht
      have heq : Mem.uncheckedFree m a lo hi = m' := by
        unfold Mem.free at hf
        split at hf
        · exact Option.some.inj hf
        · contradiction
      rw [← heq] at kept
      exact kept.trans (Mem.load_free_other m a lo hi c b (sep _ List.mem_cons_self) o)

def OwnStack (e : Env) (b : Block) : Prop :=
  ∀ q ∈ blocksOfEnv ge.genv_cenv e, b ≠ q.1

/-- A pending entry at the current count becomes part of the visible
array when the C success suffix returns. The separate record allocation
is disjoint from the parse context and from the stack blocks being
freed. Scratch writes and stack release are described by the actual
memory operations. -/
theorem commit_entries (e : Env) (t : TempEnv) (b rb : Block) (o ro : Ptrofs)
    (m counted cleared final : Mem) (xs : List (Digest × Bool)) (entry : Digest × Bool)
    (hp : t.get _p = some (.Vptr b o)) (hsep : rb ≠ b)
    (hb : (Ptrofs.unsigned o : Int) + countOffset + 8 < 2^64)
    (hstack : OwnStack e b ∧ OwnStack e rb)
    (hn : Mem.loadv .Mint64 m (addr b o countOffset) = some (v64 xs.length))
    (hw : Mem.storev .Mint64 m (addr b o countOffset) (v64 (xs.length + 1)) = some counted)
    (hc : clearStores b o counted = some cleared)
    (hf : Mem.freeList cleared (blocksOfEnv ge.genv_cenv e) = some final)
    (hxs : Entries m rb ro xs) (hentry : Slot m rb ro xs.length entry) :
    Run (S suffix .Kstop e t m) (.Returnstate (.Vint 0) .Kstop final) ∧
      Mem.loadv .Mint64 final (addr b o countOffset) = some (v64 (xs.length + 1)) ∧
      Entries final rb ro (xs ++ [entry]) := by
  let base : Int := Ptrofs.unsigned o
  have mainBound : base + 23568 + 8 < 18446744073709551616 := hb
  have countBound : base + 23568 < 18446744073709551616 := by omega
  have countAt := offsetUnsigned o countOffset (by decide) countBound
  have countload := Mem.load_store_same hw
  change Mem.load .Mint64 counted b (Ptrofs.unsigned (atOffset o countOffset)) = _ at countload
  have clearCount := clearStores_frame b b o _ .Mint64 counted cleared hb
    (Or.inr (Int.le_of_eq countAt.symm)) hc
  have countFinal := (freeLoads _ cleared final b hstack.1 hf .Mint64 _).trans
    (clearCount.trans countload)
  have frame (c : Chunk) (a : Int) : Mem.load c final rb a = Mem.load c m rb a :=
    (freeLoads _ cleared final rb hstack.2 hf c a).trans
      ((clearStores_frame b rb o a c counted cleared hb (Or.inl hsep) hc).trans
        (Mem.load_store_other hw c rb a (Or.inl hsep)))
  refine ⟨commit_suffix e t b o m counted cleared final xs.length hp hn hw hc hf,
    countFinal, ?_⟩
  intro i hi
  by_cases hold : i < xs.length
  · rw [List.getElem_append_left hold]
    exact slot_frame (hxs i hold) frame
  · have heq : i = xs.length := by simp only [List.length_append, List.length_singleton] at hi; omega
    subst i
    rw [List.getElem_append_right (Nat.le_refl _)]
    simpa only [Nat.sub_self, List.getElem_cons_zero] using slot_frame hentry frame

/-- Decoding and event hashing supply the pending slot. In both non-init
cases the success suffix commits the model's digest and derived bit in
order, and preserves every previous slot. The callback's classification
and helper calls run before this cut. -/
theorem append_refines (sha : List UInt8 → Digest) (st : St) (r : Rec)
    (d : Digest) (ev : Option Events.Event)
    (e : Env) (t : TempEnv) (b rb : Block) (o ro : Ptrofs)
    (m counted cleared final : Mem)
    (hcap : st.recs.length < recordsMax)
    (hr : r.word = true ∧ r.digest = some d ∧
      (r.kind = .upatch true ev ∨ r.kind = .other ev))
    (hp : t.get _p = some (.Vptr b o)) (hsep : rb ≠ b)
    (hb : (Ptrofs.unsigned o : Int) + countOffset + 8 < 2^64)
    (hstack : OwnStack e b ∧ OwnStack e rb)
    (hn : Mem.loadv .Mint64 m (addr b o countOffset) = some (v64 st.recs.length))
    (hw : Mem.storev .Mint64 m (addr b o countOffset) (v64 (st.recs.length + 1)) = some counted)
    (hc : clearStores b o counted = some cleared)
    (hf : Mem.freeList cleared (blocksOfEnv ge.genv_cenv e) = some final)
    (hxs : Entries m rb ro st.recs)
    (he : Slot m rb ro st.recs.length (d, derivedOf sha ev d)) :
    ∃ next, step sha st r = some next ∧
      Run (S suffix .Kstop e t m) (.Returnstate (.Vint 0) .Kstop final) ∧
      Mem.loadv .Mint64 final (addr b o countOffset) = some (v64 next.recs.length) ∧
      Entries final rb ro next.recs := by
  obtain ⟨run, cnt, entries⟩ := commit_entries e t b rb o ro m counted cleared final st.recs
    (d, derivedOf sha ev d) hp hsep hb hstack hn hw hc hf hxs he
  refine ⟨{ st with recs := st.recs ++ [(d, derivedOf sha ev d)] }, ?_, run, ?_, entries⟩
  · rcases hr with ⟨hword, hd, hk | hk⟩ <;>
      simp [step, Nat.not_le_of_lt hcap, hword, hd, hk]
  · simpa only [List.length_append, List.length_singleton] using cnt

#print axioms commit_entries
#print axioms append_refines

end RecordCommit
