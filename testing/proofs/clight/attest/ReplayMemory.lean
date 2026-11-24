-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import ReplaySupport
import ByteStoreSupport

open CC Attest_replay ShirudoClight Shirudo.AttestReplay
open CC.Integers (Ptrofs)
open Shirudo.Events (Digest)

namespace AttestReplayProof

abbrev recordDigestOffset (ro : Ptrofs) (i : BitVec 64) :=
  off (Ptrofs.add ro (Ptrofs.mul (Ptrofs.repr 369) (Ptrofs.of_int64 i))) 336

structure ReplayFields (m : Mem) (v p records : Block) (vo po ro : Ptrofs)
    (st : St) (certified : Digest) (failed : BitVec 32) : Prop where
  parse : load m .Mint64 v (off vo 40) = some (.Vptr p po)
  count : load m .Mint64 p (off po 12760) = some (.Vlong (BitVec.ofNat 64 st.recs.length))
  recs : load m .Mint64 p (off po 12752) = some (.Vptr records ro)
  digest : ∀ i (hi : i < st.recs.length),
    digestAt m records (recordDigestOffset ro (BitVec.ofNat 64 i)) st.recs[i].1
  certified : digestAt m v (off vo 1842) certified
  failedCount : failedAt m v vo failed

structure ReplayMemory (m : Mem) (v p records : Block) (vo po ro : Ptrofs)
    (st : St) (certified : Digest) (failed : BitVec 32) (runtime : BitVec 64) : Prop where
  fields : ReplayFields m v p records vo po ro st certified failed
  runtimeValue : runtimeAt m v vo runtime
  runtimeWrite : Mem.validAccess m .Mint64 v (off vo 1888).unsigned .Writable = true

/-- The observations of a block disjoint from a temporary. -/
structure SameBlock (before after : Mem) (b : Block) : Prop where
  contents : PMap.get b after.contents = PMap.get b before.contents
  permissions : ∀ lo hi k p, Mem.rangePerm after b lo hi k p =
    Mem.rangePerm before b lo hi k p

theorem SameBlock.load {before after : Mem} {b : Block} (h : SameBlock before after b)
    (chunk : Chunk) (o : Ptrofs) :
    load after chunk b o = load before chunk b o := by
  change Mem.load chunk after b o.unsigned = Mem.load chunk before b o.unsigned
  unfold Mem.load
  simp only [Mem.validAccess, h.permissions, h.contents]
  rfl

theorem SameBlock.loadbytes {before after : Mem} {b : Block} (h : SameBlock before after b)
    (o : Ptrofs) (n : Int) :
    Mem.loadbytes after b o.unsigned n = Mem.loadbytes before b o.unsigned n := by
  unfold Mem.loadbytes
  rw [h.permissions, h.contents]

theorem SameBlock.writable {before after : Mem} {b : Block} (h : SameBlock before after b)
    (chunk : Chunk) (o : Ptrofs) :
    Mem.validAccess after chunk b o.unsigned .Writable =
      Mem.validAccess before chunk b o.unsigned .Writable := by
  simp only [Mem.validAccess, h.permissions]

theorem SameBlock.trans {before middle after : Mem} {b : Block}
    (h : SameBlock before middle b) (h' : SameBlock middle after b) :
    SameBlock before after b :=
  ⟨h'.contents.trans h.contents, fun _ _ _ _ => (h'.permissions ..).trans (h.permissions ..)⟩

theorem sameAlloc (m : Mem) (b : Block) (hb : b ≠ m.nextblock) :
    SameBlock m (newStack m) b := by
  constructor
  · rw [Mem.alloc_contents, PMap.gso _ _ _ _ hb.symm]
  · exact fun _ _ k p => Mem.rangePerm_congr (fun x => Mem.perm_alloc_other m 0 32 b hb x k p)

theorem sameStore {m after : Mem} {chunk : Chunk} {b : Block} {o : Int} {value : Val}
    (store : Mem.store chunk m b o value = some after) (other : Block) (h : other ≠ b) :
    SameBlock m after other := by
  constructor
  · rw [Mem.store_contents store, PMap.gso _ _ _ _ h.symm]
  · exact fun _ _ _ _ => Mem.rangePerm_store_eq store ..

theorem replayMemory_frame {m after : Mem} {v p records : Block} {vo po ro : Ptrofs}
    {st : St} {certified : Digest} {failed : BitVec 32} {runtime : BitVec 64}
    (h : ReplayMemory m v p records vo po ro st certified failed runtime)
    (hv : SameBlock m after v) (hp : SameBlock m after p) (hr : SameBlock m after records) :
    ReplayMemory after v p records vo po ro st certified failed runtime :=
  ⟨⟨(hv.load ..).trans h.fields.parse, (hp.load ..).trans h.fields.count,
    (hp.load ..).trans h.fields.recs, fun i hi => (hr.loadbytes ..).trans (h.fields.digest i hi),
    (hv.loadbytes ..).trans h.fields.certified, (hv.load ..).trans h.fields.failedCount⟩,
    (hv.load ..).trans h.runtimeValue, (hv.writable ..).trans h.runtimeWrite⟩

private theorem unsignedOff (o : Ptrofs) (n : Nat)
    (h : o.unsigned + n < 2^64) :
    (off o n).unsigned = o.unsigned + n := by
  let bits : BitVec 64 := o
  change (((bits + BitVec.ofNat 64 n).toNat : Nat) : Int) = (bits.toNat : Int) + n
  change (bits.toNat : Int) + n < (2^64 : Int) at h
  have limit : bits.toNat + n < 2^64 := by exact_mod_cast h
  have hn : n < 2^64 := by omega
  rw [BitVec.toNat_add, BitVec.toNat_ofNat, Nat.mod_eq_of_lt hn, Nat.mod_eq_of_lt limit]
  exact Int.natCast_add _ _

theorem replayMemory_runtimeStore {m after : Mem} {v p records : Block} {vo po ro : Ptrofs}
    {st : St} {certified : Digest} {failed : BitVec 32} {runtime updated : BitVec 64}
    (h : ReplayMemory m v p records vo po ro st certified failed runtime)
    (hp : p ≠ v) (hr : records ≠ v) (layout : vo.unsigned + 1896 ≤ 2^64)
    (store : Mem.store .Mint64 m v (off vo 1888).unsigned (.Vlong updated) = some after) :
    ReplayMemory after v p records vo po ro st certified failed updated := by
  have limit : (vo.unsigned : Int) + 1896 ≤ 18446744073709551616 := layout
  have bound (n : Nat) (hn : n < 1896) : (vo.unsigned : Int) + n < 2^64 :=
    Int.lt_of_lt_of_le (Int.add_lt_add_left (Int.ofNat_lt.mpr hn) vo.unsigned) limit
  have runtimeOfs : (off vo 1888).unsigned = (vo.unsigned : Int) + 1888 :=
    unsignedOff vo 1888 (bound _ (by decide))
  have parseOfs : (off vo 40).unsigned = (vo.unsigned : Int) + 40 :=
    unsignedOff vo 40 (bound _ (by decide))
  have failedOfs : (off vo 24).unsigned = (vo.unsigned : Int) + 24 :=
    unsignedOff vo 24 (bound _ (by decide))
  have regOfs : (off vo 1842).unsigned = (vo.unsigned : Int) + 1842 :=
    unsignedOff vo 1842 (bound _ (by decide))
  have keepParse := Mem.load_store_other store .Mint64 v (off vo 40).unsigned
    (Or.inr (Or.inl (by rw [parseOfs, runtimeOfs]; change _ + 8 ≤ _; omega)))
  have keepFailed := Mem.load_store_other store .Mint32 v (off vo 24).unsigned
    (Or.inr (Or.inl (by rw [failedOfs, runtimeOfs]; change _ + 4 ≤ _; omega)))
  have keepReg : digestAt after v (off vo 1842) certified := by
    unfold digestAt Mem.loadbytes
    rw [Mem.rangePerm_store_eq store, Mem.store_contents store, PMap.gss]
    have keepBytes := Mem.getN_setN_outside (encodeVal .Mint64 (.Vlong updated)) 32
      (off vo 1888).unsigned (off vo 1842).unsigned (PMap.get v m.contents)
      (Or.inl (by rw [regOfs, runtimeOfs]; change _ + 32 ≤ _; omega))
    change (if _ then some (Mem.getN 32 (off vo 1842).unsigned
      (Mem.setN (encodeVal .Mint64 (.Vlong updated)) (off vo 1888).unsigned
        (PMap.get v m.contents))) else none) = _
    rw [keepBytes]
    exact h.fields.certified
  have hmP := sameStore store p hp
  have hmR := sameStore store records hr
  have loaded := Mem.load_store_same store
  refine ⟨⟨keepParse.trans h.fields.parse, (hmP.load ..).trans h.fields.count,
    (hmP.load ..).trans h.fields.recs, fun i hi => (hmR.loadbytes ..).trans (h.fields.digest i hi),
    keepReg, keepFailed.trans h.fields.failedCount⟩, ?_, ?_⟩
  · exact loaded
  · exact (Mem.validAccess_store_eq store ..).trans h.runtimeWrite

private abbrev zeroAssignment (id : Ident) (i : Nat) :=
  Stmt.Sassign (.Ederef (.Ebinop .Oadd (.Evar id (tarray tuchar 32))
    (.Econst_int (Integers.Int.repr i) tint) (tptr tuchar)) tuchar) (.Econst_int 0 tint)

def writeZeros (id : Ident) (i : Nat) : Nat → Stmt → Stmt
  | 0, tail => tail
  | n + 1, tail => .Ssequence (zeroAssignment id i) (writeZeros id (i + 1) n tail)

set_option maxRecDepth 8192 in
private theorem zeroStep (f : Function) (m : Mem) (b : Block) (t : TempEnv)
    (id : Ident) (i : Nat) (hi : i < 32) (k : Cont) (tail : Stmt)
    (hwrite : Mem.rangePerm m b i (i + 1) .Cur .Writable = true) :
    ∃ after,
      Run (.State f (writeZeros id i 1 tail) k (byteStack id b) t m)
        (.State f tail k (byteStack id b) t after) ∧
      Mem.storebytes m b i [MemVal.Byte 0] = some after := by
  obtain ⟨after, store⟩ := Mem.storebytes_isSome (bytes := [MemVal.Byte 0]) hwrite
  have hi32 : i < 2^32 := by omega
  have hi64 : i < 2^64 := by omega
  have unsignedOfs : (Ptrofs.repr (i : Int)).unsigned = (i : Int) := by
    simp [Ptrofs.repr, Integers.MI.repr, Ptrofs.unsigned, Integers.MI.unsigned,
      Nat.mod_eq_of_lt hi64]
  have signedIndex : (Integers.Int.repr (i : Int)).signed = (i : Int) := by
    simp [Integers.Int.repr, Integers.MI.repr, Integers.Int.signed, Integers.MI.signed,
      BitVec.toInt, Nat.mod_eq_of_lt hi32]
    omega
  have addr : doEvalLvalue ge (byteStack id b) t m
      (.Ederef (.Ebinop .Oadd (.Evar id (tarray tuchar 32))
        (.Econst_int (Integers.Int.repr i) tint) (tptr tuchar)) tuchar) =
      some (b, Ptrofs.repr i, .Full) := by
    have varEval : doEvalExpr ge (byteStack id b) t m (.Evar id (tarray tuchar 32)) =
        some (.Vptr b 0) := by
      simp only [doEvalExpr, lvalOfVar, PTree.gss, ite_true]
      rfl
    have addEval : doEvalExpr ge (byteStack id b) t m
        (.Ebinop .Oadd (.Evar id (tarray tuchar 32))
          (.Econst_int (Integers.Int.repr i) tint) (tptr tuchar)) =
        some (.Vptr b (Ptrofs.repr i)) := by
      rw [doEvalExpr, varEval]
      change Cop.semAddPtrInt ge.genv_cenv tuchar .Signed
        (.Vptr b 0) (.Vint (Integers.Int.repr i)) = _
      simp only [Cop.semAddPtrInt, Cop.ptrofsOfInt]
      have cast : Ptrofs.of_ints (Integers.Int.repr i) = Ptrofs.repr i := by
        change Ptrofs.repr (Integers.Int.repr i).signed = _
        rw [signedIndex]
      rw [cast]
      congr 2
      let index : BitVec 64 := Ptrofs.repr i
      change (0 : BitVec 64) + 1 * index = index
      exact (BitVec.zero_add _).trans (BitVec.one_mul _)
    rw [doEvalLvalue, addEval]
  have write : doAssignLoc ge.genv_cenv tuchar m b (Ptrofs.repr i) .Full (.Vint 0) =
      some after := by
    change Mem.store .Mint8unsigned m b (Ptrofs.repr i).unsigned (.Vint 0) = _
    rw [unsignedOfs]
    have same : Mem.store .Mint8unsigned m b i (.Vint 0) =
        Mem.storebytes m b i [MemVal.Byte 0] := by
      simp only [Mem.store, Mem.storebytes, Mem.validAccess, sizeChunk, alignChunk,
        Int.emod_one, beq_self_eq_true, Bool.and_true, List.length_singleton]
      rfl
    exact same.trans store
  have hstep : doStep ge (.State f (zeroAssignment id i) (.Kseq tail k)
      (byteStack id b) t m) = some (E0, .State f .Sskip (.Kseq tail k) (byteStack id b) t after) := by
    unfold zeroAssignment
    rw [doStep, addr]
    change (match doAssignLoc ge.genv_cenv tuchar m b (Ptrofs.repr i) .Full (.Vint 0) with
      | some m' => some (E0, State.State f .Sskip (.Kseq tail k) (byteStack id b) t m')
      | none => none) = _
    rw [write]
  exact ⟨after, (advance_sound (n := 1) rfl).trans
    ((Steps.one (doStep_sound _ _ _ _ hstep)).trans (advance_sound (n := 1) rfl)), store⟩

theorem runZeros (f : Function) (m : Mem) (b : Block) (id : Ident) (t : TempEnv)
    (i n : Nat) (hi : i + n ≤ 32) (k : Cont) (tail : Stmt)
    (hwrite : Mem.rangePerm m b i (i + (n : Int)) .Cur .Writable = true) :
    ∃ after,
      Run (.State f (writeZeros id i n tail) k (byteStack id b) t m)
        (.State f tail k (byteStack id b) t after) ∧
      PMap.get b after.contents =
        Mem.setN (List.replicate n (.Byte 0)) i (PMap.get b m.contents) ∧
      (∀ other, other ≠ b → SameBlock m after other) ∧
      (∀ other lo hi k p, Mem.rangePerm after other lo hi k p =
        Mem.rangePerm m other lo hi k p) := by
  induction n generalizing i m with
  | zero =>
    exact ⟨m, Steps.refl _, rfl, fun _ _ => ⟨rfl, fun _ _ _ _ => rfl⟩, fun _ _ _ _ _ => rfl⟩
  | succ n ih =>
    have w1 := rangePerm_subrange hwrite (Int.le_refl _) (by omega : (i : Int) + 1 ≤ _)
    obtain ⟨mid, first, s1⟩ := zeroStep f m b t id i (by omega) k
      (writeZeros id (i + 1) n tail) w1
    have wn : Mem.rangePerm mid b (↑(i + 1 : Nat)) (↑(i + 1 : Nat) + (n : Int))
        .Cur .Writable = true := by
      rw [storebytes_preserves_permissions s1]
      simp only [Int.natCast_succ]
      exact rangePerm_subrange hwrite (by omega) (by omega)
    obtain ⟨after, rest, contents, frame, perms⟩ := ih mid (i + 1) (by omega) wn
    refine ⟨after, first.trans rest, ?_, ?_, ?_⟩
    · rw [contents, Mem.storebytes_contents s1, PMap.gss]
      have h := mem_setN_append [MemVal.Byte 0] (List.replicate n (MemVal.Byte 0))
        (i : Int) (PMap.get b m.contents)
      simpa only [List.singleton_append, ← List.replicate_succ, List.length_singleton,
        Int.natCast_succ, Int.natCast_zero, Int.zero_add] using h
    · intro other h
      refine SameBlock.trans ⟨?_, fun _ _ _ _ => storebytes_preserves_permissions s1 ..⟩
        (frame other h)
      rw [Mem.storebytes_contents s1, PMap.gso _ _ _ _ h.symm]
    · intro other lo hi k p
      exact (perms ..).trans (storebytes_preserves_permissions s1 ..)

end AttestReplayProof
