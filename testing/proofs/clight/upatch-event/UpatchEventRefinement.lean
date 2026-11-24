-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import chain_upatch
import BufferSupport
import TerminationSupport

open CC ShirudoClight
open CC.Integers (Ptrofs)

namespace UpatchEventProof

private abbrev ge := Chain_upatch.prog.globalenv
private abbrev f := Chain_upatch.f_chain_upatch_event
private def strTy : Ty := tptr tuchar
private def copyTy : List Ty := [tptr tvoid, tptr tvoid, tulong]
private def hashTy : List Ty := [tptr tvoid, tulong, tptr tuchar]
private def strlen : ExtFun := .EF_external "strlen"
  (mksignature [.Xptr] .Xlong cc_default)
private def strnlen : ExtFun := .EF_external "strnlen"
  (mksignature [.Xptr, .Xlong] .Xlong cc_default)
private def memcpy : ExtFun := .EF_external "memcpy"
  (mksignature [.Xptr, .Xptr, .Xlong] .Xptr cc_default)
private def sha256 : ExtFun := .EF_external "sha256_buffer"
  (mksignature [.Xptr, .Xlong, .Xptr] .Xint cc_default)
private def lenFd : FunDef := .External strlen [strTy] tulong cc_default
private def nlenFd : FunDef := .External strnlen [strTy, tulong] tulong cc_default
private def copyFd : FunDef := .External memcpy copyTy (tptr tvoid) cc_default
private def hashFd : FunDef := .External sha256 hashTy tint cc_default

structure Buffers where
  tag : Block
  name : Block
  payload : Block
  out : Block
  tagOfs : Ptrofs
  nameOfs : Ptrofs
  payloadOfs : Ptrofs
  outOfs : Ptrofs

private def Buffers.t (b : Buffers) : Val := .Vptr b.tag b.tagOfs
private def Buffers.n (b : Buffers) : Val := .Vptr b.name b.nameOfs
private def Buffers.p (b : Buffers) : Val := .Vptr b.payload b.payloadOfs
private def Buffers.d (b : Buffers) : Val := .Vptr b.out b.outOfs

private def locals (b : Block) : Env := emptyEnv.set Chain_upatch._buf (b, tarray tuchar 308)
private def temps (b : Buffers) : TempEnv :=
  ((((createUndefTemps f.fn_temps).set Chain_upatch._tag b.t
     ).set Chain_upatch._name b.n
     ).set Chain_upatch._payload b.p
     ).set Chain_upatch._event b.d

private def seqHead : Stmt → Stmt
  | .Ssequence first _ => first
  | _ => .Sskip

private def seqTail : Stmt → Stmt
  | .Ssequence _ rest => rest
  | _ => .Sskip

private def body : Stmt := f.fn_body
private def afterLen := seqTail body
private def splitNLen := seqTail afterLen
private def copyTag := seqTail splitNLen
private def bumpTag := seqTail copyTag
private def copyPayload := seqTail bumpTag
private def bumpPayload := seqTail copyPayload
private def copyName := seqTail bumpPayload
private def bumpName := seqTail copyName
private def callHash := seqTail bumpName
private def returnStmt := Stmt.Sreturn (some (.Etempvar Chain_upatch._t'3 tint))

private def lenTemps (args : Buffers) (t : BitVec 64) : TempEnv :=
  (((temps args).set Chain_upatch._t'1 (.Vlong t)
    ).set Chain_upatch._taglen (.Vlong (t + 1))
    ).set Chain_upatch._off (.Vlong 0)

private def nlenTemps (args : Buffers) (t n : BitVec 64) : TempEnv :=
  ((lenTemps args t).set Chain_upatch._t'2 (.Vlong n)).set Chain_upatch._namelen (.Vlong n)

private def payloadTemps (args : Buffers) (t n : BitVec 64) : TempEnv :=
  (nlenTemps args t n).set Chain_upatch._off (.Vlong (0 + (t + 1)))

private def nameTemps (args : Buffers) (t n : BitVec 64) : TempEnv :=
  (payloadTemps args t n).set Chain_upatch._off (.Vlong ((0 + (t + 1)) + 32))

private def hashTemps (args : Buffers) (t n : BitVec 64) : TempEnv :=
  (nameTemps args t n).set Chain_upatch._off (.Vlong (((0 + (t + 1)) + 32) + n))

private def lenCont (b : Block) (args : Buffers) : Cont :=
  .Kcall (some Chain_upatch._t'1) f (locals b) (temps args)
    (.Kseq (seqTail (seqHead body)) (.Kseq afterLen .Kstop))

private def nlenCont (b : Block) (args : Buffers) (t : BitVec 64) : Cont :=
  .Kcall (some Chain_upatch._t'2) f (locals b) (lenTemps args t)
    (.Kseq (seqTail (seqHead splitNLen)) (.Kseq copyTag .Kstop))

private def copyCont (b : Block) (le : TempEnv) (rest : Stmt) : Cont :=
  .Kcall none f (locals b) le (.Kseq rest .Kstop)

private def hashCont (b : Block) (args : Buffers) (t n : BitVec 64) : Cont :=
  .Kcall (some Chain_upatch._t'3) f (locals b) (hashTemps args t n) (.Kseq returnStmt .Kstop)

private def bufOfs (n : BitVec 64) : Ptrofs :=
  Ptrofs.add 0 (Ptrofs.mul (Ptrofs.repr 1) (Ptrofs.of_int64 n))

set_option maxRecDepth 8192
set_option maxHeartbeats 3000000

private theorem start (m : Mem) (args : Buffers) :
    advance ge 4 (.Callstate (.Internal f) [args.t, args.n, args.p, args.d] .Kstop m) =
      some (.Callstate lenFd [args.t] (lenCont m.nextblock args) (Mem.alloc m 0 308).1) := by
  cases args <;> rfl

private theorem nextNLen (m : Mem) (b : Block) (args : Buffers) (t : BitVec 64) :
    advance ge 10 (.Returnstate (.Vlong t) (lenCont b args) m) =
      some (.Callstate nlenFd [args.n, .Vlong 256] (nlenCont b args t) m) := by
  cases args <;> rfl

private theorem nextTag (m : Mem) (b : Block) (args : Buffers) (t n : BitVec 64) :
    advance ge 6 (.Returnstate (.Vlong n) (nlenCont b args t) m) =
      some (.Callstate copyFd [.Vptr b 0, args.t, .Vlong (t + 1)]
        (copyCont b (nlenTemps args t n) bumpTag) m) := by
  cases args <;> rfl

private theorem nextPayload (m : Mem) (b : Block) (args : Buffers) (t n : BitVec 64) :
    advance ge 7 (.Returnstate (.Vptr b 0) (copyCont b (nlenTemps args t n) bumpTag) m) =
      some (.Callstate copyFd [.Vptr b (bufOfs (0 + (t + 1))), args.p, .Vlong 32]
        (copyCont b (payloadTemps args t n) bumpPayload) m) := by
  cases args <;> rfl

private theorem nextName (m : Mem) (b : Block) (args : Buffers) (t n : BitVec 64) :
    advance ge 7 (.Returnstate (.Vptr b (bufOfs (0 + (t + 1))))
      (copyCont b (payloadTemps args t n) bumpPayload) m) =
      some (.Callstate copyFd [.Vptr b (bufOfs ((0 + (t + 1)) + 32)), args.n, .Vlong n]
        (copyCont b (nameTemps args t n) bumpName) m) := by
  cases args <;> rfl

private theorem nextHash (m : Mem) (b : Block) (args : Buffers) (t n : BitVec 64) :
    advance ge 7 (.Returnstate (.Vptr b (bufOfs ((0 + (t + 1)) + 32)))
      (copyCont b (nameTemps args t n) bumpName) m) =
      some (.Callstate hashFd [.Vptr b 0, .Vlong (((0 + (t + 1)) + 32) + n), args.d]
        (hashCont b args t n) m) := by
  cases args <;> rfl

private theorem returnPath (m m' : Mem) (b : Block) (args : Buffers) (t n : BitVec 64)
    (status : BitVec 32) (hfree : Mem.free m b 0 308 = some m') :
    advance ge 3 (.Returnstate (.Vint status) (hashCont b args t n) m) =
      some (.Returnstate (.Vint status) .Kstop m') := by
  change advance ge 1 (.State f returnStmt .Kstop (locals b)
    ((hashTemps args t n).set Chain_upatch._t'3 (.Vint status)) m) = _
  have blocks : blocksOfEnv ge.genv_cenv (locals b) = [(b, 0, 308)] := rfl
  simp only [advance, doStep, E0, returnStmt, doEvalExpr, PTree.gss, blocks, typeof, callCont]
  have cast : Cop.semCast (.Vint status) tint f.fn_return m = some (.Vint status) := rfl
  rw [cast]
  simp [Mem.freeList, hfree]


private abbrev word := BitVec.ofNat 64
private abbrev Digest := Shirudo.Events.Digest
private abbrev nameMax := Shirudo.Events.nameMax
private abbrev nameLength (name : List UInt8) := Shirudo.Events.strnlen name nameMax

private theorem len_le_max (name : List UInt8) : nameLength name ≤ nameMax :=
  Nat.min_le_right _ _

private theorem len_le_name (name : List UInt8) : nameLength name ≤ name.length :=
  by
    apply Nat.le_trans (Nat.min_le_left _ _)
    induction name with
    | nil => simp
    | cons x xs ih =>
      simp only [List.takeWhile_cons]
      split <;> simp_all

private def nameBytes (name : List UInt8) := name.take (nameLength name)

private theorem nameBytes_length (name : List UInt8) :
    (nameBytes name).length = nameLength name :=
  List.length_take_of_le (len_le_name name)

private def scanBytes (name : List UInt8) : List UInt8 :=
  if nameLength name < nameMax then nameBytes name ++ [0] else nameBytes name

/-- Exact byte range from the supplied pointer, within 64-bit addressing. -/
def BytesAt (m : Mem) (b : Block) (ofs : Ptrofs) (xs : List UInt8) : Prop :=
  ofs.toNat + xs.length ≤ 2^64 ∧
  Mem.loadbytes m b (Ptrofs.unsigned ofs) (xs.length : _root_.Int) = some (memBytes xs)

/-- The bounded reader needs an accessible NUL only when it stops before
the cap. The model name can include the suffix after that NUL. -/
def NameAt (m : Mem) (b : Block) (ofs : Ptrofs) (name : List UInt8) : Prop :=
  BytesAt m b ofs (scanBytes name)

/-- C-string tag bytes and their NUL. -/
def TagAt (m : Mem) (b : Block) (ofs : Ptrofs) (tag : List UInt8) : Prop :=
  0 ∉ tag ∧ BytesAt m b ofs (tag ++ [0])

/-- Silent read-only C-string length. The CBMC harness uses libc strlen. -/
def LengthContract : Prop :=
  ∀ m b ofs tag, TagAt m b ofs tag →
    externalCall strlen ge.genv_genv.toSenv [.Vptr b ofs] m E0 (.Vlong (word tag.length)) m

/-- Bounded C-string length, as implemented by the strnlen loop in proof.h. -/
def NameLengthContract : Prop :=
  ∀ m b ofs name, NameAt m b ofs name →
    externalCall strnlen ge.genv_genv.toSenv
      [.Vptr b ofs, .Vlong 256] m E0 (.Vlong (word (nameLength name))) m

/-- The proof.h bytewise memcpy contract for distinct valid blocks. -/
def CopyContract : Prop :=
  ∀ m m' dst src dstOfs srcOfs n xs,
    dst ≠ src →
    Mem.loadbytes m src (Ptrofs.unsigned srcOfs) (n.toNat : _root_.Int) = some xs →
    Mem.storebytes m dst (Ptrofs.unsigned dstOfs) xs = some m' →
    externalCall memcpy ge.genv_genv.toSenv
      [.Vptr dst dstOfs, .Vptr src srcOfs, .Vlong n] m E0 (.Vptr dst dstOfs) m'

/-- The hash in chain-events.c observes the exact bytes, chooses status and
digest, and writes zero bytes if it fails. -/
def HashContract (hash : List UInt8 → HashResult) : Prop :=
  ∀ args before ret after, sha256Buffer hash args before ret after →
    externalCall sha256 ge.genv_genv.toSenv args before E0 ret after

private theorem copyStep (contract : CopyContract) (k : Cont)
    (m m' : Mem) (dst src : Block) (dstOfs srcOfs : Ptrofs) (n : BitVec 64)
    (xs : List MemVal) (hne : dst ≠ src)
    (hload : Mem.loadbytes m src (Ptrofs.unsigned srcOfs) (n.toNat : _root_.Int) = some xs)
    (hstore : Mem.storebytes m dst (Ptrofs.unsigned dstOfs) xs = some m') :
    Steps (SStep ge (FunctionEntry2 ge))
      (.Callstate copyFd [.Vptr dst dstOfs, .Vptr src srcOfs, .Vlong n] k m)
      (.Returnstate (.Vptr dst dstOfs) k m') :=
  Steps.one (Step.external_function _ _ _ _ _ _ _ _ _ _
    (contract m m' dst src dstOfs srcOfs n xs hne hload hstore))

private theorem takeName (m : Mem) (b : Block) (ofs : Ptrofs) (name : List UInt8)
    (h : NameAt m b ofs name) :
    Mem.loadbytes m b (Ptrofs.unsigned ofs) (nameLength name : _root_.Int) =
      some (memBytes (nameBytes name)) := by
  have hl := nameBytes_length name
  change BytesAt m b ofs (scanBytes name) at h
  have read := h.2
  unfold scanBytes at read
  split at read
  · have hscan : (memBytes (nameBytes name ++ [0])).length = (nameLength name + 1) := by
      simp [memBytes, hl]
    have hread := loadbytes_take (xs := memBytes (nameBytes name ++ [0]))
      (by simpa only [hscan, List.length_append, List.length_singleton, hl] using read)
      (nameLength name) (by omega)
    simpa only [memBytes, ← List.map_take, List.take_append_of_le_length (Nat.le_of_eq hl.symm),
      List.take_of_length_le (Nat.le_of_eq hl)] using hread
  · simpa only [hl] using read

private theorem scanLength_pos (name : List UInt8) : 0 < (scanBytes name).length := by
  unfold scanBytes
  split
  · simp
  · rw [nameBytes_length]
    change 0 < nameLength name
    have hb : 0 < nameMax := by decide
    omega

private theorem freshTag {m : Mem} {b : Block} {ofs : Ptrofs} {tag : List UInt8}
    (h : TagAt m b ofs tag) : b ≠ m.nextblock :=
  existing_block_of_load h.2.2 (by simp)

private theorem freshName {m : Mem} {b : Block} {ofs : Ptrofs} {name : List UInt8}
    (h : NameAt m b ofs name) : b ≠ m.nextblock :=
  existing_block_of_load h.2 (by exact_mod_cast scanLength_pos name)

private theorem bytesAlloc (m : Mem) (b : Block) (ofs : Ptrofs) (xs : List UInt8)
    (hne : b ≠ m.nextblock) (h : BytesAt m b ofs xs) :
    BytesAt (Mem.alloc m 0 308).1 b ofs xs :=
  ⟨h.1, (loadbytes_alloc_other m 0 308 _ _ b hne).trans h.2⟩

private theorem allocRange (m : Mem) (lo hi : _root_.Int)
    (hlo : 0 ≤ lo) (hhi : hi ≤ 308) :
    Mem.rangePerm (Mem.alloc m 0 308).1 m.nextblock lo hi .Cur .Freeable = true :=
  Mem.rangePerm_intro _ _ _ _ _ _
    (fun x hx hy => Mem.perm_alloc_same m 0 308 x .Cur (by omega) (by omega))

private theorem ofNat_add (a b : Nat) : word a + word b = word (a + b) := by
  apply BitVec.eq_of_toNat_eq
  rw [BitVec.toNat_add, BitVec.toNat_ofNat, BitVec.toNat_ofNat, BitVec.toNat_ofNat]
  omega

private theorem toNat_word (n : Nat) (hn : n < 2^64) : (word n).toNat = n := by
  rw [BitVec.toNat_ofNat, Nat.mod_eq_of_lt hn]

private theorem bufOfs_unsigned (n : BitVec 64) :
    Ptrofs.unsigned (bufOfs n) = (n.toNat : _root_.Int) := by
  change (((0 + 1 * BitVec.ofInt 64 (n.toNat : _root_.Int) : BitVec 64).toNat : Nat) : _root_.Int) = _
  simp

private theorem loadWritten (m m' : Mem) (args : Buffers) (result : Digest)
    (hw : Mem.rangePerm m args.out (Ptrofs.unsigned args.outOfs)
      (Ptrofs.unsigned args.outOfs + 32) .Cur .Writable = true)
    (hs : Mem.storebytes m args.out (Ptrofs.unsigned args.outOfs)
      (memBytes result.bytes) = some m') :
    Mem.loadbytes m' args.out (Ptrofs.unsigned args.outOfs) 32 = some (memBytes result.bytes) := by
  have len : (memBytes result.bytes).length = 32 := by simp [memBytes, result.length_eq]
  have hr : Mem.rangePerm m' args.out (Ptrofs.unsigned args.outOfs)
      (Ptrofs.unsigned args.outOfs + ↑(memBytes result.bytes).length) .Cur .Readable = true := by
    rw [storebytes_preserves_permissions hs, len]
    exact Mem.rangePerm_implies hw (by decide)
  simpa only [len, show ((32 : Nat) : CC.Z) = 32 from rfl] using Mem.loadbytes_storebytes_same hs hr


private theorem message_length (tag name : List UInt8) (payload : Digest) :
    (Shirudo.Events.upatchBytes tag name payload).length =
      tag.length + 1 + 32 + nameLength name := by
  simp only [Shirudo.Events.upatchBytes, List.length_append, List.length_singleton,
    payload.length_eq, List.length_take_of_le (len_le_name name)]

/-- Execution reaches SHA-256 with the existing Lean model's exact input.
The fit condition is the exact capacity of the generated stack buffer. -/
theorem chain_upatch_message (readTag : LengthContract) (readName : NameLengthContract)
    (copy : CopyContract) (m : Mem) (args : Buffers)
    (tag name : List UInt8) (payload : Digest)
    (ht : TagAt m args.tag args.tagOfs tag)
    (hn : NameAt m args.name args.nameOfs name)
    (hp : BytesAt m args.payload args.payloadOfs payload.bytes)
    (hfit : (Shirudo.Events.upatchBytes tag name payload).length ≤ 308) :
    let b := m.nextblock
    let msg := Shirudo.Events.upatchBytes tag name payload
    ∃ atHash, Steps (SStep ge (FunctionEntry2 ge))
      (.Callstate (.Internal f) [args.t, args.n, args.p, args.d] .Kstop m)
      (.Callstate hashFd [.Vptr b 0, .Vlong (word msg.length), args.d]
        (hashCont b args (word tag.length) (word (nameLength name))) atHash) ∧
    Mem.loadbytes atHash b 0 (msg.length : _root_.Int) = some (memBytes msg) ∧
    Mem.rangePerm atHash b 0 308 .Cur .Freeable = true ∧
    ∀ other lo hi k p, other ≠ b →
      Mem.rangePerm atHash other lo hi k p = Mem.rangePerm m other lo hi k p := by
  let b := m.nextblock
  let msg := Shirudo.Events.upatchBytes tag name payload
  let t := word tag.length
  let n := word (nameLength name)
  let m0 := (Mem.alloc m 0 308).1
  let tagMem := memBytes (tag ++ [0])
  let payloadMem := memBytes payload.bytes
  let nameMem := memBytes (nameBytes name)
  let s1 := tag.length + 1
  let s2 := s1 + 32
  let s3 := s2 + nameLength name
  have l1 : tagMem.length = s1 := by simp [tagMem, s1, memBytes]
  have l2 : payloadMem.length = 32 := by simp [payloadMem, memBytes, payload.length_eq]
  have l3 : nameMem.length = nameLength name := by simp [nameMem, memBytes, nameBytes_length]
  have msgLen : msg.length = s3 := message_length tag name payload
  rw [message_length] at hfit
  change s3 ≤ 308 at hfit
  have s12 : s1 ≤ s2 := by dsimp [s2]; omega
  have s23 : s2 ≤ s3 := by dsimp [s3]; omega
  have hl1 : s1 < 2^64 := by omega
  have hl2 : s2 < 2^64 := by omega
  have hl3 : s3 < 2^64 := by omega
  have wn : n.toNat = nameLength name := toNat_word _ (by dsimp [s3] at hl3; omega)
  have a1 : t + 1 = word s1 := by exact ofNat_add _ _
  have az : (0 : BitVec 64) + (t + 1) = t + 1 := by simp
  have a2 : (0 + (t + 1)) + 32 = word s2 := by
    rw [az, a1]
    exact ofNat_add _ _
  have a3 : ((0 + (t + 1)) + 32) + n = word msg.length := by
    rw [a2, msgLen]
    exact ofNat_add _ _
  have o1 : Ptrofs.unsigned (bufOfs (0 + (t + 1))) = (s1 : _root_.Int) := by
    rw [bufOfs_unsigned, az, a1, toNat_word _ hl1]
  have o2 : Ptrofs.unsigned (bufOfs ((0 + (t + 1)) + 32)) = (s2 : _root_.Int) := by
    rw [bufOfs_unsigned, a2, toNat_word _ hl2]
  have hTag := freshTag ht
  have hName := freshName hn
  have hPayload := existing_block_of_load hp.2 (by rw [payload.length_eq]; decide)
  have startTag : TagAt m0 args.tag args.tagOfs tag :=
    ⟨ht.1, bytesAlloc _ _ _ _ hTag ht.2⟩
  have startName : NameAt m0 args.name args.nameOfs name :=
    bytesAlloc _ _ _ _ hName hn
  have startPayload : BytesAt m0 args.payload args.payloadOfs payload.bytes :=
    bytesAlloc _ _ _ _ hPayload hp
  have w1 : Mem.rangePerm m0 b 0 (0 + ↑tagMem.length) .Cur .Writable = true := by
    rw [l1, Int.zero_add]
    exact Mem.rangePerm_implies (allocRange m 0 s1 (by decide) (by omega)) (by decide)
  obtain ⟨m1, wTag⟩ := Mem.storebytes_isSome w1
  have w2 : Mem.rangePerm m1 b s1 ((s1 : _root_.Int) + ↑payloadMem.length) .Cur .Writable = true := by
    rw [l2, storebytes_preserves_permissions wTag]
    exact Mem.rangePerm_implies (allocRange m s1 (s1 + 32) (by omega) (by dsimp [s2] at *; omega))
      (by decide)
  obtain ⟨m2, wPayload⟩ := Mem.storebytes_isSome w2
  have w3 : Mem.rangePerm m2 b s2 ((s2 : _root_.Int) + ↑nameMem.length) .Cur .Writable = true := by
    rw [l3, storebytes_preserves_permissions wPayload, storebytes_preserves_permissions wTag]
    exact Mem.rangePerm_implies
      (allocRange m s2 (s2 + nameLength name) (by omega) (by dsimp [s3] at hfit; omega))
      (by decide)
  obtain ⟨m3, wName⟩ := Mem.storebytes_isSome w3
  have rTag : Mem.loadbytes m0 args.tag (Ptrofs.unsigned args.tagOfs)
      ((t + 1).toNat : _root_.Int) = some tagMem := by
    rw [a1, toNat_word _ hl1]
    simpa only [s1, tagMem, List.length_append, List.length_singleton] using startTag.2.2
  have rPayload : Mem.loadbytes m1 args.payload (Ptrofs.unsigned args.payloadOfs)
      32 = some payloadMem := by
    rw [loadbytes_storebytes_other wTag _ _ _ hPayload]
    simpa only [payload.length_eq, payloadMem, show ((32 : Nat) : _root_.Int) = 32 from rfl] using startPayload.2
  have rName : Mem.loadbytes m2 args.name (Ptrofs.unsigned args.nameOfs)
      (n.toNat : _root_.Int) = some nameMem := by
    rw [wn, loadbytes_storebytes_other wPayload _ _ _ hName,
      loadbytes_storebytes_other wTag _ _ _ hName]
    exact takeName m0 _ _ _ startName
  have lenStep := Steps.one (R := SStep ge (FunctionEntry2 ge))
    (Step.external_function strlen [strTy] tulong cc_default _ (lenCont b args) _ _ _ _
      (readTag _ _ _ _ startTag))
  have nlenStep := Steps.one (R := SStep ge (FunctionEntry2 ge))
    (Step.external_function strnlen [strTy, tulong] tulong cc_default _
      (nlenCont b args t) _ _ _ _ (readName _ _ _ _ startName))
  have copyTagStep := copyStep copy (copyCont b (nlenTemps args t n) bumpTag)
    m0 m1 b _ 0 _ (t + 1) tagMem (Ne.symm hTag) rTag wTag
  have copyPayloadStep := copyStep copy (copyCont b (payloadTemps args t n) bumpPayload)
    m1 m2 b _ (bufOfs (0 + (t + 1))) _ 32 payloadMem (Ne.symm hPayload) rPayload
    (by rw [o1]; exact wPayload)
  have copyNameStep := copyStep copy (copyCont b (nameTemps args t n) bumpName)
    m2 m3 b _ (bufOfs ((0 + (t + 1)) + 32)) _ n nameMem (Ne.symm hName) rName
    (by rw [o2]; exact wName)
  have toHash := advance_sound (nextHash m3 b args t n)
  rw [a3] at toHash
  refine ⟨m3, ?_, ?_, ?_, ?_⟩
  · exact (advance_sound (start m args)).trans (lenStep.trans
      ((advance_sound (nextNLen m0 b args t)).trans (nlenStep.trans
      ((advance_sound (nextTag m0 b args t n)).trans (copyTagStep.trans
      ((advance_sound (nextPayload m1 b args t n)).trans (copyPayloadStep.trans
      ((advance_sound (nextName m2 b args t n)).trans (copyNameStep.trans toHash)))))))))
  · have hr : Mem.rangePerm m3 b 0 (0 + ↑msg.length) .Cur .Readable = true := by
      rw [msgLen, Int.zero_add, storebytes_preserves_permissions wName,
        storebytes_preserves_permissions wPayload, storebytes_preserves_permissions wTag]
      exact Mem.rangePerm_implies (allocRange m 0 s3 (by decide) (by omega)) (by decide)
    rw [Mem.loadbytes_result hr, Mem.storebytes_contents wName, PMap.gss,
      Mem.storebytes_contents wPayload, PMap.gss, Mem.storebytes_contents wTag, PMap.gss]
    have hTP := mem_setN_append tagMem payloadMem 0 (PMap.get b m0.contents)
    rw [l1, Int.zero_add] at hTP
    rw [hTP]
    have hTPN := mem_setN_append (tagMem ++ payloadMem) nameMem 0 (PMap.get b m0.contents)
    simp only [List.length_append, l1, l2, Int.zero_add] at hTPN
    change Mem.setN nameMem (s2 : _root_.Int) _ = _ at hTPN
    rw [hTPN]
    have hs := Mem.getN_setN_same ((tagMem ++ payloadMem) ++ nameMem) 0
      (PMap.get b m0.contents)
    simp only [List.length_append, l1, l2, l3] at hs
    change Mem.getN s3 _ _ = _ at hs
    rw [msgLen, Int.toNat_natCast, hs]
    simp [Shirudo.Events.upatchBytes, tagMem, payloadMem, nameMem, nameBytes, memBytes]
  · rw [storebytes_preserves_permissions wName, storebytes_preserves_permissions wPayload,
      storebytes_preserves_permissions wTag]
    exact allocRange m 0 308 (by decide) (by decide)
  · intro other lo hi k p hne
    rw [storebytes_preserves_permissions wName, storebytes_preserves_permissions wPayload,
      storebytes_preserves_permissions wTag]
    exact Mem.rangePerm_congr (fun x => Mem.perm_alloc_other m 0 308 other hne x k p)


/-- Under the external contracts, the generated upatch event call terminates
with the status and output of the hash of the Lean model's bytes.
The input ranges and output may alias, since copying precedes the hash. -/
theorem chain_upatch_refines (readTag : LengthContract) (readName : NameLengthContract)
    (copy : CopyContract) (hash : List UInt8 → HashResult) (sha : HashContract hash)
    (m : Mem) (args : Buffers) (tag name : List UInt8) (payload : Digest)
    (ht : TagAt m args.tag args.tagOfs tag)
    (hn : NameAt m args.name args.nameOfs name)
    (hp : BytesAt m args.payload args.payloadOfs payload.bytes)
    (hfit : (Shirudo.Events.upatchBytes tag name payload).length ≤ 308)
    (hw : Mem.rangePerm m args.out (Ptrofs.unsigned args.outOfs)
      (Ptrofs.unsigned args.outOfs + 32) .Cur .Writable = true) :
    let result := hash (Shirudo.Events.upatchBytes tag name payload)
    let source := State.Callstate (.Internal f) [args.t, args.n, args.p, args.d] .Kstop m
    ∃ after,
      let final := State.Returnstate (.Vint result.status) .Kstop after
      Steps (SStep ge (FunctionEntry2 ge)) source final ∧
      Mem.loadbytes after args.out (Ptrofs.unsigned args.outOfs) 32 =
        some (memBytes result.output.bytes) ∧
      (∀ t reached, Star (Step2 ge) source t reached →
        t = E0 ∧ Steps (SStep ge (FunctionEntry2 ge)) reached final) ∧
      Acc (fun next current => ∃ t, Step2 ge current t next) source := by
  let b := m.nextblock
  let msg := Shirudo.Events.upatchBytes tag name payload
  let result := hash msg
  change msg.length ≤ 308 at hfit
  have hd := existing_block_of_perm hw (by omega)
  obtain ⟨mHash, prefixRun, hMsg, hStack, hPerm⟩ :=
    chain_upatch_message readTag readName copy m args tag name payload ht hn hp hfit
  have hWritable : Mem.rangePerm mHash args.out (Ptrofs.unsigned args.outOfs)
      (Ptrofs.unsigned args.outOfs + 32) .Cur .Writable = true := by
    rw [hPerm _ _ _ _ _ hd]
    exact hw
  have hLen : (memBytes result.output.bytes).length = 32 := by simp [memBytes, result.output.length_eq]
  have hW : Mem.rangePerm mHash args.out (Ptrofs.unsigned args.outOfs)
      (Ptrofs.unsigned args.outOfs + ↑(memBytes result.output.bytes).length) .Cur .Writable = true := by
    rw [hLen]
    exact hWritable
  obtain ⟨mOut, wOut⟩ := Mem.storebytes_isSome hW
  have hModel : sha256Buffer hash [.Vptr b 0, .Vlong (word msg.length), args.d] mHash
      (.Vint result.status) mOut := by
    refine ⟨b, 0, word msg.length, args.out, args.outOfs, msg, rfl, ?_, rfl, wOut⟩
    rw [toNat_word _ (by omega)]
    exact hMsg
  have hashStep := Steps.one (R := SStep ge (FunctionEntry2 ge))
    (Step.external_function sha256 hashTy tint cc_default _
      (hashCont b args (word tag.length) (word (nameLength name))) _ _ _ _
      (sha _ _ _ _ hModel))
  have hFree : Mem.rangePerm mOut b 0 308 .Cur .Freeable = true := by
    rw [storebytes_preserves_permissions wOut]
    exact hStack
  let after := Mem.uncheckedFree mOut b 0 308
  have endRun := advance_sound (returnPath mOut after b args
    (word tag.length) (word (nameLength name)) result.status (Mem.free_isSome hFree))
  have run := prefixRun.trans (hashStep.trans endRun)
  have hRead := loadWritten mHash mOut args result.output hWritable wOut
  have rAfter : Mem.loadbytes after args.out (Ptrofs.unsigned args.outOfs) 32 =
      some (memBytes result.output.bytes) := by
    change Mem.loadbytes (Mem.uncheckedFree mOut b 0 308) _ _ _ = _
    unfold Mem.loadbytes at hRead ⊢
    rw [Mem.rangePerm_congr (fun x => Mem.perm_free_other mOut b 0 308 args.out hd x .Cur .Readable),
      Mem.uncheckedFree_contents]
    exact hRead
  exact ⟨after, run, rAfter,
    all_prefixes Chain_upatch.prog run (return_stops ge _ _),
    terminates Chain_upatch.prog run (return_stops ge _ _)⟩

#print axioms chain_upatch_message
#print axioms chain_upatch_refines

end UpatchEventProof
