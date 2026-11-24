-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import HexDecodeEntry
import CallContextSupport
import CStringSupport

open CC ShirudoClight Hex_decode
open CC.Integers (Ptrofs)

namespace HexMaxProof
open Shirudo.Hex

private abbrev ge := prog.globalenv
private abbrev f := f_hex_decode_max
private abbrev strTy := tptr tuchar
private abbrev word (n : Nat) := Integers.Int64.repr (n : Int)
private abbrev v64 (n : Nat) := Val.Vlong (word n)
private abbrev invalid : Val := .Vint (-22)
private abbrev ok : Val := .Vint 0
private abbrev code := HexDecodeEntry.decodeCode

private abbrev external (name : String) (args : List XType) (res : XType) :=
  ExtFun.EF_external name (mksignature args res cc_default)

private abbrev mul := external "size_mul" [.Xlong, .Xlong] .Xlong
private abbrev add := external "size_add" [.Xlong, .Xlong] .Xlong
private abbrev nlen := external "strnlen" [.Xptr, .Xlong] .Xlong
private abbrev fd (f : ExtFun) (args : List Ty) (res : Ty) := FunDef.External f args res cc_default
private abbrev mulFd := fd mul [tulong, tulong] tulong
private abbrev addFd := fd add [tulong, tulong] tulong
private abbrev lenFd := fd nlen [strTy, tulong] tulong
private abbrev decFd := FunDef.Internal f_hex_decode
private abbrev Run := Steps (SStep ge (FunctionEntry2 ge))

private def left : Stmt → Stmt
  | .Ssequence s _ => s
  | _ => .Sskip

private def right : Stmt → Stmt
  | .Ssequence _ s => s
  | _ => .Sskip

private abbrev rest := right f.fn_body
private abbrev setN := right (left f.fn_body)
private abbrev test := left rest
private abbrev doDecode := right rest
private abbrev setRet := right (left doDecode)
private abbrev storeAndReturn := right doDecode
private abbrev storeLen := match left storeAndReturn with
  | .Sifthenelse _ yes _ => yes
  | _ => .Sskip

private def temps (h o l : Val) (cap : Nat) : TempEnv :=
  ((((createUndefTemps f.fn_temps).set _hex h).set _out o).set _cap (v64 cap)).set _len l

private abbrev afterMul : Cont :=
  .Kseq (right (left (left (left f.fn_body))))
    (.Kseq (right (left (left f.fn_body))) (.Kseq setN (.Kseq rest .Kstop)))

private abbrev afterAdd : Cont :=
  .Kseq (right (left (left f.fn_body))) (.Kseq setN (.Kseq rest .Kstop))

private abbrev afterLen : Cont := .Kseq setN (.Kseq rest .Kstop)
private abbrev afterDecode : Cont := .Kseq setRet (.Kseq storeAndReturn .Kstop)

private abbrev ck (id : Ident) (t : TempEnv) (k : Cont) : Cont :=
  .Kcall (some id) f emptyEnv t k

private abbrev S (s : Stmt) (k : Cont) (t : TempEnv) (m : Mem) : State :=
  .State f s k emptyEnv t m

set_option maxRecDepth 8192
set_option maxHeartbeats 3000000
set_option pp.maxSteps 100

structure Buffers where
  input : Block
  inputOfs : Ptrofs
  output : Block
  outputOfs : Ptrofs
  length : Block
  lengthOfs : Ptrofs

private abbrev Buffers.h (b : Buffers) := Val.Vptr b.input b.inputOfs
private abbrev Buffers.o (b : Buffers) := Val.Vptr b.output b.outputOfs
private abbrev Buffers.l (b : Buffers) := Val.Vptr b.length b.lengthOfs

private def start (m : Mem) (b : Buffers) (cap : Nat) : State :=
  .Callstate (.Internal f) [b.h, b.o, v64 cap, b.l] .Kstop m

private abbrev initialTemps (b : Buffers) (cap : Nat) := temps b.h b.o b.l cap
private abbrev mulTemps (t : TempEnv) (p : Nat) := t.set _t'1 (v64 p)
private abbrev addTemps (t : TempEnv) (a : Nat) := t.set _t'2 (v64 a)
private abbrev lenTemps (t : TempEnv) (n : Nat) := (t.set _t'3 (v64 n)).set _n (v64 n)
private abbrev retTemps (t : TempEnv) (v : Val) := (t.set _t'4 v).set _ret v

private theorem entry (m : Mem) (b : Buffers) (cap : Nat) :
    advance ge 6 (start m b cap) =
      some (.Callstate mulFd [v64 cap, v64 2] (ck _t'1 (initialTemps b cap) afterMul) m) := by
  cases b <;> rfl

private theorem nextAdd (m : Mem) (b : Buffers) (cap p : Nat) :
    let t := initialTemps b cap
    advance ge 3 (.Returnstate (v64 p) (ck _t'1 t afterMul) m) =
      some (.Callstate addFd [v64 p, v64 1] (ck _t'2 (mulTemps t p) afterAdd) m) := by
  cases b <;> rfl

private theorem nextLen (m : Mem) (b : Buffers) (cap p a : Nat) :
    let t := mulTemps (initialTemps b cap) p
    advance ge 3 (.Returnstate (v64 a) (ck _t'2 t afterAdd) m) =
      some (.Callstate lenFd [b.h, v64 a] (ck _t'3 (addTemps t a) afterLen) m) := by
  cases b <;> rfl

private theorem nextTest (m : Mem) (b : Buffers) (cap p a n : Nat) :
    let t := addTemps (mulTemps (initialTemps b cap) p) a
    advance ge 5 (.Returnstate (v64 n) (ck _t'3 t afterLen) m) =
      some (S test (.Kseq doDecode .Kstop) (lenTemps t n) m) := by
  cases b <;> rfl

private theorem parity (m : Mem) (b : Buffers) (cap p a n : Nat) (hn : n < 2^64) :
    let t := lenTemps (addTemps (mulTemps (initialTemps b cap) p) a) n
    doStep ge (S test (.Kseq doDecode .Kstop) t m) =
      some (E0, S
        (if n % 2 = 0 then .Sskip else
          .Sreturn (some (.Eunop .Oneg (.Econst_int (Integers.Int.repr 22) tint) tint)))
        (.Kseq doDecode .Kstop) t m) := by
  have h : Integers.Int64.eq (Integers.Int64.modu (word n) 2) 0 = decide (n % 2 = 0) := by
    unfold Integers.Int64.eq Integers.MI.eq Integers.Int64.modu Integers.MI.modu
    have hw : (word n).toNat = n := by
      simpa [Integers.Int64.repr, Integers.MI.repr, BitVec.toNat_ofInt] using Nat.mod_eq_of_lt hn
    by_cases hz : n % 2 = 0 <;>
      simp [hz, ← BitVec.toNat_inj, BitVec.toNat_umod, hw]
  cases b
  change some (E0, S (if !(Integers.Int64.eq (Integers.Int64.modu (word n) 2) 0)
    then _ else _) _ _ _) = _
  rw [h]
  by_cases hz : n % 2 = 0 <;> simp [hz]

private theorem divTwo (n : Nat) (hn : n < 2^64) :
    Integers.Int64.divu (word n) 2 = word (n / 2) := by
  apply BitVec.eq_of_toNat_eq
  change (word n).toNat / 2 = (word (n / 2)).toNat
  have hw (x : Nat) (hx : x < 2^64) : (word x).toNat = x := by
    simpa [Integers.Int64.repr, Integers.MI.repr, BitVec.toNat_ofInt] using Nat.mod_eq_of_lt hx
  rw [hw n hn, hw (n / 2) (by omega)]

private theorem oddReturn (m : Mem) (b : Buffers) (cap p a n : Nat)
    (hn : n < 2^64) (hodd : n % 2 ≠ 0) :
    let t := lenTemps (addTemps (mulTemps (initialTemps b cap) p) a) n
    advance ge 2 (S test (.Kseq doDecode .Kstop) t m) =
      some (.Returnstate invalid .Kstop m) := by
  dsimp only
  rw [advance, parity m b cap p a n hn, ite_eq_right hodd]
  cases b <;> rfl

private theorem evenCall (m : Mem) (b : Buffers) (cap p a n : Nat)
    (hn : n < 2^64) (heven : n % 2 = 0) :
    let t := lenTemps (addTemps (mulTemps (initialTemps b cap) p) a) n
    advance ge 5 (S test (.Kseq doDecode .Kstop) t m) =
      some (.Callstate decFd [b.h, b.o, v64 (n / 2)] (ck _t'4 t afterDecode) m) := by
  dsimp only
  rw [advance, parity m b cap p a n hn, ite_eq_left heven]
  cases b
  change some (State.Callstate decFd [_, _, .Vlong (Integers.Int64.divu (word n) 2)] _ _) = _
  rw [divTwo n hn]
  rfl

private theorem invalidReturn (m : Mem) (b : Buffers) (cap p a n : Nat) :
    let t := lenTemps (addTemps (mulTemps (initialTemps b cap) p) a) n
    advance ge 8 (.Returnstate invalid (ck _t'4 t afterDecode) m) =
      some (.Returnstate invalid .Kstop m) := by
  cases b <;> rfl

private theorem validReturn (m m' : Mem) (b : Buffers) (cap p a n : Nat)
    (hn : n < 2^64)
    (h : Mem.store .Mint64 m b.length (Ptrofs.unsigned b.lengthOfs) (v64 (n / 2)) = some m') :
    let t := lenTemps (addTemps (mulTemps (initialTemps b cap) p) a) n
    advance ge 9 (.Returnstate ok (ck _t'4 t afterDecode) m) =
      some (.Returnstate ok .Kstop m') := by
  have eqrun : advance ge 6 (.Returnstate ok (ck _t'4
      (lenTemps (addTemps (mulTemps (initialTemps b cap) p) a) n) afterDecode) m) =
    some (S storeLen (.Kseq (right storeAndReturn) .Kstop)
      (retTemps (lenTemps (addTemps (mulTemps (initialTemps b cap) p) a) n) ok) m) := by
    cases b <;> rfl
  dsimp only
  change advance ge (3 + 6) _ = _
  rw [advance_add _ 6 3 _ _ eqrun]
  let k := Cont.Kseq (right storeAndReturn) .Kstop
  let t := retTemps (lenTemps (addTemps (mulTemps (initialTemps b cap) p) a) n) ok
  have assign : doStep ge (S storeLen k t m) = some (E0, S .Sskip k t m') := by
    let dst := Expr.Ederef (.Etempvar _len (tptr tulong)) tulong
    let src := Expr.Ebinop .Odiv (.Etempvar _n tulong)
      (.Econst_int (Integers.Int.repr 2) tint) tulong
    have evalL : doEvalLvalue ge emptyEnv t m dst =
        some (b.length, b.lengthOfs, Bitfield.Full) := by
      cases b <;> rfl
    have evalR : doEvalExpr ge emptyEnv t m src = some (v64 (n / 2)) := by
      change some (Val.Vlong (Integers.Int64.divu (word n) 2)) = _
      rw [divTwo n hn]
    change doStep ge (S (.Sassign dst src) k t m) = _
    rw [doStep, evalL, evalR]
    have cast : Cop.semCast (v64 (n / 2)) (typeof src) (typeof dst) m =
        some (v64 (n / 2)) := rfl
    simp only [cast]
    have store : doAssignLoc ge.genv_cenv (typeof dst) m b.length b.lengthOfs
        .Full (v64 (n / 2)) = some m' := h
    rw [store]
  rw [advance, assign]
  rfl

/-- The two saturating size helpers from include/shirudo/overflow.h. -/
def SizeContract : Prop :=
  (∀ m a b, a ≤ sizeMax → b ≤ sizeMax →
    externalCall mul ge.genv_genv.toSenv [v64 a, v64 b] m E0 (v64 (sizeMul a b)) m) ∧
  (∀ m a b, a ≤ sizeMax → b ≤ sizeMax →
    externalCall add ge.genv_genv.toSenv [v64 a, v64 b] m E0 (v64 (sizeAdd a b)) m)

/-- The bounded C-string read used in the CBMC harness. -/
def LengthContract : Prop :=
  ∀ m b ofs xs a, a ≤ sizeMax →
    CStringAt m b (Ptrofs.unsigned ofs) xs →
    externalCall nlen ge.genv_genv.toSenv [.Vptr b ofs, v64 a] m E0
      (v64 (min xs.length a)) m

private def OutputWritable (m : Mem) (b : Buffers) (n : Nat) : Prop :=
  Mem.rangePerm m b.output (Ptrofs.unsigned b.outputOfs)
    (Ptrofs.unsigned b.outputOfs + n) .Cur .Writable = true

private theorem repr_nat (p : Ptrofs) : Ptrofs.repr (p.toNat : Int) = p := by
  let x : BitVec 64 := p
  change BitVec.ofInt 64 (x.toNat : Int) = x
  rw [BitVec.ofInt_natCast, BitVec.ofNat_toNat, BitVec.setWidth_eq]

private theorem sizeMul_bounded (a b : Nat) : sizeMul a b ≤ sizeMax := by
  unfold sizeMul
  split <;> omega

private theorem sizeAdd_bounded (a b : Nat) : sizeAdd a b ≤ sizeMax := by
  unfold sizeAdd
  split <;> omega

private theorem decodeCount_le (n cap : Nat)
    (h : n ≤ sizeAdd (sizeMul cap 2) 1) : n / 2 ≤ cap := by
  unfold sizeAdd sizeMul at h
  split at h <;> split at * <;> omega

private theorem externalStep (ef : ExtFun) (ts : List Ty) (res : Ty) (k : Cont)
    (args : List Val) (m md : Mem) (v : Val)
    (h : externalCall ef ge.genv_genv.toSenv args m E0 v md) :
    Run (.Callstate (fd ef ts res) args k m) (.Returnstate v k md) :=
  Steps.one (Step.external_function _ _ _ _ _ _ _ _ _ _ h)

/-- The exact wrapper stores the decoded length on success. On failure
it leaves the length unchanged; the decoder can have written a prefix. -/
theorem hex_decode_max_refines (m : Mem) (b : Buffers) (xs : List UInt8) (cap : Nat)
    (hc : cap ≤ sizeMax) (hstr : CStringAt m b.input (Ptrofs.unsigned b.inputOfs) xs)
    (hinputRange : b.inputOfs.toNat + xs.length < 2^64) (hxlen : xs.length < sizeMax)
    (houtputRange : b.outputOfs.toNat + cap ≤ 2^64)
    (hinputOutput : b.input ≠ b.output) (hw : OutputWritable m b cap)
    (hlen : Mem.validAccess m .Mint64 b.length (Ptrofs.unsigned b.lengthOfs) .Writable = true)
    (hsep : b.length ≠ b.output)
    (hs : SizeContract) (hl : LengthContract) (hstrlen : HexDecodeEntry.LengthContract) :
    let r := decodeMax (xs.map UInt8.toNat) cap
    ∃ mf, Run (start m b cap) (.Returnstate (code r) .Kstop mf) ∧
      match r with
      | none => Mem.load .Mint64 mf b.length (Ptrofs.unsigned b.lengthOfs) =
          Mem.load .Mint64 m b.length (Ptrofs.unsigned b.lengthOfs)
      | some ys => ∃ md, HexDecodeEntry.Writes b.output b.outputOfs.toNat ys m md ∧
          Mem.store .Mint64 md b.length (Ptrofs.unsigned b.lengthOfs) (v64 ys.length) = some mf := by
  dsimp only
  let p := sizeMul cap 2
  let a := sizeAdd p 1
  let n := min xs.length a
  have hp : p ≤ sizeMax := sizeMul_bounded _ _
  have ha : a ≤ sizeMax := sizeAdd_bounded _ _
  have hna : n ≤ a := Nat.min_le_right _ _
  have hn : n < 2^64 := by unfold sizeMax at ha; omega
  have hcount : n / 2 ≤ cap := decodeCount_le n cap hna
  let t := lenTemps (addTemps (mulTemps (initialTemps b cap) p) a) n
  have htest : Run (start m b cap) (S test (.Kseq doDecode .Kstop) t m) :=
    (advance_sound (entry m b cap)).trans
      ((externalStep mul _ _ _ _ m m _ (hs.1 m cap 2 hc (by decide))).trans
      ((advance_sound (nextAdd m b cap p)).trans
      ((externalStep add _ _ _ _ m m _ (hs.2 m p 1 hp (by decide))).trans
      ((advance_sound (nextLen m b cap p a)).trans
      ((externalStep nlen _ _ _ _ m m _ (hl m b.input b.inputOfs xs a ha hstr)).trans
        (advance_sound (nextTest m b cap p a n)))))))
  have unfoldModel : decodeMax (xs.map UInt8.toNat) cap =
      if n % 2 ≠ 0 then none else decode (xs.map UInt8.toNat) (n / 2) := by
    simp [decodeMax, n, a, p]
  rw [unfoldModel]
  by_cases heven : n % 2 = 0
  · rw [ite_eq_right (not_not_intro heven)]
    have hsmall : n / 2 ≤ sizeMax := Nat.le_trans hcount hc
    have hwrite : OutputWritable m b (n / 2) := by
      unfold OutputWritable at hw ⊢
      have hi : ((n / 2 : Nat) : Int) ≤ (cap : Int) := Int.ofNat_le.mpr hcount
      exact Mem.rangePerm_intro _ _ _ _ _ _ (fun pos hlo hhi =>
        Mem.rangePerm_perm m b.output _ _ .Cur .Writable hw pos hlo (Int.lt_of_lt_of_le hhi (Int.add_le_add_left hi _)))
    have hexRange : Mem.rangePerm m b.output (b.outputOfs.toNat : Int)
        ((b.outputOfs.toNat + n / 2 : Nat) : Int) .Cur .Writable = true := by
      unfold OutputWritable at hwrite
      change Mem.rangePerm m b.output (b.outputOfs.toNat : Int)
        ((b.outputOfs.toNat : Int) + (n / 2 : Nat)) .Cur .Writable = true at hwrite
      rw [show ((b.outputOfs.toNat + n / 2 : Nat) : Int) =
        (b.outputOfs.toNat : Int) + (n / 2 : Nat) by
          generalize n / 2 = k
          omega]
      exact hwrite
    have hm : HexDecodeEntry.MulContract := fun mem k hk => hs.1 mem k 2 hk (by decide)
    obtain ⟨md, hrun, heffect⟩ := HexDecodeEntry.hex_decode_refines m b.input b.output
      b.inputOfs.toNat b.outputOfs.toNat (n / 2) xs hstr hinputRange
      (by omega) hxlen hsmall hexRange hinputOutput hstrlen hm
    let k := ck _t'4 t afterDecode
    have hcore : Run (.Callstate decFd [b.h, b.o, v64 (n / 2)] .Kstop m)
        (.Returnstate (code (decode (xs.map UInt8.toNat) (n / 2))) .Kstop md) := by
      simpa only [repr_nat] using hrun
    have hdecode := (htest.trans (advance_sound (evenCall m b cap p a n hn heven))).trans
      (call_in_context k rfl hcore)
    cases hmodel : decode (xs.map UInt8.toNat) (n / 2) with
    | none =>
      rw [hmodel] at hdecode heffect
      refine ⟨md, hdecode.trans (advance_sound (invalidReturn md b cap p a n)), ?_⟩
      obtain ⟨_, _, writes⟩ := heffect
      exact writes.loadOther .Mint64 _ _ hsep
    | some ys =>
      rw [hmodel] at hdecode heffect
      have hsize := ((decode_spec _ _ (by simpa using hxlen)).2 ys hmodel).1
      have hvalid : Mem.validAccess md .Mint64 b.length (Ptrofs.unsigned b.lengthOfs)
          .Writable = true := by
        have hs : md.access = m.access :=
          (show HexDecodeEntry.Writes b.output b.outputOfs.toNat ys m md from heffect).access
        have h := Mem.validAccess_congr (m1 := md) (m2 := m) (chunk := .Mint64)
          (b := b.length) (ofs := Ptrofs.unsigned b.lengthOfs) (p := .Writable)
          (fun ofs => by simp [Mem.perm, hs])
        exact h.trans hlen
      obtain ⟨mf, hstore⟩ : ∃ mf, Mem.store .Mint64 md b.length
          (Ptrofs.unsigned b.lengthOfs) (v64 (n / 2)) = some mf := by
        unfold Mem.store
        rw [hvalid]
        exact ⟨_, rfl⟩
      exact ⟨mf, hdecode.trans (advance_sound (validReturn md mf b cap p a n hn hstore)),
        md, heffect, hsize ▸ hstore⟩
  · rw [ite_eq_left heven]
    exact ⟨m, htest.trans (advance_sound (oddReturn m b cap p a n hn heven)), rfl⟩

#print axioms hex_decode_max_refines

end HexMaxProof
