-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import JsonEmitProof

open CC ShirudoClight
open CC.Integers (Ptrofs)
open Shirudo.JsonString
open Json_reader

namespace JsonRefinement

private abbrev uGe := Json_reader.prog.globalenv
private abbrev uFun := f_utf8_emit

private def stmtLeft : Stmt → Stmt
  | .Ssequence x _ => x
  | _ => .Sskip

private def stmtRight : Stmt → Stmt
  | .Ssequence _ x => x
  | _ => .Sskip

private def stmtThen : Stmt → Stmt
  | .Sifthenelse _ x _ => x
  | _ => .Sskip

private def stmtElse : Stmt → Stmt
  | .Sifthenelse _ _ x => x
  | _ => .Sskip

private def emitTemps (dst : Option (Block × Ptrofs)) (lb : Block) (lo : Ptrofs)
    (cap cp : Nat) : TempEnv :=
  let t := createUndefTemps uFun.fn_temps
  let t := t.set _dst (destVal dst)
  let t := t.set _cap (.Vlong (w cap))
  let t := t.set _len (.Vptr lb lo)
  t.set _cp (.Vint (i cp))

private abbrev outerCall (dst : Option (Block × Ptrofs)) (lb : Block) (lo : Ptrofs)
    (cap cp : Nat) (m : Mem) : State :=
  .Callstate (.Internal uFun)
    [destVal dst, .Vlong (w cap), .Vptr lb lo, .Vint (i cp)] .Kstop m

private theorem entry (dst : Option (Block × Ptrofs)) (lb : Block) (lo : Ptrofs)
    (cap cp : Nat) (m : Mem) :
    advance uGe 1 (outerCall dst lb lo cap cp m) =
      some (.State uFun uFun.fn_body .Kstop emptyEnv (emitTemps dst lb lo cap cp) m) := rfl

private abbrev cpCheck := stmtLeft uFun.fn_body
private abbrev threeByte := stmtRight uFun.fn_body
private abbrev asciiRet := stmtRight (stmtThen cpCheck)

private def asciiCont (t : TempEnv) : Cont :=
  .Kcall (some _t'1) uFun emptyEnv t (.Kseq asciiRet (.Kseq threeByte .Kstop))

private theorem compareUint (m : Mem) (cp limit : Nat)
    (hc : cp < 2^32) (hl : limit < 2^32) :
    Cop.semBinaryOperation uGe.genv_cenv .Olt (.Vint (i cp)) tuint
      (.Vint (i limit)) tint m = some (Val.ofBool (decide (cp < limit))) := by
  change some (Val.ofBool (decide ((i cp).toNat < (i limit).toNat))) = _
  rw [u32_toNat_repr, u32_toNat_repr, Nat.mod_eq_of_lt hc, Nat.mod_eq_of_lt hl]

private theorem valBool (m : Mem) (b : Bool) :
    Cop.boolVal (Val.ofBool b) tint m = some b := by cases b <;> rfl

private theorem castDst (m : Mem) (dst : Option (Block × Ptrofs)) :
    Cop.semCast (destVal dst) (tptr tuchar) (tptr tuchar) m = some (destVal dst) := by
  cases dst
  · rfl
  · rcases ‹Block × Ptrofs› with ⟨_, _⟩
    rfl

private theorem toAsciiEmit (dst : Option (Block × Ptrofs)) (lb : Block) (lo : Ptrofs)
    (cap cp : Nat) (m : Mem) (hc : cp < 128) :
    advance uGe 5 (outerCall dst lb lo cap cp m) = some
      (.Callstate (.Internal f_emit_byte)
        [destVal dst, .Vlong (w cap), .Vptr lb lo, .Vint (i cp)]
        (asciiCont (emitTemps dst lb lo cap cp)) m) := by
  rw [advance_add uGe 1 4 _ _ (entry _ _ _ _ _ _)]
  have check := compareUint m cp 128 (by omega) (by decide)
  change Cop.semBinaryOperation uGe.genv_cenv .Olt (.Vint (i cp)) tuint
    (.Vint (Integers.Int.repr 128)) tint m = _ at check
  have cast : Cop.semCast (.Vint (i cp)) tuint tuchar m = some (.Vint (i cp)) := by
    change some (Val.Vint (Integers.Int.zero_ext 8 (i cp))) = _
    rw [zero_ext8_repr cp (by omega)]
  let t := emitTemps dst lb lo cap cp
  change advance uGe 4 (.State uFun uFun.fn_body .Kstop emptyEnv t m) = _
  have cpt : t.get _cp = some (.Vint (i cp)) := rfl
  have dt : t.get _dst = some (destVal dst) := rfl
  have ct : t.get _cap = some (.Vlong (w cap)) := rfl
  have lt : t.get _len = some (.Vptr lb lo) := rfl
  simp only [advance, doStep, f_utf8_emit, doEvalExpr, typeof, cpt, E0,
    check, valBool, decide_eq_true hc, ite_true, Cop.classifyFun, doEvalExprlist, dt, ct, lt, cast, castDst]
  rfl

private theorem afterAscii (m : Mem) (t : TempEnv) (r : Integers.Int) :
    advance uGe 3 (.Returnstate (.Vint r) (asciiCont t) m) =
      some (.Returnstate (.Vint r) .Kstop m) := by
  change advance uGe 3
    (.Returnstate (.Vint r) (.Kcall (some _t'1) uFun emptyEnv t
      (.Kseq (.Sreturn (some (.Etempvar _t'1 tint))) (.Kseq threeByte .Kstop))) m) = _
  simp only [advance, doStep, E0, setOpttemp, doEvalExpr, PTree.gss, typeof]
  rfl

private theorem shift_word (n k : Nat) (hn : n < 2^32) (hk : k < 32) :
    Integers.Int.shru (i n) (i k) = i (n >>> k) := by
  apply BitVec.eq_of_toNat_eq
  change ((i n) >>> (i k).toNat).toNat = _
  rw [BitVec.toNat_ushiftRight, u32_toNat_repr, u32_toNat_repr, u32_toNat_repr,
    Nat.mod_eq_of_lt hn, Nat.mod_eq_of_lt (show k < 4294967296 by omega)]
  exact (Nat.mod_eq_of_lt (Nat.lt_of_le_of_lt (Nat.shiftRight_le _ _) hn)).symm

private theorem or_word (a b : Nat) (ha : a < 2^32) (hb : b < 2^32)
    (hab : a ||| b < 2^32) :
    Integers.Int.or (i a) (i b) = i (a ||| b) := by
  apply BitVec.eq_of_toNat_eq
  change ((i a) ||| (i b)).toNat = _
  rw [BitVec.toNat_or, u32_toNat_repr, u32_toNat_repr, u32_toNat_repr,
    Nat.mod_eq_of_lt ha, Nat.mod_eq_of_lt hb, Nat.mod_eq_of_lt hab]

private theorem mask_word (n : Nat) (hn : n < 2^32) :
    Integers.Int.and (i n) (i 63) = i (n &&& 63) := by
  have hm : n &&& 63 < 2^32 := by rw [and3f]; omega
  apply BitVec.eq_of_toNat_eq
  change ((i n) &&& (i 63)).toNat = _
  rw [BitVec.toNat_and, u32_toNat_repr, u32_toNat_repr, u32_toNat_repr,
    Nat.mod_eq_of_lt hn, Nat.mod_eq_of_lt (show 63 < 4294967296 by decide),
    Nat.mod_eq_of_lt hm]

private theorem shift6 (m : Mem) (n : Nat) (hn : n < 2^32) :
    Cop.semBinaryOperation uGe.genv_cenv .Oshr (.Vint (i n)) tuint
      (.Vint (Integers.Int.repr 6)) tint m = some (.Vint (i (n >>> 6))) := by
  change some (Val.Vint (Integers.Int.shru (i n) (i 6))) = _
  rw [shift_word n 6 hn (by decide)]

private theorem shift12 (m : Mem) (n : Nat) (hn : n < 2^32) :
    Cop.semBinaryOperation uGe.genv_cenv .Oshr (.Vint (i n)) tuint
      (.Vint (Integers.Int.repr 12)) tint m = some (.Vint (i (n >>> 12))) := by
  change some (Val.Vint (Integers.Int.shru (i n) (i 12))) = _
  rw [shift_word n 12 hn (by decide)]

private theorem mask63 (m : Mem) (n : Nat) (hn : n < 2^32) :
    Cop.semBinaryOperation uGe.genv_cenv .Oand (.Vint (i n)) tuint
      (.Vint (Integers.Int.repr 63)) tint m = some (.Vint (i (n &&& 63))) := by
  change some (Val.Vint (Integers.Int.and (i n) (i 63))) = _
  rw [mask_word n hn]

private theorem tag_cast (m : Mem) (tag n : Nat)
    (ht : tag < 256) (hn : n < 256) (hval : tag ||| n < 256) :
    Cop.semBinaryOperation uGe.genv_cenv .Oor (.Vint (i tag)) tint
      (.Vint (i n)) tuint m = some (.Vint (i (tag ||| n))) ∧
    Cop.semCast (.Vint (i (tag ||| n))) tuint tuchar m = some (.Vint (i (tag ||| n))) := by
  constructor
  · change some (Val.Vint (Integers.Int.or (i tag) (i n))) = _
    rw [or_word tag n (by omega) (by omega) (by omega)]
  · change some (Val.Vint (Integers.Int.zero_ext 8 (i (tag ||| n)))) = _
    rw [zero_ext8_repr _ hval]

private abbrev twoByte := stmtThen (stmtElse cpCheck)
private abbrev twoFirst := stmtLeft twoByte
private abbrev twoTail := stmtRight twoByte
private abbrev twoNext := stmtThen (stmtLeft twoTail)
private abbrev twoRet := stmtRight twoTail
private abbrev finishCont := Cont.Kseq threeByte .Kstop

private def twoFirstCont (t : TempEnv) : Cont :=
  .Kcall (some _t'2) uFun emptyEnv t
    (.Kseq (stmtRight twoFirst) (.Kseq twoTail finishCont))

private def twoNextCont (t : TempEnv) : Cont :=
  .Kcall (some _t'3) uFun emptyEnv (t.set _t'2 (.Vint 0) |>.set _ret (.Vint 0))
    (.Kseq (stmtRight twoNext) (.Kseq twoRet finishCont))

private def nextByte (n : Nat) : Nat := 128 ||| (n &&& 63)

private theorem first2Bound (cp : Nat) (hc : cp < 2048) : 192 ||| (cp >>> 6) < 256 := by
  have hu : cp >>> 6 < 32 := by rw [shr]; omega
  rw [or_low 192 (cp >>> 6) (by decide) (by omega) (by omega)]
  omega

private theorem secondBound (n : Nat) : nextByte n < 256 := by
  have h : n &&& 63 < 64 := by rw [and3f]; omega
  unfold nextByte
  rw [or_low 128 (n &&& 63) (by decide) (by omega) h]
  omega

set_option linter.unusedSimpArgs false in
private theorem twoFirstCall (dst : Option (Block × Ptrofs)) (lb : Block) (lo : Ptrofs)
    (cap cp : Nat) (m : Mem) (hlo : 128 ≤ cp) (hhi : cp < 2048) :
    advance uGe 7 (outerCall dst lb lo cap cp m) = some
      (.Callstate (.Internal f_emit_byte)
        [destVal dst, .Vlong (w cap), .Vptr lb lo, .Vint (i (192 ||| (cp >>> 6)))]
        (twoFirstCont (emitTemps dst lb lo cap cp)) m) := by
  rw [advance_add uGe 1 6 _ _ (entry _ _ _ _ _ _)]
  have check1 := compareUint m cp 128 (by omega) (by decide)
  have check2 := compareUint m cp 2048 (by omega) (by decide)
  change Cop.semBinaryOperation uGe.genv_cenv .Olt (.Vint (i cp)) tuint
    (.Vint (Integers.Int.repr 128)) tint m = _ at check1
  change Cop.semBinaryOperation uGe.genv_cenv .Olt (.Vint (i cp)) tuint
    (.Vint (Integers.Int.repr 2048)) tint m = _ at check2
  have h6 : cp >>> 6 < 256 := by rw [shr]; omega
  obtain ⟨pack, cast⟩ := tag_cast m 192 (cp >>> 6) (by decide) h6 (first2Bound cp hhi)
  change Cop.semBinaryOperation uGe.genv_cenv .Oor (.Vint (Integers.Int.repr 192)) tint
    (.Vint (i (cp >>> 6))) tuint m = _ at pack
  let t := emitTemps dst lb lo cap cp
  change advance uGe 6 (.State uFun uFun.fn_body .Kstop emptyEnv t m) = _
  have cpt : t.get _cp = some (.Vint (i cp)) := rfl
  have dt : t.get _dst = some (destVal dst) := rfl
  have ct : t.get _cap = some (.Vlong (w cap)) := rfl
  have lt : t.get _len = some (.Vptr lb lo) := rfl
  simp only [advance, doStep, f_utf8_emit, doEvalExpr, typeof, cpt, E0, check1, check2,
    valBool, decide_eq_false (Nat.not_lt.mpr hlo), decide_eq_true hhi, Bool.false_eq_true,
    ite_false, ite_true, Cop.classifyFun, doEvalExprlist, dt, ct, lt, castDst,
    shift6 _ _ (by omega : cp < 2^32), pack, cast]
  rfl

set_option linter.unusedSimpArgs false in
private theorem twoNextCall (dst : Option (Block × Ptrofs)) (lb : Block) (lo : Ptrofs)
    (cap cp : Nat) (m : Mem) (hc : cp < 2048) :
    let t := emitTemps dst lb lo cap cp
    advance uGe 8 (.Returnstate (.Vint 0) (twoFirstCont t) m) =
      some (.Callstate (.Internal f_emit_byte)
        [destVal dst, .Vlong (w cap), .Vptr lb lo, .Vint (i (nextByte cp))] (twoNextCont t) m) := by
  let t := emitTemps dst lb lo cap cp
  let t2 := t.set _t'2 (.Vint 0) |>.set _ret (.Vint 0)
  have dt : t2.get _dst = some (destVal dst) := rfl
  have ct : t2.get _cap = some (.Vlong (w cap)) := rfl
  have lt : t2.get _len = some (.Vptr lb lo) := rfl
  have cpt : t2.get _cp = some (.Vint (i cp)) := rfl
  have hb : cp &&& 63 < 256 := by rw [and3f]; omega
  obtain ⟨pack, cast⟩ := tag_cast m 128 (cp &&& 63) (by decide) hb (secondBound cp)
  change Cop.semBinaryOperation uGe.genv_cenv .Oor (.Vint (Integers.Int.repr 128)) tint
    (.Vint (i (cp &&& 63))) tuint m = _ at pack
  have hnot : Cop.semUnaryOperation .Onotbool (.Vint 0) tint m = some (.Vint 1) := rfl
  have htrue : Cop.boolVal (.Vint 1) tint m = some true := rfl
  change advance uGe 8 (.Returnstate (.Vint 0) (twoFirstCont t) m) = _
  dsimp only [t2] at dt ct lt cpt
  simp only [twoFirstCont, twoNextCont, twoFirst, twoByte, twoTail, twoNext, twoRet, cpCheck,
    finishCont, threeByte, stmtLeft, stmtRight, stmtThen, stmtElse, f_utf8_emit,
    advance, doStep, E0, setOpttemp, doEvalExpr, PTree.gss, typeof, hnot, htrue, ite_true,
    Cop.classifyFun, doEvalExprlist, castDst,
    dt, ct, lt, cpt, mask63 _ _ (by omega : cp < 2^32), pack, cast, nextByte]
  rfl

set_option linter.unusedSimpArgs false in
private theorem twoFirstError (t : TempEnv) (m : Mem) (err : Err) :
    advance uGe 8 (.Returnstate (.Vint (errno err)) (twoFirstCont t) m) =
      some (.Returnstate (.Vint (errno err)) .Kstop m) := by
  have hnot : Cop.semUnaryOperation .Onotbool (.Vint (errno err)) tint m =
      some (.Vint 0) := by cases err <;> rfl
  have hz : Cop.boolVal (.Vint 0) tint m = some false := rfl
  simp only [twoFirstCont, twoFirst, twoByte, twoTail, cpCheck, finishCont, threeByte, stmtLeft,
    stmtRight, stmtThen, stmtElse, f_utf8_emit, advance, doStep, E0, setOpttemp, doEvalExpr,
    PTree.gss, typeof, hnot, hz, Bool.false_eq_true, ite_false]
  rfl

set_option linter.unusedSimpArgs false in
private theorem twoNextReturn (t : TempEnv) (m : Mem) (r : Integers.Int) :
    advance uGe 5 (.Returnstate (.Vint r) (twoNextCont t) m) =
      some (.Returnstate (.Vint r) .Kstop m) := by
  simp only [twoNextCont, twoNext, twoTail, twoRet, twoByte, cpCheck, finishCont, threeByte, stmtLeft, stmtRight, stmtThen, stmtElse, f_utf8_emit,
    advance, doStep, E0, setOpttemp, doEvalExpr, PTree.gss, typeof]
  rfl

private abbrev URuns := Steps (SStep uGe (FunctionEntry2 uGe))
private abbrev uReturn (status : Integers.Int) (k : Cont) (m : Mem) :=
  State.Returnstate (.Vint status) k m

private abbrev byteCall (dst : Option (Block × Ptrofs)) (lb : Block) (lo : Ptrofs)
    (cap byte : Nat) (k : Cont) (m : Mem) :=
  State.Callstate (.Internal f_emit_byte)
    [destVal dst, .Vlong (w cap), .Vptr lb lo, .Vint (i byte)] k m

/-- Memory effects in the exact order in which the emitted calls write. -/
inductive Writes (dst : Option (Block × Ptrofs)) (lb : Block) (lo : Ptrofs) :
    Nat → List Nat → Mem → Mem → Prop where
  | nil (n : Nat) (m : Mem) : Writes dst lb lo n [] m m
  | cons {n x : Nat} {xs : List Nat} {m m₁ m₂ mf : Mem} :
      storeDest dst m n x = some m₁ → storeLen m₁ lb lo (n+1) = some m₂ →
      Writes dst lb lo (n+1) xs m₂ mf → Writes dst lb lo n (x :: xs) m mf

def EmitOutcome (dst : Option (Block × Ptrofs)) (lb : Block) (lo : Ptrofs)
    (n : Nat) (bytes : List Nat) (m : Mem) (source : State) :
    Except Err (List Nat) → Prop
  | .error err => ∃ mf count, count < bytes.length ∧
      URuns source (uReturn (errno err) .Kstop mf) ∧
      Writes dst lb lo n (bytes.take count) m mf
  | .ok _ => ∃ mf, URuns source (uReturn 0 .Kstop mf) ∧ Writes dst lb lo n bytes m mf

structure EmitBuffers (dst : Option (Block × Ptrofs)) (lb : Block) (lo : Ptrofs)
    (cap n : Nat) (m : Mem) : Prop where
  lengthFits : n < 2^64
  lengthValue : Mem.load .Mint64 m lb (Ptrofs.unsigned lo) = some (.Vlong (w n))
  lengthWritable : Mem.validAccess m .Mint64 lb (Ptrofs.unsigned lo) .Writable = true
  destination : destValid dst m
  writable : ∀ j, j < 16777216 → j+1 < cap → destWritable dst m j

private theorem storeDest_access {dst : Option (Block × Ptrofs)} {m m' : Mem} {n x : Nat}
    (h : storeDest dst m n x = some m') : m'.access = m.access := by
  cases dst with
  | none => cases h; rfl
  | some dest =>
    rcases dest with ⟨b, ofs⟩
    exact Mem.store_access h

theorem buffers_step {dst : Option (Block × Ptrofs)} {lb : Block} {lo : Ptrofs}
    {cap n x : Nat} {m m₁ m₂ : Mem} (old : EmitBuffers dst lb lo cap n m)
    (hfit : n+1 < 2^64) (hd : storeDest dst m n x = some m₁)
    (hl : storeLen m₁ lb lo (n+1) = some m₂) : EmitBuffers dst lb lo cap (n+1) m₂ := by
  have access := (Mem.store_access hl).trans (storeDest_access hd)
  have perms : ∀ b ofs k pr, Mem.perm m₂ b ofs k pr = Mem.perm m b ofs k pr := by
    intro b ofs k pr
    simp only [Mem.perm, access]
  have writable (chunk : Chunk) (b : Block) (ofs : _root_.Int) :
      Mem.validAccess m₂ chunk b ofs .Writable = Mem.validAccess m chunk b ofs .Writable := by
    simp only [Mem.validAccess, Mem.rangePerm_congr (fun z => perms b z .Cur .Writable)]
  refine ⟨hfit, Mem.load_store_same hl, (writable _ _ _).trans old.lengthWritable, ?_, ?_⟩
  · cases dst with
    | none => trivial
    | some dest =>
      rcases dest with ⟨b, ofs⟩
      simpa only [destValid, Mem.weakValidPointer, Mem.validPointer, perms] using old.destination
  · intro j jmax room
    have wj := old.writable j jmax room
    cases dst with
    | none => trivial
    | some dest =>
      rcases dest with ⟨b, ofs⟩
      simpa only [destWritable, writable] using wj

theorem emit_more_room {dst : Option (Block × Ptrofs)} {cap x : Nat}
    {out out' : List Nat} (h : emit (room dst cap) out x = .ok out') :
    out.length+1 < 2^64 := by
  unfold emit at h
  split at h
  · contradiction
  · rename_i notMax
    change ¬16777216 ≤ out.length at notMax
    omega

/-- The remaining generated control states after a byte call. A failed
call exits with its first error. A successful call proceeds to its next
actual call state, or returns if the byte was last. -/
private inductive EmitTail (dst : Option (Block × Ptrofs)) (lb : Block)
    (lo : Ptrofs) (cap : Nat) : Cont → List Nat → Prop where
  | final {k : Cont} :
      (∀ m status, URuns (uReturn status k m) (uReturn status .Kstop m)) →
      EmitTail dst lb lo cap k []
  | cons {k k' : Cont} {x : Nat} {xs : List Nat} :
      (∀ m err, URuns (uReturn (errno err) k m) (uReturn (errno err) .Kstop m)) →
      (∀ m, URuns (uReturn 0 k m) (byteCall dst lb lo cap x k' m)) →
      isCallCont k' = true →
      EmitTail dst lb lo cap k' xs →
      EmitTail dst lb lo cap k (x :: xs)

private theorem emit_list_refines (dst : Option (Block × Ptrofs)) (lb : Block) (lo : Ptrofs)
    (cap : Nat) (hcap : cap < 2^64) (k : Cont) (hk : isCallCont k = true)
    (x : Nat) (xs : List Nat) (rest : EmitTail dst lb lo cap k xs)
    (m : Mem) (out : List Nat) (buf : EmitBuffers dst lb lo cap out.length m) :
    EmitOutcome dst lb lo out.length (x :: xs) m (byteCall dst lb lo cap x k m)
      (emitAll (room dst cap) out (x :: xs)) := by
  have hbody := emit_byte_refines uGe m dst lb lo out cap x
    buf.lengthFits hcap buf.lengthValue buf.destination buf.lengthWritable (buf.writable _)
  simp only [emitAll]
  cases he : emit (room dst cap) out x with
  | error err =>
    rw [he] at hbody
    have hr := call_in_context k hk hbody
    cases rest with
    | final stop => exact ⟨m, 0, by simp, hr.trans (stop m _), .nil _ _⟩
    | cons stop _ _ _ => exact ⟨m, 0, by simp, hr.trans (stop m _), .nil _ _⟩
  | ok out' =>
    have hfit := emit_more_room he
    have eq := emit_eq _ _ _ _ he
    have lenEq : out'.length = out.length+1 := by simp [eq]
    rw [he] at hbody
    obtain ⟨m₁, m₂, run, hd, hl⟩ := hbody
    have hr := call_in_context k hk run
    rw [lenEq] at hl
    have newbuf := buffers_step buf hfit hd hl
    cases rest with
    | final stop =>
      exact ⟨m₂, hr.trans (stop m₂ 0), .cons hd hl (.nil _ _)⟩
    | @cons _ k' x' xs' stop call hk' rest =>
      have next := emit_list_refines dst lb lo cap hcap k' hk' x' xs' rest m₂ out' (by rw [lenEq]; exact newbuf)
      cases hr' : emitAll (room dst cap) out' (x' :: xs') with
      | error err =>
        rw [hr'] at next
        simp only [hr']
        obtain ⟨mf, count, hcount, runNext, writes⟩ := next
        rw [lenEq] at writes
        exact ⟨mf, count+1, by simp at *; omega,
          hr.trans ((call m₂).trans runNext), .cons hd hl writes⟩
      | ok result =>
        rw [hr'] at next
        simp only [hr']
        obtain ⟨mf, runNext, writes⟩ := next
        rw [lenEq] at writes
        exact ⟨mf, hr.trans ((call m₂).trans runNext), .cons hd hl writes⟩
termination_by xs.length

private abbrev threeFirst := stmtLeft threeByte
private abbrev threeTail := stmtRight threeByte
private abbrev threeMiddle := stmtThen (stmtLeft threeTail)
private abbrev threeAfterMiddle := stmtRight threeTail
private abbrev threeLast := stmtThen (stmtLeft threeAfterMiddle)
private abbrev threeRet := stmtRight threeAfterMiddle

private def threeFirstCont (t : TempEnv) : Cont :=
  .Kcall (some _t'4) uFun emptyEnv t (.Kseq (stmtRight threeFirst) (.Kseq threeTail .Kstop))

private def threeTemps (t : TempEnv) : TempEnv :=
  (t.set _t'4 (.Vint 0)).set _ret (.Vint 0)

private def midTemps (t : TempEnv) : TempEnv :=
  ((threeTemps t).set _t'5 (.Vint 0)).set _ret (.Vint 0)

private def threeMiddleCont (t : TempEnv) : Cont :=
  .Kcall (some _t'5) uFun emptyEnv (threeTemps t)
    (.Kseq (stmtRight threeMiddle) (.Kseq threeAfterMiddle .Kstop))

private def threeLastCont (t : TempEnv) : Cont :=
  .Kcall (some _t'6) uFun emptyEnv (midTemps t)
    (.Kseq (stmtRight threeLast) (.Kseq threeRet .Kstop))

private theorem first3Bound (cp : Nat) (hc : cp < 65536) : 224 ||| (cp >>> 12) < 256 := by
  have hu : cp >>> 12 < 16 := by rw [shr]; omega
  rw [or_low 224 (cp >>> 12) (by decide) (by omega) (by omega)]
  omega

set_option linter.unusedSimpArgs false in
private theorem threeFirstCall (dst : Option (Block × Ptrofs)) (lb : Block) (lo : Ptrofs)
    (cap cp : Nat) (m : Mem) (hlo : 2048 ≤ cp) (hhi : cp < 65536) :
    advance uGe 8 (outerCall dst lb lo cap cp m) = some
      (byteCall dst lb lo cap (224 ||| (cp >>> 12)) (threeFirstCont (emitTemps dst lb lo cap cp)) m) := by
  rw [advance_add uGe 1 7 _ _ (entry _ _ _ _ _ _)]
  have check1 := compareUint m cp 128 (by omega) (by decide)
  have check2 := compareUint m cp 2048 (by omega) (by decide)
  change Cop.semBinaryOperation uGe.genv_cenv .Olt (.Vint (i cp)) tuint
    (.Vint (Integers.Int.repr 128)) tint m = _ at check1
  change Cop.semBinaryOperation uGe.genv_cenv .Olt (.Vint (i cp)) tuint
    (.Vint (Integers.Int.repr 2048)) tint m = _ at check2
  have h12 : cp >>> 12 < 256 := by rw [shr]; omega
  obtain ⟨pack, cast⟩ := tag_cast m 224 (cp >>> 12) (by decide) h12 (first3Bound cp hhi)
  change Cop.semBinaryOperation uGe.genv_cenv .Oor (.Vint (Integers.Int.repr 224)) tint
    (.Vint (i (cp >>> 12))) tuint m = _ at pack
  let t := emitTemps dst lb lo cap cp
  change advance uGe 7 (.State uFun uFun.fn_body .Kstop emptyEnv t m) = _
  have cpt : t.get _cp = some (.Vint (i cp)) := rfl
  have dt : t.get _dst = some (destVal dst) := rfl
  have ct : t.get _cap = some (.Vlong (w cap)) := rfl
  have lt : t.get _len = some (.Vptr lb lo) := rfl
  have no1 : ¬ cp < 128 := by omega
  simp only [advance, doStep, f_utf8_emit, doEvalExpr, typeof, cpt, E0, check1, check2,
    valBool, decide_eq_false no1, decide_eq_false (Nat.not_lt.mpr hlo), Bool.false_eq_true,
    ite_false, ite_true, Cop.classifyFun, doEvalExprlist, dt, ct, lt, castDst,
    shift12 _ _ (by omega : cp < 2^32), pack, cast]
  rfl

set_option linter.unusedSimpArgs false in
private theorem threeMiddleCall (dst : Option (Block × Ptrofs)) (lb : Block) (lo : Ptrofs)
    (cap cp : Nat) (m : Mem) (hc : cp < 65536) :
    let t := emitTemps dst lb lo cap cp
    advance uGe 8 (uReturn 0 (threeFirstCont t) m) =
      some (byteCall dst lb lo cap (nextByte (cp >>> 6)) (threeMiddleCont t) m) := by
  let t := emitTemps dst lb lo cap cp
  let t4 := threeTemps t
  have dt : t4.get _dst = some (destVal dst) := rfl
  have ct : t4.get _cap = some (.Vlong (w cap)) := rfl
  have lt : t4.get _len = some (.Vptr lb lo) := rfl
  have cpt : t4.get _cp = some (.Vint (i cp)) := rfl
  have hshift : cp >>> 6 < 2^32 := by rw [shr]; omega
  have hb : (cp >>> 6) &&& 63 < 256 := by rw [and3f]; omega
  obtain ⟨pack, cast⟩ := tag_cast m 128 ((cp >>> 6) &&& 63) (by decide) hb (secondBound (cp >>> 6))
  change Cop.semBinaryOperation uGe.genv_cenv .Oor (.Vint (Integers.Int.repr 128)) tint
    (.Vint (i ((cp >>> 6) &&& 63))) tuint m = _ at pack
  have hnot : Cop.semUnaryOperation .Onotbool (.Vint 0) tint m = some (.Vint 1) := rfl
  have htrue : Cop.boolVal (.Vint 1) tint m = some true := rfl
  change advance uGe 8 (uReturn 0 (threeFirstCont t) m) = _
  dsimp only [t4, threeTemps] at dt ct lt cpt
  simp only [threeFirstCont, threeMiddleCont, threeTemps, threeFirst, threeTail,
    threeMiddle, threeAfterMiddle, threeByte, stmtLeft, stmtRight, stmtThen, f_utf8_emit,
    advance, doStep, E0, setOpttemp, doEvalExpr, PTree.gss, typeof, hnot, htrue, ite_true,
    Cop.classifyFun, doEvalExprlist, castDst,
    dt, ct, lt, cpt, shift6 _ _ (by omega : cp < 2^32), mask63 _ _ hshift, pack, cast, nextByte]
  rfl

set_option linter.unusedSimpArgs false in
private theorem threeLastCall (dst : Option (Block × Ptrofs)) (lb : Block) (lo : Ptrofs)
    (cap cp : Nat) (m : Mem) (hc : cp < 65536) :
    let t := emitTemps dst lb lo cap cp
    advance uGe 8 (uReturn 0 (threeMiddleCont t) m) =
      some (byteCall dst lb lo cap (nextByte cp) (threeLastCont t) m) := by
  let t := emitTemps dst lb lo cap cp
  let t5 := midTemps t
  have dt : t5.get _dst = some (destVal dst) := rfl
  have ct : t5.get _cap = some (.Vlong (w cap)) := rfl
  have lt : t5.get _len = some (.Vptr lb lo) := rfl
  have cpt : t5.get _cp = some (.Vint (i cp)) := rfl
  have hb : cp &&& 63 < 256 := by rw [and3f]; omega
  obtain ⟨pack, cast⟩ := tag_cast m 128 (cp &&& 63) (by decide) hb (secondBound cp)
  change Cop.semBinaryOperation uGe.genv_cenv .Oor (.Vint (Integers.Int.repr 128)) tint
    (.Vint (i (cp &&& 63))) tuint m = _ at pack
  have hnot : Cop.semUnaryOperation .Onotbool (.Vint 0) tint m = some (.Vint 1) := rfl
  have htrue : Cop.boolVal (.Vint 1) tint m = some true := rfl
  change advance uGe 8 (uReturn 0 (threeMiddleCont t) m) = _
  dsimp only [t5, midTemps, threeTemps] at dt ct lt cpt
  simp only [threeMiddleCont, threeLastCont, threeTemps, midTemps, threeTail, threeMiddle,
    threeAfterMiddle, threeLast, threeRet, threeByte, stmtLeft, stmtRight, stmtThen, f_utf8_emit,
    advance, doStep, E0, setOpttemp, doEvalExpr, PTree.gss, typeof, hnot, htrue, ite_true,
    Cop.classifyFun, doEvalExprlist, castDst,
    dt, ct, lt, cpt, mask63 _ _ (by omega : cp < 2^32), pack, cast, nextByte]
  rfl

private theorem falseStatus (m : Mem) (err : Err) :
    Cop.semUnaryOperation .Onotbool (.Vint (errno err)) tint m = some (.Vint 0) := by
  cases err <;> rfl

set_option linter.unusedSimpArgs false in
private theorem threeFirstError (t : TempEnv) (m : Mem) (err : Err) :
    advance uGe 11 (uReturn (errno err) (threeFirstCont t) m) =
      some (uReturn (errno err) .Kstop m) := by
  have hz : Cop.boolVal (.Vint 0) tint m = some false := rfl
  simp only [threeFirstCont, threeFirst, threeTail, threeByte, stmtLeft, stmtRight, f_utf8_emit,
    advance, doStep, E0, setOpttemp, doEvalExpr, PTree.gss, typeof,
    falseStatus, hz, Bool.false_eq_true, ite_false]
  rfl

set_option linter.unusedSimpArgs false in
private theorem threeMiddleError (t : TempEnv) (m : Mem) (err : Err) :
    advance uGe 8 (uReturn (errno err) (threeMiddleCont t) m) =
      some (uReturn (errno err) .Kstop m) := by
  have hz : Cop.boolVal (.Vint 0) tint m = some false := rfl
  simp only [threeMiddleCont, threeMiddle, threeAfterMiddle, threeTail, threeByte,
    stmtLeft, stmtRight, stmtThen, f_utf8_emit, advance, doStep, E0, setOpttemp, doEvalExpr,
    PTree.gss, typeof, falseStatus, hz, Bool.false_eq_true, ite_false]
  rfl

set_option linter.unusedSimpArgs false in
private theorem threeLastReturn (t : TempEnv) (m : Mem) (r : Integers.Int) :
    advance uGe 5 (uReturn r (threeLastCont t) m) = some (uReturn r .Kstop m) := by
  simp only [threeLastCont, threeLast, threeRet, threeAfterMiddle, threeTail, threeByte,
    stmtLeft, stmtRight, stmtThen, f_utf8_emit, advance, doStep, E0, setOpttemp, doEvalExpr,
    PTree.gss, typeof]
  rfl

private theorem utf8_plan (dst : Option (Block × Ptrofs)) (lb : Block) (lo : Ptrofs)
    (cap cp : Nat) (hc : cp < 65536) :
    ∃ x xs k, cpBytes cp = x :: xs ∧ isCallCont k = true ∧
      (∀ m, URuns (outerCall dst lb lo cap cp m) (byteCall dst lb lo cap x k m)) ∧
      EmitTail dst lb lo cap k xs := by
  let t := emitTemps dst lb lo cap cp
  by_cases h1 : cp < 128
  · refine ⟨cp, [], asciiCont t, by simp [cpBytes, h1], rfl, ?_, ?_⟩
    · intro m
      exact advance_sound (toAsciiEmit dst lb lo cap cp m h1)
    · exact .final (fun m status => advance_sound (afterAscii m t status))
  by_cases h2 : cp < 2048
  · refine ⟨192 ||| (cp >>> 6), [nextByte cp], twoFirstCont t,
      by simp [cpBytes, h1, h2, nextByte], rfl, ?_, ?_⟩
    · intro m
      exact advance_sound (twoFirstCall dst lb lo cap cp m (Nat.not_lt.mp h1) h2)
    · exact .cons
        (fun m err => advance_sound (twoFirstError t m err))
        (fun m => advance_sound (twoNextCall dst lb lo cap cp m h2)) rfl
        (.final (fun m status => advance_sound (twoNextReturn t m status)))
  · refine ⟨224 ||| (cp >>> 12), [nextByte (cp >>> 6), nextByte cp], threeFirstCont t,
      by simp [cpBytes, h1, h2, hc, nextByte], rfl, ?_, ?_⟩
    · intro m
      exact advance_sound (threeFirstCall dst lb lo cap cp m (Nat.not_lt.mp h2) hc)
    · exact .cons
        (fun m err => advance_sound (threeFirstError t m err))
        (fun m => advance_sound (threeMiddleCall dst lb lo cap cp m hc)) rfl
        (.cons
          (fun m err => advance_sound (threeMiddleError t m err))
          (fun m => advance_sound (threeLastCall dst lb lo cap cp m hc)) rfl
          (.final (fun m status => advance_sound (threeLastReturn t m status))))

private theorem model_bytes (r : Room) (out : List Nat) (cp : Nat) (hc : cp < 65536) :
    utf8Emit r out cp = emitAll r out (cpBytes cp) := by
  by_cases h1 : cp < 128
  · simp only [utf8Emit, cpBytes, ite_eq_left h1, emitAll]
    cases emit r out cp <;> rfl
  by_cases h2 : cp < 2048
  · simp only [utf8Emit, cpBytes, ite_eq_right h1, ite_eq_left h2]
  · simp only [utf8Emit, cpBytes, ite_eq_right h1, ite_eq_right h2, ite_eq_left hc]

/-- The entire generated one-to-three-byte Unicode emitter implements the
existing model for every 16-bit code point and all modeled capacities.
It performs exactly the ordered writes of the successful prefix, and
stops at the first modeled capacity error. The caller checks surrogate
and scalar validity before entering this helper. -/
theorem utf8_emit_refines (m : Mem) (dst : Option (Block × Ptrofs))
    (lb : Block) (lo : Ptrofs) (out : List Nat) (cap cp : Nat)
    (hc : cp < 65536) (hcap : cap < 2^64) (buf : EmitBuffers dst lb lo cap out.length m) :
    EmitOutcome dst lb lo out.length (cpBytes cp) m
      (outerCall dst lb lo cap cp m) (utf8Emit (room dst cap) out cp) := by
  obtain ⟨x, xs, k, eq, hk, enter, tail⟩ := utf8_plan dst lb lo cap cp hc
  rw [model_bytes _ _ _ hc, eq]
  have main := emit_list_refines dst lb lo cap hcap k hk x xs tail m out buf
  cases hn : emitAll (room dst cap) out (x :: xs) with
  | error err =>
    rw [hn] at main
    obtain ⟨mf, count, hcount, run, writes⟩ := main
    exact ⟨mf, count, hcount, (enter m).trans run, writes⟩
  | ok result =>
    rw [hn] at main
    obtain ⟨mf, run, writes⟩ := main
    exact ⟨mf, (enter m).trans run, writes⟩

#print axioms utf8_emit_refines

end JsonRefinement
