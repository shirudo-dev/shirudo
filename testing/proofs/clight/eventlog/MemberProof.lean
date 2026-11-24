-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import eventlog_member
import CStringSupport
import CallContextSupport
import Shirudo.EventlogRecord

open CC ShirudoClight Eventlog_member
open CC.Integers (Ptrofs)

namespace MemberProof
open Shirudo.EventlogRecord
open Shirudo.Hex (decode decode_spec sizeMax isHex)

private abbrev f := f_upatch_member_valid
private abbrev ptrTy := tptr tuchar
private abbrev localTy := tarray tuchar 32
private abbrev nameCheck := ExtFun.EF_external "upatch_name_valid"
  (mksignature [.Xptr] .Xbool cc_default)
private abbrev decodeHex := ExtFun.EF_external "hex_decode"
  (mksignature [.Xptr, .Xptr, .Xlong] .Xint cc_default)
private abbrev nameFd := FunDef.External nameCheck [ptrTy] tbool cc_default
private abbrev decodeFd := FunDef.External decodeHex [ptrTy, ptrTy, tulong] tint cc_default
private abbrev Run (ge : CGenv) := Steps (SStep ge (FunctionEntry2 ge))

structure Links (ge : CGenv) : Prop where
  name : FunctionSymbol ge _upatch_name_valid nameFd
  decode : FunctionSymbol ge _hex_decode decodeFd

variable {ge : CGenv}

private def left : Stmt → Stmt
  | .Ssequence s _ => s
  | _ => .Sskip

private def right : Stmt → Stmt
  | .Ssequence _ s => s
  | _ => .Sskip

private def env (stack : Block) : Env := emptyEnv.set _payload (stack, localTy)
private def temps (name payload : Val) : TempEnv :=
  ((createUndefTemps f.fn_temps).set _name name).set _payload_hex payload

private abbrev retStmt := right f.fn_body
private abbrev test1 := right (left (left f.fn_body))
private abbrev test2 := right (left f.fn_body)
private abbrev afterTest1 := Cont.Kseq test2 (.Kseq retStmt .Kstop)
private abbrev afterDecodeStmt := match test2 with
  | .Sifthenelse _ yes _ => right yes
  | _ => .Sskip

private def nameCont (stack : Block) (name payload : Val) : Cont :=
  .Kcall (some _t'1) f (env stack) (temps name payload) (.Kseq test1 afterTest1)

private def decodeCont (stack : Block) (name payload : Val) : Cont :=
  let t := ((temps name payload).set _t'1 (Val.ofBool true)).set _t'2 (Val.ofBool true)
  .Kcall (some _t'4) f (env stack) t (.Kseq afterDecodeStmt (.Kseq retStmt .Kstop))

private def start (m : Mem) (name payload : Val) : State :=
  .Callstate (.Internal f) [name, payload] .Kstop m

set_option maxRecDepth 8192
set_option maxHeartbeats 2000000
set_option pp.maxSteps 100

private theorem enter (links : Links ge) (m : Mem) (bn bp : Block) (no po : Ptrofs) :
    advance ge 5 (start m (.Vptr bn no) (.Vptr bp po)) =
      some (.Callstate nameFd [.Vptr bn no]
        (nameCont m.nextblock (.Vptr bn no) (.Vptr bp po)) (Mem.alloc m 0 32).1) := by
  let a := Expr.Evar _upatch_name_valid (.Tfunction [ptrTy] tbool cc_default)
  let args := [Expr.Etempvar _name ptrTy]
  let e := env m.nextblock
  let t := temps (.Vptr bn no) (.Vptr bp po)
  let ma := (Mem.alloc m 0 32).1
  let k := Cont.Kseq test1 afterTest1
  have pre : advance ge 4 (start m (.Vptr bn no) (.Vptr bp po)) =
      some (.State f (.Scall (some _t'1) a args) k e t ma) := rfl
  obtain ⟨b, he, hf⟩ := links.name.eval e t ma (by rfl) [ptrTy] tbool cc_default
  change advance ge (1 + 4) _ = _
  rw [advance_add _ 4 1 _ _ pre]
  rw [advance, callStep (by rfl) he (by rfl : doEvalExprlist ge e t ma args [ptrTy] =
    some [.Vptr bn no]) hf (by rfl)]
  rfl

private theorem nextDecode (links : Links ge) (m : Mem) (stack bn bp : Block) (no po : Ptrofs)
    (hptr : Mem.weakValidPointer m bp (Ptrofs.unsigned po) = true) :
    advance ge 8 (.Returnstate (Val.ofBool true)
      (nameCont stack (.Vptr bn no) (.Vptr bp po)) m) =
      some (.Callstate decodeFd [.Vptr bp po, .Vptr stack 0, .Vlong 32]
        (decodeCont stack (.Vptr bn no) (.Vptr bp po)) m) := by
  let t := (temps (.Vptr bn no) (.Vptr bp po)).set _t'1 (Val.ofBool true)
  let branch := match test1 with
    | .Sifthenelse _ yes _ => yes
    | _ => .Sskip
  have first : advance ge 3 (.Returnstate (Val.ofBool true)
      (nameCont stack (.Vptr bn no) (.Vptr bp po)) m) =
      some (.State f branch afterTest1 (env stack) t m) := rfl
  change advance ge (5 + 3) _ = _
  rw [advance_add _ 3 5 _ _ first]
  have hcast : Cop.semCast (.Vptr bp po) ptrTy tbool m = some (Val.ofBool true) := by
    change (if Mem.weakValidPointer m bp (Ptrofs.unsigned po) then
      some (Val.ofBool true) else none) = _
    simp only [hptr, ite_true]
  have castStep : doStep ge (.State f branch afterTest1 (env stack) t m) =
      some (E0, .State f .Sskip afterTest1 (env stack) (t.set _t'2 (Val.ofBool true)) m) := by
    let expr := Expr.Ecast (.Etempvar _payload_hex ptrTy) tbool
    have he : doEvalExpr ge (env stack) t m expr = some (Val.ofBool true) := by
      change Cop.semCast (.Vptr bp po) ptrTy tbool m = _
      exact hcast
    change doStep ge (.State f (.Sset _t'2 expr) afterTest1 (env stack) t m) = _
    rw [doStep, he]
  rw [advance, castStep]
  let a := Expr.Evar _hex_decode (.Tfunction [ptrTy, ptrTy, tulong] tint cc_default)
  let args := [Expr.Etempvar _payload_hex ptrTy, .Evar _payload localTy, .Esizeof localTy tulong]
  let tt := t.set _t'2 (Val.ofBool true)
  let k := Cont.Kseq afterDecodeStmt (.Kseq retStmt .Kstop)
  have pre : advance ge 3 (.State f .Sskip afterTest1 (env stack) tt m) =
      some (.State f (.Scall (some _t'4) a args) k (env stack) tt m) := rfl
  change advance ge (1 + 3) _ = _
  rw [advance_add _ 3 1 _ _ pre]
  obtain ⟨b, he, hf⟩ := links.decode.eval (env stack) tt m (by rfl)
    [ptrTy, ptrTy, tulong] tint cc_default
  rw [advance, callStep (by rfl) he (by rfl : doEvalExprlist ge (env stack) tt m args
    [ptrTy, ptrTy, tulong] = some [.Vptr bp po, .Vptr stack 0, .Vlong 32]) hf (by rfl)]
  rfl

private theorem returned (m mf : Mem) (stack : Block) (t : TempEnv) (ok : Bool)
    (hv : t.get _t'3 = some (Val.ofBool ok))
    (hfree : Mem.free m stack 0 32 = some mf) :
    advance ge 1 (.State f retStmt .Kstop (env stack) t m) =
      some (.Returnstate (Val.ofBool ok) .Kstop mf) := by
  have h : Mem.freeList m (blocksOfEnv ge.genv_cenv (env stack)) = some mf := by
    change Mem.freeList m [(stack, 0, 32)] = _
    simp [Mem.freeList, hfree]
  have cast : Cop.semCast (Val.ofBool ok) tint tbool m = some (Val.ofBool ok) := by
    cases ok <;> rfl
  have step : doStep ge (.State f retStmt .Kstop (env stack) t m) =
      some (E0, .Returnstate (Val.ofBool ok) .Kstop mf) := by
    change doStep ge (.State f (.Sreturn (some (.Etempvar _t'3 tint))) .Kstop (env stack) t m) = _
    simp only [doStep, doEvalExpr, typeof, hv, show f.fn_return = tbool from rfl, cast, h]
    rfl
  rw [advance, step]
  rfl

private theorem rejectedName (m mf : Mem) (stack bn bp : Block) (no po : Ptrofs)
    (hfree : Mem.free m stack 0 32 = some mf) :
    advance ge 9 (.Returnstate (Val.ofBool false)
      (nameCont stack (.Vptr bn no) (.Vptr bp po)) m) =
      some (.Returnstate (Val.ofBool false) .Kstop mf) := by
  have path : advance ge 8 (.Returnstate (Val.ofBool false)
      (nameCont stack (.Vptr bn no) (.Vptr bp po)) m) =
      some (.State f retStmt .Kstop (env stack)
        ((temps (.Vptr bn no) (.Vptr bp po)
          |>.set _t'1 (Val.ofBool false) |>.set _t'2 (Val.ofBool false))
          |>.set _t'3 (Val.ofBool false)) m) := by rfl
  change advance ge (1 + 8) _ = _
  rw [advance_add _ 8 1 _ _ path]
  exact returned m mf stack _ false (PTree.gss _ _ _) hfree

private theorem finishDecode (m mf : Mem) (stack bn bp : Block) (no po : Ptrofs)
    (ok : Bool) (hfree : Mem.free m stack 0 32 = some mf) :
    advance ge 5 (.Returnstate (if ok then .Vint 0 else .Vint (-22))
      (decodeCont stack (.Vptr bn no) (.Vptr bp po)) m) =
      some (.Returnstate (Val.ofBool ok) .Kstop mf) := by
  let t := temps (.Vptr bn no) (.Vptr bp po)
    |>.set _t'1 (Val.ofBool true) |>.set _t'2 (Val.ofBool true)
  have path : advance ge 4 (.Returnstate (if ok then .Vint 0 else .Vint (-22))
      (decodeCont stack (.Vptr bn no) (.Vptr bp po)) m) =
      some (.State f retStmt .Kstop (env stack)
        ((t.set _t'4 (if ok then .Vint 0 else .Vint (-22))).set _t'3 (Val.ofBool ok)) m) := by
    cases ok <;> rfl
  change advance ge (1 + 4) _ = _
  rw [advance_add _ 4 1 _ _ path]
  exact returned m mf stack _ ok (PTree.gss _ _ _) hfree

private theorem hexDigit_eq (b : UInt8) : hexDigit b = isHex b.toNat := by
  have h : ∀ n : Fin 256, hexDigit (UInt8.ofNat n.val) = isHex n.val := by decide
  simpa using h ⟨b.toNat, b.toNat_lt⟩

private theorem memberModel (name payload : List UInt8) (hlen : payload.length < sizeMax) :
    memberValid name payload =
      (Shirudo.Events.nameValid name && (decode (payload.map UInt8.toNat) 32).isSome) := by
  simp only [memberValid, Bool.and_assoc]
  apply congrArg (fun v => Shirudo.Events.nameValid name && v)
  apply Bool.eq_iff_iff.mpr
  have spec := (decode_spec (payload.map UInt8.toNat) 32 (by simpa using hlen)).1
  simp only [Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true, hexDigit_eq,
    Option.isSome_iff_ne_none, spec, List.length_map, List.mem_map, Nat.reduceMul]
  constructor
  · rintro ⟨h, hm⟩
    exact ⟨h, fun _ ⟨b, hb, e⟩ => e ▸ hm b hb⟩
  · rintro ⟨h, hm⟩
    exact ⟨h, fun b hb => hm b.toNat ⟨b, hb, rfl⟩⟩

def NameContract (ge : CGenv) : Prop :=
  ∀ m b ofs name, CStringAt m b (Ptrofs.unsigned ofs) name →
    externalCall nameCheck ge.genv_genv.toSenv [.Vptr b ofs] m E0
      (Val.ofBool (Shirudo.Events.nameValid name)) m

/-- A caller-owned block keeps its bytes and permissions across a call. -/
structure BlockFrame (before after : Mem) (b : Block) : Prop where
  contents : PMap.get b after.contents = PMap.get b before.contents
  perm : ∀ ofs k p, after.perm b ofs k p = before.perm b ofs k p

theorem BlockFrame.trans {m₁ m₂ m₃ : Mem} {b : Block}
    (h₁ : BlockFrame m₁ m₂ b) (h₂ : BlockFrame m₂ m₃ b) :
    BlockFrame m₁ m₃ b :=
  ⟨h₂.contents.trans h₁.contents, fun ofs k p => (h₂.perm ofs k p).trans (h₁.perm ofs k p)⟩

theorem BlockFrame.load {m m' : Mem} {b : Block} (h : BlockFrame m m' b)
    (chunk : Chunk) (ofs : CC.Z) :
    Mem.load chunk m' b ofs = Mem.load chunk m b ofs := by
  unfold Mem.load
  rw [Mem.validAccess_congr (fun o => h.perm o .Cur .Readable), h.contents]

theorem BlockFrame.loadbytes {m m' : Mem} {b : Block} (h : BlockFrame m m' b)
    (ofs len : CC.Z) :
    Mem.loadbytes m' b ofs len = Mem.loadbytes m b ofs len := by
  unfold Mem.loadbytes
  rw [Mem.rangePerm_congr (fun o => h.perm o .Cur .Readable), h.contents]

def DecodeContract (ge : CGenv) : Prop :=
  ∀ m b ofs payload stack, b ≠ stack →
    CStringAt m b (Ptrofs.unsigned ofs) payload →
    Mem.rangePerm m stack 0 32 .Cur .Freeable = true →
    let ok := (decode (payload.map UInt8.toNat) 32).isSome
    ∃ md, md.access = m.access ∧
      (∀ other, other ≠ stack → PMap.get other md.contents = PMap.get other m.contents) ∧
      externalCall decodeHex ge.genv_genv.toSenv [.Vptr b ofs, .Vptr stack 0, .Vlong 32]
        m E0 (if ok then .Vint 0 else .Vint (-22)) md

private theorem callerFrame (m md : Mem)
    (hc : ∀ other, other ≠ m.nextblock →
      PMap.get other md.contents = PMap.get other (Mem.alloc m 0 32).1.contents)
    (hp : md.access = (Mem.alloc m 0 32).1.access) :
    ∀ b, b ≠ m.nextblock → BlockFrame m (Mem.uncheckedFree md m.nextblock 0 32) b := by
  intro b hb
  constructor
  · rw [Mem.uncheckedFree_contents, hc b hb, Mem.alloc_contents, PMap.gso _ _ _ _ (Ne.symm hb)]
  · intro ofs k p
    rw [Mem.perm_free_other md m.nextblock 0 32 b hb,
      show md.perm b ofs k p = (Mem.alloc m 0 32).1.perm b ofs k p from
        by unfold Mem.perm; rw [hp],
      Mem.perm_alloc_other m 0 32 b hb]

private theorem cstringAlloc (m : Mem) (b : Block) (ofs : Ptrofs) (xs : List UInt8)
    (str : CStringAt m b (Ptrofs.unsigned ofs) xs) :
    b ≠ m.nextblock ∧ CStringAt (Mem.alloc m 0 32).1 b (Ptrofs.unsigned ofs) xs := by
  have hne := existing_block_of_load str.2 (by omega)
  exact ⟨hne, str.1, (loadbytes_alloc_other m 0 32 _ _ b hne).trans str.2⟩

/-- The eventlog's member predicate with the separate name and hex decoder
calls modeled by their existing Lean specifications. -/
theorem upatch_member_valid_refines (m : Mem) (bn bp : Block) (no po : Ptrofs)
    (name payload : List UInt8)
    (hn : CStringAt m bn (Ptrofs.unsigned no) name)
    (hp : CStringAt m bp (Ptrofs.unsigned po) payload) (hlen : payload.length < sizeMax)
    (links : Links ge) (hName : NameContract ge) (hDecode : DecodeContract ge) :
    ∃ mf, Run ge (start m (.Vptr bn no) (.Vptr bp po))
      (.Returnstate (Val.ofBool (memberValid name payload)) .Kstop mf) ∧
      (∀ b, b ≠ m.nextblock → BlockFrame m mf b) := by
  let stack := m.nextblock
  let ma := (Mem.alloc m 0 32).1
  have ⟨_, hna⟩ := cstringAlloc m bn no name hn
  have ⟨hbp, hpa⟩ := cstringAlloc m bp po payload hp
  have hc : Mem.rangePerm ma stack 0 32 .Cur .Freeable = true :=
    Mem.rangePerm_intro _ _ _ _ _ _ (fun o lo hi => Mem.perm_alloc_same m 0 32 o .Cur lo hi)
  have eName : Run ge (.Callstate nameFd [.Vptr bn no]
        (nameCont stack (.Vptr bn no) (.Vptr bp po)) ma)
      (.Returnstate (Val.ofBool (Shirudo.Events.nameValid name))
        (nameCont stack (.Vptr bn no) (.Vptr bp po)) ma) := Steps.one (Step.external_function _ _ _ _ _ _ _ _ _ _
    (hName ma bn no name hna))
  rw [memberModel name payload hlen]
  cases he : Shirudo.Events.nameValid name with
  | false =>
    rw [he] at eName
    exact ⟨_, (advance_sound (enter links m bn bp no po)).trans (eName.trans
      (advance_sound (rejectedName ma _ stack bn bp no po (Mem.free_isSome hc)))),
      callerFrame m ma (fun _ _ => rfl) rfl⟩
  | true =>
    rw [he] at eName
    have hptr : Mem.weakValidPointer ma bp (Ptrofs.unsigned po) = true := by
      have hvalid := cstring_valid_pointer hpa 0 (Nat.zero_le _)
      have hv : Mem.validPointer ma bp (Ptrofs.unsigned po) = true := by simpa using hvalid
      simp [Mem.weakValidPointer, hv]
    obtain ⟨md, haccess, hcontents, hext⟩ := hDecode ma bp po payload stack hbp hpa hc
    have hcd : Mem.rangePerm md stack 0 32 .Cur .Freeable = true := by
      apply Mem.rangePerm_intro
      intro o lo hi
      unfold Mem.perm
      rw [haccess]
      exact Mem.rangePerm_perm ma stack 0 32 .Cur .Freeable hc o lo hi
    have eDecode : Run ge (.Callstate decodeFd [.Vptr bp po, .Vptr stack 0, .Vlong 32]
          (decodeCont stack (.Vptr bn no) (.Vptr bp po)) ma)
        (.Returnstate (if (decode (payload.map UInt8.toNat) 32).isSome then .Vint 0 else .Vint (-22))
          (decodeCont stack (.Vptr bn no) (.Vptr bp po)) md) := Steps.one (Step.external_function _ _ _ _ _ _ _ _ _ _ hext)
    exact ⟨_, (advance_sound (enter links m bn bp no po)).trans (eName.trans
      ((advance_sound (nextDecode links ma stack bn bp no po hptr)).trans (eDecode.trans
        (advance_sound (finishDecode md _ stack bn bp no po _ (Mem.free_isSome hcd)))))),
      callerFrame m md hcontents haccess⟩

#print axioms upatch_member_valid_refines

end MemberProof
