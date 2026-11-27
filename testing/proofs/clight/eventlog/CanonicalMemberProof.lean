-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import MemberProof
import eventlog_line

open CC ShirudoClight Eventlog_line
open CC.Integers (Ptrofs)
open Shirudo.EventlogRecord MemberProof

namespace CanonicalMemberProof

set_option maxRecDepth 8192
set_option maxHeartbeats 4000000

abbrev f := f_upatches_member
abbrev ctxTy := Ty.Tstruct _upatches_ctx noattr
abbrev strTy := tptr tuchar
abbrev args := [tptr ctxTy, tint]
abbrev cbArgs := [tint, strTy, strTy, tptr tvoid]
abbrev cbTy := Ty.Tfunction cbArgs tint cc_default
private abbrev localTy := tarray tuchar 32
private abbrev encodeHex := ExtFun.EF_external "hex_encode"
  (mksignature [.Xptr, .Xlong, .Xptr] .Xvoid cc_default)
private abbrev encodeFd := FunDef.External encodeHex [strTy, tulong, strTy] tvoid cc_default
abbrev Run (ge : CGenv) := Steps (SStep ge (FunctionEntry2 ge))
abbrev Layout (ge : CGenv) := ∀ id b ofs, lvalOfField ge ctxTy id (.Vptr b ofs) =
  lvalOfField prog.globalenv ctxTy id (.Vptr b ofs)

structure Links (ge : CGenv) : Prop where
  name : FunctionSymbol ge _upatch_name_valid nameFd
  decode : FunctionSymbol ge _hex_decode decodeFd
  encode : FunctionSymbol ge _hex_encode encodeFd

/-- The dispatch consumes the decoded bytes after a successful call. -/
def DecodeBytesContract (ge : CGenv) : Prop :=
  ∀ m b ofs payload stack, b ≠ stack →
    CStringAt m b (Ptrofs.unsigned ofs) payload →
    Mem.rangePerm m stack 0 32 .Cur .Freeable = true →
    let ok := (Shirudo.Hex.decode (payload.map UInt8.toNat) 32).isSome
    ∃ md, md.access = m.access ∧
      (∀ other, other ≠ stack → PMap.get other md.contents = PMap.get other m.contents) ∧
      externalCall decodeHex ge.genv_genv.toSenv [.Vptr b ofs, .Vptr stack 0, .Vlong 32]
        m E0 (if ok then .Vint 0 else .Vint (-22)) md ∧
      ∀ bytes, Shirudo.Hex.decode (payload.map UInt8.toNat) 32 = some bytes →
        Mem.loadbytes md stack 0 32 = some (memBytes (bytes.map UInt8.ofNat))

def EncodeContract (ge : CGenv) : Prop :=
  ∀ m m' stack b ofs bytes, bytes.length = 32 → (∀ x ∈ bytes, x < 256) →
    Mem.loadbytes m stack 0 32 = some (memBytes (bytes.map UInt8.ofNat)) →
    Mem.storebytes m b (Ptrofs.unsigned ofs)
      (memBytes ((Shirudo.Hex.encode bytes).map UInt8.ofNat ++ [0])) = some m' →
    externalCall encodeHex ge.genv_genv.toSenv [.Vptr stack 0, .Vlong 32, .Vptr b ofs]
      m E0 .Vundef m'

structure Location where
  block : Block
  offset : Ptrofs

abbrev Location.ptr (a : Location) : Val := .Vptr a.block a.offset
abbrev Location.at (a : Location) (delta : CC.Z) := Ptrofs.add a.offset (Ptrofs.repr delta)
abbrev Location.name (a : Location) := a.at 16
abbrev Location.payload (a : Location) := a.at 273
abbrev Location.cb (a : Location) (event : CC.Integers.Int) (ctx : Val) : List Val :=
  [.Vint event, .Vptr a.block a.name, .Vptr a.block a.payload, ctx]

structure Input (a : Location) (m : Mem) (name payload : Str) : Prop where
  nameAt : CStringAt m a.block (Ptrofs.unsigned a.name) name
  payloadAt : CStringAt m a.block (Ptrofs.unsigned a.payload) payload
  nameBound : name.length < 257
  payloadBound : payload.length < 65
  contextOffset : Ptrofs.unsigned (a.at 8) = (Ptrofs.unsigned a.offset : _root_.Int) + 8
  nameOffset : Ptrofs.unsigned a.name = (Ptrofs.unsigned a.offset : _root_.Int) + 16
  payloadOffset : Ptrofs.unsigned a.payload = (Ptrofs.unsigned a.offset : _root_.Int) + 273
  writePayload : Mem.rangePerm m a.block (Ptrofs.unsigned a.payload)
    (Ptrofs.unsigned a.payload + 65) .Cur .Writable = true

def start (a : Location) (event : CC.Integers.Int) (m : Mem) : State :=
  .Callstate (.Internal f) [a.ptr, .Vint event] .Kstop m

private def left : Stmt → Stmt
  | .Ssequence s _ => s
  | _ => .Sskip

private def right : Stmt → Stmt
  | .Ssequence _ s => s
  | _ => .Sskip

private abbrev finish := right f.fn_body
private abbrev invalidTest := right (left f.fn_body)
private abbrev validation := left (left f.fn_body)
private abbrev nameTest := right validation
private abbrev afterDecode := match nameTest with
  | .Sifthenelse _ _ s => right s
  | _ => .Sskip
private abbrev kValidate := Cont.Kseq invalidTest (.Kseq finish .Kstop)
private abbrev kName := Cont.Kseq nameTest kValidate
private abbrev kDecode := Cont.Kseq afterDecode kValidate
private abbrev kEncode := Cont.Kseq (right finish) .Kstop
private abbrev kCallback := Cont.Kseq (right (right finish)) .Kstop

private def env (stack : Block) : Env := emptyEnv.set _payload (stack, localTy)
private def temps (a : Location) (event : CC.Integers.Int) : TempEnv :=
  createUndefTemps f.fn_temps |>.set _u a.ptr |>.set _event (.Vint event)

private abbrev nameRegs (a : Location) (event : CC.Integers.Int) :=
  (temps a event).set _t'1 (Val.ofBool true)
private abbrev passedRegs (a : Location) (event : CC.Integers.Int) :=
  (nameRegs a event).set _t'3 (.Vint 0) |>.set _t'2 (Val.ofBool false)

def beforeCallback (a : Location) (event : CC.Integers.Int)
    (stack : Block) (cb ctx : Val) : Cont :=
  .Kcall (some _t'4) f (env stack)
    ((passedRegs a event).set _t'5 cb |>.set _t'6 ctx) kCallback

variable {ge : CGenv}

private abbrev field (id : Ident) (ty : Ty) :=
  Expr.Efield (.Ederef (.Etempvar _u (tptr ctxTy)) ctxTy) id ty

private theorem fieldVal (layout : Layout ge) (a : Location) (e : Env) (t : TempEnv)
    (m : Mem) (id : Ident) (ty : Ty) (hu : t.get _u = some a.ptr) :
    doEvalExpr ge e t m (field id ty) =
      match lvalOfField prog.globalenv ctxTy id a.ptr with
      | some (loc, pos, bf) => doDerefLoc ty m loc pos bf
      | none => none := by
  simp only [doEvalExpr, hu]
  change (match lvalOfField ge ctxTy id a.ptr with
    | some (loc, pos, bf) => doDerefLoc ty m loc pos bf
    | none => none) = _
  rw [layout]

private theorem toName (layout : Layout ge) (links : Links ge) (a : Location)
    (event : CC.Integers.Int) (m : Mem) :
    Run ge (start a event m) (.Callstate nameFd [.Vptr a.block a.name]
      (.Kcall (some _t'1) f (env m.nextblock) (temps a event) kName) (Mem.alloc m 0 32).1) := by
  let e := env m.nextblock
  let t := temps a event
  let ma := (Mem.alloc m 0 32).1
  let target := Expr.Evar _upatch_name_valid (.Tfunction [strTy] tbool cc_default)
  let arg := field _name (tarray tuchar 257)
  have pre : advance ge 4 (start a event m) =
      some (.State f (.Scall (some _t'1) target [arg]) kName e t ma) := rfl
  obtain ⟨_, value, found⟩ := links.name.eval e t ma (by rfl) [strTy] tbool cc_default
  have hn : doEvalExpr ge e t ma arg = some (.Vptr a.block a.name) :=
    fieldVal layout a e t ma _ _ rfl
  have av : doEvalExprlist ge e t ma [arg] [strTy] = some [.Vptr a.block a.name] := by
    simp only [doEvalExprlist, hn]
    rfl
  exact (advance_sound pre).trans (Steps.one (doStep_sound _ _ _ _
    (callStep (by rfl) value av found rfl)))

private theorem toDecode (layout : Layout ge) (links : Links ge) (a : Location)
    (event : CC.Integers.Int) (stack : Block) (m : Mem) :
    Run ge (.Returnstate (Val.ofBool true)
      (.Kcall (some _t'1) f (env stack) (temps a event) kName) m)
      (.Callstate decodeFd [.Vptr a.block a.payload, .Vptr stack 0, .Vlong 32]
        (.Kcall (some _t'3) f (env stack) (nameRegs a event) kDecode) m) := by
  let e := env stack
  let t := nameRegs a event
  let target := Expr.Evar _hex_decode (.Tfunction [strTy, strTy, tulong] tint cc_default)
  let arg := field _payload_hex (tarray tuchar 65)
  let args := [arg, .Evar _payload localTy, .Esizeof localTy tulong]
  have pre : advance ge 4 (.Returnstate (Val.ofBool true)
      (.Kcall (some _t'1) f e (temps a event) kName) m) =
      some (.State f (.Scall (some _t'3) target args) kDecode e t m) := rfl
  obtain ⟨_, value, found⟩ := links.decode.eval e t m (by rfl)
    [strTy, strTy, tulong] tint cc_default
  have hp : doEvalExpr ge e t m arg = some (.Vptr a.block a.payload) :=
    fieldVal layout a e t m _ _ rfl
  have av : doEvalExprlist ge e t m args [strTy, strTy, tulong] =
      some [.Vptr a.block a.payload, .Vptr stack 0, .Vlong 32] := by
    simp only [args, doEvalExprlist, hp]
    rfl
  exact (advance_sound pre).trans (Steps.one (doStep_sound _ _ _ _
    (callStep (by rfl) value av found rfl)))

private theorem toEncode (layout : Layout ge) (links : Links ge) (a : Location)
    (event : CC.Integers.Int) (stack : Block) (m : Mem) :
    Run ge (.Returnstate (.Vint 0)
      (.Kcall (some _t'3) f (env stack) (nameRegs a event) kDecode) m)
      (.Callstate encodeFd [.Vptr stack 0, .Vlong 32, .Vptr a.block a.payload]
        (.Kcall none f (env stack) (passedRegs a event) kEncode) m) := by
  let e := env stack
  let t := passedRegs a event
  let target := Expr.Evar _hex_encode (.Tfunction [strTy, tulong, strTy] tvoid cc_default)
  let arg := field _payload_hex (tarray tuchar 65)
  let args := [Expr.Evar _payload localTy, .Esizeof localTy tulong, arg]
  have pre : advance ge 7 (.Returnstate (.Vint 0)
      (.Kcall (some _t'3) f e (nameRegs a event) kDecode) m) =
      some (.State f (.Scall none target args) kEncode e t m) := rfl
  obtain ⟨_, value, found⟩ := links.encode.eval e t m (by rfl)
    [strTy, tulong, strTy] tvoid cc_default
  have hp : doEvalExpr ge e t m arg = some (.Vptr a.block a.payload) :=
    fieldVal layout a e t m _ _ rfl
  have av : doEvalExprlist ge e t m args [strTy, tulong, strTy] =
      some [.Vptr stack 0, .Vlong 32, .Vptr a.block a.payload] := by
    simp only [args, doEvalExprlist, hp]
    rfl
  exact (advance_sound pre).trans (Steps.one (doStep_sound _ _ _ _
    (callStep (by rfl) value av found rfl)))

private theorem freeFrame (m : Mem) (stack : Block)
    (h : Mem.rangePerm m stack 0 32 .Cur .Freeable = true) :
    Mem.freeList m (blocksOfEnv ge.genv_cenv (env stack)) =
      some (Mem.uncheckedFree m stack 0 32) := by
  change Mem.freeList m [(stack, 0, 32)] = _
  simp [Mem.freeList, Mem.free, h]

private theorem returnInt (s : Stmt) (k : Cont) (t : TempEnv) (m : Mem)
    (stack : Block) (code : CC.Integers.Int) (expr : Expr)
    (stmt : s = .Sreturn (some expr)) (he : doEvalExpr ge (env stack) t m expr = some (.Vint code))
    (cast : Cop.semCast (.Vint code) (typeof expr) tint m = some (.Vint code))
    (tail : callCont k = .Kstop)
    (h : Mem.rangePerm m stack 0 32 .Cur .Freeable = true) :
    Run ge (.State f s k (env stack) t m) (.Returnstate (.Vint code) .Kstop
      (Mem.uncheckedFree m stack 0 32)) := by
  apply Steps.one
  apply doStep_sound
  rw [stmt, doStep, he]
  simp only [show f.fn_return = tint from rfl, cast, freeFrame m stack h, tail]

theorem afterCallback (a : Location) (event : CC.Integers.Int) (stack : Block)
    (cb ctx : Val) (m : Mem) (code : CC.Integers.Int)
    (h : Mem.rangePerm m stack 0 32 .Cur .Freeable = true) :
    Run ge (.Returnstate (.Vint code) (beforeCallback a event stack cb ctx) m)
      (.Returnstate (.Vint code) .Kstop (Mem.uncheckedFree m stack 0 32)) := by
  have pre : advance ge 2 (.Returnstate (.Vint code) (beforeCallback a event stack cb ctx) m) =
      some (.State f (right (right finish)) .Kstop (env stack)
        ((passedRegs a event).set _t'5 cb |>.set _t'6 ctx |>.set _t'4 (.Vint code)) m) := rfl
  exact (advance_sound pre).trans (returnInt _ _ _ _ _ code (.Etempvar _t'4 tint)
    rfl rfl rfl rfl h)

private theorem rejectedName (a : Location) (event : CC.Integers.Int) (stack : Block) (m : Mem)
    (h : Mem.rangePerm m stack 0 32 .Cur .Freeable = true) :
    Run ge (.Returnstate (Val.ofBool false)
      (.Kcall (some _t'1) f (env stack) (temps a event) kName) m)
      (.Returnstate (.Vint (-22)) .Kstop (Mem.uncheckedFree m stack 0 32)) := by
  let t := (temps a event).set _t'1 (Val.ofBool false) |>.set _t'2 (.Vint 1)
  let invalid := Expr.Eunop .Oneg (.Econst_int 22 tint) tint
  have pre : advance ge 6 (.Returnstate (Val.ofBool false)
      (.Kcall (some _t'1) f (env stack) (temps a event) kName) m) =
      some (.State f (.Sreturn (some invalid)) (.Kseq finish .Kstop) (env stack) t m) := rfl
  exact (advance_sound pre).trans (returnInt _ _ _ _ _ (-22) invalid rfl rfl rfl rfl h)

private theorem rejectedDecode (a : Location) (event : CC.Integers.Int) (stack : Block) (m : Mem)
    (h : Mem.rangePerm m stack 0 32 .Cur .Freeable = true) :
    Run ge (.Returnstate (.Vint (-22))
      (.Kcall (some _t'3) f (env stack) (nameRegs a event) kDecode) m)
      (.Returnstate (.Vint (-22)) .Kstop (Mem.uncheckedFree m stack 0 32)) := by
  let t := (nameRegs a event).set _t'3 (.Vint (-22)) |>.set _t'2 (Val.ofBool true)
  let invalid := Expr.Eunop .Oneg (.Econst_int 22 tint) tint
  have pre : advance ge 5 (.Returnstate (.Vint (-22))
      (.Kcall (some _t'3) f (env stack) (nameRegs a event) kDecode) m) =
      some (.State f (.Sreturn (some invalid)) (.Kseq finish .Kstop) (env stack) t m) := rfl
  exact (advance_sound pre).trans (returnInt _ _ _ _ _ (-22) invalid rfl rfl rfl rfl h)

private theorem toCallback (layout : Layout ge) (a : Location) (event : CC.Integers.Int)
    (stack : Block) (m : Mem) (cb ctx : Val) (fn : FunDef)
    (hcb : Mem.load Mptr m a.block (Ptrofs.unsigned a.offset) = some cb)
    (hctx : Mem.load Mptr m a.block (Ptrofs.unsigned (a.at 8)) = some ctx)
    (hctxValue : (∃ w, ctx = .Vlong w) ∨ (∃ b o, ctx = .Vptr b o))
    (found : Genv.findFunct ge.genv_genv cb = some fn) (sig : typeOfFundef fn = cbTy) :
    Run ge (.Returnstate .Vundef (.Kcall none f (env stack) (passedRegs a event) kEncode) m)
      (.Callstate fn (a.cb event ctx) (beforeCallback a event stack cb ctx) m) := by
  let e := env stack
  let t := passedRegs a event
  let t₁ := t.set _t'5 cb
  let t₂ := t₁.set _t'6 ctx
  let cbExpr := field _cb (tptr cbTy)
  let ctxExpr := field _ctx (tptr tvoid)
  let k₁ := Cont.Kseq (right (left (right finish))) kCallback
  let k₂ := Cont.Kseq (right (right (left (right finish)))) kCallback
  have pre : advance ge 4 (.Returnstate .Vundef (.Kcall none f e t kEncode) m) =
      some (.State f (.Sset _t'5 cbExpr) k₁ e t m) := rfl
  have evCb : doEvalExpr ge e t m cbExpr = some cb := by
    have h := fieldVal layout a e t m _cb (tptr cbTy) rfl
    change _ = Mem.load Mptr m a.block (Ptrofs.unsigned (a.at 0)) at h
    rw [show a.at 0 = a.offset from BitVec.add_zero _] at h
    exact h.trans hcb
  have setCb : doStep ge (.State f (.Sset _t'5 cbExpr) k₁ e t m) =
      some (E0, .State f .Sskip k₁ e t₁ m) := by rw [doStep, evCb]
  have middle : advance ge 2 (.State f .Sskip k₁ e t₁ m) =
      some (.State f (.Sset _t'6 ctxExpr) k₂ e t₁ m) := rfl
  have evCtx : doEvalExpr ge e t₁ m ctxExpr = some ctx :=
    (fieldVal layout a e t₁ m _ _ rfl).trans hctx
  have setCtx : doStep ge (.State f (.Sset _t'6 ctxExpr) k₂ e t₁ m) =
      some (E0, .State f .Sskip k₂ e t₂ m) := by rw [doStep, evCtx]
  let target := Expr.Etempvar _t'5 (tptr cbTy)
  let args := [Expr.Etempvar _event tint, field _name (tarray tuchar 257),
    field _payload_hex (tarray tuchar 65), .Etempvar _t'6 (tptr tvoid)]
  have endPrep : advance ge 1 (.State f .Sskip k₂ e t₂ m) =
      some (.State f (.Scall (some _t'4) target args) kCallback e t₂ m) := rfl
  have hn (data : Val) : doEvalExpr ge e (t₁.set _t'6 data) m (field _name (tarray tuchar 257)) =
      some (.Vptr a.block a.name) := fieldVal layout a e _ m _ _ rfl
  have hp (data : Val) : doEvalExpr ge e (t₁.set _t'6 data) m (field _payload_hex (tarray tuchar 65)) =
      some (.Vptr a.block a.payload) := fieldVal layout a e _ m _ _ rfl
  have av : doEvalExprlist ge e t₂ m args cbArgs = some (a.cb event ctx) := by
    rcases hctxValue with ⟨w, eq⟩ | ⟨b, o, eq⟩
    · simp only [t₂, eq, args, doEvalExprlist, hn, hp]
      rfl
    · simp only [t₂, eq, args, doEvalExprlist, hn, hp]
      rfl
  exact (advance_sound pre).trans ((Steps.one (doStep_sound _ _ _ _ setCb)).trans
    ((advance_sound middle).trans ((Steps.one (doStep_sound _ _ _ _ setCtx)).trans
      ((advance_sound endPrep).trans (Steps.one (doStep_sound _ _ _ _
        (callStep (by rfl) rfl av found sig)))))))

/-- The encoder changes exactly the payload buffer in the caller's block.
The only other block changed is the member's fresh local digest. -/
structure Frame (a : Location) (before after : Mem) : Prop where
  perm : ∀ b, b ≠ before.nextblock → ∀ o k p, after.perm b o k p = before.perm b o k p
  other : ∀ b, b ≠ before.nextblock → b ≠ a.block → BlockFrame before after b
  outsidePayload : ∀ (o n : _root_.Int),
    o + n ≤ Ptrofs.unsigned a.payload ∨ Ptrofs.unsigned a.payload + 65 ≤ o →
    Mem.loadbytes after a.block o n = Mem.loadbytes before a.block o n

private theorem rangeEncoded {a : Location} {m md : Mem} (h : Mem.rangePerm m a.block
    (Ptrofs.unsigned a.payload) (Ptrofs.unsigned a.payload + 65) .Cur .Writable = true)
    (perm : ∀ o p, md.perm a.block o .Cur p = m.perm a.block o .Cur p) :
    Mem.rangePerm md a.block (Ptrofs.unsigned a.payload)
      (Ptrofs.unsigned a.payload + 65) .Cur .Writable = true :=
  (Mem.rangePerm_congr (fun o => perm o .Writable)).trans h

private theorem storeFrame (a : Location) (m md encoded : Mem) (xs : List MemVal)
    (hne : a.block ≠ m.nextblock)
    (hc : ∀ b, b ≠ m.nextblock → PMap.get b md.contents = PMap.get b (Mem.alloc m 0 32).1.contents)
    (ha : md.access = (Mem.alloc m 0 32).1.access)
    (length : xs.length = 65)
    (store : Mem.storebytes md a.block (Ptrofs.unsigned a.payload) xs = some encoded) :
    Frame a m encoded := by
  have perm b (hb : b ≠ m.nextblock) o k p : encoded.perm b o k p = m.perm b o k p := by
    rw [Mem.perm_storebytes store]
    exact (show md.perm b o k p = (Mem.alloc m 0 32).1.perm b o k p by unfold Mem.perm; rw [ha]).trans
      (Mem.perm_alloc_other m 0 32 b hb o k p)
  have contents b (hb : b ≠ m.nextblock) : PMap.get b md.contents = PMap.get b m.contents := by
    rw [hc b hb, Mem.alloc_contents, PMap.gso _ _ _ _ (Ne.symm hb)]
  refine ⟨perm, fun b hb ho => ⟨?_, perm b hb⟩, ?_⟩
  · rw [Mem.storebytes_contents store, PMap.gso _ _ _ _ (Ne.symm ho), contents b hb]
  · intro o n hp
    unfold Mem.loadbytes
    rw [Mem.rangePerm_congr (fun x => perm a.block hne x .Cur .Readable),
      Mem.storebytes_contents store, PMap.gss, contents a.block hne]
    by_cases hn : 0 ≤ n
    · have eq : (n.toNat : _root_.Int) = n := Int.toNat_of_nonneg hn
      rw [Mem.getN_setN_outside _ _ _ _ _ (by
        rw [eq, length]
        exact hp)]
    · rw [show n.toNat = 0 from Int.toNat_eq_zero.mpr (by omega)]
      rfl

private theorem storedCString (a : Location) (m m' : Mem) (payload : Str)
    (hlen : payload.length = 64) (hzero : 0 ∉ payload)
    (write : Mem.rangePerm m a.block (Ptrofs.unsigned a.payload)
      (Ptrofs.unsigned a.payload + 65) .Cur .Writable = true)
    (store : Mem.storebytes m a.block (Ptrofs.unsigned a.payload)
      (memBytes (payload ++ [0])) = some m') :
    CStringAt m' a.block (Ptrofs.unsigned a.payload) payload := by
  refine ⟨hzero, ?_⟩
  have len : (memBytes (payload ++ [0])).length = 65 := by simp [memBytes, hlen]
  have readable : Mem.rangePerm m' a.block (Ptrofs.unsigned a.payload)
      (Ptrofs.unsigned a.payload + 65) .Cur .Readable = true := by
    rw [storebytes_preserves_permissions store]
    apply Mem.rangePerm_intro
    intro o lo hi
    exact Mem.perm_implies (Mem.rangePerm_perm _ _ _ _ _ _ write o lo hi) (by decide)
  simpa only [len, hlen, Nat.reduceAdd, show ((65 : Nat) : CC.Z) = 65 from rfl] using
    Mem.loadbytes_storebytes_same store (by simpa only [len, show ((65 : Nat) : CC.Z) = 65 from rfl] using readable)

theorem Frame.loadPrefix {a : Location} {m m' : Mem} (frame : Frame a m m')
    (hne : a.block ≠ m.nextblock) (chunk : Chunk) (ofs : CC.Z)
    (bound : ofs + sizeChunk chunk ≤ Ptrofs.unsigned a.payload) :
    Mem.load chunk m' a.block ofs = Mem.load chunk m a.block ofs := by
  unfold Mem.load
  rw [Mem.validAccess_congr (fun o => frame.perm a.block hne o .Cur .Readable)]
  split
  next valid =>
    have h := frame.outsidePayload ofs (sizeChunk chunk) (.inl bound)
    unfold Mem.loadbytes at h
    simp only [Mem.rangePerm_congr (fun o => frame.perm a.block hne o .Cur .Readable)] at h
    simp only [Mem.validAccess, Bool.and_eq_true] at valid
    have hr := valid.1
    simp only [hr, ite_true, Option.some.injEq] at h
    rw [show (sizeChunk chunk).toNat = sizeChunkNat chunk from by cases chunk <;> rfl] at h
    rw [h]
  next => rfl

/-- Stop at the callback, with the original name and the canonical
payload, or return EINVAL before any caller block changes. -/
theorem prepare (layout : Layout ge) (links : Links ge) (decode : DecodeBytesContract ge)
    (nameCheck : NameContract ge) (encode : EncodeContract ge)
    (a : Location) (event : CC.Integers.Int) (m : Mem) (name payload : Str)
    (input : Input a m name payload)
    (cb ctx : Val) (fn : FunDef)
    (hcb : Mem.load Mptr m a.block (Ptrofs.unsigned a.offset) = some cb)
    (hctx : Mem.load Mptr m a.block (Ptrofs.unsigned (a.at 8)) = some ctx)
    (hctxValue : (∃ w, ctx = .Vlong w) ∨ (∃ b o, ctx = .Vptr b o))
    (found : Genv.findFunct ge.genv_genv cb = some fn) (sig : typeOfFundef fn = cbTy) :
    if memberValid name payload then
      ∃ checked,
        Run ge (start a event m) (.Callstate fn (a.cb event ctx)
          (beforeCallback a event m.nextblock cb ctx) checked) ∧
        Frame a m checked ∧
        CStringAt checked a.block (Ptrofs.unsigned a.name) name ∧
        CStringAt checked a.block (Ptrofs.unsigned a.payload) (canonicalPayload payload) ∧
        Mem.rangePerm checked m.nextblock 0 32 .Cur .Freeable = true
    else
      ∃ final, Run ge (start a event m) (.Returnstate (.Vint (-22)) .Kstop final) ∧
        ∀ b, b ≠ m.nextblock → BlockFrame m final b := by
  let stack := m.nextblock
  let ma := (Mem.alloc m 0 32).1
  let kn := Cont.Kcall (some _t'1) f (env stack) (temps a event) kName
  let kd := Cont.Kcall (some _t'3) f (env stack) (nameRegs a event) kDecode
  let ke := Cont.Kcall none f (env stack) (passedRegs a event) kEncode
  obtain ⟨hne, hn⟩ := cstringAlloc m a.block a.name name input.nameAt
  obtain ⟨_, hp⟩ := cstringAlloc m a.block a.payload payload input.payloadAt
  have live : Mem.rangePerm ma stack 0 32 .Cur .Freeable = true :=
    Mem.rangePerm_intro _ _ _ _ _ _ (fun o lo hi => Mem.perm_alloc_same m 0 32 o .Cur lo hi)
  have names : Run ge (.Callstate nameFd [.Vptr a.block a.name] kn ma)
      (.Returnstate (Val.ofBool (Shirudo.Events.nameValid name)) kn ma) :=
    Steps.one (Step.external_function _ _ _ _ _ _ _ _ _ _ (nameCheck ma a.block a.name name hn))
  have checkedName := (toName layout links a event m).trans names
  have hlen : payload.length < Shirudo.Hex.sizeMax := Nat.lt_trans input.payloadBound (by decide)
  rw [memberModel name payload hlen]
  cases hv : Shirudo.Events.nameValid name
  · rw [hv] at checkedName
    exact ⟨_, checkedName.trans (rejectedName a event stack ma live),
      callerFrame m ma (fun _ _ => rfl) rfl⟩
  · rw [hv] at checkedName
    have atDecode := checkedName.trans (toDecode layout links a event stack ma)
    obtain ⟨md, access, contents, dec, bytesAt⟩ := decode ma a.block a.payload payload stack hne hp live
    have keep b o k p : md.perm b o k p = ma.perm b o k p := by unfold Mem.perm; rw [access]
    have live' : Mem.rangePerm md stack 0 32 .Cur .Freeable = true :=
      (Mem.rangePerm_congr (fun o => keep stack o .Cur .Freeable)).trans live
    cases hd : Shirudo.Hex.decode (payload.map UInt8.toNat) 32 with
    | none =>
      simp only [hd, Option.isSome, Bool.true_and, Bool.false_eq_true, ite_false] at dec ⊢
      have run : Run ge (.Callstate decodeFd [.Vptr a.block a.payload, .Vptr stack 0, .Vlong 32] kd ma)
          (.Returnstate (.Vint (-22)) kd md) :=
        Steps.one (Step.external_function _ _ _ _ _ _ _ _ _ _ dec)
      exact ⟨_, atDecode.trans (run.trans (rejectedDecode a event stack md live')),
        callerFrame m md contents access⟩
    | some bytes =>
      simp only [hd, Option.isSome, Bool.true_and, ite_true] at dec ⊢
      have ranDec : Run ge (.Callstate decodeFd [.Vptr a.block a.payload, .Vptr stack 0, .Vlong 32] kd ma)
          (.Returnstate (.Vint 0) kd md) :=
        Steps.one (Step.external_function _ _ _ _ _ _ _ _ _ _ dec)
      have atEncode := atDecode.trans (ranDec.trans (toEncode layout links a event stack md))
      obtain ⟨length, byteBound, _⟩ :=
        ((Shirudo.Hex.decode_spec (payload.map UInt8.toNat) 32 (by simpa using hlen)).2 bytes hd)
      have canonical : (Shirudo.Hex.encode bytes).map UInt8.ofNat = canonicalPayload payload := by
        rw [canonicalPayload_of_decode (by simpa using hlen) hd]
        simp [canonicalPayload, List.map_map, Function.comp_def]
      have hcLen : (canonicalPayload payload).length = 64 := by
        rw [← canonical, List.length_map, Shirudo.Hex.length_encode, length]
      have hcZero : 0 ∉ canonicalPayload payload := by
        rw [← canonical]
        intro hz
        obtain ⟨c, hc, hcz⟩ := List.mem_map.mp hz
        have lower := Shirudo.Hex.encode_lower bytes byteBound c hc
        have : c < 256 := by unfold Shirudo.Hex.isLowerHex at lower; omega
        have zero : c = 0 := by simpa [UInt8.toNat_ofNat, Nat.mod_eq_of_lt this] using congrArg UInt8.toNat hcz
        subst c
        unfold Shirudo.Hex.isLowerHex at lower
        omega
      have write := rangeEncoded input.writePayload
        (fun o p => (keep a.block o .Cur p).trans (Mem.perm_alloc_other m 0 32 a.block hne o .Cur p))
      have len : (memBytes (canonicalPayload payload ++ [0])).length = 65 := by
        simp [memBytes, hcLen]
      obtain ⟨encoded, store⟩ := Mem.storebytes_isSome (by simpa only [len, show ((65 : Nat) : CC.Z) = 65 from rfl] using write :
        Mem.rangePerm md a.block (Ptrofs.unsigned a.payload)
          (Ptrofs.unsigned a.payload + ((memBytes (canonicalPayload payload ++ [0])).length : CC.Z))
          .Cur .Writable = true)
      have ranEnc : Run ge (.Callstate encodeFd [.Vptr stack 0, .Vlong 32, .Vptr a.block a.payload] ke md)
          (.Returnstate .Vundef ke encoded) :=
        Steps.one (Step.external_function _ _ _ _ _ _ _ _ _ _
          (encode md encoded stack a.block a.payload bytes length byteBound (bytesAt bytes hd)
            (by simpa only [canonical] using store)))
      have frame := storeFrame a m md encoded _ hne contents access len store
      have cb' := (frame.loadPrefix hne Mptr (Ptrofs.unsigned a.offset) (by
        rw [input.payloadOffset]; exact Int.add_le_add_left (by decide : (8 : _root_.Int) ≤ 273) _)).trans hcb
      have ctx' := (frame.loadPrefix hne Mptr (Ptrofs.unsigned (a.at 8)) (by
        rw [input.contextOffset, input.payloadOffset]; change (_ + 8) + 8 ≤ _
        rw [Int.add_assoc]; exact Int.add_le_add_left (by decide : (8 + 8 : _root_.Int) ≤ 273) _)).trans hctx
      have name' : CStringAt encoded a.block (Ptrofs.unsigned a.name) name :=
        ⟨input.nameAt.1, (frame.outsidePayload _ _ (.inl (by
          rw [input.nameOffset, input.payloadOffset, Int.add_assoc]
          exact Int.add_le_add_left (by have h := input.nameBound; omega :
            (16 : _root_.Int) + (name.length + 1 : Nat) ≤ 273) _))).trans input.nameAt.2⟩
      exact ⟨encoded, atEncode.trans (ranEnc.trans
        (toCallback layout a event stack encoded cb ctx fn cb' ctx' hctxValue found sig)), frame, name',
        storedCString a md encoded _ hcLen hcZero write store,
        (storebytes_preserves_permissions store stack 0 32 .Cur .Freeable).trans live'⟩

end CanonicalMemberProof
