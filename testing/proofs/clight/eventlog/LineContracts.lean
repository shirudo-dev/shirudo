-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import LineSetup
import LineModel
import CanonicalMemberProof
import RecordParse
import CallContextSupport

open CC ShirudoClight Eventlog_line
open CC.Integers (Ptrofs)

namespace EventlogLine
open Shirudo.EventlogRecord

abbrev strTy := tptr tuchar
abbrev voidPtr := tptr tvoid
abbrev fieldTy := Ty.Tstruct _json_field noattr
abbrev cbArgs := [tint, strTy, strTy, voidPtr]
abbrev cbTy := Ty.Tfunction cbArgs tint cc_default
abbrev contextTy := Ty.Tstruct _upatches_ctx noattr
abbrev ctxField (id : Ident) (ty : Ty) : Expr :=
  .Efield (.Ederef (.Etempvar _u (tptr contextTy)) contextTy) id ty

abbrev jsonArgs := [strTy, tulong, tptr fieldTy, tulong]
abbrev jsonExt := ExtFun.EF_external "json_parse"
  (mksignature [.Xptr, .Xlong, .Xptr, .Xlong] .Xint cc_default)
abbrev jsonFd := FunDef.External jsonExt jsonArgs tint cc_default
abbrev classExt := ExtFun.EF_external "eventlog_upatch_record_parse"
  (mksignature [.Xptr, .Xptr, .Xptr] .Xbool cc_default)
abbrev classFd := FunDef.External classExt [strTy, tptr tuint, tptr tbool] tbool cc_default
abbrev memberFd := FunDef.Internal f_upatches_member
abbrev memberLocation (a : Args) : CanonicalMemberProof.Location := ⟨a.context, a.offset⟩

def StringAt (m : Mem) (ptr : Val) (s : Str) : Prop :=
  match ptr with
  | .Vptr b o => CStringAt m b (Ptrofs.unsigned o) s
  | _ => False

def NamesAt (m : Mem) (a : Args) (n p : Str) : Prop :=
  StringAt m a.namePtr n ∧ StringAt m a.payloadPtr p

def Live (e : Env) (m : Mem) : Prop :=
  ∃ mf, Mem.freeList m (blocksOfEnv ge.genv_cenv e) = some mf

private def schemaKeys : List (Ident × Str) :=
  [(___stringlit_1, kName), (___stringlit_2, kPayload), (___stringlit_3, kType),
   (___stringlit_4, kSet), (___stringlit_5, kUpatch)]

def SchemaKeysAt (m : Mem) : Prop :=
  ∀ id key, (id, key) ∈ schemaKeys →
    StringAt m (Genv.symbolAddress ge.genv_genv id 0) key

theorem set_entry_linked :
    Genv.findFunct ge.genv_genv setEntryPtr = some (.Internal f_upatches_set_entry) := rfl

private def Owned (a : Args) (e : Env) (b : Block) : Prop :=
  b = a.context ∨ (∃ o, a.input = .Vptr b o) ∨
  (∃ lo hi, (b, lo, hi) ∈ blocksOfEnv ge.genv_cenv e) ∨
  ∃ id key, (id, key) ∈ schemaKeys ∧ Genv.findSymbol ge.genv_genv id = some b

/-- The callback may change its own context and the observation state.
The input, line context, schema keys and stack slots remain protected. -/
def KeepsFrame (a : Args) (e : Env) (m m' : Mem) : Prop :=
  ∀ b, Owned a e b →
    PMap.get b m.contents = PMap.get b m'.contents ∧
    PMap.get b m.access = PMap.get b m'.access

private theorem KeepsFrame.loadbytes {a e m m' b} (frame : KeepsFrame a e m m')
    (owned : Owned a e b) (ofs n : _root_.Int) :
    Mem.loadbytes m b ofs n = Mem.loadbytes m' b ofs n := by
  obtain ⟨contents, access⟩ := frame b owned
  unfold Mem.loadbytes
  have same : ∀ i, Mem.perm m b i .Cur .Readable = Mem.perm m' b i .Cur .Readable := by
    intro i
    unfold Mem.perm
    rw [access]
  rw [Mem.rangePerm_congr same, contents]

theorem SchemaKeysAt.kept {a e m m'} (keys : SchemaKeysAt m)
    (frame : KeepsFrame a e m m') : SchemaKeysAt m' := by
  intro id key hk
  have before := keys id key hk
  unfold Genv.symbolAddress at before ⊢
  cases h : Genv.findSymbol ge.genv_genv id with
  | none =>
    rw [h] at before
    exact False.elim before
  | some b =>
    rw [h] at before
    change CStringAt m b 0 key at before
    change CStringAt m' b 0 key
    exact ⟨before.1, (frame.loadbytes (Or.inr (Or.inr (Or.inr ⟨id, key, hk, h⟩))) _ _).symm.trans before.2⟩

abbrev Decoder := List UInt8 → Option JVal

/-- The raw decoding relation is supplied at the boundary. The input
pointer and length designate exactly the bytes to which it applies. -/
def DecodedAt (decode : Decoder) (a : Args) (m : Mem) (val : JVal) : Prop :=
  ∃ b o bytes, a.input = .Vptr b o ∧ bytes.length = a.len.toNat ∧
    Mem.loadbytes m b (Ptrofs.unsigned o) (a.len.toNat : _root_.Int) = some (memBytes bytes) ∧
    decode bytes = some val

theorem DecodedAt.kept {decode a e m m' val} (h : DecodedAt decode a m val)
    (frame : KeepsFrame a e m m') : DecodedAt decode a m' val := by
  obtain ⟨b, o, bytes, ptr, len, read, value⟩ := h
  exact ⟨b, o, bytes, ptr, len, (frame.loadbytes (Or.inr (Or.inl ⟨o, ptr⟩)) _ _).symm.trans read, value⟩

structure Callback where
  ptr : Val
  fn : FunDef
  data : Val

def CallbackAt (c : Callback) (m : Mem) (a : Args) : Prop :=
  Mem.loadv .Mint64 m (ptrAt a.context a.offset 0) = some c.ptr ∧
  Mem.loadv .Mint64 m (ptrAt a.context a.offset 8) = some c.data ∧
  Cop.semCast c.data voidPtr voidPtr m = some c.data

def CallbackLinked (c : Callback) : Prop :=
  Genv.findFunct ge.genv_genv c.ptr = some c.fn ∧ typeOfFundef c.fn = cbTy

abbrev Observation := Mem → List Shirudo.Measured.Event → Prop

def eventArgs (a : Args) (c : Callback) : Shirudo.Measured.Event → List Val
  | .init => [.Vint 0, null, null, c.data]
  | .load .. => [.Vint 1, a.namePtr, a.payloadPtr, c.data]
  | .unload .. => [.Vint 2, a.namePtr, a.payloadPtr, c.data]

def PayloadAt (m : Mem) (a : Args) : Shirudo.Measured.Event → Prop
  | .init => True
  | .load n p | .unload n p => NamesAt m a n p

def CallbackContract (obs : Observation) (sink : Sink) (c : Callback) : Prop :=
  ∀ a e m prior ev (scratch : Option Block), CallbackAt c m a → Live e m → obs m prior → PayloadAt m a ev →
    ∃ m', Run (.Callstate c.fn (eventArgs a c ev) .Kstop m)
        (.Returnstate (.Vint (sink prior ev)) .Kstop m') ∧
      KeepsFrame a e m m' ∧ Live e m' ∧
      CallbackAt c m' a ∧ obs m' (prior ++ [ev]) ∧
      ∀ b, scratch = some b → MemberProof.BlockFrame m m' b

def setEntryAccepted (entry : Entry) : Bool :=
  entry.seenName && entry.seenPayload && memberValid entry.name entry.payload

structure EntryAt (a : Args) (e : Env) (m : Mem) (entry : Entry) : Prop where
  ctx : Mem.loadv .Mint64 m (localPtr e _entries) = some a.contextPtr
  fields : Mem.loadv .Mint64 m (localPtr e _entries 8) = some (localPtr e _entry)
  nameSeen : Mem.loadv .Mint32 m (localPtr e _entry 32) = some (Val.ofBool entry.seenName)
  payloadSeen : Mem.loadv .Mint32 m (localPtr e _entry 88) = some (Val.ofBool entry.seenPayload)
  buffers : CanonicalMemberProof.Input (memberLocation a) m entry.name entry.payload

def SavedAt (m : Mem) (a : Args) (saved : Status) : Prop :=
  Mem.loadv .Mint32 m a.statusPtr = some (.Vint saved)

/-- The array parser fills the shared buffers before calling the handler.
When both strings are present, the handler saves its result and clears
the buffers. An admitted entry attempts a load with lowercase hex. -/
def SetEntryContract (obs : Observation) (sink : Sink) (c : Callback) : Prop :=
  ∀ a e m prior entry saved,
    EntryAt a e m entry → CallbackAt c m a → Live e m → obs m prior → SavedAt m a saved →
    let present := entry.seenName && entry.seenPayload
    let accept := setEntryAccepted entry
    let ev := Shirudo.Measured.Event.load entry.name (canonicalPayload entry.payload)
    let code := if accept then sink prior ev else invalid
    ∃ m', Run (.Callstate (.Internal f_upatches_set_entry) [localPtr e _entries] .Kstop m)
        (.Returnstate (.Vint code) .Kstop m') ∧
      Live e m' ∧ CallbackAt c m' a ∧
      obs m' (if accept then prior ++ [ev] else prior) ∧
      SavedAt m' a (if present then code else saved) ∧
      NamesAt m' a (if present then [] else entry.name) (if present then [] else entry.payload)

def SeenAt (m : Mem) (e : Env) (t : Top) : Prop :=
  Mem.loadv .Mint32 m (localPtr e _f 144) = some (Val.ofBool t.upatchSeen)

def ParsedAt (m : Mem) (e : Env) (a : Args) (t : Top) : Prop :=
  StringAt m (localPtr e _type) t.type ∧
  SeenAt m e t ∧ CanonicalMemberProof.Input (memberLocation a) m t.name t.payload

/-- Parsing is a boundary on already-decoded JSON within the parser's
raw-input limits. The three rows and the array callback come from the
checked initializer. The result describes the accepted state or the
attempted prefix, including the effect of an earlier set callback. -/
def JsonContract (obs : Observation) (sink : Sink) (c : Callback) (decode : Decoder)
    (isInit : Bool) (val : JVal) : Prop :=
  SetEntryContract obs sink c →
  ∀ a e m seeded prior incoming,
    (∃ m0, writeAll m0 (schemaWrites e a isInit) = some seeded) →
    KeepsFrame a e seeded m → SchemaKeysAt m → DecodedAt decode a m val →
    CallbackAt c m a → Live e m →
    obs m prior → SavedAt m a incoming →
    let d := dispatch isInit val
    let r := parseDelivery sink prior d
    ∃ rc : Status, ∃ m',
      externalCall jsonExt ge.genv_genv.toSenv
        [a.input, .Vlong a.len, localPtr e _f, .Vlong 3] m E0 (.Vint rc) m' ∧
      (rc ≠ 0 ↔ parseRejected d r) ∧ Live e m' ∧ CallbackAt c m' a ∧ obs m' r.attempted ∧
      SavedAt m' a (savedStatus incoming d r) ∧ (rc = 0 → ParsedAt m' e a d.top)

/-- Event history survives the member's payload write and private stack
allocation and release. The callback alone changes the observed history. -/
structure MemberObservation (obs : Observation) : Prop where
  prepared : ∀ a m m' prior, CanonicalMemberProof.Frame (memberLocation a) m m' →
    obs m prior → obs m' prior
  rejected : ∀ m m' prior, (∀ b, b ≠ m.nextblock → MemberProof.BlockFrame m m' b) →
    obs m prior → obs m' prior
  released : ∀ a before checked returned prior,
    CanonicalMemberProof.Frame (memberLocation a) before checked →
    MemberProof.BlockFrame checked returned before.nextblock →
    obs returned prior → obs (Mem.uncheckedFree returned before.nextblock 0 32) prior

def DirectionAt (m : Mem) (e : Env) : Option (UpatchKind × Bool) → Prop
  | none => True
  | some (_, load) => Mem.loadv .Mbool m (localPtr e _load) = some (Val.ofBool load)

/-- The classifier link transports the table refinement to the local
out-parameters. The kind is unused by the caller. Its store and the
direction store preserve the parser output, callback, and observation. -/
def ClassifierLink (obs : Observation) (c : Callback) : Prop :=
  ∀ m e a t prior, ParsedAt m e a t → Live e m → CallbackAt c m a → obs m prior →
    ∃ old bi bt bl oi ot ol,
      CStringAt old bi (Ptrofs.unsigned oi) t.type ∧ RecordParse.TableAt old ∧
      RecordParse.OutputLayout old bt bl ot ol ∧
      ∀ v final,
        Steps (SStep Eventlog_types.prog.globalenv (FunctionEntry2 Eventlog_types.prog.globalenv))
          (.Callstate (.Internal Eventlog_types.f_eventlog_upatch_record_parse)
            [.Vptr bi oi, .Vptr bt ot, .Vptr bl ol] .Kstop old) (.Returnstate v .Kstop final) →
        RecordParse.Result old final bt bl ot ol v (upatchRecordClass t.type) →
        ∃ m', externalCall classExt ge.genv_genv.toSenv
            [localPtr e _type, localPtr e _payload_type, localPtr e _load] m E0 v m' ∧
          DirectionAt m' e (upatchRecordClass t.type) ∧
          ParsedAt m' e a t ∧ Live e m' ∧ CallbackAt c m' a ∧ obs m' prior

theorem classify_from_refinement (link : ClassifierLink obs c) (cmp : RecordParse.ZeroCompareContract)
    (m : Mem) (e : Env) (a : Args) (t : Top) (prior : List Shirudo.Measured.Event)
    (parsed : ParsedAt m e a t) (live : Live e m) (cb : CallbackAt c m a) (observed : obs m prior) :
    ∃ m', externalCall classExt ge.genv_genv.toSenv
        [localPtr e _type, localPtr e _payload_type, localPtr e _load] m E0
        (Val.ofBool (upatchRecordClass t.type).isSome) m' ∧
      DirectionAt m' e (upatchRecordClass t.type) ∧
      ParsedAt m' e a t ∧ Live e m' ∧ CallbackAt c m' a ∧ obs m' prior := by
  obtain ⟨old, bi, bt, bl, oi, ot, ol, input, table, out, transfer⟩ :=
    link m e a t prior parsed live cb observed
  obtain ⟨v, final, ran, result⟩ :=
    RecordParse.recordParseRefines old bi bt bl oi ot ol t.type input table out cmp
  have hv : v = Val.ofBool (upatchRecordClass t.type).isSome := by
    cases h : upatchRecordClass t.type with
    | none => exact (h ▸ result).1
    | some x => obtain ⟨_, _⟩ := x; exact (h ▸ result).1
  rw [← hv]
  exact transfer v final ran result

end EventlogLine
