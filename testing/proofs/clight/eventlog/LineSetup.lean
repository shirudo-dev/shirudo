-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import eventlog_line
import CStringSupport

open CC ShirudoClight Eventlog_line
open CC.Integers (Ptrofs)

namespace EventlogLine

set_option maxRecDepth 32768
set_option maxHeartbeats 5000000

abbrev ge := prog.globalenv
abbrev f := f_upatches_line
abbrev Run := Steps (SStep ge (FunctionEntry2 ge))
abbrev null : Val := .Vlong 0

def left : Stmt → Stmt
  | .Ssequence s _ => s
  | _ => .Sskip

def right : Stmt → Stmt
  | .Ssequence _ s => s
  | _ => .Sskip

private def tailAt (s : Stmt) : Nat → Stmt
  | 0 => s
  | n + 1 => right (tailAt s n)

abbrev initBranch := left (tailAt f.fn_body 43)
abbrev afterInit := right (tailAt f.fn_body 43)
abbrev allocate (m : Mem) := doAllocVariables ge.genv_cenv emptyEnv m f.fn_vars
abbrev S (e : Env) (t : TempEnv) (s : Stmt) (k : Cont) (m : Mem) :=
  State.State f s k e t m

structure Args where
  input : Val
  len : BitVec 64
  context : Block
  offset : Ptrofs

abbrev ptrAt (b : Block) (o : Ptrofs) (delta : _root_.Int) : Val :=
  .Vptr b (Ptrofs.add o (Ptrofs.repr delta))

abbrev Args.contextPtr (a : Args) : Val := .Vptr a.context a.offset
abbrev Args.namePtr (a : Args) : Val := ptrAt a.context a.offset 16
abbrev Args.payloadPtr (a : Args) : Val := ptrAt a.context a.offset 273
abbrev Args.statusPtr (a : Args) : Val := ptrAt a.context a.offset 340

def start (a : Args) (isInit : Bool) (m : Mem) : State :=
  .Callstate (.Internal f) [a.input, .Vlong a.len, Val.ofBool isInit, a.contextPtr] .Kstop m

def localPtr (e : Env) (id : Ident) (ofs : Ptrofs := 0) : Val :=
  match e.get id with
  | some (b, _) => .Vptr b ofs
  | none => .Vundef

def setupTemps (a : Args) (isInit : Bool) : TempEnv :=
  createUndefTemps f.fn_temps
    |>.set _line a.input |>.set _len (.Vlong a.len) |>.set _is_init (Val.ofBool isInit)
    |>.set _ctx a.contextPtr |>.set _u a.contextPtr
    |>.set _t'1 (if isInit then Genv.symbolAddress ge.genv_genv ___stringlit_4 0 else null)

private abbrev key (id : Ident) := Genv.symbolAddress ge.genv_genv id 0
abbrev setEntryPtr := Genv.symbolAddress ge.genv_genv _upatches_set_entry 0

/-- The writes that establish one schema row on the x86-64 export. -/
structure Write where
  chunk : Chunk
  dest : Val
  value : Val

private def row (e : Env) (schema : Ident) (i : Nat)
    (key : Val) (kind : BitVec 32) (dst : Val) (cap : BitVec 64) (sub : Val)
    (count : BitVec 64) : List Write :=
  let atOffset := fun off : Nat => localPtr e schema (Ptrofs.repr (i * 56 + off : Nat))
  [⟨.Mint64, atOffset 0, key⟩, ⟨.Mint32, atOffset 8, .Vint kind⟩,
   ⟨.Mint64, atOffset 16, dst⟩, ⟨.Mint64, atOffset 24, .Vlong cap⟩,
   ⟨.Mint32, atOffset 32, .Vint 0⟩, ⟨.Mint64, atOffset 40, sub⟩,
   ⟨.Mint64, atOffset 48, .Vlong count⟩]

/-- The actual parser arguments are the three rows type, set, and upatch.
Both nested entries use the same name and payload buffers. A null set
key disables its schema row outside init. -/
def schemaWrites (e : Env) (a : Args) (isInit : Bool) : List Write :=
  row e _entry 0 (key ___stringlit_1) 0 a.namePtr 257 null 0 ++
  row e _entry 1 (key ___stringlit_2) 0 a.payloadPtr 65 null 0 ++
  [⟨.Mint64, localPtr e _entries, a.contextPtr⟩,
   ⟨.Mint64, localPtr e _entries 8, localPtr e _entry⟩,
   ⟨.Mint64, localPtr e _set, setEntryPtr⟩,
   ⟨.Mint64, localPtr e _set 8, localPtr e _entries⟩] ++
  row e _f 0 (key ___stringlit_3) 0 (localPtr e _type) 32 null 0 ++
  row e _f 1 (if isInit then key ___stringlit_4 else null) 4 (localPtr e _set) 0
    (localPtr e _entry) 2 ++
  row e _f 2 (key ___stringlit_5) 3 null 0 (localPtr e _entry) 2 ++
  [⟨.Mint8unsigned, a.namePtr, .Vint 0⟩,
   ⟨.Mint8unsigned, a.payloadPtr, .Vint 0⟩,
   ⟨.Mint8unsigned, localPtr e _type, .Vint 0⟩]

def writeAll (m : Mem) (ws : List Write) : Option Mem :=
  ws.foldlM (fun mem w => Mem.storev w.chunk mem w.dest w.value) m

/-- Straight-line execution with the stores left symbolic. In a pure
step, the same transition must hold in every memory. -/
private inductive Setup : (Mem → State) → List Write → (Mem → State) → Prop where
  | done (state) : Setup state [] state
  | step {src mid dst ws}
      (h : ∀ m, doStep ge (src m) = some (E0, mid m))
      (rest : Setup mid ws dst) : Setup src ws dst
  | store {e t lv rv k chunk b o value ws dst}
      (leftEval : ∀ m, doEvalLvalue ge e t m lv = some (b, o, .Full))
      (rightEval : ∀ m, ∃ v, doEvalExpr ge e t m rv = some v ∧
        Cop.semCast v (typeof rv) (typeof lv) m = some value)
      (access : accessMode (typeof lv) = .By_value chunk)
      (rest : Setup (S e t .Sskip k) ws dst) :
      Setup (S e t (.Sassign lv rv) k) (⟨chunk, .Vptr b o, value⟩ :: ws) dst

private theorem Setup.run {source dest ws} (h : Setup source ws dest)
    (m mf : Mem) (hm : writeAll m ws = some mf) : Run (source m) (dest mf) := by
  induction h generalizing m with
  | done => cases Option.some.inj hm; exact Steps.refl _
  | step h _ ih => exact Steps.step _ _ _ (doStep_sound _ _ _ _ (h m)) (ih m hm)
  | store hl hr ha _ ih =>
    rename_i chunk b o value ws _ _
    simp only [writeAll, List.foldlM_cons] at hm
    cases hstore : Mem.storev chunk m (.Vptr b o) value with
    | some mid =>
      rw [hstore] at hm
      replace hm : writeAll mid ws = some mf := hm
      obtain ⟨v, hv, hc⟩ := hr m
      apply Steps.step _ _ _ _ (ih mid hm)
      apply doStep_sound
      simp only [doStep, hl, hv, hc, doAssignLoc, ha, hstore]
    | none => simp [hstore] at hm

def entryState (a : Args) (isInit : Bool) (e : Env) (m : Mem) : State :=
  S e (setupTemps a isInit) initBranch (.Kseq afterInit .Kstop) m

private theorem offset_add_zero (o : Ptrofs) : Ptrofs.add o 0 = o :=
  BitVec.add_zero _

private theorem setupScript (m : Mem) (a : Args) (isInit : Bool) :
    let e := (allocate m).1
    let t := createUndefTemps f.fn_temps
      |>.set _line a.input |>.set _len (.Vlong a.len) |>.set _is_init (Val.ofBool isInit)
      |>.set _ctx a.contextPtr
    Setup (S e t f.fn_body .Kstop) (schemaWrites e a isInit) (entryState a isInit e) := by
  cases isInit <;> dsimp only
  all_goals
    repeat first
    | apply Setup.done
    | refine Setup.store (fun _ => by
        first
        | rfl
        | change some (a.context, Ptrofs.add (Ptrofs.add a.offset _) 0, Bitfield.Full) = _
          rw [offset_add_zero] <;> rfl)
        (fun _ => ⟨_, rfl, rfl⟩) rfl ?_
    | refine Setup.step (fun _ => rfl) ?_

theorem setup_run (a : Args) (isInit : Bool) (m mi : Mem)
    (hm : writeAll (allocate m).2 (schemaWrites (allocate m).1 a isInit) = some mi) :
    Run (start a isInit m) (entryState a isInit (allocate m).1 mi) := by
  have entered : Run (start a isInit m)
      (S (allocate m).1 (((createUndefTemps f.fn_temps).set _line a.input
        |>.set _len (.Vlong a.len) |>.set _is_init (Val.ofBool isInit)).set _ctx a.contextPtr)
        f.fn_body .Kstop (allocate m).2) := by
    apply advance_sound (n := 1)
    rcases a with ⟨input, len, context, offset⟩
    rfl
  exact entered.trans ((setupScript m a isInit).run _ _ hm)

end EventlogLine
