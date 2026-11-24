-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import eventlog_types
import CStringSupport
import Shirudo.EventlogRecord

open CC ShirudoClight Eventlog_types
open Shirudo.EventlogRecord

namespace RecordNames
private abbrev ge := prog.globalenv
private abbrev f := f_eventlog_upatch_record
private def initial := prog.initMem.getD Mem.empty

private def start (k : BitVec 32) (load : Bool) : State :=
  .Callstate (.Internal f) [.Vint k, Val.ofBool load] .Kstop initial

def kindCode : UpatchKind → BitVec 32
  | .bpf => 1
  | .java => 2

private def literal : UpatchKind → Bool → Ident
  | .bpf, true => ___stringlit_8
  | .bpf, false => ___stringlit_6
  | .java, true => ___stringlit_4
  | .java, false => ___stringlit_2

/-- The returned pointer denotes the modeled C string in the initialized
global table. -/
def NameResult (m : Mem) (v : Val) : Option (List UInt8) → Prop
  | none => v = Val.Vptrofs 0
  | some s => ∃ b, v = .Vptr b 0 ∧ CStringAt m b 0 s

set_option maxRecDepth 8192
set_option maxHeartbeats 3000000

theorem record_name_refines (kind : UpatchKind) (load : Bool) :
    ∃ v, Steps (SStep ge (FunctionEntry2 ge))
        (start (kindCode kind) load) (.Returnstate v .Kstop initial) ∧
      NameResult initial v (some (upatchRecordName kind load)) := by
  let v := Genv.symbolAddress ge.genv_genv (literal kind load) 0
  have exec : Steps (SStep ge (FunctionEntry2 ge))
        (start (kindCode kind) load) (.Returnstate v .Kstop initial) := by
    cases kind
    · cases load
      · exact advance_sound (n := 42) rfl
      · exact advance_sound (n := 24) rfl
    · cases load
      · exact advance_sound (n := 72) rfl
      · exact advance_sound (n := 54) rfl
  refine ⟨v, exec, ?_⟩
  cases kind <;> cases load <;> exact ⟨_, rfl, by decide, rfl⟩

private def left : Stmt → Stmt
  | .Ssequence s _ => s
  | _ => .Sskip

private def right : Stmt → Stmt
  | .Ssequence _ s => s
  | _ => .Sskip

private abbrev loop := right (left f.fn_body)
private abbrev body := match loop with
  | .Sloop s _ => s
  | _ => .Sskip
private abbrev inc := match loop with
  | .Sloop _ s => s
  | _ => .Sskip
private abbrev kLoop := Cont.Kseq (right f.fn_body) .Kstop
private abbrev kBody := Cont.Kloop1 body inc kLoop
private abbrev compare := right (left (right body))
private abbrev kCmp := Cont.Kseq (right (right body)) kBody

private def temps (kind : BitVec 32) (load : Bool) : TempEnv :=
  ((createUndefTemps f.fn_temps).set _type (.Vint kind)).set _load (Val.ofBool load)

private abbrev wi (i : Nat) := Val.Vlong (Integers.Int64.repr (i : Int))
private abbrev vm (k : BitVec 32) := Val.Vint k
private abbrev S (stmt : Stmt) (k : Cont) (t : TempEnv) :=
  State.State f stmt k emptyEnv t initial

private def it (k : BitVec 32) (b : Bool) (i : Nat) : TempEnv :=
  if i = 0 then (temps k b).set _i (wi 0)
  else ((temps k b |>.set _i (wi i)).set _t'3 (vm (if i ≤ 2 then 1 else 2))).set _t'1 (vm 0)

private def atTest (k : BitVec 32) (b : Bool) (i : Nat) : TempEnv :=
  (it k b i).set _t'3 (vm (if i < 2 then 1 else 2))

private theorem readKind (k : BitVec 32) (b : Bool) (i : Nat) (h : i < 4) :
    advance ge 8 (S loop kLoop (it k b i)) =
      some (S compare kCmp (atTest k b i)) := by
  have h : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 := by omega
  rcases h with rfl | rfl | rfl | rfl <;> rfl

private theorem testUnknown (k : BitVec 32) (b : Bool) (i : Nat) (h : i < 4)
    (hb : k ≠ 1) (hj : k ≠ 2) :
    ∃ n, advance ge n (S compare kCmp (atTest k b i)) =
      some (S loop kLoop (it k b (i+1))) := by
  let x := Expr.Ebinop .Oeq (.Etempvar _t'3 tuint) (.Etempvar _type tuint) tint
  let otherwise := Stmt.Sset _t'1 (.Econst_int (Integers.Int.repr 0) tint)
  have h : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 := by omega
  have eval (q : Nat) (h : q = 1 ∨ q = 2) : (BitVec.ofNat 32 q == k) = false := by
    rcases h with rfl | rfl
    · exact beq_eq_false_iff_ne.mpr hb.symm
    · exact beq_eq_false_iff_ne.mpr hj.symm
  have hget : doEvalExpr ge emptyEnv (atTest k b i) initial x = some (Val.ofBool false) := by
    rcases h with rfl | rfl | rfl | rfl
    all_goals
      change some (Val.ofBool (BitVec.ofNat 32 _ == k)) = _
      rw [eval _ (by decide)]
  have hstep : doStep ge (S compare kCmp (atTest k b i)) =
      some (E0, S otherwise kCmp (atTest k b i)) := by
    change doStep ge (S (.Sifthenelse x _ otherwise) kCmp (atTest k b i)) = _
    rw [doStep, hget]
    rfl
  rcases h with rfl | rfl | rfl | rfl
  all_goals
    exact ⟨7, by rw [advance, hstep]; rfl⟩

theorem unknown_record_name_refines (kind : BitVec 32) (load : Bool)
    (hb : kind ≠ 1) (hj : kind ≠ 2) :
    Steps (SStep ge (FunctionEntry2 ge)) (start kind load)
      (.Returnstate (Val.Vptrofs 0) .Kstop initial) := by
  have skip (i : Nat) (hi : i < 4) :
      Steps (SStep ge (FunctionEntry2 ge)) (S loop kLoop (it kind load i))
        (S loop kLoop (it kind load (i+1))) := by
    obtain ⟨_, h⟩ := testUnknown kind load i hi hb hj
    exact (advance_sound (readKind kind load i hi)).trans (advance_sound h)
  have enter : Steps (SStep ge (FunctionEntry2 ge)) (start kind load)
      (S loop kLoop (it kind load 0)) := advance_sound (n := 5) rfl
  have exit : Steps (SStep ge (FunctionEntry2 ge)) (S loop kLoop (it kind load 4))
      (.Returnstate (Val.Vptrofs 0) .Kstop initial) := by
    exact advance_sound (n := 7) rfl
  exact enter.trans ((skip 0 (by decide)).trans ((skip 1 (by decide)).trans
    ((skip 2 (by decide)).trans ((skip 3 (by decide)).trans exit))))

#print axioms record_name_refines
#print axioms unknown_record_name_refines
end RecordNames
