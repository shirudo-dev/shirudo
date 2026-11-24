-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import Refinement
import TagGenerated

open CC ShirudoClight
open Shirudo.Events (tagUpatch tagUnload tagJava tagJavaUnload)

namespace TagProof

private abbrev ge := Tag.prog.globalenv
private abbrev f := Tag.f_chain_upatch_tag

private def tagModel (kind : BitVec 32) (load : Bool) : Option (List UInt8) :=
  if kind = 1 then some (if load then tagUpatch else tagUnload)
  else if kind = 2 then some (if load then tagJava else tagJavaUnload)
  else none

private def tagPointer (id : Ident) : Val := Genv.symbolAddress ge.genv_genv id 0

private def start (kind : BitVec 32) (load : Bool) (m : Mem) : State :=
  .Callstate (.Internal f) [.Vint kind, Val.ofBool load] .Kstop m

private def bpfTag (load : Bool) : Val :=
  tagPointer (if load then Tag.___stringlit_4 else Tag.___stringlit_3)

private def javaTag (load : Bool) : Val :=
  tagPointer (if load then Tag.___stringlit_2 else Tag.___stringlit_1)

set_option maxRecDepth 8192 in
private theorem bpf_exec (load : Bool) (m : Mem) :
    advance ge 8 (start 1 load m) = some (.Returnstate (bpfTag load) .Kstop m) := by
  cases load <;> rfl

set_option maxRecDepth 8192 in
private theorem java_exec (load : Bool) (m : Mem) :
    advance ge 8 (start 2 load m) = some (.Returnstate (javaTag load) .Kstop m) := by
  cases load <;> rfl

set_option maxRecDepth 8192 in
set_option linter.unusedSimpArgs false in
set_option pp.maxSteps 140 in
private theorem unknown_exec (kind : BitVec 32) (load : Bool) (m : Mem)
    (h1 : kind ≠ 1) (h2 : kind ≠ 2) :
    advance ge 4 (start kind load m) =
      some (.Returnstate (Val.Vptrofs 0) .Kstop m) := by
  have neq1 : (1 : Int) ≠ (kind.toNat : Int) := by
    intro h
    apply h1
    apply BitVec.eq_of_toNat_eq
    change kind.toNat = 1
    omega
  have neq2 : (2 : Int) ≠ (kind.toNat : Int) := by
    intro h
    apply h2
    apply BitVec.eq_of_toNat_eq
    change kind.toNat = 2
    omega
  have entry : doStep ge (start kind load m) =
    some (E0, .State f f.fn_body .Kstop emptyEnv
      (((createUndefTemps f.fn_temps).set Tag._type (.Vint kind)).set Tag._load (Val.ofBool load)) m) := rfl
  have readKind (le : TempEnv) (v : Val) :
      (le.set Tag._load v).get Tag._type = le.get Tag._type :=
    PTree.gso _ _ _ _ (by decide)
  rw [advance, entry]
  simp [advance, doStep, E0, Tag.f_chain_upatch_tag, doEvalExpr, readKind,
    typeof, Cop.semSwitchArg, Cop.classifySwitch, tuint, Integers.Int.unsigned,
    Integers.MI.unsigned, selectSwitch, selectSwitchCase, selectSwitchDefault,
    seqOfLabeledStatement, neq1, neq2, callCont, emptyEnv, blocksOfEnv,
    PTree.elements, Mem.freeList] <;> rfl

private def representsTag (m : Mem) (v : Val) : Option (List UInt8) → Prop
  | none => v = Val.Vptrofs 0
  | some tag => ∃ b, v = .Vptr b 0 ∧
      Mem.loadbytes m b 0 ((tag.length + 1 : Nat) : Int) = some (memBytes (tag ++ [0]))

private def initial : Mem := Tag.prog.initMem.getD Mem.empty

set_option maxRecDepth 8192 in
private theorem bpf_bytes (load : Bool) :
    representsTag initial (bpfTag load) (some (if load then tagUpatch else tagUnload)) := by
  cases load <;> exact ⟨_, rfl, rfl⟩

set_option maxRecDepth 8192 in
private theorem java_bytes (load : Bool) :
    representsTag initial (javaTag load) (some (if load then tagJava else tagJavaUnload)) := by
  cases load <;> exact ⟨_, rfl, rfl⟩

/-- Each accepted type and direction returns the model's NUL-terminated tag.
Every other 32-bit type returns NULL. -/
theorem chain_upatch_tag_refines (kind : BitVec 32) (load : Bool) :
    ∃ v, Steps (SStep ge (FunctionEntry2 ge)) (start kind load initial)
      (.Returnstate v .Kstop initial) ∧
      representsTag initial v (tagModel kind load) := by
  by_cases h1 : kind = 1
  · subst kind
    exact ⟨_, advance_sound (bpf_exec load initial), bpf_bytes load⟩
  by_cases h2 : kind = 2
  · subst kind
    exact ⟨_, advance_sound (java_exec load initial), java_bytes load⟩
  exact ⟨_, advance_sound (unknown_exec kind load initial h1 h2), by
    simp only [tagModel, h1, h2, ite_false, representsTag]⟩

#print axioms chain_upatch_tag_refines
end TagProof
