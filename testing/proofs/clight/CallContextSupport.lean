-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import RefinementSupport

open CC
namespace ShirudoClight

/-- Replace a callee's top-level stop by the enclosing call continuation. -/
def appendCont (tail : Cont) : Cont → Cont
  | .Kstop => tail
  | .Kseq stmt k => .Kseq stmt (appendCont tail k)
  | .Kloop1 a b k => .Kloop1 a b (appendCont tail k)
  | .Kloop2 a b k => .Kloop2 a b (appendCont tail k)
  | .Kswitch k => .Kswitch (appendCont tail k)
  | .Kcall id f e le k => .Kcall id f e le (appendCont tail k)

def appendState (tail : Cont) : State → State
  | .State f s k e le m => .State f s (appendCont tail k) e le m
  | .Callstate fd args k m => .Callstate fd args (appendCont tail k) m
  | .Returnstate v k m => .Returnstate v (appendCont tail k) m

theorem callCont_append (tail k : Cont) (ht : isCallCont tail = true) :
    callCont (appendCont tail k) = appendCont tail (callCont k) := by
  induction k with
  | Kstop => cases tail <;> simp_all [appendCont, isCallCont, callCont]
  | Kseq _ _ ih | Kloop1 _ _ _ ih | Kloop2 _ _ _ ih | Kswitch _ ih =>
    exact ih
  | Kcall => rfl

theorem isCallCont_append (tail k : Cont) (ht : isCallCont tail = true)
    (hk : isCallCont k = true) : isCallCont (appendCont tail k) = true := by
  cases k <;> simp_all [appendCont, isCallCont]

private def appendLabel (tail : Cont) : Stmt × Cont → Stmt × Cont
  | (s, k) => (s, appendCont tail k)

mutual
theorem findLabel_append (lbl : Ident) (s : Stmt) (k tail : Cont) :
    findLabel lbl s (appendCont tail k) = (findLabel lbl s k).map (appendLabel tail) :=
  match s with
  | .Ssequence a b => by
    simp only [findLabel]
    change (match findLabel lbl a (appendCont tail (.Kseq b k)) with
      | some sk => some sk
      | none => findLabel lbl b (appendCont tail k)) = _
    rw [findLabel_append lbl a (.Kseq b k) tail, findLabel_append lbl b k tail]
    cases findLabel lbl a (.Kseq b k) <;> rfl
  | .Sifthenelse _ a b => by
    simp only [findLabel, findLabel_append lbl a k tail, findLabel_append lbl b k tail]
    cases findLabel lbl a k <;> rfl
  | .Sloop a b => by
    simp only [findLabel]
    change (match findLabel lbl a (appendCont tail (.Kloop1 a b k)) with
      | some sk => some sk
      | none => findLabel lbl b (appendCont tail (.Kloop2 a b k))) = _
    rw [findLabel_append lbl a (.Kloop1 a b k) tail, findLabel_append lbl b (.Kloop2 a b k) tail]
    cases findLabel lbl a (.Kloop1 a b k) <;> rfl
  | .Sswitch _ ls => findLabelLs_append lbl ls (.Kswitch k) tail
  | .Slabel x a => by
    simp only [findLabel, findLabel_append lbl a k tail]
    split <;> rfl
  | .Sskip | .Sassign .. | .Sset .. | .Scall .. | .Sbuiltin .. | .Sbreak
    | .Scontinue | .Sreturn .. | .Sgoto .. => rfl
termination_by structural s

theorem findLabelLs_append (lbl : Ident) (ls : LStmts) (k tail : Cont) :
    findLabelLs lbl ls (appendCont tail k) = (findLabelLs lbl ls k).map (appendLabel tail) :=
  match ls with
  | .LSnil => rfl
  | .LScons _ a rest => by
    simp only [findLabelLs]
    change (match findLabel lbl a (appendCont tail (.Kseq (seqOfLabeledStatement rest) k)) with
      | some sk => some sk
      | none => findLabelLs lbl rest (appendCont tail k)) = _
    rw [findLabel_append lbl a (.Kseq (seqOfLabeledStatement rest) k) tail,
      findLabelLs_append lbl rest k tail]
    cases findLabel lbl a (.Kseq (seqOfLabeledStatement rest) k) <;> rfl
termination_by structural ls
end

theorem step_append {ge : CGenv} {fe : EntryRel} (tail : Cont)
    (ht : isCallCont tail = true) {start final : State} {trace : Trace}
    (h : Step ge fe start trace final) :
    Step ge fe (appendState tail start) trace (appendState tail final) := by
  cases h <;> simp only [appendState, appendCont]
  case assign => exact .assign _ _ _ _ _ _ _ _ _ _ _ _ _ ‹_› ‹_› ‹_› ‹_›
  case set => exact .set _ _ _ _ _ _ _ _ ‹_›
  case call => exact .call _ _ _ _ _ _ _ _ _ _ _ _ _ _ ‹_› ‹_› ‹_› ‹_› ‹_›
  case builtin => exact .builtin _ _ _ _ _ _ _ _ _ _ _ _ _ ‹_› ‹_›
  case seq => exact .seq _ _ _ _ _ _ _
  case skip_seq => exact .skip_seq _ _ _ _ _ _
  case continue_seq => exact .continue_seq _ _ _ _ _ _
  case break_seq => exact .break_seq _ _ _ _ _ _
  case ifthenelse => exact .ifthenelse _ _ _ _ _ _ _ _ _ _ ‹_› ‹_›
  case loop => exact .loop _ _ _ _ _ _ _
  case skip_or_continue_loop1 => exact .skip_or_continue_loop1 _ _ _ _ _ _ _ _ ‹_›
  case break_loop1 => exact .break_loop1 _ _ _ _ _ _ _
  case skip_loop2 => exact .skip_loop2 _ _ _ _ _ _ _
  case break_loop2 => exact .break_loop2 _ _ _ _ _ _ _
  case return_0 =>
    rw [← callCont_append _ _ ht]
    exact .return_0 _ _ _ _ _ _ ‹_›
  case return_1 =>
    rw [← callCont_append _ _ ht]
    exact .return_1 _ _ _ _ _ _ _ _ _ ‹_› ‹_› ‹_›
  case skip_call =>
    exact .skip_call _ _ _ _ _ _ (isCallCont_append _ _ ht ‹_›) ‹_›
  case switch => exact .switch _ _ _ _ _ _ _ _ _ ‹_› ‹_›
  case skip_break_switch => exact .skip_break_switch _ _ _ _ _ _ ‹_›
  case continue_switch => exact .continue_switch _ _ _ _ _
  case label => exact .label _ _ _ _ _ _ _
  case goto f lbl k e le m target targetK hfind =>
    apply Step.goto
    rw [callCont_append _ _ ht, findLabel_append, hfind]
    rfl
  case internal_function => exact .internal_function _ _ _ _ _ _ _ ‹_›
  case external_function => exact .external_function _ _ _ _ _ _ _ _ _ _ ‹_›
  case returnstate => exact .returnstate _ _ _ _ _ _ _

theorem steps_append {ge : CGenv} {fe : EntryRel} (tail : Cont)
    (ht : isCallCont tail = true) {start final : State}
    (h : Steps (SStep ge fe) start final) :
    Steps (SStep ge fe) (appendState tail start) (appendState tail final) := by
  induction h with
  | refl => exact Steps.refl _
  | step _ _ _ next _ ih =>
    exact Steps.step _ _ _ (step_append tail ht next) ih

theorem call_in_context {ge : CGenv} {fe : EntryRel} {fn : FunDef} {args : List Val}
    {m final : Mem} {v : Val} (k : Cont) (hk : isCallCont k = true)
    (run : Steps (SStep ge fe) (.Callstate fn args .Kstop m)
        (.Returnstate v .Kstop final)) :
    Steps (SStep ge fe) (.Callstate fn args k m) (.Returnstate v k final) :=
  steps_append k hk run

end ShirudoClight
