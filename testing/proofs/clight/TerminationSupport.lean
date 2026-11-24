-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import RefinementSupport

open CC

namespace ShirudoClight

theorem return_stops (ge : CGenv) (r : Val) (m : Mem) :
    ∀ t next, ¬ Step2 ge (.Returnstate r .Kstop m) t next := by
  intro t next h
  cases h

/-- A checked finite silent run to a terminal state proves accessibility
from the call state under the deterministic Clight step relation. -/
theorem terminates (p : Program) {source final : State}
    (run : Steps (SStep p.globalenv (FunctionEntry2 p.globalenv)) source final)
    (stop : ∀ t next, ¬ Step2 p.globalenv final t next) :
    Acc (fun next current => ∃ t, Step2 p.globalenv current t next) source := by
  induction run with
  | refl source =>
    apply Acc.intro
    rintro next ⟨t, h⟩
    exact (stop t next h).elim
  | step source mid dest h1 h2 ih =>
    apply Acc.intro
    rintro next ⟨t, h⟩
    obtain ⟨ht, unique⟩ := step_determ (entryDeterm_functionEntry2 p.globalenv)
      (program_symbolsInjective p) h1 h
    have he : t = E0 := by cases ht; rfl
    rw [← unique he.symm]
    exact ih stop

end ShirudoClight
