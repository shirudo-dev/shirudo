-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

/-!
The mark `/run/shirudo-java/unasked`, which has the running JVMs asked
for an index of shields that a stopped command changed, in
builtin-upatch.c and util/java_agent.c.

A command defers its asks (`upatch_java_defer()`), which reads whether
the mark is there, makes its Java changes and asks once at the end
(`upatch_java_flush()`) when a change is pending or the mark was there.
Each change writes the mark and then the index
(`write_index_and_options()`, for `java_agents_sync()`), and is then
counted as pending (`java_shields_ask()`). An ask that reaches the JVMs
removes the mark (`java_jvms_ask()`). A command killed at any point
loses what its process held, the pending count and what it read at its
start, and leaves the files.

A load or an unload outside a deferral, `java_options_sync()` with
`java_shields_attach()`, is a command of one change: it reads the mark
before its own write and asks at its end. `upatch_java_ask()`, the ask
before `java-agent` leaves, is a flush that keeps the deferral, and is
not modelled apart. Left out, each outside the invariant by design:
`upatch load --no-java-attach`, which changes the index and removes
its own mark without an ask, so that the JVMs keep what they run (the
index marks its shield as held, `Shirudo.JavaApply`); and
`upatch_java_drop()`, which does the same at boot, when no JVM runs.
Two commands never overlap: each holds the config operation lock for
its whole run.

The model keeps the mark and `stale`, which says that the index changed
and no JVM was asked since: what a kill leaves. `java-agent` stays
loaded throughout; `Shirudo.JavaBatch` covers its unload, without the
mark. An ask always reaches the JVMs. A killed command is a number of
whole changes, then at most a change stopped between its mark and its
index. A kill between the index and the count leaves the same files as
one after the count, so `change` counts with the index. The theorems:

- `killed_marked`: however a command is killed, an index no JVM was
  asked for has the mark.
- `next_command_asks`: a command that runs to its end after it, with or
  without changes of its own, leaves neither a stale index nor the
  mark.
- `repair_asks_once`: with no change of its own it asks once when the
  mark was there, and not at all otherwise.
- `leftover_is_earlier`: what the flush takes for a stopped command's
  mark is the mark as the command found it, never its own.

`mark_after_loses` shows the order is needed: with the mark written
after the index, a kill between the two leaves a stale index without a
mark, and the next command asks nothing. The model follows the C by
review.
-/

namespace Shirudo.JavaMark

/-- The files, and what the process of a command holds. -/
structure St where
  /-- The mark is there. -/
  mark : Bool
  /-- The index changed and no JVM was asked since. -/
  stale : Bool
  /-- `java_batch.unasked`: the mark as `upatch_java_defer()` found it. -/
  leftover : Bool
  pending : Nat
  asks : Nat

/-- `upatch_java_defer()` of a command that starts on these files. -/
def defer (s : St) : St := { s with leftover := s.mark, pending := 0 }

/-- A change stopped after its mark, before its index. -/
def markOnly (s : St) : St := { s with mark := true }

/-- A Java load or unload: the mark, the index, the count. -/
def change (s : St) : St :=
  { s with mark := true, stale := true, pending := s.pending + 1 }

def changes : Nat → St → St
  | 0, s => s
  | k + 1, s => changes k (change s)

/-- `java_jvms_ask()` reaching the JVMs. -/
def askJvms (s : St) : St :=
  { s with mark := false, stale := false, asks := s.asks + 1 }

/-- `upatch_java_flush()`. -/
def flush (s : St) : St :=
  if s.pending ≠ 0 ∨ s.leftover = true then
    { askJvms s with pending := 0, leftover := false }
  else { s with pending := 0, leftover := false }

/-- A command killed after `k` changes, in the next one when `partly`. -/
def killed (s : St) (k : Nat) (partly : Bool) : St :=
  let t := changes k (defer s)
  if partly then markOnly t else t

/-- A command that runs to its end with `k` changes. -/
def command (s : St) (k : Nat) : St := flush (changes k (defer s))

/-- What holds while a command runs. -/
def Inv (s : St) : Prop :=
  (s.stale = true → s.mark = true) ∧
    (s.mark = true → s.pending > 0 ∨ s.leftover = true)

theorem change_inv (s : St) : Inv (change s) := by
  simp [Inv, change]

theorem changes_inv (k : Nat) (s : St) (h : Inv s) : Inv (changes k s) := by
  induction k generalizing s with
  | zero => simpa [changes]
  | succ k ih => exact ih _ (change_inv s)

theorem defer_inv (s : St) (h : s.stale = true → s.mark = true) :
    Inv (defer s) := by
  simp [Inv, defer]
  exact h

/-- However a command is killed, an index no JVM was asked for has the
mark. -/
theorem killed_marked (s : St) (k : Nat) (partly : Bool)
    (h : s.stale = true → s.mark = true) :
    (killed s k partly).stale = true → (killed s k partly).mark = true := by
  have hi := (changes_inv k (defer s) (defer_inv s h)).1
  unfold killed
  cases partly <;> simp_all [markOnly]

/-- A command that runs to its end leaves neither a stale index nor the
mark. -/
theorem next_command_asks (s : St) (k : Nat)
    (h : s.stale = true → s.mark = true) :
    (command s k).stale = false ∧ (command s k).mark = false := by
  have hi := changes_inv k (defer s) (defer_inv s h)
  unfold command
  generalize changes k (defer s) = r at hi ⊢
  obtain ⟨h1, h2⟩ := hi
  unfold flush
  by_cases hc : r.pending ≠ 0 ∨ r.leftover = true
  · simp [hc, askJvms]
  · simp only [hc, ite_false]
    have hm : r.mark = false := by
      cases hmk : r.mark
      · rfl
      · exfalso
        apply hc
        rcases h2 hmk with hp | hl
        · exact Or.inl (by omega)
        · exact Or.inr hl
    have hs : r.stale = false := by
      cases hst : r.stale
      · rfl
      · rw [h1 hst] at hm
        cases hm
    exact ⟨hs, hm⟩

/-- A command with no change of its own asks once when the mark was
there, and not at all otherwise. -/
theorem repair_asks_once (s : St) :
    (command s 0).asks = s.asks + if s.mark then 1 else 0 := by
  cases hm : s.mark <;> simp [command, changes, flush, defer, askJvms, hm]

theorem changes_leftover (k : Nat) (s : St) :
    (changes k s).leftover = s.leftover := by
  induction k generalizing s with
  | zero => rfl
  | succ k ih => simpa [changes, change] using ih (change s)

/-- What the flush takes for a stopped command's mark is the mark as
the command found it. -/
theorem leftover_is_earlier (s : St) (k : Nat) :
    (changes k (defer s)).leftover = s.mark := by
  rw [changes_leftover]
  rfl

/-- A change that writes its index before its mark, stopped between the
two. -/
def indexOnly (s : St) : St := { s with stale := true }

/-- With the mark after the index, a kill between them leaves a stale
index that the next command asks no JVM for. -/
theorem mark_after_loses :
    let s : St := { mark := false, stale := false, leftover := false,
                    pending := 0, asks := 0 }
    (indexOnly (defer s)).mark = false ∧
      (command (indexOnly (defer s)) 0).stale = true ∧
      (command (indexOnly (defer s)) 0).asks = 0 := by
  decide

/-- With the mark first, the same kill is repaired by the next command. -/
theorem mark_first_repairs :
    let s : St := { mark := false, stale := false, leftover := false,
                    pending := 0, asks := 0 }
    (command (killed s 0 true) 0).asks = 1 ∧
      (command (killed s 1 false) 0).stale = false := by
  decide

end Shirudo.JavaMark
