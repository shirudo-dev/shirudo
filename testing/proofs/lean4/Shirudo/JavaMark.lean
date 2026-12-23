-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

/-!
The mark `/run/shirudo-java/unasked`, which has the running JVMs asked
for an index of shields that a stopped command changed, in
builtin-upatch.c and util/java_agent.c.

A command defers its asks (`upatch_java_defer()`), which reads whether
the mark is there, makes its Java changes and asks once at the end
(`upatch_java_flush()`) when a change is pending or the mark was there.
Each change is archived and measured, then writes the mark and then the
index (`write_index_and_options()`, for `java_agents_sync()`), and is
then counted as pending (`java_shields_ask()`). Before it, the operation
brings the index in line with the archive (`java_options_catch_up()`): an
index that differs already is of a command stopped before it wrote its
mark, and counts as if that mark had been there. An ask that reaches the
JVMs removes the mark (`java_jvms_ask()`). A command killed at any point
loses what its process held, the pending count and what it read at its
start, and leaves the files.

A load or an unload outside a deferral, `java_options_sync()` with
`java_shields_attach()`, is a command of one change: it reads the mark
before its first write and asks at its end. `upatch_java_ask()`, the ask
before `java-agent` leaves, is a flush that keeps the deferral, and is
not modelled apart. Left out, each outside the invariant by design:
`upatch load --no-java-attach`, which changes the index and removes
its own mark without an ask, so that the JVMs keep what they run (the
index marks its shield as held, `Shirudo.JavaApply`); and
`upatch_java_drop()`, which does the same at boot, when no JVM runs.
Two commands never overlap: each holds the config operation lock for
its whole run.

The model keeps the mark, `stale`, which says that the index changed and
no JVM was asked since, and `behind`, which says that the archive changed
and the index did not follow: what a kill leaves. `java-agent` stays
loaded throughout; `Shirudo.JavaBatch` covers its unload, without the
mark. An ask always reaches the JVMs. A killed command is a number of
whole changes, then at most a change stopped before its mark or between
its mark and its index. A kill between the index and the count leaves
the same files as one after the count, so `change` counts with the
index. An ask reaches the JVMs that run no agent only when it counts a
load, and `leftover` counts as one. The theorems:

- `killed_marked`: however a command is killed, an index no JVM was
  asked for has the mark.
- `next_command_asks`: a command that runs to its end after it, with or
  without changes of its own, leaves neither a stale index nor the
  mark.
- `next_change_catches_up`: one with a change of its own leaves no
  index behind the archive.
- `behind_is_leftover`: a change the index did not follow is a stopped
  command's to the next one that makes a change, whatever it left of the
  mark, so that the ask reaches every JVM.
- `repair_asks_once`: with no change of its own a command asks once when
  the mark was there, and not at all otherwise.
- `leftover_is_earlier`: what the flush takes for a stopped command's
  change is what the command found, never its own.

`mark_after_loses` shows the order is needed: with the mark written
after the index, a kill between the two leaves a stale index without a
mark, and the next command asks nothing. `no_catch_up_loses` shows that
the catch-up is: without it the next command takes the change of a
command stopped before its mark for its own. The model follows the C by
review.
-/

namespace Shirudo.JavaMark

/-- The files, and what the process of a command holds. -/
structure St where
  /-- The mark is there. -/
  mark : Bool
  /-- The index changed and no JVM was asked since. -/
  stale : Bool
  /-- The archive changed and the index did not follow. -/
  behind : Bool
  /-- `java_batch.unasked`: a stopped command's change is to be asked for. -/
  leftover : Bool
  pending : Nat
  asks : Nat

/-- `upatch_java_defer()` of a command that starts on these files. -/
def defer (s : St) : St := { s with leftover := s.mark, pending := 0 }

/-- `java_options_catch_up()`: the mark and the index of what a stopped
command changed. -/
def catchUp (s : St) : St :=
  if s.behind then
    { s with mark := true, stale := true, behind := false,
             leftover := s.leftover || !s.mark }
  else s

/-- A change stopped after its archive, before its mark. -/
def archiveOnly (s : St) : St := { catchUp s with behind := true }

/-- A change stopped after its mark, before its index. -/
def markOnly (s : St) : St := { archiveOnly s with mark := true }

/-- The archive, the mark, the index, the count. -/
def change (s : St) : St :=
  { s with mark := true, stale := true, behind := false,
           pending := s.pending + 1 }

/-- Java loads and unloads. -/
def changes : Nat → St → St
  | 0, s => s
  | k + 1, s => changes k (change (catchUp s))

/-- `java_jvms_ask()` reaching the JVMs. -/
def askJvms (s : St) : St :=
  { s with mark := false, stale := false, asks := s.asks + 1 }

/-- `upatch_java_flush()`. -/
def flush (s : St) : St :=
  if s.pending ≠ 0 ∨ s.leftover = true then
    { askJvms s with pending := 0, leftover := false }
  else { s with pending := 0, leftover := false }

/-- Where a kill stops a command: between two changes, or in one. -/
inductive Stop where
  | between
  | beforeMark
  | afterMark

/-- A command killed after `k` changes, or in the next one. -/
def killed (s : St) (k : Nat) (stop : Stop) : St :=
  let t := changes k (defer s)
  match stop with
  | .between => t
  | .beforeMark => archiveOnly t
  | .afterMark => markOnly t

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
  | succ k ih => exact ih _ (change_inv (catchUp s))

theorem defer_inv (s : St) (h : s.stale = true → s.mark = true) :
    Inv (defer s) := by
  simp [Inv, defer]
  exact h

/-- However a command is killed, an index no JVM was asked for has the
mark. -/
theorem killed_marked (s : St) (k : Nat) (stop : Stop)
    (h : s.stale = true → s.mark = true) :
    (killed s k stop).stale = true → (killed s k stop).mark = true := by
  have hi := (changes_inv k (defer s) (defer_inv s h)).1
  unfold killed
  cases stop
  · exact hi
  · simp only [archiveOnly, catchUp]
    split <;> simp_all
  · simp [markOnly]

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

theorem changes_behind (k : Nat) (s : St) (h : s.behind = false) :
    (changes k s).behind = false := by
  induction k generalizing s with
  | zero => exact h
  | succ k ih => exact ih _ rfl

/-- A command with a change of its own leaves no index behind the
archive. -/
theorem next_change_catches_up (s : St) (k : Nat) :
    (command s (k + 1)).behind = false := by
  have h : (changes (k + 1) (defer s)).behind = false :=
    changes_behind k _ rfl
  unfold command flush
  split <;> simpa [askJvms] using h

theorem changes_leftover (k : Nat) (s : St) (h : s.behind = false) :
    (changes k s).leftover = s.leftover := by
  induction k generalizing s with
  | zero => rfl
  | succ k ih =>
    have hc : catchUp s = s := by simp [catchUp, h]
    simp only [changes, hc]
    exact ih (change s) rfl

/-- What the flush takes for a stopped command's change is what the
command found: the mark, or an index behind the archive. -/
theorem leftover_is_earlier (s : St) (k : Nat) :
    (changes k (defer s)).leftover =
      (s.mark || (s.behind && decide (k > 0))) := by
  cases k with
  | zero => simp [changes, defer]
  | succ k =>
    simp only [changes]
    rw [changes_leftover k _ rfl]
    cases hb : s.behind <;> cases hm : s.mark <;>
      simp [change, catchUp, defer, hb, hm]

/-- A change that the index did not follow is a stopped command's to the
next one that makes a change. -/
theorem behind_is_leftover (s : St) (k : Nat) (h : s.behind = true) :
    (changes (k + 1) (defer s)).leftover = true := by
  simp [leftover_is_earlier, h]

/-- A change that writes its index before its mark, stopped between the
two. -/
def indexOnly (s : St) : St := { s with stale := true }

/-- With the mark after the index, a kill between them leaves a stale
index that the next command asks no JVM for. -/
theorem mark_after_loses :
    let s : St := { mark := false, stale := false, behind := false,
                    leftover := false, pending := 0, asks := 0 }
    (indexOnly (defer s)).mark = false ∧
      (command (indexOnly (defer s)) 0).stale = true ∧
      (command (indexOnly (defer s)) 0).asks = 0 := by
  decide

/-- With the mark first, the same kill is repaired by the next command. -/
theorem mark_first_repairs :
    let s : St := { mark := false, stale := false, behind := false,
                    leftover := false, pending := 0, asks := 0 }
    (command (killed s 0 .afterMark) 0).asks = 1 ∧
      (command (killed s 1 .between) 0).stale = false := by
  decide

/-- Without the catch-up the next command takes the change of a command
stopped before its mark for its own; with it, it does not. -/
theorem no_catch_up_loses :
    let s : St := { mark := false, stale := false, behind := false,
                    leftover := false, pending := 0, asks := 0 }
    let left := killed s 0 .beforeMark
    left.behind = true ∧ left.mark = false ∧
      (change (defer left)).leftover = false ∧
      (changes 1 (defer left)).leftover = true := by
  decide

end Shirudo.JavaMark
