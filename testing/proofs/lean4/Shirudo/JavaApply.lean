-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

/-!
What a JVM installs and takes out when its agent applies the index of
shields, `Agent.apply()` of upatches/java-agent, after the Java loads
and unloads of one segment of a tree sync, which change the index
(`write_index_and_options()` of util/java_agent.c) and ask the JVM once
at the end (`upatch_java_flush()`).

The index maps a shield's name to its payload. An `add` puts a name in
with a payload and a `delete` takes it out (`step`). `Agent.apply()`
runs two loops. The first takes out each shield it runs that the index
no longer names, or names with another payload (`uninstalls`,
`afterUninstall`). The second installs each shield the index names that
it does not run then (`installs`, `apply`). A shield whose install
fails, one skipped for the JVM's Java version and one whose transformer
threw are left out: every install here succeeds.

The unload of `java-agent` removes the index (`write_options()`), and
the agent's watch, `Stub.Watch.run()`, then stops the implementation,
whose `Agent.stop()` takes every shield out. `unloaded` is what a JVM
runs after that, the first loop of an apply with an index that names
no shield (`noShields`).

A shield loaded with `--no-java-attach` is held back from the JVMs that
started before its load: the second loop of an attached apply passes
over it (`Index.heldFrom()`). `held n` says that for one JVM, and
`applyHeld` is its apply. A JVM that is starting, and one started after
the load, holds back no shield and runs `apply`.

The theorems:

- `apply_eq`: after an apply the JVM runs the index.
- `in_line_quiet`: a shield the JVM runs as the index names it is
  neither taken out nor installed.
- `segment_cancel`: a JVM in line with the index before a segment sees
  no event for a name the segment leaves as it was, whatever the
  segment did to it in between.
- `add_delete_cancels`: an `add` of a name and a later `delete` of it,
  with no `add` of it after, leave the index without it; with
  `segment_cancel`, a JVM that did not run the shield never installs it.
- `delete_add_swaps`: a `delete` and an `add` with another payload make
  one apply take the old shield out and install the new one.
- `late_jvm_converges`: a JVM that started inside the segment and runs
  the index as it was then runs the final index after the apply.
- `unloaded_runs_none` and `unloaded_takes_out`: once `java-agent` is
  gone a JVM runs no shield, and takes out each one it ran.
- `reloaded_runs_index`: `java-agent` loaded again, an apply has the
  JVM run the index, whatever it ran before the unload.
- `held_stays_out`: a JVM that does not run a held shield does not run
  it after an apply of any index, so no other load, unload or sync
  brings it in.
- `held_leaves_rest`: a shield that is not held runs as the index names
  it after the apply.
- `held_none_is_apply`: with no shield held, that apply is `apply`, so
  a hold that ends has the JVM run the index.

`unbatched_installs` shows that the one ask is what cancels: an apply
after the `add` installs the shield, and one after the `delete` takes it
out. `late_needs_ask` shows why the flush asks though the segment left
the index as it was: a JVM started after the `add` runs the shield, and
only the apply takes it out. `kept_past_unload` shows what the watch is
for: a JVM that is told nothing at the unload of `java-agent` still
runs a shield that the target unloads after it. The model follows the
Java and the C by review.
-/

namespace Shirudo.JavaApply

/-- A name to its payload. -/
abbrev Index := Nat → Option Nat

/-- A Java load or unload of a shield. -/
inductive Op where
  | add (name payload : Nat)
  | delete (name : Nat)

/-- The index after one operation. -/
def step (idx : Index) : Op → Index
  | .add n p => fun m => if m = n then some p else idx m
  | .delete n => fun m => if m = n then none else idx m

def run (idx : Index) (ops : List Op) : Index := ops.foldl step idx

/-- The first loop of `Agent.apply()` takes the shield `n` out. -/
def uninstalls (idx inst : Index) (n : Nat) : Prop :=
  ∃ q, inst n = some q ∧ idx n ≠ some q

/-- What the JVM runs after that loop. -/
def afterUninstall (idx inst : Index) : Index :=
  fun n => if inst n = idx n then inst n else none

/-- The second loop installs the shield `n`. -/
def installs (idx inst : Index) (n : Nat) : Prop :=
  ∃ p, idx n = some p ∧ afterUninstall idx inst n = none

/-- What the JVM runs after `Agent.apply()`. -/
def apply (idx inst : Index) : Index :=
  fun n => match afterUninstall idx inst n with
    | some q => some q
    | none => idx n

/-- After an apply the JVM runs the index. -/
theorem apply_eq (idx inst : Index) : apply idx inst = idx := by
  funext n
  unfold apply afterUninstall
  by_cases h : inst n = idx n
  · simp only [h, ite_true]
    cases idx n <;> rfl
  · simp [h]

/-- A shield the JVM runs as the index names it stays as it is. -/
theorem in_line_quiet (idx inst : Index) (n : Nat) (h : inst n = idx n) :
    ¬ uninstalls idx inst n ∧ ¬ installs idx inst n := by
  constructor
  · rintro ⟨q, hq, hne⟩
    exact hne (h ▸ hq)
  · rintro ⟨p, hp, ha⟩
    simp [afterUninstall, h, hp] at ha

/-- A JVM in line with the index before a segment sees no event for a
name the segment leaves as it was. -/
theorem segment_cancel (idx inst : Index) (ops : List Op) (n : Nat)
    (hin : inst n = idx n) (hsame : run idx ops n = idx n) :
    ¬ uninstalls (run idx ops) inst n ∧ ¬ installs (run idx ops) inst n :=
  in_line_quiet (run idx ops) inst n (hin.trans hsame.symm)

theorem run_append (idx : Index) (a b : List Op) :
    run idx (a ++ b) = run (run idx a) b := by
  simp [run, List.foldl_append]

/-- No operation of the list adds the name. -/
def noAdd (n : Nat) : List Op → Prop
  | [] => True
  | .add m _ :: os => m ≠ n ∧ noAdd n os
  | .delete _ :: os => noAdd n os

/-- A name the index lacks stays out through operations that do not
add it. -/
theorem run_stays_out (idx : Index) (ops : List Op) (n : Nat)
    (h0 : idx n = none) (h : noAdd n ops) : run idx ops n = none := by
  induction ops generalizing idx with
  | nil => simpa [run]
  | cons o os ih =>
    cases o with
    | add m p =>
      obtain ⟨hm, hos⟩ := h
      have : step idx (.add m p) n = none := by
        simp [step, Ne.symm hm, h0]
      exact ih _ this hos
    | delete m =>
      have : step idx (.delete m) n = none := by
        simp only [step]
        split <;> simp_all
      exact ih _ this h

/-- An `add` of a name and a later `delete` of it, with no `add` of it
after, leave the index without it. -/
theorem add_delete_cancels (idx : Index) (pre mid post : List Op)
    (n p : Nat) (hpost : noAdd n post) :
    run idx (pre ++ [Op.add n p] ++ mid ++ [Op.delete n] ++ post) n = none := by
  rw [run_append, run_append]
  apply run_stays_out _ _ _ _ hpost
  simp [run, step]

/-- A JVM that did not run a shield, and a segment that adds and deletes
it: the JVM never installs it. -/
theorem add_delete_never_installed (idx inst : Index)
    (pre mid post : List Op) (n p : Nat) (h0 : idx n = none)
    (hin : inst n = idx n) (hpost : noAdd n post) :
    ¬ installs (run idx (pre ++ [Op.add n p] ++ mid ++ [Op.delete n] ++ post))
        inst n :=
  (segment_cancel idx inst _ n hin
    ((add_delete_cancels idx pre mid post n p hpost).trans h0.symm)).2

/-- A `delete` and an `add` with another payload: one apply takes the
old shield out and installs the new one. -/
theorem delete_add_swaps (idx : Index) (n p q : Nat) (h0 : idx n = some p)
    (hne : p ≠ q) :
    uninstalls (run idx [Op.delete n, Op.add n q]) idx n ∧
      installs (run idx [Op.delete n, Op.add n q]) idx n := by
  have hr : run idx [Op.delete n, Op.add n q] n = some q := by
    simp [run, step]
  constructor
  · exact ⟨p, h0, by simp [hr, Ne.symm hne]⟩
  · refine ⟨q, hr, ?_⟩
    simp [afterUninstall, hr, h0, hne]

/-- A JVM that started inside the segment runs the final index after
the apply. -/
theorem late_jvm_converges (idx : Index) (pre post : List Op) :
    apply (run idx (pre ++ post)) (run idx pre) = run idx (pre ++ post) :=
  apply_eq _ _

/-- Asked after each operation, a JVM installs the shield and then
takes it out. -/
theorem unbatched_installs (idx : Index) (n p : Nat) (h0 : idx n = none) :
    installs (run idx [Op.add n p]) idx n ∧
      uninstalls (run idx [Op.add n p, Op.delete n])
        (apply (run idx [Op.add n p]) idx) n := by
  constructor
  · exact ⟨p, by simp [run, step], by simp [afterUninstall, h0, run, step]⟩
  · rw [apply_eq]
    exact ⟨p, by simp [run, step], by simp [run, step]⟩

/-- The segment left the index as it was, and a JVM started after its
`add` still has the shield to take out. -/
theorem late_needs_ask (idx : Index) (n p : Nat) (h0 : idx n = none) :
    run idx [Op.add n p, Op.delete n] n = idx n ∧
      uninstalls (run idx [Op.add n p, Op.delete n]) (run idx [Op.add n p]) n := by
  constructor
  · simp [run, step, h0]
  · exact ⟨p, by simp [run, step], by simp [run, step]⟩

/-- An index that names no shield. -/
def noShields : Index := fun _ => none

/-- What a JVM runs once its watch found the index gone: `Agent.stop()`. -/
def unloaded (inst : Index) : Index := afterUninstall noShields inst

/-- Once `java-agent` is gone a JVM runs no shield. -/
theorem unloaded_runs_none (inst : Index) : unloaded inst = noShields := by
  funext n
  unfold unloaded afterUninstall noShields
  split <;> simp_all

/-- It takes out each shield it ran. -/
theorem unloaded_takes_out (inst : Index) (n q : Nat) (h : inst n = some q) :
    uninstalls noShields inst n :=
  ⟨q, h, by simp [noShields]⟩

/-- `java-agent` loaded again, an apply has the JVM run the index. -/
theorem reloaded_runs_index (idx inst : Index) :
    apply idx (unloaded inst) = idx :=
  apply_eq _ _

/-- A JVM told nothing at the unload of `java-agent` keeps what it ran,
also a shield the target unloads after it: no apply follows. -/
theorem kept_past_unload (idx : Index) (n p : Nat) (h : idx n = some p) :
    run idx [Op.delete n] n = none ∧ idx n ≠ unloaded idx n := by
  constructor
  · simp [run, step]
  · rw [unloaded_runs_none]
    simp [h, noShields]

/-- What the JVM runs after an attached `Agent.apply()` that passes over
the shields held back from it. -/
def applyHeld (held : Nat → Bool) (idx inst : Index) : Index :=
  fun n => match afterUninstall idx inst n with
    | some q => some q
    | none => if held n then none else idx n

/-- A JVM that does not run a held shield does not run it after an apply
of any index. -/
theorem held_stays_out (held : Nat → Bool) (idx inst : Index) (n : Nat)
    (hh : held n = true) (h0 : inst n = none) :
    applyHeld held idx inst n = none := by
  simp [applyHeld, afterUninstall, h0, hh]

/-- A shield that is not held runs as the index names it. -/
theorem held_leaves_rest (held : Nat → Bool) (idx inst : Index) (n : Nat)
    (hh : held n = false) : applyHeld held idx inst n = idx n := by
  have h := congrFun (apply_eq idx inst) n
  unfold apply at h
  simpa [applyHeld, hh] using h

/-- With no shield held the JVM runs the index. -/
theorem held_none_is_apply (idx inst : Index) :
    applyHeld (fun _ => false) idx inst = apply idx inst := by
  funext n
  simp [applyHeld, apply]

end Shirudo.JavaApply
