-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

/-!
How the running JVMs are asked about the Java upatches a segment of a
tree sync, a tree leave, a `bpm` command or a key revocation loads and
unloads, in builtin-upatch.c.

The caller defers the asks (`upatch_java_defer()`), runs its loads and
unloads, and asks once at the end (`upatch_java_flush()`). After each
Java load or unload has taken effect, `java_shields_ask()` returns
when no `java-agent` is loaded, counts the change as pending while the
asks are deferred, and otherwise asks the JVMs. An unload of
`java-agent` first asks about what is pending (`upatch_java_ask()` with
`always` false in `upatch_unload()`), and a tree leave asks before it
unloads `java-agent` whatever is pending (`always` true); the ask keeps
the deferral. The flush asks only when something is pending. A
`java-agent` load is a load of the agent, after which it is loaded; a
deferred one also writes the index's digest to `apply`, from which the
agents already in JVMs put their shields back: that asks no JVM and
leaves the change pending, so it is no step here. A
BPF operation and a failed one change nothing here, and an operation
that stops the run ends the list: every theorem holds for every list,
and so for every prefix of one.

The model keeps whether `java-agent` is loaded, the deferral, the
pending count and the number of asks. Which JVMs an ask reaches, every
one when a load is among the changes and only those that run the agent
otherwise, is left out: it changes no count here. `lost` records a change that no
JVM can be told of: `java-agent` left while it was pending. The
theorems:

- `pending_needs_agent`: while the asks are deferred, a pending change
  means `java-agent` is loaded.
- `no_change_lost`: no run loses a change, and the flush leaves none
  pending.
- `one_ask_without_agent_unload`: a segment without an unload of
  `java-agent` asks once when a Java change ran with the agent loaded,
  and otherwise not at all.
- `asks_bounded`: a segment asks at most once more than it unloads
  `java-agent`.

`lost_without_ask` shows the ask before `java-agent` leaves is needed:
without it, a shield loaded and then `java-agent` unloaded in one
segment loses the shield's change. `upatch_java_drop()`, which the boot
uses to end a deferral without asking, is not modelled: no JVM runs
then. Neither is the mark a command stopped before its flush leaves
(`java_unasked()`), which has the next flush ask though nothing is
pending: the theorems are for a segment that starts without it, and
`Shirudo.JavaMark` models the mark. Which shields a JVM installs and
takes out at an ask is `Shirudo.JavaApply`'s, and so is what a JVM does
once `java-agent` is gone: it takes every shield out without being
asked, so a change `lost` here leaves no shield running. The model
follows the C by review.
-/

namespace Shirudo.JavaBatch

/-- An operation of a batch. -/
inductive Op where
  /-- A Java load or unload of a shield. -/
  | shield
  /-- A load of `java-agent`. -/
  | agentLoad
  /-- An unload of `java-agent`; `always` for a tree leave. -/
  | agentUnload (always : Bool)
  /-- A BPF operation, or one that failed. -/
  | other
  deriving DecidableEq

structure St where
  agent : Bool
  deferred : Bool
  pending : Nat
  asks : Nat
  lost : Bool

/-- `java_shields_ask()` after a change has taken effect. -/
def attach (s : St) : St :=
  if !s.agent then s
  else if s.deferred then { s with pending := s.pending + 1 }
  else { s with asks := s.asks + 1 }

/-- `java_batch_ask()`: an attach with the asks not deferred. -/
def batchAsk (s : St) : St :=
  let t := attach { s with deferred := false, pending := 0 }
  { t with deferred := s.deferred }

/-- `upatch_java_ask()`. -/
def ask (always : Bool) (s : St) : St :=
  if s.pending = 0 ∧ !always then s else batchAsk s

/-- `java-agent` leaves: what is still pending can no longer be told. -/
def agentGone (s : St) : St :=
  { s with agent := false, lost := s.lost || decide (s.pending > 0) }

/-- One operation, as the C runs it. -/
def step (s : St) : Op → St
  | .shield => attach s
  | .agentLoad => attach { s with agent := true }
  | .agentUnload always => attach (agentGone (ask always s))
  | .other => s

def run (s : St) (ops : List Op) : St := ops.foldl step s

/-- `upatch_java_defer()`. -/
def defer (s : St) : St := { s with deferred := true, pending := 0 }

/-- `upatch_java_flush()`. -/
def flush (s : St) : St :=
  if s.pending = 0 then { s with deferred := false }
  else batchAsk { s with deferred := false }

/-- A segment: defer, its operations, flush. -/
def segment (s : St) (ops : List Op) : St := flush (run (defer s) ops)

/-- The deferral holds through the operations. -/
theorem run_deferred (s : St) (ops : List Op) (h : s.deferred = true) :
    (run s ops).deferred = true := by
  induction ops generalizing s with
  | nil => simpa [run]
  | cons o os ih =>
    apply ih
    cases o <;>
      simp_all [step, attach, ask, batchAsk, agentGone] <;> split <;>
      simp_all <;> split <;> simp_all

/-- The invariant of a deferred run. -/
def Inv (s : St) : Prop := s.deferred = true ∧ (s.pending > 0 → s.agent = true)

theorem step_inv (s : St) (o : Op) (h : Inv s) : Inv (step s o) := by
  obtain ⟨hd, hp⟩ := h
  cases o with
  | shield =>
    unfold step attach
    by_cases ha : s.agent <;> simp_all [Inv]
  | agentLoad =>
    unfold step attach
    simp_all [Inv]
  | agentUnload always =>
    unfold step ask
    by_cases hc : s.pending = 0 ∧ !always
    · simp only [hc, and_self, ite_true]
      simp [attach, agentGone, Inv, hd]
      omega
    · simp only [hc, ite_false]
      simp [batchAsk, attach, agentGone, Inv, hd]
      split <;> simp
  | other => exact ⟨hd, hp⟩

theorem run_inv (s : St) (ops : List Op) (h : Inv s) : Inv (run s ops) := by
  induction ops generalizing s with
  | nil => simpa [run]
  | cons o os ih => exact ih _ (step_inv s o h)

/-- While the asks are deferred, a pending change means `java-agent` is
loaded: the flush that asks about it reaches the JVMs. -/
theorem pending_needs_agent (s : St) (ops : List Op) :
    (run (defer s) ops).pending > 0 → (run (defer s) ops).agent = true :=
  (run_inv (defer s) ops ⟨rfl, by simp [defer]⟩).2

theorem step_lost (s : St) (o : Op) (h : Inv s) (hl : s.lost = false) :
    (step s o).lost = false := by
  obtain ⟨hd, _⟩ := h
  cases o with
  | shield => unfold step attach; split <;> (try split) <;> simp_all
  | agentLoad => unfold step attach; split <;> (try split) <;> simp_all
  | agentUnload always =>
    unfold step ask
    by_cases hc : s.pending = 0 ∧ !always
    · simp only [hc, and_self, ite_true]
      simp [attach, agentGone, hl, hc.1]
    · simp only [hc, ite_false]
      simp [batchAsk, attach, agentGone, hl]
      split <;> simp_all
  | other => simpa [step]

theorem run_lost (s : St) (ops : List Op) (h : Inv s) (hl : s.lost = false) :
    (run s ops).lost = false := by
  induction ops generalizing s with
  | nil => simpa [run]
  | cons o os ih => exact ih _ (step_inv s o h) (step_lost s o h hl)

/-- No segment loses a change, and none is pending after it. -/
theorem no_change_lost (s : St) (ops : List Op) (hl : s.lost = false) :
    (segment s ops).lost = false ∧ (segment s ops).pending = 0 := by
  have hi := run_inv (defer s) ops ⟨rfl, by simp [defer]⟩
  have hr := run_lost (defer s) ops ⟨rfl, by simp [defer]⟩ (by simpa [defer])
  unfold segment flush
  split
  · simp_all
  · simp [batchAsk, attach]
    split <;> simp_all

/-- How many unloads of `java-agent` a list holds. -/
def agentUnloads : List Op → Nat
  | [] => 0
  | .agentUnload _ :: os => agentUnloads os + 1
  | _ :: os => agentUnloads os

/-- A deferred step asks only when it unloads `java-agent`, and then at
most once. -/
theorem step_asks (s : St) (o : Op) (h : s.deferred = true) :
    (step s o).asks ≤ s.asks + agentUnloads [o] := by
  cases o with
  | shield => unfold step attach; split <;> (try split) <;> simp_all [agentUnloads]
  | agentLoad => unfold step attach; simp_all [agentUnloads]
  | agentUnload always =>
    unfold step ask
    by_cases hc : s.pending = 0 ∧ !always
    · simp only [hc, and_self, ite_true]
      simp [attach, agentGone, agentUnloads]
    · simp only [hc, ite_false]
      simp [batchAsk, attach, agentGone, agentUnloads]
      split <;> simp
  | other => simp [step, agentUnloads]

theorem run_asks (s : St) (ops : List Op) (h : s.deferred = true) :
    (run s ops).asks ≤ s.asks + agentUnloads ops := by
  induction ops generalizing s with
  | nil => simp [run, agentUnloads]
  | cons o os ih =>
    have h1 := step_asks s o h
    have h2 := ih (step s o) (run_deferred s [o] h)
    have : agentUnloads (o :: os) = agentUnloads [o] + agentUnloads os := by
      cases o <;> simp [agentUnloads] <;> omega
    simp only [run, List.foldl] at h2 ⊢
    omega

theorem flush_asks (s : St) : (flush s).asks ≤ s.asks + 1 := by
  unfold flush
  split
  · simp
  · simp [batchAsk, attach]; split <;> simp

/-- A segment asks at most once more than it unloads `java-agent`. -/
theorem asks_bounded (s : St) (ops : List Op) :
    (segment s ops).asks ≤ s.asks + agentUnloads ops + 1 := by
  have h1 := run_asks (defer s) ops rfl
  have h2 := flush_asks (run (defer s) ops)
  simp [segment, defer] at h1 h2 ⊢
  omega

/-- Without an unload of `java-agent`, a deferred run asks nothing. -/
theorem run_no_asks (s : St) (ops : List Op) (h : s.deferred = true)
    (hu : agentUnloads ops = 0) : (run s ops).asks = s.asks := by
  have := run_asks s ops h
  have : s.asks ≤ (run s ops).asks := by
    clear this hu
    induction ops generalizing s with
    | nil => simp [run]
    | cons o os ih =>
      have := ih (step s o) (run_deferred s [o] h)
      have : s.asks ≤ (step s o).asks := by
        cases o <;> simp only [step] <;>
          simp [attach, ask, batchAsk, agentGone] <;>
          repeat (first | split | omega | simp_all)
      simp only [run, List.foldl] at *
      omega
  omega

/-- A segment without an unload of `java-agent` asks once when a Java
change ran with the agent loaded, which the pending count says, and
otherwise not at all. -/
theorem one_ask_without_agent_unload (s : St) (ops : List Op)
    (hu : agentUnloads ops = 0) :
    (segment s ops).asks =
      s.asks + if (run (defer s) ops).pending > 0 then 1 else 0 := by
  have h0 := run_no_asks (defer s) ops rfl hu
  have hi := run_inv (defer s) ops ⟨rfl, by simp [defer]⟩
  have hs : (defer s).asks = s.asks := rfl
  unfold segment
  generalize run (defer s) ops = r at h0 hi ⊢
  unfold flush
  by_cases hp : r.pending = 0
  · simp [hp, h0, hs]
  · have ha := hi.2 (by omega)
    simp [hp, batchAsk, attach, ha, h0, hs]

/-- The step of `upatch_unload()` without its ask before `java-agent`
leaves. -/
def stepNoAsk (s : St) : Op → St
  | .agentUnload _ => attach (agentGone s)
  | o => step s o

/-- Without that ask, a shield loaded and `java-agent` unloaded in one
segment lose the shield's change. -/
theorem lost_without_ask :
    let s : St := { agent := true, deferred := false, pending := 0, asks := 0,
                    lost := false }
    ([Op.shield, Op.agentUnload false].foldl stepNoAsk (defer s)).lost = true := by
  decide

/-- With it, the same segment loses nothing and asks once. -/
theorem ask_saves_it :
    let s : St := { agent := true, deferred := false, pending := 0, asks := 0,
                    lost := false }
    (segment s [Op.shield, Op.agentUnload false]).lost = false ∧
      (segment s [Op.shield, Op.agentUnload false]).asks = 1 := by
  decide

end Shirudo.JavaBatch
