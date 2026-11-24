-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import MeasuredLoadResult

open CC Measured ShirudoClight
namespace MeasuredRefinement

/-- C arguments encoding the three events supplied by the eventlog walk.
An init ignores both pointers. An unload consults only the name. -/
inductive EventArgs (m : Mem) (s a : Address) : Event → BitVec 32 → Val → Val → Prop where
  | init (name payload : Val) : EventArgs m s a .init 0 name payload
  | unload (n : Address) (ns ps : List UInt8) (payload : Val)
      (hn : n.string m ns) :
      EventArgs m s a (.unload ns ps) 2 n.val payload
  | load (n p : Address) (ns ps : List UInt8)
      (hn : n.string m ns) (hp : p.string m ps)
      (hna : n.block ≠ a.block) (hpa : p.block ≠ a.block)
      (hns : n.block ≠ s.block) (hps : p.block ≠ s.block) :
      EventArgs m s a (.load ns ps) 1 n.val p.val

/-- Exact generated measured_event refinement to Shirudo.Measured.measuredEvent.
Success returns 0 and represents the model's full result table. Errors return
the corresponding errno and need not preserve the table. -/
theorem measured_event_refines (strcmp : StrcmpContract) (copy : StrscpyContract)
    {m : Mem} {s a : Address} {es : List Entry} {e : Event}
    {code : BitVec 32} {name payload : Val}
    (lay : Layout m s a) (hr : Reading m s a es)
    (fits : ∀ en ∈ es, EntryFits en) (args : EventArgs m s a e code name payload) :
    TableRuns s a (.Callstate (.Internal event) [.Vint code, name, payload, s.val] .Kstop m)
      (Shirudo.Measured.measuredEvent es e) := by
  cases args with
  | init name payload => exact init_event_refines lay hr name payload
  | unload _ _ _ payload hn => exact unload_event_refines strcmp lay hr fits hn payload
  | load _ _ _ _ hn hp hna hpa hns hps =>
      exact load_event_refines strcmp copy lay hr fits hn hp hna hpa hns hps

private theorem table_terminates {s a : Address} {start : State} {outcome : Except Error (List Entry)}
    (run : TableRuns s a start outcome) :
    Acc (fun next source => ∃ trace, Step2 ge source trace next) start := by
  cases outcome with
  | ok es =>
      obtain ⟨mf, r, _⟩ := run
      exact terminates Measured.prog r (return_stops ge _ mf)
  | error err =>
      obtain ⟨mf, r⟩ := run
      exact terminates Measured.prog r (return_stops ge _ mf)

theorem measured_event_terminates (strcmp : StrcmpContract) (copy : StrscpyContract)
    {m : Mem} {s a : Address} {es : List Entry} {e : Event}
    {code : BitVec 32} {name payload : Val}
    (lay : Layout m s a) (hr : Reading m s a es) (fits : ∀ en ∈ es, EntryFits en)
    (args : EventArgs m s a e code name payload) :
    Acc (fun next source => ∃ trace, Step2 ge source trace next)
      (.Callstate (.Internal event) [.Vint code, name, payload, s.val] .Kstop m) :=
  table_terminates (measured_event_refines strcmp copy lay hr fits args)

#print axioms measured_event_refines
#print axioms measured_event_terminates

end MeasuredRefinement
