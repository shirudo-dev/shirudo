-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import Shirudo.EventlogRecord

namespace EventlogLine
open Shirudo.EventlogRecord
open Shirudo.Measured (Event)

abbrev Status := BitVec 32
def invalid : Status := -22

/-- The last dispatched state, even when a later member is rejected.
The Boolean records whether dispatch reached the end. -/
structure Dispatch where
  top : Top
  accepted : Bool
  invalidMember : Bool

def Dispatch.result (d : Dispatch) : Option Top :=
  if d.accepted then some d.top else none

private def rejectedMember (t : Top) : JVal → Bool
  | .obj ms =>
    match entryObj t.name t.payload ms with
    | some e => e.seenName && e.seenPayload && !memberValid e.name e.payload
    | none => false
  | _ => false

private def dispatchSet (t : Top) : List JVal → Dispatch
  | [] => ⟨t, true, false⟩
  | x :: xs =>
    match setElem t x with
    | some t' => dispatchSet t' xs
    | none => ⟨t, false, rejectedMember t x⟩

private theorem dispatchSet_result (t : Top) (xs : List JVal) :
    (dispatchSet t xs).result = xs.foldlM setElem t := by
  induction xs generalizing t with
  | nil => rfl
  | cons x xs ih =>
    cases h : setElem t x <;> simp only [dispatchSet, h, List.foldlM_cons, ih] <;> rfl

private def dispatchOption (t : Top) : Option Top → Dispatch
  | some t' => ⟨t', true, false⟩
  | none => ⟨t, false, false⟩

@[simp] private theorem dispatchOption_result (t : Top) (r : Option Top) :
    (dispatchOption t r).result = r := by
  cases r <;> rfl

private def dispatchMember (isInit : Bool) (t : Top) (m : Str × JVal) : Dispatch :=
  if isInit && decide (m.1 = kSet) && !t.namedSet then
    match m.2 with
    | .arr xs => dispatchSet { t with namedSet := true } xs
    | _ => dispatchOption t (topMember isInit t m)
  else dispatchOption t (topMember isInit t m)

private theorem dispatchMember_result (isInit : Bool) (t : Top) (m : Str × JVal) :
    (dispatchMember isInit t m).result = topMember isInit t m := by
  rcases m with ⟨key, value⟩
  by_cases h : (isInit && decide (key = kSet) && !t.namedSet) = true
  · have hs : (isInit = true ∧ key = kSet) ∧ t.namedSet = false := by
      simpa only [Bool.and_eq_true, decide_eq_true_eq, Bool.not_eq_true'] using h
    obtain ⟨⟨hi, hk⟩, hn⟩ := hs
    subst isInit
    subst key
    cases value <;>
      simp [dispatchMember, hn, topMember, kSet_ne, dispatchSet_result]
  · have hs : (isInit && decide (key = kSet) && !t.namedSet) = false :=
      Bool.eq_false_iff.mpr h
    simp only [dispatchMember, hs, Bool.false_eq_true, ite_false, dispatchOption_result]

private def dispatchMembers (isInit : Bool) (t : Top) : List (Str × JVal) → Dispatch
  | [] => ⟨t, true, false⟩
  | m :: ms =>
    let d := dispatchMember isInit t m
    if d.accepted then dispatchMembers isInit d.top ms else d

private theorem dispatchMembers_result (isInit : Bool) (t : Top) (ms : List (Str × JVal)) :
    (dispatchMembers isInit t ms).result = ms.foldlM (topMember isInit) t := by
  induction ms generalizing t with
  | nil => rfl
  | cons m ms ih =>
    simp only [dispatchMembers, List.foldlM_cons]
    rw [← dispatchMember_result]
    rcases dispatchMember isInit t m with ⟨t', b, bad⟩
    cases b
    · rfl
    · exact ih t'

def dispatch (isInit : Bool) : JVal → Dispatch
  | .obj ms => dispatchMembers isInit {} ms
  | _ => ⟨{}, false, false⟩

theorem dispatch_result (isInit : Bool) (val : JVal) :
    (dispatch isInit val).result =
      match val with
      | .obj ms => ms.foldlM (topMember isInit) {}
      | _ => none := by
  cases val <;> first | exact dispatchMembers_result _ _ _ | rfl

def event (load : Bool) (name payload : Str) : Event :=
  if load then .load name payload else .unload name payload

def Dispatch.loads (d : Dispatch) : List Event :=
  d.top.loads.map fun p => .load p.1 (canonicalPayload p.2)

def finish (t : Top) : Option (List Event) :=
  match upatchRecordClass t.type with
  | none => some []
  | some (_, load) =>
    if t.upatchSeen && memberValid t.name t.payload then some [event load t.name (canonicalPayload t.payload)]
    else none

private theorem finish_eq (t : Top) :
    finish t =
      if LoadType t.type ∨ UnloadType t.type then
        if t.upatchSeen && memberValid t.name t.payload then
          some [if LoadType t.type then .load t.name (canonicalPayload t.payload) else .unload t.name (canonicalPayload t.payload)]
        else none
      else some [] := by
  have h := upatchRecordClass_direction t.type
  cases hc : upatchRecordClass t.type with
  | none =>
    rw [hc] at h
    by_cases hl : LoadType t.type <;> by_cases hu : UnloadType t.type <;>
      simp_all [finish]
  | some c =>
    obtain ⟨kind, load⟩ := c
    cases load <;> by_cases hl : LoadType t.type <;> by_cases hu : UnloadType t.type <;>
      simp_all [finish, event]

/-- With a nonfailing sink, the schema decision and events agree with
the existing model. Dispatch additionally retains a rejected prefix. -/
theorem upatchesLine_dispatch (isInit : Bool) (val : JVal) :
    upatchesLine isInit val =
      let d := dispatch isInit val
      if d.accepted then
        if isInit then some (.init :: d.loads) else finish d.top
      else none := by
  cases val <;> simp only [upatchesLine] <;>
    first | rfl | skip
  rw [← dispatchMembers_result]
  change (match (dispatch isInit (.obj _)).result with
    | none => none
    | some t => _) = _
  cases dispatch isInit (.obj _) with
  | mk t b bad => cases b <;> simp [Dispatch.result, Dispatch.loads, finish_eq]

/-- The callback status depends on its preceding attempted events. The
first nonzero result stops dispatch, and the failed attempt is retained. -/
abbrev Sink := List Event → Event → Status

structure Delivery where
  attempted : List Event
  status : Status

def deliver (sink : Sink) (prior : List Event) : List Event → Delivery
  | [] => ⟨prior, 0⟩
  | e :: es =>
    let rc := sink prior e
    if rc = 0 then deliver sink (prior ++ [e]) es else ⟨prior ++ [e], rc⟩

def parseDelivery (sink : Sink) (prior : List Event) (d : Dispatch) : Delivery :=
  deliver sink prior d.loads

/-- The line reads the saved set callback status only when parsing fails.
A line that makes no set callback leaves it alone. -/
def savedStatus (incoming : Status) (d : Dispatch) (r : Delivery) : Status :=
  if r.status ≠ 0 then r.status
  else if d.invalidMember then invalid
  else if d.loads.isEmpty then incoming else 0

def parseRejected (d : Dispatch) (r : Delivery) : Prop := d.accepted = false ∨ r.status ≠ 0

instance (d : Dispatch) (r : Delivery) : Decidable (parseRejected d r) :=
  inferInstanceAs (Decidable (d.accepted = false ∨ r.status ≠ 0))

def postDelivery (sink : Sink) (prior : List Event) (t : Top) : Delivery :=
  match finish t with
  | none => ⟨prior, invalid⟩
  | some events => deliver sink prior events

def parsedDelivery (sink : Sink) (prior : List Event) (incoming : Status)
    (isInit : Bool) (d : Dispatch) : Delivery :=
  let parsed := parseDelivery sink prior d
  if parseRejected d parsed then
    let rc := savedStatus incoming d parsed
    ⟨parsed.attempted, if rc = 0 then invalid else rc⟩
  else if isInit then parsed
  else postDelivery sink parsed.attempted d.top

/-- Progress and errno behavior beyond the Option model. The caller
supplies the saved status and callback outcomes. -/
def lineDelivery (sink : Sink) (prior : List Event) (incoming : Status)
    (isInit : Bool) (val : JVal) : Delivery :=
  let first := deliver sink prior (if isInit then [.init] else [])
  if first.status ≠ 0 then first
  else parsedDelivery sink first.attempted incoming isInit (dispatch isInit val)


private theorem nonInitMember (t : Top) (m : Str × JVal) :
    (dispatchMember false t m).top.loads = t.loads := by
  simp only [dispatchMember, Bool.false_and, Bool.false_eq_true, ite_false]
  cases h : topMember false t m with
  | none => rfl
  | some dest =>
    change dest.loads = t.loads
    unfold topMember at h
    simp only [Bool.false_and, Bool.false_eq_true, ite_false] at h
    repeat first
    | contradiction
    | cases Option.some.inj h; rfl
    | split at h

private theorem nonInitMembers (t : Top) (ms : List (Str × JVal)) :
    (dispatchMembers false t ms).top.loads = t.loads := by
  induction ms generalizing t with
  | nil => rfl
  | cons m ms ih =>
    simp only [dispatchMembers]
    split
    · exact (ih _).trans (nonInitMember _ _)
    · exact nonInitMember _ _

theorem nonInitLoads (val : JVal) : (dispatch false val).loads = [] := by
  cases val <;> first | rfl | simp [dispatch, Dispatch.loads, nonInitMembers]

theorem deliver_nonfailing (prior es : List Event) :
    deliver (fun _ _ => 0) prior es = ⟨prior ++ es, 0⟩ := by
  induction es generalizing prior with
  | nil => simp [deliver]
  | cons e es ih =>
    change deliver (fun _ _ => 0) (prior ++ [e]) es = _
    rw [ih, List.append_assoc]
    rfl

theorem deliver_single (sink : Sink) (prior : List Event) (ev : Event) :
    deliver sink prior [ev] = ⟨prior ++ [ev], sink prior ev⟩ := by
  unfold deliver
  by_cases h : sink prior ev = 0
  · rw [ite_eq_left h, h]
    rfl
  · rw [ite_eq_right h]

/-- With a zero saved status and a nonfailing sink, the new outcome
agrees with the original model on success and reports EINVAL on error. -/
theorem lineDelivery_upatchesLine (prior : List Event) (isInit : Bool) (val : JVal) :
    let out := lineDelivery (fun _ _ => 0) prior 0 isInit val
    match upatchesLine isInit val with
    | none => out.status = invalid
    | some events => out = ⟨prior ++ events, 0⟩ := by
  rw [upatchesLine_dispatch]
  cases isInit
  · simp only [lineDelivery, Bool.false_eq_true, ite_false, deliver_nonfailing, List.append_nil,
      ne_eq, not_true_eq_false, parsedDelivery, parseDelivery, parseRejected, nonInitLoads]
    cases (dispatch false val).accepted
    · simp [savedStatus, invalid]
    · cases hf : finish (dispatch false val).top
      · simp [hf, postDelivery]
      · simp only [Bool.true_eq_false, false_or, ite_false, postDelivery, hf]
        exact deliver_nonfailing _ _
  · simp only [lineDelivery, ite_true, deliver_nonfailing, ne_eq, not_true_eq_false,
      ite_false, parsedDelivery, parseDelivery, parseRejected]
    cases (dispatch true val).accepted <;> simp [savedStatus, List.append_assoc, invalid]

end EventlogLine
