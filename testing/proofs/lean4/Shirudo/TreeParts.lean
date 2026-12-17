-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import Shirudo.TreeMerge
import Shirudo.TreeClass

/-!
What a merge run appends of one upatch name, which
tools/shirudo-build/tree-merge.c takes part by part from the block the
merged tree holds and the union's block. The parts of a union are met by
no node together, so a run may leave a part the tree holds as the union
has it and change the others.

`claim` follows `union_claim()`: it walks the block the tree holds for
one part, an operation that is the part's next is the part's, and the
others are left. `claims` follows the loop of `union_mark_held()`, which
does so for each part in the union's order, each from what the parts
before it left, and what every part leaves is loose. A part is in place
(`inPlace`) when `tree_selectors_disjoint()` tells each loose operation
from each operation the tree holds of the part. `partStepsBy ok` follows
`union_steps_of_name()`, with `ok` the parts `union_keep_in_place()`
leaves: a delete of each add held that is loose or of a part `ok` does
not leave, the newest first, then the rest of each part it leaves and
the whole of each other part. `union_keep_in_place()` leaves a part
only once `union_disjoint()` told each loose operation from each one the
part claimed, and `union_disjoint()` answers that two share a node once
the comparisons passed their limit, so the parts it leaves are in place
and not always all of them: that is the hypothesis `hok` of the
theorems. `partSteps` is the run that leaves every part in place, which
`union_keep_in_place()` makes below the limit.

The theorems show that a node that follows the merged tree and then the
run holds what the union's parts hold (`partStepsBy_holds`), which is
what a source gives it (`partRun_holds`), and that a node that followed
the merged tree without stopping never stops at the run when it would
not stop at the union's block (`partStepsBy_go`, `partRun_go`). Both
rest on no node meeting two parts of a union (`unionPartsBy_apart`). A
tree that holds no loose operation gets no delete
(`partSteps_no_loose`), and one that holds every part whole gets no
step, in whatever order it holds their operations (`partSteps_held`).

`steps` of `Shirudo.TreeMerge`, the run that takes a name whole, is the
run of a union taken as one part and left only where the tree holds a
start of it (`steps_eq_partStepsBy`), where that part is in place
(`steps_leaves_inPlace`).

In the example `twoSites` the run that takes one source's part out is
one delete (`east_leaves`), where `steps` deletes both adds and takes
the other again (`east_leaves_whole`), and the next run from the tree's
snapshot appends nothing (`east_left`). Two sources that each extend
their part get the two adds (`both_extend`), and the tree, which then
holds the parts' operations in turn, gets no step from the next run
(`both_extended`). A run that leaves a part that is not in place ends a
node without the build the union gives it
(`loose_delete_needs_inPlace`).

The model reads an operation by its value, where the C marks each
operation the tree holds by its place. `partStepsBy` deletes an add the
tree holds of a part it leaves when a loose operation or one of a part
it does not leave equals it, which takes a selector that
`tree_selectors_disjoint()` tells from itself or that matches no node.
-/

namespace Shirudo.TreeParts

open Shirudo.TreeUnion
open Shirudo.TreeMerge
open Shirudo.TreeClass
open Shirudo.TreeOverlap hiding Op ends

/-! ### What the tree holds of each part -/

/-- The operations of `held` that are the part's next, in order, and
the others. -/
def claim : List Op → List Op → List Op × List Op
  | _, [] => ([], [])
  | [], h :: hs => ([], h :: hs)
  | x :: p, h :: hs =>
    if h = x then (h :: (claim p hs).1, (claim p hs).2)
    else ((claim (x :: p) hs).1, h :: (claim (x :: p) hs).2)

/-- Each part with what the tree holds of it, and the operations no
part claims. -/
def claims : List (List Op) → List Op → List (List Op × List Op) × List Op
  | [], held => ([], held)
  | p :: ps, held =>
    ((p, (claim p held).1) :: (claims ps (claim p held).2).1,
      (claims ps (claim p held).2).2)

/-- No loose operation may share a node with one the tree holds of the
part. -/
def inPlace (loose : List Op) (e : List Op × List Op) : Bool :=
  apart loose e.2

/-- The operation is loose or one the tree holds of a part that `ok`
does not leave. -/
def toReset (ok : List Op × List Op → Bool) (loose : List Op)
    (pairs : List (List Op × List Op)) (h : Op) : Bool :=
  decide (h ∈ loose) || pairs.any (fun e => !ok e && decide (h ∈ e.2))

/-- What a run appends of a part: its rest when `ok` leaves what the
tree holds of it. -/
def partRest (ok : List Op × List Op → Bool) (e : List Op × List Op) :
    List Op :=
  if ok e then e.1.drop e.2.length else e.1

/-- The run of one name, part by part, with the test `ok` of a part the
run leaves. -/
def partStepsBy (ok : List Op × List Op → Bool) (dir : Str → Str)
    (held : List Op) (ps : List (List Op)) : List Op :=
  unloads dir
      (held.filter (toReset ok (claims ps held).2 (claims ps held).1)) ++
    (claims ps held).1.flatMap (partRest ok)

/-- The run that leaves every part in place. -/
def partSteps (dir : Str → Str) (held : List Op) (ps : List (List Op)) :
    List Op :=
  partStepsBy (inPlace (claims ps held).2) dir held ps

theorem claim_prefix (p held : List Op) : (claim p held).1 <+: p := by
  induction held generalizing p with
  | nil => cases p <;> simp [claim]
  | cons h hs ih =>
    cases p with
    | nil => simp [claim]
    | cons x p =>
      simp only [claim]
      split
      · rename_i hx
        subst hx
        exact List.cons_prefix_cons.2 ⟨rfl, ih p⟩
      · exact ih (x :: p)

theorem claim_mem (p held : List Op) (o : Op) :
    o ∈ held ↔ o ∈ (claim p held).1 ∨ o ∈ (claim p held).2 := by
  induction held generalizing p with
  | nil => cases p <;> simp [claim]
  | cons h hs ih =>
    cases p with
    | nil => simp [claim]
    | cons x p =>
      simp only [claim]
      split
      · simp only [List.mem_cons, ih p, or_assoc]
      · simp only [List.mem_cons, ih (x :: p)]
        constructor
        · rintro (h1 | h1 | h1)
          · exact Or.inr (Or.inl h1)
          · exact Or.inl h1
          · exact Or.inr (Or.inr h1)
        · rintro (h1 | h1 | h1)
          · exact Or.inr (Or.inl h1)
          · exact Or.inl h1
          · exact Or.inr (Or.inr h1)

/-- Where the part's operations are left out, the others are all that
is left. -/
theorem claim_filter_right (q : Op → Bool) (p held : List Op)
    (h : ∀ o, o ∈ (claim p held).1 → q o = false) :
    held.filter q = (claim p held).2.filter q := by
  induction held generalizing p with
  | nil => cases p <;> simp [claim]
  | cons x hs ih =>
    cases p with
    | nil => simp [claim]
    | cons y p =>
      simp only [claim] at h ⊢
      split
      · rename_i hx
        simp only [hx, ite_true] at h
        have hq : q x = false := h x (by simp [hx])
        rw [List.filter_cons, hq]
        exact ih p fun o ho => h o (List.mem_cons_of_mem _ ho)
      · rename_i hx
        simp only [hx, ite_false] at h
        rw [List.filter_cons, List.filter_cons, ih (y :: p) h]

/-- Where the others are left out, the part's operations are all that
is left. -/
theorem claim_filter_left (q : Op → Bool) (p held : List Op)
    (h : ∀ o, o ∈ (claim p held).2 → q o = false) :
    held.filter q = (claim p held).1.filter q := by
  induction held generalizing p with
  | nil => cases p <;> simp [claim]
  | cons x hs ih =>
    cases p with
    | nil =>
      simp only [claim, List.filter_nil, List.filter_eq_nil_iff] at h ⊢
      intro o ho
      simp [h o ho]
    | cons y p =>
      simp only [claim] at h ⊢
      split
      · rename_i hx
        simp only [hx, ite_true] at h
        rw [List.filter_cons, List.filter_cons, ih p h]
      · rename_i hx
        simp only [hx, ite_false] at h
        have hq : q x = false := h x List.mem_cons_self
        rw [List.filter_cons, hq]
        exact ih (y :: p) fun o ho => h o (List.mem_cons_of_mem _ ho)

theorem claims_parts (ps : List (List Op)) (held : List Op) :
    (claims ps held).1.map Prod.fst = ps := by
  induction ps generalizing held with
  | nil => rfl
  | cons p ps ih => simp [claims, ih]

theorem claims_prefix (ps : List (List Op)) (held : List Op)
    (e : List Op × List Op) (he : e ∈ (claims ps held).1) : e.2 <+: e.1 := by
  induction ps generalizing held with
  | nil => simp [claims] at he
  | cons p ps ih =>
    simp only [claims, List.mem_cons] at he
    rcases he with rfl | he
    · exact claim_prefix p held
    · exact ih _ he

/-- An operation the tree holds is loose or one it holds of a part. -/
theorem claims_mem (ps : List (List Op)) (held : List Op) (o : Op)
    (ho : o ∈ held) :
    o ∈ (claims ps held).2 ∨ ∃ e, e ∈ (claims ps held).1 ∧ o ∈ e.2 := by
  induction ps generalizing held with
  | nil => exact Or.inl ho
  | cons p ps ih =>
    simp only [claims]
    rcases (claim_mem p held o).1 ho with h1 | h1
    · exact Or.inr ⟨_, List.mem_cons_self, h1⟩
    · rcases ih _ h1 with h2 | ⟨e, he, hoe⟩
      · exact Or.inl h2
      · exact Or.inr ⟨e, List.mem_cons_of_mem _ he, hoe⟩

/-- Where the loose operations and those of every other part are left
out, the operations the tree holds of one part are all that is left. -/
theorem claims_filter_one (q : Op → Bool) (ps : List (List Op))
    (held : List Op) (pre post : List (List Op × List Op))
    (e : List Op × List Op) (hs : (claims ps held).1 = pre ++ e :: post)
    (hl : ∀ o, o ∈ (claims ps held).2 → q o = false)
    (hpre : ∀ e', e' ∈ pre → ∀ o, o ∈ e'.2 → q o = false)
    (hpost : ∀ e', e' ∈ post → ∀ o, o ∈ e'.2 → q o = false) :
    held.filter q = e.2.filter q := by
  induction ps generalizing held pre with
  | nil => cases pre <;> simp [claims] at hs
  | cons p ps ih =>
    simp only [claims] at hs hl
    cases pre with
    | nil =>
      simp only [List.nil_append, List.cons.injEq] at hs
      obtain ⟨rfl, hpost'⟩ := hs
      refine claim_filter_left q p held fun o ho => ?_
      rcases claims_mem ps _ o ho with h1 | ⟨e', he', hoe⟩
      · exact hl o h1
      · exact hpost e' (hpost' ▸ he') o hoe
    | cons e0 pre' =>
      simp only [List.cons_append, List.cons.injEq] at hs
      obtain ⟨rfl, hrest⟩ := hs
      rw [claim_filter_right q p held
        (hpre _ List.mem_cons_self)]
      exact ih _ pre' hrest hl
        fun e' he' => hpre e' (List.mem_cons_of_mem _ he')

/-! ### A node reads only the operations that reach it -/

theorem foldl_filter (n : Node) (id : Str) (l : List Op) (h : Option Str) :
    (l.filter (reaches n id)).foldl (step n id) h = l.foldl (step n id) h := by
  induction l generalizing h with
  | nil => rfl
  | cons op rest ih =>
    rw [List.filter_cons]
    cases hr : reaches n id op with
    | true => simp only [ite_true, List.foldl_cons]; exact ih _
    | false =>
      simp only [Bool.false_eq_true, ite_false, List.foldl_cons]
      rw [ih]
      simp [step, hr]

theorem follow_filter (undoes : Str → Str) (n : Node) (id : Str)
    (l : List Op) (st : Option (Option Str)) :
    follow undoes n id st (l.filter (reaches n id)) =
      follow undoes n id st l := by
  induction l generalizing st with
  | nil => rfl
  | cons op rest ih =>
    have hc : ∀ (s : Option (Option Str)) (o : Op) (xs : List Op),
        follow undoes n id s (o :: xs) =
          follow undoes n id (take undoes n id s o) xs := fun _ _ _ => rfl
    rw [List.filter_cons]
    cases hr : reaches n id op with
    | true => simp only [ite_true]; rw [hc, hc, ih]
    | false =>
      simp only [Bool.false_eq_true, ite_false]
      rw [hc, ih]
      cases st with
      | none => rfl
      | some h => rw [take_skip undoes n id op h hr]

theorem foldl_of_filter (n : Node) (id : Str) (a b : List Op) (h : Option Str)
    (hf : a.filter (reaches n id) = b.filter (reaches n id)) :
    a.foldl (step n id) h = b.foldl (step n id) h := by
  rw [← foldl_filter n id a, ← foldl_filter n id b, hf]

theorem follow_of_filter (undoes : Str → Str) (n : Node) (id : Str)
    (a b : List Op) (st : Option (Option Str))
    (hf : a.filter (reaches n id) = b.filter (reaches n id)) :
    follow undoes n id st a = follow undoes n id st b := by
  rw [← follow_filter undoes n id a, ← follow_filter undoes n id b, hf]

theorem holds_of_filter (n : Node) (id : Str) (a b : List Op)
    (hf : a.filter (reaches n id) = b.filter (reaches n id)) :
    holds n id a = holds n id b := by
  rw [holds_eq_foldl, holds_eq_foldl, foldl_of_filter n id a b none hf]

theorem filter_none (q : Op → Bool) (l : List Op)
    (h : ∀ o, o ∈ l → q o = false) : l.filter q = [] := by
  rw [List.filter_eq_nil_iff]
  intro o ho
  simp [h o ho]

/-! ### The run on one node -/

theorem apartOn_symm (id : Str) (p q : List Op) (h : ApartOn id p q) :
    ApartOn id q p := fun n => by rw [Bool.and_comm]; exact h n

/-- No operation of a part reaches a node another part meets. -/
theorem apartOn_reaches (n : Node) (id : Str) (p q : List Op)
    (h : ApartOn id p q) (y : Op) (hy : y ∈ q) (hry : reaches n id y = true)
    (o : Op) (ho : o ∈ p) : reaches n id o = false := by
  have hq : meets n id q = true := List.any_eq_true.2 ⟨y, hy, hry⟩
  have hp : meets n id p = false := by
    have := h n
    rw [hq, Bool.and_true] at this
    exact this
  cases hr : reaches n id o with
  | false => rfl
  | true =>
    have : meets n id p = true := List.any_eq_true.2 ⟨o, ho, hr⟩
    rw [hp] at this
    cases this

theorem mem_partRest (ok : List Op × List Op → Bool)
    (e : List Op × List Op) (o : Op) (ho : o ∈ partRest ok e) : o ∈ e.1 := by
  unfold partRest at ho
  split at ho
  · exact List.mem_of_mem_drop ho
  · exact ho

theorem filter_flatMap_none (q : Op → Bool)
    (ok : List Op × List Op → Bool) (l : List (List Op × List Op))
    (h : ∀ e, e ∈ l → ∀ o, o ∈ e.1 → q o = false) :
    (l.flatMap (partRest ok)).filter q = [] := by
  refine filter_none q _ fun o ho => ?_
  obtain ⟨e, he, hoe⟩ := List.mem_flatMap.1 ho
  exact h e he o (mem_partRest ok e o hoe)

theorem filter_flatten_none (q : Op → Bool) (l : List (List Op × List Op))
    (h : ∀ e, e ∈ l → ∀ o, o ∈ e.1 → q o = false) :
    (l.map Prod.fst).flatten.filter q = [] := by
  refine filter_none q _ fun o ho => ?_
  obtain ⟨p, hp, hop⟩ := List.mem_flatten.1 ho
  obtain ⟨e, he, rfl⟩ := List.mem_map.1 hp
  exact h e he o hop

/-- What a node reads of the block the tree holds and of the run is one
of two things, when the run leaves only parts in place. Where an
operation the tree holds of a part the run leaves reaches it, no delete
of the run does, and the node reads what it read of the tree and the
rest of that part, the union's block in all. Where none does, every
operation that reached it is one the run deletes the add of, and the
node then reads the union's block. -/
theorem partStepsBy_reads (ok : List Op × List Op → Bool) (dir : Str → Str)
    (n : Node) (id : Str) (held : List Op) (ps : List (List Op))
    (hap : ps.Pairwise (ApartOn id))
    (hok : ∀ e, ok e = true → inPlace (claims ps held).2 e = true) :
    let r := reaches n id
    let reset :=
      held.filter (toReset ok (claims ps held).2 (claims ps held).1)
    let rest := (claims ps held).1.flatMap (partRest ok)
    ((unloads dir reset).filter r = [] ∧
        (held ++ rest).filter r = ps.flatten.filter r) ∨
      (held.filter r = reset.filter r ∧ rest.filter r = ps.flatten.filter r) := by
  intro r reset rest
  by_cases hX : ∃ e, e ∈ (claims ps held).1 ∧ ok e = true ∧
      ∃ y, y ∈ e.2 ∧ reaches n id y = true
  · obtain ⟨e, he, hin, y, hy, hry⟩ := hX
    obtain ⟨pre, post, hs⟩ := List.append_of_mem he
    have hye : y ∈ e.1 := (claims_prefix ps held e he).subset hy
    -- No loose operation reaches the node.
    have hloose : ∀ o, o ∈ (claims ps held).2 → r o = false := by
      intro o ho
      have hplace := hok e hin
      simp only [inPlace, apart, List.all_eq_true] at hplace
      have hd := hplace o ho y hy
      simp only [reaches, Bool.and_eq_true, beq_iff_eq] at hry
      cases hr : r o with
      | false => rfl
      | true =>
        simp only [r, reaches, Bool.and_eq_true, beq_iff_eq] at hr
        exact (disjoint_sound n _ _ hd ⟨hr.2, hry.2⟩).elim
    -- No operation of another part does.
    have hpw : (pre.map Prod.fst ++ e.1 :: post.map Prod.fst).Pairwise
        (ApartOn id) := by
      have := claims_parts ps held
      rw [hs, List.map_append, List.map_cons] at this
      rw [this]
      exact hap
    rw [List.pairwise_append, List.pairwise_cons] at hpw
    have hpre : ∀ e', e' ∈ pre → ∀ o, o ∈ e'.1 → r o = false :=
      fun e' he' o ho =>
        apartOn_reaches n id e'.1 e.1
          (hpw.2.2 e'.1 (List.mem_map.2 ⟨e', he', rfl⟩) e.1 List.mem_cons_self)
          y hye hry o ho
    have hpost : ∀ e', e' ∈ post → ∀ o, o ∈ e'.1 → r o = false :=
      fun e' he' o ho =>
        apartOn_reaches n id e'.1 e.1
          (apartOn_symm id _ _
            (hpw.2.1.1 e'.1 (List.mem_map.2 ⟨e', he', rfl⟩)))
          y hye hry o ho
    have hsub : ∀ e', e' ∈ (claims ps held).1 → ∀ o, o ∈ e'.2 → o ∈ e'.1 :=
      fun e' he' o ho => (claims_prefix ps held e' he').subset ho
    have hmem : ∀ e', e' ∈ pre ∨ e' ∈ post → e' ∈ (claims ps held).1 := by
      intro e' he'
      rw [hs]
      rcases he' with h1 | h1
      · exact List.mem_append_left _ h1
      · exact List.mem_append_right _ (List.mem_cons_of_mem _ h1)
    left
    constructor
    · refine filter_none r _ fun o ho => ?_
      simp only [unloads, List.mem_map, List.mem_reverse, List.mem_filter] at ho
      obtain ⟨a, ⟨ha, _⟩, rfl⟩ := ho
      show reaches n id (unloadOf dir a) = false
      rw [reaches_unloadOf]
      simp only [reset, List.mem_filter, toReset, Bool.or_eq_true,
        decide_eq_true_eq, List.any_eq_true, Bool.and_eq_true,
        Bool.not_eq_true'] at ha
      rcases ha.2 with h1 | ⟨e', he', hno, hae⟩
      · exact hloose a h1
      · rw [hs, List.mem_append, List.mem_cons] at he'
        rcases he' with h2 | rfl | h2
        · exact hpre e' h2 a (hsub e' (hmem e' (Or.inl h2)) a hae)
        · rw [hin] at hno; cases hno
        · exact hpost e' h2 a (hsub e' (hmem e' (Or.inr h2)) a hae)
    · have hheld : held.filter r = e.2.filter r :=
        claims_filter_one r ps held pre post e hs hloose
          (fun e' he' o ho => hpre e' he' o (hsub e' (hmem e' (Or.inl he')) o ho))
          (fun e' he' o ho =>
            hpost e' he' o (hsub e' (hmem e' (Or.inr he')) o ho))
      have hrest : rest.filter r = (e.1.drop e.2.length).filter r := by
        simp only [rest]
        rw [hs, List.flatMap_append, List.flatMap_cons, List.filter_append,
          List.filter_append, filter_flatMap_none r _ pre hpre,
          filter_flatMap_none r _ post hpost, List.nil_append,
          List.append_nil, partRest, hin]
        rfl
      have hwant : ps.flatten.filter r = e.1.filter r := by
        have := claims_parts ps held
        rw [hs, List.map_append, List.map_cons] at this
        rw [← this, List.flatten_append, List.flatten_cons, List.filter_append,
          List.filter_append, filter_flatten_none r pre hpre,
          filter_flatten_none r post hpost, List.nil_append, List.append_nil]
      rw [List.filter_append, hheld, hrest, hwant, ← List.filter_append,
        List.prefix_iff_eq_append.1 (claims_prefix ps held e he)]
  · right
    have hno : ∀ e, e ∈ (claims ps held).1 → ok e = true →
        ∀ o, o ∈ e.2 → r o = false := by
      intro e he hin o ho
      cases hr : r o with
      | false => rfl
      | true => exact (hX ⟨e, he, hin, o, ho, hr⟩).elim
    constructor
    · simp only [reset]
      rw [List.filter_filter]
      refine List.filter_congr fun o ho => ?_
      cases hr : r o with
      | false => simp
      | true =>
        simp only [Bool.true_and]
        symm
        simp only [toReset, Bool.or_eq_true, decide_eq_true_eq,
          List.any_eq_true, Bool.and_eq_true, Bool.not_eq_true']
        rcases claims_mem ps held o ho with h1 | ⟨e, he, hoe⟩
        · exact Or.inl h1
        · refine Or.inr ⟨e, he, ?_, hoe⟩
          cases hin : ok e with
          | false => rfl
          | true => rw [hno e he hin o hoe] at hr; cases hr
    · have hparts := claims_parts ps held
      have key : ∀ l : List (List Op × List Op),
          (∀ e, e ∈ l → e ∈ (claims ps held).1) →
          (l.flatMap (partRest ok)).filter r =
            (l.map Prod.fst).flatten.filter r := by
        intro l
        induction l with
        | nil => intro _; rfl
        | cons e l ih =>
          intro hl
          rw [List.flatMap_cons, List.map_cons, List.flatten_cons,
            List.filter_append, List.filter_append,
            ih fun e' he' => hl e' (List.mem_cons_of_mem _ he')]
          congr 1
          have he := hl e List.mem_cons_self
          unfold partRest
          split
          · rename_i hin
            conv => rhs; rw [← List.prefix_iff_eq_append.1
              (claims_prefix ps held e he)]
            rw [List.filter_append, filter_none r e.2 (hno e he hin),
              List.nil_append]
          · rfl
      simp only [rest]
      rw [key _ fun e he => he, hparts]

/-- A node that follows the merged tree, whose block of the name is
`held`, and then a run that leaves only parts in place holds what the
union's parts give it. -/
theorem partStepsBy_holds (ok : List Op × List Op → Bool) (dir : Str → Str)
    (n : Node) (id : Str) (log held : List Op) (ps : List (List Op))
    (hap : ps.Pairwise (ApartOn id))
    (hok : ∀ e, ok e = true → inPlace (claims ps held).2 e = true)
    (h : holds n id log = holds n id held) :
    holds n id (log ++ partStepsBy ok dir held ps) = holds n id ps.flatten := by
  rw [holds_eq_foldl, List.foldl_append, ← holds_eq_foldl, h, holds_eq_foldl,
    ← List.foldl_append]
  unfold partStepsBy
  rcases partStepsBy_reads ok dir n id held ps hap hok with
    ⟨hu, hk⟩ | ⟨hk, hrest⟩
  · rw [holds_eq_foldl]
    refine foldl_of_filter n id _ _ none ?_
    rw [List.filter_append, List.filter_append, hu, List.nil_append,
      ← List.filter_append]
    exact hk
  · rw [List.foldl_append, List.foldl_append,
      foldl_of_filter n id held _ none hk, ← holds_eq_foldl, foldl_unloads,
      holds_eq_foldl]
    exact foldl_of_filter n id _ _ none hrest

theorem partSteps_holds (dir : Str → Str) (n : Node) (id : Str)
    (log held : List Op) (ps : List (List Op))
    (hap : ps.Pairwise (ApartOn id)) (h : holds n id log = holds n id held) :
    holds n id (log ++ partSteps dir held ps) = holds n id ps.flatten :=
  partStepsBy_holds _ dir n id log held ps hap (fun _ he => he) h

/-- A node that holds what the merged tree's block of the name gives it
never stops at a run that leaves only parts in place, when a node that
holds nothing would not stop at the union's parts. -/
theorem partStepsBy_go (ok : List Op × List Op → Bool) (dir undoes : Str → Str)
    (hdir : ∀ p, undoes (dir p) = p) (n : Node) (id : Str) (held : List Op)
    (ps : List (List Op)) (hap : ps.Pairwise (ApartOn id))
    (hok : ∀ e, ok e = true → inPlace (claims ps held).2 e = true)
    (hw : follow undoes n id (some none) ps.flatten ≠ none) :
    follow undoes n id (some (holds n id held)) (partStepsBy ok dir held ps) ≠
      none := by
  unfold partStepsBy
  rcases partStepsBy_reads ok dir n id held ps hap hok with
    ⟨hu, hk⟩ | ⟨hk, hrest⟩
  · -- The node reads the tree's block and the rest of its part.
    rw [follow_append,
      follow_of_filter undoes n id (unloads dir _) [] _ (by rw [hu]; rfl)]
    rw [← follow_of_filter undoes n id _ _ _ hk, follow_append] at hw
    cases hh : follow undoes n id (some none) held with
    | none => rw [hh, follow_none] at hw; exact absurd rfl hw
    | some h =>
      have : h = holds n id held := by
        rw [holds_eq_foldl]
        exact (follow_some undoes n id held none h hh).symm
      rw [hh, this] at hw
      exact hw
  · rw [follow_append, holds_of_filter n id held _ hk,
      follow_unloads dir undoes hdir,
      follow_of_filter undoes n id _ _ _ hrest]
    exact hw

theorem partSteps_go (dir undoes : Str → Str) (hdir : ∀ p, undoes (dir p) = p)
    (n : Node) (id : Str) (held : List Op) (ps : List (List Op))
    (hap : ps.Pairwise (ApartOn id))
    (hw : follow undoes n id (some none) ps.flatten ≠ none) :
    follow undoes n id (some (holds n id held)) (partSteps dir held ps) ≠
      none :=
  partStepsBy_go _ dir undoes hdir n id held ps hap (fun _ he => he) hw

/-- A tree that holds no loose operation gets no delete, and of each
part the rest. -/
theorem partSteps_no_loose (dir : Str → Str) (held : List Op)
    (ps : List (List Op)) (h : (claims ps held).2 = []) :
    partSteps dir held ps =
      (claims ps held).1.flatMap fun e => e.1.drop e.2.length := by
  have hreset : held.filter (toReset (inPlace (claims ps held).2)
      (claims ps held).2 (claims ps held).1) = [] := by
    refine filter_none _ _ fun o _ => ?_
    simp [toReset, inPlace, apart, h]
  have hrest : partRest (inPlace (claims ps held).2) =
      fun e : List Op × List Op => e.1.drop e.2.length :=
    funext fun e => by simp [partRest, inPlace, apart, h]
  unfold partSteps partStepsBy
  rw [hreset, hrest]
  rfl

/-- A tree that holds every part whole and nothing else gets no step,
whatever the order it holds their operations in. -/
theorem partSteps_held (dir : Str → Str) (held : List Op)
    (ps : List (List Op)) (h : (claims ps held).2 = [])
    (hall : ∀ e, e ∈ (claims ps held).1 → e.2 = e.1) :
    partSteps dir held ps = [] := by
  rw [partSteps_no_loose dir held ps h, List.flatMap_eq_nil_iff]
  intro e he
  rw [hall e he, List.drop_length]

/-! ### The run that takes a name whole -/

theorem claim_of_prefix (p held : List Op) (h : held <+: p) :
    claim p held = (held, []) := by
  induction held generalizing p with
  | nil => cases p <;> rfl
  | cons x hs ih =>
    obtain ⟨t, rfl⟩ := h
    simp only [List.cons_append, claim, ite_true]
    rw [ih (hs ++ t) (List.prefix_append hs t)]

/-- `steps` is the run by parts of a union taken as one part, which it
leaves only where the tree holds a start of it. -/
theorem steps_eq_partStepsBy (dir : Str → Str) (held want : List Op) :
    steps dir held want =
      partStepsBy (fun _ => held.isPrefixOf want) dir held [want] := by
  unfold steps partStepsBy
  cases hp : held.isPrefixOf want with
  | true =>
    have hpre : held <+: want := List.isPrefixOf_iff_prefix.1 hp
    simp [claims, claim_of_prefix want held hpre, toReset, partRest, unloads]
  | false =>
    have hall : held.filter (toReset (fun _ => false) (claims [want] held).2
        (claims [want] held).1) = held := by
      refine List.filter_eq_self.2 fun o ho => ?_
      simp only [toReset, Bool.or_eq_true, decide_eq_true_eq, List.any_eq_true,
        Bool.not_false, Bool.true_and]
      rcases claims_mem [want] held o ho with h1 | ⟨e, he, hoe⟩
      · exact Or.inl h1
      · exact Or.inr ⟨e, he, hoe⟩
    rw [hall]
    simp [claims, partRest]

/-- That part is in place wherever the run leaves it. -/
theorem steps_leaves_inPlace (held want : List Op)
    (h : held.isPrefixOf want = true) (e : List Op × List Op) :
    inPlace (claims [want] held).2 e = true := by
  have hpre : held <+: want := List.isPrefixOf_iff_prefix.1 h
  simp [claims, claim_of_prefix want held hpre, inPlace, apart]

/-! ### The run from a merged tree to the union of its sources -/

/-- The parts `union_by_classes()` takes of one name. -/
def unionPartsB (id : Str) (ss : List Tree) : Option (List (List Op)) :=
  unionBlocksB (nameReps id ss) id [] (unitsB (nameReps id ss) id ss)

/-- The parts `union_by_selectors()` takes of one name. -/
def unionParts (id : Str) (ss : List Tree) : Option (List (List Op)) :=
  unionBlocks [] (units id ss)

/-- The parts `union_of_name()` takes of one name, of which
`unionOfNameBy` is the block. -/
def unionPartsBy (byClass : Str → Bool) (id : Str) (ss : List Tree) :
    Option (List (List Op)) :=
  if byClass id then unionPartsB id ss else unionParts id ss

theorem unionOfNameBy_parts (byClass : Str → Bool) (id : Str)
    (ss : List Tree) :
    unionOfNameBy byClass id ss =
      (unionPartsBy byClass id ss).map List.flatten := by
  unfold unionOfNameBy unionPartsBy
  split <;> rfl

theorem apartOn_of_apart (id : Str) (p q : List Op) (h : apart p q = true) :
    ApartOn id p q := by
  intro n
  cases hp : meets n id p with
  | false => rfl
  | true =>
    cases hq : meets n id q with
    | false => rfl
    | true =>
      obtain ⟨x, hx, hrx⟩ := List.any_eq_true.1 hp
      obtain ⟨y, hy, hry⟩ := List.any_eq_true.1 hq
      simp only [apart, List.all_eq_true] at h
      simp only [reaches, Bool.and_eq_true, beq_iff_eq] at hrx hry
      exact (disjoint_sound n _ _ (h x hx y hy) ⟨hrx.2, hry.2⟩).elim

theorem pairwise_of_apart (id : Str) (l : List (List Op)) (h : Apart l) :
    l.Pairwise (ApartOn id) := by
  induction l with
  | nil => exact List.Pairwise.nil
  | cons k rest ih =>
    exact List.pairwise_cons.2
      ⟨fun q hq => apartOn_of_apart id k q (h.1 q hq), ih h.2⟩

/-- No node meets two parts of a union. -/
theorem unionPartsBy_apart (byClass : Str → Bool) (id : Str) (ss : List Tree)
    (ps : List (List Op)) (h : unionPartsBy byClass id ss = some ps) :
    ps.Pairwise (ApartOn id) := by
  unfold unionPartsBy at h
  split at h
  · obtain ⟨hpb, hin, _, _⟩ :=
      unionBlocksB_some _ id [] _ ps h List.Pairwise.nil
    have hunit : ∀ x, x ∈ ps → x ∈ unitsB (nameReps id ss) id ss :=
      fun x hx => by simpa using hin x hx
    exact List.Pairwise.imp_of_mem (fun {x y} hx hy hxy =>
      (apartB_iff _ id x y (unitsB_selectors id ss x (hunit x hx))
        (unitsB_selectors id ss y (hunit y hy))).1 hxy) hpb
  · exact pairwise_of_apart id ps (unionBlocks_apart [] _ ps h trivial)

/-- A node that follows the merged tree `t` and then the run from the
tree's snapshot to the union of the sources `ss` holds of a upatch the
payload a source gives it, when the run leaves only parts in place. -/
theorem partRun_holds (ok : List Op × List Op → Bool) (dir : Str → Str)
    (byClass : Str → Bool) (n : Node) (id : Str) (ss : List Tree) (t : Tree)
    (ps : List (List Op)) (h : unionPartsBy byClass id ss = some ps)
    (hok : ∀ e, ok e = true →
      inPlace (claims ps (block id t.min.ops)).2 e = true) (p : Str) :
    holds n id (t.ops ++ partStepsBy ok dir (block id t.min.ops) ps) = some p ↔
      ∃ s, s ∈ ss ∧ s.on n id = some p := by
  rw [partStepsBy_holds ok dir n id t.ops _ ps
    (unionPartsBy_apart byClass id ss ps h) hok (holds_held n id t).symm]
  exact holds_unionOfNameBy byClass id ss ps.flatten n p
    (by rw [unionOfNameBy_parts, h]; rfl)

/-- A node that followed the merged tree `t` without stopping never
stops at the run from the tree's snapshot, when the run leaves only
parts in place and a node that holds nothing would not stop at the
union's block. -/
theorem partRun_go (ok : List Op × List Op → Bool) (dir undoes : Str → Str)
    (hdir : ∀ p, undoes (dir p) = p) (byClass : Str → Bool) (n : Node)
    (id : Str) (ss : List Tree) (t : Tree) (ps : List (List Op))
    (h : unionPartsBy byClass id ss = some ps)
    (hok : ∀ e, ok e = true →
      inPlace (claims ps (block id t.min.ops)).2 e = true)
    (held : Option Str)
    (ht : follow undoes n id (some none) t.ops = some held)
    (hw : follow undoes n id (some none) ps.flatten ≠ none) :
    follow undoes n id (some held)
      (partStepsBy ok dir (block id t.min.ops) ps) ≠ none := by
  have : held = holds n id (block id t.min.ops) := by
    rw [holds_held, holds_eq_foldl]
    exact (follow_some undoes n id t.ops none held ht).symm
  rw [this]
  exact partStepsBy_go ok dir undoes hdir n id _ ps
    (unionPartsBy_apart byClass id ss ps h) hok hw

/-! ### A source leaves, and two sources extend -/

/-- The merged tree holds build 1 on architecture 1 from one source and
build 2 on architecture 2 from another. -/
def twoSites : List Op := [addFor 1 1, addFor 2 2]

/-- The first source took its build back: the run is the delete of its
add, and reaches no node of architecture 2. -/
theorem east_leaves :
    partSteps id twoSites [[addFor 2 2]] = [deleteFor 1 1] := by
  decide

/-- `steps` deletes both adds and takes the other source's again. -/
theorem east_leaves_whole :
    steps id twoSites [addFor 2 2] =
      [deleteFor 2 2, deleteFor 1 1, addFor 2 2] := by
  decide

/-- The snapshot of the tree after that run keeps the one add, and the
next run appends nothing. -/
theorem east_left :
    (Tree.mk (twoSites ++ [deleteFor 1 1])).min.ops = [addFor 2 2] ∧
      partSteps id (block [0] (Tree.mk (twoSites ++ [deleteFor 1 1])).min.ops)
        [[addFor 2 2]] = [] := by
  decide

/-- Each source adds a build for another architecture: the run is the
two adds, and the tree then holds the operations of the two parts in
turn. -/
theorem both_extend :
    partSteps id twoSites [[addFor 1 1, addFor 1 3], [addFor 2 2, addFor 2 4]] =
      [addFor 1 3, addFor 2 4] := by
  decide

/-- The next run appends nothing to that tree, where `steps` deletes
its four adds and takes them again: the tree holds the union's
operations, in another order than the union's block. -/
theorem both_extended :
    partSteps id (twoSites ++ [addFor 1 3, addFor 2 4])
        [[addFor 1 1, addFor 1 3], [addFor 2 2, addFor 2 4]] = [] ∧
      (steps id (twoSites ++ [addFor 1 3, addFor 2 4])
        [addFor 1 1, addFor 1 3, addFor 2 2, addFor 2 4]).length = 8 := by
  decide

/-! ### Without the test of the loose operations -/

/-- The merged tree took build 1 back from architecture 1 and the union
holds it on every node again. The delete is loose and shares the nodes
of architecture 1 with the add, so the run deletes the add and takes it
again, and a node of architecture 1 holds build 1. -/
theorem loose_delete_resets :
    partSteps id [addAll 1, deleteFor 1 1] [[addAll 1]] =
        [⟨true, [0], [1], ⟨[], [], [], [], []⟩⟩, addAll 1] ∧
      holds arch1 [0] ([addAll 1, deleteFor 1 1] ++
        partSteps id [addAll 1, deleteFor 1 1] [[addAll 1]]) = some [1] := by
  decide

/-- A run that leaves every part, in place or not, is empty there, and
the node holds nothing of what the union gives it. -/
theorem loose_delete_needs_inPlace :
    partStepsBy (fun _ => true) id [addAll 1, deleteFor 1 1] [[addAll 1]] =
        [] ∧
      holds arch1 [0] ([addAll 1, deleteFor 1 1] ++
        partStepsBy (fun _ => true) id [addAll 1, deleteFor 1 1]
          [[addAll 1]]) = none ∧
      holds arch1 [0] [addAll 1] = some [1] := by
  decide

end Shirudo.TreeParts
