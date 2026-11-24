-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import MeasuredEventBranches

open CC Measured ShirudoClight
open CC.Integers (Ptrofs)
namespace MeasuredRefinement

abbrev enMove := rest enRemove

set_option pp.deepTerms false
set_option pp.maxSteps 150
set_option linter.unusedSimpArgs false
set_option maxRecDepth 10000
set_option maxHeartbeats 4000000

private theorem idx_sub (n : Nat) (hn : 0 < n) (m : Mem) :
    Cop.semBinaryOperation ge.genv_cenv .Osub (N n) tulong (.Vint (Integers.Int.repr 1)) tint m =
      some (N (n - 1)) := by
  change some (Val.Vlong (BitVec.ofNat 64 n - BitVec.ofNat 64 1)) =
    some (Val.Vlong (BitVec.ofNat 64 (n - 1)))
  have h : BitVec.ofNat 64 n = BitVec.ofNat 64 (n - 1) + BitVec.ofNat 64 1 := by
    rw [← BitVec.ofNat_add, Nat.sub_add_cancel (by omega : 1 ≤ n)]
  rw [h, BitVec.add_sub_cancel]

def removeTemps (le : TempEnv) (n : Nat) : TempEnv :=
  (le.set _t'14 (N n)).set _t'2 (N (n - 1))

theorem unload_count {m m' : Mem} {s a : Address} {es : List Entry} {le : TempEnv}
    (hr : Reading m s a es) (hs : le.get _s = some s.val) (hn : 0 < es.length)
    (hw : StoreCount m m' s (es.length - 1)) :
    advance ge 9 (estate enRemove enRemoveK le m) =
      some (estate enMove enRemoveK (removeTemps le es.length) m') := by
  have hcount := countEval hr hs
  simp only [countField] at hcount
  have hs₁ : (le.set _t'14 (N es.length)).get _s = some s.val :=
    (temp_get_set _ _ _ _ (by decide)).trans hs
  have hs₂ : (removeTemps le es.length).get _s = some s.val :=
    (temp_get_set _ _ _ _ (by decide)).trans hs₁
  have hv := countLvalue (m := m) hs₂
  simp only [countField, removeTemps] at hv
  have hsub : doEvalExpr ge emptyEnv (le.set _t'14 (N es.length)) m
      (.Ecast (.Ebinop .Osub (.Etempvar _t'14 tulong) (.Econst_int (Integers.Int.repr 1) tint) tulong) tulong) =
      some (N (es.length - 1)) := by
    have hc : Cop.semCast (N (es.length - 1)) tulong tulong m = some (N (es.length - 1)) := rfl
    simp only [doEvalExpr, PTree.gss, typeof, idx_sub es.length hn m, hc]
  have hall : doEvalExpr ge emptyEnv (removeTemps le es.length) m (.Etempvar _t'2 tulong) =
      some (N (es.length - 1)) := PTree.gss _ _ _
  simp only [removeTemps] at hall
  have ha := countStoreEval hw
  have hc : Cop.semCast (N (es.length - 1)) tulong tulong m = some (N (es.length - 1)) := rfl
  simp only [estate, enRemove, enRemoveK, enMove, enUnloadBody, enUnload, enLoadK, enLoad, enAfter, enTail,
    first, rest, ifYes, f_measured_event, advance, doStep, E0, hcount, hv, hsub, hall, hc, ha, typeof]
  rfl

def entryTy : Ty := .Tstruct _measured_entry noattr

def entryExpr (entries idx : Ident) : Expr :=
  .Ederef (.Ebinop .Oadd (.Etempvar entries (tptr entryTy)) (.Etempvar idx tulong) (tptr entryTy)) entryTy

theorem entry_lvalue {m : Mem} {le : TempEnv} {a : Address} {x y : Ident} {i : Nat}
    (hx : le.get x = some a.val) (hy : le.get y = some (N i)) :
    doEvalLvalue ge emptyEnv le m (entryExpr x y) = some (a.block, baseOfs a.ofs i, .Full) := by
  simp only [entryExpr, doEvalLvalue, doEvalExpr, hx, hy]
  rfl

theorem entry_expr {m : Mem} {le : TempEnv} {a : Address} {x y : Ident} {i : Nat}
    (hx : le.get x = some a.val) (hy : le.get y = some (N i)) :
    doEvalExpr ge emptyEnv le m (entryExpr x y) = some (.Vptr a.block (baseOfs a.ofs i)) := by
  simp only [entryExpr, doEvalExpr, hx, hy]
  rfl

theorem blockcopy_eval {m m' : Mem} {s a : Address} {srcIdx dstIdx : Nat} {raw : List MemVal}
    (layout : Layout m s a) (hf : srcIdx < capacity) (ht : dstIdx < capacity)
    (hr : Mem.loadbytes m a.block (U (baseOfs a.ofs srcIdx)) 322 = some raw)
    (hw : Mem.storebytes m a.block (U (baseOfs a.ofs dstIdx)) raw = some m') :
    doAssignLoc ge.genv_cenv entryTy m a.block (baseOfs a.ofs dstIdx) .Full
      (.Vptr a.block (baseOfs a.ofs srcIdx)) = some m' := by
  have hf' : a.ofs.toNat + 322 * srcIdx < 2^64 := by have := layout.entryBound; omega
  have ht' : a.ofs.toNat + 322 * dstIdx < 2^64 := by have := layout.entryBound; omega
  have al : alignofBlockcopy ge.genv_cenv entryTy = 1 := rfl
  have sz : sizeof ge.genv_cenv entryTy = 322 := rfl
  have hdisj : a.block ≠ a.block ∨ U (baseOfs a.ofs srcIdx) = U (baseOfs a.ofs dstIdx) ∨
      U (baseOfs a.ofs srcIdx) + 322 ≤ U (baseOfs a.ofs dstIdx) ∨
      U (baseOfs a.ofs dstIdx) + 322 ≤ U (baseOfs a.ofs srcIdx) := by
    rw [base_offsets hf', base_offsets ht']
    by_cases he : srcIdx = dstIdx
    · exact Or.inr (Or.inl (by rw [he]))
    · by_cases hl : srcIdx < dstIdx
      · right; right; left
        change (a.ofs.toNat : _root_.Int) + (322 * srcIdx : Nat) + 322 ≤
          (a.ofs.toNat : _root_.Int) + (322 * dstIdx : Nat)
        omega
      · right; right; right
        change (a.ofs.toNat : _root_.Int) + (322 * dstIdx : Nat) + 322 ≤
          (a.ofs.toNat : _root_.Int) + (322 * srcIdx : Nat)
        omega
  change (if (sizeof ge.genv_cenv entryTy > 0 → U (baseOfs a.ofs srcIdx) %
      alignofBlockcopy ge.genv_cenv entryTy = 0) &&
    (sizeof ge.genv_cenv entryTy > 0 → U (baseOfs a.ofs dstIdx) %
      alignofBlockcopy ge.genv_cenv entryTy = 0) &&
    (a.block ≠ a.block ∨ U (baseOfs a.ofs srcIdx) = U (baseOfs a.ofs dstIdx) ∨
     U (baseOfs a.ofs srcIdx) + sizeof ge.genv_cenv entryTy ≤ U (baseOfs a.ofs dstIdx) ∨
     U (baseOfs a.ofs dstIdx) + sizeof ge.genv_cenv entryTy ≤ U (baseOfs a.ofs srcIdx)) then
    match Mem.loadbytes m a.block (U (baseOfs a.ofs srcIdx)) (sizeof ge.genv_cenv entryTy) with
    | some bytes => Mem.storebytes m a.block (U (baseOfs a.ofs dstIdx)) bytes
    | none => none
  else none) = _
  simp only [sz, al, Int.emod_one, imp_true_iff, hdisj, decide_true, Bool.and_true,
    ite_true, hr, hw]

theorem unload_copy {m m' : Mem} {s a : Address} {le : TempEnv} {i srcIdx : Nat}
    (hp : Mem.load .Mint64 m s.block (U (eexpr s.ofs)) = some a.val)
    (hs : le.get _s = some s.val) (hi : le.get _i = some (N i))
    (hf : le.get _t'2 = some (N srcIdx))
    (hw : doAssignLoc ge.genv_cenv entryTy m a.block (baseOfs a.ofs i) .Full
      (.Vptr a.block (baseOfs a.ofs srcIdx)) = some m') :
    advance ge 9 (estate enMove enRemoveK le m) =
      some (.Returnstate (.Vint 0) .Kstop m') := by
  let t := le.set _t'12 a.val
  let u := t.set _t'13 a.val
  have hEval (v : TempEnv) (hh : v.get _s = some s.val) :
      doEvalExpr ge emptyEnv v m entryField = some a.val := by
    simp only [entryField, doEvalExpr, hh]
    exact hp
  have he₁ := hEval le hs
  have hs' : t.get _s = some s.val :=
    (temp_get_set _ _ _ _ (by decide)).trans hs
  have he₂ := hEval t hs'
  have hix : u.get _i = some (N i) :=
    (temp_get_set _ _ _ _ (by decide)).trans ((temp_get_set _ _ _ _ (by decide)).trans hi)
  have hfx : u.get _t'2 = some (N srcIdx) :=
    (temp_get_set _ _ _ _ (by decide)).trans ((temp_get_set _ _ _ _ (by decide)).trans hf)
  have ht : u.get _t'12 = some a.val :=
    (temp_get_set _ _ _ _ (by decide)).trans (PTree.gss _ _ _)
  have hu : u.get _t'13 = some a.val := PTree.gss _ _ _
  have hl := entry_lvalue (m := m) ht hix
  have hr := entry_expr (m := m) hu hfx
  simp only [entryField, t, u] at he₁ he₂
  simp only [entryExpr, entryTy, t, u] at hl hr
  simp only [entryTy] at hw
  have hc : Cop.semCast (.Vptr a.block (baseOfs a.ofs srcIdx))
      (.Tstruct _measured_entry noattr) (.Tstruct _measured_entry noattr) m =
      some (.Vptr a.block (baseOfs a.ofs srcIdx)) := rfl
  simp only [estate, enRemove, enRemoveK, enMove, enUnloadBody, enUnload, enLoadK, enLoad, enAfter, enTail,
    first, rest, ifYes, f_measured_event, advance, doStep, E0, he₁, he₂, hl, hr, hc, hw, typeof]
  rfl

end MeasuredRefinement
