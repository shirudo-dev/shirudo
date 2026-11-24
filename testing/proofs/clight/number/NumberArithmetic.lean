-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import NumberRefinement

open CC ShirudoClight Number OverflowProof

namespace NumberRefinement

set_option maxRecDepth 4096
set_option maxHeartbeats 250000

abbrev localExpr := Expr.Evar _v tulong
abbrev localPtr := Expr.Eaddrof localExpr (tptr tulong)
abbrev mulType := Ty.Tfunction [tulong, tuint, tptr tulong] tbool cc_default
abbrev addType := Ty.Tfunction [tulong, tulong, tptr tulong] tbool cc_default
abbrev boolType := Ty.Tfunction [tbool] tbool cc_default
abbrev mulCall := Stmt.Scall (some _t'3) (.Evar _clight_mul_u64_u32 mulType)
  [.Etempvar _t'12 tulong, .Etempvar _base tuint, localPtr]
abbrev addCall := Stmt.Scall (some _t'6) (.Evar _clight_add_u64 addType)
  [.Etempvar _t'11 tulong, .Etempvar _d__1 tulong, localPtr]
abbrev boolCall (arg ret : Ident) := Stmt.Scall (some ret) (.Evar ___must_check_overflow boolType)
  [.Etempvar arg tbool]

theorem localEval (m : Mem) (b : Block) (t : TempEnv) (v : BitVec 64)
    (h : Mem.load .Mint64 m b 0 = some (.Vlong v)) :
    doEvalExpr ge (env b) t m localExpr = some (.Vlong v) := by
  have hs : lvalOfVar ge (env b) _v tulong = some (b, Integers.Ptrofs.zero, .Full) := rfl
  simp only [doEvalExpr, hs]
  exact h

theorem callInternal (b : Block) (m m' : Mem) (t : TempEnv) (k : Cont) (id ret : Ident)
    (tys : List Ty) (tyret : Ty) (args : List Expr) (argsVal : List Val) (func : Function) (v : Val)
    (hresolve : ∃ fn, doEvalExpr ge (env b) t m (.Evar id (.Tfunction tys tyret cc_default)) =
      some fn ∧ Genv.findFunct ge.genv_genv fn = some (.Internal func))
    (htype : typeOfFundef (.Internal func) = .Tfunction tys tyret cc_default)
    (hargs : doEvalExprlist ge (env b) t m args tys = some argsVal)
    (hrun : run (.Callstate (.Internal func) argsVal .Kstop m) (.Returnstate v .Kstop m')) :
    run (S b (.Scall (some ret) (.Evar id (.Tfunction tys tyret cc_default)) args) k t m)
      (S b .Sskip k (t.set ret v) m') := by
  let kc := Cont.Kcall (some ret) f (env b) t k
  obtain ⟨fn, he, hf⟩ := hresolve
  have hc : Cop.classifyFun (.Tfunction tys tyret cc_default) = .f tys tyret cc_default := rfl
  have call : run (S b (.Scall (some ret) (.Evar id (.Tfunction tys tyret cc_default)) args) k t m)
      (.Callstate (.Internal func) argsVal kc m) := by
    apply one
    simp only [doStep, typeof, hc, he, hargs, hf, htype, ite_true]
    rfl
  exact call.trans ((call_in_context kc rfl hrun).trans (advance_sound (n := 1) rfl))

theorem doMul (b : Block) (m m' : Mem) (t : TempEnv) (k : Cont) (v : BitVec 64) (base : BitVec 32)
    (hval : t.get _t'12 = some (.Vlong v)) (hbase : t.get _base = some (.Vint base))
    (hs : Mem.store .Mint64 m b 0 (.Vlong (v * factor64 base)) = some m') :
    run (S b mulCall k t m)
      (S b .Sskip k (t.set _t'3 (Val.ofBool (productFlag v base))) m') := by
  have hl : Cop.semCast (.Vlong v) tulong tulong m = some (.Vlong v) := rfl
  have hb : Cop.semCast (.Vint base) tuint tuint m = some (.Vint base) := rfl
  have hargs : doEvalExprlist ge (env b) t m
      [.Etempvar _t'12 tulong, .Etempvar _base tuint, localPtr] [tulong, tuint, tptr tulong] =
      some [.Vlong v, .Vint base, ptr b 0] := by
    rw [doEvalExprlist]
    change (match t.get _t'12 with | some x => _ | none => none) = _
    simp only [doEvalExprlist, doEvalExpr, hval, hbase, typeof, hl, hb]
    rfl
  have hm := clight_mul_refines v base m m' (ptr b 0) ⟨b, 0, rfl⟩
  rw [← shim_mul_math] at hm
  have resolve : ∃ fn, doEvalExpr ge (env b) t m (.Evar _clight_mul_u64_u32 mulType) = some fn ∧
      Genv.findFunct ge.genv_genv fn = some (.Internal f_clight_mul_u64_u32) := ⟨_, rfl, rfl⟩
  exact callInternal b m m' t k _clight_mul_u64_u32 _t'3 [tulong, tuint, tptr tulong] tbool
    _ [.Vlong v, .Vint base, ptr b 0] f_clight_mul_u64_u32 _ resolve rfl hargs (hm hs)

theorem doAdd (b : Block) (m m' : Mem) (t : TempEnv) (k : Cont) (v d : BitVec 64)
    (hval : t.get _t'11 = some (.Vlong v)) (hd : t.get _d__1 = some (.Vlong d))
    (hs : Mem.store .Mint64 m b 0 (.Vlong (v+d)) = some m') :
    run (S b addCall k t m)
      (S b .Sskip k (t.set _t'6 (Val.ofBool ((v+d).ult v))) m') := by
  have hl : ∀ x : BitVec 64, Cop.semCast (.Vlong x) tulong tulong m = some (.Vlong x) := by intro; rfl
  have hargs : doEvalExprlist ge (env b) t m
      [.Etempvar _t'11 tulong, .Etempvar _d__1 tulong, localPtr] [tulong, tulong, tptr tulong] =
      some [.Vlong v, .Vlong d, ptr b 0] := by
    rw [doEvalExprlist]
    change (match t.get _t'11 with | some x => _ | none => none) = _
    simp only [doEvalExprlist, doEvalExpr, hval, hd, typeof, hl]
    rfl
  have ha := clight_add_refines v d m m' (ptr b 0) ⟨b, 0, rfl⟩
  rw [← shim_add_math] at ha
  have resolve : ∃ fn, doEvalExpr ge (env b) t m (.Evar _clight_add_u64 addType) = some fn ∧
      Genv.findFunct ge.genv_genv fn = some (.Internal f_clight_add_u64) := ⟨_, rfl, rfl⟩
  exact callInternal b m m' t k _clight_add_u64 _t'6 [tulong, tulong, tptr tulong] tbool
    _ [.Vlong v, .Vlong d, ptr b 0] f_clight_add_u64 _ resolve rfl hargs (ha hs)

theorem doBoolCall (b : Block) (m : Mem) (t : TempEnv) (k : Cont) (arg ret : Ident) (flag : Bool)
    (h : t.get arg = some (Val.ofBool flag)) :
    run (S b (boolCall arg ret) k t m) (S b .Sskip k (t.set ret (Val.ofBool flag)) m) := by
  have hc : Cop.semCast (Val.ofBool flag) tbool tbool m = some (Val.ofBool flag) := by cases flag <;> rfl
  have hargs : doEvalExprlist ge (env b) t m [.Etempvar arg tbool] [tbool] = some [Val.ofBool flag] := by
    simp only [doEvalExprlist, doEvalExpr, h, typeof, hc]
  have resolve : ∃ fn, doEvalExpr ge (env b) t m (.Evar ___must_check_overflow boolType) = some fn ∧
      Genv.findFunct ge.genv_genv fn = some (.Internal f___must_check_overflow) := ⟨_, rfl, rfl⟩
  have hrun : run (.Callstate (.Internal f___must_check_overflow) [Val.ofBool flag] .Kstop m)
      (.Returnstate (Val.ofBool flag) .Kstop m) := by
    cases flag <;> exact advance_sound (n := 2) rfl
  exact callInternal b m m t k ___must_check_overflow ret [tbool] tbool _ _ _ _ resolve rfl hargs hrun

def SameOutside (b : Block) (before after : Mem) : Prop :=
  ∀ c x ofs, x ≠ b →
    Mem.load c after x ofs = Mem.load c before x ofs ∧
    Mem.validAccess after c x ofs .Writable = Mem.validAccess before c x ofs .Writable

theorem SameOutside.refl (b : Block) (m : Mem) : SameOutside b m m :=
  fun _ _ _ _ => ⟨rfl, rfl⟩

theorem SameOutside.trans {b : Block} {m m' m'' : Mem}
    (h1 : SameOutside b m m') (h2 : SameOutside b m' m'') : SameOutside b m m'' :=
  fun c x ofs hx => ⟨(h2 c x ofs hx).1.trans (h1 c x ofs hx).1,
    (h2 c x ofs hx).2.trans (h1 c x ofs hx).2⟩

theorem storeOutside {b : Block} {m m' : Mem} {v : Val}
    (h : Mem.store .Mint64 m b 0 v = some m') : SameOutside b m m' :=
  fun c x ofs hx => ⟨Mem.load_store_other h c x ofs (.inl hx),
    Mem.validAccess_store_eq h c x ofs .Writable⟩

theorem allocOutside (m : Mem) : SameOutside m.nextblock m (Mem.alloc m 0 8).1 :=
  fun c x ofs hx => ⟨Mem.load_alloc_other m 0 8 c x hx ofs,
    Mem.validAccess_congr (fun o => Mem.perm_alloc_other m 0 8 x hx o .Cur .Writable)⟩

theorem freeOutside (m : Mem) (b : Block) : SameOutside b m (Mem.uncheckedFree m b 0 8) :=
  fun c x ofs hx => ⟨Mem.load_free_other m b 0 8 c x hx ofs,
    Mem.validAccess_congr (fun o => Mem.perm_free_other m b 0 8 x hx o .Cur .Writable)⟩

theorem readTempBool (m : Mem) (b : Block) (t : TempEnv) (id : Ident) (ty : Ty)
    (flag : Bool) (h : t.get id = some (Val.ofBool flag)) :
    doEvalExpr ge (env b) t m (.Etempvar id ty) = some (Val.ofBool flag) := h

theorem evalCastBool (m : Mem) (b : Block) (t : TempEnv) (id : Ident)
    (flag : Bool) (h : t.get id = some (Val.ofBool flag)) :
    doEvalExpr ge (env b) t m (.Ecast (.Etempvar id tbool) tbool) = some (Val.ofBool flag) := by
  have hh : Cop.semCast (Val.ofBool flag) tbool tbool m = some (Val.ofBool flag) := by cases flag <;> rfl
  simp only [doEvalExpr, h, typeof, hh]

theorem evalOverMax (m : Mem) (b : Block) (t : TempEnv) (v : BitVec 64) (max : Nat) (hm : max < 2^64)
    (hv : t.get _t'10 = some (.Vlong v)) (hl : t.get _max = some (v64 max)) :
    doEvalExpr ge (env b) t m (.Ecast
      (.Ebinop .Ogt (.Etempvar _t'10 tulong) (.Etempvar _max tulong) tint) tbool) =
      some (Val.ofBool (decide (max < v.toNat))) := by
  have hb : (word max).ult v = decide (max < v.toNat) := by
    simp only [BitVec.ult, BitVec.toNat_ofNat, Nat.mod_eq_of_lt hm]
  have hcmp : Cop.semBinaryOperation ge.genv_cenv .Ogt (.Vlong v) tulong (v64 max) tulong m =
      some (Val.ofBool (decide (max < v.toNat))) := by
    change some (Val.ofBool ((word max).ult v)) = _
    rw [hb]
  have hc (d : Bool) : Cop.semCast (Val.ofBool d) tint tbool m = some (Val.ofBool d) := by cases d <;> rfl
  simp only [doEvalExpr, hv, hl, typeof, hcmp, hc]

end NumberRefinement
