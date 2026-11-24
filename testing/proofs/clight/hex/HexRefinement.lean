-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import Refinement
import hex_encoder
import CCLib.HoareLong

open CC ShirudoClight
open CC.Integers (Ptrofs)

namespace HexRefinement

private abbrev f := Hex_encoder.f_hex_encode
private abbrev ge := Hex_encoder.prog.globalenv
private abbrev w (n : Nat) : Integers.Int64 := Integers.Int64.repr (n : Int)
private abbrev vi (n : Nat) : Val := .Vlong (w n)
private abbrev v32 (n : Nat) : Val := .Vint (Integers.Int.repr (n : Int))
private abbrev p (n : Nat) : Ptrofs := Ptrofs.repr (n : Int)
private def seqL : Stmt → Stmt
  | .Ssequence s _ => s
  | _ => .Sskip
private def seqR : Stmt → Stmt
  | .Ssequence _ t => t
  | _ => .Sskip
private abbrev l := seqR (seqL f.fn_body)
private abbrev finish := seqR f.fn_body
private def loopBody : Stmt := match l with | .Sloop s _ => s | _ => .Sskip
private def incr : Stmt := match l with | .Sloop _ t => t | _ => .Sskip
private abbrev guard := seqL loopBody
private abbrev writes := seqR loopBody
private abbrev high := seqL writes
private abbrev low := seqR writes
private abbrev setHigh := seqL (seqR high)
private abbrev setLow := seqL (seqR low)
private abbrev writeHigh := seqR (seqR high)
private abbrev writeLow := seqR (seqR low)

private def dBlock : Block :=
  (Genv.findSymbol ge.genv_genv Hex_encoder._d).getD Positive.xH

private def mkState (s : Stmt) (k : Cont) (t : TempEnv) (m : Mem) : State :=
  .State f s k emptyEnv t m
private abbrev on (s t : State) := Steps (SStep ge (FunctionEntry2 ge)) s t
private abbrev stateLoop (t : TempEnv) (m : Mem) := mkState l (.Kseq finish .Kstop) t m
private abbrev kLoop1 : Cont := .Kloop1 loopBody incr (.Kseq finish .Kstop)
private abbrev kLoop2 : Cont := .Kloop2 loopBody incr (.Kseq finish .Kstop)
private abbrev writeHiK : Cont := .Kseq low kLoop1
private def setExp : Stmt → Expr
  | .Sset _ e => e
  | _ => .Econst_int 0 tint
private def guardExp : Stmt → Expr
  | .Sifthenelse e _ _ => e
  | _ => .Econst_int 0 tint
private def assignLhs : Stmt → Expr
  | .Sassign x _ => x
  | _ => .Econst_int 0 tint

set_option maxRecDepth 8192
set_option maxHeartbeats 3000000

/-- Live Clight temporaries at the loop head. -/
private structure Locals (t : TempEnv) (bin bout : Block)
    (a z n i : Nat) : Prop where
  src : t.get Hex_encoder._in = some (.Vptr bin (p a))
  dst : t.get Hex_encoder._out = some (.Vptr bout (p z))
  count : t.get Hex_encoder._n = some (vi n)
  index : t.get Hex_encoder._i = some (vi i)

private theorem local_set {t : TempEnv} {bin bout : Block} {a z n i : Nat}
    (h : Locals t bin bout a z n i) (id : Ident) (v : Val)
    (hi : id ≠ Hex_encoder._in) (ho : id ≠ Hex_encoder._out)
    (hn : id ≠ Hex_encoder._n) (hc : id ≠ Hex_encoder._i) :
    Locals (t.set id v) bin bout a z n i where
  src := (PTree.gso _ _ _ _ hi).trans h.src
  dst := (PTree.gso _ _ _ _ ho).trans h.dst
  count := (PTree.gso _ _ _ _ hn).trans h.count
  index := (PTree.gso _ _ _ _ hc).trans h.index

private theorem local_incr {t : TempEnv} {bin bout : Block} {a z n i j : Nat}
    (h : Locals t bin bout a z n i) : Locals (t.set Hex_encoder._i (vi j)) bin bout a z n j where
  src := (PTree.gso _ _ _ _ (by decide)).trans h.src
  dst := (PTree.gso _ _ _ _ (by decide)).trans h.dst
  count := (PTree.gso _ _ _ _ (by decide)).trans h.count
  index := PTree.gss _ _ _

private def entered (bin bout : Block) (a z n : Nat) : TempEnv :=
  let t := createUndefTemps f.fn_temps
  let t := t.set Hex_encoder._in (.Vptr bin (p a))
  let t := t.set Hex_encoder._n (vi n)
  let t := t.set Hex_encoder._out (.Vptr bout (p z))
  t.set Hex_encoder._i (vi 0)

private theorem entry (m : Mem) (bin bout : Block) (a z n : Nat) :
    on (.Callstate (.Internal f) [.Vptr bin (p a), vi n, .Vptr bout (p z)] .Kstop m)
      (stateLoop (entered bin bout a z n) m) :=
  advance_sound (n := 5) rfl

private theorem entered_locals (bin bout : Block) (a z n : Nat) :
    Locals (entered bin bout a z n) bin bout a z n 0 := ⟨rfl, rfl, rfl, rfl⟩

private theorem guard_eval (m : Mem) {t : TempEnv} {bin bout : Block} {a z n i : Nat}
    (h : Locals t bin bout a z n i) (hn : n < 2^64) (hi : i < 2^64) :
    doEvalExpr ge emptyEnv t m (guardExp guard) = some (Val.ofBool (decide (i < n))) := by
  change (match t.get Hex_encoder._i, t.get Hex_encoder._n with
    | some x, some y => Cop.semBinaryOperation ge.genv_cenv .Olt x tulong y tulong m
    | _, _ => none) = _
  rw [h.index, h.count]
  change some (Val.ofBool (Integers.Int64.ltu (w i) (w n))) = _
  rw [u64_ltu i n hi hn]

private theorem one {s t : State} (h : doStep ge s = some (E0, t)) : on s t :=
  Steps.one (doStep_sound ge _ _ _ h)

private theorem step_guard (m : Mem) (t : TempEnv) (b : Bool)
    (he : doEvalExpr ge emptyEnv t m (guardExp guard) = some (Val.ofBool b)) :
    on (mkState guard (.Kseq writes kLoop1) t m)
      (mkState (if b then .Sskip else .Sbreak) (.Kseq writes kLoop1) t m) := by
  have hb : Cop.boolVal (Val.ofBool b) tint m = some b := by cases b <;> rfl
  apply one
  change doStep ge (.State f (.Sifthenelse (guardExp guard) .Sskip .Sbreak)
    (.Kseq writes kLoop1) emptyEnv t m) = _
  have hc : typeof (guardExp guard) = tint := rfl
  simp only [doStep, he, hc, hb, mkState]

private theorem continue_loop (m : Mem) {t : TempEnv} {bin bout : Block} {a z n i : Nat}
    (h : Locals t bin bout a z n i) (hn : n < 2^64) (hi : i < n) :
    on (stateLoop t m) (mkState writes kLoop1 t m) := by
  have ev := guard_eval m h hn (Nat.lt_trans hi hn)
  rw [decide_eq_true hi] at ev
  exact (advance_sound (n := 2) (rfl : advance ge 2 (stateLoop t m) =
    some (mkState guard (.Kseq writes kLoop1) t m))).trans
      ((step_guard m t true ev).trans (advance_sound (n := 1) rfl))

private theorem stop_loop (m : Mem) {t : TempEnv} {bin bout : Block} {a z n : Nat}
    (h : Locals t bin bout a z n n) (hn : n < 2^64) :
    on (stateLoop t m) (mkState finish .Kstop t m) := by
  have ev := guard_eval m h hn hn
  rw [decide_eq_false (Nat.lt_irrefl n)] at ev
  exact (advance_sound (n := 2) (rfl : advance ge 2 (stateLoop t m) =
    some (mkState guard (.Kseq writes kLoop1) t m))).trans
      ((step_guard m t false ev).trans (advance_sound (n := 3) rfl))

private theorem eval_binary (m : Mem) (t : TempEnv) (op : Binop)
    (x y : Expr) (ty : Ty) (vx vy : Val)
    (hx : doEvalExpr ge emptyEnv t m x = some vx)
    (hy : doEvalExpr ge emptyEnv t m y = some vy) :
    doEvalExpr ge emptyEnv t m (.Ebinop op x y ty) =
      Cop.semBinaryOperation ge.genv_cenv op vx (typeof x) vy (typeof y) m := by
  rw [doEvalExpr, hx, hy]

private theorem add_pointer (m : Mem) (bin : Block) (a i : Nat) :
    Cop.semBinaryOperation ge.genv_cenv .Oadd (.Vptr bin (p a)) (tptr tuchar)
      (vi i) tulong m = some (.Vptr bin (p (a + i))) := by
  have hptr : Ptrofs.of_int64 (w i) = p i := by
    change Integers.Int64.repr (Integers.Int64.unsigned (w i)) = w i
    apply BitVec.eq_of_toNat_eq
    rw [show (w i).toNat = i % 18446744073709551616 from u64_toNat_repr i]
    rw [show Integers.Int64.unsigned (w i) = ((i % 18446744073709551616 : Nat) : Int) from
      congrArg (fun n : Nat => (n : Int)) (u64_toNat_repr i)]
    rw [u64_toNat_repr]
    omega
  change some (Val.Vptr bin (Ptrofs.add (p a) (Ptrofs.mul (p 1) (Ptrofs.of_int64 (w i))))) = _
  rw [hptr]
  have hi : Ptrofs.mul (p 1) (p i) = p i := by
    change (1 : BitVec 64) * (w i) = w i
    simp
  rw [hi]
  change some (Val.Vptr bin (Integers.Int64.add (w a) (w i))) = _
  rw [u64_add]
  rfl

private theorem p_unsigned (n : Nat) (hn : n < 2^64) :
    Ptrofs.unsigned (p n) = (n : Int) :=
  u64_unsigned n hn

private theorem eval_input (m : Mem) {t : TempEnv} {bin bout : Block} {a z n i : Nat}
    (h : Locals t bin bout a z n i) (ha : a + i < 2^64) (x : Nat)
    (hx : Mem.load .Mint8unsigned m bin ((a + i : Nat) : Int) = some (v32 x)) :
    doEvalExpr ge emptyEnv t m (setExp (seqL high)) = some (v32 x) ∧
    doEvalExpr ge emptyEnv t m (setExp (seqL low)) = some (v32 x) := by
  have he : doEvalExpr ge emptyEnv t m
      (.Ebinop .Oadd (.Etempvar Hex_encoder._in (tptr tuchar))
        (.Etempvar Hex_encoder._i tulong) (tptr tuchar)) =
      some (.Vptr bin (p (a + i))) := by
    simp only [doEvalExpr, h.src, h.index, typeof]
    exact add_pointer m bin a i
  constructor <;>
    change (match doEvalExpr ge emptyEnv t m _ with
      | some (.Vptr b ofs) => doDerefLoc tuchar m b ofs .Full
      | _ => none) = _ <;> rw [he] <;>
    change Mem.load .Mint8unsigned m bin (Ptrofs.unsigned (p (a + i))) = _ <;>
    rw [p_unsigned _ ha, hx]

private abbrev digit (k : Nat) : Nat := Shirudo.Hex.table.getD k 0

private theorem high_bound (x : Nat) (hx : x < 256) : x >>> 4 < 16 := by
  rw [Nat.shiftRight_eq_div_pow]
  omega

private theorem low_bound (x : Nat) : x &&& 15 < 16 := by
  have h := Nat.and_two_pow_sub_one_eq_mod x 4
  change x &&& 15 = x % 16 at h
  omega

private theorem shift4 (m : Mem) (x : Nat) (hx : x < 256) :
    Cop.semBinaryOperation ge.genv_cenv .Oshr (v32 x) tuchar (v32 4) tint m =
      some (v32 (x >>> 4)) := by
  have h : ∀ u : Fin 256,
      Cop.semBinaryOperation ge.genv_cenv .Oshr (v32 u.val) tuchar (v32 4) tint Mem.empty =
        some (v32 (u.val >>> 4)) := by decide +kernel
  exact h ⟨x, hx⟩

private theorem mask15 (m : Mem) (x : Nat) (hx : x < 256) :
    Cop.semBinaryOperation ge.genv_cenv .Oand (v32 x) tuchar (v32 15) tint m =
      some (v32 (x &&& 15)) := by
  have h : ∀ u : Fin 256,
      Cop.semBinaryOperation ge.genv_cenv .Oand (v32 u.val) tuchar (v32 15) tint Mem.empty =
        some (v32 (u.val &&& 15)) := by decide +kernel
  exact h ⟨x, hx⟩

private theorem eval_table (m : Mem) (t : TempEnv) (e : Expr) (k : Nat)
    (hk : k < 16) (hty : typeof e = tint)
    (he : doEvalExpr ge emptyEnv t m e = some (v32 k))
    (hd : Mem.load .Mint8unsigned m dBlock (k : Int) = some (v32 (digit k))) :
    doEvalExpr ge emptyEnv t m
      (.Ederef (.Ebinop .Oadd (.Evar Hex_encoder._d (tarray tuchar 17)) e
        (tptr tuchar)) tuchar) = some (v32 (digit k)) := by
  have ep : ∀ q : Fin 16,
      Cop.semBinaryOperation ge.genv_cenv .Oadd (.Vptr dBlock (p 0)) (tarray tuchar 17)
        (v32 q.val) tint m = some (.Vptr dBlock (p q.val)) := by
    have h : ∀ q : Fin 16,
        Cop.semBinaryOperation ge.genv_cenv .Oadd (.Vptr dBlock (p 0)) (tarray tuchar 17)
          (v32 q.val) tint Mem.empty = some (.Vptr dBlock (p q.val)) := by decide +kernel
    exact h
  have eg : doEvalExpr ge emptyEnv t m (.Evar Hex_encoder._d (tarray tuchar 17)) =
      some (.Vptr dBlock (p 0)) := rfl
  have ea : doEvalExpr ge emptyEnv t m
      (.Ebinop .Oadd (.Evar Hex_encoder._d (tarray tuchar 17)) e (tptr tuchar)) =
      some (.Vptr dBlock (p k)) := by
    rw [eval_binary _ _ _ _ _ _ _ _ eg he, hty]
    exact ep ⟨k, hk⟩
  change (match doEvalExpr ge emptyEnv t m _ with
    | some (.Vptr b ofs) => doDerefLoc tuchar m b ofs .Full
    | _ => none) = _
  rw [ea]
  change Mem.load .Mint8unsigned m dBlock (Ptrofs.unsigned (p k)) = _
  rw [p_unsigned _ (by omega)]
  exact hd

private theorem eval_high (m : Mem) (t : TempEnv) (x : Nat) (hx : x < 256)
    (ht : t.get Hex_encoder._t'3 = some (v32 x))
    (hd : Mem.load .Mint8unsigned m dBlock ((x >>> 4 : Nat) : Int) = some (v32 (digit (x >>> 4)))) :
    doEvalExpr ge emptyEnv t m (setExp setHigh) = some (v32 (digit (x >>> 4))) := by
  apply eval_table m t _ _ (high_bound x hx) rfl _ hd
  rw [eval_binary m t .Oshr (.Etempvar Hex_encoder._t'3 tuchar)
    (.Econst_int (Integers.Int.repr 4) tint) tint _ _ ht rfl]
  exact shift4 m x hx

private theorem eval_low (m : Mem) (t : TempEnv) (x : Nat) (hx : x < 256)
    (ht : t.get Hex_encoder._t'1 = some (v32 x))
    (hd : Mem.load .Mint8unsigned m dBlock ((x &&& 15 : Nat) : Int) = some (v32 (digit (x &&& 15)))) :
    doEvalExpr ge emptyEnv t m (setExp setLow) = some (v32 (digit (x &&& 15))) := by
  apply eval_table m t _ _ (low_bound x) rfl _ hd
  rw [eval_binary m t .Oand (.Etempvar Hex_encoder._t'1 tuchar)
    (.Econst_int (Integers.Int.repr 15) tint) tint _ _ ht rfl]
  exact mask15 m x hx

private theorem w_mul (a b : Nat) : Integers.Int64.mul (w a) (w b) = w (a * b) := by
  simp only [u64_repr_ofNat, Integers.Int64.mul, Integers.MI.mul]
  apply BitVec.eq_of_toNat_eq
  simp [BitVec.toNat_mul, Nat.mod_mul_mod]

private abbrev scale (id : Ident) : Expr :=
  .Ebinop .Omul (.Econst_int (Integers.Int.repr 2) tint) (.Etempvar id tulong) tulong

private theorem eval_scale (m : Mem) (t : TempEnv) (id : Ident) (i : Nat)
    (ht : t.get id = some (vi i)) :
    doEvalExpr ge emptyEnv t m (scale id) = some (vi (2 * i)) := by
  simp only [doEvalExpr, ht, typeof]
  change some (Val.Vlong (Integers.Int64.mul (w 2) (w i))) = _
  rw [w_mul]

private theorem eval_scalePlus (m : Mem) (t : TempEnv) (i : Nat)
    (ht : t.get Hex_encoder._i = some (vi i)) :
    doEvalExpr ge emptyEnv t m
      (.Ebinop .Oadd (scale Hex_encoder._i) (.Econst_int (Integers.Int.repr 1) tint) tulong) =
      some (vi (2 * i + 1)) := by
  rw [eval_binary _ _ _ _ _ _ _ _ (eval_scale _ _ _ _ ht) rfl]
  change some (Val.Vlong (Integers.Int64.add (w (2 * i)) (w 1))) = _
  rw [u64_add]

private theorem eval_store_address (m : Mem) (t : TempEnv) (e : Expr) (b : Block)
    (z j : Nat) (ho : t.get Hex_encoder._out = some (.Vptr b (p z)))
    (hty : typeof e = tulong) (he : doEvalExpr ge emptyEnv t m e = some (vi j)) :
    doEvalLvalue ge emptyEnv t m
      (.Ederef (.Ebinop .Oadd (.Etempvar Hex_encoder._out (tptr tuchar)) e (tptr tuchar)) tuchar) =
      some (b, p (z + j), .Full) := by
  have hp : doEvalExpr ge emptyEnv t m
      (.Ebinop .Oadd (.Etempvar Hex_encoder._out (tptr tuchar)) e (tptr tuchar)) =
      some (.Vptr b (p (z + j))) := by
    rw [eval_binary m t .Oadd (.Etempvar Hex_encoder._out (tptr tuchar)) e
      (tptr tuchar) _ _ ho he, hty]
    exact add_pointer m b z j
  change (match doEvalExpr ge emptyEnv t m _ with
    | some (.Vptr b' ofs) => some (b', ofs, Bitfield.Full)
    | _ => none) = _
  rw [hp]

private theorem digit_cast (m : Mem) (k : Nat) (hk : k < 16) :
    Cop.semCast (v32 (digit k)) tuchar tuchar m = some (v32 (digit k)) := by
  have hd : ∀ q : Fin 16,
      Cop.semCast (v32 (digit q.val)) tuchar tuchar Mem.empty = some (v32 (digit q.val)) :=
    by decide +kernel
  exact hd ⟨k, hk⟩

private theorem set_step (m : Mem) (t : TempEnv) (k : Cont) (id : Ident) (e : Expr) (v : Val)
    (he : doEvalExpr ge emptyEnv t m e = some v) :
    on (mkState (.Sset id e) k t m) (mkState .Sskip k (t.set id v) m) := by
  apply one
  simp only [mkState, doStep, he]

private theorem assign_step (m m' : Mem) (t : TempEnv) (k : Cont) (x y : Expr) (v : Val)
    (b : Block) (o : Ptrofs)
    (ha : doEvalLvalue ge emptyEnv t m x = some (b, o, .Full))
    (hv : doEvalExpr ge emptyEnv t m y = some v)
    (ht : typeof x = tuchar)
    (hc : Cop.semCast v (typeof y) tuchar m = some v)
    (hs : Mem.store .Mint8unsigned m b (Ptrofs.unsigned o) v = some m') :
    on (mkState (.Sassign x y) k t m) (mkState .Sskip k t m') := by
  apply one
  have hh : doAssignLoc ge.genv_cenv tuchar m b o .Full v = some m' := hs
  simp only [mkState, doStep, ha, hv, ht, hc, hh]

private theorem increase_eval (m : Mem) (t : TempEnv) (i : Nat)
    (hi : t.get Hex_encoder._i = some (vi i)) :
    doEvalExpr ge emptyEnv t m (setExp incr) = some (vi (i + 1)) := by
  change doEvalExpr ge emptyEnv t m (.Ebinop .Oadd (.Etempvar Hex_encoder._i tulong)
    (.Econst_int (Integers.Int.repr 1) tint) tulong) = _
  rw [eval_binary m t .Oadd (.Etempvar Hex_encoder._i tulong)
    (.Econst_int (Integers.Int.repr 1) tint) tulong _ _ hi rfl]
  change some (Val.Vlong (Integers.Int64.add (w i) (w 1))) = _
  rw [u64_add]

/-- One actual generated loop iteration, including the two stores and increment. -/
private theorem loop_once (m m₁ m₂ : Mem) {t : TempEnv} {bin bout : Block} {a z n i : Nat}
    (h : Locals t bin bout a z n i) (hn : n < 2^64) (hi : i < n)
    (ha : a + i < 2^64) (hz : z + (2 * i + 1) < 2^64)
    (x : Nat) (hx : x < 256)
    (hr₀ : Mem.load .Mint8unsigned m bin ((a + i : Nat) : Int) = some (v32 x))
    (hr₁ : Mem.load .Mint8unsigned m₁ bin ((a + i : Nat) : Int) = some (v32 x))
    (hd₀ : Mem.load .Mint8unsigned m dBlock ((x >>> 4 : Nat) : Int) = some (v32 (digit (x >>> 4))))
    (hd₁ : Mem.load .Mint8unsigned m₁ dBlock ((x &&& 15 : Nat) : Int) = some (v32 (digit (x &&& 15))))
    (hw₀ : Mem.store .Mint8unsigned m bout ((z + 2 * i : Nat) : Int)
      (v32 (digit (x >>> 4))) = some m₁)
    (hw₁ : Mem.store .Mint8unsigned m₁ bout ((z + (2 * i + 1) : Nat) : Int)
      (v32 (digit (x &&& 15))) = some m₂) :
    ∃ t', on (stateLoop t m) (stateLoop t' m₂) ∧ Locals t' bin bout a z n (i + 1) := by
  let t₁ := t.set Hex_encoder._t'3 (v32 x)
  let t₂ := t₁.set Hex_encoder._t'4 (v32 (digit (x >>> 4)))
  let t₃ := t₂.set Hex_encoder._t'1 (v32 x)
  let t₄ := t₃.set Hex_encoder._t'2 (v32 (digit (x &&& 15)))
  let t₅ := t₄.set Hex_encoder._i (vi (i + 1))
  have ht₁ : Locals t₁ bin bout a z n i := local_set h _ _ (by decide) (by decide) (by decide) (by decide)
  have ht₂ : Locals t₂ bin bout a z n i := local_set ht₁ _ _ (by decide) (by decide) (by decide) (by decide)
  have ht₃ : Locals t₃ bin bout a z n i := local_set ht₂ _ _ (by decide) (by decide) (by decide) (by decide)
  have ht₄ : Locals t₄ bin bout a z n i := local_set ht₃ _ _ (by decide) (by decide) (by decide) (by decide)
  let k₁ : Cont := .Kseq (seqR high) writeHiK
  let k₂ : Cont := .Kseq writeHigh writeHiK
  let k₃ : Cont := .Kseq (seqR low) kLoop1
  let k₄ : Cont := .Kseq writeLow kLoop1
  have pre₀ := continue_loop m h hn hi
  have pre₁ : on (mkState writes kLoop1 t m) (mkState (seqL high) k₁ t m) :=
    advance_sound (n := 2) rfl
  have read₀ : on (mkState (seqL high) k₁ t m) (mkState .Sskip k₁ t₁ m) :=
    set_step m t k₁ Hex_encoder._t'3 _ _ (eval_input m h ha x hr₀).1
  have prepare₀ : on (mkState .Sskip k₁ t₁ m) (mkState setHigh k₂ t₁ m) :=
    advance_sound (n := 2) rfl
  have table₀ : on (mkState setHigh k₂ t₁ m) (mkState .Sskip k₂ t₂ m) :=
    set_step m t₁ k₂ Hex_encoder._t'4 _ _ (eval_high m t₁ x hx (PTree.gss _ _ _) hd₀)
  have toAssign₀ : on (mkState .Sskip k₂ t₂ m) (mkState writeHigh writeHiK t₂ m) :=
    advance_sound (n := 1) rfl
  have addr₀ : doEvalLvalue ge emptyEnv t₂ m (assignLhs writeHigh) =
      some (bout, p (z + 2 * i), .Full) :=
    eval_store_address m t₂ (scale Hex_encoder._i) bout z _ ht₂.dst rfl
      (eval_scale m t₂ Hex_encoder._i i ht₂.index)
  have write₀ : on (mkState writeHigh writeHiK t₂ m) (mkState .Sskip writeHiK t₂ m₁) := by
    apply assign_step m m₁ t₂ writeHiK (assignLhs writeHigh)
      (.Etempvar Hex_encoder._t'4 tuchar) _ _ _ addr₀ (PTree.gss _ _ _) rfl
      (digit_cast m _ (high_bound x hx))
    rw [p_unsigned _ (by omega)]
    exact hw₀
  have pre₂ : on (mkState .Sskip writeHiK t₂ m₁) (mkState (seqL low) k₃ t₂ m₁) :=
    advance_sound (n := 2) rfl
  have read₁ : on (mkState (seqL low) k₃ t₂ m₁) (mkState .Sskip k₃ t₃ m₁) :=
    set_step m₁ t₂ k₃ Hex_encoder._t'1 _ _ (eval_input m₁ ht₂ ha x hr₁).2
  have prepare₁ : on (mkState .Sskip k₃ t₃ m₁) (mkState setLow k₄ t₃ m₁) :=
    advance_sound (n := 2) rfl
  have table₁ : on (mkState setLow k₄ t₃ m₁) (mkState .Sskip k₄ t₄ m₁) :=
    set_step m₁ t₃ k₄ Hex_encoder._t'2 _ _ (eval_low m₁ t₃ x hx (PTree.gss _ _ _) hd₁)
  have toAssign₁ : on (mkState .Sskip k₄ t₄ m₁) (mkState writeLow kLoop1 t₄ m₁) :=
    advance_sound (n := 1) rfl
  have addr₁ : doEvalLvalue ge emptyEnv t₄ m₁ (assignLhs writeLow) =
      some (bout, p (z + (2 * i + 1)), .Full) :=
    eval_store_address m₁ t₄ _ bout z _ ht₄.dst rfl (eval_scalePlus m₁ t₄ i ht₄.index)
  have write₁ : on (mkState writeLow kLoop1 t₄ m₁) (mkState .Sskip kLoop1 t₄ m₂) := by
    apply assign_step m₁ m₂ t₄ kLoop1 (assignLhs writeLow)
      (.Etempvar Hex_encoder._t'2 tuchar) _ _ _ addr₁ (PTree.gss _ _ _) rfl
      (digit_cast m₁ _ (low_bound x))
    rw [p_unsigned _ hz]
    exact hw₁
  have toInc : on (mkState .Sskip kLoop1 t₄ m₂) (mkState incr kLoop2 t₄ m₂) :=
    advance_sound (n := 1) rfl
  have inc : on (mkState incr kLoop2 t₄ m₂) (mkState .Sskip kLoop2 t₅ m₂) :=
    set_step m₂ t₄ kLoop2 Hex_encoder._i _ _ (increase_eval m₂ t₄ i ht₄.index)
  have again : on (mkState .Sskip kLoop2 t₅ m₂) (stateLoop t₅ m₂) :=
    advance_sound (n := 1) rfl
  exact ⟨t₅, pre₀.trans (pre₁.trans (read₀.trans (prepare₀.trans (table₀.trans
    (toAssign₀.trans (write₀.trans (pre₂.trans (read₁.trans (prepare₁.trans
    (table₁.trans (toAssign₁.trans (write₁.trans (toInc.trans (inc.trans again)))))))))))))),
    local_incr ht₄⟩

private theorem terminate (m m' : Mem) {t : TempEnv} {bin bout : Block} {a z n : Nat}
    (h : Locals t bin bout a z n n) (hn : n < 2^64) (hz : z + 2 * n < 2^64)
    (hw : Mem.store .Mint8unsigned m bout ((z + 2 * n : Nat) : Int) (v32 0) = some m') :
    on (stateLoop t m) (.Returnstate .Vundef .Kstop m') := by
  have ex := stop_loop m h hn
  have ad : doEvalLvalue ge emptyEnv t m (assignLhs finish) =
      some (bout, p (z + 2 * n), .Full) :=
    eval_store_address m t (scale Hex_encoder._n) bout z _ h.dst rfl
      (eval_scale m t Hex_encoder._n n h.count)
  have put : on (mkState finish .Kstop t m) (mkState .Sskip .Kstop t m') := by
    apply assign_step m m' t .Kstop (assignLhs finish) (.Econst_int (Integers.Int.repr 0) tint)
      _ _ _ ad rfl rfl rfl
    rw [p_unsigned _ hz]
    exact hw
  exact ex.trans (put.trans (advance_sound (n := 1) rfl))

/-- Byte representation used by the Clight memory. -/
private def rawByte (x : Nat) : MemVal := .Byte (Integers.Byte.repr (x : Int))

def pack (xs : List Nat) : List MemVal := xs.map rawByte

/-- The C global contains the same 16 digits as the existing Lean model. -/
def Table (m : Mem) : Prop :=
  ∀ k : Nat, k < 16 →
    Mem.load .Mint8unsigned m dBlock (k : Int) = some (v32 (digit k))

theorem generated_table : Table (Hex_encoder.prog.initMem.getD Mem.empty) := by
  have h : ∀ k : Fin 16, Mem.load .Mint8unsigned
      (Hex_encoder.prog.initMem.getD Mem.empty) dBlock (k.val : Int) =
      some (v32 (digit k.val)) := by decide +kernel
  intro k hk
  exact h ⟨k, hk⟩

/-- The destination is writable through the final NUL. -/
def Writable (m : Mem) (out : Block) (z n : Nat) : Prop :=
  ∀ j : Nat, j ≤ 2*n → Mem.perm m out ((z+j : Nat) : Int) .Cur .Writable = true

/-- A memory whose only changes are the bytes of the completed prefix. -/
private structure Image (m₀ m : Mem) (out : Block) (z : Nat)
    (written : List MemVal) : Prop where
  access : m.access = m₀.access
  next : m.nextblock = m₀.nextblock
  image : PMap.get out m.contents = Mem.setN written (z : Int) (PMap.get out m₀.contents)
  others : ∀ b, b ≠ out → PMap.get b m.contents = PMap.get b m₀.contents

private theorem set_append (xs ys : List MemVal) (ofs : _root_.Int) (c : ZMap MemVal) :
    Mem.setN ys (ofs + (xs.length : _root_.Int)) (Mem.setN xs ofs c) =
      Mem.setN (xs ++ ys) ofs c := by
  induction xs generalizing ofs c with
  | nil => simp [Mem.setN]
  | cons b xs ih =>
    simp only [List.length_cons, List.cons_append, Mem.setN]
    rw [show ofs + ((xs.length + 1 : Nat) : _root_.Int) =
      ofs + 1 + (xs.length : _root_.Int) by omega]
    exact ih (ofs+1) (ZMap.set ofs b c)

private theorem encode_store_byte (x : Nat) (hx : x < 256) :
    encodeVal .Mint8unsigned (v32 x) = [rawByte x] := by
  have h : ∀ k : Fin 256, encodeVal .Mint8unsigned (v32 k.val) = [rawByte k.val] := by
    decide +kernel
  exact h ⟨x,hx⟩

private theorem digit_byte (k : Nat) (hk : k < 16) : digit k < 256 := by
  have h : ∀ j : Fin 16, digit j.val < 256 := by decide +kernel
  exact h ⟨k,hk⟩

private theorem Image.store {m₀ m m' : Mem} {out : Block} {z x : Nat}
    {written : List MemVal} {off : _root_.Int} (h : Image m₀ m out z written)
    (hx : x < 256) (hoff : off = (z : _root_.Int) + written.length)
    (hw : Mem.store .Mint8unsigned m out off (v32 x) = some m') :
    Image m₀ m' out z (written ++ [rawByte x]) := by
  refine ⟨(Mem.store_access hw).trans h.access, (Mem.store_nextblock hw).trans h.next,
    ?_, ?_⟩
  · rw [Mem.store_contents hw, PMap.gss, h.image, encode_store_byte x hx, hoff]
    exact set_append written [rawByte x] (z : _root_.Int) (PMap.get out m₀.contents)
  · intro b hb
    rw [Mem.store_contents hw, PMap.gso _ _ _ _ (Ne.symm hb), h.others b hb]

private theorem make_store {m : Mem} {out : Block} {z n j x : Nat}
    (h : Writable m out z n) (hj : j ≤ 2*n) :
    ∃ m', Mem.store .Mint8unsigned m out ((z+j : Nat) : Int) (v32 x) = some m' := by
  let off : _root_.Int := ((z+j : Nat) : _root_.Int)
  have hp : Mem.rangePerm m out off (off+1) .Cur .Writable = true := by
    apply Mem.rangePerm_intro
    intro ofs hlo hhi
    have he : ofs = off := by omega
    subst ofs
    exact h j hj
  have hv : Mem.validAccess m .Mint8unsigned out off .Writable = true := by
    simp [Mem.validAccess, sizeChunk, alignChunk, hp]
  change ∃ m', Mem.store .Mint8unsigned m out off (v32 x) = some m'
  rw [Mem.store, hv]
  exact ⟨_, rfl⟩

private theorem Writable.store {m m' : Mem} {out : Block} {z n j x : Nat}
    (h : Writable m out z n)
    (hw : Mem.store .Mint8unsigned m out ((z+j : Nat) : Int) (v32 x) = some m') :
    Writable m' out z n := by
  intro k hk
  rw [Mem.perm_store hw]
  exact h k hk

private theorem Table.store {m m' : Mem} {out : Block} {z j x : Nat}
    (h : Table m) (hs : dBlock ≠ out ∨ 16 ≤ z)
    (hw : Mem.store .Mint8unsigned m out ((z+j : Nat) : Int) (v32 x) = some m') :
    Table m' := by
  intro k hk
  rw [Mem.load_store_other hw .Mint8unsigned dBlock (k : Int)]
  · exact h k hk
  · rcases hs with hb | hz
    · exact Or.inl hb
    · right; left
      change (k : _root_.Int) + 1 ≤ ((z+j : Nat) : _root_.Int)
      omega

private theorem input_store {m m' : Mem} {src out : Block} {a z n i j x : Nat}
    (hs : src ≠ out ∨ a+n ≤ z ∨ z+2*n < a) (hi : i < n) (hj : j ≤ 2*n)
    (hw : Mem.store .Mint8unsigned m out ((z+j : Nat) : Int) (v32 x) = some m') :
    Mem.load .Mint8unsigned m' src ((a+i : Nat) : Int) =
      Mem.load .Mint8unsigned m src ((a+i : Nat) : Int) := by
  apply Mem.load_store_other hw
  rcases hs with hb | hz | ha
  · exact Or.inl hb
  · right; left
    change ((a+i : Nat) : _root_.Int) + 1 ≤ ((z+j : Nat) : _root_.Int)
    omega
  · right; right
    change ((z+j : Nat) : _root_.Int) + 1 ≤ ((a+i : Nat) : _root_.Int)
    omega

private theorem run_suffix (xs : List Nat) (m₀ : Mem) {m : Mem} {t : TempEnv}
    {bin bout : Block} {a z n i : Nat} {written : List MemVal}
    (hl : Locals t bin bout a z n i) (hcount : i + xs.length = n)
    (ha : a+n ≤ 2^64) (hz : z+2*n < 2^64)
    (hdisj : bin ≠ bout ∨ a+n ≤ z ∨ z+2*n < a)
    (htdisj : dBlock ≠ bout ∨ 16 ≤ z)
    (ht : Table m) (hw : Writable m bout z n) (hp : Image m₀ m bout z written)
    (hplen : written.length = 2*i) (hbyte : ∀ x ∈ xs, x < 256)
    (hread : ∀ j : Nat, j < xs.length → Mem.load .Mint8unsigned m bin
      ((a+i+j : Nat) : Int) = some (v32 (xs.getD j 0))) :
    ∃ mf, on (stateLoop t m) (.Returnstate .Vundef .Kstop mf) ∧ Writable mf bout z n ∧
      Image m₀ mf bout z (written ++ pack (Shirudo.Hex.encode xs ++ [0])) := by
  have hn : n < 2^64 := by omega
  induction xs generalizing m t i written with
  | nil =>
    simp only [List.length_nil, Nat.add_zero] at hcount
    subst i
    obtain ⟨mf, hput⟩ := make_store (x := 0) hw (j := 2*n) (by omega)
    refine ⟨mf, terminate m mf hl hn hz hput, hw.store hput, ?_⟩
    exact hp.store (by decide) (by change ((z+2*n : Nat) : _root_.Int) = (z : _root_.Int) + _; omega) hput
  | cons x xs ih =>
    have hi : i < n := by simp only [List.length_cons] at hcount; omega
    have hx : x < 256 := hbyte x (by simp)
    have hdhi := high_bound x hx
    have hdlo := low_bound x
    obtain ⟨m₁, put₁⟩ := make_store (j := 2*i) (x := digit (x >>> 4)) hw (by omega)
    have hw₁ := hw.store put₁
    obtain ⟨m₂, put₂⟩ := make_store (j := 2*i+1) (x := digit (x &&& 15)) hw₁ (by omega)
    have hw₂ := hw₁.store put₂
    have ht₁ := ht.store htdisj put₁
    have ht₂ := ht₁.store htdisj put₂
    have read₀ : Mem.load .Mint8unsigned m bin ((a+i : Nat) : Int) = some (v32 x) :=
      hread 0 (by simp)
    have read₁ : Mem.load .Mint8unsigned m₁ bin ((a+i : Nat) : Int) = some (v32 x) :=
      (input_store hdisj hi (by omega) put₁).trans read₀
    obtain ⟨t₂, hstep, hl₂⟩ := loop_once m m₁ m₂ hl hn hi (by omega) (by omega) x hx
      read₀ read₁ (ht _ hdhi) (ht₁ _ hdlo) put₁ put₂
    have hp₁ := hp.store (digit_byte _ hdhi)
      (by change ((z+2*i : Nat) : _root_.Int) = (z : _root_.Int) + _; omega) put₁
    have hp₂ := hp₁.store (digit_byte _ hdlo) (by
      change ((z+(2*i+1) : Nat) : _root_.Int) =
        (z : _root_.Int) + ((written ++ [rawByte (digit (x >>> 4))]).length : _root_.Int)
      simp only [List.length_append, List.length_cons, List.length_nil]
      omega) put₂
    have hplen₂ : ((written ++ [rawByte (digit (x >>> 4))]) ++
        [rawByte (digit (x &&& 15))]).length = 2*(i+1) := by
      simp only [List.length_append, List.length_cons, List.length_nil]
      omega
    have hread₂ : ∀ j : Nat, j < xs.length → Mem.load .Mint8unsigned m₂ bin
        ((a+(i+1)+j : Nat) : Int) = some (v32 (xs.getD j 0)) := by
      intro j hj
      rw [show a+(i+1)+j = a+(i+1+j) by omega]
      rw [input_store hdisj (show i+1+j < n by simp only [List.length_cons] at hcount; omega)
        (by omega) put₂,
        input_store hdisj (show i+1+j < n by simp only [List.length_cons] at hcount; omega)
        (by omega) put₁]
      have hh := hread (j+1) (by simpa only [List.length_cons] using Nat.succ_lt_succ hj)
      change Mem.load .Mint8unsigned m bin ((a+i+(j+1) : Nat) : Int) =
        some (v32 (xs.getD j 0)) at hh
      rw [show a+(i+1+j) = a+i+(j+1) by omega]
      exact hh
    obtain ⟨mf, he, hwf, hpf⟩ := ih hl₂ (by simp only [List.length_cons] at hcount; omega)
      ht₂ hw₂ hp₂ hplen₂ (fun b hb => hbyte b (List.mem_cons_of_mem x hb)) hread₂
    refine ⟨mf, hstep.trans he, hwf, ?_⟩
    rw [Shirudo.Hex.encode_cons]
    simpa only [Shirudo.Hex.encodeByte, pack, List.map_append, List.map_cons, List.map_nil,
      List.append_assoc, List.cons_append, List.nil_append] using hpf

private theorem output_length (xs : List Nat) :
    (pack (Shirudo.Hex.encode xs ++ [0])).length = 2*xs.length+1 := by
  simp [pack, Shirudo.Hex.length_encode]

private theorem Image.load {m₀ m : Mem} {out : Block} {z n : Nat} {written : List MemVal}
    (h : Image m₀ m out z written) (hw : Writable m out z n)
    (hlen : written.length = 2*n+1) :
    Mem.loadbytes m out (z : Int) ((2*n+1 : Nat) : Int) = some written := by
  let sz : _root_.Int := (2*n+1 : Nat)
  have hp : Mem.rangePerm m out (z : Int) ((z : _root_.Int) + sz) .Cur .Writable = true := by
    apply Mem.rangePerm_intro
    intro off hlo hhi
    let j := (off - (z : _root_.Int)).toNat
    have he : off = ((z+j : Nat) : _root_.Int) := by
      change (z : _root_.Int) ≤ off at hlo
      dsimp [j]; omega
    change off < (z : _root_.Int) + sz at hhi
    have hj : j ≤ 2*n := by dsimp [sz] at hhi; omega
    rw [he]
    exact hw j hj
  have hr : Mem.rangePerm m out (z : Int) ((z : _root_.Int) + sz) .Cur .Readable = true :=
    Mem.rangePerm_implies hp (by decide)
  have hs : sz.toNat = written.length := by rw [hlen]; exact Int.toNat_natCast _
  change Mem.loadbytes m out (z : Int) sz = some written
  rw [Mem.loadbytes_result hr, hs, h.image, Mem.getN_setN_same]

/-- Generated Clight `hex_encode` terminates with the existing Lean encoding
and a NUL in the destination, for every byte list and disjoint in-bounds buffers. -/
theorem hex_encode_refines (m : Mem) (bin bout : Block) (a z : Nat) (xs : List Nat)
    (ha₀ : a < 2^64) (ha : a+xs.length ≤ 2^64) (hz : z+2*xs.length < 2^64)
    (hdisj : bin ≠ bout ∨ a+xs.length ≤ z ∨ z+2*xs.length < a)
    (htdisj : dBlock ≠ bout ∨ 16 ≤ z) (ht : Table m)
    (hw : Writable m bout z xs.length) (hbyte : ∀ x ∈ xs, x < 256)
    (hread : ∀ j : Nat, j < xs.length → Mem.load .Mint8unsigned m bin
      ((a+j : Nat) : Int) = some (v32 (xs.getD j 0))) :
    ∃ mf,
      Steps (SStep ge (FunctionEntry2 ge))
        (.Callstate (.Internal Hex_encoder.f_hex_encode)
          [.Vptr bin (p a), vi xs.length, .Vptr bout (p z)] .Kstop m)
        (.Returnstate .Vundef .Kstop mf) ∧
      Mem.loadbytes mf bout (z : Int) ((2*xs.length+1 : Nat) : Int) =
        some (pack (Shirudo.Hex.encode xs ++ [0])) ∧
      mf.access = m.access ∧ mf.nextblock = m.nextblock ∧
      ∀ (b : Block) (off : _root_.Int),
        b ≠ bout ∨ off < (z : _root_.Int) ∨
        (z : _root_.Int) + ((2*xs.length+1 : Nat) : _root_.Int) ≤ off →
        ZMap.get off (PMap.get b mf.contents) = ZMap.get off (PMap.get b m.contents) := by
  have ha' : a+xs.length ≤ 2^64 := by
    cases xs with
    | nil => simpa only [List.length_nil, Nat.add_zero] using Nat.le_of_lt ha₀
    | cons _ _ => exact ha
  have hn : 0 + xs.length = xs.length := Nat.zero_add _
  have hwritten : Image m m bout z [] := ⟨rfl, rfl, rfl, fun _ _ => rfl⟩
  obtain ⟨mf, hs, hww, hp⟩ := run_suffix xs m (entered_locals bin bout a z xs.length)
    hn ha' hz hdisj htdisj ht hw hwritten rfl hbyte
    (fun j hj => by simpa only [Nat.add_zero] using hread j hj)
  refine ⟨mf, (entry m bin bout a z xs.length).trans hs,
    hp.load hww (output_length xs), hp.access, hp.next, ?_⟩
  intro b off h
  by_cases hb : b = bout
  · subst b
    rw [hp.image]
    change ZMap.get off (Mem.setN (pack (Shirudo.Hex.encode xs ++ [0]))
        (z : Int) (PMap.get bout m.contents)) = ZMap.get off (PMap.get bout m.contents)
    refine Mem.setN_outside _ _ _ _ ?_
    rw [output_length xs]
    exact h.resolve_left (fun h => h rfl)
  · rw [hp.others b hb]

#print axioms hex_encode_refines

end HexRefinement
