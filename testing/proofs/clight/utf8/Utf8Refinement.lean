-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import utf8
import Refinement
import Shirudo.JsonString
import RefinementSupport
import CallContextSupport
import TerminationSupport

open CC ShirudoClight
open CC.Integers (Ptrofs)
namespace Utf8Proof
set_option maxRecDepth 8192
set_option pp.maxSteps 1500
set_option maxHeartbeats 5000000
set_option linter.unusedSimpArgs false

abbrev Byte := BitVec 8
abbrev Word := BitVec 32

def byte (x : Byte) : Word := x.zeroExtend 32

def push (cp : Word) (x : Byte) : Word :=
  (cp <<< 6) ||| (byte x &&& 63#32)

def cont (x : Byte) : Bool := (x &&& 192) == 128

def validCodepoint (w : Nat) (cp : Word) : Bool :=
  let min := if w = 2 then 128 else if w = 3 then 2048 else 65536
  (BitVec.ofNat 32 min).ule cp && cp.ule 1114111 &&
    !( (55296#32).ule cp && cp.ule 57343 )

def accepted2 (b0 b1 : Byte) : Bool :=
  ((b0 &&& 224) == 192) && cont b1 && validCodepoint 2 (push (byte b0 &&& 31#32) b1)

def accepted3 (b0 b1 b2 : Byte) : Bool :=
  ((b0 &&& 240) == 224) && cont b1 && cont b2 &&
    validCodepoint 3 (push (push (byte b0 &&& 15#32) b1) b2)

def accepted4 (b0 b1 b2 b3 : Byte) : Bool :=
  ((b0 &&& 248) == 240) && cont b1 && cont b2 && cont b3 &&
    validCodepoint 4 (push (push (push (byte b0 &&& 7#32) b1) b2) b3)

def bRange (x : Byte) (lo hi : Byte) : Bool := lo.ule x && x.ule hi

def row2 (x y : Byte) : Bool := bRange x 194 223 && bRange y 128 191

def row3 (x y z : Byte) : Bool :=
  bRange z 128 191 &&
    ((x == 224 && bRange y 160 191) ||
     (bRange x 225 236 && bRange y 128 191) ||
     (x == 237 && bRange y 128 159) ||
     (bRange x 238 239 && bRange y 128 191))

def row4 (x y z t : Byte) : Bool :=
  bRange z 128 191 && bRange t 128 191 &&
    ((x == 240 && bRange y 144 191) ||
     (bRange x 241 243 && bRange y 128 191) ||
     (x == 244 && bRange y 128 143))

theorem byte_nat (b : Byte) : (byte b).toNat = b.toNat :=
  BitVec.toNat_setWidth_of_le (by decide)

theorem byteBound (b : Byte) : b.toNat < 256 := b.isLt

theorem mask_nat (b : Byte) (k : Nat) (hk : k ≤ 32) :
    (byte b &&& (BitVec.ofNat 32 (2^k - 1))).toNat = b.toNat % 2^k := by
  have ht := Nat.pow_le_pow_right (n:=2) (by decide) hk
  have hp := Nat.two_pow_pos k
  rw [BitVec.toNat_and, byte_nat, BitVec.toNat_ofNat, Nat.mod_eq_of_lt (by omega)]
  exact Nat.and_two_pow_sub_one_eq_mod _ _

theorem push_nat (cp : Word) (b : Byte) (h : cp.toNat < 67108864) :
    (push cp b).toNat = cp.toNat * 64 + b.toNat % 64 := by
  have hm : (byte b &&& 63#32).toNat = b.toNat % 64 := mask_nat b 6 (by decide)
  unfold push
  rw [BitVec.toNat_or, BitVec.toNat_shiftLeft, hm]
  have hLt : cp.toNat <<< 6 < 2 ^ 32 := by rw [Nat.shiftLeft_eq]; omega
  rw [Nat.mod_eq_of_lt hLt,
    ← Nat.shiftLeft_add_eq_or_of_lt (Nat.mod_lt _ (by decide : 0 < 2 ^ 6)),
    Nat.shiftLeft_eq]

theorem masks : ∀ b : Fin 256,
    (((BitVec.ofNat 8 b.val &&& 192) == 128) = true ↔ 128 ≤ b.val ∧ b.val ≤ 191) ∧
    (((BitVec.ofNat 8 b.val &&& 224) == 192) = true ↔ 192 ≤ b.val ∧ b.val ≤ 223) ∧
    (((BitVec.ofNat 8 b.val &&& 240) == 224) = true ↔ 224 ≤ b.val ∧ b.val ≤ 239) ∧
    (((BitVec.ofNat 8 b.val &&& 248) == 240) = true ↔ 240 ≤ b.val ∧ b.val ≤ 247) := by
  decide +kernel

theorem lead2 (b : Byte) : ((b &&& 224) == 192) = true ↔ 192 ≤ b.toNat ∧ b.toNat ≤ 223 := by
  simpa only [BitVec.ofNat_toNat, BitVec.setWidth_eq] using (masks ⟨b.toNat, byteBound b⟩).2.1

theorem lead3 (b : Byte) : ((b &&& 240) == 224) = true ↔ 224 ≤ b.toNat ∧ b.toNat ≤ 239 := by
  simpa only [BitVec.ofNat_toNat, BitVec.setWidth_eq] using (masks ⟨b.toNat, byteBound b⟩).2.2.1

theorem lead4 (b : Byte) : ((b &&& 248) == 240) = true ↔ 240 ≤ b.toNat ∧ b.toNat ≤ 247 := by
  simpa only [BitVec.ofNat_toNat, BitVec.setWidth_eq] using (masks ⟨b.toNat, byteBound b⟩).2.2.2

theorem cont_spec (b : Byte) : cont b = true ↔ 128 ≤ b.toNat ∧ b.toNat ≤ 191 := by
  simpa only [cont, BitVec.ofNat_toNat, BitVec.setWidth_eq] using (masks ⟨b.toNat, byteBound b⟩).1

theorem ule_nat {w : Nat} (x y : BitVec w) : x.ule y = true ↔ x.toNat ≤ y.toNat := by
  simp [BitVec.ule]

theorem beq_nat {w : Nat} (x y : BitVec w) : (x == y) = true ↔ x.toNat = y.toNat := by
  simp only [beq_iff_eq]
  exact ⟨congrArg BitVec.toNat, BitVec.eq_of_toNat_eq⟩

theorem ule_false {w : Nat} (x y : BitVec w) : x.ule y = false ↔ y.toNat < x.toNat := by
  simp [BitVec.ule]

theorem eq_nat {w : Nat} (x y : BitVec w) : x = y ↔ x.toNat = y.toNat :=
  ⟨congrArg BitVec.toNat, BitVec.eq_of_toNat_eq⟩

theorem accepted2_table (x y : Byte) : accepted2 x y = row2 x y := by
  apply Bool.eq_iff_iff.mpr
  have hx : (byte x &&& 31#32).toNat = x.toNat % 32 := mask_nat x 5 (by decide)
  have hcp := push_nat (byte x &&& 31#32) y (by rw [hx]; omega)
  simp only [accepted2, row2, bRange, validCodepoint, Bool.and_eq_true, cont_spec, lead2]
  simp [ule_nat, ule_false] at hcp hx ⊢
  rw [hcp, hx]
  omega

theorem accepted3_table (x y z : Byte) : accepted3 x y z = row3 x y z := by
  apply Bool.eq_iff_iff.mpr
  have hx : (byte x &&& 15#32).toNat = x.toNat % 16 := mask_nat x 4 (by decide)
  have hxy := push_nat (byte x &&& 15#32) y (by rw [hx]; omega)
  have hcp := push_nat (push (byte x &&& 15#32) y) z (by rw [hxy,hx]; omega)
  simp only [accepted3, row3, bRange, validCodepoint, Bool.and_eq_true, Bool.or_eq_true,
    cont_spec, lead3]
  simp [ule_nat, ule_false] at hcp hxy hx ⊢
  rw [hcp, hxy, hx]
  simp only [eq_nat, BitVec.toNat_ofNat]
  omega

theorem accepted4_table (x y z t : Byte) : accepted4 x y z t = row4 x y z t := by
  apply Bool.eq_iff_iff.mpr
  have hx : (byte x &&& 7#32).toNat = x.toNat % 8 := mask_nat x 3 (by decide)
  have hxy := push_nat (byte x &&& 7#32) y (by rw [hx]; omega)
  have hxyz := push_nat (push (byte x &&& 7#32) y) z (by rw [hxy,hx]; omega)
  have hcp := push_nat (push (push (byte x &&& 7#32) y) z) t (by rw [hxyz,hxy,hx]; omega)
  simp only [accepted4, row4, bRange, validCodepoint, Bool.and_eq_true, Bool.or_eq_true,
    cont_spec, lead4]
  simp [ule_nat, ule_false] at hcp hxyz hxy hx ⊢
  rw [hcp, hxyz, hxy, hx]
  simp only [eq_nat, BitVec.toNat_ofNat]
  omega

#print axioms accepted4_table

variable (ge : CGenv)
private abbrev f := Utf8.f_utf8_width
private abbrev start (m : Mem) (b : Block) (ofs : Ptrofs) (n : BitVec 64) :=
  State.Callstate (.Internal f) [.Vptr b ofs, .Vlong n] .Kstop m

private def returned : State → Option (BitVec 64 × Mem)
  | .Returnstate (.Vlong w) .Kstop m => some (w,m)
  | _ => none

private def run (ge : CGenv) : Nat → State → Option (BitVec 64 × Mem)
  | 0, _ => none
  | fuel + 1, s =>
    match returned s with
    | some result => some result
    | none =>
      match doStep ge s with
      | some ([], t) => run ge fuel t
      | _ => none

private theorem returned_sound {s : State} {w : BitVec 64} {m : Mem}
    (h : returned s = some (w,m)) : s = .Returnstate (.Vlong w) .Kstop m := by
  unfold returned at h
  split at h
  · cases h
    rfl
  · simp at h

private theorem run_sound {fuel : Nat} {s : State} {w : BitVec 64} {m : Mem}
    (h : run ge fuel s = some (w,m)) :
    Steps (SStep ge (FunctionEntry2 ge)) s (.Returnstate (.Vlong w) .Kstop m) := by
  induction fuel generalizing s with
  | zero => simp [run] at h
  | succ fuel ih =>
    rw [run] at h
    split at h
    · rename_i he
      cases h
      rw [returned_sound he]
      exact Steps.refl _
    · split at h
      · rename_i he
        exact Steps.step _ _ _ (doStep_sound ge _ _ _ he) (ih h)
      · simp at h

private def temps (b : Block) (ofs : Ptrofs) (n : BitVec 64) : TempEnv :=
  ((createUndefTemps f.fn_temps).set Utf8._s (.Vptr b ofs)).set Utf8._n (.Vlong n)

private theorem enter (m : Mem) (b : Block) (ofs : Ptrofs) (n : BitVec 64) :
    doStep ge (start m b ofs n) =
    some (E0, .State f f.fn_body .Kstop emptyEnv (temps b ofs n) m) := rfl

private theorem get_set (a b : Positive) (v : A) (t : PTree A) :
    (t.set a v).get b = if a = b then some v else t.get b := by
  by_cases h : a = b
  · subst a
    simp
  · simp [h, PTree.gso _ _ _ _ h]

private theorem of_char (b : Byte) :
    Cop.castIntInt .I8 .Unsigned (b.zeroExtend 32) = byte b := by
  have h : ∀ i : Fin 256,
      Cop.castIntInt .I8 .Unsigned ((BitVec.ofFin (w := 8) i).zeroExtend 32) =
        byte (BitVec.ofFin (w := 8) i) := by decide +kernel
  simpa using h b.toFin

private theorem byte_idem (b : Byte) : Cop.castIntInt .I8 .Unsigned (byte b) = byte b := by
  simp only [Cop.castIntInt, Integers.Int.zero_ext, Integers.MI.zero_ext]
  change (byte b &&& 255#32) = byte b
  apply BitVec.eq_of_toNat_eq
  rw [mask_nat b 8 (by decide), byte_nat, Nat.mod_eq_of_lt (byteBound b)]

private theorem char_ptr_0 (m : Mem) (b : Block) (ofs : Ptrofs) :
    Cop.semAdd ge.genv_cenv (.Vptr b ofs) (tptr tuchar) (.Vint 0) tint m = some (.Vptr b ofs) := by
  change some (Val.Vptr b (ofs + 0)) = _
  exact congrArg (fun ofs => some (Val.Vptr b ofs)) (BitVec.add_zero (x := (ofs : BitVec 64)))

private theorem char_ptr_idx (m : Mem) (b : Block) (ofs : Ptrofs) (i : BitVec 64) :
    Cop.semAdd ge.genv_cenv (.Vptr b ofs) (tptr tuchar) (.Vlong i) tulong m =
    some (.Vptr b (BitVec.add (ofs : BitVec 64) i)) := by
  have hi : Integers.Ptrofs.of_int64 i = i := by
    simp [Integers.Ptrofs.of_int64, Integers.MI.repr, Integers.MI.unsigned, BitVec.ofInt_natCast] <;> rfl
  change some (Val.Vptr b (ofs + 1 * Integers.Ptrofs.of_int64 i)) = _
  rw [hi]
  exact congrArg (fun ofs => some (Val.Vptr b ofs)) (congrArg (BitVec.add (ofs : BitVec 64)) (BitVec.one_mul i))

private theorem run_zero (m : Mem) (b : Block) (ofs : Ptrofs) :
    run ge 200 (start m b ofs 0) = some (0,m) := by
  rfl

private theorem unsignedChar_lt (b : Byte) :
    (byte b).slt 128#32 = decide (b.toNat < 128) := by
  have h : ∀ i : Fin 256, (byte (BitVec.ofFin (w := 8) i)).slt 128 = decide (i.val < 128) := by
    decide +kernel
  exact h b.toFin

private theorem run_next {fuel : Nat} {s t : State}
    (hreturn : returned s = none) (h : doStep ge s = some ([], t)) :
    run ge (fuel + 1) s = run ge fuel t := by simp [run,hreturn,h]

private theorem run_state (fuel : Nat) (f : Function) (s : Stmt) (k : Cont)
    (e : Env) (le : TempEnv) (m : Mem) :
    run ge (fuel + 1) (.State f s k e le m) =
      match doStep ge (.State f s k e le m) with
      | some ([],t) => run ge fuel t
      | _ => none := rfl

private theorem run_ascii (m : Mem) (b : Block) (ofs : Ptrofs) (n : BitVec 64)
    (nPos : n ≠ 0) (x : Byte) (hx : x.toNat < 128)
    (hm : Mem.load .Mint8unsigned m b (Ptrofs.unsigned ofs) =
      some (.Vint (x.zeroExtend 32))) :
    run ge 200 (start m b ofs n) = some (1,m) := by
  rw [run_next ge rfl (enter ge m b ofs n)]
  have hnEq : Integers.Int64.eq n Integers.Int64.zero = false := by
    exact beq_eq_false_iff_ne.mpr nPos
  simp [run_state, doStep, doEvalExpr, doDerefLoc, typeof, temps, Utf8.f_utf8_width,
    get_set, show Utf8._s ≠ Utf8._n by decide, show Utf8._n ≠ Utf8._s by decide,
    ite_true, ite_false, Option.map_some, Bool.not_false, Bool.not_true, Bool.false_eq_true, Cop.semUnaryOperation, Cop.semNotbool, Cop.classifyBool,
    Cop.boolVal, Cop.semCast, Cop.classifyCast, Cop.castIntInt,
    Cop.semBinaryOperation, Cop.semCmp, Cop.classifyCmp, Cop.semBinarith,
    Cop.classifyBinarith, Cop.binarithType, typeconv, removeAttributes, tattr, tulong,
    tint, tuchar, Integers.Int64.notbool, Integers.MI.notbool,
    Integers.Int.notbool, Integers.Int.eq, Integers.MI.eq, hnEq, Val.ofBool,
    Val.Vtrue, Val.Vfalse, PTree.gss, get_set, accessMode, Mem.loadv,
    char_ptr_0, show Integers.Int.repr 0 = 0 by rfl, hm,
    of_char, byte_idem, Integers.Int.cmp, Integers.MI.cmp, Integers.Int.lt,
    Integers.MI.lt, unsignedChar_lt, hx, E0]
  have hp : Cop.semAdd ge.genv_cenv (.Vptr b ofs)
      (tptr (.Tint .I8 .Unsigned noattr)) (.Vint 0#32) (.Tint .I32 .Signed noattr) m =
      some (.Vptr b ofs) := char_ptr_0 ge m b ofs
  rw [hp]
  simp [run_state, doStep, doEvalExpr, doDerefLoc, typeof, temps,
    get_set, Utf8._s, Utf8._n, Utf8._t'8, Utf8._c,
    Cop.semCast, Cop.classifyCast, Cop.castIntInt, Cop.boolVal, Cop.classifyBool,
    Cop.semBinaryOperation, Cop.semCmp, Cop.classifyCmp, Cop.semBinarith,
    Cop.classifyBinarith, Cop.binarithType, typeconv, removeAttributes,
    tint, tuchar, tulong, tattr, hm, E0, of_char, byte_idem,
    Integers.Int.cmp, Integers.MI.cmp, Integers.Int.lt, Integers.MI.lt,
    unsignedChar_lt, hx, Val.ofBool, Val.Vtrue, Val.Vfalse]
  have hb : Integers.Int.zero_ext 8 (Integers.Int.zero_ext 8 (x.zeroExtend 32)) = byte x := by
    change Cop.castIntInt .I8 .Unsigned (Cop.castIntInt .I8 .Unsigned (x.zeroExtend 32)) = byte x
    rw [of_char, byte_idem]
  have hs : (byte x).slt 128#32 = true := (unsignedChar_lt x).trans (decide_eq_true hx)
  simp only [hb, show Integers.Int.repr 128 = 128#32 by rfl, hs, ite_true]
  all_goals rfl


private theorem eval_cmpEq (m : Mem) (ce : CompositeEnv) (x : BitVec 32) (y : BitVec 32) :
    Cop.semBinaryOperation ce .Oeq (.Vint x) tint
      (.Vint y) tint m = some (Val.ofBool (x == y)) := rfl

private theorem eval_cmpNe (m : Mem) (ce : CompositeEnv) (x : BitVec 32) (y : BitVec 32) :
    Cop.semBinaryOperation ce .One (.Vint x) tint
      (.Vint y) tint m = some (Val.ofBool (!(x == y))) := rfl

private theorem eval_ascii (m : Mem) (ce : CompositeEnv) (x : BitVec 32) (y : BitVec 32) :
    Cop.semBinaryOperation ce .Olt (.Vint x) tuchar
      (.Vint y) tint m = some (Val.ofBool (x.slt y)) := rfl

private theorem eval_longEq (m : Mem) (ce : CompositeEnv) (x : BitVec 64) (y : BitVec 32) :
    Cop.semBinaryOperation ce .Oeq (.Vlong x) tulong
      (.Vint y) tint m = some (Val.ofBool (x == (y.signExtend 64))) := rfl

private theorem eval_longLt (m : Mem) (ce : CompositeEnv) (x : BitVec 64) (y : BitVec 64) :
    Cop.semBinaryOperation ce .Olt (.Vlong x) tulong
      (.Vlong y) tulong m = some (Val.ofBool (x.ult y)) := rfl

private theorem eval_longGt (m : Mem) (ce : CompositeEnv) (x : BitVec 64) (y : BitVec 64) :
    Cop.semBinaryOperation ce .Ogt (.Vlong x) tulong
      (.Vlong y) tulong m = some (Val.ofBool (y.ult x)) := rfl

private theorem eval_andByte (m : Mem) (ce : CompositeEnv) (x : BitVec 32) (y : BitVec 32) :
    Cop.semBinaryOperation ce .Oand (.Vint x) tuchar
      (.Vint y) tint m = some (Val.Vint (x &&& y)) := rfl

private theorem eval_ltCp (m : Mem) (ce : CompositeEnv) (x : BitVec 32) (y : BitVec 32) :
    Cop.semBinaryOperation ce .Olt (.Vint x) tuint
      (.Vint y) tint m = some (Val.ofBool (x.ult y)) := rfl

private theorem eval_gtCp (m : Mem) (ce : CompositeEnv) (x : BitVec 32) (y : BitVec 32) :
    Cop.semBinaryOperation ce .Ogt (.Vint x) tuint
      (.Vint y) tint m = some (Val.ofBool (y.ult x)) := rfl

private theorem eval_geCp (m : Mem) (ce : CompositeEnv) (x : BitVec 32) (y : BitVec 32) :
    Cop.semBinaryOperation ce .Oge (.Vint x) tuint
      (.Vint y) tint m = some (Val.ofBool (!(x.ult y))) := rfl

private theorem eval_leCp (m : Mem) (ce : CompositeEnv) (x : BitVec 32) (y : BitVec 32) :
    Cop.semBinaryOperation ce .Ole (.Vint x) tuint
      (.Vint y) tint m = some (Val.ofBool (!(y.ult x))) := rfl

private theorem eval_addLong (m : Mem) (ce : CompositeEnv) (x : BitVec 64) (y : BitVec 32) :
    Cop.semBinaryOperation ce .Oadd (.Vlong x) tulong
      (.Vint y) tint m = some (Val.Vlong (x + y.signExtend 64)) := rfl

private theorem eval_or (m : Mem) (ce : CompositeEnv) (x : BitVec 32) (y : BitVec 32) :
    Cop.semBinaryOperation ce .Oor (.Vint x) tuint
      (.Vint y) tint m = some (Val.Vint (x ||| y)) := rfl

private theorem eval_shl (m : Mem) (ce : CompositeEnv) (x : BitVec 32) :
    Cop.semBinaryOperation ce .Oshl (.Vint x) tuint
      (.Vint 6#32) tint m = some (Val.Vint (x <<< 6)) := rfl

private theorem eval_zero (m : Mem) (n : BitVec 64) :
    Cop.semUnaryOperation .Onotbool (.Vlong n) tulong m =
      some (Val.ofBool (n == 0#64)) := by
  by_cases hn : n = 0#64
  · subst n
    rfl
  · have h : (n == 0#64) = false := beq_eq_false_iff_ne.mpr hn
    change some (Val.ofBool (!(!(n == 0#64)))) = _
    simp
private theorem bool_bool (m : Mem) (b : Bool) :
    Cop.boolVal (Val.ofBool b) tint m = some b := by cases b <;> rfl

private theorem cast_byte (m : Mem) (x : Byte) :
    Cop.semCast (.Vint (x.zeroExtend 32)) tuchar tuchar m = some (.Vint (byte x)) :=
  congrArg (fun a => some (Val.Vint a)) (of_char x)

private theorem cast_byte_same (m : Mem) (x : Byte) :
    Cop.semCast (.Vint (byte x)) tuchar tuchar m = some (.Vint (byte x)) :=
  congrArg (fun a => some (Val.Vint a)) (byte_idem x)

private theorem cast_bool (m : Mem) (b : Bool) :
    Cop.semCast (Val.ofBool b) tint tbool m = some (Val.ofBool b) := by cases b <;> rfl

private theorem cast_bool_zero (m : Mem) :
    Cop.semCast (.Vint 0#32) tint tbool m = some (Val.ofBool false) := rfl

private theorem bool_zero (m : Mem) :
    Cop.boolVal (.Vint 0#32) tint m = some false := rfl

private theorem bool_one (m : Mem) :
    Cop.boolVal (.Vint 1#32) tint m = some true := rfl

private theorem cast_long (m : Mem) (i : BitVec 32) :
    Cop.semCast (.Vint i) tint tulong m = some (.Vlong (i.signExtend 64)) := rfl

private theorem char_eval0 (m : Mem) (b : Block) (ofs : Ptrofs) :
    Cop.semBinaryOperation ge.genv_cenv .Oadd (.Vptr b ofs) (tptr tuchar)
      (.Vint 0#32) tint m = some (.Vptr b ofs) := char_ptr_0 ge m b ofs

private theorem char_evalidx (m : Mem) (b : Block) (ofs : Ptrofs) (i : BitVec 64) :
    Cop.semBinaryOperation ge.genv_cenv .Oadd (.Vptr b ofs) (tptr tuchar)
      (.Vlong i) tulong m = some (.Vptr b (BitVec.add (ofs : BitVec 64) i)) :=
  char_ptr_idx ge m b ofs i

private theorem deref_char (m : Mem) (b : Block) (ofs : Ptrofs) :
    doDerefLoc tuchar m b ofs .Full = Mem.load .Mint8unsigned m b (Ptrofs.unsigned ofs) := rfl

private theorem cast_long_id (m : Mem) (i : BitVec 64) :
    Cop.semCast (.Vlong i) tulong tulong m = some (.Vlong i) := rfl


private theorem long_nonzero {n : BitVec 64} (hn : n ≠ 0#64) : (n == 0#64) = false :=
  beq_eq_false_iff_ne.mpr hn

private theorem byte_masks :
    ∀ i : Fin 256, let x := BitVec.ofFin (w := 8) i
      (((byte x &&& 224#32) == 192#32) = ((x &&& 224#8) == 192#8)) ∧
      (((byte x &&& 240#32) == 224#32) = ((x &&& 240#8) == 224#8)) ∧
      (((byte x &&& 248#32) == 240#32) = ((x &&& 248#8) == 240#8)) ∧
      (((byte x &&& 192#32) == 128#32) = cont x) := by decide +kernel

private theorem lead32_2 (x : Byte) :
    ((byte x &&& 224#32) == 192#32) = ((x &&& 224#8) == 192#8) := (byte_masks x.toFin).1
private theorem lead32_3 (x : Byte) :
    ((byte x &&& 240#32) == 224#32) = ((x &&& 240#8) == 224#8) := (byte_masks x.toFin).2.1
private theorem lead32_4 (x : Byte) :
    ((byte x &&& 248#32) == 240#32) = ((x &&& 248#8) == 240#8) := (byte_masks x.toFin).2.2.1
private theorem cont32 (x : Byte) :
    ((byte x &&& 192#32) == 128#32) = cont x := (byte_masks x.toFin).2.2.2

private theorem repr32_0 : Integers.Int.repr 0 = 0#32 := rfl

private theorem ctrl0 : (0#32).signExtend 64 = 0#64 := rfl
private theorem ctrl1 : (1#32).signExtend 64 = 1#64 := rfl
private theorem ctrl2 : (2#32).signExtend 64 = 2#64 := rfl
private theorem ctrl3 : (3#32).signExtend 64 = 3#64 := rfl
private theorem ctrl4 : (4#32).signExtend 64 = 4#64 := rfl

local macro "utf_run" : tactic => `(tactic|
  simp (disch := decide) only [run_state, doStep, doEvalExpr, typeof, temps,
    get_set, PTree.gss,
    show Utf8._s ≠ Utf8._n by decide, show Utf8._n ≠ Utf8._s by decide,
    ite_eq_left, ite_eq_right, ite_true, ite_false, Bool.false_eq_true, Bool.not_true, Bool.not_false, Bool.true_eq,
    Bool.true_and, Bool.false_and, Bool.and_true, Bool.and_false,
    Option.map_some, List.nil_eq, E0,
    eval_zero, bool_bool, bool_zero, bool_one, cast_byte, cast_byte_same,
    cast_bool, cast_bool_zero, cast_long, cast_long_id, char_eval0, char_evalidx, deref_char,
    eval_cmpEq, eval_cmpNe, eval_ascii, eval_longEq, eval_longLt, eval_longGt,
    eval_andByte, eval_ltCp, eval_gtCp, eval_geCp, eval_leCp, eval_addLong, eval_or, eval_shl,
    show Integers.Int.repr 0 = 0#32 by rfl,
    show Integers.Int.repr 1 = 1#32 by rfl,
    ctrl0, ctrl1, ctrl2, ctrl3, ctrl4,
    show Integers.Int.repr 2 = 2#32 by rfl,
    show Integers.Int.repr 3 = 3#32 by rfl,
    show Integers.Int.repr 4 = 4#32 by rfl,
    show Integers.Int.repr 6 = 6#32 by rfl,
    show Integers.Int.repr 7 = 7#32 by rfl,
    show Integers.Int.repr 15 = 15#32 by rfl,
    show Integers.Int.repr 31 = 31#32 by rfl,
    show Integers.Int.repr 63 = 63#32 by rfl,
    show Integers.Int.repr 2048 = 2048#32 by rfl,
    show Integers.Int.repr 65536 = 65536#32 by rfl,
    show Integers.Int.repr 1114111 = 1114111#32 by rfl,
    show Integers.Int.repr 55296 = 55296#32 by rfl,
    show Integers.Int.repr 57343 = 57343#32 by rfl,
    show Integers.Int.repr 192 = 192#32 by rfl,
    show Integers.Int.repr 224 = 224#32 by rfl,
    show Integers.Int.repr 240 = 240#32 by rfl,
    show Integers.Int.repr 248 = 248#32 by rfl,
    show Integers.Int.repr 128 = 128#32 by rfl,
    show (1#64 + 1#64) = 2#64 by rfl,
    show (2#64 + 1#64) = 3#64 by rfl,
    show (3#64 + 1#64) = 4#64 by rfl,
    show (1#64).ult 1#64 = false by rfl,
    show (1#64).ult 2#64 = true by rfl,
    show (1#64).ult 3#64 = true by rfl,
    show (1#64).ult 4#64 = true by rfl,
    show (2#64).ult 1#64 = false by rfl,
    show (2#64).ult 2#64 = false by rfl,
    show (2#64).ult 3#64 = true by rfl,
    show (2#64).ult 4#64 = true by rfl,
    show (3#64).ult 1#64 = false by rfl,
    show (3#64).ult 2#64 = false by rfl,
    show (3#64).ult 3#64 = false by rfl,
    show (3#64).ult 4#64 = true by rfl,
    show (4#64).ult 1#64 = false by rfl,
    show (4#64).ult 2#64 = false by rfl,
    show (4#64).ult 3#64 = false by rfl,
    show (4#64).ult 4#64 = false by rfl,
    show ((2#64) == 2#64) = true by rfl,
    show ((2#64) == 3#64) = false by rfl,
    show ((2#64) == 4#64) = false by rfl,
    show ((3#64) == 2#64) = false by rfl,
    show ((3#64) == 3#64) = true by rfl,
    show ((3#64) == 4#64) = false by rfl,
    show ((4#64) == 2#64) = false by rfl,
    show ((4#64) == 3#64) = false by rfl,
    show ((4#64) == 4#64) = true by rfl,
    lead32_2, lead32_3, lead32_4, cont32, unsignedChar_lt, *])

private theorem run_bad_lead (m : Mem) (b : Block) (ofs : Ptrofs) (n : BitVec 64)
    (hn : (n == 0#64) = false) (x : Byte) (hx : decide (x.toNat < 128) = false)
    (h2 : ((x &&& 224#8) == 192#8) = false)
    (h3 : ((x &&& 240#8) == 224#8) = false)
    (h4 : ((x &&& 248#8) == 240#8) = false)
    (hm : Mem.load .Mint8unsigned m b (Ptrofs.unsigned ofs) =
      some (.Vint (x.zeroExtend 32))) :
    run ge 200 (start m b ofs n) = some (0,m) := by
  rw [run_next ge rfl (enter ge m b ofs n)]
  change run ge 199 (.State f Utf8.f_utf8_width.fn_body .Kstop emptyEnv (temps b ofs n) m) = _
  unfold Utf8.f_utf8_width
  utf_run
  all_goals rfl


private theorem ule_not_ult {w : Nat} (a b : BitVec w) : a.ule b = !b.ult a := by
  apply Bool.eq_iff_iff.mpr
  simp [BitVec.ule, BitVec.ult, Nat.not_lt]

private theorem run_two_short (m : Mem) (b : Block) (ofs : Ptrofs) (n : BitVec 64)
    (hn : (n == 0#64) = false) (x : Byte) (hx : decide (x.toNat < 128) = false)
    (h2 : ((x &&& 224#8) == 192#8) = true) (hlen : n.ult 2#64 = true)
    (hm : Mem.load .Mint8unsigned m b (Ptrofs.unsigned ofs) =
      some (.Vint (x.zeroExtend 32))) :
    run ge 200 (start m b ofs n) = some (0,m) := by
  rw [run_next ge rfl (enter ge m b ofs n)]
  change run ge 199 (.State f Utf8.f_utf8_width.fn_body .Kstop emptyEnv (temps b ofs n) m) = _
  unfold Utf8.f_utf8_width
  utf_run
  all_goals rfl


private theorem run_two (m : Mem) (b : Block) (ofs : Ptrofs) (n : BitVec 64)
    (hn : (n == 0#64) = false) (x y : Byte) (hx : decide (x.toNat < 128) = false)
    (h2 : ((x &&& 224#8) == 192#8) = true) (hlen : n.ult 2#64 = false)
    (hm : Mem.load .Mint8unsigned m b (Ptrofs.unsigned ofs) =
      some (.Vint (x.zeroExtend 32)))
    (hm1 : Mem.load .Mint8unsigned m b (Ptrofs.unsigned (BitVec.add (ofs : BitVec 64) 1#64)) =
      some (.Vint (y.zeroExtend 32))) :
    run ge 200 (start m b ofs n) =
      some ((if cont y && validCodepoint 2 (push (byte x &&& 31#32) y) then 2#64 else 0#64),m) := by
  rw [run_next ge rfl (enter ge m b ofs n)]
  change run ge 199 (.State f Utf8.f_utf8_width.fn_body .Kstop emptyEnv (temps b ofs n) m) = _
  unfold Utf8.f_utf8_width
  cases hc : cont y
  · utf_run
    all_goals rfl
  · let cp := push (byte x &&& 31#32) y
    simp only [hc, Bool.true_and]
    utf_run
    cases hlo : cp.ult 128#32 <;>
      cases hhi : (1114111#32).ult cp <;>
      cases hs0 : cp.ult 55296#32 <;>
      cases hs1 : (57343#32).ult cp <;>
      dsimp [cp] at hlo hhi hs0 hs1 <;>
      simp only [validCodepoint, push, ite_eq_left (rfl : (2 : Nat) = 2), ule_not_ult,
        show BitVec.ofNat 32 128 = 128#32 by rfl,
        show (1114111 : BitVec 32) = 1114111#32 by rfl,
        show (57343 : BitVec 32) = 57343#32 by rfl,
        show (63 : BitVec 32) = 63#32 by rfl,
        hlo, hhi, hs0, hs1] <;>
      dsimp [cp, push] at hlo hhi hs0 hs1 <;>
      utf_run <;> (set_option pp.deepTerms true in rfl)

private theorem run_three_short (m : Mem) (b : Block) (ofs : Ptrofs) (n : BitVec 64)
    (hn : (n == 0#64) = false) (x : Byte) (hx : decide (x.toNat < 128) = false)
    (h2 : ((x &&& 224#8) == 192#8) = false)
    (h3 : ((x &&& 240#8) == 224#8) = true)
    (hlen : n.ult 3#64 = true)
    (hm : Mem.load .Mint8unsigned m b (Ptrofs.unsigned ofs) =
      some (.Vint (x.zeroExtend 32))) :
    run ge 200 (start m b ofs n) = some (0,m) := by
  rw [run_next ge rfl (enter ge m b ofs n)]
  change run ge 199 (.State f Utf8.f_utf8_width.fn_body .Kstop emptyEnv (temps b ofs n) m) = _
  unfold Utf8.f_utf8_width
  utf_run
  all_goals rfl

private theorem run_three (m : Mem) (b : Block) (ofs : Ptrofs) (n : BitVec 64)
    (hn : (n == 0#64) = false) (x y z : Byte) (hx : decide (x.toNat < 128) = false)
    (h2 : ((x &&& 224#8) == 192#8) = false)
    (h3 : ((x &&& 240#8) == 224#8) = true)
    (hlen : n.ult 3#64 = false)
    (hm : Mem.load .Mint8unsigned m b (Ptrofs.unsigned ofs) =
      some (.Vint (x.zeroExtend 32)))
    (hm1 : Mem.load .Mint8unsigned m b (Ptrofs.unsigned (BitVec.add (ofs : BitVec 64) 1#64)) =
      some (.Vint (y.zeroExtend 32)))
    (hm2 : Mem.load .Mint8unsigned m b (Ptrofs.unsigned (BitVec.add (ofs : BitVec 64) 2#64)) =
      some (.Vint (z.zeroExtend 32))) :
    run ge 200 (start m b ofs n) =
      some ((if cont y && cont z && validCodepoint 3 (push (push (byte x &&& 15#32) y) z) then 3#64 else 0#64),m) := by
  rw [run_next ge rfl (enter ge m b ofs n)]
  change run ge 199 (.State f Utf8.f_utf8_width.fn_body .Kstop emptyEnv (temps b ofs n) m) = _
  unfold Utf8.f_utf8_width
  cases hc1 : cont y
  · utf_run
    all_goals rfl
  · cases hc2 : cont z
    · utf_run
      all_goals rfl
    · let cp := push (push (byte x &&& 15#32) y) z
      simp only [hc1, hc2, Bool.true_and]
      utf_run
      cases hlo : cp.ult 2048#32 <;>
        cases hhi : (1114111#32).ult cp <;>
        cases hs0 : cp.ult 55296#32 <;>
        cases hs1 : (57343#32).ult cp <;>
        dsimp [cp] at hlo hhi hs0 hs1 <;>
        simp only [validCodepoint, push, show ¬(3 : Nat) = 2 by decide, ite_eq_left (rfl : (3 : Nat) = 3), ite_eq_right, ule_not_ult,
          show BitVec.ofNat 32 2048 = 2048#32 by rfl,
          show (1114111 : BitVec 32) = 1114111#32 by rfl,
          show (57343 : BitVec 32) = 57343#32 by rfl,
          hlo, hhi, hs0, hs1] <;>
        dsimp [cp, push] at hlo hhi hs0 hs1 <;>
        utf_run <;> (set_option pp.deepTerms true in rfl)

private theorem run_four_short (m : Mem) (b : Block) (ofs : Ptrofs) (n : BitVec 64)
    (hn : (n == 0#64) = false) (x : Byte) (hx : decide (x.toNat < 128) = false)
    (h2 : ((x &&& 224#8) == 192#8) = false)
    (h3 : ((x &&& 240#8) == 224#8) = false)
    (h4 : ((x &&& 248#8) == 240#8) = true)
    (hlen : n.ult 4#64 = true)
    (hm : Mem.load .Mint8unsigned m b (Ptrofs.unsigned ofs) =
      some (.Vint (x.zeroExtend 32))) :
    run ge 200 (start m b ofs n) = some (0,m) := by
  rw [run_next ge rfl (enter ge m b ofs n)]
  change run ge 199 (.State f Utf8.f_utf8_width.fn_body .Kstop emptyEnv (temps b ofs n) m) = _
  unfold Utf8.f_utf8_width
  utf_run
  all_goals rfl

private theorem run_four (m : Mem) (b : Block) (ofs : Ptrofs) (n : BitVec 64)
    (hn : (n == 0#64) = false) (x y z t : Byte) (hx : decide (x.toNat < 128) = false)
    (h2 : ((x &&& 224#8) == 192#8) = false)
    (h3 : ((x &&& 240#8) == 224#8) = false)
    (h4 : ((x &&& 248#8) == 240#8) = true)
    (hlen : n.ult 4#64 = false)
    (hm : Mem.load .Mint8unsigned m b (Ptrofs.unsigned ofs) =
      some (.Vint (x.zeroExtend 32)))
    (hm1 : Mem.load .Mint8unsigned m b (Ptrofs.unsigned (BitVec.add (ofs : BitVec 64) 1#64)) =
      some (.Vint (y.zeroExtend 32)))
    (hm2 : Mem.load .Mint8unsigned m b (Ptrofs.unsigned (BitVec.add (ofs : BitVec 64) 2#64)) =
      some (.Vint (z.zeroExtend 32)))
    (hm3 : Mem.load .Mint8unsigned m b (Ptrofs.unsigned (BitVec.add (ofs : BitVec 64) 3#64)) =
      some (.Vint (t.zeroExtend 32))) :
    run ge 200 (start m b ofs n) =
      some ((if cont y && cont z && cont t && validCodepoint 4 (push (push (push (byte x &&& 7#32) y) z) t) then 4#64 else 0#64),m) := by
  rw [run_next ge rfl (enter ge m b ofs n)]
  change run ge 199 (.State f Utf8.f_utf8_width.fn_body .Kstop emptyEnv (temps b ofs n) m) = _
  unfold Utf8.f_utf8_width
  cases hc1 : cont y
  · utf_run
    all_goals rfl
  · cases hc2 : cont z
    · utf_run
      all_goals rfl
    · cases hc3 : cont t
      · utf_run
        all_goals rfl
      · let cp := push (push (push (byte x &&& 7#32) y) z) t
        simp only [hc1, hc2, hc3, Bool.true_and]
        utf_run
        cases hlo : cp.ult 65536#32 <;>
          cases hhi : (1114111#32).ult cp <;>
          cases hs0 : cp.ult 55296#32 <;>
          cases hs1 : (57343#32).ult cp <;>
          dsimp [cp] at hlo hhi hs0 hs1 <;>
          simp only [validCodepoint, push, show ¬(4 : Nat) = 2 by decide, show ¬(4 : Nat) = 3 by decide, ite_eq_right, ule_not_ult,
            show BitVec.ofNat 32 65536 = 65536#32 by rfl,
            show (1114111 : BitVec 32) = 1114111#32 by rfl,
            show (57343 : BitVec 32) = 57343#32 by rfl,
            hlo, hhi, hs0, hs1] <;>
          dsimp [cp, push] at hlo hhi hs0 hs1 <;>
          utf_run <;> (set_option pp.deepTerms true in rfl)


open Shirudo.JsonString in
private theorem row2_iff (n : Nat) (x y : Byte) :
    Row2 n x.toNat y.toNat ↔ 2 ≤ n ∧ accepted2 x y = true := by
  simp [Row2, accepted2_table, row2, bRange, ule_nat, and_assoc]

open Shirudo.JsonString in
private theorem row3_iff (n : Nat) (x y z : Byte) :
    Row3 n x.toNat y.toNat z.toNat ↔ 3 ≤ n ∧ accepted3 x y z = true := by
  simp [Row3, accepted3_table, row3, bRange, Bool.and_eq_true, Bool.or_eq_true, ule_nat,
    beq_nat, eq_nat, BitVec.toNat_ofNat, and_assoc, or_assoc]

open Shirudo.JsonString in
private theorem row4_iff (n : Nat) (x y z t : Byte) :
    Row4 n x.toNat y.toNat z.toNat t.toNat ↔ 4 ≤ n ∧ accepted4 x y z t = true := by
  simp [Row4, accepted4_table, row4, bRange, Bool.and_eq_true, Bool.or_eq_true,
    ule_nat, beq_nat, eq_nat, BitVec.toNat_ofNat, and_assoc, or_assoc]

private def rawWidth (n : Nat) (x y z t : Byte) : Nat :=
  if n = 0 then 0
  else if x.toNat < 128 then 1
  else if ((x &&& 224#8) == 192#8) then
    if 2 ≤ n ∧ accepted2 x y then 2 else 0
  else if ((x &&& 240#8) == 224#8) then
    if 3 ≤ n ∧ accepted3 x y z then 3 else 0
  else if ((x &&& 248#8) == 240#8) then
    if 4 ≤ n ∧ accepted4 x y z t then 4 else 0
  else 0

private theorem lead2_false {x : Byte} (h : ¬(192 ≤ x.toNat ∧ x.toNat ≤ 223)) :
    ((x &&& 224#8) == 192#8) = false := Bool.eq_false_iff.mpr (fun hb => h ((lead2 x).1 hb))
private theorem lead3_false {x : Byte} (h : ¬(224 ≤ x.toNat ∧ x.toNat ≤ 239)) :
    ((x &&& 240#8) == 224#8) = false := Bool.eq_false_iff.mpr (fun hb => h ((lead3 x).1 hb))
private theorem lead4_false {x : Byte} (h : ¬(240 ≤ x.toNat ∧ x.toNat ≤ 247)) :
    ((x &&& 248#8) == 240#8) = false := Bool.eq_false_iff.mpr (fun hb => h ((lead4 x).1 hb))

private theorem raw_table (n : Nat) (x y z t : Byte) :
    rawWidth n x y z t = Shirudo.JsonString.rowWidth n x.toNat y.toNat z.toNat t.toNat := by
  unfold rawWidth Shirudo.JsonString.rowWidth
  simp only [Shirudo.JsonString.Row1, row2_iff, row3_iff, row4_iff]
  by_cases hn : n = 0
  · simp [hn]
  have hn' : 1 ≤ n := by omega
  by_cases hx : x.toNat < 128
  · have hx' : x.toNat ≤ 127 := by omega
    simp [hn, hn', hx, hx']
  have hx' : ¬x.toNat ≤ 127 := by omega
  simp only [hn, hn', hx, hx', true_and, ite_false]
  cases h2 : ((x &&& 224#8) == 192#8)
  · cases h3 : ((x &&& 240#8) == 224#8)
    · cases h4 : ((x &&& 248#8) == 240#8) <;>
        simp [h2, h3, h4, accepted2, accepted3]
      simp [accepted4, h4]
    · have h3r := (lead3 x).1 h3
      have h4 : ((x &&& 248#8) == 240#8) = false := lead4_false (by omega)
      simp [h2, h3, h4, accepted2, accepted4]
  · have h2r := (lead2 x).1 h2
    have h3 : ((x &&& 240#8) == 224#8) = false := lead3_false (by omega)
    have h4 : ((x &&& 248#8) == 240#8) = false := lead4_false (by omega)
    simp [h2, h3, h4, accepted3, accepted4]

private theorem ult_nat (n k : Nat) (hn : n < 2^64) (hk : k < 2^64) :
    (BitVec.ofNat 64 n).ult (BitVec.ofNat 64 k) = decide (n < k) := by
  simp [BitVec.ult, BitVec.toNat_ofNat, Nat.mod_eq_of_lt hn, Nat.mod_eq_of_lt hk]

private theorem run_refines_raw (m : Mem) (b : Block) (ofs : Ptrofs)
    (n : Nat) (hsize : n < 2^64) (x y z t : Byte)
    (hm : ∀ i : Nat, i < 4 → i < n →
      Mem.load .Mint8unsigned m b
        (Ptrofs.unsigned (BitVec.add (ofs : BitVec 64) (BitVec.ofNat 64 i))) =
        some (.Vint (([x,y,z,t].getD i 0).zeroExtend 32))) :
    run ge 200 (start m b ofs (BitVec.ofNat 64 n)) =
      some (BitVec.ofNat 64 (rawWidth n x y z t),m) := by
  by_cases hnil : n = 0
  · subst n
    rw [show rawWidth 0 x y z t = 0 by rfl]
    exact run_zero ge m b ofs
  have hn : BitVec.ofNat 64 n ≠ 0 := by
    intro h
    have h' := congrArg BitVec.toNat h
    simp [BitVec.toNat_ofNat, Nat.mod_eq_of_lt hsize] at h'
    contradiction
  have hn' : (BitVec.ofNat 64 n == 0#64) = false := long_nonzero hn
  have hm0 : Mem.load .Mint8unsigned m b (Ptrofs.unsigned ofs) =
      some (.Vint (x.zeroExtend 32)) := by
    have hb := hm 0 (by decide) (by omega)
    have hzero : BitVec.add (n := 64) ofs (BitVec.ofNat 64 0) = (ofs : BitVec 64) :=
      BitVec.add_zero (x := (ofs : BitVec 64))
    erw [hzero] at hb
    exact hb
  by_cases hx : x.toNat < 128
  · rw [show rawWidth n x y z t = 1 by simp [rawWidth, hnil, hx]]
    exact run_ascii ge m b ofs _ hn x hx hm0
  have hx' := decide_eq_false hx
  cases h2 : ((x &&& 224#8) == 192#8)
  · cases h3 : ((x &&& 240#8) == 224#8)
    · cases h4 : ((x &&& 248#8) == 240#8)
      · rw [run_bad_lead ge m b ofs _ hn' x hx' h2 h3 h4 hm0]
        simp [rawWidth, hnil, hx, h2, h3, h4]
      · by_cases hl : n < 4
        · have sh : (BitVec.ofNat 64 n).ult 4#64 = true :=
            (ult_nat n 4 hsize (by decide)).trans (decide_eq_true hl)
          rw [run_four_short ge m b ofs _ hn' x hx' h2 h3 h4 sh hm0]
          have hn4 : ¬4 ≤ n := by omega
          simp [rawWidth, hnil, hx, h2, h3, h4, hn4]
        · have sh : (BitVec.ofNat 64 n).ult 4#64 = false :=
            (ult_nat n 4 hsize (by decide)).trans (decide_eq_false hl)
          rw [run_four ge m b ofs _ hn' x y z t hx' h2 h3 h4 sh hm0
            (hm 1 (by decide) (by omega)) (hm 2 (by decide) (by omega)) (hm 3 (by decide) (by omega))]
          have hn4 : 4 ≤ n := by omega
          simp only [rawWidth, ite_eq_right hnil, ite_eq_right hx, h2, h3, h4, Bool.false_eq_true,
            ite_true, ite_false, hn4, true_and, accepted4]
          have he : ((x &&& 248) == 240) = true := h4
          simp only [he, Bool.true_and]
          split <;> rfl
    · by_cases hl : n < 3
      · have sh : (BitVec.ofNat 64 n).ult 3#64 = true :=
          (ult_nat n 3 hsize (by decide)).trans (decide_eq_true hl)
        rw [run_three_short ge m b ofs _ hn' x hx' h2 h3 sh hm0]
        have hn3 : ¬3 ≤ n := by omega
        simp [rawWidth, hnil, hx, h2, h3, hn3]
      · have sh : (BitVec.ofNat 64 n).ult 3#64 = false :=
          (ult_nat n 3 hsize (by decide)).trans (decide_eq_false hl)
        rw [run_three ge m b ofs _ hn' x y z hx' h2 h3 sh hm0
          (hm 1 (by decide) (by omega)) (hm 2 (by decide) (by omega))]
        have hn3 : 3 ≤ n := by omega
        simp only [rawWidth, ite_eq_right hnil, ite_eq_right hx, h2, h3, Bool.false_eq_true,
          ite_true, ite_false, hn3, true_and, accepted3]
        have he : ((x &&& 240) == 224) = true := h3
        simp only [he, Bool.true_and]
        split <;> rfl
  · by_cases hl : n < 2
    · have sh : (BitVec.ofNat 64 n).ult 2#64 = true :=
        (ult_nat n 2 hsize (by decide)).trans (decide_eq_true hl)
      rw [run_two_short ge m b ofs _ hn' x hx' h2 sh hm0]
      have hn2 : ¬2 ≤ n := by omega
      simp [rawWidth, hnil, hx, h2, hn2]
    · have sh : (BitVec.ofNat 64 n).ult 2#64 = false :=
        (ult_nat n 2 hsize (by decide)).trans (decide_eq_false hl)
      rw [run_two ge m b ofs _ hn' x y hx' h2 sh hm0 (hm 1 (by decide) (by omega))]
      have hn2 : 2 ≤ n := by omega
      simp only [rawWidth, ite_eq_right hnil, ite_eq_right hx, h2, ite_true, hn2, true_and, accepted2]
      have he : ((x &&& 224) == 192) = true := h2
      simp only [he, Bool.true_and]
      split <;> rfl

private theorem decode_unsigned_byte (x : Byte) :
    decodeVal .Mint8unsigned [.Byte x] = .Vint (x.zeroExtend 32) := by
  have h : ∀ i : Fin 256, decodeVal .Mint8unsigned [.Byte (BitVec.ofFin (w := 8) i)] =
    .Vint ((BitVec.ofFin (w := 8) i).zeroExtend 32) := by decide +kernel
  exact h x.toFin

private theorem map_nat_getD (xs : List Byte) (i : Nat) :
    (xs.map BitVec.toNat).getD i 0 = (xs.getD i 0).toNat := by
  simp only [List.getD_eq_getElem?_getD, List.getElem?_map]
  cases xs[i]? <;> rfl

private theorem getD_prefix (xs : List Byte) (i : Nat) (hi : i < 4) :
    [xs.getD 0 0, xs.getD 1 0, xs.getD 2 0, xs.getD 3 0].getD i 0 = xs.getD i 0 := by
  have h : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 := by omega
  rcases h with (rfl | rfl | rfl | rfl) <;> rfl

private theorem indexed_offset (ofs : Ptrofs) (i : Nat)
    (hi : (ofs : BitVec 64).toNat + i < 2^64) :
    Ptrofs.unsigned (BitVec.add (ofs : BitVec 64) (BitVec.ofNat 64 i)) =
      Ptrofs.unsigned ofs + (i : _root_.Int) := by
  have hii : i < 2^64 := by omega
  change ((BitVec.add (ofs : BitVec 64) (BitVec.ofNat 64 i)).toNat : _root_.Int) =
    ((ofs : BitVec 64).toNat : _root_.Int) + (i : _root_.Int)
  have ha : (BitVec.add (n := 64) ofs (BitVec.ofNat 64 i)).toNat =
      ((ofs : BitVec 64).toNat + (BitVec.ofNat 64 i).toNat) % 2^64 :=
    BitVec.toNat_add (x := (ofs : BitVec 64)) (y := BitVec.ofNat 64 i)
  erw [ha, BitVec.toNat_ofNat, Nat.mod_eq_of_lt hii, Nat.mod_eq_of_lt hi]
  exact Int.natCast_add _ _

/-- The exported x86-64 implementation returns the existing Unicode table model's
width and preserves memory. The caller supplies a readable byte span that fits
the 64-bit address range. The generated AST uses signed plain char, but the
explicit conversion to unsigned char recovers every original byte value. -/
theorem utf8_width_refinement (m : Mem) (b : Block) (ofs : Ptrofs) (xs : List Byte)
    (hsize : xs.length < 2^64)
    (hspan : (ofs : BitVec 64).toNat + xs.length ≤ 2^64)
    (hbytes : Mem.loadbytes m b (Ptrofs.unsigned ofs) (xs.length : _root_.Int) =
      some (xs.map MemVal.Byte)) :
    Steps (SStep ge (FunctionEntry2 ge)) (start m b ofs (BitVec.ofNat 64 xs.length))
      (.Returnstate (.Vlong (BitVec.ofNat 64 (Shirudo.JsonString.width (xs.map BitVec.toNat)))) .Kstop m) := by
  have hbytes' : Mem.loadbytes m b (Ptrofs.unsigned ofs)
      ((xs.map MemVal.Byte).length : _root_.Int) = some (xs.map MemVal.Byte) := by
    simpa only [List.length_map] using hbytes
  have hm (i : Nat) (hi : i < 4) (hAvail : i < xs.length) :
      Mem.load .Mint8unsigned m b
        (Ptrofs.unsigned (BitVec.add (ofs : BitVec 64) (BitVec.ofNat 64 i))) =
        some (.Vint (([xs.getD 0 0, xs.getD 1 0, xs.getD 2 0, xs.getD 3 0].getD i 0).zeroExtend 32)) := by
    have hx : xs[i]? = some (xs.getD i 0) := by
      rw [List.getElem?_eq_getElem hAvail, List.getElem_eq_getD 0]
    have hcell : (xs.map MemVal.Byte)[i]? = some (.Byte (xs.getD i 0)) := by
      rw [List.getElem?_map, hx]
      rfl
    rw [indexed_offset ofs i (by omega), getD_prefix xs i hi]
    simpa only [decode_unsigned_byte] using
      load_byte_at m b (Ptrofs.unsigned ofs) _ hbytes' i _ hcell .Mint8unsigned rfl rfl
  have hr := run_refines_raw ge m b ofs xs.length hsize
    (xs.getD 0 0) (xs.getD 1 0) (xs.getD 2 0) (xs.getD 3 0) hm
  rw [raw_table] at hr
  simp only [Shirudo.JsonString.width, List.length_map, map_nat_getD]
  exact run_sound ge hr

/-- The same internal call inside a Clight caller's continuation. -/
theorem utf8_width_in_context (m : Mem) (b : Block) (ofs : Ptrofs) (xs : List Byte)
    (k : Cont) (hk : isCallCont k = true)
    (hsize : xs.length < 2^64)
    (hspan : (ofs : BitVec 64).toNat + xs.length ≤ 2^64)
    (hbytes : Mem.loadbytes m b (Ptrofs.unsigned ofs) (xs.length : _root_.Int) =
      some (xs.map MemVal.Byte)) :
    Steps (SStep ge (FunctionEntry2 ge))
      (.Callstate (.Internal Utf8.f_utf8_width) [.Vptr b ofs, .Vlong (BitVec.ofNat 64 xs.length)] k m)
      (.Returnstate (.Vlong (BitVec.ofNat 64 (Shirudo.JsonString.width (xs.map BitVec.toNat)))) k m) :=
  call_in_context k hk (utf8_width_refinement ge m b ofs xs hsize hspan hbytes)

/-- Every execution of the width call has finite length in a Clight program environment. -/
theorem utf8_width_terminates (p : Program) (m : Mem) (b : Block) (ofs : Ptrofs) (xs : List Byte)
    (hsize : xs.length < 2^64)
    (hspan : (ofs : BitVec 64).toNat + xs.length ≤ 2^64)
    (hbytes : Mem.loadbytes m b (Ptrofs.unsigned ofs) (xs.length : _root_.Int) =
      some (xs.map MemVal.Byte)) :
    Acc (fun next current => ∃ t, Step2 p.globalenv current t next)
      (start m b ofs (BitVec.ofNat 64 xs.length)) :=
  terminates p (utf8_width_refinement p.globalenv m b ofs xs hsize hspan hbytes)
    (return_stops p.globalenv _ m)

#print axioms utf8_width_refinement
#print axioms utf8_width_terminates

end Utf8Proof
