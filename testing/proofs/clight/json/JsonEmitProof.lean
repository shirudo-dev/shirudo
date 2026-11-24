-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import CallContextSupport
import json_reader
import Shirudo.JsonString
import CCLib.HoareLong

open CC ShirudoClight
open CC.Integers (Ptrofs)

namespace JsonRefinement

open Json_reader
open Shirudo.JsonString

abbrev w (n : Nat) : CC.Integers.Int64 := CC.Integers.Int64.repr (n : _root_.Int)
abbrev p (n : Nat) : Ptrofs := Ptrofs.repr (n : _root_.Int)
abbrev i (n : Nat) : CC.Integers.Int := CC.Integers.Int.repr (n : _root_.Int)

def destVal : Option (Block × Ptrofs) → Val
  | none => .Vlong 0
  | some (b, ofs) => .Vptr b ofs

def room (dst : Option (Block × Ptrofs)) (cap : Nat) : Room :=
  ⟨dst.isSome, cap, 16777216⟩

def errno : Err → CC.Integers.Int
  | .inval => -22
  | .tooBig => -7
  | .noSpace => -28

/-- Byte store used by the emitted code. The cast to signed char changes
the integer view of a high byte but writes the same byte to memory. -/
def storeDest (dst : Option (Block × Ptrofs)) (m : Mem) (n byte : Nat) : Option Mem :=
  match dst with
  | none => some m
  | some (b, ofs) => Mem.store .Mint8unsigned m b
      (Ptrofs.unsigned (Ptrofs.add ofs (Ptrofs.of_int64 (w n))))
      (.Vint (CC.Integers.Int.zero_ext 8 (CC.Integers.Int.zero_ext 8 (i byte))))

def storeLen (m : Mem) (lb : Block) (lo : Ptrofs) (n : Nat) : Option Mem :=
  Mem.store .Mint64 m lb (Ptrofs.unsigned lo) (.Vlong (w n))

abbrev emitCall (dst : Option (Block × Ptrofs)) (lb : Block) (lo : Ptrofs)
    (cap byte : Nat) (m : Mem) :=
  State.Callstate (.Internal f_emit_byte)
    [destVal dst, .Vlong (w cap), .Vptr lb lo, .Vint (i byte)] .Kstop m

private theorem readLength (m : Mem) (lb : Block) (lo : Ptrofs) (n : Nat)
    (h : Mem.load .Mint64 m lb (Ptrofs.unsigned lo) = some (.Vlong (w n))) :
    doDerefLoc tulong m lb lo .Full = some (.Vlong (w n)) := h

private theorem bool_ofBool (m : Mem) (b : Bool) :
    Cop.boolVal (Val.ofBool b) tint m = some b := by cases b <;> rfl

private theorem max_test (ge : CGenv) (m : Mem) (n : Nat) (hn : n < 2^64) :
    Cop.semBinaryOperation ge.genv_cenv .Oge (.Vlong (w n)) tulong
      (.Vint (CC.Integers.Int.repr 16777216)) tuint m =
      some (Val.ofBool (decide (16777216 ≤ n))) :=
  congrArg (some ∘ Val.ofBool)
    (CC.cmpu_ge_nat n 16777216 hn (by decide))

private theorem add_one (ge : CGenv) (m : Mem) (n : Nat) :
    Cop.semBinaryOperation ge.genv_cenv .Oadd (.Vlong (w n)) tulong
      (.Vint (CC.Integers.Int.repr 1)) tint m = some (.Vlong (w (n + 1))) := by
  change some (Val.Vlong (CC.Integers.Int64.add (w n) (w 1))) = _
  rw [CC.u64_add]

private theorem cap_test (ge : CGenv) (m : Mem) (n cap : Nat)
    (hn : n + 1 < 2^64) (hcap : cap < 2^64) :
    Cop.semBinaryOperation ge.genv_cenv .Oge (.Vlong (w (n + 1))) tulong
      (.Vlong (w cap)) tulong m =
      some (Val.ofBool (decide (cap ≤ n + 1))) :=
  congrArg (some ∘ Val.ofBool)
    (CC.cmpu_ge_nat (n+1) cap hn hcap)

def destValid (dst : Option (Block × Ptrofs)) (m : Mem) : Prop :=
  match dst with
  | none => True
  | some (b, ofs) => Mem.weakValidPointer m b (Ptrofs.unsigned ofs) = true

private theorem dst_bool (m : Mem) (dst : Option (Block × Ptrofs))
    (valid : destValid dst m) :
    Cop.boolVal (destVal dst) (tptr tuchar) m = some dst.isSome := by
  cases dst with
  | none => rfl
  | some pair =>
    rcases pair with ⟨b, ofs⟩
    change (if Mem.weakValidPointer m b (Ptrofs.unsigned ofs)
      then some true else none) = some true
    rw [show Mem.weakValidPointer m b (Ptrofs.unsigned ofs) = true from valid]
    rfl

private theorem mul_max1 (ge : CGenv) (m : Mem) :
    Cop.semBinaryOperation ge.genv_cenv .Omul (.Vint (CC.Integers.Int.repr 16)) tuint
       (.Vint (CC.Integers.Int.repr 1024)) tuint m = some (.Vint (CC.Integers.Int.repr 16384)) := rfl

private theorem mul_max2 (ge : CGenv) (m : Mem) :
    Cop.semBinaryOperation ge.genv_cenv .Omul (.Vint (CC.Integers.Int.repr 16384)) tuint
       (.Vint (CC.Integers.Int.repr 1024)) tuint m = some (.Vint (CC.Integers.Int.repr 16777216)) := rfl

private def temps (dst : Option (Block × Ptrofs)) (lb : Block) (lo : Ptrofs)
    (cap byte : Nat) : TempEnv :=
  let t := createUndefTemps f_emit_byte.fn_temps
  let t := t.set _dst (destVal dst)
  let t := t.set _cap (.Vlong (w cap))
  let t := t.set _len (.Vptr lb lo)
  t.set _b (.Vint (i byte))

private theorem entry (ge : CGenv) (m : Mem) (dst : Option (Block × Ptrofs))
    (lb : Block) (lo : Ptrofs) (cap byte : Nat) :
    advance ge 1 (emitCall dst lb lo cap byte m) =
    some (.State f_emit_byte f_emit_byte.fn_body .Kstop emptyEnv
      (temps dst lb lo cap byte) m) := rfl

private theorem read_len (dst : Option (Block × Ptrofs)) (lb : Block)
    (lo : Ptrofs) (cap byte : Nat) :
    (temps dst lb lo cap byte).get _len = some (.Vptr lb lo) := rfl

set_option pp.maxSteps 90
set_option maxRecDepth 8192
set_option maxHeartbeats 4000000

set_option linter.unusedSimpArgs false in
theorem emit_too_big (ge : CGenv) (m : Mem) (dst : Option (Block × Ptrofs))
    (lb : Block) (lo : Ptrofs) (n cap byte : Nat) (hn : n < 2^64)
    (hr : Mem.load .Mint64 m lb (Ptrofs.unsigned lo) = some (.Vlong (w n)))
    (hmax : 16777216 ≤ n) :
    Steps (SStep ge (FunctionEntry2 ge)) (emitCall dst lb lo cap byte m)
      (.Returnstate (.Vint (errno .tooBig)) .Kstop m) := by
  apply advance_sound (n := 7)
  rw [advance_add ge 1 6 _ _ (entry ge m dst lb lo cap byte)]
  simp only [advance, doStep, f_emit_byte, doEvalExpr, typeof, PTree.gss, read_len,
    readLength _ _ _ _ hr, mul_max1, mul_max2, max_test _ _ _ hn, hmax, decide_true,
    bool_ofBool, ite_true, E0, emptyEnv, blocksOfEnv, PTree.elements,
    Mem.freeList, callCont]
  rfl

private theorem dest_lookup (dst : Option (Block × Ptrofs)) (lb : Block)
    (lo : Ptrofs) (n cap byte : Nat) :
    ((temps dst lb lo cap byte).set _n (.Vlong (w n))).get _dst =
      some (destVal dst) := rfl

private theorem cap_lookup (dst : Option (Block × Ptrofs)) (lb : Block)
    (lo : Ptrofs) (n cap byte : Nat) :
    ((temps dst lb lo cap byte).set _n (.Vlong (w n))).get _cap =
      some (.Vlong (w cap)) := rfl

private theorem len_lookup (dst : Option (Block × Ptrofs)) (lb : Block)
    (lo : Ptrofs) (n cap byte : Nat) :
    ((temps dst lb lo cap byte).set _n (.Vlong (w n))).get _len =
      some (.Vptr lb lo) := rfl

private theorem byte_lookup (dst : Option (Block × Ptrofs)) (lb : Block)
    (lo : Ptrofs) (n cap byte : Nat) :
    ((temps dst lb lo cap byte).set _n (.Vlong (w n))).get _b =
      some (.Vint (i byte)) := rfl

private theorem no_max_test (ge : CGenv) (m : Mem) (n : Nat)
    (hmax : n < 16777216) :
    Cop.semBinaryOperation ge.genv_cenv .Oge (.Vlong (w n)) tulong
      (.Vint (CC.Integers.Int.repr 16777216)) tuint m =
      some (Val.ofBool false) := by
  rw [max_test _ _ _ (by omega : n < 2^64)]
  rw [decide_eq_false (by omega : ¬16777216 ≤ n)]

private theorem ptr_add (ge : CGenv) (m : Mem) (out : Block) (ofs : Ptrofs) (n : Nat) :
    Cop.semBinaryOperation ge.genv_cenv .Oadd (.Vptr out ofs) (tptr tuchar)
      (.Vlong (w n)) tulong m =
      some (.Vptr out (Ptrofs.add ofs (Ptrofs.of_int64 (w n)))) := by
  change some (Val.Vptr out (Ptrofs.add ofs (Ptrofs.mul 1 (Ptrofs.of_int64 (w n))))) = _
  have hm : Ptrofs.mul 1 (Ptrofs.of_int64 (w n)) = Ptrofs.of_int64 (w n) :=
    BitVec.one_mul _
  rw [hm]

private theorem byte_cast (m : Mem) (byte : Nat) :
    Cop.semCast (.Vint (i byte)) tuchar tuchar m =
      some (.Vint (CC.Integers.Int.zero_ext 8 (i byte))) := rfl

private theorem len_cast (m : Mem) (n : Nat) :
    Cop.semCast (.Vlong (w n)) tulong tulong m = some (.Vlong (w n)) := rfl

private theorem char_store (ge : CGenv) (m : Mem) (out : Block) (ofs : Ptrofs)
    (n byte : Nat) :
    doAssignLoc ge.genv_cenv tuchar m out
      (Ptrofs.add ofs (Ptrofs.of_int64 (w n))) .Full
      (.Vint (CC.Integers.Int.zero_ext 8 (CC.Integers.Int.zero_ext 8 (i byte)))) =
    storeDest (some (out, ofs)) m n byte := rfl

private theorem len_store (ge : CGenv) (m : Mem) (lb : Block) (lo : Ptrofs)
    (n : Nat) :
    doAssignLoc ge.genv_cenv tulong m lb lo .Full (.Vlong (w n)) =
      storeLen m lb lo n := rfl

set_option linter.unusedSimpArgs false in
theorem emit_no_space (ge : CGenv) (m : Mem) (out lb : Block) (ofs lo : Ptrofs)
    (n cap byte : Nat) (hcap : cap < 2^64)
    (hr : Mem.load .Mint64 m lb (Ptrofs.unsigned lo) = some (.Vlong (w n)))
    (hdst : destValid (some (out, ofs)) m)
    (hmax : n < 16777216) (hspace : cap ≤ n+1) :
    Steps (SStep ge (FunctionEntry2 ge)) (emitCall (some (out, ofs)) lb lo cap byte m)
      (.Returnstate (.Vint (errno .noSpace)) .Kstop m) := by
  have hc := cap_test ge m n cap (by omega) hcap
  apply advance_sound (n := 12)
  rw [advance_add ge 1 11 _ _ (entry ge m (some (out, ofs)) lb lo cap byte)]
  simp only [advance, doStep, f_emit_byte, doEvalExpr, typeof, PTree.gss, read_len,
    readLength _ _ _ _ hr, mul_max1, mul_max2, no_max_test _ _ _ hmax,
    bool_ofBool, Bool.false_eq_true, ite_false, E0, dest_lookup, dst_bool _ _ hdst,
    show (some (out, ofs)).isSome = true from rfl, ite_true,
    cap_lookup, add_one, hc, hspace, decide_true,
    emptyEnv, blocksOfEnv, PTree.elements, Mem.freeList, callCont]
  rfl

set_option linter.unusedSimpArgs false in
theorem emit_to_null (ge : CGenv) (m m' : Mem) (lb : Block) (lo : Ptrofs)
    (n cap byte : Nat)
    (hr : Mem.load .Mint64 m lb (Ptrofs.unsigned lo) = some (.Vlong (w n)))
    (hmax : n < 16777216) (hstore : storeLen m lb lo (n+1) = some m') :
    Steps (SStep ge (FunctionEntry2 ge)) (emitCall none lb lo cap byte m)
      (.Returnstate (.Vint 0) .Kstop m') := by
  apply advance_sound (n := 14)
  rw [advance_add ge 1 13 _ _ (entry ge m none lb lo cap byte)]
  simp only [advance, doStep, f_emit_byte, doEvalExpr, typeof, PTree.gss, read_len,
    readLength _ _ _ _ hr, mul_max1, mul_max2, no_max_test _ _ _ hmax,
    bool_ofBool, Bool.false_eq_true, ite_false, E0, dest_lookup, show destVal none = .Vlong 0 from rfl,
    show Cop.boolVal (.Vlong 0) (tptr tuchar) m = some false from rfl,
    doEvalLvalue, len_lookup, add_one, len_cast, len_store, hstore,
    emptyEnv, blocksOfEnv, PTree.elements, Mem.freeList, callCont]
  rfl

set_option linter.unusedSimpArgs false in
theorem emit_to_dest (ge : CGenv) (m m₁ m' : Mem) (out lb : Block) (ofs lo : Ptrofs)
    (n cap byte : Nat) (hcap : cap < 2^64)
    (hr : Mem.load .Mint64 m lb (Ptrofs.unsigned lo) = some (.Vlong (w n)))
    (hdst : destValid (some (out, ofs)) m)
    (hmax : n < 16777216) (hspace : n+1 < cap)
    (hb : storeDest (some (out, ofs)) m n byte = some m₁)
    (hstore : storeLen m₁ lb lo (n+1) = some m') :
    Steps (SStep ge (FunctionEntry2 ge)) (emitCall (some (out, ofs)) lb lo cap byte m)
      (.Returnstate (.Vint 0) .Kstop m') := by
  have hc := cap_test ge m n cap (by omega) hcap
  have hd : Cop.boolVal (.Vptr out ofs) (tptr tuchar) m = some true :=
    dst_bool m (some (out, ofs)) hdst
  apply advance_sound (n := 18)
  rw [advance_add ge 1 17 _ _ (entry ge m (some (out, ofs)) lb lo cap byte)]
  simp only [advance, doStep, f_emit_byte, doEvalExpr, typeof, PTree.gss, read_len,
    readLength _ _ _ _ hr, mul_max1, mul_max2, no_max_test _ _ _ hmax,
    bool_ofBool, Bool.false_eq_true, ite_false, E0, dest_lookup, dst_bool _ _ hdst,
    show (some (out, ofs)).isSome = true from rfl, ite_true,
    cap_lookup, add_one, hc, decide_eq_false (show ¬cap ≤ n+1 by omega),
    show destVal (some (out, ofs)) = .Vptr out ofs from rfl, hd,
    doEvalLvalue, ptr_add, byte_lookup, byte_cast,
    show Cop.semCast (.Vint (CC.Integers.Int.zero_ext 8 (i byte))) tuchar tuchar m =
       some (.Vint (CC.Integers.Int.zero_ext 8 (CC.Integers.Int.zero_ext 8 (i byte)))) from rfl,
    char_store, hb, len_lookup, len_cast, len_store, hstore,
    emptyEnv, blocksOfEnv, PTree.elements, Mem.freeList, callCont]
  rfl

def destWritable (dst : Option (Block × Ptrofs)) (m : Mem) (n : Nat) : Prop :=
  match dst with
  | none => True
  | some (b, ofs) => Mem.validAccess m .Mint8unsigned b
      (Ptrofs.unsigned (Ptrofs.add ofs (Ptrofs.of_int64 (w n)))) .Writable = true

private theorem length_store_exists (m : Mem) (lb : Block) (lo : Ptrofs) (n : Nat)
    (h : Mem.validAccess m .Mint64 lb (Ptrofs.unsigned lo) .Writable = true) :
    ∃ m', storeLen m lb lo n = some m' := by
  simp [storeLen, Mem.store, h]

private theorem dest_store_exists (dst : Option (Block × Ptrofs)) (m : Mem) (n byte : Nat)
    (h : destWritable dst m n) :
    ∃ m', storeDest dst m n byte = some m' := by
  cases dst with
  | none => exact ⟨m, rfl⟩
  | some pair =>
    rcases pair with ⟨b, ofs⟩
    simp [storeDest, Mem.store, show _ = true from h]

private theorem dest_store_length_access (dst : Option (Block × Ptrofs)) (m m' : Mem)
    (lb : Block) (lo : Ptrofs) (n byte : Nat)
    (h : storeDest dst m n byte = some m') :
    Mem.validAccess m' .Mint64 lb (Ptrofs.unsigned lo) .Writable =
      Mem.validAccess m .Mint64 lb (Ptrofs.unsigned lo) .Writable := by
  cases dst with
  | none => cases h; rfl
  | some pair =>
    rcases pair with ⟨b, ofs⟩
    exact Mem.validAccess_store_eq h _ _ _ _

/-- The actual generated emitter implements the Lean one-byte output step
for arbitrary decoded prefixes. An error preserves memory. On success the
destination gets the byte (if present) and the length increments. -/
theorem emit_byte_refines (ge : CGenv) (m : Mem) (dst : Option (Block × Ptrofs))
    (lb : Block) (lo : Ptrofs) (out : List Nat) (cap byte : Nat)
    (hlen : out.length < 2^64) (hcap : cap < 2^64)
    (hr : Mem.load .Mint64 m lb (Ptrofs.unsigned lo) = some (.Vlong (w out.length)))
    (hdst : destValid dst m)
    (hlw : Mem.validAccess m .Mint64 lb (Ptrofs.unsigned lo) .Writable = true)
    (hdw : out.length < 16777216 → out.length+1 < cap → destWritable dst m out.length) :
    match emit (room dst cap) out byte with
    | .error err =>
      Steps (SStep ge (FunctionEntry2 ge)) (emitCall dst lb lo cap byte m)
        (.Returnstate (.Vint (errno err)) .Kstop m)
    | .ok out' =>
      ∃ m₁ m',
        Steps (SStep ge (FunctionEntry2 ge)) (emitCall dst lb lo cap byte m)
          (.Returnstate (.Vint 0) .Kstop m') ∧
        storeDest dst m out.length byte = some m₁ ∧
        storeLen m₁ lb lo out'.length = some m' := by
  by_cases hmax : 16777216 ≤ out.length
  · simpa [emit, room, hmax] using emit_too_big ge m dst lb lo out.length cap byte hlen hr hmax
  have hmax' : out.length < 16777216 := by omega
  cases dst with
  | none =>
    obtain ⟨m', hs⟩ := length_store_exists m lb lo (out.length+1) hlw
    simp only [emit, room, hmax, ite_false, Option.isSome_none, Bool.false_eq_true,
      false_and, List.length_append, List.length_cons, List.length_nil, Nat.zero_add]
    exact ⟨m, m', emit_to_null ge m m' lb lo out.length cap byte hr hmax' hs, rfl, hs⟩
  | some pair =>
    rcases pair with ⟨b, ofs⟩
    by_cases hs : cap ≤ out.length + 1
    · simpa [emit, room, hmax, hs] using
        emit_no_space ge m b lb ofs lo out.length cap byte hcap hr hdst hmax' hs
    · have hs' : out.length + 1 < cap := by omega
      obtain ⟨m₁, hb⟩ := dest_store_exists (some (b, ofs)) m out.length byte (hdw hmax' hs')
      have hlw' : Mem.validAccess m₁ .Mint64 lb (Ptrofs.unsigned lo) .Writable = true :=
        (dest_store_length_access _ _ _ _ _ _ _ hb).trans hlw
      obtain ⟨m', hw⟩ := length_store_exists m₁ lb lo (out.length+1) hlw'
      simp only [emit, room, hmax, ite_false, Option.isSome_some, hs, and_false,
        List.length_append, List.length_cons, List.length_nil, Nat.zero_add]
      exact ⟨m₁, m', emit_to_dest ge m m₁ m' b lb ofs lo out.length cap byte
        hcap hr hdst hmax' hs' hb hw, hb, hw⟩

#print axioms emit_byte_refines
#print axioms emit_too_big
#print axioms emit_to_dest
end JsonRefinement
