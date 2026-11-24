-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import Lean.Elab.Tactic.Change
import SemVerParseSupport

open CC ShirudoClight Semver_parse

namespace SemVerParse

theorem intBool (m : Mem) (x : BitVec 32) :
    Cop.boolVal (.Vint x) tint m = some (x != 0) := rfl

theorem castBool (m : Mem) (a : Bool) :
    Cop.semCast (Val.ofBool a) tint tbool m = some (Val.ofBool a) := by cases a <;> rfl

theorem boolBool (m : Mem) (a : Bool) :
    Cop.boolVal (Val.ofBool a) tbool m = some a := by cases a <;> rfl

theorem intOfBool (m : Mem) (a : Bool) :
    Cop.boolVal (Val.ofBool a) tint m = some a := by cases a <;> rfl

theorem intNot (m : Mem) (x : BitVec 32) :
    Cop.semUnaryOperation .Onotbool (.Vint x) tint m = some (Val.ofBool (!(x != 0))) := by
  by_cases h : x = 0 <;> simp [Cop.semUnaryOperation, Cop.semNotbool, intBool, h] <;> rfl

theorem longNot (m : Mem) (n : Nat) (h : n < 2^64) :
    Cop.semUnaryOperation .Onotbool (word n) tulong m = some (Val.ofBool (decide (n = 0))) := by
  unfold Cop.semUnaryOperation Cop.semNotbool
  rw [long_bool m n h]
  by_cases hn : n = 0 <;> simp [hn]

theorem readChar (m : Mem) (b : Block) (o : Nat) (x : UInt8) (ho : o < 2^64)
    (hl : Mem.load .Mint8unsigned m b (o : Int) = some (bv x)) :
    doDerefLoc tuchar m b (BitVec.ofNat 64 o) .Full = some (bv x) := by
  change Mem.load .Mint8unsigned m b (Integers.Ptrofs.unsigned (BitVec.ofNat 64 o)) = _
  rw [offset_unsigned o ho, hl]

theorem addLong (m : Mem) (a b : Nat) :
    Cop.semBinaryOperation ge.genv_cenv .Oadd (word a) tulong (word b) tulong m =
      some (word (a + b)) := by
  change some (Val.Vlong (BitVec.ofNat 64 a + BitVec.ofNat 64 b)) = _
  rw [add_word]

theorem addOne (m : Mem) (a : Nat) :
    Cop.semBinaryOperation ge.genv_cenv .Oadd (word a) tulong (.Vint 1) tint m =
      some (word (a + 1)) := addLong m a 1

theorem addOneValue (n : Nat) :
    Integers.Int64.add (BitVec.ofNat 64 n) (Cop.castIntLong .Signed 1#32) =
      BitVec.ofNat 64 (n+1) := add_word n 1

theorem castLong (m : Mem) (a : Nat) :
    Cop.semCast (word a) tulong tulong m = some (word a) := rfl

theorem castByte (m : Mem) (x : UInt8) :
    Cop.semCast (bv x) tuchar tuchar m = some (bv x) := by
  have h : ∀ x : BitVec 8, Cop.semCast (.Vint (x.zeroExtend 32)) tuchar tuchar Mem.empty =
      some (.Vint (x.zeroExtend 32)) := by decide +kernel
  exact h _

theorem promoteByte (m : Mem) (x : UInt8) :
    Cop.semCast (bv x) tuchar tint m = some (bv x) := rfl

theorem one {s u : State} (h : doStep ge s = some (E0, u)) : Run s u :=
  Steps.one (doStep_sound ge s E0 u h)

macro "semver_simp" : tactic => `(tactic|
  simp (disch := first | decide | omega) only [doStep, doEvalExpr, doEvalExprlist, typeof,
    setOpttemp, Cop.classifyFun, Nat.add_zero,
    tempGet, castBool, boolBool, intOfBool, intNot, longNot, addLong, addOne,
    castLong, castByte, promoteByte, readChar, add_ptr, long_lt, long_gt_one, long_gt_zero,
    long_eq, addOneValue, byte_eq, byte_ne, freeList_emptyEnv, callCont,
    ite_eq_left, ite_eq_right, ite_true, ite_false,
    Bool.false_eq_true, Bool.not_true, Bool.not_false, Bool.not_not,
    Bool.true_and, Bool.false_and, Bool.and_false, Bool.and_true,
    Bool.ite_false_right, Bool.ite_true_left, Bool.false_or, Bool.true_or,
    List.nil_eq, E0, Nat.lt_irrefl, and_self, and_true, true_and,
    decide_eq_true, decide_eq_false,
    show Integers.Int.repr 0 = 0#32 by rfl,
    show Integers.Int.repr 1 = 1#32 by rfl,
    show Integers.Int.repr 45 = 45#32 by rfl,
    show Integers.Int.repr 46 = 46#32 by rfl,
    show Integers.Int.repr 48 = 48#32 by rfl,
    *])

open Lean Meta Elab Tactic in
elab "exposeClightStatement" : tactic => liftMetaTactic fun goal => do
  let target ← whnf (← goal.getType)
  let args := target.getAppArgs
  unless target.isAppOfArity ``Steps 3 do return [goal]
  let state ← whnf args[1]!
  unless state.isAppOfArity ``State.State 6 do return [goal]
  let fields := state.getAppArgs
  let stmt ← withTransparency .all (whnf fields[1]!)
  let state := mkAppN state.getAppFn (fields.set! 1 stmt)
  let target := mkAppN target.getAppFn (args.set! 1 state)
  return [← goal.change target]

macro "semver_next" : tactic => `(tactic|
  exposeClightStatement <;> refine (one (by first | (semver_simp <;> rfl) | rfl)).trans ?_)

end SemVerParse
