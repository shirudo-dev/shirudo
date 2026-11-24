-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import upatch_name
import CStringSupport
import TerminationSupport
import CCLib.HoareLong
import CCLib.HoareArray

open CC ShirudoClight Upatch_name
open CC.Integers (Ptrofs)
namespace NameRefinement

set_option maxRecDepth 8192
set_option maxHeartbeats 5000000
set_option pp.deepTerms false
set_option pp.maxSteps 150

private abbrev f := f_upatch_name_valid
private abbrev ge := Upatch_name.prog.globalenv
private abbrev runs := Steps (SStep ge (FunctionEntry2 ge))
private abbrev start (v : Val) (m : Mem) := State.Callstate (.Internal f) [v] .Kstop m
private abbrev finish (b : Bool) (m : Mem) := State.Returnstate (Val.ofBool b) .Kstop m
private abbrev state (s : Stmt) (k : Cont) (t : TempEnv) (m : Mem) :=
  State.State f s k emptyEnv t m

private def front : Stmt → Stmt
  | .Ssequence s _ => s
  | _ => .Sskip

private def tail : Stmt → Stmt
  | .Ssequence _ t => t
  | _ => .Sskip

private abbrev loopStmt := tail (front (tail (tail f.fn_body)))
private abbrev endStmt := tail (tail (tail f.fn_body))
private abbrev loopK := Cont.Kseq endStmt .Kstop
private def loopInner : Stmt → Stmt
  | .Sloop s _ => s
  | _ => .Sskip
private def loopBack : Stmt → Stmt
  | .Sloop _ s => s
  | _ => .Sskip
private abbrev loopBody := loopInner loopStmt
private abbrev loopIncr := loopBack loopStmt
private abbrev bodyK := Cont.Kloop1 loopBody loopIncr loopK

private theorem loop_incr_eq :
    loopIncr = .Sset _i (.Ebinop .Oadd (.Etempvar _i tulong) (.Econst_int 1#32 tint) tulong) :=
  rfl

private theorem bool_not_false (b : Bool) : (b ≠ false) = (b = true) := by cases b <;> simp

private def atBoundary : State → Bool
  | .Returnstate _ .Kstop _ => true
  | .State _ (.Sloop _ _) _ _ _ _ => true
  | _ => false

/-- Execute a straight-line segment bounded by a loop head or function return. -/
private def segment : Nat → State → Option State
  | 0, _ => none
  | n+1, s =>
    if atBoundary s then some s
    else match doStep ge s with
      | some ([], t) => segment n t
      | _ => none

private theorem segment_next {n : Nat} {s t goal : State}
    (h : atBoundary s = false) (he : doStep ge s = some (E0, t))
    (hr : segment n t = some goal) : segment (n + 1) s = some goal := by
  simp only [segment, h, Bool.false_eq_true, ite_false, he, E0, hr]

private theorem segment_sound {n : Nat} {s t : State} (h : segment n s = some t) :
    runs s t := by
  induction n generalizing s with
  | zero => simp [segment] at h
  | succ n ih =>
    rw [segment] at h
    split at h
    · cases h
      exact Steps.refl _
    · split at h
      · rename_i he
        exact Steps.step _ _ _ (doStep_sound ge _ _ _ he) (ih h)
      · simp at h

private abbrev w (n : Nat) : BitVec 64 := BitVec.ofNat 64 n
private abbrev word (n : Nat) : Val := .Vlong (w n)
private abbrev uchar (x : UInt8) : BitVec 32 := (BitVec.ofNat 8 x.toNat).zeroExtend 32
private abbrev byteVal (x : UInt8) : Val := .Vint (uchar x)

private theorem get_set (i j : Positive) (v : Val) (t : TempEnv) :
    (t.set i v).get j = if i = j then some v else t.get j := by
  by_cases h : i = j
  · subst j
    simp
  · simp [h, PTree.gso _ _ _ _ h]

private theorem temp_shadow (i : Positive) (u v : Val) (t : TempEnv) :
    (t.set i u).set i v = t.set i v := by
  induction i generalizing t <;> cases t <;> simp [PTree.set, *]

private theorem char_val (x : UInt8) :
    decodeVal .Mint8unsigned [.Byte (BitVec.ofNat 8 x.toNat)] = byteVal x := by
  have checked : ∀ i : Fin 256,
      decodeVal .Mint8unsigned [.Byte (BitVec.ofNat 8 i.val)] =
        Val.Vint ((BitVec.ofNat 8 i.val).zeroExtend 32) := by decide +kernel
  exact checked ⟨x.toNat, x.toNat_lt⟩

private theorem char_cast (m : Mem) (x : UInt8) :
    Cop.semCast (byteVal x) tuchar tuchar m = some (byteVal x) := by
  have checked : ∀ i : Fin 256,
      Cop.semCast (.Vint ((BitVec.ofNat 8 i.val).zeroExtend 32)) tuchar tuchar Mem.empty =
        some (.Vint ((BitVec.ofNat 8 i.val).zeroExtend 32)) := by decide +kernel
  exact checked ⟨x.toNat, x.toNat_lt⟩

private theorem to_nat_word (i : Nat) (hi : i < 2^64) : (w i).toNat = i := by
  simp [w, Nat.mod_eq_of_lt hi]

private theorem ptr_index (m : Mem) (b : Block) (o : Ptrofs) (i : Nat) :
    Cop.semBinaryOperation ge.genv_cenv .Oadd (.Vptr b o) (tptr tuchar) (word i) tulong m =
      some (.Vptr b (Ptrofs.add o (Ptrofs.repr (i : Int)))) := by
  have hc : Ptrofs.of_int64 (w i) = Ptrofs.repr (i : Int) := by
    change Integers.Int64.repr ((w i).toNat : Int) = Integers.Int64.repr (i : Int)
    change BitVec.ofInt 64 ((w i).toNat : Int) = w i
    rw [BitVec.ofInt_natCast, BitVec.ofNat_toNat, BitVec.setWidth_eq]
  change some (Val.Vptr b (Ptrofs.add o (Ptrofs.mul 1 (Ptrofs.of_int64 (w i))))) = _
  rw [hc]
  exact congrArg (fun z => some (Val.Vptr b (Ptrofs.add o z)))
    (BitVec.one_mul (show BitVec 64 from Ptrofs.repr (i : Int)))

private theorem ptr_zero (m : Mem) (b : Block) (o : Ptrofs) :
    Cop.semBinaryOperation ge.genv_cenv .Oadd (.Vptr b o) (tptr tuchar) (.Vint 0#32) tint m =
      some (.Vptr b o) := by
  change some (Val.Vptr b (BitVec.add (show BitVec 64 from o) 0#64)) = _
  exact congrArg (fun z => some (Val.Vptr b z)) (BitVec.add_zero (x := (show BitVec 64 from o)))

private theorem ptr_bool (m : Mem) (b : Block) (o : Ptrofs)
    (h : Mem.validPointer m b (Ptrofs.unsigned o) = true) :
    Cop.semUnaryOperation .Onotbool (.Vptr b o) (tptr tuchar) m = some (.Vint 0) := by
  have hb : Cop.boolVal (.Vptr b o) (tptr tuchar) m = some true := by
    change (if Mem.weakValidPointer m b (Ptrofs.unsigned o) then some true else none) = _
    simp [Mem.weakValidPointer, h]
  change Cop.semNotbool (.Vptr b o) (tptr tuchar) m = _
  rw [Cop.semNotbool, hb]
  rfl

private theorem deref_char (m : Mem) (b : Block) (o : Ptrofs) :
    doDerefLoc tuchar m b o .Full = Mem.load .Mint8unsigned m b (Ptrofs.unsigned o) := rfl

private theorem cmp_eq (m : Mem) (a b : BitVec 32) :
    Cop.semBinaryOperation ge.genv_cenv .Oeq (.Vint a) tuchar (.Vint b) tint m =
      some (Val.ofBool (a == b)) := rfl

private theorem cmp_ge (m : Mem) (a b : BitVec 32) :
    Cop.semBinaryOperation ge.genv_cenv .Oge (.Vint a) tuchar (.Vint b) tint m =
      some (Val.ofBool (!(a.slt b))) := rfl

private theorem cmp_le (m : Mem) (a b : BitVec 32) :
    Cop.semBinaryOperation ge.genv_cenv .Ole (.Vint a) tuchar (.Vint b) tint m =
      some (Val.ofBool (!(b.slt a))) := rfl

private theorem long_gt (m : Mem) (a : BitVec 64) (b : BitVec 32) :
    Cop.semBinaryOperation ge.genv_cenv .Ogt (.Vlong a) tulong (.Vint b) tint m =
      some (Val.ofBool ((b.signExtend 64).ult a)) := rfl

private theorem long_add (m : Mem) (a : BitVec 64) (b : BitVec 32) :
    Cop.semBinaryOperation ge.genv_cenv .Oadd (.Vlong a) tulong (.Vint b) tint m =
      some (.Vlong (a + b.signExtend 64)) := rfl

private theorem int_bool (m : Mem) (b : Bool) :
    Cop.boolVal (Val.ofBool b) tint m = some b := by cases b <;> rfl

private theorem bool0 (m : Mem) : Cop.boolVal (.Vint 0#32) tint m = some false := rfl
private theorem bool1 (m : Mem) : Cop.boolVal (.Vint 1#32) tint m = some true := rfl

private theorem cast0 (m : Mem) : Cop.semCast (.Vint 0#32) tint tbool m = some (Val.ofBool false) := rfl
private theorem cast1 (m : Mem) : Cop.semCast (.Vint 1#32) tint tbool m = some (Val.ofBool true) := rfl

private theorem not0 (m : Mem) :
    Cop.semUnaryOperation .Onotbool (.Vint 0#32) tint m = some (Val.ofBool true) := rfl
private theorem not1 (m : Mem) :
    Cop.semUnaryOperation .Onotbool (.Vint 1#32) tint m = some (Val.ofBool false) := rfl

private theorem int_not (m : Mem) (b : Bool) :
    Cop.semUnaryOperation .Onotbool (Val.ofBool b) tint m = some (Val.ofBool (!b)) := by
  cases b <;> rfl

private theorem cast_bool (m : Mem) (b : Bool) :
    Cop.semCast (Val.ofBool b) tint tbool m = some (Val.ofBool b) := by cases b <;> rfl

private theorem cast_int (m : Mem) (x : BitVec 32) :
    Cop.semCast (.Vint x) tint tint m = some (.Vint x) := rfl

private theorem zero_of_repr : Integers.Int.repr 0 = 0#32 := rfl
private theorem one_of_repr : Integers.Int.repr 1 = 1#32 := rfl
private theorem two_of_repr : Integers.Int.repr 2 = 2#32 := rfl
private theorem dot_of_repr : Integers.Int.repr 46 = 46#32 := rfl

private theorem ptr_unsigned (o : Ptrofs) (i : Nat) (hi : o.toNat + i < 2^64) :
    Ptrofs.unsigned (Ptrofs.add o (Ptrofs.repr (i : Int))) = Ptrofs.unsigned o + i :=
  ptrofs_add_unsigned o i hi

private def lower (x : UInt8) := !(uchar x).slt 97#32 && !(122#32).slt (uchar x)
private def upper (x : UInt8) := !(uchar x).slt 65#32 && !(90#32).slt (uchar x)
private def digit (x : UInt8) := !(uchar x).slt 48#32 && !(57#32).slt (uchar x)

private theorem char_comparisons (x : UInt8) :
    ((uchar x == 0#32) = (x == 0)) ∧
    ((uchar x == 45#32) = (x == 45)) ∧
    ((uchar x == 46#32) = (x == 46)) ∧
    ((uchar x == 95#32) = (x == 95)) ∧
    ((lower x || upper x || digit x || x == 46 || x == 95 || x == 45) =
      Shirudo.Events.nameChar x) := by
  have checked : ∀ i : Fin 256,
      let x := UInt8.ofNat i.val
      ((uchar x == 0#32) = (x == 0)) ∧
      ((uchar x == 45#32) = (x == 45)) ∧
      ((uchar x == 46#32) = (x == 46)) ∧
      ((uchar x == 95#32) = (x == 95)) ∧
      ((lower x || upper x || digit x || x == 46 || x == 95 || x == 45) =
        Shirudo.Events.nameChar x) := by decide +kernel
  simpa only [UInt8.ofNat_toNat] using checked ⟨x.toNat, x.toNat_lt⟩

private theorem char_zero (x : UInt8) : (uchar x == 0#32) = (x == 0) :=
  (char_comparisons x).1
private theorem char_dot (x : UInt8) : (uchar x == 46#32) = (x == 46) :=
  (char_comparisons x).2.2.1
private theorem char_uscore (x : UInt8) : (uchar x == 95#32) = (x == 95) :=
  (char_comparisons x).2.2.2.1
private theorem char_dash (x : UInt8) : (uchar x == 45#32) = (x == 45) :=
  (char_comparisons x).2.1
private theorem char_bool (m : Mem) (x : UInt8) :
    Cop.boolVal (byteVal x) tuchar m = some (x != 0) := by
  change some (!(uchar x == 0#32)) = some (!(x == 0))
  rw [char_zero]

private theorem null_exec (m : Mem) :
    runs (start (.Vlong 0) m) (finish false m) := segment_sound (n := 100) rfl


private theorem cast_long (m : Mem) (i : BitVec 32) :
    Cop.semCast (.Vint i) tint tulong m = some (.Vlong (i.signExtend 64)) := rfl

private theorem long0 : (0#32).signExtend 64 = 0#64 := rfl
private theorem long1 : (1#32).signExtend 64 = 1#64 := rfl
private theorem long2 : (2#32).signExtend 64 = 2#64 := rfl
private theorem long255 : (255#32).signExtend 64 = 255#64 := rfl

local macro "name_control" : tactic => `(tactic|
  simp (disch := decide) only [loop_incr_eq, doStep, doEvalExpr, typeof,
    get_set, PTree.gss, ite_eq_left, ite_eq_right, ite_true, ite_false,
    Bool.false_eq_true, Bool.not_true, Bool.not_false, Bool.not_not, Bool.true_eq,
    Bool.true_and, Bool.false_and, Bool.and_true, Bool.and_false, Bool.true_or,
    Bool.false_or, Bool.or_true, Bool.or_false, Option.map_some, List.nil_eq, E0,
    int_bool, bool0, bool1, int_not, not0, not1, bne, char_bool, cast_bool, cast0, cast1, cast_int, cast_long, char_cast, freeList_emptyEnv,
    cmp_eq, cmp_ge, cmp_le, long_gt, long_add, ptr_index, ptr_zero, deref_char,
    char_zero, char_dot, char_uscore, char_dash,
    zero_of_repr, one_of_repr, two_of_repr, dot_of_repr,
    show Integers.Int.repr 97 = 97#32 by rfl,
    show Integers.Int.repr 122 = 122#32 by rfl,
    show Integers.Int.repr 65 = 65#32 by rfl,
    show Integers.Int.repr 90 = 90#32 by rfl,
    show Integers.Int.repr 48 = 48#32 by rfl,
    show Integers.Int.repr 57 = 57#32 by rfl,
    show Integers.Int.repr 95 = 95#32 by rfl,
    show Integers.Int.repr 45 = 45#32 by rfl,
    show Integers.Int.repr 255 = 255#32 by rfl,
    long0, long1, long2, long255, *])

local macro "name_next" : tactic => `(tactic|
  refine segment_next rfl (by first | (name_control <;> rfl) | rfl) ?_)

private def startTemps (v : Val) :=
  (createUndefTemps f.fn_temps).set _name v

private def readyTemps (v : Val) (x : UInt8) :=
  let t := ((startTemps v).set _pin (word 0)).set _t'13 (byteVal x)
  let t := (t.set _t'1 (Val.ofBool false)).set _t'12 (byteVal x)
  (t.set _t'2 (Val.ofBool false)).set _i (word 0)

private theorem initialName (v : Val) : (startTemps v).get _name = some v := PTree.gss _ _ _

private theorem enter (m : Mem) (v : Val) :
    advance ge 1 (start v m) = some (state f.fn_body .Kstop (startTemps v) m) := rfl

private theorem startAt (m : Mem) (b : Block) (o : Ptrofs) (x : UInt8)
    (hvalid : Mem.validPointer m b (Ptrofs.unsigned o) = true)
    (hload : Mem.load .Mint8unsigned m b (Ptrofs.unsigned o) = some (byteVal x)) :
    runs (start (.Vptr b o) m)
      (if (x == 0) || (x == 46) then finish false m
       else state loopStmt loopK (readyTemps (.Vptr b o) x) m) := by
  have hbool := ptr_bool m b o hvalid
  apply (advance_sound (enter m (.Vptr b o))).trans
  apply segment_sound (n := 35)
  change segment 35 (.State f f_upatch_name_valid.fn_body .Kstop emptyEnv
    (startTemps (.Vptr b o)) m) = _
  unfold f_upatch_name_valid
  have hname := initialName (.Vptr b o)
  cases hz : x == 0
  · cases hd : x == 46 <;> (repeat name_next) <;> rfl
  · cases hd : x == 46 <;> (repeat name_next) <;> rfl


private theorem add_word (a b : Nat) : w a + w b = w (a+b) := by
  have h := u64_add a b
  simp only [u64_repr_ofNat] at h
  exact h

private theorem plus_one (a : Nat) : w a + 1#64 = w (a+1) := add_word a 1
private theorem plus_two (a : Nat) : w a + 2#64 = w (a+2) := add_word a 2

private theorem greater_than_max (p : Nat) (hp : p < 2^64) :
    (255#64).ult (w p) = !(decide (p ≤ 255)) := by
  change decide (255 < (w p).toNat) = _
  rw [to_nat_word p hp]
  by_cases h : p ≤ 255
  · simp [h, Nat.not_lt.mpr h]
  · simp [h, Nat.lt_of_not_ge h]

private abbrev weight (x : UInt8) : Nat := if x == 46 then 2 else 1

private def afterRead (t : TempEnv) (x : UInt8) :=
  let v := byteVal x
  (((t.set _t'11 v).set _t'10 v).set _c v)

private def afterStep (t : TempEnv) (x : UInt8) (i p : Nat) :=
  let a := lower x
  let b := a || upper x
  let c := b || digit x
  let d := c || x == 46
  let e := d || x == 95
  let g := e || x == 45
  let t := afterRead t x
  let t := ((t.set _t'3 (Val.ofBool a)).set _t'4 (Val.ofBool b)).set _t'5 (Val.ofBool c)
  let t := ((t.set _t'6 (Val.ofBool d)).set _t'7 (Val.ofBool e)).set _t'8 (Val.ofBool g)
  let t := (t.set _t'9 (.Vint (BitVec.ofNat 32 (weight x)))).set _pin (word (p + weight x))
  t.set _i (word (i+1))

private theorem start_iteration (t : TempEnv) (m : Mem) :
    runs (state loopStmt loopK t m) (state loopBody bodyK t m) :=
  advance_sound (n := 1) rfl

private theorem loop_step (m : Mem) (t : TempEnv) (b : Block) (o : Ptrofs)
    (x : UInt8) (i p : Nat) (hp : p ≤ 255)
    (hname : t.get _name = some (.Vptr b o)) (hindex : t.get _i = some (word i))
    (hpin : t.get _pin = some (word p))
    (hload : Mem.load .Mint8unsigned m b (Ptrofs.unsigned o + i) = some (byteVal x))
    (hoff : o.toNat + i < 2^64) :
    runs (state loopStmt loopK t m)
      (if x == 0 then finish true m
       else if Shirudo.Events.nameChar x && decide (p + weight x ≤ 255)
       then state loopStmt loopK (afterStep t x i p) m
       else finish false m) := by
  have hi := ptr_index m b o i
  have hload' : Mem.load .Mint8unsigned m b
      (Ptrofs.unsigned (Ptrofs.add o (Ptrofs.repr (i : Int)))) = some (byteVal x) := by
    rw [ptr_unsigned o i hoff]
    exact hload
  have hplus1 := plus_one p
  have hplus2 := plus_two p
  have hnext := plus_one i
  have hmax1 := greater_than_max (p+1) (by omega)
  have hmax2 := greater_than_max (p+2) (by omega)
  apply (start_iteration t m).trans
  apply segment_sound (n := 70)
  unfold state loopBody loopInner loopStmt front tail f f_upatch_name_valid
  change segment 70 (State.State f _ bodyK emptyEnv t m) = _
  cases hz : x == 0
  · simp only [Bool.false_eq_true, ite_false]
    rw [← (char_comparisons x).2.2.2.2]
    repeat
      first
      | name_next
      | rfl
      | contradiction
      | (solve | simp only [afterStep, afterRead, temp_shadow, lower, upper, digit, weight,
            Bool.not_true, Bool.not_false, Bool.true_and, Bool.false_and,
            Bool.and_true, Bool.and_false, Bool.true_or, Bool.false_or, Bool.or_true,
            Bool.or_false, Bool.false_eq_true, ite_true, ite_false,
            *] <;> rfl)
      | (split <;> try simp only [Bool.not_eq_true',
            ← Bool.eq_false_iff, bool_not_false] at *)
  · simp only [ite_true]
    repeat name_next
    rfl


private theorem read_head {m : Mem} {b : Block} {ofs : Int} {xs : List UInt8}
    (hs : CStringAt m b ofs xs) :
    Mem.load .Mint8unsigned m b ofs = some (byteVal (xs.headD 0)) := by
  have h := cstring_load hs 0 (Nat.zero_le _) .Mint8unsigned rfl rfl
  rw [Int.ofNat_zero, Int.add_zero, char_val] at h
  cases xs <;> exact h

private theorem cstring_tail {m : Mem} {b : Block} {ofs : Int} {x : UInt8} {xs : List UInt8}
    (hs : CStringAt m b ofs (x :: xs)) : CStringAt m b (ofs + 1) xs := by
  have h : Mem.loadbytes m b ofs ((memBytes ((x :: xs) ++ [0])).length : Int) =
      some (memBytes ((x :: xs) ++ [0])) := by simpa [memBytes, Nat.add_assoc] using hs.2
  have ht := loadbytes_drop h 1 (by simp [memBytes])
  refine ⟨fun hin => hs.1 (List.mem_cons_of_mem _ hin), ?_⟩
  simpa [memBytes, Nat.add_assoc, Nat.add_comm, Nat.add_left_comm] using ht

private theorem ready_values (b : Block) (o : Ptrofs) (x : UInt8) :
    let t := readyTemps (.Vptr b o) x
    t.get _name = some (.Vptr b o) ∧ t.get _i = some (word 0) ∧
      t.get _pin = some (word 0) := by
  dsimp only
  simp (disch := decide) only [readyTemps, get_set, ite_eq_right, PTree.gss, initialName, and_self]

private theorem iter_values {t : TempEnv} (x : UInt8) (i p : Nat) (b : Block) (o : Ptrofs)
    (hname : t.get _name = some (.Vptr b o)) :
    let t' := afterStep t x i p
    t'.get _name = some (.Vptr b o) ∧ t'.get _i = some (word (i+1)) ∧
      t'.get _pin = some (word (p + weight x)) := by
  dsimp only
  simp (disch := decide) only [afterStep, afterRead, get_set, ite_eq_right, PTree.gss, hname, and_self]

private theorem loop_run (m : Mem) (b : Block) (o : Ptrofs) (xs : List UInt8)
    (t : TempEnv) (i p : Nat) (hp : p ≤ 255)
    (hname : t.get _name = some (.Vptr b o)) (hindex : t.get _i = some (word i))
    (hpin : t.get _pin = some (word p))
    (hs : CStringAt m b (Ptrofs.unsigned o + i) xs)
    (hrange : o.toNat + i + xs.length < 2^64) :
    runs (state loopStmt loopK t m)
      (finish (xs.all Shirudo.Events.nameChar &&
        decide (p + Shirudo.Events.pinLength xs ≤ 255)) m) := by
  induction xs generalizing t i p with
  | nil =>
    have hstep := loop_step m t b o 0 i p hp hname hindex hpin (read_head hs) (by simpa using hrange)
    simpa [Shirudo.Events.pinLength, hp] using hstep
  | cons x xs ih =>
    have hx : x ≠ 0 := by
      intro h
      exact hs.1 (h ▸ List.mem_cons_self)
    have hz : (x == 0) = false := beq_eq_false_iff_ne.mpr hx
    have hstep := loop_step m t b o x i p hp hname hindex hpin (read_head hs) (by
      simp only [List.length_cons] at hrange
      omega)
    simp only [hz, Bool.false_eq_true, ite_false] at hstep
    have hsum : Shirudo.Events.pinLength (x :: xs) = weight x + Shirudo.Events.pinLength xs := rfl
    rw [List.all_cons, hsum, ← Nat.add_assoc]
    by_cases hc : Shirudo.Events.nameChar x = true
    · rw [hc, Bool.true_and] at hstep ⊢
      by_cases hcap : p + weight x ≤ 255
      · simp only [decide_eq_true hcap, ite_true] at hstep
        have hs' : CStringAt m b (Ptrofs.unsigned o + (i + 1 : Nat)) xs := by
          rw [show Ptrofs.unsigned o + ((i + 1 : Nat) : Int) =
                (Ptrofs.unsigned o + (i : Int)) + 1 by rw [Int.natCast_add, Int.add_assoc]; rfl]
          exact cstring_tail hs
        obtain ⟨hn, hi, hp'⟩ := iter_values x i p b o hname
        exact hstep.trans (ih _ (i+1) _ hcap hn hi hp' hs' (by
          simp only [List.length_cons] at hrange
          omega))
      · simp only [decide_eq_false hcap, Bool.false_eq_true, ite_false] at hstep
        have hfalse : ¬p + weight x + Shirudo.Events.pinLength xs ≤ 255 := by omega
        simpa only [decide_eq_false hfalse, Bool.and_false] using hstep
    · have hfalse : Shirudo.Events.nameChar x = false := Bool.eq_false_iff.mpr hc
      simp only [hfalse, Bool.false_and, Bool.false_eq_true, ite_false] at hstep ⊢
      exact hstep

/-- The generated validator returns the result of the existing Lean
model for any readable, NUL-terminated string whose offsets do not wrap.
The return state retains the original memory. -/
theorem upatch_name_valid_refines (m : Mem) (b : Block) (o : Ptrofs) (xs : List UInt8)
    (hs : CStringAt m b (Ptrofs.unsigned o) xs)
    (hrange : o.toNat + xs.length < 2^64) :
    runs (start (.Vptr b o) m) (finish (Shirudo.Events.nameValid xs) m) := by
  have hptr : Mem.validPointer m b (Ptrofs.unsigned o) = true := by
    simpa only [Int.ofNat_zero, Int.add_zero] using cstring_valid_pointer hs 0 (Nat.zero_le _)
  have he := startAt m b o (xs.headD 0) hptr (read_head hs)
  cases xs with
  | nil => exact he
  | cons x xs =>
    have hx : x ≠ 0 := by
      intro h
      exact hs.1 (h ▸ List.mem_cons_self)
    have hz : (x == 0) = false := beq_eq_false_iff_ne.mpr hx
    simp only [List.headD_cons, hz, Bool.false_or] at he
    cases hd : x == 46
    · simp only [hd, Bool.false_eq_true, ite_false] at he
      have ⟨hn, hi, hp⟩ := ready_values b o x
      refine he.trans ?_
      change runs (state loopStmt loopK (readyTemps (.Vptr b o) x) m)
        (finish (Shirudo.Events.nameValid (x :: xs)) m)
      have hl := loop_run m b o (x :: xs) (readyTemps (.Vptr b o) x) 0 0 (by decide) hn hi hp
        (by simpa only [Int.ofNat_zero, Int.add_zero] using hs)
        (by simpa only [Nat.add_zero] using hrange)
      simp only [Nat.zero_add] at hl
      simp only [Shirudo.Events.nameValid, Shirudo.Events.pinMax, bne, hd, Bool.not_false, Bool.true_and]
      exact hl
    · simp only [hd, ite_true] at he
      simpa only [Shirudo.Events.nameValid, bne, hd, Bool.not_true, Bool.false_and] using he

/-- A null name is rejected without reading memory. -/
theorem upatch_name_valid_null_refines (m : Mem) :
    runs (start (.Vlong 0) m) (finish false m) := null_exec m

theorem upatch_name_valid_all_prefixes (m : Mem) (b : Block) (o : Ptrofs) (xs : List UInt8)
    (hs : CStringAt m b (Ptrofs.unsigned o) xs) (hrange : o.toNat + xs.length < 2^64) :
    ∀ t reached, Star (Step2 ge) (start (.Vptr b o) m) t reached →
      t = E0 ∧ runs reached (finish (Shirudo.Events.nameValid xs) m) :=
  all_prefixes Upatch_name.prog (upatch_name_valid_refines m b o xs hs hrange) (return_stops ge _ m)

theorem upatch_name_valid_terminates (m : Mem) (b : Block) (o : Ptrofs) (xs : List UInt8)
    (hs : CStringAt m b (Ptrofs.unsigned o) xs) (hrange : o.toNat + xs.length < 2^64) :
    Acc (fun next current => ∃ t, Step2 ge current t next) (start (.Vptr b o) m) :=
  terminates Upatch_name.prog (upatch_name_valid_refines m b o xs hs hrange) (return_stops ge _ m)

#print axioms upatch_name_valid_refines
#print axioms upatch_name_valid_terminates

end NameRefinement
