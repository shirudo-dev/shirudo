-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import JsonEmitProof
import JsonNibbleProof
import BufferSupport

open CC ShirudoClight Json_reader
open CC.Integers (Ptrofs)

namespace JsonRefinement

private abbrev ge := Json_reader.prog.globalenv
private abbrev f := f_hex4
private abbrev run := Steps (SStep ge (FunctionEntry2 ge))

private def left : Stmt → Stmt
  | .Ssequence a _ => a
  | _ => .Sskip

private def right : Stmt → Stmt
  | .Ssequence _ b => b
  | _ => .Sskip

private def body : Stmt → Stmt
  | .Sloop a _ => a
  | _ => .Sskip

private def incr : Stmt → Stmt
  | .Sloop _ b => b
  | _ => .Sskip

private abbrev loop := right (left (right f.fn_body))
private abbrev finish := right (right f.fn_body)
private abbrev kOuter : Cont := .Kseq finish .Kstop
private abbrev kLoop : Cont := .Kloop1 (body loop) (incr loop) kOuter
private abbrev afterGuard := right (body loop)
private abbrev kCall (t : TempEnv) : Cont :=
  .Kcall (some _t'1) f emptyEnv t (.Kseq (right (left afterGuard))
      (.Kseq (right afterGuard) kLoop))

private abbrev atLoop (m : Mem) (t : TempEnv) : State := .State f loop kOuter emptyEnv t m
private abbrev hexArgs (b : Block) (ofs : Ptrofs) (m : Mem) : State :=
  .Callstate (.Internal f) [.Vptr b ofs] .Kstop m

private def entryTemps (b : Block) (ofs : Ptrofs) : TempEnv :=
  let t := createUndefTemps f.fn_temps
  let t := t.set _s (.Vptr b ofs)
  let t := t.set _v (.Vint 0)
  t.set _i (.Vint 0)

private theorem start (m : Mem) (b : Block) (ofs : Ptrofs) :
    run (hexArgs b ofs m) (atLoop m (entryTemps b ofs)) :=
  advance_sound (n := 8) rfl

def byteArg (c : Nat) : CC.Integers.Int := CC.Integers.Int.zero_ext 8 (i c)

def nibbleVal (o : Option Nat) : Val :=
  match o with | none => .Vint (-1) | some v => .Vint (i v)

set_option maxRecDepth 8192 in
private theorem nibble_byte_fin :
    ∀ c : Fin 256, nibbleResult (byteArg c.val) = nibbleVal (Shirudo.Hex.nibble c.val) := by
  decide +kernel

theorem nibble_byte (m : Mem) (c : Nat) (hc : c < 256) :
    run (.Callstate (.Internal f_hex_nibble) [.Vint (byteArg c)] .Kstop m)
      (.Returnstate (nibbleVal (Shirudo.Hex.nibble c)) .Kstop m) := by
  rw [← nibble_byte_fin ⟨c, hc⟩]
  exact JsonNibbleProof.nibble_refines ge m (byteArg c)

def hexOffset (ofs : Ptrofs) (index : Nat) : Ptrofs :=
  Ptrofs.add ofs (Ptrofs.of_ints (i index))

private theorem advance_ptr (m : Mem) (b : Block) (ofs : Ptrofs) (index : Nat) :
    Cop.semBinaryOperation ge.genv_cenv .Oadd (.Vptr b ofs) (tptr tuchar)
      (.Vint (i index)) tint m = some (.Vptr b (hexOffset ofs index)) := by
  change some (Val.Vptr b (Ptrofs.add ofs (Ptrofs.mul 1 (Ptrofs.of_ints (i index))))) = _
  rw [show Ptrofs.mul 1 (Ptrofs.of_ints (i index)) = Ptrofs.of_ints (i index) from BitVec.one_mul _]
  rfl

private theorem eval_nibble (m : Mem) (t : TempEnv) :
    doEvalExpr ge emptyEnv t m (.Evar _hex_nibble (.Tfunction [tint] tint cc_default)) =
    some (.Vptr ((ge.genv_genv.findSymbol _hex_nibble).getD Positive.xH) 0) := rfl

private theorem find_nibble :
    ge.genv_genv.findFunct (.Vptr ((ge.genv_genv.findSymbol _hex_nibble).getD Positive.xH) 0) =
      some (.Internal f_hex_nibble) := rfl

private theorem cmp_lt_int (m : Mem) (x y : CC.Integers.Int) :
    Cop.semBinaryOperation ge.genv_cenv .Olt (.Vint x) tint (.Vint y) tint m =
      some (Val.ofBool (decide (x.toInt < y.toInt))) := by
  change some (Val.ofBool (x.slt y)) = _
  rw [BitVec.slt_eq_decide]

private theorem bool_ofBool (m : Mem) (b : Bool) :
    Cop.boolVal (Val.ofBool b) tint m = some b := by cases b <;> rfl

private theorem read_one (m : Mem) (b : Block) (ofs : Ptrofs) (c : Nat)
    (h : Mem.load .Mint8unsigned m b (Ptrofs.unsigned ofs) = some (.Vint (byteArg c))) :
    doDerefLoc tuchar m b ofs .Full = some (.Vint (byteArg c)) := h

private def afterRead (t : TempEnv) (c : Nat) : TempEnv :=
  t.set _t'2 (.Vint (byteArg c))

private theorem read_loaded (t : TempEnv) (c : Nat) :
    (afterRead t c).get _t'2 = some (.Vint (byteArg c)) := PTree.gss _ _ _

private theorem input_cast (m : Mem) (c : Nat) :
    Cop.semCast (.Vint (byteArg c)) tuchar tint m = some (.Vint (byteArg c)) := rfl

set_option pp.maxSteps 90
set_option maxRecDepth 8192
set_option maxHeartbeats 6000000

set_option linter.unusedSimpArgs false in
private theorem load_and_call (m : Mem) (t : TempEnv) (b : Block) (ofs : Ptrofs)
    (index c : Nat) (hn : index < 4)
    (hs : t.get _s = some (.Vptr b ofs))
    (hi : t.get _i = some (.Vint (i index)))
    (hl : Mem.load .Mint8unsigned m b (Ptrofs.unsigned (hexOffset ofs index)) =
       some (.Vint (byteArg c))) :
    run (atLoop m t)
      (.Callstate (.Internal f_hex_nibble) [.Vint (byteArg c)] (kCall (afterRead t c)) m) := by
  have hi' : (i index).toInt = index := i32_signed_repr index (by omega)
  have hl' : (i index).toInt < (CC.Integers.Int.repr 4).toInt := by
    rw [hi']; change (index : _root_.Int) < 4; omega
  apply advance_sound (n := 10)
  simp only [atLoop, loop, left, right, f, f_hex4, advance, E0, doStep, doEvalExpr,
    hi, hs, typeof, cmp_lt_int, decide_eq_true hl', bool_ofBool, ite_true,
    advance_ptr, read_one _ _ _ _ hl, read_loaded, eval_nibble,
    Cop.classifyFun, doEvalExprlist, afterRead, PTree.gss, input_cast, find_nibble,
    show lvalOfVar ge emptyEnv _hex_nibble (.Tfunction [tint] tint cc_default) =
      some (((ge.genv_genv.findSymbol _hex_nibble).getD Positive.xH), 0, .Full) from rfl,
    show doDerefLoc (.Tfunction [tint] tint cc_default) m
      ((ge.genv_genv.findSymbol _hex_nibble).getD Positive.xH) 0 .Full =
        some (.Vptr ((ge.genv_genv.findSymbol _hex_nibble).getD Positive.xH) 0) from rfl]
  rfl

set_option linter.unusedSimpArgs false in
private theorem done (m : Mem) (t : TempEnv) (acc : Nat)
    (hi : t.get _i = some (.Vint (i 4))) (hv : t.get _v = some (.Vint (i acc))) :
    run (atLoop m t) (.Returnstate (.Vint (i acc)) .Kstop m) := by
  have he : Cop.semBinaryOperation ge.genv_cenv .Olt (.Vint (i 4)) tint
      (.Vint (CC.Integers.Int.repr 4)) tint m = some (Val.ofBool false) := rfl
  apply advance_sound (n := 7)
  simp only [atLoop, loop, finish, left, right, f, f_hex4, advance, E0, doStep, doEvalExpr,
    hi, hv, typeof, he, bool_ofBool, Bool.false_eq_true, ite_false,
    callCont, Mem.freeList, emptyEnv, blocksOfEnv, PTree.elements]
  rfl

private def afterNibble (t : TempEnv) (c : Nat) (value : Val) : TempEnv :=
  ((afterRead t c).set _t'1 value).set _n value

private theorem nibble_lookup (t : TempEnv) (c : Nat) (value : Val) :
    (afterNibble t c value).get _n = some value := PTree.gss _ _ _

set_option linter.unusedSimpArgs false in
private theorem nibble_error (m : Mem) (t : TempEnv) (c : Nat) :
    run (.Returnstate (.Vint (-1)) (kCall (afterRead t c)) m)
      (.Returnstate (.Vint (-1)) .Kstop m) := by
  have hn : (-1 : CC.Integers.Int).toInt < (CC.Integers.Int.repr 0).toInt := by decide
  apply advance_sound (n := 7)
  simp only [kCall, afterGuard, left, right, body, incr, loop, f, f_hex4,
    advance, E0, doStep, doEvalExpr, typeof, setOpttemp, PTree.gss,
    show (((afterRead t c).set _t'1 (.Vint (-1))).set _n (.Vint (-1))).get _n =
         some (.Vint (-1)) from PTree.gss _ _ _,
    cmp_lt_int, decide_eq_true hn, bool_ofBool, ite_true]
  rfl


private theorem add_index (m : Mem) (index : Nat) :
    Cop.semBinaryOperation ge.genv_cenv .Oadd (.Vint (i index)) tint
      (.Vint (CC.Integers.Int.repr 1)) tint m =
      some (.Vint (i (index+1))) := by
  change some (Val.Vint (BitVec.ofInt 32 index + BitVec.ofInt 32 1)) = _
  rw [← BitVec.ofInt_add]
  rfl

private theorem shl_four (m : Mem) (acc : Nat) :
    Cop.semBinaryOperation ge.genv_cenv .Oshl (.Vint (i acc)) tint
      (.Vint (CC.Integers.Int.repr 4)) tint m =
      some (.Vint (i (acc <<< 4))) := by
  change some (Val.Vint (BitVec.ofInt 32 acc <<< (4 : Nat))) =
    some (Val.Vint (BitVec.ofInt 32 ((acc <<< 4 : Nat) : _root_.Int)))
  rw [BitVec.ofInt_natCast 32 acc, BitVec.ofInt_natCast 32 (acc <<< 4)]
  congr 2
  apply BitVec.eq_of_toNat_eq
  simp only [BitVec.toNat_shiftLeft, BitVec.toNat_ofNat, Nat.shiftLeft_eq]
  change acc % 4294967296 * 16 % 4294967296 = acc * 16 % 4294967296
  rw [Nat.mul_mod acc 16 4294967296]

private theorem or_int (m : Mem) (x y : Nat) :
    Cop.semBinaryOperation ge.genv_cenv .Oor (.Vint (i x)) tint (.Vint (i y)) tint m =
      some (.Vint (i (x ||| y))) := by
  change some (Val.Vint (BitVec.ofInt 32 x ||| BitVec.ofInt 32 y)) =
    some (Val.Vint (BitVec.ofInt 32 ((x ||| y : Nat) : _root_.Int)))
  rw [BitVec.ofInt_natCast 32 x, BitVec.ofInt_natCast 32 y,
    BitVec.ofInt_natCast 32 (x ||| y), BitVec.ofNat_or]

private def afterDigit (t : TempEnv) (c index acc u : Nat) : TempEnv :=
  let t := (afterNibble t c (.Vint (i u))).set _v (.Vint (i ((acc <<< 4) ||| u)))
  t.set _i (.Vint (i (index+1)))

private theorem pick_v (t : TempEnv) (c acc u : Nat)
    (h : t.get _v = some (.Vint (i acc))) :
    (afterNibble t c (.Vint (i u))).get _v = some (.Vint (i acc)) := by
  unfold afterNibble afterRead
  rw [PTree.gso _ _ _ _ (by decide : _n ≠ _v),
    PTree.gso _ _ _ _ (by decide : _t'1 ≠ _v),
    PTree.gso _ _ _ _ (by decide : _t'2 ≠ _v)]
  exact h

private theorem pick_i (t : TempEnv) (c index acc u : Nat)
    (h : t.get _i = some (.Vint (i index))) :
    ((afterNibble t c (.Vint (i u))).set _v (.Vint (i ((acc <<< 4) ||| u)))).get _i =
      some (.Vint (i index)) := by
  unfold afterNibble afterRead
  rw [PTree.gso _ _ _ _ (by decide : _v ≠ _i),
    PTree.gso _ _ _ _ (by decide : _n ≠ _i),
    PTree.gso _ _ _ _ (by decide : _t'1 ≠ _i),
    PTree.gso _ _ _ _ (by decide : _t'2 ≠ _i)]
  exact h

private theorem next_s (t : TempEnv) (c index acc u : Nat)
    (b : Block) (ofs : Ptrofs) (h : t.get _s = some (.Vptr b ofs)) :
    (afterDigit t c index acc u).get _s = some (.Vptr b ofs) := by
  unfold afterDigit afterNibble afterRead
  rw [PTree.gso _ _ _ _ (by decide : _i ≠ _s),
    PTree.gso _ _ _ _ (by decide : _v ≠ _s),
    PTree.gso _ _ _ _ (by decide : _n ≠ _s),
    PTree.gso _ _ _ _ (by decide : _t'1 ≠ _s),
    PTree.gso _ _ _ _ (by decide : _t'2 ≠ _s)]
  exact h

set_option linter.unusedSimpArgs false in
private theorem nibble_ok (m : Mem) (t : TempEnv) (c index acc u : Nat) (hu : u < 16)
    (hi : t.get _i = some (.Vint (i index))) (hv : t.get _v = some (.Vint (i acc))) :
    run (.Returnstate (.Vint (i u)) (kCall (afterRead t c)) m)
      (atLoop m (afterDigit t c index acc u)) := by
  have heu : ¬(i u).toInt < (CC.Integers.Int.repr 0).toInt := by
    have hiu : (i u).toInt = (u : _root_.Int) := i32_signed_repr u (by omega)
    rw [hiu]
    change ¬(u : _root_.Int) < 0
    omega
  have hv' : (((afterRead t c).set _t'1 (.Vint (i u))).set _n (.Vint (i u))).get _v =
      some (.Vint (i acc)) := pick_v t c acc u hv
  have hi' : ((((afterRead t c).set _t'1 (.Vint (i u))).set _n (.Vint (i u))).set _v
       (.Vint (i ((acc <<< 4) ||| u)))).get _i =
      some (.Vint (i index)) := pick_i t c index acc u hi
  apply advance_sound (n := 11)
  simp only [kCall, afterGuard, left, right, body, incr, loop, f, f_hex4,
    advance, E0, doStep, doEvalExpr, typeof, setOpttemp, PTree.gss,
    show (((afterRead t c).set _t'1 (.Vint (i u))).set _n (.Vint (i u))).get _n =
         some (.Vint (i u)) from PTree.gss _ _ _,
    cmp_lt_int, decide_eq_false heu, bool_ofBool, Bool.false_eq_true, ite_false,
    hv', shl_four, or_int, hi', add_index]
  rfl

private def foldDigit (v : Option Nat) (ch : Nat) : Option Nat :=
  match v, Shirudo.Hex.nibble ch with
  | some v, some n => some ((v <<< 4) ||| n)
  | _, _ => none

private theorem fold_none (s : List Nat) : s.foldl foldDigit none = none := by
  induction s with
  | nil => rfl
  | cons a as ih => change as.foldl foldDigit none = none; exact ih

private theorem walk (m : Mem) (digits : List Nat) (t : TempEnv) (b : Block) (ofs : Ptrofs)
    (index acc : Nat) (hsize : digits.length + index = 4)
    (hs : t.get _s = some (.Vptr b ofs))
    (hi : t.get _i = some (.Vint (i index)))
    (hv : t.get _v = some (.Vint (i acc)))
    (hbytes : ∀ c ∈ digits, c < 256)
    (hl : ∀ j c, digits[j]? = some c →
      Mem.load .Mint8unsigned m b (Ptrofs.unsigned (hexOffset ofs (index+j))) =
        some (.Vint (byteArg c))) :
    run (atLoop m t)
      (.Returnstate (nibbleVal (digits.foldl foldDigit (some acc))) .Kstop m) := by
  induction digits generalizing index acc t with
  | nil =>
    have he : index = 4 := by simpa using hsize
    subst index
    exact done m t acc hi hv
  | cons c rest ih =>
    have hidx : index < 4 := by simp only [List.length_cons] at hsize; omega
    have hbyte : c < 256 := hbytes c List.mem_cons_self
    have hr : Mem.load .Mint8unsigned m b (hexOffset ofs index).unsigned =
        some (.Vint (byteArg c)) := by
      simpa only [Nat.add_zero] using hl 0 c rfl
    have before := load_and_call m t b ofs index c hidx hs hi hr
    have middle := call_in_context (kCall (afterRead t c)) rfl (nibble_byte m c hbyte)
    cases hn : Shirudo.Hex.nibble c with
    | none =>
      rw [hn] at middle
      have path := before.trans (middle.trans (nibble_error m t c))
      simpa only [List.foldl_cons, foldDigit, hn, fold_none, nibbleVal] using path
    | some u =>
      rw [hn] at middle
      let t' := afterDigit t c index acc u
      have hu := Shirudo.Hex.nibble_lt c u hn
      have path := before.trans (middle.trans (nibble_ok m t c index acc u hu hi hv))
      have follow := ih t' (index+1) ((acc <<< 4) ||| u)
        (by simp only [List.length_cons] at hsize; omega)
        (next_s t c index acc u b ofs hs) (PTree.gss _ _ _)
        (PTree.gso _ _ _ _ (by decide : _i ≠ _v) |>.trans (PTree.gss _ _ _))
        (fun d hd => hbytes d (List.mem_cons_of_mem _ hd)) (by
          intro j d hd
          rw [show index + 1 + j = index + (j + 1) by omega]
          exact hl (j+1) d hd)
      simpa only [List.foldl_cons, foldDigit, hn] using path.trans follow

/-- Generated hex4 refines the four-hex-digit helper for any byte values
in a readable input window. It preserves memory. -/
theorem hex4_refines (m : Mem) (b : Block) (ofs : Ptrofs) (digits : List Nat)
    (hsize : digits.length = 4) (hbytes : ∀ c ∈ digits, c < 256)
    (hl : ∀ j c, digits[j]? = some c →
      Mem.load .Mint8unsigned m b (Ptrofs.unsigned (hexOffset ofs j)) =
        some (.Vint (byteArg c))) :
    run (hexArgs b ofs m)
      (.Returnstate (nibbleVal (Shirudo.JsonString.hex4 digits)) .Kstop m) := by
  apply (start m b ofs).trans
  exact walk m digits (entryTemps b ofs) b ofs 0 0 (by simpa using hsize) rfl rfl rfl hbytes
    (fun j c hc => by simpa only [Nat.zero_add] using hl j c hc)

#print axioms hex4_refines

end JsonRefinement
