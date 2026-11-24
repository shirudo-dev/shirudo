-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import PinMemory

open CC ShirudoClight Pin_codec
open CC.Integers (Ptrofs)
namespace PinRefinement

set_option maxRecDepth 8192
set_option maxHeartbeats 6000000
set_option pp.deepTerms false
set_option pp.maxSteps 140

def lenExt : ExtFun := .EF_external "strlen" (mksignature [.Xptr] .Xlong cc_default)
def lenDef : FunDef := .External lenExt [tptr tuchar] tulong cc_default

def lenCont (a : Buffers) : Cont :=
  .Kcall (some _t'3) enc emptyEnv (readyTemps enc a)
    (.Kseq (sRight (sLeft encTail)) (.Kseq encRest .Kstop))

theorem input_arg_cast (m : Mem) (b : Block) (o : Ptrofs) :
    Cop.semCast (.Vptr b o) (tptr tuchar) (tptr tuchar) m = some (.Vptr b o) := rfl

theorem enc_start (m : Mem) (a : Buffers) (hc : a.cap < 2^64) (hp : 0 < a.cap)
    (ho : Mem.validPointer m a.outB (Ptrofs.unsigned a.outOfs) = true)
    (hn : Mem.validPointer m a.inB (Ptrofs.unsigned a.inOfs) = true) :
    runs (source enc a m) (.Callstate lenDef [a.src] (lenCont a) m) := by
  apply (advance_sound (enter true a.dst a.src a.cap m)).trans
  apply segment_sound (n := 36)
  change segment 36 (.State enc f_upatch_bpffs_name.fn_body .Kstop emptyEnv
    (startTemps enc a.dst a.src a.cap) m) = _
  unfold f_upatch_bpffs_name
  have hptr := ptr_not m a.outB a.outOfs ho
  have hname := ptr_not m a.inB a.inOfs hn
  have ht := cap_test m a.cap hc
  have hb : decide (a.cap = 0) = false := decide_eq_false (by omega)
  repeat pin_next
  rfl

def encTemps (a : Buffers) (n : Nat) :=
  ((((readyTemps enc a).set _t'3 (word n)).set _len (word n)).set _i (word 0)).set _j (word 0)

theorem encTemps_indexes (a : Buffers) (n : Nat) : Indexes a 0 0 (encTemps a n) := ⟨rfl,rfl,rfl,rfl,rfl⟩

theorem mul_two (m : Mem) (n : Nat) :
    Cop.semBinaryOperation ge.genv_cenv .Omul (word n) tulong
      (.Vint (Integers.Int.repr 2)) tint m = some (word (n*2)) := by
  change some (Val.Vlong (w n * w 2)) = _
  simp only [word,w,BitVec.ofNat_mul]

theorem word_gt (m : Mem) (i n : Nat) (hi : i < 2^64) (hn : n < 2^64) :
    Cop.semBinaryOperation ge.genv_cenv .Ogt (word i) tulong (word n) tulong m =
      some (Val.ofBool (decide (n < i))) :=
  word_lt m n i hn hi

theorem enc_resume (m : Mem) (a : Buffers) (n : Nat) (hc : a.cap < 2^64)
    (hn : n*2+1 < 2^64) :
    runs (.Returnstate (word n) (lenCont a) m)
      (if a.cap < n*2+1 then finish (-36) m else encAt (encTemps a n) m) := by
  apply segment_sound (n := 34)
  simp only [lenCont, encRest, encTail, readyTemps, sLeft, sRight, enc, f_upatch_bpffs_name]
  have hm := mul_two m n
  have hg := word_gt m (n*2+1) a.cap hn hc
  by_cases full : a.cap < n*2+1
  · rw [ite_eq_left full]
    have hf := decide_eq_true full
    repeat pin_next
    rfl
  · rw [ite_eq_right full]
    have hf := decide_eq_false full
    repeat pin_next
    rfl

abbrev encBody := unloop encLoop
abbrev encBodyK := Cont.Kloop1 encBody (loopIncr encLoop) encK

theorem enc_into (t : TempEnv) (m : Mem) :
    runs (encAt t m) (state enc encBody encBodyK t m) := advance_sound (n := 1) rfl

theorem enc_empty (m m' : Mem) (a : Buffers) (i j : Nat) (t : TempEnv)
    (h : Indexes a i j t) (hLen : t.get _len = some (word i)) (hn : i < 2^64)
    (hw : writeAt m m' a j 0) :
    runs (encAt t m) (finish 0 m') := by
  apply (enc_into t m).trans
  apply segment_sound (n := 32)
  change segment 32 (.State enc encBody encBodyK emptyEnv t m) = _
  simp only [encBody, encBodyK, encLoop, encAfterCap, encTail, encK, encEnd, encRest, enc, f_upatch_bpffs_name,
    sLeft, sRight, unloop, loopIncr]
  have hindex := h.index
  have houtput := h.output
  have hwrote := h.wrote
  have hc := word_lt m i i hn hn
  have hz : decide (i < i) = false := decide_eq_false (Nat.lt_irrefl _)
  change Mem.store .Mint8unsigned m a.outB (offset a.outOfs j) (chr 0) = some m' at hw
  repeat pin_next
  rfl

def encPlainTemps (t : TempEnv) (i j : Nat) (x : UInt8) : TempEnv :=
  ((((t.set _t'7 (chr x)).set _t'6 (word j)).set _j (word (j+1))).set _t'8 (chr x)).set _i (word (i+1))

def encDotTemps (t : TempEnv) (i j : Nat) : TempEnv :=
  (((((t.set _t'7 (chr 46)).set _t'4 (word j)).set _j (word (j+1))).set _t'5 (word (j+1))).set
    _j (word (j+1+1))).set _i (word (i+1))

theorem encPlainIndexes (a : Buffers) (t : TempEnv) (i j : Nat) (x : UInt8) (h : Indexes a i j t) :
    Indexes a (i+1) (j+1) (encPlainTemps t i j x) := by
  constructor <;> simp (disch := decide) [encPlainTemps, get_set, ite_eq_right, h.input, h.output, h.cap]

theorem encDotIndexes (a : Buffers) (t : TempEnv) (i j : Nat) (h : Indexes a i j t) :
    Indexes a (i+1) (j+1+1) (encDotTemps t i j) := by
  constructor <;> simp (disch := decide) [encDotTemps, get_set, ite_eq_right, h.input, h.output, h.cap]

theorem encPlainLen (t : TempEnv) (i j : Nat) (x : UInt8) :
    (encPlainTemps t i j x).get _len = t.get _len := by
  simp (disch := decide) [encPlainTemps, get_set, ite_eq_right]

theorem encDotLen (t : TempEnv) (i j : Nat) :
    (encDotTemps t i j).get _len = t.get _len := by
  simp (disch := decide) [encDotTemps, get_set, ite_eq_right]

theorem enc_plain (m m' : Mem) (a : Buffers) (i j n : Nat) (t : TempEnv) (x : UInt8)
    (h : Indexes a i j t) (hLen : t.get _len = some (word n))
    (hi : i < n) (hn : n < 2^64) (hx : x ≠ 46)
    (hr : readAt m a i x) (hw : writeAt m m' a j x) :
    runs (encAt t m) (encAt (encPlainTemps t i j x) m') := by
  apply (enc_into t m).trans
  apply segment_sound (n := 50)
  change segment 50 (.State enc encBody encBodyK emptyEnv t m) = _
  simp only [encBody, encBodyK, encLoop, encAfterCap, encTail, encK, encEnd, encRest, enc, f_upatch_bpffs_name,
    sLeft, sRight, unloop, loopIncr]
  have hinput := h.input
  have hindex := h.index
  have houtput := h.output
  have hwrote := h.wrote
  have hc := word_lt m i n (by omega) hn
  have hb := decide_eq_true hi
  have hd : (x == 46) = false := beq_eq_false_iff_ne.mpr hx
  change Mem.load .Mint8unsigned m a.inB (offset a.inOfs i) = some (chr x) at hr
  change Mem.store .Mint8unsigned m a.outB (offset a.outOfs j) (chr x) = some m' at hw
  repeat pin_next
  rfl

theorem enc_dot (m m' m'' : Mem) (a : Buffers) (i j n : Nat) (t : TempEnv)
    (h : Indexes a i j t) (hLen : t.get _len = some (word n))
    (hi : i < n) (hn : n < 2^64)
    (hr : readAt m a i 46) (hw : writeAt m m' a j 126) (hw' : writeAt m' m'' a (j+1) 100) :
    runs (encAt t m) (encAt (encDotTemps t i j) m'') := by
  apply (enc_into t m).trans
  apply segment_sound (n := 60)
  change segment 60 (.State enc encBody encBodyK emptyEnv t m) = _
  simp only [encBody, encBodyK, encLoop, encAfterCap, encTail, encK, encEnd, encRest, enc, f_upatch_bpffs_name,
    sLeft, sRight, unloop, loopIncr]
  have hinput := h.input
  have hindex := h.index
  have houtput := h.output
  have hwrote := h.wrote
  have hc := word_lt m i n (by omega) hn
  have hb := decide_eq_true hi
  change Mem.load .Mint8unsigned m a.inB (offset a.inOfs i) = some (chr 46) at hr
  change Mem.store .Mint8unsigned m a.outB (offset a.outOfs j) (chr 126) = some m' at hw
  change Mem.store .Mint8unsigned m' a.outB (offset a.outOfs (j+1)) (chr 100) = some m'' at hw'
  repeat pin_next
  rfl

end PinRefinement
