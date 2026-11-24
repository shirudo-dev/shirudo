-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import PinRun

open CC ShirudoClight Pin_codec
open CC.Integers (Ptrofs)
namespace PinRefinement

set_option maxRecDepth 8192
set_option maxHeartbeats 6000000
set_option pp.deepTerms false
set_option pp.maxSteps 130

abbrev offset (o : Ptrofs) (i : Nat) := Ptrofs.unsigned (Ptrofs.add o (Ptrofs.repr (i : Int)))
abbrev readAt (m : Mem) (a : Buffers) (i : Nat) (x : UInt8) :=
  Mem.load .Mint8unsigned m a.inB (offset a.inOfs i) = some (chr x)
abbrev writeAt (m m' : Mem) (a : Buffers) (j : Nat) (x : UInt8) :=
  Mem.store .Mint8unsigned m a.outB (offset a.outOfs j) (chr x) = some m'

structure Indexes (a : Buffers) (i j : Nat) (t : TempEnv) : Prop where
  input : t.get _name = some a.src
  output : t.get _out = some a.dst
  cap : t.get _out_sz = some (word a.cap)
  index : t.get _i = some (word i)
  wrote : t.get _j = some (word j)

theorem Indexes.reset {a : Buffers} {i j : Nat} {t t' : TempEnv} {i' j' : Nat}
    (hi : t'.get _i = some (word i')) (hj : t'.get _j = some (word j'))
    (h : Indexes a i j t)
    (hn : t'.get _name = t.get _name) (ho : t'.get _out = t.get _out)
    (hc : t'.get _out_sz = t.get _out_sz) : Indexes a i' j' t' :=
  ⟨hn.trans h.input, ho.trans h.output, hc.trans h.cap, hi, hj⟩

def readyTemps (fn : Function) (a : Buffers) :=
  ((startTemps fn a.dst a.src a.cap).set _t'1 (.Vint 0)).set _t'2 (.Vint 0)

def decTemps (a : Buffers) := ((readyTemps dec a).set _i (word 0)).set _j (word 0)

theorem decTemps_indexes (a : Buffers) : Indexes a 0 0 (decTemps a) := ⟨rfl,rfl,rfl,rfl,rfl⟩

theorem null_out_refines (mode : Bool) (m : Mem) (cap : Nat) (v : Val) :
    runs (.Callstate (.Internal (codec mode)) [.Vlong 0, word cap, v] .Kstop m)
      (finish (-22) m) := by
  cases mode <;> exact segment_sound (n := 30) rfl

theorem null_name_refines (mode : Bool) (m : Mem) (cap : Nat) (b : Block) (o : Ptrofs)
    (ho : Mem.validPointer m b (Ptrofs.unsigned o) = true) (hc : cap < 2^64) :
    runs (.Callstate (.Internal (codec mode)) [.Vptr b o, word cap, .Vlong 0] .Kstop m)
      (finish (-22) m) := by
  cases mode
  · apply (advance_sound (enter false (.Vptr b o) (.Vlong 0) cap m)).trans
    apply segment_sound (n := 30)
    change segment 30 (.State dec f_upatch_name_from_bpffs.fn_body .Kstop emptyEnv
      (startTemps dec (.Vptr b o) (.Vlong 0) cap) m) = _
    unfold f_upatch_name_from_bpffs
    have hptr := ptr_not m b o ho
    have ht := cap_test m cap hc
    have h1 : (startTemps dec (.Vptr b o) (.Vlong 0) cap).get _out = some (.Vptr b o) := rfl
    have h2 : (startTemps dec (.Vptr b o) (.Vlong 0) cap).get _out_sz = some (word cap) := rfl
    have h3 : (startTemps dec (.Vptr b o) (.Vlong 0) cap).get _name = some (.Vlong 0) := rfl
    by_cases h : cap = 0
    · have hb : decide (cap = 0) = true := decide_eq_true h
      repeat pin_next
      rfl
    · have hb : decide (cap = 0) = false := decide_eq_false h
      repeat pin_next
      rfl
  · apply (advance_sound (enter true (.Vptr b o) (.Vlong 0) cap m)).trans
    apply segment_sound (n := 30)
    change segment 30 (.State enc f_upatch_bpffs_name.fn_body .Kstop emptyEnv
      (startTemps enc (.Vptr b o) (.Vlong 0) cap) m) = _
    unfold f_upatch_bpffs_name
    have hptr := ptr_not m b o ho
    have ht := cap_test m cap hc
    have h1 : (startTemps enc (.Vptr b o) (.Vlong 0) cap).get _out = some (.Vptr b o) := rfl
    have h2 : (startTemps enc (.Vptr b o) (.Vlong 0) cap).get _out_sz = some (word cap) := rfl
    have h3 : (startTemps enc (.Vptr b o) (.Vlong 0) cap).get _name = some (.Vlong 0) := rfl
    by_cases h : cap = 0
    · have hb : decide (cap = 0) = true := decide_eq_true h
      repeat pin_next
      rfl
    · have hb : decide (cap = 0) = false := decide_eq_false h
      repeat pin_next
      rfl

theorem zero_cap_refines (mode : Bool) (m : Mem) (b : Block) (o : Ptrofs) (v : Val)
    (ho : Mem.validPointer m b (Ptrofs.unsigned o) = true) :
    runs (.Callstate (.Internal (codec mode)) [.Vptr b o, word 0, v] .Kstop m)
      (finish (-22) m) := by
  cases mode
  · apply (advance_sound (enter false (.Vptr b o) v 0 m)).trans
    apply segment_sound (n := 30)
    change segment 30 (.State dec f_upatch_name_from_bpffs.fn_body .Kstop emptyEnv
      (startTemps dec (.Vptr b o) v 0) m) = _
    unfold f_upatch_name_from_bpffs
    have hptr := ptr_not m b o ho
    have h1 : (startTemps dec (.Vptr b o) v 0).get _out = some (.Vptr b o) := rfl
    have h2 : (startTemps dec (.Vptr b o) v 0).get _out_sz = some (word 0) := rfl
    repeat pin_next
    rfl
  · apply (advance_sound (enter true (.Vptr b o) v 0 m)).trans
    apply segment_sound (n := 30)
    change segment 30 (.State enc f_upatch_bpffs_name.fn_body .Kstop emptyEnv
      (startTemps enc (.Vptr b o) v 0) m) = _
    unfold f_upatch_bpffs_name
    have hptr := ptr_not m b o ho
    have h1 : (startTemps enc (.Vptr b o) v 0).get _out = some (.Vptr b o) := rfl
    have h2 : (startTemps enc (.Vptr b o) v 0).get _out_sz = some (word 0) := rfl
    repeat pin_next
    rfl

theorem dec_start (m : Mem) (a : Buffers) (hc : a.cap < 2^64) (hp : 0 < a.cap)
    (ho : Mem.validPointer m a.outB (Ptrofs.unsigned a.outOfs) = true)
    (hn : Mem.validPointer m a.inB (Ptrofs.unsigned a.inOfs) = true) :
    runs (source dec a m) (decAt (decTemps a) m) := by
  apply (advance_sound (enter false a.dst a.src a.cap m)).trans
  apply segment_sound (n := 36)
  change segment 36 (.State dec f_upatch_name_from_bpffs.fn_body .Kstop emptyEnv
    (startTemps dec a.dst a.src a.cap) m) = _
  unfold f_upatch_name_from_bpffs
  have hptr := ptr_not m a.outB a.outOfs ho
  have hname := ptr_not m a.inB a.inOfs hn
  have ht := cap_test m a.cap hc
  have h1 : (startTemps dec a.dst a.src a.cap).get _out = some a.dst := rfl
  have h2 : (startTemps dec a.dst a.src a.cap).get _out_sz = some (word a.cap) := rfl
  have h3 : (startTemps dec a.dst a.src a.cap).get _name = some a.src := rfl
  have hb : decide (a.cap = 0) = false := decide_eq_false (by omega)
  repeat pin_next
  rfl

abbrev decBody := unloop decLoop
abbrev decBodyK := Cont.Kloop1 decBody (loopIncr decLoop) decK

theorem dec_into (t : TempEnv) (m : Mem) :
    runs (decAt t m) (state dec decBody decBodyK t m) := advance_sound (n := 1) rfl

theorem dec_empty (m m' : Mem) (a : Buffers) (i j : Nat) (t : TempEnv)
    (h : Indexes a i j t) (hr : readAt m a i 0) (hw : writeAt m m' a j 0) :
    runs (decAt t m) (finish 0 m') := by
  apply (dec_into t m).trans
  apply segment_sound (n := 32)
  change segment 32 (.State dec decBody decBodyK emptyEnv t m) = _
  simp only [decBody, decBodyK, decLoop, decTail, decK, decEnd, dec, f_upatch_name_from_bpffs, sLeft, sRight, unloop, loopIncr]
  have hinput := h.input
  have hindex := h.index
  have houtput := h.output
  have hwrote := h.wrote
  change Mem.load .Mint8unsigned m a.inB (offset a.inOfs i) = some (Val.Vint 0#32) at hr
  change Mem.store .Mint8unsigned m a.outB (offset a.outOfs j) (chr 0) = some m' at hw
  repeat pin_next
  rfl

def plainTemps (t : TempEnv) (i j : Nat) (x : UInt8) : TempEnv :=
  (((((t.set _t'6 (chr x)).set _t'5 (chr x)).set _c (chr x)).set _t'3 (word j)).set
    _j (word (j+1))).set _i (word (i+1))

def tildeTemps (t : TempEnv) (i j : Nat) : TempEnv :=
  (((((((t.set _t'6 (chr 126)).set _t'5 (chr 126)).set _c (chr 126)).set _t'4 (chr 100)
    ).set _i (word (i+1))).set _c (chr 46)).set _t'3 (word j)).set _j (word (j+1))
    |>.set _i (word (i+1+1))

theorem plainIndexes (a : Buffers) (t : TempEnv) (i j : Nat) (x : UInt8) (h : Indexes a i j t) :
    Indexes a (i+1) (j+1) (plainTemps t i j x) := by
  constructor <;> simp (disch := decide) [plainTemps, get_set, ite_eq_right, h.input, h.output, h.cap]

theorem tildeIndexes (a : Buffers) (t : TempEnv) (i j : Nat) (h : Indexes a i j t) :
    Indexes a (i+1+1) (j+1) (tildeTemps t i j) := by
  constructor <;> simp (disch := decide) [tildeTemps, get_set, ite_eq_right, h.input, h.output, h.cap]

theorem dec_plain (m m' : Mem) (a : Buffers) (i j : Nat) (t : TempEnv) (x : UInt8)
    (h : Indexes a i j t) (hcap : a.cap < 2^64) (hj : j+1 < 2^64)
    (hx : x ≠ 0) (ht : x ≠ 126)
    (hr : readAt m a i x)
    (hw : j+1 < a.cap → writeAt m m' a j x) :
    runs (decAt t m) (if a.cap ≤ j+1 then finish (-36) m else decAt (plainTemps t i j x) m') := by
  apply (dec_into t m).trans
  apply segment_sound (n := 50)
  change segment 50 (.State dec decBody decBodyK emptyEnv t m) = _
  simp only [decBody, decBodyK, decLoop, decTail, decK, decEnd, dec, f_upatch_name_from_bpffs, sLeft, sRight, unloop, loopIncr]
  have hinput := h.input
  have hindex := h.index
  have houtput := h.output
  have hwrote := h.wrote
  have hcaps := h.cap
  have htest := word_ge m (j+1) a.cap hj hcap
  change Mem.load .Mint8unsigned m a.inB (offset a.inOfs i) = some (chr x) at hr
  have hnz : (x != 0) = true := by simp [bne, hx]
  have hnt : (x == 126) = false := beq_eq_false_iff_ne.mpr ht
  by_cases hb : a.cap ≤ j+1
  · rw [ite_eq_left hb]
    have hbt := decide_eq_true hb
    repeat pin_next
    rfl
  · rw [ite_eq_right hb]
    have hbt := decide_eq_false hb
    have hwrite : Mem.store .Mint8unsigned m a.outB (offset a.outOfs j) (chr x) = some m' :=
      hw (by omega)
    repeat pin_next
    rfl

theorem dec_bad_tilde (m : Mem) (a : Buffers) (i j : Nat) (t : TempEnv) (x : UInt8)
    (h : Indexes a i j t) (hx : x ≠ 100)
    (hr : readAt m a i 126) (hr' : readAt m a (i+1) x) :
    runs (decAt t m) (finish (-22) m) := by
  apply (dec_into t m).trans
  apply segment_sound (n := 50)
  change segment 50 (.State dec decBody decBodyK emptyEnv t m) = _
  simp only [decBody, decBodyK, decLoop, decTail, decK, decEnd, dec, f_upatch_name_from_bpffs, sLeft, sRight, unloop, loopIncr]
  have hinput := h.input
  have hindex := h.index
  change Mem.load .Mint8unsigned m a.inB (offset a.inOfs i) = some (chr 126) at hr
  change Mem.load .Mint8unsigned m a.inB (offset a.inOfs (i+1)) = some (chr x) at hr'
  have hd : (x != 100) = true := by simp [bne, hx]
  repeat pin_next
  rfl

theorem dec_good_tilde (m m' : Mem) (a : Buffers) (i j : Nat) (t : TempEnv)
    (h : Indexes a i j t) (hcap : a.cap < 2^64) (hj : j+1 < 2^64)
    (hr : readAt m a i 126) (hr' : readAt m a (i+1) 100)
    (hw : j+1 < a.cap → writeAt m m' a j 46) :
    runs (decAt t m) (if a.cap ≤ j+1 then finish (-36) m else decAt (tildeTemps t i j) m') := by
  apply (dec_into t m).trans
  apply segment_sound (n := 60)
  change segment 60 (.State dec decBody decBodyK emptyEnv t m) = _
  simp only [decBody, decBodyK, decLoop, decTail, decK, decEnd, dec, f_upatch_name_from_bpffs, sLeft, sRight, unloop, loopIncr]
  have hinput := h.input
  have hindex := h.index
  have houtput := h.output
  have hwrote := h.wrote
  have hcaps := h.cap
  have htest := word_ge m (j+1) a.cap hj hcap
  change Mem.load .Mint8unsigned m a.inB (offset a.inOfs i) = some (chr 126) at hr
  change Mem.load .Mint8unsigned m a.inB (offset a.inOfs (i+1)) = some (chr 100) at hr'
  by_cases hb : a.cap ≤ j+1
  · rw [ite_eq_left hb]
    have hbt := decide_eq_true hb
    repeat pin_next
    rfl
  · rw [ite_eq_right hb]
    have hbt := decide_eq_false hb
    have hwrite : Mem.store .Mint8unsigned m a.outB (offset a.outOfs j) (chr 46) = some m' :=
      hw (by omega)
    repeat pin_next
    rfl

end PinRefinement
