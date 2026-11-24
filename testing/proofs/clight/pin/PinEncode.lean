-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import PinEncodeExec
import PinDecode

open CC ShirudoClight Pin_codec
open CC.Integers (Ptrofs)
open Shirudo.PinName
namespace PinRefinement

set_option maxRecDepth 8192
set_option maxHeartbeats 4000000

theorem encode_loop (a : Buffers) (n : Nat) (lim : Limits a n)
    (capacity : n*2+1 ≤ a.cap) (m₀ m : Mem) (t : TempEnv)
    (i : Nat) (pre : List Nat) (xs : List UInt8)
    (il : i+xs.length = n) (pl : pre.length ≤ 2*i)
    (ht : Indexes a i pre.length t) (hl : t.get _len = some (word n))
    (hs : Input m a i xs) (hw : Writable m a) (im : Image m₀ m a pre) :
    ∃ mf, runs (encAt t m) (finish 0 mf) ∧ Writable mf a ∧
      (pre ++ encode (xs.map UInt8.toNat) ++ [0]).length ≤ a.cap ∧
      Image m₀ mf a (pre ++ encode (xs.map UInt8.toNat) ++ [0]) := by
  have hn : n < 2^64 := by have := lim.cap; omega
  induction xs generalizing m t i pre with
  | nil =>
    have he : i = n := by simpa only [List.length_nil, Nat.add_zero] using il
    subst i
    have hj : pre.length < a.cap := by omega
    obtain ⟨mf, put⟩ := write_exists hw pre.length hj 0
    have wr := Image.add im (by have := lim.out; omega) put
    refine ⟨mf, enc_empty m mf a n pre.length t ht hl hn put, write_preserves_writable hw put, ?_, ?_⟩
    · simp only [List.map_nil, encode, List.flatMap_nil, List.append_nil,
        List.length_append, List.length_cons, List.length_nil, Nat.zero_add]
      omega
    · simpa only [List.map_nil, encode, List.flatMap_nil, List.append_nil,
        show (0 : UInt8).toNat = 0 from rfl] using wr
  | cons x xs ih =>
    have il' : i+1+xs.length = n := by simp only [List.length_cons] at il; omega
    have hi : i < n := by omega
    have hread := input_head hs
    have htail := input_tail hs
    have hj : pre.length < a.cap := by omega
    rw [List.map_cons, encode_cons]
    by_cases hx : x = 46
    · subst x
      have hj' : pre.length+1 < a.cap := by omega
      obtain ⟨m₁, put₁⟩ := write_exists hw pre.length hj 126
      have hw₁ := write_preserves_writable hw put₁
      obtain ⟨m₂, put₂⟩ := write_exists hw₁ (pre.length+1) hj' 100
      have hw₂ := write_preserves_writable hw₁ put₂
      have sr₁ := write_preserves_input lim (by omega : i+1+xs.length ≤ n) htail hj put₁
      have sr₂ := write_preserves_input lim (by omega : i+1+xs.length ≤ n) sr₁ hj' put₂
      have wi₁ := Image.add im (by have := lim.out; omega) put₁
      have wlen : (pre ++ [(126 : UInt8).toNat]).length = pre.length+1 := by simp
      have put₂' : writeAt m₁ m₂ a (pre ++ [(126 : UInt8).toNat]).length 100 := by
        rw [wlen]; exact put₂
      have wi₂ := Image.add wi₁ (by rw [wlen]; have := lim.out; omega) put₂'
      have prLen : (pre ++ [126,100]).length = pre.length+1+1 := by simp
      have index : Indexes a (i+1) (pre ++ [126,100]).length (encDotTemps t i pre.length) := by
        rw [prLen]
        exact encDotIndexes a t i pre.length ht
      have img : Image m₀ m₂ a (pre ++ [126,100]) := by
        simpa only [List.append_assoc, List.singleton_append,
          show (126 : UInt8).toNat = 126 from rfl, show (100 : UInt8).toNat = 100 from rfl] using wi₂
      have step := enc_dot m m₁ m₂ a i pre.length n t ht hl hi hn hread put₁ put₂
      obtain ⟨mf, rr, hwm, sz, him⟩ := ih m₂ (encDotTemps t i pre.length) (i+1) (pre ++ [126,100])
        il' (by omega) index ((encDotLen t i pre.length).trans hl) sr₂ hw₂ img
      refine ⟨mf, step.trans rr, hwm, ?_, ?_⟩
      · simpa only [show encodeByte ((46 : UInt8).toNat) = [126,100] from rfl,
          List.append_assoc] using sz
      · simpa only [show encodeByte ((46 : UInt8).toNat) = [126,100] from rfl,
          List.append_assoc] using him
    · obtain ⟨m', put⟩ := write_exists hw pre.length hj x
      have sr := write_preserves_input lim (by omega : i+1+xs.length ≤ n) htail hj put
      have wnext := write_preserves_writable hw put
      have img := Image.add im (by have := lim.out; omega) put
      have ht' : Indexes a (i+1) (pre ++ [x.toNat]).length (encPlainTemps t i pre.length x) := by
        simpa only [List.length_append, List.length_cons, List.length_nil, Nat.zero_add] using
          encPlainIndexes a t i pre.length x ht
      have step := enc_plain m m' a i pre.length n t x ht hl hi hn hx hread put
      obtain ⟨mf, rr, hwm, sz, him⟩ := ih m' (encPlainTemps t i pre.length x) (i+1) (pre ++ [x.toNat])
        il' (by simp; omega) ht' ((encPlainLen t i pre.length x).trans hl) sr wnext img
      have plain : x.toNat ≠ dot := fun q => hx (by
        have h := congrArg UInt8.ofNat q
        simpa only [UInt8.ofNat_toNat, show UInt8.ofNat dot = 46 from rfl] using h)
      refine ⟨mf, step.trans rr, hwm, ?_, ?_⟩
      · simpa only [encodeByte, ite_eq_right plain, List.append_assoc] using sz
      · simpa only [encodeByte, ite_eq_right plain, List.append_assoc] using him

/-- The length call returns the number of bytes before the first NUL.
    The model call leaves memory unchanged and emits an empty trace. -/
def StrlenContract : Prop :=
  ∀ (m : Mem) (a : Buffers) (xs : List UInt8), CStringAt m a.inB (Ptrofs.unsigned a.inOfs) xs →
    externalCall lenExt ge.genv_genv.toSenv [a.src] m E0 (word xs.length) m

theorem encode_refines (lengthCall : StrlenContract) (a : Buffers) (m : Mem) (xs : List UInt8)
    (lim : Limits a xs.length) (hp : 0 < a.cap) (hn : xs.length*2+1 < 2^64)
    (ins : CStringAt m a.inB (Ptrofs.unsigned a.inOfs) xs) (writable : Writable m a) :
    match bpffsName a.cap (xs.map UInt8.toNat) with
    | .error e => runs (source enc a m) (finish (errorCode e) m)
    | .ok out => ∃ mf, runs (source enc a m) (finish 0 mf) ∧
      Mem.loadbytes mf a.outB (Ptrofs.unsigned a.outOfs) ((out ++ [0]).length : Int) =
        some (memBytes ((out ++ [0]).map UInt8.ofNat)) ∧ Image m mf a (out ++ [0]) := by
  have entry := enc_start m a lim.cap hp (output_valid writable hp)
    (by simpa only [Int.ofNat_zero, Int.add_zero] using cstring_valid_pointer ins 0 (Nat.zero_le _))
  have lenStep : runs (.Callstate lenDef [a.src] (lenCont a) m)
      (.Returnstate (word xs.length) (lenCont a) m) :=
    Steps.one (Step.external_function _ _ _ _ _ _ _ _ _ _ (lengthCall m a xs ins))
  have resume := enc_resume m a xs.length lim.cap hn
  unfold bpffsName
  simp only [List.length_map, ite_eq_right (show a.cap ≠ 0 by omega)]
  by_cases hc : a.cap < xs.length*2+1
  · rw [ite_eq_left hc] at resume
    simp only [ite_eq_left hc, gt_iff_lt, errorCode]
    exact entry.trans (lenStep.trans resume)
  · rw [ite_eq_right hc] at resume
    simp only [ite_eq_right hc, gt_iff_lt]
    obtain ⟨mf, complete, hw, sz, img⟩ := encode_loop a xs.length lim (by omega) m m
      (encTemps a xs.length) 0 [] xs (by simp) (by simp) (encTemps_indexes a xs.length)
      rfl (input_start lim ins) writable (Image.empty m a)
    simp only [List.nil_append] at sz img
    exact ⟨mf, entry.trans (lenStep.trans (resume.trans complete)), Image.readback img lim.out hw sz, img⟩

#print axioms encode_refines
end PinRefinement
