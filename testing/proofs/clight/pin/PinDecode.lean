-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import PinMemory

open CC ShirudoClight Pin_codec
open CC.Integers (Ptrofs)
open Shirudo.PinName
namespace PinRefinement

set_option maxRecDepth 8192
set_option maxHeartbeats 4000000

def errorCode : Err → Integers.Int | .inval => -22 | .nameTooLong => -36

def DecodeRun (a : Buffers) (m₀ m : Mem) (t : TempEnv) (pre : List Nat) :
    Except Err (List Nat) → Prop
  | .error e => ∃ mf, runs (decAt t m) (finish (errorCode e) mf)
  | .ok out => ∃ mf, runs (decAt t m) (finish 0 mf) ∧
      Writable mf a ∧ (pre ++ out ++ [0]).length ≤ a.cap ∧ Image m₀ mf a (pre ++ out ++ [0])

theorem DecodeRun.prepend {a : Buffers} {m₀ m m' : Mem} {t t' : TempEnv} {pre : List Nat}
    (x : Nat) (r : Except Err (List Nat))
    (s : runs (decAt t m) (decAt t' m'))
    (step : DecodeRun a m₀ m' t' (pre ++ [x]) r) :
    DecodeRun a m₀ m t pre (r.map (x :: ·)) := by
  cases r with
  | error e =>
    obtain ⟨mf, rr⟩ := step
    exact ⟨mf, s.trans rr⟩
  | ok out =>
    obtain ⟨mf, rr, hw, hl, him⟩ := step
    refine ⟨mf, s.trans rr, hw, ?_, ?_⟩
    · simpa only [List.append_assoc, List.singleton_append] using hl
    · simpa only [List.append_assoc, List.singleton_append] using him

theorem decode_loop (a : Buffers) (n : Nat) (lim : Limits a n) (m₀ m : Mem) (t : TempEnv)
    (i : Nat) (pre : List Nat) (xs : List UInt8)
    (il : i+xs.length ≤ n) (jl : pre.length < a.cap)
    (ht : Indexes a i pre.length t)
    (hs : Input m a i xs) (hw : Writable m a) (im : Image m₀ m a pre) :
    DecodeRun a m₀ m t pre (fromLoop a.cap pre.length (xs.map UInt8.toNat)) := by
  cases tree : xs with
  | nil =>
    rw [tree] at hs
    obtain ⟨mf, put⟩ := write_exists hw pre.length jl 0
    have wr := Image.add im (by have := lim.out; omega) put
    change DecodeRun a m₀ m t pre (.ok [])
    refine ⟨mf, dec_empty m mf a i pre.length t ht (input_empty hs) put,
      write_preserves_writable hw put, ?_, ?_⟩
    · simp only [List.append_nil, List.length_append, List.length_cons, List.length_nil, Nat.zero_add]
      omega
    · simpa only [List.append_nil, show (0 : UInt8).toNat = 0 from rfl] using wr
  | cons x xs =>
    rw [tree] at hs il
    have hx : x ≠ 0 := fun e => hs.1 (e ▸ List.mem_cons_self)
    have jfin : pre.length+1 < 2^64 := by have := lim.cap; omega
    have hr := input_head hs
    have hs' := input_tail hs
    have hil : i+1+xs.length ≤ n := by simp only [List.length_cons] at il; omega
    by_cases esc : x = 126
    · subst x
      cases tail : xs with
      | nil =>
        rw [tail] at hs'
        have mod : fromLoop a.cap pre.length (([126] : List UInt8).map UInt8.toNat) = .error .inval := rfl
        rw [mod]
        exact ⟨m, dec_bad_tilde m a i pre.length t 0 ht (by decide) hr (input_empty hs')⟩
      | cons y ys =>
        rw [tail] at hs' hil
        have hr' := input_head hs'
        by_cases letter : y = 100
        · subst y
          by_cases full : a.cap ≤ pre.length+1
          · have mod : fromLoop a.cap pre.length ((126::100::ys).map UInt8.toNat) = .error .nameTooLong := by
              rw [List.map_cons, List.map_cons, fromLoop.eq_def]
              simp only [tilde, letterD, show (126 : UInt8).toNat = 126 from rfl,
                show (100 : UInt8).toNat = 100 from rfl, ite_true, ite_eq_left full]
            rw [mod]
            exact ⟨m, by simpa only [ite_eq_left full, errorCode] using
              (dec_good_tilde m m a i pre.length t ht lim.cap jfin hr hr' (by omega))⟩
          · have enough : pre.length+1 < a.cap := by omega
            obtain ⟨m', put⟩ := write_exists hw pre.length jl 46
            have part := dec_good_tilde m m' a i pre.length t ht lim.cap jfin hr hr' (fun _ => put)
            rw [ite_eq_right full] at part
            have hi' : i+1+1+ys.length ≤ n := by simp only [List.length_cons] at hil; omega
            have inp := write_preserves_input lim hi' (input_tail hs') jl put
            have jw : (pre ++ [46]).length = pre.length+1 := by simp
            have idx : Indexes a (i+1+1) (pre ++ [46]).length (tildeTemps t i pre.length) := by
              rw [jw]
              exact tildeIndexes a t i pre.length ht
            have next := decode_loop a n lim m₀ m' (tildeTemps t i pre.length) (i+1+1) (pre ++ [46]) ys
              hi' (by omega) idx inp (write_preserves_writable hw put)
              (by simpa only [show (46 : UInt8).toNat = 46 from rfl] using Image.add im (by have := lim.out; omega) put)
            rw [jw] at next
            have mod : fromLoop a.cap pre.length ((126::100::ys).map UInt8.toNat) =
                (fromLoop a.cap (pre.length+1) (ys.map UInt8.toNat)).map (46 :: ·) := by
              rw [List.map_cons, List.map_cons, fromLoop.eq_def]
              simp only [tilde, letterD, dot, show (126 : UInt8).toNat = 126 from rfl,
                show (100 : UInt8).toNat = 100 from rfl, ite_true, ite_eq_right full]
            rw [mod]
            exact DecodeRun.prepend 46 _ part next
        · have bad : y.toNat ≠ letterD := fun h => letter (by
              have := congrArg UInt8.ofNat h
              simpa only [UInt8.ofNat_toNat, show UInt8.ofNat letterD = 100 from rfl] using this)
          have mod : fromLoop a.cap pre.length ((126::y::ys).map UInt8.toNat) = .error .inval := by
            rw [List.map_cons, List.map_cons, fromLoop.eq_def]
            simp only [show (126 : UInt8).toNat = tilde from rfl, ite_true, ite_eq_right bad]
          rw [mod]
          exact ⟨m, dec_bad_tilde m a i pre.length t y ht letter hr hr'⟩
    · have plain : x.toNat ≠ tilde := fun h => esc (by
          have := congrArg UInt8.ofNat h
          simpa only [UInt8.ofNat_toNat, show UInt8.ofNat tilde = 126 from rfl] using this)
      by_cases full : a.cap ≤ pre.length+1
      · have mod : fromLoop a.cap pre.length ((x::xs).map UInt8.toNat) = .error .nameTooLong := by
          rw [List.map_cons, fromLoop.eq_def]
          simp only [ite_eq_right plain, ite_eq_left full]
        rw [mod]
        exact ⟨m, by simpa only [ite_eq_left full, errorCode] using
          (dec_plain m m a i pre.length t x ht lim.cap jfin hx esc hr (by omega))⟩
      · obtain ⟨m', put⟩ := write_exists hw pre.length jl x
        have part := dec_plain m m' a i pre.length t x ht lim.cap jfin hx esc hr (fun _ => put)
        rw [ite_eq_right full] at part
        have inp := write_preserves_input lim hil hs' jl put
        have jw : (pre ++ [x.toNat]).length = pre.length+1 := by simp
        have idx : Indexes a (i+1) (pre ++ [x.toNat]).length (plainTemps t i pre.length x) := by
          rw [jw]
          exact plainIndexes a t i pre.length x ht
        have next := decode_loop a n lim m₀ m' (plainTemps t i pre.length x) (i+1) (pre ++ [x.toNat]) xs
          hil (by omega) idx inp (write_preserves_writable hw put) (Image.add im (by have := lim.out; omega) put)
        rw [jw] at next
        have mod : fromLoop a.cap pre.length ((x::xs).map UInt8.toNat) =
            (fromLoop a.cap (pre.length+1) (xs.map UInt8.toNat)).map (x.toNat :: ·) := by
          rw [List.map_cons, fromLoop.eq_def]
          simp only [ite_eq_right plain, ite_eq_right full]
        rw [mod]
        exact DecodeRun.prepend x.toNat _ part next
termination_by xs.length
decreasing_by all_goals simp_wf; simp_all only [List.length_cons]; omega

theorem decode_refines (a : Buffers) (m : Mem) (xs : List UInt8)
    (lim : Limits a xs.length) (hp : 0 < a.cap)
    (ins : CStringAt m a.inB (Ptrofs.unsigned a.inOfs) xs) (writable : Writable m a) :
    let result := nameFromBpffs a.cap (xs.map UInt8.toNat)
    match result with
    | .error e => ∃ mf, runs (source dec a m) (finish (errorCode e) mf)
    | .ok out => ∃ mf, runs (source dec a m) (finish 0 mf) ∧
      Mem.loadbytes mf a.outB (Ptrofs.unsigned a.outOfs) ((out ++ [0]).length : Int) =
        some (memBytes ((out ++ [0]).map UInt8.ofNat)) ∧ Image m mf a (out ++ [0]) := by
  dsimp [nameFromBpffs]
  rw [ite_eq_right (show a.cap ≠ 0 by omega)]
  have hstart := dec_start m a lim.cap hp (output_valid writable hp)
    (by simpa only [Int.ofNat_zero, Int.add_zero] using cstring_valid_pointer ins 0 (Nat.zero_le _))
  have hh := decode_loop a xs.length lim m m (decTemps a) 0 [] xs (by simp)
    hp (decTemps_indexes a) (input_start lim ins) writable (Image.empty m a)
  simp only [List.length_nil] at hh
  cases result : fromLoop a.cap 0 (xs.map UInt8.toNat) with
  | error e =>
    rw [result] at hh
    obtain ⟨mf, hrun⟩ := hh
    exact ⟨mf, hstart.trans hrun⟩
  | ok out =>
    rw [result] at hh
    obtain ⟨mf, hrun, hw, hl, ha⟩ := hh
    exact ⟨mf, hstart.trans hrun, Image.readback ha lim.out hw hl, ha⟩

#print axioms decode_refines
end PinRefinement
