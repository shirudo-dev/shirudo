-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import ReplaySupport

open CC Attest_replay ShirudoClight Shirudo.AttestReplay
open CC.Integers (Ptrofs)
open Shirudo.Events (Digest)

namespace AttestReplayProof

set_option maxRecDepth 32768
set_option maxHeartbeats 5000000

private abbrev f := f_verify_state
private abbrev afterExpect := rhs f.fn_body
private abbrev afterRep := rhs afterExpect
private abbrev afterParse := rhs afterRep
private abbrev initCheck := lhs afterParse
private abbrev initGuard := rhs initCheck
private abbrev policy := rhs afterParse
private abbrev fmt := ___stringlit_4

private abbrev S (s : Stmt) (k : Cont) (e : Env) (t : TempEnv) (m : Mem) :=
  State.State f s k e t m

private abbrev start (m : Mem) (b : Block) (o : Ptrofs) :=
  State.Callstate (.Internal f) [.Vptr b o] .Kstop m

private abbrev temp (v : Val) := (createUndefTemps f.fn_temps).set _v v

private abbrev initTemps (v rep p ex : Val) (guard : Bool) :=
  (((temp v).set _expect ex).set _rep rep |>.set _p p).set _t'16 (Val.ofBool guard)

structure InitInputs (m : Mem) (v p ex : Block) (vo po eo : Ptrofs)
    (st : St) (haveInit : Bool) (expected : Digest) (failed : BitVec 32) : Prop where
  verifyFresh : v ≠ m.nextblock
  expectFresh : ex ≠ m.nextblock
  parse : load m .Mint64 v (off vo 40) = some (.Vptr p po)
  expect : load m .Mint64 v (off vo 32) = some (.Vptr ex eo)
  guard : load m .Mbool ex (off eo 84) = some (Val.ofBool haveInit)
  readDigests : haveInit = true →
    digestAt m p (off (off po 23584) 400) st.initDigest ∧
    digestAt m ex (off eo 85) expected
  failedCount : haveInit = true → failedAt m v vo failed

private theorem initPrefix (m : Mem) (v p ex : Block) (vo po eo : Ptrofs)
    (st : St) (haveInit : Bool) (expected : Digest) (failed : BitVec 32)
    (inputs : InitInputs m v p ex vo po eo st haveInit expected failed) :
    let e := byteStack _predicted m.nextblock
    let t := initTemps (.Vptr v vo) (ptr v vo 0) (.Vptr p po) (.Vptr ex eo) haveInit
    Run (start m v vo) (S initGuard (.Kseq policy .Kstop) e t (newStack m)) := by
  let e := byteStack _predicted m.nextblock
  let a := newStack m
  let t0 := temp (.Vptr v vo)
  let t1 := t0.set _expect (.Vptr ex eo)
  let t2 := t1.set _rep (ptr v vo 0)
  let t3 := t2.set _p (.Vptr p po)
  let t4 := initTemps (.Vptr v vo) (ptr v vo 0) (.Vptr p po) (.Vptr ex eo) haveInit
  let k0 := Cont.Kseq afterExpect .Kstop
  let k1 := Cont.Kseq afterParse .Kstop
  let k2 := Cont.Kseq policy .Kstop
  have h0 : advance ge 2 (start m v vo) = some (S (lhs f.fn_body) k0 e t0 a) := rfl
  have readEx : load a .Mint64 v (off vo 32) = some (.Vptr ex eo) :=
    (loadStack m _ _ _ inputs.verifyFresh).trans inputs.expect
  have h1 : advance ge 6 (S (lhs f.fn_body) k0 e t0 a) =
      some (S (lhs afterRep) k1 e t2 a) := by
    have step : doStep ge (S (lhs f.fn_body) k0 e t0 a) =
        some (E0, S .Sskip k0 e t1 a) := by
      change (match load a .Mint64 v (off vo 32) with
        | some x => some (E0, S .Sskip k0 e (t0.set _expect x) a)
        | none => none) = _
      rw [readEx]
    simp only [advance, step]
    rfl
  have readP : load a .Mint64 v (off vo 40) = some (.Vptr p po) :=
    (loadStack m _ _ _ inputs.verifyFresh).trans inputs.parse
  have h2 : advance ge 4 (S (lhs afterRep) k1 e t2 a) =
      some (S (lhs initCheck) (.Kseq initGuard k2) e t3 a) := by
    have step : doStep ge (S (lhs afterRep) k1 e t2 a) =
        some (E0, S .Sskip k1 e t3 a) := by
      change (match load a .Mint64 v (off vo 40) with
        | some x => some (E0, S .Sskip k1 e (t2.set _p x) a)
        | none => none) = _
      rw [readP]
    simp only [advance, step]
    rfl
  have readGuard : load a .Mbool ex (off eo 84) = some (Val.ofBool haveInit) :=
    (loadStack m _ _ _ inputs.expectFresh).trans inputs.guard
  have h3 : advance ge 2 (S (lhs initCheck) (.Kseq initGuard k2) e t3 a) =
      some (S initGuard k2 e t4 a) := by
    have step : doStep ge (S (lhs initCheck) (.Kseq initGuard k2) e t3 a) =
        some (E0, S .Sskip (.Kseq initGuard k2) e t4 a) := by
      change (match load a .Mbool ex (off eo 84) with
        | some x => some (E0, S .Sskip (.Kseq initGuard k2) e (t3.set _t'16 x) a)
        | none => none) = _
      rw [readGuard]
    simp only [advance, step]
    rfl
  exact (advance_sound h0).trans ((advance_sound h1).trans
    ((advance_sound h2).trans (advance_sound h3)))

/-- Execute the first branch of the exported verify_state, stopping at
the statement that starts the expected-chain and runtime policy. The
init comparison and its report run exactly when have_init is true. -/
theorem verifyInitDigestRefines (m : Mem) (v p ex : Block) (vo po eo : Ptrofs)
    (st : St) (haveInit : Bool) (expected : Digest) (failed : BitVec 32)
    (inputs : InitInputs m v p ex vo po eo st haveInit expected failed)
    (bound : failed.toInt < 2147483647) (compare : CompareContract)
    (report : ReportContract statusExt fmt []) :
    let e := byteStack _predicted m.nextblock
    let a := newStack m
    let t := initTemps (.Vptr v vo) (ptr v vo 0) (.Vptr p po) (.Vptr ex eo) haveInit
    let ok := digestEq st.initDigest expected
    if haveInit then
      ∃ after,
        (ok = true ↔ st.initDigest = expected) ∧
        Run (start m v vo)
          (.Callstate statusFd (reportArgs v vo ok fmt [])
            (.Kcall none f e (t.set _t'1 (Val.ofBool (!ok))) (.Kseq policy .Kstop)) a) ∧
        Run (.Callstate statusFd (reportArgs v vo ok fmt [])
            (.Kcall none f e (t.set _t'1 (Val.ofBool (!ok))) (.Kseq policy .Kstop)) a)
          (S policy .Kstop e (t.set _t'1 (Val.ofBool (!ok))) after) ∧
        failedAt after v vo (failures failed ok)
    else
      Run (start m v vo) (S policy .Kstop e t a) := by
  have prefixRun := initPrefix m v p ex vo po eo st haveInit expected failed inputs
  cases haveInit with
  | false =>
    exact prefixRun.trans (advance_sound (n := 2) rfl)
  | true =>
    let e := byteStack _predicted m.nextblock
    let a := newStack m
    let t := initTemps (.Vptr v vo) (ptr v vo 0) (.Vptr p po) (.Vptr ex eo) true
    let ok := digestEq st.initDigest expected
    let k := Cont.Kseq policy .Kstop
    let kc := Cont.Kcall (some _t'1) f e t (.Kseq (rhs (yes initGuard)) k)
    let kr := Cont.Kcall none f e (t.set _t'1 (Val.ofBool (!ok))) k
    have hcall : advance ge 3 (S initGuard k e t a) = some
        (.Callstate cmpFd [ptr p (off po 23584) 400, ptr ex eo 85, .Vlong 32] kc a) := rfl
    obtain ⟨parsed, wanted⟩ := inputs.readDigests rfl
    have hfresh := existing_block_of_load parsed (by decide)
    have hap : digestAt a p (off (off po 23584) 400) st.initDigest :=
      (loadbytes_alloc_other m 0 32 _ _ _ hfresh).trans parsed
    have hae : digestAt a ex (off eo 85) expected :=
      (loadbytes_alloc_other m 0 32 _ _ _ inputs.expectFresh).trans wanted
    have hcmp := compareStep a kc p ex _ _ st.initDigest expected compare hap hae
    have hreport : advance ge 3 (.Returnstate (Val.ofBool (!ok)) kc a) =
        some (.Callstate statusFd (reportArgs v vo ok fmt []) kr a) := by
      change advance ge 3 (.Returnstate (Val.ofBool (!ok)) kc a) = some
        (.Callstate statusFd (reportArgs v vo ok fmt [])
          (.Kcall none f e (t.set _t'1 (Val.ofBool (!ok))) k) a)
      cases ok <;> rfl
    have failedStack : failedAt a v vo failed :=
      (loadStack m _ _ _ inputs.verifyFresh).trans (inputs.failedCount rfl)
    obtain ⟨after, wrote, counted, _⟩ := report a v vo ok failed failedStack bound
    have next : advance ge 2 (.Returnstate .Vundef kr after) =
        some (S policy .Kstop e (t.set _t'1 (Val.ofBool (!ok))) after) := rfl
    exact ⟨after, digestEq_iff _ _,
      prefixRun.trans ((advance_sound hcall).trans (hcmp.trans (advance_sound hreport))),
      (reportStep statusExt _ _ _ _ _ wrote).trans (advance_sound next), counted⟩

#print axioms verifyInitDigestRefines

end AttestReplayProof
