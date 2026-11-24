-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import attest_record
import CStringSupport
import Shirudo.AttestReplay

open CC ShirudoClight Attest_record
open CC.Integers (Ptrofs)

namespace RecordCapacity

private abbrev ge := prog.globalenv
private abbrev f := f_on_record
private abbrev parseTy := Ty.Tstruct _parse noattr

private def left : Stmt → Stmt
  | .Ssequence s _ => s
  | _ => .Sskip

private def right : Stmt → Stmt
  | .Ssequence _ s => s
  | _ => .Sskip

private abbrev gate := right (left (right f.fn_body))
private abbrev rest := right (right f.fn_body)
private abbrev countExpr := Expr.Efield (.Ederef (.Etempvar _p (tptr parseTy)) parseTy) _n_recs tulong
private abbrev readStmt := Stmt.Sset _t'77 countExpr

private abbrev allocate (m : Mem) := doAllocVariables ge.genv_cenv emptyEnv m f.fn_vars
private def temps (p : Val) : TempEnv := ((createUndefTemps f.fn_temps).set _ctx p).set _p p

private def countOffset : Int :=
  match PTree.get _parse ge.genv_cenv with
  | none => 0
  | some co =>
    match fieldOffset ge.genv_cenv _n_recs co.co_members with
    | .Error _ => 0
    | .OK (off, _) => off

set_option maxRecDepth 8192
set_option maxHeartbeats 2000000

private theorem prefixExec (m : Mem) (b : Block) (ofs : Ptrofs) :
    advance ge 6 (.Callstate (.Internal f) [.Vptr b ofs] .Kstop m) =
      some (.State f readStmt (.Kseq gate (.Kseq rest .Kstop)) (allocate m).1
        (temps (.Vptr b ofs)) (allocate m).2) := by
  rfl

private abbrev word (n : Nat) : Integers.Int64 := Integers.Int64.repr (n : Int)
private abbrev v64 (n : Nat) := Val.Vlong (word n)

private theorem count_read (m : Mem) (e : Env) (b : Block) (ofs : Ptrofs)
    (n : Nat) (h : Mem.loadv .Mint64 m (.Vptr b (Ptrofs.add ofs (Ptrofs.repr countOffset))) =
      some (v64 n)) :
    doEvalExpr ge e (temps (.Vptr b ofs)) m countExpr = some (v64 n) := by
  exact h

private theorem too_many (m mf : Mem) (e : Env) (t : TempEnv) (n : Nat)
    (hRead : t.get _t'77 = some (v64 n)) (hn : n < 2^64)
    (hCap : Shirudo.AttestReplay.recordsMax ≤ n)
    (hfree : Mem.freeList m (blocksOfEnv ge.genv_cenv e) = some mf) :
    Steps (SStep ge (FunctionEntry2 ge))
      (.State f gate (.Kseq rest .Kstop) e t m)
      (.Returnstate (.Vint (-7)) .Kstop mf) := by
  let cond := Expr.Ebinop .Oge (.Etempvar _t'77 tulong) (.Econst_int (Integers.Int.repr 4096) tint) tint
  let err := Stmt.Sreturn (some (.Eunop .Oneg (.Econst_int (Integers.Int.repr 7) tint) tint))
  let k := Cont.Kseq rest .Kstop
  have reprLess : ((word n).ult 4096) = false := by
    have hw : (word n).toNat = n := by
      simpa [Integers.Int64.repr, Integers.MI.repr, BitVec.toNat_ofInt] using Nat.mod_eq_of_lt hn
    have h : ¬n < 4096 := Nat.not_lt_of_ge hCap
    simp [BitVec.ult, hw, h]
  have hc : doEvalExpr ge e t m cond = some (Val.ofBool true) := by
    have get : doEvalExpr ge e t m (.Etempvar _t'77 tulong) = some (v64 n) := hRead
    rw [doEvalExpr, get]
    change some (Val.ofBool (!(word n).ult 4096)) = _
    rw [reprLess]
    rfl
  have choose : doStep ge (.State f gate k e t m) =
      some (E0, .State f err k e t m) := by
    change doStep ge (.State f (.Sifthenelse cond err .Sskip) k e t m) = _
    rw [doStep, hc]
    rfl
  have ret : doStep ge (.State f err k e t m) =
      some (E0, .Returnstate (.Vint (-7)) .Kstop mf) := by
    have he : doEvalExpr ge e t m (.Eunop .Oneg (.Econst_int (Integers.Int.repr 7) tint) tint) =
        some (.Vint (-7)) := rfl
    change doStep ge (.State f (.Sreturn (some
      (.Eunop .Oneg (.Econst_int (Integers.Int.repr 7) tint) tint))) k e t m) = _
    rw [doStep, he]
    have cast : Cop.semCast (.Vint (-7)) tint f.fn_return m = some (.Vint (-7)) := rfl
    simp only [typeof, cast, hfree]
    rfl
  exact Steps.step _ _ _ (doStep_sound _ _ _ _ choose)
    (Steps.one (doStep_sound _ _ _ _ ret))

/-- The record cap checked at entry to the C callback is the first
rejection in the existing replay model. No record field is parsed. -/
theorem capacity_refines (sha : List UInt8 → Shirudo.Events.Digest)
    (st : Shirudo.AttestReplay.St) (record : Shirudo.AttestReplay.Rec)
    (m mf : Mem) (b : Block) (ofs : Ptrofs)
    (hMax : Shirudo.AttestReplay.recordsMax ≤ st.recs.length) (hLen : st.recs.length < 2^64)
    (hRead : Mem.loadv .Mint64 (allocate m).2
      (.Vptr b (Ptrofs.add ofs (Ptrofs.repr countOffset))) = some (v64 st.recs.length))
    (hFree : Mem.freeList (allocate m).2 (blocksOfEnv ge.genv_cenv (allocate m).1) = some mf) :
    Shirudo.AttestReplay.step sha st record = none ∧
      Steps (SStep ge (FunctionEntry2 ge))
        (.Callstate (.Internal f) [.Vptr b ofs] .Kstop m)
        (.Returnstate (.Vint (-7)) .Kstop mf) := by
  refine ⟨by simp [Shirudo.AttestReplay.step, hMax], ?_⟩
  let t := temps (.Vptr b ofs)
  let k := Cont.Kseq rest .Kstop
  let e := (allocate m).1
  let ma := (allocate m).2
  have hr : doStep ge (.State f readStmt (.Kseq gate k) e t ma) =
      some (E0, .State f .Sskip (.Kseq gate k) e (t.set _t'77 (v64 st.recs.length)) ma) := by
    rw [doStep, count_read ma e b ofs st.recs.length hRead]
  exact (advance_sound (prefixExec m b ofs)).trans
    ((Steps.one (doStep_sound _ _ _ _ hr)).trans
    ((advance_sound (n := 1) rfl).trans
    (too_many ma mf e _ st.recs.length (PTree.gss _ _ _) hLen hMax hFree)))

#print axioms capacity_refines
end RecordCapacity
