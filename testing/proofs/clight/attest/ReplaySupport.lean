-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import attest_replay
import CallContextSupport
import Shirudo.AttestReplay

open CC Attest_replay ShirudoClight
open CC.Integers (Ptrofs)
open Shirudo.Events (Digest)

namespace AttestReplayProof

abbrev ge := prog.globalenv
abbrev Run := Steps (SStep ge (FunctionEntry2 ge))
abbrev off (o : Ptrofs) (n : Int) := Ptrofs.add o (Ptrofs.repr n)
abbrev ptr (b : Block) (o : Ptrofs) (n : Int) := Val.Vptr b (off o n)
abbrev sym (id : Ident) := Genv.symbolAddress ge.genv_genv id 0

def lhs : Stmt → Stmt
  | .Ssequence a _ => a
  | _ => .Sskip

def rhs : Stmt → Stmt
  | .Ssequence _ b => b
  | _ => .Sskip

def yes : Stmt → Stmt
  | .Sifthenelse _ a _ => a
  | _ => .Sskip

abbrev load (m : Mem) (chunk : Chunk) (b : Block) (o : Ptrofs) :=
  Mem.loadv chunk m (.Vptr b o)

abbrev digestAt (m : Mem) (b : Block) (o : Ptrofs) (d : Digest) :=
  Mem.loadbytes m b o.unsigned 32 = some (memBytes d.bytes)

abbrev newStack (m : Mem) := (Mem.alloc m 0 32).1
abbrev byteStack (id : Ident) (b : Block) := emptyEnv.set id (b, tarray tuchar 32)

theorem loadStack (m : Mem) (ch : Chunk) (b : Block) (o : Ptrofs) (h : b ≠ m.nextblock) :
    load (newStack m) ch b o = load m ch b o :=
  Mem.load_alloc_other m 0 32 ch b h o.unsigned

def digestEq (a b : Digest) : Bool := a.bytes == b.bytes

theorem digestEq_iff (a b : Digest) : digestEq a b = true ↔ a = b := by
  simp only [digestEq, beq_iff_eq]
  exact ⟨Digest.ext_bytes, fun h => h ▸ rfl⟩

def cmpExt : ExtFun :=
  .EF_external "memneq_explicit" (mksignature [.Xptr, .Xptr, .Xlong] .Xint cc_default)

abbrev cmpFd := FunDef.External cmpExt [tptr tvoid, tptr tvoid, tulong] tint cc_default

def statusExt : ExtFun :=
  .EF_external "report_status" (mksignature [.Xptr, .Xbool, .Xptr] .Xvoid cc_default)

def countExt : ExtFun :=
  .EF_external "report_count" (mksignature [.Xptr, .Xbool, .Xptr, .Xlong, .Xptr] .Xvoid cc_default)

abbrev statusFd := FunDef.External statusExt
  [tptr (.Tstruct _reporter noattr), tbool, tptr tuchar] tvoid cc_default

abbrev countFd := FunDef.External countExt
  [tptr (.Tstruct _reporter noattr), tbool, tptr tuchar, tulong, tptr tuchar] tvoid cc_default

/-- The 32-byte comparison returns zero on equality and one otherwise. -/
def CompareContract : Prop :=
  ∀ (m : Mem) (a b : Block) (ao bo : Ptrofs) (da db : Digest),
    digestAt m a ao da → digestAt m b bo db →
    externalCall cmpExt ge.genv_genv.toSenv [.Vptr a ao, .Vptr b bo, .Vlong 32]
      m E0 (Val.ofBool (!digestEq da db)) m

abbrev failedAt (m : Mem) (v : Block) (vo : Ptrofs) (n : BitVec 32) :=
  load m .Mint32 v (off vo 24) = some (.Vint n)

abbrev runtimeAt (m : Mem) (v : Block) (vo : Ptrofs) (value : BitVec 64) :=
  load m .Mint64 v (off vo 1888) = some (.Vlong value)

abbrev failures (n : BitVec 32) (ok : Bool) := n + (if ok then 0 else 1)

abbrev reportArgs (v : Block) (vo : Ptrofs) (ok : Bool) (fmt : Ident) (args : List Val) :=
  ptr v vo 0 :: Val.ofBool ok :: sym fmt :: args

/-- The fixed-signature adapter receives the original format and arguments,
increments the reporter's failure count on rejection, and preserves stack
permissions and the verifier's runtime count. Report-buffer contents are
outside the contract. -/
def ReportContract (ext : ExtFun) (fmt : Ident) (args : List Val) : Prop :=
  ∀ (m : Mem) (v : Block) (vo : Ptrofs) (ok : Bool) (n : BitVec 32),
    failedAt m v vo n → n.toInt < 2147483647 →
    ∃ after,
      externalCall ext ge.genv_genv.toSenv (reportArgs v vo ok fmt args) m E0 .Vundef after ∧
      failedAt after v vo (failures n ok) ∧
      load after .Mint64 v (off vo 1888) = load m .Mint64 v (off vo 1888) ∧
      (∀ b lo hi, Mem.rangePerm after b lo hi .Cur .Freeable =
        Mem.rangePerm m b lo hi .Cur .Freeable)

theorem compareStep (m : Mem) (k : Cont) (a b : Block) (ao bo : Ptrofs) (da db : Digest)
    (contract : CompareContract) (ha : digestAt m a ao da) (hb : digestAt m b bo db) :
    Run (.Callstate cmpFd [.Vptr a ao, .Vptr b bo, .Vlong 32] k m)
      (.Returnstate (Val.ofBool (!digestEq da db)) k m) :=
  Steps.one (Step.external_function _ _ _ _ _ _ _ _ _ _ (contract m a b ao bo da db ha hb))

theorem reportStep (ext : ExtFun) (tys : List Ty) (args : List Val)
    (m after : Mem) (k : Cont)
    (h : externalCall ext ge.genv_genv.toSenv args m E0 .Vundef after) :
    Run (.Callstate (.External ext tys tvoid cc_default) args k m)
      (.Returnstate .Vundef k after) :=
  Steps.one (Step.external_function _ _ _ _ _ _ _ _ _ _ h)

end AttestReplayProof
