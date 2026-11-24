-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import archive_paths
import BufferSupport
import CCLib.HoareLong
import CallContextSupport
import TerminationSupport
import Shirudo.ArchivePath

open CC ShirudoClight
open CC.Integers (Ptrofs)
open Archive_paths
namespace ArchiveRefinement

set_option maxRecDepth 8192
set_option maxHeartbeats 3000000

abbrev ge := Archive_paths.prog.globalenv
abbrev rel := f_bpm_archive_rel_ok
abbrev member := f_package_member_name_ok
abbrev StepsA := Steps (SStep ge (FunctionEntry2 ge))
abbrev size (n : Nat) : Integers.Int64 := BitVec.ofNat 64 n
abbrev nullPtr : Val := .Vlong 0
abbrev ptrAdd (a : Ptrofs) (i : Nat) : Ptrofs := Ptrofs.add a (size i)
def bytes (xs : List UInt8) : List Nat := xs.map UInt8.toNat

structure CString (m : Mem) (b : Block) (a : Ptrofs) (xs : List UInt8) : Prop where
  memory : CStringAt m b (Ptrofs.unsigned a) xs
  range : a.toNat + xs.length < 2^64

theorem ptrAdd_unsigned (a : Ptrofs) (i : Nat) (h : a.toNat+i < 2^64) :
    Ptrofs.unsigned (ptrAdd a i) = Ptrofs.unsigned a + i := by
  let a' : BitVec 64 := a
  change ((a' + BitVec.ofNat 64 i).toNat : Int) = (a'.toNat : Int) + i
  change a'.toNat + i < 2^64 at h
  rw [BitVec.toNat_add, BitVec.toNat_ofNat, Nat.mod_eq_of_lt (by omega : i < 2^64),
    Nat.mod_eq_of_lt h, Int.natCast_add]

theorem cstring_drop {m : Mem} {b : Block} {a : Ptrofs} {xs : List UInt8}
    (h : CString m b a xs) (i : Nat) (hi : i ≤ xs.length) :
    CString m b (ptrAdd a i) (xs.drop i) := by
  have hr := h.range
  have hu := ptrAdd_unsigned a i (by omega)
  constructor
  · constructor
    · intro hm
      exact h.memory.1 (List.mem_of_mem_drop hm)
    · rw [hu]
      have hl : (memBytes (xs ++ [0])).length = xs.length + 1 := by simp [memBytes]
      have hb := loadbytes_drop (xs := memBytes (xs ++ [0]))
        (by rw [hl]; exact h.memory.2) i (by omega)
      simpa only [hl, List.length_drop, ← List.map_drop, memBytes, List.length_map, List.length_append, List.length_singleton,
        List.drop_append_of_le_length hi, show xs.length+1-i=xs.length-i+1 by omega] using hb
  · simpa only [List.length_drop, Ptrofs.unsigned, Integers.MI.unsigned,
      Int.natCast_add, Int.ofNat_inj] using
      (show (ptrAdd a i).toNat + (xs.drop i).length < 2^64 by
        have hNat : (ptrAdd a i).toNat = a.toNat + i := Int.ofNat_inj.mp (by
          change ((ptrAdd a i).toNat : Int) = ((a.toNat + i : Nat) : Int)
          rw [Int.natCast_add]; exact hu)
        rw [hNat, List.length_drop]
        omega)

theorem ptr_bool (m : Mem) (b : Block) (a : Ptrofs) (xs : List UInt8)
    (hs : CString m b a xs) :
    Cop.boolVal (.Vptr b a) (tptr tuchar) m = some true := by
  have hv := cstring_valid_pointer hs.memory 0 (Nat.zero_le _)
  simp only [Int.ofNat_zero, Int.add_zero] at hv
  change (if m.weakValidPointer b (Ptrofs.unsigned a) then some true else none) = some true
  simp [Mem.weakValidPointer, hv]

def strchrFun : ExtFun :=
  .EF_external "strchr" (mksignature [.Xptr, .Xint] .Xptr cc_default)
def strlenFun : ExtFun :=
  .EF_external "strlen" (mksignature [.Xptr] .Xlong cc_default)
def strncmpFun : ExtFun :=
  .EF_external "strncmp" (mksignature [.Xptr, .Xptr, .Xlong] .Xint cc_default)
def strcmpFun : ExtFun :=
  .EF_external "strcmp" (mksignature [.Xptr, .Xptr] .Xint cc_default)

def strchrDef : FunDef := .External strchrFun [tptr tuchar, tint] (tptr tuchar) cc_default
def strlenDef : FunDef := .External strlenFun [tptr tuchar] tulong cc_default
def strncmpDef : FunDef := .External strncmpFun [tptr tuchar, tptr tuchar, tulong] tint cc_default
def strcmpDef : FunDef := .External strcmpFun [tptr tuchar, tptr tuchar] tint cc_default

abbrev slash : UInt8 := 47
abbrev dot : UInt8 := 46
def notSlash (c : UInt8) : Bool := c != slash
abbrev comp (xs : List UInt8) := xs.takeWhile notSlash
abbrev remain (xs : List UInt8) := xs.dropWhile notSlash

def slashResult (b : Block) (a : Ptrofs) (xs : List UInt8) : Val :=
  if (comp xs).length < xs.length then .Vptr b (ptrAdd a (comp xs).length) else nullPtr

/-- Silent, read-only libc calls. Comparisons constrain only whether the
return value is zero, as that is the only distinction made by these functions. -/
structure StringContracts : Prop where
  strchr : ∀ m b a xs, CString m b a xs →
    externalCall strchrFun ge.genv_genv.toSenv [.Vptr b a, .Vint 47] m E0 (slashResult b a xs) m
  strlen : ∀ m b a xs, CString m b a xs →
    externalCall strlenFun ge.genv_genv.toSenv [.Vptr b a] m E0 (.Vlong (size xs.length)) m
  strncmp : ∀ m b a xs z o ys n, CString m b a xs → CString m z o ys → n < 2^64 →
    ∃ r : Integers.Int, (r = 0 ↔ xs.take n = ys.take n) ∧
      externalCall strncmpFun ge.genv_genv.toSenv [.Vptr b a, .Vptr z o, .Vlong (size n)]
        m E0 (.Vint r) m
  strcmp : ∀ m b a xs z o ys, CString m b a xs → CString m z o ys →
    ∃ r : Integers.Int, (r = 0 ↔ xs = ys) ∧
      externalCall strcmpFun ge.genv_genv.toSenv [.Vptr b a, .Vptr z o]
        m E0 (.Vint r) m

abbrev litBlock (id : Ident) : Block := (ge.genv_genv.findSymbol id).getD Positive.xH
structure Literals (m : Mem) : Prop where
  oneDot : CString m (litBlock ___stringlit_2) 0 [dot]
  twoDots : CString m (litBlock ___stringlit_1) 0 [dot, dot]
  dotSlash : CString m (litBlock ___stringlit_3) 0 [dot, slash]

theorem initialized_literals : Literals (Archive_paths.prog.initMem.getD Mem.empty) := by
  constructor <;> constructor <;> first | constructor <;> decide +kernel | decide +kernel

def first (s : Stmt) : Stmt := match s with
  | .Ssequence a _ => a
  | _ => .Sskip

def rest (s : Stmt) : Stmt := match s with
  | .Ssequence _ a => a
  | _ => .Sskip

def atRel (s : Stmt) (k : Cont) (t : TempEnv) (m : Mem) := State.State rel s k emptyEnv t m

abbrev relInit := rest rel.fn_body
abbrev relLoopStmt := first (rest relInit)
abbrev relEnd := rest (rest relInit)
def loopBody := match relLoopStmt with | .Sloop b _ => b | _ => .Sskip
abbrev loopKont := Cont.Kseq relEnd .Kstop
abbrev loopHead := Cont.Kloop1 loopBody .Sskip loopKont
abbrev loopAt (t : TempEnv) (m : Mem) := atRel relLoopStmt loopKont t m
abbrev scanStart := first (rest loopBody)
abbrev scanTail := rest (rest loopBody)
abbrev strchrK (t : TempEnv) :=
  Cont.Kcall (some _t'3) rel emptyEnv t (.Kseq (rest scanStart) (.Kseq scanTail loopHead))
abbrev scanFallback := first scanTail
abbrev scanLen := rest scanTail
abbrev strlenK (t : TempEnv) :=
  Cont.Kcall (some _t'4) rel emptyEnv t (.Kseq (rest (match scanFallback with
    | .Sifthenelse _ y _ => y
    | _ => .Sskip)) (.Kseq scanLen loopHead))

def char (c : UInt8) : Integers.Int := Integers.Int.zero_ext 8 (Integers.Int.repr (c.toNat : Int))
abbrev hloadTy (m : Mem) (b : Block) (a : Ptrofs) (c : UInt8) :=
  Mem.load .Mint8unsigned m b (Ptrofs.unsigned a) = some (.Vint (char c))

theorem char_comp (c : UInt8) :
    (char c = 0 ↔ c = 0) ∧ (char c = 47 ↔ c = 47) := by
  have finite : ∀ k : Fin 256, (char (UInt8.ofNat k.val) = 0 ↔ UInt8.ofNat k.val = 0) ∧
      (char (UInt8.ofNat k.val) = 47 ↔ UInt8.ofNat k.val = 47) := by decide +kernel
  simpa using finite ⟨c.toNat, c.toBitVec.isLt⟩

theorem load_head {m b a xs} (h : CString m b a xs) :
    hloadTy m b a (xs.headD 0) := by
  have q := cstring_load h.memory 0 (Nat.zero_le _) .Mint8unsigned rfl rfl
  simp only [Int.ofNat_zero, Int.add_zero] at q
  cases xs with
  | nil => exact q
  | cons c cs =>
    have hc : decodeVal .Mint8unsigned [.Byte (BitVec.ofNat 8 c.toNat)] = .Vint (char c) := by
      have hn : ∀ k : Fin 256, decodeVal .Mint8unsigned [.Byte (BitVec.ofNat 8 k.val)] =
          .Vint (char (UInt8.ofNat k.val)) := by decide +kernel
      simpa using hn ⟨c.toNat, c.toBitVec.isLt⟩
    simpa only [List.getElem?_cons_zero, Option.getD_some, List.headD_cons, hc] using q

theorem byte_bool (m : Mem) (v : Integers.Int) (h : v ≠ 0) :
    Cop.boolVal (.Vint v) tuchar m = some true := by
  change some (!(v == 0)) = some true
  change v ≠ 0#32 at h
  simp [h]

theorem int_bool (m : Mem) (v : Integers.Int) (h : v ≠ 0) :
    Cop.boolVal (.Vint v) tint m = some true := byte_bool m v h

theorem head_nonzero {x xs m b a} (h : CString m b a (x::xs)) : char x ≠ 0 := by
  intro e
  exact h.memory.1 (by simp [(char_comp x).1.mp e])

end ArchiveRefinement
