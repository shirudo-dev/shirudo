-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import release_prefix
import RefinementSupport
import Shirudo.TreeOverlap

open CC Release_prefix ShirudoClight
open CC.Integers (Ptrofs)

namespace ReleaseRefinement

abbrev ge := Release_prefix.prog.globalenv
abbrev main := f_kernel_release_prefix_matches
abbrev helper := f_str_after_prefix
abbrev Bytes := List Nat
abbrev size (n : Nat) : Integers.Int64 := BitVec.ofNat 64 n
abbrev nullPtr : Val := .Vlong 0

def encoded (xs : Bytes) : List MemVal := (xs ++ [0]).map fun b => .Byte (BitVec.ofNat 8 b)

/-- The string occupies representable byte offsets, including its terminating NUL. -/
structure CString (m : Mem) (block : Block) (ofs : Ptrofs) (xs : Bytes) : Prop where
  range : ofs.toNat + xs.length < 2^64
  valid : ∀ b ∈ xs, 0 < b ∧ b < 256
  memory : Mem.loadbytes m block (Ptrofs.unsigned ofs) (xs.length + 1 : Nat) = some (encoded xs)

def LenFn : ExtFun :=
  .EF_external "strlen" (mksignature [.Xptr] .Xlong cc_default)

def CmpFn : ExtFun :=
  .EF_external "strncmp" (mksignature [.Xptr, .Xptr, .Xlong] .Xint cc_default)

def lenDef : FunDef := .External LenFn [tptr tuchar] tulong cc_default
def cmpDef : FunDef := .External CmpFn [tptr tuchar, tptr tuchar, tulong] tint cc_default

/-- On valid C strings the calls leave memory alone. The caller uses only
whether the comparison result is zero, and the contract accepts either sign
and any nonzero magnitude on unequal prefixes. -/
structure StringContracts : Prop where
  strlen : ∀ m b ofs xs, CString m b ofs xs →
    externalCall LenFn ge.genv_genv.toSenv [.Vptr b ofs] m E0 (.Vlong (size xs.length)) m
  strncmp : ∀ m s so xs p po ys n, CString m s so xs → CString m p po ys →
    n < 2^64 →
    ∃ result : Integers.Int,
      (result = 0 ↔ xs.take n = ys.take n) ∧
      externalCall CmpFn ge.genv_genv.toSenv [.Vptr s so, .Vptr p po, .Vlong (size n)]
        m E0 (.Vint result) m

private def tailStmt : Stmt → Stmt
  | .Ssequence _ s => s
  | _ => .Sskip

private def firstStmt : Stmt → Stmt
  | .Ssequence s _ => s
  | _ => .Sskip

private def helperTemps (s p : Val) : TempEnv :=
  ((createUndefTemps helper.fn_temps).set _s s).set _prefix p

private def lenCont (k : Cont) (le : TempEnv) : Cont :=
  .Kcall (some _t'1) helper emptyEnv le
    (.Kseq (tailStmt (firstStmt helper.fn_body)) (.Kseq (tailStmt helper.fn_body) k))

private def cmpCont (k : Cont) (le : TempEnv) : Cont :=
  let rest := tailStmt helper.fn_body
  .Kcall (some _t'2) helper emptyEnv le
    (.Kseq (tailStmt (firstStmt rest)) (.Kseq (tailStmt rest) k))

set_option maxRecDepth 8192
set_option maxHeartbeats 3000000

theorem to_strlen (s p : Block) (so po : Ptrofs) (m : Mem) (k : Cont) :
    advance ge 4 (.Callstate (.Internal helper) [.Vptr s so, .Vptr p po] k m) =
      some (.Callstate lenDef [.Vptr p po] (lenCont k (helperTemps (.Vptr s so) (.Vptr p po))) m) := rfl

theorem from_strlen (s p : Block) (so po : Ptrofs) (m : Mem) (k : Cont) (n : Integers.Int64) :
    let le := helperTemps (.Vptr s so) (.Vptr p po)
    let le' := (le.set _t'1 (Val.Vlong n)).set _n (Val.Vlong n)
    advance ge 7 (.Returnstate (.Vlong n) (lenCont k le) m) =
      some (.Callstate cmpDef [.Vptr s so, .Vptr p po, .Vlong n] (cmpCont k le') m) := rfl

theorem from_strncmp (s p : Block) (so po : Ptrofs) (m : Mem) (k : Cont)
    (n : Integers.Int64) (q : Integers.Int) :
    let le := helperTemps (.Vptr s so) (.Vptr p po)
    let le' := (le.set _t'1 (Val.Vlong n)).set _n (Val.Vlong n)
    advance ge 6 (.Returnstate (.Vint q) (cmpCont k le') m) =
      some (.Returnstate (if q = 0 then .Vptr s (Ptrofs.add so (Ptrofs.of_int64 n)) else nullPtr)
        (callCont k) m) := by
  by_cases h : q = 0
  · subst q
    have exec : advance ge 6 (.Returnstate (.Vint 0)
        (cmpCont k (((helperTemps (.Vptr s so) (.Vptr p po)).set _t'1 (Val.Vlong n)).set _n (Val.Vlong n))) m) =
      some (.Returnstate (.Vptr s (Ptrofs.add so (Ptrofs.mul (Ptrofs.repr 1) (Ptrofs.of_int64 n))))
        (callCont k) m) := rfl
    have unit_mul (x : Ptrofs) : Ptrofs.mul (Ptrofs.repr 1) x = x := by
      change (1 : BitVec 64) * (show BitVec 64 from x) = x
      exact BitVec.one_mul (show BitVec 64 from x)
    simpa only [unit_mul, ite_true] using exec
  · simp only [ite_eq_right h]
    change (match Cop.boolVal (.Vint q) tint m with
      | some b => advance ge 3
          (.State helper (if b then
            .Sset _t'3 (.Ecast (.Ecast (.Econst_int (Integers.Int.repr 0) tint) (tptr tvoid)) (tptr tvoid))
           else .Sset _t'3
            (.Ecast (.Ebinop .Oadd (.Etempvar _s (tptr tuchar)) (.Etempvar _n tulong)
                    (tptr tuchar)) (tptr tvoid)))
            (.Kseq (tailStmt (tailStmt helper.fn_body)) k) emptyEnv
            ((((helperTemps (.Vptr s so) (.Vptr p po)).set _t'1 (Val.Vlong n)).set _n (Val.Vlong n)).set _t'2 (Val.Vint q)) m)
      | none => none) = _
    have hv : Cop.boolVal (.Vint q) tint m = some true := by
      change some (!(q == 0)) = some true
      change q ≠ 0#32 at h
      simp [h]
    rw [hv]
    rfl

theorem str_after_prefix_refines (contracts : StringContracts) (m : Mem)
    (s p : Block) (so po : Ptrofs) (xs ys : Bytes) (k : Cont)
    (hs : CString m s so xs) (hp : CString m p po ys) :
    Steps (SStep ge (FunctionEntry2 ge))
      (.Callstate (.Internal helper) [.Vptr s so, .Vptr p po] k m)
      (.Returnstate (if xs.take ys.length = ys then .Vptr s
        (Ptrofs.add so (Ptrofs.of_int64 (size ys.length))) else nullPtr) (callCont k) m) := by
  obtain ⟨q, hq, hcall⟩ := contracts.strncmp m s so xs p po ys ys.length hs hp (by have := hp.range; omega)
  have hlen := contracts.strlen m p po ys hp
  have afterCmp := from_strncmp s p so po m k (size ys.length) q
  simp only [hq, List.take_length] at afterCmp
  exact (advance_sound (to_strlen s p so po m k)).trans
    ((Steps.one (Step.external_function _ _ _ _ _ _ _ _ _ _ hlen)).trans
      ((advance_sound (from_strlen s p so po m k (size ys.length))).trans
        ((Steps.one (Step.external_function _ _ _ _ _ _ _ _ _ _ hcall)).trans
          (advance_sound afterCmp))))

private def charValue (b : Nat) : Val :=
  decodeVal .Mint8unsigned [.Byte (BitVec.ofNat 8 b)]

theorem cstring_at (m : Mem) (b : Block) (ofs : Ptrofs) (xs : Bytes)
    (hs : CString m b ofs xs) (i : Nat) (hi : i ≤ xs.length) :
    Mem.load .Mint8unsigned m b (Ptrofs.unsigned ofs + i) =
      some (charValue ((xs.drop i).headD 0)) := by
  have hr : Mem.loadbytes m b (Ptrofs.unsigned ofs) (encoded xs).length = some (encoded xs) := by
    simpa [encoded] using hs.memory
  have get : (encoded xs)[i]? = some (.Byte (BitVec.ofNat 8 ((xs.drop i).headD 0))) := by
    clear hr hs
    induction i generalizing xs with
    | zero => cases xs <;> rfl
    | succ i ih =>
      cases xs with
      | nil => simp at hi
      | cons h t =>
        exact ih t (by simpa using hi)
  exact load_byte_at m b _ _ hr i _ get .Mint8unsigned rfl rfl

theorem cstring_weak (m : Mem) (b : Block) (ofs : Ptrofs) (xs : Bytes)
    (hs : CString m b ofs xs) (i : Nat) (hi : i ≤ xs.length) :
    Mem.weakValidPointer m b (Ptrofs.unsigned ofs + i) = true := by
  have hr : Mem.loadbytes m b (Ptrofs.unsigned ofs) (encoded xs).length = some (encoded xs) := by
    simpa [encoded] using hs.memory
  have hp := readable_at m b _ _ hr i (by simp [encoded]; omega)
  have hv : Mem.validPointer m b (Ptrofs.unsigned ofs + i) = true :=
    Mem.perm_implies hp (by decide)
  simp [Mem.weakValidPointer, hv]

theorem headD_lt (m : Mem) (b : Block) (ofs : Ptrofs) (xs : Bytes)
    (hs : CString m b ofs xs) (i : Nat) :
    ((xs.drop i).headD 0) < 256 := by
  cases h : xs.drop i with
  | nil => decide
  | cons c cs =>
    apply (hs.valid c _).2
    apply List.mem_of_mem_drop (i := i)
    rw [h]
    simp

theorem charValue_number (a : Nat) (ha : a < 256) :
    ∃ q : Integers.Int, charValue a = .Vint q ∧
      (q = 0 ↔ a = 0) ∧ (q = 45 ↔ a = 45) ∧ (q = 46 ↔ a = 46) := by
  have finite : ∀ a : Fin 256, ∃ q : Integers.Int, charValue a.val = .Vint q ∧
      (q = 0 ↔ a.val = 0) ∧ (q = 45 ↔ a.val = 45) ∧ (q = 46 ↔ a.val = 46) := by
    intro a
    refine ⟨Integers.Int.zero_ext 8 (Integers.Int.repr (CC.Integers.Byte.unsigned (BitVec.ofNat 8 a.val))), ?_, ?_⟩
    · rfl
    · have checked : ∀ a : Fin 256,
          let q := Integers.Int.zero_ext 8 (Integers.Int.repr (CC.Integers.Byte.unsigned (BitVec.ofNat 8 a.val)))
          (q = 0 ↔ a.val = 0) ∧ (q = 45 ↔ a.val = 45) ∧ (q = 46 ↔ a.val = 46) := by decide +kernel
      exact checked a
  exact finite ⟨a, ha⟩

theorem continues_eq (xs ys : Bytes) :
    Shirudo.TreeOverlap.continues xs ys =
      if xs.take ys.length = ys then Shirudo.TreeOverlap.boundary (xs.drop ys.length) else false := by
  induction ys generalizing xs with
  | nil => simp [Shirudo.TreeOverlap.continues]
  | cons y ys ih =>
    cases xs with
    | nil => simp [Shirudo.TreeOverlap.continues]
    | cons x xs =>
      simp only [Shirudo.TreeOverlap.continues, ih, List.length_cons, List.take_succ_cons,
        List.cons.injEq, List.drop_succ_cons]
      by_cases h : x = y
      · simp [h]
      · simp [h]

theorem boundary_eq (xs : Bytes) (h : ∀ c ∈ xs, 0 < c) :
    Shirudo.TreeOverlap.boundary xs = decide (xs.headD 0 = 0 ∨ xs.headD 0 = 46 ∨ xs.headD 0 = 45) := by
  cases xs with
  | nil => rfl
  | cons c cs =>
    have hz : c ≠ 0 := Nat.ne_of_gt (h c (by simp))
    by_cases h1 : c = 46 <;> by_cases h2 : c = 45 <;>
      simp_all [Shirudo.TreeOverlap.boundary, Shirudo.TreeOverlap.dot, Shirudo.TreeOverlap.dash]

private theorem ifStep (f : Function) (cond : Expr) (st sf : Stmt) (k : Cont)
    (le : TempEnv) (m : Mem) (v : Val) (b : Bool)
    (hev : doEvalExpr ge emptyEnv le m cond = some v)
    (hb : Cop.boolVal v (typeof cond) m = some b) :
    doStep ge (.State f (.Sifthenelse cond st sf) k emptyEnv le m) =
      some (E0, .State f (if b then st else sf) k emptyEnv le m) := by
  simp only [doStep, hev, hb]

private theorem setStep (f : Function) (id : Ident) (rhs : Expr) (k : Cont)
    (le : TempEnv) (m : Mem) (v : Val)
    (hev : doEvalExpr ge emptyEnv le m rhs = some v) :
    doStep ge (.State f (.Sset id rhs) k emptyEnv le m) =
      some (E0, .State f .Sskip k emptyEnv (le.set id v) m) := by
  simp only [doStep, hev]

private theorem advance_once {s t : State} (h : doStep ge s = some (E0, t)) :
    advance ge 1 s = some t := by simp only [advance, h, E0]

private def mainTemps (r p : Val) : TempEnv :=
  ((createUndefTemps main.fn_temps).set _release r).set _prefix p

private def checkCont : Cont :=
  .Kseq (tailStmt (firstStmt main.fn_body)) (.Kseq (tailStmt main.fn_body) .Kstop)

private def setPrefixNull : Expr :=
  .Ecast (.Eunop .Onotbool (.Etempvar _prefix (tptr tuchar)) tint) tbool

private def stage2 : Stmt := tailStmt main.fn_body

private def checkedTemps (r p : Val) : TempEnv :=
  (mainTemps r p).set _t'1 (.Vint 0)

theorem ptr_bool (m : Mem) (b : Block) (o : Ptrofs)
    (h : Mem.weakValidPointer m b (Ptrofs.unsigned o) = true) :
    Cop.boolVal (.Vptr b o) (tptr tuchar) m = some true := by
  change (if Mem.weakValidPointer m b (Ptrofs.unsigned o) then some true else none) = _
  simp [h]

private theorem release_null (m : Mem) (p : Val) :
    advance ge 8 (.Callstate (.Internal main) [nullPtr, p] .Kstop m) =
      some (.Returnstate (.Vint 0) .Kstop m) := rfl

private theorem nonnull_release_check (m : Mem) (b : Block) (o : Ptrofs) (p : Val)
    (hr : Cop.boolVal (.Vptr b o) (tptr tuchar) m = some true) :
    advance ge 4 (.Callstate (.Internal main) [.Vptr b o, p] .Kstop m) =
      some (.State main (.Sset _t'1 setPrefixNull) checkCont emptyEnv
        (mainTemps (.Vptr b o) p) m) := by
  let le := mainTemps (.Vptr b o) p
  let cond := Expr.Eunop .Onotbool (.Etempvar _release (tptr tuchar)) tint
  let st := Stmt.Sset _t'1 (.Econst_int (Integers.Int.repr 1) tint)
  let sf := Stmt.Sset _t'1 setPrefixNull
  let entry := State.State main (.Sifthenelse cond st sf) checkCont emptyEnv le m
  have h0 : advance ge 3 (.Callstate (.Internal main) [.Vptr b o, p] .Kstop m) = some entry := rfl
  have he : doEvalExpr ge emptyEnv le m cond = some (.Vint 0) := by
    change Cop.semNotbool (.Vptr b o) (tptr tuchar) m = _
    rw [Cop.semNotbool, hr]
    rfl
  have hi := ifStep main cond st sf checkCont le m (.Vint 0) false he rfl
  exact (advance_add ge 3 1 _ _ h0).trans (advance_once hi)

private theorem prefix_null (m : Mem) (b : Block) (o : Ptrofs)
    (hr : Cop.boolVal (.Vptr b o) (tptr tuchar) m = some true) :
    advance ge 8 (.Callstate (.Internal main) [.Vptr b o, nullPtr] .Kstop m) =
      some (.Returnstate (.Vint 0) .Kstop m) := by
  exact (advance_add ge 4 4 _ _ (nonnull_release_check m b o nullPtr hr)).trans rfl

private theorem checked_ptrs (m : Mem) (b p : Block) (o po : Ptrofs)
    (hr : Cop.boolVal (.Vptr b o) (tptr tuchar) m = some true)
    (hp : Cop.boolVal (.Vptr p po) (tptr tuchar) m = some true) :
    advance ge 8 (.Callstate (.Internal main) [.Vptr b o, .Vptr p po] .Kstop m) =
      some (.State main stage2 .Kstop emptyEnv (checkedTemps (.Vptr b o) (.Vptr p po)) m) := by
  let le := mainTemps (.Vptr b o) (.Vptr p po)
  have he : doEvalExpr ge emptyEnv le m setPrefixNull = some (.Vint 0) := by
    have hv : Cop.semNotbool (.Vptr p po) (tptr tuchar) m = some (.Vint 0) := by
      rw [Cop.semNotbool, hp]
      rfl
    have hget : le.get _prefix = some (.Vptr p po) := rfl
    simp only [setPrefixNull, doEvalExpr, hget]
    change (match Cop.semNotbool (.Vptr p po) (tptr tuchar) m with
      | some v => Cop.semCast v tint tbool m
      | none => none) = _
    rw [hv]
    rfl
  have h4 := nonnull_release_check m b o (.Vptr p po) hr
  have hs := setStep main _t'1 setPrefixNull checkCont le m (.Vint 0) he
  have h5 := advance_once hs
  exact (advance_add ge 4 4 _ _ h4).trans ((advance_add ge 1 3 _ _ h5).trans rfl)

private def stage3 : Stmt := tailStmt stage2

private def helperCont (r p : Val) (q : Integers.Int) : Cont :=
  .Kcall (some _t'2) main emptyEnv ((checkedTemps r p).set _t'8 (.Vint q))
    (.Kseq (tailStmt (firstStmt stage3)) (.Kseq (tailStmt stage3) .Kstop))

private theorem prefix_loaded (m : Mem) (r : Val) (p : Block) (po : Ptrofs) (q : Integers.Int)
    (hload : Mem.load .Mint8unsigned m p (Ptrofs.unsigned po) = some (.Vint q)) :
    advance ge 4 (.State main stage2 .Kstop emptyEnv (checkedTemps r (.Vptr p po)) m) =
      some (.State main (tailStmt (firstStmt stage2)) (.Kseq stage3 .Kstop) emptyEnv
        ((checkedTemps r (.Vptr p po)).set _t'8 (.Vint q)) m) := by
  let le := checkedTemps r (.Vptr p po)
  let k := Cont.Kseq (tailStmt (firstStmt stage2)) (.Kseq stage3 .Kstop)
  let load := Expr.Ederef (.Etempvar _prefix (tptr tuchar)) tuchar
  have he : doEvalExpr ge emptyEnv le m load = some (.Vint q) := by
    change Mem.load .Mint8unsigned m p (Ptrofs.unsigned po) = _
    exact hload
  have h2 : advance ge 2 (.State main stage2 .Kstop emptyEnv le m) =
    some (.State main (.Sset _t'8 load) k emptyEnv le m) := rfl
  exact (advance_add ge 2 2 _ _ h2).trans
    ((advance_add ge 1 1 _ _ (advance_once (setStep main _t'8 load k le m _ he))).trans rfl)

private theorem prefix_empty (m : Mem) (r : Val) (p : Block) (po : Ptrofs)
    (hload : Mem.load .Mint8unsigned m p (Ptrofs.unsigned po) = some (.Vint 0)) :
    advance ge 6 (.State main stage2 .Kstop emptyEnv (checkedTemps r (.Vptr p po)) m) =
      some (.Returnstate (.Vint 1) .Kstop m) :=
  (advance_add ge 4 2 _ _ (prefix_loaded m r p po 0 hload)).trans rfl

private theorem prefix_nonempty (m : Mem) (s p : Block) (so po : Ptrofs) (q : Integers.Int)
    (hload : Mem.load .Mint8unsigned m p (Ptrofs.unsigned po) = some (.Vint q)) (hq : q ≠ 0) :
    advance ge 9 (.State main stage2 .Kstop emptyEnv (checkedTemps (.Vptr s so) (.Vptr p po)) m) =
      some (.Callstate (.Internal helper) [.Vptr s so, .Vptr p po]
        (helperCont (.Vptr s so) (.Vptr p po) q) m) := by
  let le := (checkedTemps (.Vptr s so) (.Vptr p po)).set _t'8 (.Vint q)
  let cond := Expr.Eunop .Onotbool (.Etempvar _t'8 tuchar) tint
  let ret := Stmt.Sreturn (some (.Econst_int (Integers.Int.repr 1) tint))
  have he : doEvalExpr ge emptyEnv le m cond = some (.Vint 0) := by
    change Cop.semNotbool (.Vint q) tuchar m = _
    have h : Cop.boolVal (.Vint q) tuchar m = some true := by
      change some (!(q == 0)) = some true
      change q ≠ 0#32 at hq
      simp [hq]
    rw [Cop.semNotbool, h]
    rfl
  have hif := ifStep main cond ret .Sskip (.Kseq stage3 .Kstop) le m (.Vint 0) false he rfl
  exact (advance_add ge 4 5 _ _ (prefix_loaded m (.Vptr s so) p po q hload)).trans
    ((advance_add ge 1 4 _ _ (advance_once hif)).trans rfl)

private def stage4 : Stmt := tailStmt stage3
private def boundaryCont : Cont := .Kseq (tailStmt stage4) .Kstop
private def boundaryGuard : Stmt := firstStmt stage4

private def restTemps (r p v : Val) (q : Integers.Int) : TempEnv :=
  ((((checkedTemps r p).set _t'8 (.Vint q)).set _t'2 v).set _rest v)

private theorem enter_boundary (m : Mem) (r p v : Val) (q : Integers.Int) :
    advance ge 5 (.Returnstate v (helperCont r p q) m) =
      some (.State main boundaryGuard boundaryCont emptyEnv (restTemps r p v q) m) := rfl

private theorem no_match (m : Mem) (r p : Val) (q : Integers.Int) :
    advance ge 9 (.Returnstate nullPtr (helperCont r p q) m) =
      some (.Returnstate (.Vint 0) .Kstop m) :=
  (advance_add ge 5 4 _ _ (enter_boundary m r p nullPtr q)).trans rfl

private theorem ptr_add (so : Ptrofs) (i : Nat) (hi : so.toNat + i < 2^64) :
    Ptrofs.unsigned (Ptrofs.add so (Ptrofs.of_int64 (size i))) =
      Ptrofs.unsigned so + i := by
  have hni : (Ptrofs.of_int64 (size i)).toNat = i := by
    have h : i < 2^64 := by omega
    change (BitVec.ofInt 64 (BitVec.ofNat 64 i).toNat).toNat = i
    simp [Nat.mod_eq_of_lt h]
  change (((show BitVec 64 from so) + (show BitVec 64 from (Ptrofs.of_int64 (size i)))).toNat : _root_.Int) =
    (so.toNat : _root_.Int) + i
  rw [BitVec.toNat_add]
  change (((so.toNat + (Ptrofs.of_int64 (size i)).toNat) % 2^64 : Nat) : _root_.Int) = _
  rw [hni, Nat.mod_eq_of_lt hi]
  omega

private def trueArm : Stmt → Stmt
  | .Sifthenelse _ s _ => s
  | _ => .Sskip

private def falseArm : Stmt → Stmt
  | .Sifthenelse _ _ s => s
  | _ => .Sskip

private def boundaryBody : Stmt := trueArm boundaryGuard

private theorem boundary_pointer (m : Mem) (r p : Val) (q : Integers.Int) (s : Block) (o : Ptrofs)
    (hptr : Cop.boolVal (.Vptr s o) (tptr tuchar) m = some true) :
    advance ge 6 (.Returnstate (.Vptr s o) (helperCont r p q) m) =
      some (.State main boundaryBody boundaryCont emptyEnv (restTemps r p (.Vptr s o) q) m) := by
  let le := restTemps r p (.Vptr s o) q
  let cond := Expr.Etempvar _rest (tptr tuchar)
  have h := ifStep main cond boundaryBody (falseArm boundaryGuard) boundaryCont le m
    (.Vptr s o) true rfl hptr
  exact (advance_add ge 5 1 _ _ (enter_boundary m r p (.Vptr s o) q)).trans (advance_once h)

private theorem charCmp (m : Mem) (q n : Integers.Int) :
    Cop.semBinaryOperation ge.genv_cenv .Oeq (.Vint q) tuchar (.Vint n) tint m =
      some (Val.ofBool (q == n)) := rfl

private theorem intBool (m : Mem) (b : Bool) :
    Cop.boolVal (Val.ofBool b) tint m = some b := by cases b <;> rfl

private theorem boolCast (m : Mem) (b : Bool) :
    Cop.semCast (Val.ofBool b) tint tbool m = some (Val.ofBool b) := by cases b <;> rfl

private theorem charLoad (m : Mem) (s : Block) (o : Ptrofs) :
    doDerefLoc tuchar m s o .Full = Mem.load .Mint8unsigned m s (Ptrofs.unsigned o) := rfl

private def boundaryCount (q : Integers.Int) : Nat :=
  if q = 0 then 11 else if q = 46 then 14 else 20


private def loadRest : Expr := .Ederef (.Etempvar _rest (tptr tuchar)) tuchar

private theorem loadRest_eval (m : Mem) (s : Block) (o : Ptrofs) (le : TempEnv) (a : Integers.Int)
    (hget : le.get _rest = some (.Vptr s o))
    (hload : Mem.load .Mint8unsigned m s (Ptrofs.unsigned o) = some (.Vint a)) :
    doEvalExpr ge emptyEnv le m loadRest = some (.Vint a) := by
  simp only [loadRest, doEvalExpr, hget, charLoad, hload]

private def charEq (id : Ident) (n : Integers.Int) : Expr :=
  .Ebinop .Oeq (.Etempvar id tuchar) (.Econst_int n tint) tint

private theorem charEq_eval (m : Mem) (le : TempEnv) (id : Ident) (n a : Integers.Int)
    (hget : le.get id = some (.Vint a)) :
    doEvalExpr ge emptyEnv le m (charEq id n) = some (Val.ofBool (a == n)) := by
  simp only [charEq, doEvalExpr, hget, typeof, charCmp]

private theorem castCharCmp_eval (m : Mem) (le : TempEnv) (id : Ident) (n a : Integers.Int)
    (hget : le.get id = some (.Vint a)) :
    doEvalExpr ge emptyEnv le m (.Ecast (charEq id n) tbool) = some (Val.ofBool (a == n)) := by
  change (match doEvalExpr ge emptyEnv le m (charEq id n) with
    | some v => Cop.semCast v tint tbool m
    | none => none) = _
  rw [charEq_eval m le id n a hget]
  exact boolCast m (a == n)

private theorem after {n j : Nat} {s mid final : State}
    (a : advance ge n s = some mid) (b : advance ge j mid = some final) :
    advance ge (n + j) s = some final := by rw [Nat.add_comm]; exact (advance_add ge n j _ _ a).trans b

private def bFirst : Stmt := firstStmt boundaryBody
private def bSecond : Stmt := tailStmt boundaryBody
private def zeroGuard : Stmt := tailStmt bFirst
private def dotBody : Stmt := falseArm zeroGuard
private def dashBody : Stmt := falseArm bSecond

private theorem boundary_result (m : Mem) (r p : Val) (q a : Integers.Int) (s : Block) (o : Ptrofs)
    (hload : Mem.load .Mint8unsigned m s (Ptrofs.unsigned o) = some (.Vint a)) :
    advance ge (boundaryCount a)
      (.State main boundaryBody boundaryCont emptyEnv (restTemps r p (.Vptr s o) q) m) =
      some (.Returnstate (Val.ofBool (decide (a = 0 ∨ a = 46 ∨ a = 45))) .Kstop m) := by
  let le := restTemps r p (.Vptr s o) q
  let le6 := le.set _t'6 (.Vint a)
  let kz := Cont.Kseq bSecond boundaryCont
  have h2 : advance ge 2 (.State main boundaryBody boundaryCont emptyEnv le m) =
      some (.State main (.Sset _t'6 loadRest) (.Kseq zeroGuard kz) emptyEnv le m) := rfl
  have h3 := advance_once (setStep main _t'6 loadRest (.Kseq zeroGuard kz) le m _
    (loadRest_eval m s o le a rfl hload))
  have h4 : advance ge 1 (.State main .Sskip (.Kseq zeroGuard kz) emptyEnv le6 m) =
      some (.State main zeroGuard kz emptyEnv le6 m) := rfl
  have zeroStep : advance ge 1 (.State main zeroGuard kz emptyEnv le6 m) =
      some (.State main (if a == 0 then trueArm zeroGuard else dotBody) kz emptyEnv le6 m) :=
    advance_once (ifStep main (charEq _t'6 0) (trueArm zeroGuard) dotBody kz le6 m _
      (a == 0) (charEq_eval m le6 _t'6 0 a rfl) (intBool m (a == 0)))
  have h5 := after (after (after h2 h3) h4) zeroStep
  by_cases hz : a = 0
  · have hb : (a == 0) = true := beq_iff_eq.mpr hz
    rw [hb] at h5
    simp only [ite_true] at h5
    simp only [boundaryCount, hz, true_or, decide_true]
    exact after h5 (show advance ge 6 _ = some _ from rfl)
  · have hb : (a == 0) = false := beq_eq_false_iff_ne.mpr hz
    rw [hb] at h5
    simp only [ite_false, Bool.false_eq_true] at h5
    let le7 := le6.set _t'7 (.Vint a)
    let dotSet := Expr.Ecast (charEq _t'7 46) tbool
    have h6 : advance ge 1 (.State main dotBody kz emptyEnv le6 m) =
        some (.State main (.Sset _t'7 loadRest) (.Kseq (.Sset _t'4 dotSet) kz) emptyEnv le6 m) := rfl
    have h7 := advance_once (setStep main _t'7 loadRest (.Kseq (.Sset _t'4 dotSet) kz) le6 m _
      (loadRest_eval m s o le6 a rfl hload))
    have h8 : advance ge 1 (.State main .Sskip (.Kseq (.Sset _t'4 dotSet) kz) emptyEnv le7 m) =
        some (.State main (.Sset _t'4 dotSet) kz emptyEnv le7 m) := rfl
    have h9 := advance_once (setStep main _t'4 dotSet kz le7 m _
      (castCharCmp_eval m le7 _t'7 46 a rfl))
    let le4 := le7.set _t'4 (Val.ofBool (a == 46))
    have h10 : advance ge 1 (.State main .Sskip kz emptyEnv le4 m) =
        some (.State main bSecond boundaryCont emptyEnv le4 m) := rfl
    have h11 : advance ge 1 (.State main bSecond boundaryCont emptyEnv le4 m) =
        some (.State main (if a == 46 then trueArm bSecond else dashBody) boundaryCont emptyEnv le4 m) :=
      advance_once (ifStep main (.Etempvar _t'4 tint) (trueArm bSecond) dashBody boundaryCont le4 m _
        (a == 46) rfl (intBool m (a == 46)))
    have hdot := after (after (after (after (after h6 h7) h8) h9) h10) h11
    by_cases hd : a = 46
    · have hd' : (a == 46) = true := beq_iff_eq.mpr hd
      simp only [le4, hd', ite_true] at hdot
      simp only [boundaryCount, hd, true_or]
      exact after (after h5 hdot) (show advance ge 3 _ = some _ from rfl)
    · have hd' : (a == 46) = false := beq_eq_false_iff_ne.mpr hd
      simp only [le4, hd', ite_false, Bool.false_eq_true] at hdot
      let le4' := le7.set _t'4 (Val.ofBool false)
      let le5 := le4'.set _t'5 (.Vint a)
      let dashSet := Expr.Ecast (charEq _t'5 45) tbool
      let kd := Cont.Kseq (.Sset _t'3 dashSet) (.Kseq (tailStmt dashBody) boundaryCont)
      have h13 : advance ge 2 (.State main dashBody boundaryCont emptyEnv le4' m) =
          some (.State main (.Sset _t'5 loadRest) kd emptyEnv le4' m) := rfl
      have h14 := advance_once (setStep main _t'5 loadRest kd le4' m _
        (loadRest_eval m s o le4' a rfl hload))
      have h15 : advance ge 1 (.State main .Sskip kd emptyEnv le5 m) =
          some (.State main (.Sset _t'3 dashSet) (.Kseq (tailStmt dashBody) boundaryCont) emptyEnv le5 m) := rfl
      have h16 := advance_once (setStep main _t'3 dashSet (.Kseq (tailStmt dashBody) boundaryCont) le5 m _
        (castCharCmp_eval m le5 _t'5 45 a rfl))
      have h17 : advance ge 1 (.State main .Sskip (.Kseq (tailStmt dashBody) boundaryCont) emptyEnv
          (le5.set _t'3 (Val.ofBool (a == 45))) m) = some (.State main (tailStmt dashBody) boundaryCont
          emptyEnv (le5.set _t'3 (Val.ofBool (a == 45))) m) := rfl
      have finish (b : Bool) : advance ge 3 (.State main (tailStmt dashBody) boundaryCont emptyEnv
          (le5.set _t'3 (Val.ofBool b)) m) = some (.Returnstate (Val.ofBool b) .Kstop m) := by
        cases b <;> rfl
      simp only [boundaryCount, hz, hd, false_or]
      have hdash : (a == 45) = decide (a = 45) := by
        by_cases h : a = 45
        · rw [beq_iff_eq.mpr h, decide_eq_true h]
        · rw [beq_eq_false_iff_ne.mpr h, decide_eq_false h]
      rw [← hdash]
      exact after (after h5 hdot) (after (after (after (after (after h13 h14) h15) h16) h17) (finish _))

theorem valid_strings_refine (contracts : StringContracts) (m : Mem)
    (s p : Block) (so po : Ptrofs) (xs ys : Bytes)
    (hs : CString m s so xs) (hp : CString m p po ys) :
    Steps (SStep ge (FunctionEntry2 ge))
      (.Callstate (.Internal main) [.Vptr s so, .Vptr p po] .Kstop m)
      (.Returnstate (Val.ofBool (Shirudo.TreeOverlap.prefixMatches xs ys)) .Kstop m) := by
  have rs := cstring_weak m s so xs hs 0 (Nat.zero_le _)
  have rp := cstring_weak m p po ys hp 0 (Nat.zero_le _)
  rw [Int.ofNat_zero, Int.add_zero] at rs rp
  have checks := advance_sound (checked_ptrs m s p so po (ptr_bool m s so rs) (ptr_bool m p po rp))
  have firstByte := cstring_at m p po ys hp 0 (Nat.zero_le _)
  rw [Int.ofNat_zero, Int.add_zero, List.drop_zero] at firstByte
  cases ys with
  | nil =>
    have hload : Mem.load .Mint8unsigned m p (Ptrofs.unsigned po) = some (.Vint 0) := firstByte
    exact checks.trans (advance_sound (prefix_empty m (.Vptr s so) p po hload))
  | cons y ys =>
    have hy := hp.valid y (List.mem_cons_self)
    obtain ⟨q, hq, hzero, _, _⟩ := charValue_number y hy.2
    have hload : Mem.load .Mint8unsigned m p (Ptrofs.unsigned po) = some (.Vint q) := by
      rw [List.headD_cons, hq] at firstByte
      exact firstByte
    have ready := advance_sound (prefix_nonempty m s p so po q hload
      (fun h => Nat.ne_of_gt hy.1 (hzero.mp h)))
    let k := helperCont (.Vptr s so) (.Vptr p po) q
    have helperRun := str_after_prefix_refines contracts m s p so po xs (y :: ys) k hs hp
    change Steps _ _ (.Returnstate _ k m) at helperRun
    have resultModel : Shirudo.TreeOverlap.prefixMatches xs (y :: ys) =
        (if xs.take (y :: ys).length = y :: ys then Shirudo.TreeOverlap.boundary (xs.drop (y :: ys).length)
         else false) := by
      change Shirudo.TreeOverlap.continues xs (y :: ys) = _
      exact continues_eq xs (y :: ys)
    by_cases hmatch : xs.take (y :: ys).length = y :: ys
    · rw [ite_eq_left hmatch] at helperRun
      rw [resultModel, ite_eq_left hmatch]
      let n := (y :: ys).length
      let rest := Ptrofs.add so (Ptrofs.of_int64 (size n))
      have hn : n ≤ xs.length := by
        have h := congrArg List.length hmatch
        rw [List.length_take] at h
        change min n xs.length = n at h
        omega
      have hoff : Ptrofs.unsigned rest = Ptrofs.unsigned so + n :=
        ptr_add so n (by have := hs.range; omega)
      have hrest := cstring_weak m s so xs hs n hn
      rw [← hoff] at hrest
      have hbyte := cstring_at m s so xs hs n hn
      rw [← hoff] at hbyte
      obtain ⟨a, ha, a0, a45, a46⟩ := charValue_number _ (headD_lt m s so xs hs n)
      rw [ha] at hbyte
      have hin (c : Nat) (hc : c ∈ xs.drop n) : 0 < c :=
        (hs.valid c (List.mem_of_mem_drop hc)).1
      have hmodel : Shirudo.TreeOverlap.boundary (xs.drop n) =
          decide (a = 0 ∨ a = 46 ∨ a = 45) := by
        rw [boundary_eq _ hin]
        have h := or_congr a0 (or_congr a46 a45)
        by_cases hel : (xs.drop n).headD 0 = 0 ∨ (xs.drop n).headD 0 = 46 ∨ (xs.drop n).headD 0 = 45
        · rw [decide_eq_true hel, decide_eq_true (h.mpr hel)]
        · rw [decide_eq_false hel, decide_eq_false (fun her => hel (h.mp her))]
      change Steps _ _ (.Returnstate (Val.ofBool (Shirudo.TreeOverlap.boundary (xs.drop n))) .Kstop m)
      rw [hmodel]
      exact checks.trans (ready.trans (helperRun.trans
        ((advance_sound (boundary_pointer m (.Vptr s so) (.Vptr p po) q s rest (ptr_bool m s rest hrest))).trans
          (advance_sound (boundary_result m (.Vptr s so) (.Vptr p po) q a s rest hbyte)))))
    · rw [ite_eq_right hmatch] at helperRun
      rw [resultModel, ite_eq_right hmatch]
      exact checks.trans (ready.trans (helperRun.trans
        (advance_sound (no_match m (.Vptr s so) (.Vptr p po) q))))

/-- A null release returns false without consulting the prefix argument. -/
theorem null_release_refines (m : Mem) (p : Val) :
    Steps (SStep ge (FunctionEntry2 ge))
      (.Callstate (.Internal main) [nullPtr, p] .Kstop m)
      (.Returnstate (Val.ofBool false) .Kstop m) :=
  advance_sound (release_null m p)

/-- A null prefix returns false when the release is a valid C string. -/
theorem null_prefix_refines (m : Mem) (s : Block) (so : Ptrofs) (xs : Bytes)
    (hs : CString m s so xs) :
    Steps (SStep ge (FunctionEntry2 ge))
      (.Callstate (.Internal main) [.Vptr s so, nullPtr] .Kstop m)
      (.Returnstate (Val.ofBool false) .Kstop m) := by
  have hr := cstring_weak m s so xs hs 0 (Nat.zero_le _)
  rw [Int.ofNat_zero, Int.add_zero] at hr
  exact advance_sound (prefix_null m s so (ptr_bool m s so hr))

private theorem return_stops (r : Val) (m : Mem) :
    ∀ t next, ¬ Step2 ge (.Returnstate r .Kstop m) t next := by
  intro t next h
  cases h

/-- Every finite execution prefix is silent and reaches the same model result
when continued. The two external calls are covered by `StringContracts`. -/
theorem valid_strings_all_prefixes (contracts : StringContracts) (m : Mem)
    (s p : Block) (so po : Ptrofs) (xs ys : Bytes)
    (hs : CString m s so xs) (hp : CString m p po ys) :
    ∀ t reached,
      Star (Step2 ge) (.Callstate (.Internal main) [.Vptr s so, .Vptr p po] .Kstop m) t reached →
      t = E0 ∧ Steps (SStep ge (FunctionEntry2 ge)) reached
        (.Returnstate (Val.ofBool (Shirudo.TreeOverlap.prefixMatches xs ys)) .Kstop m) :=
  all_prefixes Release_prefix.prog (valid_strings_refine contracts m s p so po xs ys hs hp) (return_stops _ m)

theorem null_release_all_prefixes (m : Mem) (p : Val) :
    ∀ t reached,
      Star (Step2 ge) (.Callstate (.Internal main) [nullPtr, p] .Kstop m) t reached →
      t = E0 ∧ Steps (SStep ge (FunctionEntry2 ge)) reached (.Returnstate (Val.ofBool false) .Kstop m) :=
  all_prefixes Release_prefix.prog (null_release_refines m p) (return_stops _ m)

theorem null_prefix_all_prefixes (m : Mem) (s : Block) (so : Ptrofs) (xs : Bytes)
    (hs : CString m s so xs) :
    ∀ t reached,
      Star (Step2 ge) (.Callstate (.Internal main) [.Vptr s so, nullPtr] .Kstop m) t reached →
      t = E0 ∧ Steps (SStep ge (FunctionEntry2 ge)) reached (.Returnstate (Val.ofBool false) .Kstop m) :=
  all_prefixes Release_prefix.prog (null_prefix_refines m s so xs hs) (return_stops _ m)

/-- Accessibility rules out an infinite execution. CLean's determinacy
makes each actual successor the successor along the terminating witness. -/
private theorem terminates {source final : State}
    (run : Steps (SStep ge (FunctionEntry2 ge)) source final)
    (stop : ∀ t next, ¬ Step2 ge final t next) :
    Acc (fun next current => ∃ t, Step2 ge current t next) source := by
  induction run with
  | refl source =>
    apply Acc.intro
    rintro next ⟨t, h⟩
    exact (stop t next h).elim
  | step source mid dest h1 h2 ih =>
    apply Acc.intro
    rintro next ⟨t, h⟩
    obtain ⟨ht, unique⟩ := step_determ (entryDeterm_functionEntry2 ge)
      (program_symbolsInjective Release_prefix.prog) h1 h
    have he : t = E0 := by cases ht; rfl
    rw [← unique he.symm]
    exact ih stop

theorem valid_strings_terminate (contracts : StringContracts) (m : Mem)
    (s p : Block) (so po : Ptrofs) (xs ys : Bytes)
    (hs : CString m s so xs) (hp : CString m p po ys) :
    Acc (fun next current => ∃ t, Step2 ge current t next)
      (.Callstate (.Internal main) [.Vptr s so, .Vptr p po] .Kstop m) :=
  terminates (valid_strings_refine contracts m s p so po xs ys hs hp) (return_stops _ m)

theorem null_release_terminates (m : Mem) (p : Val) :
    Acc (fun next current => ∃ t, Step2 ge current t next)
      (.Callstate (.Internal main) [nullPtr, p] .Kstop m) :=
  terminates (null_release_refines m p) (return_stops _ m)

theorem null_prefix_terminates (m : Mem) (s : Block) (so : Ptrofs) (xs : Bytes)
    (hs : CString m s so xs) :
    Acc (fun next current => ∃ t, Step2 ge current t next)
      (.Callstate (.Internal main) [.Vptr s so, nullPtr] .Kstop m) :=
  terminates (null_prefix_refines m s so xs hs) (return_stops _ m)

end ReleaseRefinement

#print axioms ReleaseRefinement.valid_strings_refine
#print axioms ReleaseRefinement.valid_strings_all_prefixes
#print axioms ReleaseRefinement.valid_strings_terminate
#print axioms ReleaseRefinement.null_release_all_prefixes
#print axioms ReleaseRefinement.null_prefix_all_prefixes
