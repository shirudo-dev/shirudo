-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import ArchiveScan

open CC Archive_paths ShirudoClight
open CC.Integers (Ptrofs)
namespace ArchiveRefinement

set_option maxRecDepth 8192
set_option maxHeartbeats 3000000
set_option linter.unusedSimpArgs false

abbrev memAt (s : Stmt) (k : Cont) (t : TempEnv) (m : Mem) := State.State member s k emptyEnv t m
abbrev mInitial (n p : Val) := ((createUndefTemps member.fn_temps).set _name n).set _member p
abbrev mInit := first member.fn_body
abbrev mTail := rest member.fn_body
abbrev mSeek := first mTail
abbrev mAfterSeek := rest mTail
abbrev mRet := rest mAfterSeek
abbrev mChecks := first mAfterSeek
abbrev mCompare := rest mChecks
abbrev mMemberTest := rest (first mChecks)
abbrev mFoundTest := first (first (first mChecks))
abbrev mDotTest := rest (first (first mChecks))

abbrev mNameK (t : TempEnv) := Cont.Kcall (some _t'1) member emptyEnv t
  (.Kseq (rest (first mInit)) (.Kseq (rest mInit) (.Kseq mTail .Kstop)))
abbrev mSearchK (t : TempEnv) := Cont.Kcall (some _t'3) member emptyEnv t
  (.Kseq (rest mSeek) (.Kseq mAfterSeek .Kstop))
abbrev mDotSub := chooseTrue mDotTest
abbrev mDotK (t : TempEnv) := Cont.Kcall (some _t'6) member emptyEnv t
  (.Kseq (rest (first mDotSub)) (.Kseq (rest mDotSub)
    (.Kseq mMemberTest (.Kseq mCompare (.Kseq mRet .Kstop)))))
abbrev mMemberK (t : TempEnv) := Cont.Kcall (some _t'9) member emptyEnv t
  (.Kseq (rest (chooseTrue mMemberTest)) (.Kseq mCompare (.Kseq mRet .Kstop)))
abbrev mCompareK (t : TempEnv) := Cont.Kcall (some _t'11) member emptyEnv t
  (.Kseq (rest (chooseTrue mCompare)) (.Kseq mRet .Kstop))

theorem to_name (m : Mem) (b p : Block) (a po : Ptrofs) :
    advance ge 5 (.Callstate (.Internal member) [.Vptr b a, .Vptr p po] .Kstop m) =
      some (.Callstate (.Internal rel) [.Vptr b a] (mNameK (mInitial (.Vptr b a) (.Vptr p po))) m) := rfl

theorem to_name_null_member (m : Mem) (b : Block) (a : Ptrofs) :
    advance ge 5 (.Callstate (.Internal member) [.Vptr b a, nullPtr] .Kstop m) =
      some (.Callstate (.Internal rel) [.Vptr b a] (mNameK (mInitial (.Vptr b a) nullPtr)) m) := rfl

theorem to_null_name (m : Mem) (p : Val) :
    advance ge 5 (.Callstate (.Internal member) [nullPtr, p] .Kstop m) =
      some (.Callstate (.Internal rel) [nullPtr] (mNameK (mInitial nullPtr p)) m) := rfl

theorem mName_rejects (m : Mem) (t : TempEnv) :
    advance ge 7 (.Returnstate falseV (mNameK t) m) = some (ret false m) := by
  have hn : Cop.semUnaryOperation .Onotbool falseV tbool m = some trueV := rfl
  simp only [mNameK, mInit, mTail, member, f_package_member_name_ok, first, rest]
  archive_ticks [hn]
  all_goals rfl

theorem nullMember_rejects (m : Mem) (t : TempEnv) (ht : t.get _member = some nullPtr) :
    advance ge 7 (.Returnstate trueV (mNameK t) m) = some (ret false m) := by
  have harg : Cop.semUnaryOperation .Onotbool nullPtr (tptr tuchar) m = some trueV := rfl
  have hnot : Cop.semUnaryOperation .Onotbool trueV tbool m = some falseV := rfl
  simp only [mNameK, mInit, mTail, member, f_package_member_name_ok, first, rest]
  archive_ticks [ht, harg, hnot]
  all_goals rfl

theorem mSearch (m : Mem) (b p : Block) (a po : Ptrofs) (t : TempEnv)
    (ht : t.get _name = some (.Vptr b a)) (hp : t.get _member = some (.Vptr p po))
    (hm : Cop.boolVal (.Vptr p po) (tptr tuchar) m = some true) :
    advance ge 10 (.Returnstate trueV (mNameK t) m) =
      some (.Callstate strchrDef [.Vptr b a, .Vint 47]
        (mSearchK ((t.set _t'1 trueV).set _t'2 falseV)) m) := by
  have hnot : Cop.semUnaryOperation .Onotbool trueV tbool m = some falseV := rfl
  have harg := not_ptr m p po hm
  simp only [mNameK, mInit, mTail, member, f_package_member_name_ok, first, rest]
  archive_ticks [ht, hp, harg, hnot, doEvalExprlist]
  all_goals rfl

abbrev searched (t : TempEnv) (v : Val) := (t.set _t'3 v).set _slash v
abbrev foundTemps (t : TempEnv) (b : Block) (q : Ptrofs) := (searched t (.Vptr b q)).set _t'4 trueV

theorem mSearch_missing (m : Mem) (t : TempEnv) :
    advance ge 21 (.Returnstate nullPtr (mSearchK t) m) = some (ret false m) := by
  have hn : Cop.boolVal nullPtr (tptr tuchar) m = some false := rfl
  simp only [mSearchK, mAfterSeek, mSeek, mTail, member, f_package_member_name_ok, first, rest]
  archive_ticks [hn]
  all_goals rfl

theorem mSearch_found (m : Mem) (b : Block) (a q : Ptrofs) (t : TempEnv)
    (ht : t.get _name = some (.Vptr b a))
    (hv : Cop.boolVal (.Vptr b q) (tptr tuchar) m = some true)
    (he : Cop.semBinaryOperation ge.genv_cenv .One (.Vptr b q) (tptr tuchar)
      (.Vptr b a) (tptr tuchar) m = some trueV) :
    advance ge 15 (.Returnstate (.Vptr b q) (mSearchK t) m) =
      some (.Callstate strncmpDef [.Vptr b a, .Vptr (litBlock ___stringlit_3) 0, .Vlong (size 2)]
        (mDotK (foundTemps t b q)) m) := by
  simp only [mSearchK, mAfterSeek, mSeek, mTail, member, f_package_member_name_ok, first, rest]
  archive_ticks [ht, hv, he, sizeof_3, size_sub3, doEvalExprlist]
  all_goals rfl

theorem mDot_rejects (m : Mem) (t : TempEnv) :
    advance ge 14 (.Returnstate falseV (mDotK t) m) = some (ret false m) := by
  have hc : Cop.semCast (.Vlong (size 2)) tulong tulong m = some (.Vlong (size 2)) := rfl
  have hn : Cop.semUnaryOperation .Onotbool (.Vlong (size 2)) tulong m = some falseV := rfl
  simp only [mDotK, mDotSub, mDotTest, mCompare, mRet, mChecks, mMemberTest, mAfterSeek, mTail,
    member, f_package_member_name_ok, first, rest, chooseTrue]
  archive_ticks [size_sub3, hc, hn]
  all_goals rfl

abbrev dotOKTemps (t : TempEnv) (r : Integers.Int) :=
  (((t.set _t'6 (.Vint r)).set _t'7 (.Vlong (size 0))).set _t'5 trueV)

theorem long_not_zero (m : Mem) :
    Cop.semUnaryOperation .Onotbool (.Vlong (size 0)) tulong m = some trueV := rfl

theorem mDot_accepts (m : Mem) (p : Block) (po : Ptrofs) (t : TempEnv) (r : Integers.Int)
    (hr : r ≠ 0) (ht : t.get _member = some (.Vptr p po)) :
    advance ge 10 (.Returnstate (.Vint r) (mDotK t) m) =
      some (.Callstate (.Internal rel) [.Vptr p po] (mMemberK (dotOKTemps t r)) m) := by
  have hb := int_bool m r hr
  have hc : Cop.semCast (.Vint (Integers.Int.repr 0)) tint tulong m = some (.Vlong (size 0)) := rfl
  simp only [mDotK, mDotSub, mDotTest, mCompare, mRet, mChecks, mMemberTest, mAfterSeek, mTail,
    member, f_package_member_name_ok, first, rest, chooseTrue]
  archive_ticks [ht, hb, hc, long_not_zero, doEvalExprlist]
  all_goals rfl

theorem mMember_rejects (m : Mem) (t : TempEnv) :
    advance ge 8 (.Returnstate falseV (mMemberK t) m) = some (ret false m) := by
  have hc : Cop.semCast falseV tbool tbool m = some falseV := rfl
  simp only [mMemberK, mMemberTest, mCompare, mRet, mChecks, mAfterSeek, mTail,
    member, f_package_member_name_ok, first, rest, chooseTrue]
  archive_ticks [hc]
  all_goals rfl

theorem mMember_accepts (m : Mem) (b p : Block) (q po : Ptrofs) (t : TempEnv)
    (hm : t.get _member = some (.Vptr p po)) (hs : t.get _slash = some (.Vptr b q)) :
    advance ge 7 (.Returnstate trueV (mMemberK t) m) =
      some (.Callstate strcmpDef [.Vptr b (ptrAdd q 1), .Vptr p po]
        (mCompareK ((t.set _t'9 trueV).set _t'8 trueV)) m) := by
  have hc : Cop.semCast trueV tbool tbool m = some trueV := rfl
  simp only [mMemberK, mMemberTest, mCompare, mRet, mChecks, mAfterSeek, mTail,
    member, f_package_member_name_ok, first, rest, chooseTrue]
  archive_ticks [hm, hs, hc, ptr_plus_one, doEvalExprlist]
  all_goals rfl

theorem mCompare_eq (m : Mem) (t : TempEnv) :
    advance ge 5 (.Returnstate falseV (mCompareK t) m) = some (ret true m) := by
  simp only [mCompareK, mCompare, mRet, mChecks, mAfterSeek, mTail, member,
    f_package_member_name_ok, first, rest, chooseTrue]
  archive_ticks [not_int_zero]
  all_goals rfl

theorem mCompare_ne (m : Mem) (t : TempEnv) (r : Integers.Int) (hr : r ≠ 0) :
    advance ge 5 (.Returnstate (.Vint r) (mCompareK t) m) = some (ret false m) := by
  have hnot := notInt m r hr
  simp only [mCompareK, mCompare, mRet, mChecks, mAfterSeek, mTail, member,
    f_package_member_name_ok, first, rest, chooseTrue]
  archive_ticks [hnot]
  all_goals rfl

end ArchiveRefinement
