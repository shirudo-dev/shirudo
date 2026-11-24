-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import ArchiveMember

open CC Archive_paths ShirudoClight
open CC.Integers (Ptrofs)
namespace ArchiveRefinement

/-- Every execution follows the proved return path and terminates. -/
theorem rel_path_total (contracts : StringContracts) (m : Mem) (literals : Literals m)
    (b : Block) (a : Ptrofs) (xs : List UInt8) (hs : CString m b a xs) :
    let start := State.Callstate (.Internal rel) [.Vptr b a] .Kstop m
    let final := ret (Shirudo.ArchivePath.relOk (bytes xs)) m
    (∀ t reached, Star (Step2 ge) start t reached → t = E0 ∧ StepsA reached final) ∧
      Acc (fun next current => ∃ t, Step2 ge current t next) start := by
  intro start final
  have run : StepsA start final := rel_path_refines contracts m literals b a xs hs
  exact ⟨all_prefixes Archive_paths.prog run (return_stops ge _ m),
    terminates Archive_paths.prog run (return_stops ge _ m)⟩

/-- Every execution follows the proved return path and terminates. -/
theorem package_member_total (contracts : StringContracts) (m : Mem) (literals : Literals m)
    (b p : Block) (a po : Ptrofs) (xs ys : List UInt8)
    (hs : CString m b a xs) (hp : CString m p po ys) :
    let start := State.Callstate (.Internal member) [.Vptr b a, .Vptr p po] .Kstop m
    let final := ret (Shirudo.ArchivePath.memberNameOk (bytes xs) (bytes ys)) m
    (∀ t reached, Star (Step2 ge) start t reached → t = E0 ∧ StepsA reached final) ∧
      Acc (fun next current => ∃ t, Step2 ge current t next) start := by
  intro start final
  have run : StepsA start final := package_member_refines contracts m literals b p a po xs ys hs hp
  exact ⟨all_prefixes Archive_paths.prog run (return_stops ge _ m),
    terminates Archive_paths.prog run (return_stops ge _ m)⟩

#print axioms rel_path_total
#print axioms package_member_total

end ArchiveRefinement
