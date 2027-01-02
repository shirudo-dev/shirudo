; SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
; Copyright (c) 2026 Authors of shirudo
;
; What the TinyGo stub writes for t3024 in place of TinyGo's IR: one
; //go:section program as TinyGo 0.45.0 writes it for its maixbit target,
; with the riscv64 triple, the CPU and features of that target in the
; attribute group, and a subroutine type that holds the parameter alone.
; main is the entry function of the riscv64 image, which the build drops.

; ModuleID = 'main'
source_filename = "main"
target datalayout = "e-m:e-p:64:64-i64:64-i128:128-n32:64-S128"
target triple = "riscv64-unknown-none"

; Function Attrs: minsize mustprogress nofree noinline norecurse nosync nounwind optsize willreturn memory(none)
define noundef i32 @handle_exec(ptr readnone captures(none) %ctx) local_unnamed_addr #0 section "tp_btf/sched_process_exec" !dbg !6 {
entry:
    #dbg_value(ptr %ctx, !11, !DIExpression(), !12)
  ret i32 0, !dbg !13
}

define void @main() local_unnamed_addr #0 {
entry:
  ret void
}

attributes #0 = { minsize mustprogress nofree noinline norecurse nosync nounwind optsize willreturn memory(none) "target-cpu"="generic-rv64" "target-features"="+64bit,+a,+c,+d,+f,+m,+zaamo,+zalrsc,+zicsr,+zifencei,+zmmul,-relax" }

!llvm.dbg.cu = !{!0}
!llvm.ident = !{!2}
!llvm.module.flags = !{!3, !4, !5}

!0 = distinct !DICompileUnit(language: DW_LANG_C99, file: !1, producer: "TinyGo", isOptimized: true, runtimeVersion: 0, emissionKind: FullDebug)
!1 = !DIFile(filename: "<unknown>", directory: "")
!2 = !{!"TinyGo version 0.45.0"}
!3 = !{i32 2, !"Debug Info Version", i32 3}
!4 = !{i32 7, !"Dwarf Version", i32 4}
!5 = !{i32 1, !"target-abi", !"lp64"}
!6 = distinct !DISubprogram(name: "main.handleExec", linkageName: "handle_exec", scope: !7, file: !7, line: 10, type: !8, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition | DISPFlagOptimized, unit: !0, retainedNodes: !10)
!7 = !DIFile(filename: "probe.bpf.go", directory: "upatch.invalid/program")
!8 = !DISubroutineType(types: !9)
!9 = !{!14}
!10 = !{!11}
!11 = !DILocalVariable(name: "ctx", arg: 1, scope: !6, file: !7, line: 10, type: !14)
!12 = !DILocation(line: 10, column: 6, scope: !6)
!13 = !DILocation(line: 11, column: 2, scope: !6)
!14 = !DIDerivedType(tag: DW_TAG_pointer_type, name: "unsafe.Pointer", baseType: null, size: 64, align: 64, dwarfAddressSpace: 0)
