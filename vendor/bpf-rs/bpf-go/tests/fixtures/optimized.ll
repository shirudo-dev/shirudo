; SPDX-License-Identifier: BSD-2-Clause
; Copyright (c) 2026 Authors of shirudo
;
; Lines of `opt -O2 -S` (LLVM 23.1.7) output for a Go program with an
; out-of-line function that returns two results, linked with the shim,
; cut down and extended with functions of other return types for the
; second pass; the metadata is renumbered.
; ModuleID = 'linked.bc'
source_filename = "llvm-link"
target datalayout = "e-m:e-p:64:64-i64:64-i128:128-n32:64-S128"
target triple = "bpf"

%runtime._string = type { ptr, i64 }

@_license = dso_local global [13 x i8] c"Dual BSD/GPL\00", section "license", align 1, !dbg !0

; Function Attrs: noinline nounwind
define i32 @multiret(ptr readnone captures(none) %ctx) local_unnamed_addr #0 section "tp_btf/sched_process_exec" !dbg !20 {
entry:
  %0 = tail call i64 inttoptr (i64 5 to ptr)() #2, !dbg !30
  %1 = tail call fastcc { i64, i64 } @main.divmod(i64 %0), !dbg !30
  %2 = extractvalue { i64, i64 } %1, 0, !dbg !30
  %3 = extractvalue { i64, i64 } %1, 1, !dbg !30
  %4 = add nuw nsw i64 %2, %3, !dbg !30
  %5 = trunc i64 %4 to i32, !dbg !30
  ret i32 %5, !dbg !30
}

; Function Attrs: mustprogress nofree noinline norecurse nosync nounwind willreturn memory(none)
define internal fastcc { i64, i64 } @main.divmod(i64 %a) unnamed_addr #1 !dbg !24 {
entry:
  %a.frozen = freeze i64 %a, !dbg !31
  %0 = udiv i64 %a.frozen, 7, !dbg !31
  %1 = mul i64 %0, 7, !dbg !31
  %.decomposed = sub i64 %a.frozen, %1, !dbg !31
  %2 = insertvalue { i64, i64 } zeroinitializer, i64 %0, 0, !dbg !31
  %3 = insertvalue { i64, i64 } %2, i64 %.decomposed, 1, !dbg !31
  ret { i64, i64 } %3, !dbg !31
}

; Function Attrs: noinline nounwind
define internal fastcc void @main.touch(i64 %a) unnamed_addr #1 !dbg !40 {
entry:
  ret void
}

; Function Attrs: noinline nounwind
define internal fastcc ptr @main.pick(i64 %a) unnamed_addr #1 !dbg !41 {
entry:
  ret ptr null
}

; Function Attrs: noinline nounwind
define internal fastcc noundef zeroext i1 @main.odd(i64 %a) unnamed_addr #1 !dbg !42 {
entry:
  %0 = trunc i64 %a to i1
  ret i1 %0
}

; Function Attrs: noinline nounwind
define internal fastcc %runtime._string @main.name(i64 %a) unnamed_addr #1 !dbg !43 {
entry:
  ret %runtime._string zeroinitializer
}

; Function Attrs: noinline nounwind
define internal fastcc { i64, i1 } @main.check(i64 %a) unnamed_addr #1 !dbg !44 {
entry:
  ret { i64, i1 } zeroinitializer
}

; Function Attrs: noinline nounwind
define dso_local i32 @shim_program(ptr noundef %ctx) #0 section "tp_btf/sched_switch" !dbg !50 {
entry:
  ret i32 0
}

attributes #0 = { noinline nounwind "no-jump-tables"="true" "target-cpu"="v4" }
attributes #1 = { mustprogress nofree noinline norecurse nosync nounwind willreturn memory(none) "no-jump-tables"="true" "target-cpu"="v4" }
attributes #2 = { nounwind }

!llvm.dbg.cu = !{!2, !10}
!llvm.module.flags = !{!7, !8}

!0 = !DIGlobalVariableExpression(var: !1, expr: !DIExpression())
!1 = distinct !DIGlobalVariable(name: "_license", scope: !2, file: !3, line: 6, type: !4, isLocal: false, isDefinition: true)
!2 = distinct !DICompileUnit(language: DW_LANG_C11, file: !3, producer: "clang version 23.1.7", isOptimized: true, runtimeVersion: 0, emissionKind: FullDebug, globals: !9, splitDebugInlining: false, nameTableKind: None)
!3 = !DIFile(filename: "shim/shim.c", directory: "/work")
!4 = !DICompositeType(tag: DW_TAG_array_type, baseType: !5, size: 104, elements: !6)
!5 = !DIBasicType(name: "char", size: 8, encoding: DW_ATE_signed_char)
!6 = !{!14}
!7 = !{i32 7, !"Dwarf Version", i32 5}
!8 = !{i32 2, !"Debug Info Version", i32 3}
!9 = !{!0}
!10 = distinct !DICompileUnit(language: DW_LANG_C99, file: !11, producer: "TinyGo", isOptimized: true, runtimeVersion: 0, emissionKind: FullDebug)
!11 = !DIFile(filename: "multiret.bpf.go", directory: "/work/mod")
!12 = !DIBasicType(name: "uint64", size: 64, encoding: DW_ATE_unsigned)
!13 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: null, size: 64, align: 64, dwarfAddressSpace: 0)
!14 = !DISubrange(count: 13)
!20 = distinct !DISubprogram(name: "main.multiret", linkageName: "multiret", scope: !11, file: !11, line: 17, type: !21, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition | DISPFlagOptimized, unit: !10, retainedNodes: !23)
!21 = !DISubroutineType(types: !22)
!22 = !{!13}
!23 = !{}
!24 = distinct !DISubprogram(name: "main.divmod", linkageName: "main.divmod", scope: !11, file: !11, line: 11, type: !25, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition | DISPFlagOptimized, unit: !10, retainedNodes: !23)
!25 = !DISubroutineType(cc: DW_CC_nocall, types: !26)
!26 = !{!12, !12}
!30 = !DILocation(line: 18, column: 2, scope: !20)
!31 = !DILocation(line: 12, column: 2, scope: !24)
!40 = distinct !DISubprogram(name: "main.touch", linkageName: "main.touch", scope: !11, file: !11, line: 20, type: !45, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition | DISPFlagOptimized, unit: !10, retainedNodes: !23)
!41 = distinct !DISubprogram(name: "main.pick", linkageName: "main.pick", scope: !11, file: !11, line: 21, type: !45, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition | DISPFlagOptimized, unit: !10, retainedNodes: !23)
!42 = distinct !DISubprogram(name: "main.odd", linkageName: "main.odd", scope: !11, file: !11, line: 22, type: !45, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition | DISPFlagOptimized, unit: !10, retainedNodes: !23)
!43 = distinct !DISubprogram(name: "main.name", linkageName: "main.name", scope: !11, file: !11, line: 23, type: !45, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition | DISPFlagOptimized, unit: !10, retainedNodes: !23)
!44 = distinct !DISubprogram(name: "main.check", linkageName: "main.check", scope: !11, file: !11, line: 24, type: !45, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition | DISPFlagOptimized, unit: !10, retainedNodes: !23)
!45 = !DISubroutineType(cc: DW_CC_nocall, types: !46)
!46 = !{!12}
!50 = distinct !DISubprogram(name: "shim_program", scope: !3, file: !3, line: 30, type: !51, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition | DISPFlagOptimized, unit: !2, retainedNodes: !23)
!51 = !DISubroutineType(types: !52)
!52 = !{!53, !13}
!53 = !DIBasicType(name: "int", size: 32, encoding: DW_ATE_signed)
