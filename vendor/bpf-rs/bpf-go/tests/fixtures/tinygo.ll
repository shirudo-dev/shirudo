; SPDX-License-Identifier: BSD-2-Clause
; Copyright (c) 2026 Authors of shirudo
;
; Lines of TinyGo 0.45.0's IR (-opt=2, the maixbit target) for a program
; with a hash map and a .rodata setting, cut down to what the first pass
; reads and edits; the metadata is renumbered.
; ModuleID = 'main'
source_filename = "main"
target datalayout = "e-m:e-p:64:64-i64:64-i128:128-n32:64-S128"
target triple = "riscv64-unknown-none"

%main.execMap = type { ptr, ptr, ptr, ptr }

@"runtime$string.98" = internal unnamed_addr constant [4 x i8] c"nil$", align 1, !dbg !5
@"machine$alloc.46" = internal global [130 x i8] zeroinitializer, align 1
@execs = internal global %main.execMap zeroinitializer, section ".maps", align 8, !dbg !9
@deny_open = internal global i32 0, section ".rodata", align 4, !dbg !30
@_sbss = external global [0 x i8], align 1

; Function Attrs: nounwind
declare ptr @__shirudo_go_map_lookup_elem(ptr captures(none), ptr captures(none)) local_unnamed_addr #0

; Function Attrs: cold noreturn nounwind memory(inaccessiblemem: write)
declare void @llvm.trap() #1

; Function Attrs: nounwind
define internal fastcc void @runtime.printstring(ptr readonly captures(none) %s.data, i64 range(i64 3, 36) %s.len) unnamed_addr #2 !dbg !40 {
entry:
  ret void
}

; Function Attrs: nounwind
define internal fastcc void @"(runtime.plainError).Error$invoke"() unnamed_addr #2 {
entry:
  tail call fastcc void @runtime.printstring(ptr @"runtime$string.98", i64 3)
  store i8 0, ptr @"machine$alloc.46", align 1
  ret void
}

; Function Attrs: noinline nounwind
define noundef i32 @count_exec(ptr readnone captures(none) %ctx) local_unnamed_addr #3 section "tp_btf/sched_process_exec" !dbg !44 {
entry:
  %stackalloc1 = alloca [4 x i8], align 4
  %0 = load volatile i32, ptr @deny_open, align 4
  store i32 %0, ptr %stackalloc1, align 4
  %1 = call ptr @__shirudo_go_map_lookup_elem(ptr nonnull @execs, ptr nonnull %stackalloc1) #4
  ret i32 0
}

; The entry function of the riscv64 image.
define void @main() local_unnamed_addr #2 {
entry:
  store i8 0, ptr @_sbss, align 1
  ret void
}

attributes #0 = { "target-cpu"="generic-rv64" "target-features"="+64bit,+a,+c,+d,+f,+m,+zaamo,+zalrsc,+zicsr,+zifencei,+zmmul,-relax" }
attributes #1 = { cold noreturn nounwind memory(inaccessiblemem: write) }
attributes #2 = { nounwind memory(readwrite, target_mem0: none, target_mem1: none) "target-cpu"="generic-rv64" "target-features"="+64bit,+a,+c,+d,+f,+m,+zaamo,+zalrsc,+zicsr,+zifencei,+zmmul,-relax" }
attributes #3 = { noinline nounwind "target-cpu"="generic-rv64" "target-features"="+64bit,+a,+c,+d,+f,+m,+zaamo,+zalrsc,+zicsr,+zifencei,+zmmul,-relax" }
attributes #4 = { nounwind }

!llvm.dbg.cu = !{!0}
!llvm.ident = !{!2}
!llvm.module.flags = !{!3, !4, !50}

!0 = distinct !DICompileUnit(language: DW_LANG_C99, file: !1, producer: "TinyGo", isOptimized: true, runtimeVersion: 0, emissionKind: FullDebug, globals: !49)
!1 = !DIFile(filename: "tp_hash.bpf.go", directory: "/work/mod")
!2 = !{!"TinyGo version 0.45.0"}
!3 = !{i32 2, !"Debug Info Version", i32 3}
!4 = !{i32 7, !"Dwarf Version", i32 4}
!5 = !DIGlobalVariableExpression(var: !6, expr: !DIExpression())
!6 = distinct !DIGlobalVariable(name: "runtime$string", scope: !1, file: !1, line: 1, type: !7, isLocal: true, isDefinition: true, align: 8)
!7 = !DICompositeType(tag: DW_TAG_array_type, baseType: !8, size: 32, align: 8, elements: !22)
!8 = !DIBasicType(name: "uint8", size: 8, encoding: DW_ATE_unsigned)
!9 = !DIGlobalVariableExpression(var: !10, expr: !DIExpression())
!10 = distinct !DIGlobalVariable(name: "main.execs", linkageName: "execs", scope: !1, file: !1, line: 19, type: !11, isLocal: false, isDefinition: true, align: 64)
!11 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.execMap", baseType: !12)
!12 = !DICompositeType(tag: DW_TAG_structure_type, size: 256, align: 64, elements: !13)
!13 = !{!14, !19, !24, !27}
!14 = !DIDerivedType(tag: DW_TAG_member, name: "type_", baseType: !15, size: 64, align: 64)
!15 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !16, size: 64, align: 64, dwarfAddressSpace: 0)
!16 = !DICompositeType(tag: DW_TAG_array_type, baseType: !17, size: 32, align: 32, elements: !18)
!17 = !DIBasicType(name: "int32", size: 32, encoding: DW_ATE_signed)
!18 = !{!23}
!19 = !DIDerivedType(tag: DW_TAG_member, name: "max_entries", baseType: !20, size: 64, align: 64, offset: 64)
!20 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !21, size: 64, align: 64, dwarfAddressSpace: 0)
!21 = !DICompositeType(tag: DW_TAG_array_type, baseType: !17, size: 2048, align: 32, elements: !29)
!22 = !{!28}
!23 = !DISubrange(count: 1, lowerBound: 0)
!24 = !DIDerivedType(tag: DW_TAG_member, name: "key", baseType: !25, size: 64, align: 64, offset: 128)
!25 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !26, size: 64, align: 64, dwarfAddressSpace: 0)
!26 = !DIBasicType(name: "uint32", size: 32, encoding: DW_ATE_unsigned)
!27 = !DIDerivedType(tag: DW_TAG_member, name: "value", baseType: !25, size: 64, align: 64, offset: 192)
!28 = !DISubrange(count: 4, lowerBound: 0)
!29 = !{!31}
!30 = !DIGlobalVariableExpression(var: !32, expr: !DIExpression())
!31 = !DISubrange(count: 64, lowerBound: 0)
!32 = distinct !DIGlobalVariable(name: "main.denyOpen", linkageName: "deny_open", scope: !1, file: !1, line: 21, type: !26, isLocal: false, isDefinition: true, align: 32)
!40 = distinct !DISubprogram(name: "runtime.printstring", linkageName: "runtime.printstring", scope: !1, file: !1, line: 25, type: !41, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition | DISPFlagOptimized, unit: !0, retainedNodes: !43)
!41 = !DISubroutineType(cc: DW_CC_nocall, types: !42)
!42 = !{!26, !26}
!43 = !{}
!44 = distinct !DISubprogram(name: "main.countExec", linkageName: "count_exec", scope: !1, file: !1, line: 23, type: !45, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition | DISPFlagOptimized, unit: !0, retainedNodes: !43)
!45 = !DISubroutineType(types: !46)
!46 = !{!47}
!47 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: null, size: 64, align: 64, dwarfAddressSpace: 0)
!49 = !{!5, !9, !30}
!50 = !{i32 1, !"target-abi", !"lp64"}
