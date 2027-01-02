// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The first pass on lines of TinyGo's IR.

use bpf_go::ir::{ShimSymbols, prepare, shim_symbols};

const TINYGO: &str = include_str!("fixtures/tinygo.ll");

fn line<'a>(ir: &'a str, start: &str) -> &'a str {
    ir.lines()
        .find(|l| l.starts_with(start))
        .unwrap_or_else(|| panic!("no line starts with {start}"))
}

/// The fixture with one line replaced, and the error of the first pass
/// on it.
fn error_after(from: &str, to: &str) -> String {
    assert!(TINYGO.contains(from), "{from}");
    match prepare(&TINYGO.replacen(from, to, 1)) {
        Ok(_) => panic!("no error after replacing {from}"),
        Err(e) => e,
    }
}

#[test]
fn retargets_the_module_to_bpf() {
    let p = prepare(TINYGO).unwrap();
    assert_eq!(line(&p.ir, "target triple"), r#"target triple = "bpfel""#);
    assert_eq!(
        line(&p.ir, "target datalayout"),
        r#"target datalayout = "e-m:e-p:64:64-i64:64-i128:128-n32:64-S128""#
    );
}

#[test]
fn keeps_every_sectioned_symbol_external() {
    let p = prepare(TINYGO).unwrap();
    assert_eq!(p.public, ["execs", "deny_open", "count_exec"]);
    assert!(line(&p.ir, "@execs").starts_with("@execs = global %main.execMap"));
    // TinyGo's own globals stay internal for globaldce to drop.
    assert!(line(&p.ir, "@\"machine_alloc.46\"").contains("= internal global"));
}

#[test]
fn makes_rodata_settings_constant() {
    let p = prepare(TINYGO).unwrap();
    assert_eq!(
        line(&p.ir, "@deny_open"),
        r#"@deny_open = constant i32 0, section ".rodata", align 4, !dbg !30"#
    );
}

#[test]
fn sets_the_cpu_and_turns_off_jump_tables_in_function_attributes() {
    let p = prepare(TINYGO).unwrap();
    // A declaration's group: v4, no riscv64 features, nothing added.
    assert_eq!(
        line(&p.ir, "attributes #0"),
        r#"attributes #0 = { "target-cpu"="v4" }"#
    );
    // An intrinsic's group carries no CPU and stays as it is.
    assert_eq!(
        line(&p.ir, "attributes #1"),
        "attributes #1 = { cold noreturn nounwind memory(inaccessiblemem: write) }"
    );
    assert_eq!(
        line(&p.ir, "attributes #3"),
        r#"attributes #3 = { noinline nounwind "target-cpu"="v4" "no-jump-tables"="true" }"#
    );
    // A call site's group is no function's.
    assert_eq!(line(&p.ir, "attributes #4"), "attributes #4 = { nounwind }");
}

#[test]
fn adds_a_cpu_to_a_defined_function_without_one() {
    let ir = TINYGO.replace(
        r#"attributes #3 = { noinline nounwind "target-cpu"="generic-rv64" "#,
        "attributes #3 = { noinline nounwind ",
    );
    let p = prepare(&ir).unwrap();
    assert_eq!(
        line(&p.ir, "attributes #3"),
        r#"attributes #3 = { noinline nounwind "target-cpu"="v4" "no-jump-tables"="true" }"#
    );
}

#[test]
fn renames_dollar_names_but_not_string_contents() {
    let p = prepare(TINYGO).unwrap();
    assert!(!p.ir.contains("@\"runtime$string.98\""));
    assert!(line(&p.ir, "@\"runtime_string.98\"").contains(r#"c"nil$""#));
    assert!(
        p.ir.contains("call fastcc void @runtime.printstring(ptr @\"runtime_string.98\", i64 3)")
    );
    assert!(p.ir.contains("store i8 0, ptr @\"machine_alloc.46\""));
    assert!(p.ir.contains("@\"(runtime.plainError).Error_invoke\"()"));
    // Debug names are not symbol names.
    assert!(p.ir.contains(r#"!DIGlobalVariable(name: "runtime$string""#));
}

#[test]
fn drops_the_file_of_a_string_constant() {
    // It names the directory TinyGo builds in.
    let p = prepare(TINYGO).unwrap();
    assert!(line(&p.ir, "!6 = ").contains("scope: !1, line: 1, type: !7"));
    // A map, a setting and a function keep theirs.
    for node in ["!10 = ", "!32 = ", "!40 = "] {
        assert!(line(&p.ir, node).contains("file: !1"), "{node}");
    }
}

#[test]
fn drops_the_file_of_a_string_constant_the_compiler_folded() {
    // A string the program only compares leaves its debug information.
    let node = "!90 = distinct !DIGlobalVariable(scope: null, file: !1, line: 1, type: !7, isLocal: true, isDefinition: true)";
    let p = prepare(&format!("{TINYGO}{node}\n")).unwrap();
    assert_eq!(line(&p.ir, "!90 = "), node.replace("file: !1, ", ""));
}

#[test]
fn names_the_map_type_member_type() {
    let p = prepare(TINYGO).unwrap();
    assert!(line(&p.ir, "!14 = ").contains(r#"name: "type", baseType: !15"#));
    assert!(!p.ir.contains(r#""type_""#));
}

#[test]
fn leaves_every_other_line_as_it_was() {
    let p = prepare(TINYGO).unwrap();
    let changed = TINYGO
        .lines()
        .zip(p.ir.lines())
        .filter(|(a, b)| a != b)
        .count();
    assert_eq!(TINYGO.lines().count(), p.ir.lines().count());
    // The triple, 4 globals, a define, a call, a store, 3 groups, a member
    // and the variable of a string constant.
    assert_eq!(changed, 13);
}

#[test]
fn refuses_an_attribute_group_it_cannot_read() {
    let e = error_after("attributes #3 = { noinline", "attributes #3 = noinline {");
    assert!(
        e.starts_with("line 60: cannot read the attribute group"),
        "{e}"
    );
}

#[test]
fn refuses_a_cpu_given_twice() {
    let e = error_after(
        r#"attributes #3 = { noinline"#,
        r#"attributes #3 = { "target-cpu"="x" noinline"#,
    );
    assert!(
        e.starts_with("line 60: attribute target-cpu given twice"),
        "{e}"
    );
}

#[test]
fn refuses_a_function_without_an_attribute_group() {
    let e = error_after(
        "local_unnamed_addr #3 section",
        "local_unnamed_addr section",
    );
    assert!(
        e.starts_with("line 41: the function has no attribute group"),
        "{e}"
    );
}

#[test]
fn refuses_a_group_a_function_uses_but_the_module_lacks() {
    let e = error_after(
        "local_unnamed_addr #3 section",
        "local_unnamed_addr #9 section",
    );
    assert_eq!(
        e,
        "attribute group #9 is used by a function but not defined"
    );
}

#[test]
fn refuses_a_global_it_cannot_read() {
    let e = error_after("@_sbss = external global", "@_sbss = external [0 x i8]");
    assert!(
        e.starts_with("line 18: cannot find the global's kind"),
        "{e}"
    );
}

#[test]
fn refuses_an_unterminated_string() {
    let e = error_after(r#"c"nil$", align 1"#, r#"c"nil$, align 1"#);
    assert!(
        e.starts_with("line 14: a string has no closing quote"),
        "{e}"
    );
}

#[test]
fn refuses_a_map_without_debug_information() {
    let e = error_after(
        r#"section ".maps", align 8, !dbg !9"#,
        r#"section ".maps", align 8"#,
    );
    assert!(
        e.starts_with("line 16: map execs has no debug information"),
        "{e}"
    );
}

#[test]
fn refuses_a_map_without_a_type_field() {
    let e = error_after(r#"name: "type_""#, r#"name: "kind""#);
    assert!(
        e.starts_with("line 79: map execs has no field type_"),
        "{e}"
    );
}

/// The fixture with the value of the map execs made the `values` of a
/// map of maps, whose inner map is the struct `inner` names.
fn map_of_maps(inner: &str) -> String {
    TINYGO
        .replacen(r#"name: "value", baseType: !25"#, r#"name: "values", baseType: !90"#, 1)
        .replacen(
            "!28 = !DISubrange(",
            &format!(
                "!90 = !DICompositeType(tag: DW_TAG_array_type, baseType: !91, size: 0, align: 64, elements: !18)\n\
                 !91 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: {inner}, size: 64, align: 64)\n\
                 !92 = !DIDerivedType(tag: DW_TAG_typedef, name: \"main.rules\", baseType: !93)\n\
                 !93 = !DICompositeType(tag: DW_TAG_structure_type, size: 64, align: 64, elements: !94)\n\
                 !94 = !{{!95}}\n\
                 !95 = !DIDerivedType(tag: DW_TAG_member, name: \"type_\", baseType: !15, size: 64, align: 64)\n\
                 !28 = !DISubrange("
            ),
            1,
        )
}

#[test]
fn names_the_type_member_of_an_inner_map() {
    let p = prepare(&map_of_maps("!92")).unwrap();
    assert!(line(&p.ir, "!14 = ").contains(r#"name: "type""#));
    assert!(line(&p.ir, "!95 = ").contains(r#"name: "type""#));
}

#[test]
fn refuses_an_inner_map_that_is_not_a_struct() {
    let e = prepare(&map_of_maps("!26")).err().unwrap();
    assert!(
        e.contains("field values of map execs must be a [0]*T, T the struct of the inner map"),
        "{e}"
    );
}

#[test]
fn refuses_a_map_that_is_not_a_struct() {
    let e = error_after("type: !11, isLocal: false", "type: !26, isLocal: false");
    assert!(e.contains("expected a DICompositeType node"), "{e}");
}

#[test]
fn refuses_a_rename_that_collides() {
    let ir = TINYGO.replace(
        "@_sbss = external global",
        "@\"runtime_string.98\" = internal global i8 0\n@_sbss = external global",
    );
    let e = prepare(&ir).err().unwrap();
    assert!(
        e.contains("renaming @runtime$string.98 to @runtime_string.98 collides"),
        "{e}"
    );
}

/// The fixture with `code` in place of the entry function's one store.
fn at_start_up(code: &str) -> String {
    TINYGO.replacen("  store i8 0, ptr @_sbss, align 1", code, 1)
}

#[test]
fn refuses_start_up_code_that_calls_the_shim() {
    let ir = at_start_up("  %0 = call ptr @__shirudo_go_map_lookup_elem(ptr null, ptr null)");
    let e = prepare(&ir).err().unwrap();
    assert!(
        e.starts_with(
            "code that Go runs at start-up, a package initializer or main(), uses __shirudo_go_map_lookup_elem: "
        ),
        "{e}"
    );
}

#[test]
fn refuses_start_up_code_that_reaches_a_variable_of_a_program() {
    // Through a function the entry function calls.
    let ir = at_start_up("  call fastcc void @\"(runtime.plainError).Error$invoke\"()").replace(
        "  store i8 0, ptr @\"machine$alloc.46\", align 1",
        "  store ptr null, ptr @execs, align 8",
    );
    let e = prepare(&ir).err().unwrap();
    assert!(e.contains("main(), uses execs: "), "{e}");
}

#[test]
fn allows_start_up_code_that_keeps_to_variables_no_program_reaches() {
    let ir = at_start_up("  call fastcc void @\"(runtime.plainError).Error$invoke\"()");
    prepare(&ir).unwrap();
}

#[test]
fn allows_start_up_code_that_reads_a_setting() {
    // A volatile read in main() keeps a manifest no program reads.
    let ir = at_start_up("%0 = load volatile i32, ptr @deny_open, align 4");
    let p = prepare(&ir).unwrap();
    assert!(p.public.contains(&"deny_open".to_owned()));
}

#[test]
fn refuses_start_up_code_that_uses_a_setting_otherwise() {
    for code in [
        "call void @llvm.memset.p0.i64(ptr @deny_open, i8 1, i64 4, i1 false)",
        "%0 = load i32, ptr @deny_open, align 4",
    ] {
        let e = prepare(&at_start_up(code)).err().unwrap();
        assert!(e.contains("main(), uses deny_open: "), "{e}");
    }
    let e = prepare(&at_start_up("%0 = load volatile i32, ptr @execs, align 4"))
        .err()
        .unwrap();
    assert!(e.contains("main(), uses execs: "), "{e}");
}

#[test]
fn refuses_a_module_without_an_entry_function() {
    let e = error_after("define void @main()", "define void @start()");
    assert!(e.starts_with("the IR defines no function main"), "{e}");
}

#[test]
fn refuses_a_write_to_a_setting() {
    for write in [
        "store i32 1, ptr @deny_open, align 4",
        "%2 = atomicrmw add ptr @deny_open, i32 1 seq_cst, align 4",
        "%2 = cmpxchg ptr @deny_open, i32 0, i32 1 seq_cst seq_cst, align 4",
    ] {
        let e = error_after("  ret i32 0", &format!("  {write}\n  ret i32 0"));
        assert!(
            e.starts_with("line 47: the instruction writes deny_open, a setting in .rodata"),
            "{e}"
        );
    }
}

#[test]
fn refuses_a_sectioned_name_outside_ascii() {
    let e = error_after("@count_exec(", "@\"count_\\C3\\A9\"(");
    assert!(
        e.starts_with("line 41: the name of a symbol with a section holds a character other than"),
        "{e}"
    );
}

#[test]
fn refuses_a_program_that_declares_the_trap_function() {
    let e = error_after("declare void @llvm.trap()", "declare void @__bpf_trap()");
    assert!(
        e.starts_with("line 24: a program cannot declare __bpf_trap"),
        "{e}"
    );
}

#[test]
fn lists_every_symbol_of_the_ir() {
    let p = prepare(TINYGO).unwrap();
    for name in [
        "count_exec",
        "__shirudo_go_map_lookup_elem",
        "_sbss",
        "main",
    ] {
        assert!(p.names.contains(name), "{name}");
    }
}

#[test]
fn refuses_a_module_without_a_target_triple() {
    let e = error_after(r#"target triple = "riscv64-unknown-none""#, "");
    assert_eq!(e, "the IR has no target triple line");
}

#[test]
fn refuses_a_module_without_a_sectioned_symbol() {
    let ir = TINYGO
        .replace(r#" section ".maps","#, ",")
        .replace(r#" section ".rodata","#, ",")
        .replace(r#" section "tp_btf/sched_process_exec""#, "");
    let e = prepare(&ir).err().unwrap();
    assert!(
        e.starts_with("no function or global carries a section"),
        "{e}"
    );
}

#[test]
fn reads_the_sectioned_symbols_and_ksyms_of_the_shim() {
    let shim = r#"
@_license = dso_local global [13 x i8] c"Dual BSD/GPL\00", section "license", align 1, !dbg !0
@h_arena = dso_local global %struct.anon zeroinitializer, section ".maps", align 8, !dbg !94
@bpf_prog_active = extern_weak dso_local global i32, section ".ksyms", align 4
@llvm.compiler.used = appending global [2 x ptr] [ptr @_license, ptr @h_arena], section "llvm.metadata"
define dso_local i32 @__shirudo_go_ktime(ptr noundef %0) local_unnamed_addr #0 !dbg !10 {
  ret i32 0
}
declare !dbg !10765 extern_weak dso_local ptr addrspace(1) @bpf_arena_alloc_pages(ptr noundef, ptr addrspace(1) noundef, i32 noundef, i32 noundef, i64 noundef) local_unnamed_addr #13 section ".ksyms"
"#;
    assert_eq!(
        shim_symbols(shim).unwrap(),
        ShimSymbols {
            public: vec!["_license".into(), "h_arena".into()],
            ksyms: vec!["bpf_prog_active".into(), "bpf_arena_alloc_pages".into()],
        }
    );
}

#[test]
fn refuses_a_data_layout_other_than_bpfs() {
    let e = error_after(
        r#"target datalayout = "e-m:e-p:64:64-i64:64-i128:128-n32:64-S128""#,
        r#"target datalayout = "e-m:e-p:64:64-i64:64-i128:128-n64-S128""#,
    );
    assert!(
        e.starts_with(
            "line 9: the data layout is not BPF's, e-m:e-p:64:64-i64:64-i128:128-n32:64-S128"
        ),
        "{e}"
    );
    let e = error_after(
        r#"target datalayout = "e-m:e-p:64:64-i64:64-i128:128-n32:64-S128""#,
        "target datalayout = e",
    );
    assert!(e.starts_with("line 9: cannot read the data layout"), "{e}");
}
