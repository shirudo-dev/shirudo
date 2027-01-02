// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The second pass on lines of `opt -O2 -S` output.

use bpf_go::ir::return_slots;

const OPTIMIZED: &str = include_str!("fixtures/optimized.ll");

/// The text of metadata node `id` after `!id = `.
fn node(ir: &str, id: &str) -> String {
    let start = format!("{id} = ");
    ir.lines()
        .find_map(|l| l.strip_prefix(&start))
        .unwrap_or_else(|| panic!("no node {id}"))
        .to_owned()
}

/// The metadata id after `field: ` in a node.
fn field<'a>(node: &'a str, field: &str) -> &'a str {
    let at = node
        .find(&format!("{field}: "))
        .unwrap_or_else(|| panic!("no {field} in {node}"))
        + field.len()
        + 2;
    let rest = &node[at..];
    &rest[..rest.find([',', ')']).unwrap_or(rest.len())]
}

/// The nodes a composite type lists as its elements.
fn elements(ir: &str, composite: &str) -> Vec<String> {
    let list = node(ir, field(composite, "elements"));
    list.trim_start_matches("!{")
        .trim_end_matches('}')
        .split(", ")
        .map(|m| node(ir, m))
        .collect()
}

/// The return type and parameters of the subprogram `sp`.
fn signature(ir: &str, sp: &str) -> (String, String) {
    let st = node(ir, field(&node(ir, sp), "type"));
    let list = node(ir, field(&st, "types"));
    let list = list.trim_start_matches("!{").trim_end_matches('}');
    match list.split_once(", ") {
        Some((ret, params)) => (ret.to_owned(), params.to_owned()),
        None => (list.to_owned(), String::new()),
    }
}

#[test]
fn types_a_scalar_return() {
    let ir = return_slots(OPTIMIZED).unwrap();
    let (ret, params) = signature(&ir, "!20");
    assert_eq!(
        node(&ir, &ret),
        r#"!DIBasicType(name: "uint32", size: 32, encoding: DW_ATE_unsigned)"#
    );
    assert_eq!(params, "!13");
}

#[test]
fn types_two_results_as_a_struct_with_both_members() {
    let ir = return_slots(OPTIMIZED).unwrap();
    let (ret, params) = signature(&ir, "!24");
    let s = node(&ir, &ret);
    assert!(
        s.starts_with("!DICompositeType(tag: DW_TAG_structure_type, size: 128, align: 64"),
        "{s}"
    );
    let members = elements(&ir, &s);
    assert_eq!(members.len(), 2);
    assert!(
        members[0].contains(r#"name: "r0""#)
            && members[0].ends_with("size: 64, align: 64, offset: 0)")
    );
    assert!(
        members[1].contains(r#"name: "r1""#)
            && members[1].ends_with("size: 64, align: 64, offset: 64)")
    );
    assert_eq!(params, "!12, !12");
    // The calling convention stays.
    assert!(
        node(&ir, field(&node(&ir, "!24"), "type"))
            .starts_with("!DISubroutineType(cc: DW_CC_nocall, ")
    );
}

#[test]
fn gives_each_return_type_its_own_subroutine_type() {
    let ir = return_slots(OPTIMIZED).unwrap();
    assert_eq!(signature(&ir, "!40").0, "null");
    assert!(
        node(&ir, &signature(&ir, "!41").0)
            .starts_with("!DIDerivedType(tag: DW_TAG_pointer_type, baseType: null, size: 64")
    );
    assert_eq!(
        node(&ir, &signature(&ir, "!42").0),
        r#"!DIBasicType(name: "bool", size: 8, encoding: DW_ATE_boolean)"#
    );
    // A named struct: %runtime._string = type { ptr, i64 }.
    assert!(node(&ir, &signature(&ir, "!43").0).contains("size: 128, align: 64"));
    // { i64, i1 }: the bool sits at bit 64 and the struct is 128 bits.
    let check = node(&ir, &signature(&ir, "!44").0);
    assert!(check.contains("size: 128, align: 64"), "{check}");
    let r1 = &elements(&ir, &check)[1];
    assert!(r1.ends_with("size: 8, align: 8, offset: 64)"), "{r1}");
    let types: Vec<_> = ["!40", "!41", "!42", "!43", "!44"]
        .iter()
        .map(|sp| field(&node(&ir, sp), "type").to_owned())
        .collect();
    let mut unique = types.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), 5, "{types:?}");
}

#[test]
fn leaves_shared_nodes_and_other_compile_units_alone() {
    let ir = return_slots(OPTIMIZED).unwrap();
    for id in [
        "!21", "!22", "!25", "!26", "!45", "!46", "!50", "!51", "!52",
    ] {
        assert_eq!(node(&ir, id), node(OPTIMIZED, id), "{id}");
    }
    let changed = OPTIMIZED
        .lines()
        .zip(ir.lines())
        .filter(|(a, b)| a != b)
        .count();
    assert_eq!(changed, 7);
}

#[test]
fn numbers_new_nodes_after_the_highest_id() {
    let ir = return_slots(OPTIMIZED).unwrap();
    let added: Vec<u32> = ir
        .lines()
        .skip(OPTIMIZED.lines().count())
        .map(|l| l[1..l.find(' ').unwrap()].parse().unwrap())
        .collect();
    assert_eq!(added.first(), Some(&54));
    assert!(added.windows(2).all(|w| w[1] == w[0] + 1));
}

#[test]
fn shares_new_types_between_functions_with_one_signature() {
    let ir = OPTIMIZED
        .replace(
            "define internal fastcc ptr @main.pick(i64 %a)",
            "define internal fastcc void @main.pick(i64 %a)",
        )
        .replace("  ret ptr null\n", "  ret void\n");
    let out = return_slots(&ir).unwrap();
    assert_eq!(
        field(&node(&out, "!40"), "type"),
        field(&node(&out, "!41"), "type")
    );
}

#[test]
fn refuses_a_return_type_without_btf() {
    let ir = OPTIMIZED.replace(
        "define internal fastcc ptr @main.pick",
        "define internal fastcc <2 x i32> @main.pick",
    );
    let e = return_slots(&ir).err().unwrap();
    assert!(
        e.starts_with("line 48: vector and packed struct return types are not supported"),
        "{e}"
    );
    let ir = OPTIMIZED.replace(
        "%runtime._string = type { ptr, i64 }",
        "%runtime._string = type opaque",
    );
    let e = return_slots(&ir).err().unwrap();
    assert!(
        e.starts_with("line 61: type %runtime._string is not a plain struct"),
        "{e}"
    );
}

#[test]
fn ignores_return_types_of_functions_other_compilers_typed() {
    let ir = OPTIMIZED.replace(
        "define dso_local i32 @shim_program",
        "define dso_local <2 x i32> @shim_program",
    );
    assert!(return_slots(&ir).is_ok());
}

#[test]
fn refuses_a_subprogram_it_cannot_follow() {
    let e = return_slots(&OPTIMIZED.replace("type: !25, flags", "type: !26, flags"))
        .err()
        .unwrap();
    assert!(e.contains("expected a DISubroutineType node"), "{e}");
    let e = return_slots(&OPTIMIZED.replace(
        "!DISubroutineType(cc: DW_CC_nocall, types: !26)",
        "!DISubroutineType(cc: DW_CC_nocall, types: null)",
    ))
    .err()
    .unwrap();
    assert!(
        e.contains("the subroutine type has no list of types"),
        "{e}"
    );
    let e = return_slots(&OPTIMIZED.replace("!dbg !41 {", "!dbg !40 {"))
        .err()
        .unwrap();
    assert!(e.contains("two functions share one DISubprogram"), "{e}");
}

/// The error of the second pass on the fixture with `from` replaced.
fn error_after(from: &str, to: &str) -> String {
    assert!(OPTIMIZED.contains(from), "{from}");
    match return_slots(&OPTIMIZED.replace(from, to)) {
        Ok(_) => panic!("no error after replacing {from}"),
        Err(e) => e,
    }
}

#[test]
fn refuses_a_compile_unit_of_another_producer() {
    let e = error_after(r#"producer: "TinyGo""#, r#"producer: "tinygo""#);
    assert!(
        e.starts_with("line 95: the compile unit comes neither from TinyGo nor from clang"),
        "{e}"
    );
    let e = error_after(r#"producer: "clang version 23.1.7", "#, "");
    assert!(
        e.contains("the compile unit comes neither from TinyGo nor from clang"),
        "{e}"
    );
}

#[test]
fn takes_a_clang_whose_producer_names_its_distribution() {
    let ir = OPTIMIZED.replace(
        r#"producer: "clang version 23.1.7""#,
        r#"producer: "Debian clang version 23.1.7 (++20261201+abc-1~exp1)""#,
    );
    assert_eq!(
        return_slots(&ir),
        return_slots(OPTIMIZED).map(|o| o.replace(
            r#"producer: "clang version 23.1.7""#,
            r#"producer: "Debian clang version 23.1.7 (++20261201+abc-1~exp1)""#,
        ))
    );
}

#[test]
fn refuses_a_module_without_a_tinygo_compile_unit() {
    let e = error_after(
        r#"producer: "TinyGo""#,
        r#"producer: "clang version 23.1.7""#,
    );
    assert!(e.starts_with("no compile unit comes from TinyGo"), "{e}");
}

#[test]
fn refuses_a_function_without_debug_information() {
    let e = error_after(
        r#"section "tp_btf/sched_process_exec" !dbg !20 {"#,
        r#"section "tp_btf/sched_process_exec" {"#,
    );
    assert!(
        e.starts_with("line 18: function @multiret has no debug information"),
        "{e}"
    );
    let e = error_after("unnamed_addr #1 !dbg !40 {", "unnamed_addr #1 {");
    assert!(
        e.starts_with("line 42: function @main.touch has no debug information"),
        "{e}"
    );
}

#[test]
fn refuses_a_subprogram_outside_a_compile_unit() {
    let e = error_after(
        "spFlags: DISPFlagLocalToUnit | DISPFlagDefinition | DISPFlagOptimized, unit: !10, retainedNodes: !23)\n!21",
        "spFlags: DISPFlagLocalToUnit | DISPFlagDefinition | DISPFlagOptimized, unit: !11, retainedNodes: !23)\n!21",
    );
    assert!(
        e.contains("unit !11 of the subprogram is not a compile unit"),
        "{e}"
    );
}

#[test]
fn refuses_programs_when_it_types_no_function() {
    // Every TinyGo function moved to the shim's compile unit: a TinyGo
    // unit is left, but the pass types nothing.
    let ir = OPTIMIZED.replace("unit: !10,", "unit: !2,");
    let e = return_slots(&ir).err().unwrap();
    assert!(
        e.starts_with("the module has functions with a section but none from TinyGo"),
        "{e}"
    );
}

#[test]
fn gives_two_small_results_a_register_each() {
    // llc returns { i32, i1 } in r0 and r2, and the verifier lets the
    // caller read r2 only after a return type wider than 8 bytes.
    let small = OPTIMIZED.replace("{ i64, i1 } @main.check", "{ i32, i1 } @main.check");
    assert_ne!(small, OPTIMIZED);
    let ir = return_slots(&small).unwrap();
    let pair = node(&ir, &signature(&ir, "!44").0);
    assert!(pair.contains("size: 128, align: 64"), "{pair}");
    let members = elements(&ir, &pair);
    assert_eq!(members.len(), 2);
    assert!(
        members[0].ends_with("size: 32, align: 32, offset: 0)"),
        "{}",
        members[0]
    );
    assert!(
        members[1].ends_with("size: 8, align: 8, offset: 64)"),
        "{}",
        members[1]
    );
}
