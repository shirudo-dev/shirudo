// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The refusal of objects with undefined symbols.

use bpf_go::{check_ksyms, refusals, undefined_cause, undefined_references};
use std::collections::HashSet;
use std::path::PathBuf;
use std::process::Command;

#[test]
fn names_the_cause_of_each_known_symbol() {
    assert!(undefined_cause("__bpf_trap").starts_with("left by a bounds, nil or division check"));
    assert!(undefined_cause("runtime.alloc").starts_with("a heap allocation"));
    for s in ["__multi3", "__divti3", "__udivti3", "__modti3", "__umodti3"] {
        assert!(undefined_cause(s).starts_with("a 128-bit operation"), "{s}");
    }
    assert!(undefined_cause("runtime.printstring").starts_with("part of a Go feature"));
    assert!(undefined_cause("bpf_ktime_get_ns").starts_with("which neither the program nor"));
}

#[test]
fn refuses_a_program_that_declares_a_kernel_symbol_of_the_shim() {
    let names = HashSet::from(["count_exec".to_owned(), "bpf_arena_alloc_pages".to_owned()]);
    let e = check_ksyms(&names, &["bpf_arena_alloc_pages".into()]).unwrap_err();
    assert!(
        e.starts_with("the program declares bpf_arena_alloc_pages"),
        "{e}"
    );
    assert_eq!(check_ksyms(&names, &["bpf_prog_active".into()]), Ok(()));
}

#[test]
fn rejects_what_is_not_an_elf64_object() {
    assert!(undefined_references(b"not an object").is_err());
    assert!(refusals(b"not an object", &[]).is_err());
}

/// IR whose functions leave each kind of undefined symbol in the object.
const IR: &str = r#"
target datalayout = "e-m:e-p:64:64-i64:64-i128:128-n32:64-S128"
target triple = "bpfel"

declare ptr @runtime.alloc(i64)
declare extern_weak ptr @bpf_task_from_pid(i32) section ".ksyms"
declare i64 @helper_by_name()

define i32 @prog_trap(ptr %ctx) section "tp_btf/a" {
  tail call void @llvm.trap()
  unreachable
}

define i32 @prog_alloc(ptr %ctx) section "tp_btf/b" {
  %p = call ptr @runtime.alloc(i64 8)
  store i8 0, ptr %p
  ret i32 0
}

define internal i32 @wide(i64 %a) noinline {
  %x = zext i64 %a to i128
  %m = mul i128 %x, %x
  %h = lshr i128 %m, 64
  %t = trunc i128 %h to i32
  ret i32 %t
}

define i32 @prog_wide(ptr %ctx) section "tp_btf/c" {
  %v = call i64 @helper_by_name()
  %r = call i32 @wide(i64 %v)
  ret i32 %r
}

define i32 @prog_kfunc(ptr %ctx) section "tp_btf/d" {
  %t = call ptr @bpf_task_from_pid(i32 1)
  %r = icmp eq ptr %t, null
  %z = zext i1 %r to i32
  ret i32 %z
}

declare void @llvm.trap()
"#;

/// The object llc makes of `IR`, or `None` without llc. The tests run at
/// the same time, so each gives its files a `name` of its own.
fn object(name: &str) -> Option<Vec<u8>> {
    let llc = std::env::var_os("LLC").unwrap_or_else(|| "llc".into());
    if !Command::new(&llc)
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        eprintln!("llc not found: set LLC to test refusals on a compiled object");
        return None;
    }
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    let ll = dir.join(format!("{name}.ll"));
    let obj = dir.join(format!("{name}.o"));
    std::fs::write(&ll, IR).unwrap();
    let status = Command::new(&llc)
        .args(["-march=bpfel", "-mcpu=v4", "-O=2", "-filetype=obj", "-o"])
        .arg(&obj)
        .arg(&ll)
        .status()
        .unwrap();
    assert!(status.success());
    Some(std::fs::read(obj).unwrap())
}

#[test]
fn names_the_function_that_refers_to_each_undefined_symbol() {
    let Some(obj) = object("undefined-references") else {
        return;
    };
    let refs = undefined_references(&obj).unwrap();
    let find = |s: &str| refs.iter().find(|(n, _)| n == s).map(|(_, f)| f.clone());
    assert_eq!(find("__bpf_trap"), Some(vec!["prog_trap".into()]));
    assert_eq!(find("runtime.alloc"), Some(vec!["prog_alloc".into()]));
    assert_eq!(find("__multi3"), Some(vec!["wide".into()]));
    assert_eq!(find("bpf_task_from_pid"), Some(vec!["prog_kfunc".into()]));
}

#[test]
fn refuses_every_undefined_symbol_but_the_shims_ksyms() {
    let Some(obj) = object("undefined-refusals") else {
        return;
    };
    let mut got = refusals(&obj, &["bpf_task_from_pid".into()]).unwrap();
    got.sort();
    let want = [
        format!(
            "prog_alloc refers to undefined symbol runtime.alloc, {}",
            undefined_cause("runtime.alloc")
        ),
        format!(
            "prog_trap refers to undefined symbol __bpf_trap, {}",
            undefined_cause("__bpf_trap")
        ),
        format!(
            "prog_wide refers to undefined symbol helper_by_name, {}",
            undefined_cause("helper_by_name")
        ),
        format!(
            "wide refers to undefined symbol __multi3, {}",
            undefined_cause("__multi3")
        ),
    ];
    assert_eq!(got, want);
    assert_eq!(refusals(&obj, &[]).unwrap().len(), 5);
}
