// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The accessors of kernel struct fields a program declares.

use bpf_go::ir::{core, prepare};

const TINYGO: &str = include_str!("fixtures/tinygo.ll");

/// The fixture with one more declaration.
fn declaring(declaration: &str) -> String {
    TINYGO.replacen(
        "declare void @llvm.trap() #1",
        &format!("declare void @llvm.trap() #1\n{declaration}"),
        1,
    )
}

fn source(declaration: &str) -> String {
    core::source(&prepare(&declaring(declaration)).unwrap().accessors)
}

fn error(declaration: &str) -> String {
    match prepare(&declaring(declaration)) {
        Ok(_) => panic!("no error for {declaration}"),
        Err(e) => e,
    }
}

#[test]
fn a_program_without_accessors_gets_none() {
    assert!(prepare(TINYGO).unwrap().accessors.is_empty());
}

#[test]
fn reads_a_nested_field_through_the_helper() {
    let c = source("declare i16 @core_read.sock.__sk_common.skc_family(ptr) #0");
    assert!(
        c.contains(
            r#"__u16 field0(const void *p) __asm__("core_read.sock.__sk_common.skc_family");"#
        ),
        "{c}"
    );
    assert!(
        c.contains(
            "bpf_core_read(&v, sizeof(v), &((const struct sock *)p)->__sk_common.skc_family);"
        ),
        "{c}"
    );
    assert!(c.contains("_Static_assert(sizeof("), "{c}");
}

#[test]
fn loads_a_field_of_a_trusted_pointer() {
    let c = source("declare ptr @core_load.socket.sk(ptr captures(none)) local_unnamed_addr #0");
    assert!(
        c.contains("return (void *)((const struct socket *)p)->sk;"),
        "{c}"
    );
    assert!(!c.contains("bpf_core_read(&v"), "{c}");
}

#[test]
fn refuses_a_name_that_is_no_field() {
    for name in [
        "core_read.sock",
        "core_load.sock.a..b",
        "core_read.sock.1a",
        "core_read.a.b$c",
    ] {
        let e = error(&format!("declare i32 @{name}(ptr) #0"));
        assert!(e.contains("names no kernel field"), "{name}: {e}");
    }
}

#[test]
fn refuses_another_signature() {
    let e = error("declare void @core_read.sock.sk_err(ptr) #0");
    assert!(e.contains("must return a pointer or an integer"), "{e}");
    for args in ["", "i64", "ptr, ptr"] {
        let e = error(&format!("declare i32 @core_read.sock.sk_err({args}) #0"));
        assert!(e.contains("must take one unsafe.Pointer"), "{args}: {e}");
    }
}
