// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The files the driver writes besides the IR: the program's copy, go.mod
//! and the output.

use bpf_go::{check_reproducible, go_mod, is_x86_64, program_go, write_output};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

fn dir(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn names_the_source_in_a_line_directive_before_it() {
    let src = b"// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause\n\n//go:build linux\n\npackage main\n";
    let out = program_go(Path::new("/src/my dir/_x_windows.bpf.go"), src).unwrap();
    let text = String::from_utf8(out).unwrap();
    assert_eq!(
        text.split_once('\n').unwrap(),
        (
            "//line /src/my dir/_x_windows.bpf.go:1",
            std::str::from_utf8(src).unwrap()
        )
    );
}

#[test]
fn drops_a_byte_order_mark() {
    let out = program_go(Path::new("/s/x.bpf.go"), b"\xef\xbb\xbfpackage main\n").unwrap();
    assert_eq!(out, b"//line /s/x.bpf.go:1\npackage main\n");
}

#[test]
fn refuses_a_source_path_a_line_directive_cannot_hold() {
    let e = program_go(Path::new("/s/a\nb.bpf.go"), b"").unwrap_err();
    assert!(
        e.contains("cannot be named in a Go //line directive"),
        "{e}"
    );
}

#[test]
fn refuses_an_object_that_names_the_work_directory() {
    let work = Path::new("/tmp/shirudo-go-AbCdEf");
    let clean = b"\x7fELF /home/me/probe.bpf.go /tmp/shirudo-go-other";
    check_reproducible(clean, work).unwrap();
    let named = b"\x7fELF /tmp/shirudo-go-AbCdEf/mod/probe.bpf.go";
    let e = check_reproducible(named, work).unwrap_err();
    assert!(e.contains("would differ from build to build"), "{e}");
}

#[test]
fn tells_an_x86_64_kernel_by_its_registers() {
    let header = |members: &str| {
        format!("struct a {{\n\tlong orig_ax;\n}};\n\nstruct pt_regs {{\n{members}\n}};\n")
    };
    assert!(is_x86_64(&header(
        "\tunsigned long di;\n\tunsigned long orig_ax;"
    )));
    assert!(!is_x86_64(&header("\tu64 regs[31];\n\ts32 syscallno;")));
    assert!(!is_x86_64("struct a {\n\tlong orig_ax;\n};\n"));
}

#[test]
fn quotes_the_library_directory_in_go_mod() {
    let m = go_mod(Path::new(r#"/opt/a dir (x,"y")/bpf/go"#)).unwrap();
    assert!(
        m.ends_with(
            "replace github.com/shirudo-dev/shirudo/bpf/go => \"/opt/a dir (x,\\\"y\\\")/bpf/go\"\n"
        ),
        "{m}"
    );
    assert!(m.starts_with("module upatch.invalid/program\n"));
}

#[test]
fn refuses_a_library_directory_go_mod_cannot_name() {
    for d in [r"/opt/a\b/go", "/opt/a\tb/go", "/opt/a\nb/go"] {
        let e = go_mod(Path::new(d)).unwrap_err();
        assert!(
            e.starts_with("go.mod cannot name the Go library directory"),
            "{e}"
        );
    }
}

#[test]
fn replaces_a_symlink_at_the_output_without_writing_through_it() {
    let d = dir("output-symlink");
    let victim = d.join("victim");
    fs::write(&victim, "keep").unwrap();
    let output = d.join("x.bpf.o");
    symlink(&victim, &output).unwrap();
    write_output(&output, b"object").unwrap();
    assert_eq!(fs::read(&victim).unwrap(), b"keep");
    assert!(
        !fs::symlink_metadata(&output)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(fs::read(&output).unwrap(), b"object");
    let names: Vec<_> = fs::read_dir(&d)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names.len(), 2, "{names:?}");
    fs::remove_dir_all(&d).unwrap();
}

#[test]
fn leaves_no_file_when_the_output_cannot_be_written() {
    let d = dir("output-missing");
    let output = d.join("missing/x.bpf.o");
    let e = write_output(&output, b"object").unwrap_err();
    assert!(e.starts_with("cannot create "), "{e}");
    // A directory at the output: the rename fails and the file goes.
    let output = d.join("taken");
    fs::create_dir_all(output.join("sub")).unwrap();
    let e = write_output(&output, b"object").unwrap_err();
    assert!(e.starts_with("cannot write "), "{e}");
    let names: Vec<_> = fs::read_dir(&d)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, ["taken"]);
    fs::remove_dir_all(&d).unwrap();
}
