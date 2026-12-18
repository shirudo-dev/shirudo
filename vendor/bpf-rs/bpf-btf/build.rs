// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

use std::process::Command;

fn main() {
    let output = Command::new("pkg-config")
        .args(["--libs", "libelf"])
        .output()
        .expect("run pkg-config");
    assert!(output.status.success(), "pkg-config could not find libelf");
    let flags = std::str::from_utf8(&output.stdout).expect("pkg-config output is not UTF-8");
    for flag in flags.split_whitespace() {
        if let Some(path) = flag.strip_prefix("-L") {
            println!("cargo:rustc-link-search=native={path}");
        } else if let Some(lib) = flag.strip_prefix("-l") {
            println!("cargo:rustc-link-lib={lib}");
        } else {
            println!("cargo:rustc-link-arg={flag}");
        }
    }
}
