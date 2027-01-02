// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

use std::env;
use std::path::Path;
use std::process::ExitCode;

const USAGE: &str = "usage: bpf-go-build <source.bpf.go> <output.o> <work-dir> <bpf-go-dir> <vmlinux.h> <libbpf-include> <shirudo-bpf-include> <tinygo> <go> <clang> <llvm-link> <opt> <llc>";

fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    if args.len() != 13 {
        eprintln!("bpf-go-build: {USAGE}");
        return ExitCode::from(2);
    }
    if let Some(arg) = args.iter().find(|a| !Path::new(a).is_absolute()) {
        eprintln!(
            "bpf-go-build: {} is not an absolute path",
            arg.to_string_lossy()
        );
        eprintln!("bpf-go-build: {USAGE}");
        return ExitCode::from(2);
    }
    let p = |i: usize| Path::new(&args[i]);
    if let Err(e) = bpf_go::check_work_dir(p(2)) {
        eprintln!("bpf-go-build: {e}");
        return ExitCode::from(2);
    }
    let build = bpf_go::Build {
        source: p(0),
        output: p(1),
        work_dir: p(2),
        bpf_go_dir: p(3),
        vmlinux_h: p(4),
        libbpf_include: p(5),
        shirudo_bpf_include: p(6),
        tinygo: p(7),
        go: p(8),
        clang: p(9),
        llvm_link: p(10),
        opt: p(11),
        llc: p(12),
    };
    match build.build() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            for line in e.lines() {
                eprintln!("bpf-go-build: {line}");
            }
            ExitCode::FAILURE
        }
    }
}
