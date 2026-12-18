// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

use std::env;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().collect();
    if args.len() != 14 || args[7..].iter().any(|arg| !Path::new(arg).is_absolute()) {
        eprintln!(
            "usage: bpf-build <source.rs> <output.o> <work-dir> <vmlinux.h> <libbpf-include> <bpf.rs> <rustc> <sysroot> <clang> <llvm-link> <opt> <llc> <llvm-ar>"
        );
        return ExitCode::from(2);
    }
    let kernel_types = env::var_os("BPF_KERNEL_TYPES").map(PathBuf::from);
    let build = bpf_build::Build {
        source: Path::new(&args[1]),
        output: Path::new(&args[2]),
        work_dir: Path::new(&args[3]),
        header: Path::new(&args[4]),
        include: Path::new(&args[5]),
        bpf_source: Path::new(&args[6]),
        kernel_types: kernel_types.as_deref(),
        core: true,
        rustc: Path::new(&args[7]),
        sysroot: Some(Path::new(&args[8])),
        clang: Path::new(&args[9]),
        llvm_link: Path::new(&args[10]),
        opt: Path::new(&args[11]),
        llc: Path::new(&args[12]),
        ar: Path::new(&args[13]),
    };
    match build.build() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("bpf-build: {e}");
            ExitCode::FAILURE
        }
    }
}
