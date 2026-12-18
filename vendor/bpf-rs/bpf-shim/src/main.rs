// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

use std::env;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().collect();
    if args.len() != 3 && args.len() != 6 {
        eprintln!(
            "usage: bpf-shim <probe-records> <output.c> [<output.bc> <vmlinux.h> <libbpf-include>]"
        );
        return ExitCode::from(2);
    }
    let result = fs::read(&args[1])
        .map_err(|e| e.to_string())
        .and_then(|bytes| bpf_shim::generate(&bytes))
        .and_then(|c| fs::write(&args[2], c).map_err(|e| e.to_string()))
        .and_then(|_| {
            if args.len() == 6 {
                bpf_shim::compile(
                    Path::new("clang-23"),
                    Path::new(&args[2]),
                    Path::new(&args[3]),
                    Path::new(&args[4]),
                    &[Path::new(&args[5])],
                )
            } else {
                Ok(())
            }
        });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("bpf-shim: {e}");
            ExitCode::FAILURE
        }
    }
}
