// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

use std::env;
use std::fs;
use std::process::ExitCode;

fn run() -> Result<(), String> {
    let args: Vec<_> = env::args().skip(1).collect();
    if args.len() < 2 {
        return Err("usage: bpf-btf <btf-or-elf> [--module <btf-or-elf>] [--kfunc <name>] <struct:field,field>...".into());
    }
    let bytes = fs::read(&args[0]).map_err(|e| format!("{}: {e}", args[0]))?;
    let mut btf = bpf_btf::Btf::from_bytes(&bytes)?;
    let mut structs = Vec::new();
    let mut kfuncs = Vec::new();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--module" => {
                i += 1;
                let path = args.get(i).ok_or("--module needs a path")?;
                let bytes = fs::read(path).map_err(|e| format!("{path}: {e}"))?;
                btf.append_split(bpf_btf::btf_bytes(&bytes)?)?;
            }
            "--kfunc" => {
                i += 1;
                kfuncs.push(args.get(i).ok_or("--kfunc needs a name")?.as_str());
            }
            arg => structs.push(arg),
        }
        i += 1;
    }
    let selections: Vec<_> = structs
        .iter()
        .map(|arg| {
            arg.split_once(':')
                .ok_or_else(|| format!("invalid selection {arg}"))
        })
        .collect::<Result<_, _>>()?;
    let fields: Vec<Vec<_>> = selections
        .iter()
        .map(|(_, f)| f.split(',').collect())
        .collect();
    let selections: Vec<_> = selections
        .iter()
        .zip(&fields)
        .map(|((name, _), f)| (*name, f.as_slice()))
        .collect();
    print!("{}", btf.kernel_types(&selections)?);
    print!("{}", btf.kfuncs(&kfuncs)?);
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("bpf-btf: {e}");
            ExitCode::FAILURE
        }
    }
}
