// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

fn main() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let header = PathBuf::from(env::var_os("BPF_VMLINUX_H").expect("BPF_VMLINUX_H"));
    let include = root.join("../../../../vendor/libbpf");
    let source = root.join("program.bpf.rs");
    let support = PathBuf::from(env::var_os("BPF_CRATE_SOURCE").expect("BPF_CRATE_SOURCE"));
    let object = out.join("example.bpf.o");
    let rustc = PathBuf::from(env::var_os("BPF_RUSTC").expect("BPF_RUSTC"));
    let llvm = PathBuf::from(env::var_os("BPF_LLVM_DIR").unwrap_or_else(|| "/usr/lib/llvm-23/bin".into()));
    let clang = llvm.join("clang");
    let link = llvm.join("llvm-link");
    let opt = llvm.join("opt");
    let llc = llvm.join("llc");
    let ar = llvm.join("llvm-ar");
    let sysroot = env::var_os("BPF_SYSROOT");
    let btf_path =
        PathBuf::from(env::var_os("BPF_BTF").unwrap_or_else(|| "/sys/kernel/btf/vmlinux".into()));
    let btf = bpf_btf::Btf::from_bytes(&fs::read(&btf_path).expect("read BTF")).expect("parse BTF");
    let types = out.join("kernel-types.rs");
    fs::write(
        &types,
        btf.kernel_types(&[("file", &["f_flags", "f_inode"]), ("inode", &["i_ino"])])
            .unwrap()
            + &btf.kfuncs(&["bpf_strlen"]).unwrap(),
    )
    .expect("write kernel types");
    let build_work = out.join("bpf-work");
    let build = bpf_build::Build {
        source: &source,
        output: &object,
        work_dir: &build_work,
        header: &header,
        include: &include,
        bpf_source: &support,
        kernel_types: Some(&types),
        core: true,
        rustc: &rustc,
        sysroot: sysroot.as_deref().map(Path::new),
        clang: &clang,
        llvm_link: &link,
        opt: &opt,
        llc: &llc,
        ar: &ar,
    };
    build.build().expect("build BPF program");
    let plain = root.join("plain.bpf.rs");
    let plain_object = out.join("plain.bpf.o");
    let plain_work = out.join("plain-work");
    bpf_build::Build {
        source: &plain,
        output: &plain_object,
        work_dir: &plain_work,
        core: false,
        ..build
    }
    .build()
    .expect("build plain BPF program");
    println!("cargo:rerun-if-changed={}", source.display());
    println!("cargo:rerun-if-changed={}", plain.display());
    println!("cargo:rerun-if-changed={}", support.display());
    println!("cargo:rerun-if-changed={}", header.display());
    println!("cargo:rerun-if-env-changed=BPF_SYSROOT");
    println!("cargo:rerun-if-env-changed=BPF_RUSTC");
    println!("cargo:rerun-if-env-changed=BPF_LLVM_DIR");
    println!("cargo:rerun-if-env-changed=BPF_CRATE_SOURCE");
    println!("cargo:rerun-if-env-changed=BPF_BTF");
    println!("cargo:rerun-if-changed={}", btf_path.display());
    println!("cargo:rerun-if-env-changed=BPF_VMLINUX_H");
    println!("cargo:rustc-env=BPF_OBJECT={}", object.display());
}
