// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! Two-pass Rust BPF compilation using a temporary Clang CO-RE shim.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Paths and tools for a build. The caller owns and cleans `work_dir`.
pub struct Build<'a> {
    pub source: &'a Path,
    pub output: &'a Path,
    pub work_dir: &'a Path,
    pub header: &'a Path,
    pub include: &'a Path,
    pub bpf_source: &'a Path,
    pub kernel_types: Option<&'a Path>,
    pub core: bool,
    pub rustc: &'a Path,
    pub sysroot: Option<&'a Path>,
    pub clang: &'a Path,
    pub llvm_link: &'a Path,
    pub opt: &'a Path,
    pub llc: &'a Path,
    pub ar: &'a Path,
}

fn run(cmd: &mut Command) -> Result<(), String> {
    let status = cmd.status().map_err(|e| format!("run {cmd:?}: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{cmd:?} failed: {status}"))
    }
}

struct TemporaryFile(PathBuf);

impl Drop for TemporaryFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

impl Build<'_> {
    fn lsm_hooks(&self) -> Option<PathBuf> {
        let sibling = self.header.with_file_name("vmlinux-lsm-hooks.txt");
        if sibling.is_file() {
            return Some(sibling);
        }
        if self.header.ends_with("vendor/linux/vmlinux.h") {
            let root = self.header.parent()?.parent()?.parent()?;
            let generated = root.join("build/vmlinux-lsm-hooks.txt");
            if generated.is_file() {
                return Some(generated);
            }
        }
        None
    }

    fn rust(
        &self,
        source: &Path,
        output: &Path,
        probe: bool,
        support: Option<&Path>,
        derive: &Path,
    ) -> Result<(), String> {
        let mut cmd = Command::new(self.rustc);
        cmd.args([
            "--edition=2024",
            if support.is_some() {
                "--crate-type=staticlib"
            } else {
                "--crate-type=rlib"
            },
            "--crate-name",
            if support.is_some() {
                "bpf_program"
            } else {
                "bpf_progs"
            },
            "--target",
            "bpfel-unknown-none",
            "-Ctarget-cpu=v4",
            "-Cjump-tables=no",
            "-Copt-level=2",
            "-Cdebuginfo=2",
            "-Cpanic=abort",
            "-Dwarnings",
        ]);
        if let Some(sysroot) = self.sysroot {
            cmd.arg("--sysroot").arg(sysroot);
        }
        if let Some(rlib) = support {
            if let Some(types) = self.kernel_types {
                cmd.env("BPF_KERNEL_TYPES", types);
            }
            cmd.args(["-Clto=fat", "-Cembed-bitcode=yes", "-Ccodegen-units=1"]);
            if self.core {
                cmd.args(["--cfg", "bpf_core_shim", "--cfg", "bpf_c_shim"]);
            }
            if probe {
                cmd.args(["--cfg", "bpf_core_probe"]);
            }
            cmd.arg("--extern").arg(format!("bpf_progs={}", rlib.display()));
        } else {
            cmd.args(["-Cembed-bitcode=yes", "--cfg", "feature=\"panic-handler\""]);
        }
        if let Some(hooks) = self.lsm_hooks() {
            cmd.env("BPF_LSM_HOOKS", hooks);
        } else {
            cmd.env_remove("BPF_LSM_HOOKS");
        }
        cmd.arg("--extern").arg(format!("bpf_progs_derive={}", derive.display()));
        cmd.arg("-L").arg(format!("dependency={}", self.work_dir.display()));
        cmd.arg("-o").arg(output).arg(source);
        run(&mut cmd)
    }

    fn bitcode(&self, archive: &Path, output: &Path) -> Result<(), String> {
        let members = Command::new(self.ar)
            .arg("t")
            .arg(archive)
            .output()
            .map_err(|e| format!("run ar: {e}"))?;
        if !members.status.success()
            || members
                .stdout
                .split(|&b| b == b'\n')
                .filter(|s| !s.is_empty())
                .count()
                != 1
        {
            return Err("Rust static archive must contain one bitcode member".into());
        }
        let file = fs::File::create(output).map_err(|e| e.to_string())?;
        run(Command::new(self.ar)
            .arg("p")
            .arg(archive)
            .stdout(Stdio::from(file)))
    }

    /// Build a normal BPF ELF object, leaving intermediate files in `work_dir`.
    pub fn build(&self) -> Result<(), String> {
        for path in [self.rustc, self.clang, self.llvm_link, self.opt, self.llc, self.ar] {
            if !path.is_absolute() {
                return Err(format!("tool path must be absolute: {}", path.display()));
            }
        }
        fs::create_dir_all(self.work_dir).map_err(|e| e.to_string())?;
        let path = |name: &str| -> PathBuf { self.work_dir.join(name) };
        let derive_source = self.bpf_source.parent()
            .ok_or("bpf-progs source has no parent directory")?.join("derive.rs");
        let derive = TemporaryFile(path(&format!("{}bpf_progs_derive{}", std::env::consts::DLL_PREFIX, std::env::consts::DLL_SUFFIX)));
        run(Command::new(self.rustc)
            .args(["--edition=2024", "--crate-type=proc-macro", "--crate-name", "bpf_progs_derive"])
            .arg("-o").arg(&derive.0).arg(derive_source))?;
        let support = path("libbpf_progs.rlib");
        let probe = path("probe.bc");
        let probe_archive = path("probe.a");
        let probe_obj = path("probe.o");
        let c = path("shim.c");
        let cbc = path("shim.bc");
        let clean = path("clean.bc");
        let clean_archive = path("clean.a");
        let linked = path("linked.bc");
        let optimized = path("optimized.bc");
        let result = path("result.o");
        self.rust(self.bpf_source, &support, false, None, &derive.0)?;
        if !self.core {
            self.rust(self.source, &clean_archive, false, Some(&support), &derive.0)?;
            self.bitcode(&clean_archive, &clean)?;
            run(Command::new(self.llc)
                .args(["-march=bpfel", "-mcpu=v4", "-O=2", "-filetype=obj", "-o"])
                .arg(&result)
                .arg(&clean))?;
            let output = fs::read(&result).map_err(|e| e.to_string())?;
            if let Some(symbol) = bpf_btf::undefined_symbols(&output)?.first() {
                return Err(format!("unexpected undefined symbol {symbol}"));
            }
            fs::copy(&result, self.output).map_err(|e| e.to_string())?;
            return Ok(());
        }
        self.rust(self.source, &probe_archive, true, Some(&support), &derive.0)?;
        self.bitcode(&probe_archive, &probe)?;
        run(Command::new(self.llc)
            .args(["-march=bpfel", "-mcpu=v4", "-O=2", "-filetype=obj", "-o"])
            .arg(&probe_obj)
            .arg(&probe))?;
        let object = fs::read(&probe_obj).map_err(|e| e.to_string())?;
        let records = bpf_btf::elf_sections(&object, ".bpf.core")?;
        fs::write(&c, bpf_shim::generate(&records)?).map_err(|e| e.to_string())?;
        bpf_shim::compile(self.clang, &c, &cbc, self.header, &[self.include])?;
        self.rust(self.source, &clean_archive, false, Some(&support), &derive.0)?;
        self.bitcode(&clean_archive, &clean)?;
        run(Command::new(self.llvm_link)
            .arg(&cbc)
            .arg(&clean)
            .arg("-o")
            .arg(&linked))?;
        // The shim's accessors are global so that the Rust bitcode can
        // reach them. Once inlined they are dead: keep public only what
        // the program itself defines, as the probe object shows, so that
        // globaldce drops the accessors and llc emits no code or BTF for
        // them.
        let mut public = bpf_btf::defined_globals(&object)?;
        public.extend(bpf_shim::map_names(&records)?);
        if public.is_empty() {
            return Err("the probe object defines no global symbol".into());
        }
        run(Command::new(self.opt)
            .arg("-passes=always-inline,internalize,globaldce")
            .arg(format!("-internalize-public-api-list={}", public.join(",")))
            .arg(&linked)
            .arg("-o")
            .arg(&optimized))?;
        run(Command::new(self.llc)
            .args(["-march=bpfel", "-mcpu=v4", "-O=2", "-filetype=obj", "-o"])
            .arg(&result)
            .arg(&optimized))?;
        let allowed = bpf_shim::kfunc_names(&records)?;
        let output = fs::read(&result).map_err(|e| e.to_string())?;
        for symbol in bpf_btf::undefined_symbols(&output)? {
            if !allowed.contains(&symbol) {
                return Err(format!("unexpected undefined symbol {symbol}"));
            }
        }
        fs::copy(&result, self.output).map_err(|e| e.to_string())?;
        Ok(())
    }
}
