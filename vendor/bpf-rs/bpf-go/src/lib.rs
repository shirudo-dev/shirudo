// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! Compile a BPF program written in Go with TinyGo, fix TinyGo's IR for
//! BPF, link the Go library's C shim in and compile the result with llc.

mod elf;
pub mod ir;

use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{self, Command};

pub use elf::undefined_references;

/// TinyGo's optimization level. TinyGo's default, `z`, marks every
/// function `minsize optsize`, which follows the functions through opt
/// and llc; `2` builds every fixture and leaves the size trade-offs to
/// the `opt -O2` and `llc -O=2` that follow.
pub const TINYGO_OPT: &str = "-opt=2";

/// TinyGo's target: its bare-metal riscv64 board, whose data layout is
/// BPF's, without a garbage collector or scheduler. TinyGo's own LLVM
/// has no BPF backend.
pub const TARGET_JSON: &str = r#"{"inherits": ["maixbit"], "gc": "none", "scheduler": "none", "default-stack-size": 512}
"#;

/// The build tag that leaves `PtRegsX86` out of the Go library. A
/// program that uses it then fails to compile, as the C of
/// `PT_REGS_PARM1()` does, instead of reading the wrong registers.
pub const NOT_X86_64_TAG: &str = "-tags=bpf_not_x86_64";

/// The name of the program's copy in the module TinyGo builds. Go reads a
/// file name for build rules: it skips a name that starts with `_` or
/// `.`, and builds one with `_<GOOS>` or `_<GOARCH>` before its first dot
/// only for that system. A fixed name keeps the source's own name out of
/// those rules.
pub const PROGRAM_GO: &str = "program.go";

/// Paths and tools for a build, every one absolute. The driver creates
/// files only in `work_dir`, which must be empty, and beside `output`.
pub struct Build<'a> {
    pub source: &'a Path,
    pub output: &'a Path,
    pub work_dir: &'a Path,
    pub bpf_go_dir: &'a Path,
    pub vmlinux_h: &'a Path,
    pub libbpf_include: &'a Path,
    pub shirudo_bpf_include: &'a Path,
    pub tinygo: &'a Path,
    pub go: &'a Path,
    pub clang: &'a Path,
    pub llvm_link: &'a Path,
    pub opt: &'a Path,
    pub llc: &'a Path,
}

/// A command that runs `path` with an empty environment, so that no
/// variable of the caller's reaches TinyGo, clang or LLVM:
/// `CCC_OVERRIDE_OPTIONS` would edit clang's options and `CPATH` add
/// include directories.
fn tool(path: &Path) -> Command {
    let mut cmd = Command::new(path);
    cmd.env_clear();
    cmd
}

fn tool_name(cmd: &Command) -> String {
    let program = Path::new(cmd.get_program());
    let name = program
        .file_name()
        .unwrap_or(program.as_os_str())
        .to_string_lossy();
    match cmd.get_args().next().and_then(OsStr::to_str) {
        Some(sub @ "build") => format!("{name} {sub}"),
        _ => name.into_owned(),
    }
}

fn run(cmd: &mut Command) -> Result<(), String> {
    let status = cmd
        .status()
        .map_err(|e| format!("cannot run {}: {e}", tool_name(cmd)))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{} failed: {status}", tool_name(cmd)))
    }
}

fn read(path: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))
}

fn write(path: &Path, data: &str) -> Result<(), String> {
    fs::write(path, data).map_err(|e| format!("cannot write {}: {e}", path.display()))
}

/// Remove a tree that Go may have left without write permission, as its
/// module cache does.
fn remove_tree(path: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_dir() {
        return fs::remove_file(path);
    }
    if meta.permissions().mode() & 0o700 != 0o700 {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    for entry in fs::read_dir(path)? {
        remove_tree(&entry?.path())?;
    }
    fs::remove_dir(path)
}

/// Remove everything in `dir`, which held nothing when the build began.
pub fn clean(dir: &Path) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("cannot read {}: {e}", dir.display()))?;
    for entry in entries {
        let path = entry.map_err(|e| e.to_string())?.path();
        remove_tree(&path).map_err(|e| format!("cannot remove {}: {e}", path.display()))?;
    }
    Ok(())
}

/// The text of `program.go`: a `//line` directive that names the source by
/// its path, so that TinyGo's messages and the debug information give that
/// path and its line numbers, not the work directory, whose name differs
/// from build to build. Then the source without a byte order mark: Go
/// skips the directive when a byte order mark comes before it.
pub fn program_go(path: &Path, source: &[u8]) -> Result<Vec<u8>, String> {
    let name = path
        .to_str()
        .filter(|p| !p.contains(char::is_control))
        .ok_or_else(|| {
            format!(
                "{} cannot be named in a Go //line directive: the path is not UTF-8 or holds a control character",
                path.display()
            )
        })?;
    let rest = source.strip_prefix(b"\xef\xbb\xbf").unwrap_or(source);
    let directive = format!("//line {name}:1\n");
    let mut out = Vec::with_capacity(directive.len() + rest.len());
    out.extend_from_slice(directive.as_bytes());
    out.extend_from_slice(rest);
    Ok(out)
}

/// The module's `go.mod`, which replaces the library with its directory,
/// written as a quoted Go string. Go refuses a replacement path with a
/// backslash, and a control character has no place in one.
pub fn go_mod(bpf_go_dir: &Path) -> Result<String, String> {
    let dir = bpf_go_dir
        .to_str()
        .filter(|d| !d.contains(|c: char| c == '\\' || c.is_control()))
        .ok_or_else(|| {
            format!(
                "go.mod cannot name the Go library directory {}: the path is not UTF-8 or holds a backslash or a control character",
                bpf_go_dir.display()
            )
        })?;
    let quoted = dir.replace('"', "\\\"");
    Ok(format!(
        "module upatch.invalid/program\n\ngo 1.22\n\nrequire github.com/shirudo-dev/shirudo/bpf/go v0.0.0\n\nreplace github.com/shirudo-dev/shirudo/bpf/go => \"{quoted}\"\n"
    ))
}

/// Write `data` to a new file in the directory of `output` and rename it
/// to `output`. A symlink at `output` is replaced, never followed, and
/// `output` never holds part of an object.
pub fn write_output(output: &Path, data: &[u8]) -> Result<(), String> {
    let (Some(dir), Some(name)) = (output.parent(), output.file_name()) else {
        return Err(format!("{} names no file in a directory", output.display()));
    };
    for n in 0..100 {
        let mut tmp = OsString::from(".");
        tmp.push(name);
        tmp.push(format!(".{}.{n}", process::id()));
        let tmp = dir.join(tmp);
        let mut file = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o666)
            .open(&tmp)
        {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("cannot create {}: {e}", tmp.display())),
        };
        let written = file.write_all(data).and_then(|()| fs::rename(&tmp, output));
        return written.map_err(|e| {
            let mut msg = format!("cannot write {}: {e}", output.display());
            if let Err(r) = fs::remove_file(&tmp) {
                msg.push_str(&format!("\ncannot remove {}: {r}", tmp.display()));
            }
            msg
        });
    }
    Err(format!(
        "cannot create a temporary file beside {}: 100 names are taken",
        output.display()
    ))
}

/// The work directory must exist and be empty: the build removes
/// everything in it when it ends.
pub fn check_work_dir(dir: &Path) -> Result<(), String> {
    let mut entries = fs::read_dir(dir)
        .map_err(|e| format!("cannot read work directory {}: {e}", dir.display()))?;
    if entries.next().is_some() {
        return Err(format!("work directory {} is not empty", dir.display()));
    }
    Ok(())
}

/// Why an object may not keep an undefined symbol, for the symbols Go
/// programs leave when they use what a BPF program cannot.
pub fn undefined_cause(symbol: &str) -> &'static str {
    match symbol {
        "__bpf_trap" => {
            "left by a bounds, nil or division check that the optimizer could not remove; check the index, pointer or divisor before the access"
        }
        "runtime.alloc" => {
            "a heap allocation, which a BPF program cannot make; keep the value on the stack or in a map"
        }
        "__multi3" | "__divti3" | "__udivti3" | "__modti3" | "__umodti3" => {
            "a 128-bit operation, which BPF has no instruction for"
        }
        s if s.starts_with("runtime.") => "part of a Go feature that Go upatches do not support",
        _ => "which neither the program nor the library's shim defines",
    }
}

/// One message for each function that refers to an undefined symbol
/// other than a kernel symbol the shim declares with `__ksym`.
pub fn refusals(object: &[u8], ksyms: &[String]) -> Result<Vec<String>, String> {
    let refs = undefined_references(object)?;
    let mut out = Vec::new();
    for symbol in bpf_btf::undefined_symbols(object)? {
        if ksyms.contains(&symbol) {
            continue;
        }
        let cause = undefined_cause(&symbol);
        let functions = refs
            .iter()
            .find(|(s, _)| *s == symbol)
            .map(|(_, f)| f.as_slice());
        match functions {
            Some(functions) if !functions.is_empty() => {
                for f in functions {
                    out.push(format!("{f} refers to undefined symbol {symbol}, {cause}"));
                }
            }
            _ => out.push(format!(
                "the object refers to undefined symbol {symbol}, {cause}"
            )),
        }
    }
    Ok(out)
}

/// Refuses a program that declares or defines a kernel symbol of the
/// shim: the object's reference to it would be the program's, with the
/// program's signature, or resolve to the program's function.
pub fn check_ksyms(names: &HashSet<String>, ksyms: &[String]) -> Result<(), String> {
    match ksyms.iter().find(|k| names.contains(*k)) {
        Some(k) => Err(format!(
            "the program declares {k}, a kernel symbol that only the Go library's shim declares"
        )),
        None => Ok(()),
    }
}

/// Refuses an object that holds the path of the work directory. The
/// helper gives every build a work directory with another name, so such
/// an object would differ from build to build of the same source.
pub fn check_reproducible(object: &[u8], work_dir: &Path) -> Result<(), String> {
    let name = work_dir.as_os_str().as_encoded_bytes();
    if name.is_empty() || !object.windows(name.len()).any(|w| w == name) {
        return Ok(());
    }
    Err(format!(
        "the object names the work directory {}, so it would differ from build to build",
        work_dir.display()
    ))
}

/// Whether `vmlinux_h` describes an x86-64 kernel: only its `struct
/// pt_regs` has an `orig_ax`.
pub fn is_x86_64(vmlinux_h: &str) -> bool {
    vmlinux_h
        .split_once("\nstruct pt_regs {\n")
        .and_then(|(_, rest)| rest.split_once("\n};"))
        .is_some_and(|(members, _)| members.contains(" orig_ax;"))
}

impl Build<'_> {
    fn path(&self, name: &str) -> PathBuf {
        self.work_dir.join(name)
    }

    /// Build the object, remove everything the build created in the work
    /// directory, whether it succeeded or not, and only then write the
    /// output. An error may hold several lines, one message each.
    pub fn build(&self) -> Result<(), String> {
        check_work_dir(self.work_dir)?;
        let result = self.steps();
        match (result, clean(self.work_dir)) {
            (Ok(object), Ok(())) => write_output(self.output, &object),
            (Err(e), Ok(())) | (Ok(_), Err(e)) => Err(e),
            (Err(e), Err(c)) => Err(format!("{e}\n{c}")),
        }
    }

    fn tinygo(&self) -> Result<PathBuf, String> {
        let module = self.path("mod");
        fs::create_dir(&module).map_err(|e| format!("cannot create {}: {e}", module.display()))?;
        let source = fs::read(self.source)
            .map_err(|e| format!("cannot read {}: {e}", self.source.display()))?;
        let copy = module.join(PROGRAM_GO);
        fs::write(&copy, program_go(self.source, &source)?)
            .map_err(|e| format!("cannot write {}: {e}", copy.display()))?;
        write(&module.join("go.mod"), &go_mod(self.bpf_go_dir)?)?;
        let target = self.path("target.json");
        write(&target, TARGET_JSON)?;
        let go_dir = self.go.parent().ok_or("the go path has no directory")?;
        // TinyGo builds picolibc in a directory under TMPDIR, /tmp by
        // default, before it writes the IR.
        let tmp = self.path("tmp");
        fs::create_dir(&tmp).map_err(|e| format!("cannot create {}: {e}", tmp.display()))?;
        let program = self.path("program.ll");
        let mut cmd = tool(self.tinygo);
        cmd.current_dir(&module)
            .env("PATH", go_dir)
            .env("HOME", self.path("home"))
            .env("XDG_CACHE_HOME", self.path("cache"))
            .env("GOCACHE", self.path("gocache"))
            .env("GOPATH", self.path("gopath"))
            .env("GOMODCACHE", self.path("gomodcache"))
            .env("GOFLAGS", "-mod=mod")
            .env("GOPROXY", "off")
            .env("GOSUMDB", "off")
            .env("GOTOOLCHAIN", "local")
            .env("GOWORK", "off")
            .env("GOENV", "off")
            .env("GOTELEMETRY", "off")
            .env("GO111MODULE", "on")
            .env("TMPDIR", &tmp)
            .arg("build")
            .arg("-target")
            .arg(&target)
            .args(["-panic=trap", TINYGO_OPT, "-o"])
            .arg(&program);
        let vmlinux_h = fs::read_to_string(self.vmlinux_h)
            .map_err(|e| format!("cannot read {}: {e}", self.vmlinux_h.display()))?;
        if !is_x86_64(&vmlinux_h) {
            cmd.arg(NOT_X86_64_TAG);
        }
        cmd.arg(".");
        run(&mut cmd)?;
        Ok(program)
    }

    /// Compile `source`, a path that clang reads in directory `dir` and
    /// the debug information names, to text IR.
    fn clang(&self, dir: &Path, source: &OsStr, output: &Path) -> Result<(), String> {
        let header_dir = self
            .vmlinux_h
            .parent()
            .ok_or("the vmlinux.h path has no directory")?;
        let mut cmd = tool(self.clang);
        cmd.current_dir(dir).args([
            "-target",
            "bpf",
            "-mcpu=v4",
            "-fno-jump-tables",
            "-O2",
            "-g",
            "-Wall",
            "-Wextra",
            "-Wshadow",
            "-Wtype-limits",
            "-Wno-missing-declarations",
            "-Wno-unused-parameter",
            "-S",
            "-emit-llvm",
        ]);
        // Without it the debug information names the directory clang runs in.
        cmd.arg(format!(
            "-fdebug-compilation-dir={}",
            self.bpf_go_dir.join("shim").display()
        ));
        for dir in [header_dir, self.libbpf_include, self.shirudo_bpf_include] {
            cmd.arg(format!("-I{}", dir.display()));
        }
        cmd.arg(source).arg("-o").arg(output);
        run(&mut cmd)
    }

    fn shim(&self) -> Result<(PathBuf, ir::ShimSymbols), String> {
        let shim = self.path("shim.ll");
        let source = self.bpf_go_dir.join("shim/shim.c");
        self.clang(self.work_dir, source.as_os_str(), &shim)?;
        let symbols = ir::shim_symbols(&read(&shim)?).map_err(|e| format!("shim.c's IR, {e}"))?;
        Ok((shim, symbols))
    }

    /// The accessors of the kernel fields the program reads. clang gets
    /// the source by its name alone, because its path holds the work
    /// directory's.
    fn accessors(&self, accessors: &[ir::core::Accessor]) -> Result<Option<PathBuf>, String> {
        if accessors.is_empty() {
            return Ok(None);
        }
        write(&self.path("core.c"), &ir::core::source(accessors))?;
        let output = self.path("core.ll");
        self.clang(self.work_dir, OsStr::new("core.c"), &output)?;
        Ok(Some(output))
    }

    /// Every step but the output: the object, refused when it keeps an
    /// undefined symbol.
    fn steps(&self) -> Result<Vec<u8>, String> {
        let program = self.tinygo()?;
        let prepared = ir::prepare(&read(&program)?).map_err(|e| format!("TinyGo's IR, {e}"))?;
        let fixed = self.path("program.fixed.ll");
        write(&fixed, &prepared.ir)?;
        let (shim, symbols) = self.shim()?;
        check_ksyms(&prepared.names, &symbols.ksyms)?;
        let accessors = self.accessors(&prepared.accessors)?;
        let mut public = prepared.public;
        public.extend(symbols.public);

        let linked = self.path("linked.bc");
        run(tool(self.llvm_link)
            .arg(&shim)
            .args(accessors)
            .arg(&fixed)
            .arg("-o")
            .arg(&linked))?;
        // The shim's functions are global so that the Go code can call
        // them. Once inlined they are dead, as is TinyGo's runtime:
        // internalize keeps external only the sectioned symbols, and
        // globaldce drops the rest, the riscv64 inline assembly of the
        // runtime with it.
        let reduced = self.path("reduced.bc");
        run(tool(self.opt)
            .arg("-passes=always-inline,internalize,globaldce")
            .arg(format!("-internalize-public-api-list={}", public.join(",")))
            .arg(&linked)
            .arg("-o")
            .arg(&reduced))?;
        let optimized = self.path("optimized.ll");
        run(tool(self.opt)
            .arg("-O2")
            .arg("-S")
            .arg(&reduced)
            .arg("-o")
            .arg(&optimized))?;
        let typed =
            ir::return_slots(&read(&optimized)?).map_err(|e| format!("the optimized IR, {e}"))?;
        let final_ir = self.path("final.ll");
        write(&final_ir, &typed)?;
        let object = self.path("program.o");
        run(tool(self.llc)
            .args(["-march=bpfel", "-mcpu=v4", "-O=2", "-filetype=obj", "-o"])
            .arg(&object)
            .arg(&final_ir))?;

        let data =
            fs::read(&object).map_err(|e| format!("cannot read {}: {e}", object.display()))?;
        let refused = refusals(&data, &symbols.ksyms)?;
        if !refused.is_empty() {
            return Err(refused.join("\n"));
        }
        check_reproducible(&data, self.work_dir)?;
        Ok(data)
    }
}
