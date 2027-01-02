// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! Generate the temporary Clang shim from Rust BPF probe records.

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::path::Path;
use std::process::Command;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Record {
    Field {
        root: String,
        field: String,
        ty: String,
    },
    Kfunc {
        name: String,
        result: String,
        args: Vec<String>,
    },
    Atomic,
}

fn identifier(s: &str) -> bool {
    let mut bytes = s.bytes();
    matches!(bytes.next(), Some(b'a'..=b'z' | b'A'..=b'Z' | b'_'))
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn field_type(s: &str) -> bool {
    matches!(
        s,
        "u8" | "u16" | "u32" | "u64" | "i8" | "i16" | "i32" | "i64"
    ) || s.strip_prefix("ptr_").is_some_and(identifier)
}

fn c_type(s: &str) -> Option<&'static str> {
    match s {
        "i32" => Some("int"),
        "u32" => Some("unsigned int"),
        "i64" => Some("long long"),
        "u64" => Some("unsigned long long"),
        "*constu8" => Some("const char *"),
        _ => None,
    }
}

fn item<'a>(data: &mut &'a [u8]) -> Result<&'a str, String> {
    let end = data
        .iter()
        .position(|&b| b == 0)
        .ok_or("unterminated record")?;
    let value = std::str::from_utf8(&data[..end]).map_err(|_| "record is not UTF-8")?;
    *data = &data[end + 1..];
    Ok(value)
}

fn parse(mut data: &[u8]) -> Result<Vec<Record>, String> {
    let mut records = Vec::new();
    while !data.is_empty() {
        match item(&mut data)? {
            "BPF_CORE_FIELD_V1" => {
                let root = item(&mut data)?;
                let field = item(&mut data)?;
                let ty = item(&mut data)?;
                if !identifier(root) || !identifier(field) || !field_type(ty) {
                    return Err("invalid field record".into());
                }
                records.push(Record::Field {
                    root: root.into(),
                    field: field.into(),
                    ty: ty.into(),
                });
            }
            "BPF_CORE_KFUNC_V1" => {
                let name = item(&mut data)?;
                let result = item(&mut data)?.replace(' ', "");
                if !identifier(name) || c_type(&result).is_none() {
                    return Err("invalid kfunc record".into());
                }
                let mut args = Vec::new();
                loop {
                    let arg = item(&mut data)?.replace(' ', "");
                    if arg.is_empty() {
                        break;
                    }
                    if c_type(&arg).is_none() {
                        return Err("unsupported kfunc argument".into());
                    }
                    args.push(arg);
                }
                records.push(Record::Kfunc {
                    name: name.into(),
                    result,
                    args,
                });
            }
            "BPF_CORE_ATOMIC_V1" => {
                if item(&mut data)? != "fetch_add_u64" {
                    return Err("unsupported atomic operation".into());
                }
                records.push(Record::Atomic);
            }
            _ => return Err("unknown probe record".into()),
        }
    }
    Ok(records)
}

/// Return the kfunc names that may remain undefined in the BPF object.
pub fn kfunc_names(data: &[u8]) -> Result<Vec<String>, String> {
    Ok(parse(data)?
        .into_iter()
        .filter_map(|record| match record {
            Record::Kfunc { name, .. } => Some(name),
            _ => None,
        })
        .collect())
}

/// Generate C source from the complete `.bpf.core` section.
pub fn generate(data: &[u8]) -> Result<String, String> {
    let mut fields = BTreeMap::new();
    let mut kfuncs = BTreeMap::new();
    let mut symbols = HashMap::new();
    let mut atomic = false;
    for record in parse(data)? {
        match record {
            Record::Field { root, field, ty } => {
                let symbol = format!("{root}_{field}");
                if let Some(pair) = symbols.insert(symbol, (root.clone(), field.clone())) {
                    if pair != (root.clone(), field.clone()) {
                        return Err("field symbol collision".into());
                    }
                }
                if let Some(old) = fields.insert((root, field), ty.clone()) {
                    if old != ty {
                        return Err("conflicting field records".into());
                    }
                }
            }
            Record::Kfunc { name, result, args } => {
                let signature = (result, args);
                if let Some(old) = kfuncs.insert(name, signature.clone()) {
                    if old != signature {
                        return Err("conflicting kfunc records".into());
                    }
                }
            }
            Record::Atomic => atomic = true,
        }
    }
    let mut out = String::from("// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause\n// Copyright (c) 2026 Authors of shirudo\n#include <bpf/bpf_helpers.h>\n");
    if atomic {
        out.push_str("__attribute__((always_inline)) unsigned long long __bpf_atomic_fetch_add_u64(unsigned long long *p, unsigned long long v) { return __sync_fetch_and_add(p, v); }\n");
    }
    for ((root, field), ty) in fields {
        if let Some(target) = ty.strip_prefix("ptr_") {
            writeln!(out, "_Static_assert(__builtin_types_compatible_p(__typeof__(((struct {root} *)0)->{field}), struct {target} *) || __builtin_types_compatible_p(__typeof__(((struct {root} *)0)->{field}), const struct {target} *), \"field type mismatch: {root}.{field}\");").unwrap();
        } else {
            let size = match ty.as_str() {
                "u8" | "i8" => 1,
                "u16" | "i16" => 2,
                "u32" | "i32" => 4,
                _ => 8,
            };
            let signed = usize::from(ty.starts_with('i'));
            writeln!(out, "_Static_assert(sizeof(((struct {root} *)0)->{field}) == {size} && (((__typeof__(((struct {root} *)0)->{field}))-1 < (__typeof__(((struct {root} *)0)->{field}))0) == {signed}), \"field type mismatch: {root}.{field}\");").unwrap();
        }
        writeln!(out, "__attribute__((always_inline)) __typeof__(((struct {root} *)0)->{field}) __bpf_read_{root}_{field}(const struct {root} *p) {{ return p->{field}; }}").unwrap();
        writeln!(out, "__attribute__((always_inline)) int __bpf_exists_{root}_{field}(const struct {root} *p) {{ return __builtin_preserve_field_info(p->{field}, 2); }}").unwrap();
    }
    for (name, (result, args)) in kfuncs {
        let result = c_type(&result).unwrap();
        let params = if args.is_empty() {
            "void".into()
        } else {
            args.iter()
                .enumerate()
                .map(|(i, a)| format!("{} a{i}", c_type(a).unwrap()))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let values = (0..args.len())
            .map(|i| format!("a{i}"))
            .collect::<Vec<_>>()
            .join(", ");
        writeln!(out, "extern {result} {name}({params}) __ksym;").unwrap();
        writeln!(out, "__attribute__((used)) static {result} __bpf_keep_{name}({params}) {{ return {name}({values}); }}").unwrap();
    }
    Ok(out)
}

/// Compile generated C to LLVM bitcode. Include paths must contain vmlinux.h
/// and the libbpf headers, respectively.
pub fn compile(
    clang: &Path,
    source: &Path,
    output: &Path,
    header: &Path,
    includes: &[&Path],
) -> Result<(), String> {
    let mut cmd = Command::new(clang);
    cmd.args([
        "-target",
        "bpfel",
        "-mcpu=v4",
        "-fno-jump-tables",
        "-O2",
        "-g",
        "-Werror",
        "-Wno-missing-declarations",
        "-emit-llvm",
        "-c",
        "-include",
    ])
    .arg(header);
    for include in includes {
        cmd.arg("-I").arg(include);
    }
    let status = cmd
        .arg(source)
        .arg("-o")
        .arg(output)
        .status()
        .map_err(|e| format!("run clang: {e}"))?;
    if !status.success() {
        return Err(format!("clang failed: {status}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emits_accessors_and_kfunc() {
        let bytes = b"BPF_CORE_FIELD_V1\0file\0f_inode\0ptr_inode\0BPF_CORE_KFUNC_V1\0bpf_strlen\0i32\0* const u8\0\0";
        let c = generate(bytes).unwrap();
        assert!(c.contains("__bpf_read_file_f_inode"));
        assert!(c.contains("__builtin_preserve_field_info(p->f_inode, 2)"));
        assert!(c.contains("extern int bpf_strlen(const char * a0) __ksym;"));
    }

    #[test]
    fn rejects_invalid_and_ambiguous_records() {
        assert!(generate(b"BPF_CORE_FIELD_V1\0file\0f\0u32").is_err());
        assert!(generate(b"BPF_CORE_FIELD_V2\0").is_err());
        assert!(
            generate(b"BPF_CORE_FIELD_V1\0a_b\0c\0u32\0BPF_CORE_FIELD_V1\0a\0b_c\0u32\0").is_err()
        );
        assert!(generate(b"BPF_CORE_KFUNC_V1\0f\0i32\0*mut u8\0\0").is_err());
        assert!(generate(b"BPF_CORE_ATOMIC_V1\0bad\0").is_err());
        assert!(
            generate(b"BPF_CORE_ATOMIC_V1\0fetch_add_u64\0")
                .unwrap()
                .contains("__sync_fetch_and_add")
        );
    }
}
