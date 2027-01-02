// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! Generate the temporary Clang shim from Rust BPF probe records.

use std::collections::{BTreeMap, BTreeSet, HashMap};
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
    Arena,
    TaskIter,
    SharedAtomic,
    Typedef(String),
    ArenaMap {
        name: String,
        pages: u32,
        extra: u64,
    },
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
    ) || s == "addr"
        || s.strip_prefix("ptr_").is_some_and(identifier)
        || s.strip_prefix("embed_").is_some_and(identifier)
}

fn integer(s: &str) -> Option<u64> {
    if let Some(hex) = s.strip_prefix("0x") {
        u64::from_str_radix(hex, 16).ok()
    } else {
        s.parse().ok()
    }
}

/// The C spelling of a kfunc record type, spaces removed. A raw pointer to
/// a path names the kernel struct of its last segment.
fn c_type(s: &str) -> Option<String> {
    let fixed = match s {
        "()" => "void",
        "i32" => "int",
        "u32" => "unsigned int",
        "i64" => "long long",
        "u64" => "unsigned long long",
        "*constu8" => "const char *",
        _ => {
            let (qual, path) = if let Some(p) = s.strip_prefix("*const") {
                ("const ", p)
            } else if let Some(p) = s.strip_prefix("*mut") {
                ("", p)
            } else {
                ("const ", s.strip_prefix("Kptr<")?.strip_suffix('>')?)
            };
            let name = path.rsplit("::").next()?;
            if !path.split("::").all(identifier)
                || matches!(
                    name,
                    "u8" | "u16"
                        | "u32"
                        | "u64"
                        | "i8"
                        | "i16"
                        | "i32"
                        | "i64"
                        | "usize"
                        | "isize"
                        | "c_void"
                        | "c_char"
                        | "c_int"
                        | "c_long"
                )
            {
                return None;
            }
            return Some(format!("{qual}struct {name} *"));
        }
    };
    Some(fixed.into())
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
                    if arg == "()" || c_type(&arg).is_none() {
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
            "BPF_CORE_ARENA_V1" => records.push(Record::Arena),
            "BPF_CORE_TASK_ITER_V1" => records.push(Record::TaskIter),
            "BPF_CORE_SHARED_ATOMIC_V1" => records.push(Record::SharedAtomic),
            "BPF_CORE_TYPEDEF_V1" => {
                let name = item(&mut data)?;
                if !identifier(name) { return Err("invalid typedef record".into()); }
                records.push(Record::Typedef(name.into()));
            }
            "BPF_CORE_ARENA_MAP_V1" => {
                let name = item(&mut data)?;
                let pages = integer(item(&mut data)?).and_then(|v| u32::try_from(v).ok());
                let extra = integer(item(&mut data)?);
                if !identifier(name) || pages == Some(0) || pages.is_none() || extra.is_none() {
                    return Err("invalid arena map record".into());
                }
                records.push(Record::ArenaMap {
                    name: name.into(),
                    pages: pages.unwrap(),
                    extra: extra.unwrap(),
                });
            }
            _ => return Err("unknown probe record".into()),
        }
    }
    Ok(records)
}

/// Return the kfunc names that may remain undefined in the BPF object.
pub fn kfunc_names(data: &[u8]) -> Result<Vec<String>, String> {
    let mut names = Vec::new();
    for record in parse(data)? {
        match record {
            Record::Kfunc { name, .. } => names.push(name),
            Record::ArenaMap { .. } => names.push("bpf_arena_alloc_pages".into()),
            Record::TaskIter => names.extend(
                [
                    "bpf_iter_task_new",
                    "bpf_iter_task_next",
                    "bpf_iter_task_destroy",
                    "bpf_iter_task_vma_new",
                    "bpf_iter_task_vma_next",
                    "bpf_iter_task_vma_destroy",
                    "bpf_rcu_read_lock",
                    "bpf_rcu_read_unlock",
                ]
                .map(str::to_string),
            ),
            _ => (),
        }
    }
    Ok(names)
}

/// Global map names defined by the generated shim.
pub fn map_names(data: &[u8]) -> Result<Vec<String>, String> {
    Ok(parse(data)?
        .into_iter()
        .filter_map(|record| match record {
            Record::ArenaMap { name, .. } => Some(name),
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
    let mut arena = false;
    let mut arena_maps = BTreeMap::new();
    let mut task_iter = false;
    let mut shared_atomic = false;
    let mut typedefs = BTreeSet::new();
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
            Record::Arena => arena = true,
            Record::TaskIter => task_iter = true,
            Record::SharedAtomic => shared_atomic = true,
            Record::Typedef(name) => { typedefs.insert(name); }
            Record::ArenaMap { name, pages, extra } => {
                if let Some(old) = arena_maps.insert(name, (pages, extra)) {
                    if old != (pages, extra) {
                        return Err("conflicting arena map records".into());
                    }
                }
            }
        }
    }
    let mut out = String::from(
        "// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause\n// Copyright (c) 2026 Authors of shirudo\n#include <bpf/bpf_helpers.h>\n",
    );
    if task_iter {
        out.push_str("extern int bpf_iter_task_new(struct bpf_iter_task *, struct task_struct *, unsigned int) __ksym;\nextern struct task_struct *bpf_iter_task_next(struct bpf_iter_task *) __ksym;\nextern void bpf_iter_task_destroy(struct bpf_iter_task *) __ksym;\nextern int bpf_iter_task_vma_new(struct bpf_iter_task_vma *, struct task_struct *, unsigned long long) __ksym;\nextern struct vm_area_struct *bpf_iter_task_vma_next(struct bpf_iter_task_vma *) __ksym;\nextern void bpf_iter_task_vma_destroy(struct bpf_iter_task_vma *) __ksym;\nextern void bpf_rcu_read_lock(void) __ksym;\nextern void bpf_rcu_read_unlock(void) __ksym;\n");
        out.push_str("__attribute__((always_inline)) int __bpf_iter_task_new(struct bpf_iter_task *i, struct task_struct *t, unsigned int f) { return bpf_iter_task_new(i, t, f); }\n__attribute__((always_inline)) struct task_struct *__bpf_iter_task_next(struct bpf_iter_task *i) { return bpf_iter_task_next(i); }\n__attribute__((always_inline)) void __bpf_iter_task_destroy(struct bpf_iter_task *i) { bpf_iter_task_destroy(i); }\n__attribute__((always_inline)) int __bpf_iter_vma_new(struct bpf_iter_task_vma *i, struct task_struct *t, unsigned long long a) { return bpf_iter_task_vma_new(i, t, a); }\n__attribute__((always_inline)) struct vm_area_struct *__bpf_iter_vma_next(struct bpf_iter_task_vma *i) { return bpf_iter_task_vma_next(i); }\n__attribute__((always_inline)) void __bpf_iter_vma_destroy(struct bpf_iter_task_vma *i) { bpf_iter_task_vma_destroy(i); }\n__attribute__((always_inline)) void __bpf_rcu_lock(void) { bpf_rcu_read_lock(); }\n__attribute__((always_inline)) void __bpf_rcu_unlock(void) { bpf_rcu_read_unlock(); }\n");
    }
    if atomic {
        out.push_str("__attribute__((always_inline)) unsigned long long __bpf_atomic_fetch_add_u64(unsigned long long *p, unsigned long long v) { return __sync_fetch_and_add(p, v); }\n");
    }
    if shared_atomic {
        out.push_str("__attribute__((always_inline)) unsigned int __bpf_shared_cmpxchg_u32(unsigned int *p, unsigned int old, unsigned int new) { return __sync_val_compare_and_swap(p, old, new); }\n__attribute__((always_inline)) unsigned int __bpf_shared_load_acquire_u32(unsigned int *p) { return __atomic_load_n(p, __ATOMIC_ACQUIRE); }\n");
        out.push_str("__attribute__((always_inline)) void __bpf_shared_store_release_u32(unsigned int *p, unsigned int v) { __atomic_store_n(p, v, __ATOMIC_RELEASE); }\n__attribute__((always_inline)) unsigned long long __bpf_shared_load_acquire_u64(unsigned long long *p) { return __atomic_load_n(p, __ATOMIC_ACQUIRE); }\n__attribute__((always_inline)) void __bpf_shared_store_release_u64(unsigned long long *p, unsigned long long v) { __atomic_store_n(p, v, __ATOMIC_RELEASE); }\n__attribute__((always_inline)) unsigned long long __bpf_shared_cmpxchg_u64(unsigned long long *p, unsigned long long old, unsigned long long new) { return __sync_val_compare_and_swap(p, old, new); }\n");
    }
    if arena || !arena_maps.is_empty() {
        out.push_str("#define __bpf_arena __attribute__((address_space(1))) __attribute__((btf_type_tag(\"arena\")))\n");
    }
    if !arena_maps.is_empty() {
        out.push_str("extern void __bpf_arena *bpf_arena_alloc_pages(void *, void __bpf_arena *, unsigned int, int, unsigned long long) __ksym __weak;\n");
        out.push_str("__attribute__((always_inline)) unsigned long long __bpf_arena_alloc(void *map, unsigned int pages) { return (unsigned long long)bpf_arena_alloc_pages(map, 0, pages, -1, 0); }\n");
        for (name, (pages, extra)) in arena_maps {
            writeln!(out, "const struct {{ __uint(type, BPF_MAP_TYPE_ARENA); __uint(map_flags, BPF_F_MMAPABLE); __uint(max_entries, {pages}); __ulong(map_extra, {extra}ULL); }} {name} SEC(\".maps\") = {{}};").unwrap();
        }
    }
    if arena {
        for (ty, cty) in [("u32", "unsigned int"), ("u64", "unsigned long long")] {
            writeln!(out, "__attribute__((always_inline)) {cty} __bpf_arena_read_{ty}(unsigned long long p) {{ return *(volatile {cty} __bpf_arena *)p; }}").unwrap();
            writeln!(out, "__attribute__((always_inline)) void __bpf_arena_write_{ty}(unsigned long long p, {cty} v) {{ *(volatile {cty} __bpf_arena *)p = v; }}").unwrap();
            writeln!(out, "__attribute__((always_inline)) {cty} __bpf_arena_load_acquire_{ty}(unsigned long long p) {{ return __atomic_load_n(({cty} __bpf_arena *)p, __ATOMIC_ACQUIRE); }}").unwrap();
            writeln!(out, "__attribute__((always_inline)) void __bpf_arena_store_release_{ty}(unsigned long long p, {cty} v) {{ __atomic_store_n(({cty} __bpf_arena *)p, v, __ATOMIC_RELEASE); }}").unwrap();
            writeln!(out, "__attribute__((always_inline)) {cty} __bpf_arena_cmpxchg_{ty}(unsigned long long p, {cty} old, {cty} new) {{ return __sync_val_compare_and_swap(({cty} __bpf_arena *)p, old, new); }}").unwrap();
            writeln!(out, "__attribute__((always_inline)) {cty} __bpf_arena_fetch_add_{ty}(unsigned long long p, {cty} v) {{ return __sync_fetch_and_add(({cty} __bpf_arena *)p, v); }}").unwrap();
        }
    }
    for ((root, field), ty) in fields {
        let root_type = if typedefs.contains(&root) { root.clone() } else { format!("struct {root}") };
        if ty == "addr" {
            writeln!(out, "_Static_assert(__builtin_classify_type((({root_type} *)0)->{field}) == 5, \"field type mismatch: {root}.{field} is not a pointer\");").unwrap();
            writeln!(out, "__attribute__((always_inline)) unsigned long long __bpf_read_{root}_{field}(const {root_type} *p) {{ return (unsigned long long)p->{field}; }}").unwrap();
            writeln!(out, "__attribute__((always_inline)) int __bpf_exists_{root}_{field}(const {root_type} *p) {{ return __builtin_preserve_field_info(p->{field}, 2); }}").unwrap();
            continue;
        }
        if let Some(target) = ty.strip_prefix("embed_") {
            let target_type = if typedefs.contains(target) { target.to_owned() } else { format!("struct {target}") };
            writeln!(out, "_Static_assert(__builtin_types_compatible_p(__typeof__((({root_type} *)0)->{field}), {target_type}), \"field type mismatch: {root}.{field}\");").unwrap();
            writeln!(out, "__attribute__((always_inline)) const void *__bpf_read_{root}_{field}(const {root_type} *p) {{ return &p->{field}; }}").unwrap();
            writeln!(out, "__attribute__((always_inline)) int __bpf_exists_{root}_{field}(const {root_type} *p) {{ return __builtin_preserve_field_info(p->{field}, 2); }}").unwrap();
            continue;
        }
        if let Some(target) = ty.strip_prefix("ptr_") {
            let target_type = if typedefs.contains(target) { target.to_owned() } else { format!("struct {target}") };
            writeln!(out, "_Static_assert(__builtin_types_compatible_p(__typeof__((({root_type} *)0)->{field}), {target_type} *) || __builtin_types_compatible_p(__typeof__((({root_type} *)0)->{field}), const {target_type} *), \"field type mismatch: {root}.{field}\");").unwrap();
        } else {
            let size = match ty.as_str() {
                "u8" | "i8" => 1,
                "u16" | "i16" => 2,
                "u32" | "i32" => 4,
                _ => 8,
            };
            let signed = usize::from(ty.starts_with('i'));
            writeln!(out, "_Static_assert(sizeof((({root_type} *)0)->{field}) == {size} && (((__typeof__((({root_type} *)0)->{field}))-1 < (__typeof__((({root_type} *)0)->{field}))0) == {signed}), \"field type mismatch: {root}.{field}\");").unwrap();
        }
        writeln!(out, "__attribute__((always_inline)) __typeof__((({root_type} *)0)->{field}) __bpf_read_{root}_{field}(const {root_type} *p) {{ return p->{field}; }}").unwrap();
        writeln!(out, "__attribute__((always_inline)) int __bpf_exists_{root}_{field}(const {root_type} *p) {{ return __builtin_preserve_field_info(p->{field}, 2); }}").unwrap();
    }
    for (name, (result, args)) in kfuncs {
        let result = c_type(&result).unwrap();
        let result = result.as_str();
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
        if result == "void" {
            writeln!(out, "__attribute__((used)) static void __bpf_keep_{name}({params}) {{ {name}({values}); }}").unwrap();
        } else {
            writeln!(out, "__attribute__((used)) static {result} __bpf_keep_{name}({params}) {{ return {name}({values}); }}").unwrap();
        }
    }
    Ok(out)
}

const CLANG_FLAGS: &[&str] = &[
    "-target", "bpfel", "-mcpu=v4", "-fno-jump-tables", "-O2", "-g", "-Werror",
    "-Wno-missing-declarations", "-DBPF_NO_KFUNC_PROTOTYPES", "-emit-llvm", "-c", "-include",
];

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
    cmd.args(CLANG_FLAGS)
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
    fn emits_void_kfunc_with_typed_kernel_pointer() {
        let bytes = b"BPF_CORE_KFUNC_V1\0bpf_release\0()\0Kptr < file >\0\0";
        let c = generate(bytes).unwrap();
        assert!(c.contains("extern void bpf_release(const struct file * a0) __ksym;"));
        assert!(c.contains("{ bpf_release(a0); }"));
        assert!(generate(b"BPF_CORE_KFUNC_V1\0bad\0i32\0()\0\0").is_err());
    }

    #[test]
    fn emits_accessors_and_kfunc() {
        let bytes = b"BPF_CORE_FIELD_V1\0file\0f_inode\0ptr_inode\0BPF_CORE_KFUNC_V1\0bpf_strlen\0i32\0* const u8\0\0";
        let c = generate(bytes).unwrap();
        assert!(c.contains("__bpf_read_file_f_inode"));
        assert!(c.contains("__builtin_preserve_field_info(p->f_inode, 2)"));
        assert!(c.contains("extern int bpf_strlen(const char * a0) __ksym;"));
    }

    #[test]
    fn emits_embedded_address_and_struct_pointer_kfunc() {
        let bytes = b"BPF_CORE_FIELD_V1\0dentry\0d_name\0embed_qstr\0BPF_CORE_FIELD_V1\0qstr\0name\0addr\0BPF_CORE_KFUNC_V1\0bpf_get_file_xattr\0i32\0* const file\0* const u8\0* mut bpf :: kfunc :: bpf_dynptr\0\0";
        let c = generate(bytes).unwrap();
        assert!(c.contains("return &p->d_name;"));
        assert!(c.contains("return (unsigned long long)p->name;"));
        assert!(c.contains("extern int bpf_get_file_xattr(const struct file * a0, const char * a1, struct bpf_dynptr * a2) __ksym;"));
        assert!(generate(b"BPF_CORE_KFUNC_V1\0f\0i32\0*mut u8\0\0").is_err());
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

    #[test]
    fn arena_accessors_keep_address_space_and_atomic_order() {
        let c = generate(b"BPF_CORE_ARENA_V1\0").unwrap();
        assert!(c.contains("address_space(1)"));
        assert!(c.contains("__bpf_arena_load_acquire_u64"));
        assert!(c.contains("__ATOMIC_ACQUIRE"));
        assert!(c.contains("__bpf_arena_store_release_u32"));
        assert!(c.contains("__ATOMIC_RELEASE"));
        assert!(c.contains("__sync_val_compare_and_swap"));
        assert!(c.contains("__sync_fetch_and_add"));
    }

    #[test]
    fn arena_map_records_generate_maps_and_kfunc() {
        let bytes = b"BPF_CORE_ARENA_MAP_V1\0obs_arena\040\00x100000000\0";
        let c = generate(bytes).unwrap();
        assert!(c.contains("__uint(max_entries, 40)"));
        assert!(c.contains("const struct { __uint(type, BPF_MAP_TYPE_ARENA)"));
        assert!(c.contains("__ulong(map_extra, 4294967296ULL)"));
        assert!(c.contains("obs_arena SEC(\".maps\")"));
        assert_eq!(map_names(bytes).unwrap(), ["obs_arena"]);
        assert_eq!(kfunc_names(bytes).unwrap(), ["bpf_arena_alloc_pages"]);
        assert!(generate(b"BPF_CORE_ARENA_MAP_V1\0bad-name\01\00\0").is_err());
        assert!(generate(b"BPF_CORE_ARENA_MAP_V1\0m\00\00\0").is_err());
        assert!(
            generate(b"BPF_CORE_ARENA_MAP_V1\0m\01\00\0BPF_CORE_ARENA_MAP_V1\0m\02\00\0").is_err()
        );
    }

    #[test]
    fn task_iterator_records_emit_kfunc_calls() {
        let bytes = b"BPF_CORE_TASK_ITER_V1\0";
        let c = generate(bytes).unwrap();
        assert!(c.contains("return bpf_iter_task_new(i, t, f)"));
        assert!(c.contains("return bpf_iter_task_vma_next(i)"));
        assert!(c.contains("bpf_rcu_read_unlock()"));
        let names = kfunc_names(bytes).unwrap();
        assert!(names.contains(&"bpf_iter_task_destroy".into()));
        assert!(names.contains(&"bpf_iter_task_vma_destroy".into()));
    }

    #[test]
    fn shared_atomic_records_emit_cmpxchg_and_acquire() {
        let c = generate(b"BPF_CORE_SHARED_ATOMIC_V1\0").unwrap();
        assert!(c.contains("__bpf_shared_cmpxchg_u32"));
        assert!(c.contains("__sync_val_compare_and_swap"));
        assert!(c.contains("__bpf_shared_load_acquire_u32"));
        assert!(c.contains("__ATOMIC_ACQUIRE"));
    }

    #[test]
    fn typedef_fields_and_embedded_types_use_typedef_spelling() {
        let bytes = b"BPF_CORE_FIELD_V1\0cred\0euid\0embed_kuid_t\0BPF_CORE_FIELD_V1\0kuid_t\0val\0u32\0BPF_CORE_TYPEDEF_V1\0kuid_t\0";
        let c = generate(bytes).unwrap();
        assert!(c.contains("__typeof__(((struct cred *)0)->euid), kuid_t"));
        assert!(c.contains("__bpf_read_kuid_t_val(const kuid_t *p)"));
        assert!(generate(b"BPF_CORE_TYPEDEF_V1\0bad-name\0").is_err());
    }

    #[test]
    fn compiler_uses_shim_kfunc_prototypes() {
        assert!(CLANG_FLAGS.contains(&"-DBPF_NO_KFUNC_PROTOTYPES"));
    }
}
