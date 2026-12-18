// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! Read raw BTF and emit the subset of Rust declarations used by BPF hooks.

mod elf;
pub use elf::{defined_globals, elf_section, elf_sections, undefined_symbols};
use std::collections::BTreeSet;
use std::fmt::Write as _;

/// Accept raw BTF or the `.BTF` section of an ELF file.
pub fn btf_bytes(data: &[u8]) -> Result<&[u8], String> {
    if data.starts_with(b"\x7fELF") {
        elf_section(data, ".BTF")
    } else {
        Ok(data)
    }
}

#[derive(Clone, Debug)]
struct Type {
    name: String,
    kind: u8,
    kind_flag: bool,
    size_or_type: u32,
    words: Vec<u32>,
}

/// A base BTF and, optionally, one split BTF which refers to the base.
pub struct Btf {
    types: Vec<Type>,
    strings: Vec<u8>,
    little_endian: bool,
}

fn word(data: &[u8], offset: usize, little: bool) -> Result<u32, String> {
    let b: [u8; 4] = data
        .get(offset..offset + 4)
        .ok_or("truncated BTF")?
        .try_into()
        .unwrap();
    Ok(if little {
        u32::from_le_bytes(b)
    } else {
        u32::from_be_bytes(b)
    })
}

fn identifier(s: &str) -> bool {
    let mut chars = s.bytes();
    matches!(chars.next(), Some(b'a'..=b'z' | b'A'..=b'Z' | b'_'))
        && chars.all(|c| c.is_ascii_alphanumeric() || c == b'_')
}

impl Btf {
    /// Parse raw vmlinux BTF. ELF extraction is handled separately.
    pub fn from_raw(data: &[u8]) -> Result<Self, String> {
        let mut btf = Self {
            types: vec![Type {
                name: String::new(),
                kind: 0,
                kind_flag: false,
                size_or_type: 0,
                words: vec![],
            }],
            strings: vec![],
            little_endian: true,
        };
        btf.append(data, false)?;
        Ok(btf)
    }

    /// Parse either raw BTF or an ELF file containing `.BTF`.
    pub fn from_bytes(data: &[u8]) -> Result<Self, String> {
        Self::from_raw(btf_bytes(data)?)
    }

    /// Add raw module split BTF whose type and string IDs extend this base.
    pub fn append_split(&mut self, data: &[u8]) -> Result<(), String> {
        self.append(data, true)
    }

    fn append(&mut self, data: &[u8], split: bool) -> Result<(), String> {
        let little = match data.get(..2) {
            Some([0x9f, 0xeb]) => true,
            Some([0xeb, 0x9f]) => false,
            _ => return Err("invalid BTF magic".into()),
        };
        if data.get(2) != Some(&1) {
            return Err("unsupported BTF version".into());
        }
        if split && little != self.little_endian {
            return Err("split BTF byte order differs from base".into());
        }
        let hdr = word(data, 4, little)? as usize;
        if hdr < 24 {
            return Err("invalid BTF header length".into());
        }
        let section = |offset, len| -> Result<&[u8], String> {
            let start = hdr
                .checked_add(word(data, offset, little)? as usize)
                .ok_or("BTF offset overflow")?;
            let end = start
                .checked_add(word(data, len, little)? as usize)
                .ok_or("BTF length overflow")?;
            data.get(start..end)
                .ok_or_else(|| "truncated BTF section".into())
        };
        let types = section(8, 12)?;
        let strings = section(16, 20)?;
        let mut all_strings = self.strings.clone();
        all_strings.extend_from_slice(strings);
        if !split && all_strings.first() != Some(&0) {
            return Err("invalid BTF string table".into());
        }
        let string = |off: u32| -> Result<String, String> {
            let tail = all_strings
                .get(off as usize..)
                .ok_or("invalid BTF string offset")?;
            let end = tail
                .iter()
                .position(|&b| b == 0)
                .ok_or("unterminated BTF string")?;
            Ok(std::str::from_utf8(&tail[..end])
                .map_err(|_| "non-UTF-8 BTF name")?
                .into())
        };
        let mut parsed = Vec::new();
        let mut pos = 0usize;
        while pos < types.len() {
            let name = string(word(types, pos, little)?)?;
            let info = word(types, pos + 4, little)?;
            let size_or_type = word(types, pos + 8, little)?;
            pos += 12;
            let kind = ((info >> 24) & 31) as u8;
            let vlen = (info & 0xffff) as usize;
            let count = match kind {
                1 => 1,
                2 | 7 | 8 | 9 | 10 | 11 | 12 | 16 | 18 => 0,
                3 => 3,
                4 | 5 | 15 | 19 => vlen.checked_mul(3).ok_or("BTF vlen overflow")?,
                6 | 13 => vlen.checked_mul(2).ok_or("BTF vlen overflow")?,
                14 | 17 => 1,
                _ => return Err(format!("unsupported BTF kind {kind}")),
            };
            let mut words = Vec::with_capacity(count);
            for _ in 0..count {
                words.push(word(types, pos, little)?);
                pos += 4;
            }
            parsed.push(Type {
                name,
                kind,
                kind_flag: info >> 31 != 0,
                size_or_type,
                words,
            });
        }
        self.types.extend(parsed);
        self.strings = all_strings;
        self.little_endian = little;
        Ok(())
    }

    fn name(&self, off: u32) -> Result<&str, String> {
        let tail = self
            .strings
            .get(off as usize..)
            .ok_or("invalid BTF string offset")?;
        let end = tail
            .iter()
            .position(|&b| b == 0)
            .ok_or("unterminated BTF string")?;
        std::str::from_utf8(&tail[..end]).map_err(|_| "non-UTF-8 BTF name".into())
    }

    fn ty(&self, id: u32) -> Result<&Type, String> {
        self.types
            .get(id as usize)
            .ok_or_else(|| format!("invalid BTF type ID {id}"))
    }

    fn resolved(&self, mut id: u32) -> Result<&Type, String> {
        for _ in 0..self.types.len() {
            let ty = self.ty(id)?;
            if !matches!(ty.kind, 8..=11 | 18) {
                return Ok(ty);
            }
            id = ty.size_or_type;
        }
        Err("cyclic BTF type aliases".into())
    }

    fn find(&self, kind: u8, name: &str) -> Result<&Type, String> {
        let mut found = self
            .types
            .iter()
            .filter(|ty| ty.kind == kind && ty.name == name);
        let ty = found
            .next()
            .ok_or_else(|| format!("BTF type {name} not found"))?;
        if found.next().is_some() {
            return Err(format!("ambiguous BTF type {name}"));
        }
        Ok(ty)
    }

    fn field<'a>(&'a self, ty: &'a Type, name: &str, depth: usize) -> Result<Option<u32>, String> {
        if depth > 64 {
            return Err("anonymous BTF member nesting too deep".into());
        }
        let mut found = None;
        for member in ty.words.chunks_exact(3) {
            let member_name = self.name(member[0])?;
            let bitfield = ty.kind_flag && member[2] >> 24 != 0;
            let result = if member_name == name {
                if bitfield {
                    return Err(format!("bitfield {name} is unsupported"));
                }
                Some(member[1])
            } else if member_name.is_empty() {
                let inner = self.resolved(member[1])?;
                if matches!(inner.kind, 4 | 5) {
                    self.field(inner, name, depth + 1)?
                } else {
                    None
                }
            } else {
                None
            };
            if let Some(id) = result {
                if found.replace(id).is_some() {
                    return Err(format!("ambiguous field {name}"));
                }
            }
        }
        Ok(found)
    }

    fn rust_type(&self, id: u32) -> Result<String, String> {
        let ty = self.resolved(id)?;
        match ty.kind {
            1 => {
                let encoding = ty.words[0];
                let bits = encoding & 0xff;
                if (encoding >> 16) & 0xff != 0
                    || bits != ty.size_or_type * 8
                    || !matches!(bits, 8 | 16 | 32 | 64)
                {
                    return Err(format!("unsupported integer {}", ty.name));
                }
                Ok(format!(
                    "{}{bits}",
                    if encoding >> 24 & 1 != 0 { 'i' } else { 'u' }
                ))
            }
            2 => {
                let target = self.resolved(ty.size_or_type)?;
                if target.kind != 4 || !identifier(&target.name) {
                    return Err("unsupported pointer target".into());
                }
                Ok(format!("Kptr<{}>", target.name))
            }
            _ => Err(format!("unsupported field type kind {}", ty.kind)),
        }
    }

    /// Emit one `kernel_types!` declaration for selected structure fields.
    pub fn kernel_types(&self, selections: &[(&str, &[&str])]) -> Result<String, String> {
        let mut out = String::from("bpf_progs::kernel_types! {\n");
        let mut seen = BTreeSet::new();
        for &(name, fields) in selections {
            if !identifier(name) || !seen.insert(name) {
                return Err(format!("invalid or repeated type {name}"));
            }
            let ty = self.find(4, name)?;
            writeln!(out, "    struct {name} {{").unwrap();
            let mut seen_fields = BTreeSet::new();
            for &field in fields {
                if !identifier(field) || !seen_fields.insert(field) {
                    return Err(format!("invalid or repeated field {field}"));
                }
                let id = self
                    .field(ty, field, 0)?
                    .ok_or_else(|| format!("field {name}.{field} not found"))?;
                writeln!(out, "        {field}: {},", self.rust_type(id)?).unwrap();
            }
            out.push_str("    }\n");
        }
        out.push_str("}\n");
        Ok(out)
    }

    fn kfunc_type(&self, id: u32) -> Result<String, String> {
        let ty = self.resolved(id)?;
        if ty.kind == 2 {
            let mut target_id = ty.size_or_type;
            let mut is_const = false;
            for _ in 0..self.types.len() {
                let target = self.ty(target_id)?;
                if target.kind == 10 {
                    is_const = true;
                }
                if !matches!(target.kind, 8..=11 | 18) {
                    break;
                }
                target_id = target.size_or_type;
            }
            let target = self.resolved(target_id)?;
            if is_const && target.kind == 1 && target.name == "char" && target.size_or_type == 1 {
                return Ok("*const u8".into());
            }
            return Err("unsupported kfunc pointer type".into());
        }
        let name = self.rust_type(id)?;
        if matches!(name.as_str(), "i32" | "u32" | "i64" | "u64") {
            Ok(name)
        } else {
            Err(format!("unsupported kfunc type {name}"))
        }
    }

    /// Emit declarations for selected BTF function prototypes.
    pub fn kfuncs(&self, names: &[&str]) -> Result<String, String> {
        let mut out = String::new();
        let mut seen = BTreeSet::new();
        for &name in names {
            if !identifier(name) || !seen.insert(name) {
                return Err(format!("invalid or repeated kfunc {name}"));
            }
            let func = self.find(12, name)?;
            let proto = self.ty(func.size_or_type)?;
            if proto.kind != 13 {
                return Err(format!("{name} has no function prototype"));
            }
            let result = self.kfunc_type(proto.size_or_type)?;
            let mut args = Vec::new();
            for (i, param) in proto.words.chunks_exact(2).enumerate() {
                args.push(format!("arg{i}: {}", self.kfunc_type(param[1])?));
            }
            writeln!(
                out,
                "bpf_progs::kfunc! {{ fn {name}({}) -> {result}; }}",
                args.join(", ")
            )
            .unwrap();
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw(types: &[u32], strings: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&[0x9f, 0xeb, 1, 0]);
        for n in [
            24,
            0,
            (types.len() * 4) as u32,
            (types.len() * 4) as u32,
            strings.len() as u32,
        ] {
            out.extend_from_slice(&n.to_le_bytes());
        }
        for n in types {
            out.extend_from_slice(&n.to_le_bytes());
        }
        out.extend_from_slice(strings);
        out
    }

    #[test]
    fn flattens_anonymous_members_and_rejects_bitfields() {
        let strings = b"\0unsigned int\0inner\0outer\0flags\0";
        let types = [
            1,
            1 << 24,
            4,
            32,
            14,
            (4 << 24) | 1,
            4,
            26,
            1,
            0,
            20,
            (4 << 24) | 1,
            4,
            0,
            2,
            0,
        ];
        let btf = Btf::from_raw(&raw(&types, strings)).unwrap();
        assert!(
            btf.kernel_types(&[("outer", &["flags"])])
                .unwrap()
                .contains("flags: u32")
        );
        let mut bits = types;
        bits[5] |= 1 << 31;
        bits[9] = 3 << 24;
        let btf = Btf::from_raw(&raw(&bits, strings)).unwrap();
        assert!(
            btf.kernel_types(&[("outer", &["flags"])])
                .unwrap_err()
                .contains("bitfield")
        );
    }

    #[test]
    fn split_ids_extend_the_base_and_bad_data_fails() {
        let mut btf = Btf::from_raw(&raw(&[1, 1 << 24, 4, 32], b"\0int\0")).unwrap();
        let split = raw(&[5, (4 << 24) | 1, 4, 9, 1, 0], b"foo\0bar\0");
        btf.append_split(&split).unwrap();
        assert!(
            btf.kernel_types(&[("foo", &["bar"])])
                .unwrap()
                .contains("bar: u32")
        );
        assert!(Btf::from_raw(&[0x9f, 0xeb, 1]).is_err());
        assert!(Btf::from_raw(&raw(&[0, 31 << 24, 0], b"\0")).is_err());
    }
}
