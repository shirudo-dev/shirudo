// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The functions of a little-endian ELF64 object that refer to each of
//! its undefined symbols, read from the symbol table and the relocation
//! sections, so that a refusal can name the program at fault.

const SHT_SYMTAB: u32 = 2;
const SHT_RELA: u32 = 4;
const SHT_REL: u32 = 9;
const STT_FUNC: u8 = 2;

fn bytes(data: &[u8], at: u64, len: u64) -> Result<&[u8], String> {
    let start = usize::try_from(at).map_err(|_| "invalid ELF offset")?;
    let len = usize::try_from(len).map_err(|_| "invalid ELF size")?;
    start
        .checked_add(len)
        .and_then(|end| data.get(start..end))
        .ok_or_else(|| "ELF offset out of range".into())
}

fn u16_at(d: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([d[at], d[at + 1]])
}

fn u32_at(d: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(d[at..at + 4].try_into().unwrap_or_default())
}

fn u64_at(d: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(d[at..at + 8].try_into().unwrap_or_default())
}

struct Section {
    kind: u32,
    offset: u64,
    size: u64,
    link: u32,
    info: u32,
    entsize: u64,
}

struct Symbol {
    name: String,
    kind: u8,
    shndx: u16,
    value: u64,
    size: u64,
}

fn sections(data: &[u8]) -> Result<Vec<Section>, String> {
    let header = bytes(data, 0, 64)?;
    if &header[..4] != b"\x7fELF" || header[4] != 2 || header[5] != 1 {
        return Err("not a little-endian ELF64 object".into());
    }
    let shoff = u64_at(header, 0x28);
    let shentsize = u16_at(header, 0x3a);
    let shnum = u16_at(header, 0x3c);
    if shentsize != 64 {
        return Err("invalid ELF section header size".into());
    }
    let table = bytes(data, shoff, u64::from(shnum) * 64)?;
    Ok(table
        .as_chunks::<64>()
        .0
        .iter()
        .map(|s| Section {
            kind: u32_at(s, 4),
            offset: u64_at(s, 24),
            size: u64_at(s, 32),
            link: u32_at(s, 40),
            info: u32_at(s, 44),
            entsize: u64_at(s, 56),
        })
        .collect())
}

fn string(table: &[u8], at: u32) -> Result<String, String> {
    let s = table
        .get(at as usize..)
        .ok_or("invalid ELF string offset")?;
    let end = s
        .iter()
        .position(|&b| b == 0)
        .ok_or("unterminated ELF string")?;
    String::from_utf8(s[..end].to_vec()).map_err(|_| "invalid ELF symbol name".into())
}

fn symbols(data: &[u8], sections: &[Section], symtab: &Section) -> Result<Vec<Symbol>, String> {
    if symtab.entsize != 24 {
        return Err("invalid ELF symbol table".into());
    }
    let strtab = sections
        .get(symtab.link as usize)
        .ok_or("invalid ELF string table")?;
    let strings = bytes(data, strtab.offset, strtab.size)?;
    bytes(data, symtab.offset, symtab.size)?
        .as_chunks::<24>()
        .0
        .iter()
        .map(|s| {
            Ok(Symbol {
                name: string(strings, u32_at(s, 0))?,
                kind: s[4] & 0xf,
                shndx: u16_at(s, 6),
                value: u64_at(s, 8),
                size: u64_at(s, 16),
            })
        })
        .collect()
}

/// For each undefined symbol, in symbol table order, the functions whose
/// code refers to it; empty when only data refers to it, or nothing does.
pub fn undefined_references(data: &[u8]) -> Result<Vec<(String, Vec<String>)>, String> {
    let sections = sections(data)?;
    let Some((symtab_index, symtab)) = sections
        .iter()
        .enumerate()
        .find(|(_, s)| s.kind == SHT_SYMTAB)
    else {
        return Ok(Vec::new());
    };
    let syms = symbols(data, &sections, symtab)?;
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    let mut slot = vec![None; syms.len()];
    for (i, s) in syms.iter().enumerate() {
        if s.shndx == 0 && !s.name.is_empty() {
            slot[i] = Some(out.len());
            out.push((s.name.clone(), Vec::new()));
        }
    }
    for rel in &sections {
        let entry = match rel.kind {
            SHT_REL => 16,
            SHT_RELA => 24,
            _ => continue,
        };
        if rel.link as usize != symtab_index || rel.entsize != entry {
            continue;
        }
        let target = u16::try_from(rel.info).map_err(|_| "invalid ELF relocation section")?;
        for r in bytes(data, rel.offset, rel.size)?.chunks_exact(entry as usize) {
            let offset = u64_at(r, 0);
            let sym = (u64_at(r, 8) >> 32) as usize;
            let Some(Some(k)) = slot.get(sym) else {
                continue;
            };
            let function = syms.iter().find(|f| {
                f.kind == STT_FUNC
                    && f.shndx == target
                    && f.value <= offset
                    && offset - f.value < f.size
            });
            if let Some(f) = function
                && !out[*k].1.contains(&f.name)
            {
                out[*k].1.push(f.name.clone());
            }
        }
    }
    Ok(out)
}
