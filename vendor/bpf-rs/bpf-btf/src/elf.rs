// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

use std::ffi::{CStr, c_char, c_int, c_uint, c_void};
use std::ptr;

#[repr(C)]
#[derive(Default)]
struct Shdr {
    name: u32,
    kind: u32,
    flags: u64,
    addr: u64,
    offset: u64,
    size: u64,
    link: u32,
    info: u32,
    align: u64,
    entsize: u64,
}
#[repr(C)]
#[derive(Default)]
struct Sym {
    name: u32,
    info: u8,
    other: u8,
    shndx: u16,
    value: u64,
    size: u64,
}
unsafe extern "C" {
    fn elf_version(version: c_uint) -> c_uint;
    fn elf_memory(data: *mut c_char, size: usize) -> *mut c_void;
    fn elf_getshdrstrndx(elf: *mut c_void, index: *mut usize) -> c_int;
    fn elf_nextscn(elf: *mut c_void, scn: *mut c_void) -> *mut c_void;
    fn gelf_getshdr(scn: *mut c_void, dst: *mut Shdr) -> *mut Shdr;
    fn elf_strptr(elf: *mut c_void, index: usize, offset: usize) -> *const c_char;
    fn elf_getdata(scn: *mut c_void, data: *mut c_void) -> *mut c_void;
    fn gelf_getsym(data: *mut c_void, index: c_int, dst: *mut Sym) -> *mut Sym;
    fn elf_end(elf: *mut c_void) -> c_int;
}
struct Elf(*mut c_void);
impl Drop for Elf {
    fn drop(&mut self) {
        unsafe {
            elf_end(self.0);
        }
    }
}
impl Elf {
    fn open(data: &[u8]) -> Result<Self, String> {
        unsafe {
            if elf_version(1) == 0 {
                return Err("invalid ELF".into());
            }
            let elf = elf_memory(data.as_ptr() as *mut c_char, data.len());
            if elf.is_null() {
                return Err("invalid ELF".into());
            }
            let elf = Self(elf);
            let mut index = 0;
            if elf_getshdrstrndx(elf.0, &mut index) != 0 {
                return Err("invalid ELF".into());
            }
            Ok(elf)
        }
    }
    fn sections(
        &self,
        mut f: impl FnMut(*mut c_void, &Shdr, &str) -> Result<(), String>,
    ) -> Result<(), String> {
        unsafe {
            let mut strings = 0;
            if elf_getshdrstrndx(self.0, &mut strings) != 0 {
                return Err("invalid ELF".into());
            }
            let mut scn = ptr::null_mut();
            loop {
                scn = elf_nextscn(self.0, scn);
                if scn.is_null() {
                    break;
                }
                let mut sh = Shdr::default();
                if gelf_getshdr(scn, &mut sh).is_null() {
                    return Err("invalid ELF section".into());
                }
                let p = elf_strptr(self.0, strings, sh.name as usize);
                if p.is_null() {
                    return Err("invalid section name".into());
                }
                let name = CStr::from_ptr(p)
                    .to_str()
                    .map_err(|_| "invalid section name")?;
                f(scn, &sh, name)?;
            }
            Ok(())
        }
    }
}
fn bytes<'a>(data: &'a [u8], sh: &Shdr, name: &str) -> Result<&'a [u8], String> {
    let offset = usize::try_from(sh.offset).map_err(|_| format!("invalid {name} section"))?;
    let size = usize::try_from(sh.size).map_err(|_| format!("invalid {name} section"))?;
    data.get(
        offset
            ..offset
                .checked_add(size)
                .ok_or_else(|| format!("invalid {name} section"))?,
    )
    .ok_or_else(|| format!("invalid {name} section"))
}
pub fn elf_section<'a>(data: &'a [u8], name: &str) -> Result<&'a [u8], String> {
    let elf = Elf::open(data)?;
    let mut result = None;
    elf.sections(|_, sh, n| {
        if n == name && result.is_none() {
            result = Some(bytes(data, sh, name)?);
        }
        Ok(())
    })?;
    result.ok_or_else(|| format!("ELF section {name} not found"))
}
pub fn elf_sections(data: &[u8], name: &str) -> Result<Vec<u8>, String> {
    let elf = Elf::open(data)?;
    let mut result = Vec::new();
    elf.sections(|_, sh, n| {
        if n == name {
            result.extend_from_slice(bytes(data, sh, name)?);
        }
        Ok(())
    })?;
    Ok(result)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn sections_allow_an_absent_name_but_reject_invalid_elf() {
        let executable = std::fs::read(std::env::current_exe().unwrap()).unwrap();
        assert!(!elf_sections(&executable, ".text").unwrap().is_empty());
        assert!(elf_sections(&executable, ".bpf.core").unwrap().is_empty());
        assert!(elf_sections(b"not an ELF", ".bpf.core").is_err());
    }
}
/// The names of the undefined symbols of an ELF object.
pub fn undefined_symbols(data: &[u8]) -> Result<Vec<String>, String> {
    symbol_names(data, |sym| sym.shndx == 0)
}

/// The names of the global symbols an ELF object defines.
pub fn defined_globals(data: &[u8]) -> Result<Vec<String>, String> {
    // STB_GLOBAL is 1 in the upper nibble of st_info.
    symbol_names(data, |sym| sym.shndx != 0 && sym.info >> 4 == 1)
}

fn symbol_names(data: &[u8], keep: impl Fn(&Sym) -> bool) -> Result<Vec<String>, String> {
    let elf = Elf::open(data)?;
    let mut names = Vec::new();
    elf.sections(|scn, sh, _| {
        if sh.kind != 2 {
            return Ok(());
        }
        if sh.entsize == 0 || sh.size % sh.entsize != 0 {
            return Err("invalid symbol table".into());
        }
        let count = c_int::try_from(sh.size / sh.entsize).map_err(|_| "invalid symbol table")?;
        unsafe {
            let symbols = elf_getdata(scn, ptr::null_mut());
            if symbols.is_null() {
                return Err("invalid symbol table".into());
            }
            for i in 0..count {
                let mut sym = Sym::default();
                if gelf_getsym(symbols, i, &mut sym).is_null() {
                    return Err("invalid symbol table".into());
                }
                if !keep(&sym) || sym.name == 0 {
                    continue;
                }
                let p = elf_strptr(elf.0, sh.link as usize, sym.name as usize);
                if p.is_null() {
                    return Err("invalid symbol name".into());
                }
                let name = CStr::from_ptr(p)
                    .to_str()
                    .map_err(|_| "invalid symbol name")?;
                if !name.is_empty() {
                    names.push(name.to_owned());
                }
            }
        }
        Ok(())
    })?;
    Ok(names)
}
