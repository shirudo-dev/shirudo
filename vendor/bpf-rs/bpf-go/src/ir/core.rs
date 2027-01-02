// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! Accessors for kernel struct fields. Go declares one as a function
//! without a body whose export name spells the field,
//! `core_read.<struct>.<member>[.<member>...]` or `core_load.` before the
//! same path, and the driver writes its C, for which clang emits the
//! CO-RE relocation that Go has no way to ask for.

use super::FnHeader;
use super::lex::{Kind, Token, closing};
use std::fmt::Write as _;

const READ: &str = "core_read.";
const LOAD: &str = "core_load.";

/// A field accessor a program declares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Accessor {
    /// The export name, which the C function takes as its symbol.
    pub symbol: String,
    /// The C type it returns, of the size Go declares.
    ret: &'static str,
}

fn identifier(s: &str) -> bool {
    let mut bytes = s.bytes();
    matches!(bytes.next(), Some(b'a'..=b'z' | b'A'..=b'Z' | b'_'))
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// The struct and the member path of an accessor's name.
fn path(symbol: &str) -> Option<(&str, &str)> {
    let rest = symbol
        .strip_prefix(READ)
        .or_else(|| symbol.strip_prefix(LOAD))?;
    let (root, members) = rest.split_once('.')?;
    (identifier(root) && members.split('.').all(identifier)).then_some((root, members))
}

/// Read a `declare` line: `None` when its name is no accessor's.
pub(crate) fn accessor(h: &FnHeader, t: &[Token]) -> Result<Option<Accessor>, String> {
    let symbol = h.name.name();
    if !symbol.starts_with(READ) && !symbol.starts_with(LOAD) {
        return Ok(None);
    }
    if path(symbol).is_none() {
        return Err(format!(
            "{symbol} names no kernel field: write {READ}<struct>.<member> or {LOAD}<struct>.<member>, with a . before each nested member"
        ));
    }
    let ret = match t[h.name_index - 1].text {
        "ptr" => "void *",
        "i8" => "__u8",
        "i16" => "__u16",
        "i32" => "__u32",
        "i64" => "__u64",
        _ => {
            return Err(format!(
                "{symbol} must return a pointer or an integer of 8 to 64 bits"
            ));
        }
    };
    let open = h.name_index + 1;
    let close = closing(t, open).ok_or("cannot find the end of the parameter list")?;
    let one_pointer =
        t[open + 1].is(Kind::Word, "ptr") && !t[open..close].iter().any(|t| t.punct(','));
    if !one_pointer {
        return Err(format!("{symbol} must take one unsafe.Pointer"));
    }
    Ok(Some(Accessor {
        symbol: symbol.to_owned(),
        ret,
    }))
}

/// The C source of the accessors. The assertion refuses a Go result of
/// another size than the field: the read would be short or would take
/// the next field with it.
pub fn source(accessors: &[Accessor]) -> String {
    let mut c = String::from(
        "#include \"vmlinux.h\"\n#include <bpf/bpf_helpers.h>\n#include <bpf/bpf_core_read.h>\n",
    );
    for (i, a) in accessors.iter().enumerate() {
        let Some((root, members)) = path(&a.symbol) else {
            continue;
        };
        let field = format!("((const struct {root} *)p)->{members}");
        let (symbol, ret) = (&a.symbol, a.ret);
        let _ = write!(
            c,
            "\n{ret} field{i}(const void *p) __asm__(\"{symbol}\");\n\
             __attribute__((always_inline)) {ret} field{i}(const void *p)\n{{\n\
             \t_Static_assert(sizeof({field}) == sizeof({ret}),\n\
             \t\t       \"the result of {symbol} in Go has another size than the field\");\n"
        );
        if symbol.starts_with(READ) {
            let _ = write!(
                c,
                "\t{ret} v = 0;\n\n\tbpf_core_read(&v, sizeof(v), &{field});\n\treturn v;\n}}\n"
            );
        } else {
            let _ = write!(c, "\treturn ({ret}){field};\n}}\n");
        }
    }
    c
}
