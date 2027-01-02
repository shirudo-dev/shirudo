// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! Edits of LLVM's text IR that turn TinyGo's output for a bare-metal
//! riscv64 target into IR that llc compiles to a loadable BPF object.
//!
//! Every edit is anchored on whole lines of the forms LLVM's printer
//! writes: a function header, a global, an attribute group, a type or a
//! metadata node. A line the edits must change but cannot read is an
//! error naming its line number, never a line left as it was.

pub mod core;
pub mod lex;
mod prepare;
mod slots;

pub use prepare::{Prepared, ShimSymbols, prepare, shim_symbols};
pub use slots::return_slots;

use lex::{Kind, Token, closing};
use std::collections::HashMap;
use std::fmt::Display;

/// An error at line `index` (from 0) of the IR, quoting its start.
pub(crate) fn at(index: usize, msg: impl Display, line: &str) -> String {
    let mut quote: String = line.chars().take(100).collect();
    if quote.len() < line.len() {
        quote.push_str("...");
    }
    format!("line {}: {msg}: {quote}", index + 1)
}

/// Every line lexed, and the line of each numbered metadata node.
pub(crate) struct Module<'a> {
    pub lines: Vec<&'a str>,
    pub tokens: Vec<Vec<Token<'a>>>,
    pub meta: HashMap<u32, usize>,
    pub max_meta: u32,
}

impl<'a> Module<'a> {
    pub fn parse(ir: &'a str) -> Result<Self, String> {
        let lines: Vec<&str> = ir.lines().collect();
        let mut tokens = Vec::with_capacity(lines.len());
        let mut meta = HashMap::new();
        let mut max_meta = 0;
        for (i, line) in lines.iter().enumerate() {
            let t = lex::lex(line).map_err(|e| at(i, e, line))?;
            if line.starts_with('!')
                && let Some(id) = t.first().and_then(Token::meta_id)
            {
                if meta.insert(id, i).is_some() {
                    return Err(at(i, "metadata node defined twice", line));
                }
                max_meta = max_meta.max(id);
            }
            tokens.push(t);
        }
        Ok(Self {
            lines,
            tokens,
            meta,
            max_meta,
        })
    }

    /// The line and tokens of metadata node `id`, which must be a node of
    /// kind `kind` (`DISubprogram`, or `{` for a tuple).
    pub fn node(&self, id: u32, kind: &str, from: usize) -> Result<(usize, &[Token<'a>]), String> {
        let Some(&i) = self.meta.get(&id) else {
            return Err(at(
                from,
                format!("metadata node !{id} is not defined"),
                self.lines[from],
            ));
        };
        let t = &self.tokens[i];
        // !N = [distinct] !Kind(...) or !N = [distinct] !{...}
        let mut k = 2;
        if t.get(k).is_some_and(|t| t.is(Kind::Word, "distinct")) {
            k += 1;
        }
        let found = match kind {
            "{" => {
                t.get(k).is_some_and(|t| t.punct('!')) && t.get(k + 1).is_some_and(|t| t.punct('{'))
            }
            _ => t
                .get(k)
                .is_some_and(|t| t.kind == Kind::Meta && t.name() == kind),
        };
        if t.get(1).is_some_and(|t| t.punct('=')) && found {
            Ok((i, t))
        } else {
            Err(at(i, format!("expected a {kind} node"), self.lines[i]))
        }
    }

    /// The metadata id after `name:` in node `line`, if it is one.
    pub fn field_ref(&self, line: usize, name: &str) -> Result<u32, String> {
        lex::field(&self.tokens[line], name)
            .and_then(|(_, t)| t.meta_id())
            .ok_or_else(|| {
                at(
                    line,
                    format!("no reference in field {name}"),
                    self.lines[line],
                )
            })
    }

    /// The elements of tuple `line` between its braces, as text.
    pub fn tuple_body(&self, line: usize) -> Result<&'a str, String> {
        let t = &self.tokens[line];
        let open = t.iter().position(|t| t.punct('{'));
        match open.and_then(|o| closing(t, o).map(|c| (o, c))) {
            Some((o, c)) if c == t.len() - 1 => Ok(self.lines[line][t[o].end..t[c].start].trim()),
            _ => Err(at(line, "cannot read the tuple", self.lines[line])),
        }
    }
}

/// The parts of a `define` or `declare` line the passes read or change.
pub(crate) struct FnHeader<'a> {
    pub define: bool,
    pub name: Token<'a>,
    pub name_index: usize,
    pub linkage: Option<Token<'a>>,
    pub attrs: Vec<u32>,
    pub section: Option<&'a str>,
    pub dbg: Option<u32>,
}

/// `section "<name>"` and `!dbg !N` attachments after token `from`.
fn trailer<'a>(t: &[Token<'a>], from: usize) -> (Option<&'a str>, Vec<u32>) {
    let mut section = None;
    let mut dbg = Vec::new();
    for i in from..t.len().saturating_sub(1) {
        if t[i].is(Kind::Word, "section") && t[i + 1].kind == Kind::Str {
            section = Some(t[i + 1].name());
        } else if t[i].is(Kind::Meta, "!dbg")
            && let Some(id) = t[i + 1].meta_id()
        {
            dbg.push(id);
        }
    }
    (section, dbg)
}

pub(crate) fn fn_header<'a>(t: &[Token<'a>]) -> Result<FnHeader<'a>, String> {
    let define = t.first().is_some_and(|t| t.is(Kind::Word, "define"));
    let name_index = (1..t.len().saturating_sub(1))
        .find(|&i| t[i].kind == Kind::Global && t[i + 1].punct('('))
        .ok_or("cannot find the function's name")?;
    let close = closing(t, name_index + 1).ok_or("cannot find the end of the parameter list")?;
    let attrs = t[close..]
        .iter()
        .filter(|t| t.kind == Kind::Attr)
        .map(|t| t.name().parse().map_err(|_| "invalid attribute group"))
        .collect::<Result<_, _>>()?;
    let (section, dbg) = trailer(t, close);
    let linkage = t
        .get(1)
        .filter(|t| t.is(Kind::Word, "internal") || t.is(Kind::Word, "private"))
        .copied();
    Ok(FnHeader {
        define,
        name: t[name_index],
        name_index,
        linkage,
        attrs,
        section,
        dbg: if define { dbg.first().copied() } else { None },
    })
}

/// The parts of a global variable line the passes read or change.
pub(crate) struct GlobalVar<'a> {
    pub name: Token<'a>,
    /// The `global` or `constant` keyword; `None` for an alias or ifunc.
    pub kind: Option<Token<'a>>,
    pub linkage: Option<Token<'a>>,
    /// `external` or `extern_weak`: declared here, defined elsewhere.
    pub declaration: bool,
    pub section: Option<&'a str>,
    pub dbg: Vec<u32>,
}

pub(crate) fn global_var<'a>(t: &[Token<'a>]) -> Result<GlobalVar<'a>, String> {
    if t.len() < 3 || t[0].kind != Kind::Global || !t[1].punct('=') {
        return Err("cannot read the global".into());
    }
    let mut linkage = None;
    let mut declaration = false;
    for i in 2..t.len() {
        let w = t[i];
        if w.kind == Kind::Word {
            match w.text {
                "global" | "constant" | "alias" | "ifunc" => {
                    let (section, dbg) = trailer(t, i + 1);
                    let var = matches!(w.text, "global" | "constant");
                    return Ok(GlobalVar {
                        name: t[0],
                        kind: var.then_some(w),
                        linkage,
                        declaration,
                        section,
                        dbg,
                    });
                }
                "internal" | "private" => linkage = Some(w),
                "external" | "extern_weak" => declaration = true,
                _ => {}
            }
        } else if !(w.punct('(') || w.punct(')')) {
            break;
        }
    }
    Err("cannot find the global's kind".into())
}

/// The bracket token that opens the one closed at `close`.
pub(crate) fn opening(t: &[Token], close: usize) -> Option<usize> {
    let (o, c) = match t[close].text {
        ")" => ('(', ')'),
        "}" => ('{', '}'),
        "]" => ('[', ']'),
        _ => return None,
    };
    let mut depth = 0usize;
    for i in (0..=close).rev() {
        if t[i].punct(c) {
            depth += 1;
        } else if t[i].punct(o) {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
    }
    None
}
