// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The second pass, on the optimized IR just before llc: give each Go
//! function's debug type the return type its IR returns.
//!
//! TinyGo's `DISubroutineType` lists only the parameters, where LLVM
//! reads the first element as the return type. llc then writes BTF
//! prototypes that return the first parameter's type, and crashed on one
//! spike program. The verifier on 7.4 reads the return type's size for a
//! call to a static function: with a 16-byte struct it accepts a Go
//! function with two results, with `void` it refuses the read of `r2`.
//! The pass runs on the final IR so that it types the functions that
//! survive with the return types the optimizer left them.
//!
//! It fails closed: every defined function must have a subprogram in a
//! compile unit of TinyGo or of clang, which compiled the shim, and the
//! module must have a TinyGo compile unit. Otherwise a function TinyGo
//! wrote could reach llc with the parameter list as its return type.

use super::lex::{Edit, Kind, Token, apply};
use super::{Module, at, fn_header, opening};
use std::collections::{HashMap, HashSet};

/// An IR type a function can return, as the pass describes it in debug
/// information.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Ty {
    Void,
    Int(u32),
    Ptr,
    Float,
    Double,
    Struct(Vec<Ty>),
    Array(u64, Box<Ty>),
    /// Two scalars that llc returns in `r0` and `r2`.
    Registers(Box<[Ty; 2]>),
}

/// The tokens of each named struct type, after `%name = type`.
type Named<'m, 'a> = HashMap<&'a str, &'m [Token<'a>]>;

/// The compiler of a compile unit, from its `producer`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Unit {
    TinyGo,
    Clang,
}

fn parse(t: &[Token], pos: &mut usize, named: &Named, depth: u32) -> Result<Ty, String> {
    if depth > 16 {
        return Err("the return type nests too deeply".into());
    }
    let Some(tok) = t.get(*pos) else {
        return Err("the return type ends early".into());
    };
    *pos += 1;
    let ty = match tok.kind {
        Kind::Word => match tok.text {
            "void" => Ty::Void,
            "ptr" if t.get(*pos).is_some_and(|t| t.is(Kind::Word, "addrspace")) => {
                return Err("a pointer outside address space 0 has no BTF return type".into());
            }
            "ptr" => Ty::Ptr,
            "float" => Ty::Float,
            "double" => Ty::Double,
            w => match w.strip_prefix('i').and_then(|n| n.parse().ok()) {
                Some(n @ (1 | 8 | 16 | 32 | 64 | 128)) => Ty::Int(n),
                _ => return Err(format!("return type {w} is not supported")),
            },
        },
        Kind::Punct if tok.punct('{') => {
            let mut elems = Vec::new();
            if t.get(*pos).is_some_and(|t| t.punct('}')) {
                *pos += 1;
                return Ok(Ty::Struct(elems));
            }
            loop {
                let e = parse(t, pos, named, depth + 1)?;
                if e == Ty::Void {
                    return Err("a struct cannot hold void".into());
                }
                elems.push(e);
                match t.get(*pos) {
                    Some(c) if c.punct(',') => *pos += 1,
                    Some(c) if c.punct('}') => {
                        *pos += 1;
                        break Ty::Struct(elems);
                    }
                    _ => return Err("cannot read the struct type".into()),
                }
            }
        }
        Kind::Punct if tok.punct('[') => {
            let n = t.get(*pos).and_then(|t| t.text.parse().ok());
            let x = t.get(*pos + 1).is_some_and(|t| t.is(Kind::Word, "x"));
            let Some(n) = n.filter(|_| x) else {
                return Err("cannot read the array type".into());
            };
            *pos += 2;
            let e = parse(t, pos, named, depth + 1)?;
            if e == Ty::Void || !t.get(*pos).is_some_and(|t| t.punct(']')) {
                return Err("cannot read the array type".into());
            }
            *pos += 1;
            Ty::Array(n, Box::new(e))
        }
        Kind::Local => {
            let Some(body) = named.get(tok.name()) else {
                return Err(format!("type {} is not defined", tok.text));
            };
            if !body.first().is_some_and(|t| t.punct('{')) {
                return Err(format!("type {} is not a plain struct", tok.text));
            }
            let mut p = 0;
            let ty = parse(body, &mut p, named, depth + 1)?;
            if p != body.len() {
                return Err(format!("cannot read type {}", tok.text));
            }
            ty
        }
        _ => return Err(format!("return type {} is not supported", tok.text)),
    };
    Ok(ty)
}

/// Size and alignment in bits, as the BPF data layout gives them: every
/// integer, pointer and float aligned to its size, `i1` stored in a byte.
fn layout(ty: &Ty) -> (u64, u64) {
    match ty {
        Ty::Void => (0, 8),
        Ty::Int(1) => (8, 8),
        Ty::Int(n) => (u64::from(*n), u64::from(*n)),
        Ty::Ptr | Ty::Double => (64, 64),
        Ty::Float => (32, 32),
        Ty::Struct(elems) => {
            let (mut size, mut align) = (0u64, 8u64);
            for e in elems {
                let (s, a) = layout(e);
                size = size.next_multiple_of(a) + s;
                align = align.max(a);
            }
            (size.next_multiple_of(align), align)
        }
        Ty::Array(n, e) => {
            let (s, a) = layout(e);
            (s * n, a)
        }
        Ty::Registers(_) => (128, 64),
    }
}

/// Add the scalars of `ty` to `out` and return whether llc returns them
/// in registers: at most two, none wider than a register.
fn scalars(ty: &Ty, out: &mut Vec<Ty>) -> bool {
    match ty {
        Ty::Void => true,
        Ty::Int(128) => false,
        Ty::Int(_) | Ty::Ptr | Ty::Float | Ty::Double => {
            out.push(ty.clone());
            out.len() <= 2
        }
        Ty::Struct(elems) => elems.iter().all(|e| scalars(e, out)),
        Ty::Array(n, e) => (0..*n).all(|_| scalars(e, out)),
        Ty::Registers(pair) => pair.iter().all(|e| scalars(e, out)),
    }
}

/// The type the verifier must see for a function that returns `ty`. llc
/// returns an aggregate of two scalars in `r0` and `r2`, whatever their
/// sizes, and the verifier lets the caller read `r2` only when the
/// return type is wider than 8 bytes: `{ i32, i1 }` fills 8 bytes in
/// memory and two registers in a call. Such a type becomes two members
/// of 8 bytes each. llc returns a larger aggregate through a pointer,
/// and its layout stays the one it has in memory.
fn returned(ty: Ty) -> Ty {
    let mut out = Vec::new();
    if matches!(ty, Ty::Struct(_) | Ty::Array(..))
        && scalars(&ty, &mut out)
        && let Ok(pair) = <[Ty; 2]>::try_from(out)
    {
        return Ty::Registers(Box::new(pair));
    }
    ty
}

/// New metadata nodes, numbered after the module's highest id.
struct Emitter {
    next: u32,
    lines: Vec<String>,
    types: HashMap<Ty, String>,
}

impl Emitter {
    fn add(&mut self, body: String) -> String {
        let id = self.next;
        self.next += 1;
        self.lines.push(format!("!{id} = {body}"));
        format!("!{id}")
    }

    fn di(&mut self, ty: &Ty) -> String {
        if *ty == Ty::Void {
            return "null".into();
        }
        if let Some(r) = self.types.get(ty) {
            return r.clone();
        }
        let (size, align) = layout(ty);
        let body = match ty {
            Ty::Void => unreachable!(),
            Ty::Int(1) => "!DIBasicType(name: \"bool\", size: 8, encoding: DW_ATE_boolean)".into(),
            Ty::Int(n) => {
                format!("!DIBasicType(name: \"uint{n}\", size: {n}, encoding: DW_ATE_unsigned)")
            }
            Ty::Float => "!DIBasicType(name: \"float32\", size: 32, encoding: DW_ATE_float)".into(),
            Ty::Double => {
                "!DIBasicType(name: \"float64\", size: 64, encoding: DW_ATE_float)".into()
            }
            Ty::Ptr => {
                "!DIDerivedType(tag: DW_TAG_pointer_type, baseType: null, size: 64, align: 64)"
                    .into()
            }
            Ty::Struct(elems) => {
                let mut members = Vec::new();
                let mut offset = 0u64;
                for (k, e) in elems.iter().enumerate() {
                    let (s, a) = layout(e);
                    offset = offset.next_multiple_of(a);
                    let base = self.di(e);
                    members.push(self.add(format!(
                        "!DIDerivedType(tag: DW_TAG_member, name: \"r{k}\", baseType: {base}, size: {s}, align: {a}, offset: {offset})"
                    )));
                    offset += s;
                }
                let elements = self.add(format!("!{{{}}}", members.join(", ")));
                format!(
                    "!DICompositeType(tag: DW_TAG_structure_type, size: {size}, align: {align}, elements: {elements})"
                )
            }
            Ty::Registers(pair) => {
                let mut members = Vec::new();
                for (k, e) in pair.iter().enumerate() {
                    let (s, a) = layout(e);
                    let base = self.di(e);
                    members.push(self.add(format!(
                        "!DIDerivedType(tag: DW_TAG_member, name: \"r{k}\", baseType: {base}, size: {s}, align: {a}, offset: {})",
                        64 * k
                    )));
                }
                let elements = self.add(format!("!{{{}}}", members.join(", ")));
                format!(
                    "!DICompositeType(tag: DW_TAG_structure_type, size: {size}, align: {align}, elements: {elements})"
                )
            }
            Ty::Array(n, e) => {
                let base = self.di(e);
                let range = self.add(format!("!DISubrange(count: {n})"));
                let elements = self.add(format!("!{{{range}}}"));
                format!(
                    "!DICompositeType(tag: DW_TAG_array_type, baseType: {base}, size: {size}, align: {align}, elements: {elements})"
                )
            }
        };
        let r = self.add(body);
        self.types.insert(ty.clone(), r.clone());
        r
    }
}

/// The return type of a function header: the tokens between `define`'s
/// attributes and the name, read leftwards from the name.
fn return_type(t: &[Token], name: usize, named: &Named) -> Result<Ty, String> {
    let last = name
        .checked_sub(1)
        .filter(|&i| i > 0)
        .ok_or("the function has no return type")?;
    let mut start = last;
    if t[last].punct(')') || t[last].punct('}') || t[last].punct(']') {
        start = opening(t, last).ok_or("cannot read the return type")?;
        if t[last].punct(')') {
            // ptr addrspace(N)
            start = start.checked_sub(2).ok_or("cannot read the return type")?;
        }
    } else if t[last].punct('>') {
        return Err("vector and packed struct return types are not supported".into());
    }
    let mut pos = start;
    let ty = parse(&t[..name], &mut pos, named, 0)?;
    if pos != name {
        return Err("cannot read the return type".into());
    }
    Ok(ty)
}

/// Run the second pass on the optimized text IR.
pub fn return_slots(ir: &str) -> Result<String, String> {
    let m = Module::parse(ir)?;
    let mut named: Named = HashMap::new();
    let mut units = HashMap::new();
    for (i, line) in m.lines.iter().enumerate() {
        let t = &m.tokens[i];
        if line.starts_with('%') && t.len() > 3 && t[1].punct('=') && t[2].is(Kind::Word, "type") {
            named.insert(t[0].name(), &t[3..]);
        } else if line.starts_with('!') && t.iter().any(|t| t.is(Kind::Meta, "!DICompileUnit")) {
            let producer = super::lex::field(t, "producer")
                .filter(|(_, p)| p.kind == Kind::Str)
                .map(|(_, p)| p.name());
            let unit = match producer {
                Some(p) if p.starts_with("TinyGo") => Unit::TinyGo,
                // Distributions prefix their name: "Debian clang version".
                Some(p) if p.contains("clang version ") => Unit::Clang,
                _ => {
                    return Err(at(
                        i,
                        "the compile unit comes neither from TinyGo nor from clang",
                        line,
                    ));
                }
            };
            let id = t
                .first()
                .and_then(Token::meta_id)
                .ok_or_else(|| at(i, "cannot read the compile unit", line))?;
            units.insert(id, unit);
        }
    }
    if !units.values().any(|u| *u == Unit::TinyGo) {
        return Err(
            "no compile unit comes from TinyGo, so the pass cannot tell TinyGo's functions".into(),
        );
    }

    let mut edits: Vec<Vec<Edit>> = m.lines.iter().map(|_| Vec::new()).collect();
    let mut emit = Emitter {
        next: m.max_meta + 1,
        lines: Vec::new(),
        types: HashMap::new(),
    };
    let mut subroutines: HashMap<(u32, String), String> = HashMap::new();
    let mut tuples: HashMap<(u32, String), String> = HashMap::new();
    let mut done = HashSet::new();
    let mut programs = 0;
    for (i, line) in m.lines.iter().enumerate() {
        if !line.starts_with("define ") {
            continue;
        }
        let t = &m.tokens[i];
        let h = fn_header(t).map_err(|e| at(i, e, line))?;
        if h.section.is_some() {
            programs += 1;
        }
        let Some(sp_id) = h.dbg else {
            return Err(at(
                i,
                format!(
                    "function {} has no debug information, so llc would write no BTF for it",
                    h.name.text
                ),
                line,
            ));
        };
        let (sp, sp_tokens) = m.node(sp_id, "DISubprogram", i)?;
        let unit = m.field_ref(sp, "unit")?;
        match units.get(&unit) {
            Some(Unit::TinyGo) => {}
            Some(Unit::Clang) => continue,
            None => {
                return Err(at(
                    sp,
                    format!("unit !{unit} of the subprogram is not a compile unit"),
                    m.lines[sp],
                ));
            }
        }
        if !done.insert(sp) {
            return Err(at(sp, "two functions share one DISubprogram", m.lines[sp]));
        }
        let ret = return_type(t, h.name_index, &named).map_err(|e| at(i, e, line))?;
        let ret = emit.di(&returned(ret));
        let (k, old) = super::lex::field(sp_tokens, "type")
            .filter(|(_, t)| t.meta_id().is_some())
            .ok_or_else(|| at(sp, "the subprogram has no type", m.lines[sp]))?;
        let old = old.meta_id().unwrap_or_default();
        let new = match subroutines.get(&(old, ret.clone())) {
            Some(new) => new.clone(),
            None => {
                let (st, st_tokens) = m.node(old, "DISubroutineType", sp)?;
                let (j, list) = super::lex::field(st_tokens, "types")
                    .filter(|(_, t)| t.meta_id().is_some())
                    .ok_or_else(|| {
                        at(st, "the subroutine type has no list of types", m.lines[st])
                    })?;
                let list = list.meta_id().unwrap_or_default();
                let new_list = match tuples.get(&(list, ret.clone())) {
                    Some(l) => l.clone(),
                    None => {
                        let (tl, _) = m.node(list, "{", st)?;
                        let body = m.tuple_body(tl)?;
                        let l = if body.is_empty() {
                            emit.add(format!("!{{{ret}}}"))
                        } else {
                            emit.add(format!("!{{{ret}, {body}}}"))
                        };
                        tuples.insert((list, ret.clone()), l.clone());
                        l
                    }
                };
                // The node after "!N = ", with the new list of types.
                let text = m.lines[st];
                let from = st_tokens[2].start;
                let body = apply(
                    &text[from..],
                    vec![Edit {
                        start: st_tokens[j].start - from,
                        end: st_tokens[j].end - from,
                        text: new_list,
                    }],
                );
                let s = emit.add(body);
                subroutines.insert((old, ret), s.clone());
                s
            }
        };
        edits[sp].push(Edit {
            start: sp_tokens[k].start,
            end: sp_tokens[k].end,
            text: new,
        });
    }

    if programs > 0 && done.is_empty() {
        return Err(
            "the module has functions with a section but none from TinyGo, so the pass typed no function".into(),
        );
    }

    let mut out = String::with_capacity(ir.len() + 64 * emit.lines.len());
    for (line, e) in m.lines.iter().zip(edits) {
        out.push_str(&apply(line, e));
        out.push('\n');
    }
    for line in emit.lines {
        out.push_str(&line);
        out.push('\n');
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::lex::lex;

    fn ty(text: &str, types: &str) -> Result<Ty, String> {
        let defs: Vec<_> = types.lines().map(|l| lex(l).unwrap()).collect();
        let named: Named = defs.iter().map(|t| (t[0].name(), &t[3..])).collect();
        let line = format!("define {text} @f()");
        let t = lex(&line).unwrap();
        let name = t.iter().position(|t| t.kind == Kind::Global).unwrap();
        return_type(&t, name, &named)
    }

    #[test]
    fn reads_return_types_leftwards() {
        assert_eq!(
            ty("internal fastcc { i64, i64 }", ""),
            Ok(Ty::Struct(vec![Ty::Int(64); 2]))
        );
        assert_eq!(ty("noundef range(i32 -1, 1) i32", ""), Ok(Ty::Int(32)));
        assert_eq!(ty("noalias nonnull ptr", ""), Ok(Ty::Ptr));
        assert_eq!(ty("[2 x i16]", ""), Ok(Ty::Array(2, Box::new(Ty::Int(16)))));
        assert_eq!(
            ty("%runtime._string", "%runtime._string = type { ptr, i64 }"),
            Ok(Ty::Struct(vec![Ty::Ptr, Ty::Int(64)]))
        );
    }

    #[test]
    fn refuses_types_without_a_btf_return_type() {
        for t in [
            "<4 x i32>",
            "<{ i8, i64 }>",
            "ptr addrspace(1)",
            "i24",
            "half",
            "%t",
        ] {
            assert!(ty(t, "%t = type opaque").is_err(), "{t}");
        }
    }

    #[test]
    fn lays_out_structs_with_natural_alignment() {
        assert_eq!(
            layout(&Ty::Struct(vec![Ty::Int(64), Ty::Int(1)])),
            (128, 64)
        );
        assert_eq!(
            layout(&Ty::Struct(vec![Ty::Int(8), Ty::Int(32), Ty::Int(16)])),
            (96, 32)
        );
        assert_eq!(
            layout(&Ty::Struct(vec![Ty::Int(128), Ty::Int(8)])),
            (256, 128)
        );
        assert_eq!(layout(&Ty::Struct(vec![])), (0, 8));
    }

    #[test]
    fn gives_two_scalars_a_register_each() {
        let pair = |a: Ty, b: Ty| Ty::Registers(Box::new([a, b]));
        assert_eq!(
            returned(Ty::Struct(vec![Ty::Int(32), Ty::Int(1)])),
            pair(Ty::Int(32), Ty::Int(1))
        );
        assert_eq!(
            returned(Ty::Array(2, Box::new(Ty::Int(8)))),
            pair(Ty::Int(8), Ty::Int(8))
        );
        assert_eq!(
            returned(Ty::Struct(vec![Ty::Struct(vec![Ty::Ptr]), Ty::Int(64)])),
            pair(Ty::Ptr, Ty::Int(64))
        );
        assert_eq!(layout(&pair(Ty::Int(8), Ty::Int(8))), (128, 64));
        // One scalar, three scalars and a 128-bit integer keep the
        // layout they have in memory.
        for ty in [
            Ty::Int(32),
            Ty::Struct(vec![Ty::Int(32)]),
            Ty::Struct(vec![Ty::Int(8); 3]),
            Ty::Struct(vec![Ty::Int(128), Ty::Int(8)]),
            Ty::Array(1 << 40, Box::new(Ty::Int(8))),
        ] {
            assert_eq!(returned(ty.clone()), ty);
        }
    }
}
