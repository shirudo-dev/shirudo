// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The first pass, on TinyGo's IR before the shim is linked in: retarget
//! the module to BPF, keep the sectioned symbols and fix the names llc
//! turns into BTF.

use super::core::{self, Accessor};
use super::lex::{Edit, Kind, Token, apply};
use super::{GlobalVar, Module, at, fn_header, global_var};
use std::collections::{HashMap, HashSet};

pub const TRIPLE: &str = "bpfel";
pub const DATALAYOUT: &str = "e-m:e-p:64:64-i64:64-i128:128-n32:64-S128";

/// The entry function of TinyGo's riscv64 image, which runs the package
/// initializers TinyGo could not run at build time, then `main.main`.
const ENTRY: &str = "main";
/// The function llc's BPF backend calls for `llvm.trap`.
const TRAP: &str = "__bpf_trap";

/// TinyGo's IR ready to link, and the symbols the link must keep.
pub struct Prepared {
    pub ir: String,
    /// Every function and global that carries a section, which
    /// `opt -internalize-public-api-list` keeps external.
    pub public: Vec<String>,
    /// Every function and global the IR defines or declares.
    pub names: HashSet<String>,
    /// The kernel field accessors the program declares.
    pub accessors: Vec<Accessor>,
}

/// The sectioned symbols of the shim's IR.
#[derive(Debug, Default, PartialEq)]
pub struct ShimSymbols {
    /// Functions and globals in a section other than `.ksyms`.
    pub public: Vec<String>,
    /// Kernel functions and variables the shim declares with `__ksym`,
    /// which stay undefined in the object for libbpf to resolve.
    pub ksyms: Vec<String>,
}

fn kept(name: &str) -> bool {
    !name.starts_with("llvm.")
}

/// Remove the field `file` of every local variable's debug information.
/// TinyGo writes only string constants that way, a folded one included,
/// and names the file it compiles in the work directory, which no
/// `//line` directive changes.
fn drop_files(m: &Module, edits: &mut [Vec<Edit>]) {
    for &node in m.meta.values() {
        let t = &m.tokens[node];
        let local = t.iter().any(|t| t.is(Kind::Meta, "!DIGlobalVariable"))
            && super::lex::field(t, "isLocal").is_some_and(|(_, v)| v.text == "true");
        if local
            && let Some((k, _)) = super::lex::field(t, "file")
            && t[k + 1].punct(',')
        {
            edits[node].push(Edit {
                start: t[k - 2].start,
                end: t[k + 2].start,
                text: String::new(),
            });
        }
    }
}

/// Remove token `t` and the space after it.
fn drop_token(line: &str, t: &Token) -> Edit {
    let end = t.end + (line.len() - t.end - line[t.end..].trim_start().len());
    Edit {
        start: t.start,
        end,
        text: String::new(),
    }
}

/// Run the first pass on TinyGo's text IR.
pub fn prepare(ir: &str) -> Result<Prepared, String> {
    let m = Module::parse(ir)?;
    let mut edits: Vec<Vec<Edit>> = m.lines.iter().map(|_| Vec::new()).collect();
    retarget(&m, &mut edits)?;
    drop_files(&m, &mut edits);

    let mut names = HashSet::new();
    let mut defined = Vec::new();
    let mut define_groups = HashSet::new();
    let mut fn_groups = HashSet::new();
    let mut sectioned = Vec::new();
    let mut maps = Vec::new();
    let mut uses = Uses::default();
    let mut accessors = Vec::new();
    let mut body = None;
    for (i, line) in m.lines.iter().enumerate() {
        let t = &m.tokens[i];
        if let Some(function) = body {
            if *line == "}" {
                body = None;
            } else {
                if !uses.reads_setting(t) {
                    uses.read(function, t);
                }
                if t.iter().take(3).any(writes) {
                    uses.writes.push(i);
                }
            }
        } else if line.starts_with("define ") || line.starts_with("declare ") {
            let h = fn_header(t).map_err(|e| at(i, e, line))?;
            let name = h.name.name();
            if name == TRAP {
                return Err(at(
                    i,
                    format!(
                        "a program cannot declare {TRAP}, the function llc calls where a bounds, nil or division check fails"
                    ),
                    line,
                ));
            }
            names.insert(name);
            fn_groups.extend(h.attrs.iter().copied());
            if !h.define {
                uses.declared.insert(name);
                accessors.extend(core::accessor(&h, t).map_err(|e| at(i, e, line))?);
                continue;
            }
            if h.attrs.is_empty() {
                return Err(at(i, "the function has no attribute group", line));
            }
            define_groups.extend(h.attrs.iter().copied());
            defined.push(h.name);
            body = Some(name);
            uses.read(name, t);
            if let Some(section) = h.section.filter(|_| kept(name)) {
                sectioned.push((i, h.name, h.linkage, section));
            }
        } else if line.starts_with('@') {
            let g = global_var(t).map_err(|e| at(i, e, line))?;
            let name = g.name.name();
            names.insert(name);
            uses.read(name, &t[1..]);
            if g.kind.is_some_and(|k| k.text == "global") {
                uses.variables.insert(name);
            }
            if !g.declaration {
                defined.push(g.name);
            }
            if let Some(section) = g.section.filter(|_| kept(name)) {
                sectioned.push((i, g.name, g.linkage, section));
                if rodata(&g, section, &mut edits[i]) {
                    uses.settings.insert(name);
                }
                if section == ".maps" {
                    maps.push((i, g));
                }
            }
        }
    }
    uses.check(&m, sectioned.iter().map(|s| s.1.name()))?;
    attributes(&m, &fn_groups, &define_groups, &mut edits)?;
    let renames = renames(&defined, &names)?;
    for (i, t) in m.tokens.iter().enumerate() {
        for t in t.iter().filter(|t| t.kind == Kind::Global) {
            if let Some(new) = renames.get(t.name()) {
                let text = if t.text.starts_with("@\"") {
                    format!("@\"{new}\"")
                } else {
                    format!("@{new}")
                };
                edits[i].push(Edit {
                    start: t.start,
                    end: t.end,
                    text,
                });
            }
        }
    }

    let mut public = Vec::new();
    for (i, name, linkage, _) in &sectioned {
        if let Some(l) = linkage {
            edits[*i].push(drop_token(m.lines[*i], l));
        }
        let name = renames
            .get(name.name())
            .cloned()
            .unwrap_or_else(|| name.name().to_owned());
        // A program, map or setting takes its name from the symbol, and
        // opt reads these names from a list that commas separate.
        if !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
        {
            return Err(at(
                *i,
                "the name of a symbol with a section holds a character other than an ASCII letter, a digit, _ or .",
                m.lines[*i],
            ));
        }
        public.push(name);
    }
    if public.is_empty() {
        return Err(
            "no function or global carries a section, so the object would hold no program".into(),
        );
    }
    let mut members = HashSet::new();
    for (i, g) in &maps {
        map_type_field(&m, *i, g, &mut members, &mut edits)?;
    }

    let mut out = String::with_capacity(ir.len() + 4096);
    for (line, e) in m.lines.iter().zip(edits) {
        out.push_str(&apply(line, e));
        out.push('\n');
    }
    Ok(Prepared {
        ir: out,
        public,
        names: names.into_iter().map(str::to_owned).collect(),
        accessors,
    })
}

/// Give the module BPF's triple. TinyGo's riscv64 data layout is BPF's,
/// and the IR's sizes, alignments and offsets follow it, so a module
/// with another layout is refused rather than given BPF's.
fn retarget(m: &Module, edits: &mut [Vec<Edit>]) -> Result<(), String> {
    let mut found = (false, false);
    for (i, line) in m.lines.iter().enumerate() {
        let new = if line.starts_with("target triple = ") {
            found.0 = true;
            format!("target triple = \"{TRIPLE}\"")
        } else if line.starts_with("target datalayout = ") {
            found.1 = true;
            let t = &m.tokens[i];
            let layout = match t.get(3) {
                Some(v) if t.len() == 4 && v.kind == Kind::Str => v.name(),
                _ => return Err(at(i, "cannot read the data layout", line)),
            };
            if layout != DATALAYOUT {
                return Err(at(
                    i,
                    format!("the data layout is not BPF's, {DATALAYOUT}"),
                    line,
                ));
            }
            format!("target datalayout = \"{DATALAYOUT}\"")
        } else {
            continue;
        };
        edits[i].push(Edit {
            start: 0,
            end: line.len(),
            text: new,
        });
    }
    match found {
        (true, true) => Ok(()),
        (false, _) => Err("the IR has no target triple line".into()),
        (_, false) => Err("the IR has no target datalayout line".into()),
    }
}

/// A Go variable in `.rodata` is writable in TinyGo's IR; llc would put
/// it in a second, writable `.rodata` section beside TinyGo's constants,
/// and the kernel refuses that BTF with "Invalid offset".
///
/// Returns whether `g` is such a variable, a setting.
fn rodata(g: &GlobalVar, section: &str, edits: &mut Vec<Edit>) -> bool {
    if section == ".rodata"
        && let Some(k) = g.kind.filter(|k| k.text == "global")
    {
        edits.push(Edit {
            start: k.start,
            end: k.end,
            text: "constant".into(),
        });
        return true;
    }
    false
}

/// Whether `t` is the instruction of a line that writes memory. It is
/// the line's first token, or its third after `%name =`.
fn writes(t: &Token) -> bool {
    t.kind == Kind::Word && matches!(t.text, "store" | "atomicrmw" | "cmpxchg")
}

/// What each function and global refers to, for the two checks of code
/// the build would drop without an error.
#[derive(Default)]
struct Uses<'a> {
    /// The symbols a function's header and body name, or a global's
    /// initializer.
    refs: HashMap<&'a str, Vec<&'a str>>,
    /// Functions the IR declares without a body.
    declared: HashSet<&'a str>,
    /// Globals a program can write: `global`, not `constant`.
    variables: HashSet<&'a str>,
    /// The variables of `.rodata`, which pass 1 makes constants.
    settings: HashSet<&'a str>,
    /// The lines of the instructions that write memory.
    writes: Vec<usize>,
}

impl<'a> Uses<'a> {
    fn read(&mut self, symbol: &'a str, t: &[Token<'a>]) {
        let names = t.iter().filter(|t| t.kind == Kind::Global).map(Token::name);
        self.refs.entry(symbol).or_default().extend(names);
    }

    /// Whether an instruction is a volatile load of a setting. Nothing is
    /// lost when the build drops one that Go runs at start-up, and `main()`
    /// keeps a `.rodata` variable no program reads with it: TinyGo drops
    /// the variable otherwise.
    fn reads_setting(&self, t: &[Token]) -> bool {
        let load = t.get(1).is_some_and(|t| t.punct('='))
            && t.get(2).is_some_and(|t| t.text == "load")
            && t.get(3).is_some_and(|t| t.text == "volatile");
        load && t
            .iter()
            .filter(|t| t.kind == Kind::Global)
            .all(|t| self.settings.contains(t.name()))
    }

    /// Every symbol that `from` reaches through bodies and initializers.
    fn reach(&self, from: impl IntoIterator<Item = &'a str>) -> HashSet<&'a str> {
        let mut seen = HashSet::new();
        let mut todo: Vec<&str> = from.into_iter().collect();
        while let Some(name) = todo.pop() {
            if seen.insert(name)
                && let Some(refs) = self.refs.get(name)
            {
                todo.extend(refs);
            }
        }
        seen
    }

    fn check(
        &self,
        m: &Module,
        sectioned: impl IntoIterator<Item = &'a str>,
    ) -> Result<(), String> {
        // opt folds a store to a constant away, and the program would
        // go on with the setting's old value.
        for &i in &self.writes {
            let written = m.tokens[i]
                .iter()
                .find(|t| t.kind == Kind::Global && self.settings.contains(t.name()));
            if let Some(setting) = written {
                return Err(at(
                    i,
                    format!(
                        "the instruction writes {}, a setting in .rodata, which a program can read but not write",
                        setting.name()
                    ),
                    m.lines[i],
                ));
            }
        }

        // TinyGo runs package initializers at build time where it can
        // and leaves the rest in the entry function of the riscv64
        // image, with main(). The build drops that function, so what it
        // would have done for the programs is refused here: a call to a
        // function outside the IR, which is one of the shim's, and a use
        // of a variable that a symbol with a section also reaches.
        if !self.refs.contains_key(ENTRY) {
            return Err(format!(
                "the IR defines no function {ENTRY}, so the pass cannot tell what Go would run at start-up"
            ));
        }
        let kept = self.reach(sectioned);
        let mut lost: Vec<&str> = self
            .reach([ENTRY])
            .into_iter()
            .filter(|n| {
                (self.declared.contains(n) && !n.starts_with("llvm."))
                    || (self.variables.contains(n) && kept.contains(n))
            })
            .collect();
        if lost.is_empty() {
            return Ok(());
        }
        lost.sort_unstable();
        Err(format!(
            "code that Go runs at start-up, a package initializer or main(), uses {}: a BPF object runs no start-up code, so give package variables constant values and leave init() out and main() empty",
            lost.join(", ")
        ))
    }
}

/// The value token of `"key"="value"` in an attribute group.
fn attr_value(t: &[Token], key: &str) -> Result<Option<(usize, usize)>, String> {
    let quoted = format!("\"{key}\"");
    let mut found = None;
    for i in 0..t.len().saturating_sub(2) {
        if t[i].kind == Kind::Str
            && t[i].text == quoted
            && t[i + 1].punct('=')
            && t[i + 2].kind == Kind::Str
        {
            if found.is_some() {
                return Err(format!("attribute {key} given twice"));
            }
            found = Some((i, i + 2));
        }
    }
    Ok(found)
}

/// Set the CPU of every attribute group a function uses to v4, the CPU
/// clang gives the shim, in place of riscv64's; drop riscv64's target
/// features; turn off jump tables in every defined function.
fn attributes(
    m: &Module,
    fn_groups: &HashSet<u32>,
    define_groups: &HashSet<u32>,
    edits: &mut [Vec<Edit>],
) -> Result<(), String> {
    let mut seen = HashSet::new();
    for (i, line) in m.lines.iter().enumerate() {
        if !line.starts_with("attributes ") {
            continue;
        }
        let t = &m.tokens[i];
        let n = t.len();
        let shape = n >= 5
            && t[1].kind == Kind::Attr
            && t[2].punct('=')
            && t[3].punct('{')
            && t[n - 1].punct('}');
        let id: u32 = match t.get(1).map(|t| t.name().parse()) {
            Some(Ok(id)) if shape => id,
            _ => return Err(at(i, "cannot read the attribute group", line)),
        };
        if !fn_groups.contains(&id) {
            continue;
        }
        seen.insert(id);
        let define = define_groups.contains(&id);
        let mut add = String::new();
        match attr_value(t, "target-cpu").map_err(|e| at(i, e, line))? {
            Some((_, v)) => edits[i].push(Edit {
                start: t[v].start,
                end: t[v].end,
                text: "\"v4\"".into(),
            }),
            None if define => add.push_str("\"target-cpu\"=\"v4\" "),
            None => {}
        }
        if let Some((k, v)) = attr_value(t, "target-features").map_err(|e| at(i, e, line))? {
            edits[i].push(Edit {
                start: t[k - 1].end,
                end: t[v].end,
                text: String::new(),
            });
        }
        if define {
            match attr_value(t, "no-jump-tables").map_err(|e| at(i, e, line))? {
                Some((_, v)) => edits[i].push(Edit {
                    start: t[v].start,
                    end: t[v].end,
                    text: "\"true\"".into(),
                }),
                None => add.push_str("\"no-jump-tables\"=\"true\" "),
            }
        }
        if !add.is_empty() {
            edits[i].push(Edit {
                start: t[n - 1].start,
                end: t[n - 1].start,
                text: add,
            });
        }
    }
    if let Some(id) = fn_groups.iter().find(|id| !seen.contains(id)) {
        return Err(format!(
            "attribute group #{id} is used by a function but not defined"
        ));
    }
    Ok(())
}

/// TinyGo names some globals with a `$` ("main$string"); llc names a BTF
/// VAR after the global, and kernels before 7.4 refuse the `$`.
fn renames<'a>(
    defined: &[Token<'a>],
    names: &HashSet<&str>,
) -> Result<HashMap<&'a str, String>, String> {
    let mut renames = HashMap::new();
    let mut taken = HashSet::new();
    for t in defined {
        let old = t.name();
        if !old.contains('$') || !kept(old) {
            continue;
        }
        let new = old.replace('$', "_");
        if names.contains(new.as_str()) || !taken.insert(new.clone()) {
            return Err(format!(
                "renaming @{old} to @{new} collides with another symbol of that name"
            ));
        }
        renames.insert(old, new);
    }
    Ok(renames)
}

/// Go cannot name a struct field `type`, so a map's is `type_`; libbpf
/// reads the BTF member names of a `.maps` variable and wants `type`.
fn map_type_field(
    m: &Module,
    line: usize,
    g: &GlobalVar,
    members: &mut HashSet<usize>,
    edits: &mut [Vec<Edit>],
) -> Result<(), String> {
    let name = g.name.name();
    if g.dbg.is_empty() {
        return Err(at(
            line,
            format!("map {name} has no debug information, so it would have no BTF"),
            m.lines[line],
        ));
    }
    for &expr in &g.dbg {
        let (e, _) = m.node(expr, "DIGlobalVariableExpression", line)?;
        let (v, _) = m.node(m.field_ref(e, "var")?, "DIGlobalVariable", e)?;
        let mut ty = m.field_ref(v, "type")?;
        let mut from = v;
        let mut depth = 0;
        let structure = loop {
            depth += 1;
            if depth > 16 {
                return Err(at(
                    from,
                    "the type chain of a map is too deep",
                    m.lines[from],
                ));
            }
            if let Ok((d, t)) = m.node(ty, "DIDerivedType", from) {
                let tag = super::lex::field(t, "tag").map(|(_, t)| t.text);
                if !matches!(
                    tag,
                    Some("DW_TAG_typedef" | "DW_TAG_const_type" | "DW_TAG_volatile_type")
                ) {
                    return Err(at(d, format!("map {name} is not a struct"), m.lines[d]));
                }
                from = d;
                ty = m.field_ref(d, "baseType")?;
                continue;
            }
            let (c, t) = m.node(ty, "DICompositeType", from)?;
            if super::lex::field(t, "tag").map(|(_, t)| t.text) != Some("DW_TAG_structure_type") {
                return Err(at(c, format!("map {name} is not a struct"), m.lines[c]));
            }
            break c;
        };
        type_member(m, structure, name, members, edits)?;
    }
    Ok(())
}

/// Rename the member `type_` of the map struct at line `structure`, and
/// that of the inner map's struct, which the member `values` of a map of
/// maps gives as `[0]*inner`.
fn type_member(
    m: &Module,
    structure: usize,
    name: &str,
    members: &mut HashSet<usize>,
    edits: &mut [Vec<Edit>],
) -> Result<(), String> {
    let (els, _) = m.node(m.field_ref(structure, "elements")?, "{", structure)?;
    let mut found = false;
    for id in m.tokens[els].iter().skip(2).filter_map(Token::meta_id) {
        let (d, t) = m.node(id, "DIDerivedType", els)?;
        let Some((k, n)) = super::lex::field(t, "name") else {
            continue;
        };
        if n.kind == Kind::Str && n.name() == "type_" {
            found = true;
            if members.insert(d) {
                edits[d].push(Edit {
                    start: t[k].start,
                    end: t[k].end,
                    text: "\"type\"".into(),
                });
            }
        } else if n.kind == Kind::Str && n.name() == "values" {
            let inner = inner_map(m, d).ok_or_else(|| {
                at(
                    d,
                    format!(
                        "field values of map {name} must be a [0]*T, T the struct of the inner map"
                    ),
                    m.lines[d],
                )
            })?;
            type_member(m, inner, name, members, edits)?;
        }
    }
    if !found {
        return Err(at(
            structure,
            format!("map {name} has no field type_"),
            m.lines[structure],
        ));
    }
    Ok(())
}

/// The line of the struct T that the member at line `member`, a `[0]*T`,
/// points to.
fn inner_map(m: &Module, member: usize) -> Option<usize> {
    let base = |line| m.field_ref(line, "baseType").ok();
    let tag = |t: &[Token], tag| super::lex::field(t, "tag").is_some_and(|(_, v)| v.text == tag);
    let (array, t) = m.node(base(member)?, "DICompositeType", member).ok()?;
    if !tag(t, "DW_TAG_array_type") {
        return None;
    }
    let (pointer, t) = m.node(base(array)?, "DIDerivedType", array).ok()?;
    if !tag(t, "DW_TAG_pointer_type") {
        return None;
    }
    let mut from = pointer;
    for _ in 0..16 {
        let id = base(from)?;
        if let Ok((c, t)) = m.node(id, "DICompositeType", from) {
            return tag(t, "DW_TAG_structure_type").then_some(c);
        }
        let (d, t) = m.node(id, "DIDerivedType", from).ok()?;
        if !tag(t, "DW_TAG_typedef") {
            return None;
        }
        from = d;
    }
    None
}

/// Read the sectioned symbols of the shim, compiled to text IR by clang.
pub fn shim_symbols(ir: &str) -> Result<ShimSymbols, String> {
    let m = Module::parse(ir)?;
    let mut s = ShimSymbols::default();
    for (i, line) in m.lines.iter().enumerate() {
        let t = &m.tokens[i];
        let (name, section) = if line.starts_with("define ") || line.starts_with("declare ") {
            let h = fn_header(t).map_err(|e| at(i, e, line))?;
            (h.name.name(), h.section)
        } else if line.starts_with('@') {
            let g = global_var(t).map_err(|e| at(i, e, line))?;
            (g.name.name(), g.section)
        } else {
            continue;
        };
        match section {
            Some(".ksyms") => s.ksyms.push(name.to_owned()),
            Some(_) if kept(name) => s.public.push(name.to_owned()),
            _ => {}
        }
    }
    Ok(s)
}
