// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! Derives for bpf-progs. Built for the host, including by bpf-build.

extern crate proc_macro;

use proc_macro::{Delimiter, Group, TokenStream, TokenTree};

fn error(message: &str) -> TokenStream {
    format!("compile_error!({message:?});").parse().unwrap()
}

fn fields(group: Group) -> Result<Vec<String>, &'static str> {
    let mut result = Vec::new();
    let mut field = Vec::new();
    let mut angle = 0u32;
    for token in group.stream() {
        match &token {
            TokenTree::Punct(p) if p.as_char() == '<' => angle += 1,
            TokenTree::Punct(p) if p.as_char() == '>' => {
                angle = angle.checked_sub(1).ok_or("invalid field type")?;
            }
            TokenTree::Punct(p) if p.as_char() == ',' && angle == 0 => {
                if !field.is_empty() {
                    result.push(field_type(&field)?);
                    field.clear();
                }
                continue;
            }
            _ => {}
        }
        field.push(token);
    }
    if angle != 0 {
        return Err("invalid field type");
    }
    if !field.is_empty() {
        result.push(field_type(&field)?);
    }
    Ok(result)
}

fn field_type(field: &[TokenTree]) -> Result<String, &'static str> {
    let colon = field
        .iter()
        .position(|t| matches!(t, TokenTree::Punct(p) if p.as_char() == ':'))
        .ok_or("Pod requires named fields")?;
    if colon == 0 || colon + 1 == field.len() {
        return Err("Pod requires named fields");
    }
    Ok(field[colon + 1..]
        .iter()
        .cloned()
        .collect::<TokenStream>()
        .to_string())
}

/// Implements `Pod` for a non-generic `repr(C)` struct of Pod fields with
/// no padding. Enums, unions, tuple structs and generic structs are refused.
#[proc_macro_derive(Pod)]
pub fn derive_pod(input: TokenStream) -> TokenStream {
    let tokens: Vec<_> = input.into_iter().collect();
    let repr_c = tokens.windows(2).any(|pair| {
        if !matches!(&pair[0], TokenTree::Punct(p) if p.as_char() == '#') {
            return false;
        }
        let TokenTree::Group(attribute) = &pair[1] else {
            return false;
        };
        if attribute.delimiter() != Delimiter::Bracket {
            return false;
        }
        let parts: Vec<_> = attribute.stream().into_iter().collect();
        matches!(parts.as_slice(), [TokenTree::Ident(name), TokenTree::Group(args)]
            if name.to_string() == "repr" && args.delimiter() == Delimiter::Parenthesis
            && args.stream().to_string() == "C")
    });
    if !repr_c {
        return error("Pod requires #[repr(C)]");
    }
    let Some(index) = tokens
        .iter()
        .position(|t| matches!(t, TokenTree::Ident(i) if i.to_string() == "struct"))
    else {
        return error("Pod requires a struct");
    };
    let Some(TokenTree::Ident(name)) = tokens.get(index + 1) else {
        return error("Pod requires a named struct");
    };
    let Some(TokenTree::Group(group)) = tokens.get(index + 2) else {
        return error("Pod does not support generic structs");
    };
    if group.delimiter() != Delimiter::Brace {
        return error("Pod requires named fields");
    }
    let field_types = match fields(group.clone()) {
        Ok(fields) => fields,
        Err(message) => return error(message),
    };
    let checks = field_types
        .iter()
        .map(|ty| format!("assert_pod::<{ty}>();"))
        .collect::<String>();
    let sizes = field_types
        .iter()
        .map(|ty| format!(" + ::core::mem::size_of::<{ty}>()"))
        .collect::<String>();
    format!(
        "const _: () = {{ const fn assert_pod<T: ::bpf_progs::Pod>() {{}} {checks} assert!(::core::mem::size_of::<{name}>() == 0usize {sizes}, \"Pod cannot have padding\"); }}; unsafe impl ::bpf_progs::Pod for {name} {{}}"
    ).parse().unwrap_or_else(|_| error("could not derive Pod"))
}

/// Generates volatile field getters for a read-only `repr(C)` struct.
#[proc_macro_derive(ReadOnly)]
pub fn derive_read_only(input: TokenStream) -> TokenStream {
    let tokens: Vec<_> = input.into_iter().collect();
    let reprs: Vec<_> = tokens
        .windows(2)
        .filter_map(|pair| {
            if !matches!(&pair[0], TokenTree::Punct(p) if p.as_char() == '#') {
                return None;
            }
            let TokenTree::Group(attribute) = &pair[1] else {
                return None;
            };
            let parts: Vec<_> = attribute.stream().into_iter().collect();
            match parts.as_slice() {
                [TokenTree::Ident(name), TokenTree::Group(args)] if name.to_string() == "repr" => {
                    Some(args.stream().to_string())
                }
                _ => None,
            }
        })
        .collect();
    if reprs.as_slice() != ["C"] {
        return error("ReadOnly requires #[repr(C)] and no other repr");
    }
    let Some(index) = tokens
        .iter()
        .position(|t| matches!(t, TokenTree::Ident(i) if i.to_string() == "struct"))
    else {
        return error("ReadOnly requires a struct");
    };
    let Some(TokenTree::Ident(name)) = tokens.get(index + 1) else {
        return error("ReadOnly requires a named struct");
    };
    let Some(TokenTree::Group(group)) = tokens.get(index + 2) else {
        return error("ReadOnly does not support generic structs");
    };
    if group.delimiter() != Delimiter::Brace {
        return error("ReadOnly requires named fields");
    }
    let mut getters = String::new();
    let mut field = Vec::new();
    let mut angle = 0u32;
    for token in group
        .stream()
        .into_iter()
        .chain(core::iter::once(TokenTree::Punct(proc_macro::Punct::new(
            ',',
            proc_macro::Spacing::Alone,
        ))))
    {
        match &token {
            TokenTree::Punct(p) if p.as_char() == '<' => angle += 1,
            TokenTree::Punct(p) if p.as_char() == '>' => {
                let Some(depth) = angle.checked_sub(1) else {
                    return error("invalid field type");
                };
                angle = depth;
            }
            TokenTree::Punct(p) if p.as_char() == ',' && angle == 0 => {
                if !field.is_empty() {
                    match read_only_getter(&field) {
                        Ok(getter) => getters.push_str(&getter),
                        Err(message) => return error(message),
                    }
                    field.clear();
                }
                continue;
            }
            _ => {}
        }
        field.push(token);
    }
    if angle != 0 {
        return error("invalid field type");
    }
    format!("unsafe impl ::bpf_progs::ReadOnly for {name} {{}} impl {name} {{ {getters} }}")
        .parse()
        .unwrap_or_else(|_| error("could not derive ReadOnly"))
}

fn read_only_getter(field: &[TokenTree]) -> Result<String, &'static str> {
    let colon = field
        .iter()
        .position(|t| matches!(t, TokenTree::Punct(p) if p.as_char() == ':'))
        .ok_or("ReadOnly requires named fields")?;
    let Some(TokenTree::Ident(name)) = colon.checked_sub(1).and_then(|i| field.get(i)) else {
        return Err("ReadOnly requires named fields");
    };
    let ty = field_type(field)?;
    if let [TokenTree::Group(array)] = &field[colon + 1..] {
        if array.delimiter() == Delimiter::Bracket {
            let parts: Vec<_> = array.stream().into_iter().collect();
            let split = parts
                .iter()
                .position(|t| matches!(t, TokenTree::Punct(p) if p.as_char() == ';'))
                .ok_or("ReadOnly requires fixed-size arrays")?;
            let elem = parts[..split]
                .iter()
                .cloned()
                .collect::<TokenStream>()
                .to_string();
            if ["u8", "u16", "u32", "u64", "i8", "i16", "i32", "i64"].contains(&elem.as_str()) {
                return Ok(format!(
                    "pub fn {name}(&self, index: usize) -> Option<{elem}> {{ self.{name}.get(index).map(|p| unsafe {{ ::core::ptr::read_volatile(p) }}) }}"
                ));
            }
            return Ok(format!(
                "pub fn {name}(&self, index: usize) -> Option<&{elem}> where {elem}: ::bpf_progs::ReadOnly {{ self.{name}.get(index) }}"
            ));
        }
    }
    Ok(format!(
        "pub fn {name}(&self) -> {ty} {{ fn read<T: ::bpf_progs::Pod>(ptr: *const T) -> T {{ unsafe {{ ::core::ptr::read_volatile(ptr) }} }} read(&raw const self.{name}) }}"
    ))
}
