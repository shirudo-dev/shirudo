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

fn hook_arguments(group: Group) -> Result<Vec<(String, String, String)>, &'static str> {
    let mut args = Vec::new();
    let mut current = Vec::new();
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
                angle = angle.checked_sub(1).ok_or("invalid LSM parameter type")?;
            }
            TokenTree::Punct(p) if p.as_char() == ',' && angle == 0 => {
                if !current.is_empty() {
                    let colon = current
                        .iter()
                        .position(|t| matches!(t, TokenTree::Punct(p) if p.as_char() == ':'))
                        .ok_or("LSM parameters must have names and types")?;
                    let [TokenTree::Ident(name)] = &current[..colon] else {
                        return Err("LSM parameters must have names and types");
                    };
                    let name = name.to_string();
                    let ty = current[colon + 1..]
                        .iter()
                        .cloned()
                        .collect::<TokenStream>()
                        .to_string();
                    if ty.is_empty() {
                        return Err("LSM parameter type is missing");
                    }
                    let declaration = current.iter().cloned().collect::<TokenStream>().to_string();
                    args.push((name, ty, declaration));
                    current.clear();
                }
                continue;
            }
            _ => {}
        }
        current.push(token);
    }
    if angle != 0 {
        return Err("invalid LSM parameter type");
    }
    Ok(args)
}

fn replace_hook_tokens(stream: TokenStream, parameters: TokenStream, body: TokenStream) -> TokenStream {
    let mut output = TokenStream::new();
    for token in stream {
        match token {
            TokenTree::Ident(ref name) if name.to_string() == "__BPF_PARAMETERS__" => output.extend(parameters.clone()),
            TokenTree::Ident(ref name) if name.to_string() == "__BPF_BODY__" => output.extend(body.clone()),
            TokenTree::Group(group) => {
                let mut replacement = Group::new(group.delimiter(), replace_hook_tokens(group.stream(), parameters.clone(), body.clone()));
                replacement.set_span(group.span());
                output.extend([TokenTree::Group(replacement)]);
            }
            other => output.extend([other]),
        }
    }
    output
}

fn expand_lsm(input: TokenStream, section: &str, is_void: bool) -> TokenStream {
    let tokens: Vec<_> = input.into_iter().collect();
    let Some(TokenTree::Ident(hook)) = tokens.first() else {
        return error("LSM hook name is missing");
    };
    if !matches!(tokens.get(1), Some(TokenTree::Punct(p)) if p.as_char() == ',') {
        return error("LSM hook name must be followed by a comma");
    }
    let Some(function) = tokens
        .iter()
        .position(|t| matches!(t, TokenTree::Ident(i) if i.to_string() == "fn"))
    else {
        return error("LSM function is missing");
    };
    let Some(TokenTree::Ident(name)) = tokens.get(function + 1) else {
        return error("LSM function name is missing");
    };
    let Some(TokenTree::Group(parameters)) = tokens.get(function + 2) else {
        return error("LSM parameters are missing");
    };
    if parameters.delimiter() != Delimiter::Parenthesis {
        return error("LSM parameters are missing");
    }
    let Some(TokenTree::Group(body)) = tokens.last() else {
        return error("LSM function body is missing");
    };
    if body.delimiter() != Delimiter::Brace {
        return error("LSM function body is missing");
    }
    let signature = tokens[function + 3..tokens.len() - 1]
        .iter()
        .cloned()
        .collect::<TokenStream>()
        .to_string()
        .replace(' ', "");
    if (is_void && !signature.is_empty())
        || (!is_void && signature != "->Result" && signature != "->bpf_progs::Result")
    {
        return error(if is_void {
            "lsm_void! body must not return a value"
        } else {
            "lsm! body must return Result"
        });
    }
    let table = match std::env::var_os("BPF_LSM_HOOKS") {
        Some(path) => match std::fs::read_to_string(path) {
            Ok(table) => table,
            Err(_) => {
                return error("cannot read LSM hook table; regenerate it from the selected BTF");
            }
        },
        None => include_str!("lsm-hooks.txt").to_owned(),
    };
    let hook_name = hook.to_string();
    let Some(line) = table
        .lines()
        .find(|line| line.split_whitespace().next() == Some(hook_name.as_str()))
    else {
        return error("unknown LSM hook; regenerate the LSM hook table from the selected BTF");
    };
    let mut words = line.split_whitespace();
    let _ = words.next();
    let kind = words.next();
    if kind != Some(if is_void { "void" } else { "result" }) {
        return error(if is_void {
            "lsm_void! needs a void LSM hook"
        } else {
            "lsm! needs an integer-returning LSM hook"
        });
    }
    let hook_args: Vec<_> = words.collect();
    let args = match hook_arguments(parameters.clone()) {
        Ok(args) => args,
        Err(message) => return error(message),
    };
    let mut previous = 0;
    let mut values = Vec::new();
    for (arg, ty, _declaration) in args {
        let compact = ty.replace(' ', "");
        if compact == "Result" || compact == "bpf_progs::Result" || compact == "crate::Result" {
            previous += 1;
            values.push("__previous".to_owned());
        } else {
            let arg_name = arg.strip_prefix("r#").unwrap_or(&arg);
            let Some(index) = hook_args.iter().position(|n| *n == arg_name) else {
                return error(
                    "unknown LSM argument; regenerate the LSM hook table from the selected BTF",
                );
            };
            values.push(format!(
                "unsafe {{ ::bpf_progs::__private::ctx_arg::<{ty}>(ctx, {index}) }}"
            ));
        }
    }
    if (is_void && previous != 0) || (!is_void && previous != 1) {
        return error(if is_void {
            "lsm_void! does not have a previous result"
        } else {
            "lsm! requires exactly one previous result argument of type Result"
        });
    }
    let attrs = tokens[2..function]
        .iter()
        .cloned()
        .collect::<TokenStream>()
        .to_string();
    let previous_binding = if is_void {
        String::new()
    } else {
        format!(
            "let __raw: i32 = unsafe {{ ::bpf_progs::__private::ctx_arg(ctx, {}) }}; let __previous: ::bpf_progs::Result = match ::bpf_progs::Errno::check(__raw) {{ Ok(0) => Ok(()), Err(e) => Err(e), Ok(_) => return -22 }};",
            hook_args.len()
        )
    };
    let result_type = if is_void { "()" } else { "::bpf_progs::Result" };
    let finish = if is_void {
        "__body(VALUES); 0"
    } else {
        "::bpf_progs::__private::ret_lsm(__body(VALUES))"
    }
    .replace("VALUES", &values.join(","));
    let source = format!("{attrs} #[unsafe(no_mangle)] #[unsafe(link_section = {section:?})] pub unsafe extern \"C\" fn {name}(ctx: *const u64) -> i64 {{ #[inline(always)] fn __body(__BPF_PARAMETERS__) -> {result_type} {{ __BPF_BODY__ }} {previous_binding} {finish} }}");
    match source.parse() {
        Ok(stream) => replace_hook_tokens(stream, parameters.stream(), body.stream()),
        Err(_) => error("could not generate LSM hook"),
    }
}

/// Defines an integer-returning LSM program using named hook arguments.
#[proc_macro]
pub fn lsm(input: TokenStream) -> TokenStream {
    let hook = input
        .clone()
        .into_iter()
        .next()
        .map(|t| t.to_string())
        .unwrap_or_default();
    expand_lsm(input, &format!("lsm/{hook}"), false)
}

/// Defines a sleepable integer-returning LSM program using named hook arguments.
#[proc_macro]
pub fn lsm_sleepable(input: TokenStream) -> TokenStream {
    let hook = input
        .clone()
        .into_iter()
        .next()
        .map(|t| t.to_string())
        .unwrap_or_default();
    expand_lsm(input, &format!("lsm.s/{hook}"), false)
}

/// Defines a void LSM program using named hook arguments.
#[proc_macro]
pub fn lsm_void(input: TokenStream) -> TokenStream {
    let hook = input
        .clone()
        .into_iter()
        .next()
        .map(|t| t.to_string())
        .unwrap_or_default();
    expand_lsm(input, &format!("lsm/{hook}"), true)
}
