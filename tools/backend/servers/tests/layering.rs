// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The order of the crate's areas, the modules at the top of src/: an
//! area imports only the areas below it, so each could become a crate
//! of its own that depends on those alone. The test reads every source
//! file of the library, all of src/ but src/bin/, src/main.rs and
//! lib.rs, which are programs and the index, and fails on each
//! reference to an area that is not below the file's own, and on a
//! file that is in no area.
//!
//! A reference is a path that starts at the crate's root: crate::<area>,
//! a use crate::{...} group, and a super:: path that climbs out of the
//! file's area. The test reads text, not the compiler's view: it does
//! not see a path a macro builds or one spelled in a string, and it
//! takes a super:: inside an inline module as climbing from the file's
//! own module.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

/// Each area, with the areas below it, which it may import.
const ORDER: &[(&str, &[&str])] = &[
    ("runtime", &[]),
    ("operator", &["runtime"]),
    ("tenant", &["operator", "runtime"]),
    ("tree", &["tenant", "operator", "runtime"]),
    ("upatch", &["tree", "tenant", "operator", "runtime"]),
    ("enroll", &["tenant", "operator", "runtime"]),
    ("sbom", &["operator", "runtime"]),
];

fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

/// The module a file holds, by its names from the crate's root:
/// tree/mod.rs is [tree], tree/service.rs is [tree, service].
fn module_of(file: &Path) -> Vec<String> {
    let mut names: Vec<String> = file
        .iter()
        .map(|part| part.to_str().unwrap().to_string())
        .collect();
    let last = names.pop().unwrap();
    let stem = last.strip_suffix(".rs").unwrap();
    if stem != "mod" {
        names.push(stem.to_string());
    }
    names
}

fn is_ident(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

fn ident(text: &str) -> &str {
    &text[..text.find(|c| !is_ident(c)).unwrap_or(text.len())]
}

/// The first name of each path in a use group, read from after its
/// opening brace: tree and runtime for `tree::Store, runtime::{hex}}`.
fn group(text: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut depth = 0;
    let mut start = true;
    for (at, c) in text.char_indices() {
        match c {
            '{' => depth += 1,
            '}' if depth == 0 => break,
            '}' => depth -= 1,
            ',' if depth == 0 => start = true,
            c if start && is_ident(c) => {
                names.push(ident(&text[at..]).to_string());
                start = false;
            }
            _ => {}
        }
    }
    names
}

/// The names at the crate's root that a path reaches, from after its
/// crate:: or the super:: that took it to the root.
fn reached(after: &str) -> Vec<String> {
    match after.strip_prefix('{') {
        Some(rest) => group(rest),
        None => vec![ident(after).to_string()],
    }
}

/// The names at the crate's root that the text of `module` refers to.
fn references(text: &str, module: &[String]) -> Vec<String> {
    let mut found = Vec::new();
    for (at, _) in text.match_indices("crate::") {
        // Not $crate::, nor the end of a longer name.
        if text[..at].ends_with(|c| is_ident(c) || c == '$') {
            continue;
        }
        found.extend(reached(&text[at + "crate::".len()..]));
    }
    let mut from = 0;
    while let Some(at) = text[from..].find("super::").map(|at| from + at) {
        let mut rest = &text[at..];
        let mut climbs = 0;
        while let Some(after) = rest.strip_prefix("super::") {
            climbs += 1;
            rest = after;
        }
        from = text.len() - rest.len();
        // Within the area, or the tail of a longer path.
        if climbs < module.len() || text[..at].ends_with(|c| is_ident(c) || c == ':') {
            continue;
        }
        found.extend(reached(rest));
    }
    found
}

#[test]
fn references_are_read_from_each_form_of_path() {
    let tree = ["tree".to_string(), "service".to_string()];
    let names = |text: &str| references(text, &tree);
    assert_eq!(names("use crate::tenant::Store;"), ["tenant"]);
    assert_eq!(
        names("use crate::{tenant::Store, runtime::{hex, tpm}};"),
        ["tenant", "runtime"]
    );
    assert_eq!(names("use super::super::upatch::Store;"), ["upatch"]);
    assert_eq!(names("use super::proto::Tree;"), Vec::<String>::new());
    assert_eq!(names("$crate::x; backend_crate::y"), Vec::<String>::new());
    let root = ["tree".to_string()];
    assert_eq!(references("use super::enroll;", &root), ["enroll"]);
}

#[test]
fn no_area_imports_one_above_it() {
    let order: BTreeMap<&str, &[&str]> = ORDER.iter().copied().collect();
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    sources(&src, &mut files);
    files.sort();

    let mut wrong = Vec::new();
    let mut seen = BTreeSet::new();
    let mut imports: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for path in &files {
        let file = path.strip_prefix(&src).unwrap();
        if file.starts_with("bin") || file == Path::new("lib.rs") || file == Path::new("main.rs") {
            continue;
        }
        let module = module_of(file);
        let area = module[0].as_str();
        let Some(below) = order.get(area) else {
            wrong.push(format!("{}: in no area", file.display()));
            continue;
        };
        seen.insert(area.to_string());
        let text = fs::read_to_string(path).unwrap();
        for name in references(&text, &module) {
            if name == area || !order.contains_key(name.as_str()) {
                continue;
            }
            if !below.contains(&name.as_str()) {
                wrong.push(format!("{}: {area} imports {name}", file.display()));
            }
            imports.entry(area.to_string()).or_default().insert(name);
        }
    }

    // A rename that left the test reading nothing would pass it.
    let areas: BTreeSet<String> = order.keys().map(|area| area.to_string()).collect();
    assert_eq!(
        seen, areas,
        "the areas under src/ are not the ones ORDER names"
    );
    for area in areas.iter().filter(|area| *area != "runtime") {
        assert!(
            imports
                .get(area)
                .is_some_and(|names| names.contains("runtime")),
            "{area} imports nothing from runtime: the test no longer reads its paths"
        );
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
