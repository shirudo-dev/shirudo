// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! Tokens of one line of LLVM's text IR, with their byte spans, so that
//! an edit replaces a token without touching the rest of the line.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// `@name` or `@"name"`.
    Global,
    /// `%name` or `%"name"`.
    Local,
    /// `!12` or `!dbg`, but not `!{` or `!"..."`.
    Meta,
    /// `#12`.
    Attr,
    /// `"..."`, `c"..."` or `!"..."`.
    Str,
    /// A keyword, a type or a number.
    Word,
    /// Any other character.
    Punct,
}

#[derive(Clone, Copy, Debug)]
pub struct Token<'a> {
    pub kind: Kind,
    pub start: usize,
    pub end: usize,
    pub text: &'a str,
}

impl<'a> Token<'a> {
    /// The name of a global, local or metadata token without its sigil
    /// and quotes; the contents of a string without its quotes.
    pub fn name(&self) -> &'a str {
        let s = match self.kind {
            Kind::Global | Kind::Local | Kind::Meta | Kind::Attr => &self.text[1..],
            Kind::Str => self.text.trim_start_matches(['c', '!']),
            _ => self.text,
        };
        s.strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .unwrap_or(s)
    }

    pub fn is(&self, kind: Kind, text: &str) -> bool {
        self.kind == kind && self.text == text
    }

    pub fn punct(&self, c: char) -> bool {
        self.kind == Kind::Punct && self.text.starts_with(c) && self.text.len() == c.len_utf8()
    }

    pub fn meta_id(&self) -> Option<u32> {
        if self.kind == Kind::Meta {
            self.text[1..].parse().ok()
        } else {
            None
        }
    }
}

fn name_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'-' | b'$' | b'.' | b'_')
}

/// The end of the string that opens at `open`, past its closing quote.
fn string_end(line: &str, open: usize) -> Result<usize, String> {
    match line[open + 1..].find('"') {
        Some(i) => Ok(open + 1 + i + 1),
        None => Err("a string has no closing quote".into()),
    }
}

/// Split a line into tokens; a comment ends it.
pub fn lex(line: &str) -> Result<Vec<Token<'_>>, String> {
    let b = line.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if c == b';' {
            break;
        }
        let next = b.get(i + 1).copied();
        let (kind, end) = match c {
            b'"' => (Kind::Str, string_end(line, i)?),
            b'c' | b'!' if next == Some(b'"') => (Kind::Str, string_end(line, i + 1)?),
            b'@' | b'%' if next == Some(b'"') => (
                if c == b'@' { Kind::Global } else { Kind::Local },
                string_end(line, i + 1)?,
            ),
            b'@' | b'%' if next.is_some_and(name_char) => {
                let mut j = i + 1;
                while j < b.len() && name_char(b[j]) {
                    j += 1;
                }
                (if c == b'@' { Kind::Global } else { Kind::Local }, j)
            }
            b'!' if next.is_some_and(|n| name_char(n) && n != b'-') => {
                let mut j = i + 1;
                while j < b.len() && name_char(b[j]) {
                    j += 1;
                }
                (Kind::Meta, j)
            }
            b'#' if next.is_some_and(|n| n.is_ascii_digit()) => {
                let mut j = i + 1;
                while j < b.len() && b[j].is_ascii_digit() {
                    j += 1;
                }
                (Kind::Attr, j)
            }
            _ if name_char(c) => {
                let mut j = i;
                while j < b.len() && name_char(b[j]) {
                    j += 1;
                }
                (Kind::Word, j)
            }
            _ => {
                let len = line[i..].chars().next().map_or(1, char::len_utf8);
                (Kind::Punct, i + len)
            }
        };
        tokens.push(Token {
            kind,
            start: i,
            end,
            text: &line[i..end],
        });
        i = end;
    }
    Ok(tokens)
}

/// The index of the token that closes the bracket opened at `open`.
pub fn closing(tokens: &[Token], open: usize) -> Option<usize> {
    let (o, c) = match tokens[open].text {
        "(" => ('(', ')'),
        "{" => ('{', '}'),
        "[" => ('[', ']'),
        "<" => ('<', '>'),
        _ => return None,
    };
    let mut depth = 0usize;
    for (i, t) in tokens.iter().enumerate().skip(open) {
        if t.punct(o) {
            depth += 1;
        } else if t.punct(c) {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
    }
    None
}

/// The token after `field:` in a specialized metadata node such as
/// `!DISubprogram(name: "f", type: !7)`.
pub fn field<'a>(tokens: &[Token<'a>], name: &str) -> Option<(usize, Token<'a>)> {
    (1..tokens.len().saturating_sub(2)).find_map(|i| {
        let found = (tokens[i - 1].punct('(') || tokens[i - 1].punct(','))
            && tokens[i].is(Kind::Word, name)
            && tokens[i + 1].punct(':');
        found.then(|| (i + 2, tokens[i + 2]))
    })
}

/// One replacement in a line.
pub struct Edit {
    pub start: usize,
    pub end: usize,
    pub text: String,
}

/// Apply edits that do not overlap.
pub fn apply(line: &str, mut edits: Vec<Edit>) -> String {
    edits.sort_by_key(|e| e.start);
    let mut out = String::with_capacity(line.len() + 32);
    let mut at = 0;
    for e in edits {
        out.push_str(&line[at..e.start]);
        out.push_str(&e.text);
        at = e.end;
    }
    out.push_str(&line[at..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lexes_names_strings_and_metadata() {
        let line = r#"@"a$b" = internal global [3 x i8] c"x;y", section ".maps", !dbg !12 ; note"#;
        let t = lex(line).unwrap();
        assert_eq!(t[0].kind, Kind::Global);
        assert_eq!(t[0].name(), "a$b");
        let s: Vec<_> = t
            .iter()
            .filter(|t| t.kind == Kind::Str)
            .map(|t| t.name())
            .collect();
        assert_eq!(s, ["x;y", ".maps"]);
        assert!(t.iter().any(|t| t.is(Kind::Meta, "!dbg")));
        assert_eq!(t.last().unwrap().meta_id(), Some(12));
    }

    #[test]
    fn a_string_without_a_closing_quote_is_an_error() {
        assert!(lex(r#"@x = global [1 x i8] c"x"#).is_err());
    }

    #[test]
    fn finds_fields_and_brackets() {
        let line = "!5 = !DISubroutineType(cc: DW_CC_nocall, types: !6)";
        let t = lex(line).unwrap();
        assert_eq!(field(&t, "types").unwrap().1.meta_id(), Some(6));
        assert!(field(&t, "type").is_none());
        let open = t.iter().position(|t| t.punct('(')).unwrap();
        assert_eq!(closing(&t, open), Some(t.len() - 1));
    }
}
