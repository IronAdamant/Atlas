//! Pure-`std` Rust signature, visibility, type-binding, and `use`-tree parsing helpers
//! supporting [`crate::rust_extract`].

use std::collections::HashMap;

use crate::extract_code::{is_ident_cont, read_ident};

/// Captures a `field: Type` declaration inside a Rust `struct` body for method call resolution.
pub(crate) fn capture_struct_field(
    trimmed: &str,
    struct_name: &str,
    field_types: &mut HashMap<(String, String), String>,
) {
    let clean_field = strip_rust_vis(trimmed);
    if let Some((fname, fty)) = clean_field.split_once(':') {
        if !fty.starts_with(':') {
            let fname = fname.trim();
            if read_ident(fname) == Some(fname) {
                if let Some(ty) = extract_rust_type_ident(fty) {
                    field_types.insert((struct_name.to_string(), fname.to_string()), ty);
                }
            }
        }
    }
}

/// Scans single-line `{ fn a() {} fn b() {} }` blocks for inline Rust function names.
pub(crate) fn scan_inline_rust_fns(body: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    while let Some(rel) = body[offset..].find("fn ") {
        let pos = offset + rel;
        let before_ok = pos == 0 || !is_ident_cont(body.as_bytes()[pos - 1]);
        if before_ok {
            if let Some(name) = read_ident(&body[pos + 3..]) {
                out.push(name.to_string());
            }
        }
        offset = pos + 3;
    }
    out
}

/// Strips leading Rust visibility and item qualifiers (`pub(...)`, `pub`, `async`, `const fn`,
/// `unsafe fn/trait/impl`, `extern ["ABI"] fn`) without stripping standalone `const` item
/// definitions, `extern crate`, or `extern "C" { ... }` block headers.
pub(crate) fn strip_rust_vis(mut s: &str) -> &str {
    loop {
        s = s.trim_start();
        if let Some(rest) = s.strip_prefix("pub(") {
            if let Some(close) = rest.find(')') {
                s = &rest[close + 1..];
                continue;
            }
        }
        if let Some(rest) = s.strip_prefix("pub ").or_else(|| s.strip_prefix("async ")) {
            s = rest;
            continue;
        }
        if let Some(rest) = s.strip_prefix("const ") {
            let next = rest.trim_start();
            if next.starts_with("fn ")
                || next.starts_with("unsafe ")
                || next.starts_with("extern ")
                || next.starts_with("extern\"")
            {
                s = next;
                continue;
            }
        }
        if let Some(rest) = s.strip_prefix("unsafe ") {
            let next = rest.trim_start();
            if next.starts_with("fn ")
                || next.starts_with("trait ")
                || next.starts_with("impl")
                || next.starts_with("extern ")
                || next.starts_with("extern\"")
            {
                s = next;
                continue;
            }
        }
        if let Some(rest) = s.strip_prefix("extern") {
            let starts_ws = rest.starts_with(|c: char| c.is_ascii_whitespace());
            let starts_quote = rest.starts_with('"');
            if starts_ws || starts_quote {
                let next = rest.trim_start();
                if next.starts_with("fn ") {
                    s = next;
                    continue;
                }
                if let Some(after_open) = next.strip_prefix('"') {
                    if let Some(close) = after_open.find('"') {
                        let after_abi = after_open[close + 1..].trim_start();
                        if after_abi.starts_with("fn ") {
                            s = after_abi;
                            continue;
                        }
                    }
                }
            }
        }
        break;
    }
    s.trim_start()
}

/// Parses the function name after `fn ` on a visibility-stripped line.
pub(crate) fn parse_rust_fn_name(no_vis: &str) -> Option<&str> {
    read_ident(no_vis.strip_prefix("fn ")?)
}

/// Extracts the trailing type identifier from a generic/qualified Rust type path.
pub(crate) fn last_type_ident(s: &str) -> String {
    let before_where = s.split(" where ").next().unwrap_or(s);
    let mut clean = String::new();
    let mut depth = 0i32;
    for ch in before_where.chars() {
        match ch {
            '<' => depth += 1,
            '>' => depth = (depth - 1).max(0),
            _ if depth == 0 => clean.push(ch),
            _ => {}
        }
    }
    clean
        .rsplit("::")
        .next()
        .and_then(|tail| read_ident(tail.trim().trim_start_matches('&')))
        .unwrap_or("")
        .to_string()
}

/// Expands a Rust `use` path or brace list (`a::b::{C, D as E}`) into individual imported paths.
pub(crate) fn expand_rust_use(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    if let (Some(open), Some(close)) = (raw.find('{'), raw.rfind('}')) {
        if open < close {
            let prefix = raw[..open].trim().trim_end_matches("::");
            for item in raw[open + 1..close].split(',') {
                let clean = item.split(" as ").next().unwrap_or(item).trim();
                if clean == "self" {
                    if !prefix.is_empty() {
                        out.push(prefix.to_string());
                    }
                } else if !clean.is_empty() && clean != "*" {
                    out.push(format!("{prefix}::{clean}"));
                }
            }
            return out;
        }
    }
    let single = raw.split(" as ").next().unwrap_or(raw).trim();
    if !single.is_empty() && !single.ends_with("::*") {
        out.push(single.to_string());
    }
    out
}

/// Extracts the base concrete type identifier from a Rust type annotation such as
/// `&'a mut Arc<LedgerEngine>` or `Option<Box<crate::db::Store>>`.
pub(crate) fn extract_rust_type_ident(raw_ty: &str) -> Option<String> {
    let mut s = raw_ty.trim();
    loop {
        if let Some(rest) = s.strip_prefix('&') {
            s = rest.trim_start();
            if s.starts_with('\'') {
                let sp = s.find(|c: char| c.is_ascii_whitespace())?;
                s = s[sp..].trim_start();
            }
            s = s.strip_prefix("mut ").unwrap_or(s).trim_start();
            continue;
        }
        if let Some(rest) = s
            .strip_prefix("mut ")
            .or_else(|| s.strip_prefix("dyn "))
            .or_else(|| s.strip_prefix("impl "))
        {
            s = rest.trim_start();
            continue;
        }
        let unwrapped = [
            "Box<", "Arc<", "Rc<", "Option<", "Mutex<", "RwLock<", "RefCell<", "Cell<", "Pin<",
        ]
        .iter()
        .find_map(|prefix| s.strip_prefix(prefix));
        if let Some(inner) = unwrapped {
            s = inner.trim_end_matches('>').trim();
            continue;
        }
        break;
    }
    let before_generic = s.split('<').next().unwrap_or(s).trim();
    let before_delim = before_generic
        .split([',', ')', ';', '=', '{'])
        .next()
        .unwrap_or(before_generic)
        .trim();
    let last_seg = before_delim
        .rsplit("::")
        .next()
        .unwrap_or(before_delim)
        .trim();
    let ident = read_ident(last_seg)?;
    ident
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_uppercase())
        .then(|| ident.to_string())
}

/// Parses Rust `param: Type` bindings from a function parameter list fragment.
pub(crate) fn collect_rust_param_types(
    fragment: &str,
    current_owner: Option<&str>,
    vars: &mut HashMap<String, String>,
) {
    let mut part = fragment;
    for stop in ["->", "{", "where "] {
        if let Some(idx) = part.find(stop) {
            part = &part[..idx];
        }
    }
    if let Some(fn_pos) = part.find("fn ") {
        if let Some(open) = part[fn_pos..].find('(') {
            part = &part[fn_pos + open + 1..];
        }
    }
    let part = part.trim_end_matches(')').trim();
    let mut depth = 0i32;
    let mut start = 0usize;
    let mut segments = Vec::new();
    for (idx, &b) in part.as_bytes().iter().enumerate() {
        match b {
            b'<' | b'(' | b'[' => depth += 1,
            b'>' | b')' | b']' => depth -= 1,
            b',' if depth == 0 => {
                segments.push(&part[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    if start < part.len() {
        segments.push(&part[start..]);
    }
    for seg in segments {
        let Some((lhs, rhs)) = seg.trim().split_once(':') else {
            continue;
        };
        if rhs.starts_with(':') {
            continue;
        }
        let lhs_clean = lhs
            .trim()
            .trim_start_matches("mut ")
            .trim_start_matches("ref ")
            .trim();
        let Some(var_name) = read_ident(lhs_clean).filter(|v| *v == lhs_clean) else {
            continue;
        };
        let ty_str = rhs.trim();
        if matches!(ty_str, "Self" | "&Self" | "&mut Self") {
            if let Some(owner) = current_owner {
                vars.insert(var_name.to_string(), owner.to_string());
            }
        } else if let Some(ty) = extract_rust_type_ident(ty_str) {
            vars.insert(var_name.to_string(), ty);
        }
    }
}

/// Parses `let [mut] x: Type = ...` or `let [mut] x = Type::new(...)` / `Type { ... }`.
pub(crate) fn collect_rust_let_binding(
    trimmed: &str,
    current_owner: Option<&str>,
    vars: &mut HashMap<String, String>,
) {
    let Some(after_let) = trimmed.strip_prefix("let ") else {
        return;
    };
    let rest = after_let
        .trim_start()
        .strip_prefix("mut ")
        .unwrap_or(after_let)
        .trim_start();
    let Some(var_name) = read_ident(rest) else {
        return;
    };
    let after_var = rest[var_name.len()..].trim_start();
    if let Some(after_colon) = after_var.strip_prefix(':') {
        if !after_colon.starts_with(':') {
            let ty_part = after_colon.split('=').next().unwrap_or(after_colon);
            if ty_part.trim() == "Self" {
                if let Some(owner) = current_owner {
                    vars.insert(var_name.to_string(), owner.to_string());
                }
            } else if let Some(ty) = extract_rust_type_ident(ty_part) {
                vars.insert(var_name.to_string(), ty);
            }
            return;
        }
    }
    if let Some((_, rhs)) = after_var.split_once('=') {
        let rhs = rhs.trim_start().trim_start_matches('&').trim_start();
        let rhs = rhs.strip_prefix("mut ").unwrap_or(rhs).trim_start();
        if let Some(head) = rhs.split(['(', '{', ';', '.']).next().map(str::trim) {
            let cand = if head.contains("::") {
                let segs: Vec<&str> = head
                    .split("::")
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect();
                segs.get(segs.len().saturating_sub(2))
                    .copied()
                    .and_then(|c| c.split('<').next())
                    .map(str::trim)
            } else if rhs.contains('{') {
                Some(head)
            } else {
                None
            };
            if let Some(c) = cand.and_then(read_ident) {
                if c == "Self" {
                    if let Some(owner) = current_owner {
                        vars.insert(var_name.to_string(), owner.to_string());
                    }
                } else if c.bytes().next().is_some_and(|b| b.is_ascii_uppercase()) {
                    vars.insert(var_name.to_string(), c.to_string());
                }
            }
        }
    }
}
