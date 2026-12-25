//! Rust-native precision lexer masking, `#[cfg(...)]` / `#[test]` attribute scoping,
//! declaration-kind classification (`definition` vs `inherent_impl` vs `trait_impl`),
//! and query/impact filtering.
//!
//! First-principles design:
//! - Line-preserving Rust lexical masking (`mask_rust_source`) accurately strips `//` line
//!   comments, arbitrarily nested `/* ... /* ... */ ... */` block comments, regular/byte/C
//!   strings, raw strings (`r"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`), and single/multi-byte
//!   character literals (`'a'`, `'\''`, `'🦀'`, `b'x'`) without confusing lifetimes (`'a`, `'static`).
//! - Raw attribute text is only inspected on lines where the masked stream confirms a real
//!   `#[...]` or `#![...]` token (never inside comments or string literals).
//! - Platform gates (`windows`, `not(windows)`, `unix`, `target_os=...`, `any(...)`) and
//!   `#[cfg(test)]` / `#[test]` propagate lexically down through nested `mod`, `impl`, `trait`,
//!   and `fn` scopes onto both item nodes and outgoing call edges.

use std::collections::{BTreeMap, BTreeSet};

use crate::types::AtlasNode;
use crate::velum::json::JsonValue;

/// Active `#[cfg(...)]` and `#[test]` context accumulated from outer/inner attributes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RustCfgAttrs {
    pub cfg_test: bool,
    pub gates: BTreeSet<String>,
}

impl RustCfgAttrs {
    /// Returns `true` when neither `cfg_test` nor any platform/feature gate is set.
    pub fn is_empty(&self) -> bool {
        !self.cfg_test && self.gates.is_empty()
    }

    /// Merges another attribute set into `self` (used for nested scope inheritance).
    pub fn merge_from(&mut self, other: &RustCfgAttrs) {
        if other.cfg_test {
            self.cfg_test = true;
        }
        for gate in &other.gates {
            self.gates.insert(gate.clone());
        }
    }

    /// Returns a merged copy of `self` and `other`.
    pub fn combined(&self, other: &RustCfgAttrs) -> Self {
        let mut out = self.clone();
        out.merge_from(other);
        out
    }

    /// Writes `cfg_test` and `cfg_gates` keys into node or edge metadata.
    pub fn apply_to_metadata(&self, metadata: &mut BTreeMap<String, String>) {
        if self.cfg_test {
            metadata.insert("cfg_test".to_string(), "true".to_string());
        }
        if !self.gates.is_empty() {
            let csv: Vec<&str> = self.gates.iter().map(String::as_str).collect();
            metadata.insert("cfg_gates".to_string(), csv.join(","));
        }
    }
}

/// Query and impact filter for Rust-native precision attributes (`cfg_test`, `cfg_gates`,
/// `target_os`, and `rust_decl_kind`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustFilter {
    /// When `false`, excludes `#[cfg(test)]` / `#[test]` items and callers.
    pub include_tests: bool,
    /// Optional declaration kind filter (`definition` | `inherent_impl` | `trait_impl` | `trait_method`).
    pub decl_kind: Option<String>,
    /// Optional target OS filter (`windows` | `unix` | `linux` | `macos` | ...).
    pub target_os: Option<String>,
    /// Optional exact cfg gate filter (e.g. `windows`, `not(windows)`, `unix`, `target_os=linux`).
    pub cfg_gate: Option<String>,
}

impl Default for RustFilter {
    fn default() -> Self {
        Self {
            include_tests: true,
            decl_kind: None,
            target_os: None,
            cfg_gate: None,
        }
    }
}

impl RustFilter {
    /// Returns `true` when no filtering constraints are active.
    pub fn is_unfiltered(&self) -> bool {
        self.include_tests
            && self.decl_kind.is_none()
            && self.target_os.is_none()
            && self.cfg_gate.is_none()
    }

    /// Parses optional filter arguments from an MCP tool JSON object.
    ///
    /// Accepts both `include_tests: false` and `exclude_tests: true`, plus `target_os`,
    /// `cfg_gate`, and `decl_kind`.
    pub fn from_mcp_args(args: &JsonValue) -> Self {
        let mut include_tests = args
            .get("include_tests")
            .and_then(JsonValue::as_bool)
            .unwrap_or(true);
        if args
            .get("exclude_tests")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false)
        {
            include_tests = false;
        }
        let decl_kind = non_empty_lower(args.get("decl_kind").and_then(JsonValue::as_str));
        let target_os = non_empty_lower(args.get("target_os").and_then(JsonValue::as_str));
        let cfg_gate = non_empty_lower(args.get("cfg_gate").and_then(JsonValue::as_str));
        Self {
            include_tests,
            decl_kind,
            target_os,
            cfg_gate,
        }
    }

    /// Returns `true` if `node` satisfies all active Rust-native filter predicates.
    pub fn matches_node(&self, node: &AtlasNode) -> bool {
        if !self.include_tests && node_is_cfg_test(node) {
            return false;
        }
        if let Some(ref wanted_decl) = self.decl_kind {
            let actual = node
                .metadata
                .get("rust_decl_kind")
                .map(|s| s.to_ascii_lowercase());
            if actual.as_deref() != Some(wanted_decl.as_str()) {
                return false;
            }
        }
        let gates = node_cfg_gates(node);
        if let Some(ref os) = self.target_os {
            if !cfg_gates_match_target_os(&gates, os) {
                return false;
            }
        }
        if let Some(ref gate) = self.cfg_gate {
            let norm_want = normalize_gate_token(gate);
            if !gates.iter().any(|g| normalize_gate_token(g) == norm_want) {
                return false;
            }
        }
        true
    }
}

fn non_empty_lower(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
}

/// Returns `true` if `node` is tagged as `#[cfg(test)]` / `#[test]`.
pub fn node_is_cfg_test(node: &AtlasNode) -> bool {
    node.metadata.get("cfg_test").map(String::as_str) == Some("true")
}

/// Returns all canonical `#[cfg(...)]` platform/feature gate labels attached to `node`.
pub fn node_cfg_gates(node: &AtlasNode) -> Vec<String> {
    node.metadata
        .get("cfg_gates")
        .map(|csv| split_top_level_csv(csv))
        .unwrap_or_default()
}

/// Appends structured Rust precision fields (`cfg_test`, `cfg_gates`, `rust_decl_kind`,
/// `rust_item_kind`, `impl_trait`, `impl_for`) to a JSON object field vector when present.
pub fn append_rust_node_fields(node: &AtlasNode, fields: &mut Vec<(&'static str, JsonValue)>) {
    if node_is_cfg_test(node) {
        fields.push(("cfg_test", JsonValue::Bool(true)));
    }
    let gates = node_cfg_gates(node);
    if !gates.is_empty() {
        fields.push((
            "cfg_gates",
            JsonValue::Array(gates.into_iter().map(JsonValue::Str).collect()),
        ));
    }
    for (meta_key, json_key) in [
        ("rust_decl_kind", "rust_decl_kind"),
        ("rust_item_kind", "rust_item_kind"),
        ("impl_trait", "impl_trait"),
        ("impl_for", "impl_for"),
    ] {
        if let Some(val) = node.metadata.get(meta_key) {
            if !val.is_empty() {
                fields.push((json_key, JsonValue::Str(val.clone())));
            }
        }
    }
}

fn normalize_gate_token(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '"')
        .collect::<String>()
        .to_ascii_lowercase()
}

/// Hard recursion depth cap for `#[cfg(...)]` parsing and OS-gate evaluation,
/// preventing stack overflow (`0xC00000FD`) on adversarially nested `all(...)`/`not(...)`.
pub const MAX_CFG_DEPTH: usize = 64;

#[derive(Clone, Copy)]
struct TargetOsCtx<'a> {
    os: &'a str,
    win: bool,
    unix: bool,
}

/// Evaluates whether an item carrying `gates` is active for `target_os`
/// (`windows`, `unix`, `linux`, `macos`, `freebsd`, etc.). Portable items (empty gates)
/// always match every OS.
pub fn cfg_gates_match_target_os(gates: &[String], target_os: &str) -> bool {
    let os = target_os.trim().to_ascii_lowercase();
    let ctx = TargetOsCtx {
        os: &os,
        win: os == "windows",
        unix: matches!(
            os.as_str(),
            "unix" | "linux" | "macos" | "freebsd" | "netbsd" | "openbsd" | "ios" | "android"
        ),
    };
    gates
        .iter()
        .all(|raw| single_gate_allows_os(&normalize_gate_token(raw), ctx, 0))
}

fn single_gate_allows_os(g: &str, ctx: TargetOsCtx<'_>, depth: usize) -> bool {
    if depth >= MAX_CFG_DEPTH {
        return true;
    }
    if let Some(inner) = g.strip_prefix("not(").and_then(|s| s.strip_suffix(')')) {
        return !single_gate_strictly_matches_os(inner, ctx, depth + 1);
    }
    if let Some(inner) = g.strip_prefix("any(").and_then(|s| s.strip_suffix(')')) {
        return split_top_level_csv(inner)
            .iter()
            .any(|p| single_gate_allows_os(&normalize_gate_token(p), ctx, depth + 1));
    }
    if matches!(g, "windows" | "target_family=windows" | "target_os=windows") {
        return ctx.win;
    }
    if matches!(g, "unix" | "target_family=unix") {
        return ctx.unix;
    }
    if let Some(want_os) = g.strip_prefix("target_os=") {
        return if ctx.os == "unix" {
            want_os != "windows"
        } else {
            want_os == ctx.os
        };
    }
    true
}

fn single_gate_strictly_matches_os(g: &str, ctx: TargetOsCtx<'_>, depth: usize) -> bool {
    if depth >= MAX_CFG_DEPTH {
        return false;
    }
    if let Some(inner) = g.strip_prefix("any(").and_then(|s| s.strip_suffix(')')) {
        return split_top_level_csv(inner)
            .iter()
            .any(|p| single_gate_strictly_matches_os(&normalize_gate_token(p), ctx, depth + 1));
    }
    if let Some(inner) = g.strip_prefix("all(").and_then(|s| s.strip_suffix(')')) {
        let parts = split_top_level_csv(inner);
        return !parts.is_empty()
            && parts.iter().all(|p| {
                single_gate_strictly_matches_os(&normalize_gate_token(p), ctx, depth + 1)
            });
    }
    if matches!(g, "windows" | "target_family=windows" | "target_os=windows") {
        return ctx.win;
    }
    if matches!(g, "unix" | "target_family=unix") {
        return ctx.unix;
    }
    g.strip_prefix("target_os=").is_some_and(|w| w == ctx.os)
}

pub use crate::rust_lexer::{
    bracket_delta, mask_rust_comments, mask_rust_source, strip_leading_rust_attrs,
};

/// Parses one or more leading Rust attributes (`#[...]` or `#![...]`) extracted from
/// comment-masked source, stopping at the first non-attribute token so item bodies or
/// trailing comments can never inject spurious `cfg_test`/`cfg_gates`.
pub fn parse_rust_attribute_block(
    raw_attr: &str,
    outer: &mut RustCfgAttrs,
    inner: &mut RustCfgAttrs,
) {
    let bytes = raw_attr.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    while i < len {
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len || bytes[i] != b'#' {
            break;
        }
        let (is_inner, open_bracket) = if i + 1 < len && bytes[i + 1] == b'[' {
            (false, i + 1)
        } else if i + 2 < len && bytes[i + 1] == b'!' && bytes[i + 2] == b'[' {
            (true, i + 2)
        } else {
            break;
        };
        let mut depth = 0usize;
        let mut j = open_bracket;
        let mut in_str = false;
        while j < len {
            let c = bytes[j];
            if in_str {
                if c == b'\\' && j + 1 < len {
                    j += 2;
                    continue;
                }
                if c == b'"' {
                    in_str = false;
                }
            } else if c == b'"' {
                in_str = true;
            } else if c == b'[' {
                depth += 1;
            } else if c == b']' {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    break;
                }
            }
            j += 1;
        }
        if j < len && bytes[j] == b']' {
            let body = raw_attr[open_bracket + 1..j].trim();
            let target = if is_inner { &mut *inner } else { &mut *outer };
            parse_single_attr_body(body, target);
            i = j + 1;
        } else {
            break;
        }
    }
}

fn parse_single_attr_body(body: &str, out: &mut RustCfgAttrs) {
    let trimmed = body.trim();
    if trimmed == "test" || trimmed.ends_with("::test") {
        out.cfg_test = true;
        return;
    }
    if let Some(inner) = strip_call(trimmed, "cfg") {
        parse_cfg_predicate(inner, out, false, 0);
        return;
    }
    if let Some(inner) = strip_call(trimmed, "cfg_attr") {
        let parts = split_top_level_csv(inner);
        if let Some(cond) = parts.first() {
            parse_cfg_predicate(cond, out, false, 0);
        }
        for attr in parts.iter().skip(1) {
            if attr.trim() == "test" || attr.trim().ends_with("::test") {
                out.cfg_test = true;
            }
        }
    }
}

fn strip_call<'a>(s: &'a str, name: &str) -> Option<&'a str> {
    let rest = s.strip_prefix(name)?.trim_start();
    let inner = rest.strip_prefix('(')?.strip_suffix(')')?;
    Some(inner.trim())
}

fn insert_gate(out: &mut RustCfgAttrs, expr: String, negated: bool) {
    if !expr.is_empty() && expr.len() <= 4096 {
        out.gates.insert(if negated {
            format!("not({expr})")
        } else {
            expr
        });
    }
}

fn parse_cfg_predicate(pred: &str, out: &mut RustCfgAttrs, negated: bool, depth: usize) {
    let p = pred.trim();
    if depth >= MAX_CFG_DEPTH || p.is_empty() {
        return;
    }
    if let Some(inner) = strip_call(p, "all") {
        if negated {
            insert_gate(out, format!("all({})", compact_cfg(inner)), true);
        } else {
            for part in split_top_level_csv(inner) {
                parse_cfg_predicate(&part, out, false, depth + 1);
            }
        }
        return;
    }
    if let Some(inner) = strip_call(p, "not") {
        parse_cfg_predicate(inner, out, !negated, depth + 1);
        return;
    }
    if let Some(inner) = strip_call(p, "any") {
        let parts: Vec<String> = split_top_level_csv(inner)
            .into_iter()
            .map(|x| compact_cfg(&x))
            .filter(|x| !x.is_empty())
            .collect();
        if !parts.is_empty() {
            insert_gate(out, format!("any({})", parts.join(",")), negated);
        }
        return;
    }
    let clean = compact_cfg(p);
    if clean == "test" && !negated {
        out.cfg_test = true;
    } else {
        insert_gate(out, clean, negated);
    }
}

fn compact_cfg(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_whitespace() || ch == '"' {
            continue;
        }
        out.push(ch.to_ascii_lowercase());
    }
    out
}

fn split_top_level_csv(s: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut in_str = false;
    let mut start = 0usize;
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_str = false;
            }
        } else if b == b'"' {
            in_str = true;
        } else if b == b'(' || b == b'[' {
            depth += 1;
        } else if b == b')' || b == b']' {
            depth = depth.saturating_sub(1);
        } else if b == b',' && depth == 0 {
            let seg = s[start..i].trim();
            if !seg.is_empty() {
                parts.push(seg.to_string());
            }
            start = i + 1;
        }
        i += 1;
    }
    let tail = s[start..].trim();
    if !tail.is_empty() {
        parts.push(tail.to_string());
    }
    parts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cfg_test_and_platform_gates_and_filters_by_target_os() {
        let mut outer = RustCfgAttrs::default();
        let mut inner = RustCfgAttrs::default();
        parse_rust_attribute_block(
            r#"#[cfg(all(test, not(windows)))] #[cfg(target_os = "linux")]"#,
            &mut outer,
            &mut inner,
        );
        assert!(outer.cfg_test);
        assert!(outer.gates.contains("not(windows)"));
        assert!(outer.gates.contains("target_os=linux"));
        assert!(inner.is_empty());

        let gates: Vec<String> = outer.gates.iter().cloned().collect();
        assert!(!cfg_gates_match_target_os(&gates, "windows"));
        assert!(cfg_gates_match_target_os(&gates, "linux"));
        assert!(!cfg_gates_match_target_os(&gates, "macos"));
    }

    fn test_node(id: u32, label: &str) -> AtlasNode {
        AtlasNode {
            id,
            canonical_id: format!("rust::{label}"),
            label: label.to_string(),
            kind: crate::types::NodeKind::Function,
            language: "rust".to_string(),
            source_file: "src/lib.rs".to_string(),
            source_line: 1,
            repo: String::new(),
            community: None,
            centrality: 0.0,
            is_god_node: false,
            confidence: crate::types::Confidence::Extracted,
            rationale: None,
            metadata: BTreeMap::new(),
        }
    }

    #[test]
    fn node_cfg_gates_preserves_compound_any_and_not_all_gates() {
        let mut outer = RustCfgAttrs::default();
        let mut inner = RustCfgAttrs::default();
        parse_rust_attribute_block(
            r#"#[cfg(any(target_os = "linux", target_os = "macos"))]"#,
            &mut outer,
            &mut inner,
        );
        let mut node = test_node(1, "unix_pair");
        outer.apply_to_metadata(&mut node.metadata);
        let gates = node_cfg_gates(&node);
        assert_eq!(gates, vec!["any(target_os=linux,target_os=macos)"]);
        assert!(cfg_gates_match_target_os(&gates, "linux"));
        assert!(cfg_gates_match_target_os(&gates, "macos"));
        assert!(!cfg_gates_match_target_os(&gates, "windows"));

        let mut neg_outer = RustCfgAttrs::default();
        parse_rust_attribute_block(
            r#"#[cfg(not(all(unix, target_os = "linux")))]"#,
            &mut neg_outer,
            &mut inner,
        );
        let mut neg_node = test_node(2, "not_linux");
        neg_outer.apply_to_metadata(&mut neg_node.metadata);
        let neg_gates = node_cfg_gates(&neg_node);
        assert_eq!(neg_gates, vec!["not(all(unix,target_os=linux))"]);
        assert!(!cfg_gates_match_target_os(&neg_gates, "linux"));
        assert!(cfg_gates_match_target_os(&neg_gates, "macos"));
        assert!(cfg_gates_match_target_os(&neg_gates, "windows"));
    }
}
