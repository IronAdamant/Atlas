//! Pluggable `Extractor` trait and pure-`std` Tier-1 code lexers/extractors covering
//! all 12 programming languages (Rust, Python, TypeScript/JavaScript/TSX + Vue/Svelte/Astro,
//! Go, Java, C/C++, C#, Swift, Kotlin, Ruby, PHP, Bash/Shell), plus universal inline
//! Rationale comment extraction (`NOTE:`/`WHY:`/`RATIONALE:`) and `ADR-NNNN`/`RFC-NNNN`
//! citation linking.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::types::{Confidence, ExtractedUnit, NodeKind, RawEdge, RawNode};
use crate::velum::crypto::sha256_hex;
use crate::velum::privacy::{redact, PrivacyMode};

/// Pluggable extraction interface implemented by code, COBOL, structured, and multimodal extractors.
pub trait Extractor: Send + Sync {
    fn name(&self) -> &'static str;
    fn supports(&self, language: &str, rel_path: &str) -> bool;
    fn extract(&self, rel_path: &str, language: &str, content: &str) -> ExtractedUnit;
}

/// Pure-`std` Tier-1 extractor supporting all 12 core programming languages (+ SFC scripts).
pub struct CodeExtractor;

impl Extractor for CodeExtractor {
    fn name(&self) -> &'static str {
        "code_tier1"
    }

    fn supports(&self, language: &str, _rel_path: &str) -> bool {
        matches!(
            language,
            "rust"
                | "python"
                | "typescript"
                | "javascript"
                | "vue"
                | "svelte"
                | "astro"
                | "go"
                | "java"
                | "c"
                | "cpp"
                | "csharp"
                | "swift"
                | "kotlin"
                | "ruby"
                | "php"
                | "bash"
        )
    }

    fn extract(&self, rel_path: &str, language: &str, content: &str) -> ExtractedUnit {
        extract_code_file(rel_path, language, content)
    }
}

/// Top-level Tier-1 code extractor entry point.
pub fn extract_code_file(rel_path: &str, language: &str, content: &str) -> ExtractedUnit {
    let norm_path = rel_path.replace('\\', "/");
    let sha = sha256_hex(content.as_bytes());
    let file_id = format!("file::{norm_path}");

    let mut ctx = ExtractCtx {
        rel_path: norm_path.clone(),
        language: language.to_string(),
        file_id: file_id.clone(),
        nodes: vec![RawNode {
            canonical_id: file_id,
            label: norm_path.clone(),
            kind: NodeKind::File,
            language: language.to_string(),
            source_file: norm_path.clone(),
            source_line: 1,
            confidence: Confidence::Extracted,
            rationale: None,
            metadata: BTreeMap::new(),
        }],
        edges: Vec::new(),
        unresolved_calls: Vec::new(),
        seen_nodes: HashSet::new(),
        local_defs: HashMap::new(),
        local_methods: HashMap::new(),
        fn_spans: Vec::new(),
    };
    ctx.seen_nodes.insert(ctx.file_id.clone());

    match language {
        "rust" => extract_rust(&mut ctx, content),
        "python" => extract_python(&mut ctx, content),
        "typescript" | "javascript" => extract_ts_js(&mut ctx, content),
        "vue" | "svelte" => {
            let script = extract_sfc_scripts(content);
            extract_ts_js(&mut ctx, &script);
        }
        "astro" => {
            let script = extract_astro_scripts(content);
            extract_ts_js(&mut ctx, &script);
        }
        "go" => extract_go(&mut ctx, content),
        "java" => extract_java(&mut ctx, content),
        "c" | "cpp" => extract_c_cpp(&mut ctx, content),
        "csharp" => extract_csharp(&mut ctx, content),
        "swift" => extract_swift(&mut ctx, content),
        "kotlin" => extract_kotlin(&mut ctx, content),
        "ruby" => extract_ruby(&mut ctx, content),
        "php" => extract_php(&mut ctx, content),
        "bash" => extract_bash(&mut ctx, content),
        _ => {}
    }

    // Universal passes across all languages:
    // 1. Inline rationale comments (`NOTE:`, `WHY:`, `RATIONALE:`) + `ADR-NNNN`/`RFC-NNNN` citations
    extract_rationale_and_adrs(
        &ctx.rel_path,
        &ctx.language,
        content,
        &mut ctx.nodes,
        &mut ctx.edges,
    );
    // 2. Embedded SQL / ORM table references for cross-modal SQL <-> Code linking in `resolve.rs`
    extract_inline_sql_table_refs(
        &ctx.rel_path,
        &ctx.language,
        content,
        &ctx.nodes,
        &ctx.fn_spans,
        &mut ctx.unresolved_calls,
    );

    ExtractedUnit {
        source_file: norm_path,
        content_sha256: sha,
        language: language.to_string(),
        tier: "line_heuristics".to_string(),
        nodes: ctx.nodes,
        edges: ctx.edges,
        hyperedges: Vec::new(),
        unresolved_calls: ctx.unresolved_calls,
    }
}

struct ExtractCtx {
    rel_path: String,
    language: String,
    file_id: String,
    nodes: Vec<RawNode>,
    edges: Vec<RawEdge>,
    unresolved_calls: Vec<(String, String, String)>,
    seen_nodes: HashSet<String>,
    /// Top-level / non-method definitions in this file (`name -> canonical_id`).
    local_defs: HashMap<String, String>,
    /// Methods defined in this file keyed by `(owner_name, method_name) -> canonical_id`.
    local_methods: HashMap<(String, String), String>,
    fn_spans: Vec<(u32, u32, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CallExpr {
    Bare(String),
    Path(Vec<String>),
    Method {
        receiver: Option<String>,
        name: String,
    },
    Macro(String),
}

impl ExtractCtx {
    fn add_symbol(
        &mut self,
        name: &str,
        kind: NodeKind,
        line: u32,
        parent: Option<&str>,
        metadata: BTreeMap<String, String>,
    ) -> String {
        let canonical = if let Some(p) = parent {
            format!("{}::{}::{}::{}", self.language, self.rel_path, p, name)
        } else {
            format!("{}::{}::{}", self.language, self.rel_path, name)
        };
        if self.seen_nodes.insert(canonical.clone()) {
            let is_method = kind == NodeKind::Method;
            self.nodes.push(RawNode {
                canonical_id: canonical.clone(),
                label: name.to_string(),
                kind,
                language: self.language.clone(),
                source_file: self.rel_path.clone(),
                source_line: line.max(1),
                confidence: Confidence::Extracted,
                rationale: None,
                metadata,
            });
            if is_method {
                if let Some(p) = parent {
                    self.local_methods
                        .entry((p.to_string(), name.to_string()))
                        .or_insert_with(|| canonical.clone());
                }
            } else {
                self.local_defs
                    .entry(name.to_string())
                    .or_insert_with(|| canonical.clone());
            }
            let container = parent
                .and_then(|p| self.local_defs.get(p).cloned())
                .unwrap_or_else(|| self.file_id.clone());
            self.add_edge(
                &container,
                &canonical,
                "defines",
                Confidence::Extracted,
                line,
                "",
            );
        }
        canonical
    }

    fn add_edge(
        &mut self,
        src: &str,
        tgt: &str,
        relation: &str,
        confidence: Confidence,
        line: u32,
        context: &str,
    ) {
        if src == tgt {
            return;
        }
        self.edges.push(RawEdge {
            src_canonical: src.to_string(),
            tgt_canonical: tgt.to_string(),
            relation: relation.to_string(),
            confidence,
            confidence_score: confidence.default_score(),
            weight: 1.0,
            context: context.to_string(),
            source_file: self.rel_path.clone(),
            source_location: format!("{}:{}", self.rel_path, line.max(1)),
            metadata: BTreeMap::new(),
        });
    }

    fn record_import(&mut self, target: &str) {
        let clean = target.trim().trim_matches(['"', '\'', '<', '>', ';']);
        if !clean.is_empty() {
            self.unresolved_calls.push((
                self.file_id.clone(),
                clean.to_string(),
                "imports".to_string(),
            ));
        }
    }

    fn record_call(&mut self, caller: &str, callee: &str, line: u32) {
        if callee.is_empty() || is_noise_callee(callee) {
            return;
        }
        if let Some(local_tgt) = self.local_defs.get(callee).cloned() {
            if local_tgt != caller {
                self.add_edge(
                    caller,
                    &local_tgt,
                    "calls",
                    Confidence::Extracted,
                    line,
                    "same-file call",
                );
            }
        } else {
            self.unresolved_calls.push((
                caller.to_string(),
                callee.to_string(),
                "calls".to_string(),
            ));
        }
    }

    fn record_call_expr(
        &mut self,
        caller: &str,
        expr: CallExpr,
        line: u32,
        current_owner: Option<&str>,
        var_types: &HashMap<String, String>,
        field_types: &HashMap<(String, String), String>,
    ) {
        match expr {
            CallExpr::Macro(name) => {
                // Macros are never resolved as function call edges; count them as unresolved.
                self.unresolved_calls.push((
                    caller.to_string(),
                    format!("macro:{name}"),
                    "calls".to_string(),
                ));
            }
            CallExpr::Path(mut segs) => {
                if segs.len() < 2 {
                    return;
                }
                if segs[0] == "Self" {
                    if let Some(owner) = current_owner {
                        segs[0] = owner.to_string();
                    }
                }
                let callee = segs.last().cloned().unwrap_or_default();
                if callee.is_empty() {
                    return;
                }
                if segs.len() == 2 {
                    if segs[0] == "self" {
                        if let Some(local_tgt) = self.local_defs.get(&callee).cloned() {
                            if local_tgt != caller {
                                self.add_edge(
                                    caller,
                                    &local_tgt,
                                    "calls",
                                    Confidence::Extracted,
                                    line,
                                    "same-file self path call",
                                );
                            }
                            return;
                        }
                    }
                    if let Some(local_m) = self
                        .local_methods
                        .get(&(segs[0].clone(), callee.clone()))
                        .cloned()
                    {
                        if local_m != caller {
                            self.add_edge(
                                caller,
                                &local_m,
                                "calls",
                                Confidence::Extracted,
                                line,
                                "same-file associated call",
                            );
                        }
                        return;
                    }
                }
                self.unresolved_calls.push((
                    caller.to_string(),
                    format!("path:{}", segs.join("::")),
                    "calls".to_string(),
                ));
            }
            CallExpr::Method { receiver, name } => {
                if name.is_empty() {
                    return;
                }
                let resolved_ty: Option<String> = match receiver.as_deref() {
                    Some("self" | "this") => current_owner.map(str::to_string),
                    Some(r) if r.starts_with("self.") || r.starts_with("this.") => {
                        let field = r.split_once('.').map(|(_, f)| f).unwrap_or("");
                        current_owner.and_then(|owner| {
                            field_types
                                .get(&(owner.to_string(), field.to_string()))
                                .cloned()
                        })
                    }
                    Some(r) => var_types.get(r).cloned(),
                    None => None,
                };

                if let Some(ty) = resolved_ty {
                    if let Some(local_m) = self.local_methods.get(&(ty.clone(), name.clone())).cloned()
                    {
                        if local_m != caller {
                            self.add_edge(
                                caller,
                                &local_m,
                                "calls",
                                Confidence::Extracted,
                                line,
                                "same-file typed method call",
                            );
                        }
                        return;
                    }
                    self.unresolved_calls.push((
                        caller.to_string(),
                        format!("method:{ty}::{name}"),
                        "calls".to_string(),
                    ));
                    return;
                }

                // Unknown receiver type:
                // In Rust/C/C++, `.` / `->` is strictly member access (never a module path),
                // so an unknown receiver is never matched by bare name.
                if matches!(self.language.as_str(), "rust" | "c" | "cpp") {
                    self.unresolved_calls.push((
                        caller.to_string(),
                        format!("method:?::{name}"),
                        "calls".to_string(),
                    ));
                } else if let Some(recv) = receiver {
                    // In Python/TS/JS/Go/Java/C#/Swift/Kotlin/Ruby/PHP, `recv.name(` may be a
                    // module or static class call (`auth.verify()` or `AuthService.verify()`).
                    if !recv.contains('.') {
                        if let Some(local_m) =
                            self.local_methods.get(&(recv.clone(), name.clone())).cloned()
                        {
                            if local_m != caller {
                                self.add_edge(
                                    caller,
                                    &local_m,
                                    "calls",
                                    Confidence::Extracted,
                                    line,
                                    "same-file static method call",
                                );
                            }
                            return;
                        }
                        self.unresolved_calls.push((
                            caller.to_string(),
                            format!("member:{recv}.{name}"),
                            "calls".to_string(),
                        ));
                    } else {
                        self.unresolved_calls.push((
                            caller.to_string(),
                            format!("method:?::{name}"),
                            "calls".to_string(),
                        ));
                    }
                } else {
                    self.unresolved_calls.push((
                        caller.to_string(),
                        format!("method:?::{name}"),
                        "calls".to_string(),
                    ));
                }
            }
            CallExpr::Bare(name) => {
                if name.is_empty() || is_noise_callee(&name) {
                    return;
                }
                if let Some(local_tgt) = self.local_defs.get(&name).cloned() {
                    if local_tgt != caller {
                        self.add_edge(
                            caller,
                            &local_tgt,
                            "calls",
                            Confidence::Extracted,
                            line,
                            "same-file call",
                        );
                    }
                    return;
                }
                // In OOP languages, bare `foo()` inside a class/struct may call `this.foo()`.
                if !matches!(self.language.as_str(), "rust" | "python" | "go" | "c") {
                    if let Some(owner) = current_owner {
                        if let Some(local_m) = self
                            .local_methods
                            .get(&(owner.to_string(), name.clone()))
                            .cloned()
                        {
                            if local_m != caller {
                                self.add_edge(
                                    caller,
                                    &local_m,
                                    "calls",
                                    Confidence::Extracted,
                                    line,
                                    "same-class method call",
                                );
                            }
                            return;
                        }
                    }
                }
                self.unresolved_calls
                    .push((caller.to_string(), name, "calls".to_string()));
            }
        }
    }

    fn record_line_calls(
        &mut self,
        caller: &str,
        masked_line: &str,
        line: u32,
        current_owner: Option<&str>,
        var_types: &HashMap<String, String>,
        field_types: &HashMap<(String, String), String>,
    ) {
        for expr in scan_calls_in_line(masked_line) {
            self.record_call_expr(caller, expr, line, current_owner, var_types, field_types);
        }
    }

    fn record_line_calls_default(&mut self, caller: &str, masked_line: &str, line: u32) {
        let empty_vars = HashMap::new();
        let empty_fields = HashMap::new();
        self.record_line_calls(caller, masked_line, line, None, &empty_vars, &empty_fields);
    }

    fn record_unresolved_rel(&mut self, src: &str, target_name: &str, relation: &str) {
        let clean = target_name.trim();
        if !clean.is_empty() {
            self.unresolved_calls
                .push((src.to_string(), clean.to_string(), relation.to_string()));
        }
    }

    fn append_node_meta_csv(&mut self, canonical_id: &str, key: &str, value: &str) {
        if value.is_empty() {
            return;
        }
        if let Some(node) = self
            .nodes
            .iter_mut()
            .find(|n| n.canonical_id == canonical_id)
        {
            let entry = node.metadata.entry(key.to_string()).or_default();
            if entry.is_empty() {
                entry.push_str(value);
            } else if !entry.split(',').any(|existing| existing == value) {
                entry.push(',');
                entry.push_str(value);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Comment & String Masking (Line-Preserving Lexer Helper)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum CommentStyle {
    Rust,   // //, nested /* ... */, multi-line "..." and r#"..."# raw strings
    CStyle, // // and /* ... */, backtick and """...""" multi-line strings
    Hash,   // #, """...""" and '''...''' multi-line strings
}

fn comment_style_for_lang(language: &str) -> CommentStyle {
    match language {
        "rust" => CommentStyle::Rust,
        "python" | "ruby" | "bash" => CommentStyle::Hash,
        _ => CommentStyle::CStyle,
    }
}

/// Checks whether `bytes[i..]` begins a Rust raw string (`r"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`).
/// Returns `Some((prefix_len_incl_quote, hash_count))` when matched.
fn match_rust_raw_string_start(bytes: &[u8], i: usize) -> Option<(usize, usize)> {
    if i > 0 && is_ident_cont(bytes[i - 1]) {
        return None;
    }
    let len = bytes.len();
    let r_pos = if bytes[i] == b'r' {
        i
    } else if (bytes[i] == b'b' || bytes[i] == b'c') && i + 1 < len && bytes[i + 1] == b'r' {
        i + 1
    } else {
        return None;
    };
    let mut j = r_pos + 1;
    let mut hashes = 0usize;
    while j < len && bytes[j] == b'#' {
        hashes += 1;
        j += 1;
    }
    if j < len && bytes[j] == b'"' {
        Some((j - i + 1, hashes))
    } else {
        None
    }
}

/// Replaces comment bodies and string literal interiors with spaces while preserving
/// exact line counts and outer delimiters so structural scanning never hits false positives.
fn mask_lines(content: &str, style: CommentStyle) -> Vec<String> {
    let bytes = content.as_bytes();
    let len = bytes.len();
    let mut out = Vec::with_capacity(len);
    let mut i = 0usize;
    let mut block_comment_depth: usize = 0;
    let mut in_string: Option<u8> = None;
    let mut triple_quote: Option<u8> = None;
    let mut rust_raw_hashes: Option<usize> = None;

    while i < len {
        let b = bytes[i];
        if b == b'\n' {
            out.push(b'\n');
            if rust_raw_hashes.is_none() && triple_quote.is_none() {
                match style {
                    CommentStyle::Rust => {
                        // Rust regular double-quoted strings may span lines; only char literals end at newline.
                        if in_string == Some(b'\'') {
                            in_string = None;
                        }
                    }
                    CommentStyle::CStyle => {
                        // Single-line strings reset on newline unless escaped line continuation or backtick template.
                        if in_string == Some(b'"') || in_string == Some(b'\'') {
                            let prev_backslash =
                                (i >= 1 && bytes[i - 1] == b'\\')
                                    || (i >= 2 && bytes[i - 1] == b'\r' && bytes[i - 2] == b'\\');
                            if !prev_backslash {
                                in_string = None;
                            }
                        }
                    }
                    CommentStyle::Hash => {
                        let prev_backslash =
                            (i >= 1 && bytes[i - 1] == b'\\')
                                || (i >= 2 && bytes[i - 1] == b'\r' && bytes[i - 2] == b'\\');
                        if !prev_backslash {
                            in_string = None;
                        }
                    }
                }
            }
            i += 1;
            continue;
        }

        if block_comment_depth > 0 {
            if style == CommentStyle::Rust && b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                out.push(b' ');
                out.push(b' ');
                block_comment_depth += 1;
                i += 2;
            } else if b == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                out.push(b' ');
                out.push(b' ');
                block_comment_depth -= 1;
                i += 2;
            } else {
                out.push(b' ');
                i += 1;
            }
            continue;
        }

        if let Some(hashes) = rust_raw_hashes {
            if b == b'"'
                && i + hashes < len
                && bytes[i + 1..=i + hashes].iter().all(|&c| c == b'#')
            {
                out.push(b'"');
                for _ in 0..hashes {
                    out.push(b' ');
                }
                rust_raw_hashes = None;
                i += 1 + hashes;
            } else {
                out.push(b' ');
                i += 1;
            }
            continue;
        }

        if let Some(q) = triple_quote {
            if b == q && i + 2 < len && bytes[i + 1] == q && bytes[i + 2] == q {
                out.extend_from_slice(b"   ");
                triple_quote = None;
                i += 3;
            } else {
                out.push(b' ');
                i += 1;
            }
            continue;
        }

        if let Some(q) = in_string {
            if b == b'\\' && i + 1 < len && bytes[i + 1] != b'\n' {
                out.push(b' ');
                out.push(b' ');
                i += 2;
                continue;
            }
            if b == q {
                out.push(b);
                in_string = None;
            } else {
                out.push(b' ');
            }
            i += 1;
            continue;
        }

        match style {
            CommentStyle::Rust | CommentStyle::CStyle => {
                if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
                    while i < len && bytes[i] != b'\n' {
                        out.push(b' ');
                        i += 1;
                    }
                    continue;
                }
                if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                    out.push(b' ');
                    out.push(b' ');
                    block_comment_depth = 1;
                    i += 2;
                    continue;
                }
                if style == CommentStyle::Rust {
                    if let Some((plen, hashes)) = match_rust_raw_string_start(bytes, i) {
                        for _ in 0..(plen - 1) {
                            out.push(b' ');
                        }
                        out.push(b'"');
                        rust_raw_hashes = Some(hashes);
                        i += plen;
                        continue;
                    }
                }
                if style == CommentStyle::CStyle
                    && b == b'"'
                    && i + 2 < len
                    && bytes[i + 1] == b'"'
                    && bytes[i + 2] == b'"'
                {
                    out.extend_from_slice(b"   ");
                    triple_quote = Some(b'"');
                    i += 3;
                    continue;
                }
                if b == b'"' || (style == CommentStyle::CStyle && b == b'`') {
                    out.push(b);
                    in_string = Some(b);
                    i += 1;
                    continue;
                }
                if b == b'\'' {
                    // Distinguish char literals ('a', '\n') from Rust lifetimes ('a, 'static).
                    let is_char_lit = (i + 2 < len && bytes[i + 2] == b'\'')
                        || (i + 3 < len && bytes[i + 1] == b'\\' && bytes[i + 3] == b'\'')
                        || (style == CommentStyle::CStyle && i + 1 < len && bytes[i + 1] != b'\n');
                    if style == CommentStyle::Rust {
                        let rust_char = (i + 2 < len && bytes[i + 2] == b'\'')
                            || (i + 3 < len && bytes[i + 1] == b'\\' && bytes[i + 3] == b'\'')
                            || (i + 1 < len
                                && bytes[i + 1] == b'\\'
                                && bytes[i + 2..].iter().take(10).any(|&c| c == b'\''));
                        if rust_char {
                            out.push(b);
                            in_string = Some(b'\'');
                        } else {
                            out.push(b);
                        }
                    } else if is_char_lit {
                        out.push(b);
                        in_string = Some(b'\'');
                    } else {
                        out.push(b);
                    }
                    i += 1;
                    continue;
                }
            }
            CommentStyle::Hash => {
                if b == b'#' {
                    while i < len && bytes[i] != b'\n' {
                        out.push(b' ');
                        i += 1;
                    }
                    continue;
                }
                if (b == b'"' || b == b'\'')
                    && i + 2 < len
                    && bytes[i + 1] == b
                    && bytes[i + 2] == b
                {
                    out.extend_from_slice(b"   ");
                    triple_quote = Some(b);
                    i += 3;
                    continue;
                }
                if b == b'"' || b == b'\'' {
                    out.push(b);
                    in_string = Some(b);
                    i += 1;
                    continue;
                }
            }
        }

        out.push(b);
        i += 1;
    }

    let masked = String::from_utf8_lossy(&out).into_owned();
    masked.split('\n').map(str::to_string).collect()
}

fn brace_delta(line: &str) -> i32 {
    let mut d = 0i32;
    for b in line.bytes() {
        if b == b'{' {
            d += 1;
        } else if b == b'}' {
            d -= 1;
        }
    }
    d
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_ident_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn read_ident(s: &str) -> Option<&str> {
    let trimmed = s.trim_start();
    let bytes = trimmed.as_bytes();
    if bytes.is_empty() || !is_ident_start(bytes[0]) {
        return None;
    }
    let mut end = 1;
    while end < bytes.len() && is_ident_cont(bytes[end]) {
        end += 1;
    }
    Some(&trimmed[..end])
}

/// Extracts the trailing identifier right before `end_idx` in `s`, if any.
fn read_ident_before(s: &str, end_idx: usize) -> Option<(usize, &str)> {
    let bytes = s.as_bytes();
    let mut e = end_idx;
    while e > 0 && matches!(bytes[e - 1], b' ' | b'\t') {
        e -= 1;
    }
    if e == 0 || !is_ident_cont(bytes[e - 1]) {
        return None;
    }
    let mut start = e - 1;
    while start > 0 && is_ident_cont(bytes[start - 1]) {
        start -= 1;
    }
    if !is_ident_start(bytes[start]) {
        return None;
    }
    Some((start, &s[start..e]))
}

/// Collects a `::`-qualified path ending at `callee` (whose start byte is `callee_start`).
/// Returns `None` if `callee` is not preceded by `::`.
fn collect_colon_path(line: &str, callee_start: usize, callee: &str) -> Option<Vec<String>> {
    let bytes = line.as_bytes();
    let mut pos = callee_start;
    while pos > 0 && matches!(bytes[pos - 1], b' ' | b'\t') {
        pos -= 1;
    }
    if pos < 2 || bytes[pos - 1] != b':' || bytes[pos - 2] != b':' {
        return None;
    }
    let mut rev_segs: Vec<String> = vec![callee.to_string()];
    while pos >= 2 && bytes[pos - 1] == b':' && bytes[pos - 2] == b':' {
        pos -= 2;
        while pos > 0 && matches!(bytes[pos - 1], b' ' | b'\t') {
            pos -= 1;
        }
        // Skip optional turbofish/generics `<...>` before `::` (e.g. `Vec::<T>::new`).
        if pos > 0 && bytes[pos - 1] == b'>' {
            let mut depth = 1usize;
            pos -= 1;
            while pos > 0 && depth > 0 {
                pos -= 1;
                if bytes[pos] == b'>' {
                    depth += 1;
                } else if bytes[pos] == b'<' {
                    depth -= 1;
                }
            }
            while pos > 0 && matches!(bytes[pos - 1], b' ' | b'\t') {
                pos -= 1;
            }
            if pos >= 2 && bytes[pos - 1] == b':' && bytes[pos - 2] == b':' {
                pos -= 2;
            }
        }
        if let Some((seg_start, seg)) = read_ident_before(line, pos) {
            rev_segs.push(seg.to_string());
            pos = seg_start;
            while pos > 0 && matches!(bytes[pos - 1], b' ' | b'\t') {
                pos -= 1;
            }
        } else {
            break;
        }
    }
    if rev_segs.len() < 2 {
        return None;
    }
    rev_segs.reverse();
    Some(rev_segs)
}

/// Checks if `callee_start` is preceded by `.` or `->` and returns `Some(receiver_opt)` when it is a method/member call.
fn parse_method_receiver(line: &str, callee_start: usize) -> Option<Option<String>> {
    let bytes = line.as_bytes();
    let mut pos = callee_start;
    while pos > 0 && matches!(bytes[pos - 1], b' ' | b'\t') {
        pos -= 1;
    }
    let op_start = if pos >= 1 && bytes[pos - 1] == b'.' {
        // Ignore range operators `..`
        if pos >= 2 && bytes[pos - 2] == b'.' {
            return None;
        }
        pos - 1
    } else if pos >= 2 && bytes[pos - 2] == b'-' && bytes[pos - 1] == b'>' {
        pos - 2
    } else {
        return None;
    };

    let mut before_op = op_start;
    while before_op > 0 && matches!(bytes[before_op - 1], b' ' | b'\t') {
        before_op -= 1;
    }
    // Simple identifier receiver (or `self.field` / `this.field`)
    if let Some((id_start, ident)) = read_ident_before(line, before_op) {
        let mut prev = id_start;
        while prev > 0 && matches!(bytes[prev - 1], b' ' | b'\t') {
            prev -= 1;
        }
        if prev >= 1 && bytes[prev - 1] == b'.' {
            if let Some((base_start, base)) = read_ident_before(line, prev - 1) {
                let before_base = line[..base_start].trim_end();
                let chained = before_base.ends_with('.')
                    || before_base.ends_with(')')
                    || before_base.ends_with(']');
                if !chained && matches!(base, "self" | "this") {
                    return Some(Some(format!("{base}.{ident}")));
                }
            }
            return Some(None);
        }
        if prev >= 2 && bytes[prev - 2] == b'-' && bytes[prev - 1] == b'>' {
            if let Some((base_start, base)) = read_ident_before(line, prev - 2) {
                let before_base = line[..base_start].trim_end();
                let chained = before_base.ends_with('.')
                    || before_base.ends_with('>')
                    || before_base.ends_with(')')
                    || before_base.ends_with(']');
                if !chained && matches!(base, "self" | "this") {
                    return Some(Some(format!("{base}.{ident}")));
                }
            }
            return Some(None);
        }
        if prev >= 1 && matches!(bytes[prev - 1], b')' | b']') {
            return Some(None);
        }
        return Some(Some(ident.to_string()));
    }
    Some(None)
}

/// Scans a masked code line for call expressions (`foo(`, `a::b::foo(`, `x.foo(`, `foo!(`),
/// skipping Rust attributes `#[...]` / `#![...]`.
fn scan_calls_in_line(masked_line: &str) -> Vec<CallExpr> {
    let bytes = masked_line.as_bytes();
    let len = bytes.len();
    let mut calls = Vec::new();
    let mut i = 0usize;
    while i < len {
        // Skip Rust attributes `#[...]` and `#![...]` so `#[cfg(test)]` or `#[derive(Debug)]`
        // are never mistaken for function calls.
        if bytes[i] == b'#' {
            let bracket_pos = if i + 1 < len && bytes[i + 1] == b'[' {
                Some(i + 1)
            } else if i + 2 < len && bytes[i + 1] == b'!' && bytes[i + 2] == b'[' {
                Some(i + 2)
            } else {
                None
            };
            if let Some(mut k) = bracket_pos {
                let mut depth = 0usize;
                while k < len {
                    if bytes[k] == b'[' {
                        depth += 1;
                    } else if bytes[k] == b']' {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            k += 1;
                            break;
                        }
                    }
                    k += 1;
                }
                i = k;
                continue;
            }
        }

        if is_ident_start(bytes[i]) {
            let start = i;
            i += 1;
            while i < len && is_ident_cont(bytes[i]) {
                i += 1;
            }
            let ident = &masked_line[start..i];
            let mut j = i;
            while j < len && matches!(bytes[j], b' ' | b'\t') {
                j += 1;
            }
            // Rust macro invocation: `ident!(`, `ident![`, `ident!{`
            if j < len && bytes[j] == b'!' {
                let mut k = j + 1;
                while k < len && matches!(bytes[k], b' ' | b'\t') {
                    k += 1;
                }
                if k < len && matches!(bytes[k], b'(' | b'[' | b'{') {
                    calls.push(CallExpr::Macro(ident.to_string()));
                }
                continue;
            }
            // Optional Rust turbofish `::<...>` before `(`
            if j + 2 < len && bytes[j] == b':' && bytes[j + 1] == b':' && bytes[j + 2] == b'<' {
                let mut k = j + 3;
                let mut depth = 1usize;
                while k < len && depth > 0 {
                    if bytes[k] == b'<' {
                        depth += 1;
                    } else if bytes[k] == b'>' {
                        depth -= 1;
                    }
                    k += 1;
                }
                while k < len && matches!(bytes[k], b' ' | b'\t') {
                    k += 1;
                }
                j = k;
            }
            if j < len && bytes[j] == b'(' {
                // Avoid definition lines like `fn foo(`, `def foo(`, `function foo(`, `func foo(`
                let before = masked_line[..start].trim_end();
                let prev_word = before
                    .rsplit(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .next()
                    .unwrap_or("");
                if matches!(
                    prev_word,
                    "fn" | "def"
                        | "function"
                        | "func"
                        | "fun"
                        | "class"
                        | "struct"
                        | "enum"
                        | "interface"
                        | "trait"
                        | "record"
                        | "type"
                        | "protocol"
                ) {
                    continue;
                }

                if let Some(segs) = collect_colon_path(masked_line, start, ident) {
                    calls.push(CallExpr::Path(segs));
                } else if let Some(recv) = parse_method_receiver(masked_line, start) {
                    calls.push(CallExpr::Method {
                        receiver: recv,
                        name: ident.to_string(),
                    });
                } else if !is_noise_callee(ident) {
                    calls.push(CallExpr::Bare(ident.to_string()));
                }
            }
        } else {
            i += 1;
        }
    }
    calls
}

fn is_noise_callee(name: &str) -> bool {
    matches!(
        name,
        "if" | "else"
            | "for"
            | "while"
            | "match"
            | "switch"
            | "catch"
            | "return"
            | "sizeof"
            | "typeof"
            | "new"
            | "await"
            | "yield"
            | "throw"
            | "assert"
            | "assert_eq"
            | "assert_ne"
            | "Some"
            | "None"
            | "Ok"
            | "Err"
            | "vec"
            | "format"
            | "println"
            | "eprintln"
            | "print"
            | "write"
            | "writeln"
            | "panic"
            | "todo"
            | "unimplemented"
            | "len"
            | "str"
            | "int"
            | "float"
            | "bool"
            | "list"
            | "dict"
            | "set"
            | "tuple"
            | "range"
            | "isinstance"
            | "hasattr"
            | "getattr"
            | "super"
            | "make"
            | "append"
            | "cap"
            | "delete"
            | "copy"
            | "close"
            | "console"
            | "require"
            | "import"
            | "from"
            | "where"
            | "when"
            | "guard"
            | "let"
            | "var"
            | "const"
            | "mut"
            | "pub"
            | "static"
            | "async"
            | "fn"
            | "def"
            | "func"
            | "fun"
            | "function"
            | "class"
            | "struct"
            | "enum"
            | "trait"
            | "impl"
            | "interface"
            | "package"
            | "namespace"
            | "using"
            | "include"
            | "define"
            | "echo"
            | "printf"
            | "exit"
            | "to_string"
            | "clone"
            | "unwrap"
            | "expect"
            | "push"
            | "pop"
            | "insert"
            | "get"
            | "iter"
            | "collect"
            | "map"
            | "filter"
            | "into"
    )
}

fn extract_quoted_string(line: &str) -> Option<String> {
    for q in ['"', '\''] {
        if let Some(s) = line.find(q) {
            if let Some(e) = line[s + 1..].find(q) {
                return Some(line[s + 1..s + 1 + e].to_string());
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// 1. Rust Extractor
// ---------------------------------------------------------------------------

/// Extracts the base concrete type identifier from a Rust type annotation such as
/// `&LedgerEngine`, `&'a mut Arc<LedgerEngine>`, `Option<Box<crate::db::Store>>`, or `Foo<T>`.
fn extract_rust_type_ident(raw_ty: &str) -> Option<String> {
    let mut s = raw_ty.trim();
    loop {
        if let Some(rest) = s.strip_prefix('&') {
            s = rest.trim_start();
            if s.starts_with('\'') {
                if let Some(sp) = s.find(|c: char| c.is_ascii_whitespace()) {
                    s = s[sp..].trim_start();
                } else {
                    return None;
                }
            }
            if let Some(rest) = s.strip_prefix("mut ") {
                s = rest.trim_start();
            }
            continue;
        }
        if let Some(rest) = s.strip_prefix("mut ") {
            s = rest.trim_start();
            continue;
        }
        if let Some(rest) = s.strip_prefix("dyn ") {
            s = rest.trim_start();
            continue;
        }
        if let Some(rest) = s.strip_prefix("impl ") {
            s = rest.trim_start();
            continue;
        }
        let unwrapped = [
            "Box<",
            "Arc<",
            "Rc<",
            "Option<",
            "Mutex<",
            "RwLock<",
            "RefCell<",
            "Cell<",
            "Pin<",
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
        .split(|c: char| matches!(c, ',' | ')' | ';' | '=' | '{'))
        .next()
        .unwrap_or(before_generic)
        .trim();
    let last_seg = before_delim.rsplit("::").next().unwrap_or(before_delim).trim();
    let ident = read_ident(last_seg)?;
    if ident.bytes().next().is_some_and(|b| b.is_ascii_uppercase()) {
        Some(ident.to_string())
    } else {
        None
    }
}

/// Parses Rust `param: Type` bindings from a function parameter list fragment.
fn collect_rust_param_types(
    fragment: &str,
    current_owner: Option<&str>,
    vars: &mut HashMap<String, String>,
) {
    let mut part = fragment;
    if let Some(idx) = part.find("->") {
        part = &part[..idx];
    }
    if let Some(idx) = part.find('{') {
        part = &part[..idx];
    }
    if let Some(idx) = part.find("where ") {
        part = &part[..idx];
    }
    if let Some(fn_pos) = part.find("fn ") {
        if let Some(open) = part[fn_pos..].find('(') {
            part = &part[fn_pos + open + 1..];
        }
    }
    let part = part.trim_end_matches(')').trim();
    let mut depth = 0i32;
    let mut start = 0usize;
    let bytes = part.as_bytes();
    let mut segments = Vec::new();
    for (idx, &b) in bytes.iter().enumerate() {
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
        let seg = seg.trim();
        let Some((lhs, rhs)) = seg.split_once(':') else {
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
        let Some(var_name) = read_ident(lhs_clean) else {
            continue;
        };
        if lhs_clean != var_name {
            continue;
        }
        let ty_str = rhs.trim();
        if ty_str == "Self" || ty_str == "&Self" || ty_str == "&mut Self" {
            if let Some(owner) = current_owner {
                vars.insert(var_name.to_string(), owner.to_string());
            }
        } else if let Some(ty) = extract_rust_type_ident(ty_str) {
            vars.insert(var_name.to_string(), ty);
        }
    }
}

/// Parses `let [mut] x: Type = ...` or `let [mut] x = Type::new(...)` / `Type { ... }`.
fn collect_rust_let_binding(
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
        if let Some(head) = rhs.split(|c: char| matches!(c, '(' | '{' | ';' | '.')).next() {
            let head = head.trim();
            if head.contains("::") {
                let segs: Vec<&str> = head
                    .split("::")
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect();
                if segs.len() >= 2 {
                    let cand = segs[segs.len() - 2];
                    let cand_clean = cand.split('<').next().unwrap_or(cand).trim();
                    if cand_clean == "Self" {
                        if let Some(owner) = current_owner {
                            vars.insert(var_name.to_string(), owner.to_string());
                        }
                    } else if let Some(id) = read_ident(cand_clean) {
                        if id.bytes().next().is_some_and(|b| b.is_ascii_uppercase()) {
                            vars.insert(var_name.to_string(), id.to_string());
                        }
                    }
                }
            } else if rhs.contains('{') {
                if let Some(id) = read_ident(head) {
                    if id == "Self" {
                        if let Some(owner) = current_owner {
                            vars.insert(var_name.to_string(), owner.to_string());
                        }
                    } else if id.bytes().next().is_some_and(|b| b.is_ascii_uppercase()) {
                        vars.insert(var_name.to_string(), id.to_string());
                    }
                }
            }
        }
    }
}

fn extract_rust(ctx: &mut ExtractCtx, content: &str) {
    let raw_lines: Vec<&str> = content.lines().collect();
    let masked = mask_lines(content, CommentStyle::Rust);
    let mut brace_depth: i32 = 0;

    // Active scope: (closing_depth, kind, owner_name, owner_canonical, impl_trait_opt)
    let mut scope_stack: Vec<(i32, &str, String, String, Option<String>)> = Vec::new();
    let mut pending_scope: Option<(i32, &str, String, String, Option<String>)> = None;
    // Active nested function stack: (closing_depth, start_line, canonical_id, var_types)
    let mut fn_stack: Vec<(i32, u32, String, HashMap<String, String>)> = Vec::new();
    let mut pending_fn: Option<(i32, u32, String, HashMap<String, String>)> = None;
    let mut pending_use: Option<String> = None;
    let mut field_types: HashMap<(String, String), String> = HashMap::new();
    let empty_vars: HashMap<String, String> = HashMap::new();

    for (idx, mline) in masked.iter().enumerate() {
        let line_no = (idx + 1) as u32;
        let trimmed = mline.trim();
        let raw_trimmed = raw_lines.get(idx).copied().unwrap_or("").trim();

        // Accumulate multi-line `use crate::foo::{\n  A,\n  B,\n};`
        if let Some(mut acc) = pending_use.take() {
            acc.push(' ');
            acc.push_str(raw_trimmed);
            if raw_trimmed.contains(';') {
                let clean = acc.trim_end_matches(';').trim();
                for item in expand_rust_use(clean) {
                    ctx.record_import(&item);
                }
            } else {
                pending_use = Some(acc);
            }
            brace_depth += brace_delta(mline);
            continue;
        }

        let current_owner: Option<String> = scope_stack
            .iter()
            .rev()
            .find(|(_, kind, _, _, _)| *kind == "impl" || *kind == "trait")
            .map(|(_, _, owner, _, _)| owner.clone());

        // Complete pending multi-line `trait` / `impl` / `mod` / `struct` header once `{` arrives.
        if let Some(ps) = pending_scope.as_ref() {
            if brace_depth == ps.0 {
                if trimmed.contains('{') {
                    let ps = pending_scope.take().unwrap();
                    if brace_delta(mline) > 0 {
                        scope_stack.push(ps);
                    }
                } else if trimmed.ends_with(';') {
                    pending_scope = None;
                }
            }
        }

        // Complete pending multi-line `fn` header once `{` or `;` arrives.
        let mut consumed_pending_fn_line = false;
        if let Some((open_d, _, _, _)) = pending_fn.as_ref() {
            if brace_depth == *open_d {
                if let Some(open_pos) = mline.find('{') {
                    let (od, start_line, fid, mut vars) = pending_fn.take().unwrap();
                    collect_rust_param_types(&mline[..open_pos], current_owner.as_deref(), &mut vars);
                    let after_brace = &mline[open_pos + 1..];
                    ctx.record_line_calls(
                        &fid,
                        after_brace,
                        line_no,
                        current_owner.as_deref(),
                        &vars,
                        &field_types,
                    );
                    if brace_delta(mline) > 0 {
                        fn_stack.push((od, start_line, fid, vars));
                    } else {
                        ctx.fn_spans.push((start_line, line_no, fid));
                    }
                    consumed_pending_fn_line = true;
                } else if trimmed.ends_with(';') {
                    pending_fn = None;
                    consumed_pending_fn_line = true;
                } else {
                    if let Some((_, _, _, ref mut vars)) = pending_fn {
                        collect_rust_param_types(mline, current_owner.as_deref(), vars);
                    }
                    consumed_pending_fn_line = true;
                }
            }
        }

        if !consumed_pending_fn_line {
            // Capture struct field types when inside a `struct` scope (`pub field: Type,`).
            if fn_stack.is_empty() {
                if let Some((_, "struct", sname, _, _)) = scope_stack.last() {
                    let clean_field = strip_rust_vis(trimmed);
                    if let Some((fname, fty)) = clean_field.split_once(':') {
                        if !fty.starts_with(':') {
                            let fname = fname.trim();
                            if let Some(fid_ident) = read_ident(fname) {
                                if fid_ident == fname {
                                    if let Some(ty) = extract_rust_type_ident(fty) {
                                        field_types.insert((sname.clone(), fname.to_string()), ty);
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // `mod foo;` / `pub mod foo {`
            if let Some(after_mod) = strip_rust_vis(trimmed).strip_prefix("mod ") {
                if let Some(name) = read_ident(after_mod) {
                    let id = ctx.add_symbol(name, NodeKind::Module, line_no, None, BTreeMap::new());
                    if trimmed.ends_with(';') {
                        ctx.record_import(name);
                    } else if trimmed.contains('{') {
                        if brace_delta(mline) > 0 {
                            scope_stack.push((brace_depth, "mod", name.to_string(), id, None));
                        }
                    } else {
                        pending_scope = Some((brace_depth, "mod", name.to_string(), id, None));
                    }
                }
            }

            // `use crate::foo::{Bar, Baz};` (single-line or multi-line)
            if let Some(after_use) = strip_rust_vis(raw_trimmed).strip_prefix("use ") {
                if raw_trimmed.contains(';') {
                    let clean = after_use.trim_end_matches(';').trim();
                    for item in expand_rust_use(clean) {
                        ctx.record_import(&item);
                    }
                } else {
                    pending_use = Some(after_use.to_string());
                }
            }

            let no_vis = strip_rust_vis(trimmed);

            // `struct Name`
            if let Some(rest) = no_vis.strip_prefix("struct ") {
                if let Some(name) = read_ident(rest) {
                    let sid =
                        ctx.add_symbol(name, NodeKind::Struct, line_no, None, BTreeMap::new());
                    if trimmed.contains('{') {
                        if brace_delta(mline) > 0 {
                            scope_stack.push((brace_depth, "struct", name.to_string(), sid, None));
                        }
                    } else if !trimmed.ends_with(';') && !trimmed.contains('(') {
                        pending_scope = Some((brace_depth, "struct", name.to_string(), sid, None));
                    }
                }
            } else if let Some(rest) = no_vis.strip_prefix("enum ") {
                if let Some(name) = read_ident(rest) {
                    ctx.add_symbol(name, NodeKind::Class, line_no, None, BTreeMap::new());
                }
            } else if let Some(rest) = no_vis.strip_prefix("trait ") {
                if let Some(name) = read_ident(rest) {
                    let id = ctx.add_symbol(name, NodeKind::Trait, line_no, None, BTreeMap::new());
                    if let Some(inline_body) = inline_brace_body(trimmed) {
                        for stmt in inline_body.split(';') {
                            if let Some(fn_name) = parse_rust_fn_name(strip_rust_vis(stmt.trim())) {
                                let mut meta = BTreeMap::new();
                                meta.insert("owner".to_string(), name.to_string());
                                meta.insert("trait_method".to_string(), "true".to_string());
                                ctx.add_symbol(
                                    fn_name,
                                    NodeKind::Method,
                                    line_no,
                                    Some(name),
                                    meta,
                                );
                                ctx.append_node_meta_csv(&id, "trait_methods", fn_name);
                            }
                        }
                    } else if trimmed.contains('{') {
                        if brace_delta(mline) > 0 {
                            scope_stack.push((brace_depth, "trait", name.to_string(), id, None));
                        }
                    } else if !trimmed.ends_with(';') {
                        pending_scope = Some((brace_depth, "trait", name.to_string(), id, None));
                    }
                }
            } else if let Some(rest) = no_vis
                .strip_prefix("impl ")
                .or_else(|| no_vis.strip_prefix("impl<").map(skip_generics_after_lt))
                .or_else(|| no_vis.strip_prefix("unsafe impl "))
            {
                let header = rest.split('{').next().unwrap_or(rest).trim();
                if let Some((trait_part, for_part)) = split_word(header, " for ") {
                    let trait_name = last_type_ident(trait_part);
                    let type_name = last_type_ident(for_part);
                    if !trait_name.is_empty() && !type_name.is_empty() {
                        let type_id = ctx.local_defs.get(&type_name).cloned().unwrap_or_else(|| {
                            ctx.add_symbol(
                                &type_name,
                                NodeKind::Struct,
                                line_no,
                                None,
                                BTreeMap::new(),
                            )
                        });
                        ctx.append_node_meta_csv(&type_id, "implements", &trait_name);
                        if let Some(trait_id) = ctx.local_defs.get(&trait_name).cloned() {
                            ctx.add_edge(
                                &type_id,
                                &trait_id,
                                "implements",
                                Confidence::Extracted,
                                line_no,
                                "rust impl Trait for Type",
                            );
                        } else {
                            ctx.record_unresolved_rel(&type_id, &trait_name, "implements");
                        }
                        if let Some(inline_body) = inline_brace_body(trimmed) {
                            for fn_name in scan_inline_rust_fns(inline_body) {
                                let mut meta = BTreeMap::new();
                                meta.insert("owner".to_string(), type_name.clone());
                                meta.insert("impl_for".to_string(), type_name.clone());
                                meta.insert("impl_trait".to_string(), trait_name.clone());
                                ctx.add_symbol(
                                    &fn_name,
                                    NodeKind::Method,
                                    line_no,
                                    Some(&type_name),
                                    meta,
                                );
                            }
                        } else if trimmed.contains('{') {
                            if brace_delta(mline) > 0 {
                                scope_stack.push((
                                    brace_depth,
                                    "impl",
                                    type_name,
                                    type_id,
                                    Some(trait_name),
                                ));
                            }
                        } else if !trimmed.ends_with(';') {
                            pending_scope = Some((
                                brace_depth,
                                "impl",
                                type_name,
                                type_id,
                                Some(trait_name),
                            ));
                        }
                    }
                } else {
                    let type_name = last_type_ident(header);
                    if !type_name.is_empty() {
                        let type_id = ctx
                            .local_defs
                            .get(&type_name)
                            .cloned()
                            .unwrap_or_else(|| format!("rust::{}::{}", ctx.rel_path, type_name));
                        if let Some(inline_body) = inline_brace_body(trimmed) {
                            for fn_name in scan_inline_rust_fns(inline_body) {
                                let mut meta = BTreeMap::new();
                                meta.insert("owner".to_string(), type_name.clone());
                                meta.insert("impl_for".to_string(), type_name.clone());
                                ctx.add_symbol(
                                    &fn_name,
                                    NodeKind::Method,
                                    line_no,
                                    Some(&type_name),
                                    meta,
                                );
                            }
                        } else if trimmed.contains('{') {
                            if brace_delta(mline) > 0 {
                                scope_stack.push((brace_depth, "impl", type_name, type_id, None));
                            }
                        } else if !trimmed.ends_with(';') {
                            pending_scope = Some((brace_depth, "impl", type_name, type_id, None));
                        }
                    }
                }
            } else if let Some(fn_name) = parse_rust_fn_name(no_vis) {
                let active = if fn_stack.is_empty() {
                    scope_stack.last().cloned()
                } else {
                    None
                };
                let fid = match active {
                    Some((_, "trait", owner, owner_id, _)) => {
                        let mut meta = BTreeMap::new();
                        meta.insert("owner".to_string(), owner.clone());
                        meta.insert("trait_method".to_string(), "true".to_string());
                        let mid =
                            ctx.add_symbol(fn_name, NodeKind::Method, line_no, Some(&owner), meta);
                        ctx.append_node_meta_csv(&owner_id, "trait_methods", fn_name);
                        mid
                    }
                    Some((_, "impl", owner, _owner_id, impl_trait)) => {
                        let mut meta = BTreeMap::new();
                        meta.insert("owner".to_string(), owner.clone());
                        meta.insert("impl_for".to_string(), owner.clone());
                        if let Some(tr) = impl_trait {
                            meta.insert("impl_trait".to_string(), tr);
                        }
                        ctx.add_symbol(fn_name, NodeKind::Method, line_no, Some(&owner), meta)
                    }
                    _ => {
                        ctx.add_symbol(fn_name, NodeKind::Function, line_no, None, BTreeMap::new())
                    }
                };
                let mut vars = HashMap::new();
                collect_rust_param_types(mline, current_owner.as_deref(), &mut vars);
                if let Some(open_pos) = mline.find('{') {
                    let after_brace = &mline[open_pos + 1..];
                    ctx.record_line_calls(
                        &fid,
                        after_brace,
                        line_no,
                        current_owner.as_deref(),
                        &vars,
                        &field_types,
                    );
                    if brace_delta(mline) > 0 {
                        fn_stack.push((brace_depth, line_no, fid, vars));
                    } else {
                        ctx.fn_spans.push((line_no, line_no, fid));
                    }
                } else if !trimmed.ends_with(';') {
                    pending_fn = Some((brace_depth, line_no, fid, vars));
                }
            } else {
                if let Some((_, _, _, ref mut vars)) = fn_stack.last_mut() {
                    collect_rust_let_binding(trimmed, current_owner.as_deref(), vars);
                }
                let caller = fn_stack
                    .last()
                    .map(|(_, _, id, _)| id.clone())
                    .unwrap_or_else(|| ctx.file_id.clone());
                let vars_ref = fn_stack
                    .last()
                    .map(|(_, _, _, v)| v)
                    .unwrap_or(&empty_vars);
                ctx.record_line_calls(
                    &caller,
                    mline,
                    line_no,
                    current_owner.as_deref(),
                    vars_ref,
                    &field_types,
                );
            }
        }

        brace_depth += brace_delta(mline);
        while let Some((close_d, _, _, _, _)) = scope_stack.last() {
            if brace_depth <= *close_d {
                scope_stack.pop();
            } else {
                break;
            }
        }
        while let Some((close_d, _, _, _)) = fn_stack.last() {
            if brace_depth <= *close_d {
                let (_, start_line, fid, _) = fn_stack.pop().unwrap();
                ctx.fn_spans.push((start_line, line_no, fid));
            } else {
                break;
            }
        }
    }
    let last_line = masked.len().max(1) as u32;
    while let Some((_, start_line, fid, _)) = fn_stack.pop() {
        ctx.fn_spans.push((start_line, last_line, fid));
    }
}

fn inline_brace_body(line: &str) -> Option<&str> {
    let open = line.find('{')?;
    let close = line.rfind('}')?;
    if close > open {
        let inner = line[open + 1..close].trim();
        if !inner.is_empty() {
            return Some(inner);
        }
    }
    None
}

fn scan_inline_rust_fns(body: &str) -> Vec<String> {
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

fn strip_rust_vis(mut s: &str) -> &str {
    loop {
        s = s.trim_start();
        if let Some(rest) = s.strip_prefix("pub(") {
            if let Some(close) = rest.find(')') {
                s = &rest[close + 1..];
                continue;
            }
        }
        if let Some(rest) = s.strip_prefix("pub ") {
            s = rest;
            continue;
        }
        if let Some(rest) = s.strip_prefix("async ") {
            s = rest;
            continue;
        }
        if let Some(rest) = s.strip_prefix("const ") {
            if rest.trim_start().starts_with("fn ") || rest.trim_start().starts_with("unsafe ") {
                s = rest;
                continue;
            }
        }
        if let Some(rest) = s.strip_prefix("unsafe ") {
            if rest.trim_start().starts_with("fn ")
                || rest.trim_start().starts_with("trait ")
                || rest.trim_start().starts_with("impl")
            {
                s = rest;
                continue;
            }
        }
        break;
    }
    s.trim_start()
}

fn parse_rust_fn_name(no_vis: &str) -> Option<&str> {
    let rest = no_vis.strip_prefix("fn ")?;
    read_ident(rest)
}

fn skip_generics_after_lt(s: &str) -> &str {
    let mut depth = 1i32;
    for (idx, b) in s.bytes().enumerate() {
        if b == b'<' {
            depth += 1;
        } else if b == b'>' {
            depth -= 1;
            if depth == 0 {
                return s[idx + 1..].trim_start();
            }
        }
    }
    s.trim_start()
}

fn split_word<'a>(s: &'a str, needle: &str) -> Option<(&'a str, &'a str)> {
    let pos = s.find(needle)?;
    Some((&s[..pos], &s[pos + needle.len()..]))
}

fn last_type_ident(s: &str) -> String {
    let before_where = s.split(" where ").next().unwrap_or(s);
    // Strip generics `<...>`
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

fn expand_rust_use(raw: &str) -> Vec<String> {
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
    if !single.is_empty() {
        out.push(single.to_string());
    }
    out
}

// ---------------------------------------------------------------------------
// 2. Python Extractor
// ---------------------------------------------------------------------------

fn extract_python(ctx: &mut ExtractCtx, content: &str) {
    let raw_lines: Vec<&str> = content.lines().collect();
    let masked = mask_lines(content, CommentStyle::Hash);

    // Track (indent, class_name, class_id, is_abstract)
    let mut class_stack: Vec<(usize, String, String, bool)> = Vec::new();
    let mut current_fn: Option<(usize, String)> = None;
    let mut pending_abstractmethod = false;

    for (idx, mline) in masked.iter().enumerate() {
        let line_no = (idx + 1) as u32;
        let trimmed = mline.trim();
        let raw_trimmed = raw_lines.get(idx).copied().unwrap_or("").trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = mline.len() - mline.trim_start_matches([' ', '\t']).len();

        while let Some((ci, _, _, _)) = class_stack.last() {
            if indent <= *ci {
                class_stack.pop();
            } else {
                break;
            }
        }
        if let Some((fi, _)) = &current_fn {
            if indent <= *fi {
                current_fn = None;
            }
        }

        if trimmed.starts_with("@abstractmethod") || trimmed.starts_with("@abc.abstractmethod") {
            pending_abstractmethod = true;
            continue;
        }

        if let Some(rest) = raw_trimmed.strip_prefix("import ") {
            for part in rest.split(',') {
                let target = part.split(" as ").next().unwrap_or(part).trim();
                ctx.record_import(target);
            }
            continue;
        }
        if let Some(rest) = raw_trimmed.strip_prefix("from ") {
            if let Some((mod_part, imp_part)) = split_word(rest, " import ") {
                let base = mod_part.trim().trim_start_matches('.');
                ctx.record_import(base);
                for sym in imp_part.trim_matches(['(', ')']).split(',') {
                    let s = sym.split(" as ").next().unwrap_or(sym).trim();
                    if !s.is_empty() && s != "*" {
                        ctx.record_import(&format!("{base}.{s}"));
                    }
                }
            }
            continue;
        }

        if let Some(rest) = trimmed.strip_prefix("class ") {
            pending_abstractmethod = false;
            if let Some(name) = read_ident(rest) {
                let mut meta = BTreeMap::new();
                let mut is_abc = false;
                let mut bases = Vec::new();
                if let Some(open) = rest.find('(') {
                    if let Some(close) = rest[open + 1..].find(')') {
                        for b in rest[open + 1..open + 1 + close].split(',') {
                            let bt = b.trim();
                            if bt.is_empty() || bt.contains('=') {
                                if bt.contains("ABCMeta") {
                                    is_abc = true;
                                }
                                continue;
                            }
                            let bname = bt.rsplit('.').next().unwrap_or(bt).trim();
                            if matches!(bname, "ABC" | "Protocol" | "ABCMeta") {
                                is_abc = true;
                            } else if !bname.is_empty() {
                                bases.push(bname.to_string());
                            }
                        }
                    }
                }
                if is_abc {
                    meta.insert("is_abstract".to_string(), "true".to_string());
                }
                if !bases.is_empty() {
                    meta.insert("inherits".to_string(), bases.join(","));
                }
                let kind = if is_abc {
                    NodeKind::Interface
                } else {
                    NodeKind::Class
                };
                let cid = ctx.add_symbol(name, kind, line_no, None, meta);
                for b in &bases {
                    if let Some(bid) = ctx.local_defs.get(b).cloned() {
                        ctx.add_edge(
                            &cid,
                            &bid,
                            "inherits",
                            Confidence::Extracted,
                            line_no,
                            "python subclass",
                        );
                    } else {
                        ctx.record_unresolved_rel(&cid, b, "inherits");
                    }
                }
                class_stack.push((indent, name.to_string(), cid, is_abc));
            }
            continue;
        }

        if let Some(rest) = trimmed
            .strip_prefix("def ")
            .or_else(|| trimmed.strip_prefix("async def "))
        {
            if let Some(name) = read_ident(rest) {
                if let Some((_, cname, cid, is_abc)) = class_stack.last().cloned() {
                    let mut meta = BTreeMap::new();
                    meta.insert("owner".to_string(), cname.clone());
                    if pending_abstractmethod || is_abc {
                        meta.insert("abstract_method".to_string(), "true".to_string());
                    }
                    let mid = ctx.add_symbol(name, NodeKind::Method, line_no, Some(&cname), meta);
                    if is_abc || pending_abstractmethod {
                        ctx.append_node_meta_csv(&cid, "interface_methods", name);
                        ctx.append_node_meta_csv(&cid, "is_abstract", "true");
                    }
                    current_fn = Some((indent, mid));
                } else {
                    let fid =
                        ctx.add_symbol(name, NodeKind::Function, line_no, None, BTreeMap::new());
                    current_fn = Some((indent, fid));
                }
            }
            pending_abstractmethod = false;
            continue;
        }

        pending_abstractmethod = false;
        let caller = current_fn
            .as_ref()
            .map(|(_, id)| id.clone())
            .unwrap_or_else(|| ctx.file_id.clone());
        ctx.record_line_calls_default(&caller, mline, line_no);
    }
}

// ---------------------------------------------------------------------------
// 3. TypeScript / JavaScript / TSX + Vue / Svelte / Astro
// ---------------------------------------------------------------------------

fn extract_sfc_scripts(content: &str) -> String {
    let lower = content.to_ascii_lowercase();
    let mut out = String::new();
    let mut cursor = 0usize;
    while let Some(rel_start) = lower[cursor..].find("<script") {
        let tag_start = cursor + rel_start;
        // Preserve line count before `<script>`
        for ch in content[cursor..tag_start].chars() {
            if ch == '\n' {
                out.push('\n');
            }
        }
        let Some(gt_rel) = content[tag_start..].find('>') else {
            break;
        };
        let body_start = tag_start + gt_rel + 1;
        for ch in content[tag_start..body_start].chars() {
            if ch == '\n' {
                out.push('\n');
            }
        }
        let Some(end_rel) = lower[body_start..].find("</script>") else {
            out.push_str(&content[body_start..]);
            break;
        };
        let body_end = body_start + end_rel;
        out.push_str(&content[body_start..body_end]);
        cursor = body_end + "</script>".len();
    }
    out
}

fn extract_astro_scripts(content: &str) -> String {
    let mut out = String::new();
    let mut lines = content.lines();
    if lines.next().map(str::trim) == Some("---") {
        out.push('\n');
        for line in lines {
            if line.trim() == "---" {
                out.push('\n');
                break;
            }
            out.push_str(line);
            out.push('\n');
        }
    }
    let script_blocks = extract_sfc_scripts(content);
    if !script_blocks.trim().is_empty() {
        out.push('\n');
        out.push_str(&script_blocks);
    }
    out
}

fn extract_ts_js(ctx: &mut ExtractCtx, content: &str) {
    let raw_lines: Vec<&str> = content.lines().collect();
    let masked = mask_lines(content, CommentStyle::CStyle);
    let mut brace_depth: i32 = 0;
    // (close_depth, kind, owner_name, owner_id)
    let mut scope_stack: Vec<(i32, &str, String, String)> = Vec::new();
    let mut current_fn: Option<(i32, String)> = None;

    for (idx, mline) in masked.iter().enumerate() {
        let line_no = (idx + 1) as u32;
        let trimmed = mline.trim();
        let raw_trimmed = raw_lines.get(idx).copied().unwrap_or("").trim();

        // Imports & re-exports
        if raw_trimmed.starts_with("import ") || raw_trimmed.starts_with("export ") {
            if let Some(after_from) = raw_trimmed.split(" from ").nth(1) {
                if let Some(mod_path) = extract_quoted_string(after_from) {
                    ctx.record_import(&mod_path);
                }
            } else if raw_trimmed.starts_with("import ") {
                if let Some(mod_path) = extract_quoted_string(raw_trimmed) {
                    ctx.record_import(&mod_path);
                }
            }
        }
        if raw_trimmed.contains("require(") {
            if let Some(pos) = raw_trimmed.find("require(") {
                if let Some(mod_path) = extract_quoted_string(&raw_trimmed[pos + 8..]) {
                    ctx.record_import(&mod_path);
                }
            }
        }

        let no_exp = strip_ts_modifiers(trimmed);

        // `interface Name`
        if let Some(rest) = no_exp.strip_prefix("interface ") {
            if let Some(name) = read_ident(rest) {
                let mut meta = BTreeMap::new();
                if let Some((_, ext_part)) = split_word(rest, " extends ") {
                    let parents: Vec<String> = ext_part
                        .split('{')
                        .next()
                        .unwrap_or("")
                        .split(',')
                        .filter_map(|p| read_ident(p.trim()).map(str::to_string))
                        .collect();
                    if !parents.is_empty() {
                        meta.insert("inherits".to_string(), parents.join(","));
                    }
                }
                let id = ctx.add_symbol(name, NodeKind::Interface, line_no, None, meta);
                if let Some(inline_body) = inline_brace_body(trimmed) {
                    for stmt in inline_body.split(';') {
                        if let Some(mname) = parse_ts_interface_method(stmt.trim()) {
                            let mut mmeta = BTreeMap::new();
                            mmeta.insert("owner".to_string(), name.to_string());
                            mmeta.insert("interface_method".to_string(), "true".to_string());
                            ctx.add_symbol(mname, NodeKind::Method, line_no, Some(name), mmeta);
                            ctx.append_node_meta_csv(&id, "interface_methods", mname);
                        }
                    }
                } else if trimmed.contains('{') {
                    scope_stack.push((brace_depth, "interface", name.to_string(), id));
                }
            }
        } else if let Some(rest) = no_exp.strip_prefix("class ") {
            if let Some(name) = read_ident(rest) {
                let header = rest.split('{').next().unwrap_or(rest);
                let mut meta = BTreeMap::new();
                let mut impls: Vec<String> = Vec::new();
                let mut exts: Vec<String> = Vec::new();

                if let Some((_, after_impl)) = split_word(header, " implements ") {
                    for it in after_impl.split(',') {
                        if let Some(iname) = read_ident(it.trim()) {
                            impls.push(iname.to_string());
                        }
                    }
                }
                let before_impl = header.split(" implements ").next().unwrap_or(header);
                if let Some((_, after_ext)) = split_word(before_impl, " extends ") {
                    if let Some(bname) = read_ident(after_ext.trim()) {
                        exts.push(bname.to_string());
                    }
                }
                if !exts.is_empty() {
                    meta.insert("inherits".to_string(), exts.join(","));
                }
                if !impls.is_empty() {
                    meta.insert("implements".to_string(), impls.join(","));
                }
                let cid = ctx.add_symbol(name, NodeKind::Class, line_no, None, meta);
                for b in &exts {
                    if let Some(bid) = ctx.local_defs.get(b).cloned() {
                        ctx.add_edge(
                            &cid,
                            &bid,
                            "inherits",
                            Confidence::Extracted,
                            line_no,
                            "ts extends",
                        );
                    } else {
                        ctx.record_unresolved_rel(&cid, b, "inherits");
                    }
                }
                for im in &impls {
                    if let Some(iid) = ctx.local_defs.get(im).cloned() {
                        ctx.add_edge(
                            &cid,
                            &iid,
                            "implements",
                            Confidence::Extracted,
                            line_no,
                            "ts implements",
                        );
                    } else {
                        ctx.record_unresolved_rel(&cid, im, "implements");
                    }
                }
                if trimmed.contains('{') {
                    scope_stack.push((brace_depth, "class", name.to_string(), cid));
                }
            }
        } else if let Some(rest) = no_exp.strip_prefix("function ") {
            if let Some(name) = read_ident(rest.trim_start_matches('*')) {
                let fid = ctx.add_symbol(name, NodeKind::Function, line_no, None, BTreeMap::new());
                if trimmed.contains('{') {
                    current_fn = Some((brace_depth, fid));
                }
            }
        } else if let Some(arrow_name) = parse_ts_arrow_or_func_var(no_exp) {
            let fid = ctx.add_symbol(
                arrow_name,
                NodeKind::Function,
                line_no,
                None,
                BTreeMap::new(),
            );
            if trimmed.contains('{') {
                current_fn = Some((brace_depth, fid));
            }
        } else if let Some((close_d, kind, owner, owner_id)) = scope_stack.last().cloned() {
            if brace_depth == close_d + 1 {
                if kind == "interface" {
                    if let Some(mname) = parse_ts_interface_method(trimmed) {
                        let mut meta = BTreeMap::new();
                        meta.insert("owner".to_string(), owner.clone());
                        meta.insert("interface_method".to_string(), "true".to_string());
                        ctx.add_symbol(mname, NodeKind::Method, line_no, Some(&owner), meta);
                        ctx.append_node_meta_csv(&owner_id, "interface_methods", mname);
                    }
                } else if kind == "class" {
                    if let Some(mname) = parse_ts_class_method(trimmed) {
                        let mut meta = BTreeMap::new();
                        meta.insert("owner".to_string(), owner.clone());
                        let mid =
                            ctx.add_symbol(mname, NodeKind::Method, line_no, Some(&owner), meta);
                        if trimmed.contains('{') {
                            current_fn = Some((brace_depth, mid));
                        }
                    } else {
                        let caller = current_fn
                            .as_ref()
                            .map(|(_, id)| id.clone())
                            .unwrap_or_else(|| owner_id.clone());
                        ctx.record_line_calls_default(&caller, mline, line_no);
                    }
                }
            } else {
                let caller = current_fn
                    .as_ref()
                    .map(|(_, id)| id.clone())
                    .unwrap_or_else(|| ctx.file_id.clone());
                ctx.record_line_calls_default(&caller, mline, line_no);
            }
        } else {
            let caller = current_fn
                .as_ref()
                .map(|(_, id)| id.clone())
                .unwrap_or_else(|| ctx.file_id.clone());
            ctx.record_line_calls_default(&caller, mline, line_no);
        }

        brace_depth += brace_delta(mline);
        while let Some((close_d, _, _, _)) = scope_stack.last() {
            if brace_depth <= *close_d {
                scope_stack.pop();
            } else {
                break;
            }
        }
        if let Some((close_d, _)) = &current_fn {
            if brace_depth <= *close_d {
                current_fn = None;
            }
        }
    }
}

fn strip_ts_modifiers(mut s: &str) -> &str {
    loop {
        s = s.trim_start();
        let mut changed = false;
        for kw in [
            "export ",
            "default ",
            "declare ",
            "abstract ",
            "async ",
            "public ",
            "private ",
            "protected ",
            "static ",
            "override ",
            "readonly ",
        ] {
            if let Some(r) = s.strip_prefix(kw) {
                s = r;
                changed = true;
                break;
            }
        }
        if !changed {
            break;
        }
    }
    s
}

fn parse_ts_arrow_or_func_var(s: &str) -> Option<&str> {
    let rest = s
        .strip_prefix("const ")
        .or_else(|| s.strip_prefix("let "))
        .or_else(|| s.strip_prefix("var "))?;
    let name = read_ident(rest)?;
    if rest.contains("=>") || rest.contains("= function") || rest.contains("= async function") {
        Some(name)
    } else {
        None
    }
}

fn is_control_flow_kw(name: &str) -> bool {
    matches!(
        name,
        "if" | "else"
            | "for"
            | "while"
            | "do"
            | "switch"
            | "case"
            | "catch"
            | "try"
            | "finally"
            | "return"
            | "throw"
            | "new"
            | "delete"
            | "typeof"
            | "sizeof"
            | "await"
            | "yield"
            | "class"
            | "interface"
            | "struct"
            | "enum"
            | "namespace"
            | "package"
            | "import"
            | "export"
            | "function"
            | "constructor"
    )
}

fn parse_ts_interface_method(line: &str) -> Option<&str> {
    let clean = strip_ts_modifiers(line);
    let name = read_ident(clean)?;
    let after = clean[name.len()..].trim_start();
    if (after.starts_with('(') || after.starts_with('<') || after.starts_with("?:"))
        && after.contains('(')
        && !is_control_flow_kw(name)
    {
        return Some(name);
    }
    None
}

fn parse_ts_class_method(line: &str) -> Option<&str> {
    if !line.contains('{') || line.contains("=>") {
        return None;
    }
    let clean = strip_ts_modifiers(line);
    let name = read_ident(clean)?;
    if is_control_flow_kw(name) {
        return None;
    }
    let after = clean[name.len()..].trim_start();
    if after.starts_with('(') || after.starts_with('<') {
        Some(name)
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// 4. Go Extractor
// ---------------------------------------------------------------------------

fn extract_go(ctx: &mut ExtractCtx, content: &str) {
    let raw_lines: Vec<&str> = content.lines().collect();
    let masked = mask_lines(content, CommentStyle::CStyle);
    let mut brace_depth = 0i32;
    let mut in_import_block = false;
    let mut active_interface: Option<(i32, String, String)> = None;
    let mut current_fn: Option<(i32, String)> = None;

    for (idx, mline) in masked.iter().enumerate() {
        let line_no = (idx + 1) as u32;
        let trimmed = mline.trim();
        let raw_trimmed = raw_lines.get(idx).copied().unwrap_or("").trim();

        if in_import_block {
            if raw_trimmed.starts_with(')') {
                in_import_block = false;
            } else if let Some(pkg) = extract_quoted_string(raw_trimmed) {
                ctx.record_import(&pkg);
            }
            continue;
        }
        if raw_trimmed.starts_with("import (") || raw_trimmed == "import(" {
            in_import_block = true;
            continue;
        }
        if raw_trimmed.starts_with("import ") {
            if let Some(pkg) = extract_quoted_string(raw_trimmed) {
                ctx.record_import(&pkg);
            }
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("package ") {
            if let Some(pkg) = read_ident(rest) {
                ctx.add_symbol(pkg, NodeKind::Module, line_no, None, BTreeMap::new());
            }
            continue;
        }

        // Interface method lines inside `type Foo interface { ... }`
        if let Some((close_d, iface_name, iface_id)) = active_interface.clone() {
            if brace_depth == close_d + 1 && !trimmed.starts_with('}') {
                if let Some(mname) = read_ident(trimmed) {
                    if trimmed[mname.len()..].trim_start().starts_with('(') {
                        let mut meta = BTreeMap::new();
                        meta.insert("owner".to_string(), iface_name.clone());
                        meta.insert("interface_method".to_string(), "true".to_string());
                        ctx.add_symbol(mname, NodeKind::Method, line_no, Some(&iface_name), meta);
                        ctx.append_node_meta_csv(&iface_id, "interface_methods", mname);
                    }
                }
            }
        }

        if let Some(rest) = trimmed.strip_prefix("type ") {
            if let Some(name) = read_ident(rest) {
                let after = rest[name.len()..].trim_start();
                if after.starts_with("struct") {
                    ctx.add_symbol(name, NodeKind::Struct, line_no, None, BTreeMap::new());
                } else if after.starts_with("interface") {
                    let id =
                        ctx.add_symbol(name, NodeKind::Interface, line_no, None, BTreeMap::new());
                    if let Some(inline_body) = inline_brace_body(trimmed) {
                        for stmt in inline_body.split(';') {
                            let st = stmt.trim();
                            if let Some(mname) = read_ident(st) {
                                if st[mname.len()..].trim_start().starts_with('(') {
                                    let mut meta = BTreeMap::new();
                                    meta.insert("owner".to_string(), name.to_string());
                                    meta.insert("interface_method".to_string(), "true".to_string());
                                    ctx.add_symbol(
                                        mname,
                                        NodeKind::Method,
                                        line_no,
                                        Some(name),
                                        meta,
                                    );
                                    ctx.append_node_meta_csv(&id, "interface_methods", mname);
                                }
                            }
                        }
                    } else if trimmed.contains('{') && !trimmed.contains('}') {
                        active_interface = Some((brace_depth, name.to_string(), id));
                    }
                }
            }
        } else if let Some(rest) = trimmed.strip_prefix("func ") {
            let r = rest.trim_start();
            if let Some(after_open) = r.strip_prefix('(') {
                // Method with receiver: `func (s *Server) Handle(...)`
                if let Some(close) = after_open.find(')') {
                    let recv_part = &after_open[..close];
                    let recv_type = recv_part
                        .split_whitespace()
                        .last()
                        .unwrap_or("")
                        .trim_start_matches('*');
                    let recv_clean = read_ident(recv_type).unwrap_or("");
                    let after_recv = after_open[close + 1..].trim_start();
                    if let Some(mname) = read_ident(after_recv) {
                        let mut meta = BTreeMap::new();
                        if !recv_clean.is_empty() {
                            meta.insert("receiver".to_string(), recv_clean.to_string());
                            meta.insert("owner".to_string(), recv_clean.to_string());
                        }
                        let parent = if recv_clean.is_empty() {
                            None
                        } else {
                            Some(recv_clean)
                        };
                        let mid = ctx.add_symbol(mname, NodeKind::Method, line_no, parent, meta);
                        if trimmed.contains('{') {
                            current_fn = Some((brace_depth, mid));
                        }
                    }
                }
            } else if let Some(fname) = read_ident(r) {
                let fid = ctx.add_symbol(fname, NodeKind::Function, line_no, None, BTreeMap::new());
                if trimmed.contains('{') {
                    current_fn = Some((brace_depth, fid));
                }
            }
        } else {
            let caller = current_fn
                .as_ref()
                .map(|(_, id)| id.clone())
                .unwrap_or_else(|| ctx.file_id.clone());
            ctx.record_line_calls_default(&caller, mline, line_no);
        }

        brace_depth += brace_delta(mline);
        if let Some((close_d, _, _)) = &active_interface {
            if brace_depth <= *close_d {
                active_interface = None;
            }
        }
        if let Some((close_d, _)) = &current_fn {
            if brace_depth <= *close_d {
                current_fn = None;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 5. Java Extractor
// ---------------------------------------------------------------------------

fn extract_java(ctx: &mut ExtractCtx, content: &str) {
    let raw_lines: Vec<&str> = content.lines().collect();
    let masked = mask_lines(content, CommentStyle::CStyle);
    let mut brace_depth = 0i32;
    let mut scope_stack: Vec<(i32, &str, String, String)> = Vec::new();
    let mut current_fn: Option<(i32, String)> = None;

    for (idx, mline) in masked.iter().enumerate() {
        let line_no = (idx + 1) as u32;
        let trimmed = mline.trim();
        let raw_trimmed = raw_lines.get(idx).copied().unwrap_or("").trim();

        if let Some(rest) = raw_trimmed.strip_prefix("package ") {
            let pkg = rest.trim_end_matches(';').trim();
            if !pkg.is_empty() {
                ctx.add_symbol(pkg, NodeKind::Module, line_no, None, BTreeMap::new());
            }
            continue;
        }
        if let Some(rest) = raw_trimmed.strip_prefix("import ") {
            let imp = rest
                .trim_start_matches("static ")
                .trim_end_matches(';')
                .trim();
            ctx.record_import(imp);
            continue;
        }

        let no_mod = strip_java_modifiers(trimmed);

        if let Some(rest) = no_mod
            .strip_prefix("class ")
            .or_else(|| no_mod.strip_prefix("record "))
            .or_else(|| no_mod.strip_prefix("enum "))
        {
            if let Some(name) = read_ident(rest) {
                let header = rest.split('{').next().unwrap_or(rest);
                let mut meta = BTreeMap::new();
                let mut impls = Vec::new();
                let mut exts = Vec::new();
                if let Some((_, after_impl)) = split_word(header, " implements ") {
                    for it in after_impl.split(',') {
                        if let Some(iname) = read_ident(it.trim()) {
                            impls.push(iname.to_string());
                        }
                    }
                }
                let before_impl = header.split(" implements ").next().unwrap_or(header);
                if let Some((_, after_ext)) = split_word(before_impl, " extends ") {
                    if let Some(bname) = read_ident(after_ext.trim()) {
                        exts.push(bname.to_string());
                    }
                }
                if !exts.is_empty() {
                    meta.insert("inherits".to_string(), exts.join(","));
                }
                if !impls.is_empty() {
                    meta.insert("implements".to_string(), impls.join(","));
                }
                let cid = ctx.add_symbol(name, NodeKind::Class, line_no, None, meta);
                for b in &exts {
                    if let Some(bid) = ctx.local_defs.get(b).cloned() {
                        ctx.add_edge(
                            &cid,
                            &bid,
                            "inherits",
                            Confidence::Extracted,
                            line_no,
                            "java extends",
                        );
                    } else {
                        ctx.record_unresolved_rel(&cid, b, "inherits");
                    }
                }
                for im in &impls {
                    if let Some(iid) = ctx.local_defs.get(im).cloned() {
                        ctx.add_edge(
                            &cid,
                            &iid,
                            "implements",
                            Confidence::Extracted,
                            line_no,
                            "java implements",
                        );
                    } else {
                        ctx.record_unresolved_rel(&cid, im, "implements");
                    }
                }
                if trimmed.contains('{') {
                    scope_stack.push((brace_depth, "class", name.to_string(), cid));
                }
            }
        } else if let Some(rest) = no_mod.strip_prefix("interface ") {
            if let Some(name) = read_ident(rest) {
                let id = ctx.add_symbol(name, NodeKind::Interface, line_no, None, BTreeMap::new());
                if let Some(inline_body) = inline_brace_body(trimmed) {
                    for stmt in inline_body.split(';') {
                        let st = stmt.trim();
                        if st.is_empty() {
                            continue;
                        }
                        let with_semi = format!("{st};");
                        let m_no_mod = strip_java_modifiers(&with_semi);
                        if let Some(mname) = parse_typed_method_name(m_no_mod, true) {
                            let mut meta = BTreeMap::new();
                            meta.insert("owner".to_string(), name.to_string());
                            meta.insert("interface_method".to_string(), "true".to_string());
                            ctx.add_symbol(mname, NodeKind::Method, line_no, Some(name), meta);
                            ctx.append_node_meta_csv(&id, "interface_methods", mname);
                        }
                    }
                } else if trimmed.contains('{') {
                    scope_stack.push((brace_depth, "interface", name.to_string(), id));
                }
            }
        } else if let Some((close_d, kind, owner, owner_id)) = scope_stack.last().cloned() {
            if brace_depth == close_d + 1 {
                if let Some(mname) = parse_typed_method_name(no_mod, kind == "interface") {
                    if mname != owner {
                        let mut meta = BTreeMap::new();
                        meta.insert("owner".to_string(), owner.clone());
                        if kind == "interface" {
                            meta.insert("interface_method".to_string(), "true".to_string());
                            ctx.append_node_meta_csv(&owner_id, "interface_methods", mname);
                        }
                        let mid =
                            ctx.add_symbol(mname, NodeKind::Method, line_no, Some(&owner), meta);
                        if trimmed.contains('{') {
                            current_fn = Some((brace_depth, mid));
                        }
                    }
                } else {
                    let caller = current_fn
                        .as_ref()
                        .map(|(_, id)| id.clone())
                        .unwrap_or_else(|| owner_id.clone());
                    ctx.record_line_calls_default(&caller, mline, line_no);
                }
            } else {
                let caller = current_fn
                    .as_ref()
                    .map(|(_, id)| id.clone())
                    .unwrap_or_else(|| ctx.file_id.clone());
                ctx.record_line_calls_default(&caller, mline, line_no);
            }
        } else {
            let caller = current_fn
                .as_ref()
                .map(|(_, id)| id.clone())
                .unwrap_or_else(|| ctx.file_id.clone());
            ctx.record_line_calls_default(&caller, mline, line_no);
        }

        brace_depth += brace_delta(mline);
        while let Some((close_d, _, _, _)) = scope_stack.last() {
            if brace_depth <= *close_d {
                scope_stack.pop();
            } else {
                break;
            }
        }
        if let Some((close_d, _)) = &current_fn {
            if brace_depth <= *close_d {
                current_fn = None;
            }
        }
    }
}

fn strip_java_modifiers(mut s: &str) -> &str {
    loop {
        s = s.trim_start();
        if s.starts_with('@') {
            // Skip simple annotation token
            if let Some(sp) = s.find(|c: char| c.is_ascii_whitespace()) {
                s = &s[sp..];
                continue;
            }
        }
        let mut changed = false;
        for kw in [
            "public ",
            "private ",
            "protected ",
            "static ",
            "final ",
            "abstract ",
            "synchronized ",
            "native ",
            "default ",
            "sealed ",
            "non-sealed ",
            "virtual ",
            "override ",
            "async ",
            "internal ",
            "partial ",
            "readonly ",
            "extern ",
            "inline ",
            "constexpr ",
            "const ",
        ] {
            if let Some(r) = s.strip_prefix(kw) {
                s = r;
                changed = true;
                break;
            }
        }
        if !changed {
            break;
        }
    }
    s
}

/// Parses `<ReturnType> <methodName>(...)` for Java/C#/C/C++.
fn parse_typed_method_name(no_mod: &str, allow_semicolon: bool) -> Option<&str> {
    if !allow_semicolon && !no_mod.contains('{') {
        return None;
    }
    if allow_semicolon && !no_mod.contains(';') && !no_mod.contains('{') {
        return None;
    }
    let open = no_mod.find('(')?;
    let before = no_mod[..open].trim_end();
    if before.is_empty() || before.contains('=') || before.starts_with("return") {
        return None;
    }
    // Need at least a return type token and a method name token (e.g. `void run`, `int Foo::bar`).
    let mut parts = before.split_whitespace();
    let first = parts.next()?;
    let last = parts.last()?;
    if is_control_flow_kw(first) {
        return None;
    }
    let clean_last = last
        .trim_start_matches(['*', '&'])
        .rsplit("::")
        .next()
        .unwrap_or(last);
    let ident = read_ident(clean_last)?;
    if is_control_flow_kw(ident) {
        return None;
    }
    Some(ident)
}

// ---------------------------------------------------------------------------
// 6. C / C++ Extractor
// ---------------------------------------------------------------------------

fn extract_c_cpp(ctx: &mut ExtractCtx, content: &str) {
    let raw_lines: Vec<&str> = content.lines().collect();
    let masked = mask_lines(content, CommentStyle::CStyle);
    let mut brace_depth = 0i32;
    let mut current_fn: Option<(i32, String)> = None;

    for (idx, mline) in masked.iter().enumerate() {
        let line_no = (idx + 1) as u32;
        let trimmed = mline.trim();
        let raw_trimmed = raw_lines.get(idx).copied().unwrap_or("").trim();

        if let Some(rest) = raw_trimmed.strip_prefix("#include") {
            let target = rest.trim().trim_matches(['"', '<', '>']);
            ctx.record_import(target);
            continue;
        }

        if let Some(rest) = trimmed.strip_prefix("namespace ") {
            if let Some(name) = read_ident(rest) {
                ctx.add_symbol(name, NodeKind::Module, line_no, None, BTreeMap::new());
            }
        } else if let Some(rest) = trimmed
            .strip_prefix("struct ")
            .or_else(|| trimmed.strip_prefix("class "))
        {
            if trimmed.contains('{') || !trimmed.ends_with(';') {
                if let Some(name) = read_ident(rest) {
                    let kind = if trimmed.starts_with("struct ") {
                        NodeKind::Struct
                    } else {
                        NodeKind::Class
                    };
                    let mut meta = BTreeMap::new();
                    if let Some((_, after_colon)) = rest.split_once(':') {
                        let base = after_colon
                            .split('{')
                            .next()
                            .unwrap_or("")
                            .split_whitespace()
                            .last()
                            .and_then(read_ident)
                            .unwrap_or("");
                        if !base.is_empty() {
                            meta.insert("inherits".to_string(), base.to_string());
                        }
                    }
                    ctx.add_symbol(name, kind, line_no, None, meta);
                }
            }
        } else if brace_depth <= 1 {
            let no_mod = strip_java_modifiers(trimmed);
            if let Some(fname) = parse_typed_method_name(no_mod, false) {
                let fid = ctx.add_symbol(fname, NodeKind::Function, line_no, None, BTreeMap::new());
                current_fn = Some((brace_depth, fid));
            } else {
                let caller = current_fn
                    .as_ref()
                    .map(|(_, id)| id.clone())
                    .unwrap_or_else(|| ctx.file_id.clone());
                ctx.record_line_calls_default(&caller, mline, line_no);
            }
        } else {
            let caller = current_fn
                .as_ref()
                .map(|(_, id)| id.clone())
                .unwrap_or_else(|| ctx.file_id.clone());
            ctx.record_line_calls_default(&caller, mline, line_no);
        }

        brace_depth += brace_delta(mline);
        if let Some((close_d, _)) = &current_fn {
            if brace_depth <= *close_d {
                current_fn = None;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 7. C# Extractor
// ---------------------------------------------------------------------------

fn extract_csharp(ctx: &mut ExtractCtx, content: &str) {
    let raw_lines: Vec<&str> = content.lines().collect();
    let masked = mask_lines(content, CommentStyle::CStyle);
    let mut brace_depth = 0i32;
    let mut scope_stack: Vec<(i32, &str, String, String)> = Vec::new();
    let mut current_fn: Option<(i32, String)> = None;

    for (idx, mline) in masked.iter().enumerate() {
        let line_no = (idx + 1) as u32;
        let trimmed = mline.trim();
        let raw_trimmed = raw_lines.get(idx).copied().unwrap_or("").trim();

        if let Some(rest) = raw_trimmed.strip_prefix("using ") {
            if !rest.starts_with('(') {
                let ns = rest.trim_end_matches(';').trim();
                ctx.record_import(ns);
            }
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("namespace ") {
            let ns = rest.trim_end_matches([';', '{']).trim();
            if !ns.is_empty() {
                ctx.add_symbol(ns, NodeKind::Module, line_no, None, BTreeMap::new());
            }
        }

        let no_mod = strip_java_modifiers(trimmed);
        if let Some(rest) = no_mod
            .strip_prefix("class ")
            .or_else(|| no_mod.strip_prefix("record "))
            .or_else(|| no_mod.strip_prefix("struct "))
            .or_else(|| no_mod.strip_prefix("interface "))
        {
            let is_iface = no_mod.starts_with("interface ");
            if let Some(name) = read_ident(rest) {
                let mut meta = BTreeMap::new();
                if let Some((_, after_col)) = rest.split('{').next().unwrap_or(rest).split_once(':')
                {
                    let parents: Vec<String> = after_col
                        .split(',')
                        .filter_map(|p| read_ident(p.trim()).map(str::to_string))
                        .collect();
                    if !parents.is_empty() {
                        meta.insert("implements".to_string(), parents.join(","));
                    }
                }
                let kind = if is_iface {
                    NodeKind::Interface
                } else if no_mod.starts_with("struct ") {
                    NodeKind::Struct
                } else {
                    NodeKind::Class
                };
                let cid = ctx.add_symbol(name, kind, line_no, None, meta);
                if trimmed.contains('{') {
                    scope_stack.push((
                        brace_depth,
                        if is_iface { "interface" } else { "class" },
                        name.to_string(),
                        cid,
                    ));
                }
            }
        } else if let Some((close_d, kind, owner, owner_id)) = scope_stack.last().cloned() {
            if brace_depth == close_d + 1 {
                if let Some(mname) = parse_typed_method_name(no_mod, kind == "interface") {
                    let mut meta = BTreeMap::new();
                    meta.insert("owner".to_string(), owner.clone());
                    let mid = ctx.add_symbol(mname, NodeKind::Method, line_no, Some(&owner), meta);
                    if kind == "interface" {
                        ctx.append_node_meta_csv(&owner_id, "interface_methods", mname);
                    }
                    if trimmed.contains('{') {
                        current_fn = Some((brace_depth, mid));
                    }
                } else {
                    let caller = current_fn
                        .as_ref()
                        .map(|(_, id)| id.clone())
                        .unwrap_or_else(|| owner_id.clone());
                    ctx.record_line_calls_default(&caller, mline, line_no);
                }
            } else {
                let caller = current_fn
                    .as_ref()
                    .map(|(_, id)| id.clone())
                    .unwrap_or_else(|| ctx.file_id.clone());
                ctx.record_line_calls_default(&caller, mline, line_no);
            }
        } else {
            let caller = current_fn
                .as_ref()
                .map(|(_, id)| id.clone())
                .unwrap_or_else(|| ctx.file_id.clone());
            ctx.record_line_calls_default(&caller, mline, line_no);
        }

        brace_depth += brace_delta(mline);
        while let Some((close_d, _, _, _)) = scope_stack.last() {
            if brace_depth <= *close_d {
                scope_stack.pop();
            } else {
                break;
            }
        }
        if let Some((close_d, _)) = &current_fn {
            if brace_depth <= *close_d {
                current_fn = None;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 8. Swift Extractor
// ---------------------------------------------------------------------------

fn extract_swift(ctx: &mut ExtractCtx, content: &str) {
    let raw_lines: Vec<&str> = content.lines().collect();
    let masked = mask_lines(content, CommentStyle::CStyle);
    let mut brace_depth = 0i32;
    let mut scope_stack: Vec<(i32, String)> = Vec::new();
    let mut current_fn: Option<(i32, String)> = None;

    for (idx, mline) in masked.iter().enumerate() {
        let line_no = (idx + 1) as u32;
        let trimmed = mline.trim();
        let raw_trimmed = raw_lines.get(idx).copied().unwrap_or("").trim();

        if let Some(rest) = raw_trimmed.strip_prefix("import ") {
            if let Some(m) = read_ident(rest) {
                ctx.record_import(m);
            }
            continue;
        }
        let no_mod = strip_swift_kotlin_mods(trimmed);
        if let Some(rest) = no_mod
            .strip_prefix("class ")
            .or_else(|| no_mod.strip_prefix("struct "))
            .or_else(|| no_mod.strip_prefix("protocol "))
            .or_else(|| no_mod.strip_prefix("enum "))
            .or_else(|| no_mod.strip_prefix("actor "))
        {
            if let Some(name) = read_ident(rest) {
                let kind = if no_mod.starts_with("protocol ") {
                    NodeKind::Interface
                } else if no_mod.starts_with("struct ") {
                    NodeKind::Struct
                } else {
                    NodeKind::Class
                };
                ctx.add_symbol(name, kind, line_no, None, BTreeMap::new());
                if trimmed.contains('{') {
                    scope_stack.push((brace_depth, name.to_string()));
                }
            }
        } else if let Some(rest) = no_mod.strip_prefix("func ") {
            if let Some(name) = read_ident(rest) {
                let owner = scope_stack.last().map(|(_, o)| o.as_str());
                let kind = if owner.is_some() {
                    NodeKind::Method
                } else {
                    NodeKind::Function
                };
                let fid = ctx.add_symbol(name, kind, line_no, owner, BTreeMap::new());
                if trimmed.contains('{') {
                    current_fn = Some((brace_depth, fid));
                }
            }
        } else {
            let caller = current_fn
                .as_ref()
                .map(|(_, id)| id.clone())
                .unwrap_or_else(|| ctx.file_id.clone());
            ctx.record_line_calls_default(&caller, mline, line_no);
        }

        brace_depth += brace_delta(mline);
        while let Some((close_d, _)) = scope_stack.last() {
            if brace_depth <= *close_d {
                scope_stack.pop();
            } else {
                break;
            }
        }
        if let Some((close_d, _)) = &current_fn {
            if brace_depth <= *close_d {
                current_fn = None;
            }
        }
    }
}

fn strip_swift_kotlin_mods(mut s: &str) -> &str {
    loop {
        s = s.trim_start();
        let mut changed = false;
        for kw in [
            "public ",
            "private ",
            "internal ",
            "fileprivate ",
            "open ",
            "final ",
            "static ",
            "override ",
            "mutating ",
            "data ",
            "sealed ",
            "abstract ",
            "suspend ",
            "inline ",
            "companion ",
            "enum ",
        ] {
            if let Some(r) = s.strip_prefix(kw) {
                // Keep `enum ` when declaring `enum Foo`
                if kw == "enum " && !r.trim_start().starts_with("class ") {
                    break;
                }
                s = r;
                changed = true;
                break;
            }
        }
        if !changed {
            break;
        }
    }
    s
}

// ---------------------------------------------------------------------------
// 9. Kotlin Extractor
// ---------------------------------------------------------------------------

fn extract_kotlin(ctx: &mut ExtractCtx, content: &str) {
    let raw_lines: Vec<&str> = content.lines().collect();
    let masked = mask_lines(content, CommentStyle::CStyle);
    let mut brace_depth = 0i32;
    let mut scope_stack: Vec<(i32, String)> = Vec::new();
    let mut current_fn: Option<(i32, String)> = None;

    for (idx, mline) in masked.iter().enumerate() {
        let line_no = (idx + 1) as u32;
        let trimmed = mline.trim();
        let raw_trimmed = raw_lines.get(idx).copied().unwrap_or("").trim();

        if let Some(rest) = raw_trimmed.strip_prefix("package ") {
            let p = rest.trim();
            if !p.is_empty() {
                ctx.add_symbol(p, NodeKind::Module, line_no, None, BTreeMap::new());
            }
            continue;
        }
        if let Some(rest) = raw_trimmed.strip_prefix("import ") {
            ctx.record_import(rest.split(" as ").next().unwrap_or(rest).trim());
            continue;
        }

        let no_mod = strip_swift_kotlin_mods(trimmed);
        if let Some(rest) = no_mod
            .strip_prefix("class ")
            .or_else(|| no_mod.strip_prefix("interface "))
            .or_else(|| no_mod.strip_prefix("object "))
        {
            if let Some(name) = read_ident(rest) {
                let kind = if no_mod.starts_with("interface ") {
                    NodeKind::Interface
                } else {
                    NodeKind::Class
                };
                ctx.add_symbol(name, kind, line_no, None, BTreeMap::new());
                if trimmed.contains('{') {
                    scope_stack.push((brace_depth, name.to_string()));
                }
            }
        } else if let Some(rest) = no_mod.strip_prefix("fun ") {
            let after_generics = if let Some(r) = rest.strip_prefix('<') {
                skip_generics_after_lt(r)
            } else {
                rest
            };
            // Handle Kotlin extension functions `fun Receiver.method(`
            let fn_token = after_generics
                .split('(')
                .next()
                .unwrap_or("")
                .rsplit('.')
                .next()
                .unwrap_or("");
            if let Some(name) = read_ident(fn_token) {
                let owner = scope_stack.last().map(|(_, o)| o.as_str());
                let kind = if owner.is_some() {
                    NodeKind::Method
                } else {
                    NodeKind::Function
                };
                let fid = ctx.add_symbol(name, kind, line_no, owner, BTreeMap::new());
                if trimmed.contains('{') {
                    current_fn = Some((brace_depth, fid));
                }
            }
        } else {
            let caller = current_fn
                .as_ref()
                .map(|(_, id)| id.clone())
                .unwrap_or_else(|| ctx.file_id.clone());
            ctx.record_line_calls_default(&caller, mline, line_no);
        }

        brace_depth += brace_delta(mline);
        while let Some((close_d, _)) = scope_stack.last() {
            if brace_depth <= *close_d {
                scope_stack.pop();
            } else {
                break;
            }
        }
        if let Some((close_d, _)) = &current_fn {
            if brace_depth <= *close_d {
                current_fn = None;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 10. Ruby Extractor
// ---------------------------------------------------------------------------

fn extract_ruby(ctx: &mut ExtractCtx, content: &str) {
    let raw_lines: Vec<&str> = content.lines().collect();
    let masked = mask_lines(content, CommentStyle::Hash);
    let mut owner_stack: Vec<(usize, String)> = Vec::new();
    let mut current_fn: Option<(usize, String)> = None;

    for (idx, mline) in masked.iter().enumerate() {
        let line_no = (idx + 1) as u32;
        let trimmed = mline.trim();
        let raw_trimmed = raw_lines.get(idx).copied().unwrap_or("").trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = mline.len() - mline.trim_start_matches([' ', '\t']).len();

        if trimmed == "end" {
            if let Some((fi, _)) = &current_fn {
                if indent <= *fi {
                    current_fn = None;
                    continue;
                }
            }
            if let Some((oi, _)) = owner_stack.last() {
                if indent <= *oi {
                    owner_stack.pop();
                }
            }
            continue;
        }

        if raw_trimmed.starts_with("require ") || raw_trimmed.starts_with("require_relative ") {
            if let Some(req) = extract_quoted_string(raw_trimmed) {
                ctx.record_import(&req);
            }
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("module ") {
            if let Some(name) = read_ident(rest) {
                ctx.add_symbol(name, NodeKind::Module, line_no, None, BTreeMap::new());
                owner_stack.push((indent, name.to_string()));
            }
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("class ") {
            if let Some(name) = read_ident(rest) {
                let mut meta = BTreeMap::new();
                if let Some((_, base_part)) = rest.split_once('<') {
                    if let Some(base) = read_ident(base_part.trim()) {
                        meta.insert("inherits".to_string(), base.to_string());
                    }
                }
                let cid = ctx.add_symbol(name, NodeKind::Class, line_no, None, meta.clone());
                if let Some(b) = meta.get("inherits") {
                    ctx.record_unresolved_rel(&cid, b, "inherits");
                }
                owner_stack.push((indent, name.to_string()));
            }
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("def ") {
            let clean = rest.trim_start_matches("self.");
            if let Some(name) = read_ident(clean) {
                let owner = owner_stack.last().map(|(_, o)| o.as_str());
                let kind = if owner.is_some() {
                    NodeKind::Method
                } else {
                    NodeKind::Function
                };
                let fid = ctx.add_symbol(name, kind, line_no, owner, BTreeMap::new());
                current_fn = Some((indent, fid));
            }
            continue;
        }

        let caller = current_fn
            .as_ref()
            .map(|(_, id)| id.clone())
            .unwrap_or_else(|| ctx.file_id.clone());
        ctx.record_line_calls_default(&caller, mline, line_no);
    }
}

// ---------------------------------------------------------------------------
// 11. PHP Extractor
// ---------------------------------------------------------------------------

fn extract_php(ctx: &mut ExtractCtx, content: &str) {
    let raw_lines: Vec<&str> = content.lines().collect();
    let masked = mask_lines(content, CommentStyle::CStyle);
    let mut brace_depth = 0i32;
    let mut scope_stack: Vec<(i32, String)> = Vec::new();
    let mut current_fn: Option<(i32, String)> = None;

    for (idx, mline) in masked.iter().enumerate() {
        let line_no = (idx + 1) as u32;
        let trimmed = mline.trim();
        let raw_trimmed = raw_lines.get(idx).copied().unwrap_or("").trim();

        if let Some(rest) = raw_trimmed.strip_prefix("use ") {
            let target = rest
                .trim_end_matches(';')
                .split(" as ")
                .next()
                .unwrap_or("")
                .trim();
            ctx.record_import(target);
            continue;
        }
        if raw_trimmed.starts_with("require") || raw_trimmed.starts_with("include") {
            if let Some(target) = extract_quoted_string(raw_trimmed) {
                ctx.record_import(&target);
            }
            continue;
        }

        let no_mod = strip_java_modifiers(trimmed);
        if let Some(rest) = no_mod
            .strip_prefix("class ")
            .or_else(|| no_mod.strip_prefix("interface "))
            .or_else(|| no_mod.strip_prefix("trait "))
        {
            if let Some(name) = read_ident(rest) {
                let kind = if no_mod.starts_with("interface ") {
                    NodeKind::Interface
                } else if no_mod.starts_with("trait ") {
                    NodeKind::Trait
                } else {
                    NodeKind::Class
                };
                ctx.add_symbol(name, kind, line_no, None, BTreeMap::new());
                if trimmed.contains('{') {
                    scope_stack.push((brace_depth, name.to_string()));
                }
            }
        } else if let Some(rest) = no_mod.strip_prefix("function ") {
            if let Some(name) = read_ident(rest.trim_start_matches('&')) {
                let owner = scope_stack.last().map(|(_, o)| o.as_str());
                let kind = if owner.is_some() {
                    NodeKind::Method
                } else {
                    NodeKind::Function
                };
                let fid = ctx.add_symbol(name, kind, line_no, owner, BTreeMap::new());
                if trimmed.contains('{') {
                    current_fn = Some((brace_depth, fid));
                }
            }
        } else {
            let caller = current_fn
                .as_ref()
                .map(|(_, id)| id.clone())
                .unwrap_or_else(|| ctx.file_id.clone());
            ctx.record_line_calls_default(&caller, mline, line_no);
        }

        brace_depth += brace_delta(mline);
        while let Some((close_d, _)) = scope_stack.last() {
            if brace_depth <= *close_d {
                scope_stack.pop();
            } else {
                break;
            }
        }
        if let Some((close_d, _)) = &current_fn {
            if brace_depth <= *close_d {
                current_fn = None;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 12. Bash / Shell Extractor (with Variable Tracking for `source`/`.`)
// ---------------------------------------------------------------------------

fn extract_bash(ctx: &mut ExtractCtx, content: &str) {
    let mut vars: HashMap<String, String> = HashMap::new();
    let script_dir = ctx
        .rel_path
        .rsplit_once('/')
        .map(|(d, _)| d.to_string())
        .unwrap_or_default();
    vars.insert("SCRIPT_DIR".to_string(), script_dir.clone());
    vars.insert("DIR".to_string(), script_dir);

    let mut brace_depth = 0i32;
    let mut current_fn: Option<(i32, String)> = None;

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = (idx + 1) as u32;
        let line = strip_shell_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }

        // Track simple variable assignments: `LIB_DIR="./lib"`, `export FOO=bar`, `readonly X=1`
        let assign_candidate = line
            .strip_prefix("export ")
            .or_else(|| line.strip_prefix("readonly "))
            .or_else(|| line.strip_prefix("local "))
            .unwrap_or(line);
        if let Some((lhs, rhs)) = assign_candidate.split_once('=') {
            if !lhs.is_empty()
                && lhs.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                && !lhs.starts_with(|c: char| c.is_ascii_digit())
            {
                let rhs_clean = rhs.trim().trim_matches(['"', '\'']);
                if !rhs_clean.contains("$(") && !rhs_clean.contains('`') {
                    let expanded = expand_shell_vars(rhs_clean, &vars);
                    vars.insert(lhs.to_string(), expanded);
                }
                continue;
            }
        }

        // `source path` or `. path`
        if let Some(rest) = line
            .strip_prefix("source ")
            .or_else(|| line.strip_prefix(". "))
        {
            let tok = rest
                .split_whitespace()
                .next()
                .unwrap_or("")
                .trim_matches(['"', '\'']);
            let expanded = expand_shell_vars(tok, &vars);
            ctx.record_import(&expanded);
            continue;
        }

        // Function definitions: `function foo {` / `function foo()` / `foo() {`
        if let Some(fname) = parse_bash_fn_def(line) {
            let fid = ctx.add_symbol(fname, NodeKind::Function, line_no, None, BTreeMap::new());
            if line.contains('{') {
                current_fn = Some((brace_depth, fid));
            }
            brace_depth += brace_delta(line);
            continue;
        }

        // Command / function invocation on statement head
        let caller = current_fn
            .as_ref()
            .map(|(_, id)| id.clone())
            .unwrap_or_else(|| ctx.file_id.clone());
        for segment in line.split([';', '|', '&']) {
            let seg = segment.trim();
            if let Some(cmd) = seg.split_whitespace().next() {
                let clean_cmd = cmd.trim_start_matches("./");
                if !is_shell_builtin_or_kw(clean_cmd)
                    && clean_cmd
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
                    && clean_cmd
                        .bytes()
                        .next()
                        .map(|b| b.is_ascii_alphabetic() || b == b'_')
                        .unwrap_or(false)
                {
                    ctx.record_call(&caller, clean_cmd, line_no);
                }
            }
        }

        brace_depth += brace_delta(line);
        if let Some((close_d, _)) = &current_fn {
            if brace_depth <= *close_d {
                current_fn = None;
            }
        }
    }
}

fn strip_shell_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    for (idx, b) in line.bytes().enumerate() {
        match b {
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'#' if !in_single
                && !in_double
                && (idx == 0 || line.as_bytes()[idx - 1].is_ascii_whitespace()) =>
            {
                return &line[..idx];
            }
            _ => {}
        }
    }
    line
}

fn expand_shell_vars(input: &str, vars: &HashMap<String, String>) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                if let Some(rel_close) = input[i + 2..].find('}') {
                    let var_name = &input[i + 2..i + 2 + rel_close];
                    if let Some(val) = vars.get(var_name) {
                        out.push_str(val);
                    } else {
                        out.push_str(&input[i..=i + 2 + rel_close]);
                    }
                    i = i + 2 + rel_close + 1;
                    continue;
                }
            } else if i + 1 < bytes.len() && is_ident_start(bytes[i + 1]) {
                let start = i + 1;
                let mut end = start + 1;
                while end < bytes.len() && is_ident_cont(bytes[end]) {
                    end += 1;
                }
                let var_name = &input[start..end];
                if let Some(val) = vars.get(var_name) {
                    out.push_str(val);
                } else {
                    out.push_str(&input[i..end]);
                }
                i = end;
                continue;
            }
        }
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out.trim_start_matches("./").to_string()
}

fn parse_bash_fn_def(line: &str) -> Option<&str> {
    if let Some(rest) = line.strip_prefix("function ") {
        let tok = rest.split(['(', '{', ' ', '\t']).next().unwrap_or("");
        return read_ident(tok);
    }
    if let Some(pos) = line.find("()") {
        let lhs = line[..pos].trim();
        if !lhs.is_empty() && lhs.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return read_ident(lhs);
        }
    }
    None
}

fn is_shell_builtin_or_kw(cmd: &str) -> bool {
    matches!(
        cmd,
        "if" | "then"
            | "else"
            | "elif"
            | "fi"
            | "for"
            | "in"
            | "do"
            | "done"
            | "while"
            | "until"
            | "case"
            | "esac"
            | "select"
            | "function"
            | "local"
            | "export"
            | "readonly"
            | "declare"
            | "typeset"
            | "unset"
            | "set"
            | "shopt"
            | "shift"
            | "exit"
            | "return"
            | "break"
            | "continue"
            | "true"
            | "false"
            | "test"
            | "echo"
            | "printf"
            | "read"
            | "cd"
            | "pwd"
            | "mkdir"
            | "rmdir"
            | "rm"
            | "cp"
            | "mv"
            | "ln"
            | "cat"
            | "head"
            | "tail"
            | "grep"
            | "egrep"
            | "sed"
            | "awk"
            | "cut"
            | "sort"
            | "uniq"
            | "wc"
            | "tr"
            | "tee"
            | "find"
            | "xargs"
            | "chmod"
            | "chown"
            | "touch"
            | "sleep"
            | "trap"
            | "eval"
            | "exec"
    )
}

// ---------------------------------------------------------------------------
// Universal Rationale Comments & ADR/RFC Citations + Inline SQL Refs
// ---------------------------------------------------------------------------

/// Extracts inline rationale comments (`NOTE:`, `WHY:`, `RATIONALE:`) and
/// `ADR-NNNN` / `RFC-NNNN` citations across ALL languages and modalities.
pub(crate) fn extract_rationale_and_adrs(
    rel_path: &str,
    language: &str,
    content: &str,
    nodes: &mut Vec<RawNode>,
    edges: &mut Vec<RawEdge>,
) {
    let file_id = format!("file::{rel_path}");
    // Snapshot non-rationale, non-file symbol positions for anchoring rationale & citations.
    let anchor_syms: Vec<(u32, String)> = nodes
        .iter()
        .filter(|n| {
            n.kind != NodeKind::File && n.kind != NodeKind::Rationale && n.kind != NodeKind::Adr
        })
        .map(|n| (n.source_line, n.canonical_id.clone()))
        .collect();

    let mut seen_adrs: HashSet<String> = nodes
        .iter()
        .filter(|n| n.kind == NodeKind::Adr)
        .map(|n| n.canonical_id.clone())
        .collect();
    let mut seen_cites: HashSet<(String, String)> = HashSet::new();
    let mut rationale_attachments: Vec<(String, String)> = Vec::new();

    for (idx, line) in content.lines().enumerate() {
        let line_no = (idx + 1) as u32;
        let trimmed = line.trim();

        // 1. Check inline rationale comments (`// NOTE:`, `# WHY:`, `/* RATIONALE: ... */`, `* NOTE:`, `-- WHY:`, `*> NOTE:`)
        if let Some((tag, body)) = extract_rationale_from_comment(trimmed) {
            let safe_body = match redact(body, PrivacyMode::Redact) {
                Ok(r) => r.text,
                Err(_) => "[REDACTED]".to_string(),
            };
            let rat_id = format!("rationale::{rel_path}::{line_no}");
            let label = format!("{tag}: {}", truncate_chars(&safe_body, 96));
            nodes.push(RawNode {
                canonical_id: rat_id.clone(),
                label,
                kind: NodeKind::Rationale,
                language: language.to_string(),
                source_file: rel_path.to_string(),
                source_line: line_no,
                confidence: Confidence::Extracted,
                rationale: Some(safe_body.clone()),
                metadata: BTreeMap::from([("tag".to_string(), tag.to_string())]),
            });

            let target =
                find_nearest_anchor(line_no, &anchor_syms).unwrap_or_else(|| file_id.clone());
            edges.push(RawEdge {
                src_canonical: rat_id,
                tgt_canonical: target.clone(),
                relation: "rationale_for".to_string(),
                confidence: Confidence::Extracted,
                confidence_score: 1.0,
                weight: 1.0,
                context: format!("inline {tag} rationale"),
                source_file: rel_path.to_string(),
                source_location: format!("{rel_path}:{line_no}"),
                metadata: BTreeMap::new(),
            });
            rationale_attachments.push((target, safe_body));
        }

        // 2. Check `ADR-NNNN` and `RFC-NNNN` citations
        for cite_id in find_adr_rfc_citations(line) {
            let adr_canonical = format!("adr::{cite_id}");
            if seen_adrs.insert(adr_canonical.clone()) {
                nodes.push(RawNode {
                    canonical_id: adr_canonical.clone(),
                    label: cite_id.clone(),
                    kind: NodeKind::Adr,
                    language: "docs".to_string(),
                    source_file: rel_path.to_string(),
                    source_line: line_no,
                    confidence: Confidence::Extracted,
                    rationale: None,
                    metadata: BTreeMap::new(),
                });
            }
            let src = find_nearest_anchor(line_no, &anchor_syms).unwrap_or_else(|| file_id.clone());
            if seen_cites.insert((src.clone(), adr_canonical.clone())) {
                edges.push(RawEdge {
                    src_canonical: src,
                    tgt_canonical: adr_canonical,
                    relation: "cites".to_string(),
                    confidence: Confidence::Extracted,
                    confidence_score: 1.0,
                    weight: 1.0,
                    context: format!("cites {cite_id}"),
                    source_file: rel_path.to_string(),
                    source_location: format!("{rel_path}:{line_no}"),
                    metadata: BTreeMap::new(),
                });
            }
        }
    }

    // Attach rationale text directly onto anchored nodes if they don't already have one.
    for (target_id, text) in rationale_attachments {
        if let Some(node) = nodes.iter_mut().find(|n| n.canonical_id == target_id) {
            if node.rationale.is_none() {
                node.rationale = Some(text);
            }
        }
    }
}

fn find_nearest_anchor(line_no: u32, anchors: &[(u32, String)]) -> Option<String> {
    // Prefer the nearest following symbol within 15 lines; else the nearest preceding symbol.
    if let Some((_, id)) = anchors
        .iter()
        .filter(|(l, _)| *l >= line_no && *l <= line_no.saturating_add(15))
        .min_by_key(|(l, _)| *l - line_no)
    {
        return Some(id.clone());
    }
    anchors
        .iter()
        .filter(|(l, _)| *l <= line_no)
        .max_by_key(|(l, _)| *l)
        .map(|(_, id)| id.clone())
}

fn extract_rationale_from_comment(trimmed: &str) -> Option<(&'static str, &str)> {
    // Strip known comment leaders anywhere in line (or at start of line).
    let comment_body = if let Some(rest) = trimmed.strip_prefix("///") {
        rest
    } else if let Some(rest) = trimmed.strip_prefix("//!") {
        rest
    } else if let Some(rest) = trimmed.strip_prefix("//") {
        rest
    } else if let Some(rest) = trimmed.strip_prefix("/*") {
        rest.trim_end_matches("*/")
    } else if let Some(rest) = trimmed.strip_prefix("*>") {
        rest
    } else if let Some(rest) = trimmed.strip_prefix('*') {
        rest.trim_end_matches("*/")
    } else if let Some(rest) = trimmed.strip_prefix('#') {
        rest
    } else if let Some(rest) = trimmed.strip_prefix("--") {
        rest
    } else if let Some(pos) = trimmed.find("//") {
        &trimmed[pos + 2..]
    } else {
        let pos = trimmed.find("/*")?;
        trimmed[pos + 2..].trim_end_matches("*/")
    };

    let body = comment_body.trim();
    let upper = body.to_ascii_uppercase();
    for (prefix, tag) in [
        ("RATIONALE:", "RATIONALE"),
        ("WHY:", "WHY"),
        ("NOTE:", "NOTE"),
    ] {
        if upper.starts_with(prefix) {
            let text = body[prefix.len()..].trim();
            if !text.is_empty() {
                return Some((tag, text));
            }
        }
    }
    None
}

/// Finds normalized `ADR-NNNN` and `RFC-NNNN` tokens inside `text`.
pub(crate) fn find_adr_rfc_citations(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 5 <= len {
        let is_boundary_before =
            i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
        if is_boundary_before {
            let prefix_upper = [
                bytes[i].to_ascii_uppercase(),
                bytes[i + 1].to_ascii_uppercase(),
                bytes[i + 2].to_ascii_uppercase(),
            ];
            if (prefix_upper == *b"ADR" || prefix_upper == *b"RFC") && bytes[i + 3] == b'-' {
                let d_start = i + 4;
                let mut d_end = d_start;
                while d_end < len && bytes[d_end].is_ascii_digit() {
                    d_end += 1;
                }
                let digits = d_end - d_start;
                let is_boundary_after =
                    d_end == len || !(bytes[d_end].is_ascii_alphanumeric() || bytes[d_end] == b'_');
                if (1..=6).contains(&digits) && is_boundary_after {
                    let kind = if prefix_upper == *b"ADR" {
                        "ADR"
                    } else {
                        "RFC"
                    };
                    let num_str = &text[d_start..d_end];
                    let norm = if digits < 4 {
                        format!("{kind}-{:04}", num_str.parse::<u32>().unwrap_or(0))
                    } else {
                        format!("{kind}-{num_str}")
                    };
                    if !out.contains(&norm) {
                        out.push(norm);
                    }
                    i = d_end;
                    continue;
                }
            }
        }
        i += 1;
    }
    out
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max_chars).collect();
        out.push_str("...");
        out
    }
}

/// Scans code files for embedded SQL queries (`SELECT ... FROM tbl`, `INSERT INTO tbl`,
/// `UPDATE tbl`, `DELETE FROM tbl`) and ORM table declarations so `resolve.rs` links
/// code directly to SQL `NodeKind::Table` definitions!
/// Extracts string literal contents (skipping all comments) along with their 1-based start line,
/// collapsing internal newlines to spaces so multi-line SQL queries inside strings can be scanned
/// without ever mistaking prose comments for SQL queries.
fn extract_string_literals_with_lines(content: &str, style: CommentStyle) -> Vec<(u32, String)> {
    let bytes = content.as_bytes();
    let len = bytes.len();
    let mut literals: Vec<(u32, String)> = Vec::new();
    let mut i = 0usize;
    let mut line_no: u32 = 1;
    let mut block_comment_depth: usize = 0;

    while i < len {
        let b = bytes[i];
        if b == b'\n' {
            line_no += 1;
            i += 1;
            continue;
        }
        if block_comment_depth > 0 {
            if style == CommentStyle::Rust && b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                block_comment_depth += 1;
                i += 2;
            } else if b == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                block_comment_depth -= 1;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }

        // Skip line and block comments completely.
        match style {
            CommentStyle::Rust | CommentStyle::CStyle => {
                if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
                    while i < len && bytes[i] != b'\n' {
                        i += 1;
                    }
                    continue;
                }
                if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                    block_comment_depth = 1;
                    i += 2;
                    continue;
                }
            }
            CommentStyle::Hash => {
                if b == b'#' {
                    while i < len && bytes[i] != b'\n' {
                        i += 1;
                    }
                    continue;
                }
            }
        }

        // Rust raw string literal: r"...", r#"..."#, br#"..."#
        if style == CommentStyle::Rust {
            if let Some((plen, hashes)) = match_rust_raw_string_start(bytes, i) {
                let start_line = line_no;
                i += plen;
                let mut buf = Vec::new();
                while i < len {
                    let ch = bytes[i];
                    if ch == b'"'
                        && i + hashes < len
                        && bytes[i + 1..=i + hashes].iter().all(|&c| c == b'#')
                    {
                        i += 1 + hashes;
                        break;
                    }
                    if ch == b'\n' {
                        line_no += 1;
                        buf.push(b' ');
                    } else if ch != b'\r' {
                        buf.push(ch);
                    }
                    i += 1;
                }
                if !buf.is_empty() {
                    literals.push((start_line, String::from_utf8_lossy(&buf).into_owned()));
                }
                continue;
            }
        }

        // Triple-quoted string literal (`"""..."""`, or `'''...'''` for Hash languages)
        if ((b == b'"') || (style == CommentStyle::Hash && b == b'\''))
            && i + 2 < len
            && bytes[i + 1] == b
            && bytes[i + 2] == b
        {
            let q = b;
            let start_line = line_no;
            i += 3;
            let mut buf = Vec::new();
            while i < len {
                if bytes[i] == q && i + 2 < len && bytes[i + 1] == q && bytes[i + 2] == q {
                    i += 3;
                    break;
                }
                if bytes[i] == b'\\' && i + 1 < len {
                    if bytes[i + 1] == b'\n' {
                        line_no += 1;
                        buf.push(b' ');
                    } else {
                        buf.push(bytes[i + 1]);
                    }
                    i += 2;
                    continue;
                }
                if bytes[i] == b'\n' {
                    line_no += 1;
                    buf.push(b' ');
                } else if bytes[i] != b'\r' {
                    buf.push(bytes[i]);
                }
                i += 1;
            }
            if !buf.is_empty() {
                literals.push((start_line, String::from_utf8_lossy(&buf).into_owned()));
            }
            continue;
        }

        // Regular quoted string (`"..."`, `` `...` ``, or `'...'` in non-Rust)
        let is_str_start = b == b'"'
            || (style == CommentStyle::CStyle && b == b'`')
            || (style != CommentStyle::Rust && b == b'\'');
        if is_str_start {
            let q = b;
            let start_line = line_no;
            i += 1;
            let mut buf = Vec::new();
            while i < len {
                let ch = bytes[i];
                if ch == b'\\' && i + 1 < len {
                    if bytes[i + 1] == b'\n' {
                        line_no += 1;
                        buf.push(b' ');
                    } else if matches!(bytes[i + 1], b'n' | b'r' | b't') {
                        buf.push(b' ');
                    } else {
                        buf.push(bytes[i + 1]);
                    }
                    i += 2;
                    continue;
                }
                if ch == q {
                    i += 1;
                    break;
                }
                if ch == b'\n' {
                    line_no += 1;
                    if style == CommentStyle::Rust || q == b'`' {
                        buf.push(b' ');
                        i += 1;
                        continue;
                    } else {
                        i += 1;
                        break;
                    }
                }
                if ch != b'\r' {
                    buf.push(ch);
                }
                i += 1;
            }
            if !buf.is_empty() {
                literals.push((start_line, String::from_utf8_lossy(&buf).into_owned()));
            }
            continue;
        }

        i += 1;
    }

    literals
}

/// Strips comments from source while preserving string literals and line count,
/// used for ORM table-name annotations (`__tablename__`, `#[table_name = ...]`, `@Table(...)`).
fn strip_comments_keep_strings(content: &str, style: CommentStyle) -> Vec<String> {
    let bytes = content.as_bytes();
    let len = bytes.len();
    let mut out = Vec::with_capacity(len);
    let mut i = 0usize;
    let mut block_depth: usize = 0;
    let mut in_string: Option<u8> = None;

    while i < len {
        let b = bytes[i];
        if b == b'\n' {
            out.push(b'\n');
            if style != CommentStyle::Rust && in_string != Some(b'`') {
                in_string = None;
            }
            i += 1;
            continue;
        }
        if block_depth > 0 {
            if style == CommentStyle::Rust && b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                block_depth += 1;
                out.extend_from_slice(b"  ");
                i += 2;
            } else if b == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                block_depth -= 1;
                out.extend_from_slice(b"  ");
                i += 2;
            } else {
                out.push(b' ');
                i += 1;
            }
            continue;
        }
        if let Some(q) = in_string {
            out.push(b);
            if b == b'\\' && i + 1 < len && bytes[i + 1] != b'\n' {
                out.push(bytes[i + 1]);
                i += 2;
                continue;
            }
            if b == q {
                in_string = None;
            }
            i += 1;
            continue;
        }
        match style {
            CommentStyle::Rust | CommentStyle::CStyle => {
                if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
                    while i < len && bytes[i] != b'\n' {
                        out.push(b' ');
                        i += 1;
                    }
                    continue;
                }
                if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                    block_depth = 1;
                    out.extend_from_slice(b"  ");
                    i += 2;
                    continue;
                }
                if b == b'"' || (style == CommentStyle::CStyle && b == b'`') {
                    in_string = Some(b);
                }
            }
            CommentStyle::Hash => {
                if b == b'#' {
                    while i < len && bytes[i] != b'\n' {
                        out.push(b' ');
                        i += 1;
                    }
                    continue;
                }
                if b == b'"' || b == b'\'' {
                    in_string = Some(b);
                }
            }
        }
        out.push(b);
        i += 1;
    }

    String::from_utf8_lossy(&out)
        .split('\n')
        .map(str::to_string)
        .collect()
}

pub(crate) fn extract_inline_sql_table_refs(
    rel_path: &str,
    language: &str,
    content: &str,
    nodes: &[RawNode],
    fn_spans: &[(u32, u32, String)],
    unresolved_calls: &mut Vec<(String, String, String)>,
) {
    let file_id = format!("file::{rel_path}");
    let anchors: Vec<(u32, String)> = nodes
        .iter()
        .filter(|n| {
            n.kind != NodeKind::File && n.kind != NodeKind::Rationale && n.kind != NodeKind::Adr
        })
        .map(|n| (n.source_line, n.canonical_id.clone()))
        .collect();

    let style = comment_style_for_lang(language);
    let mut seen: HashSet<(String, String, String)> = HashSet::new();

    let anchor_for = |line_no: u32| -> String {
        if let Some((_, _, id)) = fn_spans
            .iter()
            .filter(|(s, e, _)| *s <= line_no && line_no <= *e)
            .min_by_key(|(s, e, _)| e.saturating_sub(*s))
        {
            return id.clone();
        }
        anchors
            .iter()
            .filter(|(l, _)| *l <= line_no)
            .max_by_key(|(l, _)| *l)
            .map(|(_, id)| id.clone())
            .unwrap_or_else(|| file_id.clone())
    };

    // 1. ORM table name hints on non-comment lines:
    //    `__tablename__ = "users"`, `#[table_name = "users"]`, `@Table(name = "users")`
    let code_lines = strip_comments_keep_strings(content, style);
    for (idx, line) in code_lines.iter().enumerate() {
        let line_no = (idx + 1) as u32;
        if line.contains("__tablename__") || line.contains("table_name") || line.contains("@Table(")
        {
            if let Some(tbl) = extract_quoted_string(line) {
                let norm = tbl.trim().to_ascii_lowercase();
                if is_plausible_sql_ident(&norm) {
                    let src = anchor_for(line_no);
                    let key = (src, norm, "reads_table".to_string());
                    if seen.insert(key.clone()) {
                        unresolved_calls.push(key);
                    }
                }
            }
        }
    }

    // 2. Embedded SQL DML strictly inside string literals (single-line or multi-line), never comments.
    for (line_no, lit) in extract_string_literals_with_lines(content, style) {
        let collapsed: String = lit.split_whitespace().collect::<Vec<_>>().join(" ");
        let upper = collapsed.to_ascii_uppercase();
        let padded = format!(" {collapsed} ");
        let padded_upper = format!(" {upper} ");

        let has_select = padded_upper.contains(" SELECT ");
        let has_insert = padded_upper.contains(" INSERT INTO ");
        let has_update = padded_upper.contains(" UPDATE ") && padded_upper.contains(" SET ");
        let has_delete = padded_upper.contains(" DELETE FROM ");

        if !has_select && !has_insert && !has_update && !has_delete {
            continue;
        }
        let src = anchor_for(line_no);

        if has_select {
            for kw in [" FROM ", " JOIN "] {
                for tbl in extract_tables_after_keyword(&padded, &padded_upper, kw) {
                    let key = (src.clone(), tbl, "reads_table".to_string());
                    if seen.insert(key.clone()) {
                        unresolved_calls.push(key);
                    }
                }
            }
        }
        if has_insert {
            for tbl in extract_tables_after_keyword(&padded, &padded_upper, " INSERT INTO ") {
                let key = (src.clone(), tbl, "writes_table".to_string());
                if seen.insert(key.clone()) {
                    unresolved_calls.push(key);
                }
            }
        }
        if has_update {
            for tbl in extract_tables_after_keyword(&padded, &padded_upper, " UPDATE ") {
                let key = (src.clone(), tbl, "writes_table".to_string());
                if seen.insert(key.clone()) {
                    unresolved_calls.push(key);
                }
            }
        }
        if has_delete {
            for tbl in extract_tables_after_keyword(&padded, &padded_upper, " DELETE FROM ") {
                let key = (src.clone(), tbl, "writes_table".to_string());
                if seen.insert(key.clone()) {
                    unresolved_calls.push(key);
                }
            }
        }
    }
}

fn extract_tables_after_keyword(orig: &str, upper: &str, kw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    while let Some(rel) = upper[offset..].find(kw) {
        let start = offset + rel + kw.len();
        let rest = orig[start..].trim_start();
        let token = rest
            .split(|c: char| {
                c.is_ascii_whitespace() || matches!(c, '(' | ')' | ',' | ';' | '"' | '\'' | '`')
            })
            .next()
            .unwrap_or("")
            .trim_matches(['"', '`', '[', ']']);
        let norm = token
            .rsplit('.')
            .next()
            .unwrap_or(token)
            .to_ascii_lowercase();
        if is_plausible_sql_ident(&norm) {
            out.push(norm);
        }
        offset = start;
    }
    out
}

fn is_plausible_sql_ident(s: &str) -> bool {
    if s.len() < 2 || s.len() > 64 {
        return false;
    }
    if !s.bytes().next().map(is_ident_start).unwrap_or(false)
        || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return false;
    }
    !matches!(
        s,
        "select"
            | "from"
            | "where"
            | "into"
            | "values"
            | "set"
            | "join"
            | "inner"
            | "left"
            | "right"
            | "outer"
            | "on"
            | "as"
            | "and"
            | "or"
            | "not"
            | "null"
            | "true"
            | "false"
            | "table"
            | "index"
            | "view"
            | "dual"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_rust_trait_impl_rationale_and_adr() {
        let src = r#"
use crate::crypto::{sha256_hex, ct_eq};

// WHY: Constant-time comparison avoids timing side-channels per ADR-0012 and RFC-9562.
pub trait Hasher {
    fn digest(&self, data: &[u8]) -> String;
}

pub struct FastHasher;

impl Hasher for FastHasher {
    fn digest(&self, data: &[u8]) -> String {
        sha256_hex(data)
    }
}
"#;
        let unit = extract_code_file("src/hash.rs", "rust", src);
        assert!(unit
            .nodes
            .iter()
            .any(|n| n.kind == NodeKind::Trait && n.label == "Hasher"));
        assert!(unit
            .nodes
            .iter()
            .any(|n| n.kind == NodeKind::Struct && n.label == "FastHasher"));
        assert!(unit
            .nodes
            .iter()
            .any(|n| n.kind == NodeKind::Method && n.label == "digest"));
        assert!(unit.nodes.iter().any(|n| n.kind == NodeKind::Rationale));
        assert!(unit
            .nodes
            .iter()
            .any(|n| n.kind == NodeKind::Adr && n.label == "ADR-0012"));
        assert!(unit
            .nodes
            .iter()
            .any(|n| n.kind == NodeKind::Adr && n.label == "RFC-9562"));
        assert!(unit.edges.iter().any(|e| e.relation == "implements"));
        assert!(unit.edges.iter().any(|e| e.relation == "rationale_for"));
        assert!(unit.edges.iter().any(|e| e.relation == "cites"));
        assert!(unit
            .unresolved_calls
            .iter()
            .any(|(_, tgt, rel)| tgt == "sha256_hex" && rel == "calls"));
    }

    #[test]
    fn extracts_all_twelve_languages_plus_vue_sfc() {
        // Python
        let py = extract_code_file(
            "app/svc.py",
            "python",
            "from abc import ABC, abstractmethod\nclass Store(ABC):\n    @abstractmethod\n    def save(self): pass\nclass SqlStore(Store):\n    def save(self):\n        write_db()\n",
        );
        assert!(py
            .nodes
            .iter()
            .any(|n| n.label == "Store" && n.kind == NodeKind::Interface));
        assert!(py
            .nodes
            .iter()
            .any(|n| n.label == "SqlStore" && n.kind == NodeKind::Class));

        // Vue SFC + TypeScript
        let vue = extract_code_file(
            "ui/App.vue",
            "vue",
            "<template><div/></template>\n<script lang=\"ts\">\nimport { api } from './api';\ninterface Greeter { greet(): string; }\nexport class WebGreeter implements Greeter {\n  greet() { return api(); }\n}\n</script>\n",
        );
        assert!(vue
            .nodes
            .iter()
            .any(|n| n.label == "Greeter" && n.kind == NodeKind::Interface));
        assert!(vue
            .nodes
            .iter()
            .any(|n| n.label == "WebGreeter" && n.kind == NodeKind::Class));

        // Go
        let go = extract_code_file(
            "pkg/runner.go",
            "go",
            "package pkg\nimport \"fmt\"\ntype Runner interface {\n  Run() error\n}\ntype Job struct{}\nfunc (j *Job) Run() error { return helper() }\n",
        );
        assert!(go
            .nodes
            .iter()
            .any(|n| n.label == "Runner" && n.kind == NodeKind::Interface));
        assert!(go
            .nodes
            .iter()
            .any(|n| n.label == "Job" && n.kind == NodeKind::Struct));
        assert!(go.nodes.iter().any(|n| {
            n.label == "Run" && n.metadata.get("receiver").map(String::as_str) == Some("Job")
        }));

        // Java
        let java = extract_code_file(
            "src/Svc.java",
            "java",
            "package demo;\nimport java.util.List;\npublic interface Auth { boolean check(); }\npublic class JwtAuth implements Auth {\n  public boolean check() { return verifyToken(); }\n}\n",
        );
        assert!(java
            .nodes
            .iter()
            .any(|n| n.label == "Auth" && n.kind == NodeKind::Interface));
        assert!(java
            .nodes
            .iter()
            .any(|n| n.label == "JwtAuth" && n.kind == NodeKind::Class));

        // C++
        let cpp = extract_code_file(
            "src/net.cpp",
            "cpp",
            "#include \"net.hpp\"\nnamespace net {\nclass Socket {};\nint open_conn() { return dial(); }\n}\n",
        );
        assert!(cpp
            .nodes
            .iter()
            .any(|n| n.label == "Socket" && n.kind == NodeKind::Class));
        assert!(cpp
            .nodes
            .iter()
            .any(|n| n.label == "open_conn" && n.kind == NodeKind::Function));

        // C#
        let cs = extract_code_file(
            "src/Repo.cs",
            "csharp",
            "using System;\nnamespace App {\npublic interface IRepo { void Save(); }\npublic class Repo : IRepo { public void Save() { Persist(); } }\n}\n",
        );
        assert!(cs
            .nodes
            .iter()
            .any(|n| n.label == "IRepo" && n.kind == NodeKind::Interface));
        assert!(cs
            .nodes
            .iter()
            .any(|n| n.label == "Repo" && n.kind == NodeKind::Class));

        // Swift
        let swift = extract_code_file(
            "Sources/App.swift",
            "swift",
            "import Foundation\nprotocol Loader {}\nstruct FileLoader: Loader {\n  func load() { readDisk() }\n}\n",
        );
        assert!(swift
            .nodes
            .iter()
            .any(|n| n.label == "Loader" && n.kind == NodeKind::Interface));
        assert!(swift
            .nodes
            .iter()
            .any(|n| n.label == "load" && n.kind == NodeKind::Method));

        // Kotlin
        let kt = extract_code_file(
            "src/Main.kt",
            "kotlin",
            "package app\nimport kotlin.io.*\nclass Service {\n  suspend fun fetch() { callApi() }\n}\n",
        );
        assert!(kt
            .nodes
            .iter()
            .any(|n| n.label == "Service" && n.kind == NodeKind::Class));
        assert!(kt
            .nodes
            .iter()
            .any(|n| n.label == "fetch" && n.kind == NodeKind::Method));

        // Ruby
        let rb = extract_code_file(
            "lib/worker.rb",
            "ruby",
            "require_relative 'base'\nclass Worker < Base\n  def perform\n    dispatch_job()\n  end\nend\n",
        );
        assert!(rb
            .nodes
            .iter()
            .any(|n| n.label == "Worker" && n.kind == NodeKind::Class));
        assert!(rb
            .nodes
            .iter()
            .any(|n| n.label == "perform" && n.kind == NodeKind::Method));

        // PHP
        let php = extract_code_file(
            "src/Ctrl.php",
            "php",
            "<?php\nuse App\\Service;\nclass Ctrl {\n  public function index() { renderView(); }\n}\n",
        );
        assert!(php
            .nodes
            .iter()
            .any(|n| n.label == "Ctrl" && n.kind == NodeKind::Class));
        assert!(php
            .nodes
            .iter()
            .any(|n| n.label == "index" && n.kind == NodeKind::Method));

        // Bash with variable tracking in `source`
        let sh = extract_code_file(
            "scripts/deploy.sh",
            "bash",
            "LIB_DIR=\"scripts/lib\"\nsource \"$LIB_DIR/common.sh\"\nrun_deploy() {\n  sync_artifacts\n}\n",
        );
        assert!(sh
            .nodes
            .iter()
            .any(|n| n.label == "run_deploy" && n.kind == NodeKind::Function));
        assert!(sh
            .unresolved_calls
            .iter()
            .any(|(_, tgt, rel)| tgt == "scripts/lib/common.sh" && rel == "imports"));

        // Non-ASCII UTF-8 inside bash variable expansion must not corrupt into mojibake
        let sh_utf8 = extract_code_file(
            "scripts/café.sh",
            "bash",
            "DIR=\"café\"\nsource \"$DIR/über_日本語.sh\"\n",
        );
        assert!(sh_utf8
            .unresolved_calls
            .iter()
            .any(|(_, tgt, rel)| tgt == "café/über_日本語.sh" && rel == "imports"));
    }

    #[test]
    fn parsing_multiline_rust_fn_nested_fn_strings_and_sql_comments() {
        let rust_src = r##"
fn helper_a() {}
fn helper_b() {}
fn helper_after_nested() {}

pub fn multiline_header(
    first: usize,
    second: &str,
) -> usize
where
    usize: Copy,
{
    helper_a();
    fn inner_local() {
        helper_b();
    }
    inner_local();
    helper_after_nested();
    let multi = "
fn phantom_from_double_quote() {}
";
    let raw_multi = r#"
fn phantom_from_raw_string() {}
"#;
    let _ = (multi, raw_multi);
    // select the cheapest item from orders
    let q = "SELECT id, total
        FROM invoices
        JOIN customers ON invoices.customer_id = customers.id";
    let _ = q;
    first + second.len()
}
"##;
        let unit = extract_code_file("src/billing.rs", "rust", rust_src);
        assert_eq!(unit.tier, "line_heuristics");

        let outer = "rust::src/billing.rs::multiline_header";
        let helper_a = "rust::src/billing.rs::helper_a";
        let helper_b = "rust::src/billing.rs::helper_b";
        let helper_after = "rust::src/billing.rs::helper_after_nested";
        let inner = "rust::src/billing.rs::inner_local";

        // Multi-line fn header keeps calls attributed to the fn, not the file node.
        assert!(
            unit.edges
                .iter()
                .any(|e| e.src_canonical == outer && e.tgt_canonical == helper_a && e.relation == "calls"),
            "multiline_header must call helper_a, edges: {:?}",
            unit.edges
        );
        // Nested fn keeps its own calls AND does not end the outer fn.
        assert!(
            unit.edges
                .iter()
                .any(|e| e.src_canonical == inner && e.tgt_canonical == helper_b && e.relation == "calls"),
            "inner_local must call helper_b"
        );
        assert!(
            unit.edges
                .iter()
                .any(|e| e.src_canonical == outer && e.tgt_canonical == helper_after && e.relation == "calls"),
            "multiline_header must still own calls after nested fn closes"
        );
        // Multi-line strings must not become phantom functions.
        assert!(
            !unit.nodes.iter().any(|n| n.label.starts_with("phantom_")),
            "multi-line string contents must not produce phantom functions: {:?}",
            unit.nodes.iter().map(|n| &n.label).collect::<Vec<_>>()
        );
        // Comment must NOT produce SQL reads_table, while multi-line SQL string MUST.
        assert!(
            !unit
                .unresolved_calls
                .iter()
                .any(|(_, tgt, rel)| tgt == "orders" && rel == "reads_table"),
            "comment must not be parsed as SQL query"
        );
        assert!(
            unit.unresolved_calls
                .iter()
                .any(|(src, tgt, rel)| src == outer && tgt == "invoices" && rel == "reads_table"),
            "multi-line SQL SELECT..FROM must extract invoices"
        );
        assert!(
            unit.unresolved_calls
                .iter()
                .any(|(src, tgt, rel)| src == outer && tgt == "customers" && rel == "reads_table"),
            "multi-line SQL JOIN must extract customers"
        );

        // Python comment vs multi-line triple-quoted SQL string.
        let py_src = r#"
def cheapest():
    # select the cheapest item from orders
    q = """
        SELECT id
        FROM products
    """
    return q
"#;
        let py_unit = extract_code_file("src/shop.py", "python", py_src);
        assert_eq!(py_unit.tier, "line_heuristics");
        assert!(
            !py_unit
                .unresolved_calls
                .iter()
                .any(|(_, tgt, rel)| tgt == "orders" && rel == "reads_table"),
            "Python comment must not produce reads_table for orders"
        );
        assert!(
            py_unit
                .unresolved_calls
                .iter()
                .any(|(_, tgt, rel)| tgt == "products" && rel == "reads_table"),
            "Python multi-line SQL string must produce reads_table for products"
        );
    }
}
