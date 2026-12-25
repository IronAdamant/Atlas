//! Structured non-code extractors:
//! - Markdown (CommonMark ATX headings, YAML frontmatter, `[[wikilinks]]`, inline `` `Symbol` ``,
//!   `ADR/RFC` citations, plus root-confined `velum`-redacted [`get_section`])
//! - SQL DDL/DML (tables, views, functions, procedures, triggers, indexes, `REFERENCES`,
//!   `WITH` CTEs, `SELECT`/`INSERT`/`UPDATE`/`DELETE`, plus optional read-only `psql` introspection)
//! - Terraform / HCL (`resource`, `data`, `module`, `variable`, `output`, `provider` — secret-redacted)
//! - MCP Configs (`.mcp.json`, `mcp.json`, `claude_desktop_config.json` — env var KEYS ONLY!)
//! - Package & Workspace Manifests (`Cargo.toml`, `package.json`, `pyproject.toml`, `go.mod`,
//!   `pom.xml`, `.github/workflows/*.yml` with `run:` Bash extraction and `uses:` actions)

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Component, Path};
use std::time::Duration;

use crate::extract_code::{
    extract_code_file, extract_rationale_and_adrs, find_adr_rfc_citations, Extractor,
};
use crate::types::{Confidence, ExtractedUnit, NodeKind, RawEdge, RawNode};
use crate::velum::crypto::sha256_hex;
use crate::velum::json::JsonValue;
use crate::velum::os_tools::{probe_binary, run_with_deadline, ToolLedgerEntry, ToolLedgerState};
use crate::velum::privacy::{redact, PrivacyMode};
use crate::velum::toml::{parse as parse_toml, TomlValue};

pub struct StructuredExtractor;

impl Extractor for StructuredExtractor {
    fn name(&self) -> &'static str {
        "structured_modal"
    }

    fn supports(&self, language: &str, _rel_path: &str) -> bool {
        matches!(
            language,
            "markdown" | "sql" | "terraform" | "mcp_config" | "manifest"
        )
    }

    fn extract(&self, rel_path: &str, language: &str, content: &str) -> ExtractedUnit {
        let content = content.strip_prefix('\u{FEFF}').unwrap_or(content);
        match language {
            "markdown" => extract_markdown(rel_path, content),
            "sql" => extract_sql(rel_path, content),
            "terraform" => extract_terraform(rel_path, content),
            "mcp_config" => extract_mcp_config(rel_path, content),
            "manifest" => extract_manifest(rel_path, content),
            _ => empty_unit(rel_path, language, content),
        }
    }
}

fn empty_unit(rel_path: &str, language: &str, content: &str) -> ExtractedUnit {
    ExtractedUnit {
        source_file: rel_path.replace('\\', "/"),
        content_sha256: sha256_hex(content.as_bytes()),
        language: language.to_string(),
        tier: "line_heuristics".to_string(),
        nodes: Vec::new(),
        edges: Vec::new(),
        hyperedges: Vec::new(),
        unresolved_calls: Vec::new(),
    }
}

fn redact_safe(input: &str) -> String {
    match redact(input, PrivacyMode::Redact) {
        Ok(r) => r.text,
        Err(_) => "[REDACTED:privacy_budget]".to_string(),
    }
}

fn make_edge(
    src: &str,
    tgt: &str,
    relation: &str,
    confidence: Confidence,
    rel_path: &str,
    line: u32,
    context: &str,
) -> RawEdge {
    RawEdge {
        src_canonical: src.to_string(),
        tgt_canonical: tgt.to_string(),
        relation: relation.to_string(),
        confidence,
        confidence_score: confidence.default_score(),
        weight: 1.0,
        context: context.to_string(),
        source_file: rel_path.to_string(),
        source_location: format!("{rel_path}:{}", line.max(1)),
        metadata: BTreeMap::new(),
    }
}

fn slugify(text: &str) -> String {
    let mut out = String::new();
    let mut last_dash = false;
    for ch in text.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash && !out.is_empty() {
            out.push('-');
            last_dash = true;
        }
    }
    out.trim_end_matches('-').to_string()
}

// ===========================================================================
// 1. Markdown Extractor & Root-Confined `get_section`
// ===========================================================================

/// Extracts Markdown documents: YAML frontmatter, ATX headings (`#..######`),
/// `[[wikilinks]]`, inline code-span `` `Symbol` `` references, and `ADR`/`RFC` citations.
pub fn extract_markdown(rel_path: &str, content: &str) -> ExtractedUnit {
    let content = content.strip_prefix('\u{FEFF}').unwrap_or(content);
    let norm_path = rel_path.replace('\\', "/");
    let sha = sha256_hex(content.as_bytes());
    let doc_id = format!("doc::{norm_path}");

    let mut doc_meta = BTreeMap::new();
    let lines: Vec<&str> = content.lines().collect();
    let mut start_idx = 0usize;

    // Parse optional YAML frontmatter (`---` ... `---`)
    if lines.first().map(|l| l.trim()) == Some("---") {
        for (i, line) in lines.iter().enumerate().skip(1) {
            if line.trim() == "---" {
                start_idx = i + 1;
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim().to_ascii_lowercase();
                let val = redact_safe(v.trim().trim_matches(['"', '\'']));
                if !key.is_empty() && !val.is_empty() {
                    doc_meta.insert(format!("fm_{key}"), val);
                }
            }
        }
    }

    let doc_label = doc_meta
        .get("fm_title")
        .cloned()
        .unwrap_or_else(|| norm_path.clone());

    let mut nodes = vec![RawNode {
        canonical_id: doc_id.clone(),
        label: doc_label,
        kind: NodeKind::Document,
        language: "markdown".to_string(),
        source_file: norm_path.clone(),
        source_line: 1,
        confidence: Confidence::Extracted,
        rationale: None,
        metadata: doc_meta,
    }];
    let mut edges: Vec<RawEdge> = Vec::new();
    let mut unresolved_calls: Vec<(String, String, String)> = Vec::new();
    let mut seen_nodes: HashSet<String> = HashSet::from([doc_id.clone()]);
    let mut seen_refs: HashSet<(String, String)> = HashSet::new();

    // Stack of (heading_level, canonical_id)
    let mut heading_stack: Vec<(usize, String)> = Vec::new();
    let mut in_fence = false;
    let mut fence_char = b'`';

    for (idx, line) in lines.iter().enumerate().skip(start_idx) {
        let line_no = (idx + 1) as u32;
        let trimmed = line.trim_start();

        // Fenced code blocks (` ``` ` or ` ~~~ `)
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            let fc = trimmed.as_bytes()[0];
            if !in_fence {
                in_fence = true;
                fence_char = fc;
            } else if fc == fence_char {
                in_fence = false;
            }
            continue;
        }
        if in_fence {
            continue;
        }

        // CommonMark ATX heading (`#` .. `######` followed by space/tab)
        if let Some((level, title)) = parse_atx_heading(trimmed) {
            let safe_title = redact_safe(title);
            let mut slug = slugify(&safe_title);
            if slug.is_empty() {
                slug = format!("h{level}-l{line_no}");
            }
            let mut hid = format!("doc::{norm_path}::{slug}");
            if seen_nodes.contains(&hid) {
                hid = format!("doc::{norm_path}::{slug}-{line_no}");
            }
            seen_nodes.insert(hid.clone());

            while let Some((lvl, _)) = heading_stack.last() {
                if *lvl >= level {
                    heading_stack.pop();
                } else {
                    break;
                }
            }
            let parent = heading_stack
                .last()
                .map(|(_, id)| id.clone())
                .unwrap_or_else(|| doc_id.clone());

            nodes.push(RawNode {
                canonical_id: hid.clone(),
                label: safe_title,
                kind: NodeKind::Heading,
                language: "markdown".to_string(),
                source_file: norm_path.clone(),
                source_line: line_no,
                confidence: Confidence::Extracted,
                rationale: None,
                metadata: BTreeMap::from([("level".to_string(), level.to_string())]),
            });
            edges.push(make_edge(
                &parent,
                &hid,
                "contains",
                Confidence::Extracted,
                &norm_path,
                line_no,
                "markdown heading",
            ));
            heading_stack.push((level, hid));
        }

        let current_anchor = heading_stack
            .last()
            .map(|(_, id)| id.clone())
            .unwrap_or_else(|| doc_id.clone());

        // `[[wikilinks]]` and `[[target|alias]]`
        for target in scan_wikilinks(line) {
            if seen_refs.insert((current_anchor.clone(), target.clone())) {
                unresolved_calls.push((current_anchor.clone(), target, "references".to_string()));
            }
        }

        // Inline code spans `` `Symbol` `` -> `heading --references--> symbol`
        for sym in scan_inline_code_symbols(line) {
            if seen_refs.insert((current_anchor.clone(), sym.clone())) {
                unresolved_calls.push((current_anchor.clone(), sym, "references".to_string()));
            }
        }

        // `ADR-NNNN` / `RFC-NNNN` citations
        for cite in find_adr_rfc_citations(line) {
            let adr_id = format!("adr::{cite}");
            if seen_nodes.insert(adr_id.clone()) {
                nodes.push(RawNode {
                    canonical_id: adr_id.clone(),
                    label: cite.clone(),
                    kind: NodeKind::Adr,
                    language: "docs".to_string(),
                    source_file: norm_path.clone(),
                    source_line: line_no,
                    confidence: Confidence::Extracted,
                    rationale: None,
                    metadata: BTreeMap::new(),
                });
            }
            if seen_refs.insert((current_anchor.clone(), adr_id.clone())) {
                edges.push(make_edge(
                    &current_anchor,
                    &adr_id,
                    "cites",
                    Confidence::Extracted,
                    &norm_path,
                    line_no,
                    "markdown ADR/RFC citation",
                ));
            }
        }
    }

    ExtractedUnit {
        source_file: norm_path,
        content_sha256: sha,
        language: "markdown".to_string(),
        tier: "line_heuristics".to_string(),
        nodes,
        edges,
        hyperedges: Vec::new(),
        unresolved_calls,
    }
}

fn parse_atx_heading(trimmed: &str) -> Option<(usize, &str)> {
    let bytes = trimmed.as_bytes();
    let mut hashes = 0usize;
    while hashes < bytes.len() && hashes < 7 && bytes[hashes] == b'#' {
        hashes += 1;
    }
    if !(1..=6).contains(&hashes) {
        return None;
    }
    let rest = &trimmed[hashes..];
    if !rest.is_empty() && !rest.starts_with(' ') && !rest.starts_with('\t') {
        return None;
    }
    let title = rest.trim().trim_end_matches('#').trim();
    if title.is_empty() {
        None
    } else {
        Some((hashes, title))
    }
}

fn scan_wikilinks(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    while let Some(rel) = line[offset..].find("[[") {
        let start = offset + rel + 2;
        if let Some(end_rel) = line[start..].find("]]") {
            let inner = &line[start..start + end_rel];
            let target = inner.split('|').next().unwrap_or(inner).trim();
            if !target.is_empty() && target.len() <= 160 {
                out.push(target.to_string());
            }
            offset = start + end_rel + 2;
        } else {
            break;
        }
    }
    out
}

pub(crate) fn scan_inline_code_symbols(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'`' {
            // Skip multi-backtick fences
            if i + 1 < bytes.len() && bytes[i + 1] == b'`' {
                while i < bytes.len() && bytes[i] == b'`' {
                    i += 1;
                }
                continue;
            }
            if let Some(end_rel) = line[i + 1..].find('`') {
                let raw = line[i + 1..i + 1 + end_rel].trim();
                let clean = raw.trim_end_matches("()");
                if clean.len() >= 3
                    && clean.len() <= 120
                    && !clean.contains(char::is_whitespace)
                    && clean.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b':')
                    })
                    && clean.bytes().any(|b| b.is_ascii_alphabetic())
                {
                    out.push(clean.to_string());
                }
                i = i + 1 + end_rel + 1;
                continue;
            }
        }
        i += 1;
    }
    out
}

/// Read-time root-confined, symlink-blocking, sensitive-path-guarded,
/// `velum::privacy`-redacted Markdown/documentation section reader.
///
/// Strictly rejects `..` path traversal, absolute paths, drive/ADS `:`, NUL bytes,
/// DOS device names, symlinks/junctions, sensitive/protected paths (`.env*`, `.git`,
/// `.sigillum`, `.ssh`, `*secret*`), non-documentation extensions, and files exceeding
/// [`crate::detect::DEFAULT_MAX_TEXT_BYTES`].
pub fn get_section(root: &Path, rel_file: &str, heading: &str) -> Result<String, String> {
    crate::path_guards::validate_section_rel_path(rel_file)?;
    let rel_path = Path::new(rel_file);

    let canon_root = fs::canonicalize(root)
        .map_err(|e| format!("failed to canonicalize root {}: {e}", root.display()))?;

    // Check EVERY intermediate component and the final file for symlinks/junctions!
    let mut cur = canon_root.clone();
    for comp in rel_path.components() {
        if let Component::Normal(seg) = comp {
            cur.push(seg);
            let meta = fs::symlink_metadata(&cur)
                .map_err(|e| format!("path not accessible '{}': {e}", rel_file))?;
            if crate::detect::is_symlink_or_reparse(&meta) {
                return Err(format!(
                    "policy denied: symlink access rejected: {rel_file}"
                ));
            }
        }
    }

    let canon_file = fs::canonicalize(&cur)
        .map_err(|e| format!("failed to canonicalize '{}': {e}", rel_file))?;
    if !canon_file.starts_with(&canon_root) {
        return Err(format!(
            "policy denied: path escapes repository root: {rel_file}"
        ));
    }
    if let Ok(canon_rel) = canon_file.strip_prefix(&canon_root) {
        let canon_rel_str = canon_rel.to_string_lossy().replace('\\', "/");
        if crate::detect::is_sensitive_path(&canon_rel_str) {
            return Err(format!(
                "policy denied: sensitive or protected path rejected: {rel_file}"
            ));
        }
    }
    if !canon_file.is_file() {
        return Err(format!("target is not a regular file: {rel_file}"));
    }

    let bytes =
        crate::path_guards::read_bounded_bytes(&canon_file, crate::detect::DEFAULT_MAX_TEXT_BYTES)
            .map_err(|e| {
                if e.contains("exceeds maximum") || e.contains("exceeded maximum") {
                    format!("policy denied: {e}")
                } else {
                    format!("failed to read '{rel_file}': {e}")
                }
            })?;
    let raw_owned = String::from_utf8(bytes)
        .map_err(|e| format!("failed to decode UTF-8 in '{rel_file}': {e}"))?;
    let raw = raw_owned.strip_prefix('\u{FEFF}').unwrap_or(&raw_owned);

    let target_norm = heading
        .trim()
        .trim_start_matches('#')
        .trim()
        .to_ascii_lowercase();
    let target_slug = slugify(&target_norm);
    if target_norm.is_empty() {
        return Err("heading query is empty".to_string());
    }

    let mut matched_level: Option<usize> = None;
    let mut section_lines: Vec<&str> = Vec::new();
    let mut in_fence = false;
    let mut fence_char = b'`';

    for line in raw.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            let fc = trimmed.as_bytes()[0];
            if !in_fence {
                in_fence = true;
                fence_char = fc;
            } else if fc == fence_char {
                in_fence = false;
            }
            if matched_level.is_some() {
                section_lines.push(line);
            }
            continue;
        }

        if !in_fence {
            if let Some((lvl, title)) = parse_atx_heading(trimmed) {
                if let Some(active_lvl) = matched_level {
                    if lvl <= active_lvl {
                        break;
                    }
                } else {
                    let t_lower = title.to_ascii_lowercase();
                    if t_lower == target_norm || slugify(&t_lower) == target_slug {
                        matched_level = Some(lvl);
                        section_lines.push(line);
                        continue;
                    }
                }
            }
        }

        if matched_level.is_some() {
            section_lines.push(line);
        }
    }

    if matched_level.is_none() {
        return Err(format!("heading '{}' not found in '{}'", heading, rel_file));
    }

    let section_raw = section_lines.join("\n");
    let redacted = redact(&section_raw, PrivacyMode::Redact)
        .map_err(|e| format!("privacy redaction failed: {e}"))?;
    Ok(redacted.text)
}

// ===========================================================================
// 2. SQL DDL / DML Extractor + Optional Read-Only Postgres Introspection
// ===========================================================================

/// Extracts SQL tables, views, functions, procedures, triggers, indexes,
/// `REFERENCES` foreign keys, `WITH` CTEs, and `SELECT`/`INSERT`/`UPDATE`/`DELETE` edges.
pub fn extract_sql(rel_path: &str, content: &str) -> ExtractedUnit {
    let content = content.strip_prefix('\u{FEFF}').unwrap_or(content);
    let norm_path = rel_path.replace('\\', "/");
    let sha = sha256_hex(content.as_bytes());
    let file_id = format!("file::{norm_path}");

    let mut nodes = vec![RawNode {
        canonical_id: file_id.clone(),
        label: norm_path.clone(),
        kind: NodeKind::File,
        language: "sql".to_string(),
        source_file: norm_path.clone(),
        source_line: 1,
        confidence: Confidence::Extracted,
        rationale: None,
        metadata: BTreeMap::new(),
    }];
    let mut seen_nodes: HashSet<String> = HashSet::from([file_id.clone()]);
    let mut edges: Vec<RawEdge> = Vec::new();

    let stripped = strip_sql_comments(content);
    // Split into semicolon-delimited statements while tracking start line number.
    let mut line_no: u32 = 1;
    let mut stmt_start_line: u32 = 1;
    let mut current_stmt = String::new();

    for ch in stripped.chars() {
        if ch == ';' {
            if !current_stmt.trim().is_empty() {
                process_sql_statement(
                    current_stmt.trim(),
                    stmt_start_line,
                    &norm_path,
                    &file_id,
                    &mut nodes,
                    &mut seen_nodes,
                    &mut edges,
                );
            }
            current_stmt.clear();
            stmt_start_line = line_no;
        } else {
            if current_stmt.trim().is_empty() && !ch.is_whitespace() {
                stmt_start_line = line_no;
            }
            if ch == '\n' {
                line_no += 1;
            }
            current_stmt.push(ch);
        }
    }
    if !current_stmt.trim().is_empty() {
        process_sql_statement(
            current_stmt.trim(),
            stmt_start_line,
            &norm_path,
            &file_id,
            &mut nodes,
            &mut seen_nodes,
            &mut edges,
        );
    }

    extract_rationale_and_adrs(&norm_path, "sql", content, &mut nodes, &mut edges);

    ExtractedUnit {
        source_file: norm_path,
        content_sha256: sha,
        language: "sql".to_string(),
        tier: "line_heuristics".to_string(),
        nodes,
        edges,
        hyperedges: Vec::new(),
        unresolved_calls: Vec::new(),
    }
}

fn strip_sql_comments(content: &str) -> String {
    let bytes = content.as_bytes();
    let len = bytes.len();
    let mut out = Vec::with_capacity(len);
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_block = false;

    while i < len {
        let b = bytes[i];
        if in_block {
            if b == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                in_block = false;
                out.push(b' ');
                out.push(b' ');
                i += 2;
            } else {
                out.push(if b == b'\n' { b'\n' } else { b' ' });
                i += 1;
            }
            continue;
        }
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            out.push(if b == b'\n' { b'\n' } else { b' ' });
            i += 1;
            continue;
        }
        if b == b'-' && i + 1 < len && bytes[i + 1] == b'-' {
            while i < len && bytes[i] != b'\n' {
                out.push(b' ');
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            in_block = true;
            out.push(b' ');
            out.push(b' ');
            i += 2;
            continue;
        }
        if b == b'\'' {
            in_single = true;
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(b);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn tokenize_sql(stmt: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let bytes = stmt.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    while i < len {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if matches!(b, b'(' | b')' | b',' | b';') {
            tokens.push((b as char).to_string());
            i += 1;
            continue;
        }
        if matches!(b, b'"' | b'`' | b'[') {
            let close = if b == b'[' { b']' } else { b };
            let start = i + 1;
            i += 1;
            while i < len && bytes[i] != close {
                i += 1;
            }
            let tok = &stmt[start..i.min(len)];
            tokens.push(tok.to_string());
            if i < len {
                i += 1;
            }
            continue;
        }
        let start = i;
        while i < len
            && !bytes[i].is_ascii_whitespace()
            && !matches!(bytes[i], b'(' | b')' | b',' | b';')
        {
            i += 1;
        }
        tokens.push(stmt[start..i].to_string());
    }
    tokens
}

fn normalize_sql_object_name(raw: &str) -> Option<String> {
    let clean = raw
        .trim()
        .trim_matches(['"', '`', '[', ']', ';', ',', '(', ')']);
    if clean.is_empty() {
        return None;
    }
    let tail = clean.rsplit('.').next().unwrap_or(clean);
    let lower = tail.trim_matches(['"', '`', '[', ']']).to_ascii_lowercase();
    if lower.is_empty()
        || !lower
            .bytes()
            .next()
            .map(|b| b.is_ascii_alphabetic() || b == b'_')
            .unwrap_or(false)
        || matches!(
            lower.as_str(),
            "select"
                | "from"
                | "where"
                | "into"
                | "values"
                | "set"
                | "join"
                | "as"
                | "on"
                | "and"
                | "or"
                | "not"
                | "null"
                | "dual"
                | "table"
                | "view"
                | "index"
                | "trigger"
                | "function"
                | "procedure"
                | "if"
                | "exists"
                | "replace"
        )
    {
        return None;
    }
    Some(lower)
}

fn ensure_sql_node(
    canonical: &str,
    label: &str,
    kind: NodeKind,
    rel_path: &str,
    line: u32,
    nodes: &mut Vec<RawNode>,
    seen: &mut HashSet<String>,
) {
    if seen.insert(canonical.to_string()) {
        nodes.push(RawNode {
            canonical_id: canonical.to_string(),
            label: label.to_string(),
            kind,
            language: "sql".to_string(),
            source_file: rel_path.to_string(),
            source_line: line.max(1),
            confidence: Confidence::Extracted,
            rationale: None,
            metadata: BTreeMap::new(),
        });
    }
}

fn process_sql_statement(
    stmt: &str,
    line: u32,
    rel_path: &str,
    file_id: &str,
    nodes: &mut Vec<RawNode>,
    seen: &mut HashSet<String>,
    edges: &mut Vec<RawEdge>,
) {
    let raw_tokens = tokenize_sql(stmt);
    if raw_tokens.is_empty() {
        return;
    }
    let upper: Vec<String> = raw_tokens.iter().map(|t| t.to_ascii_uppercase()).collect();

    // Collect CTE names (`WITH [RECURSIVE] cte_name AS (` and `, cte2 AS (`)
    let mut ctes: HashSet<String> = HashSet::new();
    for i in 0..upper.len() {
        if upper[i] == "AS" && i >= 1 && upper.get(i + 1).map(String::as_str) == Some("(") {
            let prev_is_with_or_comma = (i >= 2 && matches!(upper[i - 2].as_str(), "WITH" | ","))
                || (i >= 3 && upper[i - 3] == "WITH" && upper[i - 2] == "RECURSIVE");
            if prev_is_with_or_comma {
                if let Some(cte) = normalize_sql_object_name(&raw_tokens[i - 1]) {
                    ctes.insert(cte);
                }
            }
        }
    }

    if upper[0] == "CREATE" {
        let mut idx = 1usize;
        if upper.get(idx).map(String::as_str) == Some("OR")
            && upper.get(idx + 1).map(String::as_str) == Some("REPLACE")
        {
            idx += 2;
        }
        while let Some(mod_kw) = upper.get(idx).map(String::as_str) {
            if matches!(
                mod_kw,
                "TEMP" | "TEMPORARY" | "UNLOGGED" | "GLOBAL" | "LOCAL" | "MATERIALIZED" | "UNIQUE"
            ) {
                idx += 1;
            } else {
                break;
            }
        }
        let obj_kind = upper.get(idx).map(String::as_str).unwrap_or("");
        idx += 1;
        // Skip optional `IF NOT EXISTS`
        if upper.get(idx).map(String::as_str) == Some("IF")
            && upper.get(idx + 1).map(String::as_str) == Some("NOT")
            && upper.get(idx + 2).map(String::as_str) == Some("EXISTS")
        {
            idx += 3;
        }
        let Some(name) = raw_tokens
            .get(idx)
            .and_then(|t| normalize_sql_object_name(t))
        else {
            return;
        };

        match obj_kind {
            "TABLE" => {
                let tid = format!("sql::table::{name}");
                ensure_sql_node(&tid, &name, NodeKind::Table, rel_path, line, nodes, seen);
                edges.push(make_edge(
                    file_id,
                    &tid,
                    "defines",
                    Confidence::Extracted,
                    rel_path,
                    line,
                    "CREATE TABLE",
                ));
                // Scan for `REFERENCES <target_table>` foreign keys
                for (k, tok) in upper.iter().enumerate().skip(idx + 1) {
                    if tok == "REFERENCES" {
                        if let Some(ref_tbl) = raw_tokens
                            .get(k + 1)
                            .and_then(|t| normalize_sql_object_name(t))
                        {
                            let ref_id = format!("sql::table::{ref_tbl}");
                            ensure_sql_node(
                                &ref_id,
                                &ref_tbl,
                                NodeKind::Table,
                                rel_path,
                                line,
                                nodes,
                                seen,
                            );
                            edges.push(make_edge(
                                &tid,
                                &ref_id,
                                "foreign_key",
                                Confidence::Extracted,
                                rel_path,
                                line,
                                "SQL REFERENCES",
                            ));
                        }
                    }
                }
            }
            "VIEW" => {
                let vid = format!("sql::view::{name}");
                ensure_sql_node(&vid, &name, NodeKind::View, rel_path, line, nodes, seen);
                edges.push(make_edge(
                    file_id,
                    &vid,
                    "defines",
                    Confidence::Extracted,
                    rel_path,
                    line,
                    "CREATE VIEW",
                ));
                extract_sql_dml_edges(
                    &vid,
                    &raw_tokens[idx + 1..],
                    &upper[idx + 1..],
                    &ctes,
                    line,
                    rel_path,
                    nodes,
                    seen,
                    edges,
                );
            }
            "FUNCTION" | "PROCEDURE" => {
                let fid = format!("sql::func::{name}");
                ensure_sql_node(&fid, &name, NodeKind::Function, rel_path, line, nodes, seen);
                edges.push(make_edge(
                    file_id,
                    &fid,
                    "defines",
                    Confidence::Extracted,
                    rel_path,
                    line,
                    "CREATE FUNCTION/PROCEDURE",
                ));
                extract_sql_dml_edges(
                    &fid,
                    &raw_tokens[idx + 1..],
                    &upper[idx + 1..],
                    &ctes,
                    line,
                    rel_path,
                    nodes,
                    seen,
                    edges,
                );
            }
            "TRIGGER" => {
                let trig_id = format!("sql::trigger::{name}");
                ensure_sql_node(
                    &trig_id,
                    &name,
                    NodeKind::Trigger,
                    rel_path,
                    line,
                    nodes,
                    seen,
                );
                edges.push(make_edge(
                    file_id,
                    &trig_id,
                    "defines",
                    Confidence::Extracted,
                    rel_path,
                    line,
                    "CREATE TRIGGER",
                ));
                for (k, tok) in upper.iter().enumerate().skip(idx + 1) {
                    if tok == "ON" {
                        if let Some(tbl) = raw_tokens
                            .get(k + 1)
                            .and_then(|t| normalize_sql_object_name(t))
                        {
                            let tid = format!("sql::table::{tbl}");
                            ensure_sql_node(
                                &tid,
                                &tbl,
                                NodeKind::Table,
                                rel_path,
                                line,
                                nodes,
                                seen,
                            );
                            edges.push(make_edge(
                                &trig_id,
                                &tid,
                                "triggers",
                                Confidence::Extracted,
                                rel_path,
                                line,
                                "CREATE TRIGGER ON table",
                            ));
                        }
                    } else if upper[k] == "EXECUTE" {
                        let fn_idx = if matches!(
                            upper.get(k + 1).map(String::as_str),
                            Some("FUNCTION" | "PROCEDURE")
                        ) {
                            k + 2
                        } else {
                            k + 1
                        };
                        if let Some(fn_name) = raw_tokens
                            .get(fn_idx)
                            .and_then(|t| normalize_sql_object_name(t))
                        {
                            let fid = format!("sql::func::{fn_name}");
                            ensure_sql_node(
                                &fid,
                                &fn_name,
                                NodeKind::Function,
                                rel_path,
                                line,
                                nodes,
                                seen,
                            );
                            edges.push(make_edge(
                                &trig_id,
                                &fid,
                                "calls",
                                Confidence::Extracted,
                                rel_path,
                                line,
                                "TRIGGER EXECUTE",
                            ));
                        }
                    }
                }
            }
            "INDEX" => {
                let idx_id = format!("sql::index::{name}");
                ensure_sql_node(&idx_id, &name, NodeKind::Index, rel_path, line, nodes, seen);
                edges.push(make_edge(
                    file_id,
                    &idx_id,
                    "defines",
                    Confidence::Extracted,
                    rel_path,
                    line,
                    "CREATE INDEX",
                ));
                for (k, tok) in upper.iter().enumerate().skip(idx + 1) {
                    if tok == "ON" {
                        if let Some(tbl) = raw_tokens
                            .get(k + 1)
                            .and_then(|t| normalize_sql_object_name(t))
                        {
                            let tid = format!("sql::table::{tbl}");
                            ensure_sql_node(
                                &tid,
                                &tbl,
                                NodeKind::Table,
                                rel_path,
                                line,
                                nodes,
                                seen,
                            );
                            edges.push(make_edge(
                                &idx_id,
                                &tid,
                                "indexes",
                                Confidence::Extracted,
                                rel_path,
                                line,
                                "CREATE INDEX ON table",
                            ));
                            break;
                        }
                    }
                }
            }
            _ => {}
        }
        return;
    }

    // `ALTER TABLE <table> ... REFERENCES <ref_table>`
    if upper[0] == "ALTER" && upper.get(1).map(String::as_str) == Some("TABLE") {
        if let Some(tbl) = raw_tokens.get(2).and_then(|t| normalize_sql_object_name(t)) {
            let tid = format!("sql::table::{tbl}");
            ensure_sql_node(&tid, &tbl, NodeKind::Table, rel_path, line, nodes, seen);
            for (k, tok) in upper.iter().enumerate().skip(3) {
                if tok == "REFERENCES" {
                    if let Some(ref_tbl) = raw_tokens
                        .get(k + 1)
                        .and_then(|t| normalize_sql_object_name(t))
                    {
                        let ref_id = format!("sql::table::{ref_tbl}");
                        ensure_sql_node(
                            &ref_id,
                            &ref_tbl,
                            NodeKind::Table,
                            rel_path,
                            line,
                            nodes,
                            seen,
                        );
                        edges.push(make_edge(
                            &tid,
                            &ref_id,
                            "foreign_key",
                            Confidence::Extracted,
                            rel_path,
                            line,
                            "ALTER TABLE REFERENCES",
                        ));
                    }
                }
            }
        }
        return;
    }

    // Standalone DML (`WITH`/`SELECT`/`INSERT`/`UPDATE`/`DELETE`/`MERGE`)
    if matches!(
        upper[0].as_str(),
        "WITH" | "SELECT" | "INSERT" | "UPDATE" | "DELETE" | "MERGE"
    ) {
        let qid = format!("sql::query::{rel_path}::{line}");
        ensure_sql_node(
            &qid,
            &format!("{}@{line}", upper[0]),
            NodeKind::Query,
            rel_path,
            line,
            nodes,
            seen,
        );
        edges.push(make_edge(
            file_id,
            &qid,
            "defines",
            Confidence::Extracted,
            rel_path,
            line,
            "SQL query",
        ));
        extract_sql_dml_edges(
            &qid,
            &raw_tokens,
            &upper,
            &ctes,
            line,
            rel_path,
            nodes,
            seen,
            edges,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn extract_sql_dml_edges(
    src_id: &str,
    raw_tokens: &[String],
    upper: &[String],
    ctes: &HashSet<String>,
    line: u32,
    rel_path: &str,
    nodes: &mut Vec<RawNode>,
    seen: &mut HashSet<String>,
    edges: &mut Vec<RawEdge>,
) {
    let mut emitted: HashSet<(String, String)> = HashSet::new();

    for i in 0..upper.len() {
        let (rel, tgt_idx) = match upper[i].as_str() {
            "FROM" => {
                if i > 0 && upper[i - 1] == "DELETE" {
                    ("writes_to", i + 1)
                } else {
                    ("reads_from", i + 1)
                }
            }
            "JOIN" => ("reads_from", i + 1),
            "INSERT" if upper.get(i + 1).map(String::as_str) == Some("INTO") => {
                ("writes_to", i + 2)
            }
            "MERGE" if upper.get(i + 1).map(String::as_str) == Some("INTO") => ("writes_to", i + 2),
            "UPDATE" => ("writes_to", i + 1),
            "DELETE" if upper.get(i + 1).map(String::as_str) != Some("FROM") => {
                ("writes_to", i + 1)
            }
            _ => continue,
        };
        if let Some(tbl) = raw_tokens
            .get(tgt_idx)
            .and_then(|t| normalize_sql_object_name(t))
        {
            if ctes.contains(&tbl) {
                continue;
            }
            let tid = format!("sql::table::{tbl}");
            ensure_sql_node(&tid, &tbl, NodeKind::Table, rel_path, line, nodes, seen);
            if emitted.insert((tid.clone(), rel.to_string())) {
                edges.push(make_edge(
                    src_id,
                    &tid,
                    rel,
                    Confidence::Extracted,
                    rel_path,
                    line,
                    "SQL DML",
                ));
            }
        }
    }
}

/// Optional live Postgres read-only introspection using `psql` via `velum::os_tools`.
///
/// Runs inside `SET TRANSACTION ISOLATION LEVEL SERIALIZABLE READ ONLY DEFERRABLE`
/// and always returns a structured [`ToolLedgerEntry`].
pub fn introspect_postgres_schema(database_url: &str) -> (Option<ExtractedUnit>, ToolLedgerEntry) {
    if probe_binary("psql") != ToolLedgerState::Pass {
        return (
            None,
            ToolLedgerEntry {
                tool: "psql".to_string(),
                state: ToolLedgerState::NotInstalled,
                detail: "psql binary not found on PATH".to_string(),
            },
        );
    }
    if database_url.trim().is_empty() {
        return (
            None,
            ToolLedgerEntry {
                tool: "psql".to_string(),
                state: ToolLedgerState::NotRun,
                detail: "no database_url configured".to_string(),
            },
        );
    }

    let sql = concat!(
        "BEGIN;\n",
        "SET TRANSACTION ISOLATION LEVEL SERIALIZABLE READ ONLY DEFERRABLE;\n",
        "SELECT table_name FROM information_schema.tables ",
        "WHERE table_schema = 'public' AND table_type = 'BASE TABLE' ORDER BY table_name;\n",
        "SELECT tc.table_name || '->' || ccu.table_name ",
        "FROM information_schema.table_constraints tc ",
        "JOIN information_schema.constraint_column_usage ccu ON tc.constraint_name = ccu.constraint_name ",
        "WHERE tc.constraint_type = 'FOREIGN KEY' AND tc.table_schema = 'public';\n",
        "COMMIT;\n"
    );

    // Pass connection string via env var `PGDATABASE` (libpq accepts URI in PGDATABASE), never on argv!
    let res = run_with_deadline(
        "psql",
        &["-X", "-A", "-t", "-v", "ON_ERROR_STOP=1"],
        Some(sql.as_bytes()),
        Duration::from_secs(10),
        1024 * 1024,
        &[("PGDATABASE", database_url)],
    );

    match res {
        Ok(out) if out.exit_code == 0 && !out.timed_out => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let rel_path = "postgres://live-schema".to_string();
            let mut nodes = Vec::new();
            let mut seen = HashSet::new();
            let mut edges = Vec::new();
            for line in stdout.lines() {
                let t = line.trim();
                if t.is_empty() || t == "BEGIN" || t == "SET" || t == "COMMIT" {
                    continue;
                }
                if let Some((a, b)) = t.split_once("->") {
                    if let (Some(ta), Some(tb)) =
                        (normalize_sql_object_name(a), normalize_sql_object_name(b))
                    {
                        let ida = format!("sql::table::{ta}");
                        let idb = format!("sql::table::{tb}");
                        ensure_sql_node(
                            &ida,
                            &ta,
                            NodeKind::Table,
                            &rel_path,
                            1,
                            &mut nodes,
                            &mut seen,
                        );
                        ensure_sql_node(
                            &idb,
                            &tb,
                            NodeKind::Table,
                            &rel_path,
                            1,
                            &mut nodes,
                            &mut seen,
                        );
                        edges.push(make_edge(
                            &ida,
                            &idb,
                            "foreign_key",
                            Confidence::Extracted,
                            &rel_path,
                            1,
                            "live postgres FK",
                        ));
                    }
                } else if let Some(tbl) = normalize_sql_object_name(t) {
                    let tid = format!("sql::table::{tbl}");
                    ensure_sql_node(
                        &tid,
                        &tbl,
                        NodeKind::Table,
                        &rel_path,
                        1,
                        &mut nodes,
                        &mut seen,
                    );
                }
            }
            let unit = ExtractedUnit {
                source_file: rel_path,
                content_sha256: sha256_hex(stdout.as_bytes()),
                language: "sql".to_string(),
                tier: "line_heuristics".to_string(),
                nodes,
                edges,
                hyperedges: Vec::new(),
                unresolved_calls: Vec::new(),
            };
            (
                Some(unit),
                ToolLedgerEntry {
                    tool: "psql".to_string(),
                    state: ToolLedgerState::Pass,
                    detail: "introspected live postgres schema (SERIALIZABLE READ ONLY DEFERRABLE)"
                        .to_string(),
                },
            )
        }
        Ok(out) => (
            None,
            ToolLedgerEntry {
                tool: "psql".to_string(),
                state: ToolLedgerState::Fail,
                detail: format!(
                    "psql exited with code {} (timed_out={})",
                    out.exit_code, out.timed_out
                ),
            },
        ),
        Err(e) => (
            None,
            ToolLedgerEntry {
                tool: "psql".to_string(),
                state: e.state,
                detail: e.message,
            },
        ),
    }
}

// ===========================================================================
// 3. Terraform / HCL Extractor (Secret-Redacted)
// ===========================================================================

/// Extracts Terraform/HCL `resource`, `data`, `module` (`module_source`), `variable`,
/// `output`, and `provider` aliases while strictly redacting secrets via `velum::privacy`.
pub fn extract_terraform(rel_path: &str, content: &str) -> ExtractedUnit {
    let norm_path = rel_path.replace('\\', "/");
    let sha = sha256_hex(content.as_bytes());
    let file_id = format!("file::{norm_path}");

    let mut nodes = vec![RawNode {
        canonical_id: file_id.clone(),
        label: norm_path.clone(),
        kind: NodeKind::File,
        language: "terraform".to_string(),
        source_file: norm_path.clone(),
        source_line: 1,
        confidence: Confidence::Extracted,
        rationale: None,
        metadata: BTreeMap::new(),
    }];
    let mut seen_nodes: HashSet<String> = HashSet::from([file_id.clone()]);
    let mut edges: Vec<RawEdge> = Vec::new();
    let mut unresolved_calls: Vec<(String, String, String)> = Vec::new();

    let mut brace_depth = 0i32;
    // Active top-level block: (close_depth, kind, canonical_id, is_sensitive_var)
    let mut active_block: Option<(i32, &'static str, String, bool)> = None;

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = (idx + 1) as u32;
        let clean = strip_hcl_comment(raw_line).trim();
        if clean.is_empty() {
            continue;
        }

        if brace_depth == 0 {
            if let Some((block_kind, labels)) = parse_hcl_block_header(clean) {
                match (block_kind, labels.as_slice()) {
                    ("resource", [rtype, rname]) => {
                        let cid = format!("tf::resource::{rtype}.{rname}");
                        if seen_nodes.insert(cid.clone()) {
                            nodes.push(RawNode {
                                canonical_id: cid.clone(),
                                label: format!("{rtype}.{rname}"),
                                kind: NodeKind::Resource,
                                language: "terraform".to_string(),
                                source_file: norm_path.clone(),
                                source_line: line_no,
                                confidence: Confidence::Extracted,
                                rationale: None,
                                metadata: BTreeMap::from([(
                                    "resource_type".to_string(),
                                    rtype.clone(),
                                )]),
                            });
                            edges.push(make_edge(
                                &file_id,
                                &cid,
                                "defines",
                                Confidence::Extracted,
                                &norm_path,
                                line_no,
                                "terraform resource",
                            ));
                        }
                        if clean.contains('{') {
                            active_block = Some((brace_depth, "resource", cid, false));
                        }
                    }
                    ("data", [dtype, dname]) => {
                        let cid = format!("tf::data::{dtype}.{dname}");
                        if seen_nodes.insert(cid.clone()) {
                            nodes.push(RawNode {
                                canonical_id: cid.clone(),
                                label: format!("data.{dtype}.{dname}"),
                                kind: NodeKind::DataSource,
                                language: "terraform".to_string(),
                                source_file: norm_path.clone(),
                                source_line: line_no,
                                confidence: Confidence::Extracted,
                                rationale: None,
                                metadata: BTreeMap::from([(
                                    "data_type".to_string(),
                                    dtype.clone(),
                                )]),
                            });
                            edges.push(make_edge(
                                &file_id,
                                &cid,
                                "defines",
                                Confidence::Extracted,
                                &norm_path,
                                line_no,
                                "terraform data source",
                            ));
                        }
                        if clean.contains('{') {
                            active_block = Some((brace_depth, "data", cid, false));
                        }
                    }
                    ("module", [mname]) => {
                        let cid = format!("tf::module::{mname}");
                        if seen_nodes.insert(cid.clone()) {
                            nodes.push(RawNode {
                                canonical_id: cid.clone(),
                                label: format!("module.{mname}"),
                                kind: NodeKind::Module,
                                language: "terraform".to_string(),
                                source_file: norm_path.clone(),
                                source_line: line_no,
                                confidence: Confidence::Extracted,
                                rationale: None,
                                metadata: BTreeMap::new(),
                            });
                            edges.push(make_edge(
                                &file_id,
                                &cid,
                                "defines",
                                Confidence::Extracted,
                                &norm_path,
                                line_no,
                                "terraform module",
                            ));
                        }
                        if clean.contains('{') {
                            active_block = Some((brace_depth, "module", cid, false));
                        }
                    }
                    ("variable", [vname]) => {
                        let cid = format!("tf::var::{vname}");
                        let lower_v = vname.to_ascii_lowercase();
                        let name_sensitive = lower_v.contains("secret")
                            || lower_v.contains("password")
                            || lower_v.contains("token")
                            || lower_v.contains("key");
                        if seen_nodes.insert(cid.clone()) {
                            let mut meta = BTreeMap::new();
                            if name_sensitive {
                                meta.insert("sensitive".to_string(), "true".to_string());
                            }
                            nodes.push(RawNode {
                                canonical_id: cid.clone(),
                                label: format!("var.{vname}"),
                                kind: NodeKind::Variable,
                                language: "terraform".to_string(),
                                source_file: norm_path.clone(),
                                source_line: line_no,
                                confidence: Confidence::Extracted,
                                rationale: None,
                                metadata: meta,
                            });
                            edges.push(make_edge(
                                &file_id,
                                &cid,
                                "defines",
                                Confidence::Extracted,
                                &norm_path,
                                line_no,
                                "terraform variable",
                            ));
                        }
                        if clean.contains('{') {
                            active_block = Some((brace_depth, "variable", cid, name_sensitive));
                        }
                    }
                    ("output", [oname]) => {
                        let cid = format!("tf::output::{oname}");
                        if seen_nodes.insert(cid.clone()) {
                            nodes.push(RawNode {
                                canonical_id: cid.clone(),
                                label: format!("output.{oname}"),
                                kind: NodeKind::Variable,
                                language: "terraform".to_string(),
                                source_file: norm_path.clone(),
                                source_line: line_no,
                                confidence: Confidence::Extracted,
                                rationale: None,
                                metadata: BTreeMap::from([(
                                    "tf_kind".to_string(),
                                    "output".to_string(),
                                )]),
                            });
                            edges.push(make_edge(
                                &file_id,
                                &cid,
                                "defines",
                                Confidence::Extracted,
                                &norm_path,
                                line_no,
                                "terraform output",
                            ));
                        }
                        if clean.contains('{') {
                            active_block = Some((brace_depth, "output", cid, false));
                        }
                    }
                    ("provider", [pname]) => {
                        let cid = format!("tf::provider::{pname}::{line_no}");
                        if seen_nodes.insert(cid.clone()) {
                            nodes.push(RawNode {
                                canonical_id: cid.clone(),
                                label: format!("provider.{pname}"),
                                kind: NodeKind::Resource,
                                language: "terraform".to_string(),
                                source_file: norm_path.clone(),
                                source_line: line_no,
                                confidence: Confidence::Extracted,
                                rationale: None,
                                metadata: BTreeMap::from([("provider".to_string(), pname.clone())]),
                            });
                            edges.push(make_edge(
                                &file_id,
                                &cid,
                                "defines",
                                Confidence::Extracted,
                                &norm_path,
                                line_no,
                                "terraform provider",
                            ));
                        }
                        if clean.contains('{') {
                            active_block = Some((brace_depth, "provider", cid, false));
                        }
                    }
                    _ => {}
                }
            }
        } else if let Some((_, bkind, ref cid, ref mut is_sens)) = active_block {
            if let Some((lhs, rhs)) = clean.split_once('=') {
                let k = lhs.trim();
                let v = rhs.trim();
                match (bkind, k) {
                    ("module", "source") => {
                        let src_val = redact_safe(v.trim_matches(['"', '\'']));
                        if !src_val.is_empty() {
                            let src_id = format!("tf::source::{src_val}");
                            if seen_nodes.insert(src_id.clone()) {
                                nodes.push(RawNode {
                                    canonical_id: src_id.clone(),
                                    label: src_val.clone(),
                                    kind: NodeKind::External,
                                    language: "terraform".to_string(),
                                    source_file: norm_path.clone(),
                                    source_line: line_no,
                                    confidence: Confidence::Extracted,
                                    rationale: None,
                                    metadata: BTreeMap::new(),
                                });
                            }
                            edges.push(make_edge(
                                cid,
                                &src_id,
                                "module_source",
                                Confidence::Extracted,
                                &norm_path,
                                line_no,
                                "terraform module source",
                            ));
                            if let Some(node) = nodes.iter_mut().find(|n| n.canonical_id == *cid) {
                                node.metadata.insert("source".to_string(), src_val);
                            }
                        }
                    }
                    ("provider", "alias") => {
                        let alias_val = redact_safe(v.trim_matches(['"', '\'']));
                        if !alias_val.is_empty() {
                            if let Some(node) = nodes.iter_mut().find(|n| n.canonical_id == *cid) {
                                node.metadata.insert("alias".to_string(), alias_val.clone());
                                if let Some(prov) = node.metadata.get("provider").cloned() {
                                    node.label = format!("provider.{prov}.{alias_val}");
                                }
                            }
                        }
                    }
                    ("variable", "sensitive") if v == "true" => {
                        *is_sens = true;
                        if let Some(node) = nodes.iter_mut().find(|n| n.canonical_id == *cid) {
                            node.metadata
                                .insert("sensitive".to_string(), "true".to_string());
                            node.metadata.remove("default");
                        }
                    }
                    ("variable", "default") if !*is_sens => {
                        let redacted = redact_safe(v.trim_matches(['"', '\'']));
                        if let Some(node) = nodes.iter_mut().find(|n| n.canonical_id == *cid) {
                            node.metadata.insert("default".to_string(), redacted);
                        }
                    }
                    _ => {}
                }
            }

            // Scan HCL cross-references (`var.x`, `module.x`, `data.type.name`, `aws_s3_bucket.x`)
            for tf_ref in scan_hcl_references(clean) {
                if tf_ref != *cid {
                    unresolved_calls.push((cid.clone(), tf_ref, "references".to_string()));
                }
            }
        }

        for b in clean.bytes() {
            if b == b'{' {
                brace_depth += 1;
            } else if b == b'}' {
                brace_depth -= 1;
            }
        }
        if let Some((close_d, _, _, _)) = &active_block {
            if brace_depth <= *close_d {
                active_block = None;
            }
        }
    }

    extract_rationale_and_adrs(&norm_path, "terraform", content, &mut nodes, &mut edges);

    ExtractedUnit {
        source_file: norm_path,
        content_sha256: sha,
        language: "terraform".to_string(),
        tier: "line_heuristics".to_string(),
        nodes,
        edges,
        hyperedges: Vec::new(),
        unresolved_calls,
    }
}

fn strip_hcl_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_str = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && in_str && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if b == b'"' {
            in_str = !in_str;
            i += 1;
            continue;
        }
        if !in_str && (b == b'#' || (b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/')) {
            return &line[..i];
        }
        i += 1;
    }
    line
}

fn parse_hcl_block_header(line: &str) -> Option<(&'static str, Vec<String>)> {
    let head = line.split('{').next().unwrap_or(line).trim();
    let mut parts = head.split_whitespace();
    let kw = match parts.next()? {
        "resource" => "resource",
        "data" => "data",
        "module" => "module",
        "variable" => "variable",
        "output" => "output",
        "provider" => "provider",
        _ => return None,
    };
    let rest = &head[kw.len()..];
    let mut labels = Vec::new();
    let mut offset = 0usize;
    while let Some(s) = rest[offset..].find('"') {
        let q_start = offset + s + 1;
        let Some(e) = rest[q_start..].find('"') else {
            break;
        };
        labels.push(rest[q_start..q_start + e].to_string());
        offset = q_start + e + 1;
    }
    if labels.is_empty() {
        None
    } else {
        Some((kw, labels))
    }
}

fn scan_hcl_references(line: &str) -> Vec<String> {
    let mut refs = Vec::new();
    for tok in line.split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '.' && c != '-')
    {
        let segs: Vec<&str> = tok.split('.').collect();
        if segs.len() >= 2 && matches!(segs[0], "var" | "module") && !segs[1].is_empty() {
            refs.push(format!("tf::{}::{}", segs[0], segs[1]));
        } else if segs.len() >= 3 && segs[0] == "data" && !segs[1].is_empty() && !segs[2].is_empty()
        {
            refs.push(format!("tf::data::{}.{}", segs[1], segs[2]));
        } else if segs.len() >= 2
            && segs[0].contains('_')
            && segs[0]
                .bytes()
                .next()
                .map(|b| b.is_ascii_alphabetic())
                .unwrap_or(false)
            && !segs[1].is_empty()
        {
            refs.push(format!("tf::resource::{}.{}", segs[0], segs[1]));
        }
    }
    refs
}

// ===========================================================================
// 4. MCP Config Extractor (Env Var KEYS ONLY — NEVER Values!)
// ===========================================================================

/// Extracts MCP server configurations from `.mcp.json`, `mcp.json`, and
/// `claude_desktop_config.json`. Strictly records `env` **keys only** (never values!).
pub fn extract_mcp_config(rel_path: &str, content: &str) -> ExtractedUnit {
    let norm_path = rel_path.replace('\\', "/");
    let sha = sha256_hex(content.as_bytes());
    let file_id = format!("file::{norm_path}");

    let mut nodes = vec![RawNode {
        canonical_id: file_id.clone(),
        label: norm_path.clone(),
        kind: NodeKind::File,
        language: "mcp_config".to_string(),
        source_file: norm_path.clone(),
        source_line: 1,
        confidence: Confidence::Extracted,
        rationale: None,
        metadata: BTreeMap::new(),
    }];
    let mut edges = Vec::new();

    if let Ok(root) = JsonValue::parse(content) {
        let servers_obj = root
            .get("mcpServers")
            .or_else(|| root.get("servers"))
            .and_then(JsonValue::as_object);
        if let Some(entries) = servers_obj {
            for (srv_name, srv_val) in entries {
                let cid = format!("mcp::server::{srv_name}");
                let mut meta = BTreeMap::new();
                if let Some(cmd) = srv_val.get("command").and_then(JsonValue::as_str) {
                    meta.insert("command".to_string(), redact_safe(cmd));
                }
                if let Some(url) = srv_val.get("url").and_then(JsonValue::as_str) {
                    meta.insert("url".to_string(), redact_safe(url));
                }
                if let Some(args) = srv_val.get("args").and_then(JsonValue::as_array) {
                    let arg_strs: Vec<String> = args
                        .iter()
                        .filter_map(|a| a.as_str().map(redact_safe))
                        .collect();
                    if !arg_strs.is_empty() {
                        meta.insert("args".to_string(), arg_strs.join(" "));
                    }
                }
                // SECURITY INVARIANT: extract env var KEYS ONLY — NEVER read or store values!
                if let Some(env_entries) = srv_val.get("env").and_then(JsonValue::as_object) {
                    let mut keys: Vec<String> =
                        env_entries.iter().map(|(k, _)| k.clone()).collect();
                    keys.sort();
                    if !keys.is_empty() {
                        meta.insert("env_keys".to_string(), keys.join(","));
                    }
                }

                nodes.push(RawNode {
                    canonical_id: cid.clone(),
                    label: srv_name.clone(),
                    kind: NodeKind::McpServer,
                    language: "mcp_config".to_string(),
                    source_file: norm_path.clone(),
                    source_line: 1,
                    confidence: Confidence::Extracted,
                    rationale: None,
                    metadata: meta,
                });
                edges.push(make_edge(
                    &file_id,
                    &cid,
                    "defines",
                    Confidence::Extracted,
                    &norm_path,
                    1,
                    "MCP server config",
                ));
            }
        }
    }

    ExtractedUnit {
        source_file: norm_path,
        content_sha256: sha,
        language: "mcp_config".to_string(),
        tier: "line_heuristics".to_string(),
        nodes,
        edges,
        hyperedges: Vec::new(),
        unresolved_calls: Vec::new(),
    }
}

// ===========================================================================
// 5. Package & Workspace Manifests + GitHub Actions Workflows
// ===========================================================================

/// Extracts `Cargo.toml`, `package.json`, `pyproject.toml`, `go.mod`, `pom.xml`,
/// and `.github/workflows/*.yml` (including `uses:` actions and `run:` Bash steps).
pub fn extract_manifest(rel_path: &str, content: &str) -> ExtractedUnit {
    let norm_path = rel_path.replace('\\', "/");
    let lower_name = norm_path
        .rsplit('/')
        .next()
        .unwrap_or(&norm_path)
        .to_ascii_lowercase();

    if lower_name == "cargo.toml" {
        extract_cargo_toml(&norm_path, content)
    } else if lower_name == "package.json" {
        extract_package_json(&norm_path, content)
    } else if lower_name == "pyproject.toml" {
        extract_pyproject_toml(&norm_path, content)
    } else if lower_name == "go.mod" {
        extract_go_mod(&norm_path, content)
    } else if lower_name == "pom.xml" {
        extract_pom_xml(&norm_path, content)
    } else if lower_name.ends_with(".yml") || lower_name.ends_with(".yaml") {
        extract_github_workflow(&norm_path, content)
    } else {
        empty_unit(&norm_path, "manifest", content)
    }
}

fn add_dep_edge(
    pkg_id: &str,
    ecosystem: &str,
    dep_name: &str,
    rel_path: &str,
    nodes: &mut Vec<RawNode>,
    seen: &mut HashSet<String>,
    edges: &mut Vec<RawEdge>,
) {
    let clean = dep_name.trim();
    if clean.is_empty() {
        return;
    }
    let dep_id = format!("pkg::{ecosystem}::{clean}");
    if seen.insert(dep_id.clone()) {
        nodes.push(RawNode {
            canonical_id: dep_id.clone(),
            label: clean.to_string(),
            kind: NodeKind::Package,
            language: ecosystem.to_string(),
            source_file: rel_path.to_string(),
            source_line: 1,
            confidence: Confidence::Extracted,
            rationale: None,
            metadata: BTreeMap::from([("ecosystem".to_string(), ecosystem.to_string())]),
        });
    }
    edges.push(make_edge(
        pkg_id,
        &dep_id,
        "depends_on",
        Confidence::Extracted,
        rel_path,
        1,
        &format!("{ecosystem} dependency"),
    ));
}

fn extract_cargo_toml(norm_path: &str, content: &str) -> ExtractedUnit {
    let sha = sha256_hex(content.as_bytes());
    let file_id = format!("file::{norm_path}");
    let mut nodes = vec![RawNode {
        canonical_id: file_id.clone(),
        label: norm_path.to_string(),
        kind: NodeKind::File,
        language: "manifest".to_string(),
        source_file: norm_path.to_string(),
        source_line: 1,
        confidence: Confidence::Extracted,
        rationale: None,
        metadata: BTreeMap::new(),
    }];
    let mut seen = HashSet::from([file_id.clone()]);
    let mut edges = Vec::new();

    if let Ok(doc) = parse_toml(content) {
        let pkg_name = doc
            .get("package")
            .and_then(|p| p.get("name"))
            .and_then(TomlValue::as_str)
            .unwrap_or("workspace");
        let pkg_id = format!("pkg::cargo::{pkg_name}");
        if seen.insert(pkg_id.clone()) {
            nodes.push(RawNode {
                canonical_id: pkg_id.clone(),
                label: pkg_name.to_string(),
                kind: NodeKind::Package,
                language: "rust".to_string(),
                source_file: norm_path.to_string(),
                source_line: 1,
                confidence: Confidence::Extracted,
                rationale: None,
                metadata: BTreeMap::from([("ecosystem".to_string(), "cargo".to_string())]),
            });
            edges.push(make_edge(
                &file_id,
                &pkg_id,
                "defines",
                Confidence::Extracted,
                norm_path,
                1,
                "Cargo package",
            ));
        }

        for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
            if let Some(table) = doc.get(section).and_then(TomlValue::as_table) {
                for (dep, _) in table {
                    add_dep_edge(
                        &pkg_id, "cargo", dep, norm_path, &mut nodes, &mut seen, &mut edges,
                    );
                }
            }
        }
        if let Some(members) = doc
            .get("workspace")
            .and_then(|w| w.get("members"))
            .and_then(TomlValue::as_array)
        {
            for m in members {
                if let Some(ms) = m.as_str() {
                    let mid = format!("pkg::cargo::member::{ms}");
                    if seen.insert(mid.clone()) {
                        nodes.push(RawNode {
                            canonical_id: mid.clone(),
                            label: ms.to_string(),
                            kind: NodeKind::Package,
                            language: "rust".to_string(),
                            source_file: norm_path.to_string(),
                            source_line: 1,
                            confidence: Confidence::Extracted,
                            rationale: None,
                            metadata: BTreeMap::new(),
                        });
                    }
                    edges.push(make_edge(
                        &pkg_id,
                        &mid,
                        "contains",
                        Confidence::Extracted,
                        norm_path,
                        1,
                        "Cargo workspace member",
                    ));
                }
            }
        }
    }

    ExtractedUnit {
        source_file: norm_path.to_string(),
        content_sha256: sha,
        language: "manifest".to_string(),
        tier: "line_heuristics".to_string(),
        nodes,
        edges,
        hyperedges: Vec::new(),
        unresolved_calls: Vec::new(),
    }
}

fn extract_package_json(norm_path: &str, content: &str) -> ExtractedUnit {
    let sha = sha256_hex(content.as_bytes());
    let file_id = format!("file::{norm_path}");
    let mut nodes = vec![RawNode {
        canonical_id: file_id.clone(),
        label: norm_path.to_string(),
        kind: NodeKind::File,
        language: "manifest".to_string(),
        source_file: norm_path.to_string(),
        source_line: 1,
        confidence: Confidence::Extracted,
        rationale: None,
        metadata: BTreeMap::new(),
    }];
    let mut seen = HashSet::from([file_id.clone()]);
    let mut edges = Vec::new();

    if let Ok(doc) = JsonValue::parse(content) {
        let pkg_name = doc
            .get("name")
            .and_then(JsonValue::as_str)
            .unwrap_or("npm-package");
        let pkg_id = format!("pkg::npm::{pkg_name}");
        if seen.insert(pkg_id.clone()) {
            nodes.push(RawNode {
                canonical_id: pkg_id.clone(),
                label: pkg_name.to_string(),
                kind: NodeKind::Package,
                language: "javascript".to_string(),
                source_file: norm_path.to_string(),
                source_line: 1,
                confidence: Confidence::Extracted,
                rationale: None,
                metadata: BTreeMap::from([("ecosystem".to_string(), "npm".to_string())]),
            });
            edges.push(make_edge(
                &file_id,
                &pkg_id,
                "defines",
                Confidence::Extracted,
                norm_path,
                1,
                "npm package",
            ));
        }

        for section in ["dependencies", "devDependencies", "peerDependencies"] {
            if let Some(entries) = doc.get(section).and_then(JsonValue::as_object) {
                for (dep, _) in entries {
                    add_dep_edge(
                        &pkg_id, "npm", dep, norm_path, &mut nodes, &mut seen, &mut edges,
                    );
                }
            }
        }
    }

    ExtractedUnit {
        source_file: norm_path.to_string(),
        content_sha256: sha,
        language: "manifest".to_string(),
        tier: "line_heuristics".to_string(),
        nodes,
        edges,
        hyperedges: Vec::new(),
        unresolved_calls: Vec::new(),
    }
}

fn extract_pyproject_toml(norm_path: &str, content: &str) -> ExtractedUnit {
    let sha = sha256_hex(content.as_bytes());
    let file_id = format!("file::{norm_path}");
    let mut nodes = vec![RawNode {
        canonical_id: file_id.clone(),
        label: norm_path.to_string(),
        kind: NodeKind::File,
        language: "manifest".to_string(),
        source_file: norm_path.to_string(),
        source_line: 1,
        confidence: Confidence::Extracted,
        rationale: None,
        metadata: BTreeMap::new(),
    }];
    let mut seen = HashSet::from([file_id.clone()]);
    let mut edges = Vec::new();

    if let Ok(doc) = parse_toml(content) {
        let pkg_name = doc
            .get("project")
            .and_then(|p| p.get("name"))
            .and_then(TomlValue::as_str)
            .or_else(|| {
                doc.get("tool")
                    .and_then(|t| t.get("poetry"))
                    .and_then(|p| p.get("name"))
                    .and_then(TomlValue::as_str)
            })
            .unwrap_or("python-project");
        let pkg_id = format!("pkg::pypi::{pkg_name}");
        if seen.insert(pkg_id.clone()) {
            nodes.push(RawNode {
                canonical_id: pkg_id.clone(),
                label: pkg_name.to_string(),
                kind: NodeKind::Package,
                language: "python".to_string(),
                source_file: norm_path.to_string(),
                source_line: 1,
                confidence: Confidence::Extracted,
                rationale: None,
                metadata: BTreeMap::from([("ecosystem".to_string(), "pypi".to_string())]),
            });
            edges.push(make_edge(
                &file_id,
                &pkg_id,
                "defines",
                Confidence::Extracted,
                norm_path,
                1,
                "pyproject package",
            ));
        }

        if let Some(deps) = doc
            .get("project")
            .and_then(|p| p.get("dependencies"))
            .and_then(TomlValue::as_array)
        {
            for d in deps {
                if let Some(spec) = d.as_str() {
                    let dep_name = spec
                        .split(['>', '<', '=', '~', '!', ';', '[', ' '])
                        .next()
                        .unwrap_or("")
                        .trim();
                    add_dep_edge(
                        &pkg_id, "pypi", dep_name, norm_path, &mut nodes, &mut seen, &mut edges,
                    );
                }
            }
        }
        if let Some(poetry_deps) = doc
            .get("tool")
            .and_then(|t| t.get("poetry"))
            .and_then(|p| p.get("dependencies"))
            .and_then(TomlValue::as_table)
        {
            for (dep, _) in poetry_deps {
                if dep != "python" {
                    add_dep_edge(
                        &pkg_id, "pypi", dep, norm_path, &mut nodes, &mut seen, &mut edges,
                    );
                }
            }
        }
    }

    ExtractedUnit {
        source_file: norm_path.to_string(),
        content_sha256: sha,
        language: "manifest".to_string(),
        tier: "line_heuristics".to_string(),
        nodes,
        edges,
        hyperedges: Vec::new(),
        unresolved_calls: Vec::new(),
    }
}

fn extract_go_mod(norm_path: &str, content: &str) -> ExtractedUnit {
    let sha = sha256_hex(content.as_bytes());
    let file_id = format!("file::{norm_path}");
    let mut nodes = vec![RawNode {
        canonical_id: file_id.clone(),
        label: norm_path.to_string(),
        kind: NodeKind::File,
        language: "manifest".to_string(),
        source_file: norm_path.to_string(),
        source_line: 1,
        confidence: Confidence::Extracted,
        rationale: None,
        metadata: BTreeMap::new(),
    }];
    let mut seen = HashSet::from([file_id.clone()]);
    let mut edges = Vec::new();

    let mut pkg_id = format!("pkg::go::{norm_path}");
    let mut in_require = false;
    for raw_line in content.lines() {
        let line = raw_line.split("//").next().unwrap_or(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("module ") {
            let m = rest.trim();
            pkg_id = format!("pkg::go::{m}");
            if seen.insert(pkg_id.clone()) {
                nodes.push(RawNode {
                    canonical_id: pkg_id.clone(),
                    label: m.to_string(),
                    kind: NodeKind::Package,
                    language: "go".to_string(),
                    source_file: norm_path.to_string(),
                    source_line: 1,
                    confidence: Confidence::Extracted,
                    rationale: None,
                    metadata: BTreeMap::from([("ecosystem".to_string(), "go".to_string())]),
                });
                edges.push(make_edge(
                    &file_id,
                    &pkg_id,
                    "defines",
                    Confidence::Extracted,
                    norm_path,
                    1,
                    "go.mod module",
                ));
            }
            continue;
        }
        if line.starts_with("require (") || line == "require(" {
            in_require = true;
            continue;
        }
        if in_require {
            if line == ")" {
                in_require = false;
                continue;
            }
            if let Some(dep) = line.split_whitespace().next() {
                add_dep_edge(
                    &pkg_id, "go", dep, norm_path, &mut nodes, &mut seen, &mut edges,
                );
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("require ") {
            if let Some(dep) = rest.split_whitespace().next() {
                add_dep_edge(
                    &pkg_id, "go", dep, norm_path, &mut nodes, &mut seen, &mut edges,
                );
            }
        }
    }

    ExtractedUnit {
        source_file: norm_path.to_string(),
        content_sha256: sha,
        language: "manifest".to_string(),
        tier: "line_heuristics".to_string(),
        nodes,
        edges,
        hyperedges: Vec::new(),
        unresolved_calls: Vec::new(),
    }
}

fn extract_pom_xml(norm_path: &str, content: &str) -> ExtractedUnit {
    let sha = sha256_hex(content.as_bytes());
    let file_id = format!("file::{norm_path}");
    let mut nodes = vec![RawNode {
        canonical_id: file_id.clone(),
        label: norm_path.to_string(),
        kind: NodeKind::File,
        language: "manifest".to_string(),
        source_file: norm_path.to_string(),
        source_line: 1,
        confidence: Confidence::Extracted,
        rationale: None,
        metadata: BTreeMap::new(),
    }];
    let mut seen = HashSet::from([file_id.clone()]);
    let mut edges = Vec::new();

    let before_deps = content.split("<dependencies>").next().unwrap_or(content);
    let grp = extract_xml_tag_value(before_deps, "groupId").unwrap_or("maven");
    let art = extract_xml_tag_value(before_deps, "artifactId").unwrap_or("project");
    let pkg_label = format!("{grp}:{art}");
    let pkg_id = format!("pkg::maven::{pkg_label}");
    if seen.insert(pkg_id.clone()) {
        nodes.push(RawNode {
            canonical_id: pkg_id.clone(),
            label: pkg_label,
            kind: NodeKind::Package,
            language: "java".to_string(),
            source_file: norm_path.to_string(),
            source_line: 1,
            confidence: Confidence::Extracted,
            rationale: None,
            metadata: BTreeMap::from([("ecosystem".to_string(), "maven".to_string())]),
        });
        edges.push(make_edge(
            &file_id,
            &pkg_id,
            "defines",
            Confidence::Extracted,
            norm_path,
            1,
            "Maven POM artifact",
        ));
    }

    let mut rest = content;
    while let Some(s) = rest.find("<dependency>") {
        let after = &rest[s + "<dependency>".len()..];
        let Some(e) = after.find("</dependency>") else {
            break;
        };
        let block = &after[..e];
        let dg = extract_xml_tag_value(block, "groupId").unwrap_or("");
        let da = extract_xml_tag_value(block, "artifactId").unwrap_or("");
        if !da.is_empty() {
            let dep_name = if dg.is_empty() {
                da.to_string()
            } else {
                format!("{dg}:{da}")
            };
            add_dep_edge(
                &pkg_id, "maven", &dep_name, norm_path, &mut nodes, &mut seen, &mut edges,
            );
        }
        rest = &after[e + "</dependency>".len()..];
    }

    ExtractedUnit {
        source_file: norm_path.to_string(),
        content_sha256: sha,
        language: "manifest".to_string(),
        tier: "line_heuristics".to_string(),
        nodes,
        edges,
        hyperedges: Vec::new(),
        unresolved_calls: Vec::new(),
    }
}

fn extract_xml_tag_value<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let s = xml.find(&open)? + open.len();
    let e = xml[s..].find(&close)?;
    Some(xml[s..s + e].trim())
}

fn extract_github_workflow(norm_path: &str, content: &str) -> ExtractedUnit {
    let sha = sha256_hex(content.as_bytes());
    let wf_id = format!("workflow::{norm_path}");
    let mut wf_name = norm_path.to_string();

    for line in content.lines().take(20) {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("name:") {
            let n = rest.trim().trim_matches(['"', '\'']);
            if !n.is_empty() {
                wf_name = n.to_string();
                break;
            }
        }
    }

    let mut nodes = vec![RawNode {
        canonical_id: wf_id.clone(),
        label: wf_name,
        kind: NodeKind::Workflow,
        language: "yaml".to_string(),
        source_file: norm_path.to_string(),
        source_line: 1,
        confidence: Confidence::Extracted,
        rationale: None,
        metadata: BTreeMap::new(),
    }];
    let mut seen = HashSet::from([wf_id.clone()]);
    let mut edges = Vec::new();
    let mut unresolved_calls = Vec::new();
    let mut run_script = String::new();

    let lines: Vec<&str> = content.lines().collect();
    let mut i = 0usize;
    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim();
        let line_no = (i + 1) as u32;

        // `uses: actions/checkout@v4`
        let uses_rest = trimmed
            .strip_prefix("- uses:")
            .or_else(|| trimmed.strip_prefix("uses:"));
        if let Some(rest) = uses_rest {
            let action = rest
                .split('#')
                .next()
                .unwrap_or(rest)
                .trim()
                .trim_matches(['"', '\'']);
            if !action.is_empty() {
                let aid = format!("gha::{action}");
                if seen.insert(aid.clone()) {
                    nodes.push(RawNode {
                        canonical_id: aid.clone(),
                        label: action.to_string(),
                        kind: NodeKind::External,
                        language: "yaml".to_string(),
                        source_file: norm_path.to_string(),
                        source_line: line_no,
                        confidence: Confidence::Extracted,
                        rationale: None,
                        metadata: BTreeMap::from([(
                            "kind".to_string(),
                            "github_action".to_string(),
                        )]),
                    });
                }
                edges.push(make_edge(
                    &wf_id,
                    &aid,
                    "depends_on",
                    Confidence::Extracted,
                    norm_path,
                    line_no,
                    "GitHub Actions uses",
                ));
            }
            i += 1;
            continue;
        }

        // `run: ...` single-line or block (`|` / `>`)
        let run_rest = trimmed
            .strip_prefix("- run:")
            .or_else(|| trimmed.strip_prefix("run:"));
        if let Some(rest) = run_rest {
            let r = rest.trim();
            if r == "|" || r == "|-" || r == ">" || r == ">-" {
                let base_indent = line.len() - line.trim_start().len();
                i += 1;
                while i < lines.len() {
                    let sub = lines[i];
                    if sub.trim().is_empty() {
                        run_script.push('\n');
                        i += 1;
                        continue;
                    }
                    let sub_indent = sub.len() - sub.trim_start().len();
                    if sub_indent <= base_indent {
                        break;
                    }
                    run_script.push_str(sub.trim());
                    run_script.push('\n');
                    i += 1;
                }
                continue;
            } else if !r.is_empty() {
                run_script.push_str(r.trim_matches(['"', '\'']));
                run_script.push('\n');
            }
        }

        i += 1;
    }

    // Run Bash extractor over all collected `run:` commands!
    if !run_script.trim().is_empty() {
        let bash_unit = extract_code_file(norm_path, "bash", &run_script);
        for n in bash_unit.nodes {
            if n.kind != NodeKind::File && seen.insert(n.canonical_id.clone()) {
                nodes.push(n);
            }
        }
        for mut e in bash_unit.edges {
            if e.src_canonical == format!("file::{norm_path}") {
                e.src_canonical = wf_id.clone();
            }
            edges.push(e);
        }
        for (src, tgt, rel) in bash_unit.unresolved_calls {
            let mapped_src = if src == format!("file::{norm_path}") {
                wf_id.clone()
            } else {
                src
            };
            unresolved_calls.push((mapped_src, tgt, rel));
        }
    }

    ExtractedUnit {
        source_file: norm_path.to_string(),
        content_sha256: sha,
        language: "manifest".to_string(),
        tier: "line_heuristics".to_string(),
        nodes,
        edges,
        hyperedges: Vec::new(),
        unresolved_calls,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::velum::crypto::id_hex;
    use std::env;

    struct TempDir(std::path::PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let p = env::temp_dir().join(format!("atlas-struct-{tag}-{}", id_hex(6)));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn markdown_extract_and_get_section_security_and_redaction() {
        let tmp = TempDir::new("md");
        let root = tmp.path();
        fs::create_dir_all(root.join("docs")).unwrap();
        let tok = ["gh", "p_1234567890abcdef1234567890abcdef1234"].concat();
        let md = format!(
            "---\ntitle: Architecture Overview\nstatus: accepted\n---\n# Overview\nSee [[DesignDoc|Design]] and `AtlasGraph` per ADR-0007.\n\n## Secrets Policy\nNever commit tokens like {tok}.\n\n## Next Section\nAll clear here.\n"
        );
        let md = md.as_str();
        fs::write(root.join("docs/arch.md"), md).unwrap();

        let unit = extract_markdown("docs/arch.md", md);
        assert!(unit
            .nodes
            .iter()
            .any(|n| n.kind == NodeKind::Heading && n.label == "Secrets Policy"));
        assert!(unit
            .nodes
            .iter()
            .any(|n| n.kind == NodeKind::Adr && n.label == "ADR-0007"));
        assert!(unit
            .unresolved_calls
            .iter()
            .any(|(_, t, r)| t == "DesignDoc" && r == "references"));
        assert!(unit
            .unresolved_calls
            .iter()
            .any(|(_, t, r)| t == "AtlasGraph" && r == "references"));

        // `get_section` redacts embedded secret and stops at next same-level heading!
        let sec = get_section(root, "docs/arch.md", "Secrets Policy").unwrap();
        assert!(sec.contains("[REDACTED:github_token]"));
        assert!(!sec.contains("ghp_1234567890"));
        assert!(!sec.contains("Next Section"));

        // Rejects path traversal & absolute paths!
        assert!(get_section(root, "../etc/passwd", "x").is_err());
        assert!(get_section(root, "/etc/passwd", "x").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn get_section_blocks_symlinks() {
        use std::os::unix::fs::symlink;
        let tmp = TempDir::new("md-sym");
        let root = tmp.path().join("repo");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("real.md"), "# Hi\nbody\n").unwrap();
        symlink(root.join("real.md"), root.join("link.md")).unwrap();

        assert!(get_section(&root, "real.md", "Hi").is_ok());
        assert!(get_section(&root, "link.md", "Hi").is_err());
    }

    #[test]
    fn extracts_sql_ddl_dml_cte_fk_and_trigger() {
        let sql = r#"
CREATE TABLE users (id INT PRIMARY KEY);
CREATE TABLE orders (
    id INT PRIMARY KEY,
    user_id INT REFERENCES users(id)
);
CREATE INDEX idx_orders_user ON orders(user_id);
CREATE FUNCTION audit_order() RETURNS TRIGGER AS $$ BEGIN INSERT INTO audit_log VALUES (1); END; $$ LANGUAGE plpgsql;
CREATE TRIGGER trg_orders AFTER INSERT ON orders EXECUTE FUNCTION audit_order();
WITH active_users AS (SELECT id FROM users)
SELECT * FROM active_users JOIN orders ON active_users.id = orders.user_id;
"#;
        let unit = extract_sql("db/schema.sql", sql);
        assert!(unit
            .nodes
            .iter()
            .any(|n| n.kind == NodeKind::Table && n.label == "users"));
        assert!(unit
            .nodes
            .iter()
            .any(|n| n.kind == NodeKind::Table && n.label == "orders"));
        assert!(unit
            .nodes
            .iter()
            .any(|n| n.kind == NodeKind::Trigger && n.label == "trg_orders"));
        assert!(unit
            .nodes
            .iter()
            .any(|n| n.kind == NodeKind::Index && n.label == "idx_orders_user"));
        // CTE `active_users` must NOT become a physical table node
        assert!(!unit
            .nodes
            .iter()
            .any(|n| n.kind == NodeKind::Table && n.label == "active_users"));
        assert!(unit.edges.iter().any(|e| e.relation == "foreign_key"));
        assert!(unit.edges.iter().any(|e| e.relation == "triggers"));
        assert!(unit.edges.iter().any(|e| e.relation == "indexes"));
        assert!(unit.edges.iter().any(|e| e.relation == "reads_from"));
        assert!(unit.edges.iter().any(|e| e.relation == "writes_to"));
    }

    #[test]
    fn extracts_terraform_redacting_secrets_and_mcp_env_keys_only() {
        let tf = r#"
provider "aws" {
  alias = "west"
}
variable "db_password" {
  default = "super_secret_password_99999!"
  sensitive = true
}
module "vpc" {
  source = "terraform-aws-modules/vpc/aws"
}
resource "aws_s3_bucket" "logs" {
  bucket = var.db_password
}
"#;
        let tf_unit = extract_terraform("infra/main.tf", tf);
        assert!(tf_unit
            .nodes
            .iter()
            .any(|n| n.kind == NodeKind::Resource && n.label == "aws_s3_bucket.logs"));
        assert!(tf_unit
            .nodes
            .iter()
            .any(|n| n.kind == NodeKind::Module && n.label == "module.vpc"));
        assert!(tf_unit.edges.iter().any(|e| e.relation == "module_source"));
        // Sensitive variable default MUST NOT appear anywhere in extracted metadata!
        let serialized = format!("{:?}", tf_unit.nodes);
        assert!(!serialized.contains("super_secret_password_99999"));

        let openai_tok = ["sk-", "proj-NEVER_LEAK_THIS_VALUE_1234567890abcdef"].concat();
        let mcp = format!(
            r#"{{
            "mcpServers": {{
                "atlas": {{
                    "command": "atlas-mcp",
                    "args": ["--stdio"],
                    "env": {{
                        "OPENAI_API_KEY": "{openai_tok}",
                        "ATLAS_MODE": "readonly"
                    }}
                }}
            }}
        }}"#
        );
        let mcp_unit = extract_mcp_config(".mcp.json", &mcp);
        let srv = mcp_unit
            .nodes
            .iter()
            .find(|n| n.kind == NodeKind::McpServer && n.label == "atlas")
            .unwrap();
        assert_eq!(
            srv.metadata.get("env_keys").map(String::as_str),
            Some("ATLAS_MODE,OPENAI_API_KEY")
        );
        let mcp_debug = format!("{:?}", mcp_unit.nodes);
        assert!(!mcp_debug.contains("NEVER_LEAK_THIS_VALUE"));
    }

    #[test]
    fn extracts_manifests_and_github_workflow_bash() {
        let cargo = "[package]\nname = \"demo\"\n[dependencies]\nfoo = \"1\"\n";
        let cu = extract_manifest("Cargo.toml", cargo);
        assert!(cu
            .edges
            .iter()
            .any(|e| e.relation == "depends_on" && e.tgt_canonical == "pkg::cargo::foo"));

        let wf = r#"
name: CI
jobs:
  test:
    steps:
      - uses: actions/checkout@v4
      - run: |
          source scripts/env.sh
          run_checks
"#;
        let wu = extract_manifest(".github/workflows/ci.yml", wf);
        assert!(wu
            .nodes
            .iter()
            .any(|n| n.kind == NodeKind::Workflow && n.label == "CI"));
        assert!(wu
            .edges
            .iter()
            .any(|e| e.relation == "depends_on" && e.tgt_canonical == "gha::actions/checkout@v4"));
        assert!(wu
            .unresolved_calls
            .iter()
            .any(|(_, t, r)| t == "scripts/env.sh" && r == "imports"));
    }
}
