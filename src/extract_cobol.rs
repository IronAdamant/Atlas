//! Full pure-`std` COBOL / Mainframe / DB2 / CICS Extractor.
//!
//! Handles BOTH fixed-format (cols 7-72, `*`/`/` comments in col 7) and free-format
//! (`>>SOURCE FORMAT FREE`, `*>` inline comments) COBOL source and copybooks.
//! Extracts `PROGRAM-ID`, `COPY`, `CALL` (static & WORKING-STORAGE variable),
//! `PERFORM`, `PROCEDURE DIVISION` sections/paragraphs, `EXEC SQL` (DB2 SELECT/INSERT/
//! UPDATE/DELETE/MERGE/JOIN -> `NodeKind::Table`), `EXEC CICS` (LINK/XCTL/READ/WRITE/
//! START/SEND/RECEIVE/WRITEQ -> `exec_cics`), inline `* NOTE:` / `* WHY:` rationale,
//! and `ADR-NNNN`/`RFC-NNNN` citations.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

use crate::extract_code::{extract_rationale_and_adrs, Extractor};
use crate::types::{Confidence, ExtractedUnit, NodeKind, RawEdge, RawNode};
use crate::velum::crypto::sha256_hex;

pub struct CobolExtractor;

impl Extractor for CobolExtractor {
    fn name(&self) -> &'static str {
        "cobol_mainframe"
    }

    fn supports(&self, language: &str, _rel_path: &str) -> bool {
        language == "cobol"
    }

    fn extract(&self, rel_path: &str, _language: &str, content: &str) -> ExtractedUnit {
        extract_cobol(rel_path, content)
    }
}

#[derive(Debug, Clone)]
struct CobolLine {
    line_no: u32,
    code: String,
    is_comment: bool,
    raw_comment: String,
}

/// Detects whether a COBOL source file uses free-format or traditional fixed-format (cols 7-72).
fn is_free_format(content: &str) -> bool {
    for line in content.lines().take(60) {
        let upper = line.to_ascii_uppercase();
        if upper.contains(">>SOURCE FORMAT FREE")
            || upper.contains(">>SOURCE FREE")
            || upper.contains("SOURCEFORMAT\"FREE\"")
            || upper.contains("SOURCEFORMAT('FREE')")
        {
            return true;
        }
        let bytes = line.as_bytes();
        let is_fixed_comment = bytes.len() > 6 && (bytes[6] == b'*' || bytes[6] == b'/');
        if !is_fixed_comment && line.contains("*>") {
            return true;
        }
        let trimmed_start = line.trim_start();
        let leading_spaces = line.len() - trimmed_start.len();
        if leading_spaces < 6 {
            let tu = trimmed_start.to_ascii_uppercase();
            if tu.starts_with("IDENTIFICATION DIVISION")
                || tu.starts_with("ID DIVISION")
                || tu.starts_with("ENVIRONMENT DIVISION")
                || tu.starts_with("DATA DIVISION")
                || tu.starts_with("PROCEDURE DIVISION")
                || tu.starts_with("PROGRAM-ID")
                || tu.starts_with("COPY ")
                || tu.starts_with("EXEC SQL")
                || tu.starts_with("EXEC CICS")
            {
                return true;
            }
        }
    }
    false
}

fn preprocess_cobol_lines(content: &str) -> Vec<CobolLine> {
    let free = is_free_format(content);
    let mut out = Vec::new();

    for (idx, raw) in content.lines().enumerate() {
        let line_no = (idx + 1) as u32;
        if free {
            let trimmed = raw.trim();
            if trimmed.starts_with("*>") || trimmed.starts_with('*') {
                out.push(CobolLine {
                    line_no,
                    code: String::new(),
                    is_comment: true,
                    raw_comment: trimmed.to_string(),
                });
                continue;
            }
            let (code_part, comment_part) = if let Some(pos) = raw.find("*>") {
                (&raw[..pos], raw[pos..].trim())
            } else {
                (raw, "")
            };
            out.push(CobolLine {
                line_no,
                code: code_part.trim_end().to_string(),
                is_comment: false,
                raw_comment: comment_part.to_string(),
            });
            continue;
        }

        // Fixed-format: cols 1-6 (0..6) sequence area, col 7 (index 6) indicator, cols 8-72 (7..72) code.
        let bytes = raw.as_bytes();
        if bytes.len() <= 6 {
            out.push(CobolLine {
                line_no,
                code: String::new(),
                is_comment: false,
                raw_comment: String::new(),
            });
            continue;
        }
        let col7 = bytes[6];
        let limit = bytes.len().min(72);
        // Ensure slice boundary respects UTF-8 char boundary.
        let end_utf8 = floor_char_boundary(raw, limit);
        if col7 == b'*' || col7 == b'/' {
            let start_utf8 = floor_char_boundary(raw, 6);
            out.push(CobolLine {
                line_no,
                code: String::new(),
                is_comment: true,
                raw_comment: raw[start_utf8..end_utf8].trim().to_string(),
            });
            continue;
        }

        let start_col = if col7 == b' '
            || col7 == b'-'
            || ((col7 == b'D' || col7 == b'd') && bytes.get(7) == Some(&b' '))
        {
            7
        } else {
            // Tolerate 6-space indented files that placed Area A starting at index 6
            6
        };
        let start_utf8 = floor_char_boundary(raw, start_col.min(end_utf8));
        let slice = &raw[start_utf8..end_utf8];
        let (code_part, comment_part) = if let Some(pos) = slice.find("*>") {
            (&slice[..pos], slice[pos..].trim())
        } else {
            (slice, "")
        };
        out.push(CobolLine {
            line_no,
            code: code_part.trim_end().to_string(),
            is_comment: false,
            raw_comment: comment_part.to_string(),
        });
    }

    out
}

fn floor_char_boundary(s: &str, mut idx: usize) -> usize {
    if idx >= s.len() {
        return s.len();
    }
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

/// Extracts COBOL programs, copybooks, paragraphs, CALL/PERFORM/COPY edges,
/// DB2 `EXEC SQL` table read/write edges, CICS `EXEC CICS` edges, and inline rationale.
pub fn extract_cobol(rel_path: &str, content: &str) -> ExtractedUnit {
    let content = content.strip_prefix('\u{FEFF}').unwrap_or(content);
    let norm_path = rel_path.replace('\\', "/");
    let sha = sha256_hex(content.as_bytes());
    let file_id = format!("file::{norm_path}");
    let is_copybook_file = Path::new(&norm_path)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("cpy") || e.eq_ignore_ascii_case("dcl"))
        .unwrap_or(false);

    let mut nodes: Vec<RawNode> = vec![RawNode {
        canonical_id: file_id.clone(),
        label: norm_path.clone(),
        kind: NodeKind::File,
        language: "cobol".to_string(),
        source_file: norm_path.clone(),
        source_line: 1,
        confidence: Confidence::Extracted,
        rationale: None,
        metadata: BTreeMap::new(),
    }];
    let mut seen_nodes: HashSet<String> = HashSet::from([file_id.clone()]);
    let mut edges: Vec<RawEdge> = Vec::new();
    let mut unresolved_calls: Vec<(String, String, String)> = Vec::new();

    let lines = preprocess_cobol_lines(content);

    // Build a sanitized comment text stream for rationale & ADR extraction (normalizing fixed-format `*` comments).
    let mut comment_stream = String::new();
    for cl in &lines {
        if cl.is_comment {
            let trimmed = cl.raw_comment.trim_start_matches(['*', '/', '>']).trim();
            comment_stream.push_str("* ");
            comment_stream.push_str(trimmed);
        } else if !cl.raw_comment.is_empty() {
            comment_stream.push_str(&cl.raw_comment);
        }
        comment_stream.push('\n');
    }

    // Track `PROGRAM-ID`, working-storage VALUE bindings, and active PROCEDURE DIVISION paragraph.
    let mut program_name: Option<String> = None;
    let mut program_id: Option<String> = None;
    let mut awaiting_program_id = false;
    let mut ws_values: HashMap<String, String> = HashMap::new();
    let mut pending_ws_var: Option<String> = None;
    let mut in_procedure_division = false;
    let mut current_para_id: Option<String> = None;

    // For copybook/DCLGEN files (`.cpy`/`.dcl`), pre-register canonical `CobolCopybook` node
    // so any `EXEC SQL DECLARE <table> TABLE` or nested `COPY` anchors cleanly to the copybook.
    let copybook_id = if is_copybook_file {
        let stem = file_stem_upper(&norm_path);
        let c_id = format!("cobol::copybook::{stem}");
        if seen_nodes.insert(c_id.clone()) {
            nodes.push(RawNode {
                canonical_id: c_id.clone(),
                label: stem,
                kind: NodeKind::CobolCopybook,
                language: "cobol".to_string(),
                source_file: norm_path.clone(),
                source_line: 1,
                confidence: Confidence::Extracted,
                rationale: None,
                metadata: BTreeMap::from([("defined_here".to_string(), "true".to_string())]),
            });
            edges.push(make_cobol_edge(
                &file_id,
                &c_id,
                "defines",
                Confidence::Extracted,
                &norm_path,
                1,
                "COBOL copybook definition",
            ));
        }
        Some(c_id)
    } else {
        None
    };

    // Multi-line `EXEC SQL ... END-EXEC` and `EXEC CICS ... END-EXEC` state
    let mut exec_mode: Option<(&'static str, u32, String)> = None;

    for cl in &lines {
        if cl.is_comment || cl.code.trim().is_empty() {
            continue;
        }
        let code_trim = cl.code.trim();
        let upper = code_trim.to_ascii_uppercase();

        // Resolve multi-line `PROGRAM-ID.\n     MYPROG.` (common in IBM Enterprise COBOL / CardDemo)
        if awaiting_program_id {
            awaiting_program_id = false;
            if !upper.starts_with("ENVIRONMENT ")
                && !upper.starts_with("DATA ")
                && !upper.starts_with("PROCEDURE ")
                && !upper.starts_with("AUTHOR")
                && !upper.starts_with("DATE-")
            {
                if let Some(pname) = extract_program_id_ident(code_trim) {
                    let cid = format!("cobol::prog::{pname}");
                    if seen_nodes.insert(cid.clone()) {
                        nodes.push(RawNode {
                            canonical_id: cid.clone(),
                            label: pname.clone(),
                            kind: NodeKind::CobolProgram,
                            language: "cobol".to_string(),
                            source_file: norm_path.clone(),
                            source_line: cl.line_no,
                            confidence: Confidence::Extracted,
                            rationale: None,
                            metadata: BTreeMap::new(),
                        });
                        edges.push(make_cobol_edge(
                            &file_id,
                            &cid,
                            "defines",
                            Confidence::Extracted,
                            &norm_path,
                            cl.line_no,
                            "COBOL PROGRAM-ID",
                        ));
                    }
                    program_name = Some(pname);
                    program_id = Some(cid);
                    continue;
                }
            }
        }

        // Continue accumulating multi-line EXEC block
        if let Some((kind, start_line, ref mut buf)) = exec_mode {
            buf.push(' ');
            buf.push_str(code_trim);
            if upper.contains("END-EXEC") {
                let full_buf = buf.clone();
                let anchor = current_para_id
                    .clone()
                    .or_else(|| program_id.clone())
                    .or_else(|| copybook_id.clone())
                    .unwrap_or_else(|| file_id.clone());
                if kind == "SQL" {
                    parse_exec_sql(
                        &full_buf,
                        start_line,
                        &norm_path,
                        &anchor,
                        &mut nodes,
                        &mut seen_nodes,
                        &mut edges,
                        &mut unresolved_calls,
                    );
                } else {
                    parse_exec_cics(
                        &full_buf,
                        start_line,
                        &norm_path,
                        &anchor,
                        &ws_values,
                        &mut nodes,
                        &mut seen_nodes,
                        &mut edges,
                        &mut unresolved_calls,
                    );
                }
                exec_mode = None;
            }
            continue;
        }

        // Start of EXEC SQL or EXEC CICS block
        if let Some(pos) = find_word_ci(&upper, "EXEC SQL") {
            let slice = code_trim[pos + 8..].to_string();
            if upper[pos..].contains("END-EXEC") {
                let anchor = current_para_id
                    .clone()
                    .or_else(|| program_id.clone())
                    .or_else(|| copybook_id.clone())
                    .unwrap_or_else(|| file_id.clone());
                parse_exec_sql(
                    &slice,
                    cl.line_no,
                    &norm_path,
                    &anchor,
                    &mut nodes,
                    &mut seen_nodes,
                    &mut edges,
                    &mut unresolved_calls,
                );
            } else {
                exec_mode = Some(("SQL", cl.line_no, slice));
            }
            continue;
        }
        if let Some(pos) = find_word_ci(&upper, "EXEC CICS") {
            let slice = code_trim[pos + 9..].to_string();
            if upper[pos..].contains("END-EXEC") {
                let anchor = current_para_id
                    .clone()
                    .or_else(|| program_id.clone())
                    .or_else(|| copybook_id.clone())
                    .unwrap_or_else(|| file_id.clone());
                parse_exec_cics(
                    &slice,
                    cl.line_no,
                    &norm_path,
                    &anchor,
                    &ws_values,
                    &mut nodes,
                    &mut seen_nodes,
                    &mut edges,
                    &mut unresolved_calls,
                );
            } else {
                exec_mode = Some(("CICS", cl.line_no, slice));
            }
            continue;
        }

        // `PROGRAM-ID. MYPROG.` or `PROGRAM-ID. "joinsql".` or multi-line `PROGRAM-ID.\n MYPROG.`
        if let Some(pos) = find_word_ci(&upper, "PROGRAM-ID") {
            let after = code_trim[pos + "PROGRAM-ID".len()..].trim_start_matches(['.', ' ', '\t']);
            if let Some(pname) = extract_program_id_ident(after) {
                let cid = format!("cobol::prog::{pname}");
                if seen_nodes.insert(cid.clone()) {
                    nodes.push(RawNode {
                        canonical_id: cid.clone(),
                        label: pname.clone(),
                        kind: NodeKind::CobolProgram,
                        language: "cobol".to_string(),
                        source_file: norm_path.clone(),
                        source_line: cl.line_no,
                        confidence: Confidence::Extracted,
                        rationale: None,
                        metadata: BTreeMap::new(),
                    });
                    edges.push(make_cobol_edge(
                        &file_id,
                        &cid,
                        "defines",
                        Confidence::Extracted,
                        &norm_path,
                        cl.line_no,
                        "COBOL PROGRAM-ID",
                    ));
                }
                program_name = Some(pname);
                program_id = Some(cid);
            } else if after.is_empty() {
                awaiting_program_id = true;
            }
            continue;
        }

        // `PROCEDURE DIVISION`
        if upper.starts_with("PROCEDURE DIVISION") {
            in_procedure_division = true;
            pending_ws_var = None;
            continue;
        }

        // `COPY <copybook>` (allowed in any division!)
        if let Some(copy_name) = parse_copy_statement(code_trim, &upper) {
            let cname = copy_name.to_ascii_uppercase();
            let c_id = format!("cobol::copybook::{cname}");
            if seen_nodes.insert(c_id.clone()) {
                nodes.push(RawNode {
                    canonical_id: c_id.clone(),
                    label: cname.clone(),
                    kind: NodeKind::CobolCopybook,
                    language: "cobol".to_string(),
                    source_file: norm_path.clone(),
                    source_line: cl.line_no,
                    confidence: Confidence::Extracted,
                    rationale: None,
                    metadata: BTreeMap::from([("site_role".to_string(), "reference".to_string())]),
                });
            }
            let src = program_id
                .clone()
                .or_else(|| copybook_id.clone())
                .unwrap_or_else(|| file_id.clone());
            edges.push(make_cobol_edge(
                &src,
                &c_id,
                "cobol_copies",
                Confidence::Extracted,
                &norm_path,
                cl.line_no,
                "COBOL COPY",
            ));
            unresolved_calls.push((src, cname, "cobol_copies".to_string()));
            continue;
        }

        // Capture simple WORKING-STORAGE `VALUE 'LITERAL'` bindings (single-line & multi-line)
        // for dynamic CALL and EXEC CICS variable resolution.
        if !in_procedure_division {
            if let Some(pvar) = pending_ws_var.take() {
                if let Some(lit) = extract_cobol_quoted(code_trim) {
                    if !lit.is_empty() {
                        ws_values.insert(pvar, lit.to_ascii_uppercase());
                        continue;
                    }
                }
            }
            if let Some((var, val)) = parse_ws_value_binding(code_trim, &upper) {
                ws_values.insert(var, val);
            } else if let Some(var) = parse_ws_pending_value_var(code_trim, &upper) {
                pending_ws_var = Some(var);
            }
            continue;
        }

        // Inside PROCEDURE DIVISION:
        // 1. Section or paragraph header (`1000-INIT SECTION.` or `2000-PROCESS.`)
        if let Some(para_label) = parse_procedure_label(code_trim, &upper) {
            let p_upper = para_label.to_ascii_uppercase();
            let owner_prog = program_name
                .clone()
                .unwrap_or_else(|| file_stem_upper(&norm_path));
            let para_id = format!("cobol::para::{owner_prog}::{p_upper}");
            if seen_nodes.insert(para_id.clone()) {
                nodes.push(RawNode {
                    canonical_id: para_id.clone(),
                    label: p_upper.clone(),
                    kind: NodeKind::CobolParagraph,
                    language: "cobol".to_string(),
                    source_file: norm_path.clone(),
                    source_line: cl.line_no,
                    confidence: Confidence::Extracted,
                    rationale: None,
                    metadata: BTreeMap::from([("program".to_string(), owner_prog)]),
                });
            } else if let Some(existing) = nodes.iter_mut().find(|n| n.canonical_id == para_id) {
                // Upgrade an earlier forward PERFORM reference to the actual paragraph definition line.
                existing.source_line = cl.line_no;
                existing.metadata.remove("site_role");
            }
            let container = program_id.clone().unwrap_or_else(|| file_id.clone());
            edges.push(make_cobol_edge(
                &container,
                &para_id,
                "defines",
                Confidence::Extracted,
                &norm_path,
                cl.line_no,
                "COBOL paragraph",
            ));
            current_para_id = Some(para_id);
            continue;
        }

        let caller = current_para_id
            .clone()
            .or_else(|| program_id.clone())
            .unwrap_or_else(|| file_id.clone());

        // 2. `CALL 'SUBPROG'` or `CALL WS-VAR`
        if let Some((target_prog, is_literal)) = parse_call_statement(code_trim, &upper, &ws_values)
        {
            let p_upper = target_prog.to_ascii_uppercase();
            let tgt_id = format!("cobol::prog::{p_upper}");
            if seen_nodes.insert(tgt_id.clone()) {
                nodes.push(RawNode {
                    canonical_id: tgt_id.clone(),
                    label: p_upper.clone(),
                    kind: NodeKind::CobolProgram,
                    language: "cobol".to_string(),
                    source_file: norm_path.clone(),
                    source_line: cl.line_no,
                    confidence: if is_literal {
                        Confidence::Extracted
                    } else {
                        Confidence::Inferred
                    },
                    rationale: None,
                    metadata: BTreeMap::from([
                        (
                            "call_mode".to_string(),
                            if is_literal { "static" } else { "dynamic" }.to_string(),
                        ),
                        ("site_role".to_string(), "reference".to_string()),
                    ]),
                });
            }
            edges.push(make_cobol_edge(
                &caller,
                &tgt_id,
                "cobol_calls",
                if is_literal {
                    Confidence::Extracted
                } else {
                    Confidence::Inferred
                },
                &norm_path,
                cl.line_no,
                if is_literal {
                    "COBOL static CALL"
                } else {
                    "COBOL dynamic CALL"
                },
            ));
            unresolved_calls.push((caller.clone(), p_upper, "cobol_calls".to_string()));
        }

        // 3. `PERFORM <para> [THRU <para2>]`
        for target_para in parse_perform_targets(&upper) {
            let owner_prog = program_name
                .clone()
                .unwrap_or_else(|| file_stem_upper(&norm_path));
            let tgt_id = format!("cobol::para::{owner_prog}::{target_para}");
            if seen_nodes.insert(tgt_id.clone()) {
                nodes.push(RawNode {
                    canonical_id: tgt_id.clone(),
                    label: target_para.clone(),
                    kind: NodeKind::CobolParagraph,
                    language: "cobol".to_string(),
                    source_file: norm_path.clone(),
                    source_line: cl.line_no,
                    confidence: Confidence::Extracted,
                    rationale: None,
                    metadata: BTreeMap::from([
                        ("program".to_string(), owner_prog),
                        ("site_role".to_string(), "reference".to_string()),
                    ]),
                });
            }
            edges.push(make_cobol_edge(
                &caller,
                &tgt_id,
                "cobol_performs",
                Confidence::Extracted,
                &norm_path,
                cl.line_no,
                "COBOL PERFORM",
            ));
        }
    }

    // Extract inline `* NOTE:` / `* WHY:` / `* RATIONALE:` comments and `ADR-NNNN` / `RFC-NNNN` citations
    extract_rationale_and_adrs(&norm_path, "cobol", &comment_stream, &mut nodes, &mut edges);

    ExtractedUnit {
        source_file: norm_path,
        content_sha256: sha,
        language: "cobol".to_string(),
        tier: "line_heuristics".to_string(),
        nodes,
        edges,
        hyperedges: Vec::new(),
        unresolved_calls,
    }
}

fn make_cobol_edge(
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

fn file_stem_upper(rel_path: &str) -> String {
    Path::new(rel_path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("MAIN")
        .to_ascii_uppercase()
}

fn is_cobol_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

fn read_cobol_ident(s: &str) -> Option<&str> {
    let trimmed = s.trim_start();
    let bytes = trimmed.as_bytes();
    if bytes.is_empty() || !bytes[0].is_ascii_alphanumeric() {
        return None;
    }
    let mut end = 1;
    while end < bytes.len() && is_cobol_ident_char(bytes[end]) {
        end += 1;
    }
    Some(&trimmed[..end])
}

fn find_word_ci(upper: &str, needle: &str) -> Option<usize> {
    let mut offset = 0usize;
    while let Some(rel) = upper[offset..].find(needle) {
        let pos = offset + rel;
        let before_ok = pos == 0 || !is_cobol_ident_char(upper.as_bytes()[pos - 1]);
        let after_idx = pos + needle.len();
        let after_ok =
            after_idx >= upper.len() || !is_cobol_ident_char(upper.as_bytes()[after_idx]);
        if before_ok && after_ok {
            return Some(pos);
        }
        offset = pos + 1;
    }
    None
}

fn parse_copy_statement(code: &str, upper: &str) -> Option<String> {
    let pos = find_word_ci(upper, "COPY")?;
    let after = code[pos + 4..].trim_start();
    if after.is_empty() {
        return None;
    }
    let first = after
        .split_whitespace()
        .next()?
        .trim_end_matches('.')
        .trim_matches(['\'', '"']);
    if first.is_empty() {
        None
    } else {
        Some(first.to_string())
    }
}

fn parse_ws_value_binding(code: &str, upper: &str) -> Option<(String, String)> {
    let val_pos = find_word_ci(upper, "VALUE")?;
    let tokens: Vec<&str> = code[..val_pos].split_whitespace().collect();
    if tokens.len() < 2 {
        return None;
    }
    // Expect level number `01`, `05`, `77` followed by variable name
    if !tokens[0].bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let var = tokens[1].to_ascii_uppercase();
    let after_val = code[val_pos + 5..].trim();
    let literal = extract_cobol_quoted(after_val)?;
    if literal.is_empty() {
        None
    } else {
        Some((var, literal.to_ascii_uppercase()))
    }
}

fn extract_program_id_ident(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_start_matches(['.', ' ', '\t']);
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with('"') || trimmed.starts_with('\'') {
        let lit = extract_cobol_quoted(trimmed)?;
        let ident = read_cobol_ident(&lit)?;
        return Some(ident.to_ascii_uppercase());
    }
    let ident = read_cobol_ident(trimmed)?;
    Some(ident.to_ascii_uppercase())
}

fn parse_ws_pending_value_var(code: &str, upper: &str) -> Option<String> {
    let val_pos = find_word_ci(upper, "VALUE")?;
    let after_val = code[val_pos + 5..].trim();
    if !after_val.is_empty() {
        return None;
    }
    let tokens: Vec<&str> = code[..val_pos].split_whitespace().collect();
    if tokens.len() < 2 || !tokens[0].bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(tokens[1].to_ascii_uppercase())
}

fn extract_cobol_quoted(s: &str) -> Option<String> {
    for q in ['\'', '"'] {
        if let Some(start) = s.find(q) {
            if let Some(end) = s[start + 1..].find(q) {
                return Some(s[start + 1..start + 1 + end].trim().to_string());
            }
        }
    }
    None
}

fn parse_procedure_label(code: &str, upper: &str) -> Option<String> {
    if !upper.ends_with('.') {
        return None;
    }
    let without_dot = upper.trim_end_matches('.').trim();
    if without_dot.is_empty() {
        return None;
    }
    let tokens: Vec<&str> = without_dot.split_whitespace().collect();
    let label = match tokens.as_slice() {
        [single] => *single,
        [name, "SECTION"] => *name,
        [name_dot, "EXIT"] if name_dot.ends_with('.') => name_dot.trim_end_matches('.'),
        _ => return None,
    };
    if is_cobol_reserved_keyword(label) {
        return None;
    }
    if label.bytes().all(is_cobol_ident_char) && label.bytes().any(|b| b.is_ascii_alphabetic()) {
        // Use original spelling uppercase
        let _ = code;
        Some(label.to_string())
    } else {
        None
    }
}

fn parse_call_statement(
    code: &str,
    upper: &str,
    ws_values: &HashMap<String, String>,
) -> Option<(String, bool)> {
    let pos = find_word_ci(upper, "CALL")?;
    let after = code[pos + 4..].trim_start();
    if after.starts_with('\'') || after.starts_with('"') {
        let lit = extract_cobol_quoted(after)?;
        if !lit.is_empty() {
            return Some((lit, true));
        }
    }
    let var = read_cobol_ident(after)?.to_ascii_uppercase();
    if is_cobol_reserved_keyword(&var) {
        return None;
    }
    if let Some(resolved) = ws_values.get(&var) {
        return Some((resolved.clone(), false));
    }
    Some((var, false))
}

fn parse_perform_targets(upper: &str) -> Vec<String> {
    let mut targets = Vec::new();
    let Some(pos) = find_word_ci(upper, "PERFORM") else {
        return targets;
    };
    let rest = upper[pos + 7..].trim_start();
    let tokens: Vec<&str> = rest
        .split_whitespace()
        .map(|t| t.trim_end_matches('.'))
        .collect();
    let Some(&first) = tokens.first() else {
        return targets;
    };
    // Inline PERFORM forms: `PERFORM UNTIL ...`, `PERFORM VARYING ...`, `PERFORM WITH TEST ...`, `PERFORM 10 TIMES`
    if matches!(first, "UNTIL" | "VARYING" | "WITH" | "FOREVER")
        || first.bytes().all(|b| b.is_ascii_digit())
        || is_cobol_reserved_keyword(first)
    {
        return targets;
    }
    if first.bytes().all(is_cobol_ident_char) {
        targets.push(first.to_string());
    }
    if tokens.len() >= 3 && matches!(tokens[1], "THRU" | "THROUGH") {
        let second = tokens[2];
        if !is_cobol_reserved_keyword(second) && second.bytes().all(is_cobol_ident_char) {
            targets.push(second.to_string());
        }
    }
    targets
}

#[allow(clippy::too_many_arguments)]
fn parse_exec_sql(
    sql_raw: &str,
    line_no: u32,
    rel_path: &str,
    anchor: &str,
    nodes: &mut Vec<RawNode>,
    seen_nodes: &mut HashSet<String>,
    edges: &mut Vec<RawEdge>,
    unresolved_calls: &mut Vec<(String, String, String)>,
) {
    let body = sql_raw
        .replace('\n', " ")
        .replace("END-EXEC", "")
        .replace("end-exec", "");
    let upper = body.to_ascii_uppercase();
    let tokens: Vec<String> = upper
        .split(|c: char| c.is_ascii_whitespace() || matches!(c, '(' | ')' | ',' | ';'))
        .filter(|t| !t.is_empty())
        .map(str::to_string)
        .collect();

    if tokens.is_empty() {
        return;
    }

    // `EXEC SQL INCLUDE <copybook> END-EXEC`
    if tokens[0] == "INCLUDE" && tokens.len() >= 2 {
        let name = tokens[1].trim_matches(['\'', '"', '.']);
        if !matches!(name, "SQLCA" | "SQLDA") && !name.is_empty() {
            let cid = format!("cobol::copybook::{name}");
            if seen_nodes.insert(cid.clone()) {
                nodes.push(RawNode {
                    canonical_id: cid.clone(),
                    label: name.to_string(),
                    kind: NodeKind::CobolCopybook,
                    language: "cobol".to_string(),
                    source_file: rel_path.to_string(),
                    source_line: line_no,
                    confidence: Confidence::Extracted,
                    rationale: None,
                    metadata: BTreeMap::from([
                        ("sql_include".to_string(), "true".to_string()),
                        ("site_role".to_string(), "reference".to_string()),
                    ]),
                });
            }
            edges.push(make_cobol_edge(
                anchor,
                &cid,
                "cobol_copies",
                Confidence::Extracted,
                rel_path,
                line_no,
                "EXEC SQL INCLUDE",
            ));
            unresolved_calls.push((
                anchor.to_string(),
                name.to_string(),
                "cobol_copies".to_string(),
            ));
        }
        return;
    }

    // `EXEC SQL DECLARE <schema.table> TABLE (...) END-EXEC` (DB2 DCLGEN declarations)
    if tokens[0] == "DECLARE" && tokens.len() >= 3 && tokens[2] == "TABLE" {
        if let Some(tbl) = normalize_db2_table(&tokens[1]) {
            let tid = format!("sql::table::{tbl}");
            if seen_nodes.insert(tid.clone()) {
                nodes.push(RawNode {
                    canonical_id: tid.clone(),
                    label: tbl.clone(),
                    kind: NodeKind::Table,
                    language: "sql".to_string(),
                    source_file: rel_path.to_string(),
                    source_line: line_no,
                    confidence: Confidence::Extracted,
                    rationale: None,
                    metadata: BTreeMap::from([
                        ("dialect".to_string(), "db2_dclgen".to_string()),
                        ("site_role".to_string(), "reference".to_string()),
                    ]),
                });
            }
            edges.push(make_cobol_edge(
                anchor,
                &tid,
                "references",
                Confidence::Extracted,
                rel_path,
                line_no,
                "EXEC SQL DECLARE TABLE",
            ));
        }
        return;
    }

    // Collect CTE names (`WITH <cte> [(cols)] AS (` and `, <cte> [(cols)] AS (`) so CTE aliases
    // are not mistaken for physical DB2 tables.
    let cte_names = extract_db2_cte_names(&upper);

    let mut reads: Vec<String> = Vec::new();
    let mut writes: Vec<String> = Vec::new();
    let mut is_delete_stmt = false;

    for i in 0..tokens.len() {
        match tokens[i].as_str() {
            "DELETE" => {
                is_delete_stmt = true;
                if let Some(next) = tokens.get(i + 1) {
                    if next == "FROM" {
                        if let Some(tbl) = tokens.get(i + 2) {
                            if let Some(norm) = normalize_db2_table(tbl) {
                                if !cte_names.contains(&norm) {
                                    writes.push(norm);
                                }
                            }
                        }
                    } else if let Some(norm) = normalize_db2_table(next) {
                        if !cte_names.contains(&norm) {
                            writes.push(norm);
                        }
                    }
                }
            }
            "INSERT" => {
                if tokens.get(i + 1).map(String::as_str) == Some("INTO") {
                    if let Some(tbl) = tokens.get(i + 2) {
                        if let Some(norm) = normalize_db2_table(tbl) {
                            if !cte_names.contains(&norm) {
                                writes.push(norm);
                            }
                        }
                    }
                }
            }
            "MERGE" => {
                if tokens.get(i + 1).map(String::as_str) == Some("INTO") {
                    if let Some(tbl) = tokens.get(i + 2) {
                        if let Some(norm) = normalize_db2_table(tbl) {
                            if !cte_names.contains(&norm) {
                                writes.push(norm);
                            }
                        }
                    }
                }
            }
            "UPDATE" => {
                if let Some(tbl) = tokens.get(i + 1) {
                    if let Some(norm) = normalize_db2_table(tbl) {
                        if !cte_names.contains(&norm) {
                            writes.push(norm);
                        }
                    }
                }
            }
            "FROM" => {
                if is_delete_stmt && i > 0 && tokens[i - 1] == "DELETE" {
                    continue;
                }
                if let Some(tbl) = tokens.get(i + 1) {
                    if let Some(norm) = normalize_db2_table(tbl) {
                        if !cte_names.contains(&norm) {
                            reads.push(norm);
                        }
                    }
                }
            }
            "JOIN" => {
                if let Some(tbl) = tokens.get(i + 1) {
                    if let Some(norm) = normalize_db2_table(tbl) {
                        if !cte_names.contains(&norm) {
                            reads.push(norm);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    for tbl in reads {
        let tid = format!("sql::table::{tbl}");
        if seen_nodes.insert(tid.clone()) {
            nodes.push(RawNode {
                canonical_id: tid.clone(),
                label: tbl.clone(),
                kind: NodeKind::Table,
                language: "sql".to_string(),
                source_file: rel_path.to_string(),
                source_line: line_no,
                confidence: Confidence::Extracted,
                rationale: None,
                metadata: BTreeMap::from([
                    ("dialect".to_string(), "db2".to_string()),
                    ("site_role".to_string(), "reference".to_string()),
                ]),
            });
        }
        edges.push(make_cobol_edge(
            anchor,
            &tid,
            "reads_from",
            Confidence::Extracted,
            rel_path,
            line_no,
            "EXEC SQL read",
        ));
    }

    for tbl in writes {
        let tid = format!("sql::table::{tbl}");
        if seen_nodes.insert(tid.clone()) {
            nodes.push(RawNode {
                canonical_id: tid.clone(),
                label: tbl.clone(),
                kind: NodeKind::Table,
                language: "sql".to_string(),
                source_file: rel_path.to_string(),
                source_line: line_no,
                confidence: Confidence::Extracted,
                rationale: None,
                metadata: BTreeMap::from([
                    ("dialect".to_string(), "db2".to_string()),
                    ("site_role".to_string(), "reference".to_string()),
                ]),
            });
        }
        edges.push(make_cobol_edge(
            anchor,
            &tid,
            "writes_to",
            Confidence::Extracted,
            rel_path,
            line_no,
            "EXEC SQL write",
        ));
    }
}

fn normalize_db2_table(raw: &str) -> Option<String> {
    let clean = raw.trim_matches(['"', '\'', '`', '[', ']', '.']);
    if clean.is_empty() || clean.starts_with(':') {
        return None;
    }
    let tail = clean.rsplit('.').next().unwrap_or(clean);
    let lower = tail.to_ascii_lowercase();
    if lower.len() < 2
        || matches!(
            lower.as_str(),
            "select"
                | "where"
                | "set"
                | "into"
                | "values"
                | "from"
                | "join"
                | "cursor"
                | "current"
                | "of"
                | "dual"
                | "sysibm"
        )
    {
        return None;
    }
    if lower
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        Some(lower)
    } else {
        None
    }
}

fn extract_db2_cte_names(upper_sql: &str) -> HashSet<String> {
    let mut ctes = HashSet::new();
    // Preserve `(`, `)`, `,` as distinct tokens for CTE pattern detection (`WITH <name> [(...)] AS (`)
    let mut toks: Vec<String> = Vec::new();
    let mut cur = String::new();
    for ch in upper_sql.chars() {
        if ch.is_ascii_whitespace() {
            if !cur.is_empty() {
                toks.push(std::mem::take(&mut cur));
            }
        } else if matches!(ch, '(' | ')' | ',' | ';') {
            if !cur.is_empty() {
                toks.push(std::mem::take(&mut cur));
            }
            toks.push(ch.to_string());
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        toks.push(cur);
    }

    let mut depth = 0usize;
    let mut i = 0usize;
    while i < toks.len() {
        match toks[i].as_str() {
            "(" => depth += 1,
            ")" => depth = depth.saturating_sub(1),
            "WITH" if depth == 0 => {
                let mut k = i + 1;
                if toks.get(k).map(String::as_str) == Some("RECURSIVE") {
                    k += 1;
                }
                while k < toks.len() {
                    let Some(name_tok) = toks.get(k) else {
                        break;
                    };
                    if matches!(name_tok.as_str(), "SELECT" | "(" | ")" | ",") {
                        break;
                    }
                    let mut after = k + 1;
                    // Optional column list `(col1, col2, ...)`
                    if toks.get(after).map(String::as_str) == Some("(") {
                        let mut p = 1usize;
                        after += 1;
                        while after < toks.len() && p > 0 {
                            if toks[after] == "(" {
                                p += 1;
                            } else if toks[after] == ")" {
                                p -= 1;
                            }
                            after += 1;
                        }
                    }
                    if toks.get(after).map(String::as_str) == Some("AS")
                        && toks.get(after + 1).map(String::as_str) == Some("(")
                    {
                        if let Some(norm) = normalize_db2_table(name_tok) {
                            ctes.insert(norm);
                        }
                        // Skip over CTE body `(...)`
                        let mut p = 1usize;
                        let mut body_end = after + 2;
                        while body_end < toks.len() && p > 0 {
                            if toks[body_end] == "(" {
                                p += 1;
                            } else if toks[body_end] == ")" {
                                p -= 1;
                            }
                            body_end += 1;
                        }
                        if toks.get(body_end).map(String::as_str) == Some(",") {
                            k = body_end + 1;
                            continue;
                        }
                        i = body_end;
                        break;
                    } else {
                        break;
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    ctes
}

#[allow(clippy::too_many_arguments)]
fn parse_exec_cics(
    cics_raw: &str,
    line_no: u32,
    rel_path: &str,
    anchor: &str,
    ws_values: &HashMap<String, String>,
    nodes: &mut Vec<RawNode>,
    seen_nodes: &mut HashSet<String>,
    edges: &mut Vec<RawEdge>,
    unresolved_calls: &mut Vec<(String, String, String)>,
) {
    let body = cics_raw
        .replace('\n', " ")
        .replace("END-EXEC", "")
        .replace("end-exec", "");
    let upper = body.to_ascii_uppercase();
    let op = upper.split_whitespace().next().unwrap_or("CICS");

    // 1. `LINK PROGRAM('...')` / `XCTL PROGRAM(LIT-VAR)` (resolving WORKING-STORAGE VALUE bindings!)
    if let Some((prog, is_literal)) = extract_cics_paren_arg_resolved(&upper, "PROGRAM", ws_values)
    {
        let tgt_id = format!("cobol::prog::{prog}");
        let conf = if is_literal {
            Confidence::Extracted
        } else {
            Confidence::Inferred
        };
        if seen_nodes.insert(tgt_id.clone()) {
            nodes.push(RawNode {
                canonical_id: tgt_id.clone(),
                label: prog.clone(),
                kind: NodeKind::CobolProgram,
                language: "cobol".to_string(),
                source_file: rel_path.to_string(),
                source_line: line_no,
                confidence: conf,
                rationale: None,
                metadata: BTreeMap::from([
                    ("cics_op".to_string(), op.to_string()),
                    ("site_role".to_string(), "reference".to_string()),
                ]),
            });
        }
        let mut edge = make_cobol_edge(
            anchor,
            &tgt_id,
            "exec_cics",
            conf,
            rel_path,
            line_no,
            &format!("EXEC CICS {op} PROGRAM({prog})"),
        );
        edge.metadata.insert("cics_op".to_string(), op.to_string());
        edges.push(edge);
        unresolved_calls.push((anchor.to_string(), prog, "cobol_calls".to_string()));
    }

    // 2. `READ/WRITE/REWRITE/DELETE/STARTBR/READNEXT FILE('...')` or `DATASET('...')`
    if let Some((file_name, _)) = extract_cics_paren_arg_resolved(&upper, "FILE", ws_values)
        .or_else(|| extract_cics_paren_arg_resolved(&upper, "DATASET", ws_values))
    {
        let res_id = format!("cics::file::{file_name}");
        if seen_nodes.insert(res_id.clone()) {
            nodes.push(RawNode {
                canonical_id: res_id.clone(),
                label: file_name.clone(),
                kind: NodeKind::Resource,
                language: "cics".to_string(),
                source_file: rel_path.to_string(),
                source_line: line_no,
                confidence: Confidence::Extracted,
                rationale: None,
                metadata: BTreeMap::from([
                    ("cics_resource".to_string(), "file".to_string()),
                    ("cics_op".to_string(), op.to_string()),
                ]),
            });
        }
        let mut edge = make_cobol_edge(
            anchor,
            &res_id,
            "exec_cics",
            Confidence::Extracted,
            rel_path,
            line_no,
            &format!("EXEC CICS {op} FILE({file_name})"),
        );
        edge.metadata.insert("cics_op".to_string(), op.to_string());
        edges.push(edge);

        let rw_rel = match op {
            "READ" | "STARTBR" | "READNEXT" | "READPREV" => Some("reads_from"),
            "WRITE" | "REWRITE" | "DELETE" => Some("writes_to"),
            _ => None,
        };
        if let Some(rel) = rw_rel {
            edges.push(make_cobol_edge(
                anchor,
                &res_id,
                rel,
                Confidence::Extracted,
                rel_path,
                line_no,
                &format!("EXEC CICS {op} FILE({file_name})"),
            ));
        }
    }

    // 3. `TRANSID('...')`, `MAP('...')`, `QUEUE('...')`
    for (kw, kind_tag) in [("TRANSID", "trans"), ("MAP", "map"), ("QUEUE", "queue")] {
        if let Some((val, _)) = extract_cics_paren_arg_resolved(&upper, kw, ws_values) {
            let res_id = format!("cics::{kind_tag}::{val}");
            if seen_nodes.insert(res_id.clone()) {
                nodes.push(RawNode {
                    canonical_id: res_id.clone(),
                    label: val.clone(),
                    kind: NodeKind::Resource,
                    language: "cics".to_string(),
                    source_file: rel_path.to_string(),
                    source_line: line_no,
                    confidence: Confidence::Extracted,
                    rationale: None,
                    metadata: BTreeMap::from([("cics_resource".to_string(), kind_tag.to_string())]),
                });
            }
            edges.push(make_cobol_edge(
                anchor,
                &res_id,
                "exec_cics",
                Confidence::Extracted,
                rel_path,
                line_no,
                &format!("EXEC CICS {op} {kw}({val})"),
            ));
        }
    }
}

fn extract_cics_paren_arg_resolved(
    upper: &str,
    keyword: &str,
    ws_values: &HashMap<String, String>,
) -> Option<(String, bool)> {
    let pos = find_word_ci(upper, keyword)?;
    let after = upper[pos + keyword.len()..].trim_start();
    let inner = after.strip_prefix('(')?;
    let close = inner.find(')')?;
    let raw = inner[..close].trim();
    let is_literal = raw.starts_with('\'') || raw.starts_with('"');
    let val = raw.trim_matches(['\'', '"']).trim();
    if val.is_empty() {
        return None;
    }
    if !is_literal {
        if let Some(resolved) = ws_values.get(val) {
            return Some((resolved.clone(), false));
        }
    }
    Some((val.to_string(), is_literal))
}

fn is_cobol_reserved_keyword(word: &str) -> bool {
    matches!(
        word,
        "EXIT"
            | "GOBACK"
            | "STOP"
            | "CONTINUE"
            | "NEXT"
            | "END-IF"
            | "END-PERFORM"
            | "END-EVALUATE"
            | "END-READ"
            | "END-WRITE"
            | "END-CALL"
            | "END-EXEC"
            | "END-SEARCH"
            | "END-STRING"
            | "END-UNSTRING"
            | "END-COMPUTE"
            | "END-ADD"
            | "END-SUBTRACT"
            | "END-MULTIPLY"
            | "END-DIVIDE"
            | "ELSE"
            | "THEN"
            | "WHEN"
            | "MOVE"
            | "ADD"
            | "SUBTRACT"
            | "MULTIPLY"
            | "DIVIDE"
            | "COMPUTE"
            | "DISPLAY"
            | "ACCEPT"
            | "OPEN"
            | "CLOSE"
            | "READ"
            | "WRITE"
            | "REWRITE"
            | "DELETE"
            | "START"
            | "IF"
            | "EVALUATE"
            | "PERFORM"
            | "CALL"
            | "GO"
            | "INITIALIZE"
            | "INSPECT"
            | "STRING"
            | "UNSTRING"
            | "SET"
            | "SEARCH"
            | "SORT"
            | "MERGE"
            | "RETURN"
            | "RELEASE"
            | "EXEC"
            | "COPY"
            | "PROCEDURE"
            | "DATA"
            | "ENVIRONMENT"
            | "IDENTIFICATION"
            | "WORKING-STORAGE"
            | "LINKAGE"
            | "FILE"
            | "INPUT-OUTPUT"
            | "CONFIGURATION"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_fixed_format_cobol_with_db2_cics_copy_call_perform_and_rationale() {
        let cobol = "\
000100 IDENTIFICATION DIVISION.                                         000001
000200 PROGRAM-ID. PAYROLL1.                                            000002
000300* WHY: Batch payroll settlement requires DB2 serializable read    000003
000400* per ADR-0042 before CICS ledger posting.                        000004
000500 DATA DIVISION.                                                   000005
000600 WORKING-STORAGE SECTION.                                         000006
000700     COPY EMPREC.                                                 000007
000800 01  WS-AUDIT-PGM PIC X(8) VALUE 'AUDITLOG'.                      000008
000900 PROCEDURE DIVISION.                                              000009
001000 1000-MAIN.                                                       000010
001100     PERFORM 2000-FETCH-EMP.                                      000011
001200     CALL 'TAXCALC' USING EMP-REC.                                000012
001300     CALL WS-AUDIT-PGM.                                           000013
001400     EXEC CICS LINK                                               000014
001500         PROGRAM('POSTLED')                                       000015
001600     END-EXEC.                                                    000016
001700     EXEC CICS WRITE                                              000017
001800         FILE('PAYFILE')                                          000018
001900     END-EXEC.                                                    000019
002000     GOBACK.                                                      000020
002100 2000-FETCH-EMP.                                                  000021
002200     EXEC SQL                                                     000022
002300         SELECT EMP_NAME INTO :WS-NAME                            000023
002400         FROM EMPLOYEES                                           000024
002500         JOIN DEPARTMENTS ON EMPLOYEES.DEPT = DEPARTMENTS.ID      000025
002600     END-EXEC.                                                    000026
002700     EXEC SQL                                                     000027
002800         INSERT INTO PAYROLL_RUNS (EMP_ID) VALUES (:WS-ID)        000028
002900     END-EXEC.                                                    000029
003000     EXIT.                                                        000030
";

        let unit = extract_cobol("cobol/PAYROLL1.cbl", cobol);
        assert!(unit
            .nodes
            .iter()
            .any(|n| n.kind == NodeKind::CobolProgram && n.label == "PAYROLL1"));
        assert!(unit
            .nodes
            .iter()
            .any(|n| n.kind == NodeKind::CobolCopybook && n.label == "EMPREC"));
        assert!(unit
            .nodes
            .iter()
            .any(|n| n.kind == NodeKind::CobolParagraph && n.label == "1000-MAIN"));
        assert!(unit
            .nodes
            .iter()
            .any(|n| n.kind == NodeKind::CobolParagraph && n.label == "2000-FETCH-EMP"));
        assert!(unit
            .nodes
            .iter()
            .any(|n| n.kind == NodeKind::Table && n.label == "employees"));
        assert!(unit
            .nodes
            .iter()
            .any(|n| n.kind == NodeKind::Table && n.label == "departments"));
        assert!(unit
            .nodes
            .iter()
            .any(|n| n.kind == NodeKind::Table && n.label == "payroll_runs"));
        // Host variable `:WS-NAME` must NOT be mistaken for a SQL table!
        assert!(!unit.nodes.iter().any(|n| n.label.contains("ws-name")));

        assert!(unit.edges.iter().any(|e| e.relation == "cobol_copies"));
        assert!(
            unit.edges
                .iter()
                .any(|e| e.relation == "cobol_performs"
                    && e.tgt_canonical.ends_with("2000-FETCH-EMP"))
        );
        assert!(unit
            .edges
            .iter()
            .any(|e| e.relation == "cobol_calls" && e.tgt_canonical == "cobol::prog::TAXCALC"));
        assert!(unit
            .edges
            .iter()
            .any(|e| e.relation == "cobol_calls" && e.tgt_canonical == "cobol::prog::AUDITLOG"));
        assert!(unit
            .edges
            .iter()
            .any(|e| e.relation == "exec_cics" && e.tgt_canonical == "cobol::prog::POSTLED"));
        assert!(unit
            .edges
            .iter()
            .any(|e| e.relation == "exec_cics" && e.tgt_canonical == "cics::file::PAYFILE"));
        assert!(unit
            .edges
            .iter()
            .any(|e| e.relation == "reads_from" && e.tgt_canonical == "sql::table::employees"));
        assert!(unit
            .edges
            .iter()
            .any(|e| e.relation == "writes_to" && e.tgt_canonical == "sql::table::payroll_runs"));
        assert!(unit.edges.iter().any(|e| e.relation == "rationale_for"));
        assert!(unit
            .nodes
            .iter()
            .any(|n| n.kind == NodeKind::Adr && n.label == "ADR-0042"));
    }

    #[test]
    fn extracts_free_format_cobol_and_copybooks() {
        let free = r#">>SOURCE FORMAT FREE
IDENTIFICATION DIVISION.
PROGRAM-ID. FREEPGM.
*> NOTE: Free-format GnuCOBOL service entry.
DATA DIVISION.
WORKING-STORAGE SECTION.
COPY CUSTREC.
PROCEDURE DIVISION.
MAIN-PARA.
    PERFORM WORK-PARA THRU WORK-EXIT.
    CALL "SUBMOD".
WORK-PARA.
    EXEC SQL UPDATE CUSTOMERS SET BAL = 0 END-EXEC.
WORK-EXIT.
    EXIT.
"#;
        let unit = extract_cobol("cobol/freepgm.cob", free);
        assert!(unit
            .nodes
            .iter()
            .any(|n| n.kind == NodeKind::CobolProgram && n.label == "FREEPGM"));
        assert!(unit
            .edges
            .iter()
            .any(|e| e.relation == "cobol_performs" && e.tgt_canonical.ends_with("WORK-EXIT")));
        assert!(unit
            .edges
            .iter()
            .any(|e| e.relation == "writes_to" && e.tgt_canonical == "sql::table::customers"));
        assert!(unit.edges.iter().any(|e| e.relation == "rationale_for"));

        let cpy = extract_cobol("cobol/CUSTREC.cpy", "01 CUST-ID PIC 9(8).\n");
        assert!(cpy
            .nodes
            .iter()
            .any(|n| n.kind == NodeKind::CobolCopybook && n.label == "CUSTREC"));
    }

    #[test]
    fn handles_multiline_and_quoted_program_id_cics_ws_values_dclgen_and_ctes() {
        // Multi-line PROGRAM-ID + fixed-format `*>` in comment + EXEC CICS WS VALUE resolution
        let carddemo_style = "\
000100* Banner with arrow *****> must not trigger free-format mode
000200 IDENTIFICATION DIVISION.
000300 PROGRAM-ID.
000400     COTRTLIC.
000500 DATA DIVISION.
000600 WORKING-STORAGE SECTION.
000700   05  LIT-ADDTPGM PIC X(8) VALUE 'COTRTUPC'.
000800   05  LIT-MAP     PIC X(7) VALUE
000900                             'CTRTLIA'.
001000 PROCEDURE DIVISION.
001100 1000-MAIN.
001200     EXEC CICS XCTL
001300         PROGRAM (LIT-ADDTPGM)
001400         MAP (LIT-MAP)
001500     END-EXEC.
001600 9999-EXIT. EXIT.
";
        let u1 = extract_cobol("cbl/COTRTLIC.cbl", carddemo_style);
        assert!(u1
            .nodes
            .iter()
            .any(|n| n.kind == NodeKind::CobolProgram && n.label == "COTRTLIC"));
        assert!(u1
            .edges
            .iter()
            .any(|e| e.relation == "exec_cics" && e.tgt_canonical == "cobol::prog::COTRTUPC"));
        assert!(u1
            .edges
            .iter()
            .any(|e| e.relation == "exec_cics" && e.tgt_canonical == "cics::map::CTRTLIA"));
        assert!(u1
            .nodes
            .iter()
            .any(|n| n.kind == NodeKind::CobolParagraph && n.label == "9999-EXIT"));

        // Quoted Program-ID. "joinsql". + CTE filtering
        let db2_style = "\
       Identification Division.
       Program-ID. \"joinsql\".
       Procedure Division.
       Main Section.
           EXEC SQL DECLARE c1 CURSOR FOR
             WITH DEPT_MGR AS (SELECT D.ID FROM DEPARTMENT D),
                  MGR_ONLY (ID) AS (SELECT ID FROM DEPT_MGR)
             SELECT ID FROM MGR_ONLY
           END-EXEC.
       End-Main. exit.
";
        let u2 = extract_cobol("cobol_mf/joinsql.sqb", db2_style);
        assert!(u2
            .nodes
            .iter()
            .any(|n| n.kind == NodeKind::CobolProgram && n.label == "JOINSQL"));
        assert!(u2
            .nodes
            .iter()
            .any(|n| n.kind == NodeKind::Table && n.label == "department"));
        assert!(!u2
            .nodes
            .iter()
            .any(|n| n.kind == NodeKind::Table && n.label == "dept_mgr"));
        assert!(!u2
            .nodes
            .iter()
            .any(|n| n.kind == NodeKind::Table && n.label == "mgr_only"));

        // DB2 DCLGEN `.dcl` copybook with `EXEC SQL DECLARE schema.table TABLE` (fixed-format cols 8-72)
        let dcl = concat!(
            "           EXEC SQL DECLARE CARDDEMO.TRANSACTION_TYPE TABLE\n",
            "           ( TR_TYPE CHAR(2) NOT NULL ) END-EXEC.\n",
        );
        let u3 = extract_cobol("dcl/DCLTRTYP.dcl", dcl);
        assert!(u3
            .nodes
            .iter()
            .any(|n| n.kind == NodeKind::CobolCopybook && n.label == "DCLTRTYP"));
        assert!(u3
            .edges
            .iter()
            .any(|e| e.src_canonical == "cobol::copybook::DCLTRTYP"
                && e.tgt_canonical == "sql::table::transaction_type"));
    }
}
