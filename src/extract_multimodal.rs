//! Pure-`std` Multi-Modal Document Extractor (`.docx`, `.xlsx`, `.pdf`) built on
//! zip-bomb-capped `crate::velum::deflate`, with optional `pdftotext` fallback and
//! `ToolLedgerEntry` reporting (`pdftotext`, `whisper`, `yt-dlp`, `gws`).

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;
use std::time::Duration;

use crate::extract_code::find_adr_rfc_citations;
use crate::extract_structured::scan_inline_code_symbols;
use crate::types::{Confidence, ExtractedUnit, NodeKind, RawEdge, RawNode};
use crate::velum::crypto::sha256_hex;
use crate::velum::deflate::{extract_docx_text, extract_pdf_text, extract_xlsx_text};
use crate::velum::os_tools::{probe_binary, run_with_deadline, ToolLedgerEntry, ToolLedgerState};
use crate::velum::privacy::{redact, PrivacyMode};

/// Probes optional OS multimodal tools via `velum::os_tools::probe_binary` and
/// returns ledger entries for `pdftotext`, `whisper`, `yt-dlp`, and `gws`.
pub fn probe_multimodal_tools() -> Vec<ToolLedgerEntry> {
    let tools = [
        (
            "pdftotext",
            "optional PDF fallback when embedded CMap streams yield empty text",
        ),
        ("whisper", "optional local audio transcription tool"),
        ("yt-dlp", "optional media metadata/caption retrieval tool"),
        ("gws", "optional Google Workspace CLI connector"),
    ];
    tools
        .iter()
        .map(|(bin, desc)| {
            let state = probe_binary(bin);
            let detail = match state {
                ToolLedgerState::Pass => format!("{bin} available on PATH ({desc})"),
                _ => format!("{bin} not installed ({desc})"),
            };
            ToolLedgerEntry {
                tool: (*bin).to_string(),
                state,
                detail,
            }
        })
        .collect()
}

/// Extracts `.docx`, `.xlsx`, or `.pdf` from raw bytes using pure-`std` `velum::deflate`
/// (enforcing 50 MiB raw / 512 MiB uncompressed / 200x zip-bomb bounds).
pub fn extract_multimodal_bytes(
    rel_path: &str,
    language: &str,
    bytes: &[u8],
) -> Result<ExtractedUnit, String> {
    let text = match language {
        "docx" => extract_docx_text(bytes).map_err(|e| e.to_string())?,
        "xlsx" => extract_xlsx_text(bytes).map_err(|e| e.to_string())?,
        "pdf" => extract_pdf_text(bytes).map_err(|e| e.to_string())?,
        other => return Err(format!("unsupported multimodal format: {other}")),
    };
    Ok(build_multimodal_unit(
        rel_path,
        language,
        bytes,
        &text,
        "velum_deflate",
    ))
}

/// Extracts a multimodal document file from disk, falling back to `pdftotext` only
/// if pure-`std` PDF extraction returns empty text and `pdftotext` is installed.
pub fn extract_multimodal_file(
    rel_path: &str,
    abs_path: &Path,
    language: &str,
) -> Result<(ExtractedUnit, Vec<ToolLedgerEntry>), String> {
    let bytes = fs::read(abs_path)
        .map_err(|e| format!("failed to read multimodal file '{}': {e}", rel_path))?;
    let mut ledger = Vec::new();

    match language {
        "docx" | "xlsx" => {
            let unit = extract_multimodal_bytes(rel_path, language, &bytes)?;
            Ok((unit, ledger))
        }
        "pdf" => {
            let pure_text = extract_pdf_text(&bytes).unwrap_or_default();
            if !pure_text.trim().is_empty() {
                let unit =
                    build_multimodal_unit(rel_path, "pdf", &bytes, &pure_text, "velum_deflate");
                return Ok((unit, ledger));
            }
            // Fallback to `pdftotext` only when pure-std extraction yielded empty text.
            let state = probe_binary("pdftotext");
            if state != ToolLedgerState::Pass {
                ledger.push(ToolLedgerEntry {
                    tool: "pdftotext".to_string(),
                    state: ToolLedgerState::NotInstalled,
                    detail: format!(
                        "pure-std PDF text empty for '{rel_path}' and pdftotext not installed"
                    ),
                });
                let unit = build_multimodal_unit(rel_path, "pdf", &bytes, "", "velum_deflate");
                return Ok((unit, ledger));
            }

            let abs_str = abs_path
                .to_str()
                .ok_or_else(|| "non-UTF-8 path for pdftotext".to_string())?;
            match run_with_deadline(
                "pdftotext",
                &["-enc", "UTF-8", abs_str, "-"],
                None,
                Duration::from_secs(15),
                4 * 1024 * 1024,
                &[],
            ) {
                Ok(out) if out.exit_code == 0 && !out.timed_out => {
                    let fb_text = String::from_utf8_lossy(&out.stdout).into_owned();
                    ledger.push(ToolLedgerEntry {
                        tool: "pdftotext".to_string(),
                        state: ToolLedgerState::Pass,
                        detail: format!("extracted {} chars from '{rel_path}'", fb_text.len()),
                    });
                    let unit = build_multimodal_unit(
                        rel_path,
                        "pdf",
                        &bytes,
                        &fb_text,
                        "pdftotext_fallback",
                    );
                    Ok((unit, ledger))
                }
                Ok(out) => {
                    ledger.push(ToolLedgerEntry {
                        tool: "pdftotext".to_string(),
                        state: ToolLedgerState::Fail,
                        detail: format!("pdftotext failed (code={})", out.exit_code),
                    });
                    let unit = build_multimodal_unit(rel_path, "pdf", &bytes, "", "velum_deflate");
                    Ok((unit, ledger))
                }
                Err(e) => {
                    ledger.push(ToolLedgerEntry {
                        tool: "pdftotext".to_string(),
                        state: e.state,
                        detail: e.message,
                    });
                    let unit = build_multimodal_unit(rel_path, "pdf", &bytes, "", "velum_deflate");
                    Ok((unit, ledger))
                }
            }
        }
        other => Err(format!("unsupported multimodal language: {other}")),
    }
}

fn build_multimodal_unit(
    rel_path: &str,
    language: &str,
    raw_bytes: &[u8],
    extracted_text: &str,
    backend: &str,
) -> ExtractedUnit {
    let norm_path = rel_path.replace('\\', "/");
    let sha = sha256_hex(raw_bytes);
    let doc_id = format!("doc::{norm_path}");

    let safe_text = match redact(extracted_text, PrivacyMode::Redact) {
        Ok(r) => r.text,
        Err(_) => "[REDACTED:privacy_budget]".to_string(),
    };

    let preview: String = safe_text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .take(3)
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(240)
        .collect();

    let mut doc_meta = BTreeMap::new();
    doc_meta.insert("format".to_string(), language.to_string());
    doc_meta.insert("extractor".to_string(), backend.to_string());
    doc_meta.insert("text_chars".to_string(), safe_text.len().to_string());
    if !preview.is_empty() {
        doc_meta.insert("preview".to_string(), preview);
    }

    let mut nodes = vec![RawNode {
        canonical_id: doc_id.clone(),
        label: norm_path.clone(),
        kind: NodeKind::Document,
        language: language.to_string(),
        source_file: norm_path.clone(),
        source_line: 1,
        confidence: Confidence::Extracted,
        rationale: None,
        metadata: doc_meta,
    }];
    let mut seen_nodes: HashSet<String> = HashSet::from([doc_id.clone()]);
    let mut edges: Vec<RawEdge> = Vec::new();
    let mut unresolved_calls: Vec<(String, String, String)> = Vec::new();
    let mut seen_refs: HashSet<String> = HashSet::new();

    // Extract clear section headings / spreadsheet header rows and citations
    for (idx, line) in safe_text.lines().enumerate() {
        let line_no = (idx + 1) as u32;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        // Spreadsheet first row (tab-delimited column headers) or short title-like lines
        if language == "xlsx" && idx == 0 && trimmed.contains('\t') {
            let hid = format!("doc::{norm_path}::headers");
            if seen_nodes.insert(hid.clone()) {
                nodes.push(RawNode {
                    canonical_id: hid.clone(),
                    label: trimmed.replace('\t', " | "),
                    kind: NodeKind::Heading,
                    language: "xlsx".to_string(),
                    source_file: norm_path.clone(),
                    source_line: 1,
                    confidence: Confidence::Extracted,
                    rationale: None,
                    metadata: BTreeMap::new(),
                });
                edges.push(RawEdge {
                    src_canonical: doc_id.clone(),
                    tgt_canonical: hid,
                    relation: "contains".to_string(),
                    confidence: Confidence::Extracted,
                    confidence_score: 1.0,
                    weight: 1.0,
                    context: "spreadsheet header row".to_string(),
                    source_file: norm_path.clone(),
                    source_location: format!("{norm_path}:1"),
                    metadata: BTreeMap::new(),
                });
            }
        }

        // ADR / RFC citations
        for cite in find_adr_rfc_citations(trimmed) {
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
            edges.push(RawEdge {
                src_canonical: doc_id.clone(),
                tgt_canonical: adr_id,
                relation: "cites".to_string(),
                confidence: Confidence::Extracted,
                confidence_score: 1.0,
                weight: 1.0,
                context: format!("multimodal {language} citation"),
                source_file: norm_path.clone(),
                source_location: format!("{norm_path}:{line_no}"),
                metadata: BTreeMap::new(),
            });
        }

        // Backtick symbol references
        for sym in scan_inline_code_symbols(trimmed) {
            if seen_refs.insert(sym.clone()) {
                unresolved_calls.push((doc_id.clone(), sym, "references".to_string()));
            }
        }
    }

    ExtractedUnit {
        source_file: norm_path,
        content_sha256: sha,
        language: language.to_string(),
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
    use crate::velum::deflate::write_zip_stored;

    #[test]
    fn extracts_docx_xlsx_and_pdf_with_pure_std_deflate() {
        // Synthetic DOCX
        let docx_xml = b"<?xml version=\"1.0\"?><w:document><w:body><w:p><w:t>Architecture Spec per ADR-0009 referencing `AtlasGraph`</w:t></w:p></w:body></w:document>";
        let docx = write_zip_stored(&[("word/document.xml", docx_xml)]);
        let u_docx = extract_multimodal_bytes("docs/spec.docx", "docx", &docx).unwrap();
        assert!(u_docx.nodes.iter().any(|n| n.kind == NodeKind::Document));
        assert!(u_docx
            .nodes
            .iter()
            .any(|n| n.kind == NodeKind::Adr && n.label == "ADR-0009"));
        assert!(u_docx
            .unresolved_calls
            .iter()
            .any(|(_, t, _)| t == "AtlasGraph"));

        // Synthetic XLSX
        let shared =
            b"<sst><si><t>Service</t></si><si><t>Owner</t></si><si><t>Billing</t></si></sst>";
        let sheet = b"<worksheet><sheetData><row><c t=\"s\"><v>0</v></c><c t=\"s\"><v>1</v></c></row><row><c t=\"s\"><v>2</v></c></row></sheetData></worksheet>";
        let xlsx = write_zip_stored(&[
            ("xl/sharedStrings.xml", shared),
            ("xl/worksheets/sheet1.xml", sheet),
        ]);
        let u_xlsx = extract_multimodal_bytes("docs/owners.xlsx", "xlsx", &xlsx).unwrap();
        assert!(u_xlsx
            .nodes
            .iter()
            .any(|n| n.kind == NodeKind::Heading && n.label.contains("Service")));

        // Synthetic uncompressed PDF
        let pdf = b"%PDF-1.4\n1 0 obj\n<< /Length 44 >>\nstream\nBT (Design Review RFC-9562) Tj ET\nendstream\nendobj\n%%EOF\n";
        let u_pdf = extract_multimodal_bytes("docs/design.pdf", "pdf", pdf).unwrap();
        assert!(u_pdf
            .nodes
            .iter()
            .any(|n| n.kind == NodeKind::Adr && n.label == "RFC-9562"));

        // Probe returns all 4 multimodal tools
        let ledger = probe_multimodal_tools();
        assert_eq!(ledger.len(), 4);
    }
}
