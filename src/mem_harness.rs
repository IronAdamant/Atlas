//! Read-only Mem-Harness Layer-0 (`stele` + `wikifier`) ingestion adapter and
//! learning/staleness overlay reader (`.stele-context/`, `.libellus/`, optional `mnema`).
//!
//! Strictly read-only: NEVER writes, mutates, or creates any `memory/*.md` or
//! foreign harness files.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::types::{AtlasNode, Confidence, ExtractedUnit, NodeKind, RawEdge, RawNode};
use crate::velum::crypto::sha256_hex;
use crate::velum::json::JsonValue;
use crate::velum::privacy::{redact, PrivacyMode};

/// Read-only overlay badge rendered onto `graph.html` nodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OverlayStatus {
    Hot,
    Decided,
    Stale,
    DeadEnd,
}

impl OverlayStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hot => "hot",
            Self::DeadEnd => "dead_end",
            Self::Stale => "stale",
            Self::Decided => "decided",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "hot" | "hotspot" | "frequent" | "active" => Some(Self::Hot),
            "dead_end" | "dead-end" | "deadend" | "abandoned" | "failed" | "reverted" => {
                Some(Self::DeadEnd)
            }
            "stale" | "outdated" | "superseded" | "drifted" | "expired" => Some(Self::Stale),
            "decided" | "decision" | "adr" | "settled" | "resolved" => Some(Self::Decided),
            _ => None,
        }
    }

    fn priority(self) -> u8 {
        match self {
            Self::Hot => 1,
            Self::Decided => 2,
            Self::Stale => 3,
            Self::DeadEnd => 4,
        }
    }
}

/// Overlay status computed for a graph node from read-only harness signals.
#[derive(Debug, Clone, PartialEq)]
pub struct NodeOverlay {
    pub status: OverlayStatus,
    pub source: String,
    pub reason: String,
    pub score: f64,
}

impl NodeOverlay {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object(vec![
            ("status", JsonValue::Str(self.status.as_str().to_string())),
            ("source", JsonValue::Str(self.source.clone())),
            ("reason", JsonValue::Str(self.reason.clone())),
            ("score", JsonValue::Float(self.score)),
        ])
    }
}

/// Aggregated read-only learning & staleness overlays for a repository.
#[derive(Debug, Clone, Default)]
pub struct LearningOverlay {
    pub by_canonical: BTreeMap<String, NodeOverlay>,
    pub by_file: BTreeMap<String, NodeOverlay>,
    pub by_label: BTreeMap<String, NodeOverlay>,
}

impl LearningOverlay {
    pub fn is_empty(&self) -> bool {
        self.by_canonical.is_empty() && self.by_file.is_empty() && self.by_label.is_empty()
    }

    /// Resolves the highest-priority overlay signal applicable to `node`.
    pub fn status_for_node(&self, node: &AtlasNode) -> Option<&NodeOverlay> {
        if let Some(ov) = self.by_canonical.get(&node.canonical_id) {
            return Some(ov);
        }
        let norm_file = normalize_rel(&node.source_file);
        if let Some(ov) = self.by_file.get(&norm_file) {
            return Some(ov);
        }
        let lower_label = node.label.to_ascii_lowercase();
        self.by_label.get(&lower_label)
    }

    pub fn to_json(&self) -> JsonValue {
        let map_to_obj = |m: &BTreeMap<String, NodeOverlay>| -> JsonValue {
            let entries = m
                .iter()
                .map(|(k, v)| (k.clone(), v.to_json()))
                .collect::<Vec<_>>();
            JsonValue::Object(entries)
        };
        JsonValue::object(vec![
            ("by_canonical", map_to_obj(&self.by_canonical)),
            ("by_file", map_to_obj(&self.by_file)),
            ("by_label", map_to_obj(&self.by_label)),
        ])
    }

    fn insert_canonical(&mut self, key: String, overlay: NodeOverlay) {
        insert_with_priority(&mut self.by_canonical, key, overlay);
    }

    fn insert_file(&mut self, file: String, overlay: NodeOverlay) {
        let norm = normalize_rel(&file);
        if !norm.is_empty() {
            insert_with_priority(&mut self.by_file, norm, overlay);
        }
    }

    fn insert_label(&mut self, label: String, overlay: NodeOverlay) {
        let lower = label.trim().to_ascii_lowercase();
        if !lower.is_empty() {
            insert_with_priority(&mut self.by_label, lower, overlay);
        }
    }
}

fn insert_with_priority(map: &mut BTreeMap<String, NodeOverlay>, key: String, next: NodeOverlay) {
    match map.get(&key) {
        Some(existing)
            if existing.status.priority() > next.status.priority()
                || (existing.status.priority() == next.status.priority()
                    && existing.score >= next.score) => {}
        _ => {
            map.insert(key, next);
        }
    }
}

fn normalize_rel(p: &str) -> String {
    p.trim()
        .replace('\\', "/")
        .trim_start_matches("./")
        .trim_start_matches('/')
        .to_string()
}

fn safe_redact(text: &str) -> String {
    match redact(text, PrivacyMode::Redact) {
        Ok(r) => r.text,
        Err(_) => "[REDACTED:privacy_budget]".to_string(),
    }
}

// ---------------------------------------------------------------------------
// Layer-0 `stele` + `wikifier` Read-Only Ingestion Adapter
// ---------------------------------------------------------------------------

/// Discovers `.stele-context/` and `.wikifier/` inside `root` (strictly read-only)
/// and ingests their symbol/import tables into [`ExtractedUnit`]s.
///
/// Returns `(units, covered_relative_paths)` so the extraction pipeline avoids
/// double-parsing source files already indexed by Layer-0 tools.
pub fn ingest_layer0(root: &Path) -> Result<(Vec<ExtractedUnit>, HashSet<String>), String> {
    let mut per_file: BTreeMap<String, ExtractedUnit> = BTreeMap::new();
    let mut covered: HashSet<String> = HashSet::new();
    let Ok(canon_root) = fs::canonicalize(root) else {
        return Ok((Vec::new(), covered));
    };

    let stele_dir = root.join(".stele-context");
    if let Some(safe_stele) = crate::path_guards::confined_dir_under(root, &canon_root, &stele_dir)
    {
        ingest_harness_dir(
            &canon_root,
            &safe_stele,
            "layer0_stele",
            &mut per_file,
            &mut covered,
        );
    }

    let wikifier_dir = root.join(".wikifier");
    if let Some(safe_wiki) =
        crate::path_guards::confined_dir_under(root, &canon_root, &wikifier_dir)
    {
        ingest_harness_dir(
            &canon_root,
            &safe_wiki,
            "layer0_wikifier",
            &mut per_file,
            &mut covered,
        );
    }

    Ok((per_file.into_values().collect(), covered))
}

const MAX_LAYER0_JSON_BYTES: u64 = 16 * 1024 * 1024;

fn is_layer0_definition_role(sym: &JsonValue) -> bool {
    match sym.get("role").and_then(JsonValue::as_str) {
        None => true,
        Some(role) => matches!(
            role.trim().to_ascii_lowercase().as_str(),
            "" | "definition" | "def" | "decl" | "declaration"
        ),
    }
}

fn ingest_harness_dir(
    canon_root: &Path,
    dir: &Path,
    tier: &str,
    per_file: &mut BTreeMap<String, ExtractedUnit>,
    covered: &mut HashSet<String>,
) {
    let mut json_files = Vec::new();
    collect_json_files(canon_root, dir, 0, &mut json_files);
    json_files.sort();

    for path in json_files {
        let fname = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        // Skip overlay-only files here; they are read by `read_learning_overlay`.
        if fname == "signals.json"
            || fname == "overlay.json"
            || fname == "staleness.json"
            || fname == "hotspots.json"
        {
            continue;
        }
        let Ok(bytes) = crate::path_guards::read_bounded_bytes(&path, MAX_LAYER0_JSON_BYTES) else {
            continue;
        };
        let Ok(raw) = String::from_utf8(bytes) else {
            continue;
        };
        let clean = raw.strip_prefix('\u{FEFF}').unwrap_or(&raw);
        let Ok(val) = JsonValue::parse(clean) else {
            continue;
        };
        ingest_json_document(&val, tier, per_file, covered);
    }
}

fn collect_json_files(canon_root: &Path, dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    if depth > 4 {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if crate::detect::is_symlink_or_reparse(&meta) {
            continue;
        }
        let Ok(canon_p) = fs::canonicalize(&p) else {
            continue;
        };
        if !canon_p.starts_with(canon_root) {
            continue;
        }
        if meta.is_dir() {
            collect_json_files(canon_root, &canon_p, depth + 1, out);
        } else if meta.is_file() {
            if let Some(ext) = p.extension().and_then(|e| e.to_str()) {
                if ext.eq_ignore_ascii_case("json") {
                    out.push(canon_p);
                }
            }
        }
    }
}

fn ensure_file_unit<'a>(
    per_file: &'a mut BTreeMap<String, ExtractedUnit>,
    rel_path: &str,
    lang: &str,
    tier: &str,
) -> &'a mut ExtractedUnit {
    let norm = normalize_rel(rel_path);
    let language = if lang.is_empty() {
        crate::detect::detect_language_and_modality(&norm)
            .map(|(l, _)| l.to_string())
            .unwrap_or_else(|| "unknown".to_string())
    } else {
        lang.to_ascii_lowercase()
    };

    per_file.entry(norm.clone()).or_insert_with(|| {
        let file_id = format!("file::{norm}");
        let file_node = RawNode {
            canonical_id: file_id,
            label: norm.clone(),
            kind: NodeKind::File,
            language: language.clone(),
            source_file: norm.clone(),
            source_line: 1,
            confidence: Confidence::Extracted,
            rationale: None,
            metadata: BTreeMap::from([("layer0_source".to_string(), tier.to_string())]),
        };
        ExtractedUnit {
            source_file: norm.clone(),
            content_sha256: sha256_hex(format!("{tier}:{norm}").as_bytes()),
            language,
            tier: tier.to_string(),
            nodes: vec![file_node],
            edges: Vec::new(),
            hyperedges: Vec::new(),
            unresolved_calls: Vec::new(),
        }
    })
}

fn ingest_json_document(
    val: &JsonValue,
    tier: &str,
    per_file: &mut BTreeMap<String, ExtractedUnit>,
    covered: &mut HashSet<String>,
) {
    // Shape A: `{ "files": [ { "path": ..., "symbols": [...], "imports": [...], "calls": [...] } ] }`
    if let Some(files) = val
        .get("files")
        .or_else(|| val.get("pages"))
        .and_then(JsonValue::as_array)
    {
        for f in files {
            let rel = f
                .get("path")
                .or_else(|| f.get("file"))
                .or_else(|| f.get("rel_path"))
                .and_then(JsonValue::as_str)
                .map(normalize_rel)
                .unwrap_or_default();
            if rel.is_empty() {
                continue;
            }
            let lang = f
                .get("language")
                .and_then(JsonValue::as_str)
                .unwrap_or_default();
            let unit = ensure_file_unit(per_file, &rel, lang, tier);
            let file_id = format!("file::{rel}");
            let mut local_ids: HashMap<String, String> = HashMap::new();

            if let Some(syms) = f.get("symbols").and_then(JsonValue::as_array) {
                for s in syms {
                    if let Some((name, sym_id)) = add_layer0_symbol(unit, &rel, &file_id, s, tier) {
                        local_ids.insert(name, sym_id);
                    }
                }
            }

            if let Some(imps) = f
                .get("imports")
                .or_else(|| f.get("links"))
                .and_then(JsonValue::as_array)
            {
                for imp in imps {
                    let target = imp
                        .as_str()
                        .or_else(|| imp.get("target").and_then(JsonValue::as_str))
                        .or_else(|| imp.get("to").and_then(JsonValue::as_str))
                        .or_else(|| imp.get("module").and_then(JsonValue::as_str));
                    if let Some(tgt) = target {
                        let clean_tgt = normalize_rel(tgt);
                        if !clean_tgt.is_empty() {
                            unit.unresolved_calls.push((
                                file_id.clone(),
                                clean_tgt,
                                "imports".to_string(),
                            ));
                        }
                    }
                }
            }

            if let Some(calls) = f.get("calls").and_then(JsonValue::as_array) {
                for c in calls {
                    let caller = c
                        .get("from")
                        .or_else(|| c.get("caller"))
                        .and_then(JsonValue::as_str)
                        .unwrap_or_default();
                    let callee = c
                        .get("to")
                        .or_else(|| c.get("callee"))
                        .and_then(JsonValue::as_str)
                        .unwrap_or_default();
                    if !callee.is_empty() {
                        let caller_id = local_ids
                            .get(caller)
                            .cloned()
                            .unwrap_or_else(|| file_id.clone());
                        unit.unresolved_calls.push((
                            caller_id,
                            callee.to_string(),
                            "calls".to_string(),
                        ));
                    }
                }
            }

            if unit.nodes.len() > 1 || !unit.unresolved_calls.is_empty() {
                covered.insert(rel);
            }
        }
    }

    // Shape B: flat `{ "symbols": [...], "imports": [...], "edges": [...] }`
    if let Some(syms) = val.get("symbols").and_then(JsonValue::as_array) {
        for s in syms {
            // Reference/usage rows are not definitions and must never mark a file covered.
            if !is_layer0_definition_role(s) {
                continue;
            }
            let rel = s
                .get("file")
                .or_else(|| s.get("path"))
                .or_else(|| s.get("source_file"))
                .and_then(JsonValue::as_str)
                .map(normalize_rel)
                .unwrap_or_default();
            if rel.is_empty() {
                continue;
            }
            let lang = s
                .get("language")
                .and_then(JsonValue::as_str)
                .unwrap_or_default();
            let unit = ensure_file_unit(per_file, &rel, lang, tier);
            let file_id = format!("file::{rel}");
            if add_layer0_symbol(unit, &rel, &file_id, s, tier).is_some() {
                covered.insert(rel);
            }
        }
    }

    if let Some(imps) = val.get("imports").and_then(JsonValue::as_array) {
        for imp in imps {
            let from = imp
                .get("from")
                .or_else(|| imp.get("source"))
                .or_else(|| imp.get("file"))
                .and_then(JsonValue::as_str)
                .map(normalize_rel)
                .unwrap_or_default();
            let to = imp
                .get("to")
                .or_else(|| imp.get("target"))
                .or_else(|| imp.get("module"))
                .and_then(JsonValue::as_str)
                .map(normalize_rel)
                .unwrap_or_default();
            if from.is_empty() || to.is_empty() {
                continue;
            }
            let unit = ensure_file_unit(per_file, &from, "", tier);
            unit.unresolved_calls
                .push((format!("file::{from}"), to, "imports".to_string()));
        }
    }

    if let Some(edges) = val.get("edges").and_then(JsonValue::as_array) {
        for e in edges {
            let src = e
                .get("src")
                .or_else(|| e.get("from"))
                .and_then(JsonValue::as_str)
                .unwrap_or_default();
            let tgt = e
                .get("tgt")
                .or_else(|| e.get("to"))
                .and_then(JsonValue::as_str)
                .unwrap_or_default();
            let rel = e
                .get("relation")
                .or_else(|| e.get("kind"))
                .and_then(JsonValue::as_str)
                .unwrap_or("references");
            let file = e
                .get("file")
                .or_else(|| e.get("source_file"))
                .and_then(JsonValue::as_str)
                .map(normalize_rel)
                .unwrap_or_default();
            if src.is_empty() || tgt.is_empty() || file.is_empty() {
                continue;
            }
            let unit = ensure_file_unit(per_file, &file, "", tier);
            unit.edges.push(RawEdge {
                src_canonical: src.to_string(),
                tgt_canonical: tgt.to_string(),
                relation: rel.to_string(),
                confidence: Confidence::Extracted,
                confidence_score: 1.0,
                weight: 1.0,
                context: format!("Layer-0 {tier} edge"),
                source_file: file.clone(),
                source_location: format!("{file}:1"),
                metadata: BTreeMap::new(),
            });
        }
    }
}

fn add_layer0_symbol(
    unit: &mut ExtractedUnit,
    rel_path: &str,
    file_id: &str,
    sym: &JsonValue,
    tier: &str,
) -> Option<(String, String)> {
    if !is_layer0_definition_role(sym) {
        return None;
    }
    let name = sym
        .get("name")
        .or_else(|| sym.get("symbol"))
        .or_else(|| sym.get("label"))
        .and_then(JsonValue::as_str)?
        .trim();
    if name.is_empty() {
        return None;
    }
    let kind_str = sym
        .get("kind")
        .and_then(JsonValue::as_str)
        .unwrap_or("function");
    let kind = NodeKind::parse(kind_str);
    let line = sym
        .get("line")
        .or_else(|| sym.get("source_line"))
        .and_then(JsonValue::as_u64)
        .unwrap_or(1) as u32;
    let canonical = sym
        .get("canonical_id")
        .and_then(JsonValue::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| format!("{}::{}::{}", unit.language, rel_path, name));

    if !unit.nodes.iter().any(|n| n.canonical_id == canonical) {
        let mut metadata = BTreeMap::new();
        metadata.insert("layer0_source".to_string(), tier.to_string());
        if let Some(sig) = sym.get("signature").and_then(JsonValue::as_str) {
            metadata.insert("signature".to_string(), safe_redact(sig));
        }
        unit.nodes.push(RawNode {
            canonical_id: canonical.clone(),
            label: name.to_string(),
            kind,
            language: unit.language.clone(),
            source_file: rel_path.to_string(),
            source_line: line.max(1),
            confidence: Confidence::Extracted,
            rationale: None,
            metadata,
        });
    }

    unit.edges.push(RawEdge {
        src_canonical: file_id.to_string(),
        tgt_canonical: canonical.clone(),
        relation: "defines".to_string(),
        confidence: Confidence::Extracted,
        confidence_score: 1.0,
        weight: 1.0,
        context: format!("Layer-0 {tier} definition"),
        source_file: rel_path.to_string(),
        source_location: format!("{rel_path}:{}", line.max(1)),
        metadata: BTreeMap::new(),
    });

    Some((name.to_string(), canonical))
}

// ---------------------------------------------------------------------------
// Read-Only Learning & Staleness Overlay Reader
// ---------------------------------------------------------------------------

/// Reads read-only learning & staleness signals from `.stele-context/`,
/// `.libellus/`, and optional `mnema` JSON signals to compute per-node overlays
/// (`hot`, `dead_end`, `stale`, `decided`) for `graph.html`.
pub fn read_learning_overlay(root: &Path, mnema_dir: Option<&Path>) -> LearningOverlay {
    let mut overlay = LearningOverlay::default();
    let Ok(canon_root) = fs::canonicalize(root) else {
        return overlay;
    };

    // 1. `.stele-context/` signals (strictly confined, zero symlinks/junctions)
    let stele_dir = root.join(".stele-context");
    if let Some(safe_stele) = crate::path_guards::confined_dir_under(root, &canon_root, &stele_dir)
    {
        for fname in [
            "signals.json",
            "overlay.json",
            "staleness.json",
            "hotspots.json",
        ] {
            read_overlay_json_file(&canon_root, &safe_stele.join(fname), "stele", &mut overlay);
        }
    }

    // 2. `.libellus/` decision & ledger signals
    let libellus_dir = root.join(".libellus");
    if let Some(safe_lib) = crate::path_guards::confined_dir_under(root, &canon_root, &libellus_dir)
    {
        for fname in [
            "decisions.json",
            "records.json",
            "signals.json",
            "index.json",
        ] {
            read_overlay_json_file(&canon_root, &safe_lib.join(fname), "libellus", &mut overlay);
        }
        read_libellus_markdown_decisions(&canon_root, &safe_lib, &mut overlay);
    }

    // 3. Optional `mnema` signals (repo-local `.mnema/` or explicit `mnema_dir`)
    let local_mnema = root.join(".mnema");
    if let Some(safe_mnema) =
        crate::path_guards::confined_dir_under(root, &canon_root, &local_mnema)
    {
        for fname in ["signals.json", "overlay.json", "memories.json"] {
            read_overlay_json_file(&canon_root, &safe_mnema.join(fname), "mnema", &mut overlay);
        }
    }
    if let Some(mdir) = mnema_dir {
        if let Ok(meta) = fs::symlink_metadata(mdir) {
            if !crate::detect::is_symlink_or_reparse(&meta) {
                if let Ok(canon_mdir) = fs::canonicalize(mdir) {
                    if meta.is_dir() {
                        for fname in ["signals.json", "overlay.json", "memories.json"] {
                            read_overlay_json_file(
                                &canon_mdir,
                                &canon_mdir.join(fname),
                                "mnema",
                                &mut overlay,
                            );
                        }
                    } else if meta.is_file() {
                        let parent = canon_mdir.parent().unwrap_or(&canon_mdir);
                        read_overlay_json_file(parent, &canon_mdir, "mnema", &mut overlay);
                    }
                }
            }
        }
    }

    overlay
}

fn read_overlay_json_file(
    canon_base: &Path,
    path: &Path,
    source: &str,
    overlay: &mut LearningOverlay,
) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if !meta.is_file() || crate::detect::is_symlink_or_reparse(&meta) {
        return;
    }
    let Ok(canon_file) = fs::canonicalize(path) else {
        return;
    };
    if !canon_file.starts_with(canon_base) {
        return;
    }
    let Ok(bytes) = crate::path_guards::read_bounded_bytes(&canon_file, MAX_LAYER0_JSON_BYTES)
    else {
        return;
    };
    let Ok(raw) = String::from_utf8(bytes) else {
        return;
    };
    let clean = raw.strip_prefix('\u{FEFF}').unwrap_or(&raw);
    let Ok(val) = JsonValue::parse(clean) else {
        return;
    };

    // Accept top-level array or object with `signals`/`entries`/`nodes`/`decisions`/`memories`.
    if let Some(arr) = val.as_array() {
        for item in arr {
            ingest_overlay_item(item, source, overlay);
        }
        return;
    }

    for key in [
        "signals",
        "entries",
        "nodes",
        "decisions",
        "memories",
        "items",
    ] {
        if let Some(arr) = val.get(key).and_then(JsonValue::as_array) {
            for item in arr {
                ingest_overlay_item(item, source, overlay);
            }
        }
    }

    // Also support object maps `{ "hot": [...], "stale": [...], "dead_end": [...], "decided": [...] }`
    for (bucket_key, status) in [
        ("hot", OverlayStatus::Hot),
        ("stale", OverlayStatus::Stale),
        ("dead_end", OverlayStatus::DeadEnd),
        ("decided", OverlayStatus::Decided),
    ] {
        if let Some(arr) = val.get(bucket_key).and_then(JsonValue::as_array) {
            for item in arr {
                if let Some(target) = item.as_str() {
                    record_overlay_target(
                        overlay,
                        target,
                        NodeOverlay {
                            status,
                            source: source.to_string(),
                            reason: format!("{source} {bucket_key} signal"),
                            score: 1.0,
                        },
                    );
                } else {
                    ingest_overlay_item_with_default(item, source, Some(status), overlay);
                }
            }
        }
    }
}

fn ingest_overlay_item(item: &JsonValue, source: &str, overlay: &mut LearningOverlay) {
    ingest_overlay_item_with_default(item, source, None, overlay);
}

fn ingest_overlay_item_with_default(
    item: &JsonValue,
    source: &str,
    default_status: Option<OverlayStatus>,
    overlay: &mut LearningOverlay,
) {
    let status = item
        .get("status")
        .or_else(|| item.get("state"))
        .or_else(|| item.get("signal"))
        .or_else(|| item.get("kind"))
        .and_then(JsonValue::as_str)
        .and_then(OverlayStatus::parse)
        .or_else(|| infer_status_from_tags_and_fields(item, source))
        .or(default_status);

    let Some(status) = status else {
        return;
    };

    let reason = item
        .get("reason")
        .or_else(|| item.get("summary"))
        .or_else(|| item.get("title"))
        .and_then(JsonValue::as_str)
        .map(safe_redact)
        .unwrap_or_else(|| format!("{source}:{}", status.as_str()));
    let score = item
        .get("score")
        .or_else(|| item.get("salience"))
        .and_then(JsonValue::as_f64)
        .unwrap_or(1.0);

    let ov = NodeOverlay {
        status,
        source: source.to_string(),
        reason,
        score,
    };

    if let Some(cid) = item
        .get("canonical_id")
        .or_else(|| item.get("node_id"))
        .or_else(|| item.get("node"))
        .and_then(JsonValue::as_str)
    {
        overlay.insert_canonical(cid.to_string(), ov.clone());
    }
    if let Some(file) = item
        .get("file")
        .or_else(|| item.get("path"))
        .or_else(|| item.get("source_file"))
        .and_then(JsonValue::as_str)
    {
        overlay.insert_file(file.to_string(), ov.clone());
    }
    if let Some(sym) = item
        .get("symbol")
        .or_else(|| item.get("label"))
        .or_else(|| item.get("target"))
        .and_then(JsonValue::as_str)
    {
        record_overlay_target(overlay, sym, ov.clone());
    }
    if let Some(files) = item.get("files").and_then(JsonValue::as_array) {
        for f in files {
            if let Some(s) = f.as_str() {
                overlay.insert_file(s.to_string(), ov.clone());
            }
        }
    }
}

fn infer_status_from_tags_and_fields(item: &JsonValue, source: &str) -> Option<OverlayStatus> {
    if item.get("stale").and_then(JsonValue::as_bool) == Some(true)
        || item.get("superseded").and_then(JsonValue::as_bool) == Some(true)
    {
        return Some(OverlayStatus::Stale);
    }
    if item.get("dead_end").and_then(JsonValue::as_bool) == Some(true) {
        return Some(OverlayStatus::DeadEnd);
    }
    if let Some(tags) = item.get("tags").and_then(JsonValue::as_array) {
        for t in tags {
            if let Some(ts) = t.as_str() {
                if let Some(st) = OverlayStatus::parse(ts) {
                    return Some(st);
                }
            }
        }
    }
    if source == "libellus" {
        return Some(OverlayStatus::Decided);
    }
    if let Some(hits) = item
        .get("access_count")
        .or_else(|| item.get("hits"))
        .and_then(JsonValue::as_u64)
    {
        if hits >= 5 {
            return Some(OverlayStatus::Hot);
        }
    }
    None
}

fn record_overlay_target(overlay: &mut LearningOverlay, target: &str, ov: NodeOverlay) {
    let t = target.trim();
    if t.is_empty() {
        return;
    }
    if t.contains("::") {
        overlay.insert_canonical(t.to_string(), ov);
    } else if t.contains('/') || t.contains('.') {
        overlay.insert_file(t.to_string(), ov);
    } else {
        overlay.insert_label(t.to_string(), ov);
    }
}

fn read_libellus_markdown_decisions(
    canon_root: &Path,
    libellus_dir: &Path,
    overlay: &mut LearningOverlay,
) {
    let Ok(rd) = fs::read_dir(libellus_dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    paths.sort();
    for p in paths {
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if !meta.is_file() || crate::detect::is_symlink_or_reparse(&meta) {
            continue;
        }
        let Ok(canon_p) = fs::canonicalize(&p) else {
            continue;
        };
        if !canon_p.starts_with(canon_root) {
            continue;
        }
        let is_md = p
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("md"))
            .unwrap_or(false);
        if !is_md {
            continue;
        }
        let Ok(bytes) = crate::path_guards::read_bounded_bytes(&canon_p, MAX_LAYER0_JSON_BYTES)
        else {
            continue;
        };
        let Ok(content) = String::from_utf8(bytes) else {
            continue;
        };
        let fname = p
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("decision.md");
        // Scan inline backticks for referenced paths or symbols inside `.libellus/*.md`.
        let bytes = content.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'`' {
                if let Some(rel_end) = content[i + 1..].find('`') {
                    let token = content[i + 1..i + 1 + rel_end].trim();
                    if !token.is_empty() && token.len() <= 128 && !token.contains(' ') {
                        record_overlay_target(
                            overlay,
                            token,
                            NodeOverlay {
                                status: OverlayStatus::Decided,
                                source: "libellus".to_string(),
                                reason: format!("Decision record {fname}"),
                                score: 0.9,
                            },
                        );
                    }
                    i = i + 1 + rel_end + 1;
                    continue;
                }
            }
            i += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::velum::crypto::id_hex;
    use std::env;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let p = env::temp_dir().join(format!("atlas-memharness-{tag}-{}", id_hex(6)));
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
    fn ingests_layer0_stele_and_wikifier_readonly() {
        let tmp = TempDir::new("layer0");
        let root = tmp.path();
        fs::create_dir_all(root.join(".stele-context")).unwrap();
        fs::create_dir_all(root.join(".wikifier")).unwrap();

        fs::write(
            root.join(".stele-context/symbols.json"),
            r#"{
                "files": [{
                    "path": "src/auth.rs",
                    "language": "rust",
                    "symbols": [{ "name": "verify_jwt", "kind": "function", "line": 42 }],
                    "imports": ["src/crypto.rs"],
                    "calls": [{ "from": "verify_jwt", "to": "sha256_hex" }]
                }]
            }"#,
        )
        .unwrap();

        fs::write(
            root.join(".wikifier/index.json"),
            r#"{
                "pages": [{
                    "path": "src/billing.py",
                    "language": "python",
                    "symbols": [{ "name": "charge_card", "kind": "function", "line": 12 }],
                    "links": ["src/ledger.py"]
                }]
            }"#,
        )
        .unwrap();

        let (units, covered) = ingest_layer0(root).unwrap();
        assert_eq!(units.len(), 2);
        assert!(covered.contains("src/auth.rs"));
        assert!(covered.contains("src/billing.py"));
        // Strictly read-only: no memory directory created!
        assert!(!root.join("memory").exists());
    }

    #[test]
    fn reads_learning_overlays_across_stele_libellus_and_mnema() {
        let tmp = TempDir::new("overlay");
        let root = tmp.path();
        let mnema = tmp.path().join("external_mnema");
        fs::create_dir_all(root.join(".stele-context")).unwrap();
        fs::create_dir_all(root.join(".libellus")).unwrap();
        fs::create_dir_all(&mnema).unwrap();

        fs::write(
            root.join(".stele-context/signals.json"),
            r#"{
                "hot": ["src/core.rs"],
                "stale": ["src/legacy.rs"]
            }"#,
        )
        .unwrap();
        fs::write(
            root.join(".libellus/adr-001.md"),
            "# ADR-0001\nWe chose CSR representation in `src/graph.rs`.\n",
        )
        .unwrap();
        fs::write(
            mnema.join("signals.json"),
            r#"{"signals": [
                {"symbol": "old_parser", "status": "dead_end", "reason": "Reverted due to OOM"}
            ]}"#,
        )
        .unwrap();

        let ov = read_learning_overlay(root, Some(&mnema));
        let make_node = |id: &str, label: &str, file: &str| AtlasNode {
            id: 0,
            canonical_id: id.to_string(),
            label: label.to_string(),
            kind: NodeKind::Function,
            language: "rust".to_string(),
            source_file: file.to_string(),
            source_line: 1,
            repo: "atlas".to_string(),
            community: None,
            centrality: 0.0,
            is_god_node: false,
            confidence: Confidence::Extracted,
            rationale: None,
            metadata: BTreeMap::new(),
        };

        assert_eq!(
            ov.status_for_node(&make_node("a", "run", "src/core.rs"))
                .map(|o| o.status),
            Some(OverlayStatus::Hot)
        );
        assert_eq!(
            ov.status_for_node(&make_node("b", "old", "src/legacy.rs"))
                .map(|o| o.status),
            Some(OverlayStatus::Stale)
        );
        assert_eq!(
            ov.status_for_node(&make_node("c", "build", "src/graph.rs"))
                .map(|o| o.status),
            Some(OverlayStatus::Decided)
        );
        assert_eq!(
            ov.status_for_node(&make_node("d", "old_parser", "src/misc.rs"))
                .map(|o| o.status),
            Some(OverlayStatus::DeadEnd)
        );
        // Never creates memory/*.md
        assert!(!root.join("memory").exists());
    }
}
