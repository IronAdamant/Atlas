//! Pure-`std` `u32` CSR multigraph builder, atomic binary (`ATLS`) serializer, and canonical JSON codec.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::types::{
    AtlasEdge, AtlasGraph, AtlasNode, CommunityInfo, Confidence, ExtractedUnit, Hyperedge,
    NodeKind, RawEdge, RawHyperedge, RawNode, GRAPH_SCHEMA_VERSION,
};
use crate::velum::crypto::crc32c;
use crate::velum::json::JsonValue;
use crate::velum::os_tools::{ToolLedgerEntry, ToolLedgerState};

/// 4-byte magic prefix for binary `atlas.bin` snapshots.
pub const ATLAS_BIN_MAGIC: &[u8; 4] = b"ATLS";

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn sanitize_f64(val: f64, fallback: f64) -> f64 {
    if val.is_finite() {
        val
    } else {
        fallback
    }
}

fn short_label_from_canonical(canonical_id: &str) -> String {
    let trimmed = canonical_id.trim();
    if trimmed.is_empty() {
        return "unknown".to_string();
    }
    let tail = trimmed
        .rsplit("::")
        .next()
        .unwrap_or(trimmed)
        .rsplit('/')
        .next()
        .unwrap_or(trimmed)
        .rsplit('.')
        .next()
        .unwrap_or(trimmed)
        .rsplit(':')
        .next()
        .unwrap_or(trimmed);
    if tail.is_empty() {
        trimmed.to_string()
    } else {
        tail.to_string()
    }
}

fn node_priority_rank(kind: &NodeKind) -> u8 {
    if kind.is_code_symbol() {
        3
    } else if kind.is_non_code_modal() {
        2
    } else if matches!(
        kind,
        NodeKind::File | NodeKind::Variable | NodeKind::Constant
    ) {
        1
    } else {
        0
    }
}

fn definition_priority_rank(tier: &str, is_defined: bool, raw: &RawNode) -> u8 {
    let is_ref = raw.metadata.get("site_role").map(String::as_str) == Some("reference");
    if tier == "stub" {
        0
    } else if is_ref {
        1
    } else if is_defined {
        3
    } else {
        2
    }
}

fn cmp_raw_node_priority(
    a: &(String, bool, RawNode),
    b: &(String, bool, RawNode),
) -> std::cmp::Ordering {
    definition_priority_rank(&b.0, b.1, &b.2)
        .cmp(&definition_priority_rank(&a.0, a.1, &a.2))
        .then_with(|| b.2.confidence.cmp(&a.2.confidence))
        .then_with(|| node_priority_rank(&b.2.kind).cmp(&node_priority_rank(&a.2.kind)))
        .then_with(|| (!b.2.source_file.is_empty()).cmp(&(!a.2.source_file.is_empty())))
        .then_with(|| a.2.source_file.cmp(&b.2.source_file))
        .then_with(|| a.2.source_line.cmp(&b.2.source_line))
        .then_with(|| a.2.label.cmp(&b.2.label))
        .then_with(|| a.2.language.cmp(&b.2.language))
        .then_with(|| a.0.cmp(&b.0))
}

fn cmp_raw_edge_priority(a: &RawEdge, b: &RawEdge) -> std::cmp::Ordering {
    let a_cs = sanitize_f64(a.confidence_score, a.confidence.default_score());
    let b_cs = sanitize_f64(b.confidence_score, b.confidence.default_score());
    let a_w = sanitize_f64(a.weight, 1.0);
    let b_w = sanitize_f64(b.weight, 1.0);
    b.confidence
        .cmp(&a.confidence)
        .then_with(|| b_cs.total_cmp(&a_cs))
        .then_with(|| b_w.total_cmp(&a_w))
        .then_with(|| a.source_file.cmp(&b.source_file))
        .then_with(|| a.source_location.cmp(&b.source_location))
        .then_with(|| a.context.cmp(&b.context))
}

fn edge_site_string(edge: &RawEdge) -> String {
    if !edge.source_location.is_empty() {
        edge.source_location.clone()
    } else {
        edge.source_file.clone()
    }
}

/// Deterministically build an [`AtlasGraph`] from extracted units.
///
/// Guarantees:
/// - Canonical node sorting by `canonical_id` and edge sorting by `(src, tgt, relation, source_file, source_location)`.
/// - Directed parallel edges (different `relation`s or opposite directions) are preserved natively.
/// - Duplicate `(src, tgt, relation)` sites are folded into `also_seen` in sorted order.
/// - `built_at_ms` is initialized to `0` so identical inputs yield 100% bit-identical outputs;
///   callers saving live builds may stamp `graph.built_at_ms = crate::types::now_ms()`.
pub fn build_graph(repo_name: &str, units: &[ExtractedUnit]) -> AtlasGraph {
    let mut grouped_nodes: BTreeMap<String, Vec<(String, bool, RawNode)>> = BTreeMap::new();
    let mut grouped_edges: BTreeMap<(String, String, String), Vec<RawEdge>> = BTreeMap::new();
    let mut grouped_hyperedges: BTreeMap<String, Vec<RawHyperedge>> = BTreeMap::new();
    let mut unresolved_set: BTreeSet<(String, String, String)> = BTreeSet::new();

    for unit in units {
        let defined_in_unit: BTreeSet<&str> = unit
            .edges
            .iter()
            .filter(|e| e.relation == "defines")
            .map(|e| e.tgt_canonical.as_str())
            .collect();
        for raw in &unit.nodes {
            if raw.canonical_id.is_empty() {
                continue;
            }
            let is_defined = defined_in_unit.contains(raw.canonical_id.as_str());
            grouped_nodes
                .entry(raw.canonical_id.clone())
                .or_default()
                .push((unit.tier.clone(), is_defined, raw.clone()));
        }
        for edge in &unit.edges {
            if edge.src_canonical.is_empty() || edge.tgt_canonical.is_empty() {
                continue;
            }
            let rel = if edge.relation.is_empty() {
                "relates_to".to_string()
            } else {
                edge.relation.clone()
            };
            let mut normalized = edge.clone();
            normalized.relation = rel.clone();
            grouped_edges
                .entry((
                    normalized.src_canonical.clone(),
                    normalized.tgt_canonical.clone(),
                    rel,
                ))
                .or_default()
                .push(normalized);
        }
        for he in &unit.hyperedges {
            if he.id.is_empty() {
                continue;
            }
            grouped_hyperedges
                .entry(he.id.clone())
                .or_default()
                .push(he.clone());
        }
        for call in &unit.unresolved_calls {
            unresolved_set.insert(call.clone());
        }
    }

    // Ensure every edge endpoint exists as a node; create deterministic External stubs for missing targets.
    let mut missing_stubs: BTreeMap<String, Confidence> = BTreeMap::new();
    for ((src, tgt, _), edges) in &grouped_edges {
        let best_conf = edges
            .iter()
            .map(|e| e.confidence)
            .max()
            .unwrap_or(Confidence::Inferred)
            .min(Confidence::Inferred);
        if !grouped_nodes.contains_key(src) {
            missing_stubs
                .entry(src.clone())
                .and_modify(|c| {
                    if best_conf > *c {
                        *c = best_conf;
                    }
                })
                .or_insert(best_conf);
        }
        if !grouped_nodes.contains_key(tgt) {
            missing_stubs
                .entry(tgt.clone())
                .and_modify(|c| {
                    if best_conf > *c {
                        *c = best_conf;
                    }
                })
                .or_insert(best_conf);
        }
    }

    for (canon, conf) in missing_stubs {
        grouped_nodes.entry(canon.clone()).or_default().push((
            "stub".to_string(),
            false,
            RawNode {
                canonical_id: canon.clone(),
                label: short_label_from_canonical(&canon),
                kind: NodeKind::External,
                language: "external".to_string(),
                source_file: String::new(),
                source_line: 0,
                confidence: conf,
                rationale: None,
                metadata: BTreeMap::new(),
            },
        ));
    }

    let mut graph = AtlasGraph::new(repo_name);
    graph.built_at_ms = 0;

    // Build canonical sorted nodes.
    let mut nodes: Vec<AtlasNode> = Vec::with_capacity(grouped_nodes.len());
    for (canonical_id, mut candidates) in grouped_nodes {
        candidates.sort_by(cmp_raw_node_priority);
        let (winner_tier, _winner_defined, winner) = candidates[0].clone();
        let mut merged_meta = winner.metadata.clone();
        let mut rationale = winner.rationale.clone();
        let mut label = winner.label.clone();
        let mut language = winner.language.clone();
        let mut source_file = winner.source_file.clone();
        let mut source_line = winner.source_line;

        for (_, _, other) in candidates.iter().skip(1) {
            for (k, v) in &other.metadata {
                if k == "site_role" {
                    continue;
                }
                merged_meta.entry(k.clone()).or_insert_with(|| v.clone());
            }
            if rationale.is_none() && other.rationale.is_some() {
                rationale = other.rationale.clone();
            }
            if label.is_empty() && !other.label.is_empty() {
                label = other.label.clone();
            }
            if language.is_empty() && !other.language.is_empty() {
                language = other.language.clone();
            }
            if source_file.is_empty() && !other.source_file.is_empty() {
                source_file = other.source_file.clone();
                source_line = other.source_line;
            }
        }
        if !winner_tier.is_empty() && winner_tier != "stub" {
            merged_meta
                .entry("tier".to_string())
                .or_insert_with(|| winner_tier.clone());
        }
        if label.is_empty() {
            label = short_label_from_canonical(&canonical_id);
        }

        let id = nodes.len() as u32;
        graph.id_to_idx.insert(canonical_id.clone(), id);
        nodes.push(AtlasNode {
            id,
            canonical_id,
            label,
            kind: winner.kind,
            language,
            source_file,
            source_line,
            repo: repo_name.to_string(),
            community: None,
            centrality: 0.0,
            is_god_node: false,
            confidence: winner.confidence,
            rationale,
            metadata: merged_meta,
        });
    }
    graph.nodes = nodes;

    // Build canonical sorted directed edges with parallel relations preserved & duplicate sites folded into also_seen.
    let mut edges: Vec<AtlasEdge> = Vec::with_capacity(grouped_edges.len());
    for ((src_canon, tgt_canon, relation), mut candidates) in grouped_edges {
        let Some(&src) = graph.id_to_idx.get(&src_canon) else {
            continue;
        };
        let Some(&tgt) = graph.id_to_idx.get(&tgt_canon) else {
            continue;
        };
        candidates.sort_by(cmp_raw_edge_priority);
        let winner = &candidates[0];
        let primary_site = edge_site_string(winner);
        let mut also_seen_set: BTreeSet<String> = BTreeSet::new();
        let mut merged_meta = winner.metadata.clone();
        let mut best_conf = winner.confidence;
        let mut best_cs = sanitize_f64(winner.confidence_score, winner.confidence.default_score());
        let mut best_weight = sanitize_f64(winner.weight, 1.0);
        let mut context = winner.context.clone();

        for other in candidates.iter().skip(1) {
            if other.confidence > best_conf {
                best_conf = other.confidence;
            }
            let cs = sanitize_f64(other.confidence_score, other.confidence.default_score());
            if cs > best_cs {
                best_cs = cs;
            }
            let w = sanitize_f64(other.weight, 1.0);
            if w > best_weight {
                best_weight = w;
            }
            if context.is_empty() && !other.context.is_empty() {
                context = other.context.clone();
            }
            let site = edge_site_string(other);
            if !site.is_empty() && site != primary_site {
                also_seen_set.insert(site);
            }
            for (k, v) in &other.metadata {
                merged_meta.entry(k.clone()).or_insert_with(|| v.clone());
            }
        }

        edges.push(AtlasEdge {
            id: 0,
            src,
            tgt,
            relation,
            confidence: best_conf,
            confidence_score: best_cs,
            weight: best_weight,
            context,
            source_file: winner.source_file.clone(),
            source_location: winner.source_location.clone(),
            also_seen: also_seen_set.into_iter().collect(),
            metadata: merged_meta,
        });
    }

    edges.sort_by(|a, b| {
        a.src
            .cmp(&b.src)
            .then_with(|| a.tgt.cmp(&b.tgt))
            .then_with(|| a.relation.cmp(&b.relation))
            .then_with(|| a.source_file.cmp(&b.source_file))
            .then_with(|| a.source_location.cmp(&b.source_location))
    });
    for (i, edge) in edges.iter_mut().enumerate() {
        edge.id = i as u32;
    }
    graph.edges = edges;

    // Build canonical sorted hyperedges.
    let mut hyperedges: Vec<Hyperedge> = Vec::with_capacity(grouped_hyperedges.len());
    for (id, mut list) in grouped_hyperedges {
        list.sort_by(|a, b| {
            b.confidence
                .cmp(&a.confidence)
                .then_with(|| a.label.cmp(&b.label))
                .then_with(|| a.relation.cmp(&b.relation))
        });
        let winner = &list[0];
        let mut member_ids: BTreeSet<u32> = BTreeSet::new();
        for he in &list {
            for canon in &he.member_canonicals {
                if let Some(&idx) = graph.id_to_idx.get(canon) {
                    member_ids.insert(idx);
                }
            }
        }
        if member_ids.is_empty() {
            continue;
        }
        hyperedges.push(Hyperedge {
            id,
            label: winner.label.clone(),
            node_ids: member_ids.into_iter().collect(),
            relation: winner.relation.clone(),
            confidence: winner.confidence,
        });
    }
    graph.hyperedges = hyperedges;
    graph.unresolved_calls = unresolved_set.into_iter().collect();
    graph.rebuild_csr();
    graph
}

/// Write bytes atomically via a sibling `.tmp` file + `sync_all` + `fs::rename`.
///
/// Leaves zero `.tmp` or `.pending` files behind on both success and failure.
pub fn atomic_write_bytes(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create directory '{}': {e}", parent.display()))?;
        }
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("atlas.out");
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".{file_name}.{}.{seq}.tmp", std::process::id());
    let tmp_path = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => Path::new(&tmp_name).to_path_buf(),
    };

    let write_res = (|| -> Result<(), String> {
        let mut f = File::create(&tmp_path)
            .map_err(|e| format!("failed to create temp file '{}': {e}", tmp_path.display()))?;
        f.write_all(bytes)
            .map_err(|e| format!("failed to write temp file '{}': {e}", tmp_path.display()))?;
        f.sync_all()
            .map_err(|e| format!("failed to sync temp file '{}': {e}", tmp_path.display()))?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    let mut rename_err: Option<std::io::Error> = None;
    let mut backoff_ms = 5u64;
    for attempt in 0..8u8 {
        match fs::rename(&tmp_path, path) {
            Ok(()) => {
                rename_err = None;
                break;
            }
            Err(e) => {
                let retryable = cfg!(windows)
                    && (e.kind() == std::io::ErrorKind::PermissionDenied
                        || matches!(e.raw_os_error(), Some(5) | Some(32)));
                rename_err = Some(e);
                if retryable && attempt < 7 {
                    std::thread::sleep(std::time::Duration::from_millis(backoff_ms));
                    backoff_ms = (backoff_ms * 2).min(200);
                    continue;
                }
                break;
            }
        }
    }
    if let Some(e) = rename_err {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to rename '{}' to '{}': {e}",
            tmp_path.display(),
            path.display()
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Compact Little-Endian Binary Codec (`ATLS` + schema_version + CRC32C footer)
// ---------------------------------------------------------------------------

struct BinWriter {
    buf: Vec<u8>,
}

impl BinWriter {
    fn new() -> Self {
        Self {
            buf: Vec::with_capacity(4096),
        }
    }

    fn write_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    fn write_bool(&mut self, v: bool) {
        self.buf.push(if v { 1 } else { 0 });
    }

    fn write_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn write_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn write_i64(&mut self, v: i64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn write_f64(&mut self, v: f64) {
        let clean = sanitize_f64(v, 0.0);
        // Normalize -0.0 to +0.0 for bit-exact determinism.
        let normalized = if clean == 0.0 { 0.0 } else { clean };
        self.buf.extend_from_slice(&normalized.to_le_bytes());
    }

    fn write_str(&mut self, s: &str) {
        let bytes = s.as_bytes();
        self.write_u32(bytes.len() as u32);
        self.buf.extend_from_slice(bytes);
    }

    fn write_opt_str(&mut self, s: Option<&str>) {
        match s {
            Some(inner) => {
                self.write_u8(1);
                self.write_str(inner);
            }
            None => self.write_u8(0),
        }
    }

    fn write_opt_u32(&mut self, v: Option<u32>) {
        match v {
            Some(n) => {
                self.write_u8(1);
                self.write_u32(n);
            }
            None => self.write_u8(0),
        }
    }

    fn write_btreemap(&mut self, map: &BTreeMap<String, String>) {
        self.write_u32(map.len() as u32);
        for (k, v) in map {
            self.write_str(k);
            self.write_str(v);
        }
    }
}

struct BinReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> BinReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    fn read_exact(&mut self, n: usize) -> Result<&'a [u8], String> {
        if self.remaining() < n {
            return Err(format!(
                "unexpected EOF at byte {}: needed {n}, have {}",
                self.pos,
                self.remaining()
            ));
        }
        let slice = &self.bytes[self.pos..self.pos + n];
        self.pos += n;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, String> {
        Ok(self.read_exact(1)?[0])
    }

    fn read_bool(&mut self) -> Result<bool, String> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(format!("invalid boolean byte {other}")),
        }
    }

    fn read_u32(&mut self) -> Result<u32, String> {
        let b = self.read_exact(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_u64(&mut self) -> Result<u64, String> {
        let b = self.read_exact(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_i64(&mut self) -> Result<i64, String> {
        let b = self.read_exact(8)?;
        Ok(i64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_f64(&mut self) -> Result<f64, String> {
        let b = self.read_exact(8)?;
        let f = f64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
        if !f.is_finite() {
            return Err("non-finite float in binary graph".to_string());
        }
        Ok(f)
    }

    fn read_str(&mut self) -> Result<String, String> {
        let len = self.read_u32()? as usize;
        let slice = self.read_exact(len)?;
        std::str::from_utf8(slice)
            .map(ToString::to_string)
            .map_err(|e| format!("invalid UTF-8 string in binary graph: {e}"))
    }

    fn read_opt_str(&mut self) -> Result<Option<String>, String> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.read_str()?)),
            other => Err(format!("invalid optional string tag {other}")),
        }
    }

    fn read_opt_u32(&mut self) -> Result<Option<u32>, String> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.read_u32()?)),
            other => Err(format!("invalid optional u32 tag {other}")),
        }
    }

    fn read_btreemap(&mut self) -> Result<BTreeMap<String, String>, String> {
        let count = self.read_u32()? as usize;
        if count > self.remaining() / 8 {
            return Err("corrupt metadata map length".to_string());
        }
        let mut map = BTreeMap::new();
        for _ in 0..count {
            let k = self.read_str()?;
            let v = self.read_str()?;
            map.insert(k, v);
        }
        Ok(map)
    }
}

fn confidence_to_u8(c: Confidence) -> u8 {
    match c {
        Confidence::Ambiguous => 0,
        Confidence::Inferred => 1,
        Confidence::Extracted => 2,
    }
}

fn confidence_from_u8(v: u8) -> Result<Confidence, String> {
    match v {
        0 => Ok(Confidence::Ambiguous),
        1 => Ok(Confidence::Inferred),
        2 => Ok(Confidence::Extracted),
        other => Err(format!("invalid confidence byte {other}")),
    }
}

fn ledger_state_to_u8(s: ToolLedgerState) -> u8 {
    match s {
        ToolLedgerState::Pass => 0,
        ToolLedgerState::Fail => 1,
        ToolLedgerState::NotInstalled => 2,
        ToolLedgerState::UnsupportedEnv => 3,
        ToolLedgerState::NotRun => 4,
    }
}

fn ledger_state_from_u8(v: u8) -> Result<ToolLedgerState, String> {
    match v {
        0 => Ok(ToolLedgerState::Pass),
        1 => Ok(ToolLedgerState::Fail),
        2 => Ok(ToolLedgerState::NotInstalled),
        3 => Ok(ToolLedgerState::UnsupportedEnv),
        4 => Ok(ToolLedgerState::NotRun),
        other => Err(format!("invalid tool ledger state byte {other}")),
    }
}

fn ledger_state_from_str(s: &str) -> ToolLedgerState {
    match s.trim().to_ascii_lowercase().as_str() {
        "pass" => ToolLedgerState::Pass,
        "fail" => ToolLedgerState::Fail,
        "not_installed" => ToolLedgerState::NotInstalled,
        "unsupported_env" => ToolLedgerState::UnsupportedEnv,
        _ => ToolLedgerState::NotRun,
    }
}

/// Encode an [`AtlasGraph`] into compact deterministic little-endian `ATLS` binary format with CRC32C footer.
pub fn encode_atlas_bin(graph: &AtlasGraph) -> Vec<u8> {
    let mut w = BinWriter::new();
    w.buf.extend_from_slice(ATLAS_BIN_MAGIC);
    w.write_u32(graph.schema_version);
    w.write_str(&graph.repo_name);
    w.write_i64(graph.built_at_ms);
    w.write_opt_str(graph.head_sha.as_deref());

    // Nodes
    w.write_u32(graph.nodes.len() as u32);
    for n in &graph.nodes {
        w.write_u32(n.id);
        w.write_str(&n.canonical_id);
        w.write_str(&n.label);
        w.write_str(n.kind.as_str());
        w.write_str(&n.language);
        w.write_str(&n.source_file);
        w.write_u32(n.source_line);
        w.write_str(&n.repo);
        w.write_opt_u32(n.community);
        w.write_f64(n.centrality);
        w.write_bool(n.is_god_node);
        w.write_u8(confidence_to_u8(n.confidence));
        w.write_opt_str(n.rationale.as_deref());
        w.write_btreemap(&n.metadata);
    }

    // Edges
    w.write_u32(graph.edges.len() as u32);
    for e in &graph.edges {
        w.write_u32(e.id);
        w.write_u32(e.src);
        w.write_u32(e.tgt);
        w.write_str(&e.relation);
        w.write_u8(confidence_to_u8(e.confidence));
        w.write_f64(e.confidence_score);
        w.write_f64(e.weight);
        w.write_str(&e.context);
        w.write_str(&e.source_file);
        w.write_str(&e.source_location);
        w.write_u32(e.also_seen.len() as u32);
        for site in &e.also_seen {
            w.write_str(site);
        }
        w.write_btreemap(&e.metadata);
    }

    // Hyperedges
    w.write_u32(graph.hyperedges.len() as u32);
    for he in &graph.hyperedges {
        w.write_str(&he.id);
        w.write_str(&he.label);
        w.write_u32(he.node_ids.len() as u32);
        for &nid in &he.node_ids {
            w.write_u32(nid);
        }
        w.write_str(&he.relation);
        w.write_u8(confidence_to_u8(he.confidence));
    }

    // Communities
    w.write_u32(graph.communities.len() as u32);
    for c in &graph.communities {
        w.write_u32(c.id);
        w.write_str(&c.label);
        w.write_str(&c.signature);
        w.write_u32(c.members.len() as u32);
        for &m in &c.members {
            w.write_u32(m);
        }
        w.write_f64(c.cohesion);
        w.write_u64(c.internal_edges as u64);
        w.write_u64(c.external_edges as u64);
    }

    // Unresolved calls
    w.write_u32(graph.unresolved_calls.len() as u32);
    for (caller, callee, ctx) in &graph.unresolved_calls {
        w.write_str(caller);
        w.write_str(callee);
        w.write_str(ctx);
    }

    // Tool ledger
    w.write_u32(graph.tool_ledger.len() as u32);
    for entry in &graph.tool_ledger {
        w.write_str(&entry.tool);
        w.write_u8(ledger_state_to_u8(entry.state));
        w.write_str(&entry.detail);
    }

    // CRC32C footer
    let checksum = crc32c(&w.buf);
    w.write_u32(checksum);
    w.buf
}

/// Decode an [`AtlasGraph`] from `ATLS` binary bytes, verifying magic, schema version, and CRC32C footer.
pub fn decode_atlas_bin(bytes: &[u8]) -> Result<AtlasGraph, String> {
    if bytes.len() < 12 {
        return Err("binary atlas payload too short".to_string());
    }
    if &bytes[0..4] != ATLAS_BIN_MAGIC {
        return Err("invalid atlas binary magic header (expected ATLS)".to_string());
    }
    let payload_len = bytes.len() - 4;
    let stored_crc = u32::from_le_bytes([
        bytes[payload_len],
        bytes[payload_len + 1],
        bytes[payload_len + 2],
        bytes[payload_len + 3],
    ]);
    let computed_crc = crc32c(&bytes[..payload_len]);
    if stored_crc != computed_crc {
        return Err(format!(
            "atlas binary CRC32C mismatch: stored 0x{stored_crc:08x}, computed 0x{computed_crc:08x}"
        ));
    }

    let mut r = BinReader::new(&bytes[4..payload_len]);
    let schema_version = r.read_u32()?;
    if schema_version != GRAPH_SCHEMA_VERSION {
        return Err(format!(
            "unsupported atlas binary schema_version {schema_version} (expected {GRAPH_SCHEMA_VERSION})"
        ));
    }
    let repo_name = r.read_str()?;
    let built_at_ms = r.read_i64()?;
    let head_sha = r.read_opt_str()?;

    let node_count = r.read_u32()? as usize;
    if node_count > r.remaining() {
        return Err("corrupt node count in binary graph".to_string());
    }
    let mut nodes = Vec::with_capacity(node_count);
    for _ in 0..node_count {
        let id = r.read_u32()?;
        let canonical_id = r.read_str()?;
        let label = r.read_str()?;
        let kind_str = r.read_str()?;
        let language = r.read_str()?;
        let source_file = r.read_str()?;
        let source_line = r.read_u32()?;
        let repo = r.read_str()?;
        let community = r.read_opt_u32()?;
        let centrality = r.read_f64()?;
        let is_god_node = r.read_bool()?;
        let confidence = confidence_from_u8(r.read_u8()?)?;
        let rationale = r.read_opt_str()?;
        let metadata = r.read_btreemap()?;
        nodes.push(AtlasNode {
            id,
            canonical_id,
            label,
            kind: NodeKind::parse(&kind_str),
            language,
            source_file,
            source_line,
            repo,
            community,
            centrality,
            is_god_node,
            confidence,
            rationale,
            metadata,
        });
    }

    let edge_count = r.read_u32()? as usize;
    if edge_count > r.remaining() {
        return Err("corrupt edge count in binary graph".to_string());
    }
    let mut edges = Vec::with_capacity(edge_count);
    for _ in 0..edge_count {
        let id = r.read_u32()?;
        let src = r.read_u32()?;
        let tgt = r.read_u32()?;
        let relation = r.read_str()?;
        let confidence = confidence_from_u8(r.read_u8()?)?;
        let confidence_score = r.read_f64()?;
        let weight = r.read_f64()?;
        let context = r.read_str()?;
        let source_file = r.read_str()?;
        let source_location = r.read_str()?;
        let also_len = r.read_u32()? as usize;
        if also_len > r.remaining() / 4 {
            return Err("corrupt also_seen length in binary graph".to_string());
        }
        let mut also_seen = Vec::with_capacity(also_len);
        for _ in 0..also_len {
            also_seen.push(r.read_str()?);
        }
        let metadata = r.read_btreemap()?;
        edges.push(AtlasEdge {
            id,
            src,
            tgt,
            relation,
            confidence,
            confidence_score,
            weight,
            context,
            source_file,
            source_location,
            also_seen,
            metadata,
        });
    }

    let he_count = r.read_u32()? as usize;
    if he_count > r.remaining() {
        return Err("corrupt hyperedge count in binary graph".to_string());
    }
    let mut hyperedges = Vec::with_capacity(he_count);
    for _ in 0..he_count {
        let id = r.read_str()?;
        let label = r.read_str()?;
        let member_len = r.read_u32()? as usize;
        if member_len > r.remaining() / 4 {
            return Err("corrupt hyperedge member count".to_string());
        }
        let mut node_ids = Vec::with_capacity(member_len);
        for _ in 0..member_len {
            node_ids.push(r.read_u32()?);
        }
        let relation = r.read_str()?;
        let confidence = confidence_from_u8(r.read_u8()?)?;
        hyperedges.push(Hyperedge {
            id,
            label,
            node_ids,
            relation,
            confidence,
        });
    }

    let comm_count = r.read_u32()? as usize;
    if comm_count > r.remaining() {
        return Err("corrupt community count in binary graph".to_string());
    }
    let mut communities = Vec::with_capacity(comm_count);
    for _ in 0..comm_count {
        let id = r.read_u32()?;
        let label = r.read_str()?;
        let signature = r.read_str()?;
        let member_len = r.read_u32()? as usize;
        if member_len > r.remaining() / 4 {
            return Err("corrupt community member count".to_string());
        }
        let mut members = Vec::with_capacity(member_len);
        for _ in 0..member_len {
            members.push(r.read_u32()?);
        }
        let cohesion = r.read_f64()?;
        let internal_edges = r.read_u64()? as usize;
        let external_edges = r.read_u64()? as usize;
        communities.push(CommunityInfo {
            id,
            label,
            signature,
            members,
            cohesion,
            internal_edges,
            external_edges,
        });
    }

    let unres_count = r.read_u32()? as usize;
    if unres_count > r.remaining() / 4 {
        return Err("corrupt unresolved_calls count in binary graph".to_string());
    }
    let mut unresolved_calls = Vec::with_capacity(unres_count);
    for _ in 0..unres_count {
        let a = r.read_str()?;
        let b = r.read_str()?;
        let c = r.read_str()?;
        unresolved_calls.push((a, b, c));
    }

    let ledger_count = r.read_u32()? as usize;
    if ledger_count > r.remaining() / 4 {
        return Err("corrupt tool_ledger count in binary graph".to_string());
    }
    let mut tool_ledger = Vec::with_capacity(ledger_count);
    for _ in 0..ledger_count {
        let tool = r.read_str()?;
        let state = ledger_state_from_u8(r.read_u8()?)?;
        let detail = r.read_str()?;
        tool_ledger.push(ToolLedgerEntry {
            tool,
            state,
            detail,
        });
    }

    if r.remaining() != 0 {
        return Err(format!(
            "unexpected trailing {} bytes in atlas binary payload",
            r.remaining()
        ));
    }

    let mut graph = AtlasGraph::new(repo_name);
    graph.schema_version = schema_version;
    graph.built_at_ms = built_at_ms;
    graph.head_sha = head_sha;
    graph.nodes = nodes;
    graph.edges = edges;
    graph.hyperedges = hyperedges;
    graph.communities = communities;
    graph.unresolved_calls = unresolved_calls;
    graph.tool_ledger = tool_ledger;
    graph.rebuild_csr();
    Ok(graph)
}

/// Atomically save an [`AtlasGraph`] to `path` in `ATLS` binary format.
pub fn save_atlas_bin(graph: &AtlasGraph, path: &Path) -> Result<(), String> {
    let encoded = encode_atlas_bin(graph);
    atomic_write_bytes(path, &encoded)
}

/// Load and verify an [`AtlasGraph`] from an `ATLS` binary file.
pub fn load_atlas_bin(path: &Path) -> Result<AtlasGraph, String> {
    crate::project_root::validate_safe_file_path(path)?;
    let meta = fs::metadata(path)
        .map_err(|e| format!("failed to read atlas binary '{}': {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "failed to read atlas binary '{}': path is not a regular file",
            path.display()
        ));
    }
    let bytes = fs::read(path)
        .map_err(|e| format!("failed to read atlas binary '{}': {e}", path.display()))?;
    decode_atlas_bin(&bytes)
}

// ---------------------------------------------------------------------------
// Canonical Byte-Reproducible JSON Codec (sorted keys, schema_version = 1)
// ---------------------------------------------------------------------------

fn metadata_to_json(map: &BTreeMap<String, String>) -> JsonValue {
    let entries: Vec<(String, JsonValue)> = map
        .iter()
        .map(|(k, v)| (k.clone(), JsonValue::Str(v.clone())))
        .collect();
    JsonValue::Object(entries)
}

fn metadata_from_json(val: Option<&JsonValue>) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    if let Some(entries) = val.and_then(JsonValue::as_object) {
        for (k, v) in entries {
            if let Some(s) = v.as_str() {
                map.insert(k.clone(), s.to_string());
            }
        }
    }
    map
}

fn json_float(v: f64) -> JsonValue {
    let clean = sanitize_f64(v, 0.0);
    JsonValue::Float(if clean == 0.0 { 0.0 } else { clean })
}

/// Convert an [`AtlasGraph`] into byte-reproducible canonical JSON (`schema_version = 1`, sorted object keys).
pub fn to_canonical_json(graph: &AtlasGraph) -> JsonValue {
    let communities = JsonValue::Array(
        graph
            .communities
            .iter()
            .map(|c| {
                JsonValue::object(vec![
                    ("cohesion", json_float(c.cohesion)),
                    ("external_edges", JsonValue::Int(c.external_edges as i64)),
                    ("id", JsonValue::Int(c.id as i64)),
                    ("internal_edges", JsonValue::Int(c.internal_edges as i64)),
                    ("label", JsonValue::Str(c.label.clone())),
                    (
                        "members",
                        JsonValue::Array(
                            c.members
                                .iter()
                                .map(|&m| JsonValue::Int(m as i64))
                                .collect(),
                        ),
                    ),
                    ("signature", JsonValue::Str(c.signature.clone())),
                ])
            })
            .collect(),
    );

    let edges = JsonValue::Array(
        graph
            .edges
            .iter()
            .map(|e| {
                JsonValue::object(vec![
                    (
                        "also_seen",
                        JsonValue::Array(
                            e.also_seen
                                .iter()
                                .map(|s| JsonValue::Str(s.clone()))
                                .collect(),
                        ),
                    ),
                    ("confidence", JsonValue::Str(e.confidence.as_str().into())),
                    ("confidence_score", json_float(e.confidence_score)),
                    ("context", JsonValue::Str(e.context.clone())),
                    ("id", JsonValue::Int(e.id as i64)),
                    ("metadata", metadata_to_json(&e.metadata)),
                    ("relation", JsonValue::Str(e.relation.clone())),
                    ("source_file", JsonValue::Str(e.source_file.clone())),
                    ("source_location", JsonValue::Str(e.source_location.clone())),
                    ("src", JsonValue::Int(e.src as i64)),
                    ("tgt", JsonValue::Int(e.tgt as i64)),
                    ("weight", json_float(e.weight)),
                ])
            })
            .collect(),
    );

    let hyperedges = JsonValue::Array(
        graph
            .hyperedges
            .iter()
            .map(|he| {
                JsonValue::object(vec![
                    ("confidence", JsonValue::Str(he.confidence.as_str().into())),
                    ("id", JsonValue::Str(he.id.clone())),
                    ("label", JsonValue::Str(he.label.clone())),
                    (
                        "node_ids",
                        JsonValue::Array(
                            he.node_ids
                                .iter()
                                .map(|&id| JsonValue::Int(id as i64))
                                .collect(),
                        ),
                    ),
                    ("relation", JsonValue::Str(he.relation.clone())),
                ])
            })
            .collect(),
    );

    let nodes = JsonValue::Array(
        graph
            .nodes
            .iter()
            .map(|n| {
                JsonValue::object(vec![
                    ("canonical_id", JsonValue::Str(n.canonical_id.clone())),
                    ("centrality", json_float(n.centrality)),
                    (
                        "community",
                        match n.community {
                            Some(c) => JsonValue::Int(c as i64),
                            None => JsonValue::Null,
                        },
                    ),
                    ("confidence", JsonValue::Str(n.confidence.as_str().into())),
                    ("id", JsonValue::Int(n.id as i64)),
                    ("is_god_node", JsonValue::Bool(n.is_god_node)),
                    ("kind", JsonValue::Str(n.kind.as_str().into())),
                    ("label", JsonValue::Str(n.label.clone())),
                    ("language", JsonValue::Str(n.language.clone())),
                    ("metadata", metadata_to_json(&n.metadata)),
                    (
                        "rationale",
                        match &n.rationale {
                            Some(r) => JsonValue::Str(r.clone()),
                            None => JsonValue::Null,
                        },
                    ),
                    ("repo", JsonValue::Str(n.repo.clone())),
                    ("source_file", JsonValue::Str(n.source_file.clone())),
                    ("source_line", JsonValue::Int(n.source_line as i64)),
                ])
            })
            .collect(),
    );

    let tool_ledger = JsonValue::Array(
        graph
            .tool_ledger
            .iter()
            .map(|entry| {
                JsonValue::object(vec![
                    ("detail", JsonValue::Str(entry.detail.clone())),
                    ("state", JsonValue::Str(entry.state.as_str().into())),
                    ("tool", JsonValue::Str(entry.tool.clone())),
                ])
            })
            .collect(),
    );

    let unresolved_calls = JsonValue::Array(
        graph
            .unresolved_calls
            .iter()
            .map(|(a, b, c)| {
                JsonValue::Array(vec![
                    JsonValue::Str(a.clone()),
                    JsonValue::Str(b.clone()),
                    JsonValue::Str(c.clone()),
                ])
            })
            .collect(),
    );

    JsonValue::object(vec![
        ("built_at_ms", JsonValue::Int(graph.built_at_ms)),
        ("communities", communities),
        ("edges", edges),
        (
            "head_sha",
            match &graph.head_sha {
                Some(s) => JsonValue::Str(s.clone()),
                None => JsonValue::Null,
            },
        ),
        ("hyperedges", hyperedges),
        ("nodes", nodes),
        ("repo_name", JsonValue::Str(graph.repo_name.clone())),
        (
            "schema_version",
            JsonValue::Int(graph.schema_version as i64),
        ),
        ("tool_ledger", tool_ledger),
        ("unresolved_calls", unresolved_calls),
    ])
}

/// Reconstruct an [`AtlasGraph`] from canonical JSON and rebuild its CSR indices.
pub fn from_canonical_json(val: &JsonValue) -> Result<AtlasGraph, String> {
    let schema_version =
        val.get("schema_version")
            .and_then(JsonValue::as_u64)
            .ok_or_else(|| "missing or invalid schema_version".to_string())? as u32;
    if schema_version != GRAPH_SCHEMA_VERSION {
        return Err(format!(
            "unsupported JSON schema_version {schema_version} (expected {GRAPH_SCHEMA_VERSION})"
        ));
    }

    let repo_name = val
        .get("repo_name")
        .and_then(JsonValue::as_str)
        .unwrap_or("default")
        .to_string();
    let built_at_ms = val
        .get("built_at_ms")
        .and_then(JsonValue::as_i64)
        .unwrap_or(0);
    let head_sha = val
        .get("head_sha")
        .and_then(JsonValue::as_str)
        .map(ToString::to_string);

    let mut nodes = Vec::new();
    if let Some(arr) = val.get("nodes").and_then(JsonValue::as_array) {
        for item in arr {
            let id = item.get("id").and_then(JsonValue::as_u64).unwrap_or(0) as u32;
            let canonical_id = item
                .get("canonical_id")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| "node missing canonical_id".to_string())?
                .to_string();
            let label = item
                .get("label")
                .and_then(JsonValue::as_str)
                .unwrap_or(&canonical_id)
                .to_string();
            let kind = item
                .get("kind")
                .and_then(JsonValue::as_str)
                .map(NodeKind::parse)
                .unwrap_or(NodeKind::Concept);
            let language = item
                .get("language")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string();
            let source_file = item
                .get("source_file")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string();
            let source_line = item
                .get("source_line")
                .and_then(JsonValue::as_u64)
                .unwrap_or(0) as u32;
            let repo = item
                .get("repo")
                .and_then(JsonValue::as_str)
                .unwrap_or(&repo_name)
                .to_string();
            let community = item
                .get("community")
                .and_then(JsonValue::as_u64)
                .map(|c| c as u32);
            let centrality = item
                .get("centrality")
                .and_then(JsonValue::as_f64)
                .unwrap_or(0.0);
            let is_god_node = item
                .get("is_god_node")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false);
            let confidence = item
                .get("confidence")
                .and_then(JsonValue::as_str)
                .map(Confidence::parse)
                .unwrap_or(Confidence::Inferred);
            let rationale = item
                .get("rationale")
                .and_then(JsonValue::as_str)
                .map(ToString::to_string);
            let metadata = metadata_from_json(item.get("metadata"));

            nodes.push(AtlasNode {
                id,
                canonical_id,
                label,
                kind,
                language,
                source_file,
                source_line,
                repo,
                community,
                centrality,
                is_god_node,
                confidence,
                rationale,
                metadata,
            });
        }
    }

    let mut edges = Vec::new();
    if let Some(arr) = val.get("edges").and_then(JsonValue::as_array) {
        for item in arr {
            let id = item.get("id").and_then(JsonValue::as_u64).unwrap_or(0) as u32;
            let src = item
                .get("src")
                .and_then(JsonValue::as_u64)
                .ok_or_else(|| "edge missing src".to_string())? as u32;
            let tgt = item
                .get("tgt")
                .and_then(JsonValue::as_u64)
                .ok_or_else(|| "edge missing tgt".to_string())? as u32;
            let relation = item
                .get("relation")
                .and_then(JsonValue::as_str)
                .unwrap_or("relates_to")
                .to_string();
            let confidence = item
                .get("confidence")
                .and_then(JsonValue::as_str)
                .map(Confidence::parse)
                .unwrap_or(Confidence::Inferred);
            let confidence_score = item
                .get("confidence_score")
                .and_then(JsonValue::as_f64)
                .unwrap_or_else(|| confidence.default_score());
            let weight = item
                .get("weight")
                .and_then(JsonValue::as_f64)
                .unwrap_or(1.0);
            let context = item
                .get("context")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string();
            let source_file = item
                .get("source_file")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string();
            let source_location = item
                .get("source_location")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string();
            let also_seen = item
                .get("also_seen")
                .and_then(JsonValue::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(ToString::to_string))
                        .collect()
                })
                .unwrap_or_default();
            let metadata = metadata_from_json(item.get("metadata"));

            edges.push(AtlasEdge {
                id,
                src,
                tgt,
                relation,
                confidence,
                confidence_score,
                weight,
                context,
                source_file,
                source_location,
                also_seen,
                metadata,
            });
        }
    }

    let mut hyperedges = Vec::new();
    if let Some(arr) = val.get("hyperedges").and_then(JsonValue::as_array) {
        for item in arr {
            let id = item
                .get("id")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string();
            let label = item
                .get("label")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string();
            let node_ids = item
                .get("node_ids")
                .and_then(JsonValue::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_u64().map(|n| n as u32))
                        .collect()
                })
                .unwrap_or_default();
            let relation = item
                .get("relation")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string();
            let confidence = item
                .get("confidence")
                .and_then(JsonValue::as_str)
                .map(Confidence::parse)
                .unwrap_or(Confidence::Inferred);
            hyperedges.push(Hyperedge {
                id,
                label,
                node_ids,
                relation,
                confidence,
            });
        }
    }

    let mut communities = Vec::new();
    if let Some(arr) = val.get("communities").and_then(JsonValue::as_array) {
        for item in arr {
            let id = item.get("id").and_then(JsonValue::as_u64).unwrap_or(0) as u32;
            let label = item
                .get("label")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string();
            let signature = item
                .get("signature")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string();
            let members = item
                .get("members")
                .and_then(JsonValue::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_u64().map(|n| n as u32))
                        .collect()
                })
                .unwrap_or_default();
            let cohesion = item
                .get("cohesion")
                .and_then(JsonValue::as_f64)
                .unwrap_or(0.0);
            let internal_edges = item
                .get("internal_edges")
                .and_then(JsonValue::as_u64)
                .unwrap_or(0) as usize;
            let external_edges = item
                .get("external_edges")
                .and_then(JsonValue::as_u64)
                .unwrap_or(0) as usize;
            communities.push(CommunityInfo {
                id,
                label,
                signature,
                members,
                cohesion,
                internal_edges,
                external_edges,
            });
        }
    }

    let mut unresolved_calls = Vec::new();
    if let Some(arr) = val.get("unresolved_calls").and_then(JsonValue::as_array) {
        for item in arr {
            if let Some(triple) = item.as_array() {
                if triple.len() == 3 {
                    if let (Some(a), Some(b), Some(c)) =
                        (triple[0].as_str(), triple[1].as_str(), triple[2].as_str())
                    {
                        unresolved_calls.push((a.to_string(), b.to_string(), c.to_string()));
                    }
                }
            }
        }
    }

    let mut tool_ledger = Vec::new();
    if let Some(arr) = val.get("tool_ledger").and_then(JsonValue::as_array) {
        for item in arr {
            let tool = item
                .get("tool")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string();
            let state = item
                .get("state")
                .and_then(JsonValue::as_str)
                .map(ledger_state_from_str)
                .unwrap_or(ToolLedgerState::NotRun);
            let detail = item
                .get("detail")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string();
            tool_ledger.push(ToolLedgerEntry {
                tool,
                state,
                detail,
            });
        }
    }

    let mut graph = AtlasGraph::new(repo_name);
    graph.schema_version = schema_version;
    graph.built_at_ms = built_at_ms;
    graph.head_sha = head_sha;
    graph.nodes = nodes;
    graph.edges = edges;
    graph.hyperedges = hyperedges;
    graph.communities = communities;
    graph.unresolved_calls = unresolved_calls;
    graph.tool_ledger = tool_ledger;
    graph.rebuild_csr();
    Ok(graph)
}

/// Atomically save canonical JSON representation of `graph` to `path`.
pub fn save_graph_json(graph: &AtlasGraph, path: &Path) -> Result<(), String> {
    let text = to_canonical_json(graph).to_json_pretty();
    atomic_write_bytes(path, text.as_bytes())
}

/// Load and parse an [`AtlasGraph`] from a canonical JSON file.
pub fn load_graph_json(path: &Path) -> Result<AtlasGraph, String> {
    crate::project_root::validate_safe_file_path(path)?;
    let meta = fs::metadata(path)
        .map_err(|e| format!("failed to read graph JSON '{}': {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "failed to read graph JSON '{}': path is not a regular file",
            path.display()
        ));
    }
    let text = fs::read_to_string(path)
        .map_err(|e| format!("failed to read graph JSON '{}': {e}", path.display()))?;
    let val = JsonValue::parse(&text)
        .map_err(|e| format!("invalid JSON in '{}': {e}", path.display()))?;
    from_canonical_json(&val)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::velum::crypto::id_hex;

    fn sample_unit(file: &str, nodes: Vec<RawNode>, edges: Vec<RawEdge>) -> ExtractedUnit {
        ExtractedUnit {
            source_file: file.to_string(),
            content_sha256: "abc123".to_string(),
            language: "rust".to_string(),
            tier: "ast".to_string(),
            nodes,
            edges,
            hyperedges: vec![RawHyperedge {
                id: "he:auth".to_string(),
                label: "Auth Flow".to_string(),
                member_canonicals: vec![
                    "src/a.rs::alpha".to_string(),
                    "src/b.rs::beta".to_string(),
                ],
                relation: "flow".to_string(),
                confidence: Confidence::Extracted,
            }],
            unresolved_calls: vec![(
                "src/a.rs::alpha".to_string(),
                "remote_verify".to_string(),
                "auth call".to_string(),
            )],
        }
    }

    fn mk_node(id: &str, label: &str, file: &str, line: u32) -> RawNode {
        RawNode {
            canonical_id: id.to_string(),
            label: label.to_string(),
            kind: NodeKind::Function,
            language: "rust".to_string(),
            source_file: file.to_string(),
            source_line: line,
            confidence: Confidence::Extracted,
            rationale: None,
            metadata: BTreeMap::new(),
        }
    }

    fn mk_edge(src: &str, tgt: &str, rel: &str, loc: &str) -> RawEdge {
        RawEdge {
            src_canonical: src.to_string(),
            tgt_canonical: tgt.to_string(),
            relation: rel.to_string(),
            confidence: Confidence::Extracted,
            confidence_score: 1.0,
            weight: 1.0,
            context: String::new(),
            source_file: "src/a.rs".to_string(),
            source_location: loc.to_string(),
            metadata: BTreeMap::new(),
        }
    }

    #[test]
    fn deterministic_bit_identical_across_shuffled_inputs() {
        let u1 = sample_unit(
            "src/a.rs",
            vec![mk_node("src/a.rs::alpha", "alpha", "src/a.rs", 10)],
            vec![
                mk_edge("src/a.rs::alpha", "src/b.rs::beta", "calls", "src/a.rs:12"),
                mk_edge("src/a.rs::alpha", "src/b.rs::beta", "calls", "src/a.rs:28"),
                mk_edge("src/a.rs::alpha", "src/b.rs::beta", "imports", "src/a.rs:1"),
            ],
        );
        let u2 = sample_unit(
            "src/b.rs",
            vec![mk_node("src/b.rs::beta", "beta", "src/b.rs", 5)],
            vec![mk_edge(
                "src/b.rs::beta",
                "src/a.rs::alpha",
                "calls",
                "src/b.rs:9",
            )],
        );

        let g1 = build_graph("demo", &[u1.clone(), u2.clone()]);
        let g2 = build_graph("demo", &[u2, u1]);

        assert_eq!(encode_atlas_bin(&g1), encode_atlas_bin(&g2));
        assert_eq!(
            to_canonical_json(&g1).to_json_string(),
            to_canonical_json(&g2).to_json_string()
        );
        // Preserves directed parallel edges: (alpha->beta calls), (alpha->beta imports), (beta->alpha calls)
        assert_eq!(g1.edge_count(), 3);
        let calls_ab = g1
            .edges
            .iter()
            .find(|e| {
                g1.nodes[e.src as usize].canonical_id == "src/a.rs::alpha"
                    && g1.nodes[e.tgt as usize].canonical_id == "src/b.rs::beta"
                    && e.relation == "calls"
            })
            .expect("calls edge");
        assert_eq!(calls_ab.source_location, "src/a.rs:12");
        assert_eq!(calls_ab.also_seen, vec!["src/a.rs:28".to_string()]);
    }

    #[test]
    fn binary_and_json_roundtrip_and_crc_verification() {
        let u1 = sample_unit(
            "src/a.rs",
            vec![
                mk_node("src/a.rs::alpha", "alpha", "src/a.rs", 10),
                mk_node("src/b.rs::beta", "beta", "src/b.rs", 20),
            ],
            vec![mk_edge(
                "src/a.rs::alpha",
                "src/b.rs::beta",
                "calls",
                "src/a.rs:11",
            )],
        );
        let mut g = build_graph("roundtrip", &[u1]);
        g.head_sha = Some("deadbeef".to_string());
        g.tool_ledger.push(ToolLedgerEntry {
            tool: "git".to_string(),
            state: ToolLedgerState::Pass,
            detail: "ok".to_string(),
        });

        let dir = std::env::temp_dir().join(format!("atlas-graph-test-{}", id_hex(6)));
        let bin_path = dir.join("atlas.bin");
        save_atlas_bin(&g, &bin_path).unwrap();
        let loaded_bin = load_atlas_bin(&bin_path).unwrap();
        assert_eq!(encode_atlas_bin(&g), encode_atlas_bin(&loaded_bin));
        assert_eq!(loaded_bin.out_edge_ids(0).len(), 1);
        assert_eq!(loaded_bin.in_edge_ids(1).len(), 1);

        // Verify zero leftover temp files
        let entries: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["atlas.bin".to_string()]);

        // Corrupt a byte -> CRC32C must fail closed.
        let mut bad = fs::read(&bin_path).unwrap();
        bad[10] ^= 0xff;
        assert!(decode_atlas_bin(&bad).is_err());

        // Canonical JSON round-trip
        let json_path = dir.join("graph.json");
        save_graph_json(&g, &json_path).unwrap();
        let loaded_json = load_graph_json(&json_path).unwrap();
        assert_eq!(
            to_canonical_json(&g).to_json_string(),
            to_canonical_json(&loaded_json).to_json_string()
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn definitions_are_placed_at_definition_site_not_cobol_use_site() {
        use crate::extract_cobol::extract_cobol;
        use crate::extract_code::Extractor;
        use crate::extract_structured::StructuredExtractor;

        // `cobol/PAY.cbl` sorts alphabetically BEFORE `db/schema.sql` and `cobol/SUBPROG.cbl`,
        // yet `sql::table::users` MUST be attributed to `db/schema.sql` and `SUBPROG` to `cobol/SUBPROG.cbl`.
        let cobol_caller = extract_cobol(
            "cobol/PAY.cbl",
            ">>SOURCE FORMAT FREE\nIDENTIFICATION DIVISION.\nPROGRAM-ID. PAY.\nPROCEDURE DIVISION.\nMAIN-PARA.\n    EXEC SQL SELECT ID FROM USERS END-EXEC.\n    CALL 'SUBPROG'.\n",
        );
        let cobol_callee = extract_cobol(
            "cobol/SUBPROG.cbl",
            ">>SOURCE FORMAT FREE\nIDENTIFICATION DIVISION.\nPROGRAM-ID. SUBPROG.\nPROCEDURE DIVISION.\nRUN-PARA.\n    EXIT.\n",
        );
        let sql_schema = StructuredExtractor.extract(
            "db/schema.sql",
            "sql",
            "CREATE TABLE users (id BIGINT PRIMARY KEY);\n",
        );

        let g = build_graph("def-site", &[cobol_caller, cobol_callee, sql_schema]);
        let users_idx = g.id_to_idx["sql::table::users"] as usize;
        assert_eq!(
            g.nodes[users_idx].source_file, "db/schema.sql",
            "sql::table::users must be placed at its SQL definition, not cobol/PAY.cbl"
        );
        let subprog_idx = g.id_to_idx["cobol::prog::SUBPROG"] as usize;
        assert_eq!(
            g.nodes[subprog_idx].source_file, "cobol/SUBPROG.cbl",
            "SUBPROG must be placed at cobol/SUBPROG.cbl, not caller cobol/PAY.cbl"
        );
    }

    #[test]
    fn old_ast_tier_graphs_still_roundtrip_on_input() {
        let legacy_unit = ExtractedUnit {
            source_file: "src/legacy.rs".to_string(),
            content_sha256: "legacy".to_string(),
            language: "rust".to_string(),
            tier: "ast".to_string(),
            nodes: vec![mk_node("rust::src/legacy.rs::f", "f", "src/legacy.rs", 5)],
            edges: Vec::new(),
            hyperedges: Vec::new(),
            unresolved_calls: Vec::new(),
        };
        assert_eq!(legacy_unit.tier, "ast");
        let g = build_graph("legacy-tier", &[legacy_unit]);
        let bin = encode_atlas_bin(&g);
        let back = decode_atlas_bin(&bin).expect("decode legacy ast tier bin");
        assert_eq!(
            back.nodes[0].metadata.get("tier").map(String::as_str),
            Some("ast")
        );
        let json = to_canonical_json(&g);
        let back_json = from_canonical_json(&json).expect("decode legacy ast tier json");
        assert_eq!(
            back_json.nodes[0].metadata.get("tier").map(String::as_str),
            Some("ast")
        );
    }
}
