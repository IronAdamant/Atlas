//! Fail-closed shrink guards, tier-scoped incremental merge, AST ghost folding,
//! unverified-shrink auto-requeue, and dated pre-overwrite backups.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::error::Error;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::graph::{save_atlas_bin, save_graph_json};
use crate::types::{AtlasEdge, AtlasGraph, AtlasNode, ExtractedUnit, NodeKind};

/// Maximum permitted node drop fraction before fail-closed refusal (40%).
pub const MAX_NODE_DROP_RATIO: f64 = 0.40;
/// Maximum permitted edge drop fraction before fail-closed refusal (50%).
pub const MAX_EDGE_DROP_RATIO: f64 = 0.50;

/// Fail-closed error returned when a proposed graph save exhibits catastrophic shrinkage.
#[derive(Debug, Clone, PartialEq)]
pub struct ShrinkError {
    pub prev_nodes: usize,
    pub next_nodes: usize,
    pub prev_edges: usize,
    pub next_edges: usize,
    pub node_drop_pct: f64,
    pub edge_drop_pct: f64,
    pub message: String,
}

impl fmt::Display for ShrinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl Error for ShrinkError {}

/// Outcome of a tier-scoped incremental graph merge.
#[derive(Debug, Clone)]
pub struct IncrementalMergeResult {
    pub graph: AtlasGraph,
    pub preserved_semantic_nodes: usize,
    pub folded_ast_ghosts: usize,
    pub protected_nodes_kept: usize,
    pub requeue_files: Vec<String>,
}

/// Fail-closed shrink guard refusing `> 40%` node drops or `> 50%` edge drops unless `force == true`.
pub fn guard_save_graph(
    prev_opt: Option<&AtlasGraph>,
    next: &AtlasGraph,
    force: bool,
) -> Result<(), ShrinkError> {
    if force {
        return Ok(());
    }
    let Some(prev) = prev_opt else {
        return Ok(());
    };

    let prev_nodes = prev.node_count();
    let next_nodes = next.node_count();
    let prev_edges = prev.edge_count();
    let next_edges = next.edge_count();

    let node_drop_ratio = if prev_nodes > 0 && next_nodes < prev_nodes {
        (prev_nodes - next_nodes) as f64 / prev_nodes as f64
    } else {
        0.0
    };
    let edge_drop_ratio = if prev_edges > 0 && next_edges < prev_edges {
        (prev_edges - next_edges) as f64 / prev_edges as f64
    } else {
        0.0
    };

    let node_catastrophic = prev_nodes >= 2 && node_drop_ratio > MAX_NODE_DROP_RATIO;
    let edge_catastrophic = prev_edges >= 2 && edge_drop_ratio > MAX_EDGE_DROP_RATIO;

    if node_catastrophic || edge_catastrophic {
        let mut reasons = Vec::new();
        if node_catastrophic {
            reasons.push(format!(
                "nodes dropped {:.1}% ({prev_nodes} -> {next_nodes}, limit 40%)",
                node_drop_ratio * 100.0
            ));
        }
        if edge_catastrophic {
            reasons.push(format!(
                "edges dropped {:.1}% ({prev_edges} -> {next_edges}, limit 50%)",
                edge_drop_ratio * 100.0
            ));
        }
        return Err(ShrinkError {
            prev_nodes,
            next_nodes,
            prev_edges,
            next_edges,
            node_drop_pct: node_drop_ratio * 100.0,
            edge_drop_pct: edge_drop_ratio * 100.0,
            message: format!(
                "refusing catastrophic graph shrink (pass --force to override): {}",
                reasons.join("; ")
            ),
        });
    }

    Ok(())
}

/// Pure-`std` UTC civil calendar conversion (Howard Hinnant algorithm) returning `(Y, M, D, h, m, s)`.
fn utc_ymdhms_now() -> (i32, u32, u32, u32, u32, u32) {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let sod = (secs % 86_400) as u32;
    let hour = sod / 3600;
    let min = (sod % 3600) / 60;
    let sec = sod % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = (yoe as i64 + era * 400) as i32;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    if m <= 2 {
        y += 1;
    }
    (y, m, d, hour, min, sec)
}

/// Maximum number of dated backups retained in `backup_dir`.
pub const MAX_BACKUPS: usize = 2;

/// Prunes dated backup files in `backup_dir`, keeping only the `keep` newest files.
pub fn prune_backups(backup_dir: &Path, keep: usize) -> usize {
    let Ok(rd) = fs::read_dir(backup_dir) else {
        return 0;
    };
    let mut entries: Vec<(String, PathBuf)> = rd
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.starts_with("atlas-backup-")
                && (name.ends_with(".bin") || name.ends_with(".json"))
            {
                Some((name, e.path()))
            } else {
                None
            }
        })
        .collect();
    if entries.len() <= keep {
        return 0;
    }
    // Filenames embed `YYYYMMDD-HHMMSS[-n]`, so lexicographic sort orders oldest -> newest.
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let to_remove = entries.len() - keep;
    let mut removed = 0usize;
    for (_, path) in entries.into_iter().take(to_remove) {
        if fs::remove_file(path).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// Write a dated pre-overwrite binary backup (`atlas-backup-YYYYMMDD-HHMMSS.bin`) into
/// `backup_dir` and prune older backups beyond [`MAX_BACKUPS`].
pub fn create_dated_backup(prev_graph: &AtlasGraph, backup_dir: &Path) -> Result<PathBuf, String> {
    fs::create_dir_all(backup_dir).map_err(|e| {
        format!(
            "failed to create backup directory '{}': {e}",
            backup_dir.display()
        )
    })?;
    let (y, m, d, h, min, s) = utc_ymdhms_now();
    let base_name = format!("atlas-backup-{y:04}{m:02}{d:02}-{h:02}{min:02}{s:02}");
    let mut target = backup_dir.join(format!("{base_name}.bin"));
    let mut counter = 1u32;
    while target.exists() {
        target = backup_dir.join(format!("{base_name}-{counter}.bin"));
        counter += 1;
    }
    save_atlas_bin(prev_graph, &target)?;
    let _ = prune_backups(backup_dir, MAX_BACKUPS);
    Ok(target)
}

/// Fail-closed save combining shrink guard, optional dated pre-overwrite backup, and atomic writes.
pub fn safe_save_graph(
    prev_opt: Option<&AtlasGraph>,
    next: &AtlasGraph,
    bin_path: &Path,
    json_path: Option<&Path>,
    backup_dir: Option<&Path>,
    force: bool,
) -> Result<Option<PathBuf>, String> {
    guard_save_graph(prev_opt, next, force).map_err(|e| e.message)?;

    let backup_path = match (prev_opt, backup_dir) {
        (Some(prev), Some(dir)) if prev.node_count() > 0 => Some(create_dated_backup(prev, dir)?),
        _ => None,
    };

    save_atlas_bin(next, bin_path)?;
    if let Some(jp) = json_path {
        save_graph_json(next, jp)?;
    }
    Ok(backup_path)
}

fn is_code_extraction_tier(tier: &str) -> bool {
    matches!(tier, "line_heuristics" | "ast")
}

fn tiers_match(a: &str, b: &str) -> bool {
    a == b || (is_code_extraction_tier(a) && is_code_extraction_tier(b))
}

/// Tier-scoped unit merge: updating `tier` (e.g. `"line_heuristics"` or legacy `"ast"`)
/// NEVER wipes units from other tiers (e.g. `"semantic"`).
pub fn merge_tier_units(
    existing: &[ExtractedUnit],
    incoming: &[ExtractedUnit],
    tier: &str,
    changed_files: Option<&HashSet<String>>,
) -> Vec<ExtractedUnit> {
    let incoming_files: HashSet<&str> = incoming.iter().map(|u| u.source_file.as_str()).collect();
    let mut merged: Vec<ExtractedUnit> = Vec::with_capacity(existing.len() + incoming.len());

    for unit in existing {
        if !tiers_match(&unit.tier, tier) {
            // Strictly preserve all other tiers (e.g. semantic tier untouched by code update).
            merged.push(unit.clone());
            continue;
        }
        let replaced = match changed_files {
            Some(cf) => {
                cf.contains(&unit.source_file) || incoming_files.contains(unit.source_file.as_str())
            }
            None => true,
        };
        if !replaced {
            merged.push(unit.clone());
        }
    }

    for unit in incoming {
        merged.push(unit.clone());
    }

    merged.sort_by(|a, b| {
        a.tier
            .cmp(&b.tier)
            .then_with(|| a.source_file.cmp(&b.source_file))
            .then_with(|| a.content_sha256.cmp(&b.content_sha256))
    });
    merged
}

fn node_tier(node: &AtlasNode) -> &str {
    if let Some(t) = node.metadata.get("tier") {
        return t.as_str();
    }
    if matches!(
        node.kind,
        NodeKind::Concept | NodeKind::Rationale | NodeKind::Adr
    ) {
        "semantic"
    } else {
        "line_heuristics"
    }
}

fn has_independent_semantic_evidence(prev: &AtlasGraph, node_idx: u32) -> bool {
    let Some(node) = prev.nodes.get(node_idx as usize) else {
        return false;
    };
    if node.rationale.is_some() {
        return true;
    }
    if node
        .metadata
        .get("semantic_evidence")
        .map(|v| v == "true")
        .unwrap_or(false)
    {
        return true;
    }
    for &eid in prev
        .out_edge_ids(node_idx)
        .iter()
        .chain(prev.in_edge_ids(node_idx).iter())
    {
        let Some(edge) = prev.edges.get(eid as usize) else {
            continue;
        };
        if edge.metadata.get("tier").map(String::as_str) == Some("semantic") {
            return true;
        }
        if matches!(
            edge.relation.as_str(),
            "rationale_for" | "cites" | "explains" | "decides"
        ) {
            return true;
        }
        let other_idx = if edge.src == node_idx {
            edge.tgt
        } else {
            edge.src
        };
        if let Some(other) = prev.nodes.get(other_idx as usize) {
            if matches!(
                other.kind,
                NodeKind::Rationale | NodeKind::Adr | NodeKind::Document | NodeKind::Concept
            ) || node_tier(other) == "semantic"
            {
                return true;
            }
        }
    }
    false
}

/// Tier-scoped incremental graph merge with:
/// - Strict tier isolation (AST refresh never wipes semantic nodes/edges)
/// - Protected-ID invariant (`protected_ids` + `metadata["protected"] == "true"` never deleted)
/// - AST ghost folding preserving independent semantic evidence
/// - Unverified-shrink auto-requeue detection per file
pub fn merge_graph_incremental(
    prev: &AtlasGraph,
    next_tier_graph: &AtlasGraph,
    tier: &str,
    protected_ids: &HashSet<String>,
) -> IncrementalMergeResult {
    let mut nodes_by_canon: BTreeMap<String, AtlasNode> = BTreeMap::new();
    let mut preserved_semantic_nodes = 0usize;
    let mut folded_ast_ghosts = 0usize;
    let mut protected_nodes_kept = 0usize;

    // 1. Insert all incoming nodes from `next_tier_graph`.
    for node in &next_tier_graph.nodes {
        let mut n = node.clone();
        n.metadata
            .entry("tier".to_string())
            .or_insert_with(|| tier.to_string());
        nodes_by_canon.insert(n.canonical_id.clone(), n);
    }

    // 2. Inspect previous nodes to preserve other tiers, protected IDs, and AST ghosts with semantic evidence.
    for (idx, prev_node) in prev.nodes.iter().enumerate() {
        if let Some(existing) = nodes_by_canon.get_mut(&prev_node.canonical_id) {
            // Merge preserved rationale/metadata onto updated node.
            if existing.rationale.is_none() && prev_node.rationale.is_some() {
                existing.rationale = prev_node.rationale.clone();
            }
            for (k, v) in &prev_node.metadata {
                if k != "ast_ghost" {
                    existing
                        .metadata
                        .entry(k.clone())
                        .or_insert_with(|| v.clone());
                }
            }
            continue;
        }

        let ptier = node_tier(prev_node);
        let is_protected = protected_ids.contains(&prev_node.canonical_id)
            || prev_node
                .metadata
                .get("protected")
                .map(|v| v == "true")
                .unwrap_or(false);

        if !tiers_match(ptier, tier) {
            preserved_semantic_nodes += 1;
            nodes_by_canon.insert(prev_node.canonical_id.clone(), prev_node.clone());
        } else if is_protected {
            protected_nodes_kept += 1;
            nodes_by_canon.insert(prev_node.canonical_id.clone(), prev_node.clone());
        } else if is_code_extraction_tier(tier)
            && has_independent_semantic_evidence(prev, idx as u32)
        {
            let mut ghost = prev_node.clone();
            ghost
                .metadata
                .insert("ast_ghost".to_string(), "true".to_string());
            folded_ast_ghosts += 1;
            nodes_by_canon.insert(ghost.canonical_id.clone(), ghost);
        }
    }

    // 3. Detect unverified per-file shrink for auto-requeue.
    let mut prev_file_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for node in &prev.nodes {
        if !node.source_file.is_empty() && tiers_match(node_tier(node), tier) {
            *prev_file_counts
                .entry(node.source_file.as_str())
                .or_insert(0) += 1;
        }
    }
    let mut next_file_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for node in &next_tier_graph.nodes {
        if !node.source_file.is_empty() {
            *next_file_counts
                .entry(node.source_file.as_str())
                .or_insert(0) += 1;
        }
    }
    let mut requeue_files: Vec<String> = Vec::new();
    for (file, prev_cnt) in prev_file_counts {
        let next_cnt = *next_file_counts.get(file).unwrap_or(&0);
        if prev_cnt >= 3 && next_cnt * 2 < prev_cnt {
            requeue_files.push(file.to_string());
        }
    }

    // 4. Rebuild merged node list + edge list preserving cross-tier and semantic-ghost edges.
    let mut merged = AtlasGraph::new(next_tier_graph.repo_name.clone());
    merged.built_at_ms = next_tier_graph.built_at_ms;
    merged.head_sha = next_tier_graph
        .head_sha
        .clone()
        .or_else(|| prev.head_sha.clone());

    let mut id_map: HashMap<String, u32> = HashMap::with_capacity(nodes_by_canon.len());
    for (i, (canon, mut node)) in nodes_by_canon.into_iter().enumerate() {
        node.id = i as u32;
        id_map.insert(canon, i as u32);
        merged.nodes.push(node);
    }

    let mut edge_map: BTreeMap<(u32, u32, String), AtlasEdge> = BTreeMap::new();
    // Add incoming tier edges first.
    for edge in &next_tier_graph.edges {
        let Some(src_node) = next_tier_graph.nodes.get(edge.src as usize) else {
            continue;
        };
        let Some(tgt_node) = next_tier_graph.nodes.get(edge.tgt as usize) else {
            continue;
        };
        let (Some(&ns), Some(&nt)) = (
            id_map.get(&src_node.canonical_id),
            id_map.get(&tgt_node.canonical_id),
        ) else {
            continue;
        };
        let mut e = edge.clone();
        e.src = ns;
        e.tgt = nt;
        e.metadata
            .entry("tier".to_string())
            .or_insert_with(|| tier.to_string());
        edge_map.insert((ns, nt, e.relation.clone()), e);
    }

    // Preserve previous edges from other tiers, protected nodes, or semantic evidence on AST ghosts.
    for edge in &prev.edges {
        let Some(src_node) = prev.nodes.get(edge.src as usize) else {
            continue;
        };
        let Some(tgt_node) = prev.nodes.get(edge.tgt as usize) else {
            continue;
        };
        let (Some(&ns), Some(&nt)) = (
            id_map.get(&src_node.canonical_id),
            id_map.get(&tgt_node.canonical_id),
        ) else {
            continue;
        };
        let key = (ns, nt, edge.relation.clone());
        if edge_map.contains_key(&key) {
            continue;
        }
        let edge_tier = edge.metadata.get("tier").map(String::as_str);
        let semantic_rel = matches!(
            edge.relation.as_str(),
            "rationale_for" | "cites" | "explains" | "decides"
        );
        let touches_non_target_tier = node_tier(src_node) != tier || node_tier(tgt_node) != tier;
        let touches_protected = protected_ids.contains(&src_node.canonical_id)
            || protected_ids.contains(&tgt_node.canonical_id);
        let preserve = edge_tier.map(|t| t != tier).unwrap_or(false)
            || semantic_rel
            || touches_non_target_tier
            || touches_protected;
        if preserve {
            let mut e = edge.clone();
            e.src = ns;
            e.tgt = nt;
            edge_map.insert(key, e);
        }
    }

    merged.edges = edge_map.into_values().collect();
    merged.edges.sort_by(|a, b| {
        a.src
            .cmp(&b.src)
            .then_with(|| a.tgt.cmp(&b.tgt))
            .then_with(|| a.relation.cmp(&b.relation))
            .then_with(|| a.source_file.cmp(&b.source_file))
            .then_with(|| a.source_location.cmp(&b.source_location))
    });
    for (i, e) in merged.edges.iter_mut().enumerate() {
        e.id = i as u32;
    }

    // Merge unresolved calls deterministically.
    let mut unresolved: BTreeSet<(String, String, String)> = BTreeSet::new();
    for c in &next_tier_graph.unresolved_calls {
        unresolved.insert(c.clone());
    }
    merged.unresolved_calls = unresolved.into_iter().collect();
    merged.tool_ledger = next_tier_graph.tool_ledger.clone();
    merged.rebuild_csr();

    IncrementalMergeResult {
        graph: merged,
        preserved_semantic_nodes,
        folded_ast_ghosts,
        protected_nodes_kept,
        requeue_files,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph::build_graph;
    use crate::types::{Confidence, RawEdge, RawNode};
    use crate::velum::crypto::random_hex;

    fn mk_unit(tier: &str, file: &str, names: &[&str], kind: NodeKind) -> ExtractedUnit {
        let mut nodes = Vec::new();
        let mut edges = Vec::new();
        for (i, name) in names.iter().enumerate() {
            let mut meta = BTreeMap::new();
            meta.insert("tier".to_string(), tier.to_string());
            nodes.push(RawNode {
                canonical_id: format!("{file}::{name}"),
                label: (*name).to_string(),
                kind: kind.clone(),
                language: "rust".to_string(),
                source_file: file.to_string(),
                source_line: (i + 1) as u32,
                confidence: Confidence::Extracted,
                rationale: None,
                metadata: meta,
            });
            if i > 0 {
                edges.push(RawEdge {
                    src_canonical: format!("{file}::{}", names[i - 1]),
                    tgt_canonical: format!("{file}::{name}"),
                    relation: "calls".to_string(),
                    confidence: Confidence::Extracted,
                    confidence_score: 1.0,
                    weight: 1.0,
                    context: String::new(),
                    source_file: file.to_string(),
                    source_location: format!("{file}:{}", i + 1),
                    metadata: BTreeMap::new(),
                });
            }
        }
        ExtractedUnit {
            source_file: file.to_string(),
            content_sha256: "h".to_string(),
            language: "rust".to_string(),
            tier: tier.to_string(),
            nodes,
            edges,
            hyperedges: Vec::new(),
            unresolved_calls: Vec::new(),
        }
    }

    #[test]
    fn guard_save_refuses_catastrophic_drop_and_allows_force() {
        let prev = build_graph(
            "demo",
            &[mk_unit(
                "ast",
                "src/a.rs",
                &["f1", "f2", "f3", "f4", "f5", "f6", "f7", "f8", "f9", "f10"],
                NodeKind::Function,
            )],
        );
        let shrunk = build_graph(
            "demo",
            &[mk_unit(
                "ast",
                "src/a.rs",
                &["f1", "f2", "f3"],
                NodeKind::Function,
            )],
        );

        let err = guard_save_graph(Some(&prev), &shrunk, false).unwrap_err();
        assert!(err.node_drop_pct > 40.0);
        assert!(guard_save_graph(Some(&prev), &shrunk, true).is_ok());

        // Safe save creates dated backup when allowed
        let dir = std::env::temp_dir().join(format!("atlas-shrink-test-{}", random_hex(6)));
        let backup_dir = dir.join("backups");
        let bin_path = dir.join("atlas.bin");
        let backup = safe_save_graph(
            Some(&prev),
            &shrunk,
            &bin_path,
            None,
            Some(&backup_dir),
            true,
        )
        .unwrap()
        .expect("dated backup created");
        let fname = backup.file_name().unwrap().to_string_lossy();
        assert!(fname.starts_with("atlas-backup-"));
        assert!(fname.ends_with(".bin"));

        // Creating more backups prunes older copies down to MAX_BACKUPS.
        for _ in 0..4 {
            create_dated_backup(&prev, &backup_dir).unwrap();
        }
        let remaining: Vec<_> = fs::read_dir(&backup_dir).unwrap().flatten().collect();
        assert!(
            remaining.len() <= MAX_BACKUPS,
            "expected at most {} backups after pruning, found {}",
            MAX_BACKUPS,
            remaining.len()
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn incremental_merge_preserves_semantic_tier_protected_ids_and_ast_ghosts() {
        let mut ast_u = mk_unit(
            "ast",
            "src/core.rs",
            &["alpha", "beta", "gamma", "delta"],
            NodeKind::Function,
        );
        // Attach rationale to beta -> makes beta have independent semantic evidence
        ast_u.nodes[1].rationale = Some("Critical invariant".to_string());
        let sem_u = mk_unit(
            "semantic",
            "docs/arch.md",
            &["EventBusConcept"],
            NodeKind::Concept,
        );
        let prev = build_graph("demo", &[ast_u, sem_u]);

        // New AST extract only contains alpha (simulating beta removed + unverified shrink on src/core.rs)
        let next_ast = build_graph(
            "demo",
            &[mk_unit(
                "ast",
                "src/core.rs",
                &["alpha"],
                NodeKind::Function,
            )],
        );
        let mut protected = HashSet::new();
        protected.insert("src/core.rs::gamma".to_string());

        let res = merge_graph_incremental(&prev, &next_ast, "ast", &protected);
        assert_eq!(res.preserved_semantic_nodes, 1);
        assert_eq!(res.protected_nodes_kept, 1);
        assert_eq!(res.folded_ast_ghosts, 1);
        assert!(res
            .graph
            .id_to_idx
            .contains_key("docs/arch.md::EventBusConcept"));
        assert!(res.graph.id_to_idx.contains_key("src/core.rs::gamma"));
        let beta_idx = res.graph.id_to_idx["src/core.rs::beta"] as usize;
        assert_eq!(
            res.graph.nodes[beta_idx]
                .metadata
                .get("ast_ghost")
                .map(String::as_str),
            Some("true")
        );
        // Unverified shrink on src/core.rs (4 -> 1) triggers auto-requeue!
        assert_eq!(res.requeue_files, vec!["src/core.rs".to_string()]);

        // Tier-scoped unit merge: updating "ast" never wipes "semantic" units!
        let existing = vec![
            mk_unit("ast", "src/a.rs", &["old_fn"], NodeKind::Function),
            mk_unit("semantic", "docs/arch.md", &["ArchNote"], NodeKind::Concept),
        ];
        let incoming = vec![mk_unit("ast", "src/a.rs", &["new_fn"], NodeKind::Function)];
        let mut changed = HashSet::new();
        changed.insert("src/a.rs".to_string());
        let merged_units = merge_tier_units(&existing, &incoming, "ast", Some(&changed));
        assert!(merged_units.iter().any(|u| u.tier == "semantic"));
        assert!(merged_units
            .iter()
            .any(|u| u.tier == "ast" && u.nodes[0].label == "new_fn"));

        // New "line_heuristics" tier folds ghosts and replaces legacy "ast" units cleanly.
        let mut lh_u = mk_unit(
            "line_heuristics",
            "src/core.rs",
            &["alpha", "beta", "gamma", "delta"],
            NodeKind::Function,
        );
        lh_u.nodes[1].rationale = Some("Keep rationale across heuristic rebuilds".to_string());
        let prev_lh = build_graph("demo", &[lh_u]);
        let next_lh = build_graph(
            "demo",
            &[mk_unit(
                "line_heuristics",
                "src/core.rs",
                &["alpha"],
                NodeKind::Function,
            )],
        );
        let res_lh =
            merge_graph_incremental(&prev_lh, &next_lh, "line_heuristics", &HashSet::new());
        assert_eq!(res_lh.folded_ast_ghosts, 1);
        assert!(res_lh.graph.id_to_idx.contains_key("src/core.rs::beta"));
        assert_eq!(res_lh.requeue_files, vec!["src/core.rs".to_string()]);
    }
}
