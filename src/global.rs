//! Cross-Repo Global Graph (`~/.atlas/global-graph.bin` / `.json`).
//!
//! Merges multiple repository [`AtlasGraph`] snapshots with:
//! - `<repo>::<canonical_id>` prefixing for repo-local nodes
//! - Unprefixed shared external package stubs (`NodeKind::External` / external `NodeKind::Package`)
//! - `same_type_as` cross-repo struct/interface/table drift linking
//! - `cross_repo_calls` resolution over `unresolved_calls`
//! - `global_query` with optional repository filter

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::env;
use std::path::{Path, PathBuf};

use crate::analytics::run_all_analytics;
use crate::cluster::run_clustering;
use crate::graph::{load_atlas_bin, save_atlas_bin, save_graph_json};
use crate::query::query_subgraph;
use crate::types::{AtlasEdge, AtlasGraph, AtlasNode, Confidence, Hyperedge, NodeKind};
use crate::velum::json::JsonValue;
use crate::velum::unicode::{casefold_fixpoint, nfkc_normalize, shannon_entropy, strip_invisible};

/// Default `~/.atlas/global-graph.bin` and `~/.atlas/global-graph.json` paths.
pub fn default_global_graph_paths() -> (PathBuf, PathBuf) {
    let home = env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    let base = home.join(".atlas");
    (
        base.join("global-graph.bin"),
        base.join("global-graph.json"),
    )
}

fn is_shared_external_stub(node: &AtlasNode) -> bool {
    if node.kind == NodeKind::External {
        return true;
    }
    if node.kind == NodeKind::Package
        && (node.source_file.is_empty()
            || node.canonical_id.starts_with("pkg:")
            || node.canonical_id.starts_with("ext:"))
    {
        return true;
    }
    false
}

fn global_canonical_id(repo: &str, node: &AtlasNode) -> String {
    if is_shared_external_stub(node) {
        return node.canonical_id.clone();
    }
    let prefix = format!("{repo}::");
    if node.canonical_id.starts_with(&prefix) {
        node.canonical_id.clone()
    } else {
        format!("{prefix}{}", node.canonical_id)
    }
}

fn normalize_type_key(label: &str) -> Option<String> {
    let norm = casefold_fixpoint(&nfkc_normalize(&strip_invisible(label)))
        .trim()
        .to_string();
    if norm.chars().count() < 4 || shannon_entropy(&norm) < 2.5 {
        return None;
    }
    if matches!(
        norm.as_str(),
        "config"
            | "options"
            | "error"
            | "result"
            | "state"
            | "context"
            | "client"
            | "server"
            | "handler"
            | "service"
            | "manager"
            | "model"
            | "request"
            | "response"
            | "record"
            | "entry"
            | "builder"
            | "default"
    ) {
        return None;
    }
    Some(norm)
}

fn is_drift_linkable_type(kind: &NodeKind) -> bool {
    matches!(
        kind,
        NodeKind::Struct
            | NodeKind::Class
            | NodeKind::Interface
            | NodeKind::Trait
            | NodeKind::Table
            | NodeKind::CobolCopybook
    )
}

fn is_callable_export_kind(kind: &NodeKind) -> bool {
    matches!(
        kind,
        NodeKind::Function
            | NodeKind::Method
            | NodeKind::Class
            | NodeKind::Struct
            | NodeKind::Interface
            | NodeKind::Trait
            | NodeKind::CobolProgram
            | NodeKind::Table
            | NodeKind::McpServer
    )
}

fn callee_short_name(callee: &str) -> String {
    callee
        .trim()
        .rsplit("::")
        .next()
        .unwrap_or(callee)
        .rsplit('.')
        .next()
        .unwrap_or(callee)
        .rsplit('/')
        .next()
        .unwrap_or(callee)
        .trim()
        .to_ascii_lowercase()
}

/// Merge multiple repository [`AtlasGraph`]s into a unified cross-repo global graph.
///
/// - Prefixes repo-local canonical IDs as `<repo>::<canonical_id>`.
/// - Keeps shared external package stubs unprefixed so shared dependencies merge cleanly.
/// - Links matching types across distinct repos with `same_type_as` drift edges.
/// - Resolves `unresolved_calls` against concrete symbols in other repos as `cross_repo_calls` edges.
pub fn build_global_graph(repos: &[(&str, &AtlasGraph)]) -> AtlasGraph {
    let mut sorted_repos: Vec<(&str, &AtlasGraph)> = repos.to_vec();
    sorted_repos.sort_by(|a, b| a.0.cmp(b.0));

    let mut nodes_by_canon: BTreeMap<String, AtlasNode> = BTreeMap::new();
    let mut repo_node_maps: Vec<(&str, &AtlasGraph, HashMap<u32, String>)> =
        Vec::with_capacity(sorted_repos.len());

    // 1. Merge nodes with `<repo>::` prefixing and unprefixed external stubs.
    for &(repo_name, rgraph) in &sorted_repos {
        let mut local_to_global: HashMap<u32, String> = HashMap::with_capacity(rgraph.node_count());
        for node in &rgraph.nodes {
            let gcanon = global_canonical_id(repo_name, node);
            local_to_global.insert(node.id, gcanon.clone());
            let shared_ext = is_shared_external_stub(node);

            if let Some(existing) = nodes_by_canon.get_mut(&gcanon) {
                if node.confidence > existing.confidence {
                    existing.confidence = node.confidence;
                }
                if existing.rationale.is_none() && node.rationale.is_some() {
                    existing.rationale = node.rationale.clone();
                }
                for (k, v) in &node.metadata {
                    existing
                        .metadata
                        .entry(k.clone())
                        .or_insert_with(|| v.clone());
                }
                if shared_ext {
                    let mut consumers: BTreeSet<String> = existing
                        .metadata
                        .get("repos")
                        .map(|s| {
                            s.split(',')
                                .filter(|x| !x.is_empty())
                                .map(ToString::to_string)
                                .collect()
                        })
                        .unwrap_or_default();
                    consumers.insert(repo_name.to_string());
                    existing.metadata.insert(
                        "repos".to_string(),
                        consumers.into_iter().collect::<Vec<_>>().join(","),
                    );
                }
            } else {
                let mut gnode = node.clone();
                gnode.canonical_id = gcanon.clone();
                gnode.repo = if shared_ext {
                    "external".to_string()
                } else {
                    repo_name.to_string()
                };
                gnode.community = None;
                gnode.centrality = 0.0;
                gnode.is_god_node = false;
                if shared_ext {
                    gnode
                        .metadata
                        .insert("repos".to_string(), repo_name.to_string());
                }
                nodes_by_canon.insert(gcanon, gnode);
            }
        }
        repo_node_maps.push((repo_name, rgraph, local_to_global));
    }

    let mut global = AtlasGraph::new("global");
    global.built_at_ms = 0;

    let mut canon_to_idx: HashMap<String, u32> = HashMap::with_capacity(nodes_by_canon.len());
    for (i, (canon, mut node)) in nodes_by_canon.into_iter().enumerate() {
        node.id = i as u32;
        canon_to_idx.insert(canon, i as u32);
        global.nodes.push(node);
    }

    // 2. Remap all intra-repo edges and hyperedges.
    let mut edge_map: BTreeMap<(u32, u32, String), AtlasEdge> = BTreeMap::new();
    let mut hyperedges: Vec<Hyperedge> = Vec::new();
    let mut remaining_unresolved: BTreeSet<(String, String, String)> = BTreeSet::new();

    for (repo_name, rgraph, local_to_global) in &repo_node_maps {
        for edge in &rgraph.edges {
            let (Some(src_c), Some(tgt_c)) = (
                local_to_global.get(&edge.src),
                local_to_global.get(&edge.tgt),
            ) else {
                continue;
            };
            let (Some(&ns), Some(&nt)) = (canon_to_idx.get(src_c), canon_to_idx.get(tgt_c)) else {
                continue;
            };
            let key = (ns, nt, edge.relation.clone());
            if let Some(existing) = edge_map.get_mut(&key) {
                if edge.confidence > existing.confidence {
                    existing.confidence = edge.confidence;
                }
                if edge.confidence_score > existing.confidence_score {
                    existing.confidence_score = edge.confidence_score;
                }
                if edge.weight > existing.weight {
                    existing.weight = edge.weight;
                }
                let site = if !edge.source_location.is_empty() {
                    format!("{repo_name}::{}", edge.source_location)
                } else {
                    format!("{repo_name}::{}", edge.source_file)
                };
                if !existing.also_seen.contains(&site) {
                    existing.also_seen.push(site);
                    existing.also_seen.sort();
                }
            } else {
                let mut e = edge.clone();
                e.src = ns;
                e.tgt = nt;
                edge_map.insert(key, e);
            }
        }

        for he in &rgraph.hyperedges {
            let mut members: BTreeSet<u32> = BTreeSet::new();
            for &old_id in &he.node_ids {
                if let Some(gc) = local_to_global.get(&old_id) {
                    if let Some(&gid) = canon_to_idx.get(gc) {
                        members.insert(gid);
                    }
                }
            }
            if !members.is_empty() {
                hyperedges.push(Hyperedge {
                    id: format!("{repo_name}::{}", he.id),
                    label: he.label.clone(),
                    node_ids: members.into_iter().collect(),
                    relation: he.relation.clone(),
                    confidence: he.confidence,
                });
            }
        }
    }

    // 3. `same_type_as` cross-repo struct/interface/table drift linking.
    let mut types_by_norm: BTreeMap<String, Vec<u32>> = BTreeMap::new();
    for node in &global.nodes {
        if node.repo == "external" || !is_drift_linkable_type(&node.kind) {
            continue;
        }
        if let Some(key) = normalize_type_key(&node.label) {
            types_by_norm.entry(key).or_default().push(node.id);
        }
    }

    for (_type_key, mut ids) in types_by_norm {
        if ids.len() <= 1 || ids.len() > 24 {
            continue;
        }
        ids.sort_unstable();
        for i in 0..ids.len() {
            for j in (i + 1)..ids.len() {
                let a = &global.nodes[ids[i] as usize];
                let b = &global.nodes[ids[j] as usize];
                if a.repo == b.repo {
                    continue;
                }
                let drift_detail = if a.metadata.get("fields") != b.metadata.get("fields")
                    || a.language != b.language
                    || a.kind != b.kind
                {
                    format!(
                        "cross-repo shared type with potential drift ({}:{} vs {}:{})",
                        a.repo, a.language, b.repo, b.language
                    )
                } else {
                    format!("cross-repo shared type ({} <-> {})", a.repo, b.repo)
                };
                let key = (a.id, b.id, "same_type_as".to_string());
                edge_map.entry(key).or_insert_with(|| AtlasEdge {
                    id: 0,
                    src: a.id,
                    tgt: b.id,
                    relation: "same_type_as".to_string(),
                    confidence: Confidence::Inferred,
                    confidence_score: 0.78,
                    weight: 1.0,
                    context: drift_detail,
                    source_file: a.source_file.clone(),
                    source_location: format!("{}::{}", a.repo, a.source_file),
                    also_seen: Vec::new(),
                    metadata: BTreeMap::new(),
                });
            }
        }
    }

    // 4. `cross_repo_calls` resolution over `unresolved_calls`.
    // Build symbol index across all repos: lower(label) -> Vec<u32>
    let mut symbol_index: HashMap<String, Vec<u32>> = HashMap::new();
    for node in &global.nodes {
        if node.repo == "external" || !is_callable_export_kind(&node.kind) {
            continue;
        }
        let lbl = node.label.trim().to_ascii_lowercase();
        if lbl.len() >= 3 {
            symbol_index.entry(lbl).or_default().push(node.id);
        }
    }

    for (repo_name, rgraph, _local_to_global) in &repo_node_maps {
        for (caller_local, callee_name, ctx) in &rgraph.unresolved_calls {
            let caller_canon = if caller_local.starts_with(&format!("{repo_name}::")) {
                caller_local.clone()
            } else {
                format!("{repo_name}::{caller_local}")
            };
            let Some(&caller_gid) = canon_to_idx.get(&caller_canon) else {
                remaining_unresolved.insert((caller_canon, callee_name.clone(), ctx.clone()));
                continue;
            };

            let short = callee_short_name(callee_name);
            let mut matched_targets: Vec<u32> = Vec::new();
            if short.len() >= 3 {
                if let Some(cands) = symbol_index.get(&short) {
                    for &cid in cands {
                        let target_node = &global.nodes[cid as usize];
                        if target_node.repo != *repo_name {
                            matched_targets.push(cid);
                        }
                    }
                }
            }

            // Cap fanout so ambiguous common names don't create noisy edges.
            if !matched_targets.is_empty() && matched_targets.len() <= 4 {
                matched_targets.sort_unstable();
                let conf_score = if matched_targets.len() == 1 {
                    0.85
                } else {
                    0.65
                };
                for tgt_gid in matched_targets {
                    let key = (caller_gid, tgt_gid, "cross_repo_calls".to_string());
                    edge_map.entry(key).or_insert_with(|| AtlasEdge {
                        id: 0,
                        src: caller_gid,
                        tgt: tgt_gid,
                        relation: "cross_repo_calls".to_string(),
                        confidence: Confidence::Inferred,
                        confidence_score: conf_score,
                        weight: 1.0,
                        context: if ctx.is_empty() {
                            format!("resolved cross-repo call to '{callee_name}'")
                        } else {
                            ctx.clone()
                        },
                        source_file: global.nodes[caller_gid as usize].source_file.clone(),
                        source_location: format!(
                            "{repo_name}::{}",
                            global.nodes[caller_gid as usize].source_file
                        ),
                        also_seen: Vec::new(),
                        metadata: BTreeMap::new(),
                    });
                }
            } else {
                remaining_unresolved.insert((caller_canon, callee_name.clone(), ctx.clone()));
            }
        }
    }

    global.edges = edge_map.into_values().collect();
    global.edges.sort_by(|a, b| {
        a.src
            .cmp(&b.src)
            .then_with(|| a.tgt.cmp(&b.tgt))
            .then_with(|| a.relation.cmp(&b.relation))
            .then_with(|| a.source_file.cmp(&b.source_file))
            .then_with(|| a.source_location.cmp(&b.source_location))
    });
    for (i, e) in global.edges.iter_mut().enumerate() {
        e.id = i as u32;
    }

    hyperedges.sort_by(|a, b| a.id.cmp(&b.id));
    global.hyperedges = hyperedges;
    global.unresolved_calls = remaining_unresolved.into_iter().collect();
    global.rebuild_csr();
    run_clustering(&mut global, None, false);
    run_all_analytics(&mut global);
    global
}

/// Atomically persist the global graph in binary format (and optional canonical JSON).
pub fn save_global_graph(
    graph: &AtlasGraph,
    bin_path: &Path,
    json_path: Option<&Path>,
) -> Result<(), String> {
    save_atlas_bin(graph, bin_path)?;
    if let Some(jp) = json_path {
        save_graph_json(graph, jp)?;
    }
    Ok(())
}

/// Load a previously saved cross-repo global graph from binary format.
pub fn load_global_graph(bin_path: &Path) -> Result<AtlasGraph, String> {
    load_atlas_bin(bin_path)
}

/// Query across the cross-repo global graph with optional `repo_filter` and result `limit`.
pub fn global_query(
    global_graph: &AtlasGraph,
    query: &str,
    repo_filter: Option<&str>,
    limit: usize,
) -> JsonValue {
    let cap = limit.max(1);
    let sub = query_subgraph(global_graph, query, cap.saturating_mul(3).max(20), 0, true);

    let mut matched_ids: Vec<u32> = Vec::new();
    for &nid in &sub.node_ids {
        let Some(nd) = global_graph.nodes.get(nid as usize) else {
            continue;
        };
        if let Some(rf) = repo_filter {
            if !rf.is_empty() && nd.repo != rf && nd.repo != "external" {
                continue;
            }
        }
        matched_ids.push(nid);
        if matched_ids.len() >= cap {
            break;
        }
    }

    let matched_set: BTreeSet<u32> = matched_ids.iter().copied().collect();
    let mut repos_hit: BTreeSet<String> = BTreeSet::new();
    let mut nodes_json = Vec::with_capacity(matched_ids.len());

    for &nid in &matched_ids {
        let nd = &global_graph.nodes[nid as usize];
        repos_hit.insert(nd.repo.clone());
        nodes_json.push(JsonValue::object(vec![
            ("canonical_id", JsonValue::Str(nd.canonical_id.clone())),
            ("centrality", JsonValue::Float(nd.centrality)),
            ("is_god_node", JsonValue::Bool(nd.is_god_node)),
            ("kind", JsonValue::Str(nd.kind.as_str().into())),
            ("label", JsonValue::Str(nd.label.clone())),
            ("language", JsonValue::Str(nd.language.clone())),
            ("repo", JsonValue::Str(nd.repo.clone())),
            ("source_file", JsonValue::Str(nd.source_file.clone())),
        ]));
    }

    // Collect cross-repo edges touching any matched node.
    let mut cross_edges_json = Vec::new();
    let mut seen_edges: BTreeSet<u32> = BTreeSet::new();
    for &nid in &matched_ids {
        for &eid in global_graph
            .out_edge_ids(nid)
            .iter()
            .chain(global_graph.in_edge_ids(nid).iter())
        {
            if !seen_edges.insert(eid) {
                continue;
            }
            let Some(edge) = global_graph.edges.get(eid as usize) else {
                continue;
            };
            let Some(src) = global_graph.nodes.get(edge.src as usize) else {
                continue;
            };
            let Some(tgt) = global_graph.nodes.get(edge.tgt as usize) else {
                continue;
            };
            let is_cross = src.repo != tgt.repo
                || matches!(edge.relation.as_str(), "same_type_as" | "cross_repo_calls");
            let both_in_set = matched_set.contains(&edge.src) && matched_set.contains(&edge.tgt);
            if is_cross || both_in_set {
                cross_edges_json.push(JsonValue::object(vec![
                    (
                        "confidence",
                        JsonValue::Str(edge.confidence.as_str().into()),
                    ),
                    ("context", JsonValue::Str(edge.context.clone())),
                    ("relation", JsonValue::Str(edge.relation.clone())),
                    ("source", JsonValue::Str(src.canonical_id.clone())),
                    ("source_repo", JsonValue::Str(src.repo.clone())),
                    ("target", JsonValue::Str(tgt.canonical_id.clone())),
                    ("target_repo", JsonValue::Str(tgt.repo.clone())),
                ]));
            }
        }
    }

    JsonValue::object(vec![
        ("edges", JsonValue::Array(cross_edges_json)),
        ("node_count", JsonValue::Int(nodes_json.len() as i64)),
        ("nodes", JsonValue::Array(nodes_json)),
        ("query", JsonValue::Str(query.to_string())),
        (
            "repo_filter",
            match repo_filter {
                Some(r) => JsonValue::Str(r.to_string()),
                None => JsonValue::Null,
            },
        ),
        (
            "repos_hit",
            JsonValue::Array(repos_hit.into_iter().map(JsonValue::Str).collect()),
        ),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph::build_graph;
    use crate::types::{ExtractedUnit, RawEdge, RawNode};

    #[test]
    fn global_graph_merges_repos_shares_external_stubs_links_drift_and_cross_repo_calls() {
        let repo_a = build_graph(
            "auth-svc",
            &[ExtractedUnit {
                source_file: "src/auth.rs".to_string(),
                content_sha256: "a".to_string(),
                language: "rust".to_string(),
                tier: "ast".to_string(),
                nodes: vec![
                    RawNode {
                        canonical_id: "src/auth.rs::CustomerInvoice".to_string(),
                        label: "CustomerInvoice".to_string(),
                        kind: NodeKind::Struct,
                        language: "rust".to_string(),
                        source_file: "src/auth.rs".to_string(),
                        source_line: 10,
                        confidence: Confidence::Extracted,
                        rationale: None,
                        metadata: BTreeMap::from([("fields".to_string(), "id,amount".to_string())]),
                    },
                    RawNode {
                        canonical_id: "src/auth.rs::verify_session".to_string(),
                        label: "verify_session".to_string(),
                        kind: NodeKind::Function,
                        language: "rust".to_string(),
                        source_file: "src/auth.rs".to_string(),
                        source_line: 25,
                        confidence: Confidence::Extracted,
                        rationale: None,
                        metadata: BTreeMap::new(),
                    },
                    RawNode {
                        canonical_id: "pkg:serde".to_string(),
                        label: "serde".to_string(),
                        kind: NodeKind::Package,
                        language: "external".to_string(),
                        source_file: String::new(),
                        source_line: 0,
                        confidence: Confidence::Extracted,
                        rationale: None,
                        metadata: BTreeMap::new(),
                    },
                ],
                edges: vec![RawEdge {
                    src_canonical: "src/auth.rs::verify_session".to_string(),
                    tgt_canonical: "pkg:serde".to_string(),
                    relation: "depends_on".to_string(),
                    confidence: Confidence::Extracted,
                    confidence_score: 1.0,
                    weight: 1.0,
                    context: String::new(),
                    source_file: "src/auth.rs".to_string(),
                    source_location: "src/auth.rs:1".to_string(),
                    metadata: BTreeMap::new(),
                }],
                hyperedges: Vec::new(),
                unresolved_calls: vec![(
                    "src/auth.rs::verify_session".to_string(),
                    "charge_customer_account".to_string(),
                    "rpc call".to_string(),
                )],
            }],
        );

        let repo_b = build_graph(
            "billing-svc",
            &[ExtractedUnit {
                source_file: "src/billing.ts".to_string(),
                content_sha256: "b".to_string(),
                language: "typescript".to_string(),
                tier: "ast".to_string(),
                nodes: vec![
                    RawNode {
                        canonical_id: "src/billing.ts::CustomerInvoice".to_string(),
                        label: "CustomerInvoice".to_string(),
                        kind: NodeKind::Interface,
                        language: "typescript".to_string(),
                        source_file: "src/billing.ts".to_string(),
                        source_line: 5,
                        confidence: Confidence::Extracted,
                        rationale: None,
                        metadata: BTreeMap::from([(
                            "fields".to_string(),
                            "id,amount,currency".to_string(),
                        )]),
                    },
                    RawNode {
                        canonical_id: "src/billing.ts::charge_customer_account".to_string(),
                        label: "charge_customer_account".to_string(),
                        kind: NodeKind::Function,
                        language: "typescript".to_string(),
                        source_file: "src/billing.ts".to_string(),
                        source_line: 20,
                        confidence: Confidence::Extracted,
                        rationale: None,
                        metadata: BTreeMap::new(),
                    },
                    RawNode {
                        canonical_id: "pkg:serde".to_string(),
                        label: "serde".to_string(),
                        kind: NodeKind::Package,
                        language: "external".to_string(),
                        source_file: String::new(),
                        source_line: 0,
                        confidence: Confidence::Extracted,
                        rationale: None,
                        metadata: BTreeMap::new(),
                    },
                ],
                edges: vec![RawEdge {
                    src_canonical: "src/billing.ts::charge_customer_account".to_string(),
                    tgt_canonical: "pkg:serde".to_string(),
                    relation: "depends_on".to_string(),
                    confidence: Confidence::Extracted,
                    confidence_score: 1.0,
                    weight: 1.0,
                    context: String::new(),
                    source_file: "src/billing.ts".to_string(),
                    source_location: "src/billing.ts:1".to_string(),
                    metadata: BTreeMap::new(),
                }],
                hyperedges: Vec::new(),
                unresolved_calls: Vec::new(),
            }],
        );

        let global = build_global_graph(&[("auth-svc", &repo_a), ("billing-svc", &repo_b)]);

        // Shared external stub stayed unprefixed and unified!
        assert!(global.id_to_idx.contains_key("pkg:serde"));
        assert!(!global.id_to_idx.contains_key("auth-svc::pkg:serde"));
        assert!(global
            .id_to_idx
            .contains_key("auth-svc::src/auth.rs::CustomerInvoice"));
        assert!(global
            .id_to_idx
            .contains_key("billing-svc::src/billing.ts::CustomerInvoice"));

        // Both same_type_as and cross_repo_calls were emitted!
        assert!(global.edges.iter().any(|e| e.relation == "same_type_as"));
        assert!(global
            .edges
            .iter()
            .any(|e| e.relation == "cross_repo_calls"));

        let q = global_query(&global, "CustomerInvoice", Some("auth-svc"), 10);
        assert!(q.get("node_count").and_then(JsonValue::as_u64).unwrap() >= 1);
        let edges = q.get("edges").and_then(JsonValue::as_array).unwrap();
        assert!(edges
            .iter()
            .any(|e| e.get("relation").and_then(JsonValue::as_str) == Some("same_type_as")));
    }
}
