//! Cross-modal & cross-repo blast radius (`cross_impact`) and local Git `diff_impact`
//! with God-Node growth auditing (`diff_audit`).

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::path::Path;
use std::time::Duration;

use crate::types::{AtlasEdge, AtlasGraph, AtlasNode, DiffImpactReport, NodeKind};
use crate::velum::json::JsonValue;
use crate::velum::os_tools::run_with_deadline;

fn is_override_relation(rel: &str) -> bool {
    matches!(
        rel,
        "implements" | "dispatches_to" | "inherits" | "scip_impl" | "overrides"
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ModalBucket {
    Code,
    Cobol,
    Sql,
    Terraform,
    MarkdownAdr,
    WorkflowMcp,
    External,
}

fn modal_bucket(kind: &NodeKind) -> ModalBucket {
    match kind {
        NodeKind::CobolProgram | NodeKind::CobolParagraph | NodeKind::CobolCopybook => {
            ModalBucket::Cobol
        }
        NodeKind::Table
        | NodeKind::View
        | NodeKind::Trigger
        | NodeKind::Index
        | NodeKind::Query => ModalBucket::Sql,
        NodeKind::Resource | NodeKind::DataSource => ModalBucket::Terraform,
        NodeKind::Heading | NodeKind::Document | NodeKind::Rationale | NodeKind::Adr => {
            ModalBucket::MarkdownAdr
        }
        NodeKind::Workflow | NodeKind::McpServer => ModalBucket::WorkflowMcp,
        NodeKind::External | NodeKind::Package => ModalBucket::External,
        _ => ModalBucket::Code,
    }
}

fn is_cross_modal_edge(src: &AtlasNode, tgt: &AtlasNode) -> bool {
    let a = modal_bucket(&src.kind);
    let b = modal_bucket(&tgt.kind);
    a != b && a != ModalBucket::External && b != ModalBucket::External
}

fn is_cross_repo_edge(src: &AtlasNode, tgt: &AtlasNode, edge: &AtlasEdge) -> bool {
    (!src.repo.is_empty() && !tgt.repo.is_empty() && src.repo != tgt.repo)
        || matches!(edge.relation.as_str(), "cross_repo_calls" | "same_type_as")
}

fn normalize_rel_path(path: &str) -> String {
    path.trim()
        .replace('\\', "/")
        .trim_start_matches("./")
        .trim_start_matches('/')
        .to_string()
}

fn resolve_target_nodes(graph: &AtlasGraph, targets: &[String]) -> Vec<u32> {
    let mut matched: BTreeSet<u32> = BTreeSet::new();
    for raw in targets {
        let t = raw.trim();
        if t.is_empty() {
            continue;
        }
        if let Some(&id) = graph.id_to_idx.get(t) {
            matched.insert(id);
            continue;
        }
        let tl = t.to_ascii_lowercase();
        let tnorm = normalize_rel_path(t);
        for node in &graph.nodes {
            if node.canonical_id.to_ascii_lowercase() == tl
                || node.label.to_ascii_lowercase() == tl
                || (!node.source_file.is_empty() && normalize_rel_path(&node.source_file) == tnorm)
            {
                matched.insert(node.id);
            }
        }
    }
    matched.into_iter().collect()
}

/// Compute cross-modal (code <-> SQL <-> Terraform <-> Markdown/ADR <-> COBOL) and cross-repo
/// blast radius with bidirectional method-override propagation (`implements`/`dispatches_to`/`inherits`).
pub fn cross_impact(graph: &AtlasGraph, target_nodes: &[String], max_hops: usize) -> JsonValue {
    let seeds = resolve_target_nodes(graph, target_nodes);
    let mut visited_hop: HashMap<u32, usize> = HashMap::new();
    let mut queue: VecDeque<(u32, usize)> = VecDeque::new();

    for &sid in &seeds {
        visited_hop.insert(sid, 0);
        queue.push_back((sid, 0));
    }

    let mut cross_modal_links: BTreeSet<(String, String, String)> = BTreeSet::new();
    let mut cross_repo_links: BTreeSet<(String, String, String)> = BTreeSet::new();
    let mut override_propagations: BTreeSet<(String, String, String)> = BTreeSet::new();

    while let Some((u, hop)) = queue.pop_front() {
        let src_node = &graph.nodes[u as usize];

        // Inspect all incident edges for cross-modal, cross-repo, and override/dependent propagation.
        for &eid in graph.in_edge_ids(u) {
            let Some(edge) = graph.edges.get(eid as usize) else {
                continue;
            };
            let Some(caller) = graph.nodes.get(edge.src as usize) else {
                continue;
            };
            if is_cross_modal_edge(caller, src_node) {
                cross_modal_links.insert((
                    caller.canonical_id.clone(),
                    edge.relation.clone(),
                    src_node.canonical_id.clone(),
                ));
            }
            if is_cross_repo_edge(caller, src_node, edge) {
                cross_repo_links.insert((
                    caller.canonical_id.clone(),
                    edge.relation.clone(),
                    src_node.canonical_id.clone(),
                ));
            }
            if is_override_relation(&edge.relation) {
                override_propagations.insert((
                    caller.canonical_id.clone(),
                    edge.relation.clone(),
                    src_node.canonical_id.clone(),
                ));
            }
            if hop < max_hops && !visited_hop.contains_key(&edge.src) {
                visited_hop.insert(edge.src, hop + 1);
                queue.push_back((edge.src, hop + 1));
            }
        }

        for &eid in graph.out_edge_ids(u) {
            let Some(edge) = graph.edges.get(eid as usize) else {
                continue;
            };
            let Some(callee) = graph.nodes.get(edge.tgt as usize) else {
                continue;
            };
            let cm = is_cross_modal_edge(src_node, callee);
            let cr = is_cross_repo_edge(src_node, callee, edge);
            let ov = is_override_relation(&edge.relation);

            if cm {
                cross_modal_links.insert((
                    src_node.canonical_id.clone(),
                    edge.relation.clone(),
                    callee.canonical_id.clone(),
                ));
            }
            if cr {
                cross_repo_links.insert((
                    src_node.canonical_id.clone(),
                    edge.relation.clone(),
                    callee.canonical_id.clone(),
                ));
            }
            if ov {
                override_propagations.insert((
                    src_node.canonical_id.clone(),
                    edge.relation.clone(),
                    callee.canonical_id.clone(),
                ));
            }

            // Propagate forward across method overrides, cross-modal dependencies, and cross-repo calls.
            if hop < max_hops && (ov || cm || cr) && !visited_hop.contains_key(&edge.tgt) {
                visited_hop.insert(edge.tgt, hop + 1);
                queue.push_back((edge.tgt, hop + 1));
            }
        }
    }

    let mut affected: Vec<(u32, usize)> = visited_hop.into_iter().collect();
    affected.sort_by(|a, b| {
        a.1.cmp(&b.1).then_with(|| {
            graph.nodes[a.0 as usize]
                .canonical_id
                .cmp(&graph.nodes[b.0 as usize].canonical_id)
        })
    });

    let mut comm_ids: BTreeSet<u32> = BTreeSet::new();
    let mut touched_gods: BTreeSet<String> = BTreeSet::new();
    let mut modalities_hit: BTreeSet<&'static str> = BTreeSet::new();

    for &(nid, _) in &affected {
        let nd = &graph.nodes[nid as usize];
        if let Some(cid) = nd.community {
            comm_ids.insert(cid);
        }
        if nd.is_god_node {
            touched_gods.insert(nd.canonical_id.clone());
        }
        modalities_hit.insert(nd.kind.as_str());
    }

    let affected_nodes_json = JsonValue::Array(
        affected
            .iter()
            .map(|&(nid, hop)| {
                let nd = &graph.nodes[nid as usize];
                JsonValue::object(vec![
                    ("canonical_id", JsonValue::Str(nd.canonical_id.clone())),
                    ("hop", JsonValue::Int(hop as i64)),
                    ("is_god_node", JsonValue::Bool(nd.is_god_node)),
                    ("kind", JsonValue::Str(nd.kind.as_str().into())),
                    ("label", JsonValue::Str(nd.label.clone())),
                    ("repo", JsonValue::Str(nd.repo.clone())),
                    ("source_file", JsonValue::Str(nd.source_file.clone())),
                ])
            })
            .collect(),
    );

    let comm_label_map: BTreeMap<u32, &str> = graph
        .communities
        .iter()
        .map(|c| (c.id, c.label.as_str()))
        .collect();
    let affected_comms_json = JsonValue::Array(
        comm_ids
            .iter()
            .map(|&cid| {
                let lbl = comm_label_map.get(&cid).copied().unwrap_or("Unknown");
                JsonValue::object(vec![
                    ("id", JsonValue::Int(cid as i64)),
                    ("label", JsonValue::Str(lbl.to_string())),
                ])
            })
            .collect(),
    );

    let triples_to_json = |set: &BTreeSet<(String, String, String)>| -> JsonValue {
        JsonValue::Array(
            set.iter()
                .map(|(a, r, b)| {
                    JsonValue::object(vec![
                        ("relation", JsonValue::Str(r.clone())),
                        ("source", JsonValue::Str(a.clone())),
                        ("target", JsonValue::Str(b.clone())),
                    ])
                })
                .collect(),
        )
    };

    JsonValue::object(vec![
        ("affected_communities", affected_comms_json),
        ("affected_count", JsonValue::Int(affected.len() as i64)),
        ("affected_nodes", affected_nodes_json),
        ("cross_modal_links", triples_to_json(&cross_modal_links)),
        ("cross_repo_links", triples_to_json(&cross_repo_links)),
        ("max_hops", JsonValue::Int(max_hops as i64)),
        (
            "method_override_propagations",
            triples_to_json(&override_propagations),
        ),
        (
            "modalities_hit",
            JsonValue::Array(
                modalities_hit
                    .into_iter()
                    .map(|s| JsonValue::Str(s.to_string()))
                    .collect(),
            ),
        ),
        (
            "resolved_targets",
            JsonValue::Array(
                seeds
                    .iter()
                    .map(|&id| JsonValue::Str(graph.nodes[id as usize].canonical_id.clone()))
                    .collect(),
            ),
        ),
        (
            "touched_god_nodes",
            JsonValue::Array(touched_gods.into_iter().map(JsonValue::Str).collect()),
        ),
    ])
}

/// Compute local diff impact & God-Node growth audit from an explicit list of changed files.
pub fn diff_impact_for_files(
    graph: &AtlasGraph,
    base_ref: &str,
    head_ref: &str,
    changed_files: &[String],
    prev_graph: Option<&AtlasGraph>,
) -> DiffImpactReport {
    let norm_changed: Vec<String> = {
        let mut set: BTreeSet<String> = BTreeSet::new();
        for f in changed_files {
            let n = normalize_rel_path(f);
            if !n.is_empty() {
                set.insert(n);
            }
        }
        set.into_iter().collect()
    };
    let changed_set: BTreeSet<&str> = norm_changed.iter().map(String::as_str).collect();

    // 1. Directly changed nodes in those files.
    let mut direct_nodes: BTreeSet<u32> = BTreeSet::new();
    for node in &graph.nodes {
        if node.source_file.is_empty() {
            continue;
        }
        let nf = normalize_rel_path(&node.source_file);
        if changed_set.contains(nf.as_str()) {
            direct_nodes.insert(node.id);
        }
    }

    // 2. Include 1-hop dependents and bidirectional method-override propagations.
    let mut affected_ids: BTreeSet<u32> = direct_nodes.clone();
    let mut cross_modal_set: BTreeSet<(String, String, String)> = BTreeSet::new();
    let mut cross_repo_set: BTreeSet<(String, String, String)> = BTreeSet::new();

    for &uid in &direct_nodes {
        let u_node = &graph.nodes[uid as usize];
        for &eid in graph.in_edge_ids(uid) {
            if let Some(edge) = graph.edges.get(eid as usize) {
                if let Some(src) = graph.nodes.get(edge.src as usize) {
                    affected_ids.insert(edge.src);
                    if is_cross_modal_edge(src, u_node) {
                        cross_modal_set.insert((
                            src.canonical_id.clone(),
                            edge.relation.clone(),
                            u_node.canonical_id.clone(),
                        ));
                    }
                    if is_cross_repo_edge(src, u_node, edge) {
                        cross_repo_set.insert((
                            src.canonical_id.clone(),
                            edge.relation.clone(),
                            u_node.canonical_id.clone(),
                        ));
                    }
                }
            }
        }
        for &eid in graph.out_edge_ids(uid) {
            if let Some(edge) = graph.edges.get(eid as usize) {
                if let Some(tgt) = graph.nodes.get(edge.tgt as usize) {
                    if is_override_relation(&edge.relation) {
                        affected_ids.insert(edge.tgt);
                    }
                    if is_cross_modal_edge(u_node, tgt) {
                        cross_modal_set.insert((
                            u_node.canonical_id.clone(),
                            edge.relation.clone(),
                            tgt.canonical_id.clone(),
                        ));
                    }
                    if is_cross_repo_edge(u_node, tgt, edge) {
                        cross_repo_set.insert((
                            u_node.canonical_id.clone(),
                            edge.relation.clone(),
                            tgt.canonical_id.clone(),
                        ));
                    }
                }
            }
        }
    }

    let comm_label_map: BTreeMap<u32, String> = graph
        .communities
        .iter()
        .map(|c| (c.id, c.label.clone()))
        .collect();
    let mut affected_comm_ids: BTreeSet<u32> = BTreeSet::new();
    let mut touched_god_nodes: BTreeSet<String> = BTreeSet::new();
    let mut affected_nodes: Vec<String> = Vec::with_capacity(affected_ids.len());

    // Threshold for flagging a newly-growing hub even before full centrality recalculation.
    let avg_deg = (2 * graph.edge_count()) / graph.node_count().max(1);
    let growth_threshold = (avg_deg * 2).max(6);

    let mut growing_god_nodes: Vec<(String, usize, usize)> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    for &nid in &affected_ids {
        let node = &graph.nodes[nid as usize];
        affected_nodes.push(node.canonical_id.clone());
        if let Some(cid) = node.community {
            affected_comm_ids.insert(cid);
        }
        if node.is_god_node {
            touched_god_nodes.insert(node.canonical_id.clone());
        }

        // God-Node growth audit (`diff_audit`): compare degree against prev_graph or newly crossed threshold!
        let deg_after = graph.degree(nid);
        if let Some(prev) = prev_graph {
            let (deg_before, was_god) = match prev.id_to_idx.get(&node.canonical_id) {
                Some(&pid) => (prev.degree(pid), prev.nodes[pid as usize].is_god_node),
                None => (0, false),
            };
            let grew = deg_after > deg_before;
            let newly_god = !was_god && node.is_god_node;
            let crossed_threshold = deg_before < growth_threshold && deg_after >= growth_threshold;
            if (grew && (node.is_god_node || was_god || crossed_threshold)) || newly_god {
                growing_god_nodes.push((node.canonical_id.clone(), deg_before, deg_after));
            }
        } else if direct_nodes.contains(&nid) && node.is_god_node && deg_after >= growth_threshold {
            // Without prev_graph, check metadata["prev_degree"] if present, else flag high-degree touched God Node.
            if let Some(prev_deg) = node
                .metadata
                .get("prev_degree")
                .and_then(|s| s.parse::<usize>().ok())
            {
                if deg_after > prev_deg {
                    growing_god_nodes.push((node.canonical_id.clone(), prev_deg, deg_after));
                }
            } else {
                warnings.push(format!(
                    "high-degree God Node `{}` (degree {deg_after}) modified in diff; provide previous graph snapshot to measure exact growth",
                    node.canonical_id
                ));
            }
        }
    }

    affected_nodes.sort();
    growing_god_nodes.sort_by(|a, b| {
        (b.2.saturating_sub(b.1))
            .cmp(&(a.2.saturating_sub(a.1)))
            .then_with(|| a.0.cmp(&b.0))
    });

    let affected_communities: Vec<(u32, String)> = affected_comm_ids
        .into_iter()
        .map(|cid| {
            let lbl = comm_label_map
                .get(&cid)
                .cloned()
                .unwrap_or_else(|| format!("Subsystem-{cid}"));
            (cid, lbl)
        })
        .collect();

    if !growing_god_nodes.is_empty() {
        for (cid, before, after) in &growing_god_nodes {
            warnings.push(format!(
                "growing God Node `{cid}`: degree increased {before} -> {after} (+{})",
                after.saturating_sub(*before)
            ));
        }
    }
    if affected_communities.len() >= 3 {
        warnings.push(format!(
            "diff spans {} Leiden communities; review cross-subsystem coupling",
            affected_communities.len()
        ));
    }
    if !cross_modal_set.is_empty() {
        warnings.push(format!(
            "diff touches {} cross-modal link(s) (SQL/Terraform/ADR/COBOL)",
            cross_modal_set.len()
        ));
    }

    DiffImpactReport {
        base_ref: base_ref.to_string(),
        head_ref: head_ref.to_string(),
        changed_files: norm_changed,
        affected_nodes,
        affected_communities,
        touched_god_nodes: touched_god_nodes.into_iter().collect(),
        growing_god_nodes,
        cross_modal_links: cross_modal_set.into_iter().collect(),
        cross_repo_links: cross_repo_set.into_iter().collect(),
        warnings,
    }
}

/// Run local `git diff --name-only <base>...<head>` (100% local, works on unpushed repos)
/// and compute full subsystem, cross-modal, and God-Node growth audit.
pub fn diff_impact(
    graph: &AtlasGraph,
    repo_root: &Path,
    base_ref: &str,
    head_ref: &str,
    prev_graph: Option<&AtlasGraph>,
) -> Result<DiffImpactReport, String> {
    let root_str = repo_root
        .to_str()
        .ok_or_else(|| "repo_root path is not valid UTF-8".to_string())?;
    let range = format!("{base_ref}...{head_ref}");

    let out = run_with_deadline(
        "git",
        &["-C", root_str, "diff", "--name-only", &range],
        None,
        Duration::from_secs(15),
        4 * 1024 * 1024,
        &[],
    )
    .map_err(|e| format!("failed to run git diff: {e}"))?;

    let stdout_bytes = if out.exit_code == 0 && !out.timed_out {
        out.stdout
    } else {
        // Fallback to two-ref diff (works when refs don't share a merge-base or comparing against working tree).
        let fallback = run_with_deadline(
            "git",
            &["-C", root_str, "diff", "--name-only", base_ref, head_ref],
            None,
            Duration::from_secs(15),
            4 * 1024 * 1024,
            &[],
        )
        .map_err(|e| format!("failed to run fallback git diff: {e}"))?;
        if fallback.exit_code != 0 || fallback.timed_out {
            let stderr = String::from_utf8_lossy(&fallback.stderr);
            return Err(format!(
                "git diff failed for {base_ref}..{head_ref}: {}",
                stderr.trim()
            ));
        }
        fallback.stdout
    };

    let text = String::from_utf8_lossy(&stdout_bytes);
    let changed_files: Vec<String> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(ToString::to_string)
        .collect();

    Ok(diff_impact_for_files(
        graph,
        base_ref,
        head_ref,
        &changed_files,
        prev_graph,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analytics::run_all_analytics;
    use crate::cluster::run_clustering;
    use crate::graph::build_graph;
    use crate::types::{Confidence, ExtractedUnit, RawEdge, RawNode};

    fn mk_node(id: &str, label: &str, kind: NodeKind, file: &str) -> RawNode {
        RawNode {
            canonical_id: id.to_string(),
            label: label.to_string(),
            kind,
            language: "rust".to_string(),
            source_file: file.to_string(),
            source_line: 1,
            confidence: Confidence::Extracted,
            rationale: None,
            metadata: BTreeMap::new(),
        }
    }

    fn mk_edge(src: &str, tgt: &str, rel: &str) -> RawEdge {
        RawEdge {
            src_canonical: src.to_string(),
            tgt_canonical: tgt.to_string(),
            relation: rel.to_string(),
            confidence: Confidence::Extracted,
            confidence_score: 1.0,
            weight: 1.0,
            context: String::new(),
            source_file: "src/lib.rs".to_string(),
            source_location: "src/lib.rs:1".to_string(),
            metadata: BTreeMap::new(),
        }
    }

    #[test]
    fn cross_impact_propagates_overrides_and_cross_modal_links() {
        let nodes = vec![
            mk_node(
                "trait::PaymentGateway",
                "PaymentGateway",
                NodeKind::Trait,
                "src/pay.rs",
            ),
            mk_node(
                "struct::StripeGateway",
                "StripeGateway",
                NodeKind::Struct,
                "src/stripe.rs",
            ),
            mk_node(
                "sql::payments",
                "payments",
                NodeKind::Table,
                "sql/schema.sql",
            ),
            mk_node(
                "tf::aws_rds_pay",
                "aws_rds_pay",
                NodeKind::Resource,
                "infra/db.tf",
            ),
            mk_node(
                "fn::checkout",
                "checkout",
                NodeKind::Function,
                "src/checkout.rs",
            ),
        ];
        let edges = vec![
            mk_edge(
                "struct::StripeGateway",
                "trait::PaymentGateway",
                "implements",
            ),
            mk_edge("struct::StripeGateway", "sql::payments", "writes_to"),
            mk_edge("sql::payments", "tf::aws_rds_pay", "hosted_on"),
            mk_edge("fn::checkout", "trait::PaymentGateway", "calls"),
        ];
        let g = build_graph(
            "shop",
            &[ExtractedUnit {
                source_file: "src/lib.rs".to_string(),
                content_sha256: "i".to_string(),
                language: "rust".to_string(),
                tier: "ast".to_string(),
                nodes,
                edges,
                hyperedges: Vec::new(),
                unresolved_calls: Vec::new(),
            }],
        );

        let impact = cross_impact(&g, &["trait::PaymentGateway".to_string()], 3);
        let overrides = impact
            .get("method_override_propagations")
            .and_then(JsonValue::as_array)
            .unwrap();
        assert_eq!(overrides.len(), 1);
        let cm = impact
            .get("cross_modal_links")
            .and_then(JsonValue::as_array)
            .unwrap();
        assert!(!cm.is_empty());
        let affected_count = impact
            .get("affected_count")
            .and_then(JsonValue::as_u64)
            .unwrap();
        assert_eq!(affected_count, 5);
    }

    #[test]
    fn diff_impact_detects_growing_god_node_and_cross_modal_links() {
        let prev_nodes = vec![
            mk_node(
                "src/hub.rs::Router",
                "Router",
                NodeKind::Struct,
                "src/hub.rs",
            ),
            mk_node("src/a.rs::a", "a", NodeKind::Function, "src/a.rs"),
            mk_node("src/b.rs::b", "b", NodeKind::Function, "src/b.rs"),
            mk_node("sql::users", "users", NodeKind::Table, "sql/users.sql"),
        ];
        let prev_edges = vec![
            mk_edge("src/a.rs::a", "src/hub.rs::Router", "calls"),
            mk_edge("src/b.rs::b", "src/hub.rs::Router", "calls"),
            mk_edge("src/hub.rs::Router", "sql::users", "reads_from"),
        ];
        let mut prev = build_graph(
            "svc",
            &[ExtractedUnit {
                source_file: "src/hub.rs".to_string(),
                content_sha256: "1".to_string(),
                language: "rust".to_string(),
                tier: "ast".to_string(),
                nodes: prev_nodes.clone(),
                edges: prev_edges.clone(),
                hyperedges: Vec::new(),
                unresolved_calls: Vec::new(),
            }],
        );
        run_clustering(&mut prev, None, false);
        run_all_analytics(&mut prev);

        let mut next_nodes = prev_nodes;
        let mut next_edges = prev_edges;
        for i in 0..4 {
            let id = format!("src/c{i}.rs::c{i}");
            next_nodes.push(mk_node(
                &id,
                &format!("c{i}"),
                NodeKind::Function,
                &format!("src/c{i}.rs"),
            ));
            next_edges.push(mk_edge(&id, "src/hub.rs::Router", "calls"));
        }
        let mut next = build_graph(
            "svc",
            &[ExtractedUnit {
                source_file: "src/hub.rs".to_string(),
                content_sha256: "2".to_string(),
                language: "rust".to_string(),
                tier: "ast".to_string(),
                nodes: next_nodes,
                edges: next_edges,
                hyperedges: Vec::new(),
                unresolved_calls: Vec::new(),
            }],
        );
        run_clustering(&mut next, Some(&prev.communities), false);
        run_all_analytics(&mut next);

        let report = diff_impact_for_files(
            &next,
            "HEAD~1",
            "HEAD",
            &["src/hub.rs".to_string()],
            Some(&prev),
        );
        assert!(report
            .touched_god_nodes
            .contains(&"src/hub.rs::Router".to_string()));
        assert!(report
            .growing_god_nodes
            .iter()
            .any(|(id, before, after)| id == "src/hub.rs::Router" && *after > *before));
        assert!(!report.cross_modal_links.is_empty());
        let json = report.to_json();
        assert_eq!(
            json.get("base_ref").and_then(JsonValue::as_str),
            Some("HEAD~1")
        );
    }

    #[test]
    fn local_git_diff_impact_works_on_unpushed_repo() {
        use crate::velum::crypto::random_hex;
        use std::fs;

        let dir = std::env::temp_dir().join(format!("atlas-git-diff-test-{}", random_hex(6)));
        fs::create_dir_all(dir.join("src")).unwrap();
        let dstr = dir.to_str().unwrap();

        let git_ok = |args: &[&str]| {
            let out = run_with_deadline("git", args, None, Duration::from_secs(10), 65536, &[])
                .expect("git spawn");
            assert_eq!(
                out.exit_code,
                0,
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };

        git_ok(&["-C", dstr, "init"]);
        git_ok(&["-C", dstr, "config", "user.email", "atlas@example.com"]);
        git_ok(&["-C", dstr, "config", "user.name", "Atlas Test"]);
        fs::write(dir.join("src/auth.rs"), "pub fn verify() {}\n").unwrap();
        git_ok(&["-C", dstr, "add", "."]);
        git_ok(&["-C", dstr, "commit", "-m", "initial"]);

        fs::write(
            dir.join("src/auth.rs"),
            "pub fn verify() { /* updated */ }\n",
        )
        .unwrap();
        git_ok(&["-C", dstr, "add", "."]);
        git_ok(&["-C", dstr, "commit", "-m", "update auth"]);

        let g = build_graph(
            "local-git",
            &[ExtractedUnit {
                source_file: "src/auth.rs".to_string(),
                content_sha256: "g".to_string(),
                language: "rust".to_string(),
                tier: "ast".to_string(),
                nodes: vec![mk_node(
                    "src/auth.rs::verify",
                    "verify",
                    NodeKind::Function,
                    "src/auth.rs",
                )],
                edges: Vec::new(),
                hyperedges: Vec::new(),
                unresolved_calls: Vec::new(),
            }],
        );

        let report = diff_impact(&g, &dir, "HEAD~1", "HEAD", None).expect("local diff_impact");
        assert_eq!(report.changed_files, vec!["src/auth.rs".to_string()]);
        assert_eq!(
            report.affected_nodes,
            vec!["src/auth.rs::verify".to_string()]
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
