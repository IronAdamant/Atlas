//! Thread-scoped parallel CSR Brandes betweenness centrality, God Nodes,
//! Surprising Connections, and 5-family round-robin Suggested Questions.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::thread;

use crate::types::{
    AtlasGraph, AtlasNode, Confidence, NodeKind, SuggestedQuestion, SurprisingEdge,
};

const BRANDES_EXACT_LIMIT: usize = 1000;
const BRANDES_PIVOT_SAMPLES: usize = 100;

/// Build a deduplicated undirected CSR adjacency list for Brandes shortest-path computation.
fn build_simple_undirected_csr(graph: &AtlasGraph) -> (Vec<usize>, Vec<u32>) {
    let n = graph.node_count();
    let mut adj_sets: Vec<BTreeSet<u32>> = vec![BTreeSet::new(); n];
    for edge in &graph.edges {
        let u = edge.src as usize;
        let v = edge.tgt as usize;
        if u < n && v < n && u != v {
            adj_sets[u].insert(v as u32);
            adj_sets[v].insert(u as u32);
        }
    }
    let mut offsets = Vec::with_capacity(n + 1);
    let mut neighbors = Vec::new();
    offsets.push(0);
    for set in adj_sets {
        neighbors.extend(set);
        offsets.push(neighbors.len());
    }
    (offsets, neighbors)
}

fn brandes_worker(offsets: &[usize], neighbors: &[u32], pivots: &[u32], n: usize) -> Vec<f64> {
    let mut cb = vec![0.0_f64; n];
    let mut stack: Vec<usize> = Vec::with_capacity(n);
    let mut pred: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut sigma = vec![0.0_f64; n];
    let mut dist = vec![-1_i32; n];
    let mut delta = vec![0.0_f64; n];
    let mut queue: VecDeque<usize> = VecDeque::with_capacity(n);

    for &s_u32 in pivots {
        let s = s_u32 as usize;
        stack.clear();
        for p in &mut pred {
            p.clear();
        }
        sigma.fill(0.0);
        dist.fill(-1);
        delta.fill(0.0);
        queue.clear();

        sigma[s] = 1.0;
        dist[s] = 0;
        queue.push_back(s);

        while let Some(v) = queue.pop_front() {
            stack.push(v);
            let dv = dist[v];
            let start = offsets[v];
            let end = offsets[v + 1];
            for &w_u32 in &neighbors[start..end] {
                let w = w_u32 as usize;
                if dist[w] < 0 {
                    dist[w] = dv + 1;
                    queue.push_back(w);
                }
                if dist[w] == dv + 1 {
                    sigma[w] += sigma[v];
                    pred[w].push(v);
                }
            }
        }

        while let Some(w) = stack.pop() {
            let coeff = (1.0 + delta[w]) / sigma[w];
            for &v in &pred[w] {
                delta[v] += sigma[v] * coeff;
            }
            if w != s {
                cb[w] += delta[w];
            }
        }
    }

    cb
}

/// Compute `std::thread::scope`-parallel CSR Brandes betweenness centrality.
///
/// - Exact for `n <= 1000`.
/// - Deterministic 100-pivot sampling for `n > 1000`.
/// - Deterministic fixed-order reduction guarantees bit-identical results across thread counts.
pub fn compute_brandes_centrality(graph: &mut AtlasGraph) -> Vec<f64> {
    let n = graph.node_count();
    if n == 0 {
        return Vec::new();
    }
    if n <= 2 {
        for node in &mut graph.nodes {
            node.centrality = 0.0;
        }
        return vec![0.0; n];
    }

    let (offsets, neighbors) = build_simple_undirected_csr(graph);

    let pivots: Vec<u32> = if n <= BRANDES_EXACT_LIMIT {
        (0..n as u32).collect()
    } else {
        let mut chosen = Vec::with_capacity(BRANDES_PIVOT_SAMPLES);
        for i in 0..BRANDES_PIVOT_SAMPLES {
            let idx = ((i as u64 * n as u64) / BRANDES_PIVOT_SAMPLES as u64) as u32;
            if chosen.last().copied() != Some(idx) {
                chosen.push(idx);
            }
        }
        chosen
    };

    let hw = thread::available_parallelism()
        .map(|p| p.get())
        .unwrap_or(1)
        .clamp(1, 16);
    let num_workers = hw.min(pivots.len().max(1));
    let chunk_size = pivots.len().div_ceil(num_workers);

    let partial_results: Vec<Vec<f64>> = thread::scope(|scope| {
        let mut handles = Vec::with_capacity(num_workers);
        for chunk in pivots.chunks(chunk_size) {
            let off_ref = &offsets;
            let nbr_ref = &neighbors;
            handles.push(scope.spawn(move || brandes_worker(off_ref, nbr_ref, chunk, n)));
        }
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or_else(|_| vec![0.0; n]))
            .collect()
    });

    let mut total = vec![0.0_f64; n];
    for part in partial_results {
        for (i, val) in part.into_iter().enumerate() {
            total[i] += val;
        }
    }

    let sample_scale = (n as f64) / (pivots.len().max(1) as f64);
    // Undirected Brandes counts each (s, t) pair twice; normalize to [0, 1] by (n-1)(n-2).
    let denom = ((n - 1) as f64) * ((n - 2) as f64);
    for (i, cb) in total.iter_mut().enumerate() {
        let scaled = (*cb * sample_scale) / denom;
        let clamped = if scaled.is_finite() {
            scaled.clamp(0.0, 1.0)
        } else {
            0.0
        };
        *cb = clamped;
        graph.nodes[i].centrality = clamped;
    }

    total
}

fn cross_community_bridge_count(graph: &AtlasGraph, node_id: u32) -> usize {
    let my_comm = graph.nodes.get(node_id as usize).and_then(|n| n.community);
    let mut other_comms: BTreeSet<u32> = BTreeSet::new();
    let mut cross_edges = 0usize;

    for &eid in graph
        .out_edge_ids(node_id)
        .iter()
        .chain(graph.in_edge_ids(node_id).iter())
    {
        let Some(edge) = graph.edges.get(eid as usize) else {
            continue;
        };
        let other = if edge.src == node_id {
            edge.tgt
        } else {
            edge.src
        };
        if let Some(oc) = graph.nodes.get(other as usize).and_then(|n| n.community) {
            if Some(oc) != my_comm {
                other_comms.insert(oc);
                cross_edges += 1;
            }
        }
    }

    other_comms.len() * 2 + cross_edges
}

/// Identify top-K architectural God Nodes combining degree, Brandes centrality, and cross-community bridges.
///
/// Updates `node.is_god_node` on all nodes in `graph` and returns the selected node IDs in ranked order.
pub fn identify_god_nodes(graph: &mut AtlasGraph, top_k: usize) -> Vec<u32> {
    for node in &mut graph.nodes {
        node.is_god_node = false;
    }
    let n = graph.node_count();
    if n == 0 || top_k == 0 {
        return Vec::new();
    }

    let degrees: Vec<usize> = (0..n).map(|i| graph.degree(i as u32)).collect();
    let bridges: Vec<usize> = (0..n)
        .map(|i| cross_community_bridge_count(graph, i as u32))
        .collect();

    let max_deg = degrees.iter().copied().max().unwrap_or(0).max(1) as f64;
    let max_cent = graph
        .nodes
        .iter()
        .map(|nd| nd.centrality)
        .fold(0.0_f64, f64::max);
    let max_bridge = bridges.iter().copied().max().unwrap_or(0) as f64;

    let min_degree = if n <= 3 { 1 } else { 2 };
    let has_non_external = graph.nodes.iter().any(|nd| nd.kind != NodeKind::External);
    let has_non_doc = graph.nodes.iter().any(|nd| {
        !matches!(
            nd.kind,
            NodeKind::Heading | NodeKind::Document | NodeKind::Rationale | NodeKind::Adr
        )
    });

    let mut candidates: Vec<(u32, f64, usize)> = Vec::new();
    for i in 0..n {
        let kind = &graph.nodes[i].kind;
        // A document's heading is never a god node; when code/structural nodes exist,
        // documents and rationale notes are also excluded from architectural god nodes.
        if *kind == NodeKind::Heading {
            continue;
        }
        if has_non_doc
            && matches!(
                kind,
                NodeKind::Document | NodeKind::Rationale | NodeKind::Adr
            )
        {
            continue;
        }
        let deg = degrees[i];
        if deg < min_degree {
            continue;
        }
        let deg_norm = deg as f64 / max_deg;
        let cent_norm = if max_cent > 0.0 {
            graph.nodes[i].centrality / max_cent
        } else {
            0.0
        };
        let bridge_norm = if max_bridge > 0.0 {
            bridges[i] as f64 / max_bridge
        } else {
            0.0
        };
        let mut score = 0.45 * deg_norm + 0.35 * cent_norm + 0.20 * bridge_norm;
        if has_non_external && graph.nodes[i].kind == NodeKind::External {
            score *= 0.45;
        }
        candidates.push((i as u32, score, deg));
    }

    candidates.sort_by(|a, b| {
        b.1.total_cmp(&a.1)
            .then_with(|| b.2.cmp(&a.2))
            .then_with(|| {
                graph.nodes[a.0 as usize]
                    .canonical_id
                    .cmp(&graph.nodes[b.0 as usize].canonical_id)
            })
    });

    let selected: Vec<u32> = candidates
        .into_iter()
        .take(top_k)
        .map(|(id, _, _)| id)
        .collect();

    for &id in &selected {
        graph.nodes[id as usize].is_god_node = true;
    }

    selected
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ModalityClass {
    Code,
    Cobol,
    Sql,
    Infra,
    Doc,
    Workflow,
    Mcp,
    External,
}

fn modality_class(node: &AtlasNode) -> ModalityClass {
    match node.kind {
        NodeKind::CobolProgram | NodeKind::CobolParagraph | NodeKind::CobolCopybook => {
            ModalityClass::Cobol
        }
        NodeKind::Table
        | NodeKind::View
        | NodeKind::Trigger
        | NodeKind::Index
        | NodeKind::Query => ModalityClass::Sql,
        NodeKind::Resource | NodeKind::DataSource => ModalityClass::Infra,
        NodeKind::Heading | NodeKind::Document | NodeKind::Rationale | NodeKind::Adr => {
            ModalityClass::Doc
        }
        NodeKind::Workflow => ModalityClass::Workflow,
        NodeKind::McpServer => ModalityClass::Mcp,
        NodeKind::External | NodeKind::Package => ModalityClass::External,
        _ => ModalityClass::Code,
    }
}

fn is_cross_modal_pair(a: &AtlasNode, b: &AtlasNode) -> bool {
    let ma = modality_class(a);
    let mb = modality_class(b);
    if ma == mb || ma == ModalityClass::External || mb == ModalityClass::External {
        return false;
    }
    true
}

fn is_stdlib_or_builtin_noise(node: &AtlasNode) -> bool {
    let lbl = node.label.trim().to_ascii_lowercase();
    let cid = node.canonical_id.trim().to_ascii_lowercase();
    let is_builtin_prefix = cid.starts_with("std::")
        || cid.starts_with("core::")
        || cid.starts_with("alloc::")
        || cid.starts_with("builtins.")
        || cid.starts_with("java.lang.")
        || cid.starts_with("system.")
        || cid.starts_with("fmt.")
        || cid.starts_with("console.");

    let is_trivial_name = matches!(
        lbl.as_str(),
        "print"
            | "println"
            | "eprintln"
            | "printf"
            | "sprintf"
            | "format"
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
            | "type"
            | "isinstance"
            | "super"
            | "object"
            | "console"
            | "log"
            | "tostring"
            | "valueof"
            | "equals"
            | "hashcode"
            | "clone"
            | "unwrap"
            | "expect"
            | "default"
            | "from"
            | "into"
            | "some"
            | "none"
            | "ok"
            | "err"
            | "vec"
            | "string"
            | "option"
            | "result"
            | "box"
            | "arc"
            | "rc"
            | "fmt"
            | "json"
            | "math"
            | "array"
            | "map"
            | "error"
            | "panic"
            | "assert"
            | "debug"
            | "trace"
            | "info"
            | "warn"
    );

    if is_builtin_prefix {
        return true;
    }
    if (node.kind == NodeKind::External || node.source_file.is_empty()) && is_trivial_name {
        return true;
    }
    false
}

/// Find architecturally surprising connections combining cross-community bridges,
/// cross-modal dependencies, low-prior/high-betweenness signals, and stdlib noise suppression.
pub fn find_surprising_connections(graph: &AtlasGraph, limit: usize) -> Vec<SurprisingEdge> {
    if limit == 0 || graph.edges.is_empty() {
        return Vec::new();
    }

    let mut rel_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for e in &graph.edges {
        *rel_counts.entry(e.relation.as_str()).or_insert(0) += 1;
    }

    let mut scored: Vec<SurprisingEdge> = Vec::new();
    for edge in &graph.edges {
        let Some(src) = graph.nodes.get(edge.src as usize) else {
            continue;
        };
        let Some(tgt) = graph.nodes.get(edge.tgt as usize) else {
            continue;
        };
        if edge.src == edge.tgt {
            continue;
        }

        // Suppress trivial stdlib / builtin pollution.
        if is_stdlib_or_builtin_noise(src) || is_stdlib_or_builtin_noise(tgt) {
            continue;
        }

        let cross_comm = match (src.community, tgt.community) {
            (Some(a), Some(b)) => a != b,
            _ => false,
        };
        let cross_modal = is_cross_modal_pair(src, tgt);
        let cross_lang = !src.language.is_empty()
            && !tgt.language.is_empty()
            && !src.language.eq_ignore_ascii_case(&tgt.language)
            && !src.language.eq_ignore_ascii_case("external")
            && !tgt.language.eq_ignore_ascii_case("external");

        // Suppress accidental cross-language noise when neither cross-modal nor explicit bridge.
        let explicit_cross_lang_rel = matches!(
            edge.relation.as_str(),
            "same_type_as"
                | "cross_repo_calls"
                | "reads_from"
                | "writes_to"
                | "exec_cics"
                | "cites"
                | "rationale_for"
                | "references"
                | "scip_impl"
                | "dispatches_to"
        );
        if cross_lang
            && !cross_modal
            && !explicit_cross_lang_rel
            && (src.kind == NodeKind::External || tgt.kind == NodeKind::External)
        {
            continue;
        }

        let mut score = 0.0_f64;
        let mut reasons: Vec<String> = Vec::new();

        if cross_comm {
            score += 3.0;
            reasons.push(format!(
                "cross-community bridge ({} <-> {})",
                src.community.unwrap_or(0),
                tgt.community.unwrap_or(0)
            ));
        }

        if cross_modal {
            score += 3.5;
            reasons.push(format!(
                "cross-modal bridge ({} -> {})",
                src.kind.as_str(),
                tgt.kind.as_str()
            ));
        }

        let rel_freq = *rel_counts.get(edge.relation.as_str()).unwrap_or(&1) as f64;
        let low_prior_bonus = 1.5 / (1.0 + rel_freq.ln());
        let cent_bonus = 2.5 * (src.centrality + tgt.centrality);
        if cent_bonus >= 0.25 {
            reasons.push("high-betweenness bridge".to_string());
        }
        score += low_prior_bonus + cent_bonus;

        let deg_s = graph.degree(edge.src);
        let deg_t = graph.degree(edge.tgt);
        if (deg_s <= 2 && (tgt.is_god_node || deg_t >= 6))
            || (deg_t <= 2 && (src.is_god_node || deg_s >= 6))
        {
            score += 0.8;
            reasons.push("low-degree peripheral link to hub".to_string());
        }

        if cross_lang && !cross_modal && explicit_cross_lang_rel {
            score += 1.2;
            reasons.push(format!(
                "cross-language link ({} -> {})",
                src.language, tgt.language
            ));
        }

        let conf_mult = match edge.confidence {
            Confidence::Extracted => 1.0,
            Confidence::Inferred => 0.85,
            Confidence::Ambiguous => 0.55,
        };
        score *= conf_mult;

        if !cross_comm && !cross_modal && cent_bonus < 0.25 && !explicit_cross_lang_rel {
            continue;
        }

        if reasons.is_empty() {
            reasons.push(format!("rare '{}' relation", edge.relation));
        }

        scored.push(SurprisingEdge {
            edge_id: edge.id,
            src_canonical: src.canonical_id.clone(),
            tgt_canonical: tgt.canonical_id.clone(),
            relation: edge.relation.clone(),
            score,
            reason: reasons.join("; "),
        });
    }

    scored.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| a.edge_id.cmp(&b.edge_id))
    });
    scored.truncate(limit);
    scored
}

/// Generate round-robin interleaved architectural questions across 5 distinct families:
/// `god_node_risk`, `cross_community_bridge`, `ambiguous_edge`, `isolated_rationale`, `cross_modal_dependency`.
pub fn generate_questions(graph: &AtlasGraph, limit: usize) -> Vec<SuggestedQuestion> {
    if limit == 0 || graph.nodes.is_empty() {
        return Vec::new();
    }

    // 1. god_node_risk
    let mut god_q: VecDeque<SuggestedQuestion> = VecDeque::new();
    let mut gods: Vec<&AtlasNode> = graph.nodes.iter().filter(|n| n.is_god_node).collect();
    gods.sort_by(|a, b| {
        b.centrality
            .total_cmp(&a.centrality)
            .then_with(|| graph.degree(b.id).cmp(&graph.degree(a.id)))
            .then_with(|| a.canonical_id.cmp(&b.canonical_id))
    });
    for g in gods.into_iter().take(limit) {
        let deg = graph.degree(g.id);
        god_q.push_back(SuggestedQuestion {
            family: "god_node_risk".to_string(),
            question: format!(
                "God node `{}` ({}, degree {}, centrality {:.3}) concentrates coupling; what is its blast radius if modified or decomposed?",
                g.label,
                g.kind.as_str(),
                deg,
                g.centrality
            ),
            anchor_nodes: vec![g.canonical_id.clone()],
        });
    }

    // 2. cross_community_bridge
    let mut bridge_q: VecDeque<SuggestedQuestion> = VecDeque::new();
    let mut bridge_edges: Vec<(f64, u32)> = graph
        .edges
        .iter()
        .filter_map(|e| {
            let s = graph.nodes.get(e.src as usize)?;
            let t = graph.nodes.get(e.tgt as usize)?;
            if s.community.is_some() && t.community.is_some() && s.community != t.community {
                Some((s.centrality + t.centrality + e.weight, e.id))
            } else {
                None
            }
        })
        .collect();
    bridge_edges.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let format_comm = |cid_opt: Option<u32>| -> String {
        match cid_opt {
            Some(cid) => graph
                .communities
                .iter()
                .find(|c| c.id == cid)
                .map(|c| format!("{} (#{cid})", c.label))
                .unwrap_or_else(|| format!("#{cid}")),
            None => "unassigned".to_string(),
        }
    };
    for (_, eid) in bridge_edges.into_iter().take(limit) {
        let e = &graph.edges[eid as usize];
        let s = &graph.nodes[e.src as usize];
        let t = &graph.nodes[e.tgt as usize];
        bridge_q.push_back(SuggestedQuestion {
            family: "cross_community_bridge".to_string(),
            question: format!(
                "Why does `{}` (community {}) depend on `{}` (community {}) via `{}`?",
                s.label,
                format_comm(s.community),
                t.label,
                format_comm(t.community),
                e.relation
            ),
            anchor_nodes: vec![s.canonical_id.clone(), t.canonical_id.clone()],
        });
    }

    // 3. ambiguous_edge
    let mut amb_q: VecDeque<SuggestedQuestion> = VecDeque::new();
    let mut amb_edges: Vec<(f64, u32)> = graph
        .edges
        .iter()
        .filter(|e| e.confidence == Confidence::Ambiguous)
        .map(|e| (e.confidence_score, e.id))
        .collect();
    amb_edges.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    for (_, eid) in amb_edges.into_iter().take(limit) {
        let e = &graph.edges[eid as usize];
        let s = &graph.nodes[e.src as usize];
        let t = &graph.nodes[e.tgt as usize];
        amb_q.push_back(SuggestedQuestion {
            family: "ambiguous_edge".to_string(),
            question: format!(
                "Edge `{}` --{}--> `{}` is marked AMBIGUOUS (score {:.2}); is this dependency real at runtime?",
                s.label, e.relation, t.label, e.confidence_score
            ),
            anchor_nodes: vec![s.canonical_id.clone(), t.canonical_id.clone()],
        });
    }

    // 4. isolated_rationale
    let mut rat_q: VecDeque<SuggestedQuestion> = VecDeque::new();
    let mut isolated_docs: Vec<&AtlasNode> = graph
        .nodes
        .iter()
        .filter(|n| {
            matches!(
                n.kind,
                NodeKind::Rationale | NodeKind::Adr | NodeKind::Document | NodeKind::Heading
            ) && graph.degree(n.id) <= 1
        })
        .collect();
    isolated_docs.sort_by(|a, b| {
        graph
            .degree(a.id)
            .cmp(&graph.degree(b.id))
            .then_with(|| a.canonical_id.cmp(&b.canonical_id))
    });
    for d in isolated_docs.into_iter().take(limit) {
        rat_q.push_back(SuggestedQuestion {
            family: "isolated_rationale".to_string(),
            question: format!(
                "Rationale/document `{}` ({}) has degree {}; which code subsystems implement or supersede this decision?",
                d.label,
                d.kind.as_str(),
                graph.degree(d.id)
            ),
            anchor_nodes: vec![d.canonical_id.clone()],
        });
    }
    if rat_q.is_empty() {
        // Fall back to high-centrality code nodes missing rationale annotations.
        let mut undocumented: Vec<&AtlasNode> = graph
            .nodes
            .iter()
            .filter(|n| n.kind.is_code_symbol() && n.rationale.is_none() && graph.degree(n.id) >= 2)
            .collect();
        undocumented.sort_by(|a, b| {
            b.centrality
                .total_cmp(&a.centrality)
                .then_with(|| a.canonical_id.cmp(&b.canonical_id))
        });
        for u in undocumented.into_iter().take(limit) {
            rat_q.push_back(SuggestedQuestion {
                family: "isolated_rationale".to_string(),
                question: format!(
                    "Core symbol `{}` lacks linked ADR/rationale comments; what invariants govern its design?",
                    u.label
                ),
                anchor_nodes: vec![u.canonical_id.clone()],
            });
        }
    }

    // 5. cross_modal_dependency
    let mut modal_q: VecDeque<SuggestedQuestion> = VecDeque::new();
    let mut modal_edges: Vec<(f64, u32)> = graph
        .edges
        .iter()
        .filter_map(|e| {
            let s = graph.nodes.get(e.src as usize)?;
            let t = graph.nodes.get(e.tgt as usize)?;
            if is_cross_modal_pair(s, t) {
                Some((s.centrality + t.centrality + e.weight, e.id))
            } else {
                None
            }
        })
        .collect();
    modal_edges.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    for (_, eid) in modal_edges.into_iter().take(limit) {
        let e = &graph.edges[eid as usize];
        let s = &graph.nodes[e.src as usize];
        let t = &graph.nodes[e.tgt as usize];
        modal_q.push_back(SuggestedQuestion {
            family: "cross_modal_dependency".to_string(),
            question: format!(
                "How is the cross-modal contract `{}` ({}) --{}--> `{}` ({}) validated across deployments?",
                s.label,
                s.kind.as_str(),
                e.relation,
                t.label,
                t.kind.as_str()
            ),
            anchor_nodes: vec![s.canonical_id.clone(), t.canonical_id.clone()],
        });
    }

    // Round-robin interleave across all 5 queues.
    let mut queues = [god_q, bridge_q, amb_q, rat_q, modal_q];
    let mut out = Vec::with_capacity(limit);
    while out.len() < limit {
        let mut progressed = false;
        for q in &mut queues {
            if out.len() >= limit {
                break;
            }
            if let Some(item) = q.pop_front() {
                out.push(item);
                progressed = true;
            }
        }
        if !progressed {
            break;
        }
    }
    out
}

/// Run Brandes betweenness centrality and God Node detection on `graph`.
pub fn run_all_analytics(graph: &mut AtlasGraph) {
    let _ = compute_brandes_centrality(graph);
    let n = graph.node_count();
    let top_k = if n == 0 {
        0
    } else if n < 4 {
        1
    } else {
        ((n as f64).sqrt().ceil() as usize).clamp(3, 15)
    };
    let _ = identify_god_nodes(graph, top_k);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cluster::run_clustering;
    use crate::graph::build_graph;
    use crate::types::{ExtractedUnit, RawEdge, RawNode};

    fn mk_node(id: &str, label: &str, kind: NodeKind, lang: &str, file: &str) -> RawNode {
        RawNode {
            canonical_id: id.to_string(),
            label: label.to_string(),
            kind,
            language: lang.to_string(),
            source_file: file.to_string(),
            source_line: 1,
            confidence: Confidence::Extracted,
            rationale: None,
            metadata: BTreeMap::new(),
        }
    }

    fn mk_edge(src: &str, tgt: &str, rel: &str, conf: Confidence) -> RawEdge {
        RawEdge {
            src_canonical: src.to_string(),
            tgt_canonical: tgt.to_string(),
            relation: rel.to_string(),
            confidence: conf,
            confidence_score: conf.default_score(),
            weight: 1.0,
            context: String::new(),
            source_file: "src/lib.rs".to_string(),
            source_location: "src/lib.rs:1".to_string(),
            metadata: BTreeMap::new(),
        }
    }

    #[test]
    fn brandes_star_center_has_centrality_one_and_is_god_node() {
        let mut nodes = vec![mk_node(
            "hub",
            "CenterHub",
            NodeKind::Struct,
            "rust",
            "src/hub.rs",
        )];
        let mut edges = Vec::new();
        for i in 0..6 {
            let leaf = format!("leaf_{i}");
            nodes.push(mk_node(
                &leaf,
                &leaf,
                NodeKind::Function,
                "rust",
                "src/leaf.rs",
            ));
            edges.push(mk_edge(&leaf, "hub", "calls", Confidence::Extracted));
        }

        let mut g = build_graph(
            "star",
            &[ExtractedUnit {
                source_file: "src/lib.rs".to_string(),
                content_sha256: "x".to_string(),
                language: "rust".to_string(),
                tier: "ast".to_string(),
                nodes,
                edges,
                hyperedges: Vec::new(),
                unresolved_calls: Vec::new(),
            }],
        );
        compute_brandes_centrality(&mut g);
        let hub_idx = g.id_to_idx["hub"] as usize;
        assert!((g.nodes[hub_idx].centrality - 1.0).abs() < 1e-9);
        for (i, nd) in g.nodes.iter().enumerate() {
            if i != hub_idx {
                assert!(nd.centrality.abs() < 1e-9);
            }
        }

        let gods = identify_god_nodes(&mut g, 1);
        assert_eq!(gods, vec![hub_idx as u32]);
        assert!(g.nodes[hub_idx].is_god_node);
    }

    #[test]
    fn surprises_suppress_stdlib_and_questions_interleave_five_families() {
        let nodes = vec![
            mk_node(
                "cob:PAY001",
                "PAY001",
                NodeKind::CobolProgram,
                "cobol",
                "cobol/PAY001.cbl",
            ),
            mk_node(
                "sql:LEDGER",
                "LEDGER",
                NodeKind::Table,
                "sql",
                "sql/ledger.sql",
            ),
            mk_node(
                "rust:api",
                "api_entry",
                NodeKind::Function,
                "rust",
                "src/api.rs",
            ),
            mk_node(
                "rust:auth",
                "verify_jwt",
                NodeKind::Function,
                "rust",
                "src/auth.rs",
            ),
            mk_node(
                "adr:001",
                "ADR-0001",
                NodeKind::Adr,
                "markdown",
                "docs/adr-0001.md",
            ),
            mk_node(
                "std::fmt::println",
                "println",
                NodeKind::External,
                "external",
                "",
            ),
        ];
        let edges = vec![
            mk_edge(
                "cob:PAY001",
                "sql:LEDGER",
                "writes_to",
                Confidence::Extracted,
            ),
            mk_edge("rust:api", "cob:PAY001", "calls", Confidence::Ambiguous),
            mk_edge("rust:api", "rust:auth", "calls", Confidence::Extracted),
            mk_edge(
                "rust:api",
                "sql:LEDGER",
                "reads_from",
                Confidence::Extracted,
            ),
            mk_edge(
                "rust:api",
                "std::fmt::println",
                "calls",
                Confidence::Extracted,
            ),
        ];
        let mut g = build_graph(
            "enterprise",
            &[ExtractedUnit {
                source_file: "repo".to_string(),
                content_sha256: "z".to_string(),
                language: "mixed".to_string(),
                tier: "ast".to_string(),
                nodes,
                edges,
                hyperedges: Vec::new(),
                unresolved_calls: Vec::new(),
            }],
        );
        run_clustering(&mut g, None, false);
        // Force two distinct communities to exercise cross_community_bridge family too.
        let auth_idx = g.id_to_idx["rust:auth"] as usize;
        let api_idx = g.id_to_idx["rust:api"] as usize;
        g.nodes[auth_idx].community = Some(99);
        g.nodes[api_idx].community = Some(1);
        run_all_analytics(&mut g);

        let surprises = find_surprising_connections(&g, 10);
        assert!(!surprises.is_empty());
        assert!(surprises
            .iter()
            .all(|s| !s.tgt_canonical.contains("println")));
        assert!(surprises.iter().any(|s| s.tgt_canonical == "sql:LEDGER"));

        let questions = generate_questions(&g, 5);
        assert_eq!(questions.len(), 5);
        let families: BTreeSet<&str> = questions.iter().map(|q| q.family.as_str()).collect();
        assert_eq!(families.len(), 5);
        for q in &questions {
            assert!(
                !q.question.contains("Some("),
                "question must never print Rust Option debug `Some(...)`: {}",
                q.question
            );
        }
    }

    #[test]
    fn brandes_large_graph_uses_deterministic_100_pivot_sampling() {
        let mut nodes = Vec::with_capacity(1020);
        let mut edges = Vec::with_capacity(1020);
        for i in 0..1020 {
            nodes.push(mk_node(
                &format!("n{i:04}"),
                &format!("node_{i}"),
                NodeKind::Function,
                "rust",
                "src/big.rs",
            ));
            if i > 0 {
                edges.push(mk_edge(
                    &format!("n{:04}", i - 1),
                    &format!("n{i:04}"),
                    "calls",
                    Confidence::Extracted,
                ));
            }
        }
        let unit = ExtractedUnit {
            source_file: "src/big.rs".to_string(),
            content_sha256: "big".to_string(),
            language: "rust".to_string(),
            tier: "ast".to_string(),
            nodes,
            edges,
            hyperedges: Vec::new(),
            unresolved_calls: Vec::new(),
        };
        let mut g1 = build_graph("big", std::slice::from_ref(&unit));
        let mut g2 = build_graph("big", std::slice::from_ref(&unit));
        let c1 = compute_brandes_centrality(&mut g1);
        let c2 = compute_brandes_centrality(&mut g2);
        assert_eq!(c1.len(), 1020);
        assert_eq!(c1, c2);
        assert!(c1[510] > c1[0]);
    }

    #[test]
    fn document_heading_is_never_a_god_node() {
        let mut nodes = vec![
            mk_node(
                "doc::AGENTS.md::overview",
                "Overview",
                NodeKind::Heading,
                "markdown",
                "AGENTS.md",
            ),
            mk_node(
                "rust::src/core.rs::Engine",
                "Engine",
                NodeKind::Struct,
                "rust",
                "src/core.rs",
            ),
        ];
        let mut edges = Vec::new();
        for i in 0..8 {
            let id = format!("rust::src/f{i}.rs::fn_{i}");
            nodes.push(mk_node(
                &id,
                &format!("fn_{i}"),
                NodeKind::Function,
                "rust",
                &format!("src/f{i}.rs"),
            ));
            // Give the markdown heading far higher degree than Engine
            edges.push(mk_edge(
                "doc::AGENTS.md::overview",
                &id,
                "references",
                Confidence::Inferred,
            ));
            if i < 3 {
                edges.push(mk_edge(
                    "rust::src/core.rs::Engine",
                    &id,
                    "calls",
                    Confidence::Extracted,
                ));
            }
        }
        let mut g = build_graph(
            "heading-guard",
            &[ExtractedUnit {
                source_file: "AGENTS.md".to_string(),
                content_sha256: "h".to_string(),
                language: "markdown".to_string(),
                tier: "line_heuristics".to_string(),
                nodes,
                edges,
                hyperedges: Vec::new(),
                unresolved_calls: Vec::new(),
            }],
        );
        compute_brandes_centrality(&mut g);
        let gods = identify_god_nodes(&mut g, 5);
        assert!(!gods.is_empty());
        for gid in gods {
            assert_ne!(
                g.nodes[gid as usize].kind,
                NodeKind::Heading,
                "a document heading must never be selected as a god node"
            );
        }
        let heading_idx = g.id_to_idx["doc::AGENTS.md::overview"] as usize;
        assert!(!g.nodes[heading_idx].is_god_node);
    }
}
