//! Token-budgeted subgraph query with hub-transit blocking, 256-path weakest-hop
//! shortest path, and structured concept explanation.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use crate::dedup::{damerau_levenshtein, jaro_winkler};
use crate::rust_precision::{append_rust_node_fields, RustFilter};
use crate::types::{AtlasEdge, AtlasGraph, AtlasNode, Confidence, NodeKind};
use crate::velum::json::JsonValue;
use crate::warm_cache::{
    sorted_char_trigrams, sorted_trigram_jaccard, split_camel_snake_tokens, WarmSearchIndex,
};

const MAX_SHORTEST_PATHS_EVALUATED: usize = 256;

/// Result of a token-budgeted [`query_subgraph`] search.
#[derive(Debug, Clone)]
pub struct QuerySubgraphResult {
    pub query: String,
    pub seed_ids: Vec<u32>,
    pub node_ids: Vec<u32>,
    pub edge_ids: Vec<u32>,
    pub blocked_hubs: Vec<String>,
    pub used_fuzzy: bool,
    pub approx_chars: usize,
    pub truncated: bool,
    /// Number of seed nodes that matched prior to budget truncation so `found` never flips
    /// to `false` for an existing symbol solely because of tight `max_chars`.
    pub matched_seed_count: usize,
    /// Optional UTF-8 byte ceiling applied to per-node `rationale` fields during serialization.
    pub rationale_max_bytes: Option<usize>,
}

fn node_to_compact_json_capped(
    graph: &AtlasGraph,
    n: &AtlasNode,
    is_seed: bool,
    rationale_cap: Option<usize>,
) -> JsonValue {
    let mut fields = vec![
        ("id", JsonValue::Int(n.id as i64)),
        ("canonical_id", JsonValue::Str(n.canonical_id.clone())),
        ("label", JsonValue::Str(n.label.clone())),
        ("kind", JsonValue::Str(n.kind.as_str().into())),
        ("language", JsonValue::Str(n.language.clone())),
        ("source_file", JsonValue::Str(n.source_file.clone())),
        ("source_line", JsonValue::Int(n.source_line as i64)),
        ("degree", JsonValue::Int(graph.degree(n.id) as i64)),
    ];
    if let Some(c) = n.community {
        fields.push(("community", JsonValue::Int(c as i64)));
    }
    if n.centrality > 0.0 {
        fields.push(("centrality", JsonValue::Float(n.centrality)));
    }
    if is_seed {
        fields.push(("is_seed", JsonValue::Bool(true)));
    }
    if n.is_god_node {
        fields.push(("is_god_node", JsonValue::Bool(true)));
    }
    if let Some(ref r) = n.rationale {
        match rationale_cap {
            Some(0) => {}
            Some(cap) if r.len() > cap => {
                fields.push((
                    "rationale",
                    JsonValue::Str(crate::mcp_safety::cap_utf8_string(r, cap)),
                ));
            }
            _ => {
                fields.push(("rationale", JsonValue::Str(r.clone())));
            }
        }
    }
    append_rust_node_fields(n, &mut fields);
    JsonValue::object(fields)
}

fn edge_to_compact_json(graph: &AtlasGraph, e: &AtlasEdge) -> Option<JsonValue> {
    let src = graph.nodes.get(e.src as usize)?;
    let tgt = graph.nodes.get(e.tgt as usize)?;
    let mut fields = vec![
        ("source", JsonValue::Str(src.canonical_id.clone())),
        ("relation", JsonValue::Str(e.relation.clone())),
        ("target", JsonValue::Str(tgt.canonical_id.clone())),
        ("confidence", JsonValue::Str(e.confidence.as_str().into())),
    ];
    if !e.source_location.is_empty() {
        fields.push(("source_location", JsonValue::Str(e.source_location.clone())));
    }
    if !e.context.is_empty() {
        fields.push(("context", JsonValue::Str(e.context.clone())));
    }
    Some(JsonValue::object(fields))
}

impl QuerySubgraphResult {
    pub fn to_json(&self, graph: &AtlasGraph) -> JsonValue {
        let seed_set: HashSet<u32> = self.seed_ids.iter().copied().collect();
        let node_set: HashSet<u32> = self.node_ids.iter().copied().collect();
        let found = self.matched_seed_count > 0 || !self.node_ids.is_empty();
        let nodes = JsonValue::Array(
            self.node_ids
                .iter()
                .filter_map(|&nid| {
                    let n = graph.nodes.get(nid as usize)?;
                    Some(node_to_compact_json_capped(
                        graph,
                        n,
                        seed_set.contains(&n.id),
                        self.rationale_max_bytes,
                    ))
                })
                .collect(),
        );

        let kept_edges: Vec<JsonValue> = self
            .edge_ids
            .iter()
            .filter_map(|&eid| {
                let e = graph.edges.get(eid as usize)?;
                if !node_set.contains(&e.src) || !node_set.contains(&e.tgt) {
                    return None;
                }
                edge_to_compact_json(graph, e)
            })
            .collect();
        let kept_edge_count = kept_edges.len();
        let edges = JsonValue::Array(kept_edges);

        let seeds = JsonValue::Array(
            self.seed_ids
                .iter()
                .filter_map(|&id| {
                    graph
                        .nodes
                        .get(id as usize)
                        .map(|n| JsonValue::Str(n.canonical_id.clone()))
                })
                .collect(),
        );

        let mut fields = vec![
            ("found", JsonValue::Bool(found)),
            ("query", JsonValue::Str(self.query.clone())),
            ("node_count", JsonValue::Int(self.node_ids.len() as i64)),
            ("edge_count", JsonValue::Int(kept_edge_count as i64)),
            ("seeds", seeds),
            ("nodes", nodes),
            ("edges", edges),
            ("truncated", JsonValue::Bool(self.truncated)),
            ("used_fuzzy", JsonValue::Bool(self.used_fuzzy)),
            ("approx_chars", JsonValue::Int(self.approx_chars as i64)),
        ];
        if !self.blocked_hubs.is_empty() {
            fields.push((
                "expansion_stopped_at_hubs",
                JsonValue::Array(
                    self.blocked_hubs
                        .iter()
                        .map(|s| JsonValue::Str(s.clone()))
                        .collect(),
                ),
            ));
        }
        if !found && !self.truncated {
            fields.push((
                "why_empty",
                JsonValue::Str(format!(
                    "No nodes in the graph matched '{}' (searched {} nodes); check spelling or try a broader symbol or file name.",
                    self.query,
                    graph.node_count()
                )),
            ));
        }
        JsonValue::object(fields)
    }

    pub fn to_compact_json_string(&self, graph: &AtlasGraph) -> String {
        self.to_json(graph).to_json_string()
    }
}

/// One directed/undirected step along a [`PathResult`].
#[derive(Debug, Clone)]
pub struct PathHop {
    pub from_id: u32,
    pub to_id: u32,
    pub edge_id: u32,
    pub relation: String,
    pub directed_forward: bool,
    pub confidence: Confidence,
    pub hop_strength: f64,
}

/// Result of 256-path weakest-hop [`shortest_path`].
#[derive(Debug, Clone)]
pub struct PathResult {
    pub src_canonical: String,
    pub tgt_canonical: String,
    pub node_ids: Vec<u32>,
    pub hops: Vec<PathHop>,
    pub weakest_hop_score: f64,
    pub paths_evaluated: usize,
}

impl PathResult {
    pub fn to_json(&self, graph: &AtlasGraph) -> JsonValue {
        let hops = JsonValue::Array(
            self.hops
                .iter()
                .map(|h| {
                    let from_c = graph
                        .nodes
                        .get(h.from_id as usize)
                        .map(|n| n.canonical_id.as_str())
                        .unwrap_or("");
                    let to_c = graph
                        .nodes
                        .get(h.to_id as usize)
                        .map(|n| n.canonical_id.as_str())
                        .unwrap_or("");
                    JsonValue::object(vec![
                        ("confidence", JsonValue::Str(h.confidence.as_str().into())),
                        ("directed_forward", JsonValue::Bool(h.directed_forward)),
                        ("edge_id", JsonValue::Int(h.edge_id as i64)),
                        ("from", JsonValue::Str(from_c.to_string())),
                        ("hop_strength", JsonValue::Float(h.hop_strength)),
                        ("relation", JsonValue::Str(h.relation.clone())),
                        ("to", JsonValue::Str(to_c.to_string())),
                    ])
                })
                .collect(),
        );
        let nodes = JsonValue::Array(
            self.node_ids
                .iter()
                .filter_map(|&id| {
                    graph
                        .nodes
                        .get(id as usize)
                        .map(|n| JsonValue::Str(n.canonical_id.clone()))
                })
                .collect(),
        );
        JsonValue::object(vec![
            ("hop_count", JsonValue::Int(self.hops.len() as i64)),
            ("hops", hops),
            ("nodes", nodes),
            (
                "paths_evaluated",
                JsonValue::Int(self.paths_evaluated as i64),
            ),
            ("src", JsonValue::Str(self.src_canonical.clone())),
            ("tgt", JsonValue::Str(self.tgt_canonical.clone())),
            (
                "weakest_hop_score",
                JsonValue::Float(self.weakest_hop_score),
            ),
        ])
    }
}

fn is_query_stopword(tok: &str) -> bool {
    matches!(
        tok,
        "no" | "in"
            | "of"
            | "to"
            | "at"
            | "by"
            | "on"
            | "is"
            | "or"
            | "as"
            | "if"
            | "an"
            | "be"
            | "do"
            | "it"
            | "up"
            | "the"
            | "and"
            | "for"
    )
}

fn split_query_terms(input: &str) -> Vec<String> {
    let mut terms = Vec::new();
    let mut seen = HashSet::new();

    for raw in input.split(|c: char| !c.is_alphanumeric() && c != '_' && c != '-') {
        let lower_raw = raw.trim().to_ascii_lowercase();
        if lower_raw.len() >= 2 && !is_query_stopword(&lower_raw) && seen.insert(lower_raw.clone())
        {
            terms.push(lower_raw);
        }
        // Also split CamelCase / snake_case into sub-tokens
        for sub in split_camel_snake_tokens(raw) {
            if sub.len() >= 2 && !is_query_stopword(&sub) && seen.insert(sub.clone()) {
                terms.push(sub);
            }
        }
    }
    if terms.is_empty() {
        let fallback = input.trim().to_ascii_lowercase();
        if fallback.len() >= 2 {
            terms.push(fallback);
        }
    }
    terms
}

fn exact_node_json_chars(
    graph: &AtlasGraph,
    node: &AtlasNode,
    is_seed: bool,
    rationale_cap: Option<usize>,
) -> usize {
    node_to_compact_json_capped(graph, node, is_seed, rationale_cap)
        .to_json_string()
        .len()
        + 1
}

fn exact_edge_json_chars(graph: &AtlasGraph, edge: &AtlasEdge) -> usize {
    edge_to_compact_json(graph, edge).map_or(0, |v| v.to_json_string().len() + 1)
}

fn edge_display_priority(graph: &AtlasGraph, edge: &AtlasEdge) -> u8 {
    let src_is_doc = graph.nodes.get(edge.src as usize).is_some_and(|n| {
        matches!(
            n.kind,
            NodeKind::Document | NodeKind::Heading | NodeKind::Rationale | NodeKind::Adr
        )
    });
    let tgt_is_doc = graph.nodes.get(edge.tgt as usize).is_some_and(|n| {
        matches!(
            n.kind,
            NodeKind::Document | NodeKind::Heading | NodeKind::Rationale | NodeKind::Adr
        )
    });
    if src_is_doc || tgt_is_doc {
        return 0;
    }
    match edge.relation.as_str() {
        "calls" | "dispatches_to" | "implements" | "inherits" | "reads_from" | "writes_to"
        | "cobol_calls" | "cobol_copies" => 3,
        "defines" | "imports" => 2,
        _ => 1,
    }
}

fn hop_strength_of(edge: &AtlasEdge) -> f64 {
    let cs = if edge.confidence_score.is_finite() && edge.confidence_score > 0.0 {
        edge.confidence_score
    } else {
        edge.confidence.default_score()
    };
    let w = if edge.weight.is_finite() && edge.weight > 0.0 {
        edge.weight
    } else {
        1.0
    };
    cs * w.min(2.0)
}

/// Token-budgeted architectural subgraph query featuring:
/// - Character trigram + IDF squared-coverage scoring
/// - Per-term seed guarantee so multi-term queries preserve every concept
/// - Gated fuzzy fallback (Damerau-Levenshtein + Jaro-Winkler + identifier split)
/// - Hub-transit blocking so BFS does not explode through high-degree God Nodes
/// - Induced subgraph edges and seed-protected `(max_nodes, max_chars)` budget packing
pub fn query_subgraph(
    graph: &AtlasGraph,
    query: &str,
    max_nodes: usize,
    max_chars: usize,
    fuzzy: bool,
) -> QuerySubgraphResult {
    query_subgraph_filtered(
        graph,
        query,
        max_nodes,
        max_chars,
        fuzzy,
        &RustFilter::default(),
    )
}

/// Filtered variant of [`query_subgraph`] honoring [`RustFilter`] (`include_tests`,
/// `target_os`, `cfg_gate`, `decl_kind`).
pub fn query_subgraph_filtered(
    graph: &AtlasGraph,
    query: &str,
    max_nodes: usize,
    max_chars: usize,
    fuzzy: bool,
    filter: &RustFilter,
) -> QuerySubgraphResult {
    let index = WarmSearchIndex::build(graph);
    query_subgraph_indexed(graph, &index, query, max_nodes, max_chars, fuzzy, filter)
}

/// Warm-cached variant of [`query_subgraph_filtered`] reusing a precomputed [`WarmSearchIndex`]
/// so repeated MCP/warm queries avoid re-lowercasing, re-tokenizing, and re-trigramming nodes.
pub fn query_subgraph_indexed(
    graph: &AtlasGraph,
    index: &WarmSearchIndex,
    query: &str,
    max_nodes: usize,
    max_chars: usize,
    fuzzy: bool,
    filter: &RustFilter,
) -> QuerySubgraphResult {
    let n = graph.node_count();
    if n == 0 || max_nodes == 0 {
        return QuerySubgraphResult {
            query: query.to_string(),
            seed_ids: Vec::new(),
            node_ids: Vec::new(),
            edge_ids: Vec::new(),
            blocked_hubs: Vec::new(),
            used_fuzzy: false,
            approx_chars: 0,
            truncated: false,
            matched_seed_count: 0,
            rationale_max_bytes: None,
        };
    }

    let char_budget = if max_chars == 0 {
        usize::MAX
    } else {
        max_chars
    };
    let q_trim = query.trim();
    let q_lower = q_trim.to_ascii_lowercase();
    let terms = split_query_terms(q_trim);
    let q_trigrams = sorted_char_trigrams(&q_lower);

    let blobs = &index.blobs;
    let node_ident_tokens = &index.ident_tokens;
    let unfiltered = filter.is_unfiltered();
    let allowed: Vec<bool> = if unfiltered {
        vec![true; n]
    } else {
        graph
            .nodes
            .iter()
            .map(|nd| filter.matches_node(nd))
            .collect()
    };

    // Compute document frequency & IDF per query term using cached postings/blobs,
    // caching per-term bitmasks (up to 64 terms) to eliminate redundant O(N) re-scans
    // and O(N log T) binary searches in the scoring pass.
    let mut idfs = vec![1.0_f64; terms.len()];
    let mut term_best: Vec<Option<(u32, f64)>> = vec![None; terms.len()];
    let mut token_hit_mask = vec![0u64; n];
    let mut substr_hit_mask = vec![0u64; n];
    let mut substr_precomputed_mask: u64 = 0;
    for (ti, term) in terms.iter().enumerate() {
        let bit = if ti < 64 { 1u64 << ti } else { 0 };
        let df = if let Some(postings) = index.token_postings.get(term.as_str()) {
            let mut count = 0usize;
            for &nid in postings {
                let idx = nid as usize;
                if idx < n && allowed[idx] {
                    count += 1;
                    token_hit_mask[idx] |= bit;
                }
            }
            count
        } else {
            let mut count = 0usize;
            for (i, b) in blobs.iter().enumerate() {
                if allowed[i] && b.contains(term.as_str()) {
                    count += 1;
                    substr_hit_mask[i] |= bit;
                }
            }
            substr_precomputed_mask |= bit;
            count
        };
        idfs[ti] = ((n as f64 + 1.0) / (df as f64 + 1.0)).ln() + 1.0;
    }

    // Precompute trigram candidates via inverted postings so non-overlapping nodes cost O(1).
    let mut trigram_candidate = vec![false; n];
    for tri in &q_trigrams {
        if let Some(postings) = index.trigram_postings.get(tri) {
            for &nid in postings {
                let idx = nid as usize;
                if idx < n && allowed[idx] {
                    trigram_candidate[idx] = true;
                }
            }
        }
    }

    let mut scores = vec![0.0_f64; n];
    let mut term_matched_any = vec![false; terms.len()];
    let mut has_strong_exact = false;
    let q_lower_precomputed_bit = terms
        .iter()
        .position(|t| t == &q_lower)
        .filter(|&ti| ti < 64 && (substr_precomputed_mask & (1u64 << ti)) != 0)
        .map(|ti| 1u64 << ti);

    if q_trim.is_empty() {
        for (i, nd) in graph.nodes.iter().enumerate() {
            if !allowed[i] {
                continue;
            }
            scores[i] = nd.centrality * 10.0
                + (graph.degree(i as u32) as f64) * 0.25
                + if nd.is_god_node { 5.0 } else { 0.0 };
        }
    } else {
        for i in 0..n {
            if !allowed[i] {
                continue;
            }
            let blob = &blobs[i];
            let lbl_lower = &index.labels_lower[i];
            let cid_lower = &index.canonicals_lower[i];
            let tok_bits = token_hit_mask[i];
            let sub_bits = substr_hit_mask[i];

            let mut exact_bonus = 0.0_f64;
            let q_in_blob = match q_lower_precomputed_bit {
                Some(bit) => (sub_bits & bit) != 0,
                None => blob.contains(&q_lower),
            };
            if q_in_blob {
                if *cid_lower == q_lower || *lbl_lower == q_lower {
                    exact_bonus += 15.0;
                    has_strong_exact = true;
                } else if lbl_lower.contains(&q_lower) || cid_lower.contains(&q_lower) {
                    exact_bonus += 6.0;
                }
            }

            let mut matched_terms = 0usize;
            let mut idf_sum = 0.0_f64;
            for (ti, term) in terms.iter().enumerate() {
                let (token_hit, substr_hit) = if ti < 64 {
                    let bit = 1u64 << ti;
                    let th = (tok_bits & bit) != 0;
                    let sh = if th {
                        true
                    } else if (substr_precomputed_mask & bit) != 0 {
                        (sub_bits & bit) != 0
                    } else {
                        blob.contains(term.as_str())
                    };
                    (th, sh)
                } else {
                    let th = node_ident_tokens[i].binary_search(term).is_ok();
                    (th, th || blob.contains(term.as_str()))
                };
                if substr_hit {
                    term_matched_any[ti] = true;
                    matched_terms += 1;
                    let w = if token_hit { 1.35 } else { 1.0 };
                    let contrib = idfs[ti] * w;
                    idf_sum += contrib;
                    let term_score = contrib + if *lbl_lower == *term { 8.0 } else { 0.0 };
                    let replace = match term_best[ti] {
                        None => true,
                        Some((prev_id, prev_s)) => {
                            term_score > prev_s
                                || ((term_score - prev_s).abs() <= 1e-12 && (i as u32) < prev_id)
                        }
                    };
                    if replace {
                        term_best[ti] = Some((i as u32, term_score));
                    }
                }
            }

            let cov_sq = if terms.is_empty() {
                0.0
            } else {
                let c = matched_terms as f64 / terms.len() as f64;
                c * c
            };

            let tri_sim = if trigram_candidate[i] {
                sorted_trigram_jaccard(&q_trigrams, &index.label_trigrams[i])
            } else {
                0.0
            };

            let total = exact_bonus + idf_sum * cov_sq + tri_sim * 3.5;
            if total > 0.0 {
                scores[i] = total;
            }
        }
    }

    // Gated fuzzy fallback when enabled and exact/trigram hits are missing or incomplete.
    // Skip full-graph fuzzy work when an exact symbol/canonical match already satisfied all terms.
    let mut used_fuzzy = false;
    let exact_hit_count = scores.iter().filter(|&&s| s >= 1.5).count();
    let has_unmatched_term = terms
        .iter()
        .enumerate()
        .any(|(ti, t)| t.chars().count() >= 3 && !term_matched_any[ti]);

    if fuzzy
        && !q_trim.is_empty()
        && ((!has_strong_exact && exact_hit_count < 3) || has_unmatched_term)
    {
        let mut fuzzy_terms: Vec<(usize, &str)> = terms
            .iter()
            .enumerate()
            .filter(|(ti, t)| {
                t.chars().count() >= 3 && (!term_matched_any[*ti] || exact_hit_count == 0)
            })
            .map(|(ti, t)| (ti, t.as_str()))
            .collect();
        if fuzzy_terms.is_empty() && q_lower.chars().count() >= 3 {
            fuzzy_terms.push((0, q_lower.as_str()));
        }

        // On large graphs (>2048 nodes), pre-filter fuzzy candidates to nodes sharing at least
        // one trigram with any fuzzy term (avoids O(N*T*K) edit-distance matrix allocations).
        let use_tri_gate = n > 2048;
        let mut fuzzy_tri_hit = if use_tri_gate {
            let mut flags = vec![false; n];
            for &(_, qterm) in &fuzzy_terms {
                for tri in sorted_char_trigrams(qterm) {
                    if let Some(postings) = index.trigram_postings.get(&tri) {
                        for &nid in postings {
                            let idx = nid as usize;
                            if idx < n && allowed[idx] {
                                flags[idx] = true;
                            }
                        }
                    }
                }
            }
            flags
        } else {
            Vec::new()
        };

        for i in 0..n {
            if !allowed[i] || (use_tri_gate && !fuzzy_tri_hit[i]) {
                continue;
            }
            let lbl_lower = &index.labels_lower[i];
            let mut fuzzy_boost = 0.0_f64;
            for &(ti, qterm) in &fuzzy_terms {
                let qlen = qterm.chars().count();
                let max_edit = if qlen <= 5 { 1 } else { 2 };

                let mut best_sim = 0.0_f64;
                for cand in std::iter::once(lbl_lower.as_str())
                    .chain(node_ident_tokens[i].iter().map(String::as_str))
                {
                    let clen = cand.chars().count();
                    if clen < 3 || qlen.abs_diff(clen) > max_edit + 2 {
                        continue;
                    }
                    let jw = jaro_winkler(qterm, cand);
                    if jw < 0.60 && qlen > 5 {
                        continue;
                    }
                    let dl = damerau_levenshtein(qterm, cand);
                    if jw >= 0.80 || dl <= max_edit {
                        let dl_sim = 1.0 - (dl as f64 / qlen.max(clen) as f64);
                        let sim = 0.55 * jw + 0.45 * dl_sim;
                        if sim > best_sim {
                            best_sim = sim;
                        }
                    }
                }

                if best_sim >= 0.72 {
                    used_fuzzy = true;
                    let gain = best_sim * 4.5;
                    fuzzy_boost += gain;
                    if ti < term_best.len() {
                        let replace = match term_best[ti] {
                            None => true,
                            Some((_, prev_s)) => gain > prev_s,
                        };
                        if replace {
                            term_best[ti] = Some((i as u32, gain));
                        }
                    }
                }
            }
            if fuzzy_boost > 0.0 {
                scores[i] += fuzzy_boost;
            }
        }
        fuzzy_tri_hit.clear();
    }

    // Select seed nodes with per-term seed guarantee!
    let seed_cap = (max_nodes / 2).max(1).min(max_nodes);
    let mut seed_ids: Vec<u32> = Vec::new();
    let mut seed_set: HashSet<u32> = HashSet::new();

    // 1. Per-term guaranteed top seed first
    for best in term_best.into_iter().flatten() {
        if seed_ids.len() >= seed_cap {
            break;
        }
        if seed_set.insert(best.0) {
            seed_ids.push(best.0);
        }
    }

    // 2. Fill remaining seeds by overall score
    let mut ranked_all: Vec<(u32, f64)> = scores
        .iter()
        .enumerate()
        .filter(|&(_, &s)| s > 0.0)
        .map(|(i, &s)| (i as u32, s))
        .collect();
    ranked_all.sort_by(|a, b| {
        b.1.total_cmp(&a.1).then_with(|| {
            graph.nodes[a.0 as usize]
                .canonical_id
                .cmp(&graph.nodes[b.0 as usize].canonical_id)
        })
    });

    for (nid, _) in &ranked_all {
        if seed_ids.len() >= seed_cap {
            break;
        }
        if seed_set.insert(*nid) {
            seed_ids.push(*nid);
        }
    }

    // Re-sort seeds by score DESC so budget packing always protects highest-relevance seeds first.
    seed_ids.sort_by(|&a, &b| {
        scores[b as usize]
            .total_cmp(&scores[a as usize])
            .then_with(|| a.cmp(&b))
    });

    if seed_ids.is_empty() {
        return QuerySubgraphResult {
            query: query.to_string(),
            seed_ids: Vec::new(),
            node_ids: Vec::new(),
            edge_ids: Vec::new(),
            blocked_hubs: Vec::new(),
            used_fuzzy,
            approx_chars: 0,
            truncated: false,
            matched_seed_count: 0,
            rationale_max_bytes: None,
        };
    }

    // Hub-transit-blocked BFS expansion up to depth 2.
    let avg_deg = (2 * graph.edge_count()) / n.max(1);
    let hub_degree_threshold = if n >= 8 {
        (avg_deg * 8).max(40)
    } else {
        usize::MAX
    };

    let mut depth_map: HashMap<u32, usize> = HashMap::new();
    let mut rank_map: HashMap<u32, f64> = HashMap::new();
    let mut queue: VecDeque<(u32, usize)> = VecDeque::new();
    let mut blocked_hubs_set: BTreeSet<String> = BTreeSet::new();

    for &sid in &seed_ids {
        depth_map.insert(sid, 0);
        rank_map.insert(sid, scores[sid as usize]);
        queue.push_back((sid, 0));
    }

    while let Some((u, depth)) = queue.pop_front() {
        if depth >= 2 {
            continue;
        }
        // Hub-transit blocking: never expand BFS transit through a non-seed, non-matching God Node / hub.
        let is_hub = graph.nodes[u as usize].is_god_node || graph.degree(u) >= hub_degree_threshold;
        if !seed_set.contains(&u) && scores[u as usize] <= 0.0 && is_hub {
            if blocked_hubs_set.len() < 10 {
                blocked_hubs_set.insert(graph.nodes[u as usize].canonical_id.clone());
            }
            continue;
        }

        let mut incident: Vec<(u32, f64)> = Vec::new();
        for &eid in graph
            .out_edge_ids(u)
            .iter()
            .chain(graph.in_edge_ids(u).iter())
        {
            let Some(edge) = graph.edges.get(eid as usize) else {
                continue;
            };
            let v = if edge.src == u { edge.tgt } else { edge.src };
            if v == u || !allowed[v as usize] {
                continue;
            }
            let prio = edge_display_priority(graph, edge) as f64 * 0.25;
            incident.push((v, hop_strength_of(edge) + prio));
        }
        incident.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

        for (v, strength) in incident {
            let next_depth = depth + 1;
            let cand_rank = scores[v as usize] + strength / (next_depth as f64);
            if let std::collections::hash_map::Entry::Vacant(e) = depth_map.entry(v) {
                e.insert(next_depth);
                rank_map.insert(v, cand_rank);
                let v_is_hub =
                    graph.nodes[v as usize].is_god_node || graph.degree(v) >= hub_degree_threshold;
                if !seed_set.contains(&v) && scores[v as usize] <= 0.0 && v_is_hub {
                    if blocked_hubs_set.len() < 10 {
                        blocked_hubs_set.insert(graph.nodes[v as usize].canonical_id.clone());
                    }
                    // Include hub as leaf boundary, do NOT push to queue for transit.
                } else {
                    queue.push_back((v, next_depth));
                }
            } else if let Some(prev_rank) = rank_map.get_mut(&v) {
                if cand_rank > *prev_rank {
                    *prev_rank = cand_rank;
                }
            }
        }
    }

    // Order candidates: seeds first (protected), then hop-1, then hop-2.
    let mut candidates: Vec<(u32, usize, f64)> = depth_map
        .into_iter()
        .map(|(nid, d)| (nid, d, *rank_map.get(&nid).unwrap_or(&0.0)))
        .collect();
    candidates.sort_by(|a, b| {
        a.1.cmp(&b.1)
            .then_with(|| b.2.total_cmp(&a.2))
            .then_with(|| a.0.cmp(&b.0))
    });

    let blocked_hubs: Vec<String> = blocked_hubs_set.into_iter().collect();

    // Base JSON envelope overhead for exact compact `max_chars` packing.
    let envelope_base_chars = 160
        + query.len()
        + blocked_hubs.iter().map(|s| s.len() + 3).sum::<usize>()
        + if blocked_hubs.is_empty() { 0 } else { 32 };

    // Cap oversized per-node rationale strings under tight budgets so a single huge
    // rationale cannot evict the seed node (`AT-P2-13`).
    let initial_rationale_cap = if char_budget < usize::MAX {
        Some((char_budget / 4).clamp(48, 512))
    } else {
        None
    };

    // Seed-protected budget packing (`max_nodes`, `max_chars`) using actual compact JSON sizes.
    let mut selected_nodes: Vec<u32> = Vec::new();
    let mut selected_set: HashSet<u32> = HashSet::new();
    let mut approx_chars = envelope_base_chars;
    let mut truncated = false;

    for (nid, _depth, _) in candidates {
        if selected_nodes.len() >= max_nodes {
            truncated = true;
            break;
        }
        let is_seed = seed_set.contains(&nid);
        let node = &graph.nodes[nid as usize];
        if let (Some(cap), Some(ref rat)) = (initial_rationale_cap, &node.rationale) {
            if rat.len() > cap {
                truncated = true;
            }
        }
        let seed_entry_cost = if is_seed {
            node.canonical_id.len() + 3
        } else {
            0
        };
        let node_cost =
            exact_node_json_chars(graph, node, is_seed, initial_rationale_cap) + seed_entry_cost;
        let projected = approx_chars + node_cost;
        if projected > char_budget && !selected_nodes.is_empty() {
            truncated = true;
            continue;
        }

        selected_nodes.push(nid);
        selected_set.insert(nid);
        approx_chars = projected;
    }

    // Compute induced subgraph edges between selected nodes via CSR out-edges (O(selected * deg)
    // instead of scanning all |E| edges in large graphs), prioritizing real code/SQL/COBOL edges.
    let mut all_edge_ids: Vec<u32> = Vec::new();
    for &src_id in &selected_nodes {
        for &eid in graph.out_edge_ids(src_id) {
            if let Some(edge) = graph.edges.get(eid as usize) {
                if selected_set.contains(&edge.tgt) {
                    all_edge_ids.push(eid);
                }
            }
        }
    }
    all_edge_ids.sort_by(|&a, &b| {
        let ea = &graph.edges[a as usize];
        let eb = &graph.edges[b as usize];
        edge_display_priority(graph, eb)
            .cmp(&edge_display_priority(graph, ea))
            .then_with(|| eb.confidence.cmp(&ea.confidence))
            .then_with(|| hop_strength_of(eb).total_cmp(&hop_strength_of(ea)))
            .then_with(|| a.cmp(&b))
    });

    // Pack induced edges within remaining `char_budget` so actual serialized JSON never exceeds `max_chars`.
    let mut edge_ids: Vec<u32> = Vec::new();
    for eid in all_edge_ids {
        let edge_cost = exact_edge_json_chars(graph, &graph.edges[eid as usize]);
        if approx_chars + edge_cost > char_budget {
            truncated = true;
            continue;
        }
        edge_ids.push(eid);
        approx_chars += edge_cost;
    }

    let matched_seed_count = seed_ids.len();
    let kept_seeds: Vec<u32> = seed_ids
        .into_iter()
        .filter(|id| selected_set.contains(id))
        .collect();

    let mut result = QuerySubgraphResult {
        query: query.to_string(),
        seed_ids: kept_seeds,
        node_ids: selected_nodes,
        edge_ids,
        blocked_hubs,
        used_fuzzy,
        approx_chars: 0,
        truncated,
        matched_seed_count,
        rationale_max_bytes: initial_rationale_cap,
    };

    // Final exact verification pass against compact JSON length so `max_chars` is strictly respected.
    if char_budget < usize::MAX {
        loop {
            let actual = result.to_json(graph).to_json_string().len();
            result.approx_chars = actual;
            if actual <= char_budget {
                break;
            }
            if let Some(cap) = result.rationale_max_bytes {
                let any_long = result.node_ids.iter().any(|&nid| {
                    graph
                        .nodes
                        .get(nid as usize)
                        .and_then(|nd| nd.rationale.as_ref())
                        .is_some_and(|r| !r.is_empty())
                });
                if cap > 0 && any_long {
                    let next_cap = if cap > 128 {
                        128
                    } else if cap > 48 {
                        48
                    } else {
                        0
                    };
                    result.rationale_max_bytes = Some(next_cap);
                    result.truncated = true;
                    continue;
                }
            }
            if !result.edge_ids.is_empty() {
                result.edge_ids.pop();
                result.truncated = true;
            } else if !result.blocked_hubs.is_empty() {
                result.blocked_hubs.pop();
                result.truncated = true;
            } else if result.node_ids.len() > 1 {
                if let Some(removed) = result.node_ids.pop() {
                    result.seed_ids.retain(|&id| id != removed);
                    result.edge_ids.retain(|&eid| {
                        graph
                            .edges
                            .get(eid as usize)
                            .is_some_and(|e| e.src != removed && e.tgt != removed)
                    });
                }
                result.truncated = true;
            } else if !result.seed_ids.is_empty() {
                result.seed_ids.clear();
                result.truncated = true;
            } else if !result.node_ids.is_empty() {
                // Budget is smaller than even one full node entry: drop it so serialized JSON stays <= max_chars
                // while keeping `found: true` (via `matched_seed_count`) and zero dangling edges.
                result.node_ids.clear();
                result.edge_ids.clear();
                result.truncated = true;
            } else {
                result.truncated = true;
                break;
            }
        }
    } else {
        result.approx_chars = result.to_json(graph).to_json_string().len();
    }

    result
}

fn resolve_single_node(graph: &AtlasGraph, query: &str) -> Option<u32> {
    let q = query.trim();
    if q.is_empty() || graph.nodes.is_empty() {
        return None;
    }
    // 1. Exact canonical ID (case-sensitive, then case-insensitive)
    if let Some(&id) = graph.id_to_idx.get(q) {
        return Some(id);
    }
    let ql = q.to_ascii_lowercase();
    if let Some(node) = graph
        .nodes
        .iter()
        .find(|n| n.canonical_id.to_ascii_lowercase() == ql)
    {
        return Some(node.id);
    }
    // 2. Exact label (case-sensitive, then case-insensitive)
    if let Some(node) = graph.nodes.iter().find(|n| n.label == q) {
        return Some(node.id);
    }
    if let Some(node) = graph
        .nodes
        .iter()
        .find(|n| n.label.to_ascii_lowercase() == ql)
    {
        return Some(node.id);
    }
    // 3. Qualified suffix match (e.g. `Struct::method` or `module::fn`)
    let suffix = format!("::{ql}");
    if let Some(node) = graph
        .nodes
        .iter()
        .find(|n| n.canonical_id.to_ascii_lowercase().ends_with(&suffix))
    {
        return Some(node.id);
    }
    // 4. Whole-query tight typo rescue only (never splits into partial stopwords like `no`!)
    let qlen = ql.chars().count();
    if qlen < 4 || ql.contains(char::is_whitespace) {
        return None;
    }
    let max_edit = if qlen <= 5 { 1 } else { 2 };
    let mut best: Option<(u32, f64)> = None;
    for node in &graph.nodes {
        let lbl = node.label.to_ascii_lowercase();
        let clen = lbl.chars().count();
        if clen < 4 || qlen.abs_diff(clen) > max_edit {
            continue;
        }
        let dl = damerau_levenshtein(&ql, &lbl);
        if dl > max_edit {
            continue;
        }
        let jw = jaro_winkler(&ql, &lbl);
        let dl_sim = 1.0 - (dl as f64 / qlen.max(clen) as f64);
        if dl_sim >= 0.80 || jw >= 0.90 {
            let sim = 0.55 * jw + 0.45 * dl_sim;
            let replace = match best {
                None => true,
                Some((prev_id, prev_sim)) => {
                    sim > prev_sim || ((sim - prev_sim).abs() <= 1e-12 && node.id < prev_id)
                }
            };
            if replace {
                best = Some((node.id, sim));
            }
        }
    }
    best.map(|(id, _)| id)
}

/// Enumerate up to 256 simple shortest / near-shortest paths between `src_query` and `tgt_query`
/// and return the path maximizing the weakest-hop bottleneck edge strength.
pub fn shortest_path(
    graph: &AtlasGraph,
    src_query: &str,
    tgt_query: &str,
    max_depth: usize,
) -> Option<PathResult> {
    let src = resolve_single_node(graph, src_query)?;
    let tgt = resolve_single_node(graph, tgt_query)?;
    let n = graph.node_count();

    if src == tgt {
        let canon = graph.nodes[src as usize].canonical_id.clone();
        return Some(PathResult {
            src_canonical: canon.clone(),
            tgt_canonical: canon,
            node_ids: vec![src],
            hops: Vec::new(),
            weakest_hop_score: 1.0,
            paths_evaluated: 1,
        });
    }
    if max_depth == 0 {
        return None;
    }

    // Build undirected simple neighbor list storing best connecting edge per (u, v) pair.
    // Tuple: (neighbor, edge_id, directed_forward, strength)
    let mut adj: Vec<Vec<(u32, u32, bool, f64)>> = vec![Vec::new(); n];
    let mut best_edge: BTreeMap<(u32, u32), (u32, bool, f64)> = BTreeMap::new();
    for edge in &graph.edges {
        if edge.src == edge.tgt || (edge.src as usize) >= n || (edge.tgt as usize) >= n {
            continue;
        }
        let s = hop_strength_of(edge);
        let fwd_key = (edge.src, edge.tgt);
        let replace_fwd = match best_edge.get(&fwd_key) {
            None => true,
            Some(&(eid, _, prev_s)) => s > prev_s || ((s - prev_s).abs() <= 1e-12 && edge.id < eid),
        };
        if replace_fwd {
            best_edge.insert(fwd_key, (edge.id, true, s));
        }

        let rev_key = (edge.tgt, edge.src);
        let replace_rev = match best_edge.get(&rev_key) {
            None => true,
            Some(&(eid, prev_fwd, prev_s)) => {
                s > prev_s || ((s - prev_s).abs() <= 1e-12 && !prev_fwd && edge.id < eid)
            }
        };
        if replace_rev {
            best_edge.insert(rev_key, (edge.id, false, s));
        }
    }
    for ((u, v), (eid, fwd, s)) in best_edge {
        adj[u as usize].push((v, eid, fwd, s));
    }
    for list in &mut adj {
        // Explore stronger edges first so 256-path cap favors high-confidence paths.
        list.sort_by(|a, b| b.3.total_cmp(&a.3).then_with(|| a.0.cmp(&b.0)));
    }

    // BFS from `tgt` to get exact shortest remaining hops `dist_to_tgt[u]`.
    let mut dist_to_tgt = vec![usize::MAX; n];
    let mut q = VecDeque::new();
    dist_to_tgt[tgt as usize] = 0;
    q.push_back(tgt);
    while let Some(u) = q.pop_front() {
        let du = dist_to_tgt[u as usize];
        if du >= max_depth {
            continue;
        }
        for &(v, _, _, _) in &adj[u as usize] {
            if dist_to_tgt[v as usize] == usize::MAX {
                dist_to_tgt[v as usize] = du + 1;
                q.push_back(v);
            }
        }
    }

    let min_dist = dist_to_tgt[src as usize];
    if min_dist == usize::MAX || min_dist > max_depth {
        return None;
    }

    let search_max_depth = max_depth.min(min_dist.saturating_add(2));

    struct CandidatePath {
        node_ids: Vec<u32>,
        hops: Vec<PathHop>,
        weakest: f64,
        avg_strength: f64,
    }

    #[allow(clippy::too_many_arguments)]
    fn dfs_paths(
        graph: &AtlasGraph,
        adj: &[Vec<(u32, u32, bool, f64)>],
        dist_to_tgt: &[usize],
        cur: u32,
        tgt: u32,
        target_depth: usize,
        visited: &mut [bool],
        cur_nodes: &mut Vec<u32>,
        cur_hops: &mut Vec<PathHop>,
        cur_weakest: f64,
        cur_sum: f64,
        out: &mut Vec<CandidatePath>,
    ) {
        if out.len() >= MAX_SHORTEST_PATHS_EVALUATED {
            return;
        }
        let depth = cur_hops.len();
        if cur == tgt {
            if depth == target_depth {
                let avg = if depth == 0 {
                    1.0
                } else {
                    cur_sum / depth as f64
                };
                out.push(CandidatePath {
                    node_ids: cur_nodes.clone(),
                    hops: cur_hops.clone(),
                    weakest: cur_weakest,
                    avg_strength: avg,
                });
            }
            return;
        }
        let remaining = target_depth.saturating_sub(depth);
        if remaining == 0 || dist_to_tgt[cur as usize] > remaining {
            return;
        }

        for &(next, eid, fwd, strength) in &adj[cur as usize] {
            if out.len() >= MAX_SHORTEST_PATHS_EVALUATED {
                break;
            }
            if visited[next as usize] || dist_to_tgt[next as usize] > remaining - 1 {
                continue;
            }
            let edge = &graph.edges[eid as usize];
            visited[next as usize] = true;
            cur_nodes.push(next);
            cur_hops.push(PathHop {
                from_id: cur,
                to_id: next,
                edge_id: eid,
                relation: edge.relation.clone(),
                directed_forward: fwd,
                confidence: edge.confidence,
                hop_strength: strength,
            });
            dfs_paths(
                graph,
                adj,
                dist_to_tgt,
                next,
                tgt,
                target_depth,
                visited,
                cur_nodes,
                cur_hops,
                cur_weakest.min(strength),
                cur_sum + strength,
                out,
            );
            cur_hops.pop();
            cur_nodes.pop();
            visited[next as usize] = false;
        }
    }

    let mut candidates: Vec<CandidatePath> = Vec::new();
    let mut visited = vec![false; n];
    visited[src as usize] = true;
    let mut cur_nodes = vec![src];
    let mut cur_hops = Vec::new();

    for depth_limit in min_dist..=search_max_depth {
        if candidates.len() >= MAX_SHORTEST_PATHS_EVALUATED {
            break;
        }
        dfs_paths(
            graph,
            &adj,
            &dist_to_tgt,
            src,
            tgt,
            depth_limit,
            &mut visited,
            &mut cur_nodes,
            &mut cur_hops,
            f64::INFINITY,
            0.0,
            &mut candidates,
        );
    }

    let paths_evaluated = candidates.len();
    if paths_evaluated == 0 {
        return None;
    }

    candidates.sort_by(|a, b| {
        b.weakest
            .total_cmp(&a.weakest)
            .then_with(|| a.hops.len().cmp(&b.hops.len()))
            .then_with(|| b.avg_strength.total_cmp(&a.avg_strength))
            .then_with(|| a.node_ids.cmp(&b.node_ids))
    });

    let best = candidates.remove(0);
    Some(PathResult {
        src_canonical: graph.nodes[src as usize].canonical_id.clone(),
        tgt_canonical: graph.nodes[tgt as usize].canonical_id.clone(),
        node_ids: best.node_ids,
        hops: best.hops,
        weakest_hop_score: if best.weakest.is_finite() {
            best.weakest
        } else {
            1.0
        },
        paths_evaluated,
    })
}

/// Produce a structured architectural explanation of a concept/symbol, enriched with
/// community context, incoming/outgoing relationships, hyperedges, and attached memories.
pub fn explain_concept(graph: &AtlasGraph, query: &str, attached_memories: &[String]) -> JsonValue {
    explain_concept_filtered(graph, query, attached_memories, &RustFilter::default())
}

/// Filtered variant of [`explain_concept`] honoring [`RustFilter`] (`include_tests`,
/// `target_os`, `cfg_gate`, `decl_kind`) when resolving the concept and listing callers/callees.
pub fn explain_concept_filtered(
    graph: &AtlasGraph,
    query: &str,
    attached_memories: &[String],
    filter: &RustFilter,
) -> JsonValue {
    let anchor_opt = resolve_single_node_filtered(graph, query, filter);
    let Some(anchor_id) = anchor_opt else {
        return JsonValue::object(vec![
            ("found", JsonValue::Bool(false)),
            ("query", JsonValue::Str(query.to_string())),
            (
                "why_empty",
                JsonValue::Str(format!(
                    "No symbol or concept matched '{}' (searched {} nodes); check the name or call atlas_query_subgraph with a broader query.",
                    query,
                    graph.node_count()
                )),
            ),
            (
                "attached_memories",
                JsonValue::Array(
                    attached_memories
                        .iter()
                        .cloned()
                        .map(JsonValue::Str)
                        .collect(),
                ),
            ),
        ]);
    };

    let node = &graph.nodes[anchor_id as usize];
    let community_info = node.community.and_then(|cid| {
        graph.communities.iter().find(|c| c.id == cid).map(|c| {
            JsonValue::object(vec![
                ("cohesion", JsonValue::Float(c.cohesion)),
                ("id", JsonValue::Int(c.id as i64)),
                ("label", JsonValue::Str(c.label.clone())),
                ("member_count", JsonValue::Int(c.members.len() as i64)),
            ])
        })
    });

    let mut outgoing_by_rel: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut incoming_by_rel: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut cross_modal: Vec<JsonValue> = Vec::new();

    for &eid in graph.out_edge_ids(anchor_id) {
        if let Some(edge) = graph.edges.get(eid as usize) {
            if let Some(tgt) = graph.nodes.get(edge.tgt as usize) {
                if !filter.matches_node(tgt) {
                    continue;
                }
                outgoing_by_rel
                    .entry(edge.relation.clone())
                    .or_default()
                    .push(tgt.canonical_id.clone());
                if node.kind.is_non_code_modal() != tgt.kind.is_non_code_modal()
                    || matches!(
                        tgt.kind,
                        NodeKind::Table | NodeKind::Resource | NodeKind::Adr
                    )
                {
                    cross_modal.push(JsonValue::object(vec![
                        ("direction", JsonValue::Str("outgoing".into())),
                        ("kind", JsonValue::Str(tgt.kind.as_str().into())),
                        ("node", JsonValue::Str(tgt.canonical_id.clone())),
                        ("relation", JsonValue::Str(edge.relation.clone())),
                    ]));
                }
            }
        }
    }

    for &eid in graph.in_edge_ids(anchor_id) {
        if let Some(edge) = graph.edges.get(eid as usize) {
            if let Some(src) = graph.nodes.get(edge.src as usize) {
                if !filter.matches_node(src) {
                    continue;
                }
                incoming_by_rel
                    .entry(edge.relation.clone())
                    .or_default()
                    .push(src.canonical_id.clone());
                if node.kind.is_non_code_modal() != src.kind.is_non_code_modal()
                    || matches!(
                        src.kind,
                        NodeKind::Table | NodeKind::Resource | NodeKind::Adr
                    )
                {
                    cross_modal.push(JsonValue::object(vec![
                        ("direction", JsonValue::Str("incoming".into())),
                        ("kind", JsonValue::Str(src.kind.as_str().into())),
                        ("node", JsonValue::Str(src.canonical_id.clone())),
                        ("relation", JsonValue::Str(edge.relation.clone())),
                    ]));
                }
            }
        }
    }

    let map_to_obj = |m: BTreeMap<String, Vec<String>>| -> JsonValue {
        JsonValue::Object(
            m.into_iter()
                .map(|(rel, mut targets)| {
                    targets.sort();
                    targets.dedup();
                    (
                        rel,
                        JsonValue::Array(targets.into_iter().map(JsonValue::Str).collect()),
                    )
                })
                .collect(),
        )
    };

    let hyperedges = JsonValue::Array(
        graph
            .hyperedges
            .iter()
            .filter(|h| h.node_ids.contains(&anchor_id))
            .map(|h| {
                JsonValue::object(vec![
                    ("id", JsonValue::Str(h.id.clone())),
                    ("label", JsonValue::Str(h.label.clone())),
                    ("relation", JsonValue::Str(h.relation.clone())),
                ])
            })
            .collect(),
    );

    let mut fields = vec![
        (
            "attached_memories",
            JsonValue::Array(
                attached_memories
                    .iter()
                    .cloned()
                    .map(JsonValue::Str)
                    .collect(),
            ),
        ),
        ("canonical_id", JsonValue::Str(node.canonical_id.clone())),
        ("centrality", JsonValue::Float(node.centrality)),
        ("community", community_info.unwrap_or(JsonValue::Null)),
        ("cross_modal_links", JsonValue::Array(cross_modal)),
        ("degree", JsonValue::Int(graph.degree(anchor_id) as i64)),
        ("found", JsonValue::Bool(true)),
        ("hyperedges", hyperedges),
        ("incoming", map_to_obj(incoming_by_rel)),
        ("is_god_node", JsonValue::Bool(node.is_god_node)),
        ("kind", JsonValue::Str(node.kind.as_str().into())),
        ("label", JsonValue::Str(node.label.clone())),
        ("language", JsonValue::Str(node.language.clone())),
        ("outgoing", map_to_obj(outgoing_by_rel)),
        ("query", JsonValue::Str(query.to_string())),
        (
            "rationale",
            match &node.rationale {
                Some(r) => JsonValue::Str(r.clone()),
                None => JsonValue::Null,
            },
        ),
        ("repo", JsonValue::Str(node.repo.clone())),
        ("source_file", JsonValue::Str(node.source_file.clone())),
        ("source_line", JsonValue::Int(node.source_line as i64)),
    ];
    append_rust_node_fields(node, &mut fields);
    JsonValue::object(fields)
}

fn resolve_single_node_filtered(
    graph: &AtlasGraph,
    query: &str,
    filter: &RustFilter,
) -> Option<u32> {
    if filter.is_unfiltered() {
        return resolve_single_node(graph, query);
    }
    let q = query.trim();
    if q.is_empty() || graph.nodes.is_empty() {
        return None;
    }
    if let Some(&id) = graph.id_to_idx.get(q) {
        if filter.matches_node(&graph.nodes[id as usize]) {
            return Some(id);
        }
    }
    let ql = q.to_ascii_lowercase();
    if let Some(node) = graph
        .nodes
        .iter()
        .find(|n| filter.matches_node(n) && n.canonical_id.to_ascii_lowercase() == ql)
    {
        return Some(node.id);
    }
    if let Some(node) = graph
        .nodes
        .iter()
        .find(|n| filter.matches_node(n) && n.label == q)
    {
        return Some(node.id);
    }
    if let Some(node) = graph
        .nodes
        .iter()
        .find(|n| filter.matches_node(n) && n.label.to_ascii_lowercase() == ql)
    {
        return Some(node.id);
    }
    let suffix = format!("::{ql}");
    if let Some(node) = graph
        .nodes
        .iter()
        .find(|n| filter.matches_node(n) && n.canonical_id.to_ascii_lowercase().ends_with(&suffix))
    {
        return Some(node.id);
    }
    resolve_single_node(graph, query).filter(|&id| filter.matches_node(&graph.nodes[id as usize]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph::build_graph;
    use crate::types::{ExtractedUnit, RawEdge, RawNode};

    fn mk_node(id: &str, label: &str, file: &str) -> RawNode {
        RawNode {
            canonical_id: id.to_string(),
            label: label.to_string(),
            kind: NodeKind::Function,
            language: "rust".to_string(),
            source_file: file.to_string(),
            source_line: 1,
            confidence: Confidence::Extracted,
            rationale: None,
            metadata: BTreeMap::new(),
        }
    }

    fn mk_edge(src: &str, tgt: &str, rel: &str, conf: Confidence, score: f64) -> RawEdge {
        RawEdge {
            src_canonical: src.to_string(),
            tgt_canonical: tgt.to_string(),
            relation: rel.to_string(),
            confidence: conf,
            confidence_score: score,
            weight: 1.0,
            context: String::new(),
            source_file: "src/lib.rs".to_string(),
            source_location: "src/lib.rs:1".to_string(),
            metadata: BTreeMap::new(),
        }
    }

    #[test]
    fn query_subgraph_blocks_hub_transit_and_rescues_fuzzy_typos() {
        let nodes = vec![
            mk_node("auth::PaymentValidator", "PaymentValidator", "src/auth.rs"),
            mk_node("core::GodHub", "GodHub", "src/hub.rs"),
            mk_node("far::UnrelatedBilling", "UnrelatedBilling", "src/far.rs"),
            mk_node("auth::TokenCheck", "TokenCheck", "src/auth.rs"),
        ];
        let edges = vec![
            mk_edge(
                "auth::PaymentValidator",
                "core::GodHub",
                "calls",
                Confidence::Extracted,
                1.0,
            ),
            mk_edge(
                "core::GodHub",
                "far::UnrelatedBilling",
                "calls",
                Confidence::Extracted,
                1.0,
            ),
            mk_edge(
                "auth::PaymentValidator",
                "auth::TokenCheck",
                "calls",
                Confidence::Extracted,
                1.0,
            ),
        ];
        let mut g = build_graph(
            "demo",
            &[ExtractedUnit {
                source_file: "src/lib.rs".to_string(),
                content_sha256: "h".to_string(),
                language: "rust".to_string(),
                tier: "ast".to_string(),
                nodes,
                edges,
                hyperedges: Vec::new(),
                unresolved_calls: Vec::new(),
            }],
        );
        let hub_idx = g.id_to_idx["core::GodHub"] as usize;
        g.nodes[hub_idx].is_god_node = true;

        // Typo query rescued via fuzzy fallback + hub-transit blocking stops BFS at GodHub!
        let res = query_subgraph(&g, "PaymnetValidator", 10, 4000, true);
        assert!(res.used_fuzzy);
        let picked: HashSet<&str> = res
            .node_ids
            .iter()
            .map(|&id| g.nodes[id as usize].canonical_id.as_str())
            .collect();
        assert!(picked.contains("auth::PaymentValidator"));
        assert!(picked.contains("auth::TokenCheck"));
        assert!(picked.contains("core::GodHub"));
        assert!(!picked.contains("far::UnrelatedBilling"));
        assert!(res.blocked_hubs.contains(&"core::GodHub".to_string()));
    }

    #[test]
    fn shortest_path_maximizes_weakest_hop_over_ambiguous_shortcut() {
        let nodes = vec![
            mk_node("A", "StartNode", "src/a.rs"),
            mk_node("W", "WeakMid", "src/w.rs"),
            mk_node("S1", "StrongMid1", "src/s1.rs"),
            mk_node("S2", "StrongMid2", "src/s2.rs"),
            mk_node("B", "EndNode", "src/b.rs"),
        ];
        let edges = vec![
            // 2-hop path via W with AMBIGUOUS weak hop (0.30)
            mk_edge("A", "W", "calls", Confidence::Extracted, 1.0),
            mk_edge("W", "B", "calls", Confidence::Ambiguous, 0.30),
            // 3-hop path via S1 -> S2 with all EXTRACTED (1.0)
            mk_edge("A", "S1", "calls", Confidence::Extracted, 1.0),
            mk_edge("S1", "S2", "calls", Confidence::Extracted, 1.0),
            mk_edge("S2", "B", "calls", Confidence::Extracted, 1.0),
        ];
        let g = build_graph(
            "paths",
            &[ExtractedUnit {
                source_file: "src/lib.rs".to_string(),
                content_sha256: "p".to_string(),
                language: "rust".to_string(),
                tier: "ast".to_string(),
                nodes,
                edges,
                hyperedges: Vec::new(),
                unresolved_calls: Vec::new(),
            }],
        );

        let path = shortest_path(&g, "A", "B", 6).expect("path found");
        assert!(path.paths_evaluated >= 2);
        assert!((path.weakest_hop_score - 1.0).abs() < 1e-9);
        assert_eq!(path.hops.len(), 3);
    }

    #[test]
    fn explain_concept_includes_attached_memories() {
        let nodes = vec![mk_node("auth::Login", "Login", "src/auth.rs")];
        let g = build_graph(
            "demo",
            &[ExtractedUnit {
                source_file: "src/auth.rs".to_string(),
                content_sha256: "a".to_string(),
                language: "rust".to_string(),
                tier: "ast".to_string(),
                nodes,
                edges: Vec::new(),
                hyperedges: Vec::new(),
                unresolved_calls: Vec::new(),
            }],
        );
        let explained = explain_concept(&g, "Login", &["ADR: OAuth2 PKCE required".to_string()]);
        assert_eq!(
            explained.get("found").and_then(JsonValue::as_bool),
            Some(true)
        );
        let mems = explained
            .get("attached_memories")
            .and_then(JsonValue::as_array)
            .unwrap();
        assert_eq!(mems.len(), 1);
    }

    #[test]
    fn per_term_seed_guarantee_and_budget_packing() {
        let mut nodes = Vec::new();
        for i in 0..8 {
            nodes.push(mk_node(
                &format!("auth::auth_handler_{i}"),
                &format!("auth_handler_{i}"),
                "src/auth.rs",
            ));
        }
        nodes.push(mk_node(
            "billing::invoice_ledger",
            "invoice_ledger",
            "src/billing.rs",
        ));
        let g = build_graph(
            "budget",
            &[ExtractedUnit {
                source_file: "src/lib.rs".to_string(),
                content_sha256: "b".to_string(),
                language: "rust".to_string(),
                tier: "ast".to_string(),
                nodes,
                edges: Vec::new(),
                hyperedges: Vec::new(),
                unresolved_calls: Vec::new(),
            }],
        );

        // Even with max_nodes=4, BOTH "auth" and "invoice" terms must get guaranteed seeds!
        let res = query_subgraph(&g, "auth invoice", 4, 5000, false);
        let seeds: HashSet<&str> = res
            .seed_ids
            .iter()
            .map(|&id| g.nodes[id as usize].canonical_id.as_str())
            .collect();
        assert!(seeds.contains("billing::invoice_ledger"));
        assert!(seeds.iter().any(|s| s.starts_with("auth::")));

        // Tight char budget truncates gracefully while keeping top seed protected within budget.
        let tight = query_subgraph(&g, "auth invoice", 10, 420, false);
        assert!(!tight.node_ids.is_empty());
        assert!(tight.truncated);
        assert!(
            tight.to_compact_json_string(&g).len() <= 420,
            "tight subgraph exceeded 420 chars: {}",
            tight.to_compact_json_string(&g).len()
        );

        // Sub-node char budget drops even the last node so compact JSON stays strictly <= max_chars.
        let sub_node = query_subgraph(&g, "auth invoice", 10, 200, false);
        assert!(sub_node.truncated);
        assert!(sub_node.node_ids.is_empty());
        assert!(
            sub_node.to_compact_json_string(&g).len() <= 200,
            "sub-node subgraph exceeded 200 chars: {}",
            sub_node.to_compact_json_string(&g).len()
        );
    }

    #[test]
    fn explain_returns_found_false_for_missing_symbol_and_subgraph_honors_max_chars_and_headings() {
        let mut nodes = vec![
            mk_node("rust::src/a.rs::no_links", "no_links", "src/a.rs"),
            mk_node(
                "rust::src/a.rs::is_left_boundary_no_dash",
                "is_left_boundary_no_dash",
                "src/a.rs",
            ),
            mk_node(
                "rust::src/mesh.rs::QuadMesh_subdivide",
                "QuadMesh_subdivide",
                "src/mesh.rs",
            ),
        ];
        let mut edges = Vec::new();
        for i in 0..20 {
            let id = format!("rust::src/mesh.rs::subdiv_helper_{i:02}");
            nodes.push(mk_node(
                &id,
                &format!("subdiv_helper_{i:02}"),
                "src/mesh.rs",
            ));
            edges.push(mk_edge(
                "rust::src/mesh.rs::QuadMesh_subdivide",
                &id,
                "calls",
                Confidence::Extracted,
                1.0,
            ));
        }
        let g = build_graph(
            "answers",
            &[ExtractedUnit {
                source_file: "src/mesh.rs".to_string(),
                content_sha256: "ans".to_string(),
                language: "rust".to_string(),
                tier: "line_heuristics".to_string(),
                nodes,
                edges,
                hyperedges: Vec::new(),
                unresolved_calls: Vec::new(),
            }],
        );

        // 1. Missing symbol must return `found: false` with `why_empty` (NOT match `no_links`).
        let missing = explain_concept(&g, "no_such_symbol_zzz", &[]);
        assert_eq!(
            missing.get("found").and_then(JsonValue::as_bool),
            Some(false)
        );
        assert!(missing
            .get("why_empty")
            .and_then(JsonValue::as_str)
            .is_some());

        // 2. Compact serialized output strictly fits within `max_chars` (1500).
        let res = query_subgraph(&g, "subdivide", 24, 1500, true);
        let compact = res.to_compact_json_string(&g);
        assert!(
            compact.len() <= 1500,
            "compact JSON ({} bytes) exceeded max_chars 1500",
            compact.len()
        );
        // 3. Honest headings: never emits `blocked_hubs`, and matches appear under `nodes` & `seeds`.
        let parsed = res.to_json(&g);
        assert!(parsed.get("blocked_hubs").is_none());
        assert_eq!(parsed.get("found").and_then(JsonValue::as_bool), Some(true));
        let seeds = parsed.get("seeds").and_then(JsonValue::as_array).unwrap();
        assert!(seeds
            .iter()
            .any(|v| v.as_str() == Some("rust::src/mesh.rs::QuadMesh_subdivide")));

        // 4. Tight `max_chars` (500) trims `expansion_stopped_at_hubs` (populated via non-matching god hubs)
        //    so output stays strictly <= 500, and very tight `max_chars` (300) also stays <= 300.
        let mut hub_nodes = vec![mk_node(
            "rust::src/mesh.rs::QuadMesh_subdivide",
            "QuadMesh_subdivide",
            "src/mesh.rs",
        )];
        let mut hub_edges = Vec::new();
        for i in 0..10 {
            let id = format!("rust::src/router.rs::hub_router_dispatch_{i:02}");
            hub_nodes.push(mk_node(
                &id,
                &format!("hub_router_dispatch_{i:02}"),
                "src/router.rs",
            ));
            hub_edges.push(mk_edge(
                "rust::src/mesh.rs::QuadMesh_subdivide",
                &id,
                "calls",
                Confidence::Extracted,
                1.0,
            ));
        }
        let mut hub_graph = build_graph(
            "hub-budget",
            &[ExtractedUnit {
                source_file: "src/mesh.rs".to_string(),
                content_sha256: "hb".to_string(),
                language: "rust".to_string(),
                tier: "line_heuristics".to_string(),
                nodes: hub_nodes,
                edges: hub_edges,
                hyperedges: Vec::new(),
                unresolved_calls: Vec::new(),
            }],
        );
        for node in &mut hub_graph.nodes {
            if node.label.starts_with("hub_router_dispatch_") {
                node.is_god_node = true;
            }
        }
        let untrimmed = query_subgraph(&hub_graph, "subdivide", 24, 12_000, false);
        assert_eq!(
            untrimmed.blocked_hubs.len(),
            10,
            "non-matching god hubs must populate expansion_stopped_at_hubs"
        );
        let tight = query_subgraph(&hub_graph, "subdivide", 24, 500, false);
        let tight_compact = tight.to_compact_json_string(&hub_graph);
        assert!(
            tight_compact.len() <= 500,
            "tight max_chars 500 was exceeded ({} bytes): {tight_compact}",
            tight_compact.len()
        );
        assert!(
            tight.blocked_hubs.len() < untrimmed.blocked_hubs.len(),
            "tight max_chars must trim expansion_stopped_at_hubs"
        );
        let tiny = query_subgraph(&hub_graph, "subdivide", 24, 300, false);
        let tiny_compact = tiny.to_compact_json_string(&hub_graph);
        assert!(
            tiny_compact.len() <= 300,
            "tiny max_chars 300 was exceeded ({} bytes): {tiny_compact}",
            tiny_compact.len()
        );
    }
}
