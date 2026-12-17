//! Deterministic pure-`std` Leiden + integer-indexed Louvain community detection.
//!
//! Features:
//! - Canonical node ordering and `0.5x` attenuation on `AMBIGUOUS` edges
//! - Optional `--exclude-hubs` hub outlier exclusion preserving stranded nodes in their strongest neighbor's community
//! - Leiden refinement guaranteeing internally connected communities
//! - 2-pass oversized / low-cohesion community splitting (`max_community_size`, `min_cohesion`)
//! - 64-bit XOR topology hashing + greedy 1-to-1 cross-build community ID stability via max Jaccard overlap
//! - `.sig` strict-majority human-readable community label derivation & persistence

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::path::Path;

use crate::graph::atomic_write_bytes;
use crate::types::{AtlasGraph, CommunityInfo, Confidence};
use crate::velum::crypto::sha256;
use crate::velum::json::JsonValue;

/// Configuration for deterministic Leiden + Louvain clustering.
#[derive(Debug, Clone)]
pub struct ClusterConfig {
    pub exclude_hubs: bool,
    pub max_community_size: usize,
    pub min_cohesion: f64,
    pub resolution: f64,
}

impl Default for ClusterConfig {
    fn default() -> Self {
        Self {
            exclude_hubs: false,
            max_community_size: 40,
            min_cohesion: 0.25,
            resolution: 1.0,
        }
    }
}

/// Persistent `.sig` strict-majority label cache mapping community signatures to stable labels.
#[derive(Debug, Clone, Default)]
pub struct SigLabelCache {
    labels: BTreeMap<String, String>,
}

impl SigLabelCache {
    pub fn load(path: &Path) -> Self {
        let mut labels = BTreeMap::new();
        if let Ok(raw) = fs::read_to_string(path) {
            if let Ok(val) = JsonValue::parse(&raw) {
                if let Some(entries) = val.as_object() {
                    for (k, v) in entries {
                        if let Some(s) = v.as_str() {
                            labels.insert(k.clone(), s.to_string());
                        }
                    }
                }
            } else {
                // Support simple line-oriented `sig\tlabel` format as well.
                for line in raw.lines() {
                    if let Some((sig, lbl)) = line.split_once('\t') {
                        let s = sig.trim();
                        let l = lbl.trim();
                        if !s.is_empty() && !l.is_empty() {
                            labels.insert(s.to_string(), l.to_string());
                        }
                    }
                }
            }
        }
        Self { labels }
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        let entries: Vec<(String, JsonValue)> = self
            .labels
            .iter()
            .map(|(k, v)| (k.clone(), JsonValue::Str(v.clone())))
            .collect();
        let text = JsonValue::Object(entries).to_json_pretty();
        atomic_write_bytes(path, text.as_bytes())
    }

    pub fn get(&self, sig: &str) -> Option<&str> {
        self.labels.get(sig).map(String::as_str)
    }

    pub fn insert(&mut self, sig: String, label: String) {
        if !sig.is_empty() && !label.is_empty() {
            self.labels.insert(sig, label);
        }
    }
}

fn hash64(data: &[u8]) -> u64 {
    let digest = sha256(data);
    u64::from_le_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ])
}

/// Compute a deterministic order-independent 64-bit XOR topology hash over nodes and edges.
pub fn topology_hash(graph: &AtlasGraph) -> u64 {
    let mut acc: u64 = 0x9e37_79b9_7f4a_7c15;
    for node in &graph.nodes {
        let mut buf = Vec::with_capacity(node.canonical_id.len() + 4);
        buf.extend_from_slice(b"N:");
        buf.extend_from_slice(node.canonical_id.as_bytes());
        acc ^= hash64(&buf);
    }
    for edge in &graph.edges {
        let s = graph
            .nodes
            .get(edge.src as usize)
            .map(|n| n.canonical_id.as_str())
            .unwrap_or("");
        let t = graph
            .nodes
            .get(edge.tgt as usize)
            .map(|n| n.canonical_id.as_str())
            .unwrap_or("");
        let w = effective_edge_weight(edge);
        let key = format!("E:{s}|{t}|{}|{:016x}", edge.relation, w.to_bits());
        acc ^= hash64(key.as_bytes());
    }
    acc
}

fn effective_edge_weight(edge: &crate::types::AtlasEdge) -> f64 {
    let base = if edge.weight.is_finite() && edge.weight > 0.0 {
        edge.weight
    } else {
        1.0
    };
    let mult = match edge.confidence {
        Confidence::Extracted => 1.0,
        Confidence::Inferred => 0.85,
        Confidence::Ambiguous => 0.5,
    };
    base * mult
}

/// Build symmetric undirected weighted adjacency list `adj[u] = Vec<(v, weight)>` sorted by `v`.
fn build_undirected_adj(
    graph: &AtlasGraph,
    excluded: &[bool],
) -> (Vec<Vec<(usize, f64)>>, Vec<f64>) {
    let n = graph.node_count();
    let mut maps: Vec<BTreeMap<usize, f64>> = vec![BTreeMap::new(); n];
    let mut self_loops = vec![0.0_f64; n];

    for edge in &graph.edges {
        let u = edge.src as usize;
        let v = edge.tgt as usize;
        if u >= n || v >= n {
            continue;
        }
        if excluded[u] || excluded[v] {
            continue;
        }
        let w = effective_edge_weight(edge);
        if u == v {
            self_loops[u] += w;
        } else {
            *maps[u].entry(v).or_insert(0.0) += w;
            *maps[v].entry(u).or_insert(0.0) += w;
        }
    }

    let adj = maps
        .into_iter()
        .map(|m| m.into_iter().collect::<Vec<(usize, f64)>>())
        .collect();
    (adj, self_loops)
}

fn detect_hub_outliers(graph: &AtlasGraph) -> Vec<bool> {
    let n = graph.node_count();
    let mut excluded = vec![false; n];
    if n < 6 {
        return excluded;
    }
    let degrees: Vec<usize> = (0..n).map(|i| graph.degree(i as u32)).collect();
    let sum: usize = degrees.iter().sum();
    let mean = sum as f64 / n as f64;
    let var = degrees
        .iter()
        .map(|&d| {
            let diff = d as f64 - mean;
            diff * diff
        })
        .sum::<f64>()
        / n as f64;
    let stddev = var.sqrt();
    let threshold = (mean + 2.0 * stddev).max(5.0);

    let mut flagged = 0usize;
    for (i, &deg) in degrees.iter().enumerate() {
        if deg as f64 > threshold {
            excluded[i] = true;
            flagged += 1;
        }
    }
    // Never exclude more than 20% of the graph.
    if flagged * 5 > n {
        let mut ranked: Vec<(usize, usize)> = degrees.into_iter().enumerate().collect();
        ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        excluded.fill(false);
        let cap = (n / 5).max(1);
        for &(idx, deg) in ranked.iter().take(cap) {
            if deg as f64 > threshold {
                excluded[idx] = true;
            }
        }
    }
    excluded
}

/// Integer-indexed Louvain fast local move phase on canonical node order `0..n`.
fn local_move_phase(
    adj: &[Vec<(usize, f64)>],
    self_loops: &[f64],
    comm: &mut [usize],
    resolution: f64,
) -> bool {
    let n = adj.len();
    if n <= 1 {
        return false;
    }

    let mut deg = vec![0.0_f64; n];
    let mut m2 = 0.0_f64;
    for u in 0..n {
        let d: f64 = adj[u].iter().map(|&(_, w)| w).sum::<f64>() + 2.0 * self_loops[u];
        deg[u] = d;
        m2 += d;
    }
    if m2 <= 0.0 {
        return false;
    }

    let max_c = comm.iter().copied().max().unwrap_or(0) + 1;
    let mut tot_weight = vec![0.0_f64; max_c.max(n)];
    for u in 0..n {
        tot_weight[comm[u]] += deg[u];
    }

    let mut queue: VecDeque<usize> = (0..n).collect();
    let mut in_queue = vec![true; n];
    let mut comm_weights = vec![0.0_f64; tot_weight.len()];
    let mut touched = Vec::with_capacity(32);
    let mut any_moved = false;
    let max_visits = n.saturating_mul(25).max(64);
    let mut visits = 0usize;

    while let Some(u) = queue.pop_front() {
        in_queue[u] = false;
        visits += 1;
        if visits > max_visits {
            break;
        }
        if adj[u].is_empty() {
            continue;
        }

        let old_c = comm[u];
        let k_u = deg[u];
        tot_weight[old_c] -= k_u;

        for &(v, w) in &adj[u] {
            let cv = comm[v];
            if comm_weights[cv] == 0.0 {
                touched.push(cv);
            }
            comm_weights[cv] += w;
        }
        if comm_weights[old_c] == 0.0 {
            touched.push(old_c);
        }
        touched.sort_unstable();

        let k_u_old = comm_weights[old_c];
        let base_score = k_u_old - resolution * k_u * tot_weight[old_c] / m2;

        let mut best_c = old_c;
        let mut best_gain = 0.0_f64;

        for &c in &touched {
            let k_u_c = comm_weights[c];
            let score = k_u_c - resolution * k_u * tot_weight[c] / m2;
            let gain = score - base_score;
            if gain > best_gain + 1e-12
                || ((gain - best_gain).abs() <= 1e-12 && gain > 1e-12 && c < best_c)
            {
                best_gain = gain;
                best_c = c;
            }
        }

        for &c in &touched {
            comm_weights[c] = 0.0;
        }
        touched.clear();

        comm[u] = best_c;
        tot_weight[best_c] += k_u;

        if best_c != old_c {
            any_moved = true;
            for &(v, _) in &adj[u] {
                if comm[v] != best_c && !in_queue[v] {
                    in_queue[v] = true;
                    queue.push_back(v);
                }
            }
        }
    }

    any_moved
}

/// Leiden refinement: split any disconnected community into its internally connected components
/// and re-compact community IDs canonically (`0..k` by smallest member node ID).
fn refine_connected_communities(adj: &[Vec<(usize, f64)>], comm: &mut [usize]) -> usize {
    let n = adj.len();
    let mut visited = vec![false; n];
    let mut refined = vec![0usize; n];
    let mut next_id = 0usize;
    let mut queue = VecDeque::new();

    for start in 0..n {
        if visited[start] {
            continue;
        }
        let target_c = comm[start];
        visited[start] = true;
        refined[start] = next_id;
        queue.push_back(start);

        while let Some(u) = queue.pop_front() {
            for &(v, w) in &adj[u] {
                if w > 0.0 && !visited[v] && comm[v] == target_c {
                    visited[v] = true;
                    refined[v] = next_id;
                    queue.push_back(v);
                }
            }
        }
        next_id += 1;
    }

    comm.copy_from_slice(&refined);
    next_id
}

/// Run hierarchical Leiden + integer-indexed Louvain on an undirected weighted graph.
fn run_leiden_hierarchy(
    base_adj: &[Vec<(usize, f64)>],
    base_loops: &[f64],
    resolution: f64,
) -> Vec<usize> {
    let n = base_adj.len();
    if n == 0 {
        return Vec::new();
    }
    if n == 1 {
        return vec![0];
    }

    let mut node_to_global: Vec<usize> = (0..n).collect();
    let mut cur_adj = base_adj.to_vec();
    let mut cur_loops = base_loops.to_vec();

    for _level in 0..16 {
        let cur_n = cur_adj.len();
        let mut comm: Vec<usize> = (0..cur_n).collect();
        let moved = local_move_phase(&cur_adj, &cur_loops, &mut comm, resolution);
        let num_comms = refine_connected_communities(&cur_adj, &mut comm);

        for g in &mut node_to_global {
            *g = comm[*g];
        }

        if !moved || num_comms >= cur_n || num_comms <= 1 {
            break;
        }

        // Aggregate super-nodes
        let mut super_maps: Vec<BTreeMap<usize, f64>> = vec![BTreeMap::new(); num_comms];
        let mut super_loops = vec![0.0_f64; num_comms];
        for u in 0..cur_n {
            let cu = comm[u];
            super_loops[cu] += cur_loops[u];
            for &(v, w) in &cur_adj[u] {
                let cv = comm[v];
                if cu == cv {
                    // Undirected edge counted from both u and v -> add half to self-loop weight.
                    super_loops[cu] += 0.5 * w;
                } else {
                    *super_maps[cu].entry(cv).or_insert(0.0) += w;
                }
            }
        }
        cur_adj = super_maps
            .into_iter()
            .map(|m| m.into_iter().collect::<Vec<(usize, f64)>>())
            .collect();
        cur_loops = super_loops;
    }

    // Final connectivity guarantee on original graph.
    refine_connected_communities(base_adj, &mut node_to_global);
    node_to_global
}

fn compute_comm_stats(
    graph: &AtlasGraph,
    comm: &[usize],
) -> BTreeMap<usize, (Vec<u32>, usize, usize, f64)> {
    let mut members_map: BTreeMap<usize, Vec<u32>> = BTreeMap::new();
    for (i, &c) in comm.iter().enumerate() {
        members_map.entry(c).or_default().push(i as u32);
    }
    let mut internal_map: BTreeMap<usize, usize> = BTreeMap::new();
    let mut external_map: BTreeMap<usize, usize> = BTreeMap::new();
    for edge in &graph.edges {
        let u = edge.src as usize;
        let v = edge.tgt as usize;
        if u >= comm.len() || v >= comm.len() {
            continue;
        }
        let cu = comm[u];
        let cv = comm[v];
        if cu == cv {
            *internal_map.entry(cu).or_insert(0) += 1;
        } else {
            *external_map.entry(cu).or_insert(0) += 1;
            *external_map.entry(cv).or_insert(0) += 1;
        }
    }

    let mut out = BTreeMap::new();
    for (c, members) in members_map {
        let internal = *internal_map.get(&c).unwrap_or(&0);
        let external = *external_map.get(&c).unwrap_or(&0);
        let cohesion = if internal + external == 0 {
            if members.len() <= 1 {
                1.0
            } else {
                0.0
            }
        } else {
            (2.0 * internal as f64) / (2.0 * internal as f64 + external as f64)
        };
        out.insert(c, (members, internal, external, cohesion));
    }
    out
}

/// 2-pass split of oversized (`> max_community_size`) or low-cohesion (`< min_cohesion`) communities.
fn split_oversized_and_low_cohesion(
    graph: &AtlasGraph,
    full_adj: &[Vec<(usize, f64)>],
    full_loops: &[f64],
    comm: &mut [usize],
    config: &ClusterConfig,
) {
    let pass_resolutions = [config.resolution * 1.6, config.resolution * 2.4];

    for &res in &pass_resolutions {
        let stats = compute_comm_stats(graph, comm);
        let mut next_comm_id = comm.iter().copied().max().unwrap_or(0) + 1;
        let mut changed = false;

        for (_cid, (members, _internal, _external, cohesion)) in stats {
            let needs_split = members.len() > config.max_community_size
                || (members.len() >= 4 && cohesion < config.min_cohesion);
            if !needs_split || members.len() < 4 {
                continue;
            }

            let mut local_idx: HashMap<usize, usize> = HashMap::with_capacity(members.len());
            for (li, &nid) in members.iter().enumerate() {
                local_idx.insert(nid as usize, li);
            }
            let sub_n = members.len();
            let mut sub_adj: Vec<Vec<(usize, f64)>> = vec![Vec::new(); sub_n];
            let mut sub_loops = vec![0.0_f64; sub_n];

            for (li, &nid) in members.iter().enumerate() {
                let u = nid as usize;
                sub_loops[li] = full_loops[u];
                for &(v, w) in &full_adj[u] {
                    if let Some(&lj) = local_idx.get(&v) {
                        sub_adj[li].push((lj, w));
                    }
                }
            }

            let mut sub_comm = run_leiden_hierarchy(&sub_adj, &sub_loops, res);
            let distinct: BTreeSet<usize> = sub_comm.iter().copied().collect();

            // If Leiden still didn't split an oversized cluster, apply a deterministic BFS bisection fallback.
            if distinct.len() <= 1 && members.len() > config.max_community_size {
                sub_comm = deterministic_bfs_bisect(&sub_adj);
            }

            let distinct_after: BTreeSet<usize> = sub_comm.iter().copied().collect();
            if distinct_after.len() > 1 {
                let mut remap: HashMap<usize, usize> = HashMap::new();
                for (li, &nid) in members.iter().enumerate() {
                    let sc = sub_comm[li];
                    let assigned = *remap.entry(sc).or_insert_with(|| {
                        let id = next_comm_id;
                        next_comm_id += 1;
                        id
                    });
                    comm[nid as usize] = assigned;
                }
                changed = true;
            }
        }

        if !changed {
            break;
        }
        compact_communities_canonical(comm);
    }
}

fn deterministic_bfs_bisect(adj: &[Vec<(usize, f64)>]) -> Vec<usize> {
    let n = adj.len();
    let half = n / 2;
    let mut visited = vec![false; n];
    let mut order = Vec::with_capacity(n);
    let mut queue = VecDeque::new();

    for start in 0..n {
        if visited[start] {
            continue;
        }
        visited[start] = true;
        queue.push_back(start);
        while let Some(u) = queue.pop_front() {
            order.push(u);
            for &(v, _) in &adj[u] {
                if !visited[v] {
                    visited[v] = true;
                    queue.push_back(v);
                }
            }
        }
    }

    let mut out = vec![0usize; n];
    for (pos, &node) in order.iter().enumerate() {
        out[node] = if pos < half { 0 } else { 1 };
    }
    out
}

fn compact_communities_canonical(comm: &mut [usize]) {
    let mut remap: HashMap<usize, usize> = HashMap::new();
    let mut next_id = 0usize;
    for c in comm.iter_mut() {
        let mapped = *remap.entry(*c).or_insert_with(|| {
            let id = next_id;
            next_id += 1;
            id
        });
        *c = mapped;
    }
}

/// Reattach excluded hubs and stranded singletons into their strongest neighbor's community.
fn reattach_excluded_and_stranded(
    full_adj: &[Vec<(usize, f64)>],
    excluded: &[bool],
    comm: &mut [usize],
) {
    let n = comm.len();
    let mut comm_sizes: HashMap<usize, usize> = HashMap::new();
    for (u, &c) in comm.iter().enumerate() {
        if !excluded[u] {
            *comm_sizes.entry(c).or_insert(0) += 1;
        }
    }

    // First reattach stranded non-hub nodes (singletons left stranded because their neighbors were hubs).
    for u in 0..n {
        if excluded[u] || *comm_sizes.get(&comm[u]).unwrap_or(&0) > 1 {
            continue;
        }
        if let Some(best_c) = strongest_neighbor_community(u, full_adj, excluded, comm, false) {
            comm[u] = best_c;
            *comm_sizes.entry(best_c).or_insert(0) += 1;
        }
    }

    // Then attach excluded hub nodes themselves to their strongest connected community.
    for u in 0..n {
        if !excluded[u] {
            continue;
        }
        if let Some(best_c) = strongest_neighbor_community(u, full_adj, excluded, comm, true) {
            comm[u] = best_c;
        }
    }

    compact_communities_canonical(comm);
}

fn strongest_neighbor_community(
    u: usize,
    full_adj: &[Vec<(usize, f64)>],
    excluded: &[bool],
    comm: &[usize],
    prefer_non_excluded: bool,
) -> Option<usize> {
    let mut scores: BTreeMap<usize, f64> = BTreeMap::new();
    for &(v, w) in &full_adj[u] {
        if prefer_non_excluded && excluded[v] {
            continue;
        }
        *scores.entry(comm[v]).or_insert(0.0) += w;
    }
    if scores.is_empty() && prefer_non_excluded {
        for &(v, w) in &full_adj[u] {
            *scores.entry(comm[v]).or_insert(0.0) += w;
        }
    }
    scores
        .into_iter()
        .max_by(|(c1, w1), (c2, w2)| w1.total_cmp(w2).then_with(|| c2.cmp(c1)))
        .map(|(c, _)| c)
}

/// Encode a deterministic signature containing XOR hash + sorted truncated canonical-ID hashes
/// so cross-build Jaccard overlap works even when `u32` node IDs shift between builds.
fn compute_community_signature(graph: &AtlasGraph, members: &[u32]) -> (String, BTreeSet<String>) {
    let mut xor_acc = 0u64;
    let mut tokens: BTreeSet<String> = BTreeSet::new();
    for &nid in members {
        if let Some(node) = graph.nodes.get(nid as usize) {
            let h = hash64(node.canonical_id.as_bytes());
            xor_acc ^= h;
            tokens.insert(format!("{:08x}", (h & 0xffff_ffff) as u32));
        }
    }
    let mut listed = String::new();
    for (i, tok) in tokens.iter().take(256).enumerate() {
        if i > 0 {
            listed.push(',');
        }
        listed.push_str(tok);
    }
    let sig = format!("v1:{xor_acc:016x}:{listed}");
    (sig, tokens)
}

fn parse_signature_tokens(sig: &str) -> Option<BTreeSet<String>> {
    let rest = sig.strip_prefix("v1:")?;
    let (_, list) = rest.split_once(':')?;
    let mut set = BTreeSet::new();
    for tok in list.split(',') {
        if !tok.is_empty() {
            set.insert(tok.to_string());
        }
    }
    if set.is_empty() {
        None
    } else {
        Some(set)
    }
}

fn jaccard_str_sets(a: &BTreeSet<String>, b: &BTreeSet<String>) -> f64 {
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let inter = a.intersection(b).count();
    let union = a.len() + b.len() - inter;
    if union == 0 {
        0.0
    } else {
        inter as f64 / union as f64
    }
}

fn jaccard_u32_slices(a: &[u32], b: &[u32]) -> f64 {
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let sa: BTreeSet<u32> = a.iter().copied().collect();
    let sb: BTreeSet<u32> = b.iter().copied().collect();
    let inter = sa.intersection(&sb).count();
    let union = sa.len() + sb.len() - inter;
    if union == 0 {
        0.0
    } else {
        inter as f64 / union as f64
    }
}

fn is_generic_label_token(tok: &str) -> bool {
    matches!(
        tok,
        "" | "src"
            | "lib"
            | "mod"
            | "main"
            | "index"
            | "app"
            | "pkg"
            | "internal"
            | "common"
            | "util"
            | "utils"
            | "helpers"
            | "helper"
            | "core"
            | "base"
            | "rs"
            | "py"
            | "ts"
            | "tsx"
            | "js"
            | "jsx"
            | "go"
            | "java"
            | "cpp"
            | "cc"
            | "hpp"
            | "cs"
            | "rb"
            | "php"
            | "sh"
            | "sql"
            | "tf"
            | "md"
            | "cbl"
            | "cob"
            | "cpy"
            | "json"
            | "yaml"
            | "yml"
            | "toml"
            | "fn"
            | "get"
            | "set"
            | "new"
            | "init"
            | "run"
            | "test"
            | "tests"
            | "spec"
            | "default"
            | "external"
            | "unknown"
    )
}

fn split_identifier_tokens(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut prev_lower = false;

    for ch in s.chars() {
        if !ch.is_alphanumeric() {
            if !cur.is_empty() {
                out.push(cur.to_ascii_lowercase());
                cur.clear();
            }
            prev_lower = false;
            continue;
        }
        if ch.is_uppercase() && prev_lower && !cur.is_empty() {
            out.push(cur.to_ascii_lowercase());
            cur.clear();
        }
        cur.push(ch);
        prev_lower = ch.is_lowercase();
    }
    if !cur.is_empty() {
        out.push(cur.to_ascii_lowercase());
    }
    out
}

fn title_case(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
        None => String::new(),
    }
}

/// Ceiling on readable community count scaled to graph size `n`.
pub fn max_readable_communities(n: usize) -> usize {
    if n <= 12 {
        return n.max(1);
    }
    ((n as f64).sqrt().ceil() as usize).clamp(8, 64)
}

fn min_community_size(n: usize) -> usize {
    if n <= 12 {
        2
    } else {
        (((n as f64).sqrt() * 0.25).round() as usize).clamp(3, 25)
    }
}

fn comm_uf_find(parent: &mut HashMap<usize, usize>, mut x: usize) -> usize {
    let mut root = x;
    while let Some(&p) = parent.get(&root) {
        if p == root {
            break;
        }
        root = p;
    }
    while let Some(&p) = parent.get(&x) {
        if p == root {
            break;
        }
        parent.insert(x, root);
        x = p;
    }
    root
}

/// Folds singletons and tiny communities into their strongest neighbor (or a single named
/// remainder community when disconnected), and enforces a readable ceiling scaled to `n`.
/// Returns `Some(canonical_remainder_comm_idx)` if a remainder community was created.
fn fold_tiny_and_enforce_ceiling(
    full_adj: &[Vec<(usize, f64)>],
    comm: &mut [usize],
    n: usize,
) -> Option<usize> {
    if n <= 2 {
        return None;
    }
    let min_sz = min_community_size(n);
    let ceiling = max_readable_communities(n);

    // Phase A: Fold connected tiny communities (< min_sz) into their strongest connected neighbor.
    for _ in 0..3 {
        let mut sizes: HashMap<usize, usize> = HashMap::new();
        for &c in comm.iter() {
            *sizes.entry(c).or_insert(0) += 1;
        }
        let tiny: Vec<usize> = sizes
            .iter()
            .filter(|&(_, &sz)| sz < min_sz)
            .map(|(&c, _)| c)
            .collect();
        if tiny.is_empty() {
            break;
        }
        let mut nbr_weights: HashMap<usize, HashMap<usize, f64>> = HashMap::new();
        for (u, edges) in full_adj.iter().enumerate() {
            let cu = comm[u];
            if *sizes.get(&cu).unwrap_or(&0) >= min_sz {
                continue;
            }
            let entry = nbr_weights.entry(cu).or_default();
            for &(v, w) in edges {
                let cv = comm[v];
                if cv != cu {
                    *entry.entry(cv).or_insert(0.0) += w;
                }
            }
        }
        let mut tiny_sorted: Vec<(usize, usize)> = tiny
            .into_iter()
            .map(|c| (sizes[&c], c))
            .collect();
        tiny_sorted.sort_unstable();

        let mut parent: HashMap<usize, usize> = HashMap::new();
        let mut merged_any = false;
        for (_, c) in tiny_sorted {
            let rc = comm_uf_find(&mut parent, c);
            if *sizes.get(&rc).unwrap_or(&0) >= min_sz {
                continue;
            }
            let Some(nbrs) = nbr_weights.get(&c) else {
                continue;
            };
            let mut best: Option<(usize, f64, usize)> = None;
            for (&nc, &w) in nbrs {
                let rnc = comm_uf_find(&mut parent, nc);
                if rnc == rc {
                    continue;
                }
                let nsz = *sizes.get(&rnc).unwrap_or(&0);
                let better = match best {
                    None => true,
                    Some((prev_id, prev_w, prev_sz)) => {
                        w > prev_w + 1e-12
                            || ((w - prev_w).abs() <= 1e-12
                                && (nsz > prev_sz || (nsz == prev_sz && rnc < prev_id)))
                    }
                };
                if better {
                    best = Some((rnc, w, nsz));
                }
            }
            if let Some((target, _, _)) = best {
                parent.insert(rc, target);
                let moved = sizes.remove(&rc).unwrap_or(0);
                *sizes.entry(target).or_insert(0) += moved;
                merged_any = true;
            }
        }
        if !merged_any {
            break;
        }
        for c in comm.iter_mut() {
            *c = comm_uf_find(&mut parent, *c);
        }
    }

    // Phase B: Fold remaining disconnected singletons / tiny groups (< min_sz) into one named remainder.
    let mut sizes: BTreeMap<usize, usize> = BTreeMap::new();
    for &c in comm.iter() {
        *sizes.entry(c).or_insert(0) += 1;
    }
    let remaining_tiny: Vec<usize> = sizes
        .iter()
        .filter(|&(_, &sz)| sz < min_sz)
        .map(|(&c, _)| c)
        .collect();
    let mut remainder_cid: Option<usize> = None;
    if remaining_tiny.len() >= 2
        || (remaining_tiny.len() == 1 && sizes.len() > ceiling)
    {
        let target_rem = remaining_tiny[0];
        let tiny_set: HashSet<usize> = remaining_tiny.iter().copied().collect();
        for c in comm.iter_mut() {
            if tiny_set.contains(c) {
                *c = target_rem;
            }
        }
        remainder_cid = Some(target_rem);
    }

    // Phase C: Enforce readable ceiling on community count via O((N+E) + C log C) coarsening.
    let mut cur_sizes: BTreeMap<usize, usize> = BTreeMap::new();
    for &c in comm.iter() {
        *cur_sizes.entry(c).or_insert(0) += 1;
    }
    if cur_sizes.len() > ceiling {
        let mut comm_adj: BTreeMap<usize, HashMap<usize, f64>> = BTreeMap::new();
        for (u, edges) in full_adj.iter().enumerate() {
            let cu = comm[u];
            for &(v, w) in edges {
                let cv = comm[v];
                if cu != cv {
                    *comm_adj.entry(cu).or_default().entry(cv).or_insert(0.0) += w;
                }
            }
        }
        let mut by_size: BTreeSet<(usize, usize)> = cur_sizes
            .iter()
            .map(|(&c, &sz)| (sz, c))
            .collect();
        let mut parent: HashMap<usize, usize> = HashMap::new();

        while cur_sizes.len() > ceiling {
            let Some(&(sz, c)) = by_size.iter().next() else {
                break;
            };
            by_size.remove(&(sz, c));
            if Some(c) == remainder_cid && by_size.len() >= 1 {
                // Keep remainder as the sink rather than merging it into a domain cluster if other small clusters remain.
                let next_opt = by_size.iter().copied().next();
                if let Some((sz2, c2)) = next_opt {
                    by_size.remove(&(sz2, c2));
                    by_size.insert((sz, c));
                    let target = pick_merge_target(c2, remainder_cid, &comm_adj, &cur_sizes);
                    merge_comm_in_maps(
                        c2,
                        target,
                        &mut cur_sizes,
                        &mut comm_adj,
                        &mut by_size,
                        &mut parent,
                    );
                    continue;
                }
            }
            let target = pick_merge_target(c, remainder_cid, &comm_adj, &cur_sizes);
            if target == c {
                break;
            }
            if remainder_cid.is_none() && comm_adj.get(&c).is_none_or(HashMap::is_empty) {
                remainder_cid = Some(target);
            }
            merge_comm_in_maps(
                c,
                target,
                &mut cur_sizes,
                &mut comm_adj,
                &mut by_size,
                &mut parent,
            );
        }

        for c in comm.iter_mut() {
            *c = comm_uf_find(&mut parent, *c);
        }
        remainder_cid = remainder_cid.map(|r| comm_uf_find(&mut parent, r));
    }

    // Compact IDs canonically and track where `remainder_cid` landed.
    let mut remap: HashMap<usize, usize> = HashMap::new();
    let mut next_id = 0usize;
    for c in comm.iter_mut() {
        let mapped = *remap.entry(*c).or_insert_with(|| {
            let id = next_id;
            next_id += 1;
            id
        });
        *c = mapped;
    }
    remainder_cid.and_then(|r| remap.get(&r).copied())
}

fn pick_merge_target(
    c: usize,
    remainder_cid: Option<usize>,
    comm_adj: &BTreeMap<usize, HashMap<usize, f64>>,
    cur_sizes: &BTreeMap<usize, usize>,
) -> usize {
    if let Some(nbrs) = comm_adj.get(&c) {
        let mut best: Option<(usize, f64, usize)> = None;
        for (&nc, &w) in nbrs {
            if nc == c || !cur_sizes.contains_key(&nc) {
                continue;
            }
            let nsz = cur_sizes[&nc];
            let better = match best {
                None => true,
                Some((pid, pw, psz)) => {
                    w > pw + 1e-12
                        || ((w - pw).abs() <= 1e-12
                            && (nsz < psz || (nsz == psz && nc < pid)))
                }
            };
            if better {
                best = Some((nc, w, nsz));
            }
        }
        if let Some((target, _, _)) = best {
            return target;
        }
    }
    if let Some(rem) = remainder_cid {
        if rem != c && cur_sizes.contains_key(&rem) {
            return rem;
        }
    }
    // Disconnected fallback: merge into the smallest other community.
    cur_sizes
        .iter()
        .filter(|&(&id, _)| id != c)
        .min_by_key(|&(&id, &sz)| (sz, id))
        .map(|(&id, _)| id)
        .unwrap_or(c)
}

fn merge_comm_in_maps(
    src: usize,
    dst: usize,
    cur_sizes: &mut BTreeMap<usize, usize>,
    comm_adj: &mut BTreeMap<usize, HashMap<usize, f64>>,
    by_size: &mut BTreeSet<(usize, usize)>,
    parent: &mut HashMap<usize, usize>,
) {
    let src_sz = cur_sizes.remove(&src).unwrap_or(0);
    let old_dst_sz = *cur_sizes.get(&dst).unwrap_or(&0);
    by_size.remove(&(old_dst_sz, dst));
    let new_dst_sz = old_dst_sz + src_sz;
    cur_sizes.insert(dst, new_dst_sz);
    by_size.insert((new_dst_sz, dst));
    parent.insert(src, dst);

    if let Some(src_nbrs) = comm_adj.remove(&src) {
        for (nbr, w) in src_nbrs {
            if let Some(m) = comm_adj.get_mut(&nbr) {
                m.remove(&src);
                if nbr != dst {
                    *m.entry(dst).or_insert(0.0) += w;
                }
            }
            if nbr != dst {
                *comm_adj.entry(dst).or_default().entry(nbr).or_insert(0.0) += w;
            }
        }
    }
}

/// Collect ranked candidate tokens for a community from member file paths and labels.
fn community_ranked_tokens(graph: &AtlasGraph, members: &[u32]) -> Vec<(String, usize)> {
    let mut token_member_votes: BTreeMap<String, usize> = BTreeMap::new();
    for &nid in members {
        let Some(node) = graph.nodes.get(nid as usize) else {
            continue;
        };
        let mut node_tokens: BTreeSet<String> = BTreeSet::new();
        for seg in node.source_file.split(&['/', '\\', '.'][..]) {
            for tok in split_identifier_tokens(seg) {
                if tok.len() >= 2 && !is_generic_label_token(&tok) {
                    node_tokens.insert(tok);
                }
            }
        }
        for tok in split_identifier_tokens(&node.label) {
            if tok.len() >= 3 && !is_generic_label_token(&tok) {
                node_tokens.insert(tok);
            }
        }
        for tok in node_tokens {
            *token_member_votes.entry(tok).or_insert(0) += 1;
        }
    }
    let mut ranked: Vec<(String, usize)> = token_member_votes.into_iter().collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    ranked
}

/// Derive a human-readable strict-majority community label from member file paths and labels.
fn derive_community_label(graph: &AtlasGraph, members: &[u32], comm_id: u32) -> String {
    let total = members.len().max(1);
    let ranked = community_ranked_tokens(graph, members);

    if let Some((top_tok, top_votes)) = ranked.first() {
        // Strict majority (> 50% of members share this token) -> single crisp label.
        if *top_votes * 2 > total {
            return title_case(top_tok);
        }
        if let Some((second_tok, second_votes)) = ranked.get(1) {
            if *second_votes * 3 >= total {
                return format!("{} / {}", title_case(top_tok), title_case(second_tok));
            }
        }
        return title_case(top_tok);
    }

    format!("Subsystem-{comm_id}")
}

/// Ensures every community in `communities` has a distinct, human-readable label by
/// disambiguating collisions with each community's top distinguishing token (or `#id` as last resort).
fn disambiguate_community_labels(graph: &AtlasGraph, communities: &mut [CommunityInfo]) {
    let mut groups: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (idx, c) in communities.iter().enumerate() {
        groups
            .entry(c.label.to_ascii_lowercase())
            .or_default()
            .push(idx);
    }

    let mut used_lower: BTreeSet<String> = communities
        .iter()
        .map(|c| c.label.to_ascii_lowercase())
        .collect();

    for (_, idxs) in groups {
        if idxs.len() <= 1 {
            continue;
        }
        // Gather ranked tokens for each colliding community.
        let ranked_per: Vec<Vec<(String, usize)>> = idxs
            .iter()
            .map(|&i| community_ranked_tokens(graph, &communities[i].members))
            .collect();

        // Count how many colliding communities feature each token in their top 3 so we pick distinguishing ones.
        let mut token_group_freq: HashMap<String, usize> = HashMap::new();
        for ranked in &ranked_per {
            for (tok, _) in ranked.iter().take(4) {
                *token_group_freq.entry(tok.clone()).or_insert(0) += 1;
            }
        }

        let base_label = communities[idxs[0]].label.clone();
        let base_words: BTreeSet<String> = split_identifier_tokens(&base_label).into_iter().collect();

        for (pos, &ci) in idxs.iter().enumerate() {
            let ranked = &ranked_per[pos];
            // Pick highest-voted token not already in base_label, preferring tokens unique to this cluster.
            let qualifier = ranked
                .iter()
                .filter(|(t, _)| !base_words.contains(t))
                .min_by_key(|(t, votes)| {
                    let freq = *token_group_freq.get(t).unwrap_or(&1);
                    (freq, std::cmp::Reverse(*votes), t.clone())
                })
                .map(|(t, _)| title_case(t));

            let candidate = if let Some(q) = qualifier {
                let proposed = format!("{base_label} ({q})");
                if used_lower.insert(proposed.to_ascii_lowercase()) {
                    proposed
                } else {
                    let fallback = format!("{base_label} ({q} #{})", communities[ci].id);
                    used_lower.insert(fallback.to_ascii_lowercase());
                    fallback
                }
            } else {
                let fallback = format!("{base_label} (#{})", communities[ci].id);
                used_lower.insert(fallback.to_ascii_lowercase());
                fallback
            };
            communities[ci].label = candidate;
        }
    }
}

/// Run deterministic Leiden + Louvain clustering with optional hub exclusion and cross-build ID stability.
pub fn run_clustering(
    graph: &mut AtlasGraph,
    prev_communities: Option<&[CommunityInfo]>,
    exclude_hubs: bool,
) {
    let config = ClusterConfig {
        exclude_hubs,
        ..ClusterConfig::default()
    };
    run_clustering_with_config(graph, prev_communities, &config);
}

/// Run deterministic Leiden + Louvain clustering with explicit [`ClusterConfig`].
pub fn run_clustering_with_config(
    graph: &mut AtlasGraph,
    prev_communities: Option<&[CommunityInfo]>,
    config: &ClusterConfig,
) {
    let n = graph.node_count();
    graph.communities.clear();
    for node in &mut graph.nodes {
        node.community = None;
    }
    if n == 0 {
        return;
    }

    let none_excluded = vec![false; n];
    let (full_adj, full_loops) = build_undirected_adj(graph, &none_excluded);

    let excluded = if config.exclude_hubs {
        detect_hub_outliers(graph)
    } else {
        vec![false; n]
    };

    let mut comm = if config.exclude_hubs && excluded.iter().any(|&e| e) {
        let (cluster_adj, cluster_loops) = build_undirected_adj(graph, &excluded);
        let mut c = run_leiden_hierarchy(&cluster_adj, &cluster_loops, config.resolution);
        reattach_excluded_and_stranded(&full_adj, &excluded, &mut c);
        c
    } else {
        run_leiden_hierarchy(&full_adj, &full_loops, config.resolution)
    };

    let mut effective_cfg = config.clone();
    // Scale the default max_community_size on larger graphs so splitting never shatters a big repo
    // into thousands of tiny slivers. Callers passing a custom `max_community_size` keep their cap.
    if effective_cfg.max_community_size == ClusterConfig::default().max_community_size && n > 200 {
        let ceiling = max_readable_communities(n);
        let scaled = (n / (ceiling / 2).max(1)).max(effective_cfg.max_community_size);
        effective_cfg.max_community_size = scaled;
    }

    split_oversized_and_low_cohesion(graph, &full_adj, &full_loops, &mut comm, &effective_cfg);
    compact_communities_canonical(&mut comm);
    let remainder_comm_idx = fold_tiny_and_enforce_ceiling(&full_adj, &mut comm, n);

    let stats = compute_comm_stats(graph, &comm);
    struct DraftComm {
        members: Vec<u32>,
        internal: usize,
        external: usize,
        cohesion: f64,
        signature: String,
        sig_tokens: BTreeSet<String>,
        is_remainder: bool,
    }

    let mut drafts: Vec<DraftComm> = stats
        .into_iter()
        .map(|(raw_cid, (members, internal, external, cohesion))| {
            let (signature, sig_tokens) = compute_community_signature(graph, &members);
            DraftComm {
                members,
                internal,
                external,
                cohesion,
                signature,
                sig_tokens,
                is_remainder: remainder_comm_idx == Some(raw_cid),
            }
        })
        .collect();

    // Deterministic order of drafts: descending size, then smallest member canonical ID.
    drafts.sort_by(|a, b| {
        b.members
            .len()
            .cmp(&a.members.len())
            .then_with(|| a.members.first().cmp(&b.members.first()))
    });

    // Greedy 1-to-1 cross-build community ID stability by max Jaccard overlap.
    let mut assigned_ids: Vec<Option<u32>> = vec![None; drafts.len()];
    let mut inherited_labels: Vec<Option<String>> = vec![None; drafts.len()];
    let mut used_prev_ids: BTreeSet<u32> = BTreeSet::new();

    if let Some(prev) = prev_communities {
        let mut pairs: Vec<(f64, u32, usize, String)> = Vec::new();
        for (di, draft) in drafts.iter().enumerate() {
            for p in prev {
                let jaccard = match parse_signature_tokens(&p.signature) {
                    Some(prev_toks) => jaccard_str_sets(&draft.sig_tokens, &prev_toks),
                    None => jaccard_u32_slices(&draft.members, &p.members),
                };
                if jaccard > 0.0 {
                    pairs.push((jaccard, p.id, di, p.label.clone()));
                }
            }
        }
        pairs.sort_by(|a, b| {
            b.0.total_cmp(&a.0)
                .then_with(|| a.1.cmp(&b.1))
                .then_with(|| a.2.cmp(&b.2))
        });

        let mut used_drafts: BTreeSet<usize> = BTreeSet::new();
        for (jaccard, prev_id, di, prev_label) in pairs {
            if used_prev_ids.contains(&prev_id) || used_drafts.contains(&di) {
                continue;
            }
            used_prev_ids.insert(prev_id);
            used_drafts.insert(di);
            assigned_ids[di] = Some(prev_id);
            // Strict-majority (>50% Jaccard) label stability.
            if jaccard > 0.5 && !prev_label.is_empty() && !prev_label.starts_with("Subsystem-") {
                inherited_labels[di] = Some(prev_label);
            }
        }
    }

    let mut next_fresh_id = used_prev_ids.iter().copied().max().map_or(0, |m| m + 1);
    let mut communities: Vec<CommunityInfo> = Vec::with_capacity(drafts.len());

    for (di, draft) in drafts.into_iter().enumerate() {
        let cid = match assigned_ids[di] {
            Some(id) => id,
            None => {
                while used_prev_ids.contains(&next_fresh_id) {
                    next_fresh_id += 1;
                }
                let id = next_fresh_id;
                used_prev_ids.insert(id);
                next_fresh_id += 1;
                id
            }
        };
        let label = if draft.is_remainder {
            "Other / Unlinked".to_string()
        } else {
            match inherited_labels[di].take() {
                Some(lbl) => lbl,
                None => derive_community_label(graph, &draft.members, cid),
            }
        };
        for &nid in &draft.members {
            if let Some(node) = graph.nodes.get_mut(nid as usize) {
                node.community = Some(cid);
            }
        }
        communities.push(CommunityInfo {
            id: cid,
            label,
            signature: draft.signature,
            members: draft.members,
            cohesion: draft.cohesion,
            internal_edges: draft.internal,
            external_edges: draft.external,
        });
    }

    communities.sort_by_key(|c| c.id);
    disambiguate_community_labels(graph, &mut communities);
    graph.communities = communities;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph::build_graph;
    use crate::types::{ExtractedUnit, NodeKind, RawEdge, RawNode};

    fn make_two_clique_graph(add_hub: bool) -> AtlasGraph {
        let mut nodes = Vec::new();
        let mut edges = Vec::new();

        // Clique A: auth/*
        for i in 0..5 {
            nodes.push(RawNode {
                canonical_id: format!("src/auth/a{i}.rs::auth_fn_{i}"),
                label: format!("auth_fn_{i}"),
                kind: NodeKind::Function,
                language: "rust".to_string(),
                source_file: format!("src/auth/a{i}.rs"),
                source_line: 1,
                confidence: Confidence::Extracted,
                rationale: None,
                metadata: BTreeMap::new(),
            });
        }
        for i in 0..5 {
            for j in (i + 1)..5 {
                edges.push(RawEdge {
                    src_canonical: format!("src/auth/a{i}.rs::auth_fn_{i}"),
                    tgt_canonical: format!("src/auth/a{j}.rs::auth_fn_{j}"),
                    relation: "calls".to_string(),
                    confidence: Confidence::Extracted,
                    confidence_score: 1.0,
                    weight: 1.0,
                    context: String::new(),
                    source_file: format!("src/auth/a{i}.rs"),
                    source_location: format!("src/auth/a{i}.rs:10"),
                    metadata: BTreeMap::new(),
                });
            }
        }

        // Clique B: billing/*
        for i in 0..5 {
            nodes.push(RawNode {
                canonical_id: format!("src/billing/b{i}.rs::bill_fn_{i}"),
                label: format!("bill_fn_{i}"),
                kind: NodeKind::Function,
                language: "rust".to_string(),
                source_file: format!("src/billing/b{i}.rs"),
                source_line: 1,
                confidence: Confidence::Extracted,
                rationale: None,
                metadata: BTreeMap::new(),
            });
        }
        for i in 0..5 {
            for j in (i + 1)..5 {
                edges.push(RawEdge {
                    src_canonical: format!("src/billing/b{i}.rs::bill_fn_{i}"),
                    tgt_canonical: format!("src/billing/b{j}.rs::bill_fn_{j}"),
                    relation: "calls".to_string(),
                    confidence: Confidence::Extracted,
                    confidence_score: 1.0,
                    weight: 1.0,
                    context: String::new(),
                    source_file: format!("src/billing/b{i}.rs"),
                    source_location: format!("src/billing/b{i}.rs:10"),
                    metadata: BTreeMap::new(),
                });
            }
        }

        // Weak ambiguous bridge between auth and billing
        edges.push(RawEdge {
            src_canonical: "src/auth/a0.rs::auth_fn_0".to_string(),
            tgt_canonical: "src/billing/b0.rs::bill_fn_0".to_string(),
            relation: "calls".to_string(),
            confidence: Confidence::Ambiguous,
            confidence_score: 0.4,
            weight: 1.0,
            context: String::new(),
            source_file: "src/auth/a0.rs".to_string(),
            source_location: "src/auth/a0.rs:20".to_string(),
            metadata: BTreeMap::new(),
        });

        if add_hub {
            nodes.push(RawNode {
                canonical_id: "src/logger.rs::log_event".to_string(),
                label: "log_event".to_string(),
                kind: NodeKind::Function,
                language: "rust".to_string(),
                source_file: "src/logger.rs".to_string(),
                source_line: 1,
                confidence: Confidence::Extracted,
                rationale: None,
                metadata: BTreeMap::new(),
            });
            for i in 0..5 {
                edges.push(RawEdge {
                    src_canonical: format!("src/auth/a{i}.rs::auth_fn_{i}"),
                    tgt_canonical: "src/logger.rs::log_event".to_string(),
                    relation: "calls".to_string(),
                    confidence: Confidence::Extracted,
                    confidence_score: 1.0,
                    weight: 1.0,
                    context: String::new(),
                    source_file: format!("src/auth/a{i}.rs"),
                    source_location: format!("src/auth/a{i}.rs:30"),
                    metadata: BTreeMap::new(),
                });
                edges.push(RawEdge {
                    src_canonical: format!("src/billing/b{i}.rs::bill_fn_{i}"),
                    tgt_canonical: "src/logger.rs::log_event".to_string(),
                    relation: "calls".to_string(),
                    confidence: Confidence::Extracted,
                    confidence_score: 1.0,
                    weight: 1.0,
                    context: String::new(),
                    source_file: format!("src/billing/b{i}.rs"),
                    source_location: format!("src/billing/b{i}.rs:30"),
                    metadata: BTreeMap::new(),
                });
            }
        }

        build_graph(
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
        )
    }

    #[test]
    fn separates_two_subsystems_and_preserves_ids_across_builds() {
        let mut g1 = make_two_clique_graph(false);
        run_clustering(&mut g1, None, false);
        assert_eq!(g1.communities.len(), 2);

        let auth_c1 = g1.nodes[g1.id_to_idx["src/auth/a0.rs::auth_fn_0"] as usize]
            .community
            .unwrap();
        let bill_c1 = g1.nodes[g1.id_to_idx["src/billing/b0.rs::bill_fn_0"] as usize]
            .community
            .unwrap();
        assert_ne!(auth_c1, bill_c1);

        // Rebuild with an extra node shifting indices; previous IDs must stay stable!
        let mut g2 = make_two_clique_graph(false);
        g2.nodes.insert(
            0,
            crate::types::AtlasNode {
                id: 0,
                canonical_id: "src/00_extra.rs::extra".to_string(),
                label: "extra".to_string(),
                kind: NodeKind::Function,
                language: "rust".to_string(),
                source_file: "src/00_extra.rs".to_string(),
                source_line: 1,
                repo: "demo".to_string(),
                community: None,
                centrality: 0.0,
                is_god_node: false,
                confidence: Confidence::Extracted,
                rationale: None,
                metadata: BTreeMap::new(),
            },
        );
        for e in &mut g2.edges {
            e.src += 1;
            e.tgt += 1;
        }
        g2.rebuild_csr();
        run_clustering(&mut g2, Some(&g1.communities), false);

        let auth_c2 = g2.nodes[g2.id_to_idx["src/auth/a0.rs::auth_fn_0"] as usize]
            .community
            .unwrap();
        let bill_c2 = g2.nodes[g2.id_to_idx["src/billing/b0.rs::bill_fn_0"] as usize]
            .community
            .unwrap();
        assert_eq!(auth_c1, auth_c2);
        assert_eq!(bill_c1, bill_c2);
    }

    #[test]
    fn exclude_hubs_keeps_subsystems_separate_and_assigns_all_nodes() {
        let mut g = make_two_clique_graph(true);
        run_clustering(&mut g, None, true);
        assert!(g.communities.len() >= 2);
        for node in &g.nodes {
            assert!(node.community.is_some());
        }
        let auth_c = g.nodes[g.id_to_idx["src/auth/a0.rs::auth_fn_0"] as usize]
            .community
            .unwrap();
        let bill_c = g.nodes[g.id_to_idx["src/billing/b0.rs::bill_fn_0"] as usize]
            .community
            .unwrap();
        assert_ne!(auth_c, bill_c);
    }

    #[test]
    fn topology_hash_is_deterministic() {
        let g1 = make_two_clique_graph(false);
        let g2 = make_two_clique_graph(false);
        assert_eq!(topology_hash(&g1), topology_hash(&g2));
    }

    #[test]
    fn oversized_community_split_and_sig_label_cache() {
        use crate::velum::crypto::random_hex;

        let mut nodes = Vec::new();
        let mut edges = Vec::new();
        for i in 0..16 {
            nodes.push(RawNode {
                canonical_id: format!("src/mono/m{i:02}.rs::fn_{i:02}"),
                label: format!("fn_{i:02}"),
                kind: NodeKind::Function,
                language: "rust".to_string(),
                source_file: format!("src/mono/m{i:02}.rs"),
                source_line: 1,
                confidence: Confidence::Extracted,
                rationale: None,
                metadata: BTreeMap::new(),
            });
            if i > 0 {
                edges.push(RawEdge {
                    src_canonical: format!("src/mono/m{:02}.rs::fn_{:02}", i - 1, i - 1),
                    tgt_canonical: format!("src/mono/m{i:02}.rs::fn_{i:02}"),
                    relation: "calls".to_string(),
                    confidence: Confidence::Extracted,
                    confidence_score: 1.0,
                    weight: 1.0,
                    context: String::new(),
                    source_file: "src/mono/lib.rs".to_string(),
                    source_location: "src/mono/lib.rs:1".to_string(),
                    metadata: BTreeMap::new(),
                });
            }
        }
        let mut g = build_graph(
            "mono",
            &[ExtractedUnit {
                source_file: "src/mono/lib.rs".to_string(),
                content_sha256: "m".to_string(),
                language: "rust".to_string(),
                tier: "ast".to_string(),
                nodes,
                edges,
                hyperedges: Vec::new(),
                unresolved_calls: Vec::new(),
            }],
        );

        let cfg = ClusterConfig {
            exclude_hubs: false,
            max_community_size: 6,
            min_cohesion: 0.25,
            resolution: 1.0,
        };
        run_clustering_with_config(&mut g, None, &cfg);
        assert!(g.communities.len() >= 2);
        assert!(g.communities.iter().all(|c| c.members.len() <= 8));

        let path = std::env::temp_dir().join(format!("atlas-sig-{}.sig", random_hex(6)));
        let mut cache = SigLabelCache::default();
        cache.insert(
            g.communities[0].signature.clone(),
            "Monolith Core".to_string(),
        );
        cache.save(&path).unwrap();
        let loaded = SigLabelCache::load(&path);
        assert_eq!(
            loaded.get(&g.communities[0].signature),
            Some("Monolith Core")
        );
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn folds_singletons_enforces_scaled_ceiling_and_keeps_labels_distinct() {
        let mut nodes = Vec::new();
        let mut edges = Vec::new();

        // 1. Two dense clusters under the same parent folder `src/velum/` to trigger label collision.
        for (sub, prefix) in [("privacy", "priv"), ("deflate", "defl")] {
            for i in 0..8 {
                let id = format!("src/velum/{sub}.rs::{prefix}_fn_{i}");
                nodes.push(RawNode {
                    canonical_id: id,
                    label: format!("{prefix}_fn_{i}"),
                    kind: NodeKind::Function,
                    language: "rust".to_string(),
                    source_file: format!("src/velum/{sub}.rs"),
                    source_line: (i + 1) as u32,
                    confidence: Confidence::Extracted,
                    rationale: None,
                    metadata: BTreeMap::new(),
                });
            }
            for i in 0..8 {
                for j in (i + 1)..8 {
                    edges.push(RawEdge {
                        src_canonical: format!("src/velum/{sub}.rs::{prefix}_fn_{i}"),
                        tgt_canonical: format!("src/velum/{sub}.rs::{prefix}_fn_{j}"),
                        relation: "calls".to_string(),
                        confidence: Confidence::Extracted,
                        confidence_score: 1.0,
                        weight: 1.0,
                        context: String::new(),
                        source_file: format!("src/velum/{sub}.rs"),
                        source_location: format!("src/velum/{sub}.rs:1"),
                        metadata: BTreeMap::new(),
                    });
                }
            }
        }

        // 2. 120 disconnected singleton nodes (previously created 120 singleton communities!).
        for i in 0..120 {
            nodes.push(RawNode {
                canonical_id: format!("docs/orphan_{i:03}.md::note_{i:03}"),
                label: format!("note_{i:03}"),
                kind: NodeKind::Heading,
                language: "markdown".to_string(),
                source_file: format!("docs/orphan_{i:03}.md"),
                source_line: 1,
                confidence: Confidence::Extracted,
                rationale: None,
                metadata: BTreeMap::new(),
            });
        }

        let mut g = build_graph(
            "readable-comm",
            &[ExtractedUnit {
                source_file: "src/lib.rs".to_string(),
                content_sha256: "rc".to_string(),
                language: "rust".to_string(),
                tier: "line_heuristics".to_string(),
                nodes,
                edges,
                hyperedges: Vec::new(),
                unresolved_calls: Vec::new(),
            }],
        );

        run_clustering(&mut g, None, false);

        let ceiling = max_readable_communities(g.node_count());
        assert!(
            g.communities.len() <= ceiling,
            "community count {} must respect scaled ceiling {}",
            g.communities.len(),
            ceiling
        );
        assert!(
            g.communities.len() <= 6,
            "120 singletons must fold into named remainder, got {} communities",
            g.communities.len()
        );
        // Every node must still be assigned a community.
        assert!(g.nodes.iter().all(|n| n.community.is_some()));
        // All community labels must be strictly distinct.
        let labels_lower: BTreeSet<String> = g
            .communities
            .iter()
            .map(|c| c.label.to_ascii_lowercase())
            .collect();
        assert_eq!(
            labels_lower.len(),
            g.communities.len(),
            "community labels must not repeat: {:?}",
            g.communities.iter().map(|c| &c.label).collect::<Vec<_>>()
        );
        // Named remainder must hold the folded singletons.
        assert!(
            g.communities.iter().any(|c| c.label.contains("Other / Unlinked")),
            "expected named remainder community, got {:?}",
            g.communities.iter().map(|c| &c.label).collect::<Vec<_>>()
        );
    }
}
