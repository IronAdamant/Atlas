//! Cross-modal & cross-repo blast radius (`cross_impact`) and local Git `diff_impact`
//! with God-Node growth auditing (`diff_audit`).

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::path::Path;
use std::time::Duration;

use crate::detect::plain_path_string;
use crate::git_exec::run_git_readonly;
use crate::rust_precision::{append_rust_node_fields, RustFilter};
use crate::types::{AtlasEdge, AtlasGraph, AtlasNode, DiffImpactReport, NodeKind};
use crate::velum::json::JsonValue;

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

fn resolve_single_target(graph: &AtlasGraph, raw: &str) -> Vec<u32> {
    let t = raw.trim();
    if t.is_empty() {
        return Vec::new();
    }
    if let Some(&id) = graph.id_to_idx.get(t) {
        return vec![id];
    }
    let tl = t.to_ascii_lowercase();
    let tnorm = normalize_rel_path(t);
    let mut out: BTreeSet<u32> = BTreeSet::new();
    for node in &graph.nodes {
        if node.canonical_id.to_ascii_lowercase() == tl
            || node.label.to_ascii_lowercase() == tl
            || (!node.source_file.is_empty()
                && normalize_rel_path(&node.source_file).eq_ignore_ascii_case(&tnorm))
        {
            out.insert(node.id);
        }
    }
    out.into_iter().collect()
}

fn resolve_target_nodes_checked(graph: &AtlasGraph, targets: &[String]) -> (Vec<u32>, Vec<String>) {
    let mut matched: BTreeSet<u32> = BTreeSet::new();
    let mut unknown: Vec<String> = Vec::new();
    for raw in targets {
        let t = raw.trim();
        if t.is_empty() {
            continue;
        }
        let hits = resolve_single_target(graph, t);
        if hits.is_empty() {
            unknown.push(t.to_string());
        } else {
            matched.extend(hits);
        }
    }
    (matched.into_iter().collect(), unknown)
}

/// Checked variant of [`cross_impact`]: returns an error when any requested target matches
/// no node in the graph instead of silently returning `affected_count: 0`.
pub fn try_cross_impact(
    graph: &AtlasGraph,
    target_nodes: &[String],
    max_hops: usize,
) -> Result<JsonValue, String> {
    try_cross_impact_filtered(graph, target_nodes, max_hops, &RustFilter::default())
}

/// Filtered variant of [`try_cross_impact`] honoring [`RustFilter`] (`include_tests`,
/// `target_os`, `cfg_gate`, `decl_kind`) across propagated callers and dependents.
pub fn try_cross_impact_filtered(
    graph: &AtlasGraph,
    target_nodes: &[String],
    max_hops: usize,
    filter: &RustFilter,
) -> Result<JsonValue, String> {
    let (seeds, unknown) = resolve_target_nodes_checked(graph, target_nodes);
    if !unknown.is_empty() {
        return Err(format!(
            "unknown target(s) not found in graph: {} (use atlas_query_subgraph to find exact symbol or file names)",
            unknown.join(", ")
        ));
    }
    if seeds.is_empty() {
        return Err("no targets provided".to_string());
    }
    let filtered_seeds: Vec<u32> = seeds
        .iter()
        .copied()
        .filter(|&id| filter.matches_node(&graph.nodes[id as usize]))
        .collect();
    let active_seeds = if filtered_seeds.is_empty() {
        seeds
    } else {
        filtered_seeds
    };
    Ok(cross_impact_from_seeds(
        graph,
        &active_seeds,
        max_hops,
        filter,
    ))
}

/// Compute cross-modal (code <-> SQL <-> Terraform <-> Markdown/ADR <-> COBOL) and cross-repo
/// blast radius with bidirectional method-override propagation (`implements`/`dispatches_to`/`inherits`).
pub fn cross_impact(graph: &AtlasGraph, target_nodes: &[String], max_hops: usize) -> JsonValue {
    let (seeds, _) = resolve_target_nodes_checked(graph, target_nodes);
    cross_impact_from_seeds(graph, &seeds, max_hops, &RustFilter::default())
}

fn cross_impact_from_seeds(
    graph: &AtlasGraph,
    seeds: &[u32],
    max_hops: usize,
    filter: &RustFilter,
) -> JsonValue {
    let mut visited_hop: HashMap<u32, usize> = HashMap::new();
    let mut queue: VecDeque<(u32, usize)> = VecDeque::new();

    for &sid in seeds {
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
            if !filter.matches_node(caller) {
                continue;
            }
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
            if !filter.matches_node(callee) {
                continue;
            }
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
                let mut fields = vec![
                    ("canonical_id", JsonValue::Str(nd.canonical_id.clone())),
                    ("hop", JsonValue::Int(hop as i64)),
                    ("is_god_node", JsonValue::Bool(nd.is_god_node)),
                    ("kind", JsonValue::Str(nd.kind.as_str().into())),
                    ("label", JsonValue::Str(nd.label.clone())),
                    ("repo", JsonValue::Str(nd.repo.clone())),
                    ("source_file", JsonValue::Str(nd.source_file.clone())),
                ];
                append_rust_node_fields(nd, &mut fields);
                JsonValue::object(fields)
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
    diff_impact_for_files_filtered(
        graph,
        base_ref,
        head_ref,
        changed_files,
        prev_graph,
        &RustFilter::default(),
    )
}

/// Filtered variant of [`diff_impact_for_files`] honoring [`RustFilter`].
pub fn diff_impact_for_files_filtered(
    graph: &AtlasGraph,
    base_ref: &str,
    head_ref: &str,
    changed_files: &[String],
    prev_graph: Option<&AtlasGraph>,
    filter: &RustFilter,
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
        if node.source_file.is_empty() || !filter.matches_node(node) {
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
                    if !filter.matches_node(src) {
                        continue;
                    }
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
                    if !filter.matches_node(tgt) {
                        continue;
                    }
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

/// Longest revision name taken from a caller.
const MAX_REV_NAME_BYTES: usize = 256;

/// Two revisions a caller named, each already turned into the full id of a commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitRange {
    /// The base revision as the caller wrote it (echoed in the report).
    pub base_ref: String,
    /// The head revision as the caller wrote it (echoed in the report).
    pub head_ref: String,
    /// Full hexadecimal id of the base commit.
    pub base_commit: String,
    /// Full hexadecimal id of the head commit.
    pub head_commit: String,
}

/// Turns a revision name a caller gave (`what` says which argument) into the full id of a commit
/// in `repo_root`, or says why it cannot.
///
/// The name can never act as a git option: a name that is empty, starts with `-`, holds a
/// control character or is over-long is refused before git runs; git is then told that options
/// have ended (`--end-of-options`) before it sees the name; and callers use only the id that
/// `rev-parse --verify` printed, never the name itself.
pub fn resolve_commit(repo_root: &Path, what: &str, name: &str) -> Result<String, String> {
    if name.is_empty() {
        return Err(format!(
            "{what} is empty: pass a branch, a tag or a commit id"
        ));
    }
    if name.starts_with('-') {
        return Err(format!(
            "{what} must be a branch, a tag or a commit id, not an option (it starts with '-')"
        ));
    }
    if name.len() > MAX_REV_NAME_BYTES {
        return Err(format!(
            "{what} is longer than {MAX_REV_NAME_BYTES} bytes: pass a branch, a tag or a commit id"
        ));
    }
    if name.chars().any(char::is_control) {
        return Err(format!(
            "{what} holds a control character: pass a branch, a tag or a commit id"
        ));
    }
    let root_str = plain_path_string(repo_root);
    let peeled = format!("{name}^{{commit}}");
    let out = run_git_readonly(
        repo_root,
        &[
            "rev-parse",
            "--verify",
            "--quiet",
            "--end-of-options",
            &peeled,
        ],
        Duration::from_secs(10),
        4096,
    )
    .map_err(|e| format!("could not run git rev-parse: {e}"))?;
    let id = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let is_full_id = matches!(id.len(), 40 | 64) && id.bytes().all(|b| b.is_ascii_hexdigit());
    if out.exit_code != 0 || out.timed_out || !is_full_id {
        return Err(format!(
            "{what} '{name}' names no commit in {root_str}: pass a branch, a tag or a commit id that exists there"
        ));
    }
    Ok(id)
}

/// Checks both ends of a diff ([`resolve_commit`] on each) before anything is handed to `git diff`.
pub fn resolve_commit_range(
    repo_root: &Path,
    base_ref: &str,
    head_ref: &str,
) -> Result<CommitRange, String> {
    let base_commit = resolve_commit(repo_root, "base_ref", base_ref)?;
    let head_commit = resolve_commit(repo_root, "head_ref", head_ref)?;
    Ok(CommitRange {
        base_ref: base_ref.to_string(),
        head_ref: head_ref.to_string(),
        base_commit,
        head_commit,
    })
}

fn git_changed_files(repo_root: &Path, revisions: &[&str]) -> Result<Vec<u8>, String> {
    // No external diff program and no text conversion: this command only lists names, and it
    // must not start a program a repository's own configuration names.
    let mut args: Vec<&str> = vec![
        "diff",
        "--no-ext-diff",
        "--no-textconv",
        "--name-only",
        "-z",
        "--end-of-options",
    ];
    args.extend_from_slice(revisions);
    args.push("--");
    let out = run_git_readonly(repo_root, &args, Duration::from_secs(15), 4 * 1024 * 1024)
        .map_err(|e| format!("could not run git diff: {e}"))?;
    if out.exit_code != 0 || out.timed_out {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(out.stdout)
}

/// Lists the files that differ between two checked commits and computes the subsystem,
/// cross-modal and God-Node growth audit for them. Local only: works on commits never pushed.
pub fn diff_impact_between(
    graph: &AtlasGraph,
    repo_root: &Path,
    range: &CommitRange,
    prev_graph: Option<&AtlasGraph>,
) -> Result<DiffImpactReport, String> {
    diff_impact_between_filtered(graph, repo_root, range, prev_graph, &RustFilter::default())
}

/// Filtered variant of [`diff_impact_between`] honoring [`RustFilter`].
pub fn diff_impact_between_filtered(
    graph: &AtlasGraph,
    repo_root: &Path,
    range: &CommitRange,
    prev_graph: Option<&AtlasGraph>,
    filter: &RustFilter,
) -> Result<DiffImpactReport, String> {
    // Only the commit ids `rev-parse` printed reach `git diff`, never a caller's text.
    let three_dot = format!("{}...{}", range.base_commit, range.head_commit);
    let stdout_bytes = match git_changed_files(repo_root, &[&three_dot]) {
        Ok(bytes) => bytes,
        // The two commits share no ancestor: compare them directly.
        Err(_) => git_changed_files(repo_root, &[&range.base_commit, &range.head_commit]).map_err(
            |stderr| {
                format!(
                    "git diff failed for {}..{}: {stderr}",
                    range.base_ref, range.head_ref
                )
            },
        )?,
    };

    let changed_files: Vec<String> = stdout_bytes
        .split(|&b| b == 0)
        .map(|raw| String::from_utf8_lossy(raw).trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();

    Ok(diff_impact_for_files_filtered(
        graph,
        &range.base_ref,
        &range.head_ref,
        &changed_files,
        prev_graph,
        filter,
    ))
}

/// Checks `base_ref` and `head_ref` ([`resolve_commit_range`]), then runs [`diff_impact_between`].
pub fn diff_impact(
    graph: &AtlasGraph,
    repo_root: &Path,
    base_ref: &str,
    head_ref: &str,
    prev_graph: Option<&AtlasGraph>,
) -> Result<DiffImpactReport, String> {
    let range = resolve_commit_range(repo_root, base_ref, head_ref)?;
    diff_impact_between(graph, repo_root, &range, prev_graph)
}

/// Filtered variant of [`diff_impact`] honoring [`RustFilter`].
pub fn diff_impact_filtered(
    graph: &AtlasGraph,
    repo_root: &Path,
    base_ref: &str,
    head_ref: &str,
    prev_graph: Option<&AtlasGraph>,
    filter: &RustFilter,
) -> Result<DiffImpactReport, String> {
    let range = resolve_commit_range(repo_root, base_ref, head_ref)?;
    diff_impact_between_filtered(graph, repo_root, &range, prev_graph, filter)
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
        use crate::velum::crypto::id_hex;
        use std::fs;

        let dir = std::env::temp_dir().join(format!("atlas-git-diff-test-{}", id_hex(6)));
        fs::create_dir_all(dir.join("src")).unwrap();

        let git_ok = |args: &[&str]| {
            let out = crate::git_exec::run_git_write(&dir, args, Duration::from_secs(10), 65536)
                .expect("git spawn");
            assert_eq!(
                out.exit_code,
                0,
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };

        git_ok(&["init"]);
        git_ok(&["config", "user.email", "atlas@example.com"]);
        git_ok(&["config", "user.name", "Atlas Test"]);
        fs::write(dir.join("src/auth.rs"), "pub fn verify() {}\n").unwrap();
        git_ok(&["add", "."]);
        git_ok(&["commit", "-m", "initial"]);

        fs::write(
            dir.join("src/auth.rs"),
            "pub fn verify() { /* updated */ }\n",
        )
        .unwrap();
        git_ok(&["add", "."]);
        git_ok(&["commit", "-m", "update auth"]);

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

        // A revision is checked before git sees it: an option, an empty name, a control
        // character and a name of no commit are each refused, and a refused option writes
        // nothing.
        let victim = dir.join("victim.txt");
        fs::write(&victim, "keep me").unwrap();
        let as_option = format!("--output={}", victim.display());
        for (base, head, expect) in [
            (as_option.as_str(), "HEAD", "base_ref must be a branch"),
            ("HEAD", as_option.as_str(), "head_ref must be a branch"),
            ("-O/dev/null", "HEAD", "base_ref must be a branch"),
            ("", "HEAD", "base_ref is empty"),
            ("HEAD", "", "head_ref is empty"),
            ("HEAD\n--output=x", "HEAD", "control character"),
            ("no-such-branch", "HEAD", "names no commit"),
            ("HEAD~1..HEAD", "HEAD", "names no commit"),
            ("HEAD:src/auth.rs", "HEAD", "names no commit"),
        ] {
            let err = diff_impact(&g, &dir, base, head, None)
                .expect_err("a bad revision must be refused");
            assert!(err.contains(expect), "{base:?}/{head:?}: {err}");
        }
        assert_eq!(fs::read_to_string(&victim).unwrap(), "keep me");

        let head_id = resolve_commit(&dir, "head_ref", "HEAD").expect("HEAD resolves");
        assert_eq!(head_id.len(), 40);
        assert!(head_id.bytes().all(|b| b.is_ascii_hexdigit()));
        // A full id is taken as it is.
        assert_eq!(resolve_commit(&dir, "head_ref", &head_id).unwrap(), head_id);

        let _ = fs::remove_dir_all(&dir);
    }
}
