//! 14-section executive architecture report (`GRAPH_REPORT.md`) and APFS/case-collision-safe
//! Subsystem & God-Node Architecture Wiki (`export_wiki`).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::export_formats::assign_case_safe_stems;
use crate::export_html::sanitize_label;
use crate::types::{AtlasGraph, Confidence, NodeKind, SuggestedQuestion, SurprisingEdge};

/// Renders the complete 14-section `GRAPH_REPORT.md` executive architecture report.
pub fn render_graph_report(
    graph: &AtlasGraph,
    surprising: &[SurprisingEdge],
    questions: &[SuggestedQuestion],
    dedup_summary: Option<&str>,
    freshness_note: Option<&str>,
) -> String {
    let mut md = String::with_capacity(16 * 1024);

    let god_nodes: Vec<usize> = graph
        .nodes
        .iter()
        .enumerate()
        .filter(|(_, n)| n.is_god_node)
        .map(|(i, _)| i)
        .collect();

    let mut lang_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut modality_counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut file_set: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();

    for n in &graph.nodes {
        let lang = if n.language.is_empty() {
            "unknown".to_string()
        } else {
            n.language.clone()
        };
        *lang_counts.entry(lang).or_insert(0) += 1;
        *modality_counts
            .entry(classify_modality(&n.kind))
            .or_insert(0) += 1;
        if !n.source_file.is_empty() {
            file_set.insert(n.source_file.as_str());
        }
    }

    md.push_str(&format!(
        "# Atlas Architecture Report — `{}`\n\n",
        sanitize_label(&graph.repo_name)
    ));

    // Section 1: Executive Summary
    md.push_str("## 1. Executive Summary\n\n");
    md.push_str(&format!(
        "- **Repository**: `{}`\n\
- **Schema Version**: v{}\n\
- **Nodes**: {}\n\
- **Edges**: {}\n\
- **Hyperedges**: {}\n\
- **Leiden Communities / Subsystems**: {}\n\
- **God Nodes Identified**: {}\n\
- **Indexed Source Files**: {}\n\
- **Languages Detected**: {}\n",
        sanitize_label(&graph.repo_name),
        graph.schema_version,
        graph.node_count(),
        graph.edge_count(),
        graph.hyperedges.len(),
        graph.communities.len(),
        god_nodes.len(),
        file_set.len(),
        lang_counts.len()
    ));
    let avg_deg = if graph.node_count() > 0 {
        (2.0 * graph.edge_count() as f64) / (graph.node_count() as f64)
    } else {
        0.0
    };
    md.push_str(&format!("- **Average Degree**: {:.2}\n\n", avg_deg));

    // Section 2: Corpus & Modalities
    md.push_str("## 2. Corpus & Modalities\n\n");
    md.push_str("### By Modality\n\n| Modality | Nodes | Share |\n|---|---:|---:|\n");
    let total_nodes = graph.node_count().max(1) as f64;
    for (modality, count) in &modality_counts {
        md.push_str(&format!(
            "| {modality} | {count} | {:.1}% |\n",
            (*count as f64 / total_nodes) * 100.0
        ));
    }
    md.push_str("\n### By Language\n\n| Language | Nodes | Share |\n|---|---:|---:|\n");
    for (lang, count) in &lang_counts {
        md.push_str(&format!(
            "| {} | {count} | {:.1}% |\n",
            sanitize_label(lang),
            (*count as f64 / total_nodes) * 100.0
        ));
    }
    md.push('\n');

    // Section 3: Tool Ledger
    md.push_str("## 3. Tool Ledger\n\n");
    if graph.tool_ledger.is_empty() {
        md.push_str("_No external tool checks were recorded during this build._\n\n");
    } else {
        md.push_str("| Tool | State | Detail |\n|---|---|---|\n");
        for entry in &graph.tool_ledger {
            md.push_str(&format!(
                "| `{}` | `{}` | {} |\n",
                sanitize_label(&entry.tool),
                entry.state.as_str(),
                escape_md_cell(&entry.detail)
            ));
        }
        md.push('\n');
    }

    // Section 4: Leiden Subsystems / Communities
    md.push_str("## 4. Leiden Subsystems / Communities\n\n");
    if graph.communities.is_empty() {
        md.push_str("_No communities detected yet._\n\n");
    } else {
        md.push_str(
            "| ID | Subsystem Label | Signature | Members | Cohesion | Internal Edges | External Edges |\n\
|---:|---|---|---:|---:|---:|---:|\n",
        );
        let mut comms = graph.communities.clone();
        comms.sort_by(|a, b| {
            b.members
                .len()
                .cmp(&a.members.len())
                .then_with(|| a.id.cmp(&b.id))
        });
        for c in &comms {
            md.push_str(&format!(
                "| {} | {} | `{}` | {} | {:.3} | {} | {} |\n",
                c.id,
                escape_md_cell(&c.label),
                escape_md_cell(&c.signature),
                c.members.len(),
                c.cohesion,
                c.internal_edges,
                c.external_edges
            ));
        }
        md.push('\n');
    }

    // Section 5: God Nodes & Centrality
    md.push_str("## 5. God Nodes & Centrality\n\n");
    let mut ranked: Vec<usize> = (0..graph.nodes.len()).collect();
    ranked.sort_by(|&a, &b| {
        let na = &graph.nodes[a];
        let nb = &graph.nodes[b];
        nb.is_god_node
            .cmp(&na.is_god_node)
            .then_with(|| nb.centrality.total_cmp(&na.centrality))
            .then_with(|| graph.degree(b as u32).cmp(&graph.degree(a as u32)))
            .then_with(|| na.canonical_id.cmp(&nb.canonical_id))
    });
    if ranked.is_empty() {
        md.push_str("_Graph has no nodes._\n\n");
    } else {
        md.push_str(
            "| Node | Kind | File | Community | Degree | Brandes Centrality | God Node |\n\
|---|---|---|---:|---:|---:|---|\n",
        );
        for &idx in ranked.iter().take(20) {
            let n = &graph.nodes[idx];
            let comm_str = n
                .community
                .map(|c| c.to_string())
                .unwrap_or_else(|| "-".to_string());
            md.push_str(&format!(
                "| `{}` | `{}` | `{}` | {} | {} | {:.5} | {} |\n",
                escape_md_cell(&n.label),
                n.kind.as_str(),
                escape_md_cell(&n.source_file),
                comm_str,
                graph.degree(idx as u32),
                n.centrality,
                if n.is_god_node { "YES" } else { "no" }
            ));
        }
        md.push('\n');
    }

    // Section 6: Surprising Connections
    md.push_str("## 6. Surprising Connections\n\n");
    if surprising.is_empty() {
        md.push_str("_No surprising cross-community or cross-modal bridges flagged._\n\n");
    } else {
        md.push_str("| Score | Source | Relation | Target | Reason |\n|---:|---|---|---|---|\n");
        for s in surprising.iter().take(20) {
            md.push_str(&format!(
                "| {:.3} | `{}` | `{}` | `{}` | {} |\n",
                s.score,
                escape_md_cell(&s.src_canonical),
                escape_md_cell(&s.relation),
                escape_md_cell(&s.tgt_canonical),
                escape_md_cell(&s.reason)
            ));
        }
        md.push('\n');
    }

    // Section 7: Hyperedges
    md.push_str("## 7. Hyperedges\n\n");
    if graph.hyperedges.is_empty() {
        md.push_str("_No multi-entity hyperedges recorded._\n\n");
    } else {
        for h in &graph.hyperedges {
            let members: Vec<String> = h
                .node_ids
                .iter()
                .filter_map(|&id| graph.nodes.get(id as usize))
                .map(|n| format!("`{}`", sanitize_label(&n.label)))
                .collect();
            md.push_str(&format!(
                "- **{}** (`{}` / {}): {}\n",
                sanitize_label(&h.label),
                sanitize_label(&h.relation),
                h.confidence.as_str(),
                members.join(", ")
            ));
        }
        md.push('\n');
    }

    // Section 8: Suggested Questions
    md.push_str("## 8. Suggested Questions\n\n");
    if questions.is_empty() {
        md.push_str("_No architecture investigation questions generated._\n\n");
    } else {
        for (i, q) in questions.iter().enumerate() {
            let anchors = if q.anchor_nodes.is_empty() {
                String::new()
            } else {
                format!(" _(anchors: {})_", q.anchor_nodes.join(", "))
            };
            md.push_str(&format!(
                "{}. **[{}]** {}{}\n",
                i + 1,
                sanitize_label(&q.family),
                sanitize_label(&q.question),
                anchors
            ));
        }
        md.push('\n');
    }

    // Section 9: Cross-Modal Bridges
    md.push_str("## 9. Cross-Modal Bridges\n\n");
    let mut cross_modal: Vec<(&str, &str, &str, &str, &str)> = Vec::new();
    for e in &graph.edges {
        if let (Some(src), Some(tgt)) = (
            graph.nodes.get(e.src as usize),
            graph.nodes.get(e.tgt as usize),
        ) {
            let sm = classify_modality(&src.kind);
            let tm = classify_modality(&tgt.kind);
            if sm != tm
                && (src.kind.is_code_symbol() && tgt.kind.is_non_code_modal()
                    || src.kind.is_non_code_modal() && tgt.kind.is_code_symbol())
            {
                cross_modal.push((&src.canonical_id, sm, &e.relation, &tgt.canonical_id, tm));
            }
        }
    }
    if cross_modal.is_empty() {
        md.push_str("_No code <-> non-code cross-modal bridges detected._\n\n");
    } else {
        md.push_str(
            "| Source | Modality | Relation | Target | Target Modality |\n|---|---|---|---|---|\n",
        );
        for (s, sm, r, t, tm) in cross_modal.iter().take(30) {
            md.push_str(&format!(
                "| `{}` | {} | `{}` | `{}` | {} |\n",
                escape_md_cell(s),
                sm,
                escape_md_cell(r),
                escape_md_cell(t),
                tm
            ));
        }
        md.push('\n');
    }

    // Section 10: Unresolved / External Boundary
    md.push_str("## 10. Unresolved / External Boundary\n\n");
    let external_nodes: Vec<&str> = graph
        .nodes
        .iter()
        .filter(|n| n.kind == NodeKind::External)
        .map(|n| n.label.as_str())
        .collect();
    md.push_str(&format!(
        "- **External Boundary Nodes**: {}\n- **Unresolved Call Sites**: {}\n\n",
        external_nodes.len(),
        graph.unresolved_calls.len()
    ));
    if !external_nodes.is_empty() {
        let preview: Vec<String> = external_nodes
            .iter()
            .take(20)
            .map(|s| format!("`{}`", sanitize_label(s)))
            .collect();
        md.push_str(&format!("External symbols: {}\n\n", preview.join(", ")));
    }
    if !graph.unresolved_calls.is_empty() {
        let mut by_target: BTreeMap<&str, usize> = BTreeMap::new();
        for (_caller, callee, _file) in &graph.unresolved_calls {
            *by_target.entry(callee.as_str()).or_insert(0) += 1;
        }
        let mut pairs: Vec<(&str, usize)> = by_target.into_iter().collect();
        pairs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
        md.push_str("| Unresolved Target | Call Sites |\n|---|---:|\n");
        for (callee, cnt) in pairs.iter().take(15) {
            md.push_str(&format!("| `{}` | {} |\n", escape_md_cell(callee), cnt));
        }
        md.push('\n');
    }

    // Section 11: Confidence Breakdown
    md.push_str("## 11. Confidence Breakdown\n\n");
    let (mut n_ext, mut n_inf, mut n_amb) = (0usize, 0usize, 0usize);
    for n in &graph.nodes {
        match n.confidence {
            Confidence::Extracted => n_ext += 1,
            Confidence::Inferred => n_inf += 1,
            Confidence::Ambiguous => n_amb += 1,
        }
    }
    let (mut e_ext, mut e_inf, mut e_amb) = (0usize, 0usize, 0usize);
    for e in &graph.edges {
        match e.confidence {
            Confidence::Extracted => e_ext += 1,
            Confidence::Inferred => e_inf += 1,
            Confidence::Ambiguous => e_amb += 1,
        }
    }
    let tot_e = graph.edge_count().max(1) as f64;
    md.push_str("| Tier | Nodes | Node % | Edges | Edge % |\n|---|---:|---:|---:|---:|\n");
    md.push_str(&format!(
        "| `EXTRACTED` | {} | {:.1}% | {} | {:.1}% |\n",
        n_ext,
        (n_ext as f64 / total_nodes) * 100.0,
        e_ext,
        (e_ext as f64 / tot_e) * 100.0
    ));
    md.push_str(&format!(
        "| `INFERRED` | {} | {:.1}% | {} | {:.1}% |\n",
        n_inf,
        (n_inf as f64 / total_nodes) * 100.0,
        e_inf,
        (e_inf as f64 / tot_e) * 100.0
    ));
    md.push_str(&format!(
        "| `AMBIGUOUS` | {} | {:.1}% | {} | {:.1}% |\n\n",
        n_amb,
        (n_amb as f64 / total_nodes) * 100.0,
        e_amb,
        (e_amb as f64 / tot_e) * 100.0
    ));

    // Section 12: Dedup Summary
    md.push_str("## 12. Dedup Summary\n\n");
    let folded_edges: usize = graph
        .edges
        .iter()
        .filter(|e| !e.also_seen.is_empty())
        .count();
    let folded_sites: usize = graph.edges.iter().map(|e| e.also_seen.len()).sum();
    md.push_str(&format!(
        "- **Parallel Edge Folding**: {} edges folded {} duplicate call/reference sites into `also_seen`\n",
        folded_edges, folded_sites
    ));
    if let Some(summary) = dedup_summary {
        md.push_str(&format!(
            "- **Entity Dedup Pass**: {}\n\n",
            sanitize_label(summary)
        ));
    } else {
        md.push_str("- **Entity Dedup Pass**: 3-tier deduplication with 6 fail-closed false-merge guards active.\n\n");
    }

    // Section 13: Freshness & Git Provenance
    md.push_str("## 13. Freshness & Git Provenance\n\n");
    md.push_str(&format!(
        "- **HEAD SHA**: `{}`\n- **Built At (epoch ms)**: `{}`\n- **Refresh Strategy**: HEAD-move low-priority incremental refresh (`atlas refresh --if-stale --low-priority`)\n",
        graph.head_sha.as_deref().unwrap_or("untracked"),
        graph.built_at_ms
    ));
    if let Some(note) = freshness_note {
        md.push_str(&format!(
            "- **Freshness Check**: {}\n",
            sanitize_label(note)
        ));
    }
    md.push('\n');

    // Section 14: Recommended Next Queries
    md.push_str("## 14. Recommended Next Queries\n\n");
    if let Some(&top_idx) = ranked.first() {
        let top = &graph.nodes[top_idx];
        md.push_str(&format!(
            "- Inspect top hub: `atlas explain \"{}\"`\n",
            sanitize_label(&top.label)
        ));
        md.push_str(&format!(
            "- Explore subgraph around top hub: `atlas query \"{}\"`\n",
            sanitize_label(&top.label)
        ));
    }
    if let Some(first_surp) = surprising.first() {
        md.push_str(&format!(
            "- Trace surprising bridge: `atlas path \"{}\" \"{}\"`\n",
            sanitize_label(&first_surp.src_canonical),
            sanitize_label(&first_surp.tgt_canonical)
        ));
    }
    md.push_str(
        "- Audit local changes before committing: `atlas diff-impact --base HEAD~1 --head HEAD`\n",
    );
    md.push_str("- Inspect cross-modal blast radius: `atlas cross-impact <node_id>`\n");
    md.push_str("- Triage open PR subsystem conflicts: `atlas prs`\n");

    md
}

/// Convenience wrapper writing `GRAPH_REPORT.md` to `path`.
pub fn write_graph_report(
    graph: &AtlasGraph,
    surprising: &[SurprisingEdge],
    questions: &[SuggestedQuestion],
    dedup_summary: Option<&str>,
    freshness_note: Option<&str>,
    path: &Path,
) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create dir {}: {e}", parent.display()))?;
    }
    let content = render_graph_report(graph, surprising, questions, dedup_summary, freshness_note);
    fs::write(path, content).map_err(|e| format!("write {}: {e}", path.display()))
}

/// Exports the Subsystem & God-Node Architecture Wiki into `out_dir`.
///
/// Uses APFS/NTFS case-collision-safe deterministic filenames (`slug` + `-<hash8>` whenever
/// a case-insensitive collision is possible), generating `index.md`, one page per community
/// under `communities/`, and one page per God Node under `god-nodes/`.
pub fn export_wiki(graph: &AtlasGraph, out_dir: &Path) -> Result<Vec<PathBuf>, String> {
    let comm_dir = out_dir.join("communities");
    let god_dir = out_dir.join("god-nodes");
    fs::create_dir_all(&comm_dir).map_err(|e| format!("create {}: {e}", comm_dir.display()))?;
    fs::create_dir_all(&god_dir).map_err(|e| format!("create {}: {e}", god_dir.display()))?;

    let comm_items: Vec<(String, String)> = graph
        .communities
        .iter()
        .map(|c| (format!("comm:{}", c.id), format!("c{}-{}", c.id, c.label)))
        .collect();
    let comm_stems = assign_case_safe_stems(&comm_items);

    let god_indices: Vec<usize> = graph
        .nodes
        .iter()
        .enumerate()
        .filter(|(_, n)| n.is_god_node)
        .map(|(i, _)| i)
        .collect();

    let god_items: Vec<(String, String)> = god_indices
        .iter()
        .map(|&idx| {
            let n = &graph.nodes[idx];
            (n.canonical_id.clone(), n.label.clone())
        })
        .collect();
    let god_stems = assign_case_safe_stems(&god_items);

    let mut written: Vec<PathBuf> = Vec::new();

    // 1. Write `index.md`
    let mut index = format!(
        "# Architecture Wiki — `{}`\n\n\
- **Nodes**: {}\n\
- **Edges**: {}\n\
- **Communities**: {}\n\
- **God Nodes**: {}\n\n\
## Subsystems (Leiden Communities)\n\n",
        sanitize_label(&graph.repo_name),
        graph.node_count(),
        graph.edge_count(),
        graph.communities.len(),
        god_indices.len()
    );
    for comm in &graph.communities {
        let stem = &comm_stems[&format!("comm:{}", comm.id)];
        index.push_str(&format!(
            "- [Community #{}: {}](communities/{stem}.md) — {} members, cohesion {:.3}\n",
            comm.id,
            sanitize_label(&comm.label),
            comm.members.len(),
            comm.cohesion
        ));
    }

    index.push_str("\n## God Nodes\n\n");
    if god_indices.is_empty() {
        index.push_str("_No God Nodes flagged._\n");
    } else {
        for &idx in &god_indices {
            let n = &graph.nodes[idx];
            let stem = &god_stems[&n.canonical_id];
            index.push_str(&format!(
                "- [{}](god-nodes/{stem}.md) (`{}` in `{}`, degree {}, centrality {:.5})\n",
                sanitize_label(&n.label),
                n.kind.as_str(),
                sanitize_label(&n.source_file),
                graph.degree(idx as u32),
                n.centrality
            ));
        }
    }
    let idx_path = out_dir.join("index.md");
    fs::write(&idx_path, index).map_err(|e| format!("write {}: {e}", idx_path.display()))?;
    written.push(idx_path);

    // 2. Write one page per community
    for comm in &graph.communities {
        let stem = &comm_stems[&format!("comm:{}", comm.id)];
        let page_path = comm_dir.join(format!("{stem}.md"));
        let mut page = format!(
            "# Community #{}: {}\n\n\
[Back to Wiki Index](../index.md)\n\n\
- **Signature**: `{}`\n\
- **Members**: {}\n\
- **Cohesion**: {:.4}\n\
- **Internal Edges**: {}\n\
- **External Edges**: {}\n\n\
## Members\n\n\
| Label | Kind | Language | File | Degree | Centrality |\n\
|---|---|---|---|---:|---:|\n",
            comm.id,
            sanitize_label(&comm.label),
            sanitize_label(&comm.signature),
            comm.members.len(),
            comm.cohesion,
            comm.internal_edges,
            comm.external_edges
        );

        let mut member_ids = comm.members.clone();
        member_ids.sort_by(|&a, &b| {
            let da = graph.degree(a);
            let db = graph.degree(b);
            db.cmp(&da).then_with(|| a.cmp(&b))
        });

        for &mid in &member_ids {
            if let Some(n) = graph.nodes.get(mid as usize) {
                let lbl_cell = if n.is_god_node {
                    let gstem = &god_stems[&n.canonical_id];
                    format!(
                        "[**{}**](../god-nodes/{gstem}.md)",
                        escape_md_cell(&n.label)
                    )
                } else {
                    format!("`{}`", escape_md_cell(&n.label))
                };
                page.push_str(&format!(
                    "| {} | `{}` | `{}` | `{}` | {} | {:.5} |\n",
                    lbl_cell,
                    n.kind.as_str(),
                    escape_md_cell(&n.language),
                    escape_md_cell(&n.source_file),
                    graph.degree(mid),
                    n.centrality
                ));
            }
        }

        // Cross-community bridges touching this community
        page.push_str("\n## Cross-Community Bridges\n\n");
        let mut bridge_count = 0usize;
        for &mid in &member_ids {
            for &eid in graph.out_edge_ids(mid) {
                if let Some(e) = graph.edges.get(eid as usize) {
                    if let (Some(src), Some(tgt)) = (
                        graph.nodes.get(e.src as usize),
                        graph.nodes.get(e.tgt as usize),
                    ) {
                        if tgt.community != Some(comm.id) {
                            let target_comm = tgt
                                .community
                                .map(|c| format!("Community #{c}"))
                                .unwrap_or_else(|| "Unassigned".to_string());
                            page.push_str(&format!(
                                "- `{}` --`{}`--> `{}` ({})\n",
                                sanitize_label(&src.label),
                                sanitize_label(&e.relation),
                                sanitize_label(&tgt.label),
                                target_comm
                            ));
                            bridge_count += 1;
                            if bridge_count >= 40 {
                                break;
                            }
                        }
                    }
                }
            }
            if bridge_count >= 40 {
                break;
            }
        }
        if bridge_count == 0 {
            page.push_str("_No outgoing cross-community bridges._\n");
        }

        fs::write(&page_path, page).map_err(|e| format!("write {}: {e}", page_path.display()))?;
        written.push(page_path);
    }

    // 3. Write one page per God Node
    for &idx in &god_indices {
        let n = &graph.nodes[idx];
        let stem = &god_stems[&n.canonical_id];
        let page_path = god_dir.join(format!("{stem}.md"));

        let comm_link = match n.community {
            Some(cid) => {
                if let Some(cstem) = comm_stems.get(&format!("comm:{cid}")) {
                    format!("[Community #{cid}](../communities/{cstem}.md)")
                } else {
                    format!("Community #{cid}")
                }
            }
            None => "Unassigned".to_string(),
        };

        let mut page = format!(
            "# God Node: {}\n\n\
[Back to Wiki Index](../index.md)\n\n\
- **Canonical ID**: `{}`\n\
- **Kind**: `{}`\n\
- **Language**: `{}`\n\
- **Location**: `{}:{}`\n\
- **Community**: {}\n\
- **Degree**: {} (in: {}, out: {})\n\
- **Brandes Centrality**: {:.6}\n\
- **Confidence**: `{}`\n",
            sanitize_label(&n.label),
            sanitize_label(&n.canonical_id),
            n.kind.as_str(),
            sanitize_label(&n.language),
            sanitize_label(&n.source_file),
            n.source_line,
            comm_link,
            graph.degree(idx as u32),
            graph.in_edge_ids(idx as u32).len(),
            graph.out_edge_ids(idx as u32).len(),
            n.centrality,
            n.confidence.as_str()
        );

        if let Some(ref rat) = n.rationale {
            page.push_str(&format!("\n## Rationale\n\n{}\n", sanitize_label(rat)));
        }

        page.push_str("\n## Incoming Dependents\n\n");
        let in_ids = graph.in_edge_ids(idx as u32);
        if in_ids.is_empty() {
            page.push_str("_None._\n");
        } else {
            for &eid in in_ids.iter().take(50) {
                if let Some(e) = graph.edges.get(eid as usize) {
                    if let Some(src) = graph.nodes.get(e.src as usize) {
                        page.push_str(&format!(
                            "- `{}` (`{}`) --`{}`--> self ({})\n",
                            sanitize_label(&src.label),
                            sanitize_label(&src.source_file),
                            sanitize_label(&e.relation),
                            e.confidence.as_str()
                        ));
                    }
                }
            }
        }

        page.push_str("\n## Outgoing Dependencies\n\n");
        let out_ids = graph.out_edge_ids(idx as u32);
        if out_ids.is_empty() {
            page.push_str("_None._\n");
        } else {
            for &eid in out_ids.iter().take(50) {
                if let Some(e) = graph.edges.get(eid as usize) {
                    if let Some(tgt) = graph.nodes.get(e.tgt as usize) {
                        page.push_str(&format!(
                            "- self --`{}`--> `{}` (`{}`) ({})\n",
                            sanitize_label(&e.relation),
                            sanitize_label(&tgt.label),
                            sanitize_label(&tgt.source_file),
                            e.confidence.as_str()
                        ));
                    }
                }
            }
        }

        fs::write(&page_path, page).map_err(|e| format!("write {}: {e}", page_path.display()))?;
        written.push(page_path);
    }

    Ok(written)
}

fn classify_modality(kind: &NodeKind) -> &'static str {
    match kind {
        NodeKind::CobolProgram | NodeKind::CobolParagraph | NodeKind::CobolCopybook => "COBOL",
        NodeKind::Table
        | NodeKind::View
        | NodeKind::Trigger
        | NodeKind::Index
        | NodeKind::Query => "SQL/Data",
        NodeKind::Resource | NodeKind::DataSource => "Infrastructure/IaC",
        NodeKind::Heading | NodeKind::Document | NodeKind::Rationale | NodeKind::Adr => {
            "Docs/Rationale"
        }
        NodeKind::Package | NodeKind::Workflow | NodeKind::McpServer => "Manifests/Ops",
        NodeKind::External => "External",
        NodeKind::Concept => "Concept",
        _ => "Code",
    }
}

fn escape_md_cell(s: &str) -> String {
    sanitize_label(s).replace('|', "\\|")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{AtlasEdge, AtlasNode, CommunityInfo, Hyperedge};

    #[test]
    fn report_has_all_14_sections_and_wiki_handles_case_collisions() {
        let mut g = AtlasGraph::new("test-repo");
        g.nodes.push(AtlasNode {
            id: 0,
            canonical_id: "src/auth.rs::Token".into(),
            label: "Token".into(),
            kind: NodeKind::Struct,
            language: "rust".into(),
            source_file: "src/auth.rs".into(),
            source_line: 1,
            repo: "test-repo".into(),
            community: Some(0),
            centrality: 0.9,
            is_god_node: true,
            confidence: Confidence::Extracted,
            rationale: None,
            metadata: BTreeMap::new(),
        });
        g.nodes.push(AtlasNode {
            id: 1,
            canonical_id: "src/db.rs::token".into(),
            label: "token".into(),
            kind: NodeKind::Table,
            language: "sql".into(),
            source_file: "schema.sql".into(),
            source_line: 5,
            repo: "test-repo".into(),
            community: Some(1),
            centrality: 0.8,
            is_god_node: true,
            confidence: Confidence::Extracted,
            rationale: None,
            metadata: BTreeMap::new(),
        });
        g.edges.push(AtlasEdge {
            id: 0,
            src: 0,
            tgt: 1,
            relation: "reads_from".into(),
            confidence: Confidence::Extracted,
            confidence_score: 1.0,
            weight: 1.0,
            context: String::new(),
            source_file: "src/auth.rs".into(),
            source_location: "src/auth.rs:12".into(),
            also_seen: vec!["src/auth.rs:25".into()],
            metadata: BTreeMap::new(),
        });
        g.hyperedges.push(Hyperedge {
            id: "h1".into(),
            label: "Auth Flow".into(),
            node_ids: vec![0, 1],
            relation: "flow".into(),
            confidence: Confidence::Inferred,
        });
        g.communities.push(CommunityInfo {
            id: 0,
            label: "Auth".into(),
            signature: "auth".into(),
            members: vec![0],
            cohesion: 1.0,
            internal_edges: 0,
            external_edges: 1,
        });
        g.communities.push(CommunityInfo {
            id: 1,
            label: "Storage".into(),
            signature: "sql".into(),
            members: vec![1],
            cohesion: 1.0,
            internal_edges: 0,
            external_edges: 1,
        });
        g.rebuild_csr();

        let report = render_graph_report(&g, &[], &[], Some("0 merged"), Some("fresh"));
        for sec in 1..=14 {
            assert!(
                report.contains(&format!("## {sec}. ")),
                "missing section {sec} in GRAPH_REPORT.md"
            );
        }

        let tmp = std::env::temp_dir().join(format!(
            "atlas-wiki-test-{}",
            crate::velum::crypto::random_hex(6)
        ));
        let written = export_wiki(&g, &tmp).expect("export wiki");
        // index.md + 2 communities + 2 case-colliding god nodes = 5 distinct files!
        assert_eq!(written.len(), 5);
        let lower_paths: std::collections::BTreeSet<String> = written
            .iter()
            .map(|p| p.to_string_lossy().to_ascii_lowercase())
            .collect();
        assert_eq!(lower_paths.len(), 5, "APFS case collision detected");
        let _ = fs::remove_dir_all(&tmp);
    }
}
