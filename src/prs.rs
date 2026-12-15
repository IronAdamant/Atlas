//! GitHub PR Subsystem Impact & Conflict Triage (`atlas prs` / `atlas_pr_impact`).
//!
//! Invokes `gh` safely via `velum::os_tools` (reporting `ToolLedgerState::NotInstalled` cleanly
//! when unavailable) and exposes deterministic pure-data `analyze_pr_conflicts` for offline tests.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Duration;

use crate::types::AtlasGraph;
use crate::velum::json::JsonValue;
use crate::velum::os_tools::{probe_binary, run_with_deadline, ToolLedgerEntry, ToolLedgerState};

/// Normalized pull request file footprint used for subsystem impact and conflict triage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrFiles {
    pub number: u64,
    pub title: String,
    pub author: String,
    pub head_ref: String,
    pub base_ref: String,
    pub files: Vec<String>,
}

fn normalize_rel_path(path: &str) -> String {
    let replaced = path.replace('\\', "/");
    let trimmed = replaced.trim_start_matches("./").trim_start_matches('/');
    trimmed.to_string()
}

fn path_matches_node(pr_file_norm: &str, node_file_norm: &str) -> bool {
    if pr_file_norm.is_empty() || node_file_norm.is_empty() {
        return false;
    }
    pr_file_norm == node_file_norm
        || node_file_norm.ends_with(&format!("/{pr_file_norm}"))
        || pr_file_norm.ends_with(&format!("/{node_file_norm}"))
}

/// Pure-data deterministic analysis of per-PR Leiden community impact and cross-PR
/// subsystem conflict matrix.
pub fn analyze_pr_conflicts(graph: &AtlasGraph, prs: &[PrFiles]) -> JsonValue {
    let comm_labels: BTreeMap<u32, String> = graph
        .communities
        .iter()
        .map(|c| (c.id, c.label.clone()))
        .collect();

    struct PrImpact {
        number: u64,
        title: String,
        author: String,
        head_ref: String,
        base_ref: String,
        files_norm: BTreeSet<String>,
        nodes: BTreeSet<String>,
        communities: BTreeMap<u32, usize>,
        god_nodes: BTreeSet<String>,
        cross_modal_touched: usize,
        risk_score: f64,
    }

    let mut impacts: Vec<PrImpact> = Vec::with_capacity(prs.len());

    for pr in prs {
        let files_norm: BTreeSet<String> = pr
            .files
            .iter()
            .map(|f| normalize_rel_path(f))
            .filter(|f| !f.is_empty())
            .collect();

        let mut nodes: BTreeSet<String> = BTreeSet::new();
        let mut communities: BTreeMap<u32, usize> = BTreeMap::new();
        let mut god_nodes: BTreeSet<String> = BTreeSet::new();
        let mut cross_modal_touched = 0usize;

        for (idx, n) in graph.nodes.iter().enumerate() {
            let nfile = normalize_rel_path(&n.source_file);
            if files_norm.iter().any(|pf| path_matches_node(pf, &nfile)) {
                nodes.insert(n.canonical_id.clone());
                if let Some(cid) = n.community {
                    *communities.entry(cid).or_insert(0) += 1;
                }
                if n.is_god_node {
                    god_nodes.insert(n.canonical_id.clone());
                }
                if n.kind.is_non_code_modal() {
                    cross_modal_touched += 1;
                }
                // Check 1-hop cross-modal neighbors
                for &eid in graph.out_edge_ids(idx as u32) {
                    if let Some(e) = graph.edges.get(eid as usize) {
                        if let Some(tgt) = graph.nodes.get(e.tgt as usize) {
                            if tgt.kind.is_non_code_modal() != n.kind.is_non_code_modal() {
                                cross_modal_touched += 1;
                            }
                        }
                    }
                }
            }
        }

        let risk_score = (communities.len() as f64) * 2.0
            + (god_nodes.len() as f64) * 5.0
            + (cross_modal_touched as f64) * 1.5
            + (nodes.len() as f64) * 0.25;

        impacts.push(PrImpact {
            number: pr.number,
            title: pr.title.clone(),
            author: pr.author.clone(),
            head_ref: pr.head_ref.clone(),
            base_ref: pr.base_ref.clone(),
            files_norm,
            nodes,
            communities,
            god_nodes,
            cross_modal_touched,
            risk_score: (risk_score * 100.0).round() / 100.0,
        });
    }

    impacts.sort_by_key(|p| p.number);

    let pr_json: Vec<JsonValue> = impacts
        .iter()
        .map(|p| {
            let comms_arr: Vec<JsonValue> = p
                .communities
                .iter()
                .map(|(&cid, &cnt)| {
                    JsonValue::object(vec![
                        ("id", JsonValue::Int(cid as i64)),
                        (
                            "label",
                            JsonValue::Str(
                                comm_labels
                                    .get(&cid)
                                    .cloned()
                                    .unwrap_or_else(|| format!("community-{cid}")),
                            ),
                        ),
                        ("affected_nodes", JsonValue::Int(cnt as i64)),
                    ])
                })
                .collect();

            JsonValue::object(vec![
                ("number", JsonValue::Int(p.number as i64)),
                ("title", JsonValue::Str(p.title.clone())),
                ("author", JsonValue::Str(p.author.clone())),
                ("head_ref", JsonValue::Str(p.head_ref.clone())),
                ("base_ref", JsonValue::Str(p.base_ref.clone())),
                ("file_count", JsonValue::Int(p.files_norm.len() as i64)),
                (
                    "affected_nodes",
                    JsonValue::Array(p.nodes.iter().cloned().map(JsonValue::Str).collect()),
                ),
                ("affected_communities", JsonValue::Array(comms_arr)),
                (
                    "touched_god_nodes",
                    JsonValue::Array(p.god_nodes.iter().cloned().map(JsonValue::Str).collect()),
                ),
                (
                    "cross_modal_touches",
                    JsonValue::Int(p.cross_modal_touched as i64),
                ),
                ("risk_score", JsonValue::Float(p.risk_score)),
            ])
        })
        .collect();

    // Cross-PR conflict matrix
    let mut conflicts: Vec<JsonValue> = Vec::new();
    for i in 0..impacts.len() {
        for j in (i + 1)..impacts.len() {
            let a = &impacts[i];
            let b = &impacts[j];

            let shared_files: Vec<String> =
                a.files_norm.intersection(&b.files_norm).cloned().collect();
            let shared_comms: Vec<JsonValue> = a
                .communities
                .keys()
                .filter(|cid| b.communities.contains_key(cid))
                .map(|&cid| {
                    JsonValue::object(vec![
                        ("id", JsonValue::Int(cid as i64)),
                        (
                            "label",
                            JsonValue::Str(
                                comm_labels
                                    .get(&cid)
                                    .cloned()
                                    .unwrap_or_else(|| format!("community-{cid}")),
                            ),
                        ),
                    ])
                })
                .collect();
            let shared_gods: Vec<String> =
                a.god_nodes.intersection(&b.god_nodes).cloned().collect();

            if shared_files.is_empty() && shared_comms.is_empty() && shared_gods.is_empty() {
                continue;
            }

            let severity = if !shared_files.is_empty() || !shared_gods.is_empty() {
                "high"
            } else if shared_comms.len() >= 2 {
                "medium"
            } else {
                "low"
            };

            conflicts.push(JsonValue::object(vec![
                ("pr_a", JsonValue::Int(a.number as i64)),
                ("pr_b", JsonValue::Int(b.number as i64)),
                ("severity", JsonValue::Str(severity.to_string())),
                (
                    "shared_files",
                    JsonValue::Array(shared_files.into_iter().map(JsonValue::Str).collect()),
                ),
                ("shared_communities", JsonValue::Array(shared_comms)),
                (
                    "shared_god_nodes",
                    JsonValue::Array(shared_gods.into_iter().map(JsonValue::Str).collect()),
                ),
            ]));
        }
    }

    JsonValue::object(vec![
        ("repo", JsonValue::Str(graph.repo_name.clone())),
        ("pr_count", JsonValue::Int(impacts.len() as i64)),
        ("conflict_count", JsonValue::Int(conflicts.len() as i64)),
        ("prs", JsonValue::Array(pr_json)),
        ("conflicts", JsonValue::Array(conflicts)),
    ])
}

fn parse_github_repo_slug(remote_url: &str) -> Option<String> {
    let trimmed = remote_url.trim().trim_end_matches(".git");
    if let Some(rest) = trimmed.strip_prefix("git@github.com:") {
        let parts: Vec<&str> = rest.split('/').collect();
        if parts.len() == 2 && !parts[0].is_empty() && !parts[1].is_empty() {
            return Some(format!("{}/{}", parts[0], parts[1]));
        }
    }
    if let Some(idx) = trimmed.find("github.com/") {
        let rest = &trimmed[idx + "github.com/".len()..];
        let parts: Vec<&str> = rest.split('/').collect();
        if parts.len() >= 2 && !parts[0].is_empty() && !parts[1].is_empty() {
            return Some(format!("{}/{}", parts[0], parts[1]));
        }
    }
    None
}

/// Fetches open PRs via `gh` using `velum::os_tools`. Cleanly reports
/// `ToolLedgerState::NotInstalled` if `gh` is unavailable.
pub fn fetch_open_prs(repo_root: &Path, limit: usize) -> (Vec<PrFiles>, ToolLedgerEntry) {
    if probe_binary("gh") != ToolLedgerState::Pass {
        return (
            Vec::new(),
            ToolLedgerEntry {
                tool: "gh".to_string(),
                state: ToolLedgerState::NotInstalled,
                detail: "GitHub CLI (`gh`) not found on PATH".to_string(),
            },
        );
    }

    // Resolve optional GitHub owner/repo slug from git origin remote.
    let repo_str = repo_root.to_string_lossy().into_owned();
    let repo_slug = run_with_deadline(
        "git",
        &["-C", &repo_str, "config", "--get", "remote.origin.url"],
        None,
        Duration::from_secs(5),
        4096,
        &[],
    )
    .ok()
    .filter(|o| o.exit_code == 0)
    .and_then(|o| String::from_utf8(o.stdout).ok())
    .and_then(|url| parse_github_repo_slug(&url));

    let Some(slug) = repo_slug else {
        return (
            Vec::new(),
            ToolLedgerEntry {
                tool: "gh".to_string(),
                state: ToolLedgerState::UnsupportedEnv,
                detail: "no GitHub remote.origin.url configured in repository".to_string(),
            },
        );
    };

    let limit_str = limit.clamp(1, 100).to_string();
    let args = [
        "pr",
        "list",
        "--repo",
        slug.as_str(),
        "--state",
        "open",
        "--limit",
        limit_str.as_str(),
        "--json",
        "number,title,author,headRefName,baseRefName,files",
    ];

    // Forward minimal GitHub auth/config env vars (Unix & Windows) so cleared-env `gh` can authenticate.
    let mut env_owned: Vec<(String, String)> = Vec::new();
    for key in [
        "GH_TOKEN",
        "GITHUB_TOKEN",
        "GH_CONFIG_DIR",
        "HOME",
        "XDG_CONFIG_HOME",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "TEMP",
        "TMP",
    ] {
        if let Ok(val) = std::env::var(key) {
            env_owned.push((key.to_string(), val));
        }
    }
    let env_refs: Vec<(&str, &str)> = env_owned
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();

    let output = match run_with_deadline(
        "gh",
        &args,
        None,
        Duration::from_secs(20),
        2 * 1024 * 1024,
        &env_refs,
    ) {
        Ok(o) => o,
        Err(e) => {
            return (
                Vec::new(),
                ToolLedgerEntry {
                    tool: "gh".to_string(),
                    state: e.state,
                    detail: e.message,
                },
            );
        }
    };

    if output.exit_code != 0 || output.timed_out {
        return (
            Vec::new(),
            ToolLedgerEntry {
                tool: "gh".to_string(),
                state: ToolLedgerState::Fail,
                detail: format!(
                    "gh exited {} (timed_out={}): {}",
                    output.exit_code,
                    output.timed_out,
                    String::from_utf8_lossy(&output.stderr).trim()
                ),
            },
        );
    }

    let raw = String::from_utf8_lossy(&output.stdout);
    let parsed = match JsonValue::parse(&raw) {
        Ok(v) => v,
        Err(e) => {
            return (
                Vec::new(),
                ToolLedgerEntry {
                    tool: "gh".to_string(),
                    state: ToolLedgerState::Fail,
                    detail: format!("invalid JSON from gh: {e}"),
                },
            );
        }
    };

    let mut prs = Vec::new();
    if let Some(arr) = parsed.as_array() {
        for item in arr {
            let number = item.get("number").and_then(JsonValue::as_u64).unwrap_or(0);
            let title = item
                .get("title")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string();
            let author = item
                .get("author")
                .and_then(|a| a.get("login"))
                .and_then(JsonValue::as_str)
                .unwrap_or("unknown")
                .to_string();
            let head_ref = item
                .get("headRefName")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string();
            let base_ref = item
                .get("baseRefName")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string();
            let files: Vec<String> = item
                .get("files")
                .and_then(JsonValue::as_array)
                .map(|fs| {
                    fs.iter()
                        .filter_map(|f| f.get("path").and_then(JsonValue::as_str))
                        .map(String::from)
                        .collect()
                })
                .unwrap_or_default();
            prs.push(PrFiles {
                number,
                title,
                author,
                head_ref,
                base_ref,
                files,
            });
        }
    }

    let count = prs.len();
    (
        prs,
        ToolLedgerEntry {
            tool: "gh".to_string(),
            state: ToolLedgerState::Pass,
            detail: format!("fetched {count} open PRs for {slug}"),
        },
    )
}

/// Fetches open PRs (or gracefully degrades with a `ToolLedgerEntry`) and analyzes subsystem conflicts.
pub fn analyze_repo_prs(graph: &AtlasGraph, repo_root: &Path, limit: usize) -> JsonValue {
    let (prs, ledger) = fetch_open_prs(repo_root, limit);
    let mut report = analyze_pr_conflicts(graph, &prs);
    report.set_key("tool_ledger", ledger.to_json());
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{AtlasNode, CommunityInfo, Confidence, NodeKind};

    #[test]
    fn offline_pr_conflict_matrix_detects_shared_subsystem_and_god_node() {
        let mut g = AtlasGraph::new("demo");
        g.nodes.push(AtlasNode {
            id: 0,
            canonical_id: "src/auth.rs::AuthService".into(),
            label: "AuthService".into(),
            kind: NodeKind::Struct,
            language: "rust".into(),
            source_file: "src/auth.rs".into(),
            source_line: 1,
            repo: "demo".into(),
            community: Some(0),
            centrality: 0.9,
            is_god_node: true,
            confidence: Confidence::Extracted,
            rationale: None,
            metadata: BTreeMap::new(),
        });
        g.nodes.push(AtlasNode {
            id: 1,
            canonical_id: "src/session.rs::Session".into(),
            label: "Session".into(),
            kind: NodeKind::Struct,
            language: "rust".into(),
            source_file: "src/session.rs".into(),
            source_line: 1,
            repo: "demo".into(),
            community: Some(0),
            centrality: 0.2,
            is_god_node: false,
            confidence: Confidence::Extracted,
            rationale: None,
            metadata: BTreeMap::new(),
        });
        g.communities.push(CommunityInfo {
            id: 0,
            label: "authentication".into(),
            signature: "auth".into(),
            members: vec![0, 1],
            cohesion: 1.0,
            internal_edges: 1,
            external_edges: 0,
        });
        g.rebuild_csr();

        let prs = vec![
            PrFiles {
                number: 101,
                title: "Refactor auth".into(),
                author: "alice".into(),
                head_ref: "feat/auth".into(),
                base_ref: "main".into(),
                files: vec!["src/auth.rs".into()],
            },
            PrFiles {
                number: 102,
                title: "Session TTL".into(),
                author: "bob".into(),
                head_ref: "feat/session".into(),
                base_ref: "main".into(),
                files: vec!["src/session.rs".into(), "src/auth.rs".into()],
            },
        ];

        let report = analyze_pr_conflicts(&g, &prs);
        assert_eq!(report.get("pr_count").and_then(JsonValue::as_i64), Some(2));
        assert_eq!(
            report.get("conflict_count").and_then(JsonValue::as_i64),
            Some(1)
        );
        let conflicts = report
            .get("conflicts")
            .and_then(JsonValue::as_array)
            .unwrap();
        assert_eq!(
            conflicts[0].get("severity").and_then(JsonValue::as_str),
            Some("high")
        );
    }
}
