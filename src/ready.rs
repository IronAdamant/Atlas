//! Honest 5-state `atlas ready --json` builder backed by `velum::health::HealthState`.
//!
//! Emits unambiguous 5-state `health` (`UNINDEXED | INDEXING | READY_EMPTY | READY | ERROR`)
//! with strict invariant `ready == health.is_ready()`, alongside existing Atlas fields
//! (`tool`, `version`, `state`, `summary`, `fix`, `fix_shell`, `repo_root`, `atlas_dir`,
//! `stale`, `behind_commits`, `analysed_at`, `analysed_commit`, `built_at_ms`,
//! `head_moved_at_ms`, `hooks`, `tool_ledger`). Never emits `PASS` as a health state.

use std::path::Path;

use crate::build_jobs::{is_build_lock_active, read_build_state};
use crate::detect::plain_path_string;
use crate::hooks::{
    check_behind_head, check_staleness, count_commits_behind, format_iso8601_utc, hooks_status,
    load_existing_graph, resolve_atlas_dir, ATLAS_BIN_NAME,
};
use crate::mcp::is_mem_harness_mode;
use crate::project_root::resolve_project_root;
use crate::velum::health::HealthState;
use crate::velum::json::JsonValue;
use crate::velum::os_tools::{probe_binary, ToolLedgerEntry};

/// Builds the `atlas ready --json` readiness payload for `repo_root` (default `$HOME` refusal).
///
/// If `repo_root` fails root validation (such as `$HOME` or filesystem root), returns an honest
/// `health: "ERROR"` envelope with `ready: false` rather than crawling the forbidden path.
pub fn build_ready_json(repo_root: &Path) -> JsonValue {
    build_ready_json_with_options(repo_root, false)
}

/// Builds the `atlas ready --json` readiness payload with an explicit `allow_home_root` override.
pub fn build_ready_json_with_options(repo_root: &Path, allow_home_root: bool) -> JsonValue {
    let canonical = match resolve_project_root(repo_root, allow_home_root) {
        Ok(root) => root,
        Err(err) => return refused_root_ready_json(repo_root, &err),
    };
    build_ready_json_for_canonical(&canonical)
}

fn refused_root_ready_json(repo_root: &Path, reason: &str) -> JsonValue {
    let health = HealthState::Error;
    JsonValue::object(vec![
        ("tool", JsonValue::Str("atlas".to_string())),
        (
            "version",
            JsonValue::Str(env!("CARGO_PKG_VERSION").to_string()),
        ),
        ("ready", JsonValue::Bool(health.is_ready())),
        ("health", JsonValue::Str(health.as_str().to_string())),
        ("state", JsonValue::Str("error".to_string())),
        ("summary", JsonValue::Str(reason.to_string())),
        (
            "fix",
            JsonValue::Str(
                "pass --project-root <repo> (or --allow-home-root if intentional)".to_string(),
            ),
        ),
        ("fix_shell", JsonValue::Null),
        ("repo_root", JsonValue::Str(plain_path_string(repo_root))),
        ("atlas_dir", JsonValue::Null),
        ("stale", JsonValue::Bool(true)),
        ("staleness_reason", JsonValue::Str(reason.to_string())),
        ("behind_commits", JsonValue::Null),
        ("analysed_at", JsonValue::Null),
        ("analysed_commit", JsonValue::Null),
        ("built_at_ms", JsonValue::Null),
        ("head_moved_at_ms", JsonValue::Null),
        ("check_duration_us", JsonValue::Int(0)),
        ("mem_harness_mode", JsonValue::Bool(is_mem_harness_mode())),
        ("tool_ledger", JsonValue::Array(Vec::new())),
    ])
}

/// Builds the full readiness JSON payload for an already-validated canonical project root.
pub fn build_ready_json_for_canonical(canonical: &Path) -> JsonValue {
    let atlas_dir = resolve_atlas_dir(canonical);
    let bin_path = atlas_dir.join(ATLAS_BIN_NAME);
    let staleness = check_staleness(canonical, &bin_path);
    let hooks = hooks_status(canonical);

    let load_res = load_existing_graph(&atlas_dir);
    let loaded_graph = load_res.as_ref().ok();
    let load_err = load_res.as_ref().err();

    let mut ledger: Vec<JsonValue> = Vec::new();
    if let Some(g) = loaded_graph {
        for entry in &g.tool_ledger {
            ledger.push(entry.to_json());
        }
    }
    for bin_name in ["git", "pdftotext", "cypher-shell", "redis-cli"] {
        let already = loaded_graph
            .map(|g| g.tool_ledger.iter().any(|e| e.tool == bin_name))
            .unwrap_or(false);
        if !already {
            let (state, detail) = if bin_name == "git" {
                let st = crate::git_exec::probe_git();
                (st, format!("trusted OS git probe: {}", st.as_str()))
            } else {
                let st = probe_binary(bin_name);
                (st, format!("PATH probe: {}", st.as_str()))
            };
            let entry = ToolLedgerEntry {
                tool: bin_name.to_string(),
                state,
                detail,
            };
            ledger.push(entry.to_json());
        }
    }

    let built_at_ms = loaded_graph
        .map(|g| g.built_at_ms)
        .filter(|&v| v > 0)
        .or(staleness.built_at_ms);

    let analysed_at = built_at_ms.map(format_iso8601_utc);
    let analysed_commit = loaded_graph.and_then(|g| g.head_sha.clone());
    let behind_info = loaded_graph.and_then(|g| check_behind_head(canonical, g));
    let behind_commits: Option<i64> = match (&behind_info, &analysed_commit) {
        (Some(info), _) => info.behind_commits,
        (None, Some(sha)) => count_commits_behind(canonical, sha),
        (None, None) => None,
    };
    let is_stale = staleness.stale || behind_info.is_some();

    let build_state = read_build_state(&atlas_dir);
    let is_building = is_build_lock_active(&atlas_dir)
        || build_state
            .as_ref()
            .map(|s| s.state == "running")
            .unwrap_or(false);
    let build_failed = !is_building
        && build_state
            .as_ref()
            .map(|s| s.state == "failed")
            .unwrap_or(false);

    let root_display = plain_path_string(canonical);
    let atlas_dir_display = plain_path_string(&atlas_dir);
    let quoted_root = if root_display
        .chars()
        .any(|c| c.is_whitespace() || matches!(c, '\'' | '"' | '(' | ')' | '$' | '`' | ';' | '&' | '|'))
    {
        format!("'{}'", root_display.replace('\'', "'\\''"))
    } else {
        root_display.clone()
    };

    let container_children = crate::warm::multi_project_container_count(canonical);
    let (health, c1_state, c1_fix, fix_shell) = if let Some(n) = container_children {
        (
            HealthState::Error,
            "error",
            Some(format!(
                "project_root looks like a multi-project container ({n} child projects); target a single child repository instead"
            )),
            None,
        )
    } else if is_building {
        (
            HealthState::Indexing,
            "building",
            Some("wait for the running build to finish and call atlas_build".to_string()),
            None,
        )
    } else if !staleness.graph_exists && build_failed {
        (
            HealthState::Error,
            "failed",
            Some("call atlas_build to try again".to_string()),
            Some(format!("atlas build {quoted_root}")),
        )
    } else if !staleness.graph_exists {
        (
            HealthState::Unindexed,
            "missing",
            Some("call atlas_build (any atlas read tool also starts the build)".to_string()),
            Some(format!("atlas build {quoted_root}")),
        )
    } else if loaded_graph.is_none() {
        (
            HealthState::Error,
            "error",
            Some("graph artifact could not be decoded; rebuild with atlas_build".to_string()),
            Some(format!("atlas build --force {quoted_root}")),
        )
    } else {
        let g = loaded_graph.unwrap();
        let h = if g.node_count() == 0 {
            HealthState::ReadyEmpty
        } else {
            HealthState::Ready
        };
        if is_stale {
            (
                h,
                "stale",
                Some("call atlas_build or run atlas refresh --if-stale".to_string()),
                Some(format!("atlas refresh --if-stale {quoted_root}")),
            )
        } else if h == HealthState::ReadyEmpty {
            (h, "ready_empty", None, None)
        } else {
            (h, "ready", None, None)
        }
    };

    let c1_summary = if is_building {
        "build in progress".to_string()
    } else if !staleness.graph_exists && build_failed {
        let err = build_state
            .as_ref()
            .and_then(|s| s.error.as_deref())
            .unwrap_or("build failed");
        format!("last build failed: {err}")
    } else if let Some(g) = loaded_graph {
        format!(
            "{} ({} nodes, {} edges, {} communities)",
            staleness.reason,
            g.node_count(),
            g.edge_count(),
            g.communities.len()
        )
    } else if staleness.graph_exists {
        format!(
            "corrupt graph artifact: {}",
            load_err.map(String::as_str).unwrap_or("decode error")
        )
    } else {
        staleness.reason.clone()
    };

    let mut entries = vec![
        ("tool", JsonValue::Str("atlas".to_string())),
        (
            "version",
            JsonValue::Str(env!("CARGO_PKG_VERSION").to_string()),
        ),
        ("ready", JsonValue::Bool(health.is_ready())),
        ("health", JsonValue::Str(health.as_str().to_string())),
        ("state", JsonValue::Str(c1_state.to_string())),
        ("summary", JsonValue::Str(c1_summary)),
        (
            "fix",
            match c1_fix {
                Some(f) => JsonValue::Str(f),
                None => JsonValue::Null,
            },
        ),
        (
            "fix_shell",
            match fix_shell {
                Some(f) => JsonValue::Str(f),
                None => JsonValue::Null,
            },
        ),
        ("repo_root", JsonValue::Str(root_display)),
        ("atlas_dir", JsonValue::Str(atlas_dir_display)),
        ("stale", JsonValue::Bool(is_stale)),
        ("staleness_reason", JsonValue::Str(staleness.reason)),
        (
            "behind_commits",
            match behind_commits {
                Some(v) => JsonValue::Int(v),
                None => JsonValue::Null,
            },
        ),
        (
            "analysed_at",
            match analysed_at {
                Some(s) => JsonValue::Str(s),
                None => JsonValue::Null,
            },
        ),
        (
            "analysed_commit",
            match analysed_commit {
                Some(s) => JsonValue::Str(s),
                None => JsonValue::Null,
            },
        ),
        (
            "built_at_ms",
            match built_at_ms {
                Some(v) => JsonValue::Int(v),
                None => JsonValue::Null,
            },
        ),
        (
            "head_moved_at_ms",
            match staleness.head_moved_at_ms {
                Some(v) => JsonValue::Int(v),
                None => JsonValue::Null,
            },
        ),
        (
            "check_duration_us",
            JsonValue::Int(staleness.check_duration_us as i64),
        ),
        ("mem_harness_mode", JsonValue::Bool(is_mem_harness_mode())),
        ("hooks", hooks.to_json()),
        ("tool_ledger", JsonValue::Array(ledger)),
    ];

    if is_building || build_failed {
        let (b_state, elapsed, est_secs, err) = match &build_state {
            Some(st) => (
                if is_building {
                    "running"
                } else {
                    st.state.as_str()
                },
                st.elapsed_seconds(),
                st.estimate.seconds,
                st.error.clone(),
            ),
            None => ("running", 0, 1, None),
        };
        entries.push((
            "build",
            JsonValue::object(vec![
                ("state", JsonValue::Str(b_state.to_string())),
                ("elapsed_seconds", JsonValue::Int(elapsed as i64)),
                ("estimate_seconds", JsonValue::Int(est_secs as i64)),
                (
                    "error",
                    match err {
                        Some(e) => JsonValue::Str(e),
                        None => JsonValue::Null,
                    },
                ),
            ]),
        ));
    }

    JsonValue::object(entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph::save_atlas_bin;
    use crate::types::AtlasGraph;
    use crate::velum::crypto::id_hex;
    use crate::velum::health::ReadyEnvelope;
    use std::fs;

    #[test]
    fn ready_json_emits_all_five_honest_health_states_and_matches_ready_envelope() {
        let base = std::env::temp_dir().join(format!("atlas-ready-5s-{}", id_hex(6)));
        let atlas_dir = base.join(".atlas");
        fs::create_dir_all(&base).unwrap();

        // 1. UNINDEXED
        let j1 = build_ready_json(&base);
        let env1 = ReadyEnvelope::from_json(&j1).expect("parse UNINDEXED envelope");
        assert_eq!(env1.health, HealthState::Unindexed);
        assert!(env1.is_consistent());
        assert!(!env1.ready);

        // 2. READY_EMPTY (valid graph with 0 nodes)
        fs::create_dir_all(&atlas_dir).unwrap();
        let empty_graph = AtlasGraph::new("empty-repo");
        save_atlas_bin(&empty_graph, &atlas_dir.join(ATLAS_BIN_NAME)).unwrap();
        let j2 = build_ready_json(&base);
        let env2 = ReadyEnvelope::from_json(&j2).expect("parse READY_EMPTY envelope");
        assert_eq!(env2.health, HealthState::ReadyEmpty);
        assert!(env2.is_consistent());
        assert!(env2.ready);

        // 3. ERROR (corrupt atlas.bin)
        fs::write(atlas_dir.join(ATLAS_BIN_NAME), b"CORRUPT").unwrap();
        let j3 = build_ready_json(&base);
        let env3 = ReadyEnvelope::from_json(&j3).expect("parse ERROR envelope");
        assert_eq!(env3.health, HealthState::Error);
        assert!(env3.is_consistent());
        assert!(!env3.ready);

        // 4. INDEXING (live build lock)
        let now = crate::types::now_ms();
        fs::write(
            atlas_dir.join("build.lock"),
            format!("pid={}\nts_ms={now}\n", std::process::id()),
        )
        .unwrap();
        let j4 = build_ready_json(&base);
        let env4 = ReadyEnvelope::from_json(&j4).expect("parse INDEXING envelope");
        assert_eq!(env4.health, HealthState::Indexing);
        assert!(env4.is_consistent());
        assert!(!env4.ready);

        // 5. $HOME refused -> ERROR (never PASS!)
        let j_home = build_ready_json(Path::new(r"C:\Users\miko5"));
        let env_home = ReadyEnvelope::from_json(&j_home).expect("parse refused home envelope");
        assert_eq!(env_home.health, HealthState::Error);
        assert!(!env_home.ready);

        let _ = fs::remove_dir_all(&base);
    }
}
