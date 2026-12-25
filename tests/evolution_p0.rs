//! Integration tests for Atlas P0 deliverables:
//! - Deliverable 2 (P0 Bug 1): Dynamic git-root resolution & hard `$HOME`/fs-root refusal.
//! - Deliverable 3 (P0 Bug 2): Fast incremental `warm` / `--warm`, bounded `wait_ms`,
//!   and non-error `velum::health::indexing_progress_json` on cold-start/in-flight builds.
//! - Deliverable 4 (P0 Bugs 3 & 4): Compact-by-default (`<= 2048` B) MCP responses with
//!   `truncated_count` + `verbose_hint` + `verbose: true`, and honest 5-state `health`.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use atlas::velum::compact::DEFAULT_MAX_BYTES;
use atlas::velum::crypto::id_hex;
use atlas::velum::health::{HealthState, ReadyEnvelope};
use atlas::velum::json::JsonValue;

const ATLAS: &str = env!("CARGO_BIN_EXE_atlas");
const ATLAS_MCP: &str = env!("CARGO_BIN_EXE_atlas-mcp");

struct Scratch {
    root: PathBuf,
}

impl Scratch {
    fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!("atlas-p0-{tag}-{}", id_hex(6)));
        fs::create_dir_all(root.join("repo")).unwrap();
        fs::create_dir_all(root.join("store")).unwrap();
        fs::write(root.join("gitconfig"), "").unwrap();
        Self { root }
    }

    fn repo(&self) -> PathBuf {
        self.root.join("repo")
    }

    fn store(&self) -> PathBuf {
        self.root.join("store")
    }

    fn write(&self, rel: &str, content: &str) {
        let full = self.repo().join(rel);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(full, content).unwrap();
    }

    fn git(&self, args: &[&str]) {
        let out = Command::new("git")
            .arg("-C")
            .arg(self.repo())
            .args([
                "-c",
                "user.name=Atlas Evo",
                "-c",
                "user.email=evo@example.com",
                "-c",
                "core.autocrlf=false",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .env("GIT_CONFIG_GLOBAL", self.root.join("gitconfig"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn atlas(&self, args: &[&str]) -> std::process::Output {
        Command::new(ATLAS)
            .args(args)
            .env("ATLAS_DIR", self.store())
            .env("GIT_CONFIG_GLOBAL", self.root.join("gitconfig"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .current_dir(&self.root)
            .stdin(Stdio::null())
            .output()
            .expect("run atlas")
    }

    fn mcp_with_cwd(&self, cwd: &Path, calls: &[(&str, JsonValue)]) -> Vec<JsonValue> {
        let mut child = Command::new(ATLAS_MCP)
            .env("ATLAS_DIR", self.store())
            .env("GIT_CONFIG_GLOBAL", self.root.join("gitconfig"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .current_dir(cwd)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn atlas-mcp");
        {
            let stdin = child.stdin.as_mut().unwrap();
            for (i, (tool, arguments)) in calls.iter().enumerate() {
                let req = JsonValue::object(vec![
                    ("jsonrpc", JsonValue::Str("2.0".into())),
                    ("id", JsonValue::Int(i as i64 + 1)),
                    ("method", JsonValue::Str("tools/call".into())),
                    (
                        "params",
                        JsonValue::object(vec![
                            ("name", JsonValue::Str((*tool).to_string())),
                            ("arguments", arguments.clone()),
                        ]),
                    ),
                ]);
                writeln!(stdin, "{}", req.to_json_string()).unwrap();
            }
        }
        let out = child.wait_with_output().expect("wait atlas-mcp");
        assert!(
            out.status.success(),
            "atlas-mcp failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| JsonValue::parse(l).expect("parse MCP JSON-RPC line"))
            .collect()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn unwrap_mcp_text(resp: &JsonValue) -> (String, bool) {
    let result = resp.get("result").expect("MCP result");
    let text = result
        .get("content")
        .and_then(JsonValue::as_array)
        .and_then(|a| a.first())
        .and_then(|i| i.get("text"))
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let is_err = result
        .get("isError")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    (text, is_err)
}

fn strip_fence(s: &str) -> &str {
    s.trim()
        .strip_prefix("<stored-data>")
        .and_then(|inner| inner.strip_suffix("</stored-data>"))
        .unwrap_or(s)
        .trim()
}

#[test]
fn p0_dynamic_git_root_and_hard_home_refusal_cli_and_mcp() {
    let sc = Scratch::new("root-refusal");
    sc.git(&["init", "-q", "-b", "main"]);
    sc.write("crates/core/src/lib.rs", "pub fn nested_anchor() {}\n");
    sc.git(&["add", "-A"]);
    sc.git(&["commit", "-q", "-m", "init"]);

    for bad_root in [r"C:\Users\miko5", "/Users/alice", "/home/bob", "/", r"C:\"] {
        for sub in ["build", "warm", "ready"] {
            let out = sc.atlas(&[sub, "--project-root", bad_root]);
            assert!(
                !out.status.success(),
                "atlas {sub} --project-root {bad_root} must refuse"
            );
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                stderr.contains("refusing"),
                "expected refusal stderr for {sub} {bad_root}, got: {stderr}"
            );
        }
    }

    let nested = sc.repo().join("crates/core/src");
    let nested_str = nested.to_string_lossy().into_owned();
    let warm_out = sc.atlas(&["warm", "--project-root", &nested_str, "--json"]);
    assert!(
        warm_out.status.success(),
        "warm from subdir failed: {}",
        String::from_utf8_lossy(&warm_out.stderr)
    );
    let wj = JsonValue::parse(&String::from_utf8_lossy(&warm_out.stdout)).unwrap();
    assert_eq!(wj.get("health").and_then(JsonValue::as_str), Some("READY"));

    let home_dir = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from);
    if let Some(home) = home_dir {
        if home.is_dir() {
            let answers = sc.mcp_with_cwd(
                &home,
                &[
                    ("atlas_graph_stats", JsonValue::object(vec![])),
                    (
                        "atlas_query_subgraph",
                        JsonValue::object(vec![
                            ("query", JsonValue::Str("nested_anchor".into())),
                            ("project_root", JsonValue::Str(nested_str.clone())),
                        ]),
                    ),
                ],
            );
            let (home_txt, home_err) = unwrap_mcp_text(&answers[0]);
            assert!(
                home_err && home_txt.contains("refusing"),
                "MCP call without project_root from $HOME must refuse: {home_txt}"
            );
            let (ok_txt, ok_err) = unwrap_mcp_text(&answers[1]);
            assert!(
                !ok_err && ok_txt.contains("nested_anchor"),
                "MCP call with per-call project_root subdir must succeed: {ok_txt}"
            );
        }
    }
}

#[test]
fn p0_warm_wait_ms_non_error_indexing_compact_default_and_five_state_health() {
    let sc = Scratch::new("warm-compact-health");
    sc.git(&["init", "-q", "-b", "main"]);
    let mut big_rs = String::new();
    for i in 0..45 {
        big_rs.push_str(&format!(
            "pub fn architectural_ledger_service_endpoint_{i:02}() {{ helper_sink_{i:02}(); }}\n\
             pub fn helper_sink_{i:02}() {{}}\n"
        ));
    }
    sc.write("src/big.rs", &big_rs);
    sc.git(&["add", "-A"]);
    sc.git(&["commit", "-q", "-m", "initial"]);
    let repo_str = sc.repo().to_string_lossy().into_owned();

    let r0 = sc.atlas(&["ready", "--project-root", &repo_str, "--json"]);
    assert!(r0.status.success());
    let j0 = JsonValue::parse(&String::from_utf8_lossy(&r0.stdout)).unwrap();
    let env0 = ReadyEnvelope::from_json(&j0).expect("valid ReadyEnvelope");
    assert_eq!(env0.health, HealthState::Unindexed);
    assert!(env0.is_consistent());
    assert_ne!(j0.get("health").and_then(JsonValue::as_str), Some("PASS"));

    let answers = sc.mcp_with_cwd(
        &sc.root,
        &[
            (
                "atlas_query_subgraph",
                JsonValue::object(vec![
                    (
                        "query",
                        JsonValue::Str("architectural_ledger_service".into()),
                    ),
                    ("project_root", JsonValue::Str(repo_str.clone())),
                ]),
            ),
            (
                "atlas_query_subgraph",
                JsonValue::object(vec![
                    (
                        "query",
                        JsonValue::Str("architectural_ledger_service".into()),
                    ),
                    ("project_root", JsonValue::Str(repo_str.clone())),
                    ("verbose", JsonValue::Bool(true)),
                ]),
            ),
        ],
    );
    let (compact_raw, compact_err) = unwrap_mcp_text(&answers[0]);
    assert!(
        !compact_err,
        "cold-start read with default wait_ms must succeed without error: {compact_raw}"
    );
    let compact_body = strip_fence(&compact_raw);
    assert!(
        compact_body.len() <= DEFAULT_MAX_BYTES,
        "default compact MCP payload must be <= {DEFAULT_MAX_BYTES} B, got {} B",
        compact_body.len()
    );
    let compact_json = JsonValue::parse(compact_body).expect("compact payload is valid JSON");
    assert!(
        compact_json
            .get("truncated_count")
            .and_then(JsonValue::as_u64)
            .unwrap_or(0)
            > 0,
        "clipped compact response must include truncated_count > 0: {compact_body}"
    );
    assert!(
        compact_json
            .get("verbose_hint")
            .and_then(JsonValue::as_str)
            .is_some(),
        "clipped compact response must include verbose_hint: {compact_body}"
    );
    let kept_nodes = compact_json
        .get("nodes")
        .and_then(JsonValue::as_array)
        .map(|a| a.len())
        .unwrap_or(0);
    assert_eq!(
        compact_json.get("node_count").and_then(JsonValue::as_u64),
        Some(kept_nodes as u64),
        "compact node_count must match returned nodes array length"
    );

    let (verbose_raw, verbose_err) = unwrap_mcp_text(&answers[1]);
    assert!(!verbose_err);
    assert!(
        strip_fence(&verbose_raw).len() > DEFAULT_MAX_BYTES,
        "verbose: true must return full unclipped payload > {DEFAULT_MAX_BYTES} B"
    );

    // Explicit empty project_root must fail closed instead of silently ignoring it.
    let empty_root_ans = sc.mcp_with_cwd(
        &sc.root,
        &[(
            "atlas_graph_stats",
            JsonValue::object(vec![("project_root", JsonValue::Str("   ".into()))]),
        )],
    );
    let (empty_txt, empty_err) = unwrap_mcp_text(&empty_root_ans[0]);
    assert!(
        empty_err && empty_txt.contains("non-empty"),
        "blank project_root must be rejected: {empty_txt}"
    );

    let w_fresh = sc.atlas(&[
        "refresh",
        "--if-stale",
        "--warm",
        "--project-root",
        &repo_str,
        "--json",
    ]);
    assert!(w_fresh.status.success());
    let wf = JsonValue::parse(&String::from_utf8_lossy(&w_fresh.stdout)).unwrap();
    assert_eq!(wf.get("skipped").and_then(JsonValue::as_bool), Some(true));
    assert_eq!(wf.get("health").and_then(JsonValue::as_str), Some("READY"));

    thread::sleep(Duration::from_millis(30));
    sc.write("src/new_dirty.rs", "pub fn dirty_working_tree_fn() {}\n");
    let w_dirty = sc.atlas(&["--warm", "--project-root", &repo_str, "--json"]);
    assert!(w_dirty.status.success());
    let wd = JsonValue::parse(&String::from_utf8_lossy(&w_dirty.stdout)).unwrap();
    assert_eq!(wd.get("skipped").and_then(JsonValue::as_bool), Some(false));
    assert_eq!(wd.get("health").and_then(JsonValue::as_str), Some("READY"));

    // Live build lock on unindexed repo -> MCP read with wait_ms=0 returns non-error indexing JSON.
    let sc2 = Scratch::new("live-lock-indexing");
    sc2.write("src/lib.rs", "pub fn pending_fn() {}\n");
    let repo2_str = sc2.repo().to_string_lossy().into_owned();
    let r_un = sc2.atlas(&["ready", "--project-root", &repo2_str, "--json"]);
    let j_un = JsonValue::parse(&String::from_utf8_lossy(&r_un.stdout)).unwrap();
    let store2 = PathBuf::from(j_un.get("atlas_dir").and_then(JsonValue::as_str).unwrap());
    fs::create_dir_all(&store2).unwrap();
    let now_ms = atlas::types::now_ms();
    fs::write(
        store2.join("build.lock"),
        format!("pid={}\nts_ms={now_ms}\n", std::process::id()),
    )
    .unwrap();
    fs::write(
        store2.join("build-state.json"),
        format!(
            r#"{{"state":"running","pid":{},"started_ms":{now_ms},"finished_ms":null,"duration_ms":null,"estimate":{{"files":50,"seconds":4,"memory_mb":50,"disk_mb":3}},"report":null,"error":null}}"#,
            std::process::id()
        ),
    )
    .unwrap();

    let indexing_ans = sc2.mcp_with_cwd(
        &sc2.root,
        &[(
            "atlas_query_subgraph",
            JsonValue::object(vec![
                ("query", JsonValue::Str("pending_fn".into())),
                ("project_root", JsonValue::Str(repo2_str)),
                ("wait_ms", JsonValue::Int(0)),
            ]),
        )],
    );
    let (idx_text, idx_err) = unwrap_mcp_text(&indexing_ans[0]);
    assert!(
        !idx_err,
        "in-flight indexing must NEVER return isError:true: {idx_text}"
    );
    let idx_json = JsonValue::parse(&idx_text).expect("indexing payload is valid JSON");
    assert_eq!(
        idx_json.get("status").and_then(JsonValue::as_str),
        Some("indexing")
    );
    assert_eq!(
        idx_json.get("health").and_then(JsonValue::as_str),
        Some("INDEXING")
    );
    assert!(idx_json.get("job_id").and_then(JsonValue::as_str).is_some());
    assert!(idx_json
        .get("progress")
        .and_then(JsonValue::as_str)
        .is_some());
}
