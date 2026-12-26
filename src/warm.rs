//! Fast incremental `--warm` refresh and non-blocking background warm-up for Atlas.
//!
//! Designed for `SessionStart` hooks and interactive agent workflows:
//! 1. Checks freshness using fast `<1 ms` HEAD mtime inspection plus non-locking
//!    `git --no-optional-locks status --porcelain -z` / `git diff --name-only -z HEAD`,
//!    indexed file-set & junction target checks, and working-tree file `mtime` comparisons
//!    against `atlas.bin` (see [`crate::warm_staleness::check_warm_staleness`]).
//! 2. Fails closed on corrupt/truncated `atlas.bin` unless `force == true`.
//! 3. When fresh, returns immediately (`status: "fresh"`, `health: "READY"`).
//! 4. When stale or unindexed:
//!    - With `--background` (or `wait_ms == 0`), spawns a detached `atlas build` child
//!      (never blocking `SessionStart`) and returns a structured non-error
//!      [`crate::velum::health::indexing_progress_json`] envelope.
//!    - With bounded `wait_ms > 0` (default 5000 ms), waits up to `wait_ms` for fast
//!      incremental refreshes to complete synchronously, detaching cleanly and returning
//!      `indexing_progress_json` if a large first-time build exceeds `wait_ms`.

use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::build_jobs::{
    estimate_build, is_build_lock_active, read_build_state, record_completed_build,
    BuildCoordinator, ReadBuildWaitOutcome,
};
use crate::detect::plain_path_string;
use crate::hooks::{
    inspect_existing_graph, load_existing_graph, project_store_key, ExistingGraphState,
};
use crate::types::now_ms;
use crate::velum::health::{indexing_progress_json, HealthState};
use crate::velum::json::JsonValue;
pub use crate::warm_staleness::{check_warm_staleness, WarmStaleness};

/// Default bounded synchronous wait for `atlas warm` and MCP read calls (5 seconds).
pub const DEFAULT_WAIT_MS: u64 = 5_000;
/// Maximum `wait_ms` accepted by MCP read tools (60 seconds).
pub const MAX_READ_WAIT_MS: u64 = 60_000;
/// Maximum `wait_ms` accepted by `atlas warm --wait-ms` (10 minutes, matching `MAX_BUILD_WAIT_SECS`).
pub const MAX_WARM_WAIT_MS: u64 = 600_000;

/// Options controlling `atlas warm` / `atlas --warm`.
#[derive(Debug, Clone)]
pub struct WarmOptions {
    pub wait_ms: u64,
    pub background: bool,
    pub force: bool,
    pub max_files: usize,
    pub allow_home_root: bool,
}

impl Default for WarmOptions {
    fn default() -> Self {
        Self {
            wait_ms: DEFAULT_WAIT_MS,
            background: false,
            force: false,
            max_files: 10_000,
            allow_home_root: false,
        }
    }
}

/// Builds a deterministic, human-scannable job ID for `indexing_progress_json`.
pub fn make_job_id(canonical_root: &Path, started_ms: i64) -> String {
    format!("atlas-{}-{}", project_store_key(canonical_root), started_ms)
}

/// Spawns a detached `atlas build` child process when running under the real `atlas` binary
/// so `--warm --background` (or builds exceeding `wait_ms`) complete cleanly after exit.
fn spawn_detached_atlas_build(
    canonical_root: &Path,
    store: &Path,
    opts: &WarmOptions,
) -> Option<std::process::Child> {
    let exe = std::env::current_exe().ok()?;
    let stem = exe
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if stem != "atlas" {
        return None;
    }

    let mut cmd = Command::new(&exe);
    cmd.arg("build")
        .arg("--project-root")
        .arg(canonical_root)
        .arg("--out")
        .arg(store)
        .arg("--max-files")
        .arg(opts.max_files.to_string());
    if opts.force {
        cmd.arg("--force");
    }
    if opts.allow_home_root {
        cmd.arg("--allow-home-root");
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // CREATE_NO_WINDOW keeps background warm-up silent on Windows without allocating a console.
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    cmd.spawn().ok()
}

fn ready_warm_json(
    canonical_root: &Path,
    store: &Path,
    status: &str,
    skipped: bool,
    reason: &str,
    duration_ms: u64,
) -> JsonValue {
    let loaded = load_existing_graph(store).ok();
    let (health, node_count, edge_count) = match loaded {
        Some(g) => {
            let h = if g.node_count() == 0 {
                HealthState::ReadyEmpty
            } else {
                HealthState::Ready
            };
            (h, g.node_count(), g.edge_count())
        }
        None => (HealthState::Error, 0, 0),
    };
    JsonValue::object(vec![
        ("status", JsonValue::Str(status.to_string())),
        ("health", JsonValue::Str(health.as_str().to_string())),
        ("tool", JsonValue::Str("atlas".to_string())),
        ("skipped", JsonValue::Bool(skipped)),
        ("reason", JsonValue::Str(reason.to_string())),
        (
            "repo_root",
            JsonValue::Str(plain_path_string(canonical_root)),
        ),
        ("atlas_dir", JsonValue::Str(plain_path_string(store))),
        ("node_count", JsonValue::Int(node_count as i64)),
        ("edge_count", JsonValue::Int(edge_count as i64)),
        ("duration_ms", JsonValue::Int(duration_ms as i64)),
    ])
}

/// Builds a structured `ERROR` warm payload when a corrupt store refuses silent overwrite.
pub fn error_warm_json(canonical_root: &Path, store: &Path, reason: &str) -> JsonValue {
    JsonValue::object(vec![
        ("status", JsonValue::Str("error".to_string())),
        (
            "health",
            JsonValue::Str(HealthState::Error.as_str().to_string()),
        ),
        ("tool", JsonValue::Str("atlas".to_string())),
        ("skipped", JsonValue::Bool(true)),
        ("reason", JsonValue::Str(reason.to_string())),
        (
            "fix",
            JsonValue::Str(
                "run `atlas warm --force` or `atlas build --force` to rebuild the corrupt store"
                    .to_string(),
            ),
        ),
        (
            "repo_root",
            JsonValue::Str(plain_path_string(canonical_root)),
        ),
        ("atlas_dir", JsonValue::Str(plain_path_string(store))),
        ("node_count", JsonValue::Int(0)),
        ("edge_count", JsonValue::Int(0)),
    ])
}

pub(crate) fn multi_project_container_count(dir: &Path) -> Option<usize> {
    if dir.ancestors().any(|a| a.join(".git").exists()) {
        return None;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return None;
    };
    let mut git_children = 0usize;
    let mut project_children = 0usize;
    for ent in rd.flatten().take(256) {
        let name = ent.file_name();
        if name.to_string_lossy().starts_with('.') {
            continue;
        }
        let Ok(ft) = ent.file_type() else {
            continue;
        };
        if !ft.is_dir() || ft.is_symlink() {
            continue;
        }
        let child = ent.path();
        if child.join(".git").exists() {
            git_children += 1;
            project_children += 1;
        } else if [
            "Cargo.toml",
            "package.json",
            "pyproject.toml",
            "go.mod",
            "pom.xml",
        ]
        .iter()
        .any(|m| child.join(m).is_file())
        {
            project_children += 1;
        }
    }
    if git_children >= 2 || project_children >= 3 {
        Some(project_children)
    } else {
        None
    }
}

/// Executes `atlas warm` / `atlas --warm` from the CLI.
///
/// Fails closed on corrupt existing `atlas.bin` unless `opts.force == true`.
/// Otherwise returns a valid JSON payload (`READY` / `READY_EMPTY` on completion or freshness,
/// or `velum::health::indexing_progress_json` when warming asynchronously / exceeding `wait_ms`).
pub fn run_warm_cli(
    canonical_root: &Path,
    store: &Path,
    opts: &WarmOptions,
) -> Result<JsonValue, String> {
    if let Some(child_count) = multi_project_container_count(canonical_root) {
        return Err(format!(
            "project_root looks like a multi-project container ({child_count} child projects); pass --project-root <child-repo> instead"
        ));
    }
    let start = Instant::now();
    let staleness = check_warm_staleness(canonical_root, store, opts.max_files);
    if let Some(ref corrupt_err) = staleness.corrupt_error {
        if !opts.force {
            return Err(format!(
                "corrupt graph store ({corrupt_err}); refusing to overwrite without --force"
            ));
        }
    }
    if !staleness.needs_rebuild {
        return Ok(ready_warm_json(
            canonical_root,
            store,
            "fresh",
            true,
            &staleness.reason,
            start.elapsed().as_millis() as u64,
        ));
    }

    // If another build is already holding the lock, wait up to wait_ms (or return indexing immediately).
    if is_build_lock_active(store) {
        let wait_ms = if opts.background {
            0
        } else {
            opts.wait_ms.min(MAX_WARM_WAIT_MS)
        };
        let deadline = Instant::now().checked_add(Duration::from_millis(wait_ms));
        while wait_ms > 0 && deadline.is_some_and(|d| Instant::now() < d) {
            if !is_build_lock_active(store) {
                match inspect_existing_graph(store) {
                    ExistingGraphState::Loaded(_) => {
                        return Ok(ready_warm_json(
                            canonical_root,
                            store,
                            "ready",
                            false,
                            "joined running build",
                            start.elapsed().as_millis() as u64,
                        ));
                    }
                    ExistingGraphState::Corrupt(err) if !opts.force => {
                        return Err(format!(
                            "corrupt graph store ({err}); refusing to overwrite without --force"
                        ));
                    }
                    _ => break,
                }
            }
            thread::sleep(Duration::from_millis(25));
        }
        if is_build_lock_active(store) {
            let started_ms = read_build_state(store)
                .map(|s| s.started_ms)
                .unwrap_or_else(now_ms);
            let job_id = make_job_id(canonical_root, started_ms);
            return Ok(indexing_progress_json(
                "atlas",
                &job_id,
                "background build in progress",
            ));
        }
    }

    // Register local `.atlas/` in `.git/info/exclude` before creating lock/store files
    // or spawning a background worker so `git status` stays clean immediately.
    crate::hooks::ensure_atlas_git_exclude(canonical_root, store);

    // Prefer detached child process when running via `atlas` binary so SessionStart / short wait_ms
    // never kill an in-flight build when the CLI exits.
    if let Some(mut child) = spawn_detached_atlas_build(canonical_root, store, opts) {
        let job_id = make_job_id(canonical_root, now_ms());
        let wait_ms = opts.wait_ms.min(MAX_WARM_WAIT_MS);
        if opts.background || wait_ms == 0 {
            return Ok(indexing_progress_json(
                "atlas",
                &job_id,
                &format!("started background warm-up ({})", staleness.reason),
            ));
        }
        let deadline = Instant::now().checked_add(Duration::from_millis(wait_ms));
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    if status.success() {
                        return Ok(ready_warm_json(
                            canonical_root,
                            store,
                            "ready",
                            false,
                            "warmed",
                            start.elapsed().as_millis() as u64,
                        ));
                    }
                    return Err(format!("background warm build exited with status {status}"));
                }
                Ok(None) => {
                    if deadline.is_none_or(|d| Instant::now() >= d) {
                        // Detach child cleanly without killing it; caller receives non-error indexing status.
                        return Ok(indexing_progress_json(
                            "atlas",
                            &job_id,
                            &format!("indexing continues in background (waited {wait_ms}ms)"),
                        ));
                    }
                    thread::sleep(Duration::from_millis(20));
                }
                Err(e) => return Err(format!("poll warm child: {e}")),
            }
        }
    }

    // In-process fallback (used when called from unit tests where `current_exe` is not `atlas`).
    let est = estimate_build(canonical_root, opts.max_files)?;
    let coord = BuildCoordinator::new();
    let wait_ms = if opts.background {
        0
    } else {
        opts.wait_ms.min(MAX_WARM_WAIT_MS)
    };
    match coord.wait_for_read_ms(canonical_root, store, est, wait_ms, opts.force) {
        ReadBuildWaitOutcome::Completed => Ok(ready_warm_json(
            canonical_root,
            store,
            "ready",
            false,
            "warmed",
            start.elapsed().as_millis() as u64,
        )),
        ReadBuildWaitOutcome::StillIndexing { job_id, progress } => {
            Ok(indexing_progress_json("atlas", &job_id, &progress))
        }
        ReadBuildWaitOutcome::Failed(err) => Err(err),
    }
}

/// Performs an in-process incremental warm check and rebuild when needed (helper for tests/callers).
pub fn warm_repo_sync(
    canonical_root: &Path,
    store: &Path,
    force: bool,
) -> Result<JsonValue, String> {
    let start = Instant::now();
    let staleness = check_warm_staleness(canonical_root, store, 10_000);
    if let Some(ref corrupt_err) = staleness.corrupt_error {
        if !force {
            return Err(format!(
                "corrupt graph store ({corrupt_err}); refusing to overwrite without --force"
            ));
        }
    }
    if !staleness.needs_rebuild {
        return Ok(ready_warm_json(
            canonical_root,
            store,
            "fresh",
            true,
            &staleness.reason,
            start.elapsed().as_millis() as u64,
        ));
    }
    let opts = crate::hooks::BuildOptions {
        force,
        ..crate::hooks::BuildOptions::default()
    };
    let summary = crate::hooks::build_and_save_repo(canonical_root, store, &opts)?;
    record_completed_build(store, &summary);
    Ok(ready_warm_json(
        canonical_root,
        store,
        "ready",
        false,
        "warmed",
        start.elapsed().as_millis() as u64,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::velum::crypto::id_hex;
    use std::fs;

    #[test]
    fn warm_staleness_detects_missing_fresh_and_modified_non_git_files() {
        let base = std::env::temp_dir().join(format!("atlas-warm-unit-{}", id_hex(6)));
        let store = base.join(".atlas");
        fs::create_dir_all(base.join("src")).unwrap();
        fs::write(base.join("src/lib.rs"), "pub fn init_v1() {}\n").unwrap();

        let s0 = check_warm_staleness(&base, &store, 1000);
        assert!(s0.needs_rebuild && !s0.graph_exists);

        let w1 = warm_repo_sync(&base, &store, false).expect("initial warm");
        assert_eq!(w1.get("health").and_then(JsonValue::as_str), Some("READY"));
        assert_eq!(w1.get("skipped").and_then(JsonValue::as_bool), Some(false));

        let w2 = warm_repo_sync(&base, &store, false).expect("second warm");
        assert_eq!(w2.get("status").and_then(JsonValue::as_str), Some("fresh"));
        assert_eq!(w2.get("skipped").and_then(JsonValue::as_bool), Some(true));

        thread::sleep(Duration::from_millis(25));
        fs::write(base.join("src/lib.rs"), "pub fn init_v2() {}\n").unwrap();
        let s3 = check_warm_staleness(&base, &store, 1000);
        assert!(
            s3.needs_rebuild,
            "modified file must invalidate warm freshness"
        );

        let _ = fs::remove_dir_all(&base);
    }
}
