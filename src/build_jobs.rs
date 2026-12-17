//! Background build coordination, cost estimation, and cross-process single-flight
//! build state for `atlas_build`, first-read background builds, and `atlas ready --json`.

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use crate::detect::estimate_corpus_files;
use crate::hooks::{build_and_save_repo, BuildOptions, BuildSummary};
use crate::types::now_ms;
use crate::velum::json::JsonValue;

/// Maximum age before a `build.lock` file is considered stale and reclaimed.
const BUILD_LOCK_STALE_SECS: u64 = 600;
/// Threshold below which an inline behind-HEAD refresh runs synchronously before answering.
pub const CHEAP_REBUILD_THRESHOLD_MS: u64 = 5_000;
/// Maximum `wait_seconds` accepted by `atlas_build`.
pub const MAX_BUILD_WAIT_SECS: u64 = 600;
/// Default `wait_seconds` for `atlas_build`.
pub const DEFAULT_BUILD_WAIT_SECS: u64 = 20;

const BUILD_LOCK_FILE: &str = "build.lock";
const BUILD_STATE_FILE: &str = "build-state.json";

/// Rough cost estimate for building a repository graph, computed from its file count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildEstimate {
    pub files: usize,
    pub seconds: u64,
    pub memory_mb: u64,
    pub disk_mb: u64,
}

impl BuildEstimate {
    pub fn from_file_count(files: usize) -> Self {
        let f = files as f64;
        // Calibrated from a 1,845-file / ~400k-LOC workspace measurement (~163s, 687 MB RAM, 56 MB disk).
        let seconds = (f * 0.08).ceil().max(1.0) as u64;
        let memory_mb = (f * 0.35 + 32.0).ceil() as u64;
        let disk_mb = (f * 0.03 + 1.0).ceil() as u64;
        Self {
            files,
            seconds,
            memory_mb,
            disk_mb,
        }
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::object(vec![
            ("files", JsonValue::Int(self.files as i64)),
            ("seconds", JsonValue::Int(self.seconds as i64)),
            ("memory_mb", JsonValue::Int(self.memory_mb as i64)),
            ("disk_mb", JsonValue::Int(self.disk_mb as i64)),
        ])
    }

    fn from_json(v: &JsonValue) -> Self {
        Self {
            files: v.get("files").and_then(JsonValue::as_u64).unwrap_or(0) as usize,
            seconds: v.get("seconds").and_then(JsonValue::as_u64).unwrap_or(1),
            memory_mb: v.get("memory_mb").and_then(JsonValue::as_u64).unwrap_or(32),
            disk_mb: v.get("disk_mb").and_then(JsonValue::as_u64).unwrap_or(1),
        }
    }
}

/// Computes a fast cost estimate for `repo_root` without reading file contents.
pub fn estimate_build(repo_root: &Path, max_files: usize) -> Result<BuildEstimate, String> {
    if repo_root.is_file() {
        return Err(format!(
            "'{}' is a file, not a directory: pass a repository or folder path",
            repo_root.display()
        ));
    }
    if !repo_root.exists() {
        return Err(format!("path does not exist: {}", repo_root.display()));
    }
    if !repo_root.is_dir() {
        return Err(format!("path is not a directory: {}", repo_root.display()));
    }
    let files = estimate_corpus_files(repo_root, max_files)?;
    Ok(BuildEstimate::from_file_count(files))
}

/// Formats a duration in seconds as a short plain-English phrase (e.g. `"5 s"`, `"2 min"`).
pub fn format_duration_human(secs: u64) -> String {
    let s = secs.max(1);
    if s < 60 {
        format!("{s} s")
    } else if s < 3600 {
        let mins = s.div_ceil(60);
        format!("{mins} min")
    } else {
        let hours = s / 3600;
        let mins = (s % 3600).div_ceil(60);
        if mins == 0 {
            format!("{hours} h")
        } else {
            format!("{hours} h {mins} min")
        }
    }
}

/// Summary report stored in `build-state.json` and returned by `atlas_build` on completion.
#[derive(Debug, Clone)]
pub struct BuildJobReport {
    pub files: usize,
    pub nodes: usize,
    pub edges: usize,
    pub communities: usize,
    pub seconds: u64,
    pub skipped_sensitive: usize,
    pub analysed_at: String,
    pub analysed_commit: Option<String>,
}

impl BuildJobReport {
    pub fn from_summary(summary: &BuildSummary) -> Self {
        Self {
            files: summary.file_count,
            nodes: summary.node_count,
            edges: summary.edge_count,
            communities: summary.community_count,
            seconds: (summary.duration_ms + 500) / 1000,
            skipped_sensitive: summary.skipped_sensitive,
            analysed_at: summary.analysed_at.clone(),
            analysed_commit: summary.analysed_commit.clone(),
        }
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::object(vec![
            ("files", JsonValue::Int(self.files as i64)),
            ("nodes", JsonValue::Int(self.nodes as i64)),
            ("edges", JsonValue::Int(self.edges as i64)),
            ("communities", JsonValue::Int(self.communities as i64)),
            ("seconds", JsonValue::Int(self.seconds as i64)),
            (
                "skipped_sensitive",
                JsonValue::Int(self.skipped_sensitive as i64),
            ),
            ("analysed_at", JsonValue::Str(self.analysed_at.clone())),
            (
                "analysed_commit",
                match &self.analysed_commit {
                    Some(sha) => JsonValue::Str(sha.clone()),
                    None => JsonValue::Null,
                },
            ),
        ])
    }

    fn from_json(v: &JsonValue) -> Option<Self> {
        Some(Self {
            files: v.get("files").and_then(JsonValue::as_u64)? as usize,
            nodes: v.get("nodes").and_then(JsonValue::as_u64)? as usize,
            edges: v.get("edges").and_then(JsonValue::as_u64)? as usize,
            communities: v.get("communities").and_then(JsonValue::as_u64)? as usize,
            seconds: v.get("seconds").and_then(JsonValue::as_u64)?,
            skipped_sensitive: v
                .get("skipped_sensitive")
                .and_then(JsonValue::as_u64)
                .unwrap_or(0) as usize,
            analysed_at: v
                .get("analysed_at")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string(),
            analysed_commit: v
                .get("analysed_commit")
                .and_then(JsonValue::as_str)
                .map(ToString::to_string),
        })
    }
}

/// On-disk build job state persisted at `<store>/build-state.json`.
#[derive(Debug, Clone)]
pub struct PersistedBuildState {
    pub state: String,
    pub pid: u32,
    pub started_ms: i64,
    pub finished_ms: Option<i64>,
    pub duration_ms: Option<u64>,
    pub estimate: BuildEstimate,
    pub report: Option<BuildJobReport>,
    pub error: Option<String>,
}

impl PersistedBuildState {
    pub fn elapsed_seconds(&self) -> u64 {
        let end = self.finished_ms.unwrap_or_else(now_ms);
        (end.saturating_sub(self.started_ms).max(0) as u64) / 1000
    }

    fn to_json(&self) -> JsonValue {
        JsonValue::object(vec![
            ("state", JsonValue::Str(self.state.clone())),
            ("pid", JsonValue::Int(self.pid as i64)),
            ("started_ms", JsonValue::Int(self.started_ms)),
            (
                "finished_ms",
                match self.finished_ms {
                    Some(v) => JsonValue::Int(v),
                    None => JsonValue::Null,
                },
            ),
            (
                "duration_ms",
                match self.duration_ms {
                    Some(v) => JsonValue::Int(v as i64),
                    None => JsonValue::Null,
                },
            ),
            ("estimate", self.estimate.to_json()),
            (
                "report",
                match &self.report {
                    Some(r) => r.to_json(),
                    None => JsonValue::Null,
                },
            ),
            (
                "error",
                match &self.error {
                    Some(e) => JsonValue::Str(e.clone()),
                    None => JsonValue::Null,
                },
            ),
        ])
    }

    fn from_json(v: &JsonValue) -> Option<Self> {
        let state = v.get("state").and_then(JsonValue::as_str)?.to_string();
        let pid = v.get("pid").and_then(JsonValue::as_u64).unwrap_or(0) as u32;
        let started_ms = v.get("started_ms").and_then(JsonValue::as_i64).unwrap_or(0);
        let finished_ms = v.get("finished_ms").and_then(JsonValue::as_i64);
        let duration_ms = v.get("duration_ms").and_then(JsonValue::as_u64);
        let estimate = v
            .get("estimate")
            .map(BuildEstimate::from_json)
            .unwrap_or_else(|| BuildEstimate::from_file_count(0));
        let report = v.get("report").and_then(BuildJobReport::from_json);
        let error = v
            .get("error")
            .and_then(JsonValue::as_str)
            .map(ToString::to_string);
        Some(Self {
            state,
            pid,
            started_ms,
            finished_ms,
            duration_ms,
            estimate,
            report,
            error,
        })
    }
}

fn write_state_atomic(store: &Path, state: &PersistedBuildState) {
    let _ = fs::create_dir_all(store);
    let target = store.join(BUILD_STATE_FILE);
    let tmp = store.join(format!(
        "{BUILD_STATE_FILE}.tmp-{}-{}",
        std::process::id(),
        now_ms()
    ));
    let payload = state.to_json().to_json_string();
    if fs::write(&tmp, payload.as_bytes()).is_ok() {
        for attempt in 0..5u8 {
            if fs::rename(&tmp, &target).is_ok() {
                return;
            }
            if attempt < 4 {
                thread::sleep(Duration::from_millis(25 * (attempt as u64 + 1)));
            }
        }
        let _ = fs::write(&target, payload.as_bytes());
        let _ = fs::remove_file(&tmp);
    }
}

/// Records a completed CLI/inline build into `<store>/build-state.json` so subsequent
/// reads know how fast the last build was and clear any prior failure state.
pub fn record_completed_build(store: &Path, summary: &BuildSummary) {
    let now = now_ms();
    let started = now.saturating_sub(summary.duration_ms as i64);
    let state = PersistedBuildState {
        state: "done".to_string(),
        pid: std::process::id(),
        started_ms: started,
        finished_ms: Some(now),
        duration_ms: Some(summary.duration_ms),
        estimate: BuildEstimate::from_file_count(summary.file_count),
        report: Some(BuildJobReport::from_summary(summary)),
        error: None,
    };
    write_state_atomic(store, &state);
}

/// Returns `true` if `build.lock` exists and is younger than `BUILD_LOCK_STALE_SECS`.
pub fn is_build_lock_active(store: &Path) -> bool {
    let lock = store.join(BUILD_LOCK_FILE);
    let Ok(meta) = fs::metadata(&lock) else {
        return false;
    };
    meta.modified()
        .ok()
        .and_then(|t| SystemTime::now().duration_since(t).ok())
        .map(|age| age.as_secs() <= BUILD_LOCK_STALE_SECS)
        .unwrap_or(true)
}

/// Reads `<store>/build-state.json`, ignoring a stale `"running"` entry whose lock expired.
pub fn read_build_state(store: &Path) -> Option<PersistedBuildState> {
    let raw = fs::read_to_string(store.join(BUILD_STATE_FILE)).ok()?;
    let val = JsonValue::parse(&raw).ok()?;
    let parsed = PersistedBuildState::from_json(&val)?;
    if parsed.state == "running" && !is_build_lock_active(store) {
        return None;
    }
    Some(parsed)
}

/// Returns the last completed build duration in milliseconds, if recorded.
pub fn last_build_duration_ms(store: &Path) -> Option<u64> {
    let st = read_build_state(store)?;
    if st.state == "done" {
        st.duration_ms
    } else {
        None
    }
}

struct BuildLockGuard {
    path: PathBuf,
}

impl BuildLockGuard {
    fn try_acquire(store: &Path) -> Result<Option<Self>, String> {
        fs::create_dir_all(store)
            .map_err(|e| format!("create store dir {}: {e}", store.display()))?;
        let lock_path = store.join(BUILD_LOCK_FILE);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
        {
            Ok(mut f) => {
                let _ = writeln!(f, "pid={}\nts_ms={}", std::process::id(), now_ms());
                Ok(Some(Self { path: lock_path }))
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                if !is_build_lock_active(store) {
                    let _ = fs::remove_file(&lock_path);
                    match OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&lock_path)
                    {
                        Ok(mut f) => {
                            let _ = writeln!(f, "pid={}\nts_ms={}", std::process::id(), now_ms());
                            Ok(Some(Self { path: lock_path }))
                        }
                        Err(_) => Ok(None),
                    }
                } else {
                    Ok(None)
                }
            }
            Err(e) => Err(format!("acquire build lock {}: {e}", lock_path.display())),
        }
    }
}

impl Drop for BuildLockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

struct InProcessJob {
    started_ms: i64,
    estimate: BuildEstimate,
    done: Mutex<Option<Result<BuildJobReport, String>>>,
    cvar: Condvar,
}

/// Outcome of attempting to start a background build.
pub enum StartOutcome {
    Started,
    AlreadyRunning {
        elapsed_seconds: u64,
        estimate: BuildEstimate,
    },
}

/// Coordinates single-flight background and synchronous builds per store directory.
#[derive(Default)]
pub struct BuildCoordinator {
    active: Mutex<HashMap<PathBuf, Arc<InProcessJob>>>,
}

impl BuildCoordinator {
    pub fn new() -> Self {
        Self::default()
    }

    /// Starts a background build for `(root, store)` or reports that one is already running.
    pub fn start_background(
        &self,
        root: &Path,
        store: &Path,
        estimate: BuildEstimate,
        force: bool,
    ) -> Result<StartOutcome, String> {
        let mut active = self
            .active
            .lock()
            .map_err(|_| "build coordinator lock poisoned".to_string())?;
        if let Some(job) = active.get(store) {
            let done_guard = job.done.lock().unwrap_or_else(|e| e.into_inner());
            if done_guard.is_none() {
                let elapsed = (now_ms().saturating_sub(job.started_ms).max(0) as u64) / 1000;
                return Ok(StartOutcome::AlreadyRunning {
                    elapsed_seconds: elapsed,
                    estimate: job.estimate.clone(),
                });
            }
        }

        let Some(lock_guard) = BuildLockGuard::try_acquire(store)? else {
            let (elapsed, est) = match read_build_state(store) {
                Some(st) => (st.elapsed_seconds(), st.estimate),
                None => (0, estimate),
            };
            return Ok(StartOutcome::AlreadyRunning {
                elapsed_seconds: elapsed,
                estimate: est,
            });
        };

        let started_ms = now_ms();
        let running_state = PersistedBuildState {
            state: "running".to_string(),
            pid: std::process::id(),
            started_ms,
            finished_ms: None,
            duration_ms: None,
            estimate: estimate.clone(),
            report: None,
            error: None,
        };
        write_state_atomic(store, &running_state);

        let job = Arc::new(InProcessJob {
            started_ms,
            estimate: estimate.clone(),
            done: Mutex::new(None),
            cvar: Condvar::new(),
        });
        active.insert(store.to_path_buf(), Arc::clone(&job));
        drop(active);

        let root_owned = root.to_path_buf();
        let store_owned = store.to_path_buf();
        let job_bg = Arc::clone(&job);
        thread::spawn(move || {
            let _guard = lock_guard;
            let opts = BuildOptions {
                force,
                ..BuildOptions::default()
            };
            let outcome = build_and_save_repo(&root_owned, &store_owned, &opts);
            let finished_ms = now_ms();
            let final_res = match outcome {
                Ok(summary) => {
                    let report = BuildJobReport::from_summary(&summary);
                    let st = PersistedBuildState {
                        state: "done".to_string(),
                        pid: std::process::id(),
                        started_ms,
                        finished_ms: Some(finished_ms),
                        duration_ms: Some(summary.duration_ms),
                        estimate: BuildEstimate::from_file_count(summary.file_count),
                        report: Some(report.clone()),
                        error: None,
                    };
                    write_state_atomic(&store_owned, &st);
                    Ok(report)
                }
                Err(err) => {
                    let one_line = err.lines().next().unwrap_or("build failed").to_string();
                    let st = PersistedBuildState {
                        state: "failed".to_string(),
                        pid: std::process::id(),
                        started_ms,
                        finished_ms: Some(finished_ms),
                        duration_ms: Some(finished_ms.saturating_sub(started_ms).max(0) as u64),
                        estimate,
                        report: None,
                        error: Some(one_line.clone()),
                    };
                    write_state_atomic(&store_owned, &st);
                    Err(one_line)
                }
            };
            let mut done = job_bg.done.lock().unwrap_or_else(|e| e.into_inner());
            *done = Some(final_res);
            job_bg.cvar.notify_all();
        });

        Ok(StartOutcome::Started)
    }

    /// Starts (or joins) a build for `(root, store)`, waits up to `wait_seconds`, and returns
    /// `(response_json, is_error)` matching the `atlas_build` wire shape.
    pub fn build_and_wait(
        &self,
        root: &Path,
        store: &Path,
        estimate: BuildEstimate,
        wait_seconds: u64,
        force: bool,
    ) -> (JsonValue, bool) {
        let project_str = root.to_string_lossy().into_owned();
        let store_str = store.to_string_lossy().into_owned();

        if let Err(err) = self.start_background(root, store, estimate.clone(), force) {
            return (
                failed_answer(&project_str, &store_str, &estimate, &err),
                true,
            );
        }

        let wait = Duration::from_secs(wait_seconds.min(MAX_BUILD_WAIT_SECS));
        let deadline = Instant::now() + wait;

        let in_proc_job = self
            .active
            .lock()
            .ok()
            .and_then(|map| map.get(store).cloned());

        if let Some(job) = in_proc_job {
            let mut done = job.done.lock().unwrap_or_else(|e| e.into_inner());
            while done.is_none() {
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                let (next, _) = job
                    .cvar
                    .wait_timeout(done, deadline - now)
                    .unwrap_or_else(|e| e.into_inner());
                done = next;
            }
            if let Some(res) = done.as_ref() {
                let out = match res {
                    Ok(report) => (
                        done_answer(&project_str, &store_str, &estimate, report),
                        false,
                    ),
                    Err(err) => (
                        failed_answer(&project_str, &store_str, &estimate, err),
                        true,
                    ),
                };
                drop(done);
                if let Ok(mut map) = self.active.lock() {
                    if map
                        .get(store)
                        .map(|cur| Arc::ptr_eq(cur, &job))
                        .unwrap_or(false)
                    {
                        map.remove(store);
                    }
                }
                return out;
            }
            let elapsed = (now_ms().saturating_sub(job.started_ms).max(0) as u64) / 1000;
            return (
                running_answer(&project_str, &store_str, &job.estimate, elapsed),
                false,
            );
        }

        // Cross-process join: poll `build-state.json` until done/failed or deadline.
        loop {
            if let Some(st) = read_build_state(store) {
                match st.state.as_str() {
                    "done" => {
                        if let Some(report) = st.report {
                            return (
                                done_answer(&project_str, &store_str, &estimate, &report),
                                false,
                            );
                        }
                    }
                    "failed" => {
                        let err = st.error.as_deref().unwrap_or("build failed");
                        return (
                            failed_answer(&project_str, &store_str, &estimate, err),
                            true,
                        );
                    }
                    _ => {
                        if Instant::now() >= deadline {
                            return (
                                running_answer(
                                    &project_str,
                                    &store_str,
                                    &st.estimate,
                                    st.elapsed_seconds(),
                                ),
                                false,
                            );
                        }
                    }
                }
            } else if Instant::now() >= deadline {
                return (
                    running_answer(&project_str, &store_str, &estimate, 0),
                    false,
                );
            }
            thread::sleep(Duration::from_millis(150));
        }
    }

    /// Runs a quick synchronous rebuild when behind HEAD and rebuilds are cheap.
    /// Returns `Ok(None)` if another build already holds the lock.
    pub fn try_inline_rebuild(
        &self,
        root: &Path,
        store: &Path,
    ) -> Result<Option<BuildSummary>, String> {
        let Some(_lock) = BuildLockGuard::try_acquire(store)? else {
            return Ok(None);
        };
        let opts = BuildOptions::default();
        let summary = build_and_save_repo(root, store, &opts)?;
        record_completed_build(store, &summary);
        Ok(Some(summary))
    }
}

pub fn estimate_answer(project: &str, store: &str, estimate: &BuildEstimate) -> JsonValue {
    JsonValue::object(vec![
        ("state", JsonValue::Str("estimate".to_string())),
        ("project", JsonValue::Str(project.to_string())),
        ("store", JsonValue::Str(store.to_string())),
        ("estimate", estimate.to_json()),
    ])
}

fn running_answer(
    project: &str,
    store: &str,
    estimate: &BuildEstimate,
    elapsed_seconds: u64,
) -> JsonValue {
    JsonValue::object(vec![
        ("state", JsonValue::Str("running".to_string())),
        ("project", JsonValue::Str(project.to_string())),
        ("store", JsonValue::Str(store.to_string())),
        ("estimate", estimate.to_json()),
        ("elapsed_seconds", JsonValue::Int(elapsed_seconds as i64)),
        ("ask_again", JsonValue::Str("atlas_build".to_string())),
    ])
}

fn done_answer(
    project: &str,
    store: &str,
    estimate: &BuildEstimate,
    report: &BuildJobReport,
) -> JsonValue {
    JsonValue::object(vec![
        ("state", JsonValue::Str("done".to_string())),
        ("project", JsonValue::Str(project.to_string())),
        ("store", JsonValue::Str(store.to_string())),
        ("estimate", estimate.to_json()),
        ("report", report.to_json()),
    ])
}

fn failed_answer(project: &str, store: &str, estimate: &BuildEstimate, error: &str) -> JsonValue {
    JsonValue::object(vec![
        ("state", JsonValue::Str("failed".to_string())),
        ("project", JsonValue::Str(project.to_string())),
        ("store", JsonValue::Str(store.to_string())),
        ("estimate", estimate.to_json()),
        ("error", JsonValue::Str(error.to_string())),
    ])
}
