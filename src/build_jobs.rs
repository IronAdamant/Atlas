//! Background build coordination and cross-process single-flight locking
//! for `atlas_build`, first-read background builds, and `atlas ready --json`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

pub use crate::build_lock::is_build_lock_active;
use crate::build_lock::BuildLockGuard;
use crate::build_state::write_state_atomic;
pub use crate::build_state::{
    estimate_build, format_duration_human, last_build_duration_ms, read_build_state,
    record_completed_build, BuildEstimate, BuildJobReport, PersistedBuildState,
};
use crate::detect::plain_path_string;
use crate::hooks::{
    build_and_save_repo_holding_lock, project_store_key, BuildOptions, BuildSummary,
};
use crate::types::now_ms;
use crate::velum::json::JsonValue;

/// Threshold below which an inline behind-HEAD refresh runs synchronously before answering.
pub const CHEAP_REBUILD_THRESHOLD_MS: u64 = 5_000;
/// Maximum `wait_seconds` accepted by `atlas_build`.
pub const MAX_BUILD_WAIT_SECS: u64 = 600;
/// Default `wait_seconds` for `atlas_build`.
pub const DEFAULT_BUILD_WAIT_SECS: u64 = 20;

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

/// Outcome of a bounded `wait_ms` read-path wait on a cold-start or in-flight build.
pub enum ReadBuildWaitOutcome {
    /// The build finished within `wait_ms` and the graph artifact is ready to load.
    Completed,
    /// The build is still running after `wait_ms` (structured non-error indexing state).
    StillIndexing { job_id: String, progress: String },
    /// The build failed with an error message.
    Failed(String),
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

        crate::hooks::ensure_atlas_git_exclude(root, store);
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
            let guard = lock_guard;
            let opts = BuildOptions {
                force,
                ..BuildOptions::default()
            };
            let outcome =
                build_and_save_repo_holding_lock(&root_owned, &store_owned, &opts, &guard);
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
        let project_str = plain_path_string(root);
        let store_str = plain_path_string(store);

        if let Err(err) = self.start_background(root, store, estimate.clone(), force) {
            return (
                failed_answer(&project_str, &store_str, &estimate, &err),
                true,
            );
        }

        let wait = Duration::from_secs(wait_seconds.min(MAX_BUILD_WAIT_SECS));
        let deadline = Instant::now().checked_add(wait);

        let in_proc_job = self
            .active
            .lock()
            .ok()
            .and_then(|map| map.get(store).cloned());

        if let Some(job) = in_proc_job {
            let mut done = job.done.lock().unwrap_or_else(|e| e.into_inner());
            while done.is_none() {
                let Some(remaining) =
                    deadline.and_then(|d| d.checked_duration_since(Instant::now()))
                else {
                    break;
                };
                if remaining.is_zero() {
                    break;
                }
                let (next, _) = job
                    .cvar
                    .wait_timeout(done, remaining)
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
                        if deadline.is_none_or(|d| Instant::now() >= d) {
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
            } else if deadline.is_none_or(|d| Instant::now() >= d) {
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
        let Some(lock) = BuildLockGuard::try_acquire(store)? else {
            return Ok(None);
        };
        let opts = BuildOptions::default();
        let summary = build_and_save_repo_holding_lock(root, store, &opts, &lock)?;
        record_completed_build(store, &summary);
        Ok(Some(summary))
    }

    /// Starts (or joins) a background build for `(root, store)` and waits up to `wait_ms`
    /// milliseconds so fast incremental/small builds complete synchronously in one turn,
    /// while longer builds return a non-error `StillIndexing` progress payload.
    pub fn wait_for_read_ms(
        &self,
        root: &Path,
        store: &Path,
        estimate: BuildEstimate,
        wait_ms: u64,
        force: bool,
    ) -> ReadBuildWaitOutcome {
        if let Err(err) = self.start_background(root, store, estimate.clone(), force) {
            return ReadBuildWaitOutcome::Failed(err);
        }

        let clamped_ms = wait_ms.min(MAX_BUILD_WAIT_SECS.saturating_mul(1000));
        let deadline = Instant::now().checked_add(Duration::from_millis(clamped_ms));
        let in_proc_job = self
            .active
            .lock()
            .ok()
            .and_then(|map| map.get(store).cloned());

        if let Some(job) = in_proc_job {
            let job_id = format!("atlas-{}-{}", project_store_key(root), job.started_ms);
            let mut done = job.done.lock().unwrap_or_else(|e| e.into_inner());
            while done.is_none() {
                let Some(remaining) =
                    deadline.and_then(|d| d.checked_duration_since(Instant::now()))
                else {
                    break;
                };
                if remaining.is_zero() {
                    break;
                }
                let (next, _) = job
                    .cvar
                    .wait_timeout(done, remaining)
                    .unwrap_or_else(|e| e.into_inner());
                done = next;
            }
            if let Some(res) = done.as_ref() {
                let out = match res {
                    Ok(_) => ReadBuildWaitOutcome::Completed,
                    Err(err) => ReadBuildWaitOutcome::Failed(err.clone()),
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
            let elapsed_ms = now_ms().saturating_sub(job.started_ms).max(0);
            let progress = format!(
                "indexing {} files (~{} estimated, {}ms elapsed)",
                job.estimate.files,
                format_duration_human(job.estimate.seconds),
                elapsed_ms
            );
            return ReadBuildWaitOutcome::StillIndexing { job_id, progress };
        }

        // Cross-process join: poll `build-state.json` until done/failed or `wait_ms` expires.
        loop {
            if let Some(st) = read_build_state(store) {
                let job_id = format!("atlas-{}-{}", project_store_key(root), st.started_ms);
                match st.state.as_str() {
                    "done" => return ReadBuildWaitOutcome::Completed,
                    "failed" => {
                        return ReadBuildWaitOutcome::Failed(
                            st.error
                                .unwrap_or_else(|| "background build failed".to_string()),
                        );
                    }
                    _ => {
                        if deadline.is_none_or(|d| Instant::now() >= d) {
                            let progress = format!(
                                "indexing {} files (~{} estimated, {}s elapsed)",
                                st.estimate.files,
                                format_duration_human(st.estimate.seconds),
                                st.elapsed_seconds()
                            );
                            return ReadBuildWaitOutcome::StillIndexing { job_id, progress };
                        }
                    }
                }
            } else if !is_build_lock_active(store) {
                return ReadBuildWaitOutcome::Completed;
            } else if deadline.is_none_or(|d| Instant::now() >= d) {
                let job_id = format!("atlas-{}-{}", project_store_key(root), now_ms());
                return ReadBuildWaitOutcome::StillIndexing {
                    job_id,
                    progress: format!(
                        "indexing {} files (~{} estimated)",
                        estimate.files,
                        format_duration_human(estimate.seconds)
                    ),
                };
            }
            thread::sleep(Duration::from_millis(25));
        }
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
