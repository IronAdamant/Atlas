//! Background build coordination and cross-process single-flight locking
//! for `atlas_build`, first-read background builds, and `atlas ready --json`.

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use crate::build_state::write_state_atomic;
pub use crate::build_state::{
    estimate_build, format_duration_human, last_build_duration_ms, read_build_state,
    record_completed_build, BuildEstimate, BuildJobReport, PersistedBuildState,
};
use crate::detect::plain_path_string;
use crate::hooks::{build_and_save_repo, BuildOptions, BuildSummary};
use crate::types::now_ms;
use crate::velum::json::JsonValue;
use crate::velum::os_tools::run_with_deadline;

/// Maximum age before a `build.lock` file is considered stale and reclaimed.
const BUILD_LOCK_STALE_SECS: u64 = 600;
/// Threshold below which an inline behind-HEAD refresh runs synchronously before answering.
pub const CHEAP_REBUILD_THRESHOLD_MS: u64 = 5_000;
/// Maximum `wait_seconds` accepted by `atlas_build`.
pub const MAX_BUILD_WAIT_SECS: u64 = 600;
/// Default `wait_seconds` for `atlas_build`.
pub const DEFAULT_BUILD_WAIT_SECS: u64 = 20;

const BUILD_LOCK_FILE: &str = "build.lock";

fn parse_lock_pid(lock_path: &Path) -> Option<u32> {
    let raw = fs::read_to_string(lock_path).ok()?;
    for line in raw.lines() {
        if let Some(rest) = line.trim().strip_prefix("pid=") {
            if let Ok(pid) = rest.trim().parse::<u32>() {
                return Some(pid);
            }
        }
    }
    None
}

/// Checks whether OS process `pid` is currently alive (`Some(true)` = alive, `Some(false)` = dead,
/// `None` = could not determine).
pub(crate) fn is_pid_alive(pid: u32) -> Option<bool> {
    if pid == 0 {
        return Some(false);
    }
    if pid == std::process::id() {
        return Some(true);
    }
    #[cfg(unix)]
    {
        let proc_root = Path::new("/proc");
        if proc_root.is_dir() {
            return Some(proc_root.join(pid.to_string()).exists());
        }
        let pid_str = pid.to_string();
        let out = run_with_deadline(
            "kill",
            &["-0", &pid_str],
            None,
            Duration::from_secs(2),
            512,
            &[],
        )
        .ok()?;
        if out.timed_out {
            return None;
        }
        if out.exit_code == 0 {
            return Some(true);
        }
        let stderr = String::from_utf8_lossy(&out.stderr).to_ascii_lowercase();
        if stderr.contains("operation not permitted") || stderr.contains("eperm") {
            return Some(true);
        }
        Some(false)
    }
    #[cfg(windows)]
    {
        let script = format!(
            "try {{ [void][System.Diagnostics.Process]::GetProcessById({pid}); exit 0 }} catch {{ exit 1 }}"
        );
        let out = run_with_deadline(
            "powershell.exe",
            &["-NoProfile", "-NonInteractive", "-Command", &script],
            None,
            Duration::from_secs(4),
            512,
            &[],
        )
        .ok()?;
        if out.timed_out {
            return None;
        }
        Some(out.exit_code == 0)
    }
}

/// Returns `true` if `lock` exists, is younger than `stale_secs`, and is actively held
/// by a live owner process. Empty (0 B), corrupt (no `pid=`), `pid=0`, or dead-PID lockfiles
/// are treated as inactive so they can be reclaimed immediately.
pub(crate) fn is_lock_file_active(lock: &Path, stale_secs: u64) -> bool {
    let Ok(meta) = fs::metadata(lock) else {
        return false;
    };
    let age_secs = meta
        .modified()
        .ok()
        .and_then(|t| SystemTime::now().duration_since(t).ok())
        .map(|age| age.as_secs())
        .unwrap_or(0);
    if age_secs > stale_secs {
        return false;
    }

    #[cfg(windows)]
    {
        // Fast zero-subprocess check: if a live process holds `lock` with `FILE_SHARE_READ`,
        // opening for write fails immediately with `ERROR_SHARING_VIOLATION` (os error 32).
        if let Err(err) = OpenOptions::new().write(true).open(lock) {
            if err.raw_os_error() == Some(32) {
                return true;
            }
        }
    }

    match parse_lock_pid(lock) {
        Some(pid) => is_pid_alive(pid).unwrap_or(false),
        None => {
            // Windows already checked live share-mode lock ownership above; Unix creates
            // lockfiles atomically with `pid=` populated via temp file + hard_link, so an
            // empty or corrupt file without `pid=` is never a live lock.
            false
        }
    }
}

/// Atomically creates `lock_path` with `pid=<id>\nts_ms=<ms>\n` populated, failing with
/// `ErrorKind::AlreadyExists` if another owner already holds it.
///
/// On Windows, returns the open file handle held with `FILE_SHARE_READ` so concurrent
/// readers detect live ownership without spawning a subprocess.
/// On Unix, writes a unique sibling temp file and publishes it via `fs::hard_link` so
/// readers never observe a 0-byte lockfile mid-write.
pub(crate) fn create_lock_file_exclusive(lock_path: &Path) -> std::io::Result<Option<fs::File>> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true).share_mode(0x1);
        let mut file = opts.open(lock_path)?;
        let _ = writeln!(file, "pid={}\nts_ms={}", std::process::id(), now_ms());
        let _ = file.flush();
        Ok(Some(file))
    }
    #[cfg(not(windows))]
    {
        use std::sync::atomic::{AtomicU64, Ordering};
        static LOCK_TMP_SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = LOCK_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let base = lock_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("atlas.lock");
        let tmp_path =
            lock_path.with_file_name(format!(".{base}.{}.{seq}.tmp", std::process::id()));
        let mut tmp = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        let write_res = writeln!(tmp, "pid={}\nts_ms={}", std::process::id(), now_ms())
            .and_then(|()| tmp.flush());
        drop(tmp);
        if let Err(err) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
        let link_res = fs::hard_link(&tmp_path, lock_path);
        let _ = fs::remove_file(&tmp_path);
        match link_res {
            Ok(()) => Ok(None),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => Err(err),
            Err(err) if err.kind() == std::io::ErrorKind::Unsupported => {
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(lock_path)?;
                writeln!(file, "pid={}\nts_ms={}", std::process::id(), now_ms())?;
                file.flush()?;
                Ok(None)
            }
            Err(err) => Err(err),
        }
    }
}

/// Returns `true` if `build.lock` exists, is younger than `BUILD_LOCK_STALE_SECS`,
/// and its recorded owner PID is still alive (or actively holds the lock handle on Windows).
pub fn is_build_lock_active(store: &Path) -> bool {
    is_lock_file_active(&store.join(BUILD_LOCK_FILE), BUILD_LOCK_STALE_SECS)
}

struct BuildLockGuard {
    #[cfg(windows)]
    _file: Option<fs::File>,
    path: PathBuf,
}

impl BuildLockGuard {
    fn try_acquire(store: &Path) -> Result<Option<Self>, String> {
        fs::create_dir_all(store)
            .map_err(|e| format!("create store dir {}: {e}", store.display()))?;
        let lock_path = store.join(BUILD_LOCK_FILE);
        match create_lock_file_exclusive(&lock_path) {
            Ok(_file) => Ok(Some(Self {
                #[cfg(windows)]
                _file,
                path: lock_path,
            })),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                if !is_build_lock_active(store) {
                    let _ = fs::remove_file(&lock_path);
                    match create_lock_file_exclusive(&lock_path) {
                        Ok(_file) => Ok(Some(Self {
                            #[cfg(windows)]
                            _file,
                            path: lock_path,
                        })),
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
        #[cfg(windows)]
        {
            self._file = None;
        }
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
        let project_str = plain_path_string(root);
        let store_str = plain_path_string(store);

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
