//! Strictly opt-in debounced file watcher (`atlas watch`) with inode-race-safe lockfile
//! and contention queue draining.
//!
//! Never launched automatically: HEAD-move refresh (`hooks.rs`) is the default.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use crate::detect::{detect_corpus, resolve_root_repo};
use crate::hooks::{build_and_save_repo, BuildOptions};
use crate::types::now_ms;
use crate::velum::crypto::id_hex;
use crate::velum::json::JsonValue;

/// Maximum bounded poll interval for `atlas watch --poll-ms` (5 seconds).
pub const MAX_WATCH_POLL_MS: u64 = 5_000;
/// Maximum bounded debounce delay for `atlas watch --debounce-ms` (30 seconds).
pub const MAX_WATCH_DEBOUNCE_MS: u64 = 30_000;

/// Configuration for the strictly opt-in debounced watch loop.
#[derive(Debug, Clone)]
pub struct WatchConfig {
    pub debounce_ms: u64,
    pub poll_interval_ms: u64,
    pub max_files: usize,
    pub exclude_hubs: bool,
    pub force: bool,
    /// Optional cap on poll cycles (used by tests or bounded runs; `None` runs until shutdown).
    pub max_cycles: Option<usize>,
}

impl Default for WatchConfig {
    fn default() -> Self {
        Self {
            debounce_ms: 400,
            poll_interval_ms: 250,
            max_files: 10_000,
            exclude_hubs: false,
            force: false,
            max_cycles: None,
        }
    }
}

/// Summary returned when `watch_repo` exits cleanly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchReport {
    pub cycles: usize,
    pub rebuilds: usize,
    pub changed_files_seen: usize,
    pub drained_events: usize,
}

impl WatchReport {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object(vec![
            ("cycles", JsonValue::Int(self.cycles as i64)),
            ("rebuilds", JsonValue::Int(self.rebuilds as i64)),
            (
                "changed_files_seen",
                JsonValue::Int(self.changed_files_seen as i64),
            ),
            ("drained_events", JsonValue::Int(self.drained_events as i64)),
        ])
    }
}

/// Inode-race-safe lockfile guard.
///
/// Uses atomic `O_CREAT | O_EXCL` (`create_new(true)`), records `(dev, ino)` on Unix plus a
/// unique cryptographic owner token, and verifies identity before unlinking on `Drop` so a
/// superseded watcher can never unlink another process's lockfile.
pub struct InodeSafeLock {
    path: PathBuf,
    token: String,
    #[cfg(unix)]
    dev_ino: (u64, u64),
}

impl InodeSafeLock {
    pub fn acquire(lock_path: &Path) -> Result<Self, String> {
        if let Some(parent) = lock_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("create lock dir {}: {e}", parent.display()))?;
        }
        let token = id_hex(16);
        let mut file = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(lock_path)
        {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                // Reclaim stale lockfiles owned by dead/corrupt PIDs (`AT-P2-11`),
                // while never evicting a live watcher solely due to uptime.
                if crate::build_lock::is_lock_file_active(lock_path, u64::MAX) {
                    return Err(format!(
                        "watch lockfile already active at {} (another `atlas watch` is running)",
                        lock_path.display()
                    ));
                }
                let _ = fs::remove_file(lock_path);
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(lock_path)
                    .map_err(|e2| {
                        if e2.kind() == std::io::ErrorKind::AlreadyExists {
                            format!(
                                "watch lockfile already active at {} (another `atlas watch` is running)",
                                lock_path.display()
                            )
                        } else {
                            format!("create watch lockfile {}: {e2}", lock_path.display())
                        }
                    })?
            }
            Err(e) => {
                return Err(format!(
                    "create watch lockfile {}: {e}",
                    lock_path.display()
                ));
            }
        };

        writeln!(
            file,
            "pid={}\ntoken={}\nstarted_ms={}",
            std::process::id(),
            token,
            now_ms()
        )
        .map_err(|e| format!("write watch lockfile: {e}"))?;
        let _ = file.flush();

        #[cfg(unix)]
        let dev_ino = {
            use std::os::unix::fs::MetadataExt;
            let meta = file
                .metadata()
                .map_err(|e| format!("stat watch lockfile: {e}"))?;
            (meta.dev(), meta.ino())
        };

        Ok(Self {
            path: lock_path.to_path_buf(),
            token,
            #[cfg(unix)]
            dev_ino,
        })
    }

    /// Verifies that the path on disk still refers to the exact lockfile inode and token owned by `self`.
    pub fn still_owns_lock(&self) -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let Ok(meta) = fs::symlink_metadata(&self.path) else {
                return false;
            };
            if (meta.dev(), meta.ino()) != self.dev_ino {
                return false;
            }
        }
        fs::read_to_string(&self.path)
            .map(|c| c.contains(&format!("token={}", self.token)))
            .unwrap_or(false)
    }
}

impl Drop for InodeSafeLock {
    fn drop(&mut self) {
        if self.still_owns_lock() {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn snapshot_corpus_mtimes(
    root: &Path,
    max_files: usize,
) -> Result<BTreeMap<String, (u64, u64)>, String> {
    let files = detect_corpus(root, max_files)?;
    let mut map = BTreeMap::new();
    for f in files {
        map.insert(f.rel_path, (f.mtime_ns, f.size));
    }
    Ok(map)
}

fn diff_snapshots(
    prev: &BTreeMap<String, (u64, u64)>,
    curr: &BTreeMap<String, (u64, u64)>,
) -> Vec<String> {
    let mut changed = Vec::new();
    for (k, v) in curr {
        if prev.get(k) != Some(v) {
            changed.push(k.clone());
        }
    }
    for k in prev.keys() {
        if !curr.contains_key(k) {
            changed.push(k.clone());
        }
    }
    changed
}

/// Runs the strictly opt-in debounced watch daemon with contention queue draining.
pub fn watch_repo(
    repo_root: &Path,
    out_dir: &Path,
    cfg: &WatchConfig,
    shutdown: Arc<AtomicBool>,
) -> Result<WatchReport, String> {
    let canonical_root = resolve_root_repo(repo_root);
    let lock_path = out_dir.join("watch.lock");
    let _lock = InodeSafeLock::acquire(&lock_path)?;

    let mut last_snap = snapshot_corpus_mtimes(&canonical_root, cfg.max_files)?;
    let mut pending_queue: BTreeSet<String> = BTreeSet::new();
    let mut last_event_at: Option<Instant> = None;

    let mut report = WatchReport {
        cycles: 0,
        rebuilds: 0,
        changed_files_seen: 0,
        drained_events: 0,
    };

    let debounce = Duration::from_millis(cfg.debounce_ms.clamp(10, MAX_WATCH_DEBOUNCE_MS));
    let poll_interval = Duration::from_millis(cfg.poll_interval_ms.clamp(10, MAX_WATCH_POLL_MS));

    while !shutdown.load(Ordering::Relaxed) {
        if let Some(max) = cfg.max_cycles {
            if report.cycles >= max {
                break;
            }
        }
        report.cycles += 1;

        if let Ok(curr_snap) = snapshot_corpus_mtimes(&canonical_root, cfg.max_files) {
            let changed = diff_snapshots(&last_snap, &curr_snap);
            if !changed.is_empty() {
                report.changed_files_seen += changed.len();
                for f in changed {
                    pending_queue.insert(f);
                }
                last_snap = curr_snap;
                last_event_at = Some(Instant::now());
            }
        }

        // Fire rebuild once debounce window elapses, draining any contention queue events that
        // arrive during the build before settling.
        if !pending_queue.is_empty() {
            let ready = last_event_at
                .map(|t| t.elapsed() >= debounce)
                .unwrap_or(true);
            if ready {
                loop {
                    let drained = pending_queue.len();
                    report.drained_events += drained;
                    pending_queue.clear();
                    last_event_at = None;

                    let build_opts = BuildOptions {
                        max_files: cfg.max_files,
                        exclude_hubs: cfg.exclude_hubs,
                        force: cfg.force,
                        deterministic: false,
                        write_json_graph: false,
                    };
                    let _ = build_and_save_repo(&canonical_root, out_dir, &build_opts)?;
                    report.rebuilds += 1;

                    // Contention queue drain: re-scan immediately in case edits landed during build.
                    if let Ok(post_snap) = snapshot_corpus_mtimes(&canonical_root, cfg.max_files) {
                        let extra = diff_snapshots(&last_snap, &post_snap);
                        if !extra.is_empty() {
                            report.changed_files_seen += extra.len();
                            for f in extra {
                                pending_queue.insert(f);
                            }
                            last_snap = post_snap;
                            continue;
                        }
                    }
                    break;
                }
            }
        }

        if let Some(max) = cfg.max_cycles {
            if report.cycles >= max {
                break;
            }
        }
        let sleep_deadline = Instant::now() + poll_interval;
        while !shutdown.load(Ordering::Relaxed) {
            let Some(remaining) = sleep_deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            if remaining.is_zero() {
                break;
            }
            thread::sleep(remaining.min(Duration::from_millis(50)));
        }
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inode_safe_lock_prevents_double_acquire_and_protects_replaced_inode() {
        let tmp = std::env::temp_dir().join(format!("atlas-watch-lock-{}", id_hex(6)));
        fs::create_dir_all(&tmp).unwrap();
        let lock_path = tmp.join("watch.lock");

        let lock1 = InodeSafeLock::acquire(&lock_path).expect("first acquire");
        assert!(lock1.still_owns_lock());
        assert!(InodeSafeLock::acquire(&lock_path).is_err());

        // Simulate external replacement with a brand-new file/inode.
        fs::remove_file(&lock_path).unwrap();
        fs::write(&lock_path, "pid=999999\ntoken=other\n").unwrap();
        assert!(!lock1.still_owns_lock());

        drop(lock1);
        // Replaced lockfile MUST remain intact!
        assert!(lock_path.exists());
        let content = fs::read_to_string(&lock_path).unwrap();
        assert!(content.contains("token=other"));

        let _ = fs::remove_dir_all(&tmp);
    }
}
