//! Cross-process single-flight build lockfile acquisition and dead-PID reclamation.
//!
//! Extracted from `build_jobs.rs` to keep both modules strictly modular (`<500` LOC).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use crate::types::now_ms;
use crate::velum::os_tools::run_with_deadline;

/// Maximum age before a `build.lock` file is considered stale and reclaimed.
pub(crate) const BUILD_LOCK_STALE_SECS: u64 = 600;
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

/// RAII guard holding `<store>/build.lock` exclusively for the duration of a build.
pub(crate) struct BuildLockGuard {
    #[cfg(windows)]
    _file: Option<fs::File>,
    path: PathBuf,
}

impl BuildLockGuard {
    pub(crate) fn try_acquire(store: &Path) -> Result<Option<Self>, String> {
        if let Some(parent) = store.parent() {
            crate::hooks::ensure_atlas_git_exclude(parent, store);
        }
        fs::create_dir_all(store)
            .map_err(|e| format!("create store dir {}: {e}", store.display()))?;
        let lock_path = store.join(BUILD_LOCK_FILE);
        match create_lock_file_exclusive(&lock_path) {
            Ok(_file) => Ok(Some(Self {
                #[cfg(windows)]
                _file,
                path: lock_path,
            })),
            Err(e)
                if e.kind() == std::io::ErrorKind::AlreadyExists
                    || (cfg!(windows)
                        && (e.kind() == std::io::ErrorKind::PermissionDenied
                            || matches!(e.raw_os_error(), Some(5) | Some(32)))) =>
            {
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

    /// Blocks up to `timeout` waiting to acquire `<store>/build.lock` exclusively,
    /// serializing concurrent `atlas build` / `atlas warm` writers cleanly.
    pub(crate) fn acquire_wait(store: &Path, timeout: Duration) -> Result<Self, String> {
        let deadline = Instant::now().checked_add(timeout);
        let mut backoff_ms = 10u64;
        loop {
            if let Some(guard) = Self::try_acquire(store)? {
                return Ok(guard);
            }
            if deadline.is_none_or(|d| Instant::now() >= d) {
                return Err(format!(
                    "timed out waiting for active build lock in {}",
                    store.display()
                ));
            }
            thread::sleep(Duration::from_millis(backoff_ms));
            backoff_ms = (backoff_ms * 2).min(50);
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
