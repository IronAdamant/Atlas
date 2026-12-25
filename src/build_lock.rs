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

/// Grace period (seconds) on Unix before an empty 0-byte lockfile is treated as stale.
#[cfg(not(windows))]
const EMPTY_LOCK_GRACE_SECS: u64 = 2;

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
            #[cfg(windows)]
            {
                false
            }
            #[cfg(not(windows))]
            {
                meta.len() == 0 && age_secs < EMPTY_LOCK_GRACE_SECS
            }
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
    fn open_exclusive_new(lock_path: &Path) -> std::io::Result<fs::File> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            opts.share_mode(0x1);
        }
        opts.open(lock_path)
    }

    pub(crate) fn try_acquire(store: &Path) -> Result<Option<Self>, String> {
        if let Some(parent) = store.parent() {
            crate::hooks::ensure_atlas_git_exclude(parent, store);
        }
        fs::create_dir_all(store)
            .map_err(|e| format!("create store dir {}: {e}", store.display()))?;
        let lock_path = store.join(BUILD_LOCK_FILE);
        match Self::open_exclusive_new(&lock_path) {
            Ok(mut f) => {
                let _ = writeln!(f, "pid={}\nts_ms={}", std::process::id(), now_ms());
                let _ = f.flush();
                Ok(Some(Self {
                    #[cfg(windows)]
                    _file: Some(f),
                    path: lock_path,
                }))
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::AlreadyExists
                    || (cfg!(windows)
                        && (e.kind() == std::io::ErrorKind::PermissionDenied
                            || matches!(e.raw_os_error(), Some(5) | Some(32)))) =>
            {
                if !is_build_lock_active(store) {
                    let _ = fs::remove_file(&lock_path);
                    match Self::open_exclusive_new(&lock_path) {
                        Ok(mut f) => {
                            let _ = writeln!(f, "pid={}\nts_ms={}", std::process::id(), now_ms());
                            let _ = f.flush();
                            Ok(Some(Self {
                                #[cfg(windows)]
                                _file: Some(f),
                                path: lock_path,
                            }))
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
