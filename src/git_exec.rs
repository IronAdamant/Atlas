//! Trusted OS `git` execution isolated from caller environment hijacking
//! (`GIT_CONFIG_COUNT` -> `core.fsmonitor`, `GIT_CONFIG_GLOBAL`, `GIT_DIR`,
//! `GIT_WORK_TREE`, `GIT_EXEC_PATH`, and spoofed `PATH` `git.cmd`/`.bat`).
//!
//! Pure-`std`, `#![forbid(unsafe_code)]`. Resolves the OS `git` binary strictly
//! from fixed system locations (never `PATH`), runs via `velum::os_tools::run_with_deadline`
//! (which executes `Command::env_clear()`, scrubbing every `GIT_*` variable
//! case-insensitively), pins `PATH` to trusted OS directories, sets
//! `GIT_CONFIG_NOSYSTEM=1` and `GIT_CONFIG_GLOBAL=NUL`/`/dev/null`, prepends
//! `-c core.fsmonitor=false`, and preserves Windows system `core.autocrlf`
//! (without overriding local `.git/config`) via `velum::git_union::windows_system_autocrlf_arg`.

use std::env;
use std::fs;
use std::io::Read;
#[cfg(windows)]
use std::path::Component;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::detect::{is_symlink_or_reparse, plain_path_string};
use crate::project_root::validate_safe_file_path;
use crate::velum::os_tools::{run_with_deadline, OsToolError, ToolLedgerState, ToolOutput};

const MAX_GITCONFIG_BYTES: u64 = 256 * 1024;
const MAX_EXCLUDES_BYTES: u64 = 1024 * 1024;

/// Locate the trusted OS `git` binary strictly from fixed system locations (never `PATH`).
pub fn system_git() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let drive = trusted_windows_drive()?;
        let candidates = [
            format!(r"{drive}\Program Files\Git\cmd\git.exe"),
            format!(r"{drive}\Program Files\Git\mingw64\bin\git.exe"),
            format!(r"{drive}\Program Files\Git\bin\git.exe"),
            format!(r"{drive}\Program Files (x86)\Git\cmd\git.exe"),
            format!(r"{drive}\Program Files (x86)\Git\bin\git.exe"),
        ];
        candidates
            .into_iter()
            .map(PathBuf::from)
            .find(|cand| is_trusted_windows_file(cand))
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        const CANDIDATES: &[&str] = &[
            "/usr/bin/git",
            "/bin/git",
            "/usr/local/bin/git",
            "/opt/homebrew/bin/git",
            "/run/current-system/sw/bin/git",
        ];
        for cand in CANDIDATES {
            let path = Path::new(cand);
            if let Ok(meta) = fs::metadata(path) {
                if meta.is_file()
                    && meta.uid() == 0
                    && (meta.mode() & 0o022) == 0
                    && (meta.mode() & 0o111) != 0
                {
                    return Some(path.to_path_buf());
                }
            }
        }
        None
    }
    #[cfg(not(any(windows, unix)))]
    {
        None
    }
}

/// Probe whether the trusted OS `git` binary is installed (never consulting `PATH`).
pub fn probe_git() -> ToolLedgerState {
    if system_git().is_some() {
        ToolLedgerState::Pass
    } else {
        ToolLedgerState::NotInstalled
    }
}

/// Run a read-only `git --no-optional-locks -c core.fsmonitor=false -C <repo_root> <sub_args...>`
/// using the trusted OS `git` binary with a cleared environment, pinned trusted `PATH`, and
/// system/global git config disabled.
pub fn run_git_readonly(
    repo_root: &Path,
    sub_args: &[&str],
    timeout: Duration,
    max_output: usize,
) -> Result<ToolOutput, OsToolError> {
    run_git_inner(repo_root, sub_args, true, timeout, max_output)
}

/// Run a write-capable `git -c core.fsmonitor=false -C <repo_root> <sub_args...>`
/// (e.g. `git config` for hook installation) with the same trusted binary and scrubbed env.
pub fn run_git_write(
    repo_root: &Path,
    sub_args: &[&str],
    timeout: Duration,
    max_output: usize,
) -> Result<ToolOutput, OsToolError> {
    run_git_inner(repo_root, sub_args, false, timeout, max_output)
}

fn run_git_inner(
    repo_root: &Path,
    sub_args: &[&str],
    no_optional_locks: bool,
    timeout: Duration,
    max_output: usize,
) -> Result<ToolOutput, OsToolError> {
    let git = system_git().ok_or_else(|| {
        OsToolError::new(
            ToolLedgerState::NotInstalled,
            "trusted OS git binary not found at fixed system paths",
        )
    })?;
    let git_str = plain_path_string(&git);
    let root_str = plain_path_string(repo_root);
    #[cfg(windows)]
    let autocrlf_arg =
        crate::velum::git_union::windows_system_autocrlf_arg(&git, Path::new(&root_str));

    let mut args: Vec<&str> = Vec::with_capacity(sub_args.len() + 8);
    if no_optional_locks {
        args.push("--no-optional-locks");
    }
    args.extend_from_slice(&["-c", "core.fsmonitor=false"]);
    #[cfg(windows)]
    if let Some(ref arg) = autocrlf_arg {
        args.extend_from_slice(&["-c", arg.as_str()]);
    }
    args.extend_from_slice(&["-C", &root_str]);
    args.extend_from_slice(sub_args);

    let env_owned = build_scrubbed_git_env(&git);
    let env_refs: Vec<(&str, &str)> = env_owned
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();

    // `run_with_deadline` calls `Command::env_clear()` first (scrubbing every `GIT_*`
    // variable case-insensitively) and applies only our explicit `env_refs`.
    run_with_deadline(&git_str, &args, None, timeout, max_output, &env_refs)
}

fn build_scrubbed_git_env(git_bin: &Path) -> Vec<(String, String)> {
    let mut out = Vec::new();
    out.push(("PATH".to_string(), trusted_path_string(git_bin)));
    #[cfg(windows)]
    if let Some(drive) = trusted_windows_drive() {
        out.push(("SystemRoot".to_string(), format!(r"{drive}\Windows")));
    }
    for key in ["TEMP", "TMP", "TMPDIR", "LANG", "LC_ALL"] {
        if let Ok(val) = env::var(key) {
            if !val.is_empty() {
                out.push((key.to_string(), val));
            }
        }
    }
    out.push(("GIT_OPTIONAL_LOCKS".to_string(), "0".to_string()));
    out.push(("GIT_TERMINAL_PROMPT".to_string(), "0".to_string()));
    out.push(("GIT_CONFIG_NOSYSTEM".to_string(), "1".to_string()));
    out.push(("GIT_CONFIG_GLOBAL".to_string(), null_device().to_string()));
    out
}

fn trusted_path_string(git_bin: &Path) -> String {
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Some(parent) = git_bin.parent() {
        dirs.push(PathBuf::from(plain_path_string(parent)));
    }
    #[cfg(windows)]
    if let Some(drive) = trusted_windows_drive() {
        dirs.push(PathBuf::from(format!(r"{drive}\Windows\System32")));
    }
    #[cfg(not(windows))]
    {
        dirs.push(PathBuf::from("/usr/bin"));
        dirs.push(PathBuf::from("/bin"));
    }
    env::join_paths(dirs)
        .ok()
        .and_then(|s| s.into_string().ok())
        .unwrap_or_default()
}

const fn null_device() -> &'static str {
    #[cfg(windows)]
    {
        "NUL"
    }
    #[cfg(not(windows))]
    {
        "/dev/null"
    }
}

#[cfg(windows)]
fn trusted_windows_drive() -> Option<String> {
    if is_trusted_windows_file(Path::new(r"C:\Windows\System32\ntdll.dll")) {
        return Some("C:".to_string());
    }
    let sys_root = env::var_os("SystemRoot")?;
    let s = sys_root.to_str()?;
    let b = s.as_bytes();
    if b.len() >= 3
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && matches!(b[2], b'\\' | b'/')
        && !s.contains("..")
    {
        let drive = format!("{}:", (b[0] as char).to_ascii_uppercase());
        let probe = format!(r"{drive}\Windows\System32\ntdll.dll");
        if is_trusted_windows_file(Path::new(&probe)) {
            return Some(drive);
        }
    }
    None
}

#[cfg(windows)]
fn is_trusted_windows_file(path: &Path) -> bool {
    let mut cur = PathBuf::new();
    for comp in path.components() {
        cur.push(comp.as_os_str());
        if matches!(comp, Component::Prefix(_) | Component::RootDir) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&cur) else {
            return false;
        };
        if is_symlink_or_reparse(&meta) {
            return false;
        }
    }
    fs::symlink_metadata(path)
        .map(|m| !is_symlink_or_reparse(&m) && m.is_file())
        .unwrap_or(false)
}

/// Safely reads ONLY `core.excludesFile` from the user's global gitconfig in pure Rust
/// so global gitignore rules remain honored even though `git` itself always runs with
/// `GIT_CONFIG_GLOBAL=NUL`/`/dev/null` and `GIT_CONFIG_NOSYSTEM=1`.
///
/// Never executes any command or parses executable config keys (`fsmonitor`, `sshCommand`,
/// `pager`, `diff.external`, etc.). Refuses device paths, symlinks/reparse points, and
/// oversized files.
pub(crate) fn global_excludes_file() -> Option<PathBuf> {
    let explicit_cfg = env::var_os("GIT_CONFIG_GLOBAL")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    if let Some(ref p) = explicit_cfg {
        let lower = p.to_string_lossy().to_ascii_lowercase();
        if lower == "nul" || lower == "/dev/null" {
            return None;
        }
        return parse_excludes_from_gitconfig(p);
    }

    let mut cfg_candidates = Vec::new();
    if let Ok(xdg) = env::var("XDG_CONFIG_HOME") {
        if !xdg.is_empty() {
            cfg_candidates.push(PathBuf::from(xdg).join("git").join("config"));
        }
    }
    if let Some(home) = user_home_dir() {
        cfg_candidates.push(home.join(".config").join("git").join("config"));
        cfg_candidates.push(home.join(".gitconfig"));
    }
    for cand in cfg_candidates {
        if let Some(path) = parse_excludes_from_gitconfig(&cand) {
            return Some(path);
        }
    }

    // Default XDG global gitignore fallback when no explicit excludesFile is configured.
    let mut default_ignores = Vec::new();
    if let Ok(xdg) = env::var("XDG_CONFIG_HOME") {
        if !xdg.is_empty() {
            default_ignores.push(PathBuf::from(xdg).join("git").join("ignore"));
        }
    }
    if let Some(home) = user_home_dir() {
        default_ignores.push(home.join(".config").join("git").join("ignore"));
    }
    default_ignores
        .into_iter()
        .find(|p| is_safe_regular_file(p, MAX_EXCLUDES_BYTES))
}

fn user_home_dir() -> Option<PathBuf> {
    env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn is_safe_regular_file(path: &Path, max_bytes: u64) -> bool {
    if validate_safe_file_path(path).is_err() {
        return false;
    }
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    !is_symlink_or_reparse(&meta) && meta.is_file() && meta.len() <= max_bytes
}

fn parse_excludes_from_gitconfig(cfg_path: &Path) -> Option<PathBuf> {
    if !is_safe_regular_file(cfg_path, MAX_GITCONFIG_BYTES) {
        return None;
    }
    let mut f = fs::File::open(cfg_path).ok()?;
    let mut raw = String::new();
    f.by_ref()
        .take(MAX_GITCONFIG_BYTES + 1)
        .read_to_string(&mut raw)
        .ok()?;
    if raw.len() as u64 > MAX_GITCONFIG_BYTES {
        return None;
    }

    let mut in_core = false;
    let mut found: Option<String> = None;
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') || t.starts_with(';') {
            continue;
        }
        if t.starts_with('[') && t.ends_with(']') {
            let section = t[1..t.len() - 1].trim();
            in_core = section.eq_ignore_ascii_case("core");
            continue;
        }
        if !in_core {
            continue;
        }
        if let Some((k, v)) = t.split_once('=') {
            if k.trim().eq_ignore_ascii_case("excludesfile") {
                let parsed = parse_gitconfig_value(v);
                if !parsed.is_empty() {
                    found = Some(parsed);
                }
            }
        }
    }

    let val = found?;
    let path = if let Some(rest) = val.strip_prefix("~/").or_else(|| val.strip_prefix("~\\")) {
        user_home_dir()?.join(rest)
    } else {
        PathBuf::from(val)
    };
    is_safe_regular_file(&path, MAX_EXCLUDES_BYTES).then_some(path)
}

fn parse_gitconfig_value(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            match c {
                '\\' => {
                    if let Some(next) = chars.next() {
                        out.push(next);
                    }
                }
                '"' => break,
                other => out.push(other),
            }
        }
        return out;
    }
    let cut = trimmed.find(['#', ';']).unwrap_or(trimmed.len());
    trimmed[..cut].trim().to_string()
}
