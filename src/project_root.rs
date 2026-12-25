//! Dynamic git-root resolution and fail-closed `$HOME` / filesystem-root refusal.
//!
//! Built directly on the embedded `velum::root` core so Atlas never crawls `$HOME`
//! (`C:\Users\*`, `/Users/*`, `/home/*`, `/root`, `USERPROFILE`, `HOME`) or filesystem
//! roots (`/`, `C:\`, UNC roots) unless `allow_home_root: true` is explicitly passed.
//!
//! Resolution order:
//! 1. Validate the candidate path against NUL bytes, NTFS Alternate Data Streams,
//!    `$HOME`, and filesystem roots via [`crate::velum::root::validate_root_path`].
//! 2. Discover the nearest enclosing git root (handling both `.git` directories and
//!    linked worktree `gitdir:` pointer files) via [`crate::velum::root::discover_git_root`].
//! 3. If the candidate is an explicit non-git directory (such as a scratch temp project
//!    used in tests or standalone local folders), canonicalize and re-validate it against
//!    `$HOME` and filesystem roots rather than failing on `NotGitRepo`.

use std::fs;
use std::path::{Path, PathBuf};

use crate::velum::json::JsonValue;
use crate::velum::root::{
    discover_git_root, has_ntfs_ads, strip_verbatim_prefix, validate_root_path, RootError,
};

/// Returns `true` if `stem` (case-insensitive, without extension or trailing spaces/dots)
/// matches a reserved Windows DOS device name (`CON`, `PRN`, `AUX`, `NUL`, `COM1`..`COM9`,
/// `LPT1`..`LPT9`, `CONIN$`, `CONOUT$`, `CLOCK$`).
fn is_windows_reserved_device_name(segment: &str) -> bool {
    let no_ads = segment.split(':').next().unwrap_or(segment);
    let trimmed = no_ads.trim_end_matches([' ', '.']);
    let stem = trimmed.split('.').next().unwrap_or(trimmed);
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "CONIN$"
            | "CONOUT$"
            | "CLOCK$"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Validates that a user-supplied file or directory path is safe to touch on disk:
/// rejects empty paths, NUL bytes, Windows device namespaces (`\\.\...`, `\\?\CON`,
/// `\\?\GLOBALROOT\...`), reserved DOS device names (`CON`, `NUL`, `AUX`, `PRN`,
/// `COM1`..`COM9`, `LPT1`..`LPT9`), and NTFS Alternate Data Streams (`:stream`).
///
/// Purely lexical so it executes BEFORE any OS syscall that could block on console/device I/O.
pub fn validate_safe_file_path(path: &Path) -> Result<(), String> {
    let raw = path.to_string_lossy();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("invalid path: path is empty".to_string());
    }
    if raw.contains('\0') {
        return Err("invalid path: path contains NUL byte".to_string());
    }
    if trimmed.starts_with(r"\\.\") || trimmed.starts_with("//./") {
        return Err(format!(
            "unsafe device path rejected: '{raw}' (Windows device namespace is not permitted)"
        ));
    }
    if trimmed.starts_with(r"\\?\") || trimmed.starts_with("//?/") {
        let rest = &trimmed[4..];
        let b = rest.as_bytes();
        let is_valid_drive = b.len() >= 2
            && b[0].is_ascii_alphabetic()
            && b[1] == b':'
            && (b.len() == 2 || b[2] == b'\\' || b[2] == b'/');
        let is_valid_unc =
            b.len() >= 4 && b[..3].eq_ignore_ascii_case(b"UNC") && (b[3] == b'\\' || b[3] == b'/');
        if !is_valid_drive && !is_valid_unc {
            return Err(format!(
                "unsafe device path rejected: '{raw}' (non-filesystem verbatim namespace)"
            ));
        }
    }
    let looks_windows = cfg!(windows)
        || raw.contains('\\')
        || (trimmed.len() >= 2
            && trimmed.as_bytes()[0].is_ascii_alphabetic()
            && trimmed.as_bytes()[1] == b':');
    if looks_windows && has_ntfs_ads(path) {
        return Err(format!(
            "unsafe path rejected: NTFS alternate data stream not allowed: '{raw}'"
        ));
    }
    let stripped = strip_verbatim_prefix(path).to_string_lossy().into_owned();
    let scan_part = if let Some(after) = stripped.strip_prefix(r"\\") {
        after
    } else if stripped.len() >= 2
        && stripped.as_bytes()[0].is_ascii_alphabetic()
        && stripped.as_bytes()[1] == b':'
    {
        &stripped[2..]
    } else {
        stripped.as_str()
    };
    for seg in scan_part.split(['\\', '/']) {
        if !seg.is_empty() && is_windows_reserved_device_name(seg) {
            return Err(format!(
                "unsafe device path rejected: '{raw}' contains reserved device name '{seg}'"
            ));
        }
    }
    Ok(())
}

/// Resolves `candidate` to the nearest enclosing git repository or linked-worktree root
/// when inside a git checkout, or to its canonicalized directory when outside git.
///
/// Hard-refuses `$HOME` (`USERPROFILE`, `HOME`, `C:\Users\*`, `/Users/*`, `/home/*`, `/root`),
/// filesystem roots (`/`, `C:\`, UNC roots), Windows device paths (`\\?\CON`, `CON`, `NUL`),
/// and NTFS Alternate Data Streams unless `allow_home_root` is explicitly `true` (device paths
/// and ADS remain unconditionally rejected).
pub fn resolve_project_root(candidate: &Path, allow_home_root: bool) -> Result<PathBuf, String> {
    validate_safe_file_path(candidate)?;
    let sanitized = validate_root_path(candidate, allow_home_root).map_err(|e| e.to_string())?;

    match discover_git_root(&sanitized, allow_home_root) {
        Ok(git_root) => Ok(strip_verbatim_prefix(&git_root)),
        Err(RootError::NotGitRepo(resolved)) => {
            let clean = strip_verbatim_prefix(&resolved);
            let canonical = match fs::canonicalize(&clean) {
                Ok(c) => strip_verbatim_prefix(&c),
                Err(_) => clean,
            };
            validate_root_path(&canonical, allow_home_root).map_err(|e| e.to_string())?;
            Ok(canonical)
        }
        Err(err) => Err(err.to_string()),
    }
}

/// Extracts an explicitly supplied project root from MCP tool JSON (`project_root` preferred,
/// falling back to legacy `project_dir`). Rejects explicit empty/whitespace or non-string values
/// so callers cannot silently bypass `$HOME` validation via `project_root: ""`.
pub fn extract_mcp_optional_root(args: &JsonValue) -> Result<Option<PathBuf>, String> {
    let mut chosen: Option<PathBuf> = None;
    for key in ["project_root", "project_dir"] {
        if let Some(val) = args.get(key) {
            if matches!(val, JsonValue::Null) {
                continue;
            }
            let Some(raw) = val.as_str() else {
                return Err(format!("'{key}' must be a non-empty string path"));
            };
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(format!("'{key}' must be a non-empty string path"));
            }
            if chosen.is_none() {
                chosen = Some(PathBuf::from(trimmed));
            }
        }
    }
    Ok(chosen)
}

/// Extracts the raw project path argument from MCP tool JSON (`project_root` preferred,
/// falling back to legacy `project_dir`, then `default_root`).
pub fn extract_mcp_raw_root(args: &JsonValue, default_root: &Path) -> PathBuf {
    extract_mcp_optional_root(args)
        .ok()
        .flatten()
        .unwrap_or_else(|| default_root.to_path_buf())
}

/// Extracts the optional `allow_home_root` boolean override from MCP tool arguments.
pub fn extract_mcp_allow_home(args: &JsonValue, default_allow_home: bool) -> bool {
    args.get("allow_home_root")
        .and_then(JsonValue::as_bool)
        .unwrap_or(default_allow_home)
}

/// Resolves and validates the active project root for an MCP tool call.
pub fn resolve_mcp_project_root(
    args: &JsonValue,
    default_root: &Path,
    default_allow_home: bool,
) -> Result<PathBuf, String> {
    let raw = match extract_mcp_optional_root(args)? {
        Some(explicit) => explicit,
        None => default_root.to_path_buf(),
    };
    let allow_home = extract_mcp_allow_home(args, default_allow_home);
    resolve_project_root(&raw, allow_home)
}

/// Checks whether `path` refers to a regular file rather than a directory (used by build/warm/watch
/// to refuse single-file targets cleanly before widening to a parent directory).
pub fn refuse_file_target(path: &Path, action: &str) -> Result<(), String> {
    if path.is_file() {
        return Err(format!(
            "'{}' is a file, not a directory: pass the repository or folder path to {action}",
            path.display()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::velum::crypto::id_hex;
    use std::env;

    #[test]
    fn refuses_home_dirs_and_filesystem_roots_unless_explicitly_overridden() {
        for bad in [r"C:\Users\miko5", "/Users/alice", "/home/bob", "/", r"C:\"] {
            let err = resolve_project_root(Path::new(bad), false)
                .expect_err(&format!("expected refusal for {bad}"));
            assert!(
                err.contains("refusing"),
                "unexpected refusal message for {bad}: {err}"
            );
            assert!(
                resolve_project_root(Path::new(bad), true).is_ok(),
                "allow_home_root=true must permit explicit override for {bad}"
            );
        }

        // Current process USERPROFILE / HOME must also be refused by default.
        if let Some(home) = env::var_os("USERPROFILE").or_else(|| env::var_os("HOME")) {
            let home_path = PathBuf::from(home);
            assert!(
                resolve_project_root(&home_path, false).is_err(),
                "active process home dir {} must be refused",
                home_path.display()
            );
        }
    }

    #[test]
    fn discovers_nearest_git_root_and_preserves_non_git_temp_dirs() {
        let base = env::temp_dir().join(format!("atlas-proot-{}", id_hex(6)));
        let non_git = base.join("standalone-proj");
        let git_repo = base.join("git-proj");
        let nested = git_repo.join("crates/core/src");
        fs::create_dir_all(&non_git).unwrap();
        fs::create_dir_all(git_repo.join(".git")).unwrap();
        fs::create_dir_all(&nested).unwrap();

        let resolved_non_git = resolve_project_root(&non_git, false).expect("non-git temp dir ok");
        assert_eq!(
            resolved_non_git,
            strip_verbatim_prefix(&fs::canonicalize(&non_git).unwrap())
        );

        let resolved_git = resolve_project_root(&nested, false).expect("nested git dir ok");
        assert_eq!(
            resolved_git,
            strip_verbatim_prefix(&fs::canonicalize(&git_repo).unwrap())
        );

        // Linked worktree `.git` file with `gitdir:` stops at the worktree root.
        let wt = base.join("wt-proj");
        let wt_sub = wt.join("src");
        fs::create_dir_all(&wt_sub).unwrap();
        fs::write(wt.join(".git"), "gitdir: ../git-proj/.git/worktrees/wt\n").unwrap();
        let resolved_wt = resolve_project_root(&wt_sub, false).expect("worktree root ok");
        assert_eq!(
            resolved_wt,
            strip_verbatim_prefix(&fs::canonicalize(&wt).unwrap())
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn mcp_helper_prefers_project_root_over_project_dir() {
        let base = env::temp_dir().join(format!("atlas-mcp-root-{}", id_hex(6)));
        let a = base.join("proj-a");
        let b = base.join("proj-b");
        fs::create_dir_all(&a).unwrap();
        fs::create_dir_all(&b).unwrap();

        let args = JsonValue::object(vec![
            (
                "project_root",
                JsonValue::Str(a.to_string_lossy().into_owned()),
            ),
            (
                "project_dir",
                JsonValue::Str(b.to_string_lossy().into_owned()),
            ),
        ]);
        let resolved = resolve_mcp_project_root(&args, &b, false).expect("resolve mcp root");
        assert_eq!(
            resolved,
            strip_verbatim_prefix(&fs::canonicalize(&a).unwrap())
        );

        let blank_args = JsonValue::object(vec![
            ("project_root", JsonValue::Str("   ".into())),
            (
                "project_dir",
                JsonValue::Str(b.to_string_lossy().into_owned()),
            ),
        ]);
        assert!(
            resolve_mcp_project_root(&blank_args, &b, false).is_err(),
            "explicit blank project_root must fail closed"
        );
        let non_str_args = JsonValue::object(vec![("project_root", JsonValue::Int(42))]);
        assert!(
            resolve_mcp_project_root(&non_str_args, &b, false).is_err(),
            "non-string project_root must fail closed"
        );

        let _ = fs::remove_dir_all(&base);
    }
}
