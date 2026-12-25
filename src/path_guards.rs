//! Path-confinement, NTFS aliasing, sensitive-path, and output-directory guards.
//!
//! Centralizes fail-closed path security checks shared across CLI `--out`, MCP
//! `atlas_export`, `atlas_get_section`, SCIP discovery, and Mem-Harness readers:
//! - Rejects Windows device namespaces (`\\.\...`, `\\?\CON`), reserved DOS device
//!   names (`CON`, `NUL`, `AUX`, `PRN`, `CONIN$`, `CONOUT$`, `CLOCK$`, `COM1-9`,
//!   `LPT1-9`), and NTFS Alternate Data Streams (`:stream`).
//! - Rejects NTFS trailing dots/spaces (`foo.`, `.git.`, `.sigillum.`) that bypass
//!   Win32 path normalization under verbatim `\\?\` prefixes and create undeletable
//!   NTFS directory entries.
//! - Blocks `.git` and `.sigillum` directory segments after NTFS dot/space/ADS
//!   normalization (case-insensitive).
//! - Verifies symlink/NTFS-junction non-traversal (`is_symlink_or_reparse`) and
//!   canonical root containment (`starts_with(&canon_root)`).

use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use crate::detect::{is_sensitive_path, is_symlink_or_reparse};
use crate::project_root::validate_safe_file_path;
use crate::velum::root::strip_verbatim_prefix;

/// Allowed documentation extensions for `get_section` / `atlas_get_section` (lowercase).
pub const ALLOWED_SECTION_EXTS: &[&str] = &["md", "mdx", "rst", "txt", "adoc"];

/// Normalizes a single path segment for NTFS aliasing checks: strips any `:stream`
/// ADS suffix, trims trailing ASCII dots and spaces, and lowercases.
pub fn normalize_ntfs_segment(seg: &str) -> String {
    let no_ads = seg.split(':').next().unwrap_or(seg);
    no_ads.trim_end_matches(['.', ' ']).to_ascii_lowercase()
}

/// Returns `true` if `seg` (after NTFS trailing dot/space and ADS normalization)
/// matches a protected admin/policy directory (`.git` or `.sigillum`).
pub fn is_forbidden_admin_segment(seg: &str) -> bool {
    matches!(normalize_ntfs_segment(seg).as_str(), ".git" | ".sigillum")
}

/// Returns `true` if a non-`.` / non-`..` path segment ends with an ASCII dot or space
/// (which under Windows `\\?\` prefixes creates literal undeletable NTFS names).
pub fn has_ntfs_trailing_dot_or_space(seg: &str) -> bool {
    !seg.is_empty() && seg != "." && seg != ".." && seg.ends_with(['.', ' '])
}

/// Splits a verbatim-stripped path into its raw segment tokens after any drive/UNC prefix.
fn path_segments_after_prefix(path: &Path) -> Vec<String> {
    let stripped = strip_verbatim_prefix(path).to_string_lossy().into_owned();
    let rest = if let Some(after) = stripped.strip_prefix(r"\\") {
        // Skip `server\share` portion of UNC path.
        let mut iter = after.split(['\\', '/']).filter(|s| !s.is_empty());
        let _ = iter.next();
        let _ = iter.next();
        return iter.map(str::to_string).collect();
    } else if stripped.len() >= 2
        && stripped.as_bytes()[0].is_ascii_alphabetic()
        && stripped.as_bytes()[1] == b':'
    {
        &stripped[2..]
    } else {
        stripped.as_str()
    };
    rest.split(['\\', '/'])
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// Validates lexical safety of any output directory or file path (CLI `--out` or MCP `out_dir`):
/// rejects DOS device names, ADS `:`, NUL bytes, NTFS trailing dots/spaces, and `.git`/`.sigillum`.
fn validate_output_segments(path: &Path) -> Result<(), String> {
    validate_safe_file_path(path)?;
    for seg in path_segments_after_prefix(path) {
        if is_forbidden_admin_segment(&seg) {
            return Err(format!(
                "policy denied: output path '{}' targets protected directory '{}'",
                path.display(),
                seg
            ));
        }
        if has_ntfs_trailing_dot_or_space(&seg) {
            return Err(format!(
                "policy denied: output path '{}' contains unsafe trailing dot/space segment '{}'",
                path.display(),
                seg
            ));
        }
    }
    Ok(())
}

/// Validates a CLI `--out` directory or output file path.
///
/// Rejects reserved DOS devices, ADS, trailing dot/space segments, `.git`/`.sigillum`
/// segments, and existing symlink/junction ancestors whose canonical target enters
/// `.git` or `.sigillum`.
pub fn validate_cli_out_path(raw_out: &Path) -> Result<PathBuf, String> {
    validate_output_segments(raw_out)?;

    // Walk existing prefixes to ensure no symlink/junction redirects writes into `.git`/`.sigillum`.
    let clean = strip_verbatim_prefix(raw_out);
    let mut probe = clean.as_path();
    loop {
        if let Ok(meta) = fs::symlink_metadata(probe) {
            if is_symlink_or_reparse(&meta) {
                if let Ok(canon) = fs::canonicalize(probe) {
                    for seg in path_segments_after_prefix(&canon) {
                        if is_forbidden_admin_segment(&seg) {
                            return Err(format!(
                                "policy denied: output path '{}' resolves via symlink/junction into protected directory '{}'",
                                raw_out.display(),
                                seg
                            ));
                        }
                    }
                }
            }
            if let Ok(canon) = fs::canonicalize(probe) {
                for seg in path_segments_after_prefix(&canon) {
                    if is_forbidden_admin_segment(&seg) {
                        return Err(format!(
                            "policy denied: output path '{}' resolves inside protected directory '{}'",
                            raw_out.display(),
                            seg
                        ));
                    }
                }
            }
            break;
        }
        let Some(parent) = probe.parent() else {
            break;
        };
        if parent.as_os_str().is_empty() || parent == probe {
            break;
        }
        probe = parent;
    }

    Ok(clean)
}

/// Validates an MCP `atlas_export` relative `out_dir` strictly confined inside `root`.
///
/// Rejects absolute paths, drive prefixes, ADS `:`, `..`, DOS devices, trailing
/// dots/spaces, `.git`/`.sigillum`, and any existing symlink/NTFS junction ancestor.
/// Returns a verbatim-stripped path inside `root` so `create_dir_all` never bypasses
/// Win32 normalization.
pub fn validate_confined_out_dir(root: &Path, raw_out_dir: &str) -> Result<PathBuf, String> {
    let trimmed = raw_out_dir.trim();
    if trimmed.is_empty() {
        return Err("out_dir must not be empty".to_string());
    }
    if trimmed.contains('\0')
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || trimmed.contains(':')
    {
        return Err(
            "policy denied: out_dir must be a relative path confined inside project_dir"
                .to_string(),
        );
    }

    let rel = Path::new(trimmed);
    if rel.is_absolute()
        || rel
            .components()
            .any(|c| !matches!(c, Component::Normal(_) | Component::CurDir))
    {
        return Err(
            "policy denied: out_dir must be a relative path confined inside project_dir"
                .to_string(),
        );
    }

    validate_output_segments(rel)?;

    let canon_root = fs::canonicalize(root)
        .map_err(|e| format!("failed to canonicalize root {}: {e}", root.display()))?;
    let mut cur = canon_root.clone();
    for comp in rel.components() {
        if let Component::Normal(seg) = comp {
            cur.push(seg);
            if let Ok(meta) = fs::symlink_metadata(&cur) {
                if is_symlink_or_reparse(&meta) {
                    return Err(
                        "policy denied: out_dir cannot traverse symlinks or junctions".to_string(),
                    );
                }
                let canon_cur = fs::canonicalize(&cur)
                    .map_err(|e| format!("failed to canonicalize out_dir: {e}"))?;
                if !canon_cur.starts_with(&canon_root) {
                    return Err("policy denied: out_dir escapes project_dir".to_string());
                }
            }
        }
    }

    Ok(strip_verbatim_prefix(&cur))
}

/// Validates the relative file path supplied to `get_section` / `atlas_get_section`.
///
/// Enforces:
/// - Relative path only (no leading `/`/`\`, no drive/ADS `:`, no `..`, no NUL).
/// - Safe file path (no reserved DOS devices / device namespaces).
/// - No NTFS trailing dot/space segments and no `.git`/`.sigillum` segments.
/// - Not matched by `detect::is_sensitive_path` (`.env*`, `.ssh`, `.sigillum`, `*secret*`, etc.).
/// - Extension strictly in [`ALLOWED_SECTION_EXTS`] (`.md`, `.mdx`, `.rst`, `.txt`, `.adoc`).
pub fn validate_section_rel_path(rel_file: &str) -> Result<(), String> {
    if rel_file.is_empty() || rel_file.contains('\0') {
        return Err("policy denied: invalid relative file path".to_string());
    }
    if rel_file.starts_with('/') || rel_file.starts_with('\\') {
        return Err(format!("policy denied: absolute path rejected: {rel_file}"));
    }
    if rel_file.contains(':') {
        return Err(format!(
            "policy denied: drive-prefixed or ADS path rejected: {rel_file}"
        ));
    }

    let rel_path = Path::new(rel_file);
    for comp in rel_path.components() {
        match comp {
            Component::Normal(_) | Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!(
                    "policy denied: path traversal rejected: {rel_file}"
                ));
            }
        }
    }

    validate_safe_file_path(rel_path)?;
    for seg in path_segments_after_prefix(rel_path) {
        if is_forbidden_admin_segment(&seg) {
            return Err(format!(
                "policy denied: protected directory '{seg}' rejected: {rel_file}"
            ));
        }
        if has_ntfs_trailing_dot_or_space(&seg) {
            return Err(format!(
                "policy denied: unsafe trailing dot/space segment '{seg}' rejected: {rel_file}"
            ));
        }
    }

    let norm = rel_file.replace('\\', "/");
    if is_sensitive_path(&norm) {
        return Err(format!(
            "policy denied: sensitive or protected path rejected: {rel_file}"
        ));
    }

    let file_name = norm.rsplit('/').next().unwrap_or(&norm);
    let ext_ok = Path::new(file_name)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| {
            let lower = e.to_ascii_lowercase();
            ALLOWED_SECTION_EXTS.contains(&lower.as_str())
        })
        .unwrap_or(false);
    if !ext_ok {
        return Err(format!(
            "policy denied: only documentation files (.md, .mdx, .rst, .txt, .adoc) are permitted: {rel_file}"
        ));
    }
    Ok(())
}

/// Verifies that `target` (a path under `root`) traverses zero symlinks/NTFS reparse
/// points from `root` downward and canonicalizes inside `canon_root`.
///
/// Returns `Some(canonical_target)` when safe and confined, or `None` if missing,
/// symlinked/junctioned, or escaping `canon_root`.
pub fn confined_path_under(root: &Path, canon_root: &Path, target: &Path) -> Option<PathBuf> {
    let rel = target
        .strip_prefix(root)
        .or_else(|_| target.strip_prefix(canon_root))
        .ok()?;
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                cur.push(seg);
                let meta = fs::symlink_metadata(&cur).ok()?;
                if is_symlink_or_reparse(&meta) {
                    return None;
                }
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    let canon = fs::canonicalize(&cur).ok()?;
    if !canon.starts_with(canon_root) {
        return None;
    }
    Some(canon)
}

/// Returns `Some(canonical_dir)` if `dir` under `root` is a real non-symlink/non-junction
/// directory strictly confined inside `canon_root`.
pub fn confined_dir_under(root: &Path, canon_root: &Path, dir: &Path) -> Option<PathBuf> {
    let canon = confined_path_under(root, canon_root, dir)?;
    let meta = fs::symlink_metadata(&canon).ok()?;
    if !meta.is_dir() || is_symlink_or_reparse(&meta) {
        return None;
    }
    Some(canon)
}

/// Returns `Some(canonical_file)` if `file` under `root` is a real non-symlink/non-junction
/// regular file strictly confined inside `canon_root`.
pub fn confined_file_under(root: &Path, canon_root: &Path, file: &Path) -> Option<PathBuf> {
    let canon = confined_path_under(root, canon_root, file)?;
    let meta = fs::symlink_metadata(&canon).ok()?;
    if !meta.is_file() || is_symlink_or_reparse(&meta) {
        return None;
    }
    Some(canon)
}

/// Reads a regular file up to `max_bytes`, failing cleanly if the file exceeds `max_bytes`
/// (checked both via metadata and bounded streaming read to defeat TOCTOU growth).
pub fn read_bounded_bytes(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    let meta =
        fs::metadata(path).map_err(|e| format!("failed to stat '{}': {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("'{}' is not a regular file", path.display()));
    }
    if meta.len() > max_bytes {
        return Err(format!(
            "'{}' exceeds maximum allowed size ({} > {} bytes)",
            path.display(),
            meta.len(),
            max_bytes
        ));
    }
    let f = File::open(path).map_err(|e| format!("failed to open '{}': {e}", path.display()))?;
    let cap = meta.len().min(max_bytes) as usize;
    let mut buf = Vec::with_capacity(cap);
    f.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
    if buf.len() as u64 > max_bytes {
        return Err(format!(
            "'{}' exceeded maximum allowed size ({max_bytes} bytes) while reading",
            path.display()
        ));
    }
    Ok(buf)
}
