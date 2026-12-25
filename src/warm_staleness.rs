//! Fast incremental staleness detection for `atlas warm`.
//!
//! Extracted from `warm.rs` to keep both modules strictly modular (`<500` LOC) while
//! closing `AT-P2-6` (distinguishing missing vs corrupt graph stores) and `AT-P2-10`
//! (detecting `git mv` renames/deletes/copies, NTFS junction target swaps, and non-git
//! file additions/deletions).

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::time::{Duration, SystemTime};

use crate::detect::{detect_corpus, detect_language_and_modality, is_symlink_or_reparse};
use crate::git_exec::run_git_readonly;
use crate::hooks::{
    check_staleness, inspect_existing_graph, read_head_sha, ExistingGraphState, ATLAS_BIN_NAME,
    ATLAS_JSON_NAME,
};
use crate::types::AtlasGraph;
use crate::velum::crypto::sha256_hex;

/// Fast incremental freshness evaluation combining HEAD metadata, `git status`, `git diff`,
/// indexed file sets, symlink/junction target changes, and working-tree file mtimes.
#[derive(Debug, Clone)]
pub struct WarmStaleness {
    pub needs_rebuild: bool,
    pub reason: String,
    pub changed_files: Vec<String>,
    pub graph_exists: bool,
    /// Set when an existing `atlas.bin`/`graph.json` artifact failed decode/IO validation.
    pub corrupt_error: Option<String>,
}

struct GitDirtyStatus {
    dirty_paths: Vec<String>,
    /// Paths affected by structural git statuses (`R`, `D`, `C`, `T`) that invalidate the
    /// graph regardless of file `mtime`.
    structural_changes: Vec<String>,
    /// Untracked directory entries (e.g. `?? new_dir/` or junctions) reported by porcelain.
    untracked_dirs: Vec<String>,
}

fn graph_artifact_mtime(store: &Path) -> Option<SystemTime> {
    for name in [ATLAS_BIN_NAME, ATLAS_JSON_NAME] {
        let p = store.join(name);
        if let Ok(meta) = fs::metadata(&p) {
            if let Ok(mt) = meta.modified() {
                return Some(mt);
            }
        }
    }
    None
}

/// Lists modified, renamed, deleted, copied, type-changed, and untracked relative paths
/// via non-locking `git status --porcelain -z` and `git diff --name-only -z HEAD`.
/// Returns `None` if `canonical_root` is not a git repo.
fn git_dirty_status(canonical_root: &Path) -> Option<GitDirtyStatus> {
    if !canonical_root.join(".git").exists() {
        return None;
    }

    let status_out = run_git_readonly(
        canonical_root,
        &["status", "--porcelain", "-z"],
        Duration::from_secs(3),
        4 * 1024 * 1024,
    )
    .ok()?;
    if status_out.exit_code != 0 || status_out.timed_out {
        return None;
    }

    let mut dirty_paths: Vec<String> = Vec::new();
    let mut structural_changes: Vec<String> = Vec::new();
    let mut untracked_dirs: Vec<String> = Vec::new();

    let mut iter = status_out.stdout.split(|&b| b == 0).peekable();
    while let Some(rec) = iter.next() {
        if rec.len() < 4 {
            continue;
        }
        let xy = &rec[..2];
        let raw_path = String::from_utf8_lossy(&rec[3..]).replace('\\', "/");
        let is_rename_or_copy = matches!(xy[0], b'R' | b'C') || matches!(xy[1], b'R' | b'C');
        let is_delete_or_type = matches!(xy[0], b'D' | b'T') || matches!(xy[1], b'D' | b'T');

        if !raw_path.is_empty() {
            if raw_path.ends_with('/') {
                untracked_dirs.push(raw_path.trim_end_matches('/').to_string());
            } else {
                dirty_paths.push(raw_path.clone());
                if is_rename_or_copy || is_delete_or_type {
                    structural_changes.push(raw_path);
                }
            }
        }
        // Renames/copies emit an extra NUL-terminated original path right after.
        if is_rename_or_copy {
            if let Some(orig) = iter.next() {
                let orig_path = String::from_utf8_lossy(orig).replace('\\', "/");
                if !orig_path.is_empty() {
                    dirty_paths.push(orig_path.clone());
                    structural_changes.push(orig_path);
                }
            }
        }
    }

    // Also inspect `git diff --name-only -z HEAD` to catch staged/unstaged tracked edits cleanly.
    if let Ok(diff_out) = run_git_readonly(
        canonical_root,
        &[
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--name-only",
            "-z",
            "HEAD",
        ],
        Duration::from_secs(3),
        4 * 1024 * 1024,
    ) {
        if diff_out.exit_code == 0 && !diff_out.timed_out {
            for rec in diff_out.stdout.split(|&b| b == 0) {
                if !rec.is_empty() {
                    let p = String::from_utf8_lossy(rec).replace('\\', "/");
                    if !p.is_empty() {
                        dirty_paths.push(p);
                    }
                }
            }
        }
    }

    dirty_paths.sort();
    dirty_paths.dedup();
    structural_changes.sort();
    structural_changes.dedup();
    untracked_dirs.sort();
    untracked_dirs.dedup();

    Some(GitDirtyStatus {
        dirty_paths,
        structural_changes,
        untracked_dirs,
    })
}

/// Collects the set of indexed relative source files and optional `content_sha256` digests
/// recorded in `graph`.
fn indexed_file_map(graph: &AtlasGraph) -> (HashSet<String>, HashMap<String, String>) {
    let mut files = HashSet::new();
    let mut hashes = HashMap::new();
    for node in &graph.nodes {
        if node.source_file.is_empty() {
            continue;
        }
        let norm = node.source_file.replace('\\', "/");
        if detect_language_and_modality(&norm).is_some() {
            files.insert(norm.clone());
            if let Some(sha) = node.metadata.get("content_sha256") {
                hashes.entry(norm).or_insert_with(|| sha.clone());
            }
        }
    }
    (files, hashes)
}

/// Checks whether any unique directory ancestor of `paths` is a symlink/NTFS junction
/// whose link metadata changed after `graph_mtime` or whose resolved file contents changed.
fn detect_junction_or_symlink_drift(
    canonical_root: &Path,
    indexed_files: &HashSet<String>,
    indexed_hashes: &HashMap<String, String>,
    graph_mtime: SystemTime,
) -> Option<String> {
    let mut checked_dirs: HashSet<String> = HashSet::new();
    let mut symlinked_dirs: Vec<String> = Vec::new();

    for rel in indexed_files {
        let mut cur = String::new();
        let parts: Vec<&str> = rel.split('/').collect();
        for seg in &parts[..parts.len().saturating_sub(1)] {
            if !cur.is_empty() {
                cur.push('/');
            }
            cur.push_str(seg);
            if !checked_dirs.insert(cur.clone()) {
                continue;
            }
            let full = canonical_root.join(&cur);
            match fs::symlink_metadata(&full) {
                Ok(meta) => {
                    if is_symlink_or_reparse(&meta) {
                        if meta.modified().is_ok_and(|mt| mt > graph_mtime) {
                            return Some(format!(
                                "symlink/junction '{}' was retargeted since last build",
                                cur
                            ));
                        }
                        symlinked_dirs.push(cur.clone());
                    }
                }
                Err(_) => {
                    return Some(format!(
                        "indexed directory '{}' was removed since last build",
                        cur
                    ));
                }
            }
        }
    }

    if symlinked_dirs.is_empty() {
        return None;
    }

    // Even when a junction's mtime ties with graph_mtime (coarse FS clock), verify that
    // files beneath any symlink/junction ancestor still exist and match their recorded SHA-256.
    for rel in indexed_files {
        let under_link = symlinked_dirs
            .iter()
            .any(|d| rel.starts_with(d) && rel.as_bytes().get(d.len()) == Some(&b'/'));
        if !under_link {
            continue;
        }
        let full = canonical_root.join(rel);
        let Ok(bytes) = fs::read(&full) else {
            return Some(format!(
                "indexed file '{}' under symlink/junction is no longer present",
                rel
            ));
        };
        if let Some(prev_sha) = indexed_hashes.get(rel) {
            let text = match String::from_utf8(bytes) {
                Ok(s) => s,
                Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
            };
            let clean = text.strip_prefix('\u{FEFF}').unwrap_or(&text);
            let cur_sha = sha256_hex(clean.as_bytes());
            if &cur_sha != prev_sha {
                return Some(format!(
                    "file '{}' under symlink/junction changed content since last build",
                    rel
                ));
            }
        }
    }

    None
}

/// Evaluates whether `store` needs a refresh using fast HEAD staleness + `git status`/`git diff`
/// + indexed file set / junction checks + working-tree `mtime` inspection.
pub fn check_warm_staleness(
    canonical_root: &Path,
    store: &Path,
    max_files: usize,
) -> WarmStaleness {
    let bin_path = store.join(ATLAS_BIN_NAME);
    let Some(graph_mtime) = graph_artifact_mtime(store) else {
        return WarmStaleness {
            needs_rebuild: true,
            reason: "graph artifact missing".to_string(),
            changed_files: Vec::new(),
            graph_exists: false,
            corrupt_error: None,
        };
    };

    // Inspect existing graph first so corrupt artifacts fail closed instead of looking stale/missing.
    let graph = match inspect_existing_graph(store) {
        ExistingGraphState::Loaded(g) => *g,
        ExistingGraphState::Missing => {
            return WarmStaleness {
                needs_rebuild: true,
                reason: "graph artifact missing".to_string(),
                changed_files: Vec::new(),
                graph_exists: false,
                corrupt_error: None,
            };
        }
        ExistingGraphState::Corrupt(err) => {
            return WarmStaleness {
                needs_rebuild: true,
                reason: format!("existing graph artifact is corrupt: {err}"),
                changed_files: Vec::new(),
                graph_exists: true,
                corrupt_error: Some(err),
            };
        }
    };

    let head_stale = check_staleness(canonical_root, &bin_path);
    if head_stale.stale {
        return WarmStaleness {
            needs_rebuild: true,
            reason: head_stale.reason,
            changed_files: Vec::new(),
            graph_exists: true,
            corrupt_error: None,
        };
    }

    if let (Some(built_sha), Some(head_sha)) =
        (graph.head_sha.as_ref(), read_head_sha(canonical_root))
    {
        if !built_sha.eq_ignore_ascii_case(&head_sha) {
            return WarmStaleness {
                needs_rebuild: true,
                reason: "HEAD commit differs from built graph".to_string(),
                changed_files: Vec::new(),
                graph_exists: true,
                corrupt_error: None,
            };
        }
    }

    let (indexed_files, indexed_hashes) = indexed_file_map(&graph);

    if let Some(reason) = detect_junction_or_symlink_drift(
        canonical_root,
        &indexed_files,
        &indexed_hashes,
        graph_mtime,
    ) {
        return WarmStaleness {
            needs_rebuild: true,
            reason,
            changed_files: Vec::new(),
            graph_exists: true,
            corrupt_error: None,
        };
    }

    // Fast git-assisted incremental working-tree check.
    if let Some(git_dirty) = git_dirty_status(canonical_root) {
        let structural: Vec<String> = git_dirty
            .structural_changes
            .into_iter()
            .filter(|rel| {
                detect_language_and_modality(rel).is_some()
                    || indexed_files.contains(rel)
                    || fs::symlink_metadata(canonical_root.join(rel))
                        .map(|m| is_symlink_or_reparse(&m))
                        .unwrap_or(false)
            })
            .collect();
        if !structural.is_empty() {
            return WarmStaleness {
                needs_rebuild: true,
                reason: format!(
                    "{} file(s) renamed, deleted, copied, or type-changed since last build",
                    structural.len()
                ),
                changed_files: structural,
                graph_exists: true,
                corrupt_error: None,
            };
        }

        for dir in &git_dirty.untracked_dirs {
            let full = canonical_root.join(dir);
            let Ok(meta) = fs::symlink_metadata(&full) else {
                continue;
            };
            if meta.modified().is_ok_and(|mt| mt > graph_mtime) {
                if let Ok(sub_files) = detect_corpus(&full, 256) {
                    if !sub_files.is_empty() {
                        return WarmStaleness {
                            needs_rebuild: true,
                            reason: format!("untracked directory '{dir}' changed since last build"),
                            changed_files: vec![dir.clone()],
                            graph_exists: true,
                            corrupt_error: None,
                        };
                    }
                }
            }
            if let Ok(sub_files) = detect_corpus(&full, 256) {
                let prefix = format!("{dir}/");
                let has_new_or_newer = sub_files.iter().any(|f| {
                    let full_rel = format!("{prefix}{}", f.rel_path);
                    let is_opt = matches!(f.modality.as_str(), "multimodal" | "scip");
                    (!is_opt && !indexed_files.contains(&full_rel))
                        || fs::metadata(&f.abs_path)
                            .and_then(|m| m.modified())
                            .is_ok_and(|mt| mt > graph_mtime)
                });
                if has_new_or_newer {
                    return WarmStaleness {
                        needs_rebuild: true,
                        reason: format!(
                            "untracked directory '{dir}' contains new or modified files"
                        ),
                        changed_files: vec![dir.clone()],
                        graph_exists: true,
                        corrupt_error: None,
                    };
                }
            }
        }

        let mut changed_supported: Vec<String> = Vec::new();
        for rel in git_dirty.dirty_paths {
            let full = canonical_root.join(&rel);
            if let Ok(sym_meta) = fs::symlink_metadata(&full) {
                if is_symlink_or_reparse(&sym_meta)
                    && sym_meta.modified().is_ok_and(|mt| mt > graph_mtime)
                {
                    changed_supported.push(rel);
                    continue;
                }
            }
            if detect_language_and_modality(&rel).is_none() {
                continue;
            }
            let is_changed = match fs::metadata(&full).and_then(|m| m.modified()) {
                Ok(mt) => mt > graph_mtime || !indexed_files.contains(&rel),
                // Deleted tracked file also invalidates the graph.
                Err(_) => true,
            };
            if is_changed {
                changed_supported.push(rel);
            }
        }
        if !changed_supported.is_empty() {
            return WarmStaleness {
                needs_rebuild: true,
                reason: format!(
                    "{} working-tree file(s) changed since last build",
                    changed_supported.len()
                ),
                changed_files: changed_supported,
                graph_exists: true,
                corrupt_error: None,
            };
        }
        return WarmStaleness {
            needs_rebuild: false,
            reason: "fresh (HEAD and working tree up to date)".to_string(),
            changed_files: Vec::new(),
            graph_exists: true,
            corrupt_error: None,
        };
    }

    // Non-git directory fallback: compare supported corpus file set (additions, deletions,
    // and mtime changes) against the graph's indexed file set.
    let graph_mtime_ns = graph_mtime
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    if let Ok(files) = detect_corpus(canonical_root, max_files) {
        let mut current_paths: HashSet<String> = HashSet::with_capacity(files.len());
        let mut changed: Vec<String> = Vec::new();
        for f in &files {
            current_paths.insert(f.rel_path.clone());
            let is_optional_bin = matches!(f.modality.as_str(), "multimodal" | "scip");
            if f.mtime_ns > graph_mtime_ns
                || (!is_optional_bin && !indexed_files.contains(&f.rel_path))
            {
                changed.push(f.rel_path.clone());
            }
        }
        for old in &indexed_files {
            if !current_paths.contains(old) {
                changed.push(old.clone());
            }
        }
        if !changed.is_empty() {
            changed.sort();
            changed.dedup();
            return WarmStaleness {
                needs_rebuild: true,
                reason: format!(
                    "{} file(s) added, removed, or modified since last build",
                    changed.len()
                ),
                changed_files: changed,
                graph_exists: true,
                corrupt_error: None,
            };
        }
    }

    WarmStaleness {
        needs_rebuild: false,
        reason: "fresh (no files modified since last build)".to_string(),
        changed_files: Vec::new(),
        graph_exists: true,
        corrupt_error: None,
    }
}
